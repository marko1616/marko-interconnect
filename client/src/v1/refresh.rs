//! Background profile refresh: how config is fetched, when, what happened last,
//! and the last verified profile kept for offline starts.
//!
//! * [`RefreshRoute`] chooses the path of the publisher HTTPS request:
//!   `uplink` pins it to the selected physical uplink through Forward's bound
//!   direct outbound (bypassing TUN capture and the FakeIP resolver), `system`
//!   leaves it to the OS route table (so with TUN on it follows proxy policy).
//! * [`RefreshControl`] is the trigger + status shared by the refresh worker,
//!   the broker and the selector pipe (`reload`, `refresh_status`).
//! * [`ProfileStore`] persists the last verified documents, sealed by DPAPI.
use super::{
    forward::{self, Host, Target},
    http1,
    selection::Selection,
    transport::{report, Documents, FetchError, Source, Transport},
    Dial, Pair, Route,
};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;

pub(super) const DEFAULT_PERIOD_SECS: u64 = super::desktop::DEFAULT_REFRESH_INTERVAL_SECS;

pub(super) use super::desktop::RefreshRoute;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Idle,
    Applied,
    Unchanged,
    RestartRequired,
    Failed,
    OfflineFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Trigger {
    Timer,
    Manual,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct RefreshStatus {
    pub route: RefreshRoute,
    pub interval_secs: u64,
    pub outcome: Outcome,
    pub revision: String,
    pub detail: String,
    pub last_attempt_ms: u64,
    pub last_applied_ms: u64,
    pub in_progress: bool,
    #[serde(skip)]
    attempt: Option<(&'static str, Trigger, Instant)>,
}

struct WakeState {
    manual: bool,
    interval_secs: u64,
}

pub(super) struct RefreshControl {
    wake: Mutex<WakeState>,
    signal: Condvar,
    status: Mutex<RefreshStatus>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl RefreshControl {
    pub(super) fn new(route: RefreshRoute, interval_secs: u64, revision: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            wake: Mutex::new(WakeState {
                manual: false,
                interval_secs,
            }),
            signal: Condvar::new(),
            status: Mutex::new(RefreshStatus {
                route,
                interval_secs,
                outcome: Outcome::Idle,
                revision: revision.unwrap_or_default(),
                detail: String::new(),
                last_attempt_ms: 0,
                last_applied_ms: 0,
                in_progress: false,
                attempt: None,
            }),
        })
    }

    /// Re-arms the control for a new runtime (route preference, interval, starting revision).
    pub(super) fn reset(&self, route: RefreshRoute, interval_secs: u64, revision: Option<String>) {
        if let Ok(mut s) = self.status.lock() {
            s.route = route;
            s.interval_secs = interval_secs;
            s.revision = revision.unwrap_or_default();
            s.outcome = Outcome::Idle;
            s.detail.clear();
            s.attempt = None;
            s.in_progress = false;
        }
        if let Ok(mut w) = self.wake.lock() {
            w.manual = false;
            w.interval_secs = interval_secs;
            self.signal.notify_all();
        }
    }

    /// Updates the refresh route used by subsequent periodic/manual checks without restarting.
    pub(super) fn set_route(&self, route: RefreshRoute) {
        if let Ok(mut s) = self.status.lock() {
            s.route = route;
        }
    }

    /// Updates the periodic refresh interval (`0` = manual only) and wakes any sleeper
    /// immediately so shorter intervals or re-enabled timers take effect without restart.
    pub(super) fn set_interval(&self, interval_secs: u64) {
        if let Ok(mut s) = self.status.lock() {
            s.interval_secs = interval_secs;
        }
        if let Ok(mut w) = self.wake.lock() {
            w.interval_secs = interval_secs;
            self.signal.notify_all();
        }
    }

    /// Current periodic interval, or `None` when set to manual-only (`0`).
    pub(super) fn interval(&self) -> Option<Duration> {
        let secs = self.wake.lock().map(|w| w.interval_secs).unwrap_or(DEFAULT_PERIOD_SECS);
        (secs > 0).then(|| Duration::from_secs(secs))
    }

    /// Manual Reload: wake the worker now instead of at the next period.
    pub(super) fn request(&self) {
        if let Ok(mut wake) = self.wake.lock() {
            wake.manual = true;
            self.signal.notify_all();
        }
    }

    /// Sleeps until the current configured interval elapses or Reload is requested.
    /// When `interval_secs == 0`, blocks (in short slices for `stop`) until manual Reload
    /// or until a non-zero interval is configured. `None` once `stop` is set.
    pub(super) fn wait_next(&self, stop: &AtomicBool) -> Option<Trigger> {
        let started = Instant::now();
        let mut wake = self.wake.lock().ok()?;
        loop {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            if std::mem::take(&mut wake.manual) {
                return Some(Trigger::Manual);
            }
            let slice = if wake.interval_secs == 0 {
                Duration::from_millis(500)
            } else {
                let period = Duration::from_secs(wake.interval_secs);
                let elapsed = started.elapsed();
                if elapsed >= period {
                    return Some(Trigger::Timer);
                }
                period.saturating_sub(elapsed).min(Duration::from_millis(500))
            };
            // Short slices so a stop request or interval update is honoured promptly.
            wake = self.signal.wait_timeout(wake, slice).ok()?.0;
        }
    }

    /// Sleeps for at most `period`, returning early on manual Reload or `stop`.
    pub(super) fn wait_slice(&self, period: Duration, stop: &AtomicBool) -> Option<Trigger> {
        let deadline = Instant::now() + period;
        let mut wake = self.wake.lock().ok()?;
        loop {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            if std::mem::take(&mut wake.manual) {
                return Some(Trigger::Manual);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Some(Trigger::Timer);
            }
            wake = self
                .signal
                .wait_timeout(wake, left.min(Duration::from_millis(500)))
                .ok()?
                .0;
        }
    }

    pub(super) fn begin(&self, target: &'static str, trigger: Trigger) {
        if let Ok(mut s) = self.status.lock() {
            s.in_progress = true;
            s.last_attempt_ms = now_ms();
            s.attempt = Some((target, trigger, Instant::now()));
            super::diagnostics::event("DEBUG", "refresh", "refresh.begin",
                format!("target={target} trigger={trigger:?} requested_route={:?} interval_s={}", s.route, s.interval_secs));
        }
    }

    pub(super) fn record(&self, outcome: Outcome, revision: Option<&str>, detail: impl Into<String>) {
        let detail = detail.into();
        let mut repeated = false;
        let mut context = String::new();
        if let Ok(mut s) = self.status.lock() {
            repeated = s.outcome == outcome && s.detail == detail && revision.is_none();
            if let Some((target, trigger, started)) = s.attempt.take() {
                context = format!("target={target} trigger={trigger:?} elapsed_ms={} ", started.elapsed().as_millis());
                repeated &= trigger == Trigger::Timer;
            }
            s.in_progress = false;
            s.outcome = outcome;
            s.detail = detail.chars().take(512).collect();
            if let Some(r) = revision {
                s.revision = r.to_owned();
            }
            if matches!(outcome, Outcome::Applied | Outcome::OfflineFallback) {
                s.last_applied_ms = now_ms();
            }
        }
        if repeated {
            return; // the same failure every period is not news
        }
        let level = match outcome {
            Outcome::Failed | Outcome::RestartRequired => "WARN",
            Outcome::Unchanged | Outcome::Idle => "DEBUG",
            _ => "INFO",
        };
        let name = match outcome {
            Outcome::Idle => "refresh.idle",
            Outcome::Applied => "refresh.applied",
            Outcome::Unchanged => "refresh.unchanged",
            Outcome::RestartRequired => "refresh.restart_required",
            Outcome::Failed => "refresh.failed",
            Outcome::OfflineFallback => "refresh.offline_fallback",
        };
        super::diagnostics::event(level, "refresh", name, format!("{context}revision={} {detail}", revision.unwrap_or("-")));
    }

    pub(super) fn revision(&self) -> String {
        self.status.lock().map(|s| s.revision.clone()).unwrap_or_default()
    }

    pub(super) fn route(&self) -> RefreshRoute {
        self.status.lock().map(|s| s.route).unwrap_or_default()
    }

    pub(super) fn snapshot(&self) -> Option<RefreshStatus> {
        self.status.lock().ok().map(|s| s.clone())
    }

    /// Selector-pipe ops owned by refresh; anything else is left to the selector.
    pub(super) fn dispatch(&self, request: &[u8]) -> Option<Vec<u8>> {
        #[derive(Deserialize)]
        #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
        enum Op {
            Reload {},
            RefreshStatus {},
        }
        match serde_json::from_slice::<Op>(request).ok()? {
            Op::Reload {} => {
                self.request();
                Some(b"ok".to_vec())
            }
            Op::RefreshStatus {} => serde_json::to_vec(&self.snapshot()?).ok(),
        }
    }
}

/// Where the last verified documents for a device/profile are kept.
pub(super) trait ProfileStore: Send + Sync {
    fn load(&self, device: &str, profile: &str) -> Option<Documents>;
    fn save(&self, device: &str, profile: &str, documents: &Documents) -> Result<(), String>;
}

/// One sealed file per device/profile. `seal`/`open` are the caller's DPAPI scope
/// (current user for portable, machine for the protected service install).
pub(super) struct SealedFileStore {
    dir: PathBuf,
    crypto: fn(&[u8], bool) -> Result<Vec<u8>, String>,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    device: String,
    profile: String,
    policy: String,
    dial: String,
    saved_ms: u64,
}

impl SealedFileStore {
    pub(super) fn new(dir: PathBuf, crypto: fn(&[u8], bool) -> Result<Vec<u8>, String>) -> Self {
        Self { dir, crypto }
    }
    fn path(&self, device: &str, profile: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut id = String::with_capacity(16);
        for b in &Sha256::digest(device.as_bytes())[..8] {
            let _ = write!(&mut id, "{b:02x}");
        }
        self.dir.join(format!("{id}-{profile}.bin"))
    }
}

impl ProfileStore for SealedFileStore {
    fn load(&self, device: &str, profile: &str) -> Option<Documents> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let sealed = std::fs::read(self.path(device, profile)).ok()?;
        let plain = (self.crypto)(&sealed, false).ok()?;
        let s: Sealed = serde_json::from_slice(&plain).ok()?;
        if s.device != device || s.profile != profile {
            return None;
        }
        Some(Documents {
            policy: STANDARD.decode(s.policy).ok()?,
            dial: STANDARD.decode(s.dial).ok()?,
        })
    }
    fn save(&self, device: &str, profile: &str, documents: &Documents) -> Result<(), String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let plain = serde_json::to_vec(&Sealed {
            device: device.into(),
            profile: profile.into(),
            policy: STANDARD.encode(&documents.policy),
            dial: STANDARD.encode(&documents.dial),
            saved_ms: now_ms(),
        })
        .map_err(|e| e.to_string())?;
        let sealed = (self.crypto)(&plain, true)?;
        let path = self.path(device, profile);
        let temp = path.with_extension("tmp");
        std::fs::write(&temp, sealed).map_err(|e| e.to_string())?;
        std::fs::rename(&temp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            e.to_string()
        })
    }
}

/// Where a startup profile came from.
pub(super) enum Origin {
    Publisher { revision: String },
    OfflineCache { revision: String, reason: String },
}

impl Origin {
    pub(super) fn revision(&self) -> &str {
        match self {
            Self::Publisher { revision } | Self::OfflineCache { revision, .. } => revision,
        }
    }
}

/// Startup fetch: the publisher first (saving what it returns), the last
/// verified cache only when the publisher is unreachable or not ready.
pub(super) fn fetch_or_cached(
    source: &Source,
    device: &str,
    profile: &str,
    store: Option<&dyn ProfileStore>,
) -> Result<(Pair, Origin), String> {
    match source.ready_documents(device, profile) {
        Ok((pair, docs)) => {
            let revision = docs.revision();
            if let Some(store) = store {
                if let Err(e) = store.save(device, profile, &docs) {
                    super::diagnostics::event("WARN", "refresh", "cache.save_failed", e);
                }
            }
            Ok((pair, Origin::Publisher { revision }))
        }
        Err(reason) => {
            let docs = store
                .and_then(|s| s.load(device, profile))
                .ok_or_else(|| format!("{reason}; no verified offline profile is cached for this device"))?;
            let pair = docs
                .pair(device, profile)
                .map_err(|e| format!("{reason}; cached offline profile is no longer valid: {e}"))?;
            super::diagnostics::event(
                "WARN",
                "refresh",
                "profile.offline_fallback",
                format!("Publisher unavailable ({reason}); started from the last verified profile {}", docs.revision()),
            );
            Ok((pair, Origin::OfflineCache { revision: docs.revision(), reason }))
        }
    }
}

/// Publish the run once. New uplink requests read the dialer from the same
/// selection as traffic, not a second publication after the policy switch.
pub(super) type CoreLink = Arc<RwLock<Option<Arc<Selection>>>>;

pub(super) fn core_link() -> CoreLink {
    Arc::new(RwLock::new(None))
}

/// HTTPS to the publisher through Forward's `direct` outbound, which sing-box
/// binds to the selected uplink and resolves with the bootstrap DoH. It never
/// touches the OS resolver (which TUN would answer with FakeIPs) or the TUN route.
pub(super) struct BoundHttps {
    dial: Arc<Dial>,
    tls: Arc<rustls::ClientConfig>,
}

impl BoundHttps {
    pub(super) fn from_link(link: &CoreLink) -> Result<Self, &'static str> {
        let dial = link
            .read()
            .map_err(|_| "Forward core state unavailable")?
            .clone()
            .ok_or("Forward is not running")?
            .dial()?;
        if dial.credentials("direct").is_none() {
            return Err("Forward has no uplink-bound direct outbound");
        }
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self { dial, tls: Arc::new(tls) })
    }
}

impl Transport for BoundHttps {
    fn route(&self) -> &'static str { "uplink" }
    fn get(&self, url: &Url, bearer: &str, limit: u64) -> Result<Vec<u8>, FetchError> {
        let host = url.host_str().ok_or("invalid endpoint")?.to_owned();
        let port = url.port_or_known_default().unwrap_or(443);
        let target = Target {
            host: match host.parse() {
                Ok(ip) => Host::Ip(ip),
                Err(_) => Host::Domain(host.clone()),
            },
            port,
        };
        let stream = forward::connect((Route::Direct, target), &self.dial, self.dial.endpoint())
            .map_err(|e| FetchError::Request("uplink-bound connection failed", report::io_reason("uplink direct via core", &e)))?;
        let timeout = Some(Duration::from_secs(60));
        stream.set_read_timeout(timeout).map_err(|e| FetchError::Request("API request failed", report::io_reason("set read timeout", &e)))?;
        stream.set_write_timeout(timeout).map_err(|e| FetchError::Request("API request failed", report::io_reason("set write timeout", &e)))?;
        let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| "invalid endpoint")?;
        let conn = rustls::ClientConnection::new(Arc::clone(&self.tls), name).map_err(|e| FetchError::Request("API request failed", report::tls(&e).into()))?;
        let mut tls = rustls::StreamOwned::new(conn, stream);
        let mut target = url.path().to_owned();
        if let Some(q) = url.query() {
            target.push('?');
            target.push_str(q);
        }
        let authority = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let auth = format!("Bearer {bearer}");
        http1::write_request(&mut tls, "GET", &authority, &target, &[("Authorization", &auth), ("Accept", "application/json")], b"")
            .map_err(|e| FetchError::Request("API request failed", report::io_reason("write HTTPS request", &e)))?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let response = http1::read_response(&mut tls, limit, None).map_err(|e| {
            FetchError::Body("API response read failed", report::io_reason("API response read failed over the uplink", &e))
        })?;
        match response.status {
            200 => Ok(response.body),
            status => Err(report::http(status)),
        }
    }
}

/// The source a refresh should use under `route`.
pub(super) fn source_for(source: &Source, route: RefreshRoute, link: &CoreLink) -> Result<Source, String> {
    match route {
        RefreshRoute::System => Ok(source.duplicate()),
        RefreshRoute::Uplink => BoundHttps::from_link(link)
            .map(|t| source.via(Arc::new(t)))
            .map_err(|e| format!("uplink-bound refresh unavailable: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_returns_on_reload_timer_and_stop() {
        let control = RefreshControl::new(RefreshRoute::Uplink, DEFAULT_PERIOD_SECS, None);
        let stop = AtomicBool::new(false);
        control.request();
        assert_eq!(control.wait_slice(Duration::from_secs(30), &stop), Some(Trigger::Manual));
        assert_eq!(control.wait_slice(Duration::from_millis(20), &stop), Some(Trigger::Timer));
        stop.store(true, Ordering::Relaxed);
        assert_eq!(control.wait_slice(Duration::from_secs(30), &stop), None);
    }

    #[test]
    fn dynamic_interval_supports_manual_only_and_live_shortening() {
        let control = RefreshControl::new(RefreshRoute::Uplink, 0, None);
        assert_eq!(control.interval(), None);
        let stop = AtomicBool::new(false);
        // Manual-only (0) still wakes promptly on manual Reload.
        let c1 = Arc::clone(&control);
        std::thread::scope(|s| {
            let h = s.spawn(|| control.wait_next(&stop));
            std::thread::sleep(Duration::from_millis(30));
            c1.request();
            assert_eq!(h.join().unwrap(), Some(Trigger::Manual));
        });
        // Live update from manual-only (0) to 1s fires timer without restart.
        let c2 = Arc::clone(&control);
        std::thread::scope(|s| {
            let h = s.spawn(|| control.wait_next(&stop));
            std::thread::sleep(Duration::from_millis(30));
            c2.set_interval(1);
            assert_eq!(c2.interval(), Some(Duration::from_secs(1)));
            assert_eq!(c2.snapshot().unwrap().interval_secs, 1);
            assert_eq!(h.join().unwrap(), Some(Trigger::Timer));
        });
    }

    #[test]
    fn pipe_ops_trigger_reload_and_report_status_only() {
        let control = RefreshControl::new(RefreshRoute::System, 300, Some("abc".into()));
        assert_eq!(control.dispatch(br#"{"op":"reload"}"#).as_deref(), Some(&b"ok"[..]));
        control.record(Outcome::Applied, Some("def"), "applied");
        let status: serde_json::Value =
            serde_json::from_slice(&control.dispatch(br#"{"op":"refresh_status"}"#).unwrap()).unwrap();
        assert_eq!(status["revision"], "def");
        assert_eq!(status["route"], "system");
        assert_eq!(status["interval_secs"], 300);
        assert_eq!(status["outcome"], "applied");
        assert!(control.dispatch(br#"{"op":"view"}"#).is_none());
        assert!(control.dispatch(br#"{"op":"reload","x":1}"#).is_none());
    }

    fn xor(data: &[u8], _: bool) -> Result<Vec<u8>, String> {
        Ok(data.iter().map(|b| b ^ 0x5a).collect())
    }

    #[test]
    fn sealed_store_round_trips_and_rejects_foreign_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = SealedFileStore::new(dir.path().join("profile-cache"), xor);
        let docs = Documents { policy: b"{\"p\":1}".to_vec(), dial: b"{\"d\":2}".to_vec() };
        assert!(store.load("dev", "blacklist-full").is_none());
        store.save("dev", "blacklist-full", &docs).unwrap();
        assert_eq!(store.load("dev", "blacklist-full"), Some(docs.clone()));
        assert!(store.load("dev", "global-full").is_none());
        assert!(store.load("other", "blacklist-full").is_none());
        let raw = std::fs::read(store.path("dev", "blacklist-full")).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"\"p\":1"), "stored in the clear");
        std::fs::write(store.path("dev", "blacklist-full"), b"garbage").unwrap();
        assert!(store.load("dev", "blacklist-full").is_none());
        assert_eq!(docs.revision().len(), 12);
    }

    #[test]
    fn offline_fallback_uses_only_valid_cached_documents() {
        let source = Source::new("https://127.0.0.1:9/", "token".into()).unwrap();
        assert!(fetch_or_cached(&source, "dev", "blacklist-full", None)
            .err()
            .unwrap()
            .contains("no verified offline profile"));
        let dir = tempfile::tempdir().unwrap();
        let store = SealedFileStore::new(dir.path().to_owned(), xor);
        store
            .save("dev", "blacklist-full", &Documents { policy: b"{}".to_vec(), dial: b"{}".to_vec() })
            .unwrap();
        assert!(fetch_or_cached(&source, "dev", "blacklist-full", Some(&store))
            .err()
            .unwrap()
            .contains("no longer valid"));
    }

    #[test]
    fn uplink_route_needs_a_running_bound_core() {
        let source = Source::new("https://api.example/", "token".into()).unwrap();
        let link = core_link();
        let err = source_for(&source, RefreshRoute::Uplink, &link).err().unwrap();
        assert!(err.contains("Forward is not running"), "{err}");
        assert!(source_for(&source, RefreshRoute::System, &link).is_ok());
    }
}
