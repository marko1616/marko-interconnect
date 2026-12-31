//! Background profile refresh: how config is fetched, when, what happened last,
//! and the last verified profile kept for offline starts.
//!
//! * [`RefreshRoute`] chooses the path of the publisher HTTPS request:
//!   `uplink` pins it to the selected physical uplink through Forward's bound
//!   direct outbound (bypassing TUN capture and the FakeIP resolver), `system`
//!   leaves it to the OS route table. `current` uses a live Forward snapshot;
//!   `current_then_direct` allows a second attempt after a proxy connect failure.
//! * [`RefreshControl`] is the trigger + status shared by the refresh worker,
//!   the broker and the selector pipe (`reload`, `refresh_status`).
//! * [`ProfileStore`] persists the last verified documents, sealed by DPAPI.
use super::desktop::StartMode;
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
    Current,
    Direct,
    CachedStart,
}

impl Trigger {
    pub(super) fn route(self, default: RefreshRoute) -> RefreshRoute {
        match self {
            Self::Current => RefreshRoute::Current,
            Self::Direct => RefreshRoute::Uplink,
            _ => default,
        }
    }
}

/// Last completed operator action, independent of the timer's latest result.
#[derive(Clone, Debug, Serialize)]
pub(super) struct ManualReceipt {
    trigger: &'static str,
    last_attempt_ms: u64,
    outcome: Outcome,
    revision: String,
    detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct RefreshStatus {
    pub route: RefreshRoute,
    pub last_route: Option<RefreshRoute>,
    pub interval_secs: u64,
    pub outcome: Outcome,
    pub revision: String,
    pub detail: String,
    pub last_attempt_ms: u64,
    pub manual: Option<ManualReceipt>,
    pub last_applied_ms: u64,
    pub in_progress: bool,
    #[serde(skip)]
    attempt: Option<(&'static str, Trigger, Instant)>,
}

struct WakeState {
    requests: std::collections::VecDeque<Trigger>,
    retry_secs: u64,
    failed: bool,
    interval_secs: u64,
}

impl WakeState {
    fn period(&self) -> u64 {
        if self.failed && self.interval_secs != 0 && self.retry_secs != 0 {
            self.retry_secs
        } else {
            self.interval_secs
        }
    }
}

pub(super) struct RefreshControl {
    // One-shot release within this Forward generation, not a user preference.
    pub(super) capture_disabled: AtomicBool,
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
            capture_disabled: AtomicBool::new(false),
            wake: Mutex::new(WakeState {
                requests: Default::default(),
                retry_secs: 0,
                failed: false,
                interval_secs,
            }),
            signal: Condvar::new(),
            status: Mutex::new(RefreshStatus {
                route,
                last_route: None,
                interval_secs,
                outcome: Outcome::Idle,
                revision: revision.unwrap_or_default(),
                detail: String::new(),
                last_attempt_ms: 0,
                manual: None,
                last_applied_ms: 0,
                in_progress: false,
                attempt: None,
            }),
        })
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
            if interval_secs == 0 {
                w.requests.retain(|t| *t != Trigger::CachedStart);
            }
            self.signal.notify_all();
        }
    }

    pub(super) fn set_retry(&self, secs: u64) {
        if let Ok(mut w) = self.wake.lock() {
            w.retry_secs = secs;
            self.signal.notify_all();
        }
    }

    /// Current periodic interval, or `None` when set to manual-only (`0`).
    pub(super) fn interval(&self) -> Option<Duration> {
        let secs = self
            .wake
            .lock()
            .map(|w| w.period())
            .unwrap_or(DEFAULT_PERIOD_SECS);
        (secs > 0).then(|| Duration::from_secs(secs))
    }

    /// Manual Reload: wake the worker now instead of at the next period.
    pub(super) fn request(&self) {
        self.enqueue(Trigger::Manual);
    }

    pub(super) fn after_cached_start(&self) {
        self.enqueue(Trigger::CachedStart);
    }

    /// Coalesce repeated clicks only for the same route, never discard another route.
    pub(super) fn enqueue(&self, trigger: Trigger) {
        if let Ok(mut w) = self.wake.lock() {
            if trigger == Trigger::CachedStart && w.interval_secs == 0 {
                return;
            }
            if !w.requests.contains(&trigger) {
                w.requests.push_back(trigger);
                self.signal.notify_all();
            }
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
            if let Some(request) = wake.requests.pop_front() {
                return Some(request);
            }
            let slice = if wake.interval_secs == 0 {
                Duration::from_millis(500)
            } else {
                let period = Duration::from_secs(wake.period());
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
            if let Some(request) = wake.requests.pop_front() {
                return Some(request);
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
            s.last_route = Some(trigger.route(s.route));
            s.last_attempt_ms = now_ms().max(s.last_attempt_ms.saturating_add(1));
            s.attempt = Some((target, trigger, Instant::now()));
            super::diagnostics::event("DEBUG", "refresh", "refresh.begin",
                format!("target={target} trigger={trigger:?} requested_route={:?} interval_s={}", trigger.route(s.route), s.interval_secs));
        }
    }

    pub(super) fn record(&self, outcome: Outcome, revision: Option<&str>, detail: impl Into<String>) {
        let detail = detail.into();
        let mut repeated = false;
        let mut context = String::new();
        if let Ok(mut s) = self.status.lock() {
            repeated = s.outcome == outcome && s.detail == detail && revision.is_none();
            let operator = s
                .attempt
                .as_ref()
                .and_then(|(_, trigger, _)| match trigger {
                    Trigger::Manual => Some("manual"),
                    Trigger::Current => Some("current"),
                    Trigger::Direct => Some("direct"),
                    _ => None,
                });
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
            if let Some(trigger) = operator {
                s.manual = Some(ManualReceipt {
                    trigger,
                    last_attempt_ms: s.last_attempt_ms,
                    outcome,
                    revision: s.revision.clone(),
                    detail: s.detail.clone(),
                });
            }
            if matches!(outcome, Outcome::Applied | Outcome::OfflineFallback) {
                s.last_applied_ms = now_ms();
            }
        }
        if let Ok(mut w) = self.wake.lock() {
            w.failed = outcome == Outcome::Failed;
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
            ReloadCurrent {},
            ReloadDirect {},
            RefreshStatus {},
        }
        match serde_json::from_slice::<Op>(request).ok()? {
            Op::ReloadCurrent {} => {
                self.enqueue(Trigger::Current);
                Some(b"ok".to_vec())
            }
            Op::ReloadDirect {} => {
                self.enqueue(Trigger::Direct);
                Some(b"ok".to_vec())
            }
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
    publisher: String,
    crypto: fn(&[u8], bool) -> Result<Vec<u8>, String>,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    publisher: String,
    device: String,
    profile: String,
    policy: String,
    dial: String,
    saved_ms: u64,
}

impl SealedFileStore {
    pub(super) fn new(dir: PathBuf, crypto: fn(&[u8], bool) -> Result<Vec<u8>, String>) -> Self {
        Self {
            dir,
            crypto,
            publisher: String::new(),
        }
    }
    pub(super) fn scoped(mut self, publisher: &str) -> Self {
        self.publisher = publisher.to_owned();
        self
    }
    fn read(&self, device: &str, profile: &str) -> Option<Sealed> {
        let sealed = std::fs::read(self.path(device, profile)).ok()?;
        let plain = (self.crypto)(&sealed, false).ok()?;
        let s: Sealed = serde_json::from_slice(&plain).ok()?;
        (s.publisher == self.publisher && s.device == device && s.profile == profile).then_some(s)
    }
    pub(super) fn saved_ms(&self, device: &str, profile: &str) -> Option<u64> {
        // Polling desktop status must not decrypt or parse large profiles.
        let m = std::fs::metadata(self.path(device, profile)).ok()?;
        if !m.is_file() || m.len() == 0 {
            return None;
        }
        m.modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis() as u64)
    }
    fn path(&self, device: &str, profile: &str) -> PathBuf {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut id = String::with_capacity(16);
        for b in &Sha256::digest(format!("{}\0{device}", self.publisher).as_bytes())[..16] {
            let _ = write!(&mut id, "{b:02x}");
        }
        let variant = format!("{:x}", Sha256::digest(profile.as_bytes()));
        self.dir.join(format!("{id}-{}.bin", &variant[..16]))
    }
}

impl ProfileStore for SealedFileStore {
    fn load(&self, device: &str, profile: &str) -> Option<Documents> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let s = self.read(device, profile)?;
        Some(Documents {
            policy: STANDARD.decode(s.policy).ok()?,
            dial: STANDARD.decode(s.dial).ok()?,
        })
    }
    fn save(&self, device: &str, profile: &str, documents: &Documents) -> Result<(), String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let plain = serde_json::to_vec(&Sealed {
            publisher: self.publisher.clone(),
            device: device.into(),
            profile: profile.into(),
            policy: STANDARD.encode(&documents.policy),
            dial: STANDARD.encode(&documents.dial),
            saved_ms: now_ms(),
        })
        .map_err(|e| e.to_string())?;
        let sealed = (self.crypto)(&plain, true)?;
        let path = self.path(device, profile);
        use std::io::Write;
        let mut temp = tempfile::NamedTempFile::new_in(&self.dir).map_err(|e| e.to_string())?;
        temp.write_all(&sealed).map_err(|e| e.to_string())?;
        temp.persist(path)
            .map(|_| ())
            .map_err(|e| e.error.to_string())
    }
}

/// Where a startup profile came from.
pub(super) enum Origin {
    Publisher { revision: String, documents: Documents },
    ExplicitCache { revision: String },
    OfflineCache { revision: String, reason: String },
}

impl Origin {
    /// Consume the pending download only after the runtime is ready.
    pub(super) fn persist_ready(self, store: &dyn ProfileStore, device: &str, profile: &str) {
        if let Self::Publisher { documents, .. } = self {
            if let Err(e) = store.save(device, profile, &documents) {
                super::diagnostics::event("WARN", "refresh", "cache.save_failed", e);
            }
        }
    }

    pub(super) fn revision(&self) -> &str {
        match self {
            Self::Publisher { revision, .. }
            | Self::ExplicitCache { revision }
            | Self::OfflineCache { revision, .. } => revision,
        }
    }
}

/// Explicit commands never change sources on failure. Only the legacy command
/// retains network-first fallback. Cache bytes must cross the normal Pair parser.
pub(super) fn start_profile(
    mode: StartMode,
    source: &Source,
    device: &str,
    profile: &str,
    store: &dyn ProfileStore,
) -> Result<(Pair, Origin), String> {
    match mode {
        StartMode::Legacy => fetch_or_cached(source, device, profile, Some(store)),
        StartMode::Cached => {
            let docs = store
                .load(device, profile)
                .ok_or("No matching cached profile. Use Start with Latest Config first.")?;
            let pair = docs.pair(device, profile)
                .map_err(|e| format!("Invalid cached profile: {e}. Use Start with Latest Config."))?;
            Ok((pair, Origin::ExplicitCache { revision: docs.revision() }))
        }
        StartMode::Latest => {
            let (pair, docs) = source.ready_documents(device, profile)?;
            Ok((
                pair,
                Origin::Publisher {
                    revision: docs.revision(),
                    documents: docs,
                },
            ))
        }
    }
}

/// WG is device-wide, independent of Forward variants. Never persist raw WG bytes
/// outside the caller's DPAPI envelope. A missing cached peer isn't "WG disabled".
pub(super) struct WgCache {
    pub store: Arc<SealedFileStore>,
    pub device: String,
}

impl WgCache {
    const SLOT: &'static str = "_wireguard";
    pub(super) fn saved_ms(&self) -> Option<u64> {
        self.store.saved_ms(&self.device, Self::SLOT)
    }
    pub(super) fn acquire(
        &self,
        source: &Source,
        mode: StartMode,
    ) -> Result<super::WireGuard, String> {
        if mode == StartMode::Cached {
            let docs = self
                .store
                .load(&self.device, Self::SLOT)
                .ok_or("No cached WireGuard profile. Start with Latest Config first.")?;
            return match super::WireGuard::parse(&docs.policy) {
                Ok(w @ super::WireGuard::Configured(_)) if docs.dial.is_empty() => Ok(w),
                _ => Err("Invalid or revoked WireGuard cache. Start with Latest Config.".into()),
            };
        }
        if source.catalog_detail()?.device_id != self.device {
            return Err("API device mismatch".into());
        }
        let wg = source.wireguard_detail()?;
        if matches!(wg, super::WireGuard::NotConfigured) {
            self.save(None);
        }
        Ok(wg)
    }
    pub(super) fn save(&self, config: Option<&serde_json::Value>) {
        let Some(c) = config else {
            // Invalidate a previously saved peer without keeping its credentials.
            let path = self.store.path(&self.device, Self::SLOT);
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    super::diagnostics::event(
                        "WARN",
                        "refresh",
                        "wg.cache_invalidate_failed",
                        e.to_string(),
                    );
                }
            }
            return;
        };
        let value = serde_json::json!({"configured": true, "sing_box_config": c});
        let docs = Documents {
            policy: value.to_string().into_bytes(),
            dial: Vec::new(),
        };
        if let Err(e) = self.store.save(&self.device, Self::SLOT, &docs) {
            super::diagnostics::event("WARN", "refresh", "wg.cache_save_failed", e);
        }
    }
}

/// Legacy startup: try the publisher first, then use the last
/// verified cache only when the publisher is unreachable or not ready.
pub(super) fn fetch_or_cached(
    source: &Source,
    device: &str,
    profile: &str,
    store: Option<&dyn ProfileStore>,
) -> Result<(Pair, Origin), String> {
    match source.ready_documents(device, profile) {
        Ok((pair, docs)) => {
            Ok((pair, Origin::Publisher { revision: docs.revision(), documents: docs }))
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

/// Fetch via the selected uplink or a consistent pair of policy and dialer.
/// Neither path delegates publisher name resolution to the OS or TUN.
pub(super) struct BoundHttps {
    dial: Arc<Dial>,
    tls: Arc<rustls::ClientConfig>,
    path: PublisherPath,
}

enum PublisherPath {
    Direct,
    Current {
        policy: Box<super::Policy>,
        dns: Arc<super::dns::DnsRuntime>,
        allow_connect_fallback: bool,
    },
}

impl BoundHttps {
    fn from_link(link: &CoreLink, route: RefreshRoute) -> Result<Self, &'static str> {
        let selection = link
            .read()
            .map_err(|_| "Forward core state unavailable")?
            .clone()
            .ok_or("Forward is not running")?;
        let (path, dial) = match route {
            RefreshRoute::Uplink => (PublisherPath::Direct, selection.dial()?),
            RefreshRoute::Current | RefreshRoute::CurrentThenDirect => {
                let (policy, dial) = selection
                    .acquire()
                    .map_err(|_| "Forward snapshot unavailable")?;
                (
                    PublisherPath::Current {
                        policy: Box::new(policy),
                        dns: Arc::new(super::dns::DnsRuntime::new()),
                        allow_connect_fallback: route == RefreshRoute::CurrentThenDirect,
                    },
                    dial,
                )
            }
            RefreshRoute::System => return Err("System routing does not use the Forward core"),
        };
        if dial.credentials("direct").is_none() {
            return Err("Forward has no uplink-bound direct outbound");
        }
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            dial,
            tls: Arc::new(tls),
            path,
        })
    }
}

impl Transport for BoundHttps {
    fn route(&self) -> &'static str {
        match self.path {
            PublisherPath::Direct => "uplink",
            PublisherPath::Current {
                allow_connect_fallback: true,
                ..
            } => "current_then_direct",
            PublisherPath::Current { .. } => "current",
        }
    }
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
        let direct = || forward::connect((Route::Direct, target.clone()), &self.dial, self.dial.endpoint());
        let stream = match &self.path {
            PublisherPath::Direct => direct(),
            PublisherPath::Current {
                policy,
                dns,
                allow_connect_fallback,
            } => {
                let plan = super::flow::plan_resolved(
                    policy, &self.dial, self.dial.endpoint(), dns, target.clone(), Default::default(),
                ).map_err(|e| FetchError::Request("Publisher routing failed", report::io_reason("current policy DNS/plan", &e)))?;
                if matches!(plan.route, Route::Reject) {
                    return Err(
                        "Current policy rejected the publisher. Choose Direct Reload explicitly."
                            .into(),
                    );
                }
                let may_retry = *allow_connect_fallback
                    && matches!(&plan.route, Route::Node(id) if id != "owned-wg");
                match forward::connect(
                    (plan.route, plan.dial_target),
                    &self.dial,
                    self.dial.endpoint(),
                ) {
                    Err(e) if may_retry && e.kind() != std::io::ErrorKind::PermissionDenied => {
                        super::diagnostics::event(
                            "WARN",
                            "refresh",
                            "refresh.direct_fallback",
                            "Current node could not connect; retrying via the selected uplink"
                                .into(),
                        );
                        direct()
                    }
                    result => result,
                }
            }
        }.map_err(|e| FetchError::Request("Publisher connection failed", report::io_reason(self.route(), &e)))?;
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
            FetchError::Body(
                "API response read failed",
                report::io_reason("API response read failed over Forward", &e),
            )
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
        route => BoundHttps::from_link(link, route)
            .map(|t| source.via(Arc::new(t)))
            .map_err(|e| format!("{} refresh unavailable: {e}", if route == RefreshRoute::Uplink { "uplink-bound" } else { "current-policy" })),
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
    #[test]
    fn route_queue_is_per_request_and_automatic_work_is_optional() {
        let c = RefreshControl::new(RefreshRoute::System, 0, None);
        let stop = AtomicBool::new(false);
        c.set_retry(15);
        c.after_cached_start();
        c.record(Outcome::Failed, None, "down");
        assert_eq!(c.interval(), None);
        assert_eq!(c.wait_slice(Duration::ZERO, &stop), Some(Trigger::Timer));
        for op in ["reload_current", "reload_current", "reload_direct"] {
            assert_eq!(
                c.dispatch(serde_json::json!({"op":op}).to_string().as_bytes())
                    .unwrap(),
                b"ok"
            );
        }
        c.set_route(RefreshRoute::CurrentThenDirect);
        let first = c.wait_slice(Duration::ZERO, &stop).unwrap();
        assert_eq!(first.route(c.route()), RefreshRoute::Current);
        let second = c.wait_slice(Duration::ZERO, &stop).unwrap();
        assert_eq!(second.route(c.route()), RefreshRoute::Uplink);
        assert_eq!(c.route(), RefreshRoute::CurrentThenDirect);
        assert_eq!(c.wait_slice(Duration::ZERO, &stop), Some(Trigger::Timer));
        c.set_interval(120);
        assert_eq!(c.interval(), Some(Duration::from_secs(15)));
        c.record(Outcome::Unchanged, None, "ok");
        assert_eq!(c.interval(), Some(Duration::from_secs(120)));
        c.after_cached_start();
        assert_eq!(c.wait_next(&stop), Some(Trigger::CachedStart));
        c.after_cached_start();
        c.set_interval(0);
        assert_eq!(c.wait_slice(Duration::ZERO, &stop), Some(Trigger::Timer));
    }

    #[test]
    fn cache_is_scoped_and_wg_can_be_loaded_without_a_publisher() {
        let dir = tempfile::tempdir().unwrap();
        let src = Source::new("https://example.invalid/alpha", "test".into()).unwrap();
        let other = Source::new("https://example.invalid/beta", "test".into()).unwrap();
        let store = |s: &Source| Arc::new(SealedFileStore::new(dir.path().to_owned(), xor).scoped(s.publisher()));
        let cache = WgCache { store: store(&src), device: "dev".into() };
        let cfg = serde_json::json!({"outbounds":[{"type":"direct","tag":"direct"}],
            "endpoints":[{"name":"wg0","type":"wireguard","system":true}]});
        assert!(cache.acquire(&src, StartMode::Cached).is_err());
        cache.save(Some(&cfg));
        assert!(cache.saved_ms().is_some());
        assert!(matches!(
            cache.acquire(&src, StartMode::Cached),
            Ok(super::super::WireGuard::Configured(_))
        ));
        let wrong = WgCache {
            store: store(&other),
            device: "dev".into(),
        };
        assert!(wrong.acquire(&other, StartMode::Cached).is_err());
        // Moving a sealed file to the correct filename does not change its origin.
        std::fs::copy(
            cache.store.path("dev", WgCache::SLOT),
            wrong.store.path("dev", WgCache::SLOT),
        )
        .unwrap();
        assert!(wrong.acquire(&other, StartMode::Cached).is_err());
        cache.save(None);
        assert!(cache.acquire(&src, StartMode::Cached).is_err());
    }
}

#[test]
fn timer_does_not_rewrite_last_operator_result() {
    let c = RefreshControl::new(RefreshRoute::Current, 60, Some("v1".into()));
    c.begin("forward", Trigger::Direct);
    assert!(c.snapshot().unwrap().manual.is_none());
    c.record(Outcome::Failed, None, "timeout");
    c.begin("forward", Trigger::Timer);
    c.record(Outcome::Applied, Some("v2"), "ok");
    let status = c.snapshot().unwrap();
    let manual = status.manual.unwrap();
    assert_eq!(
        (manual.trigger, manual.outcome, manual.revision.as_str()),
        ("direct", Outcome::Failed, "v1")
    );
    assert!(manual.last_attempt_ms < status.last_attempt_ms);
    assert_eq!(status.outcome, Outcome::Applied);
}
