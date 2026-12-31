//! Desktop orchestration. Raw UI/pipe input never becomes a launch argument.
mod contract;
#[cfg(any(windows, test))]
mod supervision;
#[cfg(any(windows, test))]
mod recovery;
#[cfg(any(windows, test))]
mod json_boundary;
#[cfg(any(windows, test))]
pub(super) mod probe;
pub use contract::{
    Credentials, MixedListenerConfig, Mode, ObservedProcess, PortableBrokerStage, Preferences,
    ProcessReceipt, RecoveryItem, RecoveryItemKind, RecoveryPlan, RefreshRoute, Request, RuntimeState, StartMode,
    VerifiedMixedListener, VerifiedPreferences,
};

impl Default for Mode {
    fn default() -> Self {
        Self::Proxy
    }
}

impl Default for MixedListenerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1".into(),
            port: 10808,
            allow_lan: false,
            username: "interconn".into(),
            auth_required: false,
        }
    }
}

pub const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 60;
pub const MIN_REFRESH_INTERVAL_SECS: u64 = 10;
pub const MAX_REFRESH_INTERVAL_SECS: u64 = 86_400;

fn default_refresh_interval() -> u64 {
    DEFAULT_REFRESH_INTERVAL_SECS
}

pub fn validate_refresh_interval_secs(secs: u64) -> Result<u64, &'static str> {
    if secs == 0 || (MIN_REFRESH_INTERVAL_SECS..=MAX_REFRESH_INTERVAL_SECS).contains(&secs) {
        Ok(secs)
    } else {
        Err("refresh interval must be 0 (manual only) or between 10 and 86400 seconds")
    }
}

fn legacy_mixed() -> MixedListenerConfig {
    MixedListenerConfig { port: 0, auth_required: true, ..Default::default() }
}

impl VerifiedMixedListener {
    pub fn validate(raw: &MixedListenerConfig, default_user: &str) -> Result<Self, &'static str> {
        let addr_text = raw.listen_addr.trim();
        let bind_ip: std::net::Ipv4Addr = if addr_text.is_empty() {
            if raw.allow_lan {
                std::net::Ipv4Addr::UNSPECIFIED
            } else {
                std::net::Ipv4Addr::LOCALHOST
            }
        } else {
            addr_text
                .parse()
                .map_err(|_| "invalid mixed proxy listen IPv4 address")?
        };
        if !bind_ip.is_loopback() && !raw.allow_lan {
            return Err("non-loopback listen address requires enabling LAN sharing explicitly");
        }
        if raw.allow_lan && !raw.auth_required {
            return Err("LAN sharing requires proxy authentication (username and password)");
        }
        let user_raw = raw.username.trim();
        let username = if user_raw.is_empty() {
            default_user.to_owned()
        } else {
            user_raw.to_owned()
        };
        if raw.auth_required
            && (username.is_empty()
                || username.len() > 64
                || !username
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b':'))
        {
            return Err("proxy username must be 1-64 printable ASCII characters without ':'");
        }
        Ok(Self {
            bind_ip,
            port: raw.port,
            allow_lan: raw.allow_lan,
            username,
            auth_required: raw.auth_required,
        })
    }
    pub fn bind_ip(&self) -> std::net::Ipv4Addr {
        self.bind_ip
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn allow_lan(&self) -> bool {
        self.allow_lan
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn auth_required(&self) -> bool {
        self.auth_required
    }
}

impl Preferences {
    pub fn tun_enabled(&self) -> bool {
        self.tun_capture.unwrap_or(self.mode == Mode::Capture)
    }
    /// A pure capture withdrawal (possibly with new timer preferences)
    /// must not invalidate the selected core, credentials or listener.
    pub(super) fn withdraws_capture_only(&self, next: &Self, password_changed: bool) -> bool {
        self.tun_enabled()
            && !next.tun_enabled()
            && !password_changed
            && self.profile == next.profile
            && self.uplink == next.uplink
            && self.mixed == next.mixed
    }

    pub fn normalized(mut self, default_user: &str) -> Result<Self, &'static str> {
        let v = VerifiedMixedListener::validate(&self.mixed, default_user)?;
        self.refresh_interval_secs = validate_refresh_interval_secs(self.refresh_interval_secs)?;
        validate_refresh_interval_secs(self.refresh_retry_secs)
            .map_err(|_| "Retry interval must be 0 or 10–86400 seconds")?;
        let tun = self.tun_enabled();
        self.tun_capture = Some(tun);
        self.mode = if tun { Mode::Capture } else { Mode::Proxy };
        self.mixed = MixedListenerConfig {
            listen_addr: v.bind_ip.to_string(),
            port: v.port,
            allow_lan: v.allow_lan,
            username: v.username,
            auth_required: v.auth_required,
        };
        Ok(self)
    }
}

pub fn validate_proxy_password(password: &str) -> Result<(), &'static str> {
    if password.len() < 8
        || password.len() > 128
        || !password
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\r' && b != b'\n')
    {
        return Err("proxy password must be 8-128 printable ASCII characters without spaces");
    }
    Ok(())
}

fn norm_path(path: &str) -> String {
    let trimmed = path.trim().replace('/', "\\");
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(&trimmed)
        .trim_end_matches('\\');
    stripped.to_ascii_lowercase()
}

fn path_under_root(image: &str, root: &str) -> bool {
    let img = norm_path(image);
    let rt = norm_path(root);
    !rt.is_empty()
        && img.len() > rt.len()
        && img.starts_with(&rt)
        && img.as_bytes().get(rt.len()) == Some(&b'\\')
}

// A runtime filename is inspection evidence only. The recovery backend
// rechecks the full identity on the same handle before signalling it.
fn matches_receipt(rec: &ProcessReceipt, observed: &ObservedProcess, root: &str) -> bool {
    rec.pid != 0
        && rec.create_time != 0
        && observed.alive
        && observed.create_time == rec.create_time
        && path_under_root(&rec.image, root)
        && norm_path(&observed.image) == norm_path(&rec.image)
}

pub fn is_owned_capture_adapter_name(name: &str) -> bool {
    let suffix = name
        .strip_prefix("Interconn-")
        .or_else(|| name.strip_prefix("Marko-"));
    suffix.is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl RuntimeState {
    pub fn plan_recovery(
        state: Option<&Self>,
        current_root: &str,
        observe_process: impl Fn(u32) -> ObservedProcess,
        live_adapters: &[String],
    ) -> RecoveryPlan {
        let preserves = "Preserves data/preferences.json, data/draft.json, and data/session.json. Never touches other directories, Windows services, unrelated WireGuard tunnels, adapters, or routes.".to_owned();
        let Some(st) = state else {
            return RecoveryPlan {
                needed: false,
                foreign_ignored: false,
                requires_elevation: false,
                run_id: None,
                items: Vec::new(),
                summary: "Instance is clean. No leftover processes, adapters, or crash markers were found for this directory.".into(),
                preserves,
            };
        };
        if norm_path(&st.root_dir) != norm_path(current_root) {
            return RecoveryPlan {
                needed: false,
                foreign_ignored: true,
                requires_elevation: false,
                run_id: None,
                items: Vec::new(),
                summary: "Found a runtime-state record created in a different folder (copied package). It was ignored and no foreign processes or adapters will be touched.".into(),
                preserves,
            };
        }
        let mut items = Vec::new();
        let mut requires_elevation = false;
        let all_receipts = st.broker.iter().chain(st.children.iter());
        for rec in all_receipts {
            if !path_under_root(&rec.image, current_root) {
                continue;
            }
            let obs = observe_process(rec.pid);
            if matches_receipt(rec, &obs, current_root) {
                if obs.access_denied {
                    requires_elevation = true;
                }
                items.push(RecoveryItem {
                    kind: RecoveryItemKind::TerminateOwnedProcess,
                    role: rec.role.clone(),
                    label: format!(
                        "Stop leftover {} process owned by this folder (PID {})",
                        rec.role, rec.pid
                    ),
                    pid: Some(rec.pid),
                    create_time: Some(rec.create_time),
                    image: Some(rec.image.clone()),
                    adapter: None,
                    requires_elevation: obs.access_denied,
                });
            } else {
                items.push(RecoveryItem {
                    kind: RecoveryItemKind::StaleExitedProcess,
                    role: rec.role.clone(),
                    label: format!(
                        "Record stale exited {} entry (PID {} no longer matches this instance; will not signal)",
                        rec.role, rec.pid
                    ),
                    pid: Some(rec.pid),
                    create_time: Some(rec.create_time),
                    image: None,
                    adapter: None,
                    requires_elevation: false,
                });
            }
        }
        if let Some(adapter) = &st.capture_adapter {
            if is_owned_capture_adapter_name(adapter)
                && live_adapters.iter().any(|a| a.eq_ignore_ascii_case(adapter))
            {
                requires_elevation = true;
                items.push(RecoveryItem {
                    kind: RecoveryItemKind::RemoveOwnedAdapter,
                    role: "capture-adapter".into(),
                    label: format!("Remove leftover TUN capture adapter owned by this run ({adapter})"),
                    pid: None,
                    create_time: None,
                    image: None,
                    adapter: Some(adapter.clone()),
                    requires_elevation: true,
                });
            }
        }
        let has_live = items.iter().any(|x| {
            matches!(
                x.kind,
                RecoveryItemKind::TerminateOwnedProcess | RecoveryItemKind::RemoveOwnedAdapter
            )
        });
        let needed = !st.clean_exit || has_live;
        if needed {
            items.push(RecoveryItem {
                kind: RecoveryItemKind::ClearRuntimeState,
                role: "runtime-state".into(),
                label: "Clear data/runtime-state.json unclean-exit marker".into(),
                pid: None,
                create_time: None,
                image: None,
                adapter: None,
                requires_elevation: false,
            });
        }
        let summary = if !needed {
            "Previous session exited cleanly. No recovery needed.".into()
        } else if has_live {
            let live_count = items
                .iter()
                .filter(|x| {
                    matches!(
                        x.kind,
                        RecoveryItemKind::TerminateOwnedProcess
                            | RecoveryItemKind::RemoveOwnedAdapter
                    )
                })
                .count();
            format!(
                "Unclean previous exit detected for this folder ({live_count} verified owned resource(s) still active). Click Recover to clean only these owned items and clear the crash marker."
            )
        } else {
            "Unclean previous exit detected for this folder (no owned processes or capture adapters remain active). Click Recover to clear the stale crash marker and resume.".into()
        };
        RecoveryPlan {
            needed,
            foreign_ignored: false,
            requires_elevation,
            run_id: Some(st.run_id.clone()),
            items,
            summary,
            preserves,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct OrphanTarget {
    pub name: String,
    pub instance_id: String,
    #[serde(default)]
    pub owned_record: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct OrphanOutcome {
    pub name: String,
    #[serde(default)]
    pub instance_id: String,
    pub ok: bool,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub need_reboot: bool,
    #[serde(default)]
    pub still_in_stale: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct OrphanRecoveryEvaluation {
    pub cleaned: Vec<String>,
    pub failures: Vec<String>,
    pub need_reboot: bool,
}

/// Extracts unique stale capture candidates directly from `--topology`'s `stale` list
/// (the same list that gates TUN startup), paired with whether the adapter is currently `Up`.
pub(super) fn extract_stale_capture_candidates(topology: &serde_json::Value) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let Some(stale) = topology["stale"].as_array() else {
        return out;
    };
    let adapters = topology["adapters"].as_array();
    for entry in stale {
        let Some(name) = entry.as_str() else {
            continue;
        };
        if name.is_empty() || out.iter().any(|(existing, _): &(String, bool)| existing == name) {
            continue;
        }
        let is_up = adapters
            .and_then(|arr| arr.iter().find(|a| a["name"].as_str() == Some(name)))
            .and_then(|a| a["up"].as_bool())
            .unwrap_or(false);
        out.push((name.to_owned(), is_up));
    }
    out
}

/// Evaluates elevated orphan removal outcomes against an independent post-removal `--topology`
/// `stale` list. Never reports success if a target failed, needs reboot, or still blocks TUN.
pub(super) fn evaluate_orphan_recovery(
    targets: &[OrphanTarget],
    outcomes: &[OrphanOutcome],
    post_stale: &[String],
) -> OrphanRecoveryEvaluation {
    let mut eval = OrphanRecoveryEvaluation::default();
    for target in targets {
        let Some(outcome) = outcomes.iter().find(|o| o.name == target.name) else {
            eval.failures.push(format!(
                "[elevated_recover] Missing removal result for {} ({}); status unverified",
                target.name, target.instance_id
            ));
            continue;
        };
        if outcome.ok && !outcome.instance_id.eq_ignore_ascii_case(&target.instance_id) {
            eval.failures.push(format!("[identity_changed] Wrong device result for {}",target.name));
            continue;
        }
        let inst = if outcome.instance_id.is_empty() {
            target.instance_id.as_str()
        } else {
            outcome.instance_id.as_str()
        };
        if outcome.need_reboot {
            eval.need_reboot = true;
            let detail = if outcome.error.is_empty() {
                format!(
                    "PnP device {inst} for {} was removed, but Windows requires a reboot before TUN can start (not auto-rebooted)",
                    target.name
                )
            } else {
                outcome.error.clone()
            };
            eval.failures.push(format!("[reboot_required] {detail}"));
            continue;
        }
        if !outcome.ok {
            let stage = if outcome.stage.is_empty() {
                "remove_orphan"
            } else {
                outcome.stage.as_str()
            };
            let detail = if outcome.error.is_empty() {
                format!("failed to remove {} ({inst})", target.name)
            } else {
                outcome.error.clone()
            };
            eval.failures.push(format!("[{stage}] {detail}"));
            continue;
        }
        let still_blocked =
            outcome.still_in_stale || post_stale.iter().any(|s| s == &target.name);
        if still_blocked {
            eval.failures.push(format!(
                "[post_remove_verify] PnP device {inst} was removed, but TUN is still blocked: {} still appears in startup stale inventory",
                target.name
            ));
            continue;
        }
        eval.cleaned.push(format!(
            "Removed orphaned capture device {} ({inst})",
            target.name
        ));
    }
    eval
}

#[cfg(windows)]
mod native;
#[cfg(windows)]
pub use native::{entry, manager_dispatch, record_failure, service_run};

impl Credentials {
    pub fn parse(input: &str, token: &str) -> Result<Self, String> {
        let input = input.trim();
        let mut key = token.trim().to_owned();
        let base = if input.starts_with("interconn://") || input.starts_with("marko://") {
            let u = url::Url::parse(input).map_err(|_| "Invalid connection string")?;
            let mut base = None;
            for (k, v) in u.query_pairs() {
                match k.as_ref() {
                    "url" if base.is_none() => base = Some(v.into_owned()),
                    "token" if key.is_empty() => key = v.into_owned(),
                    _ => return Err("Connection string contains duplicate or unknown fields".into()),
                }
            }
            base.ok_or("Connection string is missing the url field")?
        } else {
            let lines: Vec<_> = input.split_whitespace().collect();
            if lines.len() == 2 && key.is_empty() {
                key = lines[1].trim_start_matches("Bearer ").into();
                lines[0].into()
            } else {
                input.into()
            }
        };
        super::Source::new(&base, key.clone()).map_err(str::to_owned)?;
        Ok(Self { base, token: key })
    }
    pub fn source(&self) -> Result<super::Source, &'static str> {
        super::Source::new(&self.base, self.token.clone())
    }
}
impl VerifiedPreferences {
    pub fn validate(raw: Preferences, candidates: &[String]) -> Result<Self, &'static str> {
        if !super::transport::PROFILES.contains(&raw.profile.as_str()) {
            return Err("unknown profile");
        }
        if !candidates.contains(&raw.uplink) {
            return Err("uplink is not a current verified candidate");
        }
        let normalized = raw.normalized("interconn")?;
        Ok(Self(normalized))
    }
}
pub fn parse_request(raw: &[u8]) -> Result<Request, &'static str> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err("invalid control size");
    }
    let value: serde_json::Value = serde_json::from_slice(raw).map_err(|_| "invalid JSON")?;
    let object = value.as_object().ok_or("object required")?;
    let allowed: &[&str] = match value["op"].as_str() {
        Some("configure") => &["op", "preferences", "proxy_password", "start_mode"],
        Some("select") => &["op", "group", "member"],
        Some("set_capture_retries") => &["op", "retries"],
        Some(
            "status" | "topology" | "start" | "start_cached" | "start_latest" | "reload_current"
            | "reload_direct" | "stop_forward" | "start_wg" | "stop_wg" | "stop_all"
            | "restart_capture" | "nodes" | "proxy_access" | "reload",
        ) => &["op"],
        _ => return Err("unknown control operation"),
    };
    if object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err("unknown control field");
    }
    if value["op"].as_str() == Some("configure") && !object.contains_key("preferences") {
        return Err("missing configure preferences");
    }
    if value["op"].as_str() == Some("select") && object.len() != 3 {
        return Err("unknown control field");
    }
    serde_json::from_value(value).map_err(|_| "unknown or invalid control request")
}
pub fn free_port() -> Result<u16, &'static str> {
    for p in 17890..18090 {
        if let Ok(_tcp) = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p)) {
            if let Ok(_udp) = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, p)) {
                return Ok(p);
            }
        }
    }
    Err("no free local TCP/UDP port")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_control_never_accepts_programs_or_urls() {
        for x in [
            r#"{"op":"execute","command":"cmd"}"#,
            r#"{"op":"start","path":"evil"}"#,
            r#"{"op":"configure","preferences":{"profile":"blacklist-full","mode":"capture","uplink":"WLAN","url":"https://evil"}}"#,
        ] {
            assert!(parse_request(x.as_bytes()).is_err());
        }
        assert!(parse_request(br#"{"op":"stop_forward"}"#).is_ok());
        assert!(parse_request(br#"{"op":"restart_capture"}"#).is_ok());
        assert!(parse_request(br#"{"op":"set_capture_retries","retries":3}"#).is_ok());
        assert!(parse_request(br#"{"op":"restart_capture","extra":1}"#).is_err());
        assert!(parse_request(br#"{"op":"set_capture_retries","retries":3,"extra":1}"#).is_err());
        let p = Preferences {
            profile: "blacklist-full".into(),
            mode: Mode::Capture,
            tun_capture: Some(true),
            uplink: "tun0".into(),
            mixed: MixedListenerConfig::default(),
            refresh_route: Default::default(),
            refresh_interval_secs: DEFAULT_REFRESH_INTERVAL_SECS,
            refresh_retry_secs: 0,
            refresh_after_cached_start: false,
        };
        assert!(VerifiedPreferences::validate(p, &["vEthernet (Bridge)".into()]).is_err());
    }
    #[test]
    fn one_credential_and_port_avoidance() {
        let c = Credentials::parse(
            "marko://connect?url=https%3A%2F%2Fexample.invalid&token=synthetic",
            "",
        )
        .unwrap();
        assert_eq!(c.token, "synthetic");
        assert!(Credentials::parse(
            "marko://connect?url=https%3A%2F%2Fexample.invalid&token=a&token=b",
            ""
        )
        .is_err());
        assert!(Credentials::parse("http://example.invalid", "a").is_err());
        let held = std::net::TcpListener::bind("127.0.0.1:17890");
        if held.is_ok() {
            assert_ne!(free_port().unwrap(), 17890);
        }
    }
}
// ServiceConfig contains the whole command line, not an ownership token. Accept
// only the exact fixed image + exact mode generated by our installer.
pub(super) fn owned_command(command: &str, image: &str, mode: &str) -> bool {
    command == format!("\"{image}\" {mode}")
        || (!image.contains(' ') && command == format!("{image} {mode}"))
}
#[cfg(test)]
#[test]
fn registration_identity_is_not_a_substring() {
    let p = r"C:\ProgramData\MarkoDesktop\bin\client.exe";
    assert!(owned_command(
        &format!("\"{p}\" v1-manager-service"),
        p,
        "v1-manager-service"
    ));
    for text in [
        format!("evil.exe {p} v1-manager-service"),
        format!("{p}.evil v1-manager-service"),
        format!("{p} v1-manager-service --execute anything"),
    ] {
        assert!(!owned_command(&text, p, "v1-manager-service"));
    }
}

#[cfg(any(windows, test))]
mod lifecycle;

pub fn preview(source: &super::Source) -> Result<serde_json::Value, &'static str> {
    let c = source.catalog()?;
    let wg = matches!(source.wireguard()?, super::WireGuard::Configured(_));
    let profiles:Vec<_>=c.profiles.iter().map(|p|serde_json::json!({"key":p.key,"status":match p.status{super::Status::Ready=>"ready",super::Status::Pending=>"pending",_=>"not_configured"}})).collect();
    Ok(serde_json::json!({"device":c.device_id,"profiles":profiles,"wg":wg}))
}

impl PortableBrokerStage {
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::NativeLock => 21,
            Self::PayloadVerify => 22,
            Self::SidMismatch => 23,
            Self::ParentWatch => 24,
            Self::RuntimeLock => 25,
            Self::PipeCreate => 26,
            Self::PipePoll => 27,
            Self::RecoveryRequired => 28,
            Self::Job => 29,
        }
    }
    #[cfg(any(windows, test))]
    pub(super) fn from_code(code: i32) -> Option<Self> {
        [
            Self::NativeLock,
            Self::PayloadVerify,
            Self::SidMismatch,
            Self::ParentWatch,
            Self::RuntimeLock,
            Self::PipeCreate,
            Self::PipePoll,
            Self::RecoveryRequired,
            Self::Job,
        ]
        .into_iter()
        .find(|s| s.exit_code() == code)
    }
    pub const fn tag(self) -> &'static str {
        match self {
            Self::NativeLock => "native-lock",
            Self::PayloadVerify => "payload-verify",
            Self::SidMismatch => "sid-mismatch",
            Self::ParentWatch => "parent-watch",
            Self::RuntimeLock => "runtime-lock",
            Self::PipeCreate => "pipe-create",
            Self::PipePoll => "pipe-poll",
            Self::RecoveryRequired => "recovery-required",
            Self::Job => "job",
        }
    }
    pub fn format_error(self, detail: impl std::fmt::Display) -> String {
        format!("[portable-stage:{}] {detail}", self.tag())
    }
    pub fn from_error(message: &str) -> Option<Self> {
        let rest = message.strip_prefix("[portable-stage:")?;
        let tag = rest.split(']').next()?;
        match tag {
            "native-lock" => Some(Self::NativeLock),
            "payload-verify" => Some(Self::PayloadVerify),
            "sid-mismatch" => Some(Self::SidMismatch),
            "parent-watch" => Some(Self::ParentWatch),
            "runtime-lock" => Some(Self::RuntimeLock),
            "pipe-create" => Some(Self::PipeCreate),
            "pipe-poll" => Some(Self::PipePoll),
            "recovery-required" => Some(Self::RecoveryRequired),
            "job" => Some(Self::Job),
            _ => None,
        }
    }
    pub fn exit_code_for_error(message: &str) -> i32 {
        Self::from_error(message).map_or(1, Self::exit_code)
    }
}

#[cfg(test)]
#[test]
fn portable_broker_stage_tags_and_exit_codes_roundtrip() {
    let stages = [
        (PortableBrokerStage::NativeLock, 21, "native-lock"),
        (PortableBrokerStage::PayloadVerify, 22, "payload-verify"),
        (PortableBrokerStage::SidMismatch, 23, "sid-mismatch"),
        (PortableBrokerStage::ParentWatch, 24, "parent-watch"),
        (PortableBrokerStage::RuntimeLock, 25, "runtime-lock"),
        (PortableBrokerStage::PipeCreate, 26, "pipe-create"),
        (PortableBrokerStage::PipePoll, 27, "pipe-poll"),
        (
            PortableBrokerStage::RecoveryRequired,
            28,
            "recovery-required",
        ),
        (PortableBrokerStage::Job, 29, "job"),
    ];
    for (stage, code, tag) in stages {
        assert_eq!(stage.exit_code(), code);
        assert_eq!(PortableBrokerStage::from_code(code), Some(stage));
        assert_eq!(stage.tag(), tag);
        let formatted = stage.format_error("Win32 error 5");
        assert_eq!(PortableBrokerStage::from_error(&formatted), Some(stage));
        assert_eq!(PortableBrokerStage::exit_code_for_error(&formatted), code);
    }
    assert_eq!(PortableBrokerStage::from_error("plain error"), None);
    assert_eq!(PortableBrokerStage::exit_code_for_error("plain error"), 1);
}

#[cfg(test)]
#[test]
fn multiple_trusted_usable_candidates_allow_explicit_choice_not_tunnel() {
    let candidates = vec!["bridge-a".to_string(), "bridge-b".to_string()];
    for name in &candidates {
        assert!(VerifiedPreferences::validate(
            Preferences {
                profile: "blacklist-full".into(),
                mode: Mode::Proxy,
                tun_capture: Some(false),
                uplink: name.clone(),
                mixed: MixedListenerConfig::default(),
                refresh_route: Default::default(),
                refresh_interval_secs: DEFAULT_REFRESH_INTERVAL_SECS,
                refresh_retry_secs: 0,
                refresh_after_cached_start: false,
            },
            &candidates
        )
        .is_ok());
    }
    assert!(VerifiedPreferences::validate(
        Preferences {
            profile: "blacklist-full".into(),
            mode: Mode::Capture,
            tun_capture: Some(true),
            uplink: "tun0".into(),
            mixed: MixedListenerConfig::default(),
            refresh_route: Default::default(),
            refresh_interval_secs: DEFAULT_REFRESH_INTERVAL_SECS,
            refresh_retry_secs: 0,
            refresh_after_cached_start: false,
        },
        &candidates
    )
    .is_err());
}

#[cfg(test)]
#[test]
fn mixed_listener_validation_legacy_compat_and_lan_opt_in() {
    let fresh = MixedListenerConfig::default();
    assert_eq!(fresh.port, 10808);
    assert!(!fresh.auth_required && !fresh.allow_lan);
    // Legacy Preferences JSON without tun_capture or mixed deserializes cleanly.
    let old_capture: Preferences = serde_json::from_str(
        r#"{"profile":"blacklist-full","mode":"capture","uplink":"vEthernet (Bridge)"}"#,
    )
    .unwrap();
    assert!(old_capture.tun_enabled());
    assert_eq!(old_capture.mixed.listen_addr, "127.0.0.1");
    assert!(!old_capture.mixed.allow_lan);
    assert!(old_capture.mixed.auth_required);

    let old_proxy: Preferences = serde_json::from_str(
        r#"{"profile":"blacklist-full","mode":"proxy","uplink":"vEthernet (Bridge)"}"#,
    )
    .unwrap();
    assert!(!old_proxy.tun_enabled());

    // Non-loopback without explicit LAN opt-in must be rejected.
    let rejected_lan = MixedListenerConfig {
        listen_addr: "0.0.0.0".into(),
        port: 10808,
        allow_lan: false,
        username: "interconn".into(),
        auth_required: true,
    };
    assert!(VerifiedMixedListener::validate(&rejected_lan, "interconn").is_err());

    // LAN opt-in without auth must be rejected.
    let unauth_lan = MixedListenerConfig {
        listen_addr: "0.0.0.0".into(),
        port: 10808,
        allow_lan: true,
        username: "interconn".into(),
        auth_required: false,
    };
    assert!(VerifiedMixedListener::validate(&unauth_lan, "interconn").is_err());

    // Valid LAN opt-in with auth and explicit port passes.
    let valid_lan = MixedListenerConfig {
        listen_addr: "0.0.0.0".into(),
        port: 10808,
        allow_lan: true,
        username: "alice".into(),
        auth_required: true,
    };
    let v = VerifiedMixedListener::validate(&valid_lan, "interconn").unwrap();
    assert_eq!(v.bind_ip(), std::net::Ipv4Addr::UNSPECIFIED);
    assert_eq!(v.port(), 10808);
    assert!(v.allow_lan());
    assert_eq!(v.username(), "alice");

    // interconn:// and legacy marko:// connection strings both work.
    let c = Credentials::parse(
        "interconn://connect?url=https%3A%2F%2Fexample.invalid&token=synthetic",
        "",
    )
    .unwrap();
    assert_eq!(c.token, "synthetic");
}

#[cfg(test)]
#[test]
fn recovery_plan_targets_only_owned_instance_and_ignores_foreign_copy_and_reused_pid() {
    let dir_a = r"C:\Portable\A";
    let dir_b = r"C:\Portable\B";
    let state = RuntimeState {
        schema: 1,
        root_dir: dir_a.into(),
        run_id: "0123456789abcdef0123456789abcdef".into(),
        clean_exit: false,
        broker: Some(ProcessReceipt {
            role: "broker".into(),
            pid: 1001,
            create_time: 777,
            image: r"C:\Portable\A\interconn-client.exe".into(),
        }),
        children: vec![
            ProcessReceipt {
                role: "sing-box".into(),
                pid: 2002,
                create_time: 888,
                image: r"C:\Portable\A\bin\sing-box.exe".into(),
            },
            ProcessReceipt {
                role: "capture".into(),
                pid: 3003,
                create_time: 999,
                image: r"C:\Portable\A\bin\marko-capture.exe".into(),
            },
            // Tampered receipt outside root_dir must never be targeted.
            ProcessReceipt {
                role: "foreign".into(),
                pid: 4004,
                create_time: 111,
                image: r"C:\Windows\System32\svchost.exe".into(),
            },
        ],
        capture_adapter: Some("Interconn-0123456789abcdef0123456789abcdef".into()),
    };

    // 1. Another folder B must completely ignore A's state.
    let foreign = RuntimeState::plan_recovery(
        Some(&state),
        dir_b,
        |_| ObservedProcess {
            alive: true,
            create_time: 777,
            image: r"C:\Portable\A\interconn-client.exe".into(),
            access_denied: false,
        },
        &["Interconn-0123456789abcdef0123456789abcdef".into()],
    );
    assert!(!foreign.needed && foreign.foreign_ignored && foreign.items.is_empty());

    // 2. Folder A: PID 1001 matches exact create_time+image; PID 2002 was reused by notepad; PID 3003 exited.
    let plan = RuntimeState::plan_recovery(
        Some(&state),
        dir_a,
        |pid| match pid {
            1001 => ObservedProcess {
                alive: true,
                create_time: 777,
                image: r"C:\Portable\A\interconn-client.exe".into(),
                access_denied: false,
            },
            2002 => ObservedProcess {
                alive: true,
                create_time: 55555,
                image: r"C:\Windows\notepad.exe".into(),
                access_denied: false,
            },
            _ => ObservedProcess {
                alive: false,
                create_time: 0,
                image: String::new(),
                access_denied: false,
            },
        },
        &[
            "Interconn-0123456789abcdef0123456789abcdef".into(),
            "wg0".into(),
            "vEthernet (Bridge)".into(),
        ],
    );
    assert!(plan.needed && !plan.foreign_ignored && plan.requires_elevation);
    let killed: Vec<_> = plan
        .items
        .iter()
        .filter(|x| x.kind == RecoveryItemKind::TerminateOwnedProcess)
        .collect();
    assert_eq!(killed.len(), 1);
    assert_eq!(killed[0].pid, Some(1001));
    let adapters: Vec<_> = plan
        .items
        .iter()
        .filter(|x| x.kind == RecoveryItemKind::RemoveOwnedAdapter)
        .collect();
    assert_eq!(adapters.len(), 1);
    assert_eq!(
        adapters[0].adapter.as_deref(),
        Some("Interconn-0123456789abcdef0123456789abcdef")
    );
    assert!(plan
        .items
        .iter()
        .any(|x| x.kind == RecoveryItemKind::ClearRuntimeState));

    // 3. Repeat recovery after state is cleared is an idempotent no-op.
    let clean = RuntimeState::plan_recovery(
        None,
        dir_a,
        |_| unreachable!(),
        &["wg0".into(), "vEthernet (Bridge)".into()],
    );
    assert!(!clean.needed && clean.items.is_empty());
}

#[cfg(test)]
#[test]
fn orphan_recovery_evaluation_never_reports_false_success() {
    let target_name = "Interconn-9425bbf9d7cdceace9f8f6fba561e9ca";
    let target_id = r"SWD\WINTUN\{2D896F41-6B22-484F-BD7B-DDB3C5363316}";

    // 1. Stale extraction reads startup `stale`, deduplicates, and ignores wg0.
    let top = serde_json::json!({
        "stale": [target_name, target_name],
        "adapters": [
            {"name": "wg0", "up": true},
            {"name": target_name, "up": false}
        ]
    });
    let candidates = extract_stale_capture_candidates(&top);
    assert_eq!(candidates, vec![(target_name.to_owned(), false)]);

    let targets = vec![OrphanTarget {
        name: target_name.into(),
        instance_id: target_id.into(),
        owned_record: String::new(),
    }];

    // 2. Success only when PnP uninstalled, no reboot required, and absent from post-removal stale.
    let ok_out = vec![OrphanOutcome {
        name: target_name.into(),
        instance_id: target_id.into(),
        ok: true,
        stage: "removed".into(),
        code: String::new(),
        error: String::new(),
        need_reboot: false,
        still_in_stale: false,
    }];
    let mut replacement = ok_out.clone();
    replacement[0].instance_id = "another instance".into();
    assert!(!evaluate_orphan_recovery(&targets, &replacement, &[]).failures.is_empty());
    let eval_ok = evaluate_orphan_recovery(&targets, &ok_out, &[]);
    assert_eq!(eval_ok.cleaned.len(), 1);
    assert!(eval_ok.failures.is_empty() && !eval_ok.need_reboot);

    // 3. PnP removed OK, BUT still present in post-removal stale -> explicit blocked error!
    let eval_blocked = evaluate_orphan_recovery(&targets, &ok_out, &[target_name.into()]);
    assert!(eval_blocked.cleaned.is_empty());
    assert_eq!(eval_blocked.failures.len(), 1);
    assert!(eval_blocked.failures[0].contains("TUN is still blocked"));

    // 4. Reboot required is never swallowed or marked cleaned.
    let reboot_out = vec![OrphanOutcome {
        name: target_name.into(),
        instance_id: target_id.into(),
        ok: false,
        stage: "reboot_required".into(),
        code: "reboot_required".into(),
        error: "Windows reports a reboot is required".into(),
        need_reboot: true,
        still_in_stale: false,
    }];
    let eval_reboot = evaluate_orphan_recovery(&targets, &reboot_out, &[]);
    assert!(eval_reboot.cleaned.is_empty() && eval_reboot.need_reboot);
    assert_eq!(eval_reboot.failures.len(), 1);
    assert!(eval_reboot.failures[0].contains("reboot_required"));

    // 5. Post-UAC identity change / refusal preserves stage and raw error.
    let changed_out = vec![OrphanOutcome {
        name: target_name.into(),
        instance_id: target_id.into(),
        ok: false,
        stage: "post_uac_verify".into(),
        code: "identity_changed".into(),
        error: "PnP device identity changed after elevation".into(),
        need_reboot: false,
        still_in_stale: true,
    }];
    let eval_changed = evaluate_orphan_recovery(&targets, &changed_out, &[target_name.into()]);
    assert!(eval_changed.cleaned.is_empty());
    assert_eq!(eval_changed.failures.len(), 1);
    assert!(eval_changed.failures[0].contains("[post_uac_verify]"));

    // 6. Missing outcome from elevated helper is an explicit failure.
    let eval_missing = evaluate_orphan_recovery(&targets, &[], &[]);
    assert!(eval_missing.cleaned.is_empty());
    assert_eq!(eval_missing.failures.len(), 1);
}

#[test]
fn preferences_refresh_route_defaults_and_reload_request_parses() {
    let legacy: Preferences = serde_json::from_str(
        r#"{"profile":"blacklist-full","mode":"capture","uplink":"Ethernet"}"#,
    )
    .unwrap();
    assert_eq!(legacy.refresh_route, RefreshRoute::Uplink);
    assert_eq!(legacy.refresh_interval_secs, DEFAULT_REFRESH_INTERVAL_SECS);

    let sys: Preferences = serde_json::from_str(
        r#"{"profile":"blacklist-full","mode":"capture","uplink":"Ethernet","refresh_route":"system","refresh_interval_secs":300}"#,
    )
    .unwrap();
    assert_eq!(sys.refresh_route, RefreshRoute::System);
    assert_eq!(sys.refresh_interval_secs, 300);
    assert!(sys.normalized("interconn").is_ok());

    let manual: Preferences = serde_json::from_str(
        r#"{"profile":"blacklist-full","mode":"capture","uplink":"Ethernet","refresh_interval_secs":0}"#,
    )
    .unwrap();
    assert_eq!(manual.normalized("interconn").unwrap().refresh_interval_secs, 0);

    for bad in [1u64, 9, 86_401, u64::MAX] {
        assert!(validate_refresh_interval_secs(bad).is_err(), "{bad}");
    }
    for ok in [0u64, 10, 60, 300, 86_400] {
        assert_eq!(validate_refresh_interval_secs(ok).unwrap(), ok);
    }

    let up: Preferences = serde_json::from_str(
        r#"{"profile":"blacklist-full","mode":"capture","uplink":"Ethernet","refresh_route":"uplink"}"#,
    )
    .unwrap();
    assert_eq!(up.refresh_route, RefreshRoute::Uplink);

    assert!(matches!(parse_request(br#"{"op":"reload"}"#), Ok(Request::Reload)));
    assert!(parse_request(br#"{"op":"reload","extra":1}"#).is_err());
}

#[test]
fn foreign_wg_and_identically_named_process_are_not_recovery_targets() {
    let root = r"C:\Tools\Interconn";
    let image = r"C:\Tools\Interconn\bin\sing-box.exe";
    let mut state = RuntimeState {
        schema: 2,
        root_dir: root.into(),
        run_id: "0123456789abcdef0123456789abcdef".into(),
        clean_exit: true,
        broker: None,
        children: vec![ProcessReceipt {
            role: "sing-box".into(),
            pid: 123,
            create_time: 987,
            image: image.into(),
        }],
        capture_adapter: Some("wg0".into()),
    };
    for (receipt, observed, saved, live, expected) in [
        (image, r"C:\SFA\sing-box.exe", 987, 987, false),
        (image, image, 987, 988, false),
        (image, image, 0, 0, false),
        (
            r"C:\Tools\Interconn-B\sing-box.exe",
            r"C:\Tools\Interconn-B\sing-box.exe",
            987,
            987,
            false,
        ),
        (image, image, 987, 987, true),
    ] {
        state.children[0].image = receipt.into();
        state.children[0].create_time = saved;
        let plan = RuntimeState::plan_recovery(
            Some(&state),
            root,
            |_| ObservedProcess {
                alive: true,
                create_time: live,
                image: observed.into(),
                access_denied: false,
            },
            &["wg0".into()],
        );
        assert_eq!(plan.needed, expected);
        assert!(!plan
            .items
            .iter()
            .any(|i| i.kind == RecoveryItemKind::RemoveOwnedAdapter));
        assert_eq!(
            plan.items
                .iter()
                .any(|i| i.kind == RecoveryItemKind::TerminateOwnedProcess),
            expected
        );
    }
}

#[test]
fn explicit_commands_are_closed_and_retry_settings_are_validated() {
    for op in [
        "start_latest",
        "start_cached",
        "reload_current",
        "reload_direct",
    ] {
        let cmd = serde_json::json!({"op":op});
        assert!(parse_request(cmd.to_string().as_bytes()).is_ok());
        let invalid = serde_json::json!({"op":op,"route":"system"});
        assert!(parse_request(invalid.to_string().as_bytes()).is_err());
    }
    let mut p = serde_json::json!({"profile":"global-full","mode":"proxy","uplink":"Ethernet",
        "refresh_route":"current_then_direct","refresh_retry_secs":10,"refresh_after_cached_start":true});
    assert!(serde_json::from_value::<Preferences>(p.clone())
        .unwrap()
        .normalized("tester")
        .is_ok());
    p["refresh_retry_secs"] = serde_json::json!(9);
    assert!(serde_json::from_value::<Preferences>(p)
        .unwrap()
        .normalized("tester")
        .is_err());
}

#[test]
fn withdrawal_accepts_timer_edits_but_not_listener_or_route_changes() {
    let p = serde_json::from_str::<Preferences>(
        r#"{"profile":"blacklist-full","mode":"capture","uplink":"Ethernet"}"#,
    )
    .unwrap()
    .normalized("interconn")
    .unwrap();
    let mut next = p.clone();
    next.tun_capture = Some(false);
    next = next.normalized("interconn").unwrap();
    next.refresh_interval_secs = 0;
    assert!(p.withdraws_capture_only(&next, false));
    assert!(!next.withdraws_capture_only(&p, false));
    assert!(!p.withdraws_capture_only(&next, true));
    for field in 0..3 {
        let mut changed = next.clone();
        match field {
            0 => changed.mixed.port = 2323,
            1 => changed.uplink = "Wi-Fi".into(),
            _ => changed.profile = "global-full".into(),
        }
        assert!(!p.withdraws_capture_only(&changed, false));
    }
}
