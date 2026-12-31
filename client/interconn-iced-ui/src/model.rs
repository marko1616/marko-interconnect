use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPage {
    Dashboard,
    Proxies,
    Traffic,
    Logs,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Off = 5,
}

impl LogLevel {
    pub const ALL: [LogLevel; 6] = [
        LogLevel::Error,
        LogLevel::Warn,
        LogLevel::Info,
        LogLevel::Debug,
        LogLevel::Trace,
        LogLevel::Off,
    ];
    pub fn label(self) -> &'static str {
        match self {
            LogLevel::Trace => "Trace",
            LogLevel::Debug => "Debug",
            LogLevel::Info => "Info",
            LogLevel::Warn => "Warn",
            LogLevel::Error => "Error",
            LogLevel::Off => "Off",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "OFF" => LogLevel::Off,
            "FATAL" | "ERROR" | "ERRORS" => LogLevel::Error,
            "WARN" | "WARNING" => LogLevel::Warn,
            "DEBUG" => LogLevel::Debug,
            "TRACE" => LogLevel::Trace,
            _ => LogLevel::Info,
        }
    }
    pub fn allows(self, entry: LogLevel) -> bool {
        self != LogLevel::Off && entry >= self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficFilter {
    All,
    Active,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkCandidate {
    pub name: String,
    pub index: u32,
    pub ipv4: bool,
    pub ipv6: bool,
    pub manual: bool,
    pub carriers: Vec<String>,
    pub association_reason: String,
    pub ipv4_bind_error: String,
    pub ipv6_bind_error: String,
}

impl UplinkCandidate {
    pub fn display_label(&self) -> String {
        let fam = match (self.ipv4, self.ipv6) {
            (true, true) => "IPv4 + IPv6",
            (true, false) => "IPv4",
            (false, true) => "IPv6",
            (false, false) => "No route",
        };
        if !self.carriers.is_empty() {
            format!("{} ({} · via {})", self.name, fam, self.carriers.join(", "))
        } else if self.manual {
            format!("{} ({} · Manual)", self.name, fam)
        } else {
            format!("{} ({})", self.name, fam)
        }
    }
    pub fn compact_label(&self) -> String {
        if !self.carriers.is_empty() {
            format!("{} <- {}", self.name, self.carriers.join(", "))
        } else {
            self.name.clone()
        }
    }
}

impl std::fmt::Display for UplinkCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.display_label())
    }
}

#[derive(Debug, Clone, Default)]
pub struct SelectorNodes {
    pub groups: BTreeMap<String, SelectorGroup>,
    pub names: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct SelectorGroup {
    pub referenced: bool,
    pub selected: Value,
    pub members: Vec<Value>,
}

impl SelectorGroup {
    pub fn label(&self, name: &str) -> String {
        if self.referenced {
            name.to_owned()
        } else {
            format!("{name} · Unreferenced")
        }
    }
}

impl SelectorNodes {
    pub fn ordered(&self) -> impl Iterator<Item = (&String, &SelectorGroup)> {
        self.groups
            .iter()
            .filter(|(_, g)| g.referenced)
            .chain(self.groups.iter().filter(|(_, g)| !g.referenced))
    }

    pub fn parse(v: &Value) -> Self {
        let mut names = BTreeMap::new();
        if let Some(obj) = v["names"].as_object() {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    names.insert(k.clone(), s.to_owned());
                }
            }
        }
        let mut groups = BTreeMap::new();
        if let Some(obj) = v["groups"].as_object() {
            for (k, g) in obj {
                let selected = g["selected"].clone();
                let members = g["members"].as_array().cloned().unwrap_or_default();
                let referenced = g["referenced"].as_bool().unwrap_or(true);
                groups.insert(
                    k.clone(),
                    SelectorGroup {
                        selected,
                        members,
                        referenced,
                    },
                );
            }
        }
        Self { groups, names }
    }

    pub fn resolve_label(&self, member: &Value) -> String {
        let mut parts = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = member.clone();
        for _ in 0..32 {
            if let Some(node_id) = cur.get("node").and_then(Value::as_str) {
                let display = self
                    .names
                    .get(node_id)
                    .cloned()
                    .unwrap_or_else(|| node_id.to_owned());
                parts.push(display);
                break;
            }
            if let Some(group_id) = cur.get("group").and_then(Value::as_str) {
                if !seen.insert(group_id.to_owned()) {
                    break;
                }
                parts.push(group_id.to_owned());
                if let Some(g) = self.groups.get(group_id) {
                    cur = g.selected.clone();
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if parts.is_empty() {
            member.to_string()
        } else {
            parts.join(" -> ")
        }
    }

    pub fn leaf_title(&self, member: &Value) -> (String, Option<String>) {
        if let Some(node_id) = member.get("node").and_then(Value::as_str) {
            let display = self
                .names
                .get(node_id)
                .cloned()
                .unwrap_or_else(|| node_id.to_owned());
            (display, None)
        } else if let Some(group_id) = member.get("group").and_then(Value::as_str) {
            let resolved = self.resolve_label(member);
            (format!("Group: {group_id}"), Some(resolved))
        } else {
            (member.to_string(), None)
        }
    }

    pub fn route_display(&self, raw_route: &str) -> String {
        if raw_route == "direct" {
            "Direct".into()
        } else if raw_route == "reject" {
            "Blocked".into()
        } else {
            self.names
                .get(raw_route)
                .cloned()
                .unwrap_or_else(|| raw_route.to_owned())
        }
    }
}

#[derive(Debug, Clone, Default, Hash)]
pub struct ConnItem {
    pub id: u64,
    pub dest: String,
    pub route: String,
    pub inbound: String,
    pub process: Option<String>,
    pub up: u64,
    pub down: u64,
    pub elapsed_ms: u64,
    pub state: String,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficSnapshot {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub active_connections: u64,
    pub total_connections: u64,
    pub connections: Vec<ConnItem>,
}

impl TrafficSnapshot {
    pub fn parse(v: &Value) -> Option<Self> {
        let upload_bytes = v["upload_bytes"].as_u64()?;
        let download_bytes = v["download_bytes"].as_u64()?;
        let connections = v["connections"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|c| ConnItem {
                        id: c["id"].as_u64().unwrap_or(0),
                        dest: c["dest"].as_str().unwrap_or("").to_owned(),
                        route: c["route"].as_str().unwrap_or("").to_owned(),
                        inbound: c["inbound"].as_str().unwrap_or("proxy").to_owned(),
                        process: c["process"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        up: c["up"].as_u64().unwrap_or(0),
                        down: c["down"].as_u64().unwrap_or(0),
                        elapsed_ms: c["elapsed_ms"].as_u64().unwrap_or(0),
                        state: c["state"].as_str().unwrap_or("closed").to_owned(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            upload_bytes,
            download_bytes,
            active_connections: v["active_connections"].as_u64().unwrap_or(0),
            total_connections: v["total_connections"].as_u64().unwrap_or(0),
            connections,
        })
    }
}

#[derive(Debug, Hash)]
pub struct LogEntry {
    epoch_ms: u64,
    pub time_hms: String,
    pub level: LogLevel,
    pub component: String,
    pub event: String,
    pub message: String,
    pub level_text: String,
    pub component_text: String,
    pub body_text: String,
}

impl LogEntry {
    // Status can deliver broker events after a newer GUI error. Insert only
    // late arrivals; equal timestamps keep source order, including across UTC midnight.
    pub fn append(logs: &mut std::collections::VecDeque<Self>, item: Self, limit: usize) {
        if logs.back().is_some_and(|last| last.epoch_ms > item.epoch_ms) {
            let pos = logs.partition_point(|e| e.epoch_ms <= item.epoch_ms);
            logs.insert(pos, item);
        } else {
            logs.push_back(item);
        }
        if logs.len() > limit {
            logs.pop_front();
        }
    }

    pub fn new(ms: u64, level: LogLevel, component: String, event: String, message: String) -> Self {
        let level_text = format!("{:<5}", level.label().to_ascii_uppercase());
        let component_text = format!("[{component}]");
        let body_text = format!("{event} {message}");
        Self {
            epoch_ms: ms, time_hms: format_utc_hms_from_ms(ms), level, component, event, message,
            level_text, component_text, body_text,
        }
    }

    pub fn clean_message(raw: &str) -> String {
        // Strip redundant duplicate `tun_event utc=...` prefix from capture lines so logs read cleanly.
        if let Some(rest) = raw.strip_prefix("tun_event ") {
            let parts: Vec<&str> = rest
                .split_ascii_whitespace()
                .filter(|tok| !tok.starts_with("utc="))
                .collect();
            return parts.join(" ");
        }
        raw.trim().to_owned()
    }

    pub fn formatted_line(&self) -> String {
        format!("{} {} {} {}", self.time_hms, self.level_text, self.component_text, self.body_text)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DebugProcessItem {
    pub pid: u32,
    pub name: String,
    pub owned_folder: bool,
    pub path_unknown: bool,
    pub tracked: bool,
    pub active_broker: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualAction {
    Kill,
    Remove,
}

impl ManualAction {
    pub fn verb(self) -> &'static str {
        match self {
            Self::Kill => "Force Kill",
            Self::Remove => "Force Remove",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualTarget {
    pub action: ManualAction,
    pub label: String,
    token: String,
}

impl ManualTarget {
    fn parse(v: &Value) -> Option<Self> {
        let action = match v["kind"].as_str()? {
            "process" => ManualAction::Kill,
            "adapter" => ManualAction::Remove,
            _ => return None,
        };
        let token = v["token"].as_str()?;
        let label = v["label"].as_str()?;
        if label.trim().is_empty() || label.chars().any(char::is_control)
            || token.len() != 64 || !token.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        Some(Self { action, label: label.into(), token: token.into() })
    }

    pub fn warning(&self) -> String {
        format!("{}\nThis may affect another VPN. You accept the risk of disconnection, direct traffic, lost remote access or data, and possible reinstall or reboot. No undo. Try Stop All or the owning app first. Administrator confirmation follows.", self.label)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DebugInspectReport {
    pub processes: Vec<DebugProcessItem>,
    pub targets: Vec<ManualTarget>,
    pub notes: Vec<String>,
}

impl DebugInspectReport {
    pub fn parse(v: &Value) -> Self {
        let processes = v["processes"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|p| DebugProcessItem {
                        pid: p["pid"].as_u64().unwrap_or(0) as u32,
                        name: p["name"].as_str().unwrap_or("").to_owned(),
                        owned_folder: p["owned_folder"].as_bool().unwrap_or(false),
                        path_unknown: p["path_unknown"].as_bool().unwrap_or(true),
                        tracked: p["tracked"].as_bool().unwrap_or(false),
                        active_broker: p["active_broker"].as_bool().unwrap_or(false),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let targets = v["targets"].as_array().into_iter().flatten()
            .filter_map(ManualTarget::parse).collect();
        let notes = v["notes"].as_array().into_iter().flatten()
            .filter_map(Value::as_str).map(str::to_owned).collect();
        Self { processes, targets, notes }
    }

    pub fn contains(&self, target: &ManualTarget) -> bool {
        self.targets.iter().filter(|t| t.token == target.token).count() == 1
            && self.targets.contains(target)
    }

    // Consume the entire inspection on submission, even if elevation is canceled.
    pub fn submit(self, target: ManualTarget) -> Option<Value> {
        self.contains(&target).then(|| serde_json::json!({"token":target.token,"confirmed":true}))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RendererChoice {
    #[default]
    Auto,
    Dx12,
    Vulkan,
}

impl RendererChoice {
    pub const ALL: [RendererChoice; 3] = [
        RendererChoice::Auto,
        RendererChoice::Dx12,
        RendererChoice::Vulkan,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dx12 => "dx12",
            Self::Vulkan => "vulkan",
        }
    }

    pub fn from_key(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dx12" => Self::Dx12,
            "vulkan" => Self::Vulkan,
            _ => Self::Auto,
        }
    }

    /// Applies the persisted renderer preference before iced initializes,
    /// without overriding explicit `ICED_BACKEND` / `WGPU_BACKEND` env vars.
    pub fn apply_env(self) {
        if std::env::var_os("ICED_BACKEND").is_some() || std::env::var_os("WGPU_BACKEND").is_some()
        {
            return;
        }
        match self {
            Self::Auto => {}
            Self::Dx12 => {
                std::env::set_var("ICED_BACKEND", "wgpu");
                std::env::set_var("WGPU_BACKEND", "dx12");
            }
            Self::Vulkan => {
                std::env::set_var("ICED_BACKEND", "wgpu");
                std::env::set_var("WGPU_BACKEND", "vulkan");
            }
        }
    }
}

impl std::fmt::Display for RendererChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("Auto (Recommended)"),
            Self::Dx12 => f.write_str("DirectX 12 (GPU)"),
            Self::Vulkan => f.write_str("Vulkan (GPU)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RefreshRouteChoice {
    #[default]
    Uplink,
    System,
    Current,
    CurrentThenDirect,
}

impl RefreshRouteChoice {
    pub const ALL: [RefreshRouteChoice; 4] = [
        Self::Current,
        Self::CurrentThenDirect,
        RefreshRouteChoice::Uplink,
        RefreshRouteChoice::System,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Uplink => "uplink",
            Self::System => "system",
            Self::Current => "current",
            Self::CurrentThenDirect => "current_then_direct",
        }
    }

    pub fn from_key(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "system" => Self::System,
            "current" => Self::Current,
            "current_then_direct" => Self::CurrentThenDirect,
            _ => Self::Uplink,
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Uplink => "Uplink (Bypass TUN)",
            Self::System => "System / Policy (Via TUN)",
            Self::Current => "Current config",
            Self::CurrentThenDirect => "Current → Direct",
        }
    }
}

impl std::fmt::Display for RefreshRouteChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Uplink => f.write_str("Pinned to Uplink (Bypass TUN)"),
            Self::System => f.write_str("System routing (legacy)"),
            Self::Current => f.write_str("Via Current Config"),
            Self::CurrentThenDirect => f.write_str("Current → Direct on node failure"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Launch {
    Latest,
    Cached,
}

impl Launch {
    pub fn op(self) -> &'static str {
        match self {
            Self::Latest => "start_latest",
            Self::Cached => "start_cached",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Latest => "latest",
            Self::Cached => "cached",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reload {
    Current,
    Direct,
    Legacy,
}
impl Reload {
    pub fn op(self) -> &'static str {
        match self {
            Self::Current => "reload_current",
            Self::Direct => "reload_direct",
            Self::Legacy => "reload",
        }
    }
}

pub fn cache_age(saved: Option<u64>, now: u64) -> String {
    match saved {
        None => "No matching cache · start with latest config first".into(),
        Some(t) => match now.saturating_sub(t) / 60_000 {
            0 => "Cache saved just now".into(),
            n if n < 60 => format!("Cache saved {n} min ago"),
            n if n < 1440 => format!("Cache saved {} h ago", n / 60),
            n => format!("Cache saved {} d ago", n / 1440),
        },
    }
}

pub const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 60;
pub const MIN_REFRESH_INTERVAL_SECS: u64 = 10;
pub const MAX_REFRESH_INTERVAL_SECS: u64 = 86_400;

pub fn validate_refresh_interval_input(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_REFRESH_INTERVAL_SECS);
    }
    let secs = trimmed
        .parse::<u64>()
        .map_err(|_| "Refresh interval must be a whole number of seconds (0 for manual only, or 10-86400).".to_owned())?;
    if secs == 0 || (MIN_REFRESH_INTERVAL_SECS..=MAX_REFRESH_INTERVAL_SECS).contains(&secs) {
        Ok(secs)
    } else {
        Err("Refresh interval must be 0 (manual only) or between 10 and 86400 seconds.".into())
    }
}

pub fn format_interval_short(secs: u64) -> String {
    if secs == 0 {
        "Manual".into()
    } else if secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshState {
    pub route: String,
    pub last_route: Option<String>,
    pub interval_secs: u64,
    pub outcome: String,
    pub revision: String,
    pub detail: String,
    pub last_attempt_ms: u64,
    pub last_applied_ms: u64,
    pub in_progress: bool,
}

impl RefreshState {
    pub fn parse(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            last_route: obj
                .get("last_route")
                .and_then(Value::as_str)
                .map(str::to_owned),
            route: obj
                .get("route")
                .and_then(Value::as_str)
                .unwrap_or("uplink")
                .to_owned(),
            interval_secs: obj
                .get("interval_secs")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_REFRESH_INTERVAL_SECS),
            outcome: obj
                .get("outcome")
                .and_then(Value::as_str)
                .unwrap_or("idle")
                .to_owned(),
            revision: obj
                .get("revision")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            detail: obj
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            last_attempt_ms: obj.get("last_attempt_ms").and_then(Value::as_u64).unwrap_or(0),
            last_applied_ms: obj.get("last_applied_ms").and_then(Value::as_u64).unwrap_or(0),
            in_progress: obj.get("in_progress").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    pub fn outcome_label(&self) -> &'static str {
        if self.in_progress {
            return "Reloading…";
        }
        match self.outcome.as_str() {
            "applied" => "Updated",
            "unchanged" => "Up to date",
            "offline_fallback" => "Offline cache",
            "restart_required" => "Restart needed",
            "failed" => "Refresh failed",
            _ => "Ready",
        }
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.revision.is_empty() {
            parts.push(format!("rev {}", self.revision));
        }
        parts.push(self.outcome_label().to_owned());
        if let Some(route) = self.last_route.as_deref().filter(|r| *r != self.route) {
            parts.push(format!(
                "Last: {}",
                RefreshRouteChoice::from_key(route).short_label()
            ));
        }
        parts.push(RefreshRouteChoice::from_key(&self.route).short_label().to_owned());
        parts.push(format_interval_short(self.interval_secs));
        let ts = if self.last_attempt_ms > 0 {
            self.last_attempt_ms
        } else {
            self.last_applied_ms
        };
        if ts > 0 {
            let hms = format_utc_hms_from_ms(ts);
            let short = hms.split('.').next().unwrap_or(&hms);
            parts.push(format!("{short} UTC"));
        }
        parts.join(" · ")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftSettings {
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub tun_capture: bool,
    #[serde(default)]
    pub mono_font: String,
    #[serde(default)]
    pub renderer: String,
    #[serde(default)]
    pub refresh_route: String,
    #[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u64,
    #[serde(default)]
    pub refresh_retry_secs: u64,
    #[serde(default)]
    pub refresh_after_cached_start: bool,
    #[serde(default)]
    pub mixed: DraftMixed,
}

fn default_refresh_interval_secs() -> u64 {
    DEFAULT_REFRESH_INTERVAL_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftMixed {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_user")]
    pub username: String,
    #[serde(default)]
    pub auth_required: bool,
}

fn default_listen_addr() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    10808
}
fn default_user() -> String {
    "interconn".into()
}

impl Default for DraftMixed {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            port: default_port(),
            allow_lan: false,
            username: default_user(),
            auth_required: false,
        }
    }
}

impl Default for DraftSettings {
    fn default() -> Self {
        Self {
            base: String::new(),
            profile: "blacklist-full".into(),
            mode: "proxy".into(),
            tun_capture: false,
            mono_font: "jetbrains".into(),
            renderer: "auto".into(),
            refresh_route: "current".into(),
            refresh_retry_secs: 0,
            refresh_after_cached_start: true,
            refresh_interval_secs: DEFAULT_REFRESH_INTERVAL_SECS,
            mixed: DraftMixed::default(),
        }
    }
}

#[cfg(test)]
#[test]
fn refresh_route_and_state_round_trip() {
    for choice in RefreshRouteChoice::ALL {
        assert_eq!(RefreshRouteChoice::from_key(choice.key()), choice);
    }
    assert_eq!(RefreshRouteChoice::from_key(""), RefreshRouteChoice::Uplink);
    assert_eq!(RefreshRouteChoice::from_key("unknown"), RefreshRouteChoice::Uplink);
    assert_eq!(validate_refresh_interval_input("").unwrap(), 60);
    assert_eq!(validate_refresh_interval_input("0").unwrap(), 0);
    assert_eq!(validate_refresh_interval_input("300").unwrap(), 300);
    assert!(validate_refresh_interval_input("5").is_err());
    assert!(validate_refresh_interval_input("999999").is_err());
    assert!(validate_refresh_interval_input("abc").is_err());
    assert_eq!(format_interval_short(0), "Manual");
    assert_eq!(format_interval_short(30), "30s");
    assert_eq!(format_interval_short(300), "5m");
    assert_eq!(format_interval_short(3600), "1h");
    let st = RefreshState::parse(&serde_json::json!({
        "route": "system",
        "interval_secs": 300,
        "outcome": "offline_fallback",
        "revision": "0123456789ab",
        "detail": "publisher unreachable",
        "last_attempt_ms": 0,
        "last_applied_ms": 3_661_000,
        "in_progress": false
    }))
    .expect("valid refresh state");
    assert_eq!(st.outcome_label(), "Offline cache");
    let line = st.summary();
    assert!(line.contains("rev 0123456789ab"), "{line}");
    assert!(line.contains("Offline cache"), "{line}");
    assert!(line.contains("System / Policy"), "{line}");
    assert!(line.contains("5m"), "{line}");
    assert!(line.contains("01:01:01 UTC"), "{line}");
    assert!(RefreshState::parse(&serde_json::Value::Null).is_none());
}

#[cfg(test)]
#[test]
fn renderer_choice_round_trips_keys() {
    for choice in RendererChoice::ALL {
        assert_eq!(RendererChoice::from_key(choice.key()), choice);
    }
    assert_eq!(RendererChoice::from_key("software"), RendererChoice::Auto);
    assert_eq!(RendererChoice::from_key("tiny-skia"), RendererChoice::Auto);
    assert_eq!(RendererChoice::from_key("unknown"), RendererChoice::Auto);
}

pub fn validate_mixed_inputs(
    listen_addr: &str,
    port_text: &str,
    allow_lan: bool,
    auth_required: bool,
    username: &str,
    password: &str,
) -> Result<(String, u16, String), String> {
    let addr_raw = listen_addr.trim();
    let addr_str = if addr_raw.is_empty() {
        if allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        }
    } else {
        addr_raw
    };
    let ip: Ipv4Addr = addr_str
        .parse()
        .map_err(|_| "Listen IP must be a valid IPv4 address (e.g. 127.0.0.1 or 0.0.0.0).".to_owned())?;
    if !ip.is_loopback() && !allow_lan {
        return Err("Non-loopback listen IP requires enabling LAN sharing.".into());
    }
    if allow_lan && !auth_required {
        return Err("LAN sharing requires proxy authentication.".into());
    }
    let ptxt = port_text.trim();
    let port: u16 = if ptxt.is_empty() {
        0
    } else {
        ptxt.parse::<u16>()
            .map_err(|_| "Port must be 0 (auto) or 1-65535.".to_owned())?
    };
    let user = if username.trim().is_empty() {
        "interconn".to_owned()
    } else {
        username.trim().to_owned()
    };
    if auth_required {
        if user.len() > 64 || !user.bytes().all(|b| (33..=126).contains(&b) && b != b':') {
            return Err("Proxy username must be 1-64 printable ASCII characters without ':'.".into());
        }
    }
    let pw = password.trim();
    if !pw.is_empty()
        && (pw.len() < 8
            || pw.len() > 128
            || !pw.bytes().all(|b| (33..=126).contains(&b)))
    {
        return Err("Proxy password must be 8-128 printable ASCII characters (or blank to auto-generate/keep).".into());
    }
    Ok((ip.to_string(), port, user))
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec <= 0.5 {
        return "0 B/s".into();
    }
    format!("{}/s", format_bytes(bytes_per_sec as u64))
}

/// Clean axis label without noisy trailing `.0` (e.g. `500 KB/s`, `2.5 MB/s`, `25 KB/s`).
pub fn format_rate_axis(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let fmt_clean = |v: f64, unit: &str| {
        if (v - v.round()).abs() < 0.05 {
            format!("{} {unit}", v.round() as u64)
        } else {
            format!("{v:.1} {unit}")
        }
    };
    if bytes_per_sec >= GB {
        fmt_clean(bytes_per_sec / GB, "GB/s")
    } else if bytes_per_sec >= MB {
        fmt_clean(bytes_per_sec / MB, "MB/s")
    } else if bytes_per_sec >= KB {
        fmt_clean(bytes_per_sec / KB, "KB/s")
    } else {
        format!("{} B/s", bytes_per_sec.round() as u64)
    }
}

pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        let secs = ms / 1000;
        format!("{}m {}s", secs / 60, secs % 60)
    }
}

pub fn format_utc_hms_from_ms(epoch_ms: u64) -> String {
    let total_secs = epoch_ms / 1000;
    let millis = epoch_ms % 1000;
    let secs_of_day = total_secs % 86_400;
    let h = secs_of_day / 3600;
    let m = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;
    format!("{h:02}:{m:02}:{s:02}.{millis:03}")
}

pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn parse_candidates(topology: &Value) -> Vec<UplinkCandidate> {
    topology["candidates"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|c| UplinkCandidate {
                    name: c["name"].as_str().unwrap_or("").to_owned(),
                    index: c["index"].as_u64().unwrap_or(0) as u32,
                    ipv4: c["ipv4"].as_bool().unwrap_or(false),
                    ipv6: c["ipv6"].as_bool().unwrap_or(false),
                    manual: c["manual"].as_bool().unwrap_or(false),
                    carriers: c["carrier"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default(),
                    association_reason: c["association_reason"].as_str().unwrap_or("").to_owned(),
                    ipv4_bind_error: c["ipv4_bind_error"].as_str().unwrap_or("").to_owned(),
                    ipv6_bind_error: c["ipv6_bind_error"].as_str().unwrap_or("").to_owned(),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[test]
fn traffic_snapshot_parses_process_or_null() {
    let raw = serde_json::json!({
        "upload_bytes": 100,
        "download_bytes": 200,
        "active_connections": 2,
        "total_connections": 3,
        "connections": [
            {"id": 1, "dest": "1.1.1.1:443", "route": "direct", "inbound": "tun", "process": "chrome.exe", "up": 10, "down": 20, "elapsed_ms": 500, "state": "active"},
            {"id": 2, "dest": "example.com:443", "route": "hk", "inbound": "socks5", "process": null, "up": 30, "down": 40, "elapsed_ms": 800, "state": "closed"},
            {"id": 3, "dest": "8.8.8.8:443", "route": "direct", "inbound": "tun/udp", "up": 5, "down": 5, "elapsed_ms": 100, "state": "active"}
        ]
    });
    let snap = TrafficSnapshot::parse(&raw).expect("valid snapshot");
    assert_eq!(snap.connections.len(), 3);
    assert_eq!(snap.connections[0].process.as_deref(), Some("chrome.exe"));
    assert_eq!(snap.connections[1].process, None);
    assert_eq!(snap.connections[2].process, None);
    assert_eq!(snap.connections[2].inbound, "tun/udp");
}

#[test]
fn unreferenced_groups_keep_their_id_and_follow_existing_groups() {
    let nodes = SelectorNodes::parse(&serde_json::json!({"groups":{
        "a":{"referenced":false, "selected":{"node":"n"}, "members":[{"node":"n"}]},
        "z":{"selected":{"node":"n"}, "members":[{"node":"n"}]}
    }}));
    let labels: Vec<_> = nodes.ordered().map(|(id, g)| g.label(id)).collect();
    assert_eq!(labels, ["z", "a · Unreferenced"]);
    assert_eq!(nodes.groups["a"].members.len(), 1);
}

/// Runtime evidence only. Unsaved settings and command acknowledgements are not observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardState {
    Checking,
    Unknown,
    Stopped,
    ProxyOnly,
    Capturing,
    Attaching,
    CaptureFailed,
    CaptureUnknown,
    CaptureBlocked,
    ReleasePending,
}

#[test]
fn late_broker_batch_preserves_event_order_and_latest_error() {
    let mut logs = std::collections::VecDeque::new();
    for (ms,name) in [(86400001,"failure"), (86399999,"start"), (86400000,"dial"), (86400000,"tls"), (10,"old")] {
        LogEntry::append(&mut logs, LogEntry::new(ms,LogLevel::Info,"test".into(),name.into(),String::new()),3);
    }
    assert_eq!(logs.iter().map(|e| e.event.as_str()).collect::<Vec<_>>(), ["dial","tls","failure"]);
}

#[test]
fn gui_filter_does_not_discard_diagnostic_evidence() {
    for (level,expected) in [(LogLevel::Off,0),(LogLevel::Error,1),(LogLevel::Debug,2)] {
        let mut logs = std::collections::VecDeque::new();
        for severity in [LogLevel::Debug,LogLevel::Error] {
            LogEntry::append(&mut logs,LogEntry::new(42,severity,"api".into(),"probe".into(),String::new()),500);
        }
        assert_eq!(logs.iter().filter(|e| level.allows(e.level)).count(),expected);
        assert_eq!(logs.len(),2);
    }
}

/// The reply label is never the IPC payload. The original action remains the
/// command sent to the backend and the one used for Retry.
pub fn action_label(action: &str, payload: &Value) -> String {
    if action == "control" {
        if let Some(op @ ("start" | "start_latest" | "start_cached" | "reload_current" | "reload_direct" | "start_wg" | "stop_forward" | "stop_wg" | "stop_all"
            | "restart_capture" | "set_capture_retries" | "configure" | "reload" | "select"))
            = payload["op"].as_str()
        {
            return format!("control.{op}");
        }
    }
    action.to_owned()
}

#[test]
fn control_label_does_not_echo_unknown_operations_or_arguments() {
    let request = serde_json::json!({"op":"configure","proxy_password":"hidden"});
    assert_eq!(action_label("control",&request),"control.configure");
    assert_eq!(action_label("control",&serde_json::json!({"op":"secret"})),"control");
}

#[test]
fn start_and_reload_choices_are_explicit_independent_commands() {
    for (op, expected) in [
        (Launch::Cached.op(), "start_cached"),
        (Launch::Latest.op(), "start_latest"),
        (Reload::Current.op(), "reload_current"),
        (Reload::Direct.op(), "reload_direct"),
        (Reload::Legacy.op(), "reload"),
    ] {
        assert_eq!(op, expected);
        assert_eq!(
            action_label("control", &serde_json::json!({"op":op})),
            format!("control.{op}")
        );
    }
    assert_eq!(Launch::Cached.key(), "cached");
    assert_eq!(Launch::Latest.key(), "latest");
    assert!(cache_age(None, 0).contains("No matching"));
    assert!(cache_age(Some(1), 3_600_001).contains("1 h"));
    assert!(cache_age(Some(100), 10).contains("just now"));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tunnel {
    NotApplicable,
    Blocked,
    Stopped,
    Running,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pending,
    Applied,
    Unchanged,
    Partial,
    Failed,
    Restart,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub verdict: Verdict,
    pub detail: String,
    pub revision: String,
}

#[derive(Debug, Clone)]
pub struct Receipt {
    pub route: Option<Reload>,
    pub time: u64,
    pub since: std::time::Instant,
    pub roles: [Option<Record>; 2],
    pub collapsed: bool,
    pub expanded: bool,
}
