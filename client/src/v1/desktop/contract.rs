//! Closed wire inputs; capabilities are constructed only by desktop validation.
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Capture,
    Proxy,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MixedListenerConfig {
    pub listen_addr: String,
    pub port: u16,
    pub allow_lan: bool,
    pub username: String,
    pub auth_required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMixedListener {
    pub(super) bind_ip: Ipv4Addr,
    pub(super) port: u16,
    pub(super) allow_lan: bool,
    pub(super) username: String,
    pub(super) auth_required: bool,
}

/// Path of background config refresh requests to the publisher.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RefreshRoute {
    /// Pinned to the selected uplink via Forward's bound direct outbound:
    /// bypasses TUN capture and the FakeIP resolver.
    #[default]
    Uplink,
    /// OS routing; with TUN capture on this is policy-routed through Forward.
    System,
    /// Plan the publisher connection with the current Forward snapshot, even without TUN.
    Current,
    /// Automatic only: explicit permission for a second, uplink-bound attempt.
    CurrentThenDirect,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartMode {
    #[default]
    Legacy,
    Latest,
    Cached,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub profile: String,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub tun_capture: Option<bool>,
    pub uplink: String,
    #[serde(default = "super::legacy_mixed")]
    pub mixed: MixedListenerConfig,
    /// Path of background config refresh requests (see `v1::refresh`).
    #[serde(default)]
    pub refresh_route: RefreshRoute,
    /// Background config refresh interval in seconds (`0` = manual only,
    /// non-zero must be `10..=86400`; default `60`).
    #[serde(default = "super::default_refresh_interval")]
    pub refresh_interval_secs: u64,
    #[serde(default)]
    pub refresh_after_cached_start: bool,
    /// 0 keeps the normal interval after failure.
    #[serde(default)]
    pub refresh_retry_secs: u64,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    Topology,
    Start,
    StartLatest,
    StartCached,
    StopForward,
    StartWg,
    StopWg,
    StopAll,
    RestartCapture,
    SetCaptureRetries { retries: u8 },
    Configure {
        #[serde(default)]
        start_mode: StartMode,
        preferences: Preferences,
        #[serde(default)]
        proxy_password: Option<String>,
    },
    Select {
        group: String,
        member: super::super::Member,
    },
    Nodes,
    ProxyAccess,
    /// Refresh the profile (and WireGuard config) now instead of at the next period.
    Reload,
    ReloadCurrent,
    ReloadDirect,
}

pub struct Credentials {
    pub(super) base: String,
    pub(super) token: String,
}

pub struct VerifiedPreferences(pub(super) Preferences);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Installation {
    pub base: String,
    pub device: String,
    pub operator_sid: String,
    pub token: Vec<u8>,
    pub password: Vec<u8>,
    pub wg: bool,
    pub port: u16,
    pub preferences: Preferences,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableBrokerStage {
    NativeLock,
    PayloadVerify,
    SidMismatch,
    ParentWatch,
    RuntimeLock,
    PipeCreate,
    PipePoll,
    RecoveryRequired,
    Job,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcessReceipt {
    pub role: String,
    pub pid: u32,
    pub create_time: u64,
    pub image: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeState {
    pub schema: u32,
    pub root_dir: String,
    pub run_id: String,
    pub clean_exit: bool,
    #[serde(default)]
    pub broker: Option<ProcessReceipt>,
    #[serde(default)]
    pub children: Vec<ProcessReceipt>,
    #[serde(default)]
    pub capture_adapter: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedProcess {
    pub alive: bool,
    pub create_time: u64,
    pub image: String,
    pub access_denied: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryItemKind {
    TerminateOwnedProcess,
    StaleExitedProcess,
    RemoveOwnedAdapter,
    ClearRuntimeState,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RecoveryItem {
    pub kind: RecoveryItemKind,
    pub role: String,
    pub label: String,
    pub pid: Option<u32>,
    pub create_time: Option<u64>,
    pub image: Option<String>,
    pub adapter: Option<String>,
    pub requires_elevation: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub needed: bool,
    pub foreign_ignored: bool,
    pub requires_elevation: bool,
    pub run_id: Option<String>,
    pub items: Vec<RecoveryItem>,
    pub summary: String,
    pub preserves: String,
}

// Private to desktop orchestration; not a public pluggable security assertion.
pub(super) trait ControlBackend {
    fn start_forward(&mut self) -> Result<(), String>;
    fn stop_forward(&mut self) -> Result<(), String>;
    fn start_wg(&mut self) -> Result<(), String>;
    fn stop_wg(&mut self) -> Result<(), String>;
    fn wait_wg(&mut self) -> Result<(), String>;
    fn save(&mut self, preferences: &Preferences) -> Result<(), String>;
}
