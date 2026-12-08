//! Closed wire inputs; capabilities are constructed only by desktop validation.
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Capture,
    Proxy,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub profile: String,
    pub mode: Mode,
    pub uplink: String,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    Topology,
    Start,
    StopForward,
    StartWg,
    StopWg,
    StopAll,
    Configure {
        preferences: Preferences,
    },
    Select {
        group: String,
        member: super::super::Member,
    },
    Nodes,
    ProxyAccess,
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
