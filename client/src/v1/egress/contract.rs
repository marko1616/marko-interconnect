//! Raw observations and the opaque live-binding capability. Constructors live in egress.rs.
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::v1) struct UplinkFamilies {
    pub(super) ipv4: bool,
    pub(super) ipv6: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    pub(super) name: String,
    pub(super) index: u32,
    pub(super) guid: String,
    pub(super) ipv4: bool,
    pub(super) ipv6: bool,
}
#[cfg(windows)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub(super) interface: String,
    pub(super) helper: std::path::PathBuf,
}

// Only the native probe constructor creates a Binding. Saved settings are not evidence.
pub(in crate::v1) struct Binding {
    pub(super) helper: std::path::PathBuf,
    pub(super) observed: Observation,
    pub(super) portable_wg: Option<std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>>,
}
#[derive(Deserialize, Serialize)]
pub(super) struct WgStatus {
    pub(super) egress: Observation,
    pub(super) prefixes: Vec<String>,
}
