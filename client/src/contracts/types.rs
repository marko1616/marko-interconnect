//! Data/state declarations only. No method bodies or concrete algorithms.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs::File, marker::PhantomData, path::PathBuf, process::Child};

pub const CORE_VERSION: &str = "1.14.12";
pub(super) const LIMIT: u64 = 8 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Debug, PartialEq, Eq)]
pub enum ClientError {
    AuthenticationRevoked,
    HttpStatus(u16),
    Code(&'static str),
    Detail(String),
}

/// Untrusted settings DTO, never an authority to execute a core or contact a server.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsDocument {
    pub server: String,
    pub device_id: String,
    pub key_file: PathBuf,
    pub sing_box: PathBuf,
    pub state_dir: PathBuf,
    #[serde(default = "super::implementation::settings::default_poll")]
    pub poll_seconds: u64,
}

/// HTTPS/path/poll validated configuration. No Deserialize or mutable dereference.
pub struct Settings {
    pub(super) document: SettingsDocument,
}
pub struct Credential {
    pub(super) token: String,
}
pub struct HttpSource<'a> {
    pub(super) settings: &'a Settings,
    pub(super) credential: Credential,
}

/// Wire/disk data carries no validation evidence.
#[derive(Deserialize, Serialize, Clone)]
pub struct BundleDocument {
    pub version: u32,
    pub device_id: String,
    pub revision: String,
    pub policy: Value,
    pub profile: Value,
}
pub struct Received;
pub struct ContractChecked;
pub struct Verified;
pub struct Bundle<S> {
    pub(super) document: BundleDocument,
    pub(super) state: PhantomData<S>,
}
pub struct CanonicalBundle {
    pub(super) bundle: Bundle<ContractChecked>,
    pub(super) bytes: Vec<u8>,
}
pub struct CanonicalJsonSha256;

/// A live exclusive file lock is owned, not remembered as a boolean.
pub struct LockedStore<'a> {
    pub(super) settings: &'a Settings,
    pub(super) _lock: File,
}
pub struct CheckedCore {
    pub(super) executable: PathBuf,
}
pub(super) struct ManagedChild(pub(super) Child);

pub struct Staged;
pub struct Pending;
pub struct Running {
    pub(super) child: ManagedChild,
}
pub struct Active {
    pub(super) child: ManagedChild,
}

/// Borrowed guards prevent a staged/running revision outliving its lock or core proof.
pub struct Revision<'a, S> {
    pub(super) store: &'a LockedStore<'a>,
    pub(super) core: &'a CheckedCore,
    pub(super) bundle: Bundle<Verified>,
    pub(super) path: PathBuf,
    pub(super) state: S,
}
pub struct SelectedRevision {
    pub(super) revision: String,
}

#[derive(Serialize)]
pub struct SelectionStatus {
    pub revision: String,
    pub device_id: String,
    pub activation_pending: bool,
}
