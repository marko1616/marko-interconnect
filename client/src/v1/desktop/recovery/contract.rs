use super::OrphanTarget;

/// Untrusted observation, never removal authority.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub(in crate::v1::desktop) struct Inspection {
    pub ok: bool,
    pub name: String,
    pub elevated: bool,
    pub wintun_count: usize,
    pub exact_lookup: String,
    pub stage: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub instance_id: String,
}

/// Only a new elevated inspection can construct this; never deserialize it.
pub(in crate::v1::desktop) struct Verified(pub(super) OrphanTarget);
