//! Runtime-owned mapping and TLS trust. No deserializable proof state or caller mutation API.
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};
#[derive(Default)]
pub(super) struct Maps {
    pub(super) forward: BTreeMap<(String, bool), IpAddr>,
    pub(super) reverse: BTreeMap<IpAddr, String>,
    pub(super) pools: Vec<(IpAddr, u32)>,
}
pub(in crate::v1) struct DnsRuntime {
    pub(super) maps: Mutex<Maps>,
    pub(super) tls: Arc<rustls::ClientConfig>,
    pub(super) port: u16,
}
