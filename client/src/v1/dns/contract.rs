//! Runtime-owned DNS state and TLS trust. No deserializable proof state or caller mutation API.
use super::{cache::ResponseCache, fake_ip::FakeIpTable, reverse::ReverseMap};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
};

/// Transport a DoH query rides on. Bootstrap is physical direct, never a proxy fallback.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Via {
    Direct,
    Node(String),
}

/// A concrete DoH endpoint plus the path used to reach it; also the cache partition,
/// so answers obtained through one exit are never served for another.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Upstream {
    pub(super) server: IpAddr,
    pub(super) path: String,
    pub(super) via: Via,
}

pub(in crate::v1) struct DnsRuntime {
    pub(super) fake: Mutex<FakeIpTable>,
    pub(super) cache: Mutex<ResponseCache>,
    pub(super) reverse: Mutex<ReverseMap>,
    pub(super) tls: Arc<rustls::ClientConfig>,
    pub(super) port: u16,
}
