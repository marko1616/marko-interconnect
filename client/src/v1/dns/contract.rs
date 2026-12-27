//! Runtime-owned DNS state and TLS trust. No deserializable proof state or caller mutation API.
use super::{cache::ResponseCache, fake_ip::FakeIpTable};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

/// Process-local identity, never taken from the wire. Clones of an immutable
/// snapshot preserve it; a new publication, dial or selection does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::v1) struct Epoch(pub(super) u64);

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
    pub(super) policy: Epoch,
    pub(super) dial: Epoch,
    pub(super) core: SocketAddr,
    pub(super) server: IpAddr,
    pub(super) path: String,
    pub(super) via: Via,
}

pub(in crate::v1) struct DnsRuntime {
    pub(super) fake: Mutex<FakeIpTable>,
    pub(super) cache: Mutex<ResponseCache>,
    pub(super) pool: super::doh::Pool,
    pub(super) tls: Arc<rustls::ClientConfig>,
    pub(super) port: u16,
}
