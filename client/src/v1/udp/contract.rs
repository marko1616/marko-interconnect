//! Resources are inseparable from their transport state; neither can be cloned.
use super::{Route, Target};
use std::{
    net::{TcpStream, UdpSocket},
    time::Instant,
};
pub(super) enum Transport {
    Direct(UdpSocket),
    Core {
        socket: UdpSocket,
        control: TcpStream,
    },
}
pub(super) struct Flow {
    pub(super) transport: Transport,
    pub(super) target: Target,
}
pub(super) struct Entry {
    pub(super) route: Route,
    pub(super) original: Target,
    /// Sniffed name the flow was opened with; reused when re-planning later datagrams.
    pub(super) sniffed: Option<super::super::sniff::Sniffed>,
    pub(super) flow: Flow,
    pub(super) used: Instant,
    pub(super) traffic: super::super::diagnostics::TrafficConn,
}
