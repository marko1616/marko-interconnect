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
    pub(super) flow: Flow,
    pub(super) used: Instant,
    pub(super) traffic: super::super::diagnostics::TrafficConn,
}
