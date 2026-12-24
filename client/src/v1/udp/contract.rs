//! A token pair belongs to one registration for the lifetime of a Poll.
//! UDP sockets cannot outlive their core control by construction.
use super::{Dial, QuicSniffer, Route, Sniffed, Target, TrafficConn};
use mio::net::{TcpStream, UdpSocket};
use std::{collections::VecDeque, sync::Arc, time::Instant};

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
    pub(super) route: Arc<Route>,
    pub(super) dial: Arc<Dial>,
    pub(super) token: mio::Token,
    pub(super) epoch: Epoch,
    pub(super) flow: Flow,
    pub(super) used: Instant,
    pub(super) traffic: TrafficConn,
    pub(super) writable: bool,
    pub(super) up: VecDeque<Datagram>,
    pub(super) down: VecDeque<Datagram>,
}

pub(super) struct Datagram {
    pub(super) bytes: Vec<u8>,
    pub(super) payload: usize,
}

pub(super) enum Stage {
    Sniffing {
        sniffer: Box<QuicSniffer>,
        deadline: Instant,
    },
    Ready,
    Planning {
        ticket: Arc<()>,
        recheck: bool,
        deadline: Instant,
    },
}
/// A pending re-plan never takes ownership of the live downlink.
pub(super) struct Slot {
    pub(super) original: Target,
    pub(super) hint: Option<Sniffed>,
    pub(super) stage: Stage,
    pub(super) queued: VecDeque<Datagram>,
    pub(super) live: Option<Entry>,
}

pub(super) static QUEUED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Identity snapshots, never serialized. Keeping both references prevents ABA.
#[derive(Clone)]
pub(in crate::v1) struct Epoch {
    pub(in crate::v1) policy: Arc<()>,
    pub(in crate::v1) lease: Option<Arc<()>>,
}
