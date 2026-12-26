//! A lease owns one role of one process generation; an old lease cannot
//! detach a replacement even on PID reuse. No public lease constructors.
use super::{Arc, Mutex, Transport};
pub(in crate::v1) struct Network {
    pub(super) name: String,
    pub(super) process: Mutex<Slot>,
    pub(super) wg_epoch: Mutex<Arc<()>>,
    pub(super) ready: std::sync::atomic::AtomicBool,
}
pub(super) struct Process {
    pub(super) helper: std::path::PathBuf,
    pub(super) io: Transport,
    pub(super) owners: Owners,
    pub(super) generation: Arc<()>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::v1) enum Role {
    WireGuard,
    Capture,
}
#[derive(Clone, Copy)]
pub(super) enum Owners {
    One(Role),
    Both,
}
pub(in crate::v1) trait Kind {
    const ROLE: Role;
}
pub(in crate::v1) struct Lease<R: Kind> {
    pub(super) network: Arc<Network>,
    pub(super) generation: Arc<()>,
    pub(super) pid: u32,
    pub(super) marker: std::marker::PhantomData<R>,
}
pub(in crate::v1) enum WireGuard {}
pub(in crate::v1) enum Capture {}

/// Only Vacant allows spawning a new generation. Pending holds no live transport.
pub(super) enum Slot {
    Vacant,
    Active(Process),
    Pending(String),
    // Terminal for this identity. Only a new worker can start a successor.
    Detached,
}

pub(super) enum Disposition {
    Absent,
    Detached,
}
