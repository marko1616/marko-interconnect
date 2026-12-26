//! Portable broker's adapter owner. Control is serialized; data never passes
//! through this lock. The pipe is inherited (no public control listener).
mod contract;
mod release;
#[cfg(all(test, unix))]
mod tests;
use super::wg::Transport;
pub(super) use contract::{Capture, Lease, Network, WireGuard};
use contract::{Kind, Owners, Process, Role, Slot};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    path::Path,
    process::Command,
    sync::{Arc, Mutex, TryLockError},
    time::Duration,
};

const CALL: Duration = Duration::from_secs(60);

impl Kind for WireGuard {
    const ROLE: Role = Role::WireGuard;
}
impl Kind for Capture {
    const ROLE: Role = Role::Capture;
}

impl Network {
    pub(super) fn new() -> Result<Arc<Self>, String> {
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| "adapter randomness unavailable")?;
        Ok(Arc::new(Self {
            name: format!("Interconn-{:032x}", u128::from_be_bytes(nonce)),
            process: Mutex::new(Slot::Vacant),
            wg_epoch: Mutex::new(Arc::new(())),
            ready: AtomicBool::new(false),
        }))
    }
    // A fresh role on the same helper PID must not revive UDP authority.
    pub(super) fn wg_epoch(&self) -> Arc<()> {
        self.wg_epoch.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn revoke_wg(&self) {
        if self.ready.swap(false, Ordering::AcqRel) {
            *self.wg_epoch.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(());
            super::udp::wake_all();
        }
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }
    /// Do not reject parallel requests just because another thread is
    /// checking the process. Stop and replacement revoke before detach.
    pub(super) fn wireguard_ready(&self) -> bool {
        if !self.ready.load(Ordering::Acquire) {
            return false;
        }
        match self.process.try_lock() {
            Ok(mut slot) => {
                let live = slot.active().is_some_and(|p| {
                    matches!(p.owners, Owners::Both | Owners::One(Role::WireGuard))
                        && !p.io.exited()
                });
                if !live {
                    self.revoke_wg();
                }
                live
            }
            Err(TryLockError::WouldBlock) => self.ready.load(Ordering::Acquire),
            Err(TryLockError::Poisoned(_)) => false,
        }
    }
    fn acquire<R: Kind>(
        self: &Arc<Self>,
        exe: &Path,
        request: Value,
        secrets: Vec<String>,
    ) -> Result<(Lease<R>, Value), String> {
        let mut slot = self
            .process
            .lock()
            .map_err(|_| "network owner unavailable")?;
        if slot.active().is_some_and(|p| p.io.exited()) {
            self.revoke_wg();
            slot.retire(self.name());
        } else if matches!(*slot, Slot::Pending(_)) {
            slot.check_release(exe, self.name())?;
        }
        if let Slot::Pending(reason) = &*slot {
            return Err(reason.clone());
        }
        if matches!(*slot, Slot::Detached) {
            return Err("Previous interface detached. A new runtime generation is required.".into());
        }
        let result = if let Some(p) = slot.active() {
            match p.owners {
                Owners::One(other) if other != R::ROLE => (),
                _ => return Err("adapter role already active".into()),
            }
            let reply = p.io.call(&request, CALL)?;
            p.owners = Owners::Both;
            reply
        } else {
            #[cfg(all(test, unix))]
            let mut cmd = {
                // Do not exec a freshly written test script across parallel forks.
                let mut cmd = Command::new("/bin/sh");
                cmd.arg(exe);
                cmd
            };
            #[cfg(not(all(test, unix)))]
            let mut cmd = Command::new(exe);
            cmd.args(["--shared", self.name()]);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000);
            }
            let mut io = Transport::spawn(cmd, secrets, "network")?;
            let reply = match io.call(&request, CALL) {
                Ok(reply) => reply,
                Err(detail) => {
                    drop(io);
                    let _ = slot.check_release(exe, self.name());
                    return Err(detail);
                }
            };
            *slot = Slot::Active(Process {
                helper: exe.to_owned(),
                io,
                owners: Owners::One(R::ROLE),
                generation: Arc::new(()),
            });
            reply
        };
        let p = slot.active().ok_or("network process not started")?;
        if R::ROLE == Role::WireGuard {
            self.ready.store(true, Ordering::Release);
        }
        Ok((
            Lease {
                network: self.clone(),
                generation: p.generation.clone(),
                pid: p.io.pid(),
                marker: std::marker::PhantomData,
            },
            result,
        ))
    }
    pub(super) fn wireguard(
        self: &Arc<Self>,
        exe: &Path,
        spec: &Value,
        up: super::wg::Uplink,
        secrets: Vec<String>,
    ) -> Result<(Lease<WireGuard>, Value), String> {
        self.acquire(exe, json!({"op":"init","spec":spec,"uplink":up}), secrets)
    }
    pub(super) fn capture(
        self: &Arc<Self>,
        exe: &Path,
        config: Value,
    ) -> Result<Lease<Capture>, String> {
        let secrets = super::diagnostics::secrets(&config);
        self.acquire(exe, json!({"op":"capture-start","capture":config}), secrets)
            .map(|(lease, _)| lease)
    }
}

impl<R: Kind> Lease<R> {
    pub(super) fn name(&self) -> &str {
        self.network.name()
    }
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }
    fn matches(&self, p: &Process) -> bool {
        Arc::ptr_eq(&self.generation, &p.generation)
    }
    pub(super) fn exited(&self) -> bool {
        match self.network.process.try_lock() {
            Ok(mut slot) => slot
                .active()
                .is_none_or(|p| !self.matches(p) || p.io.exited()),
            // Never block Forward's accept loop on an endpoint lookup.
            Err(TryLockError::WouldBlock) => false,
            Err(TryLockError::Poisoned(_)) => true,
        }
    }
}
impl Lease<Capture> {
    // Keep re-acquisition serialized with orphan cleanup. An old lease
    // must never ask PnP to remove a replacement with the same alias.
    pub(super) fn reap(self, helper: &Path) -> Result<(), String> {
        let mut slot = self
            .network
            .process
            .lock()
            .map_err(|_| "network owner unavailable")?;
        if let Some(p) = slot.active() {
            if !self.matches(p) || !p.io.exited() {
                return Err("adapter has another live owner; skipped cleanup".into());
            }
            self.network.revoke_wg();
            slot.retire(self.name());
        } else {
            return Err("helper generation already retired; skipped cleanup".into());
        }
        if matches!(*slot, Slot::Pending(_)) {
            super::capture::Capture::remove_adapter(helper, self.name())?;
            slot.check_release(helper, self.name())?;
        }
        Ok(())
    }
}
impl Lease<WireGuard> {
    pub(super) fn reconfigure(
        &mut self,
        spec: &Value,
        up: super::wg::Uplink,
    ) -> Result<Value, String> {
        let mut slot = self
            .network
            .process
            .lock()
            .map_err(|_| "network owner unavailable")?;
        let p = slot
            .active()
            .filter(|p| self.matches(p))
            .ok_or("WG helper has stopped")?;
        self.network.ready.store(false, Ordering::Release);
        let result =
            p.io.call(&json!({"op":"reconfigure","spec":spec,"uplink":up}), CALL);
        if p.io.exited() {
            *self.network.wg_epoch.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(());
            super::udp::wake_all();
        } else {
            self.network.ready.store(true, Ordering::Release);
        }
        result
    }
}
impl<R: Kind> Drop for Lease<R> {
    fn drop(&mut self) {
        let Ok(mut slot) = self.network.process.lock() else {
            return;
        };
        let Some(p) = slot.active().filter(|p| self.matches(p)) else {
            return;
        };
        if R::ROLE == Role::WireGuard {
            self.network.revoke_wg();
        }
        if matches!(p.owners, Owners::Both) && !p.io.exited() {
            let (op, remaining) = match R::ROLE {
                Role::Capture => ("capture-stop", Role::WireGuard),
                Role::WireGuard => ("wg-stop", Role::Capture),
            };
            match p.io.call(&json!({"op":op}), Duration::from_secs(10)) {
                Ok(_) => {
                    p.owners = Owners::One(remaining);
                    return;
                }
                Err(detail) => super::diagnostics::event(
                    "ERROR",
                    "network",
                    "detach.failed",
                    format!("{op}: {detail}; closing inconsistent adapter"),
                ),
            }
        }
        // Final detach or uncertainty about detach: close before a new attach.
        self.network.revoke_wg();
        slot.retire(self.name());
    }
}
