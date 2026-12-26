//! Final-owner barrier. Keep the slot lock through process teardown and the
//! read-only probe, never through a manual recovery or a data-plane operation.
use super::contract::Disposition;
use super::{Command, Duration, Network, Path, Process, Slot, TryLockError};
use std::process::Stdio;

impl Slot {
    pub(super) fn active(&mut self) -> Option<&mut Process> {
        match self {
            Self::Active(p) => Some(p),
            _ => None,
        }
    }

    pub(super) fn retire(&mut self, name: &str) {
        let Self::Active(process) = std::mem::replace(self, Self::Vacant) else {
            unreachable!("only an active owner can retire")
        };
        let helper = process.helper;
        drop(process.io);
        let _ = self.check_release(&helper, name);
    }

    pub(super) fn check_release(&mut self, helper: &Path, name: &str) -> Result<(), String> {
        match probe(helper, name) {
            Ok(Disposition::Detached) => {
                *self = Self::Detached;
                crate::v1::diagnostics::event("WARN","network","release.detached",
                    format!("{name}: Windows retains a Down interface without PnP or IP configuration. Retiring this adapter identity."));
                Ok(())
            }
            Ok(Disposition::Absent) => {
                *self = Self::Vacant;
                Ok(())
            }
            Err(reason) => {
                let detail = format!("Adapter release not confirmed for {name}: {reason}. Stop both roles and run Settings > Recover.");
                crate::v1::diagnostics::event(
                    "ERROR",
                    "network",
                    "release.unconfirmed",
                    detail.clone(),
                );
                *self = Self::Pending(detail.clone());
                Err(detail)
            }
        }
    }
}

impl Network {
    pub(in crate::v1) fn detached(&self) -> bool {
        self.process
            .try_lock()
            .is_ok_and(|slot| matches!(*slot, Slot::Detached))
    }
    pub(in crate::v1) fn recheck_pending(&self, helper: &Path) -> Result<(), String> {
        let mut slot = self
            .process
            .lock()
            .map_err(|_| "Network owner unavailable")?;
        if matches!(*slot, Slot::Pending(_)) {
            slot.check_release(helper, self.name())?;
        }
        Ok(())
    }
    // A cached phase or process receipt is not proof of an active owner.
    pub(in crate::v1) fn capture_alive(&self, pid: u32) -> bool {
        self.process.try_lock().is_ok_and(|mut slot| {
            slot.active().is_some_and(|p| {
                p.io.pid() == pid
                    && matches!(
                        p.owners,
                        super::Owners::Both | super::Owners::One(super::Role::Capture)
                    )
                    && !p.io.exited()
            })
        })
    }

    pub(in crate::v1) fn release_error(&self) -> Option<String> {
        match self.process.try_lock() {
            Ok(slot) => match &*slot {
                Slot::Pending(detail) => Some(detail.clone()),
                _ => None,
            },
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(_)) => Some("Network owner unavailable".into()),
        }
    }
}

fn probe(helper: &Path, name: &str) -> Result<Disposition, String> {
    #[cfg(all(test, unix))]
    let mut cmd = {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(helper);
        cmd
    };
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(helper);
        cmd.creation_flags(0x08000000);
        cmd
    };
    let child = cmd
        .args(["--verify-release", name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start read-only adapter check: {e}"))?;
    let out = crate::v1::desktop::probe::collect(child, Duration::from_secs(4))?;
    if out.status.success() && out.stdout == b"detached\n" {
        return Ok(Disposition::Detached);
    }
    if !out.status.success() || out.stdout != b"released\n" {
        let reason = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "verify-release ({}): {}",
            out.status,
            reason.trim().chars().take(512).collect::<String>()
        ));
    }
    Ok(Disposition::Absent)
}
