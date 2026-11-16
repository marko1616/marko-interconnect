use super::super::*;
use super::files::{private_dir, write_atomic};
use std::io::Write;

impl Prepare for LockedStore<'_> {
    fn stage<'a>(
        &'a self,
        core: &'a CheckedCore,
        bundle: Bundle<Verified>,
    ) -> Result<Revision<'a, Staged>> {
        // Device identity is a runtime value, not a claim made by the type parameter.
        if bundle.device_id() != self.settings.device_id() {
            return Err("bundle_contract_mismatch".into());
        }
        let dir = self.settings.state_dir().join(bundle.revision());
        private_dir(&dir)?;
        let path = dir.join("config.json");
        let bytes = serde_json::to_vec_pretty(&bundle.document.profile)
            .map_err(|_| "profile_encoding_failed")?;
        let mut candidate =
            tempfile::NamedTempFile::new_in(&dir).map_err(|_| "candidate_write_failed")?;
        candidate
            .write_all(&bytes)
            .map_err(|_| "candidate_write_failed")?;
        core.check(candidate.path())?;
        write_atomic(&path, &bytes)?;
        write_atomic(
            &dir.join("bundle.json"),
            &serde_json::to_vec(&bundle.document).map_err(|_| "bundle_encoding_failed")?,
        )?;
        Ok(Revision {
            store: self,
            core,
            bundle,
            path,
            state: Staged,
        })
    }
}
impl sealed::Phase for Revision<'_, Staged> {}
impl sealed::Phase for Revision<'_, Pending> {}
impl sealed::Phase for Revision<'_, Running> {}
impl<'a> Arm<'a> for Revision<'a, Staged> {
    fn arm(self) -> Result<Revision<'a, Pending>> {
        self.store.pending(&self.bundle)?;
        Ok(Revision {
            store: self.store,
            core: self.core,
            bundle: self.bundle,
            path: self.path,
            state: Pending,
        })
    }
}
impl<'a> Start<'a> for Revision<'a, Pending> {
    fn start(self) -> Result<Revision<'a, Running>> {
        let child = self.core.start(&self.path)?;
        Ok(Revision {
            store: self.store,
            core: self.core,
            bundle: self.bundle,
            path: self.path,
            state: Running { child },
        })
    }
}
impl<'a> Confirm<'a> for Revision<'a, Running> {
    fn confirm(self) -> Result<Revision<'a, Active>> {
        self.store.select(&self.bundle)?;
        Ok(Revision {
            store: self.store,
            core: self.core,
            bundle: self.bundle,
            path: self.path,
            state: Active {
                child: self.state.child,
            },
        })
    }
}
impl SelectWithoutStart for Revision<'_, Staged> {
    fn select_without_start(self) -> Result<SelectedRevision> {
        self.store.select(&self.bundle)
    }
}
impl<S> Revision<'_, S> {
    pub fn revision(&self) -> &str {
        self.bundle.revision()
    }
}
impl Revision<'_, Active> {
    pub fn ensure_alive(&mut self) -> Result<()> {
        if self
            .state
            .child
            .0
            .try_wait()
            .map_err(|_| "core_wait_failed")?
            .is_some()
        {
            return Err("core_exited; OS isolation is not provided".into());
        }
        Ok(())
    }
    pub fn stop(self) {
        drop(self);
    }
}
