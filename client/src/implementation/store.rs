use super::super::*;
use super::files::{private_dir, read_bounded, write_atomic};
use fs2::FileExt;
use std::fs::{self, OpenOptions};

// On Unix a concurrent fork can keep the open file description alive until exec.
// Release the lock at the end of the owner's lifetime, not the last inherited fd.
#[cfg(unix)]
impl Drop for LockedStore<'_> {
    fn drop(&mut self) {
        if let Err(error) = FileExt::unlock(&self._lock) {
            eprintln!("could not explicitly release client lock: {error}");
        }
    }
}

impl sealed::Store for LockedStore<'_> {}
impl<'s> LockedStore<'s> {
    pub fn acquire(s: &'s Settings) -> Result<Self> {
        private_dir(&s.document.state_dir)?;
        let path = s.document.state_dir.join("client.lock");
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if path.is_symlink() {
            return Err("unsafe_lock_file".into());
        }
        let f = opts.open(path).map_err(|_| "lock_open_failed")?;
        f.try_lock_exclusive()
            .map_err(|_| "another_client_is_running")?;
        Ok(Self {
            settings: s,
            _lock: f,
        })
    }

    fn read_cached(&self, name: &str) -> Result<Bundle<Verified>> {
        Bundle::decode(&read_bounded(&self.settings.state_dir().join(name))?)?.verify(self.settings)
    }
    pub fn current(&self) -> Result<Bundle<Verified>> {
        self.read_cached("current.json")
    }
    pub fn offline_candidate(&self) -> Result<Bundle<Verified>> {
        self.read_cached(if self.activation_pending() {
            "pending.json"
        } else {
            "current.json"
        })
    }
    pub fn activation_pending(&self) -> bool {
        self.settings.state_dir().join("pending.json").exists()
    }
    pub(super) fn pending(&self, bundle: &Bundle<Verified>) -> Result<()> {
        write_atomic(
            &self.settings.state_dir().join("pending.json"),
            &serde_json::to_vec(&bundle.document).map_err(|_| "bundle_encoding_failed")?,
        )
    }
    pub(super) fn select(&self, bundle: &Bundle<Verified>) -> Result<SelectedRevision> {
        write_atomic(
            &self.settings.state_dir().join("current.json"),
            &serde_json::to_vec(&bundle.document).map_err(|_| "bundle_encoding_failed")?,
        )?;
        match fs::remove_file(self.settings.state_dir().join("pending.json")) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("pending_state_clear_failed".into()),
        }
        Ok(SelectedRevision {
            revision: bundle.revision().into(),
        })
    }
}
impl SelectedRevision {
    pub fn revision(&self) -> &str {
        &self.revision
    }
}

impl Settings {
    /// Atomic snapshot read, available while another process holds the writer lock.
    pub fn status(&self) -> Result<SelectionStatus> {
        let bundle =
            Bundle::decode(&read_bounded(&self.state_dir().join("current.json"))?)?.verify(self)?;
        Ok(SelectionStatus {
            revision: bundle.revision().into(),
            device_id: bundle.device_id().into(),
            activation_pending: self.state_dir().join("pending.json").exists(),
        })
    }
}
