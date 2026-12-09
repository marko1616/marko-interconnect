//! Files under the portable root are opened with the GUI parent's token, never
//! with the broker's elevated token. This also applies to rotation and cleanup.
use marko_windows_selector_pipe::UserFiles;
use std::{
    io,
    path::{Path, PathBuf},
};

/// Owns the lock for the complete lifetime of the write/clear capability.
pub(super) struct RuntimeFiles {
    _lock: std::fs::File,
    user: UserFiles,
    path: PathBuf,
    run_id: String,
}
impl RuntimeFiles {
    pub(super) fn acquire(data: &Path, user: UserFiles, run_id: &str) -> io::Result<Self> {
        let lock = user.run(|| {
            let lock = std::fs::File::open(data.join("runtime.lock"))?;
            fs2::FileExt::try_lock_exclusive(&lock)?;
            Ok(lock)
        })?;
        Ok(Self {
            _lock: lock,
            user,
            path: data.join("runtime-state.json"),
            run_id: run_id.into(),
        })
    }

    pub(super) fn write(&self, state: &super::RuntimeState) -> io::Result<()> {
        if state.run_id != self.run_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "runtime receipt owner mismatch",
            ));
        }
        self.user.run(|| {
            let file = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
            serde_json::to_writer(file.as_file(), state)?;
            file.as_file().sync_data()?;
            file.persist(&self.path).map_err(|e| e.error)?;
            Ok(())
        })
    }

    pub(super) fn clear(&self) -> io::Result<()> {
        self.user.run(|| {
            let Some(current) = read(&self.path)? else {
                return Ok(());
            };
            if current.run_id != self.run_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "runtime receipt belongs to a different run",
                ));
            }
            std::fs::remove_file(&self.path)
        })
    }
}

pub(super) fn read(path: &Path) -> io::Result<Option<super::RuntimeState>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_lock_owner_and_wrong_run_cannot_change_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        std::fs::File::create(data.join("runtime.lock")).unwrap();
        let user = UserFiles::from_parent(std::process::id()).unwrap();
        let a = RuntimeFiles::acquire(data, user.clone(), "run-a").unwrap();
        let mut state = super::super::RuntimeState {
            schema: 1,
            root_dir: data.to_string_lossy().into_owned(),
            run_id: "run-a".into(),
            clean_exit: false,
            broker: None,
            children: vec![],
            capture_adapter: None,
        };
        a.write(&state).unwrap();
        let path = data.join("runtime-state.json");
        let before = std::fs::read(&path).unwrap();
        assert!(RuntimeFiles::acquire(data, user.clone(), "run-b").is_err());
        state.run_id = "run-b".into();
        assert!(a.write(&state).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(a);
        let b = RuntimeFiles::acquire(data, user, "run-b").unwrap();
        assert!(b.clear().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        b.write(&state).unwrap();
        b.clear().unwrap();
        assert!(!path.exists());
    }
}
