use super::super::{types::LIMIT, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

pub(super) fn private_file(path: &Path, create: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(create).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|_| "private_file_unavailable".into())
}

pub(super) fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|_| "file_unavailable")?;
    let mut data = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| "file_read_failed")?;
    if data.len() as u64 > LIMIT {
        return Err("file_too_large".into());
    }
    Ok(data)
}

pub(super) fn private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|_| "state_directory_failed")?;
    }
    #[cfg(windows)]
    fs::create_dir_all(path).map_err(|_| "state_directory_failed")?;
    let meta = fs::symlink_metadata(path).map_err(|_| "state_directory_failed")?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("unsafe_state_directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("state_directory_requires_0700".into());
        }
    }
    Ok(())
}

pub(super) fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing_parent")?)
        .map_err(|_| "state_write_failed")?;
    file.write_all(data).map_err(|_| "state_write_failed")?;
    file.as_file().sync_all().map_err(|_| "state_sync_failed")?;
    file.persist(path).map_err(|_| "state_replace_failed")?;
    #[cfg(unix)]
    File::open(path.parent().unwrap())
        .and_then(|f| f.sync_all())
        .map_err(|_| "state_sync_failed")?;
    Ok(())
}
