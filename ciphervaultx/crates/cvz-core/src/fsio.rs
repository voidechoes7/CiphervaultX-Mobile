use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use tempfile::Builder;

use crate::error::{Result, VaultError};

pub const TMP_PREFIX: &str = ".cvz-tmp-";

/// Atomically write to `dest` via a temporary file in the same directory:
/// write -> flush -> sync_all -> persist (rename) -> fsync parent directory on Unix.
pub fn atomic_write_with<T, F>(dest: &Path, write_fn: F) -> Result<T>
where
    F: FnOnce(&mut File) -> Result<T>,
{
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = Builder::new().prefix(TMP_PREFIX).tempfile_in(parent)?;
    let out = write_fn(tmp.as_file_mut())?;
    tmp.as_file_mut().flush()?;
    tmp.as_file_mut().sync_all()?;
    tmp.persist(dest).map_err(|e| e.error)?;
    sync_dir(parent)?;
    Ok(out)
}

pub fn atomic_write_bytes(dest: &Path, data: &[u8]) -> Result<()> {
    atomic_write_with(dest, |f| {
        f.write_all(data)?;
        Ok(())
    })
}

/// Overwrite a regular file in-place with `0x00` bytes, flush/fsync to disk,
/// and remove it. Strictly refuses symlinks so symlink targets are never wiped.
pub fn secure_wipe_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::InvalidName);
    }
    if !meta.is_file() {
        return Err(VaultError::EntryNotFound);
    }

    let len = meta.len();
    if len > 0 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(0))?;
        let zeros = [0u8; 64 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = (remaining as usize).min(zeros.len());
            file.write_all(&zeros[..chunk])?;
            remaining -= chunk as u64;
        }
        file.flush()?;
        file.sync_all()?;
    }

    fs::remove_file(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = sync_dir(parent);
    }
    Ok(())
}

pub fn is_temp_file_name(name: &str) -> bool {
    name.starts_with(TMP_PREFIX)
}

#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> Result<()> {
    let f = File::open(dir)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
pub fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}
