//! Per-realm signing key material written under `data_dir/keys`.

use crate::error::AdminError;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use velumobex_domain::KeyId;

/// Writes a 32-byte private seed to `data_dir/keys/{key_id}.seed` (mode `0600` on Unix).
///
/// # Errors
///
/// Returns IO failures from directory or file creation.
pub fn write_private_seed(
    data_dir: &Path,
    key_id: &KeyId,
    seed: &[u8; 32],
) -> Result<PathBuf, AdminError> {
    let keys_dir = data_dir.join("keys");
    fs::create_dir_all(&keys_dir)?;
    let path = keys_dir.join(format!("{}.seed", key_id.as_str()));
    write_mode_600(&path, seed)?;
    Ok(path)
}

fn write_mode_600(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
