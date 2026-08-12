//! Resolve and persist the bootstrap admin bearer for CLI commands.

use crate::cli::error::CliError;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const ENV_BEARER: &str = "VELUMOBEX_ADMIN_BEARER";
const CREDENTIALS_FILE_NAME: &str = "credentials";
const APP_DIR_NAME: &str = "velumobex";

/// On-disk credentials shape (mode `0600` on Unix when written).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsFile {
    /// Bootstrap admin bearer token.
    pub bearer: String,
}

/// Resolves bearer from explicit flag, then env, then credentials file.
///
/// # Errors
///
/// Returns [`CliError::MissingBearer`] when no source provides a non-empty token.
/// Returns IO/parse errors when a credentials file exists but cannot be read.
pub fn resolve_bearer(
    explicit: Option<&str>,
    credentials_path: Option<&Path>,
) -> Result<String, CliError> {
    if let Some(token) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(token.to_owned());
    }
    if let Ok(token) = env::var(ENV_BEARER) {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    let path = credentials_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_credentials_path);
    if !path.exists() {
        return Err(CliError::MissingBearer);
    }
    let file = read_credentials(&path)?;
    let trimmed = file.bearer.trim();
    if trimmed.is_empty() {
        return Err(CliError::MissingBearer);
    }
    Ok(trimmed.to_owned())
}

/// Default credentials path: `$XDG_CONFIG_HOME/velumobex/credentials` or
/// `~/.config/velumobex/credentials`.
#[must_use]
pub fn default_credentials_path() -> PathBuf {
    config_home().join(APP_DIR_NAME).join(CREDENTIALS_FILE_NAME)
}

/// Writes bearer to the credentials file (creates parent dirs; mode `0600` on Unix).
///
/// # Errors
///
/// Returns IO errors when the file or parent directory cannot be written.
pub fn write_credentials(path: &Path, bearer: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = CredentialsFile {
        bearer: bearer.to_owned(),
    };
    let json =
        serde_json::to_string_pretty(&body).map_err(|e| CliError::Credentials(e.to_string()))?;
    write_mode_600(path, json.as_bytes())?;
    Ok(())
}

/// Reads and parses a credentials file.
///
/// # Errors
///
/// Returns IO or parse errors.
pub fn read_credentials(path: &Path) -> Result<CredentialsFile, CliError> {
    let raw = fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|e| CliError::Credentials(e.to_string()))
}

fn config_home() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg);
        }
    }
    home_dir()
        .map(|h| h.join(".config"))
        .unwrap_or_else(|| PathBuf::from(".config"))
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn write_mode_600(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::fs::OpenOptions;
    use std::io::Write;

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};
    use tempfile::TempDir;

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn explicit_wins_over_env_and_file() {
        let _guard = env_lock();
        env::remove_var(ENV_BEARER);
        let dir = TempDir::new().expect("temp");
        let path = dir.path().join("credentials");
        write_credentials(&path, "from-file").expect("write");
        env::set_var(ENV_BEARER, "from-env");
        let token = resolve_bearer(Some("from-flag"), Some(&path)).expect("resolve");
        env::remove_var(ENV_BEARER);
        assert_eq!(token, "from-flag");
    }

    #[test]
    fn env_wins_over_file() {
        let _guard = env_lock();
        let dir = TempDir::new().expect("temp");
        let path = dir.path().join("credentials");
        write_credentials(&path, "from-file").expect("write");
        env::set_var(ENV_BEARER, "from-env");
        let token = resolve_bearer(None, Some(&path)).expect("resolve");
        env::remove_var(ENV_BEARER);
        assert_eq!(token, "from-env");
    }

    #[test]
    fn file_used_when_no_flag_or_env() {
        let _guard = env_lock();
        env::remove_var(ENV_BEARER);
        let dir = TempDir::new().expect("temp");
        let path = dir.path().join("credentials");
        write_credentials(&path, "from-file").expect("write");
        let token = resolve_bearer(None, Some(&path)).expect("resolve");
        assert_eq!(token, "from-file");
    }

    #[test]
    fn missing_all_sources_errors() {
        let _guard = env_lock();
        env::remove_var(ENV_BEARER);
        let dir = TempDir::new().expect("temp");
        let path = dir.path().join("missing");
        let err = resolve_bearer(None, Some(&path)).expect_err("missing");
        assert!(matches!(err, CliError::MissingBearer));
    }
}
