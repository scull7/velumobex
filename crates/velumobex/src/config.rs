//! TOML configuration with `VELUMOBEX_*` environment overrides.

use serde::Deserialize;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

const DEFAULT_PUBLIC_BASE_URL: &str = "http://127.0.0.1:8080";
const DEFAULT_DATA_DIR: &str = "./data";
const DEFAULT_SQLITE_PATH: &str = "./data/velumobex.db";
const DEFAULT_LOG_LEVEL: &str = "info";

/// Errors loading or validating process configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Config file could not be read.
    #[error("failed to read config file {path}: {source}")]
    ReadFile {
        /// Path that failed.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },

    /// TOML was invalid.
    #[error("invalid TOML in config file {path}: {source}")]
    ParseToml {
        /// Path that failed.
        path: PathBuf,
        /// Underlying parse error.
        #[source]
        source: toml::de::Error,
    },

    /// A required field was missing or invalid after merge.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Resolved process configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Public base URL used as issuer prefix and external identity.
    pub public_base_url: String,
    /// Root directory for keys and local data.
    pub data_dir: PathBuf,
    /// Durable store settings.
    pub store: StoreConfig,
    /// Logging settings.
    pub log: LogConfig,
}

/// Durable store backend settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreConfig {
    /// Selected backend.
    pub backend: StoreBackend,
    /// SQLite database file path (used when backend is SQLite).
    pub sqlite_path: PathBuf,
}

/// Supported store backends for Slice 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreBackend {
    /// Local SQLite file.
    Sqlite,
}

/// Logging configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// Default log level when `RUST_LOG` is unset.
    pub level: String,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    public_base_url: Option<String>,
    data_dir: Option<PathBuf>,
    store: Option<FileStoreConfig>,
    log: Option<FileLogConfig>,
}

#[derive(Debug, Default, Deserialize)]
struct FileStoreConfig {
    backend: Option<String>,
    sqlite_path: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
struct FileLogConfig {
    level: Option<String>,
}

/// Loads configuration from optional file path, then applies env overrides.
///
/// Search order for the file path:
/// 1. Explicit `path` argument
/// 2. `--config` / `--config=` CLI flag
/// 3. `VELUMOBEX_CONFIG` environment variable
///
/// Missing file is allowed only when no path was requested; defaults apply.
///
/// # Errors
///
/// Returns [`ConfigError`] when the file is unreadable, TOML is invalid, or a
/// required value cannot be resolved.
pub fn load_config(path: Option<&Path>) -> Result<Config, ConfigError> {
    let resolved_path = path
        .map(Path::to_path_buf)
        .or_else(config_path_from_cli_or_env);
    let file = match resolved_path.as_deref() {
        Some(p) => read_file_config(p)?,
        None => FileConfig::default(),
    };
    let merged = apply_env_overrides(file);
    finalize(merged)
}

/// Builds the default configuration (no file, no env). Useful in tests.
#[must_use]
pub fn default_config() -> Config {
    Config {
        public_base_url: DEFAULT_PUBLIC_BASE_URL.to_owned(),
        data_dir: PathBuf::from(DEFAULT_DATA_DIR),
        store: StoreConfig {
            backend: StoreBackend::Sqlite,
            sqlite_path: PathBuf::from(DEFAULT_SQLITE_PATH),
        },
        log: LogConfig {
            level: DEFAULT_LOG_LEVEL.to_owned(),
        },
    }
}

fn config_path_from_cli_or_env() -> Option<PathBuf> {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" {
            return args.next().map(PathBuf::from);
        }
        if let Some(rest) = arg.strip_prefix("--config=") {
            return Some(PathBuf::from(rest));
        }
    }
    env::var_os("VELUMOBEX_CONFIG").map(PathBuf::from)
}

fn read_file_config(path: &Path) -> Result<FileConfig, ConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str(&raw).map_err(|source| ConfigError::ParseToml {
        path: path.to_path_buf(),
        source,
    })
}

fn apply_env_overrides(mut file: FileConfig) -> FileConfig {
    if let Ok(v) = env::var("VELUMOBEX_PUBLIC_BASE_URL") {
        file.public_base_url = Some(v);
    }
    if let Ok(v) = env::var("VELUMOBEX_DATA_DIR") {
        file.data_dir = Some(PathBuf::from(v));
    }

    let mut store = file.store.unwrap_or_default();
    if let Ok(v) = env::var("VELUMOBEX_STORE_BACKEND") {
        store.backend = Some(v);
    }
    if let Ok(v) = env::var("VELUMOBEX_STORE_SQLITE_PATH") {
        store.sqlite_path = Some(PathBuf::from(v));
    }
    file.store = Some(store);

    let mut log = file.log.unwrap_or_default();
    if let Ok(v) = env::var("VELUMOBEX_LOG_LEVEL") {
        log.level = Some(v);
    }
    file.log = Some(log);

    file
}

fn finalize(file: FileConfig) -> Result<Config, ConfigError> {
    let public_base_url = file
        .public_base_url
        .unwrap_or_else(|| DEFAULT_PUBLIC_BASE_URL.to_owned());
    if public_base_url.trim().is_empty() {
        return Err(ConfigError::Invalid(
            "public_base_url must not be empty".into(),
        ));
    }

    let data_dir = file
        .data_dir
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
    if data_dir.as_os_str().is_empty() {
        return Err(ConfigError::Invalid("data_dir must not be empty".into()));
    }

    let store_file = file.store.unwrap_or_default();
    let backend = parse_backend(store_file.backend.as_deref())?;
    let sqlite_path = store_file
        .sqlite_path
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SQLITE_PATH));
    if matches!(backend, StoreBackend::Sqlite) && sqlite_path.as_os_str().is_empty() {
        return Err(ConfigError::Invalid(
            "store.sqlite_path must not be empty for sqlite backend".into(),
        ));
    }

    let log_file = file.log.unwrap_or_default();
    let level = log_file
        .level
        .unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_owned());
    if level.trim().is_empty() {
        return Err(ConfigError::Invalid("log.level must not be empty".into()));
    }

    Ok(Config {
        public_base_url,
        data_dir,
        store: StoreConfig {
            backend,
            sqlite_path,
        },
        log: LogConfig { level },
    })
}

fn parse_backend(raw: Option<&str>) -> Result<StoreBackend, ConfigError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("sqlite") => Ok(StoreBackend::Sqlite),
        Some(other) => Err(ConfigError::Invalid(format!(
            "unsupported store.backend `{other}` (slice 1 supports `sqlite` only)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};
    use tempfile::NamedTempFile;

    /// Serializes env-mutating tests in this module.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn clear_velumobex_env() {
        for key in [
            "VELUMOBEX_CONFIG",
            "VELUMOBEX_PUBLIC_BASE_URL",
            "VELUMOBEX_DATA_DIR",
            "VELUMOBEX_STORE_BACKEND",
            "VELUMOBEX_STORE_SQLITE_PATH",
            "VELUMOBEX_LOG_LEVEL",
        ] {
            env::remove_var(key);
        }
    }

    #[test]
    fn defaults_when_no_file() {
        let _guard = env_lock();
        clear_velumobex_env();
        let cfg = load_config(None).expect("defaults");
        assert_eq!(cfg, default_config());
    }

    #[test]
    fn loads_toml_file() {
        let _guard = env_lock();
        clear_velumobex_env();

        let mut file = NamedTempFile::new().expect("temp");
        write!(
            file,
            r#"
public_base_url = "http://example.test:9000"
data_dir = "/var/lib/velumobex"

[store]
backend = "sqlite"
sqlite_path = "/var/lib/velumobex/db.sqlite"

[log]
level = "debug"
"#
        )
        .expect("write");

        let cfg = load_config(Some(file.path())).expect("load");
        assert_eq!(cfg.public_base_url, "http://example.test:9000");
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/velumobex"));
        assert_eq!(cfg.store.backend, StoreBackend::Sqlite);
        assert_eq!(
            cfg.store.sqlite_path,
            PathBuf::from("/var/lib/velumobex/db.sqlite")
        );
        assert_eq!(cfg.log.level, "debug");
    }

    #[test]
    fn env_overrides_file() {
        let _guard = env_lock();
        clear_velumobex_env();

        let mut file = NamedTempFile::new().expect("temp");
        write!(
            file,
            r#"
public_base_url = "http://from-file"
data_dir = "./from-file"

[store]
sqlite_path = "./from-file.db"

[log]
level = "warn"
"#
        )
        .expect("write");

        env::set_var("VELUMOBEX_PUBLIC_BASE_URL", "http://from-env");
        env::set_var("VELUMOBEX_DATA_DIR", "./from-env");
        env::set_var("VELUMOBEX_STORE_SQLITE_PATH", "./from-env.db");
        env::set_var("VELUMOBEX_LOG_LEVEL", "error");

        let cfg = load_config(Some(file.path())).expect("load");
        clear_velumobex_env();

        assert_eq!(cfg.public_base_url, "http://from-env");
        assert_eq!(cfg.data_dir, PathBuf::from("./from-env"));
        assert_eq!(cfg.store.sqlite_path, PathBuf::from("./from-env.db"));
        assert_eq!(cfg.log.level, "error");
    }

    #[test]
    fn rejects_unknown_backend() {
        let _guard = env_lock();
        clear_velumobex_env();

        let mut file = NamedTempFile::new().expect("temp");
        write!(
            file,
            r#"
[store]
backend = "redis"
"#
        )
        .expect("write");

        let err = load_config(Some(file.path())).expect_err("backend");
        assert!(matches!(err, ConfigError::Invalid(_)));
    }
}
