//! Velumobex composition root: config, bootstrap, and HTTP app wiring.

pub mod auth_artifacts;
pub mod bootstrap;
pub mod config;

pub use auth_artifacts::{ArtifactError, ArtifactService, IssueAuthCode, IssueRefresh, PKCE_S256};
pub use bootstrap::{
    ensure_bootstrapped, force_bootstrap, verify_bootstrap_bearer, BootstrapError,
    BootstrapOutcome, FreshBootstrap, BOOTSTRAP_BEARER_HANDLE, OPS_REALM_NAME,
};
pub use config::{load_config, Config, ConfigError, LogConfig, StoreBackend, StoreConfig};
