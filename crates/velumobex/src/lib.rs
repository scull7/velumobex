//! Velumobex composition root: config, bootstrap, HTTP app, and admin CLI client.

pub mod app;
pub mod bootstrap;
pub mod cli;
pub mod config;

pub use app::{
    app, open_store, prepare_admin_state, prepare_app_state, run_bootstrap_step, serve,
    serve_ephemeral, ServeError,
};
pub use bootstrap::{
    ensure_bootstrapped, force_bootstrap, verify_bootstrap_bearer, BootstrapError,
    BootstrapOutcome, FreshBootstrap, BOOTSTRAP_BEARER_HANDLE, OPS_REALM_NAME,
};
pub use cli::{
    run as run_cli, run_from_iter, AdminClient, BootstrapStatus, Cli, CliError, CommandOutcome,
    CommandSuccess, Whoami, DEFAULT_BASE_URL,
};
pub use config::{load_config, Config, ConfigError, LogConfig, StoreBackend, StoreConfig};
pub use velumobex_protocol::{
    ArtifactError, ArtifactService, ExchangeAuthCode, IssueAuthCode, IssueRefresh, PKCE_S256,
};
