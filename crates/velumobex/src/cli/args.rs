//! Clap command tree for the `velumobex` binary.

use crate::cli::client::DEFAULT_BASE_URL;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Velumobex identity provider binary (server + admin CLI).
#[derive(Debug, Parser)]
#[command(name = "velumobex", version, about = "Velumobex identity provider")]
pub struct Cli {
    /// Subcommand to run. Defaults to `serve` when omitted (backward compatible).
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Config file path (used when defaulting to `serve` without a subcommand).
    #[arg(long, global = false)]
    pub config: Option<PathBuf>,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the HTTP server (default when no subcommand is given).
    Serve(ServeArgs),
    /// Check server liveness / bootstrap readiness via `GET /healthz`.
    #[command(name = "bootstrap-status")]
    BootstrapStatus(BootstrapStatusArgs),
    /// Admin API client commands.
    Admin(AdminArgs),
}

/// `velumobex serve` options.
#[derive(Debug, Clone, Parser)]
pub struct ServeArgs {
    /// Path to TOML config file.
    #[arg(long)]
    pub config: Option<PathBuf>,
}

/// `velumobex bootstrap-status` options.
#[derive(Debug, Clone, Parser)]
pub struct BootstrapStatusArgs {
    /// Base URL of the running server.
    #[arg(long, default_value = DEFAULT_BASE_URL, env = "VELUMOBEX_BASE_URL")]
    pub base_url: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// `velumobex admin …`
#[derive(Debug, Parser)]
pub struct AdminArgs {
    #[command(subcommand)]
    pub command: AdminCommand,
}

/// Admin subcommands.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Store a bootstrap bearer for subsequent commands.
    Login(LoginArgs),
    /// Verify the configured bearer against the Admin API.
    Whoami(WhoamiArgs),
    /// Realm create/get.
    Realm(RealmArgs),
    /// User create/get.
    User(UserArgs),
    /// Public client create/get.
    Client(ClientArgs),
}

/// Shared connection/auth flags for admin HTTP commands.
#[derive(Debug, Clone, Parser)]
pub struct AdminConnArgs {
    /// Base URL of the running server.
    #[arg(long, default_value = DEFAULT_BASE_URL, env = "VELUMOBEX_BASE_URL")]
    pub base_url: String,
    /// Bootstrap admin bearer (overrides env and credentials file).
    #[arg(long, env = "VELUMOBEX_ADMIN_BEARER")]
    pub bearer: Option<String>,
    /// Path to credentials file (default: XDG config `velumobex/credentials`).
    #[arg(long)]
    pub credentials_file: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// `velumobex admin login`
#[derive(Debug, Clone, Parser)]
pub struct LoginArgs {
    /// Bootstrap admin bearer to store.
    #[arg(long)]
    pub bearer: String,
    /// Path to write credentials (default: XDG config `velumobex/credentials`).
    #[arg(long)]
    pub credentials_file: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// `velumobex admin whoami`
#[derive(Debug, Clone, Parser)]
pub struct WhoamiArgs {
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin realm …`
#[derive(Debug, Parser)]
pub struct RealmArgs {
    #[command(subcommand)]
    pub command: RealmCommand,
}

/// Realm subcommands.
#[derive(Debug, Subcommand)]
pub enum RealmCommand {
    /// Create a realm.
    Create(RealmCreateArgs),
    /// Get a realm by id.
    Get(RealmGetArgs),
    /// List realms.
    List(RealmListArgs),
}

/// `velumobex admin realm create`
#[derive(Debug, Clone, Parser)]
pub struct RealmCreateArgs {
    /// Realm name (unique).
    #[arg(long)]
    pub name: String,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin realm get`
#[derive(Debug, Clone, Parser)]
pub struct RealmGetArgs {
    /// Realm id (`realm_…`).
    #[arg(long)]
    pub id: String,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin realm list`
#[derive(Debug, Clone, Parser)]
pub struct RealmListArgs {
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin user …`
#[derive(Debug, Parser)]
pub struct UserArgs {
    #[command(subcommand)]
    pub command: UserCommand,
}

/// User subcommands.
#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Create a user with initial password.
    Create(UserCreateArgs),
    /// Get a user by id within a realm.
    Get(UserGetArgs),
    /// List users in a realm.
    List(UserListArgs),
}

/// `velumobex admin user create`
#[derive(Debug, Clone, Parser)]
pub struct UserCreateArgs {
    /// Owning realm id.
    #[arg(long)]
    pub realm: String,
    /// Optional username.
    #[arg(long)]
    pub username: Option<String>,
    /// Optional email.
    #[arg(long)]
    pub email: Option<String>,
    /// Initial password.
    #[arg(long)]
    pub password: String,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin user get`
#[derive(Debug, Clone, Parser)]
pub struct UserGetArgs {
    /// Owning realm id.
    #[arg(long)]
    pub realm: String,
    /// User id (`void_…`).
    #[arg(long)]
    pub id: String,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin user list`
#[derive(Debug, Clone, Parser)]
pub struct UserListArgs {
    /// Owning realm id.
    #[arg(long)]
    pub realm: String,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin client …`
#[derive(Debug, Parser)]
pub struct ClientArgs {
    #[command(subcommand)]
    pub command: ClientCommand,
}

/// Client subcommands.
#[derive(Debug, Subcommand)]
pub enum ClientCommand {
    /// Create a public OAuth client.
    Create(ClientCreateArgs),
    /// Get a client by id within a realm.
    Get(ClientGetArgs),
    /// List clients in a realm.
    List(ClientListArgs),
}

/// `velumobex admin client create`
#[derive(Debug, Clone, Parser)]
pub struct ClientCreateArgs {
    /// Owning realm id.
    #[arg(long)]
    pub realm: String,
    /// Allowed redirect URI (repeatable).
    #[arg(long = "redirect-uri", required = true)]
    pub redirect_uris: Vec<String>,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin client get`
#[derive(Debug, Clone, Parser)]
pub struct ClientGetArgs {
    /// Owning realm id.
    #[arg(long)]
    pub realm: String,
    /// Client id (`client_…`).
    #[arg(long)]
    pub id: String,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}

/// `velumobex admin client list`
#[derive(Debug, Clone, Parser)]
pub struct ClientListArgs {
    /// Owning realm id.
    #[arg(long)]
    pub realm: String,
    #[command(flatten)]
    pub conn: AdminConnArgs,
}
