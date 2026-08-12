//! Command dispatch for the CLI (testable without process spawn).

use crate::app;
use crate::cli::args::{
    AdminCommand, AdminConnArgs, BootstrapStatusArgs, Cli, ClientCommand, Command, LoginArgs,
    RealmCommand, ServeArgs, UserCommand, WhoamiArgs,
};
use crate::cli::client::AdminClient;
use crate::cli::credentials::{self, resolve_bearer};
use crate::cli::error::CliError;
use crate::config::load_config;
use clap::Parser;
use serde::Serialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use velumobex_observability::ObservabilityConfig;

/// Successful CLI command result (stdout payload + preferred formatting).
#[derive(Debug, Clone)]
pub struct CommandSuccess {
    /// Human-readable lines (used when `--json` is off).
    pub text: String,
    /// JSON-serializable value (used when `--json` is on, if present).
    pub json: Option<serde_json::Value>,
    /// Whether the invoker requested JSON output.
    pub json_flag: bool,
}

impl CommandSuccess {
    /// Formats stdout for this success.
    #[must_use]
    pub fn render(&self) -> String {
        if self.json_flag {
            self.json
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    serde_json::json!({ "ok": true, "message": self.text.trim() }).to_string()
                })
        } else {
            self.text.clone()
        }
    }
}

/// Outcome of running a CLI command (without process exit).
#[derive(Debug)]
pub enum CommandOutcome {
    /// Command finished successfully.
    Ok(CommandSuccess),
    /// Command failed.
    Err(CliError),
}

impl CommandOutcome {
    /// Process exit code.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Ok(_) => 0,
            Self::Err(e) => e.exit_code(),
        }
    }
}

/// Parses argv-style args and runs the matching command.
///
/// # Errors
///
/// Clap parse failures panic via clap's error handling when using [`Cli::try_parse_from`];
/// this helper returns a [`CommandOutcome`] for business errors only.
pub async fn run_from_iter<I, T>(iter: I) -> CommandOutcome
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(iter) {
        Ok(cli) => run(cli).await,
        Err(err) => {
            let msg = err.to_string();
            if err.use_stderr() {
                CommandOutcome::Err(CliError::Config(msg))
            } else {
                // --help / --version
                CommandOutcome::Ok(CommandSuccess {
                    text: msg,
                    json: None,
                    json_flag: false,
                })
            }
        }
    }
}

/// Runs a fully parsed CLI.
pub async fn run(cli: Cli) -> CommandOutcome {
    let command = cli
        .command
        .unwrap_or(Command::Serve(ServeArgs { config: cli.config }));
    match command {
        Command::Serve(args) => run_serve(args).await,
        Command::BootstrapStatus(args) => run_bootstrap_status(args).await,
        Command::Admin(admin) => run_admin(admin.command).await,
    }
}

async fn run_serve(args: ServeArgs) -> CommandOutcome {
    let config = match load_config(args.config.as_deref()) {
        Ok(c) => c,
        Err(e) => return CommandOutcome::Err(CliError::Config(e.to_string())),
    };

    if std::env::var_os("RUST_LOG").is_none() {
        std::env::set_var("RUST_LOG", &config.log.level);
    }

    if let Err(e) = velumobex_observability::init(ObservabilityConfig::default()) {
        return CommandOutcome::Err(CliError::Serve(format!("observability init: {e}")));
    }

    link_workspace_crates();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    match app::serve(&config, addr).await {
        Ok(()) => CommandOutcome::Ok(CommandSuccess {
            text: String::new(),
            json: None,
            json_flag: false,
        }),
        Err(e) => CommandOutcome::Err(CliError::Serve(e.to_string())),
    }
}

async fn run_bootstrap_status(args: BootstrapStatusArgs) -> CommandOutcome {
    let client = match AdminClient::new(&args.base_url, None) {
        Ok(c) => c,
        Err(e) => return CommandOutcome::Err(e),
    };
    match client.bootstrap_status().await {
        Ok(status) => success_value(args.json, &status, format!("ok={}", status.ok)),
        Err(e) => CommandOutcome::Err(e),
    }
}

async fn run_admin(command: AdminCommand) -> CommandOutcome {
    match command {
        AdminCommand::Login(args) => run_login(args),
        AdminCommand::Whoami(args) => run_whoami(args).await,
        AdminCommand::Realm(args) => match args.command {
            RealmCommand::Create(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client.create_realm(&a.name).await {
                    Ok(r) => success_value(a.conn.json, &r, format!("id={} name={}", r.id, r.name)),
                    Err(e) => CommandOutcome::Err(e),
                }
            }
            RealmCommand::Get(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client.get_realm(&a.id).await {
                    Ok(r) => success_value(a.conn.json, &r, format!("id={} name={}", r.id, r.name)),
                    Err(e) => CommandOutcome::Err(e),
                }
            }
            RealmCommand::List(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client.list_realms().await {
                    Ok(items) => {
                        success_value(a.conn.json, &items, format!("count={}", items.len()))
                    }
                    Err(e) => CommandOutcome::Err(e),
                }
            }
        },
        AdminCommand::User(args) => match args.command {
            UserCommand::Create(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client
                    .create_user(&a.realm, a.username.clone(), a.email.clone(), &a.password)
                    .await
                {
                    Ok(u) => success_value(
                        a.conn.json,
                        &u,
                        format!("id={} realm_id={}", u.id, u.realm_id),
                    ),
                    Err(e) => CommandOutcome::Err(e),
                }
            }
            UserCommand::Get(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client.get_user(&a.realm, &a.id).await {
                    Ok(u) => success_value(
                        a.conn.json,
                        &u,
                        format!("id={} realm_id={}", u.id, u.realm_id),
                    ),
                    Err(e) => CommandOutcome::Err(e),
                }
            }
            UserCommand::List(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client.list_users(&a.realm).await {
                    Ok(items) => {
                        success_value(a.conn.json, &items, format!("count={}", items.len()))
                    }
                    Err(e) => CommandOutcome::Err(e),
                }
            }
        },
        AdminCommand::Client(args) => match args.command {
            ClientCommand::Create(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client
                    .create_client(&a.realm, a.redirect_uris.clone())
                    .await
                {
                    Ok(c) => success_value(
                        a.conn.json,
                        &c,
                        format!("id={} realm_id={} public={}", c.id, c.realm_id, c.public),
                    ),
                    Err(e) => CommandOutcome::Err(e),
                }
            }
            ClientCommand::Get(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client.get_client(&a.realm, &a.id).await {
                    Ok(c) => success_value(
                        a.conn.json,
                        &c,
                        format!("id={} realm_id={} public={}", c.id, c.realm_id, c.public),
                    ),
                    Err(e) => CommandOutcome::Err(e),
                }
            }
            ClientCommand::List(a) => {
                let client = match build_client(&a.conn) {
                    Ok(c) => c,
                    Err(e) => return CommandOutcome::Err(e),
                };
                match client.list_clients(&a.realm).await {
                    Ok(items) => {
                        success_value(a.conn.json, &items, format!("count={}", items.len()))
                    }
                    Err(e) => CommandOutcome::Err(e),
                }
            }
        },
    }
}

fn run_login(args: LoginArgs) -> CommandOutcome {
    let path: PathBuf = args
        .credentials_file
        .unwrap_or_else(credentials::default_credentials_path);
    match credentials::write_credentials(&path, &args.bearer) {
        Ok(()) => {
            let payload = serde_json::json!({
                "ok": true,
                "path": path.display().to_string(),
            });
            success_value(
                args.json,
                &payload,
                format!("wrote credentials to {}", path.display()),
            )
        }
        Err(e) => CommandOutcome::Err(e),
    }
}

async fn run_whoami(args: WhoamiArgs) -> CommandOutcome {
    let client = match build_client(&args.conn) {
        Ok(c) => c,
        Err(e) => return CommandOutcome::Err(e),
    };
    match client.whoami().await {
        Ok(w) => success_value(
            args.conn.json,
            &w,
            format!("authenticated={} auth={}", w.authenticated, w.auth),
        ),
        Err(e) => CommandOutcome::Err(e),
    }
}

fn build_client(conn: &AdminConnArgs) -> Result<AdminClient, CliError> {
    let bearer = resolve_bearer(conn.bearer.as_deref(), conn.credentials_file.as_deref())?;
    AdminClient::new(&conn.base_url, Some(bearer))
}

fn success_value<T: Serialize>(json_flag: bool, value: &T, text: String) -> CommandOutcome {
    let json = match serde_json::to_value(value) {
        Ok(v) => Some(v),
        Err(e) => {
            return CommandOutcome::Err(CliError::ResponseJson(e.to_string()));
        }
    };
    CommandOutcome::Ok(CommandSuccess {
        text: if text.ends_with('\n') {
            text
        } else {
            format!("{text}\n")
        },
        json,
        json_flag,
    })
}

/// Keeps workspace crate edges live under the dependency law.
fn link_workspace_crates() {
    let _ = velumobex_protocol::SESSION_COOKIE;
}
