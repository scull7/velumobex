//! Admin CLI as a thin HTTP client of the Admin API.

mod args;
mod client;
mod credentials;
mod error;
mod run;

pub use args::{
    AdminArgs, AdminCommand, AdminConnArgs, BootstrapStatusArgs, Cli, ClientArgs, ClientCommand,
    ClientCreateArgs, ClientGetArgs, Command, LoginArgs, RealmArgs, RealmCommand, RealmCreateArgs,
    RealmGetArgs, ServeArgs, UserArgs, UserCommand, UserCreateArgs, UserGetArgs, WhoamiArgs,
};
pub use client::{AdminClient, BootstrapStatus, Whoami, DEFAULT_BASE_URL};
pub use credentials::{
    default_credentials_path, read_credentials, resolve_bearer, write_credentials, CredentialsFile,
};
pub use error::CliError;
pub use run::{run, run_from_iter, CommandOutcome, CommandSuccess};
