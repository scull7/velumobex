//! Velumobex binary entrypoint (server + admin CLI).

use clap::Parser;
use std::io::Write;
use velumobex::cli::{run, Cli, CommandOutcome};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match run(cli).await {
        CommandOutcome::Ok(success) => {
            let out = success.render();
            if !out.is_empty() {
                print!("{out}");
                let _ = std::io::stdout().flush();
            }
            std::process::exit(0);
        }
        CommandOutcome::Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(err.exit_code());
        }
    }
}
