use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "cargo-reach",
    version,
    about = "Tells you if a vulnerable Rust dependency is actually reachable from your code"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Audit the workspace for reachable vulnerabilities.
    Audit {
        /// Path to the Cargo.toml to audit.
        #[arg(long)]
        manifest_path: Option<PathBuf>,
        /// Emit machine-readable JSON instead of human-readable output.
        #[arg(long)]
        json: bool,
        /// Fail when any reachable vulnerability is found.
        #[arg(long)]
        deny_reachable: bool,
    },
}

fn main() -> ExitCode {
    // Cargo invokes subcommands as `cargo-reach reach <args>`, so drop the
    // extra `reach` when present.
    let mut args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("reach") {
        args.remove(1);
    }

    let cli = Cli::parse_from(args);
    match cli.command {
        Command::Audit { .. } => {
            eprintln!("not implemented yet");
            ExitCode::from(2)
        }
    }
}
