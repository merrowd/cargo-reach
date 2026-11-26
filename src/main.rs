use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{anyhow, Context, Result};
use cargo_reach::advisory::load_advisory_db;
use cargo_reach::diff::DiffDeriver;
use cargo_reach::graph::CallGraph;
use cargo_reach::output::{exit_code, print_findings};
use cargo_reach::verdict::assess;
use clap::{Parser, Subcommand};
use semver::Version;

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
        /// Path to a cloned rustsec/advisory-db.
        #[arg(long)]
        advisory_db: Option<PathBuf>,
        /// Emit machine-readable JSON instead of human-readable output.
        #[arg(long)]
        json: bool,
        /// Fail when any reachable vulnerability is found.
        #[arg(long)]
        deny_reachable: bool,
        /// Fetch fix-commit patches from GitHub for advisories with no
        /// affected-function data. Off by default: audits stay offline
        /// unless the user opts in.
        #[arg(long)]
        fetch_fix_diffs: bool,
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
        Command::Audit {
            manifest_path,
            advisory_db,
            json,
            deny_reachable,
            fetch_fix_diffs,
        } => match run_audit(
            manifest_path,
            advisory_db,
            json,
            deny_reachable,
            fetch_fix_diffs,
        ) {
            Ok(code) => ExitCode::from(code as u8),
            Err(err) => {
                eprintln!("cargo-reach: {err:#}");
                ExitCode::from(2)
            }
        },
    }
}

fn run_audit(
    manifest_path: Option<PathBuf>,
    advisory_db: Option<PathBuf>,
    json: bool,
    deny_reachable: bool,
    fetch_fix_diffs: bool,
) -> Result<i32> {
    let manifest_path = manifest_path.unwrap_or_else(|| PathBuf::from("Cargo.toml"));
    let db_path = resolve_advisory_db(advisory_db)?;
    let advisories = load_advisory_db(&db_path).with_context(|| {
        format!(
            "failed to load advisory database from {}",
            db_path.display()
        )
    })?;

    let metadata = cargo_metadata::MetadataCommand::new()
        .manifest_path(&manifest_path)
        .exec()
        .context("failed to run cargo metadata")?;
    let resolved: Vec<(String, Version)> = metadata
        .packages
        .iter()
        .filter(|package| !metadata.workspace_members.contains(&package.id))
        .map(|package| (package.name.clone(), package.version.clone()))
        .collect();

    let graph = CallGraph::build(&manifest_path)?;
    let diffs = DiffDeriver::from_metadata(&metadata, fetch_fix_diffs);
    let findings = assess(&advisories, &resolved, &graph, &diffs);
    print_findings(&findings, json);
    Ok(exit_code(&findings, deny_reachable))
}

fn resolve_advisory_db(arg: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = arg {
        if path.exists() {
            return Ok(path);
        }
        return Err(anyhow!("advisory database not found at {}", path.display()));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let default = PathBuf::from(home).join(".cargo").join("advisory-db");
        if default.exists() {
            return Ok(default);
        }
    }
    Err(anyhow!(
        "no advisory database found; clone https://github.com/rustsec/advisory-db to ~/.cargo/advisory-db or pass --advisory-db <path>"
    ))
}
