use std::path::PathBuf;
use std::process::ExitCode;

use anstream::ColorChoice;
use anyhow::{Context, Result};
use cargo_reach::advisory::load_advisory_db;
use cargo_reach::db::resolve_db;
use cargo_reach::diff::DiffDeriver;
use cargo_reach::graph::CallGraph;
use cargo_reach::output::{exit_code, print_findings};
use cargo_reach::sarif::format_sarif;
use cargo_reach::verdict::assess;
use clap::{Parser, Subcommand, ValueEnum};

/// When to color the human-readable output: auto (only on a terminal),
/// always, or never. JSON and SARIF output are never colored.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum ColorArg {
    #[default]
    Auto,
    Always,
    Never,
}

impl ColorArg {
    fn choice(self) -> ColorChoice {
        match self {
            ColorArg::Auto => ColorChoice::Auto,
            ColorArg::Always => ColorChoice::Always,
            ColorArg::Never => ColorChoice::Never,
        }
    }
}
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
        /// Skip fetching the advisory database. Uses whatever is already
        /// in ~/.cargo/advisory-db, or the --advisory-db path.
        #[arg(long)]
        no_fetch: bool,
        /// Emit machine-readable JSON instead of human-readable output.
        #[arg(long)]
        json: bool,
        /// Emit SARIF 2.1.0 instead of human-readable output.
        #[arg(long, conflicts_with = "json")]
        sarif: bool,
        /// Fail when any reachable vulnerability is found.
        #[arg(long)]
        deny_reachable: bool,
        /// Fetch fix-commit patches from GitHub for advisories with no
        /// affected-function data. Off by default: audits stay offline
        /// unless the user opts in.
        #[arg(long)]
        fetch_fix_diffs: bool,
        /// When to color the human-readable output.
        #[arg(long, value_enum, default_value_t = ColorArg::Auto)]
        color: ColorArg,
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
            no_fetch,
            json,
            sarif,
            deny_reachable,
            fetch_fix_diffs,
            color,
        } => match run_audit(AuditOptions {
            manifest_path,
            advisory_db,
            no_fetch,
            json,
            sarif,
            deny_reachable,
            fetch_fix_diffs,
            color: color.choice(),
        }) {
            Ok(code) => ExitCode::from(code as u8),
            Err(err) => {
                eprintln!("cargo-reach: {err:#}");
                ExitCode::from(2)
            }
        },
    }
}

struct AuditOptions {
    manifest_path: Option<PathBuf>,
    advisory_db: Option<PathBuf>,
    no_fetch: bool,
    json: bool,
    sarif: bool,
    deny_reachable: bool,
    fetch_fix_diffs: bool,
    color: ColorChoice,
}

fn run_audit(opts: AuditOptions) -> Result<i32> {
    let manifest_path = opts
        .manifest_path
        .unwrap_or_else(|| PathBuf::from("Cargo.toml"));
    let db_path = resolve_db(opts.advisory_db, !opts.no_fetch)?;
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

    let graph = CallGraph::build_with_metadata(&metadata)?;
    let diffs = DiffDeriver::from_metadata(&metadata, opts.fetch_fix_diffs);
    let findings = assess(&advisories, &resolved, &graph, &diffs);
    if opts.sarif {
        // Call-site paths are relative to the audited workspace.
        let workspace_root = std::fs::canonicalize(&manifest_path)
            .ok()
            .and_then(|abs| abs.parent().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("."));
        println!("{}", format_sarif(&findings, &graph, &workspace_root));
    } else {
        print_findings(&findings, opts.json, opts.color);
    }
    Ok(exit_code(&findings, opts.deny_reachable))
}
