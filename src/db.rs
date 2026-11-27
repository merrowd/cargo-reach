//! Fetching the RustSec advisory database.
//!
//! Like `cargo audit`, the database is fetched automatically: cloned on
//! first use and updated on each run, so nobody has to clone it by hand.
//! Pass `--advisory-db` to use a different clone, or `--no-fetch` to skip
//! the network and use whatever is already there.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};

/// The advisory database remote.
pub const ADVISORY_DB_URL: &str = "https://github.com/rustsec/advisory-db";

/// The default database location, `~/.cargo/advisory-db`.
pub fn default_db_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cargo").join("advisory-db"))
}

/// Resolve which database to load: an explicit `--advisory-db` path, or
/// the default, fetched first when needed.
pub fn resolve_db(arg: Option<PathBuf>, fetch: bool) -> Result<PathBuf> {
    if let Some(path) = arg {
        if path.exists() {
            return Ok(path);
        }
        return Err(anyhow!("advisory database not found at {}", path.display()));
    }
    let Some(default) = default_db_path() else {
        return Err(anyhow!(
            "no advisory database found; clone {ADVISORY_DB_URL} to ~/.cargo/advisory-db or pass --advisory-db <path>"
        ));
    };
    if fetch {
        ensure_db(&default, ADVISORY_DB_URL)?;
    } else if !default.exists() {
        return Err(anyhow!(
            "no advisory database found; run without --no-fetch to fetch it, clone {ADVISORY_DB_URL} to ~/.cargo/advisory-db, or pass --advisory-db <path>"
        ));
    }
    Ok(default)
}

/// Make sure a usable database exists at `path`: clone it from `remote`
/// when it is missing, and pull the latest advisories when it is already
/// there. An update failure warns and keeps the cached copy: an audit
/// against a slightly stale database is better than no audit when offline.
pub fn ensure_db(path: &Path, remote: &str) -> Result<()> {
    if !path.exists() {
        let output = Command::new("git")
            .args(["clone", "--depth", "1", remote])
            .arg(path)
            .output();
        match output {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(_) => {
                return Err(anyhow!(
                    "failed to fetch advisory database from {remote}; clone it to {} manually or pass --advisory-db <path>",
                    path.display()
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(anyhow!(
                    "git is not installed; clone {remote} to {} manually or pass --advisory-db <path>",
                    path.display()
                ));
            }
            Err(err) => return Err(err).context("failed to run git clone"),
        }
    }
    if path.join(".git").exists() {
        let output = Command::new("git")
            .arg("-C")
            .arg(path)
            .args(["pull", "--ff-only"])
            .output();
        if !matches!(output, Ok(output) if output.status.success()) {
            eprintln!("cargo-reach: could not update advisory database, using cached copy");
        }
    }
    Ok(())
}
