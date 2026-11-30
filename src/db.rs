//! Fetching the RustSec advisory database.
//!
//! Like `cargo audit`, the database is fetched automatically: cloned on
//! first use and updated when the local copy is older than a day, so a
//! plain audit stays fast and offline most of the time. Pass
//! `--advisory-db` to use a different clone, or `--no-fetch` to skip
//! the network and use whatever is already there.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Context, Result};

/// The advisory database remote.
pub const ADVISORY_DB_URL: &str = "https://github.com/rustsec/advisory-db";

/// How long a fetched database counts as fresh. A clone fetched more
/// recently than this is used as-is, with no network.
pub const DB_FETCH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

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

/// Whether the database at `path` needs a fetch: true when it has never
/// been fetched, or the last fetch is at least a day old. The freshness
/// signal is the last fetch time: `.git/FETCH_HEAD`, written by every
/// pull, falling back to `.git/index`, written by a fresh clone's
/// checkout, since a clone writes no FETCH_HEAD.
pub fn db_needs_update(path: &Path, now: SystemTime) -> bool {
    needs_update(last_fetch(path), now)
}

/// The staleness decision, kept pure so it can be unit tested: a missing
/// last-fetch time always fetches, a fresh one skips, a stale one fetches.
fn needs_update(last_fetch: Option<SystemTime>, now: SystemTime) -> bool {
    let Some(last_fetch) = last_fetch else {
        return true;
    };
    now.duration_since(last_fetch).unwrap_or(Duration::ZERO) >= DB_FETCH_INTERVAL
}

/// When the database at `path` was last fetched: the newest mtime of
/// `.git/FETCH_HEAD` and `.git/index`. A pull writes FETCH_HEAD, so it
/// records the last update; a fresh clone writes no FETCH_HEAD, so the
/// index, written by the clone's checkout, stands in for the clone time.
fn last_fetch(path: &Path) -> Option<SystemTime> {
    let git = path.join(".git");
    [git.join("FETCH_HEAD"), git.join("index")]
        .iter()
        .filter_map(|p| p.metadata().and_then(|meta| meta.modified()).ok())
        .max()
}

/// Make sure a usable database exists at `path`: clone it from `remote`
/// when it is missing, and pull the latest advisories when the local
/// copy is older than a day. A fresh copy is used as-is, with no
/// network. An update failure warns and keeps the cached copy: an audit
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
    if !path.join(".git").exists() {
        return Ok(());
    }
    if !db_needs_update(path, SystemTime::now()) {
        return Ok(());
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["pull", "--ff-only"])
        .output();
    if !matches!(output, Ok(output) if output.status.success()) {
        eprintln!("cargo-reach: could not update advisory database, using cached copy");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hours_ago(hours: u64) -> SystemTime {
        SystemTime::now() - Duration::from_secs(hours * 60 * 60)
    }

    #[test]
    fn fresh_clone_skips_fetch() {
        assert!(!needs_update(Some(hours_ago(1)), SystemTime::now()));
        assert!(!needs_update(Some(hours_ago(23)), SystemTime::now()));
    }

    #[test]
    fn stale_clone_fetches() {
        assert!(needs_update(Some(hours_ago(25)), SystemTime::now()));
    }

    #[test]
    fn missing_fetch_time_fetches() {
        assert!(needs_update(None, SystemTime::now()));
    }
}
