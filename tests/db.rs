//! Fetching the advisory database: clone on first use, pull on later runs,
//! against a local git remote so no network is needed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use cargo_reach::db::{ensure_db, resolve_db};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("cargo-reach-db-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-C"])
        .arg(dir)
        .args(args)
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed in {}", dir.display());
}

fn commit_file(dir: &Path, name: &str, contents: &str) {
    let path = dir.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, contents).unwrap();
    git(dir, &["add", name]);
    git(dir, &["commit", "-qm", name]);
}

fn make_remote(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q"]);
    git(dir, &["config", "user.email", "test@example.com"]);
    git(dir, &["config", "user.name", "test"]);
    commit_file(dir, "crates/demo/RUSTSEC-2000-0001.md", "first");
    dir.to_path_buf()
}

#[test]
fn clones_missing_database() {
    let base = tmpdir("clone");
    let remote = make_remote(&base.join("remote"));
    let dest = base.join("db");
    ensure_db(&dest, remote.to_str().unwrap()).unwrap();
    assert!(dest.join("crates/demo/RUSTSEC-2000-0001.md").exists());
    assert!(dest.join(".git").exists());
}

#[test]
fn updates_existing_clone() {
    let base = tmpdir("update");
    let remote = make_remote(&base.join("remote"));
    let dest = base.join("db");
    ensure_db(&dest, remote.to_str().unwrap()).unwrap();
    commit_file(&remote, "crates/demo/RUSTSEC-2000-0002.md", "second");
    // The clone was just fetched, so the second call would skip the
    // pull. Backdate the last fetch so it counts as stale.
    backdate_fetch_head(&dest);
    ensure_db(&dest, remote.to_str().unwrap()).unwrap();
    assert!(dest.join("crates/demo/RUSTSEC-2000-0002.md").exists());
}

/// Pretend the last fetch happened two days ago, by backdating both
/// files the freshness check reads: `.git/FETCH_HEAD`, written by a
/// pull, and `.git/index`, written by a fresh clone's checkout.
fn backdate_fetch_head(db: &Path) {
    for name in ["FETCH_HEAD", "index"] {
        let status = Command::new("touch")
            .args(["-d", "2 days ago"])
            .arg(db.join(".git").join(name))
            .status()
            .expect("touch runs");
        assert!(status.success());
    }
}

#[test]
fn skips_update_when_fresh() {
    let base = tmpdir("fresh");
    let remote = make_remote(&base.join("remote"));
    let dest = base.join("db");
    ensure_db(&dest, remote.to_str().unwrap()).unwrap();
    commit_file(&remote, "crates/demo/RUSTSEC-2000-0002.md", "second");
    ensure_db(&dest, remote.to_str().unwrap()).unwrap();
    assert!(!dest.join("crates/demo/RUSTSEC-2000-0002.md").exists());
}

#[test]
fn failed_update_keeps_cached_copy() {
    let base = tmpdir("stale");
    let remote = make_remote(&base.join("remote"));
    let dest = base.join("db");
    ensure_db(&dest, remote.to_str().unwrap()).unwrap();
    fs::remove_dir_all(&remote).unwrap();
    // Backdate the last fetch so the second call tries the pull
    // (and fails) instead of skipping it as fresh.
    backdate_fetch_head(&dest);
    ensure_db(&dest, remote.to_str().unwrap()).unwrap();
    assert!(dest.join("crates/demo/RUSTSEC-2000-0001.md").exists());
}

#[test]
fn explicit_path_resolution() {
    let base = tmpdir("resolve");
    let existing = base.join("db");
    fs::create_dir_all(&existing).unwrap();
    assert_eq!(resolve_db(Some(existing.clone()), true).unwrap(), existing);
    let missing = base.join("nope");
    assert!(resolve_db(Some(missing), true).is_err());
}
