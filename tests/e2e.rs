//! End-to-end tests: run the built binary against fixture crates that
//! depend on real vulnerable versions, with the fixture advisory DB.
//!
//! These need network (crates.io) and a full call-graph build, so they
//! are ignored by default: `cargo test -- --ignored e2e`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new("tests/fixtures").join(name)
}

/// Fetch the fixture's dependencies so their sources are on disk for the
/// call-graph build, then run the binary against it.
fn audit(fixture_name: &str, extra_args: &[&str]) -> (bool, Value) {
    let manifest = fixture(fixture_name).join("Cargo.toml");
    let fetch = Command::new("cargo")
        .args(["fetch", "--manifest-path"])
        .arg(&manifest)
        .status()
        .expect("cargo fetch runs");
    assert!(fetch.success(), "cargo fetch failed for {fixture_name}");

    let binary = env!("CARGO_BIN_EXE_cargo-reach");
    let mut cmd = Command::new(binary);
    cmd.args(["audit", "--manifest-path"])
        .arg(&manifest)
        .args(["--advisory-db", "tests/fixtures", "--json"])
        .args(extra_args);
    let output = cmd.output().expect("cargo-reach runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value =
        serde_json::from_str(&stdout).unwrap_or_else(|_| panic!("not JSON: {stdout}"));
    (output.status.success(), parsed)
}

/// Fetch the patched zstd source into the registry cache, so the
/// fix-diff fallback can diff the vulnerable tree against it.
fn ensure_patched_zstd() {
    let manifest = fixture("patched-zstd").join("Cargo.toml");
    let fetch = Command::new("cargo")
        .args(["fetch", "--manifest-path"])
        .arg(&manifest)
        .status()
        .expect("cargo fetch runs");
    assert!(fetch.success(), "cargo fetch failed for patched-zstd");
}

fn finding<'a>(output: &'a Value, id: &str) -> &'a Value {
    output
        .as_array()
        .expect("output is a JSON array")
        .iter()
        .find(|f| f["advisory"]["id"] == id)
        .unwrap_or_else(|| panic!("no finding for {id} in {output}"))
}

#[test]
#[ignore]
fn e2e_sarif_output() {
    let manifest = fixture("e2e-vuln").join("Cargo.toml");
    let fetch = Command::new("cargo")
        .args(["fetch", "--manifest-path"])
        .arg(&manifest)
        .status()
        .expect("cargo fetch runs");
    assert!(fetch.success(), "cargo fetch failed for e2e-vuln");

    let binary = env!("CARGO_BIN_EXE_cargo-reach");
    let output = Command::new(binary)
        .args(["audit", "--manifest-path"])
        .arg(&manifest)
        .args(["--advisory-db", "tests/fixtures", "--sarif"])
        .output()
        .expect("cargo-reach runs");
    assert!(output.status.success(), "audit exits 0");
    let doc: Value =
        serde_json::from_str(&String::from_utf8_lossy(&output.stdout)).expect("valid SARIF JSON");
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "cargo-reach");
    let result = &doc["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], "RUSTSEC-2021-0003");
    assert_eq!(result["level"], "error");
    let location = &result["locations"][0]["physicalLocation"];
    assert!(
        location["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("src/main.rs"),
        "location names the audited file"
    );
    assert_eq!(location["region"]["startLine"], 5);
}

#[test]
#[ignore]
fn e2e_reachable_smallvec() {
    let (ok, output) = audit("e2e-vuln", &[]);
    assert!(ok, "audit without --deny-reachable exits 0: {output}");
    // The verdict carries the witness chain and the upgrade guidance
    // the JSON output shows for the same finding.
    let found = finding(&output, "RUSTSEC-2021-0003");
    assert_eq!(found["version"], "1.6.0");
    assert_eq!(found["upgrade_to"], "1.6.1");
    let chain = found["verdict"]["Reachable"]["chain"]
        .as_array()
        .expect("reachable verdict carries a chain");
    assert!(
        chain
            .iter()
            .any(|step| step == "smallvec::SmallVec::insert_many"),
        "witness chain names the vulnerable function: {chain:?}"
    );
    assert_eq!(chain.last().unwrap(), "smallvec::SmallVec::insert_many");

    let (denied, _) = audit("e2e-vuln", &["--deny-reachable"]);
    assert!(
        !denied,
        "--deny-reachable exits non-zero on a reachable finding"
    );
}

#[test]
#[ignore]
fn e2e_unreachable_when_function_not_called() {
    let (ok, output) = audit("e2e-clean", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2021-0003");
    assert_eq!(found["version"], "1.6.0");
    assert_eq!(found["verdict"], "Unreachable");
}

#[test]
#[ignore]
fn e2e_unreachable_without_affected_functions() {
    // RUSTSEC-2026-0393 (zstd) names no functions. The fixture calls into
    // zstd, but the fix diff shows the changed functions and none of them
    // is called, so the verdict is a function-level Unreachable instead
    // of the old crate-level Unknown.
    ensure_patched_zstd();
    let (ok, output) = audit("e2e-nofunc", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2026-0393");
    assert_eq!(found["version"], "0.4.9");
    assert_eq!(found["verdict"], "Unreachable");
}

#[test]
#[ignore]
fn e2e_reachable_via_fix_diff() {
    // Same advisory, but the fixture calls zstd::dict::from_continuous,
    // the function the fix diff changes. The verdict improves from
    // Unknown to a function-level Reachable with a witness chain.
    ensure_patched_zstd();
    let (ok, output) = audit("e2e-diff", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2026-0393");
    assert_eq!(found["version"], "0.4.9");
    let chain = found["verdict"]["Reachable"]["chain"]
        .as_array()
        .expect("reachable verdict carries a chain");
    assert!(
        chain
            .iter()
            .any(|step| step == "zstd::dict::from_continuous"),
        "witness chain names the vulnerable function: {chain:?}"
    );
    assert_eq!(chain.last().unwrap(), "zstd::dict::from_continuous");

    let (denied, _) = audit("e2e-diff", &["--deny-reachable"]);
    assert!(
        !denied,
        "--deny-reachable exits non-zero on a reachable finding"
    );
}

#[test]
#[ignore]
fn e2e_unreachable_without_any_call_into_the_crate() {
    // Same advisory, but the fixture never calls into zstd at all.
    let (ok, output) = audit("e2e-nofunc-unused", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2026-0393");
    assert_eq!(found["version"], "0.4.9");
    assert_eq!(found["verdict"], "Unreachable");
}
