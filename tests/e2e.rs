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

/// Fetch a fixture's dependencies so their sources are on disk.
fn fetch_deps(fixture_name: &str) {
    let manifest = fixture(fixture_name).join("Cargo.toml");
    let fetch = Command::new("cargo")
        .args(["fetch", "--manifest-path"])
        .arg(&manifest)
        .status()
        .expect("cargo fetch runs");
    assert!(fetch.success(), "cargo fetch failed for {fixture_name}");
}

/// Run the binary with human-readable output (no --json), capturing
/// stdout. `envs` sets extra environment variables for the child;
/// NO_COLOR, CLICOLOR and CLICOLOR_FORCE are removed first so the
/// color decision does not depend on the ambient environment.
fn audit_human(fixture_name: &str, extra_args: &[&str], envs: &[(&str, &str)]) -> (bool, String) {
    fetch_deps(fixture_name);
    let manifest = fixture(fixture_name).join("Cargo.toml");
    let binary = env!("CARGO_BIN_EXE_cargo-reach");
    let mut cmd = Command::new(binary);
    cmd.args(["audit", "--manifest-path"])
        .arg(&manifest)
        .args(["--advisory-db", "tests/fixtures"])
        .args(extra_args)
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let output = cmd.output().expect("cargo-reach runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// Run the binary with stdout attached to a pty, via `script`, and
/// capture what it prints. The pty turns \n into \r\n, so assertions
/// use substrings, not whole lines.
fn audit_tty(fixture_name: &str, extra_args: &[&str], envs: &[(&str, &str)]) -> String {
    fetch_deps(fixture_name);
    let manifest = fixture(fixture_name).join("Cargo.toml");
    let binary = env!("CARGO_BIN_EXE_cargo-reach");
    let extra = if extra_args.is_empty() {
        String::new()
    } else {
        format!(" {}", extra_args.join(" "))
    };
    let command = format!(
        "{binary} audit --manifest-path {} --advisory-db tests/fixtures{extra}",
        manifest.display(),
    );
    let mut cmd = Command::new("script");
    cmd.args(["-qec", &command, "/dev/null"])
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let output = cmd.output().expect("script runs");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

const ESC: &str = "\x1b[";

#[test]
#[ignore]
fn e2e_human_output_is_colored_on_a_tty() {
    let out = audit_tty("e2e-sorted", &[], &[("TERM", "xterm")]);
    assert!(
        out.contains("\u{1b}[1m\u{1b}[31mreachable\u{1b}[0m"),
        "reachable is red bold on a tty: {out}"
    );
    assert!(
        out.contains("\u{1b}[33munknown\u{1b}[0m"),
        "unknown is yellow on a tty: {out}"
    );
    assert!(
        out.contains("\u{1b}[32munreachable\u{1b}[0m"),
        "unreachable is green on a tty: {out}"
    );
}

#[test]
#[ignore]
fn e2e_human_output_is_plain_when_piped() {
    let (_, out) = audit_human("e2e-sorted", &[], &[("TERM", "xterm")]);
    assert!(!out.contains(ESC), "piped output has no color codes: {out}");
}

#[test]
#[ignore]
fn e2e_no_color_disables_color_on_a_tty() {
    let out = audit_tty("e2e-sorted", &[], &[("TERM", "xterm"), ("NO_COLOR", "1")]);
    assert!(!out.contains(ESC), "NO_COLOR disables color: {out}");
}

#[test]
#[ignore]
fn e2e_term_dumb_disables_color_on_a_tty() {
    let out = audit_tty("e2e-sorted", &[], &[("TERM", "dumb")]);
    assert!(!out.contains(ESC), "TERM=dumb disables color: {out}");
}

#[test]
#[ignore]
fn e2e_color_always_forces_color_when_piped() {
    let (_, out) = audit_human("e2e-sorted", &["--color", "always"], &[("TERM", "xterm")]);
    assert!(
        out.contains("\u{1b}[1m\u{1b}[31mreachable\u{1b}[0m"),
        "--color always colors even piped: {out}"
    );
}

#[test]
#[ignore]
fn e2e_color_never_disables_color_on_a_tty() {
    let out = audit_tty("e2e-sorted", &["--color", "never"], &[("TERM", "xterm")]);
    assert!(!out.contains(ESC), "--color never disables color: {out}");
}

#[test]
#[ignore]
fn e2e_machine_output_is_never_colored() {
    let (_, json) = audit_human("e2e-sorted", &["--color", "always", "--json"], &[]);
    assert!(!json.contains(ESC), "--json stays uncolored: {json}");
    let parsed: Value = serde_json::from_str(&json).expect("valid JSON");
    assert!(parsed.is_array());

    fetch_deps("e2e-sorted");
    let manifest = fixture("e2e-sorted").join("Cargo.toml");
    let binary = env!("CARGO_BIN_EXE_cargo-reach");
    let output = Command::new(binary)
        .args(["audit", "--manifest-path"])
        .arg(&manifest)
        .args([
            "--advisory-db",
            "tests/fixtures",
            "--sarif",
            "--color",
            "always",
        ])
        .output()
        .expect("cargo-reach runs");
    let sarif = String::from_utf8_lossy(&output.stdout);
    assert!(!sarif.contains(ESC), "--sarif stays uncolored: {sarif}");
    let doc: Value = serde_json::from_str(&sarif).expect("valid SARIF JSON");
    assert_eq!(doc["version"], "2.1.0");
}

#[test]
#[ignore]
fn e2e_std_constructors_do_not_taint() {
    // The fixture only calls standard library constructors and helpers
    // (Vec::new, Arc::new, Path::new, is_empty, push), none of which
    // can call itoa::Buffer::new, so the advisory is Unreachable.
    // Before the std allowlist this was Unknown.
    let (ok, output) = audit("e2e-stdnew", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2026-9999");
    assert_eq!(found["version"], "1.0.11");
    assert_eq!(found["verdict"], "Unreachable");
}

#[test]
#[ignore]
fn e2e_std_module_functions_do_not_taint() {
    // The fixture only calls std::fs::read, std::fs::write and
    // str::trim, none of which can call itoa::Buffer::read or
    // itoa::Buffer::write, so the advisory is Unreachable.
    let (ok, output) = audit("e2e-stdnew", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2026-9998");
    assert_eq!(found["version"], "1.0.11");
    assert_eq!(found["verdict"], "Unreachable");
}

#[test]
#[ignore]
fn e2e_shadowed_std_type_stays_unknown() {
    // The fixture defines its own `struct Vec`, so `Vec::new()` there
    // is not the standard library constructor and must stay Unknown.
    let (ok, output) = audit("e2e-shadowed", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2026-9999");
    assert_eq!(found["version"], "1.0.11");
    assert!(
        found["verdict"].get("Unknown").is_some(),
        "shadowed Vec::new stays Unknown: {}",
        found["verdict"]
    );
}

#[test]
#[ignore]
fn e2e_custom_allocator_keeps_arc_unknown() {
    // The fixture defines a custom global allocator, so Arc::new can
    // run user code through it and must stay Unknown, even though
    // Vec::new in the same fixture is still known-pure.
    let (ok, output) = audit("e2e-allocator", &[]);
    assert!(ok, "audit exits 0: {output}");
    let found = finding(&output, "RUSTSEC-2026-9999");
    assert_eq!(found["version"], "1.0.11");
    assert!(
        found["verdict"].get("Unknown").is_some(),
        "Arc::new under a custom allocator stays Unknown: {}",
        found["verdict"]
    );
    // fs::read allocates through the custom allocator too, so the
    // read/write advisory stays Unknown as well.
    let found = finding(&output, "RUSTSEC-2026-9998");
    assert_eq!(found["version"], "1.0.11");
    assert!(
        found["verdict"].get("Unknown").is_some(),
        "fs::read under a custom allocator stays Unknown: {}",
        found["verdict"]
    );
}

#[test]
#[ignore]
fn e2e_findings_sorted_by_importance() {
    let (ok, output) = audit("e2e-sorted", &[]);
    assert!(ok, "audit exits 0: {output}");
    let ids: Vec<&str> = output
        .as_array()
        .expect("output is a JSON array")
        .iter()
        .map(|f| f["advisory"]["id"].as_str().expect("id is a string"))
        .collect();
    assert_eq!(
        ids,
        [
            "RUSTSEC-2021-0003",
            "RUSTSEC-2021-0145",
            "RUSTSEC-2026-0393"
        ]
    );
    let verdicts: Vec<&str> = output
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            if f["verdict"].is_string() {
                f["verdict"].as_str().unwrap()
            } else {
                f["verdict"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .next()
                    .unwrap()
                    .as_str()
            }
        })
        .collect();
    assert_eq!(verdicts, ["Reachable", "Unknown", "Unreachable"]);
}
