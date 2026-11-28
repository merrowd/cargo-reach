//! Parsing tests against real advisories.
//!
//! Fixtures are verbatim copies from rustsec/advisory-db (CC0), each with a
//! source comment at the top, plus one hand-written OSV JSON fixture shaped
//! like the OSV record for CVE-2021-25900.

use std::path::Path;

use cargo_reach::advisory::{load_advisory_db, parse_osv_advisory, parse_rustsec_advisory};
use cargo_reach::AffectedFunction;
use semver::VersionReq;

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(Path::new("tests/fixtures").join(rel)).unwrap()
}

fn req(s: &str) -> VersionReq {
    VersionReq::parse(s).unwrap()
}

#[test]
fn smallvec_inline_table_functions() {
    let advisory =
        parse_rustsec_advisory(&fixture("crates/smallvec/RUSTSEC-2021-0003.md")).unwrap();
    assert_eq!(advisory.id, "RUSTSEC-2021-0003");
    assert_eq!(advisory.crate_name, "smallvec");
    assert_eq!(advisory.title, "Buffer overflow in SmallVec::insert_many");
    assert_eq!(advisory.aliases, ["CVE-2021-25900", "GHSA-43w2-9j62-hq99"]);
    assert_eq!(
        advisory.patched,
        [req(">= 0.6.14, < 1.0.0"), req(">= 1.6.1")]
    );
    assert_eq!(advisory.unaffected, [req("< 0.6.3")]);
    assert_eq!(
        advisory.affected_functions,
        [AffectedFunction {
            path: "smallvec::SmallVec::insert_many".to_owned(),
            versions: vec![req(">= 0.6.3, < 0.6.14"), req(">= 1.0.0, < 1.6.1")],
        }]
    );
}

#[test]
fn zstd_safe_subtable_functions() {
    let advisory =
        parse_rustsec_advisory(&fixture("crates/zstd-safe/RUSTSEC-2026-0406.md")).unwrap();
    assert_eq!(advisory.id, "RUSTSEC-2026-0406");
    assert_eq!(advisory.crate_name, "zstd-safe");
    assert_eq!(
        advisory.title,
        "Use-after-free when changing a multithreaded context with an unfinished frame"
    );
    assert!(advisory.aliases.is_empty());
    assert_eq!(advisory.patched, [req("^7.4.0"), req(">= 8.2.0")]);
    assert!(advisory.unaffected.is_empty());
    assert_eq!(advisory.affected_functions.len(), 7);
    // Functions are sorted by path.
    assert_eq!(
        advisory.affected_functions[0],
        AffectedFunction {
            path: "zstd_safe::CCtx::disable_dictionary".to_owned(),
            versions: vec![req("< 7.4.0"), req(">= 8.0.0, < 8.2.0")],
        }
    );
    let load_dictionary = advisory
        .affected_functions
        .iter()
        .find(|f| f.path == "zstd_safe::CCtx::load_dictionary")
        .unwrap();
    assert_eq!(
        load_dictionary.versions,
        vec![req("< 7.4.0"), req(">= 8.0.0, < 8.2.0")]
    );
    assert!(advisory
        .affected_functions
        .iter()
        .any(|f| f.path == "zstd_safe::CCtx::set_parameter"));
}

#[test]
fn zstd_without_affected_table() {
    let advisory = parse_rustsec_advisory(&fixture("crates/zstd/RUSTSEC-2026-0393.md")).unwrap();
    assert_eq!(advisory.id, "RUSTSEC-2026-0393");
    assert_eq!(advisory.crate_name, "zstd");
    assert_eq!(
        advisory.title,
        "Out-of-bounds read when training a dictionary from inconsistent sample sizes"
    );
    assert_eq!(advisory.patched, [req(">= 0.4.10")]);
    assert_eq!(advisory.unaffected, [req("< 0.1.1")]);
    assert!(advisory.affected_functions.is_empty());
}

#[test]
fn osv_json_fixture() {
    let advisory = parse_osv_advisory(&fixture("osv-smallvec.json")).unwrap();
    assert_eq!(advisory.id, "GHSA-43w2-9j62-hq99");
    assert_eq!(advisory.crate_name, "smallvec");
    assert_eq!(advisory.title, "Buffer overflow in SmallVec::insert_many");
    assert_eq!(advisory.aliases, ["CVE-2021-25900"]);
    assert_eq!(advisory.patched, [req(">= 0.6.14"), req(">= 1.6.1")]);
    assert!(advisory.affected_functions.is_empty());
}

#[test]
fn load_advisory_db_reads_fixture_tree() {
    let advisories = load_advisory_db(Path::new("tests/fixtures")).unwrap();
    let mut ids: Vec<_> = advisories.iter().map(|a| a.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "RUSTSEC-2021-0003",
            "RUSTSEC-2021-0145",
            "RUSTSEC-2026-0393",
            "RUSTSEC-2026-0406",
            "RUSTSEC-2026-9998",
            "RUSTSEC-2026-9999"
        ]
    );
}

/// Sanity check against a full local clone of rustsec/advisory-db:
/// `CARGO_REACH_ADVISORY_DB=/path/to/advisory-db cargo test -- --ignored`.
#[test]
#[ignore]
fn load_full_advisory_db() {
    let dir = std::env::var("CARGO_REACH_ADVISORY_DB")
        .expect("set CARGO_REACH_ADVISORY_DB to a cloned advisory-db");
    let advisories = load_advisory_db(Path::new(&dir)).unwrap();
    assert!(
        advisories.len() > 1000,
        "expected over 1000 advisories, got {}",
        advisories.len()
    );
    assert!(
        advisories.iter().any(|a| !a.affected_functions.is_empty()),
        "expected some advisories with affected functions"
    );
}
