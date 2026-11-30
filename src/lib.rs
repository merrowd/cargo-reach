//! Tells you if a vulnerable Rust dependency is actually reachable from your code.
//!
//! A vulnerability is only worth dropping everything for if your code can
//! actually reach the vulnerable function. cargo-reach loads advisories,
//! builds a call graph from your crate to its dependencies, and reports a
//! verdict per advisory: reachable (with a witness chain), unreachable, or
//! unknown.

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

pub mod advisory;
pub mod db;
pub mod diff;
pub mod graph;
pub mod output;
pub mod sarif;
pub mod severity;
pub mod verdict;

pub use severity::Severity;

/// One vulnerability affecting one crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// Advisory id, e.g. `RUSTSEC-2021-0003` or a CVE/GHSA id for OSV input.
    pub id: String,
    /// Name of the affected crate.
    pub crate_name: String,
    /// Short human-readable title.
    pub title: String,
    /// Version requirements that contain the fix.
    pub patched: Vec<VersionReq>,
    /// Version requirements known to be unaffected.
    pub unaffected: Vec<VersionReq>,
    /// Vulnerable functions, when the advisory names them. Empty when the
    /// advisory covers the whole crate rather than specific functions.
    pub affected_functions: Vec<AffectedFunction>,
    /// Other ids for the same issue, e.g. CVE and GHSA ids.
    pub aliases: Vec<String>,
    /// Links from the advisory: its own URL first, then its references.
    /// A fix-commit URL here is what the diff fallback fetches.
    pub references: Vec<String>,
    /// Qualitative severity from the advisory's CVSS vector, when it
    /// carries one. None means the advisory names no severity, not that
    /// the issue is harmless.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

/// One function an advisory marks as vulnerable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedFunction {
    /// Fully qualified path, e.g. `foo::bar::baz`.
    pub path: String,
    /// Vulnerable version requirements for this function.
    pub versions: Vec<VersionReq>,
}

/// Whether a vulnerable function can be reached from the audited crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    /// Reachable. `chain` is the call path from the crate root to the
    /// vulnerable function, most recent call last.
    Reachable { chain: Vec<String> },
    /// Proven unreachable from the audited code.
    Unreachable,
    /// Could not be decided, e.g. dynamic dispatch or an unanalysable
    /// dependency hid the call path.
    Unknown { reason: String },
}

/// One advisory applied to one resolved dependency version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub advisory: Advisory,
    pub version: Version,
    pub verdict: Verdict,
    /// The smallest version that fixes the advisory, from the
    /// advisory's `patched` requirements. None when no fixed version
    /// is named.
    pub upgrade_to: Option<Version>,
}
