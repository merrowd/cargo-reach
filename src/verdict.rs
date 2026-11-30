//! Reachability verdicts: one per advisory that applies to a resolved version.
//!
//! A resolved version that matches `patched` or `unaffected` is not
//! vulnerable and produces no finding. Otherwise the call graph decides:
//! reachable when any named vulnerable function is reachable, unreachable
//! only when every named function is provably unreachable, unknown when
//! the graph cannot decide. An advisory with no function data first
//! tries to derive the vulnerable functions from the fix diff, and only
//! falls back to crate-level reachability, which can only prove
//! unreachability, never reachability of a specific function.

use semver::{Comparator, Version};

use crate::diff::DiffDeriver;
use crate::graph::{CallGraph, Reachability};
use crate::{Advisory, AffectedFunction, Finding, Verdict};

/// Reason reported when an advisory names no vulnerable functions.
const NO_FUNCTION_DATA: &str = "advisory has no affected function data";

/// Assess each advisory against the resolved dependency versions.
///
/// `resolved` is the (crate name, version) pairs from `cargo metadata`,
/// excluding workspace members. Only advisories whose crate is in
/// `resolved` and whose version is not patched or unaffected produce a
/// finding. `diffs` supplies fix-diff derivation for advisories with no
/// function data.
pub fn assess(
    advisories: &[Advisory],
    resolved: &[(String, Version)],
    graph: &CallGraph,
    diffs: &DiffDeriver,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    for advisory in advisories {
        let Some((_, version)) = resolved
            .iter()
            .find(|(name, _)| name == &advisory.crate_name)
        else {
            continue;
        };
        if advisory.patched.iter().any(|req| req.matches(version))
            || advisory.unaffected.iter().any(|req| req.matches(version))
        {
            continue;
        }

        let verdict = if advisory.affected_functions.is_empty() {
            let derived = diffs.derive(advisory, version);
            if derived.is_empty() {
                crate_level_verdict(advisory, graph)
            } else {
                let functions: Vec<AffectedFunction> = derived
                    .into_iter()
                    .map(|path| AffectedFunction {
                        path,
                        versions: Vec::new(),
                    })
                    .collect();
                function_level_verdict(&functions, version, graph)
            }
        } else {
            function_level_verdict(&advisory.affected_functions, version, graph)
        };

        match verdict {
            Some(verdict) => findings.push(Finding {
                advisory: advisory.clone(),
                version: version.clone(),
                verdict,
                upgrade_to: minimal_fixed_version(&advisory.patched, version),
            }),
            // No named function is vulnerable at this version.
            None => continue,
        }
    }

    sort_findings(&mut findings);
    findings
}

/// Sort findings by importance: reachable first, then unknown, then
/// unreachable. Within a verdict group the order is by advisory id, so
/// the output is stable no matter what order the advisories were
/// discovered in. Severity is shown per finding but does not change
/// the order.
pub(crate) fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        verdict_rank(&a.verdict)
            .cmp(&verdict_rank(&b.verdict))
            .then_with(|| a.advisory.id.cmp(&b.advisory.id))
    });
}

fn verdict_rank(verdict: &Verdict) -> u8 {
    match verdict {
        Verdict::Reachable { .. } => 0,
        Verdict::Unknown { .. } => 1,
        Verdict::Unreachable => 2,
    }
}

/// The smallest version that fixes the advisory for `current`: the
/// minimum over the `patched` requirements of the smallest version
/// satisfying each requirement and newer than `current`. None when no
/// patched requirement names a fixed version.
fn minimal_fixed_version(patched: &[semver::VersionReq], current: &Version) -> Option<Version> {
    patched
        .iter()
        .filter_map(|req| minimal_satisfying(req, current))
        .min()
}

/// The smallest version satisfying `req` that is newer than `current`.
/// The lower bound of each comparator is the smallest version it
/// allows; the smallest version satisfying all of them is the largest
/// of those bounds. When that bound is not newer than `current`, the
/// smallest newer version is `current` with its patch bumped, which is
/// also the answer when the requirement names no lower bound at all.
fn minimal_satisfying(req: &semver::VersionReq, current: &Version) -> Option<Version> {
    let mut candidate: Option<Version> = None;
    for comparator in &req.comparators {
        if let Some(lower) = comparator_lower_bound(comparator) {
            candidate = Some(match candidate {
                None => lower,
                Some(prev) => prev.max(lower),
            });
        }
    }
    let mut candidate = candidate.unwrap_or_else(|| bump_patch(current));
    if candidate <= *current {
        candidate = bump_patch(current);
    }
    if !req.matches(&candidate) {
        return None;
    }
    Some(candidate)
}

/// `version` with its patch bumped and any pre-release dropped: the
/// smallest release strictly newer than `version`.
fn bump_patch(version: &Version) -> Version {
    let mut next = version.clone();
    next.pre = semver::Prerelease::EMPTY;
    next.patch += 1;
    next
}

/// The smallest version one comparator allows. Comparators with only
/// an upper bound (`<`, `<=`) name no minimum.
fn comparator_lower_bound(comparator: &Comparator) -> Option<Version> {
    use semver::Op;
    let base = Version {
        major: comparator.major,
        minor: comparator.minor.unwrap_or(0),
        patch: comparator.patch.unwrap_or(0),
        pre: comparator.pre.clone(),
        build: Default::default(),
    };
    match comparator.op {
        Op::Exact | Op::Caret | Op::Tilde | Op::GreaterEq | Op::Wildcard => Some(base),
        Op::Greater => {
            // Smallest version strictly above the bound: bump the
            // least significant component the bound names.
            let mut bumped = base;
            bumped.pre = semver::Prerelease::EMPTY;
            if comparator.patch.is_some() {
                bumped.patch += 1;
            } else if comparator.minor.is_some() {
                bumped.minor += 1;
            } else {
                bumped.major += 1;
            }
            Some(bumped)
        }
        Op::Less | Op::LessEq => None,
        // Op is non-exhaustive: an op added later names no minimum
        // until it is handled above.
        _ => None,
    }
}

fn crate_level_verdict(advisory: &Advisory, graph: &CallGraph) -> Option<Verdict> {
    // With no function data only crate-level reachability can be
    // decided: the crate is used, so no specific function can be blamed
    // and the verdict stays unknown; the crate is never called, so the
    // advisory cannot apply.
    if graph.crate_reachable(&advisory.crate_name) {
        Some(Verdict::Unknown {
            reason: NO_FUNCTION_DATA.to_owned(),
        })
    } else {
        Some(Verdict::Unreachable)
    }
}

fn function_level_verdict(
    functions: &[AffectedFunction],
    version: &Version,
    graph: &CallGraph,
) -> Option<Verdict> {
    let mut first_chain = None;
    let mut unknown_reason = None;
    let mut any_applicable = false;

    for function in functions {
        // A function with version data only counts when this version is
        // in its vulnerable range. Empty version data means the function
        // is vulnerable wherever the advisory applies.
        if !function.versions.is_empty()
            && !function.versions.iter().any(|req| req.matches(version))
        {
            continue;
        }
        any_applicable = true;
        match graph.query(&function.path) {
            Reachability::Reachable { chain } => {
                first_chain = Some(chain);
                break;
            }
            Reachability::Unknown { reason } => {
                if unknown_reason.is_none() {
                    unknown_reason = Some(reason);
                }
            }
            Reachability::Unreachable => {}
        }
    }

    if let Some(chain) = first_chain {
        Some(Verdict::Reachable { chain })
    } else if let Some(reason) = unknown_reason {
        Some(Verdict::Unknown { reason })
    } else if any_applicable {
        // Every applicable function queried Unreachable.
        Some(Verdict::Unreachable)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AffectedFunction;
    use semver::VersionReq;

    fn minimal(reqs: &[&str], current: &str) -> Option<Version> {
        minimal_fixed_version(
            &reqs
                .iter()
                .map(|s| VersionReq::parse(s).unwrap())
                .collect::<Vec<_>>(),
            &Version::parse(current).unwrap(),
        )
    }

    #[test]
    fn findings_sort_reachable_then_unknown_then_unreachable() {
        fn mk_finding(id: &str, verdict: Verdict) -> Finding {
            Finding {
                advisory: Advisory {
                    id: id.to_owned(),
                    crate_name: "demo".to_owned(),
                    title: "Test advisory".to_owned(),
                    patched: Vec::new(),
                    unaffected: Vec::new(),
                    affected_functions: Vec::new(),
                    aliases: Vec::new(),
                    references: Vec::new(),
                    severity: None,
                },
                version: Version::parse("1.0.0").unwrap(),
                verdict,
                upgrade_to: None,
            }
        }

        let mut findings = vec![
            mk_finding("RUSTSEC-2026-0003", Verdict::Unreachable),
            mk_finding(
                "RUSTSEC-2026-0001",
                Verdict::Unknown {
                    reason: "x".to_owned(),
                },
            ),
            mk_finding("RUSTSEC-2026-0002", Verdict::Reachable { chain: vec![] }),
            mk_finding("RUSTSEC-2026-0004", Verdict::Reachable { chain: vec![] }),
            mk_finding(
                "RUSTSEC-2026-0005",
                Verdict::Unknown {
                    reason: "y".to_owned(),
                },
            ),
        ];
        sort_findings(&mut findings);
        let ids: Vec<&str> = findings.iter().map(|f| f.advisory.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "RUSTSEC-2026-0002",
                "RUSTSEC-2026-0004",
                "RUSTSEC-2026-0001",
                "RUSTSEC-2026-0005",
                "RUSTSEC-2026-0003",
            ]
        );
    }

    #[test]
    fn minimal_fixed_version_shapes() {
        assert_eq!(
            minimal(&[">= 1.6.1"], "1.6.0"),
            Some(Version::parse("1.6.1").unwrap())
        );
        assert_eq!(
            minimal(&["^1.6.1"], "1.6.0"),
            Some(Version::parse("1.6.1").unwrap())
        );
        assert_eq!(
            minimal(&["> 1.6.0"], "1.6.0"),
            Some(Version::parse("1.6.1").unwrap())
        );
        // Two fixed lines: the smallest fix newer than the installed
        // version wins.
        assert_eq!(
            minimal(&[">= 0.6.14", ">= 1.6.1"], "1.6.0"),
            Some(Version::parse("1.6.1").unwrap())
        );
        assert_eq!(
            minimal(&[">= 0.6.14", ">= 1.6.1"], "0.6.13"),
            Some(Version::parse("0.6.14").unwrap())
        );
        // A range whose lower bound is already installed: the next
        // patch is the smallest newer version in the range.
        assert_eq!(
            minimal(&[">= 1.0, < 1.5"], "1.2.0"),
            Some(Version::parse("1.2.1").unwrap())
        );
        // No lower bound at all: the next patch, when it is in range.
        assert_eq!(
            minimal(&["< 1.5"], "1.2.0"),
            Some(Version::parse("1.2.1").unwrap())
        );
        // Nothing satisfies the requirement above the installed
        // version.
        assert_eq!(minimal(&[">= 2.0, < 1.5"], "1.0.0"), None);
        assert_eq!(minimal(&[], "1.0.0"), None);
    }

    fn advisory(
        crate_name: &str,
        patched: &[&str],
        unaffected: &[&str],
        functions: Vec<AffectedFunction>,
    ) -> Advisory {
        let reqs = |list: &[&str]| list.iter().map(|s| VersionReq::parse(s).unwrap()).collect();
        Advisory {
            id: "RUSTSEC-2000-0001".to_owned(),
            crate_name: crate_name.to_owned(),
            title: "Test advisory".to_owned(),
            patched: reqs(patched),
            unaffected: reqs(unaffected),
            affected_functions: functions,
            aliases: Vec::new(),
            references: Vec::new(),
            severity: None,
        }
    }

    fn function(path: &str, versions: &[&str]) -> AffectedFunction {
        AffectedFunction {
            path: path.to_owned(),
            versions: versions
                .iter()
                .map(|s| VersionReq::parse(s).unwrap())
                .collect(),
        }
    }

    fn resolved(name: &str, version: &str) -> Vec<(String, Version)> {
        vec![(name.to_owned(), Version::parse(version).unwrap())]
    }

    fn root_graph() -> CallGraph {
        // The tool's own manifest: always present, no fixture deps needed.
        CallGraph::build(std::path::Path::new("Cargo.toml")).unwrap()
    }

    // One graph build per test: building a call graph parses sources and
    // is the slow part of these tests.
    #[test]
    fn version_filtering_skips_non_vulnerable() {
        let graph = root_graph();
        let patched = [advisory("smallvec", &[">= 1.6.1"], &[], vec![])];
        assert!(assess(
            &patched,
            &resolved("smallvec", "1.6.1"),
            &graph,
            &DiffDeriver::empty()
        )
        .is_empty());

        let unaffected = [advisory("smallvec", &[], &["< 0.6.3"], vec![])];
        assert!(assess(
            &unaffected,
            &resolved("smallvec", "0.6.2"),
            &graph,
            &DiffDeriver::empty()
        )
        .is_empty());

        let unresolved = [advisory("smallvec", &[], &[], vec![])];
        assert!(assess(
            &unresolved,
            &resolved("other-crate", "1.0.0"),
            &graph,
            &DiffDeriver::empty()
        )
        .is_empty());

        // 1.6.0 is in the advisory's vulnerable range, but not in this
        // function's range, so no named function applies.
        let per_function = [advisory(
            "smallvec",
            &[],
            &[],
            vec![function(
                "smallvec::SmallVec::insert_many",
                &[">= 0.6.3, < 0.6.14"],
            )],
        )];
        assert!(assess(
            &per_function,
            &resolved("smallvec", "1.6.0"),
            &graph,
            &DiffDeriver::empty()
        )
        .is_empty());
    }

    #[test]
    fn vulnerable_version_is_a_finding() {
        let graph = root_graph();
        let advisories = [advisory(
            "smallvec",
            &[">= 1.6.1"],
            &[],
            vec![function("smallvec::SmallVec::insert_many", &[])],
        )];
        let findings = assess(
            &advisories,
            &resolved("smallvec", "1.6.0"),
            &graph,
            &DiffDeriver::empty(),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].advisory.id, "RUSTSEC-2000-0001");
        assert_eq!(findings[0].version, Version::parse("1.6.0").unwrap());
    }

    #[test]
    fn unknown_cases_never_claim_reachability() {
        let graph = root_graph();
        // The tool itself depends on serde_json and calls it, so a
        // crate-level query resolves to a call into the crate and the
        // fallback is Unknown. Either way it must never claim a specific
        // function is reachable from crate-level data alone.
        let no_functions = [advisory("serde_json", &[], &[], vec![])];
        let findings = assess(
            &no_functions,
            &resolved("serde_json", "1.0.0"),
            &graph,
            &DiffDeriver::empty(),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].verdict,
            Verdict::Unknown {
                reason: NO_FUNCTION_DATA.to_owned()
            }
        );

        let unresolvable = [advisory(
            "serde_json",
            &[],
            &[],
            vec![function("serde_json::does_not_exist", &[])],
        )];
        let findings = assess(
            &unresolvable,
            &resolved("serde_json", "1.0.0"),
            &graph,
            &DiffDeriver::empty(),
        );
        assert_eq!(findings.len(), 1);
        assert!(!matches!(findings[0].verdict, Verdict::Reachable { .. }));
    }

    // Derivation tests use the committed demo fixture trees: the
    // vulnerable tree defines demo::dict::from_continuous and
    // demo::Guard::check, the fixed tree changes both bodies.
    fn demo_deriver() -> DiffDeriver {
        DiffDeriver::new(
            vec![
                (
                    "demo".to_owned(),
                    Version::parse("0.1.0").unwrap(),
                    std::path::PathBuf::from("tests/fixtures/diff-crate-vuln"),
                ),
                (
                    "demo".to_owned(),
                    Version::parse("0.2.0").unwrap(),
                    std::path::PathBuf::from("tests/fixtures/diff-crate-fixed"),
                ),
            ],
            false,
        )
    }

    #[test]
    fn derived_function_reachable_when_called() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use demo::dict::from_continuous; pub fn entry() { let _ = from_continuous(&[], &[], 0); }",
            true,
            &["demo"],
        );
        let findings = assess(
            &[advisory("demo", &[">= 0.2.0"], &[], vec![])],
            &resolved("demo", "0.1.0"),
            &graph,
            &demo_deriver(),
        );
        assert_eq!(findings.len(), 1);
        match &findings[0].verdict {
            Verdict::Reachable { chain } => {
                assert_eq!(chain.last().unwrap(), "demo::dict::from_continuous");
            }
            other => panic!("expected Reachable, got {other:?}"),
        }
    }

    #[test]
    fn derived_functions_unreachable_when_not_called() {
        let graph = CallGraph::from_source_deps("testcrate", "pub fn entry() {}", true, &["demo"]);
        let findings = assess(
            &[advisory("demo", &[">= 0.2.0"], &[], vec![])],
            &resolved("demo", "0.1.0"),
            &graph,
            &demo_deriver(),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].verdict, Verdict::Unreachable);
    }
}
