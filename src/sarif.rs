//! SARIF 2.1.0 output for `cargo reach audit --sarif`.
//!
//! One rule per advisory (id and title), one result per finding.
//! Reachable findings are `error` and carry the location of the call
//! into the vulnerable function in the audited source; unknown findings
//! are `warning` and unreachable ones `note`, both without a location
//! since no call site names them. The witness chain is in the message.
//! A rule also carries the advisory's severity in its properties when
//! the advisory names one; the result `level` stays verdict-based.

use std::path::Path;

use serde::Serialize;

use crate::graph::CallGraph;
use crate::output::format_finding;
use crate::{Finding, Severity, Verdict};

/// Render findings as a SARIF 2.1.0 document.
///
/// `workspace_root` is the directory the audit ran in; call-site paths
/// are made relative to it when possible.
pub fn format_sarif(findings: &[Finding], graph: &CallGraph, workspace_root: &Path) -> String {
    let mut rules: Vec<SarifRule> = Vec::new();
    let mut results: Vec<SarifResult> = Vec::new();

    for finding in findings {
        if !rules.iter().any(|rule| rule.id == finding.advisory.id) {
            rules.push(SarifRule {
                id: finding.advisory.id.clone(),
                name: finding.advisory.id.clone(),
                short_description: Message {
                    text: finding.advisory.title.clone(),
                },
                full_description: Message {
                    text: finding.advisory.title.clone(),
                },
                help_uri: finding
                    .advisory
                    .references
                    .first()
                    .cloned()
                    .filter(|uri| !uri.is_empty()),
                properties: RuleProperties {
                    crate_name: finding.advisory.crate_name.clone(),
                    severity: finding.advisory.severity,
                },
            });
        }

        let level = match &finding.verdict {
            Verdict::Reachable { .. } => "error",
            Verdict::Unknown { .. } => "warning",
            Verdict::Unreachable => "note",
        };
        let mut locations = Vec::new();
        if let Verdict::Reachable { chain } = &finding.verdict {
            if chain.len() >= 2 {
                let caller = &chain[chain.len() - 2];
                let target = &chain[chain.len() - 1];
                if let Some(site) = graph.call_site(caller, target) {
                    let uri = site
                        .file
                        .strip_prefix(workspace_root)
                        .map(|p| p.to_path_buf())
                        .unwrap_or(site.file.clone());
                    locations.push(SarifLocation {
                        physical_location: PhysicalLocation {
                            artifact_location: ArtifactLocation {
                                uri: uri.to_string_lossy().into_owned(),
                            },
                            region: Region {
                                start_line: site.line,
                                start_column: site.column,
                            },
                        },
                    });
                }
            }
        }

        results.push(SarifResult {
            rule_id: finding.advisory.id.clone(),
            level,
            message: Message {
                text: format_finding(finding, false),
            },
            locations,
        });
    }

    let document = SarifDocument {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: Tool {
                driver: Driver {
                    name: "cargo-reach",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/merrowd/cargo-reach",
                    rules,
                },
            },
            results,
        }],
    };
    serde_json::to_string_pretty(&document).expect("SARIF document always serializes")
}

#[derive(Serialize)]
struct SarifDocument<'a> {
    #[serde(rename = "$schema")]
    schema: &'a str,
    version: &'a str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: Tool<'a>,
    results: Vec<SarifResult<'a>>,
}

#[derive(Serialize)]
struct Tool<'a> {
    driver: Driver<'a>,
}

#[derive(Serialize)]
struct Driver<'a> {
    name: &'a str,
    version: &'a str,
    #[serde(rename = "informationUri")]
    information_uri: &'a str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
struct SarifRule {
    id: String,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: Message,
    #[serde(rename = "fullDescription")]
    full_description: Message,
    #[serde(rename = "helpUri", skip_serializing_if = "Option::is_none")]
    help_uri: Option<String>,
    properties: RuleProperties,
}

#[derive(Serialize)]
struct RuleProperties {
    #[serde(rename = "crate")]
    crate_name: String,
    /// The advisory's CVSS severity band, when it names one. Omitted
    /// otherwise; the result `level` stays verdict-based.
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<Severity>,
}

#[derive(Serialize)]
struct SarifResult<'a> {
    #[serde(rename = "ruleId")]
    rule_id: String,
    level: &'a str,
    message: Message,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
struct Message {
    text: String,
}

#[derive(Serialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: PhysicalLocation,
}

#[derive(Serialize)]
struct PhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: ArtifactLocation,
    region: Region,
}

#[derive(Serialize)]
struct ArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
struct Region {
    #[serde(rename = "startLine")]
    start_line: usize,
    #[serde(rename = "startColumn")]
    start_column: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::CallGraph;
    use crate::{Advisory, AffectedFunction, Verdict};
    use semver::Version;

    fn advisory() -> Advisory {
        Advisory {
            id: "RUSTSEC-2021-0003".to_owned(),
            crate_name: "smallvec".to_owned(),
            title: "Buffer overflow in SmallVec::insert_many".to_owned(),
            patched: Vec::new(),
            unaffected: Vec::new(),
            affected_functions: vec![AffectedFunction {
                path: "smallvec::SmallVec::insert_many".to_owned(),
                versions: Vec::new(),
            }],
            aliases: Vec::new(),
            references: vec!["https://rustsec.org/advisories/RUSTSEC-2021-0003.html".to_owned()],
            severity: None,
        }
    }

    fn finding(verdict: Verdict) -> Finding {
        Finding {
            advisory: advisory(),
            version: Version::parse("1.6.0").unwrap(),
            verdict,
            upgrade_to: Some(Version::parse("1.6.1").unwrap()),
        }
    }

    fn reachable_graph() -> CallGraph {
        CallGraph::from_source_deps(
            "testcrate",
            "use smallvec::SmallVec;\npub fn entry() {\n    let v: SmallVec<[u8; 4]> = SmallVec::new();\n    v.insert_many(0, [1]);\n}",
            true,
            &["smallvec"],
        )
    }

    fn parse(text: &str) -> serde_json::Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn sarif_document_shape() {
        let graph = reachable_graph();
        let doc = parse(&format_sarif(
            &[finding(Verdict::Reachable {
                chain: vec![
                    "testcrate::entry".to_owned(),
                    "smallvec::SmallVec::insert_many".to_owned(),
                ],
            })],
            &graph,
            Path::new(""),
        ));
        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "cargo-reach");
        let rule = &doc["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(rule["id"], "RUSTSEC-2021-0003");
        assert_eq!(
            rule["shortDescription"]["text"],
            "Buffer overflow in SmallVec::insert_many"
        );
        assert_eq!(
            rule["helpUri"],
            "https://rustsec.org/advisories/RUSTSEC-2021-0003.html"
        );
    }

    #[test]
    fn reachable_result_is_error_with_location() {
        let graph = reachable_graph();
        let doc = parse(&format_sarif(
            &[finding(Verdict::Reachable {
                chain: vec![
                    "testcrate::entry".to_owned(),
                    "smallvec::SmallVec::insert_many".to_owned(),
                ],
            })],
            &graph,
            Path::new(""),
        ));
        let result = &doc["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "RUSTSEC-2021-0003");
        assert_eq!(result["level"], "error");
        assert!(
            result["message"]["text"]
                .as_str()
                .unwrap()
                .contains("smallvec::SmallVec::insert_many"),
            "message carries the witness chain"
        );
        let location = &result["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], "src/lib.rs");
        // The insert_many call is on line 4 of the test source.
        assert_eq!(location["region"]["startLine"], 4);
        assert!(location["region"]["startColumn"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn unknown_is_warning_and_unreachable_is_note_without_locations() {
        let graph = reachable_graph();
        let doc = parse(&format_sarif(
            &[
                finding(Verdict::Unknown {
                    reason: "test".to_owned(),
                }),
                finding(Verdict::Unreachable),
            ],
            &graph,
            Path::new(""),
        ));
        let results = doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results[0]["level"], "warning");
        assert_eq!(results[1]["level"], "note");
        assert!(results[0].get("locations").is_none());
        assert!(results[1].get("locations").is_none());
    }

    #[test]
    fn rule_carries_severity_when_present_and_omits_it_otherwise() {
        let graph = reachable_graph();
        let mut with_severity = finding(Verdict::Unreachable);
        with_severity.advisory.severity = Some(Severity::High);
        let doc = parse(&format_sarif(
            &[with_severity, finding(Verdict::Unreachable)],
            &graph,
            Path::new(""),
        ));
        // Both findings share one rule (same advisory id), so the rule
        // is the one from the first finding and carries its severity.
        let rules = doc["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["properties"]["severity"], "high");
        assert_eq!(rules[0]["properties"]["crate"], "smallvec");

        let doc = parse(&format_sarif(
            &[finding(Verdict::Unreachable)],
            &graph,
            Path::new(""),
        ));
        let rule = &doc["runs"][0]["tool"]["driver"]["rules"][0];
        assert!(rule["properties"].get("severity").is_none());
    }

    #[test]
    fn rules_are_deduplicated_by_advisory_id() {
        let graph = reachable_graph();
        let doc = parse(&format_sarif(
            &[
                finding(Verdict::Unreachable),
                finding(Verdict::Reachable { chain: vec![] }),
            ],
            &graph,
            Path::new(""),
        ));
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn empty_findings_is_a_valid_document() {
        let graph = reachable_graph();
        let doc = parse(&format_sarif(&[], &graph, Path::new("")));
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }
}
