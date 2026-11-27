//! Human-readable and JSON output, plus the exit code / CI gate.

use crate::{Finding, Verdict};

/// Print findings to stdout: one short line per finding, or a JSON array
/// when `json` is set. Prints nothing when there are no findings.
pub fn print_findings(findings: &[Finding], json: bool) {
    if json {
        println!("{}", format_json(findings));
    } else {
        for finding in findings {
            println!("{}", format_finding(finding));
        }
    }
}

pub(crate) fn format_finding(finding: &Finding) -> String {
    let head = format!(
        "{} {} {}",
        finding.advisory.id, finding.advisory.crate_name, finding.version
    );
    let line = match &finding.verdict {
        Verdict::Reachable { chain } if !chain.is_empty() => {
            format!("{} reachable via {}", head, chain.join(" -> "))
        }
        Verdict::Reachable { .. } => format!("{head} reachable"),
        Verdict::Unreachable => format!("{head} unreachable"),
        Verdict::Unknown { reason } => format!("{head} unknown: {reason}"),
    };
    match &finding.upgrade_to {
        Some(fixed) => format!(
            "{line} (upgrade {} to {fixed})",
            finding.advisory.crate_name
        ),
        None => line,
    }
}

fn format_json(findings: &[Finding]) -> String {
    serde_json::to_string_pretty(findings).expect("findings always serialize")
}

/// Exit code for the audit: 1 when `--deny-reachable` is set and at least
/// one finding is reachable, else 0.
pub fn exit_code(findings: &[Finding], deny_reachable: bool) -> i32 {
    if deny_reachable
        && findings
            .iter()
            .any(|f| matches!(f.verdict, Verdict::Reachable { .. }))
    {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Advisory, AffectedFunction};
    use semver::{Version, VersionReq};

    fn finding(verdict: Verdict) -> Finding {
        Finding {
            advisory: Advisory {
                id: "RUSTSEC-2021-0003".to_owned(),
                crate_name: "smallvec".to_owned(),
                title: "Buffer overflow in SmallVec::insert_many".to_owned(),
                patched: vec![VersionReq::parse(">= 1.6.1").unwrap()],
                unaffected: Vec::new(),
                affected_functions: vec![AffectedFunction {
                    path: "smallvec::SmallVec::insert_many".to_owned(),
                    versions: Vec::new(),
                }],
                aliases: Vec::new(),
                references: Vec::new(),
            },
            version: Version::parse("1.6.0").unwrap(),
            verdict,
            upgrade_to: Some(Version::parse("1.6.1").unwrap()),
        }
    }

    #[test]
    fn human_reachable_line_names_the_chain() {
        let line = format_finding(&finding(Verdict::Reachable {
            chain: vec![
                "e2e_vuln::main".to_owned(),
                "smallvec::SmallVec::insert_many".to_owned(),
            ],
        }));
        assert_eq!(
            line,
            "RUSTSEC-2021-0003 smallvec 1.6.0 reachable via e2e_vuln::main -> smallvec::SmallVec::insert_many (upgrade smallvec to 1.6.1)"
        );
    }

    #[test]
    fn human_unreachable_and_unknown_lines() {
        assert_eq!(
            format_finding(&finding(Verdict::Unreachable)),
            "RUSTSEC-2021-0003 smallvec 1.6.0 unreachable (upgrade smallvec to 1.6.1)"
        );
        assert_eq!(
            format_finding(&finding(Verdict::Unknown {
                reason: "advisory has no affected function data".to_owned()
            })),
            "RUSTSEC-2021-0003 smallvec 1.6.0 unknown: advisory has no affected function data (upgrade smallvec to 1.6.1)"
        );
    }

    #[test]
    fn human_line_without_upgrade_guidance() {
        let mut no_guidance = finding(Verdict::Unreachable);
        no_guidance.upgrade_to = None;
        assert_eq!(
            format_finding(&no_guidance),
            "RUSTSEC-2021-0003 smallvec 1.6.0 unreachable"
        );
    }

    #[test]
    fn json_output_is_an_array_of_findings() {
        let parsed: serde_json::Value =
            serde_json::from_str(&format_json(&[finding(Verdict::Unreachable)])).unwrap();
        assert!(parsed.is_array());
        assert_eq!(parsed[0]["advisory"]["id"], "RUSTSEC-2021-0003");
        assert_eq!(parsed[0]["version"], "1.6.0");
        assert_eq!(parsed[0]["verdict"], "Unreachable");
    }

    #[test]
    fn exit_code_gates_only_on_reachable() {
        let reachable = finding(Verdict::Reachable { chain: vec![] });
        let unreachable = finding(Verdict::Unreachable);
        assert_eq!(exit_code(std::slice::from_ref(&reachable), true), 1);
        assert_eq!(exit_code(std::slice::from_ref(&reachable), false), 0);
        assert_eq!(exit_code(&[unreachable], true), 0);
        assert_eq!(exit_code(&[], true), 0);
    }
}
