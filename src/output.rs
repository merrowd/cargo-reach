//! Human-readable and JSON output, plus the exit code / CI gate.

use std::io::Write;

use anstream::ColorChoice;
use anstyle::{AnsiColor, Color, Style};

use crate::{Finding, Verdict};

/// Print findings to stdout: one short line per finding, or a JSON array
/// when `json` is set. Prints nothing when there are no findings.
///
/// Human-readable lines paint the verdict word: reachable is red bold,
/// unknown is yellow, unreachable is green, matching cargo's
/// error/warning/success meaning. The color codes go through an
/// [`anstream::AutoStream`], so `Auto` colors only on a terminal (and
/// never with NO_COLOR set or TERM=dumb), `Always` forces color even
/// when piped, and `Never` strips it. JSON output is never colored.
pub fn print_findings(findings: &[Finding], json: bool, color: ColorChoice) {
    if json {
        println!("{}", format_json(findings));
    } else {
        let mut out = anstream::AutoStream::new(std::io::stdout(), color);
        for finding in findings {
            writeln!(out, "{}", format_finding(finding, true)).expect("writing stdout");
        }
    }
}

pub(crate) fn format_finding(finding: &Finding, color: bool) -> String {
    let head = format!(
        "{} {} {}",
        finding.advisory.id, finding.advisory.crate_name, finding.version
    );
    let style = verdict_style(&finding.verdict);
    let paint = |word: &str| {
        if color {
            format!("{style}{word}{style:#}")
        } else {
            word.to_owned()
        }
    };
    // The advisory's severity, when it names one, rides right after
    // the verdict word: `reachable (high) via ...`. Advisories without
    // one print exactly as before.
    let severity = match finding.advisory.severity {
        Some(severity) => format!(" ({severity})"),
        None => String::new(),
    };
    let line = match &finding.verdict {
        Verdict::Reachable { chain } if !chain.is_empty() => {
            format!(
                "{} {}{} via {}",
                head,
                paint("reachable"),
                severity,
                chain.join(" -> ")
            )
        }
        Verdict::Reachable { .. } => format!("{head} {}{}", paint("reachable"), severity),
        Verdict::Unreachable => format!("{head} {}{}", paint("unreachable"), severity),
        Verdict::Unknown { reason } => {
            format!("{head} {}{}: {reason}", paint("unknown"), severity)
        }
    };
    match &finding.upgrade_to {
        Some(fixed) => format!(
            "{line} (upgrade {} to {fixed})",
            finding.advisory.crate_name
        ),
        None => line,
    }
}

fn verdict_style(verdict: &Verdict) -> Style {
    match verdict {
        Verdict::Reachable { .. } => Style::new()
            .fg_color(Some(Color::Ansi(AnsiColor::Red)))
            .bold(),
        Verdict::Unknown { .. } => Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow))),
        Verdict::Unreachable => Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green))),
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
                severity: None,
            },
            version: Version::parse("1.6.0").unwrap(),
            verdict,
            upgrade_to: Some(Version::parse("1.6.1").unwrap()),
        }
    }

    #[test]
    fn human_reachable_line_names_the_chain() {
        let line = format_finding(
            &finding(Verdict::Reachable {
                chain: vec![
                    "e2e_vuln::main".to_owned(),
                    "smallvec::SmallVec::insert_many".to_owned(),
                ],
            }),
            false,
        );
        assert_eq!(
            line,
            "RUSTSEC-2021-0003 smallvec 1.6.0 reachable via e2e_vuln::main -> smallvec::SmallVec::insert_many (upgrade smallvec to 1.6.1)"
        );
    }

    #[test]
    fn human_unreachable_and_unknown_lines() {
        assert_eq!(
            format_finding(&finding(Verdict::Unreachable), false),
            "RUSTSEC-2021-0003 smallvec 1.6.0 unreachable (upgrade smallvec to 1.6.1)"
        );
        assert_eq!(
            format_finding(
                &finding(Verdict::Unknown {
                    reason: "advisory has no affected function data".to_owned()
                }),
                false
            ),
            "RUSTSEC-2021-0003 smallvec 1.6.0 unknown: advisory has no affected function data (upgrade smallvec to 1.6.1)"
        );
    }

    #[test]
    fn colored_lines_paint_only_the_verdict_word() {
        assert_eq!(
            format_finding(
                &finding(Verdict::Reachable {
                    chain: vec!["smallvec::SmallVec::insert_many".to_owned()],
                }),
                true
            ),
            "RUSTSEC-2021-0003 smallvec 1.6.0 \u{1b}[1m\u{1b}[31mreachable\u{1b}[0m via smallvec::SmallVec::insert_many (upgrade smallvec to 1.6.1)"
        );
        assert_eq!(
            format_finding(&finding(Verdict::Unreachable), true),
            "RUSTSEC-2021-0003 smallvec 1.6.0 \u{1b}[32munreachable\u{1b}[0m (upgrade smallvec to 1.6.1)"
        );
        assert_eq!(
            format_finding(
                &finding(Verdict::Unknown {
                    reason: "advisory has no affected function data".to_owned()
                }),
                true
            ),
            "RUSTSEC-2021-0003 smallvec 1.6.0 \u{1b}[33munknown\u{1b}[0m: advisory has no affected function data (upgrade smallvec to 1.6.1)"
        );
    }

    #[test]
    fn human_line_without_upgrade_guidance() {
        let mut no_guidance = finding(Verdict::Unreachable);
        no_guidance.upgrade_to = None;
        assert_eq!(
            format_finding(&no_guidance, false),
            "RUSTSEC-2021-0003 smallvec 1.6.0 unreachable"
        );
    }

    #[test]
    fn human_line_shows_severity_when_present() {
        let mut with_severity = finding(Verdict::Reachable {
            chain: vec!["smallvec::SmallVec::insert_many".to_owned()],
        });
        with_severity.advisory.severity = Some(crate::Severity::High);
        assert_eq!(
            format_finding(&with_severity, false),
            "RUSTSEC-2021-0003 smallvec 1.6.0 reachable (high) via smallvec::SmallVec::insert_many (upgrade smallvec to 1.6.1)"
        );
        let mut unreachable = finding(Verdict::Unreachable);
        unreachable.advisory.severity = Some(crate::Severity::Critical);
        assert_eq!(
            format_finding(&unreachable, false),
            "RUSTSEC-2021-0003 smallvec 1.6.0 unreachable (critical) (upgrade smallvec to 1.6.1)"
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
        assert!(
            parsed[0]["advisory"].get("severity").is_none(),
            "no severity means no severity key, not a null"
        );
    }

    #[test]
    fn json_output_carries_severity_when_present() {
        let mut with_severity = finding(Verdict::Unreachable);
        with_severity.advisory.severity = Some(crate::Severity::High);
        let parsed: serde_json::Value =
            serde_json::from_str(&format_json(&[with_severity])).unwrap();
        assert_eq!(parsed[0]["advisory"]["severity"], "high");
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
