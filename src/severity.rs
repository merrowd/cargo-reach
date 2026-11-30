//! Advisory severity, derived from the CVSS vector where the advisory
//! carries one.
//!
//! RustSec advisories carry a `cvss` vector in the `[advisory]` table;
//! OSV advisories carry a `severity` list. The vector is scored with the
//! `cvss` crate (v3 and v4), and only the qualitative band is kept:
//! none, low, medium, high, critical. Advisories without a vector have
//! no severity; nothing is invented for them.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Qualitative severity band for an advisory, from its CVSS score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::None => "none",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        })
    }
}

/// Severity from a CVSS vector string, e.g. `CVSS:3.1/AV:N/...` or
/// `CVSS:4.0/AV:N/...`. None when the string is not a parseable vector.
pub fn severity_from_cvss(vector: &str) -> Option<Severity> {
    let parsed: cvss::Cvss = vector.parse().ok()?;
    Some(from_cvss_severity(parsed.severity()))
}

/// Severity from a numeric CVSS base score (0.0 to 10.0), using the
/// standard bands. Used for OSV entries whose severity is a plain
/// number rather than a vector.
pub fn severity_from_score(score: f64) -> Severity {
    if score <= 0.0 {
        Severity::None
    } else if score < 4.0 {
        Severity::Low
    } else if score < 7.0 {
        Severity::Medium
    } else if score < 9.0 {
        Severity::High
    } else {
        Severity::Critical
    }
}

fn from_cvss_severity(severity: cvss::Severity) -> Severity {
    match severity {
        cvss::Severity::None => Severity::None,
        cvss::Severity::Low => Severity::Low,
        cvss::Severity::Medium => Severity::Medium,
        cvss::Severity::High => Severity::High,
        cvss::Severity::Critical => Severity::Critical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss31_vectors_map_to_their_bands() {
        // The canonical 9.8 example from the CVSS 3.1 specification.
        assert_eq!(
            severity_from_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(Severity::Critical)
        );
        assert_eq!(
            severity_from_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            Some(Severity::High)
        );
    }

    #[test]
    fn cvss40_vector_maps_to_its_band() {
        // RUSTSEC-2026-0009, the time advisory: high availability impact
        // on the vulnerable and subsequent systems, but the attack needs
        // a privileged user to take an action, so the 4.0 score lands
        // in the medium band.
        assert_eq!(
            severity_from_cvss("CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:A/VC:N/VI:N/VA:H/SC:N/SI:N/SA:H"),
            Some(Severity::Medium)
        );
    }

    #[test]
    fn unparseable_vector_has_no_severity() {
        assert_eq!(severity_from_cvss("not a vector"), None);
        assert_eq!(severity_from_cvss(""), None);
    }

    #[test]
    fn numeric_scores_map_to_the_standard_bands() {
        assert_eq!(severity_from_score(0.0), Severity::None);
        assert_eq!(severity_from_score(2.5), Severity::Low);
        assert_eq!(severity_from_score(5.0), Severity::Medium);
        assert_eq!(severity_from_score(7.5), Severity::High);
        assert_eq!(severity_from_score(9.8), Severity::Critical);
    }
}
