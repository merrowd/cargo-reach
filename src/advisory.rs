//! Parsing advisories into [`crate::Advisory`].
//!
//! Two sources are supported:
//!
//! * RustSec advisory files: TOML front matter in a `.md` file (or a bare
//!   `.toml` file). Real files in rustsec/advisory-db carry the metadata in a
//!   fenced ```` ```toml ```` block, but `+++` delimiters and raw TOML are
//!   accepted too.
//! * OSV JSON, as served by <https://api.osv.dev> and
//!   <https://github.com/github/advisory-database>.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use semver::VersionReq;
use serde::Deserialize;
use walkdir::WalkDir;

use crate::severity::severity_from_cvss;
use crate::{Advisory, AffectedFunction};

/// Parse one RustSec advisory file.
///
/// Accepts the TOML front matter between `+++` markers, inside a fenced
/// ```` ```toml ```` block, or as raw TOML. The title is taken from the
/// first `# ` heading after the front matter, since RustSec files keep it
/// in the Markdown body rather than the TOML.
pub fn parse_rustsec_advisory(text: &str) -> Result<Advisory> {
    let front_matter = extract_front_matter(text).context("no TOML front matter found")?;
    let table: toml::Table = toml::from_str(front_matter).context("invalid TOML front matter")?;

    let advisory = table
        .get("advisory")
        .and_then(|v| v.as_table())
        .ok_or_else(|| anyhow!("missing [advisory] table"))?;
    let id = req_string(advisory, "id")?;
    let crate_name = req_string(advisory, "package")?;
    let aliases = opt_string_list(advisory, "aliases");

    let versions = table.get("versions").and_then(|v| v.as_table());
    let patched = versions
        .map(|v| opt_req_list(v, "patched"))
        .transpose()?
        .unwrap_or_default();
    let unaffected = versions
        .map(|v| opt_req_list(v, "unaffected"))
        .transpose()?
        .unwrap_or_default();

    let affected_functions = table
        .get("affected")
        .and_then(|v| v.as_table())
        .map(parse_affected_functions)
        .transpose()?
        .unwrap_or_default();

    // The advisory URL first, then its references. Either can be the
    // fix commit the diff fallback wants.
    let mut references = Vec::new();
    if let Some(url) = advisory.get("url").and_then(|v| v.as_str()) {
        references.push(url.to_owned());
    }
    references.extend(opt_string_list(advisory, "references"));
    references.sort();
    references.dedup();

    // Title lives in the Markdown body in real RustSec files; fall back to
    // a `title` key in the [advisory] table, then to empty.
    let title = markdown_title(text)
        .or_else(|| {
            advisory
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();

    // Severity comes from the CVSS vector when the advisory carries one.
    // A missing or unparseable vector means no severity, never a guess.
    let severity = advisory
        .get("cvss")
        .and_then(|v| v.as_str())
        .and_then(severity_from_cvss);

    Ok(Advisory {
        id,
        crate_name,
        title,
        patched,
        unaffected,
        affected_functions,
        aliases,
        references,
        severity,
    })
}

/// Parse one OSV advisory (JSON).
///
/// `patched` is derived from the `fixed` events of each SEMVER range.
/// OSV entries do not carry per-function version data, so
/// `affected_functions` is always empty; reachability for OSV advisories
/// is decided at crate level.
pub fn parse_osv_advisory(json: &str) -> Result<Advisory> {
    let osv: OsvAdvisory = serde_json::from_str(json).context("invalid OSV JSON")?;
    let affected = osv
        .affected
        .iter()
        .find(|a| a.package.ecosystem.as_deref() == Some("crates.io"))
        .or(osv.affected.first())
        .ok_or_else(|| anyhow!("OSV advisory has no affected packages"))?;

    let mut patched = Vec::new();
    for range in affected.ranges.iter().flatten() {
        if range.range_type != "SEMVER" {
            continue;
        }
        for event in &range.events {
            if let Some(fixed) = &event.fixed {
                patched.push(
                    VersionReq::parse(&format!(">={fixed}"))
                        .with_context(|| format!("bad fixed version {fixed:?}"))?,
                );
            }
        }
    }

    Ok(Advisory {
        id: osv.id,
        crate_name: affected.package.name.clone(),
        title: osv.summary.unwrap_or_default(),
        patched,
        unaffected: Vec::new(),
        affected_functions: Vec::new(),
        aliases: osv.aliases,
        references: osv
            .references
            .iter()
            .filter_map(|r| r.url.clone())
            .filter(|url| !url.is_empty())
            .collect(),
        severity: osv_severity(&osv.severity),
    })
}

/// Severity from an OSV severity list: the first entry that yields one.
/// CVSS entries carry a vector; anything else is tried as a plain
/// numeric score. An empty list means no severity.
fn osv_severity(entries: &[OsvSeverity]) -> Option<crate::Severity> {
    entries.iter().find_map(|entry| {
        severity_from_cvss(&entry.score).or_else(|| {
            entry
                .score
                .parse::<f64>()
                .ok()
                .map(crate::severity::severity_from_score)
        })
    })
}

/// Walk a cloned advisory-db directory and parse every `.md` file under
/// `crates/`. Files that fail to parse are skipped; the count is reported
/// on stderr so a broken checkout is visible instead of silent.
pub fn load_advisory_db(dir: &Path) -> Result<Vec<Advisory>> {
    let mut advisories = Vec::new();
    let mut skipped = 0usize;

    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if !entry.file_type().is_file()
            || path.extension().is_none_or(|ext| ext != "md")
            || !path.components().any(|c| c.as_os_str() == "crates")
        {
            continue;
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        match parse_rustsec_advisory(&text) {
            Ok(advisory) => advisories.push(advisory),
            Err(_) => skipped += 1,
        }
    }

    if skipped > 0 {
        eprintln!("cargo-reach: skipped {skipped} advisory file(s) that failed to parse");
    }
    Ok(advisories)
}

fn extract_front_matter(text: &str) -> Option<&str> {
    if let Some(rest) = text.strip_prefix("+++") {
        let end = rest.find("\n+++")?;
        return Some(rest[..end].trim());
    }
    if let Some(start) = text.find("```toml") {
        let after = &text[start + "```toml".len()..];
        let end = after.find("```")?;
        return Some(after[..end].trim());
    }
    Some(text.trim())
}

fn markdown_title(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim_start)
        .find_map(|line| line.strip_prefix("# "))
        .map(|title| title.trim().to_owned())
}

fn req_string(table: &toml::Table, key: &str) -> Result<String> {
    table
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("missing or non-string {key:?}"))
}

fn opt_string_list(table: &toml::Table, key: &str) -> Vec<String> {
    table
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn opt_req_list(table: &toml::Table, key: &str) -> Result<Vec<VersionReq>> {
    table
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(VersionReq::parse)
                .collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("bad version requirement in {key:?}"))
        })
        .transpose()
        .map(|v| v.unwrap_or_default())
}

/// The `[affected]` table names vulnerable functions in one of three shapes
/// found in the wild:
///
/// ```toml
/// [affected]
/// functions = ["foo::bar"]                                    # bare paths
/// functions = { "foo::bar" = [">= 1.0, < 1.2"] }              # inline table
/// [affected.functions]
/// "foo::bar" = [">= 1.0, < 1.2"]                              # subtable
/// ```
fn parse_affected_functions(affected: &toml::Table) -> Result<Vec<AffectedFunction>> {
    let functions = match affected.get("functions") {
        None => return Ok(Vec::new()),
        Some(v) => v,
    };

    let mut out = Vec::new();
    if let Some(paths) = functions.as_array() {
        for path in paths.iter().filter_map(|v| v.as_str()) {
            out.push(AffectedFunction {
                path: path.to_owned(),
                versions: Vec::new(),
            });
        }
    } else if let Some(map) = functions.as_table() {
        for (path, reqs) in map {
            out.push(AffectedFunction {
                path: path.clone(),
                versions: parse_req_array(reqs)
                    .with_context(|| format!("bad version requirement for {path:?}"))?,
            });
        }
    } else {
        return Err(anyhow!("unexpected shape for [affected] functions"));
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn parse_req_array(value: &toml::Value) -> Result<Vec<VersionReq>> {
    value
        .as_array()
        .ok_or_else(|| anyhow!("expected an array of version requirements"))?
        .iter()
        .filter_map(|v| v.as_str())
        .map(VersionReq::parse)
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::from)
}

#[derive(Debug, Deserialize)]
struct OsvAdvisory {
    id: String,
    summary: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    references: Vec<OsvReference>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    #[serde(default)]
    score: String,
}

#[derive(Debug, Deserialize)]
struct OsvReference {
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    package: OsvPackage,
    #[serde(default)]
    ranges: Option<Vec<OsvRange>>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    name: String,
    #[serde(default)]
    ecosystem: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    range_type: String,
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvEvent {
    #[serde(default)]
    fixed: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIMPLE: &str = r#"```toml
[advisory]
id = "RUSTSEC-2000-0001"
package = "demo"
aliases = ["CVE-2000-00001"]

[versions]
patched = [">= 1.2.3"]
unaffected = ["< 1.0.0"]
```

# Demo title
"#;

    #[test]
    fn fenced_front_matter_without_functions() {
        let advisory = parse_rustsec_advisory(SIMPLE).unwrap();
        assert_eq!(advisory.id, "RUSTSEC-2000-0001");
        assert_eq!(advisory.crate_name, "demo");
        assert_eq!(advisory.title, "Demo title");
        assert_eq!(advisory.aliases, ["CVE-2000-00001"]);
        assert_eq!(advisory.patched, [VersionReq::parse(">= 1.2.3").unwrap()]);
        assert_eq!(advisory.unaffected, [VersionReq::parse("< 1.0.0").unwrap()]);
        assert!(advisory.affected_functions.is_empty());
    }

    #[test]
    fn rustsec_cvss_vector_becomes_severity() {
        let text = r#"```toml
[advisory]
id = "RUSTSEC-2000-0005"
package = "demo"
cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

# Demo title
"#;
        let advisory = parse_rustsec_advisory(text).unwrap();
        assert_eq!(advisory.severity, Some(crate::Severity::Critical));
    }

    #[test]
    fn rustsec_without_cvss_has_no_severity() {
        let advisory = parse_rustsec_advisory(SIMPLE).unwrap();
        assert_eq!(advisory.severity, None);
    }

    #[test]
    fn osv_severity_list_becomes_severity() {
        let json = r#"{
            "id": "GHSA-0000-0000-0000",
            "summary": "Demo",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
            "affected": [{
                "package": {"name": "demo", "ecosystem": "crates.io"},
                "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.2.3"}]}]
            }]
        }"#;
        let advisory = parse_osv_advisory(json).unwrap();
        assert_eq!(advisory.severity, Some(crate::Severity::High));
    }

    #[test]
    fn osv_without_severity_has_none() {
        let json = r#"{
            "id": "GHSA-0000-0000-0000",
            "affected": [{
                "package": {"name": "demo", "ecosystem": "crates.io"},
                "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.2.3"}]}]
            }]
        }"#;
        let advisory = parse_osv_advisory(json).unwrap();
        assert_eq!(advisory.severity, None);
    }

    #[test]
    fn plus_markers_and_bare_function_list() {
        let text = r#"+++
[advisory]
id = "RUSTSEC-2000-0002"
package = "demo"

[affected]
functions = ["demo::vuln"]
+++
"#;
        let advisory = parse_rustsec_advisory(text).unwrap();
        assert_eq!(advisory.affected_functions.len(), 1);
        assert_eq!(advisory.affected_functions[0].path, "demo::vuln");
        assert!(advisory.affected_functions[0].versions.is_empty());
    }

    #[test]
    fn raw_toml_input() {
        let text = "[advisory]\nid = \"RUSTSEC-2000-0003\"\npackage = \"demo\"\n";
        let advisory = parse_rustsec_advisory(text).unwrap();
        assert_eq!(advisory.id, "RUSTSEC-2000-0003");
        assert!(advisory.patched.is_empty());
    }

    #[test]
    fn missing_advisory_table_errors() {
        assert!(parse_rustsec_advisory("[versions]\npatched = []\n").is_err());
    }

    #[test]
    fn bad_version_requirement_errors() {
        let text = "[advisory]\nid = \"RUSTSEC-2000-0004\"\npackage = \"demo\"\n\n[versions]\npatched = [\"not a requirement\"]\n";
        assert!(parse_rustsec_advisory(text).is_err());
    }

    #[test]
    fn osv_semver_ranges_become_patched() {
        let json = r#"{
            "schema_version": "1.6.0",
            "id": "GHSA-43w2-9j62-hq99",
            "summary": "Buffer overflow in SmallVec::insert_many",
            "aliases": ["CVE-2021-25900"],
            "affected": [{
                "package": {"name": "smallvec", "ecosystem": "crates.io"},
                "ranges": [
                    {"type": "SEMVER", "events": [
                        {"introduced": "0.6.3"},
                        {"fixed": "0.6.14"}
                    ]},
                    {"type": "SEMVER", "events": [
                        {"introduced": "1.0.0"},
                        {"fixed": "1.6.1"}
                    ]}
                ]
            }]
        }"#;
        let advisory = parse_osv_advisory(json).unwrap();
        assert_eq!(advisory.id, "GHSA-43w2-9j62-hq99");
        assert_eq!(advisory.crate_name, "smallvec");
        assert_eq!(advisory.title, "Buffer overflow in SmallVec::insert_many");
        assert_eq!(advisory.aliases, ["CVE-2021-25900"]);
        assert_eq!(
            advisory.patched,
            [
                VersionReq::parse(">= 0.6.14").unwrap(),
                VersionReq::parse(">= 1.6.1").unwrap(),
            ]
        );
        assert!(advisory.affected_functions.is_empty());
    }

    #[test]
    fn osv_without_affected_errors() {
        assert!(parse_osv_advisory(r#"{"id": "GHSA-0000-0000-0000"}"#).is_err());
    }
}
