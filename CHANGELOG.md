# Changelog

## 0.1.5

- When an advisory names a fix commit and `--fetch-fix-diffs` is on,
  the vulnerable functions now come from the fix commit's patch
  instead of the release-to-release diff. A patch only touches what
  the fix itself changed, so unrelated changes that shipped in the
  same release no longer get blamed. The release-to-release diff
  stays as the fallback when there is no fix commit, the fetch fails,
  or the patch names no function in the vulnerable tree.
- Fixed a wrong verdict: an advisory with no function data for a
  hyphenated crate (for example `quick-xml`) was reported
  unreachable even when the crate was used, because crate-level
  reachability compared the hyphenated advisory name against graph
  nodes that spell the crate with underscores. Such advisories now
  correctly report unknown instead of unreachable.

## 0.1.4

- Audits are much faster on crates with many dependencies. The fix-diff
  derivation now skips files that did not change between the vulnerable
  and patched versions, caches its work per crate instead of re-parsing
  whole source trees for every advisory, and the audit runs
  `cargo metadata` once instead of twice. An audit of rsspls 0.12.0
  (281 dependencies) takes about 12 seconds.
- Fixed a wrong verdict source: functions in a dependency's test
  modules could be blamed as vulnerable, producing Unknown verdicts
  for code that can never run in the library. Test-only functions are
  no longer considered when deriving vulnerable functions.
