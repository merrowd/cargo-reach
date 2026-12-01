# Changelog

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
