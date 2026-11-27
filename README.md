# cargo-reach

Tells you if a vulnerable Rust dependency is actually reachable from your code.

`cargo audit` tells you a dependency has a known vulnerability. `cargo-reach`
checks whether your code can call the vulnerable function, and shows the call
path when it can.

## Installation

```
cargo install cargo-reach
```

## Advisory database

Findings come from the [RustSec Advisory Database]. It is fetched
automatically, cloned to `~/.cargo/advisory-db` on first use and updated on
each run, like `cargo audit`. Pass `--advisory-db <path>` to use a different
clone, or `--no-fetch` to skip the network and use whatever is already there.

## Usage

Run it at the top of a workspace:

```
cargo reach audit
```

A reachable vulnerability prints the witness chain, the call path from your
code to the vulnerable function:

```
RUSTSEC-2021-0003 smallvec 1.6.0 reachable via e2e_vuln::main -> smallvec::SmallVec::insert_many
```

When the vulnerable function cannot be reached, it says so instead of failing
the build:

```
RUSTSEC-2021-0003 smallvec 1.6.0 unreachable
```

## Verdicts

Each advisory gets one verdict:

- `reachable`, with the witness chain from a crate root to the vulnerable
  function.
- `unreachable`, proven unreachable from the audited code.
- `unknown`, when it cannot be decided. Dynamic dispatch, function pointers,
  FFI, macro-expanded calls, and calls the analysis cannot resolve are
  `unknown`, never `unreachable`.

## Options

```
cargo reach audit --manifest-path <path>   audit a different workspace
cargo reach audit --advisory-db <path>     use a different advisory-db clone
cargo reach audit --no-fetch               skip fetching the advisory database
cargo reach audit --json                   machine-readable output
cargo reach audit --deny-reachable         exit non-zero if anything is reachable
cargo reach audit --fetch-fix-diffs        fetch fix-commit patches from GitHub
```

`--deny-reachable` is meant for CI: it fails the build only when a vulnerable
function is actually reachable, so an unreachable advisory does not block a
merge.

`--fetch-fix-diffs` is off by default. Audits stay offline unless you opt in.
It covers advisories that carry no affected-function data: it fetches the
fix-commit patch from GitHub and reads the changed functions from the diff.
Only GitHub commit URLs are fetched.

## How it differs from `cargo audit`

`cargo audit` answers "does this lockfile contain a vulnerable crate".
`cargo-reach` answers "can my code reach the vulnerable function". Run both:
`cargo audit` for the full list of advisories, `cargo-reach` to work out which
ones matter for your code.

## Limitations

The call graph is built from source with `syn`, so it sees what static
analysis can see. It does not see through dynamic dispatch, function
pointers, FFI, or calls hidden inside macro expansions; those come back
`unknown`. An `unknown` verdict means the tool could not decide, not that the
code is safe.

## License

Licensed under either of Apache License, Version 2.0 or MIT license, at your
option.

[RustSec Advisory Database]: https://github.com/rustsec/advisory-db
