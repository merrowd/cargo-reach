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
code to the vulnerable function, and the smallest fixed version from the
advisory, when one is known:

```
RUSTSEC-2021-0003 smallvec 1.6.0 reachable via e2e_vuln::main -> smallvec::SmallVec::insert_many (upgrade smallvec to 1.6.1)
```

When the vulnerable function cannot be reached, it says so instead of failing
the build:

```
RUSTSEC-2021-0003 smallvec 1.6.0 unreachable (upgrade smallvec to 1.6.1)
```

Findings are listed most important first: reachable, then unknown, then
unreachable. On a terminal the verdict word is colored like cargo does it:
reachable in red bold, unknown in yellow, unreachable in green. Colors are
off when the output is piped, and `--color` controls that explicitly.

## Verdicts

Each advisory gets one verdict, listed most important first:

- `reachable`, with the witness chain from a crate root to the vulnerable
  function. Shown in red bold on a terminal.
- `unknown`, when it cannot be decided. Dynamic dispatch, function pointers,
  FFI, macro-expanded calls, and calls the analysis cannot resolve are
  `unknown`, never `unreachable`. Shown in yellow on a terminal.
- `unreachable`, proven unreachable from the audited code. Shown in green
  on a terminal.

## Options

```
cargo reach audit --manifest-path <path>   audit a different workspace
cargo reach audit --advisory-db <path>     use a different advisory-db clone
cargo reach audit --no-fetch               skip fetching the advisory database
cargo reach audit --json                   machine-readable output
cargo reach audit --sarif                  SARIF 2.1.0 output, for code scanning
cargo reach audit --deny-reachable         exit non-zero if anything is reachable
cargo reach audit --fetch-fix-diffs        fetch fix-commit patches from GitHub
cargo reach audit --color <auto|always|never>
                                           color the verdict word (default: auto)
```

`--color auto` colors only when stdout is a terminal, and never with
`NO_COLOR` set or `TERM=dumb`. `--color always` forces color even when
piped, `--color never` turns it off. `--json` and `--sarif` output is
never colored.

`--sarif` writes the findings as a SARIF document to stdout, with the witness
chain in each result message and the call site as its location. Redirect it to
a file to upload it to code scanning: `cargo reach audit --sarif > reach.sarif`.

`--deny-reachable` is meant for CI: it fails the build only when a vulnerable
function is actually reachable, so an unreachable advisory does not block a
merge.

`--fetch-fix-diffs` is off by default. Audits stay offline unless you opt in.
It covers advisories that carry no affected-function data: it fetches the
fix-commit patch from GitHub and reads the changed functions from the diff.
Only GitHub commit URLs are fetched.

## Continuous integration

Drop it into a workflow with the install and the audit as two steps:

```yaml
name: cargo-reach
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo install cargo-reach
      - run: cargo reach audit --deny-reachable
```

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
