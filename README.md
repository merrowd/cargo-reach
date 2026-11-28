# cargo-reach

[![crates.io](https://img.shields.io/crates/v/cargo-reach.svg)](https://crates.io/crates/cargo-reach)
[![downloads](https://img.shields.io/crates/d/cargo-reach.svg)](https://crates.io/crates/cargo-reach)
[![CI](https://github.com/merrowd/cargo-reach/actions/workflows/ci.yml/badge.svg)](https://github.com/merrowd/cargo-reach/actions)
[![license](https://img.shields.io/crates/l/cargo-reach.svg)](https://github.com/merrowd/cargo-reach/blob/main/LICENSE-MIT)
[![docs.rs](https://docs.rs/cargo-reach/badge.svg)](https://docs.rs/cargo-reach)

cargo-reach tells you whether a vulnerable Rust dependency is actually reachable from your code.

`cargo audit` tells you a dependency has a known vulnerability. cargo-reach checks whether your code can call the vulnerable function, and shows the call path when it can.

## Install

```
cargo install cargo-reach
```

Source: https://github.com/merrowd/cargo-reach

## Usage

```
cargo reach audit
```

A reachable finding prints the call path from your code to the vulnerable function, plus the smallest fixed version when one is known. Findings come from the [RustSec Advisory Database], fetched automatically like `cargo audit` does.

Unknown means the analysis could not decide, usually because of dynamic dispatch, function pointers, FFI, or calls hidden in macro expansions. That is not the same as safe.

## License

MIT or Apache-2.0, your choice.

[RustSec Advisory Database]: https://github.com/rustsec/advisory-db
