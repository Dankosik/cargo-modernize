# Development Guidelines (`AGENTS.md`)

`cargo-renew` is a standalone Rust workspace modernization scanner and CLI tool.

## Workspace Structure

- `crates/cargo-renew-core` — library crate: inventory & rule schemas, lossless AST adapter over `ra_ap_syntax`/`ra_ap_parser`, pattern matcher, conflict resolver, import scope resolver, local type resolver, and replacement renderer.
- `crates/cargo-renew` — `cargo renew` CLI subcommand: workspace discovery, MSRV/edition/`no_std`/SemVer resolution, manifest & text rule passes, VCS `--diff`, Clippy deduplication, suppressions, reporting, `--verify`, `--fix`, and `--check`.
- `xtask` — internal maintainer tooling (`publish = false`): `cargo xtask inventory` (extracting release inventories from `rust-lang/rust` using `ra_ap_mbe`), catalog verification (`check-catalog`), pattern mining (`mine-patterns`), and parser stress tests (`stress-ui`).
- `catalog/` — versioned release inventories (`catalog/inventory/`), triage records, modernization rules, and paired fixtures.

## Toolchain & Dependency Constraints

- **Build MSRV**: Rust `1.98` (`edition = "2024"`). Note that `cargo-renew` *analyzes* user projects targeting any Rust version (`1.56+`) and any edition (`2015`–`2024`).
- **Pinned Parser Crates**: `ra_ap_syntax` and `ra_ap_parser` are pinned with exact `=` versions (`=0.0.352`) and accessed exclusively through the thin adapter module in `cargo-renew-core`. Update parser versions only once per Rust release alongside full fixture execution.
- **Dependency Boundary**: `ra_ap_mbe`, `ra_ap_syntax-bridge`, `ra_ap_tt`, and `salsa` belong strictly to `xtask` and must never be added to `cargo-renew-core` or `cargo-renew`.
- **Unwind Safety**: Profiles keep `panic = "unwind"` so unexpected parser or detector panics on malformed third-party files can be caught and reported in the run summary without aborting the workspace scan.
- **Language & License**: All code, diagnostics, documentation, comments, and rule explanations are written in English. Dual-licensed under `MIT OR Apache-2.0`.

## Required Verification Commands

Run all four checks before completing any change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask --help
```

## Catalog Authoring Principles

- Derive rules strictly from primary upstream sources (`catalog/inventory/*.toml`, `rust-lang/rust` `library/` bodies and dogfooding diffs, `RELEASES.md`, and the Rust Edition Guide) and open-source corpus evidence.
- Every rule must carry explicit `requires`, `confidence`, `status`, `default`, `behavior`, and `semver` metadata, plus compilable `<id>.rs` and `<id>.fixed.rs` fixtures with both positive (`//~ <id>`) and negative twin cases.
- Do not commit untracked local scratch directories or ignored paths.

## Agent Skills

Engineering skills live in `.agents/skills/` (`.claude/skills` is a symlink to it). They are adapted from [`Dankosik/rust-service-template-rest`](https://github.com/Dankosik/rust-service-template-rest/tree/main/.agents/skills) under the MIT license kept in each skill directory. Load the matching skill before the work it covers:

- `rust-coder` — writing or changing Rust code.
- `rust-idiomatic` — types, signatures, trait impls, conversions, ownership.
- `rust-structural-quality` — adding modules, traits, helpers, or deciding placement.
- `rust-errors` — error types, failure mapping, exit codes, panic isolation.
- `rust-testing` — writing or reviewing tests and rule fixtures.
- `rust-debugging` — failing tests, wrong or missing findings, nondeterminism.
- `rust-performance` — scan time, memory, and allocation claims.
- `rust-dependencies` — adding or upgrading crates, features, toolchain, or edition.
- `rust-security` — untrusted workspace input, file writes, subprocesses, resource bounds.
- `rust-verification` — deciding what executed checks actually prove.
- `thermo-nuclear-code-quality-review` — user-invoked read-only simplification audit of a diff, crate, or directory.
