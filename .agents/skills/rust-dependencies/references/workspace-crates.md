# Workspace utility crates & conventions

Consult the section matching your task before adding a dependency or rolling a custom helper. For adding or upgrading any crate, feature, or toolchain pin, follow [rust-dependencies](../SKILL.md) and the hard boundaries in [AGENTS.md](../../../../AGENTS.md#toolchain--dependency-constraints).

## Parsing, syntax trees, and manifests

- **Lossless Rust CST parsing (`cargo-modernize-core`)** — `ra_ap_syntax`, `ra_ap_parser`, `rowan`: exact `=` pins, accessed exclusively through `crates/cargo-modernize-core/src/syntax_adapter/`. Never import them directly from rules or CLI code.
- **TOML parsing and format-preserving manifest edits** — `toml`, `toml_edit`: use `toml` for read-only deserialization of catalog/config/manifests and `toml_edit` where formatting-preserving TOML updates are required.
- **Serialization and JSON reports** — `serde`, `serde_json`: derive deserializers on passive input records and validate into checked domain types at the boundary.
- **Cargo workspace metadata** — `cargo_metadata`: canonical workspace/member/target discovery (`workspace/`).
- **Text-rule regex matching** — `regex`: compile once in `text_rules.rs`; avoid regexes where CST inspection or fixed ASCII byte checks are cleaner and faster.

## Filesystem traversal, parallelism, hashing, and CLI

- **Parallel per-file scanning** — `rayon`: run via `LazyWorkerPool` with explicit 16 MiB worker stacks and per-file `catch_unwind` isolation (`scan_scope/runner.rs`); sort results deterministically after parallel execution.
- **Workspace file walking and glob filters** — `ignore`, `globset`: respect workspace traversal rules and filter globs without treating `.gitignore` as a security boundary.
- **Fast internal hashing** — `rustc-hash` (`FxHashMap` / `FxHashSet`): internal, bounded keys where order does not leak to output; use `BTreeMap` / `BTreeSet` or explicit sorting for every user-visible output.
- **Fingerprinting** — `sha2`: deterministic `FingerprintV1` digests (`fingerprint.rs`).
- **Typed library errors** — `thiserror`: structured `ModernizeError` variants (`error.rs`); preserve `#[source]` and verify the CLI boundary (`crates/cargo-modernize/src/main.rs`, which currently prints `{err}` directly) renders the cause once without dropping or duplicating it.
- **CLI argument parsing** — `clap` (`derive`): confined to `crates/cargo-modernize/src/cli.rs`.

## Testing and maintainer tooling

- **Property testing and temporary workspaces (`dev-dependencies`)** — `proptest`, `tempfile`: metamorphic rule/renderer tests (`metamorphic_proptest.rs`) and isolated CLI workspace tests (`crates/cargo-modernize/tests/`).
- **Upstream `rust-lang/rust` extraction (`xtask`-only)** — `ra_ap_mbe`, `ra_ap_span`, `ra_ap_syntax-bridge`, `ra_ap_tt`, `salsa`: strictly confined to `xtask/Cargo.toml`; never add to `catalog`, `cargo-modernize-core`, or `cargo-modernize`.

## Standard library replacements (do not add external crates)

- **Lazy or one-time initialization** — `std::sync::OnceLock`, `std::sync::LazyLock` (Rust `1.70` / `1.80`, within build MSRV `1.98`): do not add `once_cell` or `lazy_static`.
- **Zero-allocation streaming formatters** — `core::fmt::from_fn` (Rust `1.93`, within build MSRV `1.98`; avoid inside `catalog` whose MSRV is `1.85`).
- **Scoped RAII cleanup guards** — write a small local `struct` with `Drop` on build MSRV `1.98` (or use `std::mem::DropGuard` once workspace MSRV reaches `1.100+`); do not add `scopeguard`.

## Exclusions

- **`catalog` (`cargo-modernize-catalog`)**: strictly `#![no_std]` with zero runtime dependencies and `rust-version = "1.85"` (`serde`/`toml` allowed only in `[build-dependencies]`).
- **Async runtimes & network clients**: `cargo-modernize` is a synchronous, offline CLI scanner — do not add `tokio`, `reqwest`, or HTTP/async runtimes to `catalog`, `cargo-modernize-core`, or `cargo-modernize`.
