# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-02

### Fixed

- **`from-utf8-lossy-owned` false-positive guards**:
  - Rejects stack arrays (`let buf = [0u8; 12]`, `to_{be,le,ne}_bytes()`), byte literals, references, slices, `.bytes()`, and non-`Vec<u8>` closure parameters while preserving owned/destructured `Vec<u8>` findings.
  - Rejects moving fields out of borrowed or shared receivers (`&self.body`, `&mut self.body`, `&resp.body` where `resp: &T` / `Arc<T>` / `Rc<T>`, dereferenced or indexed containers).
- **`duration-units` readability guard**: skips composite additive/subtractive constant expressions (e.g., `Duration::from_secs(4 * 86_400 + 6 * 3_600 + 59 * 60)`) instead of collapsing mixed-unit durations into opaque single-unit literals like `Duration::from_mins(6179)`.

## [0.2.1] - 2026-11-28

### Added

- **`guidelines list --format compact`**: ultra-dense one-line-per-rule output tailored for tight AI agent context budgets (eliminates CLI friction when agents pass `--format compact` to `guidelines list`).
- **Reproducible agent & engine benchmark (`benchmarks/agent-eval-2026-11/`)**: 30-run single-pass evaluation across `baseline`, `prompt-only`, and `cargo-modernize` on two frontier models plus deterministic context-budget and scanner-speed benchmarks.
- Root `.cargo-modernize.toml` excluding `benchmarks/**` intentional legacy starter fixtures from self-scans.

### Fixed

- **Catalog behavioral accuracy (`C4` entries)**: replaced `behavior = "none"` with explicit `[entry.behavior]` tables documenting overflow, rounding, stack-allocation, and locking/TOCTOU differences on `int-div-ceil`, `num-midpoint`, `rwlock-downgrade`, and `new-zeroed-uninit-alloc`.
- **AI skill token & turn efficiency (`skills/rust-modern-guidelines/SKILL.md`)**: guides agents to start with `--impact high --format compact`, batch all relevant IDs into one `explain` call, and run `--diff --format compact` once alongside `cargo test` / `cargo clippy`.

## [0.2.0] - 2026-11-28

### Added

- **Opt-in transactional `--fix` mode** (default invocation remains 100% read-only):
  - `--fix` applies non-overlapping `MachineApplicable` replacements in place with Git clean-tree enforcement (`--allow-dirty` to override), canonical workspace-root containment (rejecting symlink escapes), atomic writes, and bounded multi-pass resolution for nested deferred edits.
  - `--allow-maybe-incorrect` opts into `MaybeIncorrect` replacements; `--dry-run` previews planned edits without modifying disk; `--verify` runs `cargo check --workspace --all-targets` and transactionally rolls back every modified file on compilation failure.
- **6 new executable `rust-ast` rules** (expanding the catalog from `132` → `141` entries, `73` Rust CST rules + `6` manifest + `2` text + `60` `C4`):
  - `str-from-utf8` (`1.87`, `C1`, `MachineApplicable`, `const`)
  - `future-prelude` (`1.85` / Edition `2024`, `C1`, `MachineApplicable`, `default = "off"`)
  - `std-hash-exports` (`1.76`, `C1`, `MachineApplicable`)
  - `std-future-primitives` (`1.64`, `C1`, `MachineApplicable`, dep-gated on `futures` / `futures-util`)
  - `option-unzip` (`1.66`, `C3`, `MaybeIncorrect`)
  - `slice-split-off` (`1.87`, `C3`, `MaybeIncorrect`, safe `split_first` / `split_last` + reassignment form)
- **3 new `C4` guidelines** (`int-strict-ops`, `iter-chain-fn`, `rustc-hygiene-lints`) and `Path::new(&os_str).display()` coverage in `os-str-display`.
- **Autofix for `pin-macro`**: lifts replacements to `EXPR_STMT` (`ReplacementKind::Stmts`), handles single/multi-arg idents and `let x = expr;`, infers `let` vs `let mut` to avoid `unused_mut`, and respects `use {std,core}::pin::pin;`.
- **Native AI agent plugin manifests** (`.claude-plugin/`, `.agents/plugins/`, `plugin.json`) and repository icon/social preview assets.
- **CLI & summary ergonomics**:
  - Summary footer itemizes off-by-default rules (`[id: count; pass --enable <id>]`) and non-`vendor` excluded Cargo sub-workspaces.
  - `guidelines list` surfaces `default` in JSON and `, off` tags in text output.
  - `--rule`, `--enable`, and `--disable` accept comma-delimited rule lists; `waker-noop` adds legacy alias `noop-waker`.

### Changed

- **Expanded `cargo-build-warnings` text rule**: now also detects `RUSTDOCFLAGS="-D warnings"` and `cargo clippy ... -- -D warnings` while retaining its SIMD literal prefilter.
- **Expanded rule coverage & formatting**:
  - `map-or-default`: supports `<T>::default`, unshadowed std empty `::new` (`String::new`, `Vec::new`, etc.) as `Check`, and `.map_or("", ...)` / `.map_or(&[], ...)`.
  - `io-read-to-string`: supports `.unwrap()`, `.expect(...)`, and UFCS `Read::read_to_string(&mut r, &mut s)`.
  - `local-key-cell-methods`: supports `*cell.borrow_mut() = expr` → `KEY.set(expr)`.
  - `vec-from-fn`: supports unturbofished `.collect()` under `let x: Vec<T>` / `-> Vec<T>`, rejecting non-`usize` end literals and closure parameter type annotations.
  - `strip-circumfix`: flattens multi-term (including parenthesized) `&&` chains without bridging across explicit parentheses.
  - `let-chains`: supports `while let ... { if cond { break; } ... }` (rejecting labeled/valued `break` and `else`).
  - `assert-matches` & `bool-ok-or`: import-aware `assert_matches!`, `const_format::formatcp!` control-flow allowlist, and >100-col line wrapping inside macro fragments (`proptest!`).
- Aligned `drop-guard` and `waker-noop` catalog passport descriptions with detector scope, and documented `.err()` / `.ok()` fallback on `assert-matches`.

### Fixed

- **Scope resolution & `[dev-dependencies]`**: two-pass bare sibling glob classification (`use test_support::*;`), Edition 2018+ external-crate resolution past opaque globs (downgrading to `Check` instead of dropping findings), and `[dev-dependencies]` visibility inside `#[cfg(test)]` modules.
- **Macro fragment parsing & isolation**: allowlisted `assert_matches!` / `debug_assert_matches!` and qualified `{std,core}::pin::pin!`, added `Pat if <guard>` and `tokio::select!` arm extraction, fixed nested fragment stats propagation, and caught upstream `ra_ap_parser` debug assertions on malformed macro fragments.
- **False-positive guards**: `from-utf8-lossy-owned` rejects `Bytes` / `BytesMut` and non-`Vec<u8>` producers (`.to_bytes()`, `.freeze()`); `result-option-inspect` rejects non-`Result` `.map_err` receivers (`Limited::new`, `BodyExt`, futures/streams/services).
- **`cargo modernize why`**: Gate 8 now traverses macro fragments, reports `resolves_to` provenance (glob/shadow/mismatch), records `validate_replacement` rejections, and reports Gate 6 conflict suppression.

## [0.1.0] - 2026-11-27

### Added

- **`cargo-modernize-catalog` (`#![no_std]`, MSRV `1.85`, zero runtime dependencies)**:
  - Pre-digested upstream Rust release inventories for `1.56`–`1.100` plus Edition 2021 and Edition 2024 inventories.
  - 100% triage coverage across Rust `1.64`–`1.100` (1,837 records).
  - 132 modernization entries: 67 Rust CST rules (`32` `C1` + `35` `C3`) with paired compilable fixtures, 6 `Cargo.toml` manifest rules, 2 non-Rust text rules (`libtest-no-capture`, `cargo-build-warnings`), and 57 `C4` type-wall guidelines with before/after examples and `rust-clippy` candidate notes.
- **`cargo-modernize-core` & `cargo modernize` CLI**:
  - Two-step progressive-disclosure workflow: `cargo modernize guidelines list` (text & JSON) and multi-ID `cargo modernize explain <id>...`, plus ready-to-use AI agent skill in `.agents/skills/rust-modern-guidelines/SKILL.md`.
  - Read-only workspace scanner respecting per-package `rust-version`, `clippy.toml` `msrv`, `rust-toolchain.toml`, `#![no_std]` (`core` / `alloc` / `std`), `const` contexts, `#[rustversion::since]`, `#[allow]` / `#[expect]` / `[lints.clippy]`, and SemVer boundaries.
  - Context and rejection tracer (`cargo modernize why <rule> <file:line[:col]>`).
  - Diff-scoped scanning (`--diff [rev|-]` for Git, Jujutsu, and stdin unified patches), `--since <1.NN>`, `--clippy-messages <path|->` deduplication, hierarchical `.cargo-modernize.toml` & reasoned inline `// cargo-modernize: keep` suppressions, and `--write-keep --reason <TEXT>` onboarding.
  - Report renderers for `text`, `compact`, `github`, and Cargo `compiler-message` `json`, with `--check` exit codes (`0` clean, `1` findings, `2` error).
  - `cargo-binstall` metadata and cross-platform GitHub Release packaging (`x86_64`/`aarch64` Linux, `aarch64`/`x86_64` macOS, `x86_64` Windows).
