# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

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
