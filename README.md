# cargo-modernize

[![CI](https://github.com/Dankosik/cargo-modernize/actions/workflows/ci.yml/badge.svg)](https://github.com/Dankosik/cargo-modernize/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/cargo-modernize.svg)](https://crates.io/crates/cargo-modernize)
[![docs.rs](https://docs.rs/cargo-modernize-catalog/badge.svg)](https://docs.rs/cargo-modernize-catalog)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

`cargo-modernize` is a version-accurate **Open Knowledge Catalog**, **two-step AI coding-agent skill**, and **fast read-only modernization scanner** for Rust workspaces covering **Rust `1.64`–`1.100`** and **Edition 2021 / 2024**.

## What It Does

1. **Open Knowledge Catalog (`cargo-modernize-catalog`)** — Zero-runtime-dependency `#![no_std]` data crate (`MSRV 1.85`) packaging build-time pre-digested upstream Rust release inventories (`1.56`–`1.100`), 100% triage coverage (`1.64`–`1.100`, 1,837 records), and **132 modernization entries**:
   - **`C1` / `C3` executable rules (75 total)**: 67 Rust CST rules (`32` `C1` + `35` `C3` across `1.64`–`1.100`), 6 structural `Cargo.toml` manifest rules (complementary to Cargo 1.100's native `[lints.cargo]`), and 2 non-Rust text rules (`libtest-no-capture`, `cargo-build-warnings`).
   - **`C4` type-wall guidelines (57 total)**: rich before/after examples, behavioral edge cases, and `rust-clippy` candidate notes for type-dependent idioms (`!` (`never-type`), `Allocator`, `core::range`, `#[expect]`, trait upcasting, `extract_if`, `as_chunks`, `div_ceil`, `midpoint`, strict provenance, `async fn` in traits, `core::error::Error`, etc.).
2. **Two-Step AI Agent Workflow (`guidelines list` -> `explain`)** — Progressive disclosure that keeps agent context lean while covering 100% of `C1 + C3 + C4` idioms:
   ```sh
   cargo modernize guidelines list --since 1.88
   cargo modernize explain strip-circumfix map-or-default assert-matches drop-guard
   ```
3. **Fast Read-Only Workspace Scanner** — Respects per-package `rust-version`, `clippy.toml` `msrv`, `rust-toolchain.toml`, `#![no_std]` (`core` / `alloc` / `std`), `const` contexts, `#[rustversion::since]`, `#[allow]` / `#[expect]` / `[lints.clippy]`, and public SemVer boundaries.
   - Zero working-tree or `.git/index` mutation by default (`--write-keep` is the only file-writing flag).
   - Diff-scoped scanning (`--diff [rev]` for Git `merge-base`, Jujutsu `fork_point`, or unified patch via `--diff -`), `--since <1.NN>`, `--clippy-messages <path|->`, and `--check` CI exit codes (`0` clean, `1` findings, `2` error).
   - Reports in `text`, `compact`, `github` (GitHub Actions annotations), and `json` (`cargo_metadata::Message` / `rustfix`-compatible stream).

## Installation

### Prebuilt Binary via `cargo-binstall` (Recommended)

Works on any project regardless of your locally installed Rust toolchain:

```sh
cargo binstall cargo-modernize
```

### Prebuilt Binary via Shell Installer (macOS / Linux)

Downloads the latest GitHub Release archive, verifies its SHA-256 checksum, and installs `cargo-modernize` into `${CARGO_HOME:-$HOME/.cargo}/bin` (override with `INSTALL_DIR` or `VERSION=v0.1.0`):

```sh
curl -fsSL https://raw.githubusercontent.com/Dankosik/cargo-modernize/main/install.sh | sh
```

### GitHub Releases

Download a prebuilt archive for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), or Windows (`x86_64`) from [GitHub Releases](https://github.com/Dankosik/cargo-modernize/releases).

### From Source via `cargo install`

Building `cargo-modernize` from source requires **Rust `1.98+`** (`edition = "2024"`). Once built, the binary analyzes workspaces targeting **any Rust version (`1.56+`)** and **any edition (`2015`–`2024`)**:

```sh
cargo install cargo-modernize --locked
```

### AI Coding-Agent Skill

Install the bundled skill with [`skills`](https://skills.sh) or copy [`.agents/skills/rust-modern-guidelines/SKILL.md`](https://github.com/Dankosik/cargo-modernize/blob/main/.agents/skills/rust-modern-guidelines/SKILL.md) into your repository's `.agents/skills/rust-modern-guidelines/` (or `.claude/skills/rust-modern-guidelines/`) directory so coding agents consult `cargo modernize guidelines list` -> `explain` before writing Rust code and verify diffs with `cargo modernize --diff --format compact`:

```sh
npx skills add Dankosik/cargo-modernize
```

## Usage

```sh
# Browse guidelines for the current workspace's MSRV & edition
cargo modernize guidelines list

# Inspect detailed docs, before/after examples, behavior notes, and rustdoc links
cargo modernize explain duration-units strip-circumfix drop-guard

# Scan the whole workspace (read-only, exits 0)
cargo modernize

# Scan only changed lines in compact format
cargo modernize --diff --format compact

# Explain why a rule did or did not match a specific line
cargo modernize why duration-units src/lib.rs:42

# Baseline existing findings into `.cargo-modernize.toml`
cargo modernize --write-keep --reason "Initial adoption baseline"
```

Inline suppressions require a reason:

```rust
// cargo-modernize: keep duration-units — protocol retry ladder stays in seconds
```

## CI Integration

Gate pull requests on changed lines with native GitHub Actions annotations (`0` clean, `1` unsuppressed findings, `2` configuration/VCS/runtime error):

```sh
cargo modernize --diff origin/main --format github --check
```

Deduplicate findings against Clippy in the same pipeline:

```sh
cargo clippy --workspace --all-targets --message-format=json \
  | cargo modernize --diff origin/main --clippy-messages - --format github --check
```

## Development

Building from source requires Rust `1.98+` (`edition = "2024"`). `cargo-modernize-catalog` independently maintains `#![no_std]` and `rust-version = "1.85"`.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask check-catalog
cargo xtask export-clippy-candidates
```

Regenerate release inventories from upstream `rust-lang/rust`:

```sh
cargo xtask inventory 1.56..=1.100 --editions
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
