# cargo-renew

`cargo-renew` is a version-accurate **Open Knowledge Catalog**, **two-step AI coding-agent skill**, and **fast read-only modernization scanner** for Rust workspaces (`1.64`–`1.100` and Edition 2021 / 2024).

## What It Does

1. **Open Knowledge Catalog (`cargo-renew-catalog`)** — Zero-runtime-dependency `#![no_std]` data crate (`MSRV 1.85`) packaging build-time pre-digested upstream Rust release inventories (`1.56`–`1.100`), 100% triage coverage (`1.64`–`1.100`), and **92 modernization passports** across all detection classes:
   - **`C1` / `C3` executable rules (53 total)**: 46 Rust CST rules (`rules/recent.rs` for `1.88`–`1.100`, `rules/earlier.rs` for `1.64`–`1.87`), 6 structural `Cargo.toml` manifest rules (outside Cargo 1.100's native `[lints.cargo]`), and 1 non-Rust text rule (`libtest-no-capture`).
   - **`C4` type-wall guidelines (39 total)**: rich before/after examples, edge-case notes, and `rust-clippy` candidate tracking for type-dependent idioms (`DropGuard`, `extract_if`, `as_chunks`, `let` chains, `div_ceil`, `midpoint`, `strict_provenance`, `async fn` in traits, `core::error::Error`, etc.).
2. **Two-Step AI Agent Workflow (`guidelines list` -> `explain`)** — Progressive disclosure that keeps context lean while covering 100% of `C1 + C3 + C4` idioms:
   ```sh
   cargo renew guidelines list --since 1.88
   cargo renew explain strip-circumfix map-or-default assert-matches drop-guard
   ```
   A ready-to-use agent skill lives in [`.agents/skills/rust-modern-guidelines/SKILL.md`](.agents/skills/rust-modern-guidelines/SKILL.md).
3. **Fast Read-Only Workspace Scanner** — Respects per-package `rust-version`, `clippy.toml` `msrv`, `rust-toolchain.toml`, `#![no_std]` (`core` / `alloc` / `std`), `const` contexts, `#[rustversion::since]`, `#[allow]` / `#[expect]` / `[lints.clippy]`, and public SemVer boundaries.
   - Zero working-tree or `.git/index` mutation by default (`--write-keep` is the only file-writing flag).
   - Diff-scoped scanning (`--diff [rev]` for Git `merge-base`, Jujutsu `fork_point`, or unified patch on `--diff -`), `--since <1.NN>`, `--clippy-messages <path|->`, and `--check` CI exit codes (`0` clean, `1` findings, `2` error).
   - Reports in `text`, `compact`, `github` (GitHub Actions annotations), and `json` (`cargo_metadata::Message` / `rustfix`-compatible stream).

## Usage

```sh
# Browse guidelines for the current workspace's MSRV & edition
cargo renew guidelines list

# Inspect detailed docs, before/after examples, behavior notes, and rustdoc links
cargo renew explain duration-units strip-circumfix drop-guard

# Scan the whole workspace (read-only, exit 0)
cargo renew

# Scan only changed lines in compact format
cargo renew --diff --format compact

# CI gate: exit 1 if any unsuppressed findings exist on changed lines
cargo renew --diff origin/main --check

# Explain why a rule did or did not match a specific line
cargo renew why duration-units src/lib.rs:42

# Baseline existing findings into `.cargo-renew.toml`
cargo renew --write-keep --reason "Initial adoption baseline"
```

## Development

Building `cargo-renew` from source requires Rust `1.98` or newer (`edition = "2024"`). Note that `cargo-renew` analyzes user projects targeting any Rust version (`1.56+`) and any edition (`2015`–`2024`).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask check-catalog
cargo xtask export-clippy-candidates
```

Regenerate release inventories from upstream `rust-lang/rust`:

```sh
cargo xtask inventory 1.56..=1.100 --editions --std-returns
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
