<p align="center">
  <img src="https://raw.githubusercontent.com/Dankosik/cargo-modernize/main/.github/assets/logo.png" alt="cargo-modernize logo" width="180" />
</p>

<h1 align="center">cargo-modernize</h1>

<p align="center">
  <strong>Modernize Rust workspaces with version-accurate idioms across Rust <code>1.64</code>–<code>1.100</code> and Edition <code>2021</code> / <code>2024</code>.</strong>
</p>

<p align="center">
  <a href="https://github.com/Dankosik/cargo-modernize/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Dankosik/cargo-modernize/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://crates.io/crates/cargo-modernize"><img alt="crates.io" src="https://img.shields.io/crates/v/cargo-modernize.svg" /></a>
  <a href="https://docs.rs/cargo-modernize-catalog"><img alt="docs.rs" src="https://docs.rs/cargo-modernize-catalog/badge.svg" /></a>
  <a href="https://github.com/Dankosik/cargo-modernize/releases"><img alt="GitHub Release" src="https://img.shields.io/github/v/release/Dankosik/cargo-modernize" /></a>
  <a href="https://github.com/Dankosik/cargo-modernize/blob/main/LICENSE-MIT"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#why-cargo-modernize">Why</a> ·
  <a href="#whats-inside-the-catalog">Catalog</a> ·
  <a href="#installation">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#ci-integration-github-actions">CI</a>
</p>

`cargo-modernize` combines three tools in one fast, read-only Cargo subcommand:
1. An **embedded Open Knowledge Catalog** (`132` curated entries backed by upstream `rust-lang/rust` release inventories `1.56`–`1.100` and `1,837` triage records).
2. A **two-step AI coding-agent skill** (`guidelines list` -> `explain`) designed for Claude Code, Codex, Cursor, and Antigravity so agents write modern Rust without blowing up context windows.
3. A **sub-second, read-only workspace scanner** that detects outdated Rust syntax, stdlib patterns, `Cargo.toml` settings, and CI flags while respecting each crate's MSRV, edition, `#![no_std]` tier, `const` context, and SemVer boundaries.

---

## Quick Start

Install a prebuilt binary (works on any local Rust toolchain):

```sh
cargo binstall cargo-modernize
```

Or install on macOS / Linux without `cargo-binstall`:

```sh
curl -fsSL https://raw.githubusercontent.com/Dankosik/cargo-modernize/main/install.sh | sh
```

Scan your workspace (strictly read-only — never edits files or `.git/index`):

```sh
# Scan the current Rust workspace
cargo modernize

# Scan only lines changed since origin/main
cargo modernize --diff origin/main --format compact

# Load version-accurate modernization guidelines for your workspace MSRV & edition
cargo modernize guidelines list
```

---

## Why `cargo-modernize`?

When you bump a workspace's `rust-version` (MSRV) or migrate to **Rust Edition 2024**, dozens of cleaner, safer, and zero-dependency standard-library idioms become available — but both humans and AI coding agents tend to keep writing older patterns from memory:

| Legacy pattern | Modern Rust idiom | Stabilized |
|---|---|---|
| `once_cell::sync::Lazy` / `lazy_static!` | `std::sync::LazyLock` / `OnceLock` | Rust `1.80` / `1.70` |
| Nested `if let Some(a) = x { if cond { ... } }` | `if let Some(a) = x && cond { ... }` (`let` chains) | Rust `1.88` (Ed 2024) |
| `let x = match opt { Some(v) => v, None => return };` | `let Some(x) = opt else { return };` | Rust `1.65` |
| `futures::task::noop_waker_ref()` | `core::task::Waker::noop()` | Rust `1.85` |
| `CStr::from_bytes_with_nul(b"hi\0").unwrap()` | `c"hi"` (`C`-string literals) | Rust `1.77` |
| `let mut h = bh.build_hasher(); k.hash(&mut h); h.finish()` | `bh.hash_one(&k)` | Rust `1.71` |
| `&x as *const _` / `&mut x as *mut _` | `core::ptr::from_ref(&x)` / `from_mut(&mut x)` | Rust `1.76` |
| `Arc::try_unwrap(a).ok()` | `Arc::into_inner(a)` | Rust `1.70` |
| `Duration::from_secs(300)` | `Duration::from_mins(5)` | Rust `1.91` |
| `RUSTFLAGS="-D warnings"` in CI | `CARGO_BUILD_WARNINGS=deny` / `[build] warnings = "deny"` | Rust `1.97` |

Beyond syntax-detectable rules, `cargo-modernize` also ships **`57` `C4` type-wall guidelines** for high-leverage features that require type information (`!` `never-type`, `core::alloc::Allocator`, `core::range`, `#[expect]`, trait upcasting, `extract_if`, `as_chunks`, `div_ceil`, `midpoint`, strict provenance, `async fn` in traits, `core::error::Error`, `RwLockWriteGuard::downgrade`, `Box::new_uninit` / `Box::write`, and more).

### How It Compares to Clippy & `cargo fix`

`cargo-modernize` is built to **complement** `cargo clippy` and `cargo fix`, not replace them:

| Capability | `cargo clippy` | `cargo-modernize` |
|---|---|---|
| Requires compiling the workspace (`rustc` / `TyCtxt`) | Yes | **No** (pure lossless CST scan, ~250–300 ms on large workspaces) |
| MSRV-aware (`rust-version`, `clippy.toml`, `rust-toolchain.toml`, `#[rustversion::since]`) | Partial (opt-in `msrv`) | **Always on**, per package & per `#[rustversion]` item |
| `#![no_std]` (`core` / `alloc` / `std`) & `const` context gating | Type-checked | **Built-in** crate-tier & `const_since` gating |
| Type-dependent modernization handbook for AI agents (`C4` guidelines) | No | **Yes** (`57` curated `C4` entries via `guidelines list` + `explain`) |
| `Cargo.toml` & CI/text modernization rules (`--no-capture`, `build.warnings`, `resolver`) | No | **Yes** (`6` manifest + `2` text rules) |
| Works alongside Clippy without duplicate warnings | — | **Yes** (`--clippy-messages -` deduplication + respects `#[allow]`/`#[expect]`) |

---

## What's Inside the Catalog

1. **Open Knowledge Catalog (`cargo-modernize-catalog`)** — Zero-runtime-dependency `#![no_std]` data crate (`MSRV 1.85`) packaging build-time pre-digested upstream Rust release inventories (`1.56`–`1.100`), 100% triage coverage (`1.64`–`1.100`, `1,837` records), and **`132` modernization entries**:
   - **`C1` / `C3` executable rules (`75` total)**: `67` Rust CST rules (`32` `C1` + `35` `C3` across `1.64`–`1.100`), `6` structural `Cargo.toml` manifest rules (complementary to Cargo 1.100's native `[lints.cargo]`), and `2` non-Rust text rules (`libtest-no-capture`, `cargo-build-warnings`).
   - **`C4` type-wall guidelines (`57` total)**: rich before/after examples, behavioral edge cases, `const`/edition/`#![no_std]` metadata, upstream rustdoc links, and `rust-clippy` candidate notes.
2. **Progressive-Disclosure AI Agent Workflow** — Compact index (`guidelines list`) + on-demand multi-ID deep dive (`explain`) + diff verification (`--diff`), keeping context lean while covering 100% of `C1 + C3 + C4` idioms.
3. **Fast Read-Only Workspace Scanner** — Respects per-package `rust-version`, `clippy.toml` `msrv`, `rust-toolchain.toml`, `#![no_std]` (`core` / `alloc` / `std`), `const` contexts, `#[rustversion::since]`, `#[allow]` / `#[expect]` / `[lints.clippy]`, and public SemVer boundaries.
   - Zero working-tree or `.git/index` mutation by default (`--write-keep` is the only file-writing flag).
   - Diff-scoped scanning (`--diff [rev]` for Git `merge-base`, Jujutsu `fork_point`, or unified patch via `--diff -`), `--since <1.NN>`, `--clippy-messages <path|->`, and `--check` CI exit codes (`0` clean, `1` findings, `2` error).
   - Reports in `text`, `compact`, `github` (GitHub Actions annotations), and `json` (`cargo_metadata::Message` / `rustfix`-compatible JSONL).

---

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

Download a prebuilt archive + `.sha256` checksum for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), or Windows (`x86_64`) from [GitHub Releases](https://github.com/Dankosik/cargo-modernize/releases).

### From Source via `cargo install`

Building `cargo-modernize` from source requires **Rust `1.98+`** (`edition = "2024"`). Once built, the binary analyzes workspaces targeting **any Rust version (`1.56+`)** and **any edition (`2015`–`2024`)**:

```sh
cargo install cargo-modernize --locked
```

### AI Coding-Agent Skill (Claude Code, Codex, Cursor, Antigravity)

Install the bundled `rust-modern-guidelines` skill with [`skills`](https://skills.sh):

```sh
npx skills add Dankosik/cargo-modernize
```

Or copy [`.agents/skills/rust-modern-guidelines/SKILL.md`](https://github.com/Dankosik/cargo-modernize/blob/main/.agents/skills/rust-modern-guidelines/SKILL.md) into your repository's `.agents/skills/rust-modern-guidelines/` (or `.claude/skills/rust-modern-guidelines/`) directory. Agents will automatically follow the three-step loop:

1. `cargo modernize guidelines list` — load the compact index for the repo's exact MSRV & edition.
2. `cargo modernize explain <id>...` — pull full before/after examples and edge cases only for relevant idioms.
3. `cargo modernize --diff --format compact` — verify changed lines after editing.

---

## Usage

```sh
# Browse guidelines for the current workspace's MSRV & edition
cargo modernize guidelines list

# Focus on recent releases (e.g. Rust 1.88–1.100) or high-impact C4 idioms
cargo modernize guidelines list --since 1.88
cargo modernize guidelines list --class c4 --impact high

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

Inline suppressions require a reason so future readers know why the older form was kept:

```rust
// cargo-modernize: keep duration-units — protocol retry ladder stays in seconds
```

---

## CI Integration (GitHub Actions)

Gate pull requests on changed lines with native GitHub Actions annotations (`0` clean, `1` unsuppressed findings, `2` configuration/VCS/runtime error):

```yaml
- name: Check Rust modernization idioms on PR diff
  run: |
    curl -fsSL https://raw.githubusercontent.com/Dankosik/cargo-modernize/main/install.sh | sh
    cargo modernize --diff origin/main --format github --check
```

Deduplicate findings against Clippy in the same pipeline:

```sh
cargo clippy --workspace --all-targets --message-format=json \
  | cargo modernize --diff origin/main --clippy-messages - --format github --check
```

---

## Workspace Crates

| Crate | Purpose | MSRV |
|---|---|---|
| [`cargo-modernize`](https://crates.io/crates/cargo-modernize) | Standalone `cargo modernize` CLI subcommand (`guidelines`, `explain`, `why`, scanner, reporters) | `1.98` (analyzes `1.56+`) |
| [`cargo-modernize-core`](https://crates.io/crates/cargo-modernize-core) | Lossless CST rules, scope resolver, suggestion validator, and parallel workspace engine | `1.98` |
| [`cargo-modernize-catalog`](https://crates.io/crates/cargo-modernize-catalog) | Zero-runtime-dependency `#![no_std]` catalog of Rust `1.56`–`1.100` inventories, triage, and `132` passports | `1.85` |

---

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
