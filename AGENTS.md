# Development Guidelines (`AGENTS.md`)

`cargo-modernize` is a standalone Rust workspace modernization knowledge catalog, AI agent skill, and fast read-only CLI scanner (Edition 2024, dual-licensed `MIT OR Apache-2.0`, English-only).

**Think like a maintainer.** You are responsible for the code you write and the decisions you make. Exercise independent engineering judgment. Make choices as if you will be the one maintaining, debugging, and evolving this project for years to come.

## Mandatory Pre-Flight Triggers (READ BEFORE DECIDING OR EDITING)

Before making a decision, read the matching profiles below, including during read-only review. Several triggers may apply to one file: a `--fix` change touches `rust-coder`, `rust-security`, and `rust-testing`. Give isolated subagents the relevant paths. The assigned phase still limits what each role may do.

| Decision in this task | Required source |
| --- | --- |
| Rust design, implementation, types, errors, ownership, or seams | [rust-coder](.agents/skills/rust-coder/SKILL.md) and [engineering-craft](.agents/skills/engineering-craft/SKILL.md) |
| Writing or reviewing Rust tests, rule fixtures, or choosing the proving layer | [rust-testing](.agents/skills/rust-testing/SKILL.md) |
| Profiling, benchmarking, scan time, memory, or allocation claims | [rust-performance](.agents/skills/rust-performance/SKILL.md) |
| Unexplained failure, flaky/nondeterministic output, wrong finding, panic isolation, or borrow error | [rust-debugging](.agents/skills/rust-debugging/SKILL.md) |
| Adding or upgrading crates, features, toolchain, MSRV, or edition | [rust-dependencies](.agents/skills/rust-dependencies/SKILL.md) |
| Untrusted workspace input, `--fix` path containment, subprocesses (`cargo`/`git`/`jj`/`rustc`), or resource bounds | [rust-security](.agents/skills/rust-security/SKILL.md) |
| High-risk diff review, architecture boundaries, or standalone module audit | [code-falsification-review](.agents/skills/code-falsification-review/SKILL.md) and [Rust audit](.agents/skills/code-falsification-review/references/rust-audit.md) |
| Multi-slice delivery or parallel subagent coordination | [Delivery Workflow](.agents/workflow/delivery.md) and [Agent Harness](.agents/workflow/harness.md) |
| Modernizing Rust code with `cargo-modernize` (canonical user-facing skill) | [rust-modern-guidelines](skills/rust-modern-guidelines/SKILL.md) |
| User-invoked read-only structural simplification audit | [thermo-nuclear-code-quality-review](.agents/skills/thermo-nuclear-code-quality-review/SKILL.md) |

## Workspace Structure

- `catalog` (`cargo-modernize-catalog`) — zero-runtime-dependency `#![no_std]` data crate (`rust-version = "1.85"`) packaging build-time pre-digested release inventories (`catalog/inventory/`), declarative `C1`/`C3`/`C4` rule passports (`catalog/entries/`), triage records (`catalog/triage.toml`), manifest/text rules, and paired compilable fixtures (`catalog/fixtures/`) inside its own manifest root so `cargo package` and `cargo install` are self-contained.
- `crates/cargo-modernize-core` — internal workspace engine crate powering `cargo-modernize`: inventory & passport schemas, exclusive lossless CST adapter over `ra_ap_syntax`/`ra_ap_parser` (`crates/cargo-modernize-core/src/syntax_adapter/`), Ruff-model pure Rust CST rules organized by domain (`rules/{control_flow,option_result,collections,str_bytes,io_fs_path,num_time,lazy_lock,mem_sync_ffi,syntax_macros}.rs`), compact suggestion & validation SDK (`sugg.rs`), conflict resolver (`conflicts.rs`), import scope resolver (`scope/`), `guidelines` index (`guidelines.rs`), `explain`/`why` tracer (`explain/`), and workspace/VCS/filter passes. Never installs global process hooks (`std::panic::set_hook`) on its own.
- `crates/cargo-modernize` — `cargo modernize` standalone CLI subcommand: argument parsing (`cli.rs`), silent worker panic hook installation (`main.rs`), `guidelines list`, multi-ID `explain`, `why`, report rendering (`report.rs`: `text`, `compact`, `github`, `json`), transactional `--fix` (`fix.rs`), `--write-keep`, `--check`, and exit code mapping (`0` / `1` / `2`).
- `xtask` — internal maintainer tooling (`publish = false`): `cargo xtask inventory` (extracting release inventories from `rust-lang/rust` using `ra_ap_mbe`), `check-catalog` (disk verification + `rustc` compilation of paired fixtures), `export-clippy-candidates` (local Markdown export of `C4` rules), and `stress-ui` (parser/engine stress testing).

## Toolchain & Dependency Constraints

- **Build MSRV & Binary Distribution**: Build MSRV is Rust `1.98` (`edition = "2024"`), tracking pinned `ra_ap_*` parser crates (`catalog` independently keeps `rust-version = "1.85"` with zero runtime dependencies). Note that `cargo-modernize` *analyzes* user projects targeting any Rust version (`1.56+`) and any edition (`2015`–`2024`); prebuilt binaries (`cargo-binstall`, GitHub Releases) are the primary distribution channel for users running older Rust toolchains.
- **Pinned Parser Crates**: `ra_ap_syntax` and `ra_ap_parser` (`=0.0.352`) plus `rowan` (`=0.17.0`) are pinned with exact `=` versions and accessed exclusively through the thin adapter module (`crates/cargo-modernize-core/src/syntax_adapter/`) in product crates (`cargo-modernize-core`, `cargo-modernize`, `catalog`; `xtask` uses them directly alongside `ra_ap_mbe`). Update parser versions only once per Rust release alongside full fixture execution.
- **Dependency Boundary**: `ra_ap_mbe`, `ra_ap_span`, `ra_ap_syntax-bridge`, `ra_ap_tt`, and `salsa` belong strictly to `xtask` and must never be added to `cargo-modernize-catalog`, `cargo-modernize-core`, or `cargo-modernize`.
- **Unwind Safety**: Profiles keep `panic = "unwind"` so unexpected parser or detector panics on malformed third-party files can be caught by `catch_unwind` and reported in the run summary without aborting the workspace scan; only the CLI binary (`cargo-modernize`) installs a silent panic hook.
- **Language & License**: All code, diagnostics, documentation, comments, and rule explanations are written in English. Dual-licensed under `MIT OR Apache-2.0`.

## Comment Policy

Express invariants through names, types, assertions, and tests. Capture library-behavior divergences in tests. In touched Rust code, allow only three comment forms:

1. User- or operator-facing documentation, including public `crates.io` rustdoc (`///`/`//!`) and CLI help text.
2. A one-line link to an external constraint, upstream issue, or specification section without restating the code.
3. A `// SAFETY:` justification for `unsafe`, a lint suppression with its concrete reason, or a tool marker (such as `//~ <id>` in catalog fixtures).

Before removing other comments in touched code, preserve any substantive design reason in types, tests, or documentation. Delete commented-out code.

## Required Verification Commands

Run all four checks before completing any change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask --help
```

For catalog or rule edits, also run:

```sh
cargo xtask check-catalog
```

When changing `catalog/` Rust code or build dependencies, verify the `1.85` catalog MSRV when that toolchain is installed (or report `cargo check -p cargo-modernize-catalog` on `1.85.0` as `pending CI`).

## Catalog Authoring Principles

- Derive rules strictly from primary upstream sources (`catalog/inventory/*.toml`, `rust-lang/rust` `library/` bodies and dogfooding diffs, `RELEASES.md`, and the Rust Edition Guide) and open-source corpus evidence.
- Every catalog entry must carry explicit `class` (`c1` / `c3` / `c4`), `impact`, `track`, `requires`, `confidence`, `status`, `default`, `behavior`, and `semver` metadata. Every executable `rust-ast` rule must have a 1-to-1 `RuleSpec` in `crates/cargo-modernize-core/src/rules/` plus compilable `<id>.rs` (and `<id>.fixed.rs` when emitting replacements) fixtures with both positive (`//~ <id>`) and negative twin cases.
- Do not commit untracked local scratch directories or ignored paths (`specs/`, `target/`).

## Guardrails

- **Rust changes**: The coordinator follows [rust-coder](.agents/skills/rust-coder/SKILL.md) and [pipeline.md](.agents/skills/rust-coder/references/pipeline.md). A delegated subagent executes only its assigned phase without restarting the pipeline.
- **Parallel isolation**: For concurrent writers or parallel Branch A/B work, use share-nothing ephemeral clones (`git clone --local` or native isolated branch workspaces) rather than mutating one checkout concurrently; retire scratch clones only after preserving the chosen result.
- **Agent packaging**: Maintainer engineering skills live in `.agents/skills/` (`.claude/skills` is a symlink to it). The canonical user-facing `rust-modern-guidelines` skill lives in `skills/rust-modern-guidelines/SKILL.md` (symlinked into `.agents/skills/rust-modern-guidelines` for local development and packaged via `.claude-plugin/`, `.agents/plugins/`, and `plugin.json`). Subagent roles live in `.agents/agents/`, `.claude/agents/`, and `.codex/agents/`.
