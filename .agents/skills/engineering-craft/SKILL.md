---
name: engineering-craft
description: >-
  Design deep modules, clean seams, and minimal tooling before writing code, abstractions,
  non-trivial refactors, scripts, CI/workflow glue, or xtask tooling: Native-First leverage,
  Deletion Test, Design It Twice, and native validators over wrapper scripts or harness unit tests.
---

# Engineering Craft & Deep-Module Design

Design deep modules and clean seams before writing code. Workspace boundaries, toolchain constraints, and comment rules live in [AGENTS.md](../../../AGENTS.md); Rust implementation craft lives in [rust-coder](../rust-coder/SKILL.md); crate and feature selection lives in [rust-dependencies](../rust-dependencies/SKILL.md).

## Shared Design Vocabulary

Use these terms consistently across design, [Delivery Workflow](../../workflow/delivery.md), and review:

- **Deep module:** substantial behavior and proven invariants hidden behind a narrow, stable interface (what a caller must know: types, step order, failures, rollback, and cleanup).
- **Seam:** where a module's interface lives and where tests verify it. Extend the highest existing seam until a new one is justified by the Deletion Test, an independent reason to change, or a dependency wall.
- **Adapter:** a concrete implementation behind a seam (a role, not a size) — legitimate on a real dependency wall (such as `crates/cargo-modernize-core/src/syntax_adapter/` isolating `ra_ap_syntax`/`ra_ap_parser`), never for a test mock.
- **Leverage & Locality:** capability per unit of interface complexity (`leverage`) and concentration of edits under one owner (`locality`), not lines-of-code ratios.
- **Deletion Test & Human Reading:** delete any module, type, trait, config key, or pass-through wrapper whose removal neither scatters complexity across callers nor breaks a dependency wall. Every new public item needs a live consumer, enforced invariant, or dependency boundary. Keep mode, ownership, effects, and safe retry decisions visible from the call site.

## Utility Scripts and Verification

- **Native commands over scripts-on-scripts:** invoke `cargo`, `git`, `hyperfine`, `rg`, `jq`, and `cargo xtask` directly. Add a script only when native commands cannot cover a live maintainer or CI scenario; remove wrapper layers instead of stacking them.
- **Native validators & live runs — zero harness unit tests:** verify scripts, CI workflows, and maintainer utilities with native validators (`actionlint`, `shellcheck`, `cargo fmt`, `cargo clippy`, `cargo xtask --help`), real product tests, and live runs (`cargo xtask check-catalog`, `cargo modernize`). Never write unit, grep, or mock tests on scripts, CI, or test helpers, and never add DI hooks or fake clocks solely to test harness code; delete orphaned fixtures/flags together with the glue.

## Design Order Before Code

1. **Native-First & Existing Owner:** check `std`, `Cargo.toml`, and existing workspace owners first (`syntax_adapter`, `sugg`, `conflicts`, `scope`, `workspace`, `config::write_file_atomically`, `catalog`). Converge consumers onto one owner of each invariant across every caller and decoder; for greenfield work, adapt mature prior art to workspace boundaries ([rust-dependencies](../rust-dependencies/SKILL.md)).
2. **Narrow Seam & Positive Admission:** one exhaustive positive rule (allowlist) decides validity at the boundary, and downstream code consumes the proven type. Callers on success, error, or rollback must not coordinate hidden step orders; prove invariants at the narrowest real layer ([rust-testing](../rust-testing/SKILL.md)).
3. **Design It Twice on Irreversible Seams:** for public library APIs, catalog schemas, CLI report/exit contracts, or cross-module seams, compare materially different designs on `leverage`, `locality`, and failure/rollback resilience.
4. **Locality, Zero Residue & Ratchet:** split files only by independent reasons to change (Rule of Two at the second consumer of one invariant), delete superseded paths in the same change, and ratchet recurring deterministic defects into Clippy lints, `xtask check-catalog`, or regression tests.

## Done When

- The solution builds on `std`/existing crates and one owner per invariant, passes the Deletion Test and workspace dependency walls ([AGENTS.md](../../../AGENTS.md)), and every protected invariant has a falsifiable check at its public seam.
