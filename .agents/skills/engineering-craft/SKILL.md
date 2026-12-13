---
name: engineering-craft
description: >-
  MANDATORY for non-trivial modules, refactors, scripts, CI/workflow glue, and xtask tooling:
  Native-First lightweight leverage, Deletion Test, zero scripts-on-scripts, zero unit tests on
  scripts/CI/tests, and deep-module design.
---

# Engineering Craft & Deep-Module Design

Design deep modules and clean seams before writing code. Workspace boundaries, toolchain constraints, and comment rules live in [AGENTS.md](../../../AGENTS.md); Rust implementation craft lives in [rust-coder](../rust-coder/SKILL.md); crate and feature selection lives in [rust-dependencies](../rust-dependencies/SKILL.md).

## Shared Design Vocabulary

Use these terms consistently across design, [Delivery Workflow](../../workflow/delivery.md), and review:

- **Deep module**: Substantial behavior and invariants hidden behind a narrow, stable interface.
- **Interface**: Everything a caller must know — types, invariants, step order, failures, rollback, and cleanup guarantees.
- **Seam**: Where a module's interface lives and where tests verify it. Extend the highest existing seam until a new one is justified by the Deletion Test, an independent reason to change, or a dependency wall.
- **Adapter**: A concrete implementation behind a seam (a role, not a size). A single production adapter is legitimate on a real dependency wall (such as `crates/cargo-modernize-core/src/syntax_adapter/` isolating `ra_ap_syntax`/`ra_ap_parser`), never for a test mock.
- **Leverage & Locality**: Depth is measured not by implementation-to-interface line ratio, but by capability per unit of interface complexity (`leverage`) and concentration of edits under one owner (`locality`).
- **Deletion Test & Human Reading**: If removing a module, type, trait, config key, or wrapper does not scatter complexity across callers or break a dependency wall, delete it. Every new public item, method, wrapper, or mechanism must earn its place through a live consumer, an enforced invariant, or a dependency boundary. Simplicity lives in few concepts, states, and branches rather than compressed text — a caller sees mode, ownership, and side effects at the call site, and a maintainer reading cold can follow inputs, invariants, and failures top-to-bottom on one screen (no code-golf with cryptic names or mutations tucked inside chains, and no pass-through wrapper boilerplate over existing primitives).

## Utility Scripts and Verification

- **Direct native stack tools over scripts-on-scripts**: Invoke native commands directly (`cargo`, `git`, `hyperfine`, `rg`, `jq`, `cargo xtask`). A custom script or extra CLI wrapper is justified only when the native command cannot cover a live maintainer or CI scenario — instead of wrapping a wrapper or building a multi-mode script framework, remove the layer and keep the minimal linear invocation.
- **Prove behavior with what actually runs it**: Verify scripts, CI workflows, and maintainer utilities with native validators (`actionlint`, `shellcheck`, `cargo fmt`, `cargo clippy`, `cargo xtask --help`), real product tests, and real end-to-end runs (`cargo xtask check-catalog`, `cargo modernize`).
- **Zero unit tests on scripts, CI, or test utilities**: Do not write or keep unit, grep, or mock tests for shell scripts, CI workflows, benchmark glue, or test helpers; do not introduce command mocks, fake clocks, or DI hooks solely to test harness code. Instead, verify with native validators and live runs on real inputs; when removing glue, delete all its fixtures, flags, and callers in the same change.

## Design Order Before Code

1. **Native-First and Existing Owner (Brownfield & Greenfield)**: Check `std`, `Cargo.toml`, and existing workspace owners first (`syntax_adapter`, `sugg`, `conflicts`, `scope`, `workspace`, `config::write_file_atomically`, `catalog`). In existing code, extend or converge consumers onto one owner of the rule (tracing the invariant across every caller, decoder, and sibling path) instead of creating a parallel copy. For new work, study mature prior art and adapt it to workspace boundaries ([rust-dependencies](../rust-dependencies/SKILL.md)).
2. **Narrow Seam, Positive Admission, and Linear Flow**: At an admission or state-transition boundary, one exhaustive positive rule (allowlist) decides validity, and downstream operations consume the proven type of that decision. Ensure callers on success, error, or panic/rollback do not coordinate hidden step orders or resource lifetimes; prove invariants at the narrowest real layer ([rust-testing](../rust-testing/SKILL.md)).
3. **Design It Twice on Irreversible Seams**: For a public library API, catalog schema, CLI report/exit contract, or cross-module seam, compare materially different designs (using contrasting read-only `architect` passes on larger tasks) on `leverage`, `locality`, and failure/rollback resilience.
4. **Locality, Zero Residue, and Ratchet**: Split files by independent reasons to change (Rule of Two at the second consumer of the same invariant), delete superseded code and stale references in the same change, and promote recurring deterministic defects into Clippy lints, `xtask check-catalog`, or regression tests.

## Done When

- The solution builds on `std`/existing crates and one owner per invariant, passes the Deletion Test and workspace dependency walls ([AGENTS.md](../../../AGENTS.md)), and every protected invariant has a falsifiable check at its public seam.
