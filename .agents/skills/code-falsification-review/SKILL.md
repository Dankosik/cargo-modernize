---
name: code-falsification-review
description: >-
  MANDATORY when reviewing PRs, diffs, architecture boundaries, standalone modules, or test
  falsifiability: two-axis independent falsification review (Spec/Tests + Workspace Invariants/Deep
  Craft).
---

# Code Falsification Review

Independent two-axis falsification of a fixed diff, design, or module against [AGENTS.md](../../../AGENTS.md) and [engineering-craft](../engineering-craft/SKILL.md). On Rust diffs and standalone crate/module audits, also load [references/rust-audit.md](references/rust-audit.md).

## Independence Rules

1. **Fresh read-only context**: Give the reviewer only the fixed diff or module, paths, original goal/contract, and raw verification receipts — never author rationale or self-review.
2. **Unmerged axes**: Publish `## Axis 1` and `## Axis 2` separately without collapsing or re-ranking across them.
3. **Refutation bar**: Reproduce every finding in code (`red`) before editing and check the fix against the Deletion Test; refute false positives with direct code evidence.

## Axis 1 — Spec and Test Falsifiability

- Missed requirements, scope drift, or broken producer-to-consumer flow (`catalog` ↔ `cargo-modernize-core` ↔ `cargo-modernize` ↔ `xtask`).
- **Mutation Mental Test**: Inverting or deleting each guarded branch must break a test. Require independent expected values, no mocking of the tested boundary, paired positive/negative catalog fixtures for executable rules, and no weakened security or rollback assertions.

## Axis 2 — Workspace Invariants and Seam Depth

1. Check non-lintable workspace boundaries from [AGENTS.md](../../../AGENTS.md):
   - `catalog` stays `#![no_std]`, zero runtime dependencies, `rust-version = "1.85"`.
   - `ra_ap_syntax`, `ra_ap_parser`, and `rowan` stay exact `=` pins accessed exclusively through `crates/cargo-modernize-core/src/syntax_adapter/` in product crates (`xtask` may import them directly for upstream extraction).
   - `ra_ap_mbe`, `ra_ap_span`, `ra_ap_syntax-bridge`, `ra_ap_tt`, and `salsa` stay strictly inside `xtask`.
   - `panic = "unwind"` stays intact, per-file worker panics stay isolated via `catch_unwind` and accounted in run stats, and installing the global panic hook (calling `install_cli_silent_panic_hook`, which wraps `std::panic::set_hook`) stays strictly in `crates/cargo-modernize/src/main.rs` (never invoked implicitly by library calls).
   - `--fix` stays read-only by default, workspace-root contained after symlink canonicalization, atomic per file, and rollback-safe on failed `--verify`.
   - Output ordering, paths, and fingerprints remain deterministic across `rayon` threads and OS path separators.
2. **Mandatory Axis 2 question**: *Who now has to know step order, cleanup, and failure recovery, and across how many callers is that knowledge duplicated?* Flag `Middle Man` (Deletion Test), `Divergent Change`, `Shotgun Surgery`, multiple owners of the same rule, drifting denylists, explanatory comments outside [AGENTS.md — Comment Policy](../../../AGENTS.md#comment-policy), and speculative boilerplate. Block as Deletion Test violations ([engineering-craft](../engineering-craft/SKILL.md#utility-scripts-and-verification)) any scripts-on-scripts wrappers, tests-on-tests, unit/grep/mock tests on scripts, CI, or test helpers, and DI hooks/mocks added solely for them.

For a duplication finding, identify the contract that requires both paths to change together. Show what a maintainer could miss by editing just one. Similar code can serve independent policies.

## Verdict

- **`Blocking`**: `<file>:<line>` + reachable counterexample (or two independently edited copies of one rule) + minimal fix. Omit cosmetic preferences.
- **`Advisory`**: Non-blocking improvements kept separate from blockers.
- Assign exactly one verdict: `PASS` (`0` Blocking findings and sufficient evidence), `FAIL` (`>= 1` anchored Blocking finding), or `NEEDS_PARENT` (missing spec, policy, or authority — name the decision owner). Mark unexecuted checks `pending CI`.
