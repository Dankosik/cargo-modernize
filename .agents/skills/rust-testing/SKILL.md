---
name: rust-testing
description: >-
  cargo-modernize testing. Choosing the proving layer, writing or auditing Rust tests, paired
  catalog fixtures, compile_fail doctests, metamorphic properties, and CLI workspace integration.
---

# Rust Testing

Which plausible contract violation would break this test? Pick the narrowest layer where the distinction is observable. Keep the decisive input, event order, and an expected outcome derived independently of the implementation visible in the test itself. Respect role boundaries and file freezes.

- Verify pure logic directly with unit tests beside the owning module in `cargo-modernize-core`; verify public contracts through the public API or CLI binary (`crates/cargo-modernize/tests/`). Reserve inline `#[cfg(test)]` for private algorithms and unreachable internal ceilings.
- Pair every executable catalog rule with compilable `<id>.rs` (`//~ <id>` markers) and `<id>.fixed.rs` fixtures plus a negative twin, verified via `cargo xtask check-catalog`. Use `crates/cargo-modernize-core/tests/metamorphic_proptest.rs` for matcher and renderer invariants across generated inputs.
- Exercise real `cargo`, `git`, and the `ra_ap_syntax` adapter over `tempfile` workspaces whenever discovery, MSRV/edition resolution, `--diff`, `--verify`, `--fix`, `--check`, or exit codes belong to the claim. Reserve injected doubles (such as `TEST_PANIC_RULE_ID`) strictly for fault injection. Never mock internal module seams.

After a failure, check the state left for the next caller or on disk (a failed `--fix --verify` must roll back cleanly; a worker panic must stay contained to that file and increment run stats). Cover supported editions (`2015`–`2024`), `no_std`/`alloc`/`std` tiers, MSRV boundaries (`requires - 1` vs `requires`), and `const`/macro contexts whenever rule admission depends on them. Never weaken path-containment, panic-isolation, or rollback assertions. When uncertain, confirm that breaking the production invariant turns the test red. Targeted `cargo mutants --package <pkg> --file <path>` complements phase checks.

Keep finding order, normalized paths, and fingerprints deterministic across `rayon` thread schedules, filesystem iteration order, OS path separators, and environment variables. Never synchronize tests with wall-clock sleeps.

Filtered runs (`cargo test -p <pkg> <filter>`) can exit `0` with zero executed tests — always verify the names and non-zero count of executed cases. `cargo test --workspace` runs doctests by default, whereas `--tests`/`--lib` skips them; run `cargo test --doc -p <pkg>` explicitly for `compile_fail` boundaries. For shell scripts, CI workflows, and test utilities, use [native validators and live runs](../engineering-craft/SKILL.md#utility-scripts-and-verification) with zero unit tests.
