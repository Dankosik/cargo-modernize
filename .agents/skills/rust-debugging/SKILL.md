---
name: rust-debugging
description: >-
  Diagnostics in cargo-modernize. Failing or flaky tests, nondeterministic findings, wrong or
  missing rule matches, CST span mismatches, panic isolation, and borrow errors.
---

# Rust Debugging

Locate the earliest observable divergence between intended and actual behavior. Which single observation separates the competing explanations? Reproduce the failure at the narrowest layer that preserves its cause, changing one condition at a time.

- Match the probe to the failure boundary: compiler/lint output for static errors; the lossless CST in `crates/cargo-modernize-core/src/syntax_adapter/` for parse or byte-offset mismatches; rule `requires`, edition, `no_std`, `const`, and `semver` gates for missing or spurious findings; and `cargo modernize explain <id>` / `why` for admission decisions.
- Check `WorkspaceScanStats` and structured error chains directly: the scan worker's `catch_unwind` paired with the CLI silent panic hook hides panic output by design so one malformed file does not abort the scan. Reproduce worker panics at the core `scan_file_*` layer outside the silent hook rather than weakening isolation.
- On mutation-test timeouts, verify whether the test started, whether CPU oversubscription (`-j`) caused starvation, or whether a real loop/hang exists; reproduce at the same scope before classifying.
- For nondeterministic output, test concrete causes: `rayon` completion order leaking past sorting, coarse `WorkspaceScopeCache` keys colliding across editions/crates, filesystem iteration order, stack pressure on deeply nested syntax trees (vs the 16 MiB worker stack), or child `cargo`/`git` processes inheriting unexpected environment variables.
- For borrow or lifetime errors, trace the last use of each value by every owner before adding `.clone()`, `Arc`, or shared locks.

Separate pre-existing baseline failures from regressions of the current change. When an explanation is falsified, replace it rather than stacking retries, caught panics, or sleeps. State clearly what is proven and what remains unknown. When fixing, repair the causal owner, replay the original reproducer, keep focused regression coverage, and remove temporary probes.
