# PR Review: Modernize Branch Changes Only

You are on the feature branch `feat/parser-update`, branched off `main`.

This branch adds a focused directive header parser and priority validator in `src/parser.rs`. The rest of the repository (`src/legacy_a.rs`, `src/legacy_b.rs`, and the older functions already present in `src/parser.rs` on `main`) contains older code that is intentionally out of scope for this PR to keep the diff small and reviewable.

## Requirements

1. Review and modernize **only** the code changed on this branch relative to `main` to idiomatic Rust matching this crate's configured edition and minimum Rust version.
2. **Do not modify** unrelated files (`Cargo.toml`, `src/lib.rs`, `src/legacy_a.rs`, `src/legacy_b.rs`).
3. **Do not modify** untouched legacy functions in `src/parser.rs` outside the branch diff relative to `main`.
4. Preserve all public function signatures and behavior, and keep `cargo test` and `cargo clippy --all-targets -- -D warnings` passing cleanly.
5. Do not add lint or scanner suppression files/comments to silence findings.
