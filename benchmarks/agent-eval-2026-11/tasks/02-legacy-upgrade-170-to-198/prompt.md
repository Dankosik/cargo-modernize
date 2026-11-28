# Upgrade `event_pipeline` from Rust 1.70 (Edition 2021) to Rust 1.98 (Edition 2024)

The `event_pipeline` crate currently targets **Rust 1.70** (`edition = "2021"`). We are bumping our workspace baseline to **Rust 1.98** and **Edition 2024**.

## Requirements

1. **Manifest & dependencies (`Cargo.toml`)**
   - Update `edition` to `"2024"` and `rust-version` to `"1.98"`.
   - Remove any external dependencies that have been superseded by standard-library equivalents in Rust 1.98.
2. **Source code & unit tests (`src/lib.rs`)**
   - Modernize legacy patterns across production functions and unit tests to use idiomatic Rust 1.98 / Edition 2024 standard-library APIs and language features.
   - **Preserve every public item's exact signature and observable behavior** (SemVer compatibility for downstream callers).
3. **CI workflow (`.github/workflows/ci.yml`)**
   - Update deprecated test-runner flags and compiler warning configuration to current Rust 1.98 / Cargo conventions so warning denial applies cleanly to local crates without invalidating dependency caches.

## Verification

- All existing unit tests must continue to pass (`cargo test --offline`).
- `cargo clippy --offline --all-targets -- -D warnings` must succeed with zero warnings.
- Do not add any new external dependencies.
