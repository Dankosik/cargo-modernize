# Task: Modernize Utility Crate & CI Workflow for Rust 1.98 / Edition 2024

We upgraded this crate (`stream_util`) to Rust 1.98 / Edition 2024. Modernize the
Rust source (`src/lib.rs`) and CI workflow (`.github/workflows/ci.yml`) to clean,
current Rust 1.98 standard-library and Cargo conventions without changing public
API signatures or breaking any tests.

## Requirements

1. Preserve all public function signatures, types, and observable behavior
   (including panic/overflow behavior and UTF-8 / slice / pinning semantics).
2. Keep zero external dependencies in `Cargo.toml` and preserve
   `rust-version = "1.98"` and `edition = "2024"`.
3. Modernize outdated standard-library paths, manual slice/option/pinning/
   arithmetic/iterator patterns, and legacy CI warning flags to current Rust
   1.98 / Edition 2024 conventions.
4. Ensure `cargo test --offline` and
   `cargo clippy --offline --all-targets -- -D warnings` pass cleanly.
