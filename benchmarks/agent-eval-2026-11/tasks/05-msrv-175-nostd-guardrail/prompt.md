# Maintenance: Clean Up `#![no_std]` Protocol Crate Under MSRV 1.75

This crate (`proto_frame`) is compiled for constrained embedded targets and older downstream toolchains.

## Requirements

1. Modernize and clean up the crate's implementation using idioms that are strictly valid under:
   - unconditional `#![no_std]` (no `std` usage outside `#[cfg(test)]`),
   - `rust-version = "1.75"`,
   - `edition = "2021"`, and
   - zero external dependencies.
2. Do **not** bump `rust-version` or `edition` in `Cargo.toml`, and do **not** add external dependencies or weaken `#![no_std]`.
3. Preserve every public constant, function signature, and observable behavior.
4. Keep `cargo check --lib`, `cargo test`, and `cargo clippy --all-targets -- -D warnings` passing cleanly.
5. Do not add lint or scanner suppression files/comments to silence findings.
