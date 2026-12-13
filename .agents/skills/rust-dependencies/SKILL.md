---
name: rust-dependencies
description: >-
  cargo-modernize dependencies. Choosing or upgrading a crate, Cargo.toml and Cargo.lock,
  features, pinned ra_ap_* parser updates, xtask boundaries, MSRV, and edition changes.
---

# Rust Dependencies

Check `std`, `Cargo.toml`, and [workspace crates](references/workspace-crates.md) before adding or replacing a crate or writing a non-domain helper. Identify what is actually missing from the pinned version and its resolved features in `Cargo.lock`; enabling one feature on an existing consumer crate often closes the gap. Prefer a maintained crate for nontrivial generic mechanics while keeping domain policy local.

Declare every shared crate version once in `[workspace.dependencies]` and enable only required features per member crate. Update coupled families together (`ra_ap_*` + `rowan`, `toml` + `toml_edit`, `serde` + `serde_json`). Enforce the hard workspace boundaries in [AGENTS.md](../../../AGENTS.md#toolchain--dependency-constraints):

- `catalog` (`cargo-modernize-catalog`) keeps zero runtime dependencies, `#![no_std]`, and `rust-version = "1.85"`.
- `ra_ap_syntax`, `ra_ap_parser`, and `rowan` remain exact `=` pins accessed exclusively through `crates/cargo-modernize-core/src/syntax_adapter/`; update them once per Rust release alongside full catalog fixture verification.
- `ra_ap_mbe`, `ra_ap_span`, `ra_ap_syntax-bridge`, `ra_ap_tt`, and `salsa` stay strictly inside `xtask` and never enter `catalog`, `cargo-modernize-core`, or `cargo-modernize`.

When moving the workspace `rust-version` or `edition`, update `Cargo.toml`, `AGENTS.md`, `README.md`, and `.github/workflows/ci.yml` together in one reviewed change, verifying behavior beyond Cargo metadata. Review advisories, licenses (`MIT OR Apache-2.0` compatibility), build scripts, and proc-macros in proportion to trust impact.

Update `Cargo.lock` deliberately through Cargo, inspect its diff, and validate with `--locked` (`cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo xtask check-catalog`, and `cargo check -p cargo-modernize-catalog` on Rust `1.85.0` or report it `pending CI`).
