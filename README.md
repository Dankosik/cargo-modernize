# cargo-renew

`cargo-renew` scans a Rust workspace and points out outdated idioms, `core`/`alloc`/`std` patterns, `Cargo.toml` settings, `build.rs` directives, and edition constructs that have cleaner or safer replacements in the Rust version and edition each package already targets.

## Highlights

- **Version- and edition-accurate**: derives each rule's minimum Rust version directly from upstream `#[stable]` / `#[rustc_const_stable]` / `accepted.rs` release inventories (`1.56`–`1.100`) and respects per-package `rust-version`, `clippy.toml` `msrv`, `rust-toolchain.toml`, `#![no_std]` (`core` / `alloc` / `std`), `const` contexts, and public SemVer boundaries.
- **Read-only and zero-exit by default**: `cargo renew` never modifies your working tree or VCS index unless explicitly asked.
- **Explicit verification, auto-fix, and CI modes**: supports `--verify` (compile-checked filtering without modifying the workspace), `--fix` / `--fix --verified` (transactional edits with `cargo check --all-targets` and delta-debugging rollback), and `--check` for CI gates.

## Development

Building from source requires Rust `1.98` or newer:

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Regenerate release inventories from upstream `rust-lang/rust`:

```sh
cargo xtask inventory 1.56..=1.100 --editions --std-returns
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
