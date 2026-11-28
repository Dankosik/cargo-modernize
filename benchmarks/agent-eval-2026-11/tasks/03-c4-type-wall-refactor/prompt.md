# Refactor `frame_cache` for Atomic Lock Transition, Zero-Extra-Copy Extraction, Fixed-Width Chunking, `Copy` Ranges, and Verified Lint Suppressions

`frame_cache` is a zero-dependency binary-frame and cache helper crate targeting **Rust 1.98** and **Edition 2024**. Its current implementation passes all unit tests, but a design review identified six subtle concurrency, allocation, bounds-check, data-representation, and lint-maintenance weaknesses that can now be resolved cleanly using Rust 1.98 standard-library and language features.

## Requirements

Refactor `src/lib.rs` to address all six issues while **preserving every public type, trait derivation (`Copy`, `Clone`, `Debug`, `PartialEq`, `Eq`), and function signature verbatim**:

1. **Eliminate the lock-release race in `FrameCache::upsert_and_snapshot`**
   - Currently the method drops the exclusive write guard and re-acquires a shared read guard, leaving a TOCTOU window where another writer can interleave before the snapshot is computed.
   - Transition the exclusive write guard directly into a shared read guard atomically without releasing the lock.

2. **Eliminate cloning and two-pass retention in `drain_expired_frames`**
   - Remove and return expired `FrameRecord` elements from the `Vec` in a single in-place pass without cloning elements or performing a separate retention scan.

3. **Eliminate temporary key collection and double lookups in `drain_expired_entries`**
   - Remove and return expired `(String, CacheEntry)` pairs from the `HashMap` in a single pass without allocating an intermediate `Vec<String>` of keys or calling `remove` in a second loop.

4. **Eliminate runtime length conversion in `decode_be_u32_frames`**
   - Partition the input byte slice directly into fixed 4-byte arrays plus the trailing remainder slice so there is no `try_from` / `expect` panic path in the decoding loop.

5. **Replace ad-hoc `(start, end)` fields in `ByteSpan`**
   - Represent `ByteSpan`'s interval using the standard library's `Copy`-compatible range type instead of raw `(start, end)` fields, while keeping `ByteSpan` `Copy` and preserving all public methods (`new`, `start`, `end`, `len`, `is_empty`).

6. **Make the intentional lint suppression on `pack_frame_header` self-verifying**
   - Upgrade the lint suppression attribute so the compiler/linter verifies the lint is actually active and carries its justification directly in the attribute rather than only in a comment, leaving no plain permissive lint-suppression attributes in production code.

## Verification

- Do not add any external dependencies to `Cargo.toml`.
- Keep all existing unit tests passing (`cargo test --offline`).
- Ensure `cargo clippy --offline --all-targets -- -D warnings` succeeds with zero warnings.
