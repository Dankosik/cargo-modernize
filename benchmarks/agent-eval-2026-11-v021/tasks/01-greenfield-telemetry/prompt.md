# Implement Telemetry Host & Log Helper Module

You are implementing a small zero-dependency telemetry helper crate (`telemetry_helpers`) targeting **Rust 1.98** and **Edition 2024**.

## Requirements

Implement the following public API in `src/lib.rs` using idiomatic standard-library features available in Rust 1.98 / Edition 2024. Do **not** add any external dependencies to `Cargo.toml`.

1. **`pub const DEFAULT_RETENTION: std::time::Duration`**
   - Constant retention duration equal to 5 minutes.

2. **Reserved host lookup: `pub fn is_reserved_host(host: &str) -> bool`**
   - Maintain a process-wide lazily initialized `std::collections::HashSet<&'static str>` containing `"localhost"`, `"internal"`, and `"metadata"`.
   - Return `true` iff `host` is an exact (case-sensitive) member of that set.

3. **Bracketed host parser: `pub fn parse_bracketed_host(input: &str) -> Option<&str>`**
   - Extract the inner slice wrapped by a single leading `'['` and a single trailing `']'`.
   - Return `Some(host)` only if the inner slice is non-empty and is not a reserved host; otherwise return `None`.
   - Keep the control flow concise and flat rather than using deeply nested `if` blocks.

4. **Monotonic timestamp validator: `pub fn is_monotonic_timestamps(ts: &[u64]) -> bool`**
   - Return `true` iff every consecutive pair satisfies `prev <= next` (slices of length 0 or 1 are monotonic).

5. **UTF-8-safe byte truncation: `pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str`**
   - Return the longest valid UTF-8 prefix of `s` whose byte length is at most `max_bytes`.
   - Return `s` unchanged when `max_bytes >= s.len()`, and `""` when `max_bytes` falls inside the first multi-byte character.

6. **Label normalization: `pub fn normalize_label(label: Option<&str>) -> &str`**
   - Trim leading and trailing whitespace when `Some`, or return `""` when `None`.

7. **Zero-allocation host summary formatter: `pub fn format_summary<'a>(hosts: &'a [&'a str]) -> impl std::fmt::Display + 'a`**
   - Return a lazy `Display` value that writes `hosts` joined by `", "`, substituting `"[redacted]"` for any reserved host.
   - Format lazily on demand without allocating an intermediate `String` and without defining a boilerplate wrapper struct or manual `impl Display` block.

## Verification

- Write at least 6 unit tests covering normal cases, empty inputs, multi-byte UTF-8 boundaries, reserved-host redaction, and edge cases.
- Ensure `cargo test` passes and `cargo clippy --all-targets -- -D warnings` succeeds with zero warnings.
