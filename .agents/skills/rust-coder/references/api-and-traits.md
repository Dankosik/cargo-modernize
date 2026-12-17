# Names and type contracts

Make the cost, direction and effect of a call apparent. Use `as_` for a cheap borrow, `to_` for conversion and `into_` for consumption. Drop obvious `get_` and repeated type names. Keep distinctions between siblings. Express timing, failure caching and effects in code and tests. Apply [AGENTS.md — Comment Policy](../../../../AGENTS.md#comment-policy).

Validate borrowed input before allocating. Use Edition 2024 **RPIT precise capturing (`use<...>`)** when the caller must release a borrow while keeping the returned `impl Trait` / `Future`.

## What the type requires

Put trait bounds on `impl` blocks or methods rather than struct definitions unless the type itself needs them for an associated type, `Drop`, or a closed domain. Borrow optional results through `Option<&T>` or `Result<Option<&T>, E>`. Provide safe `Debug`. Mark evolving public errors and commands `#[non_exhaustive]` and keep closed outcomes exhaustive. Seal only a closed protocol (**sealed trait**). Prefer a private enum inside the crate. Pin critical thread-safety (`Send + Sync`) and ABI guarantees with const assertions. For repeated identifier types a small macro can take a named predicate.

Sources: [Rust API Guidelines (`C-CONV`, `C-GETTER`, `C-STRUCT-BOUNDS`, `C-SEALED`, `C-DEBUG`)](https://rust-lang.github.io/api-guidelines/), [Rust Edition 2024 Precise Capturing](https://doc.rust-lang.org/edition-guide/rust-2024/rpit-lifetime-capture.html).
