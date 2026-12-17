# Session 0 — Public API and wire contract

Use this brief only when the public or wire contract changes. Work from the task contract, `Cargo.toml` and existing crate source. Leave implementation, testing and audit references closed. Hand the implementers a small compiling surface that makes the caller's obligations clear and leaves runtime choices open.

## Design for the caller

Before writing files, contrast two materially different designs for the one or two hardest public choices. Try a concrete boundary case in caller syntax. What would a client reasonably do next on the strength of the name and return type? If that action is unsafe, expose the missing distinction in the contract. Make direction, inclusivity, replay, partial progress and the moment work begins unambiguous. Match wire and domain shapes where possible. Keep wire-only helpers private. Export only what an external caller constructs, passes or inspects.

- Use named fields for groups of four or more coupled settings and for adjacent same-type inputs whose order affects behavior or diagnostics. Keep one or two heterogeneous inputs positional. Avoid boolean mode flags, swappable tuples and ambiguous absence. Keep mutually exclusive data on its variant.
- Convert passive input once into an opaque validated type with private fields and getters (`const fn` where const-compatible). Preserve mandated input signatures. Protect invariant-bearing outputs from invalid construction. Wrap secrets privately with redacted `Debug` and constant-time matching.
- Use `BTreeSet`/`BTreeMap` when deterministic iteration order or range queries matter (`HashSet`/`HashMap` when only O(1) membership matters). Model mutually exclusive per-key states in one map so a key cannot appear in conflicting buckets simultaneously. Include `is_empty()` alongside `len()`.
- Borrow previews through `&self` and slices or iterators. Distinguish what the iterator borrows from what a saved item borrows. Separate mutation through `&mut self`. Use `Arc<str>` or compact handles for validated identifiers repeatedly shared across snapshots, keys or tasks.
- For synchronous admission changes, deadline capture, barrier registration or immediate wakeup, expose `fn -> impl Future<…> + Send + use<…>`. Use precise captures also when a caller must renew, release or drop a handle while waiting. An `async fn` starts on poll.
- Provide standard value traits where supported, including `Debug`, `Clone`, equality and natural ordering or hashing. Give string identifiers `Display`, `AsRef<str>`, and `Borrow<str>` (with matching `Eq`/`Ord`/`Hash`) when borrowed map lookup matters. Never format sensitive data through derived diagnostics.

Separate disjoint failure phases. Give each caller remedy a stable variant or wire code with safe values, limits, both ends of a broken relation and outer and inner context. Avoid field names as error strings and dataless merged failures. Keep the underlying cause out of outer `Display`. Evolving public errors are `#[non_exhaustive]`. Recover rejected payloads through `into_payload(self)` and redact their `Debug`.

## Compiling skeleton

Keep the skeleton compact and minimal — no speculative surface beyond the contract. Check that the existing dependencies can implement every promise. Use a named predicate for repeated identifier types. Omit builders for plain input structs, internal DTO exports and single-implementation traits without a dependency boundary.

Keep the root an index of private modules and explicit exports. Follow [AGENTS.md — Comment Policy](../../../../AGENTS.md#comment-policy). Preserve untouched files, existing bodies outside changed signatures and existing tests. No new tests, runtime logic, algorithms, speculative types or dependency changes. Only a new workspace crate may need a new manifest.

Use `todo!()` for every nontrivial new or changed body, including constructors, parsing and validation. Only derives, error attributes, one-line const getters, `Display`, `Debug`, `Borrow`, `AsRef` and `is_empty` can be implemented here. Keep private placeholders minimal. Use a typed unreachable `std::iter::empty()` after `todo!()` with a local allowance for opaque iterator stubs, and `async move { todo!() }` for futures. Avoid crate-wide allowances.

Run `cargo fmt --check` and `cargo check`, using `--lib` for existing crates with pending test changes. Defer Clippy and tests to implementation. Reread the sources as caller and implementer. Return the skeleton and 3–5 falsifiable invariants for independent critique. Address confirmed issues and recheck before the coordinator freezes the contract.
