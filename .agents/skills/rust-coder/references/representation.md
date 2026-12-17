# Types at the boundary

**Parse, don't validate**: parse untrusted data once into validated newtypes or typestate values that make invalid states unrepresentable. Validate before allocating or copying, bind limits to the state they govern, and use the exact checked result for changes to ledgers, quotas, capacities, and deadlines. Keep maintenance such as eviction invisible to callers.

A constructor must protect relationships between fields against later mutation.

## Where validation belongs

Apply the same construction rules to wire input and stored reads. Bound collections incrementally during decoding (e.g., streaming `serde::de::Visitor`), rejecting the first excess element before allocating. Use derived element decoders where possible. Reject unknown fields (`deny_unknown_fields`) and non-object inputs where required. Preserve the difference between omission and explicit `null` (**tri-state PATCH**). Keep sensitive data out of `Debug`.

Keep invariant-bearing values private with getters. Passive input records may expose fields until conversion. Eliminate **boolean blindness**: name tuple keys, swappable pairs, mode arguments, and ambiguous absence; prefer distinct operations or enums over boolean flags. Keep simple `Option`s, immediate destructuring, and stored booleans plain. Use positive exhaustive allowlists and store state-specific fields in their variants. Use `BTreeMap` or sorted vectors when deterministic order is required (never `IndexMap`). Only offer `Default` for a neutral state.

Sources: [Alexis King, *Parse, Don't Validate*](https://lexi-lambda.github.io/blog/2019/11/05/parse-don-t-validate/), [Rust API Guidelines (`C-CUSTOM-TYPE`)](https://rust-lang.github.io/api-guidelines/type-safety.html#arguments-convey-meaning-through-types-not-bool-or-option-c-custom-type), [Serde `#[serde(try_from)]`](https://serde.rs/container-attrs.html#serdetry_from--fromtype).
