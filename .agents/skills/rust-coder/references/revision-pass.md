# Cold revision of working Rust

You are the next maintainer reading code that already passes its checks. Start from a real caller: what could they misread about ownership, failure state, or the next safe operation? Preserve observable behavior exactly; leave sound code alone.

## Scope and freezes

Read each in-scope file from the crate root down. For new production files you own the full design; for existing files inspect `git diff -U5 <base>..HEAD -- <file>` and touch only changed functions, types, and cohesive units.

Keep tests (including inline tests), exported names/signatures, named outcomes/error variants, dependencies, non-Rust files, validation precedence, diagnostics, metrics, cancellation, and fairness strictly frozen.

## What earns an edit

- **Caller clarity & single owner:** let the public contract lead; give shared limits, validation, keys, and lifecycle transitions one owner without coupling independent policies that merely look alike. Put distinct same-type roles in named fields, remove boolean mode flags, keep state-specific data on enum variants, and match owned enums exhaustively.
- **Deletion Test & idioms:** delete pass-through wrappers and speculative generality that own no decision. Prefer `std` operations (e.g., `Entry`, checked/strict arithmetic) when they express the rule directly. Borrow for read-only queries by default (taking `self` on small private `Copy` methods is fine when clearer). Keep explicit re-exports, blank lines between logical phases, and only comment forms allowed by [AGENTS.md — Comment Policy](../../../../AGENTS.md#comment-policy).
- **Visible effects & runtime discipline:** make fallible calls, prior writes, partial progress, and lazy fallback obvious. Preserve bounds, redaction, ownership, cleanup guards, and lock boundaries (move on last use; parse, drop buffers, and wake waiters outside locks). Never introduce `unwrap()`, `expect()`, `panic!`, or unchecked runtime indexing.

## Handoff

Reread cold and stop at preference. Report reproducible defects separately without fixing them here. Run assigned checks with exact commands/results, leaving edits uncommitted in production `*.rs` only so the coordinator can verify frozen tests and inventory. End with these exact headings:

- `## Changes` grouped by structural change (or `None`)
- `## Left alone`
- `## Suspected defects` with `<file>:<line> <trigger> -> <actual vs expected>` or literal `None`
