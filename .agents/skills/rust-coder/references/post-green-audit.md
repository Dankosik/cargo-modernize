# Audit after the first green checks

Stay in the same session from the verified snapshot. Read from the crate root through touched production code; leave unrelated code alone. Reopen design guides only when a concrete decision needs them. Do only the assigned step.

## Step 1 — Challenge the implementation

Try to falsify the guarantees where mistakes would be costly:

- **Bounds & wire shapes:** can oversized input allocate before a limit check? Can omission, `null`, and wrong shapes collapse? Check broken-reference endpoints, outer/inner context, single cause rendering in `Error::source()`, and secret redaction.
- **State, concurrency & locks:** trace deadlines, liveness, and capacity in the same critical section; check barrier snapshots, cancellation, unwind, teardown ordering, `Drop` semantics, and large scans/allocations/drops/wakeups under locks.
- **Boundary consistency:** follow the checked value through retries, refusal, cancellation, and forced exits (direction, boundary equality, call vs poll time, preview purity, partial progress). A rejected operation must leave the exact state the next caller expects.
- **Internal ceilings:** cover unreachable internal bounds with focused `#[cfg(test)]` unit tests (never mount integration tests via `#[path]`).

Reproduce each real defect with a failing regression, fix the cause, and show green. Stop here for Step 1 assignments.

## Step 2 — Read the result as its next owner

Only for the in-session path after Step 1 is green (multi-branch delivery uses [revision](revision-pass.md)). Hold behavior fixed.

Start at a real call without relying on implementation memory: would a caller mistake acceptance for completion? Converge each invariant on one owner, delete pass-through machinery that owns no decision, put the public contract first with explicit exports, keep modes/same-type roles/effects clear at the call site, and match own enums exhaustively. Borrow for inspection, move on last use, and keep resources with the work.

Preserve error order, lazy evaluation, individual writes, partial success, redaction, and bounds. No `unwrap()`, `expect()`, `panic!`, unchecked runtime indexing, or explanatory comments outside [AGENTS.md — Comment Policy](../../../../AGENTS.md#comment-policy). Recheck affected behavior, formatting, and strict lints after edits, then report findings and verification.
