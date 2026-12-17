# Coordination and visible effects

Let the coordinator show the order of decisions and actions (**linear control flow**, **sans-IO** core where I/O and state transitions separate cleanly). Put each transition with the state it changes. Keep payload, accounting/quota charge, and retry information together. Use enum state machines (`Running(handle)` / `Finished(outcome)`) so invalid combinations are unrepresentable. Share transitions that must stay in sync. Two paths may accept the same input but owe different cleanup after a failed handoff — keep that difference visible.

Check eligibility, deadlines, and shutdown under the lock that claims work (**single critical section**). Snapshot any barrier's target participant set so later arrivals cannot livelock it. Keep critical sections small (no blocking I/O or slow drops under locks). Specify teardown ordering and `Drop` semantics explicitly — e.g., join active workers before canceling queued work and define whether dropping a handle seals admission or detaches. Pass time directly to pure logic for deterministic testing.

Compute the value first and write once where ordering permits.

## Reading a loop

Use the form that exposes the unit of work and the stopping rule. Keep simple pure transformations direct. A plain loop often reads best when a call has effects, updates two outputs or combines optional results with errors. Keep writes visible outside conditions and combinators. Never publish success from `Drop`. Preserve progress on early return and avoid manufacturing an `Option` solely to move a value out again. Match your own variants exhaustively. Reserve catch-alls for foreign or numeric types.

Sources: [John Ousterhout, *A Philosophy of Software Design*](https://web.stanford.edu/~ouster/cgi-bin/book.php), [matklad, *Push Ifs Up and Fors Down*](https://matklad.github.io/2023/11/15/push-ifs-up-and-fors-down.html), [Thomas Eizinger, *sans-IO in Rust*](https://www.firezone.dev/blog/sans-io).
