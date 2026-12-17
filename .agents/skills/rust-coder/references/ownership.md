# Ownership and resource lifetime

Borrow for inspection and move on last use. Keep owned data for stored or spawned work. A clone is justified when two owners still need the value. Preserve a settled API if changing it would save only a cheap clone.

Arm the **RAII** release guard before scheduling so cancellation before the first poll also returns capacity.

## Shared work

When can the next operation start? Keep the permit with the work until then. Prefer one owner. A result awaiting publication may need to carry the permit back. Share a permit only when independent parts of one operation can each finish last.

Use `DropGuard` (or a small RAII guard) for **cancel-safety** when completion and abandonment differ; disarm on commit. Offer explicit async close when teardown can fail or suspend.

Borrow disjoint fields directly under `&mut self` or one coherent lock. On frequent hits try `get_mut` before cloning a key. Expose read-only streams by reference. Prepare fallible work outside locks. Use `mem::take` or `mem::replace` only when the replacement stays valid on every exit (**exception/unwind safety**). Drop retired buffers and wake waiters after unlocking.

Use `impl AsRef<Path>` at boundaries with multiple caller types and a concrete `&Path` inside.

Sources: [Jon Gjengset, *Rust for Rustaceans* (Ch. 3)](https://nostarch.com/rust-rustaceans), [Mara Bos, *Rust Atomics and Locks* (Ch. 1)](https://marabos.nl/atomics/), [Oxide RFD 400](https://rfd.shared.oxide.computer/rfd/400).
