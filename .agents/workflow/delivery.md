# Delivery Workflow: Smart Zone and Multi-Agent Execution

Select the execution mode by task boundaries. In Multi-Agent Delivery, the coordinator owns dependencies, implementers edit only their granted scopes, and independent reviewers falsify the assembled result in a fresh context.

Workspace boundaries and verification commands live in [AGENTS.md](../../AGENTS.md); deep-module design vocabulary lives in [engineering-craft](../skills/engineering-craft/SKILL.md); subagent roles and harness adapters live in [harness.md](harness.md).

## 1. Entry Mode Selection

- **Direct Work**: A local, reversible change under one owner that fits cleanly within one agent's smart zone (including a mechanical sweep that does not alter an irreversible seam). Execute directly under [AGENTS.md](../../AGENTS.md), follow [rust-coder/references/pipeline.md](../skills/rust-coder/references/pipeline.md) for Rust changes, run required verification commands, and send high-risk diffs to a fresh read-only `reviewer`.
- **Multi-Agent Delivery**: An irreversible seam or nontrivial new mechanism, multiple independent vertical slices, a public API / catalog schema / CLI contract change, or risk of blowing past one agent's smart zone. Run the four phases below: Architecture & Owner Discovery -> Vertical Slice Graph -> Parallel Implementation by fresh `implementer` lanes -> Independent Two-Axis Review.

If a local task expands beyond one owner or smart zone mid-flight, stop and switch to **Multi-Agent Delivery** before editing further.

## 2. Four Phases of Multi-Agent Delivery

### Phase 1. Architecture and Owner Discovery (Before Code)

**Owner**: Coordinator (main session) + read-only `explorer` and `architect`.

1. **Owners and callers**: Delegate broad codebase discovery to a fresh read-only `explorer`. Existing contracts, owning modules, and real callers must be known before designing.
2. **Seams and failures**: Lock down the public contract, step order, rollback/panic isolation, failure ownership, and shared files. On irreversible trade-offs, use `architect` and Design It Twice per [engineering-craft](../skills/engineering-craft/SKILL.md). For Rust changes, follow [Contract (Session 0)](../skills/rust-coder/references/pipeline.md#contract) before implementation. Leave private file layout to the implementer unless another slice depends on it.
3. **Pre-code gate (Design Review)**: Whenever the design changes a one-way seam, catalog schema, CLI report/exit contract, `--fix` safety boundary, or `syntax_adapter` boundary, pass the brief design through a fresh read-only `reviewer` before slicing or coding.

### Phase 2. Vertical Slice Graph and Packet Readiness

**Owner**: Coordinator (+ Plan Review by fresh `reviewer` on nontrivial graphs).

Slice work into self-contained **vertical slices** (1 slice = 1 observable outcome inside one smart zone):

- **Prefactoring first and `[integration-first]`**: If the next feature would force duplicating a rule in a second owner or two ready slices contend for the same mutable file, extract a minimal behavior-preserving prefactoring slice first as their shared prerequisite. When a compiler or `Send + Sync` / MSRV `1.85` / `syntax_adapter` boundary is not statically obvious, compile one minimal real consumer first (`[integration-first]`) before fanning out dependent slices.
- **A packet is ready for handoff** when a fresh `implementer` can execute unambiguously from it alone:
  - `Outcome & Seam`: target delta at the public seam and owner of errors/panics/rollback;
  - `Existing owners & callers`: modules to reuse and real callers to preserve;
  - `Provides / Depends on`: contract exposed to downstream slices or prerequisites;
  - `Writable scope`: strict allowed paths and `Out of scope` (parallel slices never share `Cargo.toml`, `Cargo.lock`, `lib.rs`, or catalog index files);
  - `Observable falsifier`: behavioral test or catalog fixture that fails if the invariant breaks;
  - `Relevant references`: direct pointers to matching skills/references for the touched risks.
- **Authority**: An `implementer` may inspect unlisted callers read-only. If reconciling a contract requires writing outside `writable_scope`, escalate to the coordinator.

### Phase 3. Parallel Implementation (`Ready Frontier`)

**Owner**: Coordinator -> one fresh `implementer` per ready slice.

- **Coordinator writes zero unit code**: Keep coordinator context clean for the slice graph, integration, and final verification.
- **Parallel lanes**: Launch together only slices with satisfied dependencies and disjoint `writable_scope`. Give every concurrent writer its own share-nothing ephemeral clone (`git clone --local` or native isolated branch workspace).
- **Implementer responsibility**: Implement strictly inside `writable_scope`, maintain cohesive module boundaries, run formatting and targeted behavioral tests, and return `changed_paths`, the downstream contract, exact commands and observed results, and gaps.
- **Serial integration**: The coordinator checks `writable_scope`, integrates slices one by one, and verifies the assembled tree. Reuse unchanged evidence; re-run affected checks after combining slices.
- **Rust slices**: Run each nontrivial Rust slice through [rust-coder/references/pipeline.md](../skills/rust-coder/references/pipeline.md). Give each participant only its phase, immutable base SHA, paths, contract, and verification criterion. Once assembled, advance to Phase 4.

### Phase 4. Independent Two-Axis Review and Targeted Repair

**Owner**: Fresh read-only `reviewer` (on `FAIL` -> fresh `implementer`; on an unresolved evidence-backed dispute -> a separate fresh `reviewer` given both positions).

- Pass the reviewer **only** the fixed diff range/design, touched paths, original goal/packets, and raw verification receipts — never author rationale or self-review.
- On significant changes, run **two parallel fresh `reviewer` passes** per [code-falsification-review](../skills/code-falsification-review/SKILL.md) (with [rust-audit.md](../skills/code-falsification-review/references/rust-audit.md)) and keep their outputs **separate without merging or re-ranking**:
  - **Axis 1 (Spec and Test Falsifiability)**: contract parity, missed cases, scope drift, real test sensitivity to invariant breakage.
  - **Axis 2 (Workspace Invariants and Seam Depth)**: hard workspace boundaries (`catalog` `#![no_std]`/1.85, `syntax_adapter`, `xtask`, `panic = "unwind"`, `--fix` safety, determinism) + ownership/seam depth review with `Blocking` (anchored counterexample) vs `Advisory`.
- **Refutation bar**: Reproduce every finding in live code (`red`) before editing and check the fix against the Deletion Test; batch confirmed blockers into a fresh `implementer` repair pass (at most 2 rounds) followed by fresh delta re-review.

## Done When

- Every slice is integrated strictly within its `writable_scope` with zero untracked scratch artifacts left behind.
- All required workspace verification commands from [AGENTS.md](../../AGENTS.md#required-verification-commands) pass on the assembled tree (unrun CI checks, such as cross-OS or MSRV `1.85` if unavailable locally, are explicitly marked `pending CI`).
- Independent two-axis review (when triggered) returns `PASS`.
