# Agent Harness: Roles, Isolation, and Adapters

Unified subagent contract for `cargo-modernize` across Antigravity, Claude Code, and Codex. Four-phase delivery lives in [delivery.md](delivery.md); workspace rules and verification commands live in [AGENTS.md](../../AGENTS.md).

## 1. Role Map (4 Subagent Roles + Coordinator)

| Role | Access | Purpose and Focus | Returns to Parent |
| --- | --- | --- | --- |
| `orchestrator` | coordinator (`mainAgent`) | Owns slice graph, serial integration, assembled checks, and review routing; writes zero unit code | Outcome summary, integrated slices, receipts, and `pending CI` |
| `explorer` | read-only (fast) | Rapid codebase discovery: existing owners, real callers, drift checks, fact gathering | Findings, exact file/symbol/command anchors, and gaps |
| `architect` | read-only (high) | Settles an architectural seam or builds one contrasting Design It Twice candidate | Recommended seam, strongest simpler alternative, sacrificed guarantee, proof obligations, `reopen_if` |
| `implementer` | writable (high) | Owns one vertical slice or repair batch inside a strict `writable_scope` | `changed_paths`, downstream contract, executed commands/results, gaps |
| `reviewer` | read-only (high) | Fresh blinded falsification of a design, plan, fixed diff, or surviving conflict | Target, verdict (`PASS` \| `FAIL` \| `NEEDS_PARENT`), anchored findings by axis, evidence boundary |

## 2. Delegation, Isolation, and Recovery Invariants

- **Fresh context per slice and review**: Never fork author history into `reviewer`, and never accumulate unrelated tasks in one subagent. Reuse an existing subagent only for follow-ups inside its unchanged goal, scope, and model tier.
- **Sparse pointer briefs**: Pass only the packet (goal/seam, existing owners and callers, `writable_scope`, falsifier, and relevant skill pointers) — the subagent reads repository conventions from `AGENTS.md`. Set model, effort, and workspace isolation via native harness fields, not prose.
- **Share-nothing write isolation**: For parallel writers (including parallel Rust A/B branches), prefer **independent ephemeral clones** (`workspace: "branch"` in Antigravity or `git clone --local` from a common contract commit + cleanup after preserving the result — zero shared `.git` locks) or harness-managed worktrees with `--no-track`.
- **Subtree ownership and nesting**: A parent spawning children tracks their IDs, enforces disjoint `writable_scope`, integrates serially, and joins/stops all children before returning. Nested delegation is used only when supported; at depth limits, the nearest capable parent finishes the task.
- **Single control loop and stall recovery**: Do not mix multiple orchestrators over one active slice and do not add repo Python/shell scripts that spawn agents. Before replacing a stalled implementer, salvage useful edits/findings, inspect tree state, ensure children stopped, and launch a fresh `implementer`. Retire only completed scratch clones whose chosen outcome is preserved.
- **Model tier proportional to risk**: Inherit the session model by default; use high capability/effort on architecture, security (`--fix`, path containment), rule admission semantics, and after missed invariants; fast/lightweight tiers fit read-only `explorer` discovery.

## 3. Harness Adapters

| Harness | Roles and Skills Layout | Launching Fresh Subagents | Isolation and Nesting |
| --- | --- | --- | --- |
| **Antigravity** | `.agents/agents/*.md`, `.agents/skills/` | `invoke_subagent` (or `swarm`) by role name; `agy --agent orchestrator` for coordination | Read-only roles have `[read_file, run_command]` only; parallel writers use `workspace: "branch"` (ephemeral clone) / `"share"`, `reviewer` uses `"inherit"` |
| **Claude Code** | `.claude/agents/*.md`, `.claude/skills/` (symlink -> `../.agents/skills`), `.claude/rules/` | `Agent` with `subagent_type` = role name (never `fork` for review); follow-ups via `SendMessage` | `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH: "3"` in `.claude/settings.json`; parallel writers use `isolation: "worktree"` or `git clone --local` |
| **Codex** | `.codex/agents/*.toml`, `.codex/config.toml`, `.agents/skills/` | `collaboration.spawn_agent` with `fork_turns: "none"` by role name | `features.multi_agent_v2 = true`; parallel writers use an isolated `git clone --local` path or sibling worktree |

If the active interface does not support subagents, execute phases sequentially with an explicit boundary between design, implementation, and review, and note the lack of fresh-context independence in the final report.
