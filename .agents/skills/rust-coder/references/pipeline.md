# Rust change workflow

The coordinator owns the sequence for Direct Work and each Rust slice of [delivery](../../../workflow/delivery.md). Match rigor to stakes — not moving parts. Record the integration base SHA before substantive work.

## Contract

1. **Small mechanical edit** (typo, rename, constant, formatting, local non-behavioral tweak): implement, get green, and verify affected behavior and lints.
2. **Standard substantive change (default):** when public API or wire contracts change and are costly to reverse, settle the compiling contract first ([Session 0](api-architect.md) + fresh [api-critic](api-critic.md)). Implement with falsifiable tests, get green, and run both [in-session audit steps](post-green-audit.md). Add targeted [mutation triage](mutation-triage.md) and [independent review](../../code-falsification-review/SKILL.md) proportional to risk (public API, CLI `--fix` safety, catalog contracts, concurrency).
3. **High-stakes / irreversible seam or explicit multi-branch delivery:** use [multi-branch delivery](implementation.md#contract) when introducing an irreversible public/wire/catalog/concurrency contract with a genuine internal design trade-off, or when multi-branch delivery is explicitly requested. If scope grows into this tier, switch from the recorded base SHA.

Green means formatted, strict Clippy and passing tests for the affected packages and required features, including explicit checks of relevant boundaries. Follow [AGENTS.md](../../../../AGENTS.md#required-verification-commands). Reuse a result only when tree, base, command, package and feature scope, dependencies, configuration, toolchain and environment all match. Recheck changed or uncertain inputs. Reviewers receive primary sources and raw results without author rationale. Apply the [refutation bar](../../code-falsification-review/SKILL.md) to every finding. Reproduce real failures, keep regressions and refute false positives with evidence.

## Completion

Apply [independent review](../../code-falsification-review/SKILL.md) to the assembled diff when triggered, including both parallel axes in multi-agent delivery. Earlier critics do not replace this review. Recheck repairs on the delta.

Run the required verification commands in [AGENTS.md](../../../../AGENTS.md#required-verification-commands) once per final candidate plus scoped checks. Verify actual test counts. Report the edge cases fixed, structural improvements, mutation outcomes when run, review verdicts and pending checks.
