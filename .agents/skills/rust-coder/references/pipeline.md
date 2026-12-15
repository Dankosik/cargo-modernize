# Rust change workflow

The coordinator owns the sequence. Use it for Direct Work and each Rust slice of [delivery](../../../workflow/delivery.md).

## Contract

Record the integration base SHA before work. Use the [full workflow](implementation.md#contract) for **40 or more changed production lines, any non-trivial logic, concurrency, boundary rule, public API or wire change**. If the scope grows, switch to that workflow from the recorded base. For a smaller typo, rename or constant edit with none of those triggers, implement, get green, run both [in-session audit steps](post-green-audit.md) and complete below.

Green means formatted, strict Clippy and passing tests for the affected packages and required features, including explicit checks of relevant boundaries. Follow [AGENTS.md](../../../../AGENTS.md#required-verification-commands). Reuse a result only when tree, base, command, package and feature scope, dependencies, configuration, toolchain and environment all match. Recheck changed or uncertain inputs. Reviewers receive primary sources and raw results without author rationale. Apply the [refutation bar](../../code-falsification-review/SKILL.md) to every finding. Reproduce real failures, keep regressions and refute false positives with evidence.

## Completion

Apply [independent review](../../code-falsification-review/SKILL.md) to the assembled diff when triggered, including both parallel axes in multi-agent delivery. Earlier critics do not replace this review. Recheck repairs on the delta.

Run the required verification commands in [AGENTS.md](../../../../AGENTS.md#required-verification-commands) once per final candidate plus scoped checks. Verify actual test counts. Report the edge cases fixed, structural improvements, mutation outcomes, review verdicts and pending checks.
