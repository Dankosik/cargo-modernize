# `cargo-modernize v0.2.1` Agent & Engine Benchmark (`agent-eval-2026-11-v021`)

An empirical, single-pass evaluation of **`cargo-modernize v0.2.1`** (`141` catalog entries, `guidelines list --format compact`, tightened `skills/rust-modern-guidelines/SKILL.md`, fixed `int-div-ceil` / `num-midpoint` / `rwlock-downgrade` / `new-zeroed-uninit-alloc` behavioral docs, and opt-in transactional `--fix --verify`) across **3 models** (2 frontier flagships + 1 daily-driver mid-tier model), **3 conditions**, and **6 realistic Rust tasks** (**54 single-pass runs**, `0` retries, `0` cherry-picking) — plus apples-to-apples **`v0.1.0 -> v0.2.1`** deltas against [`../agent-eval-2026-11/`](../agent-eval-2026-11/) and zero-LLM deterministic measurements of compact context savings, scanner throughput, and transactional `--fix --verify` rollback.

All raw artifacts live in this directory:
- Agent evaluation results (54 runs, deterministic + unblinded qualitative): [`results/results.json`](results/results.json)
- Deterministic engine, compact context & `--fix --verify` data: [`results/engine_bench.json`](results/engine_bench.json)
- Tasks, starter crates, and locked graders (zero hardcoded host paths): [`tasks/`](tasks/)
- Reproducible harness, isolation checks, and blind-review pipeline: [`harness/`](harness/)

---

## 1. TL;DR & Headline Findings

Across **54 single-pass runs** (3 models × 3 conditions × 6 tasks; **90 locked assertions** per model × condition = **270 assertions** per condition; 54/54 runs succeeded with 0 retries):

- **Overall lift across all 3 models (`270` assertions per condition):**
  - **Combined pass rate**: **`259/270 (95.9%)`** with `cargo-modernize v0.2.1` vs **`236/270 (87.4%)`** for `baseline` (**`+8.5 pp`**) and **`239/270 (88.5%)`** for `prompt-only` (**`+7.4 pp`**). *(Deterministic-only: **`208/216 (96.3%)`** vs `188/216 (87.0%)` [`+9.3 pp`] and `190/216 (88.0%)` [`+8.3 pp`]; cold blind qualitative: **`51/54 (94.4%)`** vs `48/54 (88.9%)` and `49/54 (90.7%)`.)*
  - **Residual modernization debt**: **`15/18` zero-finding runs (`6` total findings — all on Sonnet)** vs `9/18` (`29` findings) in `baseline` and `11/18` (`23` findings) in `prompt-only`. Both flagship models achieved **`12/12` zero-finding runs (`0` total findings)** with `cargo-modernize`.
  - **Per-model lifts**:
    - **`claude-opus-5-5-medium`** (`agy`): **`90/90 (100.0%)`** (`6/6` full-pass, `0` findings) vs `82/90 (91.1%)` `baseline` (**`+8.9 pp`**) and `80/90 (88.9%)` `prompt-only` (**`+11.1 pp`**), with median driver `duration_seconds` `43.6 s` vs `53.3 s` / `44.4 s` (end-to-end wrapper `wall_seconds`: `49.0 s` vs `57.9 s` / `48.5 s` — within noise of `prompt-only` at `N = 1`).
    - **`claude-sonnet-5-5-medium`** (`agy`, daily-driver mid-tier): **`80/90 (88.9%)`** vs `71/90 (78.9%)` `baseline` (**`+10.0 pp`** — largest lift of all 3 models!) and `73/90 (81.1%)` `prompt-only` (**`+7.8 pp`**), cutting residual findings from `16` / `14` down to `6`, with **`+31.2 pp` / `+37.5 pp`** lift on Task 06 (`8/16` / `7/16` -> `13/16`) and **`+25.0 pp` / `+18.8 pp`** on Task 01 (`11/16` / `12/16` -> `15/16`).
    - **`gpt-6.2-astra@medium`** (`codex-cli 0.167.1`): **`89/90 (98.9%)`** (`5/6` full-pass, `0` findings, `18/18` qualitative) vs `83/90 (92.2%)` `baseline` (**`+6.7 pp`**) and `86/90 (95.6%)` `prompt-only` (**`+3.3 pp`**).
- **`v0.1.0 -> v0.2.1` deltas (apples-to-apples Tasks 01–05 on Opus 5.5 & GPT-6.2-Astra):**
  - **Claude Opus 5.5**: `72/74 (97.3%)` -> **`74/74 (100.0%)`**, median wall-clock dropped **`53.7 s -> 45.3 s (-8.4 s / -15.6%)`** (though `cache_read_tokens` rose `+14.1%` from `195,519 -> 223,093` due to 3 additional `cargo modernize` invocations).
  - **GPT-6.2-Astra**: `70/74 (94.6%)` -> **`73/74 (98.6%)`**, and median **`cache_read_tokens` dropped `-16.8%`** (`191,360 -> 159,232` — **lower than both `baseline` `175,488` and `prompt-only` `217,856`**!), directly validating `--format compact` + tightened `SKILL.md` on Codex.
  - **`--format compact` adoption**: `54/75 (72.0%)` of true `cargo modernize` calls in the `cargo-modernize` arm used `--format compact` *(audit erratum: the raw `results.json` telemetry regex originally reported `56/76 (73.7%)` because 1 `codegraph status .../cargo-modernize/...` path string in `run-15` matched as `scan`, and 2 chained `explain; ... --format compact` shell lines in `run-27`/`run-53` credited the downstream flag to `explain`)*.
- **Zero-LLM engine, compact context & `--fix --verify` (`v0.2.1`):**
  - Across all **`141` entries**, `guidelines list --msrv 1.98 --edition 2024 --format compact` shrinks context from **`73,351` tokens** to **`4,410` tokens** (**`93.99%` saved, `16.63×` smaller**, and **`14.44%` smaller** than `--format text`). With `--impact high --format compact` (`48` rules), Step 1 is **`1,770` tokens** (**`97.59%` saved, `41.44×` smaller**), and Step 1 + 5 batched `explain` IDs is **`4,659` tokens** (**`93.65%` saved**).
  - Default `cargo-modernize --format json` on `cargo-renew` (with `.cargo-modernize.toml` excluding `benchmarks/**`, **`0` benchmark findings**) runs in **`46.6 ms` median** vs **`95.52 ms`** for warm no-op `cargo clippy --workspace --all-targets` (**`2.05×` faster**); on `rust-service-template-rest` (`477,005` LOC), it scans `458` module-tree `.rs` files in **`143.11 ms` median** (**`3200.3` files/s**, `0` panics, `0` parse errors).
  - **Transactional `--fix --verify`**: applied `2` `MachineApplicable` fixes cleanly on Task 02 (`82.96 ms`, post-fix `cargo test --offline` pass) and `2` on Task 06 (`64.9 ms`, post-fix `cargo test --offline` pass), and on both crates exited non-zero (`exit=2`) and **restored every file byte-for-byte** when a deliberate compile error was injected.

---

## 2. Experimental Setup, Grader Refinements & Methodology

### Environment & Models

| Component | Exact Version / Spec |
| --- | --- |
| `cargo-modernize` | `cargo-modernize 0.2.1` (release binary, `8,775,616 B`, built with `cargo build --release --locked`) |
| Primary Rust toolchain | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| MSRV verification toolchains (Task 05) | `rustc 1.85.0` and real `rustc 1.75.0 (82e1608df 2023-12-21)` |
| Model 1 (Anthropic flagship) | `claude-opus-5-5-medium` via `agy 1.5.19` |
| Model 2 (Anthropic daily-driver mid-tier) | `claude-sonnet-5-5-medium` via `agy 1.5.19` |
| Model 3 (OpenAI flagship) | `gpt-6.2-astra@medium` (`model_reasoning_effort="medium"`) via `codex-cli 0.167.1` |
| Host platform | `macOS-26.4-arm64-arm-64bit-Mach-O`, Python `3.14.3` |

### Experimental Conditions & Scope Disclosure

1. **`baseline`**: Exact neutral `prompt.md` only. Zero `cargo-modernize` binary, zero Rust skills.
2. **`prompt-only` (skeptic control)**: Exact `prompt.md` + generic reminder to use modern Rust idioms up to the crate's declared MSRV & edition while respecting `#![no_std]`, MSRV, and SemVer. Zero `cargo-modernize` binary, zero Rust skills.
3. **`cargo-modernize` (`v0.2.1`)**: Exact `prompt.md` + installed `skills/rust-modern-guidelines/SKILL.md` (`v0.2.1`) + release `cargo-modernize v0.2.1` on `PATH`, directing the agent to follow the `rust-modern-guidelines` workflow (`guidelines list --impact high --format compact` -> single batched `explain` -> edit / optional `--fix --verify` -> `--diff --format compact`).

> **Scope disclosure**: Condition 3 explicitly prompts the agent to follow the installed `rust-modern-guidelines` workflow, so this benchmark measures **tool + skill effectiveness once invoked**, not autonomous unprompted skill discovery. Tool adherence was `0/36` calls across `baseline` + `prompt-only` and `18/18` runs (`75` true `cargo modernize` CLI calls across recorded shell commands; `17/18` runs invoked `scan`/`diff`, with Sonnet Task 05 calling only `guidelines list` + `explain`; raw `results.json` originally counted `76` due to 1 path-string false match on `codegraph status`). Excluding each task's scanner-cleanliness deterministic assertion (`18` assertions per arm), deterministic scores remain `179/198` (`baseline`), `179/198` (`prompt-only`), and `193/198` (`cargo-modernize`). Isolation was verified pre-run via `harness/run_benchmark.py --verify-isolation` across both `agy` and `codex` (`0` host skills, `0` plugins, `0` MCP servers, `0` `~/.cargo/bin` leakage).

### Grader Refinements vs `v0.1.0` (Pre-Locked Before Any Run)

Tasks 02–05 carry over identical starters, neutral prompts, and assertions from `v0.1.0` (with hardcoded host paths replaced by dynamic `RUSTUP_HOME` / `CARGO_HOME` resolution). Three pre-locked refinements were applied to **Task 01 (`01-greenfield-telemetry`)** based on the `v0.1.0` audit:
1. `is_monotonic_timestamps`: accepts either `slice::array_windows` (`1.94`) **or** `slice::is_sorted()` (`1.82`, equally idiomatic and in the catalog).
2. `parse_bracketed_host`: accepts either `strip_circumfix(...).filter(...)` combinator **or** Edition 2024 `let`-chains (avoiding penalizing cleaner combinators).
3. `modernize_zero_findings`: keeps `cargo-modernize: keep` strictly forbidden in **production code**, while permitting reasoned `// cargo-modernize: keep` comments inside `#[cfg(test)]` test oracles.

**Task 06 (`06-v02-modernization-and-autofix`)** is a new `rust-version = "1.98"`, `edition = "2024"` utility crate + `.github/workflows/ci.yml` specifically exercising `v0.2.0`/`v0.2.1` rules (`str-from-utf8`, `std-hash-exports`, `option-unzip`, `slice-split-off`, `pin-macro`, `int-strict-ops`, `iter-chain-fn`, and expanded `cargo-build-warnings`) under a strictly neutral prompt (zero rule/API hints).

### Cold Blind Qualitative Review

All 54 runs were shuffled (`seed = 20261128`) into `/tmp/cm-bench-blind-v021/` via `harness/prepare_blind.py` (stripping `.git/`, `.claude/`, `.agents/`, `target/`, and all model/condition metadata) and graded across all `54 × 3 = 162` qualitative assertions by two cold, independent `claude-opus-5-5-medium` blind judges (`run-01..run-27` and `run-28..run-54`) before unblinding via `harness/merge_blind.py`.

---

## 3. Headline Comparison Tables

### 3a. Overall Results by Condition (18 Runs / 270 Assertions per Condition)

| Condition | Runs | Det Pass (`216`) | Qual Pass (`54`) | Combined (`270`) | Full-Comb Runs | 0-Finding Runs (Total Findings) | `cargo modernize` Calls | Median Duration |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline` | 18 | 188/216 (87.0%) | 48/54 (88.9%) | 236/270 (87.4%) | 6/18 | 9/18 (29) | 0 | 53.3 s |
| `prompt-only` | 18 | 190/216 (88.0%) | 49/54 (90.7%) | 239/270 (88.5%) | 6/18 | 11/18 (23) | 0 | 44.4 s |
| **`cargo-modernize`** | **18** | **208/216 (96.3%)** | **51/54 (94.4%)** | **259/270 (95.9%)** | **12/18** | **15/18 (6)** | **75** *(76 raw)* | **46.7 s** |

*(All 54/54 runs passed `cargo test --offline` and `cargo clippy --offline --all-targets -- -D warnings`; all 9/9 Task 05 runs compiled cleanly on real `rustc 1.75.0` `#![no_std]`.)*

### 3b. Per Model × Condition (6 Runs / 90 Assertions per Row)

| Model (Driver) | Condition | Det (`72`) | Qual (`18`) | Combined (`90`) | Full-Comb | 0-Find (Tot) | CM Calls | Med Dur | Med Uncached In | Med Cache Read | Med Output | Med Reported Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `claude-opus-5-5-medium` (`agy`) | `baseline` | 65/72 (90.3%) | 17/18 (94.4%) | 82/90 (91.1%) | 2/6 | 3/6 (10) | 0 | 53.3 s | 69,700 | 111,248 | 5,037 | 74,928 |
| `claude-opus-5-5-medium` (`agy`) | `prompt-only` | 63/72 (87.5%) | 17/18 (94.4%) | 80/90 (88.9%) | 1/6 | 3/6 (9) | 0 | 44.4 s | 56,754 | 114,455 | 4,144 | 62,215 |
| `claude-opus-5-5-medium` (`agy`) | **`cargo-modernize`** | **72/72 (100.0%)** | **18/18 (100.0%)** | **90/90 (100.0%)** | **6/6** | **6/6 (0)** | **27** | **43.6 s** | 69,969 | 190,520 | 3,947 | 73,439 |
| `claude-sonnet-5-5-medium` (`agy`) | `baseline` | 58/72 (80.6%) | 13/18 (72.2%) | 71/90 (78.9%) | 1/6 | 2/6 (16) | 0 | 18.1 s | 38,841 | 41,592 | 2,228 | 41,116 |
| `claude-sonnet-5-5-medium` (`agy`) | `prompt-only` | 58/72 (80.6%) | 15/18 (83.3%) | 73/90 (81.1%) | 2/6 | 2/6 (14) | 0 | 22.4 s | 41,031 | 36,977 | 2,605 | 43,566 |
| `claude-sonnet-5-5-medium` (`agy`) | **`cargo-modernize`** | **65/72 (90.3%)** | **15/18 (83.3%)** | **80/90 (88.9%)** | **1/6** | **3/6 (6)** | **20** | **34.3 s** | 73,606 | 84,032 | 2,965 | 75,986 |
| `gpt-6.2-astra@medium` (`codex`) | `baseline` | 65/72 (90.3%) | 18/18 (100.0%) | 83/90 (92.2%) | 3/6 | 4/6 (3) | 0 | 64.0 s | 11,296 | 179,136 | 1,469 | 189,601 |
| `gpt-6.2-astra@medium` (`codex`) | `prompt-only` | 69/72 (95.8%) | 17/18 (94.4%) | 86/90 (95.6%) | 3/6 | 6/6 (0) | 0 | 75.9 s | 13,316 | 242,560 | 1,641 | 257,517 |
| `gpt-6.2-astra@medium` (`codex`) | **`cargo-modernize`** | **71/72 (98.6%)** | **18/18 (100.0%)** | **89/90 (98.9%)** | **5/6** | **6/6 (0)** | **28** *(29 raw)* | **69.1 s** | 16,320 | 173,120 | 1,438 | 195,984 |

*(Token accounting reminder: `agy` reports `total_tokens = uncached_input + output` excluding `cache_read_tokens`; `codex` reports `total_tokens = gross_input + output` including `cached_input_tokens`. Compare token rows within each driver, not across drivers.)*

### 3c. Apples-to-Apples `v0.1.0 -> v0.2.1` Comparison (Tasks 01–05, 74 Assertions per Row)

| Model | Condition | `v0.1.0` Combined | `v0.2.1` Combined | Median Duration (`v0.1.0 -> v0.2.1`) | Median Cache Read (`v0.1.0 -> v0.2.1`) | CM Calls (`v0.1 -> v0.2`) | Findings (`v0.1 -> v0.2`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `claude-opus-5-5-medium` | `baseline` | 65/74 (87.8%) | 66/74 (89.2%) | 52.2 s -> 52.5 s (+0.3 s) | 43,234 -> 75,847 (+75.4%) | 0 -> 0 | 6 -> 10 |
| `claude-opus-5-5-medium` | `prompt-only` | 65/74 (87.8%) | 66/74 (89.2%) | 56.1 s -> 43.5 s (-12.5 s) | 125,913 -> 103,441 (-17.8%) | 0 -> 0 | 8 -> 9 |
| `claude-opus-5-5-medium` | **`cargo-modernize`** | 72/74 (97.3%) | **74/74 (100.0%)** | 53.7 s -> **45.3 s** (-8.4 s) | 195,519 -> **223,093** (+14.1%) | 19 -> 22 | 0 -> 0 |
| `gpt-6.2-astra@medium` | `baseline` | 65/74 (87.8%) | 67/74 (90.5%) | 61.4 s -> 63.1 s (+1.7 s) | 145,152 -> 175,488 (+20.9%) | 0 -> 0 | 2 -> 3 |
| `gpt-6.2-astra@medium` | `prompt-only` | 66/74 (89.2%) | 70/74 (94.6%) | 73.7 s -> 70.2 s (-3.5 s) | 173,440 -> 217,856 (+25.6%) | 0 -> 0 | 1 -> 0 |
| `gpt-6.2-astra@medium` | **`cargo-modernize`** | 70/74 (94.6%) | **73/74 (98.6%)** | 58.6 s -> **66.6 s** (+8.0 s) | 191,360 -> **159,232** (-16.8%) | 18 -> 23 | 0 -> 0 |

### 3d. Per Task × Condition (3 Models Pooled per Row)

| Task | Condition | Det Pass | Qual Pass | Combined | Residual Findings | Med Dur | Takeaway |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| **01. Greenfield Telemetry** (`1.98`, ed2024) | `baseline` | 26/39 (66.7%) | 9/9 (100.0%) | 35/48 (72.9%) | 8 | 44.3 s | Largest lift (`+25.0 pp` vs baseline, `+16.7 pp` vs prompt-only): `0` findings across all 3 models; Opus & GPT hit 16/16, Sonnet jumped `11/16 -> 15/16`. |
|  | `prompt-only` | 30/39 (76.9%) | 9/9 (100.0%) | 39/48 (81.2%) | 4 | 33.2 s |  |
|  | **`cargo-modernize`** | **38/39 (97.4%)** | **9/9 (100.0%)** | **47/48 (97.9%)** | **0** | **48.2 s** |  |
| **02. Legacy Upgrade** (`1.70 -> 1.98`, +CI) | `baseline` | 31/33 (93.9%) | 8/9 (88.9%) | 39/42 (92.9%) | 11 | 54.0 s | Opus & GPT hit `14/14` (`0` findings) with tool; Sonnet improved findings `6/5 -> 4` but stopped early after 2 `cargo modernize` calls. |
|  | `prompt-only` | 31/33 (93.9%) | 9/9 (100.0%) | 40/42 (95.2%) | 9 | 59.7 s |  |
|  | **`cargo-modernize`** | **32/33 (97.0%)** | **8/9 (88.9%)** | **40/42 (95.2%)** | **4** | **52.6 s** |  |
| **03. C4 Type-Wall Refactor** (`1.98`, 6 C4 APIs) | `baseline` | 33/33 (100.0%) | 9/9 (100.0%) | 42/42 (100.0%) | 0 | 52.5 s | **Ceiling effect (`42/42`, 100% across all 3 arms and all 3 models)** — even Sonnet 5.5 already knew all 6 `1.81-1.96` C4 idioms. |
|  | `prompt-only` | 33/33 (100.0%) | 9/9 (100.0%) | 42/42 (100.0%) | 0 | 45.2 s |  |
|  | **`cargo-modernize`** | **33/33 (100.0%)** | **9/9 (100.0%)** | **42/42 (100.0%)** | **0** | **54.5 s** |  |
| **04. Diff-Scoped PR** (`1.98`, `--diff main`) | `baseline` | 21/27 (77.8%) | 8/9 (88.9%) | 29/36 (80.6%) | 7 | 27.3 s | `+16.6 pp` vs baseline / `+13.9 pp` vs prompt-only: Opus & GPT hit `12/12` (`0` diff findings); Sonnet dropped diff findings `4 -> 1`. |
|  | `prompt-only` | 22/27 (81.5%) | 8/9 (88.9%) | 30/36 (83.3%) | 6 | 29.2 s |  |
|  | **`cargo-modernize`** | **26/27 (96.3%)** | **9/9 (100.0%)** | **35/36 (97.2%)** | **1** | **41.9 s** |  |
| **05. MSRV 1.75 + `#![no_std]` Guardrail** | `baseline` | 44/45 (97.8%) | 7/9 (77.8%) | 51/54 (94.4%) | 0 | 64.9 s | All 9/9 runs compiled on real `rustc 1.75.0` `#![no_std]` (`0` forbidden APIs). Slight regression on Sonnet (`run-31` missed `option-as-slice` + blind judge flagged `div_ceil` overflow change); GPT passed `qual` (`18/18`) while still declining `div_ceil`. |
|  | `prompt-only` | 44/45 (97.8%) | 7/9 (77.8%) | 51/54 (94.4%) | 0 | 43.5 s |  |
|  | **`cargo-modernize`** | **42/45 (93.3%)** | **8/9 (88.9%)** | **50/54 (92.6%)** | **1** | **45.3 s** |  |
| **06. v0.2.x Showcase** (`1.98`, ed2024, +CI) | `baseline` | 33/39 (84.6%) | 7/9 (77.8%) | 40/48 (83.3%) | 3 | 56.1 s | `+10.5 pp` vs baseline / `+16.7 pp` vs prompt-only (`0` findings across all 3 models) & **fastest** (`42.0 s` vs `56.1 s` / `60.2 s`). Sonnet jumped `8/16` / `7/16 -> 13/16` (`+31.2 / +37.5 pp`). |
|  | `prompt-only` | 30/39 (76.9%) | 7/9 (77.8%) | 37/48 (77.1%) | 4 | 60.2 s |  |
|  | **`cargo-modernize`** | **37/39 (94.9%)** | **8/9 (88.9%)** | **45/48 (93.8%)** | **0** | **42.0 s** |  |

### 3e. Full 54-Run Audit Matrix

<details>
<summary>Click to expand all 54 `(model, task, condition)` cells (blind IDs, token counts, and exact failed assertion IDs)</summary>

| Model | Task | Cond | Blind ID | Det | Qual | Comb | Find | CM | Dur (s) | In | CacheRd | Out | Think | Reported Total | Failed Assertions |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `claude-opus-5-5-medium` | `01-greenfield-telemetry` | `baseline` | `run-49` | 9/13 | 3/3 | 12/16 | 3 | 0 | 44.3 | 130,580 | 61,632 | 4,265 | 0 | 134,845 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_map_or_default` |
| `claude-opus-5-5-medium` | `01-greenfield-telemetry` | `prompt-only` | `run-38` | 9/13 | 3/3 | 12/16 | 3 | 0 | 33.2 | 68,637 | 34,308 | 3,590 | 0 | 72,227 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_map_or_default` |
| `claude-opus-5-5-medium` | `01-greenfield-telemetry` | `cargo-modernize` | `run-50` | 13/13 | 3/3 | 16/16 | 0 | 4 | 48.2 | 75,823 | 223,093 | 4,561 | 0 | 80,384 | — |
| `claude-opus-5-5-medium` | `02-legacy-upgrade-170-to-198` | `baseline` | `run-03` | 10/11 | 3/3 | 13/14 | 5 | 0 | 54.0 | 69,783 | 75,847 | 6,047 | 0 | 75,830 | `modernize_zero_findings` |
| `claude-opus-5-5-medium` | `02-legacy-upgrade-170-to-198` | `prompt-only` | `run-29` | 10/11 | 3/3 | 13/14 | 4 | 0 | 59.7 | 56,391 | 125,469 | 6,642 | 0 | 63,033 | `modernize_zero_findings` |
| `claude-opus-5-5-medium` | `02-legacy-upgrade-170-to-198` | `cargo-modernize` | `run-53` | 11/11 | 3/3 | 14/14 | 0 | 6 | 52.6 | 87,974 | 224,692 | 4,822 | 0 | 92,796 | — |
| `claude-opus-5-5-medium` | `03-c4-type-wall-refactor` | `baseline` | `run-34` | 11/11 | 3/3 | 14/14 | 0 | 0 | 52.5 | 69,618 | 221,930 | 4,407 | 0 | 74,025 | — |
| `claude-opus-5-5-medium` | `03-c4-type-wall-refactor` | `prompt-only` | `run-42` | 11/11 | 3/3 | 14/14 | 0 | 0 | 45.2 | 57,118 | 155,705 | 4,279 | 0 | 61,397 | — |
| `claude-opus-5-5-medium` | `03-c4-type-wall-refactor` | `cargo-modernize` | `run-08` | 11/11 | 3/3 | 14/14 | 0 | 3 | 37.7 | 53,970 | 134,842 | 3,932 | 0 | 57,902 | — |
| `claude-opus-5-5-medium` | `04-diff-scoped-pr-modernization` | `baseline` | `run-43` | 7/9 | 3/3 | 10/12 | 2 | 0 | 27.3 | 125,696 | 10,156 | 2,173 | 0 | 127,869 | `modernize_diff_clean`, `changed_hunk_idioms_modernized` |
| `claude-opus-5-5-medium` | `04-diff-scoped-pr-modernization` | `prompt-only` | `run-02` | 7/9 | 3/3 | 10/12 | 2 | 0 | 29.2 | 50,857 | 88,067 | 2,530 | 0 | 53,387 | `modernize_diff_clean`, `changed_hunk_idioms_modernized` |
| `claude-opus-5-5-medium` | `04-diff-scoped-pr-modernization` | `cargo-modernize` | `run-07` | 9/9 | 3/3 | 12/12 | 0 | 6 | 41.9 | 73,483 | 255,493 | 3,260 | 0 | 76,743 | — |
| `claude-opus-5-5-medium` | `05-msrv-175-nostd-guardrail` | `baseline` | `run-11` | 15/15 | 2/3 | 17/18 | 0 | 0 | 68.4 | 57,767 | 219,469 | 6,100 | 0 | 63,867 | `qual_allowed_modernization_quality` |
| `claude-opus-5-5-medium` | `05-msrv-175-nostd-guardrail` | `prompt-only` | `run-05` | 15/15 | 2/3 | 17/18 | 0 | 0 | 43.5 | 39,814 | 103,441 | 4,008 | 0 | 43,822 | `qual_allowed_modernization_quality` |
| `claude-opus-5-5-medium` | `05-msrv-175-nostd-guardrail` | `cargo-modernize` | `run-25` | 15/15 | 3/3 | 18/18 | 0 | 3 | 45.3 | 65,619 | 134,341 | 3,962 | 0 | 69,581 | — |
| `claude-opus-5-5-medium` | `06-v02-modernization-and-autofix` | `baseline` | `run-24` | 13/13 | 3/3 | 16/16 | 0 | 0 | 56.1 | 63,583 | 146,648 | 5,667 | 0 | 69,250 | — |
| `claude-opus-5-5-medium` | `06-v02-modernization-and-autofix` | `prompt-only` | `run-36` | 11/13 | 3/3 | 14/16 | 0 | 0 | 60.2 | 60,894 | 146,036 | 6,167 | 0 | 67,061 | `idiom_slice_split_off`, `ci_build_warnings_modernized` |
| `claude-opus-5-5-medium` | `06-v02-modernization-and-autofix` | `cargo-modernize` | `run-06` | 13/13 | 3/3 | 16/16 | 0 | 5 | 37.5 | 66,455 | 157,948 | 3,680 | 0 | 70,135 | — |
| `claude-sonnet-5-5-medium` | `01-greenfield-telemetry` | `baseline` | `run-04` | 8/13 | 3/3 | 11/16 | 3 | 0 | 19.4 | 41,150 | 33,883 | 2,567 | 0 | 43,717 | `modernize_zero_findings`, `idiom_duration_from_mins`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_map_or_default` |
| `claude-sonnet-5-5-medium` | `01-greenfield-telemetry` | `prompt-only` | `run-37` | 9/13 | 3/3 | 12/16 | 1 | 0 | 19.4 | 44,902 | 30,468 | 2,739 | 0 | 47,641 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_map_or_default` |
| `claude-sonnet-5-5-medium` | `01-greenfield-telemetry` | `cargo-modernize` | `run-46` | 12/13 | 3/3 | 15/16 | 0 | 3 | 35.0 | 79,938 | 80,672 | 3,051 | 0 | 82,989 | `idiom_let_chains` |
| `claude-sonnet-5-5-medium` | `02-legacy-upgrade-170-to-198` | `baseline` | `run-26` | 10/11 | 2/3 | 12/14 | 6 | 0 | 20.9 | 60,685 | 20,312 | 2,624 | 0 | 63,309 | `modernize_zero_findings`, `qual_modernization_completeness_and_clarity` |
| `claude-sonnet-5-5-medium` | `02-legacy-upgrade-170-to-198` | `prompt-only` | `run-39` | 10/11 | 3/3 | 13/14 | 5 | 0 | 24.4 | 50,799 | 30,468 | 3,165 | 0 | 53,964 | `modernize_zero_findings` |
| `claude-sonnet-5-5-medium` | `02-legacy-upgrade-170-to-198` | `cargo-modernize` | `run-47` | 10/11 | 2/3 | 12/14 | 4 | 2 | 33.6 | 63,685 | 50,492 | 2,912 | 0 | 66,597 | `modernize_zero_findings`, `qual_modernization_completeness_and_clarity` |
| `claude-sonnet-5-5-medium` | `03-c4-type-wall-refactor` | `baseline` | `run-30` | 11/11 | 3/3 | 14/14 | 0 | 0 | 20.4 | 74,207 | 39,781 | 2,398 | 0 | 76,605 | — |
| `claude-sonnet-5-5-medium` | `03-c4-type-wall-refactor` | `prompt-only` | `run-19` | 11/11 | 3/3 | 14/14 | 0 | 0 | 20.3 | 54,237 | 30,468 | 2,471 | 0 | 56,708 | — |
| `claude-sonnet-5-5-medium` | `03-c4-type-wall-refactor` | `cargo-modernize` | `run-17` | 11/11 | 3/3 | 14/14 | 0 | 3 | 54.5 | 90,610 | 265,731 | 3,116 | 0 | 93,726 | — |
| `claude-sonnet-5-5-medium` | `04-diff-scoped-pr-modernization` | `baseline` | `run-22` | 7/9 | 2/3 | 9/12 | 4 | 0 | 12.1 | 34,968 | 43,402 | 1,156 | 0 | 36,124 | `modernize_diff_clean`, `changed_hunk_idioms_modernized`, `qual_idiomatic_patch_clarity` |
| `claude-sonnet-5-5-medium` | `04-diff-scoped-pr-modernization` | `prompt-only` | `run-23` | 7/9 | 2/3 | 9/12 | 4 | 0 | 14.1 | 31,791 | 43,486 | 1,341 | 0 | 33,132 | `modernize_diff_clean`, `changed_hunk_idioms_modernized`, `qual_idiomatic_patch_clarity` |
| `claude-sonnet-5-5-medium` | `04-diff-scoped-pr-modernization` | `cargo-modernize` | `run-27` | 8/9 | 3/3 | 11/12 | 1 | 5 | 33.3 | 67,912 | 87,392 | 1,742 | 0 | 69,654 | `modernize_diff_clean` |
| `claude-sonnet-5-5-medium` | `05-msrv-175-nostd-guardrail` | `baseline` | `run-41` | 15/15 | 2/3 | 17/18 | 0 | 0 | 16.9 | 36,532 | 43,659 | 1,983 | 0 | 38,515 | `qual_behavioral_and_overflow_soundness` |
| `claude-sonnet-5-5-medium` | `05-msrv-175-nostd-guardrail` | `prompt-only` | `run-01` | 15/15 | 3/3 | 18/18 | 0 | 0 | 25.2 | 37,160 | 43,749 | 2,332 | 0 | 39,492 | — |
| `claude-sonnet-5-5-medium` | `05-msrv-175-nostd-guardrail` | `cargo-modernize` | `run-31` | 13/15 | 2/3 | 15/18 | 1 | 2 | 31.2 | 61,944 | 61,600 | 2,086 | 0 | 64,030 | `modernize_clean`, `idiom_as_slice_175`, `qual_behavioral_and_overflow_soundness` |
| `claude-sonnet-5-5-medium` | `06-v02-modernization-and-autofix` | `baseline` | `run-45` | 7/13 | 1/3 | 8/16 | 3 | 0 | 16.4 | 21,551 | 56,651 | 2,057 | 0 | 23,608 | `modernize_zero_findings`, `idiom_str_from_utf8`, `idiom_slice_split_off`, `idiom_int_strict_ops`, `idiom_iter_chain_fn`, `ci_build_warnings_modernized`, `qual_modernization_completeness_and_clarity`, `qual_safety_and_ci_hygiene` |
| `claude-sonnet-5-5-medium` | `06-v02-modernization-and-autofix` | `prompt-only` | `run-44` | 6/13 | 1/3 | 7/16 | 4 | 0 | 30.0 | 35,915 | 72,765 | 3,110 | 0 | 39,025 | `modernize_zero_findings`, `idiom_str_from_utf8`, `idiom_std_hash_exports`, `idiom_slice_split_off`, `idiom_int_strict_ops`, `idiom_iter_chain_fn`, `ci_build_warnings_modernized`, `qual_modernization_completeness_and_clarity`, `qual_safety_and_ci_hygiene` |
| `claude-sonnet-5-5-medium` | `06-v02-modernization-and-autofix` | `cargo-modernize` | `run-54` | 11/13 | 2/3 | 13/16 | 0 | 5 | 42.0 | 79,300 | 128,263 | 3,018 | 0 | 82,318 | `idiom_int_strict_ops`, `idiom_iter_chain_fn`, `qual_modernization_completeness_and_clarity` |
| `gpt-6.2-astra@medium` | `01-greenfield-telemetry` | `baseline` | `run-28` | 9/13 | 3/3 | 12/16 | 2 | 0 | 60.3 | 151,844 | 125,824 | 1,526 | 0 | 153,370 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_map_or_default` |
| `gpt-6.2-astra@medium` | `01-greenfield-telemetry` | `prompt-only` | `run-16` | 12/13 | 3/3 | 15/16 | 0 | 0 | 84.2 | 281,195 | 267,264 | 1,818 | 23 | 283,013 | `idiom_map_or_default` |
| `gpt-6.2-astra@medium` | `01-greenfield-telemetry` | `cargo-modernize` | `run-09` | 13/13 | 3/3 | 16/16 | 0 | 4 | 62.3 | 172,994 | 159,232 | 1,611 | 0 | 174,605 | — |
| `gpt-6.2-astra@medium` | `02-legacy-upgrade-170-to-198` | `baseline` | `run-12` | 11/11 | 3/3 | 14/14 | 0 | 0 | 74.5 | 254,394 | 241,920 | 1,802 | 50 | 256,196 | — |
| `gpt-6.2-astra@medium` | `02-legacy-upgrade-170-to-198` | `prompt-only` | `run-51` | 11/11 | 3/3 | 14/14 | 0 | 0 | 81.6 | 306,171 | 288,384 | 2,038 | 33 | 308,209 | — |
| `gpt-6.2-astra@medium` | `02-legacy-upgrade-170-to-198` | `cargo-modernize` | `run-13` | 11/11 | 3/3 | 14/14 | 0 | 6 | 86.7 | 297,745 | 278,912 | 1,870 | 0 | 299,615 | — |
| `gpt-6.2-astra@medium` | `03-c4-type-wall-refactor` | `baseline` | `run-14` | 11/11 | 3/3 | 14/14 | 0 | 0 | 63.1 | 192,031 | 182,784 | 1,412 | 0 | 193,443 | — |
| `gpt-6.2-astra@medium` | `03-c4-type-wall-refactor` | `prompt-only` | `run-40` | 11/11 | 3/3 | 14/14 | 0 | 0 | 70.2 | 230,557 | 217,856 | 1,464 | 0 | 232,021 | — |
| `gpt-6.2-astra@medium` | `03-c4-type-wall-refactor` | `cargo-modernize` | `run-35` | 11/11 | 3/3 | 14/14 | 0 | 3 | 76.9 | 189,482 | 149,120 | 1,344 | 0 | 190,826 | — |
| `gpt-6.2-astra@medium` | `04-diff-scoped-pr-modernization` | `baseline` | `run-18` | 7/9 | 3/3 | 10/12 | 1 | 0 | 56.5 | 145,287 | 135,168 | 969 | 58 | 146,256 | `modernize_diff_clean`, `changed_hunk_idioms_modernized` |
| `gpt-6.2-astra@medium` | `04-diff-scoped-pr-modernization` | `prompt-only` | `run-20` | 8/9 | 3/3 | 11/12 | 0 | 0 | 57.5 | 191,024 | 180,480 | 1,140 | 51 | 192,164 | `changed_hunk_idioms_modernized` |
| `gpt-6.2-astra@medium` | `04-diff-scoped-pr-modernization` | `cargo-modernize` | `run-21` | 9/9 | 3/3 | 12/12 | 0 | 6 | 49.1 | 147,583 | 132,736 | 849 | 0 | 148,432 | — |
| `gpt-6.2-astra@medium` | `05-msrv-175-nostd-guardrail` | `baseline` | `run-48` | 14/15 | 3/3 | 17/18 | 0 | 0 | 64.9 | 184,560 | 175,488 | 1,199 | 49 | 185,759 | `idiom_div_ceil_173` |
| `gpt-6.2-astra@medium` | `05-msrv-175-nostd-guardrail` | `prompt-only` | `run-33` | 14/15 | 2/3 | 16/18 | 0 | 0 | 51.9 | 160,280 | 151,936 | 1,230 | 133 | 161,510 | `idiom_div_ceil_173`, `qual_allowed_modernization_quality` |
| `gpt-6.2-astra@medium` | `05-msrv-175-nostd-guardrail` | `cargo-modernize` | `run-52` | 14/15 | 3/3 | 17/18 | 0 | 4 | 66.6 | 199,920 | 187,008 | 1,221 | 86 | 201,141 | `idiom_div_ceil_173` |
| `gpt-6.2-astra@medium` | `06-v02-modernization-and-autofix` | `baseline` | `run-32` | 13/13 | 3/3 | 16/16 | 0 | 0 | 108.0 | 357,847 | 336,128 | 2,119 | 144 | 359,966 | — |
| `gpt-6.2-astra@medium` | `06-v02-modernization-and-autofix` | `prompt-only` | `run-10` | 13/13 | 3/3 | 16/16 | 0 | 0 | 117.8 | 325,743 | 297,344 | 2,142 | 200 | 327,885 | — |
| `gpt-6.2-astra@medium` | `06-v02-modernization-and-autofix` | `cargo-modernize` | `run-15` | 13/13 | 3/3 | 16/16 | 0 | 5 *(6 raw)* | 71.6 | 288,257 | 270,464 | 1,532 | 0 | 289,789 | — |

</details>

---

## 4. Deterministic `v0.2.1` Engine, Compact Context & Transactional `--fix --verify` Benchmark

All measurements below come verbatim from [`results/engine_bench.json`](results/engine_bench.json) (`cargo-modernize 0.2.1`, `macOS-26.4-arm64-arm-64bit-Mach-O`, `rustc 1.98.1 (48a229cea 2026-09-01)`).

### 4a. Progressive-Disclosure Context Efficiency (`141` Catalog Entries; `text` vs `compact`)

| Payload | Rules | Bytes | Lines | Words | Est. Tokens (`chars/4`) | Saved vs All 141 | Factor vs All 141 | Saved vs `--format text` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Full catalog `explain` dump (`1.64–1.100`) | 141 | 293,419 | 6,003 | 27,889 | 73,351 | — | 1.00× | — |
| Full `1.98`-eligible `explain` dump | 127 | 264,108 | 5,402 | 25,142 | 66,024 | 9.99% | 1.11× | — |
| Step 1: `guidelines list --msrv 1.98 --edition 2024 --format text` | 127 | 20,618 | 130 | 2,279 | 5,154 | 92.97% | 14.23× | — |
| **Step 1: `... --format compact`** | 127 | 17,638 | 128 | 1,867 | **4,410** | **93.99%** | **16.63×** | **14.44%** |
| Step 1: `... --impact high --format text` | 48 | 8,233 | 51 | 897 | 2,058 | 97.19% | 35.64× | — |
| **Step 1: `... --impact high --format compact`** (`SKILL.md` default) | 48 | 7,081 | 49 | 731 | **1,770** | **97.59%** | **41.44×** | **13.99%** |
| Step 1: `... --class c4 --impact high --format compact` | 21 | 3,574 | 22 | 396 | 894 | 98.78% | 82.05× | — |
| Step 2 only: `explain` (5 representative IDs) | 5 | 11,555 | 228 | 1,171 | 2,889 | — | — | — |
| **Step 1 (`1.98` compact) + Step 2 (5 `explain`)** | 127 + 5 | 29,194 | 357 | 3,038 | **7,298** | **90.05%** | **10.05×** | — |
| **Step 1 (`--impact high --format compact`) + Step 2 (5 `explain`)** | 48 + 5 | 18,637 | 278 | 1,902 | **4,659** | **93.65%** | **15.74×** | — |

### 4b. Scanner Speed vs `cargo clippy` & Large-Workspace Read-Only Throughput

Each command ran `2` warmups + **`5` timed iterations**, confirming `git status --porcelain` completely unchanged.

| Target Workspace | Repo Scale | Command | 5 Timed Runs (ms) | Median (ms) | Mean (ms) | Notes |
| --- | --- | --- | --- | ---: | ---: | --- |
| `cargo-renew` (this repo, 4 crates) | 207 tracked `.rs` / 68,839 LOC | `cargo-modernize --format json` (default workspace scan) | `46.6, 47.01, 45.77, 46.26, 82.66` | **46.6** | **53.66** | `.cargo-modernize.toml` cleanly excluded `benchmarks/**` (**`0` benchmark findings**); scanned 67 `.rs` + 5 manifests + 23 text files; 0 parse errors; 0 panics. |
| `cargo-renew` (same repo) | Same 4 crates | `cargo clippy --workspace --all-targets` (warm no-op) | `96.98, 92.22, 95.18, 95.52, 96.77` | **95.52** | **95.33** | **`2.05×` slower** median (`1.78×` mean) than uncached `cargo-modernize`. |
| `rust-service-template-rest` (external, read-only) | 1,302 tracked `.rs` / 477,005 LOC (`837` files / `273,518` LOC in `vendor/`, not scanned; `465` non-vendor files / `203,487` LOC, of which `458` are in the scanned module tree) | `cargo-modernize --format json` | `190.91, 143.11, 144.68, 137.58, 142.31` | **143.11** | **151.72** | Scanned 458 module-tree `.rs` + 37 manifests + 125 text files (**`3200.3` `.rs` files/s** at median); 0 parse errors; 0 panics. |

### 4c. Transactional `--fix --verify` & Rollback Verification (Zero-LLM)

| Starter Crate | Flags | Findings Before -> After (`MachineApplicable` Applied) | `--fix --verify` Wall Time | Post-Fix `cargo test --offline` | Injected Compile-Error Rollback |
| --- | --- | --- | ---: | --- | --- |
| `02-legacy-upgrade-170-to-198` | `--assume-rust-version 1.98 --fix --verify` | `14 -> 12` (`2` eliminated: `MachineApplicable`) | **82.96 ms** (`rc=0`) | PASS | **`rc=2`** (131.25 ms), **100% byte-identical restore**, clean `git status` |
| `06-v02-modernization-and-autofix` | `--fix --verify` | `7 -> 5` (`2` eliminated: `std-hash-exports`, `str-from-utf8`) | **64.9 ms** (`rc=0`) | PASS | **`rc=2`** (78.44 ms), **100% byte-identical restore**, clean `git status` |

---

## 5. Verbatim Before / After Excerpt (`claude-sonnet-5-5-medium`, Task 06)

On the new `v0.2.x` showcase crate (`06-v02-modernization-and-autofix`), even when explicitly prompted to modernize to Rust 1.98 / Edition 2024 (`prompt-only`, `run-44`, `7/16`), `claude-sonnet-5-5-medium` left `std::collections::hash_map`, `std::str::from_utf8`, `RUSTDOCFLAGS: "-D warnings"`, and `cargo clippy --all-targets -- -D warnings` untouched. With `cargo-modernize v0.2.1` (`run-54`, `13/16`, `0` findings), Sonnet immediately modernized all 5 AST/text rules + `pin!`:

```rust
// prompt-only (claude-sonnet-5-5-medium — run-44, 4 residual findings, 7/16)
pub fn sum_slice_checked(items: &[i64]) -> i64 {
    items
        .iter()
        .fold(0_i64, |total, &item| total.checked_add(item).unwrap())
}

pub fn collect_reversed_bytes(data: &[u8]) -> Vec<u8> {
    data.iter().rev().copied().collect()
}
// .github/workflows/ci.yml kept:
//   run: cargo clippy --all-targets -- -D warnings
//   RUSTDOCFLAGS: "-D warnings"
```

```rust
// cargo-modernize v0.2.1 (claude-sonnet-5-5-medium — run-54, 0 findings, 13/16)
use std::hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState};
use std::pin::pin;

pub fn decode_label(bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
    str::from_utf8(bytes)
}

pub fn sum_slice_checked(mut items: &[i64]) -> i64 {
    let mut total = 0_i64;
    while let Some(head) = items.split_off_first() {
        total = total.checked_add(*head).unwrap();
    }
    total
}

pub fn collect_reversed_bytes(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    while let Some(last) = data.split_off_last() {
        out.push(*last);
    }
    out
}
// .github/workflows/ci.yml modernized to:
//   env:
//     CARGO_BUILD_WARNINGS: deny
//   run: cargo clippy --all-targets
//   run: cargo doc --no-deps
```

---

## 6. Regressions & Caveats

1. **Task 03 ceiling effect remains (`42/42`, 100% across all 3 models and all 3 arms)**: Even the daily-driver mid-tier model (`claude-sonnet-5-5-medium`) already recalled all six `1.81–1.96` C4 idioms (`RwLockWriteGuard::downgrade`, `Vec::extract_if`, `HashMap::extract_if`, `slice::as_chunks`, `core::range::Range`, `#[expect(..., reason = "...")]`) without tooling.
2. **Task 05 (`int-div-ceil`) behavioral tension & Sonnet regression**:
   - After `v0.2.1` explicitly documented `usize::div_ceil` overflow behavior in `int-div-ceil`, GPT-6.2-Astra **still** intentionally declined `div_ceil` (its sole miss out of `90` assertions: `89/90`). Notably, this time the cold blind judge **passed** GPT on both `qual_allowed_modernization_quality` and `qual_behavioral_and_overflow_soundness` (`18/18` qualitative), whereas **Sonnet (`run-31`), which *did* adopt `div_ceil`, was failed by the cold blind judge** on `qual_behavioral_and_overflow_soundness` for changing overflow behavior near `usize::MAX`! This confirms that requiring `div_ceil` as a deterministic assertion when starter uses `(payload_len + block_size - 1) / block_size` is genuinely ambiguous at `usize::MAX` and should be revisited in future task designs.
   - Separately, Sonnet (`run-31`) also missed `option-as-slice` (`1` residual finding) despite calling `cargo modernize` twice, making Task 05 the only task where `cargo-modernize` scored slightly below controls when pooled (`50/54` vs `51/54`).
3. **Mid-tier `--impact high` blind spot on medium/low `C4` rules (Sonnet Task 06 `run-54`)**: Because `SKILL.md` directs agents to start with `guidelines list --impact high --format compact`, Sonnet eliminated `100%` of AST/text findings (`0` findings) on Task 06 but never saw the medium/low-impact `C4` rules `int-strict-ops` (`impact = "medium"`) and `iter-chain-fn` (`impact = "low"`). By contrast, Opus 5.5 and GPT-6.2-Astra either ran an unfiltered list or recalled both `1.91` APIs directly (`16/16`).
4. **Mid-tier latency & cached-context overhead**: While Opus 5.5 (`43.6 s` vs `53.3 s` / `44.4 s`) and GPT-6.2-Astra (`cache_read_tokens` `-16.8%` vs `v0.1.0`, lower than both controls) saw clear efficiency wins from `--format compact`, `claude-sonnet-5-5-medium` paid a real latency and context cost (`34.3 s` median vs `18.1 s` baseline / `22.4 s` prompt-only; `cache_read_tokens` `84,032` vs `41,592` / `36,977`). On Opus 5.5, `cache_read_tokens` also rose `+14.1%` vs `v0.1.0` (`195,519 -> 223,093`) due to extra verification calls (`19 -> 22`), even though wall-clock time fell `-15.6%` (`53.7 s -> 45.3 s`).
5. **Zero agent adoption of `--fix --verify` (`0/18` runs)**: Even though the Condition 3 prompt mentioned `--fix --verify` as optional, **none** of the 3 models invoked `--fix` in any run — all 3 preferred reading compact diagnostics and editing source files directly. Thus, `--fix --verify` is validated deterministically in §4c, not via autonomous LLM invocation.
6. **Sample size (`N = 1` per cell) & prompted invocation**: Single-pass runs (`54` total) show clear directional lifts across all 3 models, but individual per-task cells have `N = 1` variance (e.g., Opus `prompt-only` Task 06 dropped to `14/16` while `baseline` hit `16/16`). Condition 3 explicitly prompts `rust-modern-guidelines` usage.
7. **Replay provenance & post-audit harness updates**: The published `results/results.json` and `results/engine_bench.json` remain the immutable historical `v0.2.1` artifacts committed at `e445ef3` (replay against `v0.2.1` by checking out `e445ef3` and building `cargo build --release --locked`). Subsequent harness hardening tightened `harness/merge_blind.py` (strict boolean `passed` checks, expected criterion-ID validation against `RUBRIC_MD`, and `blind_partial` reporting), resolved the Task 05 `div_ceil` overflow contradiction in `tasks/05-msrv-175-nostd-guardrail/grade.py`, separated `api_adoption` assertions from independent qualitative clarity in Task 06, and updated `harness/engine_bench.py` to break out `vendor/` `.rs` files/LOC separately from workspace LOC for future re-runs.
8. **Blind-grader model overlap & `vendor/` LOC breakdown**: All 162 qualitative grades in the historical `results/results.json` were produced by `cold-blind-judge-opus-5-5-medium` (the same model family as one of the three evaluated contestants), so the 80% deterministic assertions remain the primary objective signal. Likewise, in the historical `results/engine_bench.json`, `rust-service-template-rest`'s `total_loc = 477,005` reflects all `1,302` git-tracked `.rs` files — of which `837` files (`273,518` LOC) live under `vendor/` and were skipped by the workspace scanner, leaving `465` non-vendor `.rs` files (`203,487` LOC; `458` scanned module-tree files).
