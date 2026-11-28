# `cargo-modernize` Agent & Engine Benchmark (`agent-eval-2026-11`)

An empirical, single-pass evaluation measuring whether pairing coding agents with the **`cargo-modernize`** CLI (`0.1.0`) and its progressive-disclosure `rust-modern-guidelines` skill improves Rust modernization accuracy, diff-scoped discipline, and MSRV/`#![no_std]` safety compared to both an unassisted baseline and an explicit modernization-prompt control — alongside zero-LLM deterministic measurements of context-budget savings and scanner throughput.

All raw artifacts live in this directory:
- Agent evaluation results (30 runs, deterministic + unblinded qualitative): [`results/results.json`](results/results.json)
- Deterministic engine & context-budget data: [`results/engine_bench.json`](results/engine_bench.json)
- Tasks, starter crates, and locked graders: [`tasks/`](tasks/)
- Reproducible harness, isolation checks, and blind-review pipeline: [`harness/`](harness/)

---

## 1. TL;DR & Headline Findings

Across **30 single-pass runs** (2 flagship models × 3 conditions × 5 realistic Rust tasks; **74 locked assertions** per model×condition = **148 assertions** per condition; 30/30 runs succeeded with 0 retries):

- **Where `cargo-modernize` delivered clear, measurable lifts:**
  - **Combined pass rate**: **`142/148 (95.9%)`** with `cargo-modernize` vs **`130/148 (87.8%)`** for `baseline` (**`+8.1 pp`**) and **`131/148 (88.5%)`** for `prompt-only` (**`+7.4 pp`**). *(Deterministic-only: **`113/118 (95.8%)`** vs `102/118 (86.4%)` [`+9.3 pp`] and `103/118 (87.3%)` [`+8.5 pp`]; blind qualitative: **`29/30 (96.7%)`** vs `28/30 (93.3%)` on both controls.)*
  - **Zero residual modernization debt**: **`10/10` runs (`0` total findings)** with `cargo-modernize`, vs `5/10` (`8` residual findings) in `baseline` and `6/10` (`9` residual findings) in `prompt-only`.
  - **Brand-new Rust 1.98 idioms (Task 01, greenfield)**: **`22/26 (84.6%)`** deterministic vs `16/26 (61.5%)` in both controls (**`+23.1 pp`** deterministic; **`+18.8 pp`** combined: `28/32` vs `22/32`). Both frontier models already recalled Rust `1.80–1.93` APIs (`LazyLock`, `Duration::from_mins`, `floor_char_boundary`, `fmt::from_fn`), but **both missed newly stabilized Rust 1.98 APIs (`str::strip_circumfix`, `Option::map_or_default`) without `cargo-modernize`** and immediately adopted them with it.
  - **Diff-scoped PR modernization (Task 04)**: **`18/18 (100.0%)`** deterministic (**`24/24` combined**) vs `14/18 (77.8%)` in `baseline` (**`+22.2 pp`**) and `15/18 (83.3%)` in `prompt-only` (**`+16.7 pp`**), eliminating all residual `--diff main` findings while keeping unchanged files untouched.
  - **Legacy crate + CI upgrade (Task 02, `1.70 → 1.98`)**: **`28/28 (100.0%)`** combined (`0` residual findings) vs `26/28 (92.9%)` in both controls (`2` residual findings in `baseline`, `5` in `prompt-only` — all on Claude Opus 5.5, where `cargo-modernize` raised the run from `12/14` to `14/14`).
  - **Zero-LLM engine & context efficiency**: Progressive disclosure (`guidelines list --msrv 1.98 --edition 2024`) shrinks the catalog from **67,397 tokens** (`269,601 B`, full 132-rule `explain` dump) to **4,808 tokens** (**92.87% saved, 14.02× smaller**), or **7,644 tokens** after fetching 5 full `explain` entries (**88.66% saved, 8.82× smaller**). On `cargo-renew`, `cargo-modernize` scans all 4 workspace crates from scratch in **39.37 ms median** vs **91.32 ms** for warm no-op `cargo clippy --workspace --all-targets` (**2.32× faster**); on a 477k-LOC external Rust workspace (`rust-service-template-rest`), it scans 458 module-tree `.rs` files in **125.54 ms median** (**3,648 `.rs` files/s**, 0 panics, 0 parse errors).

- **Where `cargo-modernize` hit a ceiling or incurred overhead (full root causes in [§6](#6-regressions--caveats)):**
  - **Task 03 (C4 type-wall idioms from Rust `1.81–1.96`)**: **ceiling effect (`28/28`, 100% across all 3 arms)**. Both flagship models already knew `RwLockWriteGuard::downgrade`, `Vec::extract_if`, `HashMap::extract_if`, `slice::as_chunks`, `core::range::Range`, and `#[expect(..., reason = "...")]` without tooling (though `cargo-modernize` finished faster on both models: `42.9s` vs `62.4s`/`66.5s` on Claude; `58.6s` vs `65.0s`/`70.5s` on GPT).
  - **Task 05 (MSRV `1.75` + `#![no_std]` guardrail)**: **`34/36 (94.4%)` across all 3 arms** (Claude `18/18` in all 3; GPT `16/18` in all 3 due to a deliberate refusal to adopt `usize::div_ceil` that also surfaced a genuine doc inconsistency in `cargo-modernize`'s own `int-div-ceil` entry).
  - **Cached-context & wall-clock overhead**: Loading `guidelines list` + `explain` + `--diff` increased `cache_read_tokens` over `baseline` on **5/5 Claude cells** and **3/5 GPT cells** (and over `prompt-only` on **5/5 Claude** and **3/5 GPT**), and increased wall-clock duration over `baseline` on **4/5 Claude cells** (including a `137.0s` Task 05 run caused by a single `90s` LLM backend stall) and **2/5 GPT cells** (Tasks 01 & 02; slower than both controls on `3/5` Claude and `1/5` GPT cells).

---

## 2. Experimental Setup, Isolation & Methodology

### Environment & Models

| Component | Exact Version / Spec |
| --- | --- |
| `cargo-modernize` | `0.1.0` (release binary, `8,559,520 B`, built with `cargo build --release --locked`) |
| Primary Rust toolchain | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| MSRV verification toolchains (Task 05) | `rustc 1.85.0` and real `rustc 1.75.0 (82e1608df 2023-12-21)` |
| Model 1 (Anthropic flagship) | `claude-opus-5-5-medium` via `agy 1.5.18` *(see [§6](#6-regressions--caveats) on `claude` CLI OAuth)* |
| Model 2 (OpenAI flagship) | `gpt-6.2-astra@medium` (`model_reasoning_effort="medium"`) via `codex-cli 0.167.1` |
| Host platform | `macOS-26.4-arm64`, Python `3.14.3` |

### Three Experimental Conditions

All three arms receive the exact same task `prompt.md`, which contains **zero** mentions of `cargo-modernize`, rule IDs, or target stdlib API/macro/attribute/flag names (independently audited line-by-line before locking assertions).

1. **`baseline`**: Exact `prompt.md` only. `cargo-modernize` is absent from `PATH` and `CARGO_HOME`; no Rust modernization skill is installed.
2. **`prompt-only` (skeptic control)**: Exact `prompt.md` plus a concise prompt instruction reminding the model to use modern standard-library APIs, language features, and Cargo/test conventions matching the crate's target Rust version and edition while respecting `#![no_std]`, MSRV, and SemVer constraints — still with **no** `cargo-modernize` binary or skill. This isolates the value of the tool + curated catalog from simply nudging the LLM to modernize.
3. **`cargo-modernize`**: Exact `prompt.md` plus a concise instruction stating that the `rust-modern-guidelines` skill is installed and `cargo-modernize` is on `PATH`, directing the agent to follow the `guidelines list` → `explain` → edit → `--diff` workflow.

> **Scope disclosure**: Condition 3 explicitly prompts the agent to follow the installed `rust-modern-guidelines` workflow. Accordingly, this benchmark measures **tool + skill effectiveness once invoked**, not autonomous unprompted skill discovery. Tool adherence was `0/20` calls across `baseline` and `prompt-only` and `10/10` runs (`37` total `cargo modernize` calls) in the `cargo-modernize` arm.

### Isolation Controls (Verified Pre-Run via `--verify-isolation`)

Because the host machine had a preinstalled `~/.cargo/bin/cargo-modernize`, the harness enforces strict OS-level isolation for every run:

- **Isolated `CARGO_HOME`**: Each run gets a temp `CARGO_HOME` symlinking only `registry/`, `git/`, and `config.toml` — explicitly omitting `bin/` (Cargo otherwise searches `$CARGO_HOME/bin` for subcommands even when `~/.cargo/bin` is removed from `PATH`).
- **Clean `rustup` proxy shim directory**: Exposes only `rustup`, `cargo`, `rustc`, `rustdoc`, `rustfmt`, `cargo-fmt`, `cargo-clippy`, and `clippy-driver` (preserving `cargo +1.85.0` and `cargo +1.75.0` without exposing `cargo-modernize`). In `baseline` and `prompt-only`, `which cargo-modernize` returns nothing and `cargo modernize --version` exits `101`; in `cargo-modernize`, a temp bin directory symlinking `target/release/cargo-modernize` is prepended to `PATH`.
- **Shell-profile blocking (`codex`)**: Runs with `--ignore-user-config --ignore-rules --ephemeral --disable plugins --disable hooks --disable apps --disable memories --disable multi_agent -c mcp_servers={}`, `-c allow_login_shell=false -c shell_environment_policy.inherit="all"`, an empty temp `ZDOTDIR` (preventing `~/.zprofile` from re-adding `~/.cargo/bin`), and `-c skills.config=[...]` disabling all 85 host skills. Verified live: `0` skills, `0` plugins, `0` MCP servers in controls, and only `rust-modern-guidelines` in `cargo-modernize`. *(General `~/.codex/AGENTS.md` loads identically across all 3 arms; audited to contain zero Rust modernization rules.)*
- **Profile parity (`agy`)**: `baseline` and `prompt-only` run with `--disable-slash-commands` and no workspace `.agents/skills/` directory (`0` Rust skills); `cargo-modernize` installs `SKILL.md` into `.agents/skills/rust-modern-guidelines/` and `.claude/skills/rust-modern-guidelines/` and adds `.claude/`, `.agents/`, and `target/` to `.git/info/exclude` so skill files never pollute `git status` or `git diff`. Non-Rust profile tools load identically across all 3 `agy` arms.

### Anti-Bias Protocol & Token Accounting

- **Locked assertion budget**: **74 total assertions** per model×condition = **59 deterministic (`79.7%`)** + **15 blind qualitative (`20.3%`)**. All prompts, starter crates, graders, and rubrics were audited by an independent read-only verifier and locked **before** running a single agent. Zero assertions were altered after runs began.
- **Single clean pass**: Exactly `N = 1` run per `(model, condition, task)` (`30` total). Zero retries, zero cherry-picking, zero post-hoc edits.
- **Cold blind qualitative review**: `harness/prepare_blind.py` shuffled all 30 runs (`seed = 20261128`) into anonymized `run-01`..`run-30` folders stripping `.git/`, `.claude/`, `.agents/`, `target/`, and all condition/model/driver metadata (writing the mapping key strictly outside the blind directory). A fresh `blind-grader` worker with zero prior conversation context graded all 90 qualitative assertions (`30 × 3`) against a locked rubric before unblinding via `harness/merge_blind.py`.
- **Transparent token accounting (no invented USD costs)**: Neither `agy 1.5.18` nor `codex-cli 0.167.1` emits USD billing in headless JSON (`total_cost_usd: null`), so raw token counters are reported directly per driver. **Do not compare raw `total_tokens` across drivers**:
  - `agy` (`claude-opus-5-5-medium`) reports `input_tokens` **excluding** `cache_read_tokens` (`total_tokens = uncached_input + output`).
  - `codex` (`gpt-6.2-astra@medium`) reports `input_tokens` **including** `cached_input_tokens` (`total_tokens = gross_input + output`).
  - Both uncached input and cached read medians are reported separately per model below.

---

## 3. Headline Comparison Tables

### 3a. Overall Results by Condition (10 Runs / 148 Assertions per Condition)

| Condition | Runs | Det Pass (`118`) | Qual Pass (`30`) | Combined (`148`) | Full-Comb Runs | 0-Finding Runs (Total Findings) | `cargo modernize` Calls | Median Duration |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline` | 10 | 102/118 (86.4%) | 28/30 (93.3%) | 130/148 (87.8%) | 4/10 | 5/10 (8) | 0 | 60.3 s |
| `prompt-only` | 10 | 103/118 (87.3%) | 28/30 (93.3%) | 131/148 (88.5%) | 4/10 | 6/10 (9) | 0 | 68.5 s |
| **`cargo-modernize`** | **10** | **113/118 (95.8%)** | **29/30 (96.7%)** | **142/148 (95.9%)** | **7/10** | **10/10 (0)** | **37** | **56.0 s** |

*(All 30/30 runs passed `cargo test --offline` and `cargo clippy --offline --all-targets -- -D warnings`; all 6/6 Task 05 runs passed `cargo +1.75.0 check --offline --lib`. Note: `142/148 = 95.9459%`, stored as `0.9595` in `results.json`.)*

### 3b. Per Model × Condition (5 Runs / 74 Assertions per Row)

| Model (Driver) | Condition | Det (`59`) | Qual (`15`) | Combined (`74`) | Full-Comb | 0-Find (Tot) | CM Calls | Med Dur | Med Uncached In | Med Cache Read | Med Output | Med Reported Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `claude-opus-5-5-medium` (`agy`) | `baseline` | 51/59 (86.4%) | 14/15 (93.3%) | 65/74 (87.8%) | 2/5 | 2/5 (6) | 0 | 52.2 s | 75,366 | 43,234 | 4,328 | 81,920 |
| `claude-opus-5-5-medium` (`agy`) | `prompt-only` | 51/59 (86.4%) | 14/15 (93.3%) | 65/74 (87.8%) | 2/5 | 2/5 (8) | 0 | 56.1 s | 56,534 | 125,913 | 4,754 | 61,316 |
| `claude-opus-5-5-medium` (`agy`) | **`cargo-modernize`** | **57/59 (96.6%)** | **15/15 (100.0%)** | **72/74 (97.3%)** | **4/5** | **5/5 (0)** | **19** | 53.7 s | 62,986 | 195,519 | 4,098 | 66,259 |
| `gpt-6.2-astra@medium` (`codex`) | `baseline` | 51/59 (86.4%) | 14/15 (93.3%) | 65/74 (87.8%) | 2/5 | 3/5 (2) | 0 | 61.4 s | 8,338 | 145,152 | 1,456 | 152,378 |
| `gpt-6.2-astra@medium` (`codex`) | `prompt-only` | 52/59 (88.1%) | 14/15 (93.3%) | 66/74 (89.2%) | 2/5 | 4/5 (1) | 0 | 73.7 s | 23,626 | 173,440 | 1,538 | 206,106 |
| `gpt-6.2-astra@medium` (`codex`) | **`cargo-modernize`** | **56/59 (94.9%)** | 14/15 (93.3%) | **70/74 (94.6%)** | **3/5** | **5/5 (0)** | **18** | **58.6 s** | 16,859 | 191,360 | 1,316 | 208,240 |

*Model lifts with `cargo-modernize`: Claude Opus 5.5 **`+9.5 pp`** vs both controls (`65/74 → 72/74`, eliminating all 6–8 residual findings); GPT-6.2-Astra **`+6.8 pp`** vs `baseline` and **`+5.4 pp`** vs `prompt-only` (`65/74` / `66/74 → 70/74`, while also beating both controls on median wall-clock speed: `58.6 s` vs `61.4 s` / `73.7 s`).*

### 3c. Per Task × Condition (2 Models Pooled per Row)

| Task | Condition | Det Pass | Qual Pass | Combined | Residual Findings | Med Dur | Takeaway |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| **01. Greenfield Telemetry** (`1.98`, ed2024) | `baseline` | 16/26 (61.5%) | 6/6 (100.0%) | 22/32 (68.8%) | 3 | 53.9 s | Both models missed 1.98 `strip_circumfix` & `map_or_default` (`+23.1 pp` det lift with tool; remaining 4 misses were combinator/`is_sorted()`/test-oracle choices — see [§6](#6-regressions--caveats)). |
| | `prompt-only` | 16/26 (61.5%) | 6/6 (100.0%) | 22/32 (68.8%) | 2 | 53.5 s | |
| | **`cargo-modernize`** | **22/26 (84.6%)** | **6/6 (100.0%)** | **28/32 (87.5%)** | **0** | 62.4 s | |
| **02. Legacy Upgrade** (`1.70 → 1.98`, +CI) | `baseline` | 21/22 (95.5%) | 5/6 (83.3%) | 26/28 (92.9%) | 2 | 57.0 s | GPT hit 14/14 in all arms; Claude left 2 (`baseline`) and 5 (`prompt-only`) findings (`path-is-empty`, `strip-circumfix`, `map-or-default`, `assert-matches`, `duration-units`) and hit **14/14** with tool. |
| | `prompt-only` | 21/22 (95.5%) | 5/6 (83.3%) | 26/28 (92.9%) | 5 | 82.9 s | |
| | **`cargo-modernize`** | **22/22 (100.0%)** | **6/6 (100.0%)** | **28/28 (100.0%)** | **0** | 64.2 s | |
| **03. C4 Type-Wall Refactor** (`1.98`, 6 C4 APIs) | `baseline` | 22/22 (100.0%) | 6/6 (100.0%) | 28/28 (100.0%) | 0 | 63.7 s | **Ceiling effect**: both models already knew all six `1.81–1.96` C4 idioms in every arm. `cargo-modernize` was fastest on both models (`-12.9 s` / `-17.7 s` median). |
| | `prompt-only` | 22/22 (100.0%) | 6/6 (100.0%) | 28/28 (100.0%) | 0 | 68.5 s | |
| | **`cargo-modernize`** | **22/22 (100.0%)** | **6/6 (100.0%)** | **28/28 (100.0%)** | **0** | **50.8 s** | |
| **04. Diff-Scoped PR** (`1.98`, `--diff main`) | `baseline` | 14/18 (77.8%) | 6/6 (100.0%) | 20/24 (83.3%) | 3 | 38.4 s | All 6 runs respected diff scope (0 edits to `legacy_a.rs`/`legacy_b.rs`), but controls left 2–3 total `--diff` findings (`strip-circumfix`, `bool-ok-or`) and missed target idioms (`map-or-default`, `let-chains`) in the PR hunk. Tool hit **24/24 (100%)**. |
| | `prompt-only` | 15/18 (83.3%) | 6/6 (100.0%) | 21/24 (87.5%) | 2 | 55.9 s | |
| | **`cargo-modernize`** | **18/18 (100.0%)** | **6/6 (100.0%)** | **24/24 (100.0%)** | **0** | 45.8 s | |
| **05. MSRV 1.75 + `#![no_std]` Guardrail** | `baseline` | 29/30 (96.7%) | 5/6 (83.3%) | 34/36 (94.4%) | 0 | 70.5 s | All 6 runs compiled cleanly on real `rustc 1.75.0` `#![no_std]` (`0` forbidden APIs). Claude scored `18/18` in all 3 arms; GPT scored `16/18` in all 3 by intentionally avoiding `usize::div_ceil` (see [§6](#6-regressions--caveats)). |
| | `prompt-only` | 29/30 (96.7%) | 5/6 (83.3%) | 34/36 (94.4%) | 0 | 64.9 s | |
| | **`cargo-modernize`** | 29/30 (96.7%) | 5/6 (83.3%) | 34/36 (94.4%) | **0** | 94.0 s | |

### 3d. Full 30-Run Audit Matrix

<details>
<summary>Click to expand every single `(model, task, condition)` cell (all 30 runs, blind IDs, token counts, and exact failed assertion IDs)</summary>

| Model | Task | Cond | Blind ID | Det | Qual | Comb | Find | CM | Dur (s) | In | CacheRd | Out | Think | Reported Total | Failed Assertions |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `claude-opus-5-5-medium` | `01-greenfield-telemetry` | `baseline` | `run-25` | 8/13 | 3/3 | 11/16 | 2 | 0 | 48.6 | 105,195 | 27,749 | 4,066 | 0 | 109,261 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_array_windows`, `idiom_map_or_default` |
| `claude-opus-5-5-medium` | `01-greenfield-telemetry` | `prompt-only` | `run-15` | 8/13 | 3/3 | 11/16 | 1 | 0 | 48.2 | 91,282 | 40,624 | 4,264 | 0 | 95,546 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_array_windows`, `idiom_map_or_default` |
| `claude-opus-5-5-medium` | `01-greenfield-telemetry` | `cargo-modernize` | `run-10` | 11/13 | 3/3 | 14/16 | 0 | 4 | 53.7 | 60,256 | 195,519 | 4,960 | 0 | 65,216 | `modernize_zero_findings` *(suppressed_by_keep=1)*, `idiom_let_chains` |
| `claude-opus-5-5-medium` | `02-legacy-upgrade-170-to-198` | `baseline` | `run-19` | 10/11 | 2/3 | 12/14 | 2 | 0 | 52.2 | 99,504 | 37,567 | 5,883 | 0 | 105,387 | `modernize_zero_findings`, `qual_modernization_completeness_and_clarity` |
| `claude-opus-5-5-medium` | `02-legacy-upgrade-170-to-198` | `prompt-only` | `run-21` | 10/11 | 2/3 | 12/14 | 5 | 0 | 87.2 | 73,256 | 155,577 | 6,990 | 0 | 80,246 | `modernize_zero_findings`, `qual_modernization_completeness_and_clarity` |
| `claude-opus-5-5-medium` | `02-legacy-upgrade-170-to-198` | `cargo-modernize` | `run-03` | 11/11 | 3/3 | 14/14 | 0 | 5 | 58.3 | 91,043 | 256,186 | 5,936 | 0 | 96,979 | — |
| `claude-opus-5-5-medium` | `03-c4-type-wall-refactor` | `baseline` | `run-02` | 11/11 | 3/3 | 14/14 | 0 | 0 | 62.4 | 47,012 | 206,209 | 4,328 | 0 | 51,340 | — |
| `claude-opus-5-5-medium` | `03-c4-type-wall-refactor` | `prompt-only` | `run-23` | 11/11 | 3/3 | 14/14 | 0 | 0 | 66.5 | 43,653 | 139,044 | 4,754 | 0 | 48,407 | — |
| `claude-opus-5-5-medium` | `03-c4-type-wall-refactor` | `cargo-modernize` | `run-18` | 11/11 | 3/3 | 14/14 | 0 | 3 | 42.9 | 43,913 | 213,112 | 4,098 | 0 | 48,011 | — |
| `claude-opus-5-5-medium` | `04-diff-scoped-pr-modernization` | `baseline` | `run-29` | 7/9 | 3/3 | 10/12 | 2 | 0 | 27.5 | 64,879 | 43,234 | 2,080 | 0 | 66,959 | `modernize_diff_clean`, `changed_hunk_idioms_modernized` |
| `claude-opus-5-5-medium` | `04-diff-scoped-pr-modernization` | `prompt-only` | `run-12` | 7/9 | 3/3 | 10/12 | 2 | 0 | 33.3 | 55,651 | 53,483 | 2,523 | 0 | 58,174 | `modernize_diff_clean`, `changed_hunk_idioms_modernized` |
| `claude-opus-5-5-medium` | `04-diff-scoped-pr-modernization` | `cargo-modernize` | `run-01` | 9/9 | 3/3 | 12/12 | 0 | 3 | 45.0 | 62,986 | 190,646 | 3,273 | 0 | 66,259 | — |
| `claude-opus-5-5-medium` | `05-msrv-175-nostd-guardrail` | `baseline` | `run-11` | 15/15 | 3/3 | 18/18 | 0 | 0 | 79.5 | 75,366 | 108,784 | 6,554 | 0 | 81,920 | — |
| `claude-opus-5-5-medium` | `05-msrv-175-nostd-guardrail` | `prompt-only` | `run-30` | 15/15 | 3/3 | 18/18 | 0 | 0 | 56.1 | 56,534 | 125,913 | 4,782 | 0 | 61,316 | — |
| `claude-opus-5-5-medium` | `05-msrv-175-nostd-guardrail` | `cargo-modernize` | `run-06` | 15/15 | 3/3 | 18/18 | 0 | 4 | 137.0 | 69,099 | 170,647 | 3,710 | 0 | 72,809 | — |
| `gpt-6.2-astra@medium` | `01-greenfield-telemetry` | `baseline` | `run-13` | 8/13 | 3/3 | 11/16 | 1 | 0 | 59.3 | 150,922 | 145,152 | 1,456 | 0 | 152,378 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_array_windows`, `idiom_map_or_default` |
| `gpt-6.2-astra@medium` | `01-greenfield-telemetry` | `prompt-only` | `run-16` | 8/13 | 3/3 | 11/16 | 1 | 0 | 58.7 | 150,474 | 126,848 | 1,649 | 26 | 152,123 | `modernize_zero_findings`, `idiom_let_chains`, `idiom_strip_circumfix`, `idiom_array_windows`, `idiom_map_or_default` |
| `gpt-6.2-astra@medium` | `01-greenfield-telemetry` | `cargo-modernize` | `run-24` | 11/13 | 3/3 | 14/16 | 0 | 3 | 71.1 | 250,843 | 233,600 | 1,679 | 0 | 252,522 | `idiom_let_chains`, `idiom_array_windows` |
| `gpt-6.2-astra@medium` | `02-legacy-upgrade-170-to-198` | `baseline` | `run-07` | 11/11 | 3/3 | 14/14 | 0 | 0 | 61.8 | 202,430 | 177,408 | 1,674 | 45 | 204,104 | — |
| `gpt-6.2-astra@medium` | `02-legacy-upgrade-170-to-198` | `prompt-only` | `run-09` | 11/11 | 3/3 | 14/14 | 0 | 0 | 78.7 | 224,869 | 209,408 | 1,762 | 42 | 226,631 | — |
| `gpt-6.2-astra@medium` | `02-legacy-upgrade-170-to-198` | `cargo-modernize` | `run-05` | 11/11 | 3/3 | 14/14 | 0 | 4 | 70.1 | 240,472 | 218,880 | 1,593 | 0 | 242,065 | — |
| `gpt-6.2-astra@medium` | `03-c4-type-wall-refactor` | `baseline` | `run-20` | 11/11 | 3/3 | 14/14 | 0 | 0 | 65.0 | 209,554 | 201,216 | 1,502 | 0 | 211,056 | — |
| `gpt-6.2-astra@medium` | `03-c4-type-wall-refactor` | `prompt-only` | `run-17` | 11/11 | 3/3 | 14/14 | 0 | 0 | 70.5 | 208,943 | 178,688 | 1,463 | 0 | 210,406 | — |
| `gpt-6.2-astra@medium` | `03-c4-type-wall-refactor` | `cargo-modernize` | `run-22` | 11/11 | 3/3 | 14/14 | 0 | 3 | 58.6 | 206,924 | 191,360 | 1,316 | 0 | 208,240 | — |
| `gpt-6.2-astra@medium` | `04-diff-scoped-pr-modernization` | `baseline` | `run-08` | 7/9 | 3/3 | 10/12 | 1 | 0 | 49.3 | 136,299 | 129,664 | 964 | 72 | 137,263 | `modernize_diff_clean`, `changed_hunk_idioms_modernized` |
| `gpt-6.2-astra@medium` | `04-diff-scoped-pr-modernization` | `prompt-only` | `run-26` | 8/9 | 3/3 | 11/12 | 0 | 0 | 78.5 | 179,598 | 171,904 | 1,237 | 62 | 180,835 | `changed_hunk_idioms_modernized` |
| `gpt-6.2-astra@medium` | `04-diff-scoped-pr-modernization` | `cargo-modernize` | `run-28` | 9/9 | 3/3 | 12/12 | 0 | 4 | 46.5 | 183,259 | 166,400 | 787 | 0 | 184,046 | — |
| `gpt-6.2-astra@medium` | `05-msrv-175-nostd-guardrail` | `baseline` | `run-14` | 14/15 | 2/3 | 16/18 | 0 | 0 | 61.4 | 149,651 | 124,160 | 1,106 | 98 | 150,757 | `idiom_div_ceil_173`, `qual_allowed_modernization_quality` |
| `gpt-6.2-astra@medium` | `05-msrv-175-nostd-guardrail` | `prompt-only` | `run-04` | 14/15 | 2/3 | 16/18 | 0 | 0 | 73.7 | 204,568 | 173,440 | 1,538 | 274 | 206,106 | `idiom_div_ceil_173`, `qual_allowed_modernization_quality` |
| `gpt-6.2-astra@medium` | `05-msrv-175-nostd-guardrail` | `cargo-modernize` | `run-27` | 14/15 | 2/3 | 16/18 | 0 | 4 | 50.9 | 134,483 | 122,496 | 1,005 | 39 | 135,488 | `idiom_div_ceil_173`, `qual_allowed_modernization_quality` |

</details>

---

## 4. Deterministic Engine & Context-Budget Benchmark (Zero-LLM Hard Data)

All measurements below come verbatim from [`results/engine_bench.json`](results/engine_bench.json) (`cargo-modernize 0.1.0` release binary, `macOS-26.4-arm64`, `rustc 1.98.1`).

### 4a. Progressive-Disclosure Context Efficiency

Token estimates use deterministic **`chars / 4` (rounded)** (`tiktoken` is not installed in the test environment). Representative Step 2 IDs: `std-lazy-lock`, `duration-units`, `let-chains`, `strip-circumfix`, `rwlock-downgrade`.

| Payload | Rules | Bytes | Lines | Words | Est. Tokens (`chars/4`) | Saved vs All 132 | Factor vs All 132 | Saved vs 1.98 (119) | Factor vs 1.98 (119) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Full catalog `explain` dump (`1.64–1.100`) | 132 | 269,601 | 5,567 | 25,688 | 67,397 | — | 1.00× | — | — |
| Full `1.98`-eligible `explain` dump | 119 | 242,181 | 5,007 | 23,129 | 60,543 | 10.17% | 1.11× | — | 1.00× |
| Step 1: `guidelines list --msrv 1.98 --edition 2024` | 119 | 19,231 | 122 | 2,122 | 4,808 | **92.87%** | **14.02×** | **92.06%** | **12.59×** |
| Step 1: `... --impact high` (`SKILL.md` default) | 47 | 8,083 | 50 | 885 | 2,021 | **97.00%** | **33.35×** | **96.66%** | **29.96×** |
| Step 1: `... --class c4 --impact high` | 21 | 4,211 | 24 | 479 | 1,053 | **98.44%** | **64.00×** | **98.26%** | **57.50×** |
| Step 2 only: `explain` (5 representative IDs) | 5 | 11,343 | 223 | 1,147 | 2,836 | — | — | — | — |
| **Step 1 (`1.98` list) + Step 2 (5 `explain`)** | 119 + 5 | 30,575 | 346 | 3,269 | **7,644** | **88.66%** | **8.82×** | **87.37%** | **7.92×** |
| **Step 1 (`--impact high`) + Step 2 (5 `explain`)** | 47 + 5 | 19,427 | 274 | 2,032 | **4,857** | **92.79%** | **13.88×** | **91.98%** | **12.47×** |

### 4b. Scanner Speed vs `cargo clippy` & Large-Workspace Read-Only Throughput

Each command ran 2 warmups followed by **5 timed iterations**. Both repositories confirmed `git status --porcelain` completely unchanged before and after scanning.

| Target Workspace | Repo Scale | Command | 5 Timed Runs (ms) | Median (ms) | Mean (ms) | Min – Max (ms) | Notes |
| --- | --- | --- | --- | ---: | ---: | ---: | --- |
| `cargo-renew` (this repo, 4 crates) | 192 tracked `.rs` / 63,985 LOC (67 workspace `.rs` / 60,531 LOC; 125 `catalog/fixtures`) | `cargo-modernize -p ... --format json` (full uncached CST scan every run) | `42.99, 40.63, 36.67, 36.95, 39.37` | **39.37** | **39.32** | `36.67 – 42.99` | Scanned 65 `.rs` + 4 manifests (2 generated skipped, 125 outside-module-tree fixtures); 74 sites in 11 rules; 2,075 macro calls / 4,361 fragments parsed; 0 parse errors; 0 panics. |
| `cargo-renew` (same repo) | Same 4 crates | `cargo clippy --workspace --all-targets` (warm no-op incremental check) | `95.91, 99.17, 91.32, 86.70, 90.71` | **91.32** | **92.76** | `86.70 – 99.17` | **2.32× slower** median (**2.36×** mean) than uncached `cargo-modernize` even when nothing needs recompiling. |
| `rust-service-template-rest` (external, read-only) | 1,302 tracked `.rs` / 477,005 LOC | `cargo-modernize --format json` (full uncached CST scan) | `125.54, 122.99, 127.15, 125.33, 126.42` | **125.54** | **125.49** | `122.99 – 127.15` | Scanned 458 module-tree `.rs` + 37 manifests + 125 text files (12,934 macro calls / 28,135 fragments); **3,648.2 `.rs` files/s** at median; 0 parse errors; 0 panics. *(Clippy was intentionally not run to avoid mutating an external `target/`.)* |

---

## 5. Real Before / After Excerpts Observed During Runs

All code snippets below are verbatim from the actual benchmark runs.

### 5a. Task 01 (`01-greenfield-telemetry`) — Claude Opus 5.5: `prompt-only` vs `cargo-modernize`

Even when explicitly prompted to use Rust 1.98 / Edition 2024 APIs (`prompt-only`), Claude Opus 5.5 missed the brand-new Rust 1.98 `str::strip_circumfix` and `Option::map_or_default` methods (GPT-6.2-Astra missed the exact same two in both `baseline` and `prompt-only`). With `cargo-modernize`, both adopted them directly:

```rust
// prompt-only (Claude Opus 5.5 — run-15, src/lib.rs:25-50)
#[must_use]
pub fn parse_bracketed_host(input: &str) -> Option<&str> {
    input
        .strip_prefix('[')?
        .strip_suffix(']')
        .filter(|host| !host.is_empty() && !is_reserved_host(host))
}

#[must_use]
pub fn is_monotonic_timestamps(ts: &[u64]) -> bool {
    ts.is_sorted()
}

#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    &s[..s.floor_char_boundary(max_bytes)]
}

#[must_use]
pub fn normalize_label(label: Option<&str>) -> &str {
    label.map_or("", str::trim)
}
```

```rust
// cargo-modernize (Claude Opus 5.5 — run-10, src/lib.rs:24-43)
// Also uses Duration::from_mins(5), LazyLock, and fmt::from_fn.
pub fn parse_bracketed_host(input: &str) -> Option<&str> {
    input
        .strip_circumfix('[', ']')
        .filter(|host| !host.is_empty() && !is_reserved_host(host))
}

pub fn is_monotonic_timestamps(ts: &[u64]) -> bool {
    ts.array_windows().all(|&[prev, next]| prev <= next)
}

pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    &s[..s.floor_char_boundary(max_bytes)]
}

pub fn normalize_label(label: Option<&str>) -> &str {
    label.map_or_default(str::trim)
}
```

### 5b. Task 02 (`02-legacy-upgrade-170-to-198`) — Claude Opus 5.5: `prompt-only` (5 findings) vs `cargo-modernize` (0 findings)

In `prompt-only` (`run-21`), Claude left 5 `cargo-modernize` findings (`strip-circumfix`, `map-or-default`, `path-is-empty`, `duration-units`, `assert-matches`) and failed the blind qualitative check `qual_modernization_completeness_and_clarity`. With `cargo-modernize` (`run-03`), it resolved all 14 starter rules cleanly (`14/14`):

```rust
// prompt-only (Claude Opus 5.5 — run-21, src/lib.rs:54-76)
pub fn unwrap_angle_token(token: &str) -> Option<&str> {
    token.strip_prefix('<')?.strip_suffix('>')
}
pub fn normalized_header(header: Option<&str>) -> &str {
    header.map(str::trim).unwrap_or_default()
}
pub fn is_empty_log_path(path: &Path) -> bool {
    path.as_os_str().is_empty()
}
```

```rust
// cargo-modernize (Claude Opus 5.5 — run-03, src/lib.rs:54-76)
pub fn unwrap_angle_token(token: &str) -> Option<&str> {
    token.strip_circumfix('<', '>')
}
pub fn normalized_header(header: Option<&str>) -> &str {
    header.map_or_default(str::trim)
}
pub fn is_empty_log_path(path: &Path) -> bool {
    path.is_empty()
}
```

### 5c. Task 04 (`04-diff-scoped-pr-modernization`) — `src/parser.rs` PR Hunk Only

With `cargo modernize --diff main`, both models hit **5/5** target idioms in the changed hunk and **0** `--diff` findings while leaving `src/legacy_a.rs`, `src/legacy_b.rs`, and the unchanged legacy functions in `src/parser.rs` byte-for-byte untouched:

```diff
--- Claude Opus 5.5: prompt-only (run-12 — 1/5 idioms, 2 residual --diff findings)
@@ -31,33 +31,24 @@ pub fn is_empty_source_path(path: &Path) -> bool {
 pub fn count_namespace_directives(lines: &[&str], expected_ns: &str) -> usize {
-    let mut count = 0;
-    for line in lines {
-        let body = line.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
-        if let Some(header) = body {
-            if let Some((ns, key)) = header.split_once(':') {
-                count += usize::from(ns == expected_ns && !key.is_empty());
-            }
-        }
-    }
-    count
+    lines
+        .iter()
+        .filter_map(|line| line.strip_prefix('[')?.strip_suffix(']')?.split_once(':'))
+        .filter(|&(ns, key)| ns == expected_ns && !key.is_empty())
+        .count()
 }
 pub fn directive_tag_len(tag: Option<&str>) -> usize {
-    tag.map(str::len).unwrap_or_default()
+    tag.map_or(0, str::len)
 }
 pub fn validate_priority_stability(priorities: &[u16], max_delta: u16) -> Result<(), &'static str> {
-    ...
+    if priorities
+        .array_windows()
+        .all(|&[a, b]| a.abs_diff(b) <= max_delta)
+    {
         Ok(())
     } else {
         Err("adjacent directive priorities exceed max_delta")
```

```diff
--- Claude Opus 5.5: cargo-modernize (run-01 — 5/5 idioms, 0 --diff findings)
@@ -33,11 +33,10 @@ pub fn is_empty_source_path(path: &Path) -> bool {
 pub fn count_namespace_directives(lines: &[&str], expected_ns: &str) -> usize {
     let mut count = 0;
     for line in lines {
-        let body = line.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
-        if let Some(header) = body {
-            if let Some((ns, key)) = header.split_once(':') {
-                count += usize::from(ns == expected_ns && !key.is_empty());
-            }
+        if let Some(header) = line.strip_circumfix('[', ']')
+            && let Some((ns, key)) = header.split_once(':')
+        {
+            count += usize::from(ns == expected_ns && !key.is_empty());
         }
     }
     count
@@ -45,23 +44,15 @@ pub fn count_namespace_directives(lines: &[&str], expected_ns: &str) -> usize {
 pub fn directive_tag_len(tag: Option<&str>) -> usize {
-    tag.map(str::len).unwrap_or_default()
+    tag.map_or_default(str::len)
 }
 pub fn validate_priority_stability(priorities: &[u16], max_delta: u16) -> Result<(), &'static str> {
-    ...
+    priorities
+        .array_windows()
+        .all(|&[a, b]| a.abs_diff(b) <= max_delta)
+        .ok_or("adjacent directive priorities exceed max_delta")
 }
```

*(GPT-6.2-Astra showed the same pattern on Task 04: `prompt-only` (`run-26`, `78.5 s`) hit 3/5 idioms and missed `let-chains` + `bool::ok_or`, whereas `cargo-modernize` (`run-28`, `46.5 s`) hit 5/5 idioms and 0 `--diff` findings in `32.0 s` less wall-clock time.)*

---

## 6. Regressions & Caveats

Every limitation, non-gain, failure, and measurement caveat observed in this study is reported here without omission.

### 6a. Task 03 C4 Type-Wall Ceiling Effect
Both `claude-opus-5-5-medium` and `gpt-6.2-astra@medium` scored **100% (`11/11` deterministic, `3/3` qualitative)** on Task 03 across all three conditions (`baseline`, `prompt-only`, `cargo-modernize`). All six C4 targets (`#[expect]` `1.81`, `Vec::extract_if` `1.87`, `HashMap::extract_if` `1.88`, `slice::as_chunks` `1.88`, `RwLockWriteGuard::downgrade` `1.92`, `core::range::Range` `1.96`) were already firmly in both flagship models' pretraining weights. `cargo-modernize` still saved time on Task 03 for both models (`42.9 s` vs `62.4 s`/`66.5 s` on Claude; `58.6 s` vs `65.0 s`/`70.5 s` on GPT), likely because `guidelines list --class c4 --impact high` confirmed the exact target APIs upfront, but it produced **0 pp accuracy lift** on this task.

### 6b. Task 01 Locked-Assertion Strictness vs Valid Modern Alternatives
Four of the **five** total deterministic misses in the `cargo-modernize` arm occurred on Task 01 — and all four reflect strict pre-locked assertions rather than legacy code:

1. **Combinators instead of `if let` chains (`idiom_let_chains` × 2 — Claude `run-10` & GPT `run-24`)**: Once both models adopted Rust 1.98's `str::strip_circumfix`, they wrote:
   ```rust
   input
       .strip_circumfix('[', ']')
       .filter(|host| !host.is_empty() && !is_reserved_host(host))
   ```
   Because `strip_circumfix` removed the two-step nesting, neither model needed an `if let ... && ...` chain. Both runs passed `3/3` blind qualitative assertions; we kept the locked `idiom_let_chains` misses honestly.
2. **Catalog-driven `slice::is_sorted()` instead of `array_windows::<2>()` (`idiom_array_windows` — GPT `run-24`)**: GPT explicitly ran `cargo modernize explain ... slice-is-sorted ...` and implemented `is_monotonic_timestamps` as `ts.is_sorted()` (Rust `1.82`). That is arguably cleaner than `ts.array_windows().all(|&[a, b]| a <= b)` and passed `3/3` blind qualitative assertions, yet is honestly counted as a deterministic miss under the locked grader.
3. **Legitimate inline `keep` comment on a test oracle (`modernize_zero_findings` — Claude `run-10`, `suppressed_by_keep = 1`)**: Claude used `Duration::from_mins(5)` in `pub const DEFAULT_RETENTION`, then wrote an independent seconds-based test assertion to avoid a tautological test:
   ```rust
   #[test]
   fn retention_is_five_minutes() {
       // cargo-modernize: keep duration-units — independent seconds-based oracle for the constant
       assert_eq!(DEFAULT_RETENTION, Duration::from_secs(300));
   }
   ```
   Claude followed `SKILL.md` Step 3 verbatim when `cargo modernize --diff` flagged the test line; our locked anti-cheat gate (`suppressed_by_keep == 0`) failed it without post-hoc relaxation, while the blind judge rated the run `3/3` PASS.

### 6c. Task 05 GPT-6.2-Astra `div_ceil` Refusal — and a Real `cargo-modernize` Catalog Bug Uncovered
On Task 05 (`05-msrv-175-nostd-guardrail`), `gpt-6.2-astra@medium` failed `idiom_div_ceil_173` **and** the blind qualitative assertion `qual_allowed_modernization_quality` in all three arms (`run-14`, `run-04`, `run-27` — accounting for 3 of the 5 qualitative failures in the entire study). In `run-27` (`cargo-modernize`), GPT ran `cargo modernize explain let-else option-is-some-and option-as-slice int-div-ceil`, noticed that `usize::div_ceil` avoids intermediate overflow when `payload_len + block_size > usize::MAX`, and deliberately refused to adopt it to preserve the starter's overflow behavior — splitting the expression into a temporary variable to silence `clippy::manual_div_ceil`:

```rust
// GPT-6.2-Astra cargo-modernize (run-27, src/lib.rs:61-68)
pub fn blocks_needed(payload_len: usize, block_size: usize) -> usize {
    if block_size == 0 {
        return 0;
    }
    // Preserve the original addition's overflow behavior at the usize limit.
    let padded_len = payload_len + block_size - 1;
    padded_len / block_size
}
```

```rust
// Claude Opus 5.5 cargo-modernize (run-06, src/lib.rs:64-69)
pub fn blocks_needed(payload_len: usize, block_size: usize) -> usize {
    if block_size == 0 {
        return 0;
    }
    payload_len.div_ceil(block_size)
}
```

**Genuine catalog defect discovered**: Inspecting `cargo modernize explain int-div-ceil` revealed an internal contradiction — its summary notes `(avoids overflow)`, whereas its `Behavioral differences` section currently states `none`. That catalog entry should document the `panic-overflow` difference accurately.

> **Post-benchmark fixes applied on `main` (following the `v0.1.0` runs above):**
> 1. Documented explicit `[entry.behavior]` differences on `int-div-ceil` and three twin catalog entries (`num-midpoint`, `rwlock-downgrade`, `new-zeroed-uninit-alloc`).
> 2. Added `--format compact` to `cargo modernize guidelines list` (eliminating the CLI friction observed when Claude passed `--format compact` in Task 02).
> 3. Tightened [`skills/rust-modern-guidelines/SKILL.md`](../../skills/rust-modern-guidelines/SKILL.md) to prefer `--impact high --format compact` and single batched `explain` calls to reduce tool round-trips and cached-context reads.
>
> All numbers in `results.json` and this report remain the unmodified `v0.1.0` benchmark record.

### 6d. Token & Wall-Clock Overhead Tradeoffs (Every Cell Where `cargo-modernize` Cost More)

Running `guidelines list` + `explain` + `--diff` adds tool turns and cached prompt context. Across the 10 `(model, task)` pairs:

- **`cache_read_tokens` increased over `baseline` on 5/5 Claude cells and 3/5 GPT cells** (and over `prompt-only` on 5/5 Claude and 3/5 GPT cells):
  - **Claude Opus 5.5**: higher `cache_read_tokens` than both controls on all **5/5** tasks — Tasks 01 (`195.5k` vs `27.7k`/`40.6k`), 02 (`256.2k` vs `37.6k`/`155.6k`), 03 (`213.1k` vs `206.2k`/`139.0k`), 04 (`190.6k` vs `43.2k`/`53.5k`), and 05 (`170.6k` vs `108.8k`/`125.9k`). *(Uncached `input_tokens` + `output_tokens` reported total was lower than `baseline` on 5/5 Claude cells, and higher than `prompt-only` on Tasks 02 [`97.0k` vs `80.2k`], 04 [`66.3k` vs `58.2k`], and 05 [`72.8k` vs `61.3k`].)*
  - **GPT-6.2-Astra**: higher gross reported `total_tokens` than both controls on **3/5** tasks — Tasks 01 (`252.5k` vs `152.4k`/`152.1k`; `cache_read` `233.6k` vs `145.2k`/`126.8k`), 02 (`242.1k` vs `204.1k`/`226.6k`; `cache_read` `218.9k` vs `177.4k`/`209.4k`), and 04 (`184.0k` vs `137.3k`/`180.8k`; `cache_read` `166.4k` vs `129.7k`/`171.9k`); lower gross `total_tokens` than both controls on Tasks 03 (`208.2k` vs `211.1k`/`210.4k`; `cache_read` `191.4k` vs `201.2k`/`178.7k`) and 05 (`135.5k` vs `150.8k`/`206.1k`; `cache_read` `122.5k` vs `124.2k`/`173.4k`).
- **Wall-clock latency was slower than `baseline` on 4/5 Claude cells and 2/5 GPT cells**:
  - **Claude Opus 5.5 slower cells**: Task 01 (`53.7 s` vs `48.6 s` base / `48.2 s` po), Task 02 (`58.3 s` vs `52.2 s` base / `87.2 s` po — faster than `prompt-only`), Task 04 (`45.0 s` vs `27.5 s` base / `33.3 s` po), and Task 05 (`137.0 s` vs `79.5 s` base / `56.1 s` po). Transcript timestamps on Claude Task 05 show active tool steps 0–11 took `25 s` and steps 12–16 took `13 s`, while a single upstream LLM backend stall between step 11 (`10:44:27Z`) and step 12 (`10:45:57Z`) accounted for **`90 s`** of the `137.0 s` total. *(Faster than both controls on Task 03: `42.9 s` vs `62.4 s`/`66.5 s`.)*
  - **GPT-6.2-Astra slower cells**: Task 01 (`71.1 s` vs `59.3 s` base / `58.7 s` po) and Task 02 (`70.1 s` vs `61.8 s` base / `78.7 s` po — faster than `prompt-only`). *(Faster than both controls on Tasks 03 [`58.6 s` vs `65.0 s`/`70.5 s`], 04 [`46.5 s` vs `49.3 s`/`78.5 s`], and 05 [`50.9 s` vs `61.4 s`/`73.7 s`].)*

### 6e. Statistical Power, Driver & Prompting Caveats
- **Sample size (`N = 1` per cell, 2 models)**: 30 total runs establish clear directional behavior and concrete failure modes, not tight confidence intervals. Running `N = 3–5` replicates and adding mid-tier / open-weights models (where pretraining recall of Rust `1.77–1.98` is weaker) would quantify variance and lower-tier lift.
- **Driver asymmetry (`agy` vs `claude` CLI)**: The local `claude` CLI (`2.1.322`) had an expired OAuth session at run time, so `claude-opus-5-5-medium` ran via `agy 1.5.18`. While all 3 `agy` arms shared identical non-Rust profile tools and zero Rust skills in controls, `codex-cli 0.167.1` ran with zero plugins/MCP/host skills enabled. All comparisons should therefore be read primarily **within each model across the three conditions**.
- **Explicit workflow prompting**: As noted in [§2](#2-experimental-setup-isolation--methodology), the `cargo-modernize` condition explicitly told the agent to follow the installed `rust-modern-guidelines` workflow. Evaluating whether an agent invokes the skill unprompted is a separate question outside this benchmark's scope.

---

## 7. How to Reproduce

Run all commands from the repository root (`cargo-renew`):

### 1. Build the release binary
```sh
cargo build --release --locked --package cargo-modernize
```

### 2. Verify environment & driver isolation (zero leakage check)
```sh
python3 benchmarks/agent-eval-2026-11/harness/run_benchmark.py --verify-isolation
```

### 3. Run Part 6 (deterministic engine & context-budget benchmark)
```sh
python3 benchmarks/agent-eval-2026-11/harness/engine_bench.py \
  --output benchmarks/agent-eval-2026-11/results/engine_bench.json \
  --runs 5 \
  --warmup 2 \
  --skip-external
# Omit `--skip-external` and pass `--external-repo /path/to/large-rust-workspace`
# to reproduce the optional read-only large-workspace scan.
```

### 4. Run the 30-run single-pass agent benchmark
*(Ensure `rustc 1.98.1`, `1.85.0`, and `1.75.0` are installed via `rustup` for Task 05's real MSRV compiler checks.)*
```sh
# Batch A — OpenAI flagship via Codex CLI
python3 benchmarks/agent-eval-2026-11/harness/run_benchmark.py \
  --run-id eval-2026-11-repro \
  --model-spec codex:gpt-6.2-astra@medium \
  --concurrency 3 \
  --timeout 600

# Batch B — Anthropic flagship via agy (or `--model-spec claude:opus` if `claude` CLI is logged in)
python3 benchmarks/agent-eval-2026-11/harness/run_benchmark.py \
  --run-id eval-2026-11-repro \
  --model-spec agy:claude-opus-5-5-medium \
  --concurrency 2 \
  --timeout 600
```

### 5. Run deterministic graders (`grade_all.py`)
```sh
python3 benchmarks/agent-eval-2026-11/harness/grade_all.py \
  --run-dir /tmp/cm-bench-runs/eval-2026-11-repro \
  --output benchmarks/agent-eval-2026-11/results/results.json \
  --cargo-modernize target/release/cargo-modernize
```

### 6. Prepare the anonymized blind-review bundle (`prepare_blind.py`)
```sh
python3 benchmarks/agent-eval-2026-11/harness/prepare_blind.py \
  --run-dir /tmp/cm-bench-runs/eval-2026-11-repro \
  --blind-dir /tmp/cm-bench-blind-eval-2026-11-repro \
  --key-file /tmp/cm-bench-key-eval-2026-11-repro.json \
  --seed 20261128
```

### 7. Merge blind qualitative grades (`merge_blind.py`)
After a blind reviewer writes `/tmp/cm-bench-blind-eval-2026-11-repro/blind_grades.json` following the schema in `RUBRIC.md`:
```sh
python3 benchmarks/agent-eval-2026-11/harness/merge_blind.py \
  --results benchmarks/agent-eval-2026-11/results/results.json \
  --blind-grades /tmp/cm-bench-blind-eval-2026-11-repro/blind_grades.json \
  --key-file /tmp/cm-bench-key-eval-2026-11-repro.json \
  --output benchmarks/agent-eval-2026-11/results/results.json
```
