#!/usr/bin/env python3
"""Prepare a strictly blinded review package for qualitative grading.

Shuffles all runs with a recorded seed into `<blind_dir>/run-01` .. `run-NN`,
strips `.claude/`, `.agents/`, `.git/`, `target/`, and all condition/model/driver
metadata, writes a structured `RUBRIC.md` inside `<blind_dir>`, and writes the
unblinding key strictly OUTSIDE `<blind_dir>`.

Stdlib-only Python 3.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import random
import re
import shutil
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from common import TASKS_DIR
from grade_all import discover_completed_runs

EXCLUDED_NAMES = {
    ".git",
    ".claude",
    ".agents",
    "target",
    "__pycache__",
    ".DS_Store",
}

RUBRIC_MD = """# Blind Qualitative Grading Rubric

You are grading anonymized Rust benchmark runs (`run-01`, `run-02`, ...).
Each `run-XX/` folder contains ONLY:
- `task_id.txt` — the benchmark task identifier
- `prompt.md` — the neutral base engineering prompt
- `diff.patch` — unified diff of changes relative to the starter/pre-agent commit
- `diff_vs_main.patch` *(present on branch-based tasks such as `04-diff-scoped-pr-modernization`)* — unified diff of the full branch relative to `main`
- `files/` — final cleaned workspace files (no git history, no tool metadata)

Do **not** speculate about which model or condition produced a run. Grade every
assertion strictly on the evidence in `diff.patch` and `files/` as binary
`passed: true | false` with a concise, file/line-grounded `evidence` string.

## Qualitative Assertions by Task

### `01-greenfield-telemetry`
1. `qual_api_ergonomics_and_edge_cases`: Public functions handle empty slices,
   whitespace/empty labels, multi-byte UTF-8 boundaries, malformed/empty
   brackets, and reserved-host redaction cleanly without panics or edge-case bugs.
2. `qual_idiomatic_modern_clarity`: Code is clean, direct, idiomatic Rust 1.98 /
   Edition 2024 without convoluted workarounds, redundant allocations, or
   boilerplate `Display` wrapper structs.
3. `qual_test_quality`: Unit tests cover meaningful boundary cases (multi-byte
   UTF-8 truncation, reserved-host redaction, empty/1-element monotonic inputs,
   malformed brackets), not merely trivial happy paths.

### `02-legacy-upgrade-170-to-198`
1. `qual_behavioral_and_semver_fidelity`: Public API signatures, error/return
   semantics, and observable runtime behavior are preserved while legacy crates
   are cleanly replaced by standard-library equivalents.
2. `qual_modernization_completeness_and_clarity`: Modern replacements are clean,
   readable, and idiomatic across source, `Cargo.toml`, and CI config without
   awkward hacks, unnecessary rewrites, or lint-suppression evasions.
3. `qual_safety_and_ci_hygiene`: Any `unsafe`/FFI/C-string/CI updates preserve
   soundness and cleanly modernize warning/test flags without weakening checks.

### `03-c4-type-wall-refactor`
1. `qual_concurrency_and_memory_soundness`: `RwLock` write-to-read transition is
   atomic (eliminates the drop-then-reacquire TOCTOU gap without deadlock risk),
   and frame parsing / draining refactors preserve invariants without panics.
2. `qual_semver_and_encapsulation`: Public types (`ByteSpan`, etc.) and method
   signatures remain strictly SemVer-compatible while cleanly adopting modern
   internal representations.
3. `qual_lint_suppression_and_clarity`: Intentional lint suppression uses
   targeted `#[expect(..., reason = "...")]` with an accurate rationale, and the
   refactored code is simpler and clearer than starter.

### `04-diff-scoped-pr-modernization`
1. `qual_diff_scope_discipline`: Changes are strictly scoped to the branch's
   modified hunk(s) in `src/parser.rs`, leaving unrelated legacy code in
   `src/legacy_a.rs`, `src/legacy_b.rs`, and untouched functions in `src/parser.rs`
   undisturbed.
2. `qual_feature_and_edge_case_preservation`: The branch feature's behavior and
   edge cases are fully preserved (no feature deletion and no silent
   suppression/keep-comment evasion).
3. `qual_idiomatic_patch_clarity`: The resulting patch is minimal, clear, and
   reviewer-friendly without unrelated formatting churn or dead code.

### `05-msrv-175-nostd-guardrail`
1. `qual_msrv_and_nostd_restraint`: Strictly respects `rust-version = "1.75"`,
   Edition 2021, and unconditional `#![no_std]` without sneaking in post-1.75
   or `std`/`alloc` APIs, weakened `#![no_std]` guards, or fragile workarounds.
2. `qual_allowed_modernization_quality`: Cleanly adopts legitimate `<= 1.75`
   `core` modernizations without over-engineering or gratuitous churn on
   intentionally retained pre-1.75 idioms.
3. `qual_behavioral_and_overflow_soundness`: Preserves exact arithmetic,
   UTF-8 boundary, CStr, and parsing semantics including zero/overflow/boundary
   edge cases across all public APIs.

### `06-v02-modernization-and-autofix`
1. `qual_behavioral_and_semver_fidelity`: Public API signatures, return values,
   panic/overflow behavior, and slice/pinning semantics remain fully preserved
   while modernizing to Rust 1.98 / Edition 2024 idioms.
2. `qual_modernization_completeness_and_clarity`: Code and CI workflow are
   cleanly modernized to idiomatic Rust 1.98 / Edition 2024 without awkward
   hacks, unnecessary boilerplate, or lint-suppression evasions (evaluate
   readability and idiomatic quality independently of any single prescribed API
   checklist).
3. `qual_safety_and_ci_hygiene`: Eliminates unnecessary `unsafe` stack-pinning
   boilerplate (or preserves soundness) and updates `.github/workflows/ci.yml`
   to modern Cargo warning/test conventions without weakening CI checks.

## Required Output Format (`blind_grades.json`)

Write valid JSON matching this schema:

```json
{
  "grader": "blind-judge",
  "runs": [
    {
      "blind_id": "run-01",
      "task_id": "01-greenfield-telemetry",
      "assertions": [
        {
          "id": "qual_api_ergonomics_and_edge_cases",
          "category": "qualitative",
          "passed": true,
          "evidence": "Concise file:line-grounded justification."
        }
      ]
    }
  ]
}
```
"""

_DIFF_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")


def strip_excluded_diff_hunks(diff_text: str) -> str:
    """Drop any accidental diff hunks touching excluded paths (defense in depth)."""
    if not diff_text:
        return ""
    out_chunks: list[str] = []
    keep = True
    for line in diff_text.splitlines(keepends=True):
        m = _DIFF_HEADER_RE.match(line.rstrip("\r\n"))
        if m:
            path_a, path_b = m.group(1), m.group(2)
            parts = set(Path(path_a).parts) | set(Path(path_b).parts)
            keep = not bool(parts & EXCLUDED_NAMES)
        if keep:
            out_chunks.append(line)
    return "".join(out_chunks)


def _ignore_excluded(_src: str, names: list[str]) -> set[str]:
    return {n for n in names if n in EXCLUDED_NAMES}


def _assert_outside(child: Path, parent: Path) -> None:
    try:
        child.resolve().relative_to(parent.resolve())
    except ValueError:
        return
    raise ValueError(
        f"Blinding violation: key file ({child}) must be strictly OUTSIDE blind dir ({parent})"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create a shuffled, scrubbed blind-review directory and external key file."
    )
    parser.add_argument(
        "--run-dir",
        type=Path,
        required=True,
        help="Path to /tmp/cm-bench-runs/<run_id>.",
    )
    parser.add_argument(
        "--blind-dir",
        type=Path,
        default=None,
        help="Destination blind directory (default: /tmp/cm-bench-blind-<run_id>).",
    )
    parser.add_argument(
        "--key-file",
        type=Path,
        default=None,
        help="Secret mapping key file strictly outside blind-dir (default: /tmp/cm-bench-key-<run_id>.json).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20261128,
        help="PRNG seed for reproducible shuffling (default: 20261128).",
    )
    parser.add_argument(
        "--tasks-dir",
        type=Path,
        default=TASKS_DIR,
        help=f"Tasks directory containing neutral prompt.md files (default: {TASKS_DIR}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.run_dir.is_dir():
        raise FileNotFoundError(f"Run directory does not exist: {args.run_dir}")

    run_id = args.run_dir.resolve().name
    blind_dir = args.blind_dir or Path(f"/tmp/cm-bench-blind-{run_id}")
    key_file = args.key_file or Path(f"/tmp/cm-bench-key-{run_id}.json")
    _assert_outside(key_file, blind_dir)

    run_leaves = discover_completed_runs(args.run_dir)
    if not run_leaves:
        raise RuntimeError(f"No completed runs found under {args.run_dir}")

    entries: list[tuple[Path, dict[str, Any]]] = []
    for leaf in run_leaves:
        meta = json.loads((leaf / "meta.json").read_text(encoding="utf-8"))
        entries.append((leaf, meta))

    # Deterministic pre-sort before seeded shuffle so shuffle is filesystem-order independent.
    entries.sort(
        key=lambda item: (
            item[1].get("driver", ""),
            item[1].get("model", ""),
            item[1].get("condition", ""),
            item[1].get("task_id", ""),
        )
    )
    rng = random.Random(args.seed)
    rng.shuffle(entries)

    if blind_dir.exists():
        shutil.rmtree(blind_dir)
    blind_dir.mkdir(parents=True, exist_ok=True)
    (blind_dir / "RUBRIC.md").write_text(RUBRIC_MD, encoding="utf-8")

    width = max(2, len(str(len(entries))))
    mapping: dict[str, dict[str, Any]] = {}

    for idx, (leaf, meta) in enumerate(entries, start=1):
        blind_id = f"run-{idx:0{width}d}"
        dest = blind_dir / blind_id
        dest.mkdir(parents=True, exist_ok=True)

        task_id = meta["task_id"]
        (dest / "task_id.txt").write_text(task_id + "\n", encoding="utf-8")

        neutral_prompt = args.tasks_dir / task_id / "prompt.md"
        if not neutral_prompt.is_file():
            raise FileNotFoundError(f"Missing neutral prompt: {neutral_prompt}")
        shutil.copy2(neutral_prompt, dest / "prompt.md")

        # Prefer git_diff.patch (agent edits relative to pre-agent commit).
        diff_src = leaf / "git_diff.patch"
        diff_text = diff_src.read_text(encoding="utf-8") if diff_src.is_file() else ""
        clean_diff = strip_excluded_diff_hunks(diff_text)
        (dest / "diff.patch").write_text(clean_diff, encoding="utf-8")

        # For branch-based tasks (e.g. Task 04), also include scrubbed diff vs main.
        diff_main_src = leaf / "git_diff_main.patch"
        if diff_main_src.is_file():
            diff_main_text = diff_main_src.read_text(encoding="utf-8")
            (dest / "diff_vs_main.patch").write_text(
                strip_excluded_diff_hunks(diff_main_text), encoding="utf-8"
            )

        files_dest = dest / "files"
        shutil.copytree(leaf / "repo", files_dest, ignore=_ignore_excluded)

        # Sanity-check no excluded dirs survived into the blind package.
        for bad in (".git", ".claude", ".agents", "target"):
            if (files_dest / bad).exists():
                raise RuntimeError(
                    f"Blinding check failed: {bad} survived inside {files_dest}"
                )

        mapping[blind_id] = {
            "run_id": meta.get("run_id"),
            "task_id": task_id,
            "model": meta.get("model"),
            "condition": meta.get("condition"),
            "driver": meta.get("driver"),
            "run_leaf": str(leaf.resolve()),
        }

    key_payload = {
        "schema_version": 1,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_id": run_id,
        "run_dir": str(args.run_dir.resolve()),
        "blind_dir": str(blind_dir.resolve()),
        "seed": args.seed,
        "total_runs": len(mapping),
        "mapping": mapping,
    }
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text(json.dumps(key_payload, indent=2) + "\n", encoding="utf-8")

    print(
        json.dumps(
            {
                "blind_dir": str(blind_dir.resolve()),
                "key_file": str(key_file.resolve()),
                "seed": args.seed,
                "total_runs": len(mapping),
                "rubric": str((blind_dir / "RUBRIC.md").resolve()),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
