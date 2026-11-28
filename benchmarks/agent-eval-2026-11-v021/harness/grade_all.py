#!/usr/bin/env python3
"""Run deterministic task graders across all completed benchmark runs and
aggregate results + telemetry into structured JSON.

Stdlib-only Python 3.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from common import (
    DEFAULT_CARGO_MODERNIZE_BIN,
    RESULTS_DIR,
    TASKS_DIR,
    build_clean_env,
    create_clean_rust_bin_dir,
    create_empty_zdotdir,
    create_isolated_cargo_home,
)


def _supports_rustc_175_flag(grade_script: Path) -> bool:
    try:
        text = grade_script.read_text(encoding="utf-8", errors="replace")
        return "--rustc-175" in text
    except OSError:
        return False


def _detect_rustc_175_toolchain(env: dict[str, str]) -> str | None:
    proc = subprocess.run(
        ["rustup", "toolchain", "list"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        name = line.strip().split()[0] if line.strip() else ""
        if name.startswith("1.75"):
            return name
    return None


def _parse_grader_json(stdout: str) -> dict[str, Any]:
    text = stdout.strip()
    if not text:
        raise ValueError("grade.py produced empty stdout")
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    # Fallback: locate the last top-level JSON object in stdout.
    start = text.rfind("\n{")
    if start != -1:
        data = json.loads(text[start + 1 :])
        if isinstance(data, dict):
            return data
    raise ValueError(f"Could not parse JSON from grade.py stdout:\n{text[:1000]}")


def _safe_median(values: list[float]) -> float | None:
    return round(statistics.median(values), 3) if values else None


def _safe_mean(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 3) if values else None


def summarize_group(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute deterministic, qualitative, combined, and telemetry summaries."""
    det_passed = 0
    det_total = 0
    qual_passed = 0
    qual_total = 0
    full_det_pass = 0
    full_combined_pass = 0
    cargo_test_pass = 0
    clippy_pass = 0
    zero_findings = 0
    total_findings = 0
    cm_adherent = 0
    cm_total_calls = 0
    skill_reads = 0
    durations: list[float] = []
    input_tokens: list[float] = []
    output_tokens: list[float] = []
    total_tokens: list[float] = []
    costs: list[float] = []

    for r in runs:
        det_asserts = r.get("deterministic_assertions") or []
        qual_asserts = r.get("qualitative_assertions") or []

        dp = sum(1 for a in det_asserts if a.get("passed") is True)
        dt_n = len(det_asserts)
        qp = sum(1 for a in qual_asserts if a.get("passed") is True)
        qt_n = len(qual_asserts)

        det_passed += dp
        det_total += dt_n
        qual_passed += qp
        qual_total += qt_n

        if dt_n > 0 and dp == dt_n:
            full_det_pass += 1
        if (dt_n + qt_n) > 0 and (dp + qp) == (dt_n + qt_n):
            full_combined_pass += 1

        metrics = r.get("metrics") or {}
        if metrics.get("cargo_test_passed") is True:
            cargo_test_pass += 1
        if metrics.get("clippy_passed") is True:
            clippy_pass += 1
        f_count = metrics.get("modernize_findings_count")
        if isinstance(f_count, int) and not isinstance(f_count, bool) and f_count >= 0:
            total_findings += f_count
            if f_count == 0:
                zero_findings += 1

        tel = r.get("telemetry") or {}
        dur = tel.get("duration_seconds")
        if isinstance(dur, (int, float)):
            durations.append(float(dur))
        usage = tel.get("usage") or {}
        if isinstance(usage.get("input_tokens"), (int, float)):
            input_tokens.append(float(usage["input_tokens"]))
        if isinstance(usage.get("output_tokens"), (int, float)):
            output_tokens.append(float(usage["output_tokens"]))
        if isinstance(usage.get("total_tokens"), (int, float)):
            total_tokens.append(float(usage["total_tokens"]))
        cost = tel.get("total_cost_usd")
        if isinstance(cost, (int, float)):
            costs.append(float(cost))

        ts = tel.get("tool_summary") or {}
        cm_calls = int((ts.get("cargo_modernize") or {}).get("count", 0) or 0)
        cm_total_calls += cm_calls
        if cm_calls > 0:
            cm_adherent += 1
        if ts.get("skill_read") is True:
            skill_reads += 1

    n = len(runs)
    comb_passed = det_passed + qual_passed
    comb_total = det_total + qual_total

    return {
        "runs": n,
        "deterministic": {
            "passed": det_passed,
            "total": det_total,
            "rate": round(det_passed / det_total, 4) if det_total else None,
            "full_pass_runs": full_det_pass,
        },
        "qualitative": {
            "passed": qual_passed,
            "total": qual_total,
            "rate": round(qual_passed / qual_total, 4) if qual_total else None,
        },
        "combined": {
            "passed": comb_passed,
            "total": comb_total,
            "rate": round(comb_passed / comb_total, 4) if comb_total else None,
            "full_pass_runs": full_combined_pass,
        },
        "gates": {
            "cargo_test_passed_runs": cargo_test_pass,
            "clippy_passed_runs": clippy_pass,
            "zero_modernize_findings_runs": zero_findings,
            "total_modernize_findings": total_findings,
        },
        "tool_adherence": {
            "runs_calling_cargo_modernize": cm_adherent,
            "runs_reading_skill": skill_reads,
            "total_cargo_modernize_calls": cm_total_calls,
        },
        "telemetry": {
            "median_duration_seconds": _safe_median(durations),
            "mean_duration_seconds": _safe_mean(durations),
            "median_input_tokens": _safe_median(input_tokens),
            "median_output_tokens": _safe_median(output_tokens),
            "median_total_tokens": _safe_median(total_tokens),
            "mean_total_tokens": _safe_mean(total_tokens),
            "total_cost_usd": round(sum(costs), 4) if costs else None,
        },
    }


def compute_all_summaries(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Build condition, model×condition, task×condition, and full matrix summaries."""
    by_cond: dict[str, list[dict[str, Any]]] = {}
    by_model_cond: dict[str, list[dict[str, Any]]] = {}
    by_task_cond: dict[str, list[dict[str, Any]]] = {}
    by_matrix: dict[str, list[dict[str, Any]]] = {}

    for r in runs:
        cond = r["condition"]
        model = r["model"]
        task = r["task_id"]
        by_cond.setdefault(cond, []).append(r)
        by_model_cond.setdefault(f"{model} | {cond}", []).append(r)
        by_task_cond.setdefault(f"{task} | {cond}", []).append(r)
        by_matrix.setdefault(f"{model} | {task} | {cond}", []).append(r)

    return {
        "overall_by_condition": {
            k: summarize_group(v) for k, v in sorted(by_cond.items())
        },
        "by_model_and_condition": {
            k: summarize_group(v) for k, v in sorted(by_model_cond.items())
        },
        "by_task_and_condition": {
            k: summarize_group(v) for k, v in sorted(by_task_cond.items())
        },
        "by_model_task_condition": {
            k: summarize_group(v) for k, v in sorted(by_matrix.items())
        },
    }


def format_summary_markdown(summaries: dict[str, Any]) -> str:
    """Render a compact Markdown summary table for stdout."""
    lines = [
        "| Condition | Runs | Det Pass | Qual Pass | Combined | Full-Det | Test OK | Clippy OK | 0 Findings | Med Dur (s) | Med Tokens |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cond, s in summaries.get("overall_by_condition", {}).items():
        det = s["deterministic"]
        qual = s["qualitative"]
        comb = s["combined"]
        gates = s["gates"]
        tel = s["telemetry"]
        det_str = (
            f"{det['passed']}/{det['total']} ({det['rate']*100:.1f}%)"
            if det["total"]
            else "-"
        )
        qual_str = (
            f"{qual['passed']}/{qual['total']} ({qual['rate']*100:.1f}%)"
            if qual["total"]
            else "-"
        )
        comb_str = (
            f"{comb['passed']}/{comb['total']} ({comb['rate']*100:.1f}%)"
            if comb["total"]
            else "-"
        )
        dur_str = (
            f"{tel['median_duration_seconds']:.1f}"
            if tel["median_duration_seconds"] is not None
            else "-"
        )
        tok_str = (
            f"{int(tel['median_total_tokens'])}"
            if tel["median_total_tokens"] is not None
            else "-"
        )
        lines.append(
            f"| {cond} | {s['runs']} | {det_str} | {qual_str} | {comb_str} | "
            f"{det['full_pass_runs']}/{s['runs']} | "
            f"{gates['cargo_test_passed_runs']}/{s['runs']} | "
            f"{gates['clippy_passed_runs']}/{s['runs']} | "
            f"{gates['zero_modernize_findings_runs']}/{s['runs']} | "
            f"{dur_str} | {tok_str} |"
        )
    return "\n".join(lines)


def discover_completed_runs(run_dir: Path) -> list[Path]:
    """Find all run leaf directories containing meta.json and repo/."""
    found: list[Path] = []
    for meta_path in sorted(run_dir.rglob("meta.json")):
        parent = meta_path.parent
        if (parent / "repo").is_dir():
            found.append(parent)
    return found


def grade_single_run(
    *,
    run_leaf: Path,
    tasks_dir: Path,
    cargo_modernize_bin: Path,
    rustc_175: str | None,
) -> dict[str, Any]:
    """Execute the task's deterministic grade.py against one run's repo."""
    meta = json.loads((run_leaf / "meta.json").read_text(encoding="utf-8"))
    task_id = meta["task_id"]
    repo_dir = run_leaf / "repo"
    grade_script = tasks_dir / task_id / "grade.py"
    if not grade_script.is_file():
        raise FileNotFoundError(f"Missing grader script: {grade_script}")

    with tempfile.TemporaryDirectory(prefix="cm-grade-") as tmp:
        tmp_path = Path(tmp)
        cargo_home = create_isolated_cargo_home(tmp_path)
        rust_bin_dir = create_clean_rust_bin_dir(tmp_path)
        zdotdir = create_empty_zdotdir(tmp_path)
        target_dir = tmp_path / "target"
        env = build_clean_env(
            condition="baseline",
            cargo_home=cargo_home,
            rust_bin_dir=rust_bin_dir,
            zdotdir=zdotdir,
            driver="agy",
            cargo_target_dir=target_dir,
        )

        cmd = [
            sys.executable,
            str(grade_script),
            str(repo_dir),
            "--cargo-modernize",
            str(cargo_modernize_bin.resolve()),
        ]
        if _supports_rustc_175_flag(grade_script):
            tc = rustc_175 if rustc_175 is not None else _detect_rustc_175_toolchain(env)
            if tc:
                cmd.extend(["--rustc-175", tc])

        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

        grader_error: str | None = None
        assertions: list[dict[str, Any]] = []
        metrics: dict[str, Any] = {}
        try:
            graded = _parse_grader_json(proc.stdout)
            assertions = graded.get("assertions") or []
            metrics = graded.get("metrics") or {}
        except Exception as exc:
            grader_error = (
                f"grade.py exit={proc.returncode}, parse error={exc}; "
                f"stderr={proc.stderr[-1000:]}"
            )

    det_passed = sum(1 for a in assertions if a.get("passed") is True)
    det_total = len(assertions)

    return {
        "run_id": meta.get("run_id"),
        "task_id": task_id,
        "model": meta.get("model"),
        "resolved_models": meta.get("resolved_models") or [],
        "driver": meta.get("driver"),
        "cli_version": meta.get("cli_version"),
        "condition": meta.get("condition"),
        "run_leaf": str(run_leaf),
        "grader_exit_code": proc.returncode,
        "grader_error": grader_error,
        "deterministic_assertions": assertions,
        "qualitative_assertions": [],
        "deterministic_summary": {
            "passed": det_passed,
            "total": det_total,
            "rate": round(det_passed / det_total, 4) if det_total else None,
        },
        "metrics": metrics,
        "telemetry": {
            "status": meta.get("status"),
            "exit_code": meta.get("exit_code"),
            "timed_out": meta.get("timed_out"),
            "duration_seconds": meta.get("duration_seconds"),
            "wall_seconds": meta.get("wall_seconds"),
            "num_turns": meta.get("num_turns"),
            "usage": meta.get("usage") or {},
            "total_cost_usd": meta.get("total_cost_usd"),
            "session_id": meta.get("session_id"),
            "transcript_path": meta.get("transcript_path"),
            "tool_summary": meta.get("tool_summary") or {},
            "changed_files": meta.get("changed_files") or [],
            "git_diff_lines": meta.get("git_diff_lines"),
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run deterministic graders over all runs in a benchmark run directory."
    )
    parser.add_argument(
        "--run-dir",
        type=Path,
        required=True,
        help="Path to /tmp/cm-bench-runs/<run_id>.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=RESULTS_DIR / "results.json",
        help=f"Output JSON path (default: {RESULTS_DIR / 'results.json'}).",
    )
    parser.add_argument(
        "--cargo-modernize",
        type=Path,
        default=DEFAULT_CARGO_MODERNIZE_BIN,
        help=f"Path to release cargo-modernize binary (default: {DEFAULT_CARGO_MODERNIZE_BIN}).",
    )
    parser.add_argument(
        "--tasks-dir",
        type=Path,
        default=TASKS_DIR,
        help=f"Tasks directory (default: {TASKS_DIR}).",
    )
    parser.add_argument(
        "--rustc-175",
        default=None,
        help="Optional rustup toolchain name for Task 5 MSRV 1.75 compile check.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.run_dir.is_dir():
        raise FileNotFoundError(f"Run directory does not exist: {args.run_dir}")

    run_leaves = discover_completed_runs(args.run_dir)
    if not run_leaves:
        raise RuntimeError(f"No completed runs found under {args.run_dir}")

    graded_runs: list[dict[str, Any]] = []
    for leaf in run_leaves:
        meta = json.loads((leaf / "meta.json").read_text(encoding="utf-8"))
        print(
            f"[grade] model={meta.get('model')} cond={meta.get('condition')} task={meta.get('task_id')}",
            file=sys.stderr,
            flush=True,
        )
        graded_runs.append(
            grade_single_run(
                run_leaf=leaf,
                tasks_dir=args.tasks_dir,
                cargo_modernize_bin=args.cargo_modernize,
                rustc_175=args.rustc_175,
            )
        )

    graded_runs.sort(key=lambda r: (r["model"] or "", r["condition"] or "", r["task_id"] or ""))
    summaries = compute_all_summaries(graded_runs)

    payload = {
        "schema_version": 1,
        "graded_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_dir": str(args.run_dir.resolve()),
        "cargo_modernize_bin": str(args.cargo_modernize.resolve()),
        "total_runs": len(graded_runs),
        "blind_merged": False,
        "summaries": summaries,
        "runs": graded_runs,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(format_summary_markdown(summaries))
    print(f"\nWrote graded results to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
