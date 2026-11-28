#!/usr/bin/env python3
"""Part 6 reproducible deterministic engine & context-budget benchmark.

Measures:
  (6a) Progressive-disclosure context efficiency (bytes, chars, lines, words,
       and chars/4 token estimates) comparing full catalog dumps against
       Step 1 (`guidelines list`) and Step 1 + Step 2 (`+ explain` 5 IDs).
  (6b) Wall-clock scanner speed of release `cargo-modernize` vs warm no-op
       `cargo clippy --workspace --all-targets` on this workspace repository
       (5 timed runs after warmup), asserting `git status --porcelain` is unchanged.
  (6c) Optional read-only `cargo-modernize` scan timing (5 runs, zero mutation)
       on an external Rust repository when `--external-repo <path>` is passed.

Stdlib-only Python 3.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from common import (
    DEFAULT_CARGO_MODERNIZE_BIN,
    DEFAULT_HOST_CARGO_HOME,
    DEFAULT_RUSTUP_HOME,
    REPO_ROOT,
    RESULTS_DIR,
    git_status_porcelain,
    resolve_rust_toolchain_bin,
)

REPRESENTATIVE_EXPLAIN_IDS: tuple[str, ...] = (
    "std-lazy-lock",
    "duration-units",
    "let-chains",
    "strip-circumfix",
    "rwlock-downgrade",
)

DEFAULT_EXTERNAL_REPO: Path | None = None


def measure_text(text: str) -> dict[str, Any]:
    raw_bytes = len(text.encode("utf-8"))
    chars = len(text)
    lines = len(text.splitlines())
    words = len(text.split())
    tokens_est = round(chars / 4.0)
    return {
        "bytes": raw_bytes,
        "chars": chars,
        "lines": lines,
        "words": words,
        "tokens_chars_div_4": tokens_est,
    }


def _savings(part: dict[str, Any], whole: dict[str, Any]) -> dict[str, float]:
    p_tok = part["tokens_chars_div_4"]
    w_tok = whole["tokens_chars_div_4"]
    p_bytes = part["bytes"]
    w_bytes = whole["bytes"]
    return {
        "tokens_saved_pct": round((1.0 - p_tok / w_tok) * 100.0, 2) if w_tok else 0.0,
        "bytes_saved_pct": round((1.0 - p_bytes / w_bytes) * 100.0, 2) if w_bytes else 0.0,
        "reduction_factor_bytes": round(w_bytes / p_bytes, 2) if p_bytes else 0.0,
        "reduction_factor_tokens": round(w_tok / p_tok, 2) if p_tok else 0.0,
    }


def count_rust_sources(repo_dir: Path) -> dict[str, Any]:
    """Count git-tracked .rs files and LOC (excluding benchmarks/)."""
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "ls-files", "*.rs"],
        capture_output=True,
        text=True,
        check=True,
    )
    total_files = 0
    total_loc = 0
    fixture_files = 0
    fixture_loc = 0
    for rel in proc.stdout.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        rel_path = Path(rel)
        if rel_path.parts and rel_path.parts[0] == "benchmarks":
            continue
        fpath = repo_dir / rel_path
        if not fpath.is_file():
            continue
        try:
            loc = sum(1 for _ in fpath.open("rb"))
        except OSError:
            continue
        total_files += 1
        total_loc += loc
        if rel_path.parts[:2] == ("catalog", "fixtures"):
            fixture_files += 1
            fixture_loc += loc

    result: dict[str, Any] = {
        "total_rs_files": total_files,
        "total_loc": total_loc,
    }
    if fixture_files > 0:
        result["workspace_non_fixture_rs_files"] = total_files - fixture_files
        result["workspace_non_fixture_loc"] = total_loc - fixture_loc
        result["catalog_fixture_rs_files"] = fixture_files
        result["catalog_fixture_loc"] = fixture_loc
    return result


def _run_timed(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    runs: int,
    warmup: int,
) -> dict[str, Any]:
    for _ in range(warmup):
        subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )

    timings_ms: list[float] = []
    exit_codes: list[int] = []
    last_stdout = ""
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        timings_ms.append(elapsed_ms)
        exit_codes.append(proc.returncode)
        last_stdout = proc.stdout

    return {
        "command": cmd,
        "warmup_runs": warmup,
        "timed_runs": runs,
        "runs_ms": timings_ms,
        "median_ms": round(statistics.median(timings_ms), 2),
        "mean_ms": round(statistics.fmean(timings_ms), 2),
        "min_ms": min(timings_ms),
        "max_ms": max(timings_ms),
        "exit_codes": exit_codes,
        "_last_stdout": last_stdout,
    }


def benchmark_context_budget(bin_path: Path) -> dict[str, Any]:
    """Measure Part 6a progressive-disclosure context budget."""
    with tempfile.TemporaryDirectory(prefix="cm-ctx-bench-") as empty_cwd:
        def _cm(args: list[str]) -> str:
            proc = subprocess.run(
                [str(bin_path), *args],
                cwd=empty_cwd,
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout

        all_entries = json.loads(
            _cm(["guidelines", "list", "--msrv", "1.100", "--edition", "2024", "--format", "json"])
        )
        msrv198_entries = json.loads(
            _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--format", "json"])
        )
        high198_entries = json.loads(
            _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--impact", "high", "--format", "json"])
        )
        c4_high198_entries = json.loads(
            _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--class", "c4", "--impact", "high", "--format", "json"])
        )

        all_ids = [e["id"] for e in all_entries]
        msrv198_ids = [e["id"] for e in msrv198_entries]

        full_all_text = _cm(["explain", *all_ids])
        full_198_text = _cm(["explain", *msrv198_ids])
        step1_198_text = _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024"])
        step1_198_high_text = _cm(
            ["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--impact", "high"]
        )
        step1_198_c4_high_text = _cm(
            [
                "guidelines",
                "list",
                "--msrv",
                "1.98",
                "--edition",
                "2024",
                "--class",
                "c4",
                "--impact",
                "high",
            ]
        )
        step2_5_text = _cm(["explain", *REPRESENTATIVE_EXPLAIN_IDS])

        m_full_all = {**measure_text(full_all_text), "rule_count": len(all_ids)}
        m_full_198 = {**measure_text(full_198_text), "rule_count": len(msrv198_ids)}
        m_step1_198 = {**measure_text(step1_198_text), "rule_count": len(msrv198_entries)}
        m_step1_high = {**measure_text(step1_198_high_text), "rule_count": len(high198_entries)}
        m_step1_c4 = {**measure_text(step1_198_c4_high_text), "rule_count": len(c4_high198_entries)}
        m_step2_5 = {**measure_text(step2_5_text), "rule_count": len(REPRESENTATIVE_EXPLAIN_IDS)}
        m_s1_plus_s2 = {
            **measure_text(step1_198_text + "\n" + step2_5_text),
            "index_rules": len(msrv198_entries),
            "explained_rules": len(REPRESENTATIVE_EXPLAIN_IDS),
        }
        m_s1_high_plus_s2 = {
            **measure_text(step1_198_high_text + "\n" + step2_5_text),
            "index_rules": len(high198_entries),
            "explained_rules": len(REPRESENTATIVE_EXPLAIN_IDS),
        }

        return {
            "representative_explain_ids": list(REPRESENTATIVE_EXPLAIN_IDS),
            "token_estimator": "chars / 4 (rounded)",
            "measurements": {
                "full_catalog_all_132": m_full_all,
                "full_catalog_msrv_198_119": m_full_198,
                "step1_list_198_ed2024": {
                    **m_step1_198,
                    "vs_all_132": _savings(m_step1_198, m_full_all),
                    "vs_198_119": _savings(m_step1_198, m_full_198),
                },
                "step1_list_198_ed2024_high": {
                    **m_step1_high,
                    "vs_all_132": _savings(m_step1_high, m_full_all),
                    "vs_198_119": _savings(m_step1_high, m_full_198),
                },
                "step1_list_198_ed2024_c4_high": {
                    **m_step1_c4,
                    "vs_all_132": _savings(m_step1_c4, m_full_all),
                    "vs_198_119": _savings(m_step1_c4, m_full_198),
                },
                "step2_explain_5_ids_only": m_step2_5,
                "step1_plus_step2_5_ids": {
                    **m_s1_plus_s2,
                    "vs_all_132": _savings(m_s1_plus_s2, m_full_all),
                    "vs_198_119": _savings(m_s1_plus_s2, m_full_198),
                },
                "step1_high_plus_step2_5_ids": {
                    **m_s1_high_plus_s2,
                    "vs_all_132": _savings(m_s1_high_plus_s2, m_full_all),
                    "vs_198_119": _savings(m_s1_high_plus_s2, m_full_198),
                },
            },
        }


def _parse_modernize_scan_stats(stdout: str) -> dict[str, Any]:
    """Parse NDJSON output from `cargo-modernize --format json`."""
    compiler_messages = 0
    summary_obj: dict[str, Any] | None = None
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        reason = obj.get("reason")
        if reason == "compiler-message":
            compiler_messages += 1
        elif reason == "modernize-summary":
            summary_obj = obj

    if summary_obj is None:
        return {"compiler_messages": compiler_messages}

    stats = summary_obj.get("stats") or {}
    return {
        "sites_reported": summary_obj.get("sites_reported", compiler_messages),
        "rules_matched": summary_obj.get("rules_matched"),
        "warnings": summary_obj.get("warnings") or [],
        "rust_files_scanned": stats.get("rust_files_scanned"),
        "manifest_files_scanned": stats.get("manifest_files_scanned"),
        "text_files_scanned": stats.get("text_files_scanned"),
        "outside_module_tree_files": stats.get("outside_module_tree_files"),
        "skipped_generated_files": stats.get("skipped_generated_files"),
        "files_with_parse_errors": stats.get("files_with_parse_errors"),
        "macro_calls_seen": stats.get("macro_calls_seen"),
        "macro_fragments_parsed": stats.get("macro_fragments_parsed"),
        "panicked_locations_count": len(stats.get("panicked_locations") or []),
    }


def _git_status_excluding_benchmarks(repo_dir: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "status", "--porcelain", "--", ".", ":!benchmarks"],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def benchmark_scanner_speed(
    bin_path: Path,
    *,
    runs: int,
    warmup: int,
    external_repo: Path | None,
) -> dict[str, Any]:
    """Measure Part 6b (cargo-renew vs clippy) and Part 6c (external read-only scan)."""
    rust_bin = resolve_rust_toolchain_bin(DEFAULT_RUSTUP_HOME)
    env = dict(os.environ)
    env["PATH"] = f"{rust_bin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    env["RUSTUP_HOME"] = str(DEFAULT_RUSTUP_HOME)
    env["CARGO_HOME"] = str(DEFAULT_HOST_CARGO_HOME)

    # Part 6b: cargo-renew (cargo-modernize vs warm cargo clippy)
    status_before = _git_status_excluding_benchmarks(REPO_ROOT)
    repo_counts = count_rust_sources(REPO_ROOT)

    # Ensure cargo clippy is warm before timed iterations.
    print("[engine_bench] Ensuring warm cargo clippy build on cargo-renew...", file=sys.stderr, flush=True)
    warm_clippy = subprocess.run(
        ["cargo", "clippy", "--workspace", "--all-targets"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if warm_clippy.returncode != 0:
        raise RuntimeError(
            f"Warmup cargo clippy failed (exit={warm_clippy.returncode}):\n{warm_clippy.stderr[-1500:]}"
        )

    print(f"[engine_bench] Timing cargo-modernize ({warmup} warmup + {runs} runs)...", file=sys.stderr, flush=True)
    cm_timing = _run_timed(
        [
            str(bin_path),
            "-p",
            "cargo-modernize-catalog",
            "-p",
            "cargo-modernize-core",
            "-p",
            "cargo-modernize",
            "-p",
            "xtask",
            "--format",
            "json",
        ],
        cwd=REPO_ROOT,
        env=env,
        runs=runs,
        warmup=warmup,
    )
    cm_scan_stats = _parse_modernize_scan_stats(cm_timing.pop("_last_stdout"))

    print(f"[engine_bench] Timing warm cargo clippy ({warmup} warmup + {runs} runs)...", file=sys.stderr, flush=True)
    clippy_timing = _run_timed(
        ["cargo", "clippy", "--workspace", "--all-targets"],
        cwd=REPO_ROOT,
        env=env,
        runs=runs,
        warmup=warmup,
    )
    clippy_timing.pop("_last_stdout", None)

    status_after = _git_status_excluding_benchmarks(REPO_ROOT)
    git_unchanged = status_before == status_after
    if not git_unchanged:
        raise RuntimeError(
            f"git status changed during cargo-renew benchmark!\nBefore:\n{status_before}\nAfter:\n{status_after}"
        )

    part_6b = {
        "repo": str(REPO_ROOT),
        "source_counts": repo_counts,
        "git_status_unchanged": git_unchanged,
        "cargo_modernize": {
            **cm_timing,
            "scan_stats": cm_scan_stats,
        },
        "cargo_clippy_warm_noop": clippy_timing,
        "speedup_vs_warm_clippy": {
            "median_factor": round(clippy_timing["median_ms"] / cm_timing["median_ms"], 2)
            if cm_timing["median_ms"] > 0
            else None,
            "mean_factor": round(clippy_timing["mean_ms"] / cm_timing["mean_ms"], 2)
            if cm_timing["mean_ms"] > 0
            else None,
        },
    }

    part_6c: dict[str, Any] | None = None
    if external_repo is not None and external_repo.is_dir():
        ext_before = git_status_porcelain(external_repo)
        ext_counts = count_rust_sources(external_repo)
        print(
            f"[engine_bench] Timing read-only cargo-modernize on {external_repo.name} "
            f"({ext_counts['total_rs_files']} .rs files, {ext_counts['total_loc']} LOC)...",
            file=sys.stderr,
            flush=True,
        )
        ext_timing = _run_timed(
            [str(bin_path), "--format", "json"],
            cwd=external_repo,
            env=env,
            runs=runs,
            warmup=warmup,
        )
        ext_stats = _parse_modernize_scan_stats(ext_timing.pop("_last_stdout"))
        ext_after = git_status_porcelain(external_repo)
        ext_unchanged = ext_before == ext_after
        if not ext_unchanged:
            raise RuntimeError(
                f"git status changed on external repo {external_repo}!\nBefore:\n{ext_before}\nAfter:\n{ext_after}"
            )
        med_sec = ext_timing["median_ms"] / 1000.0
        scanned_files = ext_stats.get("rust_files_scanned") or 0
        part_6c = {
            "repo": str(external_repo),
            "source_counts": ext_counts,
            "git_status_unchanged": ext_unchanged,
            "cargo_modernize": {
                **ext_timing,
                "scan_stats": ext_stats,
            },
            "throughput_at_median": {
                "scanned_rs_files": scanned_files,
                "scanned_files_per_sec": round(scanned_files / med_sec, 1) if med_sec > 0 and scanned_files else None,
            },
        }

    return {"cargo_renew_vs_clippy": part_6b, "external_readonly_scan": part_6c}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Part 6 deterministic engine & context-budget benchmarks."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=RESULTS_DIR / "engine_bench.json",
        help=f"Output JSON path (default: {RESULTS_DIR / 'engine_bench.json'}).",
    )
    parser.add_argument(
        "--cargo-modernize",
        type=Path,
        default=DEFAULT_CARGO_MODERNIZE_BIN,
        help=f"Release cargo-modernize binary path (default: {DEFAULT_CARGO_MODERNIZE_BIN}).",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=5,
        help="Number of timed iterations per benchmark (default: 5).",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=2,
        help="Number of warmup iterations before timing (default: 2).",
    )
    parser.add_argument(
        "--external-repo",
        type=Path,
        default=DEFAULT_EXTERNAL_REPO,
        help="Optional path to an external Rust repo for read-only scan timing.",
    )
    parser.add_argument(
        "--skip-external",
        action="store_true",
        help="Skip external repo timing.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    bin_path = args.cargo_modernize.resolve()
    if not bin_path.is_file():
        raise FileNotFoundError(f"cargo-modernize binary not found: {bin_path}")

    cm_version = subprocess.run(
        [str(bin_path), "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    rust_bin = resolve_rust_toolchain_bin(DEFAULT_RUSTUP_HOME)
    rustc_version = subprocess.run(
        [str(rust_bin / "rustc"), "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()

    context_budget = benchmark_context_budget(bin_path)
    speed = benchmark_scanner_speed(
        bin_path,
        runs=args.runs,
        warmup=args.warmup,
        external_repo=None if args.skip_external else args.external_repo,
    )

    payload = {
        "schema_version": 1,
        "measured_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "machine": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "binaries": {
            "cargo_modernize": str(bin_path),
            "cargo_modernize_version": cm_version,
            "cargo_modernize_size_bytes": bin_path.stat().st_size,
            "rustc_version": rustc_version,
        },
        "context_budget": context_budget,
        "scanner_speed": speed,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    # Print concise summary to stdout.
    m = context_budget["measurements"]
    s6b = speed["cargo_renew_vs_clippy"]
    print(
        f"Part 6a Context Budget: all-132={m['full_catalog_all_132']['tokens_chars_div_4']} tok | "
        f"step1(1.98)={m['step1_list_198_ed2024']['tokens_chars_div_4']} tok "
        f"({m['step1_list_198_ed2024']['vs_all_132']['tokens_saved_pct']}% saved) | "
        f"step1(high)={m['step1_list_198_ed2024_high']['tokens_chars_div_4']} tok "
        f"({m['step1_list_198_ed2024_high']['vs_all_132']['tokens_saved_pct']}% saved) | "
        f"step1+5={m['step1_plus_step2_5_ids']['tokens_chars_div_4']} tok "
        f"({m['step1_plus_step2_5_ids']['vs_all_132']['tokens_saved_pct']}% saved)"
    )
    print(
        f"Part 6b Speed (cargo-renew, {s6b['source_counts']['total_rs_files']} .rs / {s6b['source_counts']['total_loc']} LOC): "
        f"cargo-modernize median={s6b['cargo_modernize']['median_ms']} ms vs "
        f"warm clippy median={s6b['cargo_clippy_warm_noop']['median_ms']} ms "
        f"({s6b['speedup_vs_warm_clippy']['median_factor']}x faster)"
    )
    s6c = speed["external_readonly_scan"]
    if s6c:
        print(
            f"Part 6c External ({Path(s6c['repo']).name}, {s6c['source_counts']['total_rs_files']} tracked .rs / "
            f"{s6c['source_counts']['total_loc']} LOC; {s6c['cargo_modernize']['scan_stats'].get('rust_files_scanned')} module-tree .rs scanned): "
            f"cargo-modernize median={s6c['cargo_modernize']['median_ms']} ms "
            f"({s6c['throughput_at_median']['scanned_files_per_sec']} scanned files/s)"
        )
    print(f"Wrote {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
