#!/usr/bin/env python3
"""Part 7 reproducible deterministic engine, compact context & --fix --verify benchmark.

Measures:
  (7a) Progressive-disclosure context efficiency across all 141 catalog entries
       (`v0.2.1`): full `explain` dump vs `guidelines list` (`--format text` and
       `--format compact`) and Step 1 (`--impact high --format compact`) + 5
       batched `explain` IDs.
  (7b) Wall-clock scanner speed of release `cargo-modernize` (default workspace
       scan confirming `.cargo-modernize.toml` excludes `benchmarks/**` with 0
       benchmark findings) vs warm no-op `cargo clippy --workspace --all-targets`
       on this workspace repository (2 warmups + 5 timed runs), asserting
       `git status --porcelain` is unchanged.
  (7c) Optional read-only `cargo-modernize` scan timing (2 warmups + 5 runs,
       zero mutation) on an external Rust repository when present/passed.
  (7d) Deterministic `--fix --verify` benchmark on isolated temp copies of
       Task 02 and Task 06 starters: wall-clock time, `MachineApplicable` edits
       applied, post-fix `cargo test --offline` pass, AND transactional rollback
       verification when a deliberate compile error is injected.

Stdlib-only Python 3.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import shutil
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
    TASKS_DIR,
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

DEFAULT_EXTERNAL_REPO: Path = REPO_ROOT.parent / "rust-service-template-rest"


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
    vendor_files = 0
    vendor_loc = 0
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
        if "vendor" in rel_path.parts:
            vendor_files += 1
            vendor_loc += loc

    result: dict[str, Any] = {
        "total_rs_files": total_files,
        "total_loc": total_loc,
    }
    if fixture_files > 0:
        result["workspace_non_fixture_rs_files"] = total_files - fixture_files
        result["workspace_non_fixture_loc"] = total_loc - fixture_loc
        result["catalog_fixture_rs_files"] = fixture_files
        result["catalog_fixture_loc"] = fixture_loc
    if vendor_files > 0:
        result["non_vendor_rs_files"] = total_files - vendor_files
        result["non_vendor_loc"] = total_loc - vendor_loc
        result["vendor_rs_files"] = vendor_files
        result["vendor_loc"] = vendor_loc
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
        "command": [Path(cmd[0]).name if i == 0 else tok for i, tok in enumerate(cmd)],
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
    """Measure Part 7a progressive-disclosure context budget (text vs compact)."""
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

        step1_198_text = _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--format", "text"])
        step1_198_compact = _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--format", "compact"])
        step1_high_text = _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--impact", "high", "--format", "text"])
        step1_high_compact = _cm(["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--impact", "high", "--format", "compact"])
        step1_c4_high_compact = _cm(
            ["guidelines", "list", "--msrv", "1.98", "--edition", "2024", "--class", "c4", "--impact", "high", "--format", "compact"]
        )
        step2_5_text = _cm(["explain", *REPRESENTATIVE_EXPLAIN_IDS])

        m_full_all = {**measure_text(full_all_text), "rule_count": len(all_ids)}
        m_full_198 = {**measure_text(full_198_text), "rule_count": len(msrv198_ids)}
        m_s1_text = {**measure_text(step1_198_text), "rule_count": len(msrv198_entries)}
        m_s1_compact = {**measure_text(step1_198_compact), "rule_count": len(msrv198_entries)}
        m_s1_high_text = {**measure_text(step1_high_text), "rule_count": len(high198_entries)}
        m_s1_high_compact = {**measure_text(step1_high_compact), "rule_count": len(high198_entries)}
        m_s1_c4_compact = {**measure_text(step1_c4_high_compact), "rule_count": len(c4_high198_entries)}
        m_step2_5 = {**measure_text(step2_5_text), "rule_count": len(REPRESENTATIVE_EXPLAIN_IDS)}

        m_s1_compact_plus_5 = {
            **measure_text(step1_198_compact + "\n" + step2_5_text),
            "index_rules": len(msrv198_entries),
            "explained_rules": len(REPRESENTATIVE_EXPLAIN_IDS),
        }
        m_s1_high_compact_plus_5 = {
            **measure_text(step1_high_compact + "\n" + step2_5_text),
            "index_rules": len(high198_entries),
            "explained_rules": len(REPRESENTATIVE_EXPLAIN_IDS),
        }

        return {
            "catalog_total_entries": len(all_ids),
            "msrv_198_eligible_entries": len(msrv198_ids),
            "representative_explain_ids": list(REPRESENTATIVE_EXPLAIN_IDS),
            "token_estimator": "chars / 4 (rounded)",
            "measurements": {
                "full_catalog_all": m_full_all,
                "full_catalog_msrv_198": m_full_198,
                "step1_list_198_text": {
                    **m_s1_text,
                    "vs_all": _savings(m_s1_text, m_full_all),
                    "vs_198": _savings(m_s1_text, m_full_198),
                },
                "step1_list_198_compact": {
                    **m_s1_compact,
                    "vs_all": _savings(m_s1_compact, m_full_all),
                    "vs_198": _savings(m_s1_compact, m_full_198),
                    "vs_text": _savings(m_s1_compact, m_s1_text),
                },
                "step1_list_198_high_text": {
                    **m_s1_high_text,
                    "vs_all": _savings(m_s1_high_text, m_full_all),
                    "vs_198": _savings(m_s1_high_text, m_full_198),
                },
                "step1_list_198_high_compact": {
                    **m_s1_high_compact,
                    "vs_all": _savings(m_s1_high_compact, m_full_all),
                    "vs_198": _savings(m_s1_high_compact, m_full_198),
                    "vs_high_text": _savings(m_s1_high_compact, m_s1_high_text),
                },
                "step1_list_198_c4_high_compact": {
                    **m_s1_c4_compact,
                    "vs_all": _savings(m_s1_c4_compact, m_full_all),
                    "vs_198": _savings(m_s1_c4_compact, m_full_198),
                },
                "step2_explain_5_ids_only": m_step2_5,
                "step1_compact_plus_step2_5_ids": {
                    **m_s1_compact_plus_5,
                    "vs_all": _savings(m_s1_compact_plus_5, m_full_all),
                    "vs_198": _savings(m_s1_compact_plus_5, m_full_198),
                },
                "step1_high_compact_plus_step2_5_ids": {
                    **m_s1_high_compact_plus_5,
                    "vs_all": _savings(m_s1_high_compact_plus_5, m_full_all),
                    "vs_198": _savings(m_s1_high_compact_plus_5, m_full_198),
                },
            },
        }


def _parse_modernize_scan_stats(stdout: str) -> dict[str, Any]:
    """Parse NDJSON output from `cargo-modernize --format json`."""
    compiler_messages = 0
    benchmark_findings = 0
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
            spans = (obj.get("message") or {}).get("spans") or []
            if any(
                str(sp.get("file_name", "")).startswith("benchmarks/")
                for sp in spans
                if isinstance(sp, dict)
            ):
                benchmark_findings += 1
        elif reason == "modernize-summary":
            summary_obj = obj

    if summary_obj is None:
        return {
            "compiler_messages": compiler_messages,
            "benchmark_findings": benchmark_findings,
        }

    stats = summary_obj.get("stats") or {}
    return {
        "sites_reported": summary_obj.get("sites_reported", compiler_messages),
        "benchmark_findings": benchmark_findings,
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
    """Measure Part 7b (cargo-renew vs clippy) and Part 7c (external read-only scan)."""
    rust_bin = resolve_rust_toolchain_bin(DEFAULT_RUSTUP_HOME)
    env = dict(os.environ)
    env["PATH"] = f"{rust_bin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    env["RUSTUP_HOME"] = str(DEFAULT_RUSTUP_HOME)
    env["CARGO_HOME"] = str(DEFAULT_HOST_CARGO_HOME)

    status_before = _git_status_excluding_benchmarks(REPO_ROOT)
    repo_counts = count_rust_sources(REPO_ROOT)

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

    print(f"[engine_bench] Timing default cargo-modernize scan ({warmup} warmup + {runs} runs)...", file=sys.stderr, flush=True)
    cm_timing = _run_timed(
        [str(bin_path), "--format", "json"],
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

    part_7b = {
        "repo": REPO_ROOT.name,
        "source_counts": repo_counts,
        "git_status_unchanged": git_unchanged,
        "benchmarks_excluded_zero_findings": cm_scan_stats.get("benchmark_findings") == 0,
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

    part_7c: dict[str, Any] | None = None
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
                f"git status changed on external repo {external_repo.name}!\nBefore:\n{ext_before}\nAfter:\n{ext_after}"
            )
        med_sec = ext_timing["median_ms"] / 1000.0
        scanned_files = ext_stats.get("rust_files_scanned") or 0
        part_7c = {
            "repo": external_repo.name,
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

    return {"cargo_renew_vs_clippy": part_7b, "external_readonly_scan": part_7c}


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in (".git", "target") for part in rel.parts):
            continue
        hashes[str(rel)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def _count_findings_json(
    bin_path: Path,
    repo_dir: Path,
    env: dict[str, str],
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    proc = subprocess.run(
        [str(bin_path), *(extra_args or []), "--format", "json"],
        cwd=str(repo_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    total = 0
    machine_applicable = 0
    by_rule: dict[str, int] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("reason") == "compiler-message" and "modernize" in obj:
            total += 1
            rid = obj["modernize"]["rule_id"]
            by_rule[rid] = by_rule.get(rid, 0) + 1
            if obj["modernize"].get("applicability") == "MachineApplicable":
                machine_applicable += 1
    return {
        "total_findings": total,
        "machine_applicable": machine_applicable,
        "by_rule": by_rule,
    }


def _bench_fix_verify_for_starter(
    bin_path: Path,
    task_id: str,
    starter_dir: Path,
    env_base: dict[str, str],
    extra_cm_args: list[str] | None = None,
) -> dict[str, Any]:
    extra = list(extra_cm_args or [])
    with tempfile.TemporaryDirectory(prefix=f"cm-fix-bench-{task_id}-") as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / "repo"
        target_dir = tmp_path / "target"
        shutil.copytree(
            starter_dir,
            repo_dir,
            ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
        )
        env = dict(env_base)
        env["CARGO_TARGET_DIR"] = str(target_dir)

        # Warm target cache & generate Cargo.lock BEFORE initial git commit so the
        # working tree is strictly clean for --fix --verify.
        subprocess.run(
            ["cargo", "check", "--offline", "--workspace", "--all-targets"],
            cwd=str(repo_dir),
            env=env,
            capture_output=True,
            check=False,
        )

        subprocess.run(["git", "init", "-b", "main", str(repo_dir)], capture_output=True, check=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Bench"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "bench@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "starter"], check=True)

        before_findings = _count_findings_json(bin_path, repo_dir, env, extra)

        # 1. Clean `--fix --verify`
        t0 = time.perf_counter()
        fix_proc = subprocess.run(
            [str(bin_path), *extra, "--fix", "--verify"],
            cwd=str(repo_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        fix_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        after_findings = _count_findings_json(bin_path, repo_dir, env, extra)
        test_proc = subprocess.run(
            ["cargo", "test", "--offline"],
            cwd=str(repo_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        diff_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "diff", "--stat"],
            capture_output=True,
            text=True,
            check=True,
        )

        # 2. Transactional rollback test: fresh copy with injected compile error
        rb_dir = tmp_path / "repo_rollback"
        shutil.copytree(
            starter_dir,
            rb_dir,
            ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
        )
        # Ensure Cargo.lock exists before committing so `cargo check` during --verify
        # does not create an untracked lockfile.
        if (repo_dir / "Cargo.lock").is_file() and not (rb_dir / "Cargo.lock").is_file():
            shutil.copy2(repo_dir / "Cargo.lock", rb_dir / "Cargo.lock")
        lib_rs = rb_dir / "src" / "lib.rs"
        lib_rs.write_text(
            lib_rs.read_text(encoding="utf-8") + "\nfn _cm_deliberate_compile_error() -> u32 { \"broken\" }\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-b", "main", str(rb_dir)], capture_output=True, check=True)
        subprocess.run(["git", "-C", str(rb_dir), "config", "user.name", "Bench"], check=True)
        subprocess.run(["git", "-C", str(rb_dir), "config", "user.email", "bench@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(rb_dir), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(rb_dir), "commit", "-q", "-m", "broken-starter"], check=True)

        hashes_before = _snapshot_tree_hashes(rb_dir)
        t_rb = time.perf_counter()
        rb_proc = subprocess.run(
            [str(bin_path), *extra, "--fix", "--verify"],
            cwd=str(rb_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        rb_ms = round((time.perf_counter() - t_rb) * 1000.0, 2)
        hashes_after = _snapshot_tree_hashes(rb_dir)
        rb_git_clean = git_status_porcelain(rb_dir).strip() == ""
        rb_restored = hashes_before == hashes_after and rb_git_clean

        return {
            "task_id": task_id,
            "extra_args": extra,
            "before_findings": before_findings,
            "after_findings": after_findings,
            "edits_eliminated": before_findings["total_findings"] - after_findings["total_findings"],
            "fix_verify_exit_code": fix_proc.returncode,
            "fix_verify_ms": fix_ms,
            "fix_verify_stdout": fix_proc.stdout.strip()[:400],
            "fix_verify_stderr": fix_proc.stderr.strip()[:400],
            "post_fix_cargo_test_passed": test_proc.returncode == 0,
            "git_diff_stat": diff_proc.stdout.strip(),
            "transactional_rollback": {
                "exit_code": rb_proc.returncode,
                "exited_nonzero": rb_proc.returncode != 0,
                "duration_ms": rb_ms,
                "all_files_byte_identical_restored": rb_restored,
                "git_status_clean": rb_git_clean,
                "stderr_excerpt": rb_proc.stderr.strip()[:400],
            },
        }


def benchmark_fix_verify(bin_path: Path) -> dict[str, Any]:
    """Measure Part 7d transactional --fix --verify on Task 02 & Task 06 starters."""
    rust_bin = resolve_rust_toolchain_bin(DEFAULT_RUSTUP_HOME)
    env = dict(os.environ)
    env["PATH"] = f"{rust_bin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    env["RUSTUP_HOME"] = str(DEFAULT_RUSTUP_HOME)
    env["CARGO_HOME"] = str(DEFAULT_HOST_CARGO_HOME)

    results: dict[str, Any] = {}
    cases = [
        ("02-legacy-upgrade-170-to-198", ["--assume-rust-version", "1.98"]),
        ("06-v02-modernization-and-autofix", []),
    ]
    for task_id, extra in cases:
        starter_dir = TASKS_DIR / task_id / "starter"
        if starter_dir.is_dir():
            print(f"[engine_bench] Running --fix --verify + rollback on {task_id}...", file=sys.stderr, flush=True)
            results[task_id] = _bench_fix_verify_for_starter(bin_path, task_id, starter_dir, env, extra)
    return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Part 7 deterministic engine, compact context & --fix --verify benchmarks."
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
        default=DEFAULT_EXTERNAL_REPO if DEFAULT_EXTERNAL_REPO.is_dir() else None,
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
    fix_verify = benchmark_fix_verify(bin_path)

    payload = {
        "schema_version": 2,
        "measured_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "machine": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "binaries": {
            "cargo_modernize_version": cm_version,
            "cargo_modernize_size_bytes": bin_path.stat().st_size,
            "rustc_version": rustc_version,
        },
        "context_budget": context_budget,
        "scanner_speed": speed,
        "fix_verify_benchmark": fix_verify,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    m = context_budget["measurements"]
    s7b = speed["cargo_renew_vs_clippy"]
    print(
        f"Part 7a Context ({context_budget['catalog_total_entries']} entries): "
        f"all={m['full_catalog_all']['tokens_chars_div_4']} tok | "
        f"1.98 text={m['step1_list_198_text']['tokens_chars_div_4']} tok | "
        f"1.98 compact={m['step1_list_198_compact']['tokens_chars_div_4']} tok "
        f"({m['step1_list_198_compact']['vs_all']['tokens_saved_pct']}% saved) | "
        f"high compact={m['step1_list_198_high_compact']['tokens_chars_div_4']} tok | "
        f"high compact+5={m['step1_high_compact_plus_step2_5_ids']['tokens_chars_div_4']} tok"
    )
    print(
        f"Part 7b Speed (cargo-renew): "
        f"cargo-modernize median={s7b['cargo_modernize']['median_ms']} ms vs "
        f"warm clippy median={s7b['cargo_clippy_warm_noop']['median_ms']} ms "
        f"({s7b['speedup_vs_warm_clippy']['median_factor']}x faster, "
        f"benchmark_findings={s7b['cargo_modernize']['scan_stats'].get('benchmark_findings')})"
    )
    for tid, fv in fix_verify.items():
        rb = fv["transactional_rollback"]
        print(
            f"Part 7d --fix --verify ({tid}): rc={fv['fix_verify_exit_code']}, "
            f"{fv['fix_verify_ms']} ms, eliminated={fv['edits_eliminated']}, "
            f"test_ok={fv['post_fix_cargo_test_passed']}, "
            f"rollback_nonzero={rb['exited_nonzero']}, rollback_restored={rb['all_files_byte_identical_restored']}"
        )
    print(f"Wrote {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
