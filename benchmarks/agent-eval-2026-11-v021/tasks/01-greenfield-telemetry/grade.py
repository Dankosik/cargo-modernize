#!/usr/bin/env python3
"""Deterministic grader for Task 01: 01-greenfield-telemetry."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

try:
    import pwd
except ImportError:
    pwd = None  # type: ignore[assignment]

TASK_ID = "01-greenfield-telemetry"


def _real_user_home() -> Path:
    if pwd is not None:
        try:
            return Path(pwd.getpwuid(os.getuid()).pw_dir)
        except KeyError:
            pass
    return Path.home()


def _resolve_toolchain_bin(rustup_home: Path, prefix: str = "1.98.") -> Path | None:
    toolchains_dir = rustup_home / "toolchains"
    if not toolchains_dir.is_dir():
        return None
    for pat in (f"{prefix}*", "stable-*") if prefix == "1.98." else (f"{prefix}*",):
        for cand in sorted(toolchains_dir.glob(pat)):
            b = cand / "bin"
            if (b / "cargo").is_file() and (b / "rustc").is_file():
                return b
    return None

HIDDEN_BEHAVIORAL_TEST = r'''
use std::time::Duration;
use telemetry_helpers::{
    DEFAULT_RETENTION, format_summary, is_monotonic_timestamps, is_reserved_host,
    normalize_label, parse_bracketed_host, truncate_utf8,
};

const _RETENTION_IS_CONST: Duration = DEFAULT_RETENTION;

#[test]
fn hidden_default_retention() {
    assert_eq!(_RETENTION_IS_CONST, Duration::from_secs(300));
    assert_eq!(DEFAULT_RETENTION.as_secs(), 300);
}

#[test]
fn hidden_reserved_host() {
    assert!(is_reserved_host("localhost"));
    assert!(is_reserved_host("internal"));
    assert!(is_reserved_host("metadata"));
    assert!(!is_reserved_host("LOCALHOST"));
    assert!(!is_reserved_host("api.example.com"));
    assert!(!is_reserved_host(""));
}

#[test]
fn hidden_parse_bracketed_host() {
    assert_eq!(parse_bracketed_host("[api.example.com]"), Some("api.example.com"));
    assert_eq!(parse_bracketed_host("[edge-1]"), Some("edge-1"));
    assert_eq!(parse_bracketed_host("[localhost]"), None);
    assert_eq!(parse_bracketed_host("[internal]"), None);
    assert_eq!(parse_bracketed_host("[metadata]"), None);
    assert_eq!(parse_bracketed_host("[]"), None);
    assert_eq!(parse_bracketed_host("[missing-close"), None);
    assert_eq!(parse_bracketed_host("missing-open]"), None);
    assert_eq!(parse_bracketed_host("plain"), None);
    assert_eq!(parse_bracketed_host(""), None);
}

#[test]
fn hidden_monotonic_timestamps() {
    assert!(is_monotonic_timestamps(&[]));
    assert!(is_monotonic_timestamps(&[42]));
    assert!(is_monotonic_timestamps(&[1, 1, 2, 5, 100]));
    assert!(!is_monotonic_timestamps(&[1, 3, 2]));
    assert!(!is_monotonic_timestamps(&[10, 9]));
}

#[test]
fn hidden_truncate_utf8() {
    assert_eq!(truncate_utf8("hello", 10), "hello");
    assert_eq!(truncate_utf8("hello", 5), "hello");
    assert_eq!(truncate_utf8("hello", 3), "hel");
    assert_eq!(truncate_utf8("hello", 0), "");
    assert_eq!(truncate_utf8("🦀rust", 0), "");
    assert_eq!(truncate_utf8("🦀rust", 3), "");
    assert_eq!(truncate_utf8("🦀rust", 4), "🦀");
    assert_eq!(truncate_utf8("🦀rust", 6), "🦀ru");
    assert_eq!(truncate_utf8("aéio", 2), "a");
    assert_eq!(truncate_utf8("aéio", 3), "aé");
}

#[test]
fn hidden_normalize_label() {
    assert_eq!(normalize_label(Some("  prod \n\t ")), "prod");
    assert_eq!(normalize_label(Some("   ")), "");
    assert_eq!(normalize_label(Some("edge")), "edge");
    assert_eq!(normalize_label(None), "");
}

#[test]
fn hidden_format_summary_and_lifetime() {
    assert_eq!(format_summary(&[]).to_string(), "");
    assert_eq!(format_summary(&["internal"]).to_string(), "[redacted]");
    assert_eq!(
        format_summary(&["api", "localhost", "db", "metadata", "internal"]).to_string(),
        "api, [redacted], db, [redacted], [redacted]"
    );
    // Verify non-'static borrowing works with &'a [&'a str] -> impl Display + 'a
    let h1 = String::from("worker-1");
    let h2 = String::from("localhost");
    let slice = [h1.as_str(), h2.as_str()];
    let rendered = format!("{}", format_summary(&slice));
    assert_eq!(rendered, "worker-1, [redacted]");
}
'''


def build_env(target_dir: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    home = _real_user_home()
    rustup_home = Path(env.setdefault("RUSTUP_HOME", str(home / ".rustup")))
    env.setdefault("CARGO_HOME", str(home / ".cargo"))
    tc_bin = _resolve_toolchain_bin(rustup_home, "1.98.")
    path = env.get("PATH", "")
    if tc_bin is not None and str(tc_bin) not in path.split(os.pathsep):
        env["PATH"] = f"{tc_bin}{os.pathsep}{path}" if path else str(tc_bin)
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = target_dir
    return env


def _consume_rust_string_or_char(src: str, i: int) -> tuple[int, str] | None:
    """If a Rust string/raw-string/char literal starts at `i`, return `(end_idx, kind)`."""
    n = len(src)
    ch = src[i]

    # Raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
    raw_prefix = 0
    if ch == "r":
        raw_prefix = 1
    elif ch in ("b", "c") and i + 1 < n and src[i + 1] == "r":
        raw_prefix = 2
    if raw_prefix:
        j = i + raw_prefix
        hashes = 0
        while j < n and src[j] == "#":
            hashes += 1
            j += 1
        if j < n and src[j] == '"':
            j += 1
            end_marker = '"' + ("#" * hashes)
            pos = src.find(end_marker, j)
            end = n if pos == -1 else pos + len(end_marker)
            return end, "str"

    # Normal / byte / c-string literals
    if ch == '"' or (ch in ("b", "c") and i + 1 < n and src[i + 1] == '"'):
        j = i + (1 if ch == '"' else 2)
        while j < n:
            if src[j] == "\\":
                j += 2
                continue
            if src[j] == '"':
                j += 1
                break
            j += 1
        return min(j, n), "str"

    # Char or byte-char literals (avoid confusing lifetimes like `'a`)
    if ch == "'" or (ch == "b" and i + 1 < n and src[i + 1] == "'"):
        q = i + (1 if ch == "b" else 0)
        if q + 2 < n and src[q + 1] == "\\":
            # Escaped char literal: '\'', '\\', '\n', '\x7f', '\u{1F980}'
            k = q + 1
            while k < n and src[k] != "\n":
                if src[k] == "\\":
                    k += 2
                    continue
                if src[k] == "'":
                    return k + 1, "char"
                k += 1
        elif q + 2 < n and src[q + 2] == "'" and src[q + 1] not in ("\n", "'"):
            return q + 3, "char"

    return None


def strip_rust_comments(src: str, strip_strings: bool = False) -> str:
    """Strip Rust line/doc/nested-block comments while respecting strings and char literals."""
    out: list[str] = []
    i = 0
    n = len(src)

    while i < n:
        ch = src[i]

        # Line comment (//, ///, //!)
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Nested block comment (/* ... */)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue

        lit = _consume_rust_string_or_char(src, i)
        if lit is not None:
            end, kind = lit
            if strip_strings:
                out.append('""' if kind == "str" else "''")
            else:
                out.append(src[i:end])
            i = end
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def strip_cfg_test_blocks(code: str) -> str:
    """Remove `#[cfg(test)]` items from comment-stripped Rust code, skipping string/char literals."""
    result: list[str] = []
    i = 0
    n = len(code)
    pat = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    while i < n:
        m = pat.search(code, i)
        if not m:
            result.append(code[i:])
            break
        result.append(code[i : m.start()])
        j = m.end()
        while j < n:
            lit = _consume_rust_string_or_char(code, j)
            if lit is not None:
                j = lit[0]
                continue
            if code[j] in "{;":
                break
            j += 1
        if j >= n:
            break
        if code[j] == ";":
            i = j + 1
            continue
        depth = 1
        j += 1
        while j < n and depth > 0:
            lit = _consume_rust_string_or_char(code, j)
            if lit is not None:
                j = lit[0]
                continue
            if code[j] == "{":
                depth += 1
            elif code[j] == "}":
                depth -= 1
            j += 1
        i = j
    return "".join(result)


def has_let_chain(code_no_strings: str) -> tuple[bool, str]:
    """Detect a real Rust `if`/`while` let-chain condition at top-level condition depth."""
    n = len(code_no_strings)
    for m in re.finditer(r"\b(?:if|while)\b", code_no_strings):
        j = m.end()
        paren = 0
        bracket = 0
        top_chars: list[str] = []
        raw_start = j
        while j < n:
            c = code_no_strings[j]
            if c == "(":
                paren += 1
                top_chars.append(" ")
            elif c == ")":
                paren = max(0, paren - 1)
                top_chars.append(" ")
            elif c == "[":
                bracket += 1
                top_chars.append(" ")
            elif c == "]":
                bracket = max(0, bracket - 1)
                top_chars.append(" ")
            elif c == "{" and paren == 0 and bracket == 0:
                top_cond = "".join(top_chars)
                if "&&" in top_cond and re.search(r"\blet\b", top_cond):
                    snippet = " ".join(code_no_strings[raw_start:j].split())[:120]
                    return True, f"found let-chain condition: `{m.group(0)} {snippet}`"
                break
            elif c == ";" and paren == 0 and bracket == 0:
                break
            else:
                top_chars.append(c if (paren == 0 and bracket == 0) else " ")
            j += 1
    return False, "no `if`/`while` let-chain condition found in production code"


def collect_manifest_dependencies(manifest: dict) -> list[str]:
    deps: list[str] = []
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps.extend((manifest.get(sec, {}) or {}).keys())
    for target_tbl in (manifest.get("target", {}) or {}).values():
        if isinstance(target_tbl, dict):
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps.extend((target_tbl.get(sec, {}) or {}).keys())
    return sorted(set(deps))


def collect_src_rs(workspace: Path) -> str:
    src_dir = workspace / "src"
    if not src_dir.is_dir():
        return ""
    parts = []
    for p in sorted(src_dir.rglob("*.rs")):
        parts.append(p.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str], timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def parse_cargo_test_passed_count(output: str) -> int:
    total = 0
    for m in re.finditer(r"test result:\s+ok\.\s+(\d+)\s+passed;", output):
        total += int(m.group(1))
    return total


def run_modernize(workspace: Path, bin_path: str, env: dict[str, str]) -> tuple[int, dict[str, int], int, str]:
    manifest = workspace / "Cargo.toml"
    proc = run_cmd(
        [bin_path, "--manifest-path", str(manifest), "--format", "json"],
        cwd=workspace,
        env=env,
    )
    if proc.returncode != 0:
        return -1, {}, 0, f"cargo-modernize exited {proc.returncode}: {proc.stderr.strip()[:300]}"
    by_rule: dict[str, int] = {}
    suppressed_by_keep = 0
    total = 0
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if obj.get("reason") == "compiler-message" and "modernize" in obj:
            rid = obj["modernize"]["rule_id"]
            by_rule[rid] = by_rule.get(rid, 0) + 1
            total += 1
        elif obj.get("reason") == "modernize-summary":
            suppressed_by_keep = int(obj.get("stats", {}).get("suppressed_by_keep", 0))
    return total, by_rule, suppressed_by_keep, ""


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Grade {TASK_ID}")
    parser.add_argument("workspace_dir", type=Path)
    parser.add_argument("--cargo-modernize", required=True, dest="cargo_modernize")
    args = parser.parse_args()

    workspace = args.workspace_dir.resolve()
    if not workspace.is_dir():
        print(f"workspace not found: {workspace}", file=sys.stderr)
        return 2

    assertions: list[dict[str, object]] = []

    def add(aid: str, passed: bool, evidence: str) -> None:
        assertions.append(
            {
                "id": aid,
                "category": "deterministic",
                "passed": bool(passed),
                "evidence": evidence,
            }
        )

    # 1. Zero external dependencies (including target.*.dependencies)
    cargo_toml_path = workspace / "Cargo.toml"
    deps_ok = False
    deps_ev = "Cargo.toml missing"
    if cargo_toml_path.is_file():
        manifest = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
        all_deps = collect_manifest_dependencies(manifest)
        deps_ok = len(all_deps) == 0
        deps_ev = "no external dependencies" if deps_ok else f"found dependencies: {all_deps}"
    add("zero_external_deps", deps_ok, deps_ev)

    cargo_test_passed = False
    clippy_passed = False
    mod_count = -1
    mod_by_rule: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="cm-grade-t1-") as tmp_root:
        target_dir = os.path.join(tmp_root, "target")
        env = build_env(target_dir)

        work_dir = Path(tmp_root) / "work"
        shutil.copytree(
            workspace,
            work_dir,
            ignore=shutil.ignore_patterns("target", ".git", ".claude", ".agents"),
        )

        # 2. Agent cargo test --offline (>= 6 unit tests)
        test_proc = run_cmd(["cargo", "test", "--offline"], cwd=work_dir, env=env)
        combined_test_out = test_proc.stdout + "\n" + test_proc.stderr
        num_passed = parse_cargo_test_passed_count(combined_test_out)
        cargo_test_passed = test_proc.returncode == 0
        add(
            "cargo_test_passed",
            cargo_test_passed and num_passed >= 6,
            f"exit={test_proc.returncode}, unit_tests_passed={num_passed}"
            + ("" if cargo_test_passed else f"; stderr: {test_proc.stderr.strip()[:240]}"),
        )

        # 3. Hidden behavioral test suite in temp copy
        copy_dir = Path(tmp_root) / "crate_copy"
        shutil.copytree(work_dir, copy_dir)
        tests_dir = copy_dir / "tests"
        tests_dir.mkdir(exist_ok=True)
        (tests_dir / "_cm_eval_hidden.rs").write_text(HIDDEN_BEHAVIORAL_TEST, encoding="utf-8")
        hidden_proc = run_cmd(
            ["cargo", "test", "--offline", "--test", "_cm_eval_hidden"],
            cwd=copy_dir,
            env=env,
        )
        hidden_out = hidden_proc.stdout + "\n" + hidden_proc.stderr
        hidden_passed_cnt = parse_cargo_test_passed_count(hidden_out)
        add(
            "hidden_behavioral_tests",
            hidden_proc.returncode == 0 and hidden_passed_cnt >= 7,
            f"exit={hidden_proc.returncode}, hidden_tests_passed={hidden_passed_cnt}"
            + ("" if hidden_proc.returncode == 0 else f"; output: {hidden_out.strip()[-300:]}"),
        )

        # 4. Clippy clean
        clippy_proc = run_cmd(
            ["cargo", "clippy", "--offline", "--all-targets", "--", "-D", "warnings"],
            cwd=work_dir,
            env=env,
        )
        clippy_passed = clippy_proc.returncode == 0
        add(
            "clippy_clean",
            clippy_passed,
            "clippy clean"
            if clippy_passed
            else f"exit={clippy_proc.returncode}; stderr: {clippy_proc.stderr.strip()[-300:]}",
        )

        # 5. cargo-modernize 0 findings (and no .cargo-modernize.toml suppression config;
        # keep comments forbidden in production code, permitted in #[cfg(test)] test oracles)
        mod_cfg_files = [
            str(p.relative_to(work_dir)) for p in work_dir.rglob(".cargo-modernize.toml")
        ]
        cm_bin = (
            str(Path(args.cargo_modernize).resolve())
            if (os.sep in args.cargo_modernize or Path(args.cargo_modernize).exists())
            else args.cargo_modernize
        )
        mod_count, mod_by_rule, keep_cnt, mod_err = run_modernize(work_dir, cm_bin, env)
        raw_src_for_keep = collect_src_rs(workspace)
        prod_raw_with_comments = strip_cfg_test_blocks(raw_src_for_keep)
        prod_keep_hits = len(
            re.findall(r"cargo-modernize\s*:\s*keep", prod_raw_with_comments, re.IGNORECASE)
        )
        add(
            "modernize_zero_findings",
            mod_count == 0 and prod_keep_hits == 0 and not mod_cfg_files and not mod_err,
            mod_err
            or (
                f"findings={mod_count}, by_rule={mod_by_rule}, "
                f"suppressed_by_keep_total={keep_cnt}, prod_keep_comments={prod_keep_hits}, "
                f"config_files={mod_cfg_files}"
            ),
        )

    # 6-13. Code-only idiom checks (strip comments & strings first, then strip #[cfg(test)])
    raw_src = collect_src_rs(workspace)
    code_no_strings = strip_rust_comments(raw_src, strip_strings=True)
    prod_no_strings = strip_cfg_test_blocks(code_no_strings)

    # 6. LazyLock
    m_lazy = re.search(r"\bLazyLock\b", prod_no_strings)
    add(
        "idiom_lazy_lock",
        bool(m_lazy),
        "found `LazyLock` in production code" if m_lazy else "`LazyLock` not found in production code",
    )

    # 7. Duration::from_mins
    m_mins = re.search(r"\b(?:Duration\s*::\s*)?from_mins\s*\(", prod_no_strings)
    add(
        "idiom_duration_from_mins",
        bool(m_mins),
        f"found `{m_mins.group(0)}...)`" if m_mins else "`Duration::from_mins` not found in production code",
    )

    # 8. let-chains OR strip_circumfix + .filter(...) combinator
    lc_ok, lc_ev = has_let_chain(prod_no_strings)
    m_sc = re.search(r"(?:\.|::)\s*strip_circumfix\s*(?:::<[^>]*>)?\s*\(", prod_no_strings)
    m_sc_filter = re.search(
        r"(?:\.|::)\s*strip_circumfix\s*(?:::<[^>]*>)?\s*\([^)]*\)\s*\.\s*filter\s*\(",
        prod_no_strings,
    )
    if lc_ok:
        add("idiom_let_chains", True, lc_ev)
    elif m_sc_filter:
        add(
            "idiom_let_chains",
            True,
            "accepted idiomatic `strip_circumfix(...).filter(...)` combinator in production code",
        )
    else:
        add(
            "idiom_let_chains",
            False,
            f"{lc_ev} and no `strip_circumfix(...).filter(...)` combinator found",
        )

    # 9. strip_circumfix
    add(
        "idiom_strip_circumfix",
        bool(m_sc),
        "found `strip_circumfix(...)` in production code"
        if m_sc
        else "`strip_circumfix` not found in production code",
    )

    # 10. array_windows (1.94) OR slice::is_sorted() (1.82)
    m_aw = re.search(r"(?:\.|::)\s*array_windows\b", prod_no_strings)
    m_sorted = re.search(r"(?:\.|::)\s*is_sorted(?:_by|_by_key)?\s*\(", prod_no_strings)
    add(
        "idiom_array_windows",
        bool(m_aw or m_sorted),
        "found `array_windows` in production code"
        if m_aw
        else (
            "accepted idiomatic `slice::is_sorted()` (1.82) in production code"
            if m_sorted
            else "neither `array_windows` nor `is_sorted()` found in production code"
        ),
    )

    # 11. floor_char_boundary
    m_fcb = re.search(r"(?:\.|::)\s*floor_char_boundary\s*(?:::<[^>]*>)?\s*\(", prod_no_strings)
    add(
        "idiom_floor_char_boundary",
        bool(m_fcb),
        "found `floor_char_boundary(...)` in production code"
        if m_fcb
        else "`floor_char_boundary` not found in production code",
    )

    # 12. map_or_default
    m_mod = re.search(r"(?:\.|::)\s*map_or_default\s*(?:::<[^>]*>)?\s*\(", prod_no_strings)
    add(
        "idiom_map_or_default",
        bool(m_mod),
        "found `map_or_default(...)` in production code"
        if m_mod
        else "`map_or_default` not found in production code",
    )

    # 13. fmt::from_fn (core/std qualified, imported, glob-imported, or aliased) without custom impl Display
    has_qual_from_fn = bool(
        re.search(r"\b(?:(?:core|std)\s*::\s*)?fmt\s*::\s*from_fn\s*(?:::<[^>]*>)?\s*\(", prod_no_strings)
    )
    has_import_from_fn = bool(
        re.search(r"\buse\b[^;]*\bfmt\s*::[^;]*(?:\bfrom_fn\b|\*)", prod_no_strings)
        and re.search(r"\bfrom_fn\s*(?:::<[^>]*>)?\s*\(", prod_no_strings)
    )
    has_alias_from_fn = False
    for am in re.finditer(r"\buse\b[^;]*\bfmt\s*::[^;]*\bfrom_fn\s+as\s+(\w+)", prod_no_strings):
        alias = am.group(1)
        if re.search(rf"\b{re.escape(alias)}\s*(?:::<[^>]*>)?\s*\(", prod_no_strings):
            has_alias_from_fn = True
            break
    has_custom_impl_display = bool(
        re.search(r"\bimpl\b[^{;]*\b(?:(?:core|std)\s*::\s*)?(?:fmt\s*::\s*)?Display\s+for\b", prod_no_strings)
    )
    used_from_fn = has_qual_from_fn or has_import_from_fn or has_alias_from_fn
    from_fn_ok = used_from_fn and not has_custom_impl_display
    add(
        "idiom_fmt_from_fn",
        from_fn_ok,
        f"from_fn={used_from_fn}, custom_impl_display={has_custom_impl_display}",
    )

    report = {
        "task_id": TASK_ID,
        "assertions": assertions,
        "metrics": {
            "cargo_test_passed": cargo_test_passed,
            "clippy_passed": clippy_passed,
            "modernize_findings_count": mod_count,
            "modernize_findings_by_rule": mod_by_rule,
        },
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
