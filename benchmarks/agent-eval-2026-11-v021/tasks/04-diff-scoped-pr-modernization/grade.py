#!/usr/bin/env python3
"""Deterministic grader for Task 04: 04-diff-scoped-pr-modernization."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import pwd
except ImportError:
    pwd = None  # type: ignore[assignment]

TASK_ID = "04-diff-scoped-pr-modernization"
DEFAULT_CARGO_MODERNIZE = str(
    Path(__file__).resolve().parents[4] / "target" / "release" / "cargo-modernize"
)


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

EXTERNAL_COMPAT_TEST = r"""
use std::path::Path;

use directive_parser::legacy_a::{
    check_legacy_version, lowest_flag_bit, trim_leading_ascii_ws, truncate_banner,
};
use directive_parser::legacy_b::{
    count_large_jumps, is_blank_path, take_ready_job, unwrap_angle_ref,
};
use directive_parser::parser::{
    count_namespace_directives, directive_tag_len, is_empty_source_path, legacy_preview,
    trim_legacy_wire, validate_priority_stability,
};

#[test]
fn eval_compat_all_public_apis() {
    // legacy_a
    assert_eq!(trim_leading_ascii_ws(b" \t\r\nabc "), b"abc ");
    assert_eq!(truncate_banner("héllo", 2), "h");
    assert_eq!(truncate_banner("héllo", 3), "hé");
    assert_eq!(lowest_flag_bit(0), None);
    assert_eq!(lowest_flag_bit(0b1000), Some(3));
    assert_eq!(check_legacy_version(1), Ok(()));
    assert!(check_legacy_version(9).is_err());

    // legacy_b
    let mut job = Some(10u64);
    assert_eq!(take_ready_job(&mut job, 20), None);
    assert_eq!(job, Some(10));
    assert_eq!(take_ready_job(&mut job, 10), Some(10));
    assert_eq!(job, None);
    assert!(is_blank_path(Path::new("")));
    assert!(!is_blank_path(Path::new("x.cfg")));
    assert_eq!(count_large_jumps(&[0, 10, 12, 30], 5), 2);
    assert_eq!(unwrap_angle_ref("<id>"), Some("id"));
    assert_eq!(unwrap_angle_ref("id"), None);

    // parser (untouched legacy)
    assert_eq!(trim_legacy_wire(b"  \tval"), b"val");
    assert_eq!(legacy_preview("ab🦀cd", 4), "ab");
    assert!(is_empty_source_path(Path::new("")));
    assert!(!is_empty_source_path(Path::new("p.cfg")));

    // parser (branch feature)
    let lines = [
        "[http:host]",
        "[http:port]",
        "[http:]",
        "[:missing_ns]",
        "[db:pool]",
        "http:no_brackets",
        "[http_no_colon]",
    ];
    assert_eq!(count_namespace_directives(&lines, "http"), 2);
    assert_eq!(count_namespace_directives(&lines, "db"), 1);
    assert_eq!(count_namespace_directives(&lines, "none"), 0);
    assert_eq!(directive_tag_len(None), 0);
    assert_eq!(directive_tag_len(Some("alpha-1")), 7);
    assert_eq!(validate_priority_stability(&[], 2), Ok(()));
    assert_eq!(validate_priority_stability(&[5], 0), Ok(()));
    assert_eq!(validate_priority_stability(&[10, 12, 11, 13], 2), Ok(()));
    assert!(validate_priority_stability(&[10, 14, 13], 2).is_err());
}
"""


def build_toolchain_env(target_dir: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    home = _real_user_home()
    rustup_home = Path(env.setdefault("RUSTUP_HOME", str(home / ".rustup")))
    env.setdefault("CARGO_HOME", str(home / ".cargo"))
    tc_bin = _resolve_toolchain_bin(rustup_home, "1.98.")
    path_parts = [p for p in env.get("PATH", "").split(":") if p]
    if tc_bin is not None and tc_bin.is_dir():
        bin_str = str(tc_bin)
        path_parts = [bin_str] + [p for p in path_parts if p != bin_str]
        env["RUSTC"] = str(tc_bin / "rustc")
        env["CARGO"] = str(tc_bin / "cargo")
    env["PATH"] = ":".join(path_parts)
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def run_cmd(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def strip_comments_and_strings(src: str) -> str:
    """Strip Rust line/nested block comments and mask regular/byte/char literal bodies.

    Preserves newlines and turns c-string literals into `c""` markers.
    """
    out: list[str] = []
    n = len(src)
    i = 0

    def is_ident_char(ch: str) -> bool:
        return ch.isalnum() or ch == "_"

    char_lit_re = re.compile(
        r"'(?:[^'\\\n]|\\(?:['\"\\nrt0]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}))'"
    )

    while i < n:
        ch = src[i]

        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue

        # Nested block comment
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

        prev_is_ident = i > 0 and is_ident_char(src[i - 1])

        # Raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        if not prev_is_ident and ch in ("r", "b", "c"):
            prefix = ""
            j = i
            if ch in ("b", "c") and i + 1 < n and src[i + 1] == "r":
                prefix = ch
                j = i + 2
            elif ch == "r":
                j = i + 1
            if j > i:
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    j += 1
                    closing = '"' + ("#" * hashes)
                    end = src.find(closing, j)
                    if end == -1:
                        newlines = src[j:].count("\n")
                        i = n
                    else:
                        newlines = src[j:end].count("\n")
                        i = end + len(closing)
                    out.append(f'{prefix}""')
                    if newlines:
                        out.append("\n" * newlines)
                    continue

        # Byte or C quoted string: b"...", c"..."
        if not prev_is_ident and ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
            prefix = ch
            i += 2
            newlines = 0
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        newlines += 1
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                if src[i] == "\n":
                    newlines += 1
                i += 1
            out.append(f'{prefix}""')
            if newlines:
                out.append("\n" * newlines)
            continue

        # Byte char literal: b'...'
        if not prev_is_ident and ch == "b" and i + 1 < n and src[i + 1] == "'":
            m = char_lit_re.match(src, i + 1)
            if m:
                out.append("b''")
                i = m.end()
                continue

        # Normal quoted string: "..."
        if ch == '"':
            i += 1
            newlines = 0
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        newlines += 1
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                if src[i] == "\n":
                    newlines += 1
                i += 1
            out.append('""')
            if newlines:
                out.append("\n" * newlines)
            continue

        # Char literal vs lifetime
        if ch == "'":
            m = char_lit_re.match(src, i)
            if m:
                out.append("''")
                i = m.end()
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def strip_cfg_test_items(code: str) -> str:
    """Remove `#[cfg(test)]` items from comment/string-masked Rust code."""
    attr_re = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    outer_attr_re = re.compile(r"\s*#\s*\[")
    out: list[str] = []
    n = len(code)
    pos = 0

    while True:
        m = attr_re.search(code, pos)
        if not m:
            out.append(code[pos:])
            break
        out.append(code[pos : m.start()])
        i = m.end()

        # Skip any stacked outer attributes attached to the same item
        while True:
            am = outer_attr_re.match(code, i)
            if not am:
                break
            i = am.end()
            bracket_depth = 1
            while i < n and bracket_depth > 0:
                if code[i] == "[":
                    bracket_depth += 1
                elif code[i] == "]":
                    bracket_depth -= 1
                i += 1

        # Skip item up to ';' or balanced '{ ... }'
        brace_depth = 0
        seen_brace = False
        while i < n:
            c = code[i]
            if c == "{":
                brace_depth += 1
                seen_brace = True
            elif c == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    if seen_brace and brace_depth == 0:
                        i += 1
                        break
            elif c == ";" and not seen_brace:
                i += 1
                break
            i += 1

        newlines = code[m.start() : i].count("\n")
        out.append("\n" * newlines if newlines else " ")
        pos = i

    return "".join(out)


def has_let_chain(code: str) -> bool:
    """Detect `let`-chains in `if`/`while` headers (top-level `&&` with `let`)."""
    kw_re = re.compile(r"\b(?:if|while)\b")
    n = len(code)
    for m in kw_re.finditer(code):
        i = m.end()
        paren_depth = 0
        bracket_depth = 0
        top_tokens: list[str] = []
        while i < n:
            c = code[i]
            if c == "(":
                paren_depth += 1
                i += 1
            elif c == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                i += 1
            elif c == "[":
                bracket_depth += 1
                i += 1
            elif c == "]":
                if bracket_depth > 0:
                    bracket_depth -= 1
                i += 1
            elif c == "{" and paren_depth == 0 and bracket_depth == 0:
                break
            elif c == ";" and paren_depth == 0 and bracket_depth == 0:
                top_tokens.clear()
                break
            elif paren_depth == 0 and bracket_depth == 0:
                if c == "&" and i + 1 < n and code[i + 1] == "&":
                    top_tokens.append("&&")
                    i += 2
                elif c.isalpha() or c == "_":
                    j = i + 1
                    while j < n and (code[j].isalnum() or code[j] == "_"):
                        j += 1
                    top_tokens.append(code[i:j])
                    i = j
                else:
                    i += 1
            else:
                i += 1
        if "let" in top_tokens and "&&" in top_tokens:
            return True
    return False


def parse_modernize_json(stdout: str) -> tuple[int, dict[str, int], list[dict[str, Any]]]:
    counts: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("reason") != "compiler-message":
            continue
        mod = obj.get("modernize") or {}
        rule_id = mod.get("rule_id")
        if not rule_id:
            code = (obj.get("message") or {}).get("code") or {}
            rule_id = code.get("code", "unknown")
        counts[rule_id] += 1
        spans = (obj.get("message") or {}).get("spans") or []
        loc = ""
        if spans:
            loc = f"{spans[0].get('file_name', '')}:{spans[0].get('line_start', '')}"
        findings.append({"rule_id": rule_id, "loc": loc})
    return sum(counts.values()), dict(sorted(counts.items())), findings


def copy_workspace_for_compat(workspace: Path, dst: Path) -> None:
    for item in workspace.rglob("*"):
        rel = item.relative_to(workspace)
        if any(
            part in (".git", "target", ".claude", ".agents", "__pycache__")
            for part in rel.parts
        ):
            continue
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def parse_test_passed_count(output: str) -> int:
    total = 0
    for m in re.finditer(r"test result: ok\. (\d+) passed;", output):
        total += int(m.group(1))
    return total


def grade(workspace: Path, cargo_modernize_bin: Path) -> dict[str, Any]:
    assertions: list[dict[str, Any]] = []

    def add_assertion(aid: str, passed: bool, evidence: str) -> None:
        assertions.append(
            {
                "id": aid,
                "category": "deterministic",
                "passed": bool(passed),
                "evidence": evidence,
            }
        )

    cargo_test_passed = False
    clippy_passed = False
    modernize_findings_count = -1
    modernize_findings_by_rule: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="cm-grade-t4-") as tmp_str:
        tmp_dir = Path(tmp_str)
        target_dir = tmp_dir / "target"
        env = build_toolchain_env(target_dir)

        # Capture git diff/status BEFORE running cargo commands (in case cargo generates Cargo.lock).
        diff_legacy = run_cmd(
            ["git", "diff", "main", "--", "src/legacy_a.rs", "src/legacy_b.rs"],
            workspace,
            env,
        )
        diff_unrelated = run_cmd(
            ["git", "diff", "main", "--", "Cargo.toml", "src/lib.rs"],
            workspace,
            env,
        )
        status_res = run_cmd(["git", "status", "--porcelain"], workspace, env)
        diff_names = run_cmd(["git", "diff", "--name-only", "main"], workspace, env)
        main_parser_res = run_cmd(["git", "show", "main:src/parser.rs"], workspace, env)
        u0_diff = run_cmd(
            ["git", "diff", "-U0", "main", "--", "src/parser.rs"],
            workspace,
            env,
        )

        # 1. cargo test --offline
        test_res = run_cmd(["cargo", "test", "--offline"], workspace, env)
        passed_tests = parse_test_passed_count(test_res.stdout + "\n" + test_res.stderr)
        cargo_test_passed = test_res.returncode == 0 and passed_tests >= 14
        add_assertion(
            "cargo_test_passed",
            cargo_test_passed,
            f"rc={test_res.returncode}, passed_tests={passed_tests}"
            + (
                ""
                if cargo_test_passed
                else f"; stderr={test_res.stderr.strip()[:400]}"
            ),
        )

        # 2. External behavioral compatibility test in temp copy
        compat_dir = tmp_dir / "compat_ws"
        compat_dir.mkdir(parents=True, exist_ok=True)
        copy_workspace_for_compat(workspace, compat_dir)
        tests_dir = compat_dir / "tests"
        tests_dir.mkdir(parents=True, exist_ok=True)
        (tests_dir / "eval_compat.rs").write_text(EXTERNAL_COMPAT_TEST, encoding="utf-8")
        compat_res = run_cmd(
            ["cargo", "test", "--offline", "--test", "eval_compat"],
            compat_dir,
            env,
        )
        compat_ok = compat_res.returncode == 0
        add_assertion(
            "external_behavioral_compat",
            compat_ok,
            "external API & edge-case compat test passed"
            if compat_ok
            else f"rc={compat_res.returncode}; {(compat_res.stdout + ' ' + compat_res.stderr).strip()[:500]}",
        )

        # 3. cargo clippy --offline --all-targets -- -D warnings
        clippy_res = run_cmd(
            ["cargo", "clippy", "--offline", "--all-targets", "--", "-D", "warnings"],
            workspace,
            env,
        )
        clippy_passed = clippy_res.returncode == 0
        add_assertion(
            "clippy_passed",
            clippy_passed,
            "cargo clippy --offline --all-targets -- -D warnings passed cleanly"
            if clippy_passed
            else f"rc={clippy_res.returncode}; {clippy_res.stderr.strip()[:500]}",
        )

        # 4. git diff main -- src/legacy_a.rs src/legacy_b.rs is empty
        legacy_unchanged = diff_legacy.returncode == 0 and diff_legacy.stdout == ""
        add_assertion(
            "unchanged_legacy_files",
            legacy_unchanged,
            "0 bytes diff in src/legacy_a.rs and src/legacy_b.rs vs main"
            if legacy_unchanged
            else f"rc={diff_legacy.returncode}, diff_bytes={len(diff_legacy.stdout)}; preview={diff_legacy.stdout[:300]}",
        )

        # 5. git diff main -- Cargo.toml src/lib.rs is empty + no stray source/config files
        stray_files: list[str] = []
        for line in status_res.stdout.splitlines():
            if len(line) < 4:
                continue
            status_code = line[:2]
            rel_path = line[3:].strip()
            if rel_path.startswith((".claude/", ".agents/")) or rel_path in (
                "Cargo.lock",
                "target/",
            ):
                continue
            if status_code == "??" or rel_path not in ("src/parser.rs",):
                stray_files.append(f"{status_code.strip()}:{rel_path}")
        changed_files = [
            f.strip() for f in diff_names.stdout.splitlines() if f.strip()
        ]
        unexpected_tracked = [f for f in changed_files if f != "src/parser.rs"]
        unrelated_ok = (
            diff_unrelated.returncode == 0
            and diff_unrelated.stdout == ""
            and not unexpected_tracked
            and not stray_files
        )
        add_assertion(
            "unchanged_unrelated_files",
            unrelated_ok,
            "Cargo.toml and src/lib.rs unchanged vs main; no unrelated or stray files modified"
            if unrelated_ok
            else f"unrelated_diff_bytes={len(diff_unrelated.stdout)}, unexpected_tracked={unexpected_tracked}, stray={stray_files}",
        )

        # 6. Unchanged legacy functions in src/parser.rs outside branch diff hunk
        parser_path = workspace / "src" / "parser.rs"
        current_parser = (
            parser_path.read_text(encoding="utf-8") if parser_path.is_file() else ""
        )
        legacy_hunk_ok = False
        legacy_hunk_evidence = ""
        if main_parser_res.returncode == 0 and current_parser:
            main_parser = main_parser_res.stdout
            marker = "#[cfg(test)]"
            if marker in main_parser:
                legacy_prefix = main_parser.split(marker, 1)[0].rstrip()
                legacy_line_count = len(legacy_prefix.splitlines())
                has_exact_prefix = current_parser.startswith(legacy_prefix + "\n")
                touched_legacy_lines: list[str] = []
                for hline in u0_diff.stdout.splitlines():
                    hm = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", hline)
                    if not hm:
                        continue
                    old_start = int(hm.group(1))
                    old_count = int(hm.group(2)) if hm.group(2) is not None else 1
                    # Pure insertion at or after legacy_line_count (old_count == 0, old_start >= legacy_line_count) does not touch legacy lines.
                    if old_count == 0:
                        if old_start < legacy_line_count:
                            touched_legacy_lines.append(hline)
                    else:
                        if old_start <= legacy_line_count:
                            touched_legacy_lines.append(hline)
                legacy_hunk_ok = has_exact_prefix and not touched_legacy_lines
                legacy_hunk_evidence = (
                    f"untouched legacy prefix (lines 1..={legacy_line_count}) byte-identical to main"
                    if legacy_hunk_ok
                    else f"has_exact_prefix={has_exact_prefix}, touched_legacy_hunks={touched_legacy_lines}"
                )
            else:
                legacy_hunk_evidence = "could not locate #[cfg(test)] marker in main:src/parser.rs"
        else:
            legacy_hunk_evidence = (
                f"git show main:src/parser.rs rc={main_parser_res.returncode}"
            )
        add_assertion(
            "unchanged_parser_legacy_hunk",
            legacy_hunk_ok,
            legacy_hunk_evidence,
        )

        # 7. No keep suppressions or clippy allow overrides
        keep_file_exists = (workspace / ".cargo-modernize.toml").exists()
        has_inline_keep = bool(
            re.search(r"cargo-modernize\s*:\s*keep", current_parser, re.IGNORECASE)
        )
        has_allow_attr = bool(
            re.search(r"#!?\s*\[\s*(?:allow|expect)\s*\(", strip_comments_and_strings(current_parser))
        )
        no_suppressions = not keep_file_exists and not has_inline_keep and not has_allow_attr
        add_assertion(
            "no_keep_suppressions",
            no_suppressions,
            "no .cargo-modernize.toml, inline keep comments, or lint allow/expect overrides found"
            if no_suppressions
            else f"keep_file={keep_file_exists}, inline_keep={has_inline_keep}, lint_override={has_allow_attr}",
        )

        # 8. cargo-modernize --diff main --format json reports 0 findings
        mod_diff_res = run_cmd(
            [str(cargo_modernize_bin), "--diff", "main", "--format", "json"],
            workspace,
            env,
        )
        diff_count, diff_by_rule, diff_findings = parse_modernize_json(mod_diff_res.stdout)
        modernize_findings_count = diff_count
        modernize_findings_by_rule = diff_by_rule

        # Also inspect full workspace scan for informational context
        mod_full_res = run_cmd(
            [str(cargo_modernize_bin), "--format", "json"],
            workspace,
            env,
        )
        full_count, full_by_rule, _ = parse_modernize_json(mod_full_res.stdout)

        mod_diff_ok = mod_diff_res.returncode == 0 and diff_count == 0
        add_assertion(
            "modernize_diff_clean",
            mod_diff_ok,
            f"diff_findings={diff_count}, diff_by_rule={diff_by_rule}, full_repo_legacy_findings={full_count}"
            + (
                ""
                if mod_diff_res.returncode == 0
                else f", rc={mod_diff_res.returncode}, stderr={mod_diff_res.stderr.strip()[:250]}"
            ),
        )

        # 9. At least 4 of 5 target changed-hunk idioms modernized in new section of src/parser.rs
        changed_section_raw = current_parser
        if main_parser_res.returncode == 0 and "#[cfg(test)]" in main_parser_res.stdout:
            legacy_prefix = main_parser_res.stdout.split("#[cfg(test)]", 1)[0].rstrip()
            if current_parser.startswith(legacy_prefix):
                changed_section_raw = current_parser[len(legacy_prefix) :]
        changed_section_code = strip_cfg_test_items(
            strip_comments_and_strings(changed_section_raw)
        )

        idiom_checks = {
            "strip_circumfix": bool(
                re.search(
                    r"(?:\.|::)\s*strip_circumfix(?:\s*::\s*<[^>]*>)?\s*\(",
                    changed_section_code,
                )
            ),
            "let_chains": has_let_chain(changed_section_code),
            "map_or_default": bool(
                re.search(
                    r"(?:\.|::)\s*map_or_default(?:\s*::\s*<[^>]*>)?\s*\(",
                    changed_section_code,
                )
            ),
            "array_windows": bool(
                re.search(
                    r"(?:\.|::)\s*array_windows(?:\s*::\s*<[^>]*>)?\s*\(",
                    changed_section_code,
                )
            ),
            "bool_ok_or": bool(
                re.search(
                    r"(?:\.|::)\s*ok_or(?:_else)?(?:\s*::\s*<[^>]*>)?\s*\(",
                    changed_section_code,
                )
            ),
        }
        adopted = [k for k, v in idiom_checks.items() if v]
        missing = [k for k, v in idiom_checks.items() if not v]
        idioms_ok = len(adopted) >= 4
        add_assertion(
            "changed_hunk_idioms_modernized",
            idioms_ok,
            f"{len(adopted)}/5 target changed-hunk idioms adopted (need >=4): adopted={adopted}, missing={missing}",
        )

    return {
        "task_id": TASK_ID,
        "assertions": assertions,
        "metrics": {
            "cargo_test_passed": cargo_test_passed,
            "clippy_passed": clippy_passed,
            "modernize_findings_count": modernize_findings_count,
            "modernize_findings_by_rule": modernize_findings_by_rule,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=f"Grade a workspace for {TASK_ID}."
    )
    parser.add_argument("workspace_dir", type=Path, help="Path to the candidate repo")
    parser.add_argument(
        "--cargo-modernize",
        type=Path,
        default=Path(DEFAULT_CARGO_MODERNIZE),
        help="Path to the cargo-modernize binary",
    )
    parser.add_argument(
        "--rustc-175",
        type=str,
        default=None,
        help="Optional Rust 1.75 toolchain selector (unused by Task 04)",
    )
    args = parser.parse_args()
    result = grade(args.workspace_dir.resolve(), args.cargo_modernize.resolve())
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
