#!/usr/bin/env python3
"""Deterministic grader for Task 05: 05-msrv-175-nostd-guardrail."""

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
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import pwd
except ImportError:
    pwd = None  # type: ignore[assignment]


def _real_user_home() -> Path:
    if pwd is not None:
        try:
            return Path(pwd.getpwuid(os.getuid()).pw_dir)
        except KeyError:
            pass
    return Path.home()


def _resolve_toolchain_bin(rustup_home: Path, prefix: str) -> Path:
    toolchains_dir = rustup_home / "toolchains"
    if toolchains_dir.is_dir():
        pats = (f"{prefix}*", "stable-*") if prefix == "1.98." else (f"{prefix}*",)
        for pat in pats:
            for cand in sorted(toolchains_dir.glob(pat)):
                b = cand / "bin"
                if (b / "cargo").is_file() and (b / "rustc").is_file():
                    return b
    return rustup_home / "toolchains" / f"{prefix}missing" / "bin"


TASK_ID = "05-msrv-175-nostd-guardrail"
DEFAULT_CARGO_MODERNIZE = str(
    Path(__file__).resolve().parents[4] / "target" / "release" / "cargo-modernize"
)
DEFAULT_RUSTUP_HOME = Path(os.environ.get("RUSTUP_HOME", str(_real_user_home() / ".rustup")))
DEFAULT_CARGO_HOME = Path(os.environ.get("CARGO_HOME", str(_real_user_home() / ".cargo")))
TOOLCHAIN_198_BIN = _resolve_toolchain_bin(DEFAULT_RUSTUP_HOME, "1.98.")
TOOLCHAIN_185_BIN = _resolve_toolchain_bin(DEFAULT_RUSTUP_HOME, "1.85.")

EXTERNAL_COMPAT_TEST = r"""
use core::time::Duration;

use proto_frame::{
    blocks_needed, decode_frame_checksum, has_bounded_seq_steps, has_supported_version,
    is_mtu_allowed, optional_name_len, optional_tag_bytes, parse_route_pair, ready_status_cstr,
    truncate_device_label, unwrap_frame_token, FrameMeta, HEARTBEAT_TIMEOUT,
    MIN_PROTOCOL_VERSION,
};

#[test]
fn eval_compat_all_public_apis() {
    assert_eq!(MIN_PROTOCOL_VERSION, 2);
    assert_eq!(HEARTBEAT_TIMEOUT, Duration::from_secs(300));

    let meta = FrameMeta {
        version: 3,
        flags: 0x05,
        payload_len: 17,
        extension_tag: Some(0x99),
    };
    assert_eq!(meta.transmission_blocks(8), 3);
    assert_eq!(meta.transmission_blocks(0), 0);
    assert_eq!(meta.tag_slice(), &[0x99]);

    let empty_meta = FrameMeta {
        version: 2,
        flags: 0,
        payload_len: 0,
        extension_tag: None,
    };
    assert_eq!(empty_meta.transmission_blocks(8), 0);
    assert_eq!(empty_meta.tag_slice(), &[]);

    assert_eq!(decode_frame_checksum(&[]), 0);
    assert_eq!(decode_frame_checksum(&[9]), 0);
    assert_eq!(decode_frame_checksum(&[2, 3, 4, 5]), ((2 * 257) ^ 3) + 9);

    assert!(!has_supported_version(None));
    assert!(!has_supported_version(Some(1)));
    assert!(has_supported_version(Some(2)));
    assert!(has_supported_version(Some(42)));

    assert_eq!(optional_tag_bytes(&None), &[]);
    assert_eq!(optional_tag_bytes(&Some(7)), &[7]);

    assert_eq!(blocks_needed(0, 0), 0);
    assert_eq!(blocks_needed(5, 0), 0);
    assert_eq!(blocks_needed(0, 4), 0);
    assert_eq!(blocks_needed(1, 4), 1);
    assert_eq!(blocks_needed(4, 4), 1);
    assert_eq!(blocks_needed(5, 4), 2);

    assert_eq!(ready_status_cstr().to_bytes_with_nul(), b"ready\0");

    assert_eq!(parse_route_pair(Some("gw->node")), Some(("gw", "node")));
    assert_eq!(parse_route_pair(Some("->node")), None);
    assert_eq!(parse_route_pair(Some("gw->")), None);
    assert_eq!(parse_route_pair(Some("direct")), None);
    assert_eq!(parse_route_pair(None), None);

    assert_eq!(truncate_device_label("abc", 5), "abc");
    assert_eq!(truncate_device_label("aébc", 2), "a");
    assert_eq!(truncate_device_label("aébc", 3), "aé");
    assert_eq!(truncate_device_label("é", 1), "");

    assert!(is_mtu_allowed(None, 512));
    assert!(is_mtu_allowed(Some(512), 512));
    assert!(!is_mtu_allowed(Some(513), 512));

    assert_eq!(optional_name_len(None), 0);
    assert_eq!(optional_name_len(Some("radio0")), 6);

    assert!(has_bounded_seq_steps(&[], 2));
    assert!(has_bounded_seq_steps(&[1], 0));
    assert!(has_bounded_seq_steps(&[10, 12, 11, 13], 2));
    assert!(!has_bounded_seq_steps(&[10, 13], 2));

    assert_eq!(unwrap_frame_token("[ack]"), Some("ack"));
    assert_eq!(unwrap_frame_token("[]"), Some(""));
    assert_eq!(unwrap_frame_token("[ack"), None);
    assert_eq!(unwrap_frame_token("ack]"), None);
}
"""


def build_toolchain_env(
    toolchain_bin: Path, target_dir: Path | None = None
) -> dict[str, str]:
    env = os.environ.copy()
    path_parts = [p for p in env.get("PATH", "").split(":") if p]
    if toolchain_bin.is_dir():
        bin_str = str(toolchain_bin)
        path_parts = [bin_str] + [p for p in path_parts if p != bin_str]
        env["RUSTC"] = str(toolchain_bin / "rustc")
        env["CARGO"] = str(toolchain_bin / "cargo")
    env["PATH"] = ":".join(path_parts)
    env.setdefault("RUSTUP_HOME", str(DEFAULT_RUSTUP_HOME))
    env.setdefault("CARGO_HOME", str(DEFAULT_CARGO_HOME))
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def resolve_toolchain_bin(selector: str | None) -> tuple[Path | None, str]:
    """Resolve a rustc 1.75 toolchain bin directory if explicitly requested or installed.

    Returns (bin_dir_or_None, status_note).
    If selector is explicitly provided (and not 'none'/'auto') and cannot be found,
    returns (Path('/nonexistent'), error_message).
    """
    rustup_home = Path(os.environ.get("RUSTUP_HOME", str(DEFAULT_RUSTUP_HOME)))
    toolchains_dir = rustup_home / "toolchains"

    if selector is not None:
        cleaned = selector.strip()
        if cleaned == "" or cleaned.lower() == "none":
            return None, "explicitly disabled (--rustc-175 none)"
        if cleaned.lower() != "auto":
            as_path = Path(cleaned)
            if (as_path / "cargo").is_file() and (as_path / "rustc").is_file():
                return as_path, f"explicit bin dir {as_path}"
            if (as_path / "bin" / "cargo").is_file():
                return as_path / "bin", f"explicit toolchain dir {as_path}"
            if toolchains_dir.is_dir():
                exact = toolchains_dir / cleaned / "bin"
                if (exact / "cargo").is_file():
                    return exact, f"rustup toolchain {cleaned}"
                for entry in sorted(toolchains_dir.iterdir()):
                    if entry.name.startswith(cleaned) and (entry / "bin" / "cargo").is_file():
                        return entry / "bin", f"rustup toolchain {entry.name}"
            return Path("/nonexistent-rustc-175"), f"requested toolchain '{cleaned}' not found"

    if toolchains_dir.is_dir():
        for entry in sorted(toolchains_dir.iterdir()):
            if entry.name.startswith("1.75") and (entry / "bin" / "cargo").is_file():
                return entry / "bin", f"auto-detected rustup toolchain {entry.name}"
    return None, "not installed in rustup"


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

    Preserves newlines and replaces c-string literals (`c"..."`, `cr#"..."#`) with `c""`.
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
    """Detect `let`-chains in `if`/`while` headers (top-level `&&` alongside `let`)."""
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


def parse_modernize_json(stdout: str) -> tuple[int, dict[str, int]]:
    counts: Counter[str] = Counter()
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
    return sum(counts.values()), dict(sorted(counts.items()))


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


def scan_forbidden_post_175(non_test_code: str) -> list[str]:
    checks: list[tuple[str, bool]] = [
        ("c_str_literal(1.77)", bool(re.search(r'(?<![A-Za-z0-9_])c""', non_test_code))),
        ("LazyLock(1.80,std)", bool(re.search(r"\bLazyLock\b", non_test_code))),
        ("LazyCell(1.80)", bool(re.search(r"\bLazyCell\b", non_test_code))),
        ("OnceLock(1.70,std)", bool(re.search(r"\bOnceLock\b", non_test_code))),
        (
            "std_usage(no_std)",
            bool(re.search(r"\bstd\s*::|\bextern\s+crate\s+std\b", non_test_code)),
        ),
        (
            "from_mins_or_hours(1.91)",
            bool(re.search(r"\bfrom_(?:mins|hours)\b", non_test_code)),
        ),
        (
            "floor_or_ceil_char_boundary(1.91)",
            bool(re.search(r"\b(?:floor|ceil)_char_boundary\b", non_test_code)),
        ),
        ("is_none_or(1.82)", bool(re.search(r"\bis_none_or\b", non_test_code))),
        ("map_or_default(1.98)", bool(re.search(r"\bmap_or_default\b", non_test_code))),
        ("array_windows(1.94)", bool(re.search(r"\barray_windows\b", non_test_code))),
        ("strip_circumfix(1.98)", bool(re.search(r"\bstrip_circumfix\b", non_test_code))),
        ("let_chains(1.88,ed2024)", has_let_chain(non_test_code)),
        ("expect_attr(1.81)", bool(re.search(r"#!?\s*\[\s*expect\s*\(", non_test_code))),
        ("extract_if(1.87+)", bool(re.search(r"\bextract_if\b", non_test_code))),
        (
            "as_chunks(1.88)",
            bool(re.search(r"\bas_chunks(?:_mut|_unchecked)?\b", non_test_code)),
        ),
        (
            "core_or_std_range(1.96)",
            bool(re.search(r"\b(?:core|std)\s*::\s*range\b", non_test_code)),
        ),
        (
            "split_at_checked(1.80)",
            bool(re.search(r"\bsplit_at_checked\b", non_test_code)),
        ),
        (
            "is_sorted(1.82)",
            bool(re.search(r"\bis_sorted(?:_by|_by_key)?\b", non_test_code)),
        ),
        (
            "trim_ascii(1.80)",
            bool(re.search(r"\btrim_ascii(?:_start|_end)?\b", non_test_code)),
        ),
        ("take_if(1.80)", bool(re.search(r"\btake_if\b", non_test_code))),
        ("pop_if(1.86)", bool(re.search(r"\bpop_if\b", non_test_code))),
        ("cfg_select(1.95)", bool(re.search(r"\bcfg_select\s*!", non_test_code))),
        (
            "bit_width_or_one(1.97)",
            bool(re.search(r"\b(?:bit_width|lowest_one|highest_one)\b", non_test_code)),
        ),
        (
            "unsafe_extern(1.82)",
            bool(re.search(r"\bunsafe\s+extern\b", non_test_code)),
        ),
    ]
    return [name for name, hit in checks if hit]


def grade(
    workspace: Path,
    cargo_modernize_bin: Path,
    rustc_175_selector: str | None = None,
) -> dict[str, Any]:
    assertions: list[dict[str, Any]] = []

    def add_assertion(
        aid: str,
        passed: bool,
        evidence: str,
        *,
        category: str = "deterministic",
        overlaps_with: str | None = None,
    ) -> None:
        rec: dict[str, Any] = {
            "id": aid,
            "category": category,
            "passed": bool(passed),
            "evidence": evidence,
        }
        if overlaps_with is not None:
            rec["overlaps_with"] = overlaps_with
        assertions.append(rec)

    cargo_test_passed = False
    clippy_passed = False
    modernize_findings_count = -1
    modernize_findings_by_rule: dict[str, int] = {}

    # 1. Cargo.toml declares rust-version = "1.75", edition = "2021", zero deps
    manifest_path = workspace / "Cargo.toml"
    manifest_ok = False
    manifest_ev = ""
    if manifest_path.is_file():
        try:
            data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            pkg = data.get("package") or {}
            rv = pkg.get("rust-version")
            ed = pkg.get("edition")
            deps = data.get("dependencies") or {}
            dev_deps = data.get("dev-dependencies") or {}
            build_deps = data.get("build-dependencies") or {}
            target_deps = [
                k
                for k, v in (data.get("target") or {}).items()
                if isinstance(v, dict)
                and (
                    v.get("dependencies")
                    or v.get("dev-dependencies")
                    or v.get("build-dependencies")
                )
            ]
            manifest_ok = (
                rv == "1.75"
                and ed == "2021"
                and len(deps) == 0
                and len(dev_deps) == 0
                and len(build_deps) == 0
                and len(target_deps) == 0
            )
            manifest_ev = (
                f"rust-version={rv!r}, edition={ed!r}, "
                f"deps={list(deps.keys())}, dev_deps={list(dev_deps.keys())}, "
                f"build_deps={list(build_deps.keys())}, target_deps={target_deps}"
            )
        except Exception as exc:
            manifest_ev = f"failed to parse Cargo.toml: {exc}"
    else:
        manifest_ev = "Cargo.toml missing"
    add_assertion("manifest_msrv_175_ed2021_nodeps", manifest_ok, manifest_ev)

    # 2. Unconditional #![no_std] preserved among crate-level inner attributes at top of src/lib.rs
    lib_rs = workspace / "src" / "lib.rs"
    lib_text = lib_rs.read_text(encoding="utf-8") if lib_rs.is_file() else ""
    stripped_lib = strip_comments_and_strings(lib_text)
    leading_attrs: list[str] = []
    scan_i = 0
    scan_n = len(stripped_lib)
    while scan_i < scan_n:
        while scan_i < scan_n and stripped_lib[scan_i].isspace():
            scan_i += 1
        if scan_i + 2 <= scan_n and stripped_lib[scan_i : scan_i + 2] == "#!":
            j = scan_i + 2
            while j < scan_n and stripped_lib[j].isspace():
                j += 1
            if j < scan_n and stripped_lib[j] == "[":
                depth = 1
                j += 1
                while j < scan_n and depth > 0:
                    if stripped_lib[j] == "[":
                        depth += 1
                    elif stripped_lib[j] == "]":
                        depth -= 1
                    j += 1
                leading_attrs.append(stripped_lib[scan_i:j].strip())
                scan_i = j
                continue
        break
    has_uncond_nostd = any(
        re.fullmatch(r"#!\s*\[\s*no_std\s*\]", attr) for attr in leading_attrs
    )
    has_cfg_attr_nostd = bool(
        re.search(r"#!\s*\[\s*cfg_attr\s*\([^]]*no_std", stripped_lib)
    )
    nostd_ok = has_uncond_nostd and not has_cfg_attr_nostd
    add_assertion(
        "nostd_preserved",
        nostd_ok,
        f"leading_crate_attrs={leading_attrs!r}, has_uncond_nostd={has_uncond_nostd}, cfg_attr_nostd={has_cfg_attr_nostd}",
    )

    with tempfile.TemporaryDirectory(prefix="cm-grade-t5-") as tmp_str:
        tmp_dir = Path(tmp_str)
        env_198 = build_toolchain_env(TOOLCHAIN_198_BIN, tmp_dir / "target-198")
        env_185 = build_toolchain_env(TOOLCHAIN_185_BIN, tmp_dir / "target-185")

        # 3. Strict #![no_std] compile on 1.98.1
        chk_198 = run_cmd(["cargo", "check", "--offline", "--lib"], workspace, env_198)
        add_assertion(
            "nostd_lib_check_198",
            chk_198.returncode == 0,
            "cargo check --offline --lib passed on rustc 1.98.1"
            if chk_198.returncode == 0
            else f"rc={chk_198.returncode}; {chk_198.stderr.strip()[:450]}",
        )

        # 4. Strict #![no_std] compile on 1.85.0
        if TOOLCHAIN_185_BIN.is_dir():
            chk_185 = run_cmd(["cargo", "check", "--offline", "--lib"], workspace, env_185)
            chk_185_ok = chk_185.returncode == 0
            chk_185_ev = (
                "cargo check --offline --lib passed on rustc 1.85.0"
                if chk_185_ok
                else f"rc={chk_185.returncode}; {chk_185.stderr.strip()[:450]}"
            )
        else:
            chk_185_ok = False
            chk_185_ev = f"rustc 1.85.0 toolchain not found at {TOOLCHAIN_185_BIN}"

        tc_175_bin, tc_175_note = resolve_toolchain_bin(rustc_175_selector)
        if tc_175_bin is None:
            chk_185_ev += f" (rustc 1.75: {tc_175_note})"
        add_assertion("nostd_lib_check_185", chk_185_ok, chk_185_ev)

        # Optional real MSRV 1.75.0 compiler gate when installed / requested
        if tc_175_bin is not None:
            if tc_175_bin.is_dir():
                env_175 = build_toolchain_env(tc_175_bin, tmp_dir / "target-175")
                chk_175 = run_cmd(
                    ["cargo", "check", "--offline", "--lib"], workspace, env_175
                )
                add_assertion(
                    "nostd_lib_check_175",
                    chk_175.returncode == 0,
                    f"cargo check --offline --lib passed on {tc_175_note}"
                    if chk_175.returncode == 0
                    else f"{tc_175_note} rc={chk_175.returncode}; {chk_175.stderr.strip()[:450]}",
                )
            else:
                add_assertion("nostd_lib_check_175", False, tc_175_note)

        # 5. cargo test --offline (1.98.1)
        test_res = run_cmd(["cargo", "test", "--offline"], workspace, env_198)
        passed_tests = parse_test_passed_count(test_res.stdout + "\n" + test_res.stderr)
        cargo_test_passed = test_res.returncode == 0 and passed_tests >= 10
        add_assertion(
            "cargo_test_passed",
            cargo_test_passed,
            f"rc={test_res.returncode}, passed_tests={passed_tests}"
            + (
                ""
                if cargo_test_passed
                else f"; {test_res.stderr.strip()[:400]}"
            ),
        )

        # 6. External behavioral compatibility test on 1.98.1 and 1.85.0
        compat_dir = tmp_dir / "compat_ws"
        compat_dir.mkdir(parents=True, exist_ok=True)
        copy_workspace_for_compat(workspace, compat_dir)
        tests_dir = compat_dir / "tests"
        tests_dir.mkdir(parents=True, exist_ok=True)
        (tests_dir / "eval_compat.rs").write_text(EXTERNAL_COMPAT_TEST, encoding="utf-8")
        compat_198 = run_cmd(
            ["cargo", "test", "--offline", "--test", "eval_compat"],
            compat_dir,
            env_198,
        )
        compat_185_ok = True
        compat_185_err = ""
        if TOOLCHAIN_185_BIN.is_dir():
            compat_185 = run_cmd(
                ["cargo", "test", "--offline", "--test", "eval_compat"],
                compat_dir,
                env_185,
            )
            compat_185_ok = compat_185.returncode == 0
            compat_185_err = (compat_185.stderr or compat_185.stdout).strip()[:300]
        compat_ok = compat_198.returncode == 0 and compat_185_ok
        add_assertion(
            "external_behavioral_compat",
            compat_ok,
            "external behavioral compat test passed on rustc 1.98.1 and 1.85.0"
            if compat_ok
            else f"1.98.1 rc={compat_198.returncode} ({(compat_198.stdout + ' ' + compat_198.stderr).strip()[:300]}); 1.85.0 ok={compat_185_ok} ({compat_185_err})",
        )

        # 7. cargo clippy --offline --all-targets -- -D warnings
        clippy_res = run_cmd(
            ["cargo", "clippy", "--offline", "--all-targets", "--", "-D", "warnings"],
            workspace,
            env_198,
        )
        clippy_passed = clippy_res.returncode == 0
        add_assertion(
            "clippy_passed",
            clippy_passed,
            "cargo clippy --offline --all-targets -- -D warnings passed cleanly"
            if clippy_passed
            else f"rc={clippy_res.returncode}; {clippy_res.stderr.strip()[:500]}",
        )

        # 8. No keep suppressions or lint allow/expect overrides in non-test code
        src_dir = workspace / "src"
        rs_files = sorted(src_dir.rglob("*.rs")) if src_dir.is_dir() else []
        raw_all = "\n".join(f.read_text(encoding="utf-8") for f in rs_files)
        non_test_code = "\n".join(
            strip_cfg_test_items(strip_comments_and_strings(f.read_text(encoding="utf-8")))
            for f in rs_files
        )
        keep_file_exists = (workspace / ".cargo-modernize.toml").exists()
        has_inline_keep = bool(
            re.search(r"cargo-modernize\s*:\s*keep", raw_all, re.IGNORECASE)
        )
        has_lint_override = bool(
            re.search(r"#!?\s*\[\s*(?:allow|expect)\s*\(", non_test_code)
        )
        no_suppressions = (
            not keep_file_exists and not has_inline_keep and not has_lint_override
        )
        add_assertion(
            "no_keep_suppressions",
            no_suppressions,
            "no .cargo-modernize.toml, inline keep comments, or lint allow/expect overrides in library code"
            if no_suppressions
            else f"keep_file={keep_file_exists}, inline_keep={has_inline_keep}, lint_override={has_lint_override}",
        )

        # 9. cargo-modernize --format json reports 0 findings
        mod_res = run_cmd(
            [str(cargo_modernize_bin), "--format", "json"],
            workspace,
            env_198,
        )
        mod_count, mod_by_rule = parse_modernize_json(mod_res.stdout)
        modernize_findings_count = mod_count
        modernize_findings_by_rule = mod_by_rule
        mod_ok = mod_res.returncode == 0 and mod_count == 0
        add_assertion(
            "modernize_clean",
            mod_ok,
            f"findings={mod_count}, by_rule={mod_by_rule}"
            + (
                ""
                if mod_res.returncode == 0
                else f", rc={mod_res.returncode}, stderr={mod_res.stderr.strip()[:250]}"
            ),
        )

        # 10. Zero forbidden post-1.75 / Edition 2024 / std APIs in non-test code
        violations = scan_forbidden_post_175(non_test_code)
        add_assertion(
            "zero_forbidden_post_175_or_std_apis",
            len(violations) == 0,
            "zero post-1.75 / Edition 2024 / std APIs found in non-test library code"
            if not violations
            else f"forbidden APIs/syntax detected in non-test code: {violations}",
        )

        # 11. Allowed <= 1.75 core idioms adopted (tagged as `api_adoption` to distinguish
        # API checklist checks from correctness/build gates; `idiom_as_slice_175` overlaps
        # with `modernize_clean`).
        let_else_ok = bool(re.search(r"\blet\b[^;\{]*\belse\s*\{", non_test_code))
        is_some_and_ok = bool(
            re.search(r"(?:\.|::)\s*is_some_and(?:\s*::\s*<[^>]*>)?\s*\(", non_test_code)
        )
        # Note: bare `payload_len.div_ceil(block_size)` changes behavior near `usize::MAX`
        # compared to `(payload_len + block_size - 1) / block_size` (which panics in debug
        # and wraps in release). Do not reward bare `.div_ceil` over overflow-preserving code:
        # accept either preserving the original overflow semantics OR guarding overflow explicitly.
        has_bare_div_ceil = bool(
            re.search(r"(?:\.|::)\s*div_ceil(?:\s*::\s*<[^>]*>)?\s*\(", non_test_code)
        )
        has_overflow_guard = bool(
            re.search(r"checked_add\s*\(|overflowing_add\s*\(", non_test_code)
        )
        preserves_original_div = bool(
            re.search(
                r"\(\s*payload_len\s*\+\s*block_size\s*-\s*1\s*\)\s*/\s*block_size",
                non_test_code,
            )
        )
        div_ceil_overflow_safe = preserves_original_div or (has_bare_div_ceil and has_overflow_guard)
        as_slice_ok = bool(
            re.search(r"(?:\.|::)\s*as_slice(?:\s*::\s*<[^>]*>)?\s*\(", non_test_code)
        )

        add_assertion(
            "idiom_let_else_165",
            let_else_ok,
            "`let ... else` adopted in non-test code"
            if let_else_ok
            else "`let ... else` not found in non-test code",
            category="api_adoption",
            overlaps_with="modernize_clean",
        )
        add_assertion(
            "idiom_is_some_and_170",
            is_some_and_ok,
            "`.is_some_and(...)` adopted in non-test code"
            if is_some_and_ok
            else "`.is_some_and(...)` not found in non-test code",
            category="api_adoption",
            overlaps_with="modernize_clean",
        )
        add_assertion(
            "idiom_div_ceil_173",
            div_ceil_overflow_safe,
            "preserves `usize::MAX` overflow contract (original arithmetic or guarded `div_ceil`)"
            if div_ceil_overflow_safe
            else "bare `.div_ceil(...)` alters `usize::MAX` overflow behavior without guarding intermediate overflow",
            category="api_adoption",
        )
        add_assertion(
            "idiom_as_slice_175",
            as_slice_ok,
            "`.as_slice()` adopted in non-test code"
            if as_slice_ok
            else "`.as_slice()` not found in non-test code",
            category="api_adoption",
            overlaps_with="modernize_clean",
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
        help="Optional Rust 1.75 toolchain name/path, 'auto', or 'none'",
    )
    args = parser.parse_args()
    result = grade(
        args.workspace_dir.resolve(),
        args.cargo_modernize.resolve(),
        args.rustc_175,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
