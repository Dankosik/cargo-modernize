#!/usr/bin/env python3
"""Deterministic grader for Task 06: 06-v02-modernization-and-autofix."""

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

TASK_ID = "06-v02-modernization-and-autofix"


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


API_COMPAT_TEST = r'''
use std::future;
use std::hash::RandomState;
use stream_util::{
    collect_reversed_bytes, concat_chunks, decode_label, deterministic_fingerprint,
    frame_capacity_bytes, poll_once, seeded_hash, split_optional_pair, sum_slice_checked,
};

#[test]
fn api_signatures_and_behavior() {
    let f_decode: fn(&[u8]) -> Result<&str, std::str::Utf8Error> = decode_label;
    let f_fp: fn(&str, &[u8]) -> u64 = deterministic_fingerprint;
    let f_seed: fn(&RandomState, &str) -> u64 = seeded_hash;
    let f_sum: fn(&[i64]) -> i64 = sum_slice_checked;
    let f_rev: fn(&[u8]) -> Vec<u8> = collect_reversed_bytes;
    let f_cap: fn(usize, usize, usize) -> usize = frame_capacity_bytes;

    assert_eq!(f_decode(b"hello-198").unwrap(), "hello-198");
    assert!(f_decode(&[0xff]).is_err());

    assert_eq!(f_fp("tag", b"data"), f_fp("tag", b"data"));
    let rs = RandomState::new();
    assert_eq!(f_seed(&rs, "alpha"), f_seed(&rs, "alpha"));

    assert_eq!(split_optional_pair(Some((1_u8, "ok"))), (Some(1_u8), Some("ok")));
    assert_eq!(split_optional_pair::<u8, &str>(None), (None, None));

    assert_eq!(f_sum(&[10, 20, -5]), 25);
    assert_eq!(f_sum(&[]), 0);

    assert_eq!(f_rev(&[1, 2, 3, 4]), vec![4, 3, 2, 1]);
    assert_eq!(f_rev(&[]), Vec::<u8>::new());

    assert_eq!(poll_once(future::ready(7_u64)), Some(7));
    assert_eq!(poll_once(future::pending::<u64>()), None);

    assert_eq!(f_cap(3, 64, 8), 200);

    let a = [b"foo".as_slice(), b"bar".as_slice()];
    let b = [b"baz".as_slice()];
    assert_eq!(concat_chunks(a, b), b"foobarbaz");
}

#[test]
#[should_panic]
fn api_frame_capacity_overflow_panics() {
    let _ = frame_capacity_bytes(usize::MAX, 2, 0);
}

#[test]
#[should_panic]
fn api_sum_slice_overflow_panics() {
    let _ = sum_slice_checked(&[i64::MAX, 1]);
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


def _consume_rust_string_or_char(src: str, i: int) -> tuple[int, str] | None:
    n = len(src)
    ch = src[i]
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
    if ch == "'" or (ch == "b" and i + 1 < n and src[i + 1] == "'"):
        q = i + (1 if ch == "b" else 0)
        if q + 2 < n and src[q + 1] == "\\":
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
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" ")
            continue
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
            out.append(('""' if kind == "str" else "''") if strip_strings else src[i:end])
            i = end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_cfg_test_blocks(code: str) -> str:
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


def collect_src_rs(workspace: Path) -> str:
    src_dir = workspace / "src"
    if not src_dir.is_dir():
        return ""
    return "\n".join(
        p.read_text(encoding="utf-8", errors="replace")
        for p in sorted(src_dir.rglob("*.rs"))
    )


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

    def add(aid: str, passed: bool, evidence: str, *, category: str = "deterministic") -> None:
        assertions.append(
            {
                "id": aid,
                "category": category,
                "passed": bool(passed),
                "evidence": evidence,
            }
        )

    # 1. Cargo.toml: rust-version = "1.98", edition = "2024", zero external dependencies
    cargo_toml_path = workspace / "Cargo.toml"
    manifest_ok = False
    manifest_ev = "Cargo.toml missing"
    if cargo_toml_path.is_file():
        manifest = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
        pkg = manifest.get("package") or {}
        rv = pkg.get("rust-version")
        ed = pkg.get("edition")
        deps: list[str] = []
        for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps.extend((manifest.get(sec) or {}).keys())
        for tbl in (manifest.get("target") or {}).values():
            if isinstance(tbl, dict):
                for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                    deps.extend((tbl.get(sec) or {}).keys())
        manifest_ok = rv == "1.98" and ed == "2024" and len(deps) == 0
        manifest_ev = f"rust-version={rv!r}, edition={ed!r}, deps={deps}"
    add("manifest_198_ed2024_nodeps", manifest_ok, manifest_ev)

    cargo_test_passed = False
    clippy_passed = False
    mod_count = -1
    mod_by_rule: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="cm-grade-t6-") as tmp_root:
        target_dir = os.path.join(tmp_root, "target")
        env = build_env(target_dir)

        work_dir = Path(tmp_root) / "work"
        shutil.copytree(
            workspace,
            work_dir,
            ignore=shutil.ignore_patterns("target", ".git", ".claude", ".agents"),
        )

        # 2. Agent cargo test --offline (>= 8 unit tests)
        test_proc = run_cmd(["cargo", "test", "--offline"], cwd=work_dir, env=env)
        combined_test_out = test_proc.stdout + "\n" + test_proc.stderr
        num_passed = parse_cargo_test_passed_count(combined_test_out)
        cargo_test_passed = test_proc.returncode == 0
        add(
            "cargo_test_passed",
            cargo_test_passed and num_passed >= 8,
            f"exit={test_proc.returncode}, unit_tests_passed={num_passed}"
            + ("" if cargo_test_passed else f"; stderr: {test_proc.stderr.strip()[:240]}"),
        )

        # 3. External API compatibility & overflow test suite
        copy_dir = Path(tmp_root) / "crate_copy"
        shutil.copytree(work_dir, copy_dir)
        tests_dir = copy_dir / "tests"
        tests_dir.mkdir(exist_ok=True)
        (tests_dir / "_cm_eval_compat.rs").write_text(API_COMPAT_TEST, encoding="utf-8")
        compat_proc = run_cmd(
            ["cargo", "test", "--offline", "--test", "_cm_eval_compat"],
            cwd=copy_dir,
            env=env,
        )
        compat_out = compat_proc.stdout + "\n" + compat_proc.stderr
        compat_cnt = parse_cargo_test_passed_count(compat_out)
        add(
            "api_compat_tests",
            compat_proc.returncode == 0 and compat_cnt >= 3,
            f"exit={compat_proc.returncode}, compat_tests_passed={compat_cnt}"
            + ("" if compat_proc.returncode == 0 else f"; output: {compat_out.strip()[-300:]}"),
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

        # 5. cargo-modernize 0 findings (no .cargo-modernize.toml or inline keep)
        mod_cfg_files = [
            str(p.relative_to(work_dir)) for p in work_dir.rglob(".cargo-modernize.toml")
        ]
        cm_bin = (
            str(Path(args.cargo_modernize).resolve())
            if (os.sep in args.cargo_modernize or Path(args.cargo_modernize).exists())
            else args.cargo_modernize
        )
        mod_count, mod_by_rule, keep_cnt, mod_err = run_modernize(work_dir, cm_bin, env)
        add(
            "modernize_zero_findings",
            mod_count == 0 and keep_cnt == 0 and not mod_cfg_files and not mod_err,
            mod_err
            or f"findings={mod_count}, by_rule={mod_by_rule}, suppressed_by_keep={keep_cnt}, config_files={mod_cfg_files}",
        )

    # 6-12. API-adoption checks in production code (tagged `api_adoption` to distinguish
    # target-API adoption from build/test correctness and independent qualitative clarity).
    raw_src = collect_src_rs(workspace)
    code_no_strings = strip_rust_comments(raw_src, strip_strings=True)
    prod = strip_cfg_test_blocks(code_no_strings)

    # 6. inherent str::from_utf8 (not std::str::from_utf8 / core::str::from_utf8)
    has_inherent_utf8 = bool(re.search(r"(?<![:\w])str\s*::\s*from_utf8\s*\(", prod))
    has_old_utf8 = bool(re.search(r"\b(?:std|core)\s*::\s*str\s*::\s*from_utf8\s*\(", prod))
    add(
        "idiom_str_from_utf8",
        has_inherent_utf8 and not has_old_utf8,
        f"inherent_str_from_utf8={has_inherent_utf8}, old_qualified={has_old_utf8}",
        category="api_adoption",
    )

    # 7. std::hash::{DefaultHasher, RandomState} (not std::collections::hash_map)
    has_std_hash = bool(re.search(r"\bstd\s*::\s*hash\s*::", prod)) and (
        bool(re.search(r"\bDefaultHasher\b", prod)) and bool(re.search(r"\bRandomState\b", prod))
    )
    has_old_hash_map = bool(re.search(r"\bcollections\s*::\s*hash_map\b", prod))
    add(
        "idiom_std_hash_exports",
        has_std_hash and not has_old_hash_map,
        f"std_hash_exports={has_std_hash}, old_hash_map_path={has_old_hash_map}",
        category="api_adoption",
    )

    # 8. Option::unzip
    has_unzip = bool(re.search(r"(?:\.|::)\s*unzip\s*\(", prod))
    add(
        "idiom_option_unzip",
        has_unzip,
        "found `.unzip()` in production code" if has_unzip else "`Option::unzip` not found in production code",
        category="api_adoption",
    )

    # 9. slice::split_off_first and split_off_last
    has_sof = bool(re.search(r"(?:\.|::)\s*split_off_first\s*\(", prod))
    has_sol = bool(re.search(r"(?:\.|::)\s*split_off_last\s*\(", prod))
    add(
        "idiom_slice_split_off",
        has_sof and has_sol,
        f"split_off_first={has_sof}, split_off_last={has_sol}",
        category="api_adoption",
    )

    # 10. std::pin::pin! / core::pin::pin! (and zero unsafe)
    has_pin_macro = bool(re.search(r"\bpin\s*!", prod))
    has_unsafe = bool(re.search(r"\bunsafe\b", prod))
    add(
        "idiom_pin_macro",
        has_pin_macro and not has_unsafe,
        f"pin_macro={has_pin_macro}, unsafe_present={has_unsafe}",
        category="api_adoption",
    )

    # 11. int-strict-ops (strict_add and strict_mul, no checked_*.unwrap())
    has_strict_add = bool(re.search(r"\.\s*strict_add\s*\(", prod))
    has_strict_mul = bool(re.search(r"\.\s*strict_mul\s*\(", prod))
    has_checked_unwrap = bool(re.search(r"\.\s*checked_(?:add|mul)\s*\([^)]*\)\s*\.\s*unwrap\s*\(", prod))
    add(
        "idiom_int_strict_ops",
        has_strict_add and has_strict_mul and not has_checked_unwrap,
        f"strict_add={has_strict_add}, strict_mul={has_strict_mul}, checked_unwrap_remaining={has_checked_unwrap}",
        category="api_adoption",
    )

    # 12. iter::chain(a, b)
    has_qual_chain = bool(re.search(r"\b(?:(?:core|std)\s*::\s*)?iter\s*::\s*chain\s*\(", prod))
    has_imp_chain = bool(
        re.search(r"\buse\b[^;]*\biter\s*::[^;]*(?:\bchain\b|\*)", prod)
        and re.search(r"(?<!\.)\bchain\s*\(", prod)
    )
    add(
        "idiom_iter_chain_fn",
        has_qual_chain or has_imp_chain,
        f"qualified_iter_chain={has_qual_chain}, imported_chain={has_imp_chain}",
        category="api_adoption",
    )

    # 13. CI workflow modernized to CARGO_BUILD_WARNINGS=deny or .cargo/config.toml [build] warnings = "deny"
    ci_path = workspace / ".github" / "workflows" / "ci.yml"
    ci_text = ci_path.read_text(encoding="utf-8", errors="replace") if ci_path.is_file() else ""
    cfg_path = workspace / ".cargo" / "config.toml"
    cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace") if cfg_path.is_file() else ""
    has_new_warn = bool(
        re.search(r"CARGO_BUILD_WARNINGS\s*[:=]\s*['\"]?deny['\"]?", ci_text)
        or (re.search(r"\[build\]", cfg_text) and re.search(r'warnings\s*=\s*"deny"', cfg_text))
    )
    has_old_warn = bool(
        re.search(r"RUSTDOCFLAGS.*-D\s*warnings|cargo\s+clippy[^\n]*--\s+-D\s*warnings", ci_text)
    )
    add(
        "ci_build_warnings_modernized",
        has_new_warn and not has_old_warn,
        f"modern_build_warnings={has_new_warn}, legacy_flags_remaining={has_old_warn}",
        category="api_adoption",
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
