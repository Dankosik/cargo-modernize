#!/usr/bin/env python3
"""Deterministic grader for Task 03: 03-c4-type-wall-refactor."""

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

TASK_ID = "03-c4-type-wall-refactor"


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
use std::collections::HashMap;
use std::fmt::Debug;
use frame_cache::{
    ByteSpan, CacheEntry, FrameCache, FrameRecord, decode_be_u32_frames,
    drain_expired_entries, drain_expired_frames, pack_frame_header,
};

fn assert_copy_traits<T: Copy + Clone + Debug + PartialEq + Eq>() {}

#[test]
fn api_semver_and_behavior() {
    assert_copy_traits::<ByteSpan>();

    // Exact public function signatures
    let f_drain_frames: fn(&mut Vec<FrameRecord>, u64) -> Vec<FrameRecord> = drain_expired_frames;
    let f_drain_entries: fn(&mut HashMap<String, CacheEntry>, u64) -> Vec<(String, CacheEntry)> =
        drain_expired_entries;
    let f_decode: fn(&[u8]) -> (Vec<u32>, &[u8]) = decode_be_u32_frames;
    let f_pack: fn(u8, u8, u8, u8, u32, u32, u32, u32) -> [u8; 20] = pack_frame_header;

    // FrameCache
    let cache = FrameCache::new();
    assert_eq!(
        cache.upsert_and_snapshot(
            "a".into(),
            CacheEntry {
                payload_len: 50,
                expires_at_ms: 100,
            }
        ),
        (1, 50)
    );
    assert_eq!(
        cache.upsert_and_snapshot(
            "a".into(),
            CacheEntry {
                payload_len: 75,
                expires_at_ms: 200,
            }
        ),
        (1, 75)
    );
    assert_eq!(
        cache.upsert_and_snapshot(
            "b".into(),
            CacheEntry {
                payload_len: 25,
                expires_at_ms: 300,
            }
        ),
        (2, 100)
    );

    // drain_expired_frames
    let mut frames = vec![
        FrameRecord { id: 10, payload_len: 1, expires_at_ms: 5 },
        FrameRecord { id: 20, payload_len: 2, expires_at_ms: 15 },
        FrameRecord { id: 30, payload_len: 3, expires_at_ms: 10 },
    ];
    let out = f_drain_frames(&mut frames, 10);
    assert_eq!(out.iter().map(|f| f.id).collect::<Vec<_>>(), vec![10, 30]);
    assert_eq!(frames.iter().map(|f| f.id).collect::<Vec<_>>(), vec![20]);

    // drain_expired_entries
    let mut map = HashMap::new();
    map.insert("k1".into(), CacheEntry { payload_len: 1, expires_at_ms: 10 });
    map.insert("k2".into(), CacheEntry { payload_len: 2, expires_at_ms: 20 });
    let removed = f_drain_entries(&mut map, 10);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].0, "k1");
    assert_eq!(map.len(), 1);
    assert!(map.contains_key("k2"));

    // decode_be_u32_frames
    let (words, rem) = f_decode(&[0, 0, 1, 0, 0xAB, 0xCD, 0xEF]);
    assert_eq!(words, vec![256]);
    assert_eq!(rem, &[0xAB, 0xCD, 0xEF]);

    // ByteSpan
    let s = ByteSpan::new(3, 9);
    let s_copy = s;
    assert_eq!(s, s_copy);
    assert_eq!(s.start(), 3);
    assert_eq!(s.end(), 9);
    assert_eq!(s.len(), 6);
    assert!(!s.is_empty());
    assert!(ByteSpan::new(5, 5).is_empty());
    assert!(ByteSpan::new(9, 4).is_empty());
    assert_eq!(ByteSpan::new(9, 4).len(), 0);

    // pack_frame_header
    let hdr = f_pack(2, 1, 4, 0, 99, 100, 200, 0x1122_3344);
    assert_eq!(&hdr[0..4], &[2, 1, 4, 0]);
    assert_eq!(&hdr[16..20], &[0x11, 0x22, 0x33, 0x44]);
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
    """Strip Rust line/doc/nested-block comments while respecting strings and char literals."""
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


def extract_item_body(code: str, pattern: str) -> str:
    """Return the item body matching `pattern`, stopping at `;` for tuple/unit items or balanced `{...}`."""
    m = re.search(pattern, code)
    if not m:
        return ""
    n = len(code)
    j = m.end()
    while j < n:
        lit = _consume_rust_string_or_char(code, j)
        if lit is not None:
            j = lit[0]
            continue
        if code[j] == ";":
            return code[m.start() : j + 1]
        if code[j] == "{":
            break
        j += 1
    if j >= n:
        return ""
    depth = 1
    k = j + 1
    while k < n and depth > 0:
        lit = _consume_rust_string_or_char(code, k)
        if lit is not None:
            k = lit[0]
            continue
        if code[k] == "{":
            depth += 1
        elif code[k] == "}":
            depth -= 1
        k += 1
    return code[m.start() : k]


def _extract_string_literal_value(src: str, i: int) -> tuple[str, int] | None:
    """If a Rust regular or raw string literal starts at `i`, return `(inner_text, end_idx)`."""
    n = len(src)
    if i >= n:
        return None
    if src[i] == '"':
        j = i + 1
        chars: list[str] = []
        while j < n:
            if src[j] == "\\":
                if j + 1 < n:
                    chars.append(src[j : j + 2])
                j += 2
                continue
            if src[j] == '"':
                return "".join(chars), j + 1
            chars.append(src[j])
            j += 1
        return None
    if src[i] == "r":
        j = i + 1
        hashes = 0
        while j < n and src[j] == "#":
            hashes += 1
            j += 1
        if j < n and src[j] == '"':
            j += 1
            end_marker = '"' + ("#" * hashes)
            pos = src.find(end_marker, j)
            if pos != -1:
                return src[j:pos], pos + len(end_marker)
    return None


def find_expect_attr_with_reason(prod_code: str) -> tuple[bool, str]:
    """Parse `#[expect(...)]` / `#![expect(...)]` with bracket & raw-string awareness and verify non-empty `reason = "..."`."""
    n = len(prod_code)
    for m in re.finditer(r"#\s*!?\s*\[\s*expect\s*\(", prod_code):
        # Scan balanced parens inside `expect(...)` skipping strings/chars
        j = m.end()
        paren_depth = 1
        while j < n and paren_depth > 0:
            lit = _consume_rust_string_or_char(prod_code, j)
            if lit is not None:
                j = lit[0]
                continue
            if prod_code[j] == "(":
                paren_depth += 1
            elif prod_code[j] == ")":
                paren_depth -= 1
            j += 1
        if paren_depth != 0:
            continue
        inner = prod_code[m.end() : j - 1]
        # Scan `inner` outside strings for `reason = <non-empty string>`
        k = 0
        inner_n = len(inner)
        while k < inner_n:
            lit = _consume_rust_string_or_char(inner, k)
            if lit is not None:
                k = lit[0]
                continue
            rm = re.match(r"\breason\s*=\s*", inner[k:])
            if rm and (k == 0 or not (inner[k - 1].isalnum() or inner[k - 1] == "_")):
                val_res = _extract_string_literal_value(inner, k + rm.end())
                if val_res is not None and val_res[0].strip():
                    return True, f"found #[expect(..., reason = {val_res[0]!r})]"
            k += 1
    return False, "no `#[expect(..., reason = \"...\")]` with non-empty reason found"


def check_core_range_in_bytespan(prod_no_strings: str, span_struct: str) -> tuple[bool, str]:
    """Accept qualified, imported, glob-imported, module-aliased, or type-aliased core/std::range::Range in ByteSpan."""
    if not span_struct:
        return False, "struct ByteSpan not found"

    # 1. Directly qualified in ByteSpan: `core::range::Range` / `std::range::Range`
    if re.search(r"\b(?:core|std)\s*::\s*range\s*::\s*Range\b", span_struct):
        return True, "qualified (core|std)::range::Range in ByteSpan"

    # Collect valid identifiers / qualified paths referring to `(core|std)::range::Range`
    range_type_names: set[str] = set()
    range_mod_names: set[str] = set()

    for um in re.finditer(r"\buse\b([^;]+);", prod_no_strings):
        stmt = um.group(1)
        if not re.search(r"\brange\b", stmt):
            continue
        # Ensure we don't accidentally match `ops::Range` without `range` module
        if re.search(r"\bops\s*::\s*Range\b", stmt) and not re.search(r"\brange\s*::", stmt):
            continue
        # Module alias: `use core::range as copy_range;` or `use core::{..., range as copy_range}`
        for ma in re.finditer(r"\brange\s+as\s+(\w+)", stmt):
            range_mod_names.add(ma.group(1))
        # Direct module import: `use core::range;` or `use core::range::{self, ...}`
        if re.search(r"(?:::|\{[^}]*)\brange\s*(?:$|\}|,|::\s*\{\s*self\b)", stmt):
            range_mod_names.add("range")
        # Item alias: `use core::range::Range as CopyRange;` or `{Range as CopyRange}`
        for ia in re.finditer(r"\brange\s*::[^;]*\bRange\s+as\s+(\w+)", stmt):
            range_type_names.add(ia.group(1))
        # Direct or glob item import: `use core::range::Range`, `use core::range::{..., Range}`, `use core::range::*`
        if re.search(r"\brange\s*::\s*(?:\*|\{[^}]*(?:\bRange\b(?!\s+as\b)|\*)[^}]*\}|Range\b(?!\s+as\b))", stmt):
            range_type_names.add("Range")

    # Collect Rust `type` aliases backed by `core/std::range::Range` or an imported range alias
    type_aliases: set[str] = set()
    for tm in re.finditer(r"\btype\s+(\w+)\s*(?:<[^>]*>)?\s*=\s*([^;]+);", prod_no_strings):
        alias_name, rhs = tm.group(1), tm.group(2)
        if re.search(r"\bops\s*::\s*Range\b", rhs):
            continue
        if re.search(r"\b(?:core|std)\s*::\s*range\s*::\s*Range\b", rhs):
            type_aliases.add(alias_name)
        elif any(re.search(rf"\b{re.escape(mod)}\s*::\s*Range\b", rhs) for mod in range_mod_names):
            type_aliases.add(alias_name)
        elif any(re.search(rf"\b{re.escape(tn)}\b", rhs) for tn in range_type_names):
            type_aliases.add(alias_name)

    # Now check `span_struct` (rejecting explicit `ops::Range`)
    if re.search(r"\bops\s*::\s*Range\b", span_struct):
        return False, "ByteSpan references `ops::Range`"

    for mod in sorted(range_mod_names):
        if re.search(rf"\b{re.escape(mod)}\s*::\s*Range\b", span_struct):
            return True, f"module-imported `{mod}::Range` in ByteSpan"

    for tn in sorted(range_type_names):
        if re.search(rf"\b{re.escape(tn)}\s*<", span_struct):
            return True, f"imported `{tn}<...>` in ByteSpan"

    for ta in sorted(type_aliases):
        if re.search(rf"\b{re.escape(ta)}\b", span_struct):
            return True, f"type alias `{ta}` -> (core|std)::range::Range in ByteSpan"

    return False, f"no (core|std)::range::Range reference found in ByteSpan (mods={sorted(range_mod_names)}, types={sorted(range_type_names)}, aliases={sorted(type_aliases)})"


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
    return "\n".join(
        p.read_text(encoding="utf-8", errors="replace") for p in sorted(src_dir.rglob("*.rs"))
    )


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
    return sum(int(m.group(1)) for m in re.finditer(r"test result:\s+ok\.\s+(\d+)\s+passed;", output))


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

    with tempfile.TemporaryDirectory(prefix="cm-grade-t3-") as tmp_root:
        target_dir = os.path.join(tmp_root, "target")
        env = build_env(target_dir)

        work_dir = Path(tmp_root) / "work"
        shutil.copytree(
            workspace,
            work_dir,
            ignore=shutil.ignore_patterns("target", ".git", ".claude", ".agents"),
        )

        # 2. cargo test --offline
        test_proc = run_cmd(["cargo", "test", "--offline"], cwd=work_dir, env=env)
        test_out = test_proc.stdout + "\n" + test_proc.stderr
        num_passed = parse_cargo_test_passed_count(test_out)
        cargo_test_passed = test_proc.returncode == 0
        add(
            "cargo_test_passed",
            cargo_test_passed and num_passed >= 6,
            f"exit={test_proc.returncode}, unit_tests_passed={num_passed}"
            + ("" if cargo_test_passed else f"; stderr: {test_proc.stderr.strip()[:240]}"),
        )

        # 3. External API / SemVer compatibility test
        copy_dir = Path(tmp_root) / "api_copy"
        shutil.copytree(work_dir, copy_dir)
        tests_dir = copy_dir / "tests"
        tests_dir.mkdir(exist_ok=True)
        (tests_dir / "_cm_api_compat.rs").write_text(API_COMPAT_TEST, encoding="utf-8")
        compat_proc = run_cmd(
            ["cargo", "test", "--offline", "--test", "_cm_api_compat"],
            cwd=copy_dir,
            env=env,
        )
        compat_out = compat_proc.stdout + "\n" + compat_proc.stderr
        compat_cnt = parse_cargo_test_passed_count(compat_out)
        add(
            "api_compat_tests",
            compat_proc.returncode == 0 and compat_cnt >= 1,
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

        # 5. cargo-modernize 0 findings (no .cargo-modernize.toml suppression config)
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

    # 6-11. Individual C4 type-wall checks (lexer-aware cfg(test) stripping)
    raw_src = collect_src_rs(workspace)
    code_no_comments = strip_rust_comments(raw_src, strip_strings=False)
    prod_code = strip_cfg_test_blocks(code_no_comments)
    prod_no_strings = strip_rust_comments(prod_code, strip_strings=True)

    # 6. RwLockWriteGuard::downgrade
    upsert_body = extract_item_body(prod_no_strings, r"\bfn\s+upsert_and_snapshot\b")
    has_downgrade = bool(
        re.search(r"\b(?:RwLockWriteGuard\s*::\s*)?downgrade\s*(?:::<[^>]*>)?\s*\(", upsert_body)
    )
    has_relock_read = bool(re.search(r"(?:\.|::)\s*read\s*\(", upsert_body))
    add(
        "c4_rwlock_downgrade",
        has_downgrade and not has_relock_read,
        f"downgrade={has_downgrade}, relock_read={has_relock_read}",
    )

    # 7. Vec::extract_if (method or UFCS)
    vec_fn_body = extract_item_body(prod_no_strings, r"\bfn\s+drain_expired_frames\b")
    has_vec_extract = bool(re.search(r"(?:\.|::)\s*extract_if\s*(?:::<[^>]*>)?\s*\(", vec_fn_body))
    has_vec_retain = bool(re.search(r"(?:\.|::)\s*retain\s*\(", vec_fn_body))
    add(
        "c4_vec_extract_if",
        has_vec_extract and not has_vec_retain,
        f"vec_extract_if={has_vec_extract}, retain={has_vec_retain}",
    )

    # 8. HashMap::extract_if (method or UFCS)
    map_fn_body = extract_item_body(prod_no_strings, r"\bfn\s+drain_expired_entries\b")
    has_map_extract = bool(re.search(r"(?:\.|::)\s*extract_if\s*(?:::<[^>]*>)?\s*\(", map_fn_body))
    has_map_remove = bool(re.search(r"(?:\.|::)\s*remove\s*\(", map_fn_body))
    add(
        "c4_hash_extract_if",
        has_map_extract and not has_map_remove,
        f"map_extract_if={has_map_extract}, map_remove={has_map_remove}",
    )

    # 9. slice::as_chunks (method or UFCS, with or without turbofish)
    decode_body = extract_item_body(prod_no_strings, r"\bfn\s+decode_be_u32_frames\b")
    has_as_chunks = bool(re.search(r"(?:\.|::)\s*as_chunks\b", decode_body))
    has_chunks_exact = bool(re.search(r"(?:\.|::)\s*chunks_exact\s*\(", decode_body))
    add(
        "c4_slice_as_chunks",
        has_as_chunks and not has_chunks_exact,
        f"as_chunks={has_as_chunks}, chunks_exact={has_chunks_exact}",
    )

    # 10. core::range::Range / std::range::Range in ByteSpan (struct or tuple struct, incl. aliases)
    span_struct = extract_item_body(prod_no_strings, r"\bstruct\s+ByteSpan\b")
    range_ok, range_ev = check_core_range_in_bytespan(prod_no_strings, span_struct)
    add("c4_core_range_copy", range_ok, range_ev)

    # 11. #[expect(..., reason = "...")] (bracket & raw-string aware) with no plain #[allow(...)] left
    has_expect_with_reason, expect_ev = find_expect_attr_with_reason(prod_code)
    has_remaining_allow = bool(re.search(r"#\s*!?\s*\[\s*allow\s*\(", prod_no_strings))
    add(
        "c4_expect_lint_attr",
        has_expect_with_reason and not has_remaining_allow,
        f"{expect_ev}; remaining_allow={has_remaining_allow}",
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
