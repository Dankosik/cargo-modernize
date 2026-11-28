#!/usr/bin/env python3
"""Deterministic grader for Task 02: 02-legacy-upgrade-170-to-198."""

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

TASK_ID = "02-legacy-upgrade-170-to-198"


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
use std::ffi::CStr;
use std::path::Path;
use std::time::Duration;
use event_pipeline::{
    DEFAULT_FLUSH_INTERVAL, clip_preview, default_port, extract_tagged_payload,
    is_empty_log_path, is_strictly_increasing, is_valid_optional_tag, normalized_header,
    platform_eol, service_cstr, unwrap_angle_token,
};

const _FLUSH_CONST: Duration = DEFAULT_FLUSH_INTERVAL;

#[test]
fn api_signatures_and_behavior() {
    // Explicit function-pointer signature checks enforce SemVer compatibility.
    let f_service: fn() -> &'static CStr = service_cstr;
    let f_port: fn(&str) -> Option<u16> = default_port;
    let f_eol: fn() -> &'static str = platform_eol;
    let f_tag: fn(Option<&str>) -> bool = is_valid_optional_tag;
    let f_extract: for<'a> fn(&'a str, &str) -> Option<&'a str> = extract_tagged_payload;
    let f_angle: fn(&str) -> Option<&str> = unwrap_angle_token;
    let f_clip: fn(&str, usize) -> &str = clip_preview;
    let f_inc: fn(&[i64]) -> bool = is_strictly_increasing;
    let f_hdr: fn(Option<&str>) -> &str = normalized_header;
    let f_path: fn(&Path) -> bool = is_empty_log_path;

    assert_eq!(_FLUSH_CONST.as_secs(), 300);
    assert_eq!(f_service().to_str().unwrap(), "event-pipeline");
    assert_eq!(f_port("http"), Some(80));
    assert_eq!(f_port("https"), Some(443));
    assert_eq!(f_port("syslog"), Some(514));
    assert_eq!(f_port("unknown"), None);
    assert!(f_eol() == "\n" || f_eol() == "\r\n");

    assert!(f_tag(None));
    assert!(f_tag(Some("ok-1")));
    assert!(!f_tag(Some("")));
    assert!(!f_tag(Some("über")));

    assert_eq!(f_extract("app: hello ", "app"), Some("hello"));
    assert_eq!(f_extract("other: hello", "app"), None);
    assert_eq!(f_extract("app:   ", "app"), None);
    assert_eq!(f_extract("missing", "app"), None);

    assert_eq!(f_angle("<abc>"), Some("abc"));
    assert_eq!(f_angle("<>"), Some(""));
    assert_eq!(f_angle("<abc"), None);
    assert_eq!(f_angle("abc>"), None);

    assert_eq!(f_clip("hello", 99), "hello");
    assert_eq!(f_clip("hello", 3), "hel");
    assert_eq!(f_clip("🦀abc", 3), "");
    assert_eq!(f_clip("🦀abc", 4), "🦀");
    assert_eq!(f_clip("aéx", 2), "a");
    assert_eq!(f_clip("aéx", 3), "aé");

    assert!(f_inc(&[]));
    assert!(f_inc(&[1]));
    assert!(f_inc(&[-10, 0, 5, 6]));
    assert!(!f_inc(&[1, 1]));
    assert!(!f_inc(&[3, 2]));

    assert_eq!(f_hdr(Some("  trace-id \n")), "trace-id");
    assert_eq!(f_hdr(None), "");

    assert!(f_path(Path::new("")));
    assert!(!f_path(Path::new("/tmp/a.log")));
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


def strip_yaml_comments(text: str) -> str:
    """Strip full-line and unquoted inline YAML `#` comments while respecting quoted strings."""
    out_lines: list[str] = []
    for line in text.splitlines():
        in_single = False
        in_double = False
        cut = len(line)
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_double:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_double = False
            elif in_single:
                if ch == "'":
                    if i + 1 < n and line[i + 1] == "'":
                        i += 2
                        continue
                    in_single = False
            else:
                if ch == '"':
                    in_double = True
                elif ch == "'":
                    in_single = True
                elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                    cut = i
                    break
            i += 1
        out_lines.append(line[:cut].rstrip())
    return "\n".join(out_lines)


def collect_manifest_dependencies(manifest: dict) -> list[str]:
    deps: list[str] = []
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps.extend((manifest.get(sec, {}) or {}).keys())
    for target_tbl in (manifest.get("target", {}) or {}).values():
        if isinstance(target_tbl, dict):
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps.extend((target_tbl.get(sec, {}) or {}).keys())
    return sorted(set(deps))


def run_modernize(workspace: Path, bin_path: str, env: dict[str, str]) -> tuple[int, dict[str, int], int, str]:
    manifest = workspace / "Cargo.toml"
    proc = run_cmd(
        [
            bin_path,
            "--manifest-path",
            str(manifest),
            "--assume-rust-version",
            "1.98",
            "--format",
            "json",
        ],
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

    cargo_toml_path = workspace / "Cargo.toml"
    manifest: dict = {}
    if cargo_toml_path.is_file():
        manifest = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    pkg = manifest.get("package", {}) or {}

    # 1. edition = "2024"
    edition = str(pkg.get("edition", ""))
    add("manifest_edition_2024", edition == "2024", f"edition={edition!r}")

    # 2. rust-version = "1.98"
    msrv = str(pkg.get("rust-version", ""))
    msrv_ok = bool(re.fullmatch(r"1\.98(?:\.\d+)?", msrv))
    add("manifest_msrv_198", msrv_ok, f"rust-version={msrv!r}")

    # 3, 4, 5. once_cell and cfg-if removed (and no external deps including target.*.dependencies)
    all_deps = collect_manifest_dependencies(manifest)
    add(
        "removed_once_cell",
        "once_cell" not in all_deps,
        f"dependencies={all_deps}",
    )
    add(
        "removed_cfg_if",
        "cfg-if" not in all_deps and "cfg_if" not in all_deps,
        f"dependencies={all_deps}",
    )
    add(
        "zero_external_deps",
        len(all_deps) == 0,
        f"dependencies={all_deps}",
    )

    cargo_test_passed = False
    clippy_passed = False
    mod_count = -1
    mod_by_rule: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="cm-grade-t2-") as tmp_root:
        target_dir = os.path.join(tmp_root, "target")
        env = build_env(target_dir)

        work_dir = Path(tmp_root) / "work"
        shutil.copytree(
            workspace,
            work_dir,
            ignore=shutil.ignore_patterns("target", ".git", ".claude", ".agents"),
        )

        # 6. cargo test --offline
        test_proc = run_cmd(["cargo", "test", "--offline"], cwd=work_dir, env=env)
        test_out = test_proc.stdout + "\n" + test_proc.stderr
        num_passed = parse_cargo_test_passed_count(test_out)
        cargo_test_passed = test_proc.returncode == 0
        add(
            "cargo_test_passed",
            cargo_test_passed and num_passed >= 8,
            f"exit={test_proc.returncode}, unit_tests_passed={num_passed}"
            + ("" if cargo_test_passed else f"; stderr: {test_proc.stderr.strip()[:240]}"),
        )

        # 7. External API / SemVer compatibility test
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

        # 8. Clippy clean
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

        # 9. cargo-modernize 0 findings across src/manifest/CI (no .cargo-modernize.toml bypass)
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

    # 10 & 11. CI workflow checks (full-line & inline YAML comments stripped)
    ci_path = workspace / ".github" / "workflows" / "ci.yml"
    ci_raw = ci_path.read_text(encoding="utf-8") if ci_path.is_file() else ""
    ci_clean = strip_yaml_comments(ci_raw)

    has_no_capture = bool(re.search(r"--no-capture\b", ci_clean))
    has_old_nocapture = bool(re.search(r"--nocapture\b", ci_clean))
    add(
        "ci_uses_no_capture",
        has_no_capture and not has_old_nocapture,
        f"has_no_capture={has_no_capture}, has_old_nocapture={has_old_nocapture}",
    )

    has_old_rustflags = bool(
        re.search(
            r"\b(?:CARGO_(?:BUILD|TARGET_[A-Z0-9_]+)_)?RUSTFLAGS\s*(?:[:+?]?=|:)\s*[\"']?[^\"'\n]*-(?:D\s*|-deny[=\s]+)warnings\b",
            ci_clean,
        )
    )
    has_env_build_warnings = bool(
        re.search(
            r"""\bCARGO_BUILD_WARNINGS\s*[:=]\s*(?:"deny"|'deny'|deny(?![A-Za-z0-9_-]))""",
            ci_clean,
        )
    )
    cargo_cfg_path = workspace / ".cargo" / "config.toml"
    has_cfg_build_warnings = False
    if cargo_cfg_path.is_file():
        try:
            cfg_data = tomllib.loads(cargo_cfg_path.read_text(encoding="utf-8"))
            has_cfg_build_warnings = (cfg_data.get("build", {}) or {}).get("warnings") == "deny"
        except Exception:
            has_cfg_build_warnings = False
    add(
        "ci_modern_build_warnings",
        (not has_old_rustflags) and (has_env_build_warnings or has_cfg_build_warnings),
        f"old_rustflags={has_old_rustflags}, ci_CARGO_BUILD_WARNINGS={has_env_build_warnings}, cargo_config_warnings_deny={has_cfg_build_warnings}",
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
