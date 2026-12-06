//! Comprehensive end-to-end integration tests for Clippy dedup, `keep`, `--diff` (Git/Jujutsu/stdin),
//! `--since`, `--write-keep`, `--check`, and `--format compact|github` using the built-in catalog:
//! - `--clippy-messages` deduplication (`same-fix` lint overlap across `warning`/`error` levels,
//!   `risk` lint preservation, unrelated lint preservation even with similar text, and non-overlapping
//!   line preservation),
//! - `#[allow]`, `#[expect]`, `#![allow]`, `#![expect]`, and `[lints.clippy]` suppression of
//!   `same-fix` rules vs preservation of `risk` rules and inner `#[warn]` override,
//! - conflict-free `[keep."<path>"]` with `rule@scope`, `[[keep-entry]]` with `contains` on `Makefile`,
//!   bare-hex-hash rejection, `stale-fingerprint` diagnostics, inline `// cargo-modernize: keep`
//!   on same line (including legacy alias `duration-coarser-unit`) and above multiline `#[cfg] assert_eq!(...)`,
//!   and scoped unused-`keep` auditing (never flagging untouched files/lines under `--diff`, `-p`, or `--rule`),
//! - VCS `--diff`: Git `merge-base` 3-dot branch semantics, `git worktree` (`.git` regular file),
//!   pure deletion `+c,0` hunks, untracked files (`ls-files --others`), shallow clone explicit error,
//!   `.git/index` byte & mtime immutability, `--diff -` from stdin (`-U3` context line exclusion),
//!   and Jujutsu `.jj` priority (`fork_point`).

use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn cargo_modernize_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-modernize"))
}

fn write_file_all(path: &Path, bytes: impl AsRef<[u8]>) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write file");
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "`git {:?}` failed in `{}`:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git_file_url(path: &Path) -> String {
    let raw = path.display().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let unix = stripped.replace('\\', "/");
    if unix.starts_with('/') {
        format!("file://{unix}")
    } else {
        format!("file:///{unix}")
    }
}

fn make_clippy_json_line(
    file_name: &str,
    line_start: usize,
    line_end: usize,
    byte_start: usize,
    byte_end: usize,
    lint_code: &str,
    suggested_replacement: Option<&str>,
) -> String {
    let mut children = Vec::new();
    if let Some(repl) = suggested_replacement {
        children.push(json!({
            "message": "try this",
            "code": null,
            "level": "help",
            "spans": [{
                "file_name": file_name,
                "byte_start": byte_start,
                "byte_end": byte_end,
                "line_start": line_start,
                "line_end": line_end,
                "column_start": 1,
                "column_end": 10,
                "is_primary": true,
                "text": [],
                "label": null,
                "suggested_replacement": repl,
                "suggestion_applicability": "MachineApplicable",
                "expansion": null
            }],
            "children": [],
            "rendered": null
        }));
    }

    let env = json!({
        "reason": "compiler-message",
        "package_id": "path+file:///tmp/demo#demo@0.1.0",
        "manifest_path": "/tmp/demo/Cargo.toml",
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "demo",
            "src_path": "/tmp/demo/src/lib.rs",
            "edition": "2021",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": format!("clippy lint {lint_code}"),
            "code": {
                "code": lint_code,
                "explanation": null
            },
            "level": "warning",
            "spans": [{
                "file_name": file_name,
                "byte_start": byte_start,
                "byte_end": byte_end,
                "line_start": line_start,
                "line_end": line_end,
                "column_start": 1,
                "column_end": 10,
                "is_primary": true,
                "text": [],
                "label": null,
                "suggested_replacement": null,
                "suggestion_applicability": null,
                "expansion": null
            }],
            "children": children,
            "rendered": null
        }
    });
    serde_json::to_string(&env).unwrap()
}

#[test]
fn clippy_messages_dedup_both_directions_and_summary_notice() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "clippy-demo"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );

    let src = "\
use std::sync::Arc;
pub fn check_all(a: Option<u32>, b: Option<u32>, c: Option<u32>, d: Option<u32>, arc: Arc<String>) -> usize {
    let r1 = a.map_or(false, |x| x > 1);
    let r2 = b.map_or(false, |x| x > 2);
    let r3 = c.map_or(false, |x| x > 3);
    let r4 = d.map_or(false, |x| x > 4);
    let r5 = Arc::try_unwrap(arc).unwrap_or_else(|x| (*x).clone());
    usize::from(r1) + usize::from(r2) + usize::from(r3) + usize::from(r4) + r5.len()
}
";
    write_file_all(&ws_dir.join("src/lib.rs"), src);

    let off_r1 = src.find("a.map_or").unwrap();
    let off_r2 = src.find("b.map_or").unwrap();
    let off_r3 = src.find("c.map_or").unwrap();
    let off_r5 = src.find("Arc::try_unwrap").unwrap();
    let off_line8 = src.find("usize::from(r1)").unwrap();

    // Build `clippy.jsonl`:
    // 1. Overlaps `r1` (line 3) with declared `same-fix` lint `clippy::unnecessary_map_or` (warning) -> HIDES `r1`.
    // 2. Overlaps `r2` (line 4) with declared `same-fix` lint `clippy::unnecessary_map_or` at `level: "error"` (`-D warnings` / `deny`) -> HIDES `r2`.
    // 3. Overlaps `r3` (line 5) with UNRELATED lint `clippy::needless_borrow` (even with `is_some_and` in suggestion text) -> KEEPS `r3`.
    // 4. `same-fix` lint `clippy::unnecessary_map_or` on line 8 (NON-OVERLAPPING with `r4` on line 6) -> KEEPS `r4`.
    // 5. Overlaps `r5` (line 7) with `clippy::manual_unwrap_or` (`relation = "risk"` on `arc-unwrap-or-clone`) -> KEEPS `r5`.
    let clippy_jsonl = [
        make_clippy_json_line(
            "src/lib.rs",
            3,
            3,
            off_r1,
            off_r1 + 26,
            "clippy::unnecessary_map_or",
            None,
        ),
        make_clippy_json_line(
            "src/lib.rs",
            4,
            4,
            off_r2,
            off_r2 + 26,
            "clippy::unnecessary_map_or",
            Some("b.is_some_and(|x| x > 2)"),
        )
        .replace(r#""level":"warning""#, r#""level":"error""#),
        make_clippy_json_line(
            "src/lib.rs",
            5,
            5,
            off_r3,
            off_r3 + 26,
            "clippy::needless_borrow",
            Some("c.is_some_and(|x| x > 3)"),
        ),
        make_clippy_json_line(
            "src/lib.rs",
            8,
            8,
            off_line8,
            off_line8 + 15,
            "clippy::unnecessary_map_or",
            None,
        ),
        make_clippy_json_line(
            "src/lib.rs",
            7,
            7,
            off_r5,
            off_r5 + 50,
            "clippy::manual_unwrap_or",
            Some("arc.as_ref().clone()"),
        ),
    ]
    .join("\n");
    let clippy_path = tmp.path().join("clippy.jsonl");
    write_file_all(&clippy_path, &clippy_jsonl);

    // Run WITHOUT `--clippy-messages`: all 5 sites appear and `Clippy messages not supplied` is in `summary:`.
    let out_no_clippy = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .output()
        .unwrap();
    assert!(out_no_clippy.status.success());
    let txt_no_clippy = String::from_utf8_lossy(&out_no_clippy.stdout);
    assert!(
        txt_no_clippy.contains("summary: 5 sites in 2 rules"),
        "unexpected report:\n{txt_no_clippy}"
    );
    assert!(txt_no_clippy.contains("Clippy messages not supplied"));

    // Run WITH `--clippy-messages`: `r1` and `r2` are hidden (`suppressed by Clippy: 2 sites`),
    // while `r3`, `r4`, and `r5` remain!
    let out_with_clippy = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["--clippy-messages", clippy_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_with_clippy.status.success());
    let txt = String::from_utf8_lossy(&out_with_clippy.stdout);
    assert!(
        !txt.contains("Clippy messages not supplied"),
        "must not warn when --clippy-messages is supplied:\n{txt}"
    );
    assert!(
        txt.contains("summary: 3 sites in 2 rules; suppressed by Clippy: 2 sites"),
        "unexpected summary:\n{txt}"
    );
    assert!(!txt.contains("src/lib.rs:3"));
    assert!(!txt.contains("src/lib.rs:4"));
    assert!(txt.contains("src/lib.rs:5"));
    assert!(txt.contains("src/lib.rs:6"));
    assert!(txt.contains("src/lib.rs:7"));
}

#[test]
fn clippy_allow_and_expect_on_item_crate_root_and_manifest_lints() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/pkg-manifest-allow", "crates/pkg-root-allow"]
resolver = "2"
"#,
    );

    // Package 1: `[lints.clippy] unnecessary_map_or = "expect"` in `Cargo.toml`!
    write_file_all(
        &ws_dir.join("crates/pkg-manifest-allow/Cargo.toml"),
        r#"[package]
name = "pkg-manifest-allow"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"

[lints.clippy]
unnecessary_map_or = { level = "expect", priority = 1 }
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-manifest-allow/src/lib.rs"),
        r#"use std::sync::Arc;
pub mod sub;
pub fn in_root(a: Option<u32>, arc: Arc<String>) -> bool {
    // `unnecessary_map_or` is `expect`ed in `[lints.clippy]` -> hidden!
    // `manual_unwrap_or` is `allow`ed locally, but its relation on `arc-unwrap-or-clone` is `risk` -> MUST STILL SHOW!
    #[allow(clippy::manual_unwrap_or)]
    let risk_ok = Arc::try_unwrap(arc).unwrap_or_else(|x| (*x).clone()).is_empty();
    a.map_or(false, |x| x > 0) && risk_ok
}
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-manifest-allow/src/sub.rs"),
        r#"pub fn in_sub(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}

#[warn(clippy::unnecessary_map_or)]
pub fn reenabled_in_sub(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 2)
}
"#,
    );

    // Package 2: `#![allow(clippy::unnecessary_map_or)]` in crate root + item-level `#[expect(..., reason = "...")]`!
    write_file_all(
        &ws_dir.join("crates/pkg-root-allow/Cargo.toml"),
        r#"[package]
name = "pkg-root-allow"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-root-allow/src/lib.rs"),
        r#"#![allow(clippy::unnecessary_map_or)]
pub mod child;
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-root-allow/src/child.rs"),
        r#"pub fn inherited_allow(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 10)
}

#[deny(clippy::unnecessary_map_or)]
pub mod strict_mod {
    #[expect(clippy::unnecessary_map_or, reason = "explicit local expect")]
    pub fn local_expect(a: Option<u32>) -> bool {
        a.map_or(false, |x| x > 20)
    }

    pub fn visible_under_deny(a: Option<u32>) -> bool {
        a.map_or(false, |x| x > 30)
    }
}
"#,
    );

    // Disable `cargo-lints-table` so we isolate the Rust lint-allow/expect assertion cleanly.
    let out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["--disable", "cargo-lints-table"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let txt = String::from_utf8_lossy(&out.stdout);

    // Expected visible sites (3 total):
    // 1. `pkg-manifest-allow/src/lib.rs:7` (`arc-unwrap-or-clone`, NOT hidden despite `#[allow(clippy::manual_unwrap_or)]`!)
    // 2. `pkg-manifest-allow/src/sub.rs:7` (`reenabled_in_sub` with `#[warn(clippy::unnecessary_map_or)]`)
    // 3. `pkg-root-allow/src/child.rs:13` (`visible_under_deny` inside `#[deny(clippy::unnecessary_map_or)]`)
    // Expected suppressed by Clippy `allow`/`expect` (4 total):
    // - `pkg-manifest-allow/src/lib.rs:8`
    // - `pkg-manifest-allow/src/sub.rs:2`
    // - `pkg-root-allow/src/child.rs:2`
    // - `pkg-root-allow/src/child.rs:9`
    assert!(
        txt.contains("summary: 3 sites in 2 rules; suppressed by Clippy: 4 sites"),
        "unexpected report:\n{txt}"
    );
    assert!(txt.contains("crates/pkg-manifest-allow/src/lib.rs:7"));
    assert!(txt.contains("crates/pkg-manifest-allow/src/sub.rs:7"));
    assert!(txt.contains("crates/pkg-root-allow/src/child.rs:13"));
}

#[test]
fn keep_map_selector_keep_table_contains_and_inline_above_macro() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/app"]
resolver = "2"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/app/Cargo.toml"),
        r#"[package]
name = "keep-demo"
version = "0.1.0"
edition = "2021"
rust-version = "1.91"
"#,
    );

    // 1. First verify that a bare hex hash in `[keep."src/lib.rs"]` is rejected with exit 2!
    write_file_all(
        &ws_dir.join("crates/app/.cargo-modernize.toml"),
        r#"[keep."src/lib.rs"]
7c1f3a9e4b10 = "Blind hash without rule name must be rejected."
"#,
    );
    write_file_all(
        &ws_dir.join("crates/app/src/lib.rs"),
        "pub fn placeholder() {}\n",
    );

    let bad_out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(2), "bare hex hash must exit 2");
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_err.contains("bare fingerprint hash"),
        "expected bare-hash error message, got: {bad_err}"
    );

    // 2. Valid `[[keep-entry]]` with `contains` on `Makefile` (`libtest-no-capture`, 1.88+) AND
    //    `[keep."src/lib.rs"]` with `rule@scope` + inline keep using canonical ID and legacy alias `duration-coarser-unit`.
    write_file_all(
        &ws_dir.join(".cargo-modernize.toml"),
        r#"[[keep-entry]]
rule = "libtest-no-capture"
path = "Makefile"
contains = "KEEP_THIS_TARGET"
verdict = "keep"
reason = "Legacy CI target still uses old runner."
"#,
    );
    write_file_all(
        &ws_dir.join("crates/app/.cargo-modernize.toml"),
        r#"[keep."src/lib.rs"]
"option-is-some-and@Window::scan" = { verdict = "not-applicable", reason = "Scoped to Window::scan only." }
"#,
    );

    write_file_all(
        &ws_dir.join("Makefile"),
        "legacy-job:\n\tcargo test -- --nocapture # KEEP_THIS_TARGET\nmodern-job:\n\tcargo test -- --nocapture\n",
    );

    write_file_all(
        &ws_dir.join("crates/app/src/lib.rs"),
        r#"use std::time::Duration;
pub struct Window;

impl Window {
    pub fn scan(opt: Option<u32>) -> bool {
        opt.map_or(false, |x| x > 1)
    }

    pub fn unscoped(opt: Option<u32>) -> bool {
        opt.map_or(false, |x| x > 2)
    }
}

pub fn macro_and_inline_keeps(a: Option<u32>, c: Option<u32>) -> Duration {
    // cargo-modernize: keep option-is-some-and — retry ladder assertion stays explicit
    #[cfg(not(target_os = "unknown"))]
    assert_eq!(
        true,
        a.map_or(false, |x| x > 10),
    );

    let dur = Duration::from_secs(120); // cargo-modernize: keep duration-coarser-unit — alias on same line

    // cargo-modernize: keep option-is-some-and
    assert_eq!(
        true,
        c.map_or(false, |x| x > 30),
    );

    dur
}
"#,
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8_lossy(&out.stdout);

    // Suppressed (4 total):
    // 1. `Window::scan` (`[keep."src/lib.rs"]` `option-is-some-and@Window::scan`)
    // 2. `Makefile:2` (`[[keep-entry]]` `contains = "KEEP_THIS_TARGET"`)
    // 3. `a.map_or(...)` inside `#[cfg(...)] assert_eq!(...)` (inline keep above attribute + multiline macro!)
    // 4. `Duration::from_secs(120)` via legacy alias `duration-coarser-unit` on same line!
    // Visible (3 total):
    // 1. `Window::unscoped` (`crates/app/src/lib.rs:10`)
    // 2. `c.map_or(...)` (`crates/app/src/lib.rs:27`, because line 24 lacked a reason -> emits `warning:` and does NOT suppress!)
    // 3. `Makefile:4` (`modern-job` without `KEEP_THIS_TARGET`)
    assert!(
        txt.contains("warning: inline `cargo-modernize: keep` at crates/app/src/lib.rs:24"),
        "expected malformed inline keep warning:\n{txt}"
    );
    assert!(
        txt.contains("summary: 3 sites in 2 rules; suppressed by keep: 4 sites"),
        "unexpected report:\n{txt}"
    );
    assert!(!txt.contains("crates/app/src/lib.rs:6"));
    assert!(txt.contains("crates/app/src/lib.rs:10"));
    assert!(!txt.contains("crates/app/src/lib.rs:19"));
    assert!(!txt.contains("crates/app/src/lib.rs:22"));
    assert!(txt.contains("crates/app/src/lib.rs:27"));
    assert!(!txt.contains("Makefile:2"));
    assert!(txt.contains("Makefile:4"));
}

#[test]
fn stale_fingerprint_and_scoped_unused_keep_audit() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/pkg-a", "crates/pkg-b"]
resolver = "2"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-a/Cargo.toml"),
        r#"[package]
name = "pkg-a"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-b/Cargo.toml"),
        r#"[package]
name = "pkg-b"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );

    write_file_all(
        &ws_dir.join("crates/pkg-a/src/lib.rs"),
        r#"pub fn stale_target(opt: Option<u32>) -> bool {
    opt.map_or(false, |x| x > 99)
}

pub fn already_modernized(opt: Option<u32>) -> bool {
    opt.is_some_and(|x| x > 1)
}
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-b/src/lib.rs"),
        "pub fn clean() -> bool { true }\n",
    );

    write_file_all(
        &ws_dir.join("crates/pkg-a/.cargo-modernize.toml"),
        r#"[keep."src/lib.rs"]
"option-is-some-and@stale_target" = { fingerprint = "00000000deadbeef", reason = "Body changed so hash is stale." }
"option-is-some-and@already_modernized" = "Already migrated to is_some_and."
"#,
    );

    // 1. Full workspace scan:
    let full_out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .output()
        .unwrap();
    assert!(full_out.status.success());
    let full_txt = String::from_utf8_lossy(&full_out.stdout);
    assert!(
        full_txt.contains("warning: stale-fingerprint in crates/pkg-a/.cargo-modernize.toml: `option-is-some-and@stale_target` at crates/pkg-a/src/lib.rs:2"),
        "expected stale-fingerprint warning:\n{full_txt}"
    );
    assert!(
        full_txt.contains("stale-fingerprint: 1 (crates/pkg-a/src/lib.rs:2 option-is-some-and)"),
        "expected stale-fingerprint in summary:\n{full_txt}"
    );
    assert!(
        full_txt.contains("unused keep: 1 (crates/pkg-a/.cargo-modernize.toml: src/lib.rs option-is-some-and@already_modernized)"),
        "expected unused keep in summary:\n{full_txt}"
    );

    // 2. Narrowed scan `-p pkg-b`: `pkg-a` was NOT scanned, so `unused keep` MUST NOT appear!
    let narrow_pkg = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["-p", "pkg-b"])
        .output()
        .unwrap();
    assert!(narrow_pkg.status.success());
    let narrow_pkg_txt = String::from_utf8_lossy(&narrow_pkg.stdout);
    assert!(
        !narrow_pkg_txt.contains("unused keep"),
        "untouched package keep must not be flagged under `-p pkg-b`:\n{narrow_pkg_txt}"
    );

    // 3. Narrowed scan `--rule arc-unwrap-or-clone`: `option-is-some-and` was NOT scanned, so `unused keep` MUST NOT appear!
    let narrow_rule = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["--rule", "arc-unwrap-or-clone"])
        .output()
        .unwrap();
    assert!(narrow_rule.status.success());
    let narrow_rule_txt = String::from_utf8_lossy(&narrow_rule.stdout);
    assert!(
        !narrow_rule_txt.contains("unused keep"),
        "unscanned rule keep must not be flagged under `--rule`:\n{narrow_rule_txt}"
    );
}

#[test]
fn git_diff_merge_base_pure_deletion_hunk_untracked_and_git_index_immutability() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    write_file_all(
        &repo.join("Cargo.toml"),
        r#"[package]
name = "diff-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(
        &repo.join(".cargo-modernize.toml"),
        r#"[keep."src/lib.rs"]
"option-is-some-and@kept_untouched" = "Pre-existing keep on untouched line must not look unused."
"#,
    );
    write_file_all(
        &repo.join("src/lib.rs"),
        r#"pub fn kept_untouched(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}

pub fn to_be_deleted_a() -> u32 { 1 }
pub fn to_be_deleted_b() -> u32 { 2 }
pub fn neighbor_of_deletion(b: Option<u32>) -> bool {
    b.map_or(false, |x| x > 2)
}
"#,
    );
    write_file_all(
        &repo.join("src/main_branch_only.rs"),
        "pub fn main_only(c: Option<u32>) -> bool { c.map_or(false, |x| x > 3) }\n",
    );

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial on main"]);

    run_git(&repo, &["checkout", "-b", "feat"]);

    // Advance `main` independently so 3-dot merge-base ignores `main`'s independent changes!
    run_git(&repo, &["checkout", "main"]);
    write_file_all(
        &repo.join("src/lib.rs"),
        r#"pub mod main_branch_only;
pub fn kept_untouched(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}

pub fn to_be_deleted_a() -> u32 { 1 }
pub fn to_be_deleted_b() -> u32 { 2 }
pub fn neighbor_of_deletion(b: Option<u32>) -> bool {
    b.map_or(false, |x| x > 2)
}
"#,
    );
    write_file_all(
        &repo.join("src/main_branch_only.rs"),
        "pub fn main_only(c: Option<u32>) -> bool {\n    c.map_or(false, |x| x > 333)\n}\n",
    );
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "independent commit on main"]);

    run_git(&repo, &["checkout", "feat"]);
    write_file_all(
        &repo.join("src/lib.rs"),
        r#"pub fn kept_untouched(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}

pub fn neighbor_of_deletion(b: Option<u32>) -> bool {
    b.map_or(false, |x| x > 2)
}

pub mod untracked_mod;
pub fn newly_added_on_feat(d: Option<u32>) -> bool {
    d.map_or(false, |x| x > 4)
}
"#,
    );
    write_file_all(
        &repo.join("src/untracked_mod.rs"),
        "pub fn from_untracked(e: Option<u32>) -> bool {\n    e.map_or(false, |x| x > 5)\n}\n",
    );

    let git_index_path = repo.join(".git/index");
    let index_bytes_before = fs::read(&git_index_path).expect("read .git/index before");
    let index_mtime_before = fs::metadata(&git_index_path)
        .expect("stat .git/index before")
        .modified()
        .expect("mtime before");

    let out = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "main"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8_lossy(&out.stdout);

    let index_bytes_after = fs::read(&git_index_path).expect("read .git/index after");
    let index_mtime_after = fs::metadata(&git_index_path)
        .expect("stat .git/index after")
        .modified()
        .expect("mtime after");
    assert_eq!(index_bytes_before, index_bytes_after);
    assert_eq!(index_mtime_before, index_mtime_after);

    assert!(
        txt.contains("summary: 2 sites in 1 rule"),
        "unexpected diff report:\n{txt}"
    );
    assert!(txt.contains("src/lib.rs:11"));
    assert!(txt.contains("src/untracked_mod.rs:2"));
    assert!(!txt.contains("src/lib.rs:6"));
    assert!(!txt.contains("main_branch_only.rs"));
    assert!(!txt.contains("unused keep"));
}

#[test]
fn git_worktree_dot_git_file_and_shallow_clone_explicit_error() {
    let tmp = TempDir::new().unwrap();
    let origin_repo = tmp.path().join("origin");
    fs::create_dir_all(&origin_repo).unwrap();
    run_git(&origin_repo, &["init", "-b", "main"]);

    write_file_all(
        &origin_repo.join("Cargo.toml"),
        r#"[package]
name = "wt-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(
        &origin_repo.join("src/lib.rs"),
        "pub fn old_line(a: Option<u32>) -> bool {\n    a.map_or(false, |x| x > 1)\n}\n",
    );
    run_git(&origin_repo, &["add", "."]);
    run_git(&origin_repo, &["commit", "-m", "c1"]);

    let wt_dir = tmp.path().join("linked-worktree");
    run_git(
        &origin_repo,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_dir.to_str().unwrap(),
            "main",
        ],
    );
    assert!(wt_dir.join(".git").is_file());

    write_file_all(
        &wt_dir.join("src/lib.rs"),
        "pub fn old_line(a: Option<u32>) -> bool {\n    a.map_or(false, |x| x > 1)\n}\npub fn wt_added(b: Option<u32>) -> bool {\n    b.map_or(false, |x| x > 2)\n}\n",
    );

    let wt_out = Command::new(cargo_modernize_bin())
        .current_dir(&wt_dir)
        .args(["--diff", "main"])
        .output()
        .unwrap();
    assert!(
        wt_out.status.success(),
        "worktree `--diff` failed: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );
    let wt_txt = String::from_utf8_lossy(&wt_out.stdout);
    assert!(wt_txt.contains("summary: 1 site in 1 rule"));
    assert!(wt_txt.contains("src/lib.rs:5"));
    assert!(!wt_txt.contains("src/lib.rs:2"));

    // Shallow clone without reachable merge-base -> exit 2 + explicit `--unshallow` error!
    run_git(&origin_repo, &["checkout", "-b", "diverged", "main"]);
    write_file_all(&origin_repo.join("d1.txt"), "1\n");
    run_git(&origin_repo, &["add", "."]);
    run_git(&origin_repo, &["commit", "-m", "d1"]);
    write_file_all(&origin_repo.join("d2.txt"), "2\n");
    run_git(&origin_repo, &["add", "."]);
    run_git(&origin_repo, &["commit", "-m", "d2"]);

    run_git(&origin_repo, &["checkout", "main"]);
    write_file_all(&origin_repo.join("m1.txt"), "1\n");
    run_git(&origin_repo, &["add", "."]);
    run_git(&origin_repo, &["commit", "-m", "m1"]);
    write_file_all(&origin_repo.join("m2.txt"), "2\n");
    run_git(&origin_repo, &["add", "."]);
    run_git(&origin_repo, &["commit", "-m", "m2"]);

    let shallow_dir = tmp.path().join("shallow");
    let file_url = git_file_url(&origin_repo.canonicalize().unwrap());
    run_git(
        tmp.path(),
        &[
            "clone",
            "--depth",
            "1",
            "--no-single-branch",
            &file_url,
            shallow_dir.to_str().unwrap(),
        ],
    );

    let shallow_out = Command::new(cargo_modernize_bin())
        .current_dir(&shallow_dir)
        .args(["--diff", "origin/diverged"])
        .output()
        .unwrap();
    assert_eq!(shallow_out.status.code(), Some(2));
    let shallow_err = String::from_utf8_lossy(&shallow_out.stderr);
    assert!(
        shallow_err.contains("shallow") && shallow_err.contains("--unshallow"),
        "expected explicit shallow clone error, got: {shallow_err}"
    );
}

#[test]
fn stdin_diff_excludes_u3_context_and_includes_changed_lines() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("ws_stdin_diff");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    write_file_all(
        &repo.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core-lib"]
resolver = "2"

[workspace.package]
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(
        &repo.join("crates/core-lib/Cargo.toml"),
        r#"[package]
name = "core-lib"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
"#,
    );
    write_file_all(
        &repo.join("crates/core-lib/src/lib.rs"),
        r#"pub fn context_untouched(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}
pub fn marker(b: Option<u32>) -> bool {
    b.is_some()
}
"#,
    );
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    write_file_all(
        &repo.join("crates/core-lib/src/lib.rs"),
        r#"pub fn context_untouched(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}
pub fn marker(b: Option<u32>) -> bool {
    b.map_or(false, |x| x > 2)
}
"#,
    );

    let patch_u3 = run_git(&repo, &["diff", "-U3"]);

    let mut child = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(patch_u3.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8_lossy(&out.stdout);

    assert!(
        txt.contains("summary: 1 site in 1 rule"),
        "changed line must be reported while untouched `-U3` context line is excluded:\n{txt}"
    );
    assert!(txt.contains("crates/core-lib/src/lib.rs:5"));
    assert!(!txt.contains("crates/core-lib/src/lib.rs:2"));
}

#[cfg(unix)]
#[test]
fn jujutsu_priority_and_fork_point_revset_via_jj_adapter() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("colocated_jj");
    fs::create_dir_all(ws_dir.join(".jj")).unwrap();
    fs::create_dir_all(ws_dir.join(".git")).unwrap();

    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "jj-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn untouched_in_jj(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}
pub fn changed_in_jj(b: Option<u32>) -> bool {
    b.map_or(false, |x| x > 2)
}
"#,
    );

    let jj_log = tmp.path().join("jj_calls.log");
    let mock_jj = tmp.path().join("mock-jj");
    let script = format!(
        r#"#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
    *--version*)
        echo "jj 0.28.0"
        exit 0
        ;;
    *" diff "*)
        case "$*" in
            *--ignore-working-copy*)
                cat << 'EOF'
diff --git a/Cargo.toml b/Cargo.toml
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -5 +5 @@
-rust-version = "1.70"
+rust-version = "1.85"
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -4,3 +4,3 @@
+pub fn changed_in_jj(b: Option<u32>) -> bool {{
+    b.map_or(false, |x| x > 2)
+}}
EOF
                exit 0
                ;;
            *)
                echo "Error: Failed to snapshot working copy (concurrent lock)" >&2
                exit 1
                ;;
        esac
        ;;
    *" file show "*)
        cat << 'EOF'
[package]
name = "jj-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.70"
EOF
        exit 0
        ;;
esac
exit 1
"#,
        log = jj_log.display()
    );
    write_file_all(&mock_jj, script);
    let mut perms = fs::metadata(&mock_jj).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_jj, perms).unwrap();

    let out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .env("CARGO_MODERNIZE_JJ_BIN", &mock_jj)
        .args(["--diff", "trunk()"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = String::from_utf8_lossy(&out.stdout);

    let logged_calls = fs::read_to_string(&jj_log).unwrap();
    assert!(
        logged_calls.contains("diff --from fork_point(trunk() | @) --to @ --git --context 0"),
        "expected `fork_point(<rev> | @)` revset in jj call:\n{logged_calls}"
    );
    assert!(logged_calls.contains("--ignore-working-copy"));

    assert!(txt.contains("summary: 1 site in 1 rule"));
    assert!(txt.contains("src/lib.rs:5"));
    assert!(!txt.contains("src/lib.rs:2"));
}

#[test]
fn bare_diff_since_compact_clippy_stdin_github_write_keep_check_and_exit_code_2() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);
    write_file_all(
        &repo.join("Cargo.toml"),
        r#"[package]
name = "cli-flags-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.92"
"#,
    );
    write_file_all(
        &repo.join(".cargo-modernize.toml"),
        r#"[keep."src/lib.rs"]
"option-is-some-and@unused_historical_fn" = "Filtered out under --since 1.85 so must not warn unused keep."
"#,
    );
    write_file_all(
        &repo.join("src/lib.rs"),
        r#"use std::time::Duration;

pub fn baseline(opt: Option<u32>) -> bool {
    opt.map_or(false, |v| v > 0)
}
"#,
    );
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    // Modify working tree without committing: add `Duration::from_secs(120)` on line 7 + untracked `Makefile`!
    write_file_all(
        &repo.join("src/lib.rs"),
        r#"use std::time::Duration;

pub fn baseline(opt: Option<u32>) -> bool {
    opt.map_or(false, |v| v > 0)
}
pub fn dirty_wt() -> Duration {
    Duration::from_secs(120)
}
"#,
    );
    write_file_all(
        &repo.join("Makefile"),
        "check:\n\tcargo test -- --nocapture\n",
    );

    // 1. Bare `--diff --format compact`: compares working tree against `HEAD` (including untracked `Makefile`)!
    let bare_out = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "--format", "compact"])
        .output()
        .unwrap();
    assert!(
        bare_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bare_out.stderr)
    );
    let bare_txt = String::from_utf8_lossy(&bare_out.stdout);
    let bare_lines: Vec<&str> = bare_txt.lines().collect();
    assert_eq!(
        bare_lines.len(),
        3,
        "expected 2 site lines + 1 summary line:\n{bare_txt}"
    );
    assert!(
        bare_lines[0].starts_with("Makefile:2:16: libtest-no-capture [since 1.88, ")
            && bare_lines[0].ends_with("] --nocapture -> --no-capture"),
        "unexpected Makefile compact `old -> new` line:\n{}",
        bare_lines[0]
    );
    assert!(
        bare_lines[1]
            .starts_with("src/lib.rs:7:5: duration-units [since 1.91, MachineApplicable, ")
            && bare_lines[1].contains("] Duration::from_secs(120) -> Duration::from_mins(2)"),
        "unexpected AST compact line:\n{}",
        bare_lines[1]
    );
    assert!(bare_lines[2].starts_with("summary: 2 sites in 2 rules"));

    // 2. `--since 1.85 --format compact`:
    //    - `option-is-some-and` (1.70) is filtered out AND its `.cargo-modernize.toml` keep MUST NOT be flagged as `unused keep`!
    //    - Both `duration-units` (1.91) and `libtest-no-capture` (1.88) survive!
    let since_out = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--since", "1.85", "--format", "compact"])
        .output()
        .unwrap();
    assert!(since_out.status.success());
    let since_txt = String::from_utf8_lossy(&since_out.stdout);
    assert!(since_txt.contains("src/lib.rs:7:5: duration-units"));
    assert!(since_txt.contains("Makefile:2:16: libtest-no-capture"));
    assert!(!since_txt.contains("option-is-some-and"));
    assert!(!since_txt.contains("unused keep"));

    // 3. `--clippy-messages -` (stdin) with `level: "error"` (`-D warnings`) deduplicates `src/lib.rs:7` via API token `from_mins`!
    let clippy_err_json = r#"{"message":"use from_mins","code":{"code":"clippy::duration_suboptimal_units","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":0,"line_start":7,"line_end":7,"column_start":5,"column_end":29,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[{"message":"try","code":null,"level":"help","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":0,"line_start":7,"line_end":7,"column_start":5,"column_end":29,"is_primary":true,"text":[],"label":null,"suggested_replacement":"Duration::from_mins(2)","suggestion_applicability":"MachineApplicable","expansion":null}],"children":[],"rendered":null}],"rendered":null}
"#;
    let mut child = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args([
            "--since",
            "1.90",
            "--clippy-messages",
            "-",
            "--format",
            "compact",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(clippy_err_json.as_bytes())
        .unwrap();
    let stdin_clippy_out = child.wait_with_output().unwrap();
    assert!(stdin_clippy_out.status.success());
    let stdin_clippy_txt = String::from_utf8_lossy(&stdin_clippy_out.stdout);
    assert!(
        stdin_clippy_txt.contains("summary: 0 sites in 0 rules; suppressed by Clippy: 1 site"),
        "error-level Clippy lint from stdin must deduplicate finding:\n{stdin_clippy_txt}"
    );

    // 4. Simultaneous `--diff -` and `--clippy-messages -` AND unknown `--rule` exit with code `2`!
    let conflict_stdin = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "-", "--clippy-messages", "-"])
        .output()
        .unwrap();
    assert_eq!(conflict_stdin.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&conflict_stdin.stderr).contains("cannot both read from stdin")
    );

    let unknown_rule = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--rule", "no-such-rule"])
        .output()
        .unwrap();
    assert_eq!(unknown_rule.status.code(), Some(2));

    // 5. `--diff src/lib.rs --format github` narrows working-tree diff to `src/lib.rs` only!
    let diff_path_out = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "src/lib.rs", "--format", "github"])
        .output()
        .unwrap();
    assert!(
        diff_path_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&diff_path_out.stderr)
    );
    let gh_txt = String::from_utf8_lossy(&diff_path_out.stdout);
    assert!(
        gh_txt.contains(
            "::warning file=src/lib.rs,line=7,col=5,endLine=7,endColumn=29,title=duration-units::"
        ),
        "expected GitHub Actions annotation on `src/lib.rs:7`:\n{gh_txt}"
    );
    assert!(!gh_txt.contains("file=Makefile"));

    // 6. `--write-keep` without `--reason` exits with code `2`:
    let wk_no_reason = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--write-keep"])
        .output()
        .unwrap();
    assert_eq!(wk_no_reason.status.code(), Some(2));

    // `--check` exits `1` BEFORE `--write-keep`, then `0` AFTER `--write-keep`!
    let check_before = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--check"])
        .output()
        .unwrap();
    assert_eq!(check_before.status.code(), Some(1));

    // `--write-keep --reason "..."` coexists cleanly with `[keep."src/lib.rs"]` in `.cargo-modernize.toml`!
    let wk_first = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--write-keep", "--reason", "Day-one onboarding baseline."])
        .output()
        .unwrap();
    assert!(
        wk_first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&wk_first.stderr)
    );
    let wk_first_txt = String::from_utf8_lossy(&wk_first.stdout);
    assert!(
        wk_first_txt.contains("wrote 3 new keep entries"),
        "expected 3 active findings baselined into `[[keep-entry]]`:\n{wk_first_txt}"
    );
    let cfg_on_disk = fs::read_to_string(repo.join(".cargo-modernize.toml")).unwrap();
    assert!(
        cfg_on_disk.contains("[keep.\"src/lib.rs\"]") && cfg_on_disk.contains("[[keep-entry]]")
    );

    // Subsequent `--check` reports 0 active sites AND exits `0`, and re-running `--write-keep` is idempotent!
    let after_wk = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--check", "--format", "compact"])
        .output()
        .unwrap();
    assert_eq!(after_wk.status.code(), Some(0));
    let after_wk_txt = String::from_utf8_lossy(&after_wk.stdout);
    assert!(
        after_wk_txt.contains("summary: 0 sites in 0 rules; suppressed by keep: 3 sites"),
        "expected all 3 baselined findings suppressed:\n{after_wk_txt}"
    );

    let wk_second = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--write-keep", "--reason", "Day-one onboarding baseline."])
        .output()
        .unwrap();
    assert!(wk_second.status.success());
    assert!(String::from_utf8_lossy(&wk_second.stdout).contains("wrote 0 new keep entries"));

    // Shallow clone (`git clone --depth 1 file://...`) + missing commit revision -> exit 2 + `fetch-depth: 0` hint!
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "second commit"]);
    let first_sha = String::from_utf8(
        Command::new("git")
            .current_dir(&repo)
            .args(["rev-parse", "HEAD~1"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let shallow_dir = tmp.path().join("shallow-clone");
    let file_url = git_file_url(&repo);
    let clone_status = Command::new("git")
        .args([
            "clone",
            "--depth",
            "1",
            &file_url,
            shallow_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(clone_status.success());

    let shallow_diff = Command::new(cargo_modernize_bin())
        .current_dir(&shallow_dir)
        .args(["--diff", &first_sha])
        .output()
        .unwrap();
    assert_eq!(shallow_diff.status.code(), Some(2));
    let shallow_err = String::from_utf8_lossy(&shallow_diff.stderr);
    assert!(
        shallow_err.contains("fetch-depth: 0") && shallow_err.contains("--unshallow"),
        "expected shallow-clone CI hint in stderr:\n{shallow_err}"
    );
}

#[test]
fn warns_on_unknown_enable_disable_and_guideline_only_rules_in_all_formats() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "warn-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.95"
"#,
    );
    write_file_all(&ws.join("src/lib.rs"), "pub fn empty() {}\n");

    for fmt in ["text", "compact", "github", "json"] {
        let out = Command::new(cargo_modernize_bin())
            .current_dir(ws)
            .args([
                "--enable",
                "does-not-exist",
                "--disable",
                "also-unknown",
                "--enable",
                "integer-sign-cast",
                "--format",
                fmt,
                "--ignore-clippy-conf-dir",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "format={fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout.contains("unknown rule `does-not-exist` in --enable"),
            "format={fmt} missing unknown --enable warning:\n{stdout}"
        );
        assert!(
            stdout.contains("unknown rule `also-unknown` in --disable"),
            "format={fmt} missing unknown --disable warning:\n{stdout}"
        );
        assert!(
            stdout.contains("rule `integer-sign-cast` in --enable is guideline-only (C4)"),
            "format={fmt} missing C4 guideline-only warning:\n{stdout}"
        );
    }
}

#[test]
fn diff_rejects_unrecognized_stdin_and_mismatched_historical_range_with_exit_2() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    write_file_all(
        &repo.join("Cargo.toml"),
        r#"[package]
name = "diff-guard"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    write_file_all(&repo.join("src/lib.rs"), "pub fn a() {}\n");
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "init"]);

    write_file_all(&repo.join("src/lib.rs"), "pub fn a() {}\npub fn b() {}\n");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "second"]);

    write_file_all(
        &repo.join("src/lib.rs"),
        "pub fn a() {}\npub fn b() {}\npub fn c() {}\n",
    );
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "third"]);

    // 1. Non-empty garbage on `--diff -` stdin must fail with exit code 2 (never silently report 0 sites).
    let mut child = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "-", "--check", "--ignore-clippy-conf-dir"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"not a unified diff at all\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("valid unified diff"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Historical `--diff HEAD~2..HEAD~1` where right revision != HEAD must exit 2 instead of
    //    applying old line numbers to the current checkout.
    let mismatch = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "HEAD~2..HEAD~1", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("does not match checked-out `HEAD`"),
        "stderr: {}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    // 3. `--diff HEAD~1..HEAD` where right revision == HEAD succeeds cleanly.
    let matched = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args(["--diff", "HEAD~1..HEAD", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        matched.status.success(),
        "matching range stderr: {}",
        String::from_utf8_lossy(&matched.stderr)
    );

    // 4. Malformed `@@` hunk headers on `--diff - --check` must exit 2 (never silently report 0 sites).
    for bad_patch in [
        "@@ broken\n",
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ nonsense @@\n+pub fn x() {}\n",
    ] {
        let mut child = Command::new(cargo_modernize_bin())
            .current_dir(&repo)
            .args(["--diff", "-", "--check", "--ignore-clippy-conf-dir"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(bad_patch.as_bytes())
            .unwrap();
        let bad_out = child.wait_with_output().unwrap();
        assert_eq!(
            bad_out.status.code(),
            Some(2),
            "malformed hunk must exit 2 for patch={bad_patch:?}; stderr={}",
            String::from_utf8_lossy(&bad_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&bad_out.stderr).contains("malformed unified diff hunk header"),
            "stderr: {}",
            String::from_utf8_lossy(&bad_out.stderr)
        );
    }

    // 5. `--rule X --disable X` must honor `--disable X` and produce 0 findings.
    write_file_all(
        &repo.join("src/lib.rs"),
        "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    let dis_out = Command::new(cargo_modernize_bin())
        .current_dir(&repo)
        .args([
            "--rule",
            "duration-units",
            "--disable",
            "duration-units",
            "--check",
            "--ignore-clippy-conf-dir",
        ])
        .output()
        .unwrap();
    assert_eq!(
        dis_out.status.code(),
        Some(0),
        "--rule X --disable X must disable X; stdout={}\nstderr={}",
        String::from_utf8_lossy(&dis_out.stdout),
        String::from_utf8_lossy(&dis_out.stderr)
    );
}
