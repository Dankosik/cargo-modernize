//! Comprehensive end-to-end integration tests for `T05`:
//! - `--clippy-messages` deduplication in both directions (`same-fix` lint overlap, API-token
//!   suggestion overlap from `requires`, `risk` lint preservation, unrelated lint preservation,
//!   non-overlapping line preservation),
//! - `#[allow]`, `#[expect]`, `#![allow]`, `#![expect]`, and `[lints.clippy]` suppression of
//!   `same-fix` rules vs preservation of `risk` rules and inner `#[warn]` override,
//! - conflict-free `[keep."<path>"]` with `rule@scope`, `[[keep]]` with `contains` on `Makefile`,
//!   bare-hex-hash rejection, `stale-fingerprint` diagnostics, inline `// cargo-renew: keep`
//!   on same line and above multiline `#[cfg] assert_eq!(...)` macro calls, and scoped unused-`keep`
//!   auditing (never flagging untouched files/lines under `--diff`, `-p`, or `--rule`),
//! - VCS `--diff`: Git `merge-base` 3-dot branch semantics, `git worktree` (`.git` regular file),
//!   pure deletion `+c,0` hunks, untracked files (`ls-files --others`), shallow clone explicit error,
//!   `.git/index` byte & mtime immutability, `--diff -` from stdin (`-U3` context lines +
//!   `[workspace.package]` MSRV bump unlocked rule count), and Jujutsu `.jj` priority (`fork_point`).

use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn cargo_renew_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-renew"))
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

/// Synthetic rule pack for `T05` covering:
/// 1. `option-is-some-and` (`since = 1.70`, `clippy-lint = same-fix` `clippy::manual_is_some_and`, `requires = ["1.70::lib::is_some_and"]`),
/// 2. `risk-slice-rule` (`since = 1.70`, `clippy-lint = risk` `clippy::indexing_slicing`),
/// 3. `std-lazylock-marker` (`since = 1.80`, `crate-tier = "std"`, unlocked when MSRV rises from `1.70` -> `1.85`),
/// 4. `makefile-legacy-flag` (`text-rules.toml`, `since = 1.70`, `files = ["Makefile"]`).
fn write_t05_rules_dir(rules_dir: &Path) {
    write_file_all(
        &rules_dir.join("rules/option-is-some-and.toml"),
        r#"id = "option-is-some-and"
aliases = ["is-some-and-alias"]
requires = ["1.70::lib::is_some_and"]
confidence = "exact"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
verified-by = "build"
message = "`map_or(false, f)` can be written with `is_some_and(f)`."
clippy-lint = { name = "clippy::manual_is_some_and", relation = "same-fix" }

[[form]]
before = { expr = "$opt.map_or(false, $pred)" }
after = [{ expr = "$opt.is_some_and($pred)" }]
"#,
    );

    write_file_all(
        &rules_dir.join("rules/risk-slice-rule.toml"),
        r#"id = "risk-slice-rule"
requires = ["1.70::lib::is_some_and"]
confidence = "check"
check = "slice has at least one element"
verified-by = "reading"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
message = "Direct `.get(0).is_some()` check can be simplified."
clippy-lint = { name = "clippy::indexing_slicing", relation = "risk" }

[[form]]
before = { expr = "$s.get(0).is_some()" }
after = [{ expr = "!$s.is_empty()" }]
"#,
    );

    write_file_all(
        &rules_dir.join("rules/std-lazylock-marker.toml"),
        r#"id = "std-lazylock-marker"
requires = ["1.80::lib::lazy_cell"]
crate-tier = "std"
confidence = "check"
check = "static cell initializes lazily"
verified-by = "build"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
message = "`OnceLock::new()` can use `LazyLock`."

[[form]]
before = { expr = "std::sync::OnceLock::new()" }
after = [{ expr = "std::sync::LazyLock::new(|| todo!())" }]
"#,
    );

    write_file_all(&rules_dir.join("manifest-rules.toml"), "rule = []\n");

    write_file_all(
        &rules_dir.join("text-rules.toml"),
        r#"[[rule]]
id = "makefile-legacy-flag"
since = "1.70"
confidence = "check"
status = "stable"
default = "on"
behavior = "none"
files = ["Makefile"]
pattern = "--legacy-check-flag"
replacement = "--modern-check-flag"
summary = "Replace legacy Makefile flag."
"#,
    );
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
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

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
pub fn check_all(a: Option<u32>, b: Option<u32>, c: Option<u32>, d: Option<u32>, s: &[u8]) -> usize {
    let r1 = a.map_or(false, |x| x > 1);
    let r2 = b.map_or(false, |x| x > 2);
    let r3 = c.map_or(false, |x| x > 3);
    let r4 = d.map_or(false, |x| x > 4);
    let r5 = s.get(0).is_some();
    usize::from(r1) + usize::from(r2) + usize::from(r3) + usize::from(r4) + usize::from(r5)
}
";
    write_file_all(&ws_dir.join("src/lib.rs"), src);

    let off_r1 = src.find("a.map_or").unwrap();
    let off_r2 = src.find("b.map_or").unwrap();
    let off_r3 = src.find("c.map_or").unwrap();
    let off_r5 = src.find("s.get(0)").unwrap();
    let off_line7 = src.find("usize::from(r1)").unwrap();

    // Build `clippy.jsonl`:
    // 1. Overlaps `r1` (line 2) with declared `same-fix` lint `clippy::manual_is_some_and` -> HIDES `r1`!
    // 2. Overlaps `r2` (line 3) with a DIFFERENT lint `clippy::unnecessary_map_or`, whose help suggests `b.is_some_and(...)` (from `requires`) -> HIDES `r2`!
    // 3. Overlaps `r3` (line 4) with UNRELATED lint `clippy::needless_borrow` and unrelated suggestion -> KEEPS `r3`!
    // 4. `same-fix` lint `clippy::manual_is_some_and` on line 7 (NON-OVERLAPPING with `r4` on line 5!) -> KEEPS `r4`!
    // 5. Overlaps `r5` (line 6) with `clippy::indexing_slicing` (`relation = "risk"`) and no `requires` token -> KEEPS `r5`!
    let clippy_jsonl = [
        make_clippy_json_line(
            "src/lib.rs",
            2,
            2,
            off_r1,
            off_r1 + 26,
            "clippy::manual_is_some_and",
            None,
        ),
        make_clippy_json_line(
            "src/lib.rs",
            3,
            3,
            off_r2,
            off_r2 + 26,
            "clippy::unnecessary_map_or",
            Some("b.is_some_and(|x| x > 2)"),
        ),
        make_clippy_json_line(
            "src/lib.rs",
            4,
            4,
            off_r3,
            off_r3 + 26,
            "clippy::needless_borrow",
            Some("c"),
        ),
        make_clippy_json_line(
            "src/lib.rs",
            7,
            7,
            off_line7,
            off_line7 + 15,
            "clippy::manual_is_some_and",
            None,
        ),
        make_clippy_json_line(
            "src/lib.rs",
            6,
            6,
            off_r5,
            off_r5 + 18,
            "clippy::indexing_slicing",
            Some("s.first()"),
        ),
    ]
    .join("\n");
    let clippy_path = tmp.path().join("clippy.jsonl");
    write_file_all(&clippy_path, &clippy_jsonl);

    // Run WITHOUT `--clippy-messages`: all 5 sites appear and `Clippy messages not supplied` is in `summary:`.
    let out_no_clippy = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args(["--rules", rules_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_no_clippy.status.success());
    let txt_no_clippy = String::from_utf8_lossy(&out_no_clippy.stdout);
    assert!(txt_no_clippy.contains("summary: 5 sites in 2 rules"));
    assert!(txt_no_clippy.contains("Clippy messages not supplied"));

    // Run WITH `--clippy-messages`: `r1` and `r2` are hidden (`suppressed by Clippy: 2 sites`),
    // while `r3`, `r4`, and `r5` remain!
    let out_with_clippy = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--clippy-messages",
            clippy_path.to_str().unwrap(),
        ])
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
    assert!(!txt.contains("src/lib.rs:2"));
    assert!(!txt.contains("src/lib.rs:3"));
    assert!(txt.contains("src/lib.rs:4"));
    assert!(txt.contains("src/lib.rs:5"));
    assert!(txt.contains("src/lib.rs:6"));
}

#[test]
fn clippy_allow_and_expect_on_item_crate_root_and_manifest_lints() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/pkg-manifest-allow", "crates/pkg-root-allow"]
resolver = "2"
"#,
    );

    // Package 1: `[lints.clippy] manual_is_some_and = "expect"` in `Cargo.toml`!
    write_file_all(
        &ws_dir.join("crates/pkg-manifest-allow/Cargo.toml"),
        r#"[package]
name = "pkg-manifest-allow"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"

[lints.clippy]
manual_is_some_and = { level = "expect", priority = 1 }
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-manifest-allow/src/lib.rs"),
        r#"pub mod sub;
pub fn in_root(a: Option<u32>, s: &[u8]) -> bool {
    // `manual_is_some_and` is `expect`ed in `[lints.clippy]` -> hidden!
    // `indexing_slicing` is `allow`ed locally, but its relation is `risk` -> MUST STILL SHOW!
    #[allow(clippy::indexing_slicing)]
    let risk_ok = s.get(0).is_some();
    a.map_or(false, |x| x > 0) && risk_ok
}
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-manifest-allow/src/sub.rs"),
        r#"pub fn in_sub(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}

#[warn(clippy::manual_is_some_and)]
pub fn reenabled_in_sub(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 2)
}
"#,
    );

    // Package 2: `#![allow(clippy::manual_is_some_and)]` in crate root + item-level `#[expect(..., reason = "...")]`!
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
        r#"#![allow(clippy::manual_is_some_and)]
pub mod child;
"#,
    );
    write_file_all(
        &ws_dir.join("crates/pkg-root-allow/src/child.rs"),
        r#"pub fn inherited_allow(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 10)
}

#[deny(clippy::manual_is_some_and)]
pub mod strict_mod {
    #[expect(clippy::manual_is_some_and, reason = "explicit local expect")]
    pub fn local_expect(a: Option<u32>) -> bool {
        a.map_or(false, |x| x > 20)
    }

    pub fn visible_under_deny(a: Option<u32>) -> bool {
        a.map_or(false, |x| x > 30)
    }
}
"#,
    );

    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args(["--rules", rules_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let txt = String::from_utf8_lossy(&out.stdout);

    // Expected visible sites (3 total):
    // 1. `pkg-manifest-allow/src/lib.rs:6` (`risk-slice-rule`, NOT hidden despite `#[allow(clippy::indexing_slicing)]`!)
    // 2. `pkg-manifest-allow/src/sub.rs:7` (`reenabled_in_sub` with `#[warn(clippy::manual_is_some_and)]`)
    // 3. `pkg-root-allow/src/child.rs:13` (`visible_under_deny` inside `#[deny(clippy::manual_is_some_and)]`)
    // Expected suppressed by Clippy `allow`/`expect` (4 total):
    // - `pkg-manifest-allow/src/lib.rs:7`
    // - `pkg-manifest-allow/src/sub.rs:2`
    // - `pkg-root-allow/src/child.rs:2`
    // - `pkg-root-allow/src/child.rs:9`
    assert!(
        txt.contains("summary: 3 sites in 2 rules; suppressed by Clippy: 4 sites"),
        "unexpected report:\n{txt}"
    );
    assert!(txt.contains("crates/pkg-manifest-allow/src/lib.rs:6"));
    assert!(txt.contains("crates/pkg-manifest-allow/src/sub.rs:7"));
    assert!(txt.contains("crates/pkg-root-allow/src/child.rs:13"));
}

#[test]
fn keep_map_selector_keep_table_contains_and_inline_above_macro() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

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
rust-version = "1.85"
"#,
    );

    // 1. First verify that a bare hex hash in `[keep."src/lib.rs"]` is rejected!
    write_file_all(
        &ws_dir.join("crates/app/.cargo-renew.toml"),
        r#"[keep."src/lib.rs"]
7c1f3a9e4b10 = "Blind hash without rule name must be rejected."
"#,
    );
    write_file_all(
        &ws_dir.join("crates/app/src/lib.rs"),
        "pub fn placeholder() {}\n",
    );

    let bad_out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args(["--rules", rules_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success(), "bare hex hash must exit 1");
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_err.contains("bare fingerprint hash"),
        "expected bare-hash error message, got: {bad_err}"
    );

    // 2. Now write valid `[[keep]]` with `contains` on `Makefile` at workspace root AND
    //    `[keep."src/lib.rs"]` with `rule@scope` in `crates/app/.cargo-renew.toml`!
    write_file_all(
        &ws_dir.join(".cargo-renew.toml"),
        r#"[[keep]]
rule = "makefile-legacy-flag"
path = "Makefile"
contains = "KEEP_THIS_TARGET"
verdict = "keep"
reason = "Legacy CI target still uses old runner."
"#,
    );
    write_file_all(
        &ws_dir.join("crates/app/.cargo-renew.toml"),
        r#"[keep."src/lib.rs"]
"option-is-some-and@Window::scan" = { verdict = "not-applicable", reason = "Scoped to Window::scan only." }
"#,
    );

    write_file_all(
        &ws_dir.join("Makefile"),
        "legacy-job:\n\tcargo check --legacy-check-flag # KEEP_THIS_TARGET\nmodern-job:\n\tcargo check --legacy-check-flag\n",
    );

    write_file_all(
        &ws_dir.join("crates/app/src/lib.rs"),
        r#"pub struct Window;

impl Window {
    pub fn scan(opt: Option<u32>) -> bool {
        opt.map_or(false, |x| x > 1)
    }

    pub fn unscoped(opt: Option<u32>) -> bool {
        opt.map_or(false, |x| x > 2)
    }
}

pub fn macro_and_inline_keeps(a: Option<u32>, b: Option<u32>, c: Option<u32>) -> bool {
    // cargo-renew: keep option-is-some-and — retry ladder assertion stays explicit
    #[cfg(not(target_os = "unknown"))]
    assert_eq!(
        true,
        a.map_or(false, |x| x > 10),
    );

    let same_line = b.map_or(false, |x| x > 20); // cargo-renew: keep is-some-and-alias — alias on same line

    // cargo-renew: keep option-is-some-and
    assert_eq!(
        true,
        c.map_or(false, |x| x > 30),
    );

    same_line
}
"#,
    );

    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args(["--rules", rules_dir.to_str().unwrap()])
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
    // 2. `Makefile:2` (`[[keep]]` `contains = "KEEP_THIS_TARGET"`)
    // 3. `a.map_or(...)` inside `#[cfg(...)] assert_eq!(...)` (inline keep above attribute + multiline macro!)
    // 4. `b.map_or(...)` via alias `is-some-and-alias` on same line
    // Visible (3 total):
    // 1. `Window::unscoped` (`crates/app/src/lib.rs:9`)
    // 2. `c.map_or(...)` (`crates/app/src/lib.rs:26`, because line 23 `// cargo-renew: keep option-is-some-and` lacked a reason -> emits `warning:` and does NOT blindly suppress!)
    // 3. `Makefile:4` (`modern-job` without `KEEP_THIS_TARGET`)
    assert!(
        txt.contains("warning: inline `cargo-renew: keep` at crates/app/src/lib.rs:23"),
        "expected malformed inline keep warning:\n{txt}"
    );
    assert!(
        txt.contains("summary: 3 sites in 2 rules; suppressed by keep: 4 sites"),
        "unexpected report:\n{txt}"
    );
    assert!(!txt.contains("crates/app/src/lib.rs:5"));
    assert!(txt.contains("crates/app/src/lib.rs:9"));
    assert!(!txt.contains("crates/app/src/lib.rs:18"));
    assert!(!txt.contains("crates/app/src/lib.rs:21"));
    assert!(txt.contains("crates/app/src/lib.rs:26"));
    assert!(!txt.contains("Makefile:2"));
    assert!(txt.contains("Makefile:4"));
}

#[test]
fn stale_fingerprint_and_scoped_unused_keep_audit() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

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
        &ws_dir.join("crates/pkg-a/.cargo-renew.toml"),
        r#"[keep."src/lib.rs"]
"option-is-some-and@stale_target" = { fingerprint = "00000000deadbeef", reason = "Body changed so hash is stale." }
"option-is-some-and@already_modernized" = "Already migrated to is_some_and."
"#,
    );

    // 1. Full workspace scan:
    // - `stale_target` has 1 unique unsuppressed candidate in scope -> emits `stale-fingerprint` warning & summary!
    // - `already_modernized` has 0 candidates -> reported in `unused keep: 1`!
    let full_out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args(["--rules", rules_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(full_out.status.success());
    let full_txt = String::from_utf8_lossy(&full_out.stdout);
    assert!(
        full_txt.contains("warning: stale-fingerprint in crates/pkg-a/.cargo-renew.toml: `option-is-some-and@stale_target` at crates/pkg-a/src/lib.rs:2"),
        "expected stale-fingerprint warning:\n{full_txt}"
    );
    assert!(
        full_txt.contains("stale-fingerprint: 1 (crates/pkg-a/src/lib.rs:2 option-is-some-and)"),
        "expected stale-fingerprint in summary:\n{full_txt}"
    );
    assert!(
        full_txt.contains("unused keep: 1 (crates/pkg-a/.cargo-renew.toml: src/lib.rs option-is-some-and@already_modernized)"),
        "expected unused keep in summary:\n{full_txt}"
    );

    // 2. Narrowed scan `-p pkg-b`: `pkg-a` was NOT scanned, so `unused keep` MUST NOT appear!
    let narrow_pkg = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args(["--rules", rules_dir.to_str().unwrap(), "-p", "pkg-b"])
        .output()
        .unwrap();
    assert!(narrow_pkg.status.success());
    let narrow_pkg_txt = String::from_utf8_lossy(&narrow_pkg.stdout);
    assert!(
        !narrow_pkg_txt.contains("unused keep"),
        "untouched package keep must not be flagged under `-p pkg-b`:\n{narrow_pkg_txt}"
    );

    // 3. Narrowed scan `--rule risk-slice-rule`: `option-is-some-and` was NOT scanned, so `unused keep` MUST NOT appear!
    let narrow_rule = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--rule",
            "risk-slice-rule",
        ])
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
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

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
        &repo.join(".cargo-renew.toml"),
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

    // Create feature branch `feat`.
    run_git(&repo, &["checkout", "-b", "feat"]);

    // Advance `main` independently so `git diff main` (2-dot) would touch `src/main_branch_only.rs`,
    // whereas `merge-base main HEAD` (3-dot) MUST NOT include `main`'s independent changes!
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

    // Switch back to `feat`:
    // 1. Delete `to_be_deleted_a` and `to_be_deleted_b` (creating a pure deletion hunk `+5,0` right above `neighbor_of_deletion`!),
    // 2. Add `newly_added_on_feat` with a fresh finding,
    // 3. Add an UNTRACKED module `src/untracked_mod.rs` wired via `pub mod untracked_mod;`.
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

    // Snapshot `.git/index` raw bytes AND mtime BEFORE running `cargo renew --diff main`!
    let git_index_path = repo.join(".git/index");
    let index_bytes_before = fs::read(&git_index_path).expect("read .git/index before");
    let index_mtime_before = fs::metadata(&git_index_path)
        .expect("stat .git/index before")
        .modified()
        .expect("mtime before");

    let out = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args(["--rules", rules_dir.to_str().unwrap(), "--diff", "main"])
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
    assert_eq!(
        index_bytes_before, index_bytes_after,
        "`.git/index` bytes must remain 100% untouched!"
    );
    assert_eq!(
        index_mtime_before, index_mtime_after,
        "`.git/index` mtime must remain untouched (`--no-optional-locks`)!"
    );

    // Verify exact findings:
    // - `src/lib.rs:11` (`newly_added_on_feat`) IS reported!
    // - `src/untracked_mod.rs:2` (`from_untracked`) IS reported!
    // - `src/lib.rs:6` (`neighbor_of_deletion` right next to `+5,0` pure deletion hunk) is NOT reported!
    // - `src/main_branch_only.rs` (changed on `main` after fork point) is NOT reported!
    // - `kept_untouched` in `.cargo-renew.toml` is NOT falsely flagged as `unused keep`!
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
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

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

    // 1. Test `git worktree add` where `.git` is a regular FILE (`gitdir: ...`), not a directory!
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
    assert!(
        wt_dir.join(".git").is_file(),
        "expected `.git` in linked worktree to be a regular file!"
    );

    write_file_all(
        &wt_dir.join("src/lib.rs"),
        "pub fn old_line(a: Option<u32>) -> bool {\n    a.map_or(false, |x| x > 1)\n}\npub fn wt_added(b: Option<u32>) -> bool {\n    b.map_or(false, |x| x > 2)\n}\n",
    );

    let wt_out = Command::new(cargo_renew_bin())
        .current_dir(&wt_dir)
        .args(["--rules", rules_dir.to_str().unwrap(), "--diff", "main"])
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

    // 2. Test shallow clone (`git clone --depth 1`) where two branches diverged further back than depth 1!
    // Create two diverging commits on `main` and `diverged` in `origin_repo` so `--depth 1` has no merge-base.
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
    let file_url = format!("file://{}", origin_repo.canonicalize().unwrap().display());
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

    let shallow_out = Command::new(cargo_renew_bin())
        .current_dir(&shallow_dir)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--diff",
            "origin/diverged",
        ])
        .output()
        .unwrap();
    assert!(
        !shallow_out.status.success(),
        "shallow clone without reachable merge-base must exit 1 rather than silently falling back!"
    );
    let shallow_err = String::from_utf8_lossy(&shallow_out.stderr);
    assert!(
        shallow_err.contains("shallow") && shallow_err.contains("--unshallow"),
        "expected explicit shallow clone error, got: {shallow_err}"
    );
}

#[test]
fn stdin_diff_and_msrv_bump_unlocked_rules_notice() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

    let repo = tmp.path().join("ws_msrv");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    // Initial workspace with `[workspace.package]` having several fields above `rust-version = "1.70"`,
    // so a `-U3` unified diff of `rust-version = "1.85"` does NOT include the `[workspace.package]`
    // line in the hunk — testing full reverse-hunk TOML reconstruction on `--diff -`!
    write_file_all(
        &repo.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core-lib"]
resolver = "2"

[workspace.package]
version = "0.1.0"
authors = ["Team"]
license = "MIT OR Apache-2.0"
repository = "https://example.com/repo"
edition = "2021"
rust-version = "1.70"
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
pub fn Marker() -> u32 {
    10
}
"#,
    );
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial 1.70"]);

    // Bump `rust-version` from `1.70` -> `1.85` (which unlocks `std-lazylock-marker`, `since = 1.80` -> 1 rule!)
    // and touch `Marker()` in `lib.rs` so `-U3` context includes `context_untouched` on line 2 (`' '` context line!).
    write_file_all(
        &repo.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core-lib"]
resolver = "2"

[workspace.package]
version = "0.1.0"
authors = ["Team"]
license = "MIT OR Apache-2.0"
repository = "https://example.com/repo"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(
        &repo.join("crates/core-lib/src/lib.rs"),
        r#"pub fn context_untouched(a: Option<u32>) -> bool {
    a.map_or(false, |x| x > 1)
}
pub fn Marker() -> u32 {
    20
}
"#,
    );

    let patch_u3 = run_git(&repo, &["diff", "-U3"]);

    let mut child = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args(["--rules", rules_dir.to_str().unwrap(), "--diff", "-"])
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

    // 1. Context line 2 (`a.map_or(...)` in `-U3` patch) MUST NOT be flagged (`0 sites in 0 rules`)!
    // 2. `[workspace.package] rust-version` bump `1.70 -> 1.85` MUST report exact `1 catalog rule newly unlocked`!
    assert!(
        txt.contains("warning: MSRV/edition raised for `core-lib` (Rust 1.70 -> 1.85): 1 catalog rule newly unlocked across existing code; run `cargo renew --since 1.71` for a full package scan"),
        "expected MSRV bump unlocked rule warning:\n{txt}"
    );
    assert!(
        txt.contains("summary: 0 sites in 0 rules"),
        "context lines in `-U3` patch must not produce findings:\n{txt}"
    );
    assert!(
        txt.contains("MSRV/edition delta unlocked: 1 rule"),
        "expected MSRV delta count in summary:\n{txt}"
    );
}

#[cfg(unix)]
#[test]
fn jujutsu_priority_and_fork_point_revset_via_jj_adapter() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

    // Create a colocated `.jj` + `.git` workspace to prove `.jj` takes priority when `jj` is runnable!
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
        # Simulate working-copy lock contention when `--ignore-working-copy` is NOT passed!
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

    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .env("CARGO_RENEW_JJ_BIN", &mock_jj)
        .args(["--rules", rules_dir.to_str().unwrap(), "--diff", "trunk()"])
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
    assert!(
        logged_calls.contains("--ignore-working-copy"),
        "expected automatic `--ignore-working-copy` retry on lock contention:\n{logged_calls}"
    );
    assert!(
        logged_calls.contains("file show -r fork_point(trunk() | @) Cargo.toml"),
        "expected `jj file show` for MSRV delta base:\n{logged_calls}"
    );

    assert!(txt.contains("summary: 1 site in 1 rule"));
    assert!(txt.contains("src/lib.rs:5"));
    assert!(!txt.contains("src/lib.rs:2"));
    assert!(txt.contains("1 catalog rule newly unlocked"));
}

#[test]
fn bare_diff_since_post_conflict_compact_clippy_stdin_deny_warnings_and_exit_code_2() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_t05_rules_dir(&rules_dir);

    // Add a post-conflict pair (`outer-170` superseding `inner-190`) to verify `--since 1.85` runs
    // AFTER intra-file conflict resolution (`Р3-6`)!
    write_file_all(
        &rules_dir.join("rules/inner-190.toml"),
        r#"id = "inner-190"
requires = ["1.91::lib::duration_constructors_lite"]
confidence = "exact"
status = "stable"
default = "on"
earned = "MachineApplicable"
behavior = "none"
semver = "none"
message = "Replace `inner_old(x)` with `inner_new(x)`."
clippy-lint = { name = "clippy::manual_inner_190", relation = "same-fix" }

[[form]]
before = { expr = "inner_old($x)" }
after = [{ expr = "inner_new($x)" }]
"#,
    );
    write_file_all(
        &rules_dir.join("rules/outer-170.toml"),
        r#"id = "outer-170"
requires = ["1.70::lib::is_some_and"]
supersedes = ["inner-190"]
confidence = "exact"
status = "stable"
default = "on"
earned = "MachineApplicable"
behavior = "none"
semver = "none"
message = "Replace `outer_wrap(inner_old(x))` as a whole with `outer_modern(x)`."

[[form]]
before = { expr = "outer_wrap(inner_old($x))" }
after = [{ expr = "outer_modern($x)" }]
"#,
    );

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-b", "main"]);
    write_file_all(
        &repo.join("Cargo.toml"),
        r#"[package]
name = "t03b-cli-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.92"
"#,
    );
    write_file_all(
        &repo.join(".cargo-renew.toml"),
        r#"[keep."src/lib.rs"]
"option-is-some-and@unused_historical_fn" = "Filtered out under --since 1.85 so must not warn unused keep."
"#,
    );
    write_file_all(
        &repo.join("src/lib.rs"),
        r#"fn inner_old(x: u32) -> u32 { x }
fn outer_wrap(x: u32) -> u32 { x }

pub fn baseline(opt: Option<u32>) -> u32 {
    let _ = opt.map_or(false, |v| v > 0);
    outer_wrap(inner_old(1))
}
"#,
    );
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    // Modify working tree without committing: add standalone `inner_old(2)` on line 9 + untracked `Makefile`!
    write_file_all(
        &repo.join("src/lib.rs"),
        r#"fn inner_old(x: u32) -> u32 { x }
fn outer_wrap(x: u32) -> u32 { x }

pub fn baseline(opt: Option<u32>) -> u32 {
    let _ = opt.map_or(false, |v| v > 0);
    outer_wrap(inner_old(1))
}
pub fn dirty_wt() -> u32 {
    inner_old(2)
}
"#,
    );
    write_file_all(
        &repo.join("Makefile"),
        "check:\n\tcargo test -- --legacy-check-flag\n",
    );

    // 1. Bare `--diff --format compact`: compares working tree against `HEAD` (including untracked `Makefile`)!
    let bare_out = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--diff",
            "--format",
            "compact",
        ])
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
        bare_lines[0]
            .starts_with("Makefile:2:16: makefile-legacy-flag [since 1.70, MaybeIncorrect, ")
            && bare_lines[0].ends_with("] --legacy-check-flag -> --modern-check-flag"),
        "unexpected Makefile compact `old -> new` line:\n{}",
        bare_lines[0]
    );
    assert!(
        bare_lines[1].starts_with("src/lib.rs:9:5: inner-190 [since 1.91, MachineApplicable, ")
            && bare_lines[1].contains("] inner_old(2)"),
        "unexpected AST compact line:\n{}",
        bare_lines[1]
    );
    assert!(bare_lines[2].starts_with("summary: 2 sites in 2 rules"));

    // 2. `--since 1.85 --format compact`:
    //    - `outer_wrap(inner_old(1))` on line 6 was superseded by `outer-170` (`1.70`), so `inner-190` (`1.90`) MUST NOT leak out!
    //    - Only standalone `inner_old(2)` on line 9 survives!
    //    - `.cargo-renew.toml` `keep` for `option-is-some-and` (`1.70 < 1.85`) MUST NOT be flagged as `unused keep`!
    let since_out = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--since",
            "1.85",
            "--format",
            "compact",
        ])
        .output()
        .unwrap();
    assert!(since_out.status.success());
    let since_txt = String::from_utf8_lossy(&since_out.stdout);
    assert!(
        since_txt.contains("src/lib.rs:9:5: inner-190"),
        "expected standalone 1.90 site:\n{since_txt}"
    );
    assert!(
        !since_txt.contains("src/lib.rs:6:"),
        "superseded inner-190 inside outer-170 must NOT leak under --since 1.85:\n{since_txt}"
    );
    assert!(
        !since_txt.contains("unused keep"),
        "keep for < 1.85 rule must be excluded from unused-keep audit under --since 1.85:\n{since_txt}"
    );

    // 3. `--clippy-messages -` (stdin) with `level: "error"` (`-D warnings`) deduplicates `src/lib.rs:9`!
    let clippy_err_json = r#"{"message":"use inner_new","code":{"code":"clippy::manual_inner_190","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":0,"line_start":9,"line_end":9,"column_start":5,"column_end":17,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"rendered":null}
"#;
    let mut child = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--since",
            "1.85",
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

    // 4. Simultaneous `--diff -` and `--clippy-messages -` AND runtime CLI errors exit with code `2` (`Р3-6`)!
    let conflict_stdin = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--diff",
            "-",
            "--clippy-messages",
            "-",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict_stdin.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&conflict_stdin.stderr).contains("cannot both read from stdin"),
        "expected clear dual-stdin error message"
    );

    let unknown_rule = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--rule",
            "no-such-rule",
        ])
        .output()
        .unwrap();
    assert_eq!(unknown_rule.status.code(), Some(2));

    // 5. `Р5` CLI & VCS DX:
    //    - `cargo renew --diff src/lib.rs` disambiguates existing disk path into working-tree diff + `<path>`!
    //    - `--format github` emits native `::warning file=...,line=...,col=...,endLine=...,endColumn=...,title=...::`!
    //    - `--write-keep --reason "..."` idempotently appends `[[keep-entry]]` coexisting with `[keep."src/lib.rs"]`!
    //    - Shallow Git clone (`--depth 1`) surfaces `fetch-depth: 0` / `git fetch --unshallow` on missing base commit!
    let diff_path_out = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--diff",
            "src/lib.rs",
            "--format",
            "github",
        ])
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
            "::warning file=src/lib.rs,line=9,col=5,endLine=9,endColumn=17,title=inner-190::"
        ),
        "expected GitHub Actions annotation on `src/lib.rs:9` (and Makefile excluded by `--diff src/lib.rs`):\n{gh_txt}"
    );
    assert!(
        !gh_txt.contains("file=Makefile"),
        "`--diff src/lib.rs` must narrow working-tree diff to `src/lib.rs` only:\n{gh_txt}"
    );

    // `--write-keep` without `--reason` exits with code `2`:
    let wk_no_reason = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args(["--rules", rules_dir.to_str().unwrap(), "--write-keep"])
        .output()
        .unwrap();
    assert_eq!(wk_no_reason.status.code(), Some(2));

    // `--write-keep --reason "..."` coexists cleanly with existing `[keep."src/lib.rs"]` in `.cargo-renew.toml`!
    let wk_first = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--write-keep",
            "--reason",
            "Day-one onboarding baseline.",
        ])
        .output()
        .unwrap();
    assert!(
        wk_first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&wk_first.stderr)
    );
    let wk_first_txt = String::from_utf8_lossy(&wk_first.stdout);
    assert!(
        wk_first_txt.contains("wrote 4 new keep entries"),
        "expected 4 active findings baselined into `[[keep-entry]]`:\n{wk_first_txt}"
    );
    let cfg_on_disk = fs::read_to_string(repo.join(".cargo-renew.toml")).unwrap();
    assert!(
        cfg_on_disk.contains("[keep.\"src/lib.rs\"]") && cfg_on_disk.contains("[[keep-entry]]"),
        "expected `[keep.\"...\"]` and `[[keep-entry]]` to coexist in `.cargo-renew.toml`:\n{cfg_on_disk}"
    );

    // Subsequent scan reports 0 active sites, and re-running `--write-keep` is strictly idempotent (`0 new keep entries`)!
    let after_wk = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--format",
            "compact",
        ])
        .output()
        .unwrap();
    assert!(after_wk.status.success());
    let after_wk_txt = String::from_utf8_lossy(&after_wk.stdout);
    assert!(
        after_wk_txt.contains("summary: 0 sites in 0 rules; suppressed by keep: 4 sites"),
        "expected all 4 baselined findings suppressed without TOML conflict:\n{after_wk_txt}"
    );

    let wk_second = Command::new(cargo_renew_bin())
        .current_dir(&repo)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--write-keep",
            "--reason",
            "Day-one onboarding baseline.",
        ])
        .output()
        .unwrap();
    assert!(wk_second.status.success());
    assert!(
        String::from_utf8_lossy(&wk_second.stdout).contains("wrote 0 new keep entries"),
        "expected repeated `--write-keep` to be idempotent"
    );

    // Shallow clone (`git clone --depth 1 file://...`) + missing commit revision -> actionable `fetch-depth: 0` hint!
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
    let clone_status = Command::new("git")
        .args([
            "clone",
            "--depth",
            "1",
            &format!("file://{}", repo.display()),
            shallow_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(clone_status.success());

    let shallow_diff = Command::new(cargo_renew_bin())
        .current_dir(&shallow_dir)
        .args(["--rules", rules_dir.to_str().unwrap(), "--diff", &first_sha])
        .output()
        .unwrap();
    assert_eq!(shallow_diff.status.code(), Some(2));
    let shallow_err = String::from_utf8_lossy(&shallow_diff.stderr);
    assert!(
        shallow_err.contains("fetch-depth: 0") && shallow_err.contains("--unshallow"),
        "expected shallow-clone CI hint in stderr:\n{shallow_err}"
    );
}
