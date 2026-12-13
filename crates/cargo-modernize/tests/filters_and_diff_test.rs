//! End-to-end integration tests for Clippy dedup, `keep`, `--diff` (Git/Jujutsu/stdin),
//! `--since`, `--write-keep`, `--check`, and `--format compact|github`.

mod common;

use common::{
    ClippySpanFixture, git_file_url, make_clippy_json_line, run_git, run_modernize,
    run_modernize_with_env, run_modernize_with_stdin, write_file_all,
};
use std::fs;
use std::process::Command;
use tempfile::TempDir;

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

    let clippy_jsonl = [
        make_clippy_json_line(&ClippySpanFixture {
            file_name: "src/lib.rs",
            line_start: 3,
            line_end: 3,
            byte_start: off_r1,
            byte_end: off_r1 + 26,
            lint_code: "clippy::unnecessary_map_or",
            level: "warning",
            suggested_replacement: None,
        }),
        make_clippy_json_line(&ClippySpanFixture {
            file_name: "src/lib.rs",
            line_start: 4,
            line_end: 4,
            byte_start: off_r2,
            byte_end: off_r2 + 26,
            lint_code: "clippy::unnecessary_map_or",
            level: "error",
            suggested_replacement: Some("b.is_some_and(|x| x > 2)"),
        }),
        make_clippy_json_line(&ClippySpanFixture {
            file_name: "src/lib.rs",
            line_start: 5,
            line_end: 5,
            byte_start: off_r3,
            byte_end: off_r3 + 26,
            lint_code: "clippy::needless_borrow",
            level: "warning",
            suggested_replacement: Some("c.is_some_and(|x| x > 3)"),
        }),
        make_clippy_json_line(&ClippySpanFixture {
            file_name: "src/lib.rs",
            line_start: 8,
            line_end: 8,
            byte_start: off_line8,
            byte_end: off_line8 + 15,
            lint_code: "clippy::unnecessary_map_or",
            level: "warning",
            suggested_replacement: None,
        }),
        make_clippy_json_line(&ClippySpanFixture {
            file_name: "src/lib.rs",
            line_start: 7,
            line_end: 7,
            byte_start: off_r5,
            byte_end: off_r5 + 50,
            lint_code: "clippy::manual_unwrap_or",
            level: "warning",
            suggested_replacement: Some("arc.as_ref().clone()"),
        }),
    ]
    .join("\n");
    let clippy_path = tmp.path().join("clippy.jsonl");
    write_file_all(&clippy_path, &clippy_jsonl);

    let no_clippy = run_modernize(&ws_dir, &[]);
    assert!(no_clippy.success(), "stderr: {}", no_clippy.stderr);
    assert!(
        no_clippy.stdout.contains("summary: 5 sites in 2 rules"),
        "unexpected report:\n{}",
        no_clippy.stdout
    );
    assert!(no_clippy.stdout.contains("Clippy messages not supplied"));

    let with_clippy = run_modernize(
        &ws_dir,
        &["--clippy-messages", clippy_path.to_str().unwrap()],
    );
    assert!(with_clippy.success(), "stderr: {}", with_clippy.stderr);
    assert!(
        !with_clippy.stdout.contains("Clippy messages not supplied"),
        "must not warn when --clippy-messages is supplied:\n{}",
        with_clippy.stdout
    );
    assert!(
        with_clippy
            .stdout
            .contains("summary: 3 sites in 2 rules; suppressed by Clippy: 2 sites"),
        "unexpected summary:\n{}",
        with_clippy.stdout
    );
    assert!(!with_clippy.stdout.contains("src/lib.rs:3"));
    assert!(!with_clippy.stdout.contains("src/lib.rs:4"));
    assert!(with_clippy.stdout.contains("src/lib.rs:5"));
    assert!(with_clippy.stdout.contains("src/lib.rs:6"));
    assert!(with_clippy.stdout.contains("src/lib.rs:7"));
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

    let res = run_modernize(&ws_dir, &["--disable", "cargo-lints-table"]);
    assert!(res.success(), "stderr: {}", res.stderr);
    assert!(
        res.stdout
            .contains("summary: 3 sites in 2 rules; suppressed by Clippy: 4 sites"),
        "unexpected report:\n{}",
        res.stdout
    );
    assert!(
        res.stdout
            .contains("crates/pkg-manifest-allow/src/lib.rs:5")
    );
    assert!(
        res.stdout
            .contains("crates/pkg-manifest-allow/src/sub.rs:7")
    );
    assert!(res.stdout.contains("crates/pkg-root-allow/src/child.rs:13"));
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

    let bad = run_modernize(&ws_dir, &[]);
    assert_eq!(bad.code, 2, "bare hex hash must exit 2");
    assert!(
        bad.stderr.contains("bare fingerprint hash"),
        "expected bare-hash error message, got: {}",
        bad.stderr
    );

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

    let res = run_modernize(&ws_dir, &[]);
    assert!(res.success(), "stderr: {}", res.stderr);
    assert!(
        res.stdout
            .contains("warning: inline `cargo-modernize: keep` at crates/app/src/lib.rs:24"),
        "expected malformed inline keep warning:\n{}",
        res.stdout
    );
    assert!(
        res.stdout
            .contains("summary: 3 sites in 2 rules; suppressed by keep: 4 sites"),
        "unexpected report:\n{}",
        res.stdout
    );
    assert!(!res.stdout.contains("crates/app/src/lib.rs:6"));
    assert!(res.stdout.contains("crates/app/src/lib.rs:10"));
    assert!(!res.stdout.contains("crates/app/src/lib.rs:19"));
    assert!(!res.stdout.contains("crates/app/src/lib.rs:22"));
    assert!(res.stdout.contains("crates/app/src/lib.rs:27"));
    assert!(!res.stdout.contains("Makefile:2"));
    assert!(res.stdout.contains("Makefile:4"));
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

    let full = run_modernize(&ws_dir, &[]);
    assert!(full.success(), "stderr: {}", full.stderr);
    assert!(
        full.stdout.contains(
            "warning: stale-fingerprint in crates/pkg-a/.cargo-modernize.toml: `option-is-some-and@stale_target` at crates/pkg-a/src/lib.rs:2"
        ),
        "expected stale-fingerprint warning:\n{}",
        full.stdout
    );
    assert!(
        full.stdout
            .contains("stale-fingerprint: 1 (crates/pkg-a/src/lib.rs:2 option-is-some-and)"),
        "expected stale-fingerprint in summary:\n{}",
        full.stdout
    );
    assert!(
        full.stdout.contains(
            "unused keep: 1 (crates/pkg-a/.cargo-modernize.toml: src/lib.rs option-is-some-and@already_modernized)"
        ),
        "expected unused keep in summary:\n{}",
        full.stdout
    );

    let narrow_pkg = run_modernize(&ws_dir, &["-p", "pkg-b"]);
    assert!(narrow_pkg.success());
    assert!(
        !narrow_pkg.stdout.contains("unused keep"),
        "untouched package keep must not be flagged under `-p pkg-b`:\n{}",
        narrow_pkg.stdout
    );

    let narrow_rule = run_modernize(&ws_dir, &["--rule", "arc-unwrap-or-clone"]);
    assert!(narrow_rule.success());
    assert!(
        !narrow_rule.stdout.contains("unused keep"),
        "unscanned rule keep must not be flagged under `--rule`:\n{}",
        narrow_rule.stdout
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

    let res = run_modernize(&repo, &["--diff", "main"]);
    assert!(res.success(), "stderr: {}", res.stderr);

    let index_bytes_after = fs::read(&git_index_path).expect("read .git/index after");
    let index_mtime_after = fs::metadata(&git_index_path)
        .expect("stat .git/index after")
        .modified()
        .expect("mtime after");
    assert_eq!(index_bytes_before, index_bytes_after);
    assert_eq!(index_mtime_before, index_mtime_after);

    assert!(
        res.stdout.contains("summary: 2 sites in 1 rule"),
        "unexpected diff report:\n{}",
        res.stdout
    );
    assert!(res.stdout.contains("src/lib.rs:11"));
    assert!(res.stdout.contains("src/untracked_mod.rs:2"));
    assert!(!res.stdout.contains("src/lib.rs:6"));
    assert!(!res.stdout.contains("main_branch_only.rs"));
    assert!(!res.stdout.contains("unused keep"));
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

    let wt_res = run_modernize(&wt_dir, &["--diff", "main"]);
    assert!(
        wt_res.success(),
        "worktree `--diff` failed: {}",
        wt_res.stderr
    );
    assert!(wt_res.stdout.contains("summary: 1 site in 1 rule"));
    assert!(wt_res.stdout.contains("src/lib.rs:5"));
    assert!(!wt_res.stdout.contains("src/lib.rs:2"));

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

    let shallow_res = run_modernize(&shallow_dir, &["--diff", "origin/diverged"]);
    assert_eq!(shallow_res.code, 2);
    assert!(
        shallow_res.stderr.contains("shallow") && shallow_res.stderr.contains("--unshallow"),
        "expected explicit shallow clone error, got: {}",
        shallow_res.stderr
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
    let res = run_modernize_with_stdin(&repo, &["--diff", "-"], patch_u3.as_bytes());
    assert!(res.success(), "stderr: {}", res.stderr);
    assert!(
        res.stdout.contains("summary: 1 site in 1 rule"),
        "changed line must be reported while untouched `-U3` context line is excluded:\n{}",
        res.stdout
    );
    assert!(res.stdout.contains("crates/core-lib/src/lib.rs:5"));
    assert!(!res.stdout.contains("crates/core-lib/src/lib.rs:2"));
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

    let res = run_modernize_with_env(
        &ws_dir,
        &["--diff", "trunk()"],
        &[("CARGO_MODERNIZE_JJ_BIN", mock_jj.as_os_str())],
    );
    assert!(res.success(), "stderr: {}", res.stderr);

    let logged_calls = fs::read_to_string(&jj_log).unwrap();
    assert!(
        logged_calls.contains("diff --from fork_point(trunk() | @) --to @ --git --context 0"),
        "expected `fork_point(<rev> | @)` revset in jj call:\n{logged_calls}"
    );
    assert!(logged_calls.contains("--ignore-working-copy"));
    assert!(res.stdout.contains("summary: 1 site in 1 rule"));
    assert!(res.stdout.contains("src/lib.rs:5"));
    assert!(!res.stdout.contains("src/lib.rs:2"));
}

fn create_dirty_git_flags_repo() -> (TempDir, std::path::PathBuf) {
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
    (tmp, repo)
}

#[test]
fn bare_diff_since_and_clippy_stdin_error_level_dedup() {
    let (_tmp, repo) = create_dirty_git_flags_repo();

    let bare = run_modernize(&repo, &["--diff", "--format", "compact"]);
    assert!(bare.success(), "stderr: {}", bare.stderr);
    let bare_lines: Vec<&str> = bare.stdout.lines().collect();
    assert_eq!(
        bare_lines.len(),
        3,
        "expected 2 site lines + 1 summary line:\n{}",
        bare.stdout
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

    let since = run_modernize(&repo, &["--since", "1.85", "--format", "compact"]);
    assert!(since.success());
    assert!(since.stdout.contains("src/lib.rs:7:5: duration-units"));
    assert!(since.stdout.contains("Makefile:2:16: libtest-no-capture"));
    assert!(!since.stdout.contains("option-is-some-and"));
    assert!(!since.stdout.contains("unused keep"));

    let clippy_err_json = r#"{"message":"use from_mins","code":{"code":"clippy::duration_suboptimal_units","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":0,"line_start":7,"line_end":7,"column_start":5,"column_end":29,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[{"message":"try","code":null,"level":"help","spans":[{"file_name":"src/lib.rs","byte_start":0,"byte_end":0,"line_start":7,"line_end":7,"column_start":5,"column_end":29,"is_primary":true,"text":[],"label":null,"suggested_replacement":"Duration::from_mins(2)","suggestion_applicability":"MachineApplicable","expansion":null}],"children":[],"rendered":null}],"rendered":null}
"#;
    let stdin_clippy = run_modernize_with_stdin(
        &repo,
        &[
            "--since",
            "1.90",
            "--clippy-messages",
            "-",
            "--format",
            "compact",
        ],
        clippy_err_json.as_bytes(),
    );
    assert!(stdin_clippy.success(), "stderr: {}", stdin_clippy.stderr);
    assert!(
        stdin_clippy
            .stdout
            .contains("summary: 0 sites in 0 rules; suppressed by Clippy: 1 site"),
        "error-level Clippy lint from stdin must deduplicate finding:\n{}",
        stdin_clippy.stdout
    );
}

#[test]
fn diff_path_disambiguation_github_format_and_write_keep_idempotency() {
    let (_tmp, repo) = create_dirty_git_flags_repo();

    let diff_path = run_modernize(&repo, &["--diff", "src/lib.rs", "--format", "github"]);
    assert!(diff_path.success(), "stderr: {}", diff_path.stderr);
    assert!(
        diff_path.stdout.contains(
            "::warning file=src/lib.rs,line=7,col=5,endLine=7,endColumn=29,title=duration-units::"
        ),
        "expected GitHub Actions annotation on `src/lib.rs:7`:\n{}",
        diff_path.stdout
    );
    assert!(!diff_path.stdout.contains("file=Makefile"));

    let check_before = run_modernize(&repo, &["--check"]);
    assert_eq!(check_before.code, 1);

    let wk_first = run_modernize(
        &repo,
        &["--write-keep", "--reason", "Day-one onboarding baseline."],
    );
    assert!(wk_first.success(), "stderr: {}", wk_first.stderr);
    assert!(
        wk_first.stdout.contains("wrote 3 new keep entries"),
        "expected 3 active findings baselined into `[[keep-entry]]`:\n{}",
        wk_first.stdout
    );
    let cfg_on_disk = fs::read_to_string(repo.join(".cargo-modernize.toml")).unwrap();
    assert!(
        cfg_on_disk.contains("[keep.\"src/lib.rs\"]") && cfg_on_disk.contains("[[keep-entry]]")
    );

    let after_wk = run_modernize(&repo, &["--check", "--format", "compact"]);
    assert_eq!(after_wk.code, 0);
    assert!(
        after_wk
            .stdout
            .contains("summary: 0 sites in 0 rules; suppressed by keep: 3 sites"),
        "expected all 3 baselined findings suppressed:\n{}",
        after_wk.stdout
    );

    let wk_second = run_modernize(
        &repo,
        &["--write-keep", "--reason", "Day-one onboarding baseline."],
    );
    assert!(wk_second.success());
    assert!(wk_second.stdout.contains("wrote 0 new keep entries"));
}

#[test]
fn shallow_clone_missing_commit_emits_fetch_depth_hint() {
    let (tmp, repo) = create_dirty_git_flags_repo();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "second commit"]);
    let first_sha = run_git(&repo, &["rev-parse", "HEAD~1"]).trim().to_string();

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

    let shallow_diff = run_modernize(&shallow_dir, &["--diff", &first_sha]);
    assert_eq!(shallow_diff.code, 2);
    assert!(
        shallow_diff.stderr.contains("fetch-depth: 0")
            && shallow_diff.stderr.contains("--unshallow"),
        "expected shallow-clone CI hint in stderr:\n{}",
        shallow_diff.stderr
    );
}

#[test]
fn diff_rejects_option_like_flags_stdin_conflict_unknown_rule_and_missing_reason() {
    let (_tmp, repo) = create_dirty_git_flags_repo();

    let evil_sep = run_modernize(&repo, &["--diff", "--evil-flag"]);
    assert_eq!(evil_sep.code, 2, "stderr: {}", evil_sep.stderr);

    let evil_eq = run_modernize(&repo, &["--diff=--evil-flag"]);
    assert_eq!(evil_eq.code, 2, "stderr: {}", evil_eq.stderr);
    assert!(
        evil_eq.stderr.contains("must not start with `-`"),
        "stderr: {}",
        evil_eq.stderr
    );

    let evil_range = run_modernize(&repo, &["--diff=HEAD..--all"]);
    assert_eq!(evil_range.code, 2, "stderr: {}", evil_range.stderr);
    assert!(
        evil_range.stderr.contains("must not start with `-`"),
        "stderr: {}",
        evil_range.stderr
    );

    let conflict_stdin = run_modernize(&repo, &["--diff", "-", "--clippy-messages", "-"]);
    assert_eq!(conflict_stdin.code, 2);
    assert!(
        conflict_stdin
            .stderr
            .contains("cannot both read from stdin")
    );

    let unknown_rule = run_modernize(&repo, &["--rule", "no-such-rule"]);
    assert_eq!(unknown_rule.code, 2);

    let wk_no_reason = run_modernize(&repo, &["--write-keep"]);
    assert_eq!(wk_no_reason.code, 2);

    let wk_blank_reason = run_modernize(&repo, &["--write-keep", "--reason", "   "]);
    assert_eq!(wk_blank_reason.code, 2);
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
        let res = run_modernize(
            ws,
            &[
                "--enable",
                "does-not-exist",
                "--disable",
                "also-unknown",
                "--enable",
                "integer-sign-cast",
                "--format",
                fmt,
            ],
        );
        assert!(res.success(), "format={fmt} failed: {}", res.stderr);
        assert!(
            res.stdout
                .contains("unknown rule `does-not-exist` in --enable"),
            "format={fmt} missing unknown --enable warning:\n{}",
            res.stdout
        );
        assert!(
            res.stdout
                .contains("unknown rule `also-unknown` in --disable"),
            "format={fmt} missing unknown --disable warning:\n{}",
            res.stdout
        );
        assert!(
            res.stdout
                .contains("rule `integer-sign-cast` in --enable is guideline-only (C4)"),
            "format={fmt} missing C4 guideline-only warning:\n{}",
            res.stdout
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

    let garbage = run_modernize_with_stdin(
        &repo,
        &["--diff", "-", "--check"],
        b"not a unified diff at all\n",
    );
    assert_eq!(garbage.code, 2);
    assert!(
        garbage.stderr.contains("valid unified diff"),
        "stderr: {}",
        garbage.stderr
    );

    let mismatch = run_modernize(&repo, &["--diff", "HEAD~2..HEAD~1"]);
    assert_eq!(mismatch.code, 2);
    assert!(
        mismatch
            .stderr
            .contains("does not match checked-out `HEAD`"),
        "stderr: {}",
        mismatch.stderr
    );

    let matched = run_modernize(&repo, &["--diff", "HEAD~1..HEAD"]);
    assert!(
        matched.success(),
        "matching range stderr: {}",
        matched.stderr
    );

    for bad_patch in [
        "@@ broken\n",
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ nonsense @@\n+pub fn x() {}\n",
    ] {
        let bad =
            run_modernize_with_stdin(&repo, &["--diff", "-", "--check"], bad_patch.as_bytes());
        assert_eq!(
            bad.code, 2,
            "malformed hunk must exit 2 for patch={bad_patch:?}; stderr={}",
            bad.stderr
        );
        assert!(
            bad.stderr.contains("malformed unified diff hunk header"),
            "stderr: {}",
            bad.stderr
        );
    }

    write_file_all(
        &repo.join("src/lib.rs"),
        "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    let dis = run_modernize(
        &repo,
        &[
            "--rule",
            "duration-units",
            "--disable",
            "duration-units",
            "--check",
        ],
    );
    assert_eq!(
        dis.code, 0,
        "--rule X --disable X must disable X; stdout={}\nstderr={}",
        dis.stdout, dis.stderr
    );
}
