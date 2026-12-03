//! Integration tests for opt-in `--fix` mode:
//! - `--dry-run` immutability,
//! - `MachineApplicable`-only default vs `--allow-maybe-incorrect`,
//! - Git clean-tree guard and `--allow-dirty`,
//! - multi-pass nested deferred edits,
//! - symlink workspace-root escape rejection,
//! - transactional `--verify` happy path and rollback on `cargo check` failure,
//! - invalid CLI flag combination rejections.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn cargo_modernize_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-modernize"))
}

fn write_file_all(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, contents).expect("write file");
}

fn run_cmd(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(cargo_modernize_bin())
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run cargo-modernize");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn init_clean_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "Test User"][..],
        &["config", "user.email", "test@example.com"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    }
}

fn create_sample_workspace() -> TempDir {
    let td = TempDir::new().expect("tempdir");
    write_file_all(
        &td.path().join("Cargo.toml"),
        r#"[package]
name = "fix-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    write_file_all(
        &td.path().join("src/lib.rs"),
        r#"use std::collections::hash_map::DefaultHasher;
use std::time::Duration;

pub struct NoDebug;

pub fn machine_applicable(bytes: &[u8]) -> (Duration, DefaultHasher, Result<&str, std::str::Utf8Error>) {
    (
        Duration::from_secs(300),
        DefaultHasher::new(),
        std::str::from_utf8(bytes),
    )
}

pub fn maybe_incorrect_debug_ok(res: Result<i32, &str>) {
    assert!(matches!(res, Ok(1)));
}

pub fn maybe_incorrect_non_debug(res: Result<NoDebug, &str>) {
    assert!(matches!(res, Ok(_)));
}
"#,
    );
    td
}

#[test]
fn fix_dry_run_and_machine_applicable_only_vs_allow_maybe_incorrect() {
    let td = create_sample_workspace();
    let lib_rs = td.path().join("src/lib.rs");
    let before = fs::read_to_string(&lib_rs).unwrap();

    // 1. `--fix --dry-run` leaves files byte-for-byte untouched.
    let (code, stdout, stderr) = run_cmd(td.path(), &["--fix", "--dry-run"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("dry-run: would apply 3 fixes across 1 file"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("skipped 2 maybe-incorrect (pass --allow-maybe-incorrect)"),
        "stdout: {stdout}"
    );
    assert_eq!(fs::read_to_string(&lib_rs).unwrap(), before);

    // 2. `--fix` applies ONLY MachineApplicable edits, leaving MaybeIncorrect untouched.
    let (code, stdout, stderr) = run_cmd(td.path(), &["--fix"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("applied 3 fixes across 1 file (3 rules)"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("skipped 2 maybe-incorrect"),
        "stdout: {stdout}"
    );
    let after = fs::read_to_string(&lib_rs).unwrap();
    assert!(after.contains("use std::hash::DefaultHasher;"), "{after}");
    assert!(after.contains("Duration::from_mins(5)"), "{after}");
    assert!(after.contains("str::from_utf8(bytes)"), "{after}");
    assert!(
        after.contains("assert!(matches!(res, Ok(1)));"),
        "MaybeIncorrect must remain untouched without --allow-maybe-incorrect:\n{after}"
    );
}

#[test]
fn fix_enforces_clean_git_tree_unless_allow_dirty() {
    let td = create_sample_workspace();
    init_clean_git_repo(td.path());

    // Dirty the tracked file.
    let lib_rs = td.path().join("src/lib.rs");
    let mut dirty_src = fs::read_to_string(&lib_rs).unwrap();
    dirty_src.push_str("\n// local uncommitted edit\n");
    fs::write(&lib_rs, &dirty_src).unwrap();

    // Without `--allow-dirty`, `--fix` refuses with exit 2 and leaves file untouched.
    let (code, _stdout, stderr) = run_cmd(td.path(), &["--fix"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("dirty Git working tree"),
        "expected dirty-tree error, got stderr: {stderr}"
    );
    assert_eq!(fs::read_to_string(&lib_rs).unwrap(), dirty_src);

    // With `--allow-dirty`, `--fix` succeeds.
    let (code, stdout, stderr) = run_cmd(td.path(), &["--fix", "--allow-dirty"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("applied 3 fixes"), "stdout: {stdout}");
    assert!(
        fs::read_to_string(&lib_rs)
            .unwrap()
            .contains("Duration::from_mins(5)")
    );
}

#[test]
fn fix_verify_passes_for_valid_edits_and_rolls_back_all_files_on_compile_failure() {
    let td = create_sample_workspace();
    let lib_rs = td.path().join("src/lib.rs");
    let extra_rs = td.path().join("src/extra.rs");
    write_file_all(
        &extra_rs,
        "pub fn extra() -> std::time::Duration { std::time::Duration::from_secs(120) }\n",
    );
    let mut lib_with_mod = fs::read_to_string(&lib_rs).unwrap();
    lib_with_mod.insert_str(0, "pub mod extra;\n");
    fs::write(&lib_rs, &lib_with_mod).unwrap();

    let orig_lib = fs::read(&lib_rs).unwrap();
    let orig_extra = fs::read(&extra_rs).unwrap();

    // 1. Rollback path: `--allow-maybe-incorrect --verify` rewrites `assert!(matches!(res, Ok(_)))`
    //    on `NoDebug` (which lacks `Debug`), causing `cargo check` to fail — BOTH `src/lib.rs` and
    //    `src/extra.rs` must roll back byte-for-byte!
    let (code, _stdout, stderr) =
        run_cmd(td.path(), &["--fix", "--allow-maybe-incorrect", "--verify"]);
    assert_eq!(
        code, 2,
        "expected exit 2 on failed --verify; stderr: {stderr}"
    );
    assert!(
        stderr.contains("rolled back 2 modified file(s)"),
        "expected rollback message, got stderr:\n{stderr}"
    );
    assert_eq!(
        fs::read(&lib_rs).unwrap(),
        orig_lib,
        "src/lib.rs must be restored byte-for-byte on rollback"
    );
    assert_eq!(
        fs::read(&extra_rs).unwrap(),
        orig_extra,
        "src/extra.rs must be restored byte-for-byte on rollback"
    );

    // 2. Happy path: default `--fix --verify` applies only MachineApplicable edits, which compile cleanly!
    let (code, stdout, stderr) = run_cmd(td.path(), &["--fix", "--verify"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("applied 4 fixes across 2 files")
            && stdout.contains("verified: cargo check passed"),
        "stdout: {stdout}"
    );
    assert!(
        fs::read_to_string(&extra_rs)
            .unwrap()
            .contains("Duration::from_mins(2)")
    );
}

#[test]
fn fix_resolves_nested_deferred_edits_across_multiple_passes() {
    let td = TempDir::new().expect("tempdir");
    write_file_all(
        &td.path().join("Cargo.toml"),
        r#"[package]
name = "nested-fix"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    // Outer `let-else` preserves its diverging `return Duration::from_secs(300)` hole, so Pass 1
    // emits both overlapping edits, applies inner `Duration::from_mins(5)` while deferring
    // `let-else`, and Pass 2 applies `let Some(v) = opt else { return Duration::from_mins(5); };`.
    let lib_rs = td.path().join("src/lib.rs");
    write_file_all(
        &lib_rs,
        r#"use std::time::Duration;

pub fn get_or_default(opt: Option<Duration>) -> Duration {
    let v = match opt {
        Some(v) => v,
        None => return Duration::from_secs(300),
    };
    v
}
"#,
    );
    let (code, stdout, stderr) =
        run_cmd(td.path(), &["--fix", "--allow-maybe-incorrect", "--verify"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("applied 2 fixes across 1 file") && stdout.contains("in 2 passes"),
        "expected 2 passes for nested edits, got stdout: {stdout}"
    );
    let after = fs::read_to_string(&lib_rs).unwrap();
    assert!(after.contains("let Some(v) = opt else"), "{after}");
    assert!(after.contains("Duration::from_mins(5)"), "{after}");
}

#[cfg(unix)]
#[test]
fn fix_refuses_symlink_escaping_workspace_root() {
    use std::os::unix::fs::symlink;

    let parent = TempDir::new().expect("tempdir");
    let outside_file = parent.path().join("outside.rs");
    let outside_orig =
        "pub fn ext() -> std::time::Duration { std::time::Duration::from_secs(120) }\n";
    write_file_all(&outside_file, outside_orig);

    let ws_dir = parent.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "sym-test"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    write_file_all(&ws_dir.join("src/lib.rs"), "pub mod escaped;\n");
    symlink(&outside_file, ws_dir.join("src/escaped.rs")).expect("create symlink");

    let (code, _stdout, stderr) = run_cmd(&ws_dir, &["--fix"]);
    assert_eq!(
        code, 2,
        "expected exit 2 for symlink escape; stderr: {stderr}"
    );
    assert!(
        stderr.contains("escapes workspace root"),
        "expected workspace-root escape rejection, got stderr:\n{stderr}"
    );
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        outside_orig,
        "external file outside workspace root must never be modified"
    );
}

#[test]
fn fix_rejects_invalid_flag_combinations() {
    let td = create_sample_workspace();
    for bad_args in [
        &["--dry-run"][..],
        &["--allow-maybe-incorrect"][..],
        &["--allow-dirty"][..],
        &["--verify"][..],
        &["--fix", "--check"][..],
        &["--fix", "--write-keep", "--reason", "x"][..],
        &["--fix", "--dry-run", "--verify"][..],
        &["--fix", "explain", "duration-units"][..],
    ] {
        let (code, _stdout, stderr) = run_cmd(td.path(), bad_args);
        assert_eq!(
            code, 2,
            "expected exit 2 for {bad_args:?}, got {code}; stderr: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn fix_rolls_back_earlier_files_when_later_file_in_pass_errors() {
    use std::os::unix::fs::symlink;

    let parent = TempDir::new().unwrap();
    let outside_file = parent.path().join("outside.rs");
    let outside_orig =
        "pub fn ext() -> std::time::Duration { std::time::Duration::from_secs(60) }\n";
    write_file_all(&outside_file, outside_orig);

    let ws_dir = parent.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "partial-rollback-test"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        "pub mod a_ok;\npub mod z_escaped;\n",
    );
    let a_orig =
        "pub fn ok_fn() -> std::time::Duration { std::time::Duration::from_secs(5 * 60) }\n";
    write_file_all(&ws_dir.join("src/a_ok.rs"), a_orig);
    symlink(&outside_file, ws_dir.join("src/z_escaped.rs")).expect("create symlink");

    let (code, _stdout, stderr) = run_cmd(&ws_dir, &["--fix"]);
    assert_eq!(
        code, 2,
        "expected exit 2 on mid-pass symlink escape; stderr: {stderr}"
    );
    assert!(
        stderr.contains("escapes workspace root"),
        "expected escape error in stderr:\n{stderr}"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("src/a_ok.rs")).unwrap(),
        a_orig,
        "src/a_ok.rs written earlier in the same pass MUST be rolled back byte-for-byte"
    );
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        outside_orig,
        "external file outside workspace root must remain untouched"
    );
}
