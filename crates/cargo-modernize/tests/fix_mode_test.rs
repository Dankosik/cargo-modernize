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

#[test]
fn fix_audit_soundness_regressions_preserve_compilation_and_semantics() {
    let td = TempDir::new().expect("tempdir");
    write_file_all(
        &td.path().join("Cargo.toml"),
        r#"[package]
name = "audit-soundness"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    // Combines all audit MachineApplicable soundness regressions into one crate with
    // `#![deny(unused_imports, unused_unsafe)]`:
    // - inline `mod` inside `fn` shadowing `Error` (`scope/resolve.rs`)
    // - shadowed `mod core` (`str-from-utf8`) and `mod std` (`std-hash-exports`, `core-ffi-c-types`)
    // - shadowed `macro_rules! vec` (`vec!(Duration::from_secs(60))`)
    // - strict-build unused import / unused unsafe (`io-error-other`, `task-ready`, `c-str-literals`)
    // - `box-into-non-null` with unsafe inner expr (`make_box()`)
    let lib_rs = td.path().join("src/lib.rs");
    let orig = r#"#![deny(unused_imports, unused_unsafe)]

use core::ffi::CStr;
use std::io::{Error, ErrorKind};
use std::ptr::NonNull;

pub fn io_other_unused_import() -> Error {
    Error::new(ErrorKind::Other, "boom")
}

pub fn task_ready_unused_import(x: core::task::Poll<i32>) -> core::task::Poll<i32> {
    use core::task::Poll;
    let v = match x {
        Poll::Ready(t) => t,
        Poll::Pending => return Poll::Pending,
    };
    core::task::Poll::Ready(v + 1)
}

pub fn cstr_multi_stmt_unsafe() -> &'static CStr {
    unsafe {
        let x = 1;
        let _ = x;
        CStr::from_bytes_with_nul_unchecked(b"abc\0")
    }
}

pub fn inline_mod_inside_fn() -> Error {
    mod inner {
        pub struct Error;
        impl Error {
            pub fn new(_: std::io::ErrorKind, _: &str) -> Self {
                Self
            }
        }
        pub fn g() -> Error {
            Error::new(std::io::ErrorKind::Other, "x")
        }
    }
    let _ = inner::g();
    Error::other("ok")
}

pub mod shadowed_sources {
    mod core {
        pub mod str {
            pub const fn from_utf8(_: &[u8]) -> Result<&'static ::core::primitive::str, ()> {
                Ok("fixture")
            }
        }
    }
    mod std {
        pub mod collections {
            pub mod hash_map {
                pub struct DefaultHasher;
            }
        }
        pub mod os {
            pub mod raw {
                pub struct c_int;
            }
        }
    }

    pub const fn check_str() -> usize {
        match core::str::from_utf8(b"x") {
            Ok(s) => s.len(),
            Err(()) => 0,
        }
    }

    pub fn check_hash() -> std::collections::hash_map::DefaultHasher {
        std::collections::hash_map::DefaultHasher
    }

    pub fn check_ffi() -> std::os::raw::c_int {
        std::os::raw::c_int
    }
}
const _: () = assert!(shadowed_sources::check_str() == 7);

macro_rules! vec {
    (std::time::Duration::from_secs(60)) => {
        1
    };
    ($e:expr) => {
        2
    };
}
pub const fn check_shadowed_vec() -> usize {
    vec!(std::time::Duration::from_secs(60))
}
const _: () = assert!(check_shadowed_vec() == 1);

unsafe fn make_box() -> Box<i32> {
    Box::new(1)
}
pub fn check_box_unsafe_inner() -> NonNull<i32> {
    unsafe { NonNull::new_unchecked(Box::into_raw(make_box())) }
}
"#;
    write_file_all(&lib_rs, orig);

    // Run `--fix --verify` with `--assume-rust-version 1.100`: NONE of the unsafe/shadowed/strict
    // cases may be applied as `MachineApplicable`, and `cargo check` must stay green.
    let (code, stdout, stderr) = run_cmd(
        td.path(),
        &["--fix", "--verify", "--assume-rust-version", "1.100"],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("no applicable fixes"),
        "all soundness regressions must either be rejected or downgraded to MaybeIncorrect, got:\n{stdout}"
    );
    assert_eq!(fs::read_to_string(&lib_rs).unwrap(), orig);
}

#[test]
fn fix_skips_second_pass_when_clippy_messages_is_supplied() {
    let td = TempDir::new().expect("tempdir");
    write_file_all(
        &td.path().join("Cargo.toml"),
        r#"[package]
name = "clippy-pass2-guard"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    let lib_rs = td.path().join("src/lib.rs");
    let src = r#"use std::time::Duration;

pub fn get_or_default(opt: Option<Duration>) -> (Duration, Duration) {
    let v = match opt {
        Some(v) => v,
        None => return (Duration::from_secs(300), Duration::ZERO),
    };
    (v, Duration::from_secs(1200))
}
"#;
    write_file_all(&lib_rs, src);
    let dur_1200_start = src.find("Duration::from_secs(1200)").unwrap();
    let dur_1200_end = dur_1200_start + "Duration::from_secs(1200)".len();
    let clippy_json = td.path().join("clippy.json");
    let manifest_str = td.path().join("Cargo.toml").display().to_string();
    let src_str = lib_rs.display().to_string();
    let env = serde_json::json!({
        "reason": "compiler-message",
        "package_id": "path+file:///tmp/clippy-pass2-guard#clippy-pass2-guard@0.1.0",
        "manifest_path": manifest_str,
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "clippy_pass2_guard",
            "src_path": src_str,
            "edition": "2024",
            "doc": true,
            "doctest": true,
            "test": true
        },
        "message": {
            "message": "suboptimal duration units",
            "code": {
                "code": "clippy::duration_suboptimal_units",
                "explanation": null
            },
            "level": "warning",
            "spans": [{
                "file_name": "src/lib.rs",
                "byte_start": dur_1200_start,
                "byte_end": dur_1200_end,
                "line_start": 8,
                "line_end": 8,
                "column_start": 9,
                "column_end": 34,
                "is_primary": true,
                "text": [],
                "label": null,
                "suggested_replacement": null,
                "suggestion_applicability": null,
                "expansion": null
            }],
            "children": [],
            "rendered": null
        }
    });
    write_file_all(&clippy_json, &serde_json::to_string(&env).unwrap());

    let (code, stdout, stderr) = run_cmd(
        td.path(),
        &[
            "--fix",
            "--allow-maybe-incorrect",
            "--clippy-messages",
            clippy_json.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    // Pass 1 applies `Duration::from_mins(5)` and leaves the Clippy-suppressed `from_secs(1200)`
    // untouched; Pass 2 MUST NOT run with stale byte spans and un-suppress `from_secs(1200)`.
    let after = fs::read_to_string(&lib_rs).unwrap();
    assert!(after.contains("Duration::from_mins(5)"), "{after}");
    assert!(
        after.contains("Duration::from_secs(1200)"),
        "Clippy-suppressed site must not be rewritten by a stale Pass 2:\n{after}"
    );
}
