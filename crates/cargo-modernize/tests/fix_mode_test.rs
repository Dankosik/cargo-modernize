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

    let (scan_code, scan_stdout, scan_stderr) = run_cmd(&ws_dir, &[]);
    assert_eq!(scan_code, 0, "scan stderr: {scan_stderr}");
    assert!(
        scan_stdout.contains("escapes workspace root"),
        "expected workspace-root escape warning during scan, got stdout:\n{scan_stdout}"
    );
    assert!(
        !scan_stdout.contains("from_secs(120)"),
        "read-only scan must never leak contents of external symlinked file:\n{scan_stdout}"
    );

    let (code, _stdout, stderr) = run_cmd(&ws_dir, &["--fix"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stderr.contains("escapes workspace root"),
        "expected workspace-root escape warning in stderr:\n{stderr}"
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
    use std::os::unix::fs::PermissionsExt;

    let ws = TempDir::new().unwrap();
    let ws_dir = ws.path();
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "partial-rollback-test"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    write_file_all(&ws_dir.join("src/lib.rs"), "pub mod a_ok;\npub mod z_ro;\n");
    let a_orig =
        "pub fn ok_fn() -> std::time::Duration { std::time::Duration::from_secs(5 * 60) }\n";
    let z_orig = "pub fn ro_fn() -> std::time::Duration { std::time::Duration::from_secs(120) }\n";
    write_file_all(&ws_dir.join("src/a_ok.rs"), a_orig);
    let z_dir = ws_dir.join("src/z_ro");
    write_file_all(&z_dir.join("mod.rs"), z_orig);
    // Make `src/z_ro` read-only so atomic temp creation fails mid-pass after `src/a_ok.rs` is written.
    fs::set_permissions(&z_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let expected_perm_msg = fs::File::create(z_dir.join("probe.tmp"))
        .expect_err("read-only dir must reject file creation")
        .to_string();

    let (code, _stdout, stderr) = run_cmd(ws_dir, &["--fix"]);
    // Restore permissions before assertions so TempDir cleanup always succeeds.
    fs::set_permissions(&z_dir, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        code, 2,
        "expected exit 2 on mid-pass write error; stderr: {stderr}"
    );
    assert!(
        stderr.contains("rolled back 1 modified file(s)"),
        "expected rollback confirmation in stderr:\n{stderr}"
    );
    assert_eq!(
        stderr.matches(&expected_perm_msg).count(),
        1,
        "expected OS cause `{expected_perm_msg}` exactly once in rolled-back stderr:\n{stderr}"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("src/a_ok.rs")).unwrap(),
        a_orig,
        "src/a_ok.rs written earlier in the same pass MUST be rolled back byte-for-byte"
    );
    assert_eq!(
        fs::read_to_string(z_dir.join("mod.rs")).unwrap(),
        z_orig,
        "src/z_ro/mod.rs must remain untouched"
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

#[test]
fn v034_audit_soundness_security_and_cli_regressions() {
    // 1. Self-looping `#[path = "lib.rs"]` under disabled `#[cfg]` must terminate cleanly.
    let td_loop = TempDir::new().unwrap();
    write_file_all(
        &td_loop.path().join("Cargo.toml"),
        "[package]\nname = \"mod-loop\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td_loop.path().join("src/lib.rs"),
        "#[cfg(feature = \"never\")]\n#[path = \"lib.rs\"]\nmod self_loop;\npub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    let (code, stdout, stderr) = run_cmd(td_loop.path(), &["--format", "json"]);
    assert_eq!(
        code, 0,
        "self-loop scan must terminate cleanly; stderr: {stderr}"
    );
    assert!(stdout.contains("\"sites_found\":1"), "{stdout}");

    // 2. `--check --limit 0` surfaces `sites_found` in JSON and `shown of N found` in text.
    let (code, stdout_json, _) = run_cmd(
        td_loop.path(),
        &["--check", "--limit", "0", "--format", "json"],
    );
    assert_eq!(code, 1);
    assert!(
        stdout_json.contains("\"sites_found\":1") && stdout_json.contains("\"sites_reported\":0"),
        "{stdout_json}"
    );
    let (code, stdout_txt, _) = run_cmd(td_loop.path(), &["--check", "--limit", "0"]);
    assert_eq!(code, 1);
    assert!(
        stdout_txt.contains("0 sites shown of 1 found"),
        "{stdout_txt}"
    );

    // 3. `guidelines list` rejects explicit missing `--manifest-path` and unknown `-p`.
    let (code, _, stderr) = run_cmd(
        td_loop.path(),
        &[
            "guidelines",
            "list",
            "--manifest-path",
            "/nonexistent-v034-audit/Cargo.toml",
        ],
    );
    assert_eq!(
        code, 2,
        "invalid --manifest-path must fail; stderr: {stderr}"
    );
    let (code, _, stderr) = run_cmd(td_loop.path(), &["guidelines", "list", "-p", "no-such-pkg"]);
    assert_eq!(code, 2, "unknown -p must fail; stderr: {stderr}");

    // 4. External positional `[PATH]` pointing to another workspace must be rejected with exit 2.
    let td_other = TempDir::new().unwrap();
    write_file_all(
        &td_other.path().join("Cargo.toml"),
        "[package]\nname = \"other-ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&td_other.path().join("src/lib.rs"), "pub fn x() {}\n");
    let (code, _, stderr) = run_cmd(td_loop.path(), &[td_other.path().to_str().unwrap()]);
    assert_eq!(
        code, 2,
        "external positional path must fail; stderr: {stderr}"
    );
    assert!(
        stderr.contains("outside workspace root") && stderr.contains("--manifest-path"),
        "{stderr}"
    );

    // 5. `non-null-from-ref` custom `From<&Local>` is NOT auto-applied by default `--fix`.
    let td_nn = TempDir::new().unwrap();
    write_file_all(
        &td_nn.path().join("Cargo.toml"),
        "[package]\nname = \"nn-from\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    let nn_src = "use std::ptr::NonNull;\npub struct Local;\nimpl From<&Local> for NonNull<u8> { fn from(_: &Local) -> Self { Self::dangling() } }\npub fn f() -> NonNull<u8> { NonNull::from(&Local) }\n";
    write_file_all(&td_nn.path().join("src/lib.rs"), nn_src);
    let (code, stdout, stderr) = run_cmd(td_nn.path(), &["--fix", "--verify"]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        fs::read_to_string(td_nn.path().join("src/lib.rs")).unwrap(),
        nn_src
    );

    // 6. Backticked `` `@generated` `` in doc comment must NOT skip the file.
    let td_gen = TempDir::new().unwrap();
    write_file_all(
        &td_gen.path().join("Cargo.toml"),
        "[package]\nname = \"gen-doc\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td_gen.path().join("src/lib.rs"),
        "//! Implements `@generated` marker detection.\npub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    let (code, stdout, stderr) = run_cmd(td_gen.path(), &["--format", "json"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("\"rust_files_scanned\":1") && stdout.contains("\"sites_found\":1"),
        "{stdout}"
    );

    // 7. `file-create-new` alias (`pub use std::fs::OpenOptions as Create`) passes prefilter,
    //    `std-env-home-dir` braced `use home::{home_dir}` ignores local `mod home`, and
    //    `cfg-select` ignores local `macro_rules! cfg_if` without `cfg-if` dependency.
    let td_rules = TempDir::new().unwrap();
    write_file_all(
        &td_rules.path().join("Cargo.toml"),
        "[package]\nname = \"rules-v034\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td_rules.path().join("src/lib.rs"),
        "pub use std::fs::OpenOptions as Create;\npub mod child;\nmod home { pub fn home_dir() {} }\nuse home::{home_dir};\nmacro_rules! cfg_if { ($e:expr) => { $e }; }\npub fn use_local() -> i32 { home_dir(); cfg_if!(1) }\n",
    );
    write_file_all(
        &td_rules.path().join("src/child.rs"),
        "pub fn create(p: &std::path::Path) -> std::io::Result<std::fs::File> {\n    crate::Create::new().read(true).write(true).create_new(true).open(p)\n}\n",
    );
    let (code, stdout, stderr) = run_cmd(td_rules.path(), &["--format", "compact"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("file-create-new"),
        "expected aliased OpenOptions match:\n{stdout}"
    );
    assert!(
        !stdout.contains("std-env-home-dir"),
        "unexpected local mod home match:\n{stdout}"
    );
    assert!(
        !stdout.contains("cfg-select"),
        "unexpected local macro_rules! cfg_if match:\n{stdout}"
    );

    // 8. `--clippy-messages` auxiliary child `note` span must NOT suppress unrelated finding.
    let clippy_note_json = td_loop.path().join("clippy_note.json");
    let lib_text = fs::read_to_string(td_loop.path().join("src/lib.rs")).unwrap();
    let dur_start = lib_text.find("std::time::Duration::from_secs(60)").unwrap();
    let dur_end = dur_start + "std::time::Duration::from_secs(60)".len();
    let note_env = serde_json::json!({
        "reason": "compiler-message",
        "package_id": "path+file:///tmp/mod-loop#mod-loop@0.1.0",
        "manifest_path": td_loop.path().join("Cargo.toml").display().to_string(),
        "target": {
            "kind": ["lib"], "crate_types": ["lib"], "name": "mod_loop",
            "src_path": td_loop.path().join("src/lib.rs").display().to_string(),
            "edition": "2024", "doc": true, "doctest": true, "test": true
        },
        "message": {
            "message": "suboptimal duration units",
            "code": { "code": "clippy::duration_suboptimal_units", "explanation": null },
            "level": "warning",
            "spans": [{
                "file_name": "src/lib.rs", "byte_start": 0, "byte_end": 10,
                "line_start": 1, "line_end": 1, "column_start": 1, "column_end": 11,
                "is_primary": true, "text": [], "label": null,
                "suggested_replacement": null, "suggestion_applicability": null, "expansion": null
            }],
            "children": [{
                "message": "the lint level is defined here",
                "code": null, "level": "note",
                "spans": [{
                    "file_name": "src/lib.rs", "byte_start": dur_start, "byte_end": dur_end,
                    "line_start": 4, "line_end": 4, "column_start": 37, "column_end": 71,
                    "is_primary": true, "text": [], "label": null,
                    "suggested_replacement": null, "suggestion_applicability": null, "expansion": null
                }],
                "children": [], "rendered": null
            }],
            "rendered": null
        }
    });
    write_file_all(
        &clippy_note_json,
        &serde_json::to_string(&note_env).unwrap(),
    );
    let (code, stdout, stderr) = run_cmd(
        td_loop.path(),
        &[
            "--check",
            "--clippy-messages",
            clippy_note_json.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 1,
        "child note span must not suppress real finding; stdout: {stdout}\nstderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn v034_symlink_glob_and_write_keep_containment() {
    use std::os::unix::fs::symlink;

    // 1. Symlinked directory cycle inside `members = ["crates/*"]` must not hang `guidelines list`.
    let td_sym = TempDir::new().unwrap();
    write_file_all(
        &td_sym.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
    );
    write_file_all(
        &td_sym.path().join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.90\"\n",
    );
    write_file_all(
        &td_sym.path().join("crates/a/src/lib.rs"),
        "pub fn f() {}\n",
    );
    symlink(".", td_sym.path().join("crates/a/loop_x")).unwrap();
    symlink(".", td_sym.path().join("crates/a/loop_y")).unwrap();
    let (code, stdout, stderr) = run_cmd(
        td_sym.path(),
        &["guidelines", "list", "--format", "compact"],
    );
    assert_eq!(
        code, 0,
        "symlink glob cycle must terminate cleanly; stderr: {stderr}"
    );
    assert!(!stdout.is_empty());

    // 2. `--write-keep` refuses `.cargo-modernize.toml` symlink escaping workspace root.
    let parent = TempDir::new().unwrap();
    let outside_toml = parent.path().join("outside.toml");
    write_file_all(&outside_toml, "# untouched\n");
    let ws = parent.path().join("ws");
    write_file_all(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"keep-escape\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &ws.join("src/lib.rs"),
        "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    symlink(&outside_toml, ws.join(".cargo-modernize.toml")).unwrap();
    let (code, _, stderr) = run_cmd(&ws, &["--write-keep", "--reason", "audit"]);
    assert_eq!(
        code, 2,
        "escaping --write-keep symlink must fail; stderr: {stderr}"
    );
    assert!(stderr.contains("escapes workspace root"), "{stderr}");
    assert_eq!(fs::read_to_string(&outside_toml).unwrap(), "# untouched\n");
}

#[test]
fn v034_fix_verify_checks_standalone_nested_crate() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"root_pkg\"]\nresolver = \"2\"\n",
    );
    write_file_all(
        &td.path().join("root_pkg/Cargo.toml"),
        "[package]\nname = \"root_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&td.path().join("root_pkg/src/lib.rs"), "pub fn ok() {}\n");

    // Standalone nested crate (`is_workspace_member == false`) with a deliberate compile error
    // alongside a `MachineApplicable` fix: `--fix --verify` MUST check the standalone manifest
    // and roll back the edit!
    write_file_all(
        &td.path().join("standalone/Cargo.toml"),
        "[package]\nname = \"standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    let broken_orig = "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\npub fn broken() -> u32 { \"not_a_u32\" }\n";
    let standalone_lib = td.path().join("standalone/src/lib.rs");
    write_file_all(&standalone_lib, broken_orig);

    let (code, stdout, stderr) = run_cmd(td.path(), &["--fix", "--verify"]);
    assert_eq!(
        code, 2,
        "standalone nested crate compile error must fail --verify; stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stderr.contains("rolled back"), "{stderr}");
    assert_eq!(
        fs::read_to_string(&standalone_lib).unwrap(),
        broken_orig,
        "standalone nested crate edit must be rolled back on --verify failure"
    );
}

#[test]
fn v035_fix_verify_checks_standalone_consumer_via_path_attr() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[package]\nname = \"root_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&td.path().join("src/lib.rs"), "pub mod shared;\n");
    let shared_orig = "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n";
    let shared_path = td.path().join("src/shared.rs");
    write_file_all(&shared_path, shared_orig);

    // Standalone nested crate pulling in `../../src/shared.rs` via `#[path]` and failing to compile:
    // `--fix --verify` MUST also verify `standalone/Cargo.toml` and roll back `src/shared.rs`.
    write_file_all(
        &td.path().join("standalone/Cargo.toml"),
        "[package]\nname = \"standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td.path().join("standalone/src/lib.rs"),
        "#[path = \"../../src/shared.rs\"]\npub mod shared;\npub fn broken() -> u32 { \"bad\" }\n",
    );

    let (code, stdout, stderr) = run_cmd(td.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(
        code, 2,
        "broken standalone #[path] consumer must fail --verify; stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stderr.contains("rolled back"), "{stderr}");
    assert_eq!(
        fs::read_to_string(&shared_path).unwrap(),
        shared_orig,
        "shared.rs must be rolled back when standalone consumer fails --verify"
    );
}

#[test]
fn v035_no_implicit_prelude_out_of_line_and_manifest_fix_verify() {
    // 1. B7: Crate-root `#![no_implicit_prelude]` must propagate to out-of-line `src/sub.rs`
    //    so `--enable size-of-prelude --enable future-prelude --fix --verify` keeps cargo check green.
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[package]\nname = \"no_prelude_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td.path().join("src/lib.rs"),
        "#![no_implicit_prelude]\nextern crate std;\npub mod sub;\n",
    );
    let sub_orig = "extern crate std;\nuse std::future::Future as _;\npub fn sz() -> usize { std::mem::size_of::<u32>() }\npub fn poll_it<F: std::future::Future>(f: std::pin::Pin<&mut F>, cx: &mut std::task::Context<'_>) -> std::task::Poll<F::Output> { f.poll(cx) }\n";
    let sub_path = td.path().join("src/sub.rs");
    write_file_all(&sub_path, sub_orig);

    let (code, stdout, stderr) = run_cmd(
        td.path(),
        &[
            "--enable",
            "size-of-prelude",
            "--enable",
            "future-prelude",
            "--fix",
            "--allow-dirty",
            "--verify",
        ],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        fs::read_to_string(&sub_path).unwrap(),
        sub_orig,
        "out-of-line submodule under #![no_implicit_prelude] must not be broken by prelude rules"
    );

    // 2. B5 + B6: Real Cargo check passes after `--fix --verify` on nested crate with sole
    //    `workspace.resolver = "2"` and workspace member with `readme = false`.
    let td2 = TempDir::new().unwrap();
    write_file_all(
        &td2.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/a\"]\nresolver = \"2\"\n\n[workspace.package]\nedition = \"2024\"\nrust-version = \"1.98\"\nreadme = false\n",
    );
    write_file_all(
        &td2.path().join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\nreadme = false\n",
    );
    write_file_all(&td2.path().join("crates/a/src/lib.rs"), "pub fn a() {}\n");

    let (code2, stdout2, stderr2) = run_cmd(
        td2.path(),
        &[
            "--rule",
            "cargo-workspace-pkg-inherit",
            "--fix",
            "--allow-dirty",
            "--verify",
        ],
    );
    assert_eq!(code2, 0, "stdout: {stdout2}\nstderr: {stderr2}");
    let member_after = fs::read_to_string(td2.path().join("crates/a/Cargo.toml")).unwrap();
    assert!(
        member_after.contains("readme = false") && !member_after.contains("readme.workspace"),
        "readme = false must remain local:\n{member_after}"
    );

    // Nested standalone crate with sole `workspace.resolver = "2"` inside parent workspace.
    write_file_all(
        &td2.path().join("nested/Cargo.toml"),
        "workspace.resolver = \"2\"\n\n[package]\nname = \"nested\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&td2.path().join("nested/src/lib.rs"), "pub fn n() {}\n");
    let (code3, stdout3, stderr3) = run_cmd(
        &td2.path().join("nested"),
        &[
            "--rule",
            "cargo-redundant-resolver-v2",
            "--fix",
            "--allow-dirty",
            "--verify",
        ],
    );
    assert_eq!(code3, 0, "stdout: {stdout3}\nstderr: {stderr3}");
    let nested_after = fs::read_to_string(td2.path().join("nested/Cargo.toml")).unwrap();
    assert!(
        nested_after.contains("[workspace]") && !nested_after.contains("resolver"),
        "nested standalone crate must preserve [workspace] table:\n{nested_after}"
    );
}

#[test]
fn v035_git_commit_range_diff_rejects_dirty_overlapping_file() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[package]\nname = \"diff_dirty\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td.path().join("src/lib.rs"),
        "pub fn a() {}\npub mod other;\n",
    );
    write_file_all(&td.path().join("src/other.rs"), "pub fn o() {}\n");

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(td.path())
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);

    // Commit a change to `src/lib.rs`.
    write_file_all(
        &td.path().join("src/lib.rs"),
        "pub fn a() -> std::time::Duration { std::time::Duration::from_secs(60) }\npub mod other;\n",
    );
    run_git(&["add", "src/lib.rs"]);
    run_git(&["commit", "-q", "-m", "add duration"]);

    // Dirty an UNRELATED file (`src/other.rs`): `HEAD~1..HEAD` still matches `src/lib.rs` on disk.
    write_file_all(&td.path().join("src/other.rs"), "pub fn o() -> u32 { 1 }\n");
    let (code_ok, stdout_ok, stderr_ok) = run_cmd(
        td.path(),
        &["--diff", "HEAD~1..HEAD", "--format", "compact"],
    );
    assert_eq!(
        code_ok, 0,
        "unrelated dirty file must not fail; stdout: {stdout_ok}\nstderr: {stderr_ok}"
    );
    assert!(stdout_ok.contains("duration-units"), "stdout: {stdout_ok}");

    // Dirty `src/lib.rs` (shifting line numbers relative to committed HEAD): must fail with exit 2.
    write_file_all(
        &td.path().join("src/lib.rs"),
        "// inserted line 1\n// inserted line 2\npub fn a() -> std::time::Duration { std::time::Duration::from_secs(60) }\npub mod other;\n",
    );
    let (code_err, stdout_err, stderr_err) = run_cmd(
        td.path(),
        &["--diff", "HEAD~1..HEAD", "--format", "compact"],
    );
    assert_eq!(
        code_err, 2,
        "dirty overlapping file must fail --diff HEAD~1..HEAD; stdout: {stdout_err}\nstderr: {stderr_err}"
    );
    assert!(
        stderr_err.contains("uncommitted changes"),
        "stderr: {stderr_err}"
    );
}

#[test]
fn v036_audit_fix_verify_abi_shared_msrv_expect_and_manifest_comments() {
    // 1. B1: Edition 2024 glob shadowing `core` must rewrite to `::core::ffi::c_int` and preserve
    //    the 4-byte C ABI size assertion under `--fix --verify`.
    let td_glob = TempDir::new().unwrap();
    write_file_all(
        &td_glob.path().join("Cargo.toml"),
        "[package]\nname = \"glob_abi\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td_glob.path().join("src/lib.rs"),
        r#"mod fake {
    pub mod core {
        pub mod ffi {
            #[allow(non_camel_case_types)]
            pub type c_int = i64;
        }
    }
}
pub mod m {
    use super::fake::*;
    pub type Wire = ::std::os::raw::c_int;
}
const _: [(); 4] = [(); ::core::mem::size_of::<m::Wire>()];
"#,
    );
    let (code_g, out_g, err_g) = run_cmd(td_glob.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(code_g, 0, "stdout: {out_g}\nstderr: {err_g}");
    let lib_g = fs::read_to_string(td_glob.path().join("src/lib.rs")).unwrap();
    assert!(
        lib_g.contains("pub type Wire = ::core::ffi::c_int;"),
        "expected leading `::core::ffi::c_int` to preserve ABI:\n{lib_g}"
    );

    // 2. B2: Edition 2015 `#![no_std]` crate with `pub mod std` must leave `::std::os::raw::c_int`
    //    untouched so its 8-byte `Wire` ABI assertion stays intact under `--fix --verify`.
    let td_ed15 = TempDir::new().unwrap();
    write_file_all(
        &td_ed15.path().join("Cargo.toml"),
        "[package]\nname = \"ed15_abi\"\nversion = \"0.1.0\"\nedition = \"2015\"\nrust-version = \"1.85\"\n",
    );
    write_file_all(
        &td_ed15.path().join("src/lib.rs"),
        r#"#![no_std]
pub mod std {
    pub mod os {
        pub mod raw {
            #[allow(non_camel_case_types)]
            pub type c_int = i64;
        }
    }
}
pub type Wire = ::std::os::raw::c_int;
const _: [(); 8] = [(); core::mem::size_of::<Wire>()];
"#,
    );
    let (code_15, out_15, err_15) =
        run_cmd(td_ed15.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(code_15, 0, "stdout: {out_15}\nstderr: {err_15}");
    let lib_15 = fs::read_to_string(td_ed15.path().join("src/lib.rs")).unwrap();
    assert!(
        lib_15.contains("pub type Wire = ::std::os::raw::c_int;"),
        "Edition 2015 crate-root `pub mod std` must NOT be rewritten:\n{lib_15}"
    );

    // 3. B3: `-p new_pkg --fix --verify` on a shared `../shared.rs` file must intersect MSRV with
    //    sibling `old_pkg` (`1.85`) and never introduce Rust 1.91 `Duration::from_mins`.
    let td_shared = TempDir::new().unwrap();
    write_file_all(
        &td_shared.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"new_pkg\", \"old_pkg\"]\nresolver = \"2\"\n",
    );
    write_file_all(
        &td_shared.path().join("new_pkg/Cargo.toml"),
        "[package]\nname = \"new_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n\n[lib]\npath = \"../shared.rs\"\n",
    );
    write_file_all(
        &td_shared.path().join("old_pkg/Cargo.toml"),
        "[package]\nname = \"old_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.85\"\n\n[lib]\npath = \"../shared.rs\"\n",
    );
    write_file_all(
        &td_shared.path().join("shared.rs"),
        "pub fn one_min() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    let (code_sh, out_sh, err_sh) = run_cmd(
        td_shared.path(),
        &["-p", "new_pkg", "--fix", "--allow-dirty", "--verify"],
    );
    assert_eq!(code_sh, 0, "stdout: {out_sh}\nstderr: {err_sh}");
    let shared_after = fs::read_to_string(td_shared.path().join("shared.rs")).unwrap();
    assert!(
        shared_after.contains("Duration::from_secs(60)")
            && !shared_after.contains("Duration::from_mins"),
        "-p new_pkg must respect old_pkg's 1.85 MSRV on shared.rs:\n{shared_after}"
    );

    // 4. S4 + S5 + M4: Statement-position `task-ready` without `;`, `#![no_implicit_prelude]`,
    //    and multiline manifest `features = [...]` with inline comments all pass `--fix --verify`.
    let td_combo = TempDir::new().unwrap();
    write_file_all(
        &td_combo.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\nresolver = \"2\"\n\n[workspace.dependencies]\nfoo = { version = \"1.0\", features = [\"a\"] }\n",
    );
    write_file_all(
        &td_combo.path().join("member/Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n\n[dependencies]\n# fake dep is skipped from verify because we check rust-only crate below\n",
    );
    // Keep member self-contained (offline cargo check) while verifying manifest rule via scan.
    write_file_all(
        &td_combo.path().join("member/src/lib.rs"),
        r#"#![no_implicit_prelude]
use ::core::task::Poll;
pub type Wire = ::std::os::raw::c_int;
pub fn step(p: Poll<()>) -> Poll<()> {
    match p {
        Poll::Ready(v) => v,
        Poll::Pending => return Poll::Pending,
    }
    let _ = 1u8;
    Poll::Ready(())
}
"#,
    );
    let (code_c, out_c, err_c) = run_cmd(td_combo.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(code_c, 0, "stdout: {out_c}\nstderr: {err_c}");
    let lib_c = fs::read_to_string(td_combo.path().join("member/src/lib.rs")).unwrap();
    assert!(
        lib_c.contains("pub type Wire = ::core::ffi::c_int;")
            && lib_c.contains("::std::task::ready!(p);"),
        "expected leading `::` under no_implicit_prelude and trailing `;` on statement ready!:\n{lib_c}"
    );

    // 5. M4: Manifest inline comments inside `features = [...]` downgrade `cargo-workspace-dep-inherit`
    //    so default `--fix` does not strip comments.
    let td_m4 = TempDir::new().unwrap();
    write_file_all(
        &td_m4.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\"]\nresolver = \"2\"\n\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"std\"] }\n",
    );
    let member_toml = "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n\n[dependencies]\nserde = { version = \"1.0\", features = [\n    # important feature comment\n    \"std\",\n    \"derive\",\n] }\n";
    write_file_all(&td_m4.path().join("a/Cargo.toml"), member_toml);
    write_file_all(&td_m4.path().join("a/src/lib.rs"), "pub fn a() {}\n");
    let (code_m4, out_m4, err_m4) = run_cmd(
        td_m4.path(),
        &[
            "--rule",
            "cargo-workspace-dep-inherit",
            "--fix",
            "--allow-dirty",
        ],
    );
    assert_eq!(code_m4, 0, "stdout: {out_m4}\nstderr: {err_m4}");
    let after_m4 = fs::read_to_string(td_m4.path().join("a/Cargo.toml")).unwrap();
    assert!(
        after_m4.contains("# important feature comment"),
        "default --fix must not strip inline comments inside features array:\n{after_m4}"
    );
}
