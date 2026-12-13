//! Integration tests for opt-in `--fix` mode, transactional `--verify` rollback, containment,
//! symlink aliasing, and CLI flag validation.

mod common;

use common::{
    ClippySpanFixture, init_clean_git_repo, make_clippy_json_envelope, run_git, run_modernize,
    run_modernize_with_env, write_file_all,
};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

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

    let dry = run_modernize(td.path(), &["--fix", "--dry-run"]);
    assert_eq!(dry.code, 0, "stderr: {}", dry.stderr);
    assert!(
        dry.stdout
            .contains("dry-run: would apply 3 fixes across 1 file"),
        "stdout: {}",
        dry.stdout
    );
    assert!(
        dry.stdout
            .contains("skipped 2 maybe-incorrect (pass --allow-maybe-incorrect)"),
        "stdout: {}",
        dry.stdout
    );
    assert_eq!(fs::read_to_string(&lib_rs).unwrap(), before);

    let applied = run_modernize(td.path(), &["--fix"]);
    assert_eq!(applied.code, 0, "stderr: {}", applied.stderr);
    assert!(
        applied
            .stdout
            .contains("applied 3 fixes across 1 file (3 rules)"),
        "stdout: {}",
        applied.stdout
    );
    assert!(
        applied.stdout.contains("skipped 2 maybe-incorrect"),
        "stdout: {}",
        applied.stdout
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
fn fix_enforces_clean_git_tree_unless_allow_dirty_without_mutating_git_index() {
    let td = create_sample_workspace();
    init_clean_git_repo(td.path());

    let lib_rs = td.path().join("src/lib.rs");
    let mut dirty_src = fs::read_to_string(&lib_rs).unwrap();
    dirty_src.push_str("\n// local uncommitted edit\n");
    fs::write(&lib_rs, &dirty_src).unwrap();

    let git_index = td.path().join(".git/index");
    let index_before = fs::read(&git_index).expect("read .git/index before");
    let mtime_before = fs::metadata(&git_index)
        .expect("stat .git/index before")
        .modified()
        .expect("mtime before");

    let dirty_res = run_modernize(td.path(), &["--fix"]);
    assert_eq!(dirty_res.code, 2);
    assert!(
        dirty_res.stderr.contains("dirty Git working tree"),
        "expected dirty-tree error, got stderr: {}",
        dirty_res.stderr
    );
    assert_eq!(fs::read_to_string(&lib_rs).unwrap(), dirty_src);
    assert_eq!(
        fs::read(&git_index).expect("read .git/index after"),
        index_before
    );
    assert_eq!(
        fs::metadata(&git_index)
            .expect("stat .git/index after")
            .modified()
            .expect("mtime after"),
        mtime_before
    );

    let ok_res = run_modernize(td.path(), &["--fix", "--allow-dirty"]);
    assert_eq!(ok_res.code, 0, "stderr: {}", ok_res.stderr);
    assert!(
        ok_res.stdout.contains("applied 3 fixes"),
        "stdout: {}",
        ok_res.stdout
    );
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

    let fail_res = run_modernize(td.path(), &["--fix", "--allow-maybe-incorrect", "--verify"]);
    assert_eq!(
        fail_res.code, 2,
        "expected exit 2 on failed --verify; stderr: {}",
        fail_res.stderr
    );
    assert!(
        fail_res.stderr.contains("rolled back 2 modified file(s)"),
        "expected rollback message, got stderr:\n{}",
        fail_res.stderr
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

    let ok_res = run_modernize(td.path(), &["--fix", "--verify"]);
    assert_eq!(ok_res.code, 0, "stderr: {}", ok_res.stderr);
    assert!(
        ok_res.stdout.contains("applied 4 fixes across 2 files")
            && ok_res.stdout.contains("verified: cargo check passed"),
        "stdout: {}",
        ok_res.stdout
    );
    assert!(
        fs::read_to_string(&extra_rs)
            .unwrap()
            .contains("Duration::from_mins(2)")
    );
}

#[test]
fn fix_verify_spawn_failure_rolls_back_all_modified_files() {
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

    let res = run_modernize_with_env(
        td.path(),
        &["--fix", "--verify"],
        &[(
            "CARGO_MODERNIZE_CARGO_BIN",
            "/nonexistent/cargo-verify-missing",
        )],
    );
    assert_eq!(
        res.code, 2,
        "missing cargo binary under --verify must exit 2; stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    assert!(
        res.stderr
            .contains("failed to run `cargo check` for `--verify`")
            && res.stderr.contains("rolled back 2 modified file(s)")
            && res.stderr.contains("failed to spawn"),
        "expected spawn failure and rollback confirmation in stderr:\n{}",
        res.stderr
    );
    assert_eq!(
        fs::read(&lib_rs).unwrap(),
        orig_lib,
        "src/lib.rs must roll back byte-for-byte when cargo fails to spawn"
    );
    assert_eq!(
        fs::read(&extra_rs).unwrap(),
        orig_extra,
        "src/extra.rs must roll back byte-for-byte when cargo fails to spawn"
    );
}

#[cfg(unix)]
#[test]
fn fix_verify_rollback_refuses_external_edit_and_restores_untouched_files() {
    use std::os::unix::fs::PermissionsExt;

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

    let orig_extra = fs::read(&extra_rs).unwrap();
    let external_marker = "// external concurrent edit during cargo check\n";

    let fake_cargo = td.path().join("fake-cargo.sh");
    write_file_all(
        &fake_cargo,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"metadata\" ]; then\n  exit 1\nfi\nprintf '%s' '{}' > '{}'\necho 'synthetic verify failure' >&2\nexit 1\n",
            external_marker,
            lib_rs.display()
        ),
    );
    fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755)).unwrap();

    let res = run_modernize_with_env(
        td.path(),
        &["--fix", "--verify"],
        &[("CARGO_MODERNIZE_CARGO_BIN", fake_cargo.as_os_str())],
    );
    assert_eq!(
        res.code, 2,
        "expected exit 2 when rollback hits external edit; stderr:\n{}",
        res.stderr
    );
    assert!(
        res.stderr.contains("FAILED to roll back") && res.stderr.contains("changed externally"),
        "expected external-edit rollback refusal in stderr:\n{}",
        res.stderr
    );
    assert_eq!(
        fs::read_to_string(&lib_rs).unwrap(),
        external_marker,
        "rollback must refuse to overwrite concurrent external edits"
    );
    assert_eq!(
        fs::read(&extra_rs).unwrap(),
        orig_extra,
        "other modified files that were not externally edited must still roll back cleanly"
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
    let res = run_modernize(td.path(), &["--fix", "--allow-maybe-incorrect", "--verify"]);
    assert_eq!(res.code, 0, "stderr: {}", res.stderr);
    assert!(
        res.stdout.contains("applied 2 fixes across 1 file") && res.stdout.contains("in 2 passes"),
        "expected 2 passes for nested edits, got stdout: {}",
        res.stdout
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

    let scan = run_modernize(&ws_dir, &[]);
    assert_eq!(scan.code, 0, "scan stderr: {}", scan.stderr);
    assert!(
        scan.stdout.contains("escapes workspace root"),
        "expected workspace-root escape warning during scan, got stdout:\n{}",
        scan.stdout
    );
    assert!(
        !scan.stdout.contains("from_secs(120)"),
        "read-only scan must never leak contents of external symlinked file:\n{}",
        scan.stdout
    );

    let fix_res = run_modernize(&ws_dir, &["--fix"]);
    assert_eq!(fix_res.code, 0, "stderr: {}", fix_res.stderr);
    assert!(
        fix_res.stderr.contains("escapes workspace root"),
        "expected workspace-root escape warning in stderr:\n{}",
        fix_res.stderr
    );
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        outside_orig,
        "external file outside workspace root must never be modified"
    );
}

#[cfg(unix)]
#[test]
fn fix_handles_in_workspace_symlink_alias_without_double_applying() {
    use std::os::unix::fs::symlink;

    let td = TempDir::new().expect("tempdir");
    let ws_dir = td.path();
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "symlink-alias-fix"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"
"#,
    );
    let real_rs = ws_dir.join("src/real.rs");
    let alias_rs = ws_dir.join("src/alias.rs");
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        "pub mod real;\npub mod alias;\n",
    );
    write_file_all(
        &real_rs,
        "pub fn timeout() -> std::time::Duration { std::time::Duration::from_secs(120) }\n",
    );
    symlink(&real_rs, &alias_rs).expect("symlink alias.rs -> real.rs");

    let makefile = ws_dir.join("Makefile");
    let makefile_alias = ws_dir.join("justfile");
    write_file_all(&makefile, "test:\n\tcargo test -- --nocapture\n");
    symlink(&makefile, &makefile_alias).expect("symlink justfile -> Makefile");

    let dry = run_modernize(ws_dir, &["--fix", "--dry-run", "--allow-maybe-incorrect"]);
    assert_eq!(dry.code, 0, "stderr: {}", dry.stderr);
    assert_eq!(
        dry.stdout,
        "dry-run: would apply 2 fixes across 2 files (2 rules)\n  Makefile: 1 fix\n  src/real.rs: 1 fix\n",
        "dry-run must deduplicate symlink aliases in Pass 1 with zero deferred edits"
    );

    let res = run_modernize(ws_dir, &["--fix", "--allow-maybe-incorrect", "--verify"]);
    assert_eq!(
        res.code, 0,
        "in-workspace symlink aliases must fix cleanly; stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    assert_eq!(
        res.stdout.trim(),
        "applied 2 fixes across 2 files (2 rules); verified: cargo check passed",
        "symlink aliases must apply in a single pass with zero deferred edits"
    );
    assert!(
        fs::symlink_metadata(&alias_rs)
            .unwrap()
            .file_type()
            .is_symlink(),
        "src/alias.rs must remain a symlink"
    );
    assert!(
        fs::symlink_metadata(&makefile_alias)
            .unwrap()
            .file_type()
            .is_symlink(),
        "justfile alias must remain a symlink"
    );
    assert!(
        fs::read_to_string(&real_rs)
            .unwrap()
            .contains("Duration::from_mins(2)")
    );
    assert!(
        fs::read_to_string(&makefile)
            .unwrap()
            .contains("--no-capture")
    );
}

#[test]
fn fix_and_write_keep_reject_invalid_flag_combinations() {
    let td = create_sample_workspace();
    for bad_args in [
        &["--dry-run"][..],
        &["--allow-maybe-incorrect"][..],
        &["--allow-dirty"][..],
        &["--verify"][..],
        &["--fix", "--check"][..],
        &["--fix", "--write-keep", "--reason", "x"][..],
        &["--fix", "--dry-run", "--verify"][..],
        &["--fix", "--format", "json"][..],
        &["--fix", "--format", "text"][..],
        &["--fix", "--summary"][..],
        &["--fix", "explain", "duration-units"][..],
        &["--write-keep", "--reason", "ok", "--format", "json"][..],
        &["--write-keep", "--reason", "ok", "--summary"][..],
        &["--write-keep", "--reason", "   "][..],
        &["--write-keep", "--reason", "\t\n"][..],
    ] {
        let res = run_modernize(td.path(), bad_args);
        assert_eq!(
            res.code, 2,
            "expected exit 2 for {bad_args:?}, got {}; stderr: {}",
            res.code, res.stderr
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
    fs::set_permissions(&z_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let expected_perm_msg = fs::File::create(z_dir.join("probe.tmp"))
        .expect_err("read-only dir must reject file creation")
        .to_string();

    let res = run_modernize(ws_dir, &["--fix"]);
    fs::set_permissions(&z_dir, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        res.code, 2,
        "expected exit 2 on mid-pass write error; stderr: {}",
        res.stderr
    );
    assert!(
        res.stderr.contains("rolled back 1 modified file(s)"),
        "expected rollback confirmation in stderr:\n{}",
        res.stderr
    );
    assert_eq!(
        res.stderr.matches(&expected_perm_msg).count(),
        1,
        "expected OS cause `{expected_perm_msg}` exactly once in rolled-back stderr:\n{}",
        res.stderr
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
fn fix_soundness_regressions_preserve_compilation_and_semantics() {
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

    let res = run_modernize(
        td.path(),
        &["--fix", "--verify", "--assume-rust-version", "1.100"],
    );
    assert_eq!(
        res.code, 0,
        "stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    assert!(
        res.stdout.contains("no applicable fixes"),
        "all soundness regressions must either be rejected or downgraded to MaybeIncorrect, got:\n{}",
        res.stdout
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
    let env = make_clippy_json_envelope(
        &td.path().join("Cargo.toml"),
        &lib_rs,
        &ClippySpanFixture {
            file_name: "src/lib.rs",
            line_start: 8,
            line_end: 8,
            byte_start: dur_1200_start,
            byte_end: dur_1200_end,
            lint_code: "clippy::duration_suboptimal_units",
            level: "warning",
            suggested_replacement: None,
        },
        Vec::new(),
    );
    write_file_all(&clippy_json, serde_json::to_string(&env).unwrap());

    let res = run_modernize(
        td.path(),
        &[
            "--fix",
            "--allow-maybe-incorrect",
            "--clippy-messages",
            clippy_json.to_str().unwrap(),
        ],
    );
    assert_eq!(
        res.code, 0,
        "stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    let after = fs::read_to_string(&lib_rs).unwrap();
    assert!(after.contains("Duration::from_mins(5)"), "{after}");
    assert!(
        after.contains("Duration::from_secs(1200)"),
        "Clippy-suppressed site must not be rewritten by a stale Pass 2:\n{after}"
    );
}

#[test]
fn self_looping_path_attr_terminates_and_limit_zero_preserves_sites_found() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[package]\nname = \"mod-loop\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td.path().join("src/lib.rs"),
        "#[cfg(feature = \"never\")]\n#[path = \"lib.rs\"]\nmod self_loop;\npub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );

    let json_res = run_modernize(td.path(), &["--format", "json"]);
    assert_eq!(
        json_res.code, 0,
        "self-loop scan must terminate cleanly; stderr: {}",
        json_res.stderr
    );
    assert!(
        json_res.stdout.contains("\"sites_found\":1"),
        "{}",
        json_res.stdout
    );

    let limit_json = run_modernize(td.path(), &["--check", "--limit", "0", "--format", "json"]);
    assert_eq!(limit_json.code, 1);
    assert!(
        limit_json.stdout.contains("\"sites_found\":1")
            && limit_json.stdout.contains("\"sites_reported\":0"),
        "{}",
        limit_json.stdout
    );

    let limit_txt = run_modernize(td.path(), &["--check", "--limit", "0"]);
    assert_eq!(limit_txt.code, 1);
    assert!(
        limit_txt.stdout.contains("0 sites shown of 1 found"),
        "{}",
        limit_txt.stdout
    );
}

#[test]
fn guidelines_list_rejects_missing_manifest_and_unknown_package() {
    let td = create_sample_workspace();

    let bad_manifest = run_modernize(
        td.path(),
        &[
            "guidelines",
            "list",
            "--manifest-path",
            "/nonexistent-v034-audit/Cargo.toml",
        ],
    );
    assert_eq!(
        bad_manifest.code, 2,
        "invalid --manifest-path must fail; stderr: {}",
        bad_manifest.stderr
    );

    let bad_pkg = run_modernize(td.path(), &["guidelines", "list", "-p", "no-such-pkg"]);
    assert_eq!(
        bad_pkg.code, 2,
        "unknown -p must fail; stderr: {}",
        bad_pkg.stderr
    );
}

#[test]
fn external_positional_path_rejected_with_manifest_path_hint() {
    let td = create_sample_workspace();
    let td_other = TempDir::new().unwrap();
    write_file_all(
        &td_other.path().join("Cargo.toml"),
        "[package]\nname = \"other-ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&td_other.path().join("src/lib.rs"), "pub fn x() {}\n");

    let res = run_modernize(td.path(), &[td_other.path().to_str().unwrap()]);
    assert_eq!(
        res.code, 2,
        "external positional path must fail; stderr: {}",
        res.stderr
    );
    assert!(
        res.stderr.contains("outside workspace root") && res.stderr.contains("--manifest-path"),
        "{}",
        res.stderr
    );
}

#[test]
fn non_null_from_custom_ref_not_auto_applied_under_default_fix() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[package]\nname = \"nn-from\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    let nn_src = "use std::ptr::NonNull;\npub struct Local;\nimpl From<&Local> for NonNull<u8> { fn from(_: &Local) -> Self { Self::dangling() } }\npub fn f() -> NonNull<u8> { NonNull::from(&Local) }\n";
    write_file_all(&td.path().join("src/lib.rs"), nn_src);

    let res = run_modernize(td.path(), &["--fix", "--verify"]);
    assert_eq!(
        res.code, 0,
        "stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    assert_eq!(
        fs::read_to_string(td.path().join("src/lib.rs")).unwrap(),
        nn_src
    );
}

#[test]
fn backticked_generated_marker_and_aliased_rule_scoping() {
    let td_gen = TempDir::new().unwrap();
    write_file_all(
        &td_gen.path().join("Cargo.toml"),
        "[package]\nname = \"gen-doc\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td_gen.path().join("src/lib.rs"),
        "//! Implements `@generated` marker detection.\npub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    let gen_res = run_modernize(td_gen.path(), &["--format", "json"]);
    assert_eq!(gen_res.code, 0, "stderr: {}", gen_res.stderr);
    assert!(
        gen_res.stdout.contains("\"rust_files_scanned\":1")
            && gen_res.stdout.contains("\"sites_found\":1"),
        "{}",
        gen_res.stdout
    );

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
    let rule_res = run_modernize(td_rules.path(), &["--format", "compact"]);
    assert_eq!(rule_res.code, 0, "stderr: {}", rule_res.stderr);
    assert!(
        rule_res.stdout.contains("file-create-new"),
        "expected aliased OpenOptions match:\n{}",
        rule_res.stdout
    );
    assert!(
        !rule_res.stdout.contains("std-env-home-dir"),
        "unexpected local mod home match:\n{}",
        rule_res.stdout
    );
    assert!(
        !rule_res.stdout.contains("cfg-select"),
        "unexpected local macro_rules! cfg_if match:\n{}",
        rule_res.stdout
    );
}

#[test]
fn clippy_messages_auxiliary_note_span_does_not_suppress_finding() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[package]\nname = \"clippy-note\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    let lib_src = "pub fn unused() {}\npub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n";
    let lib_rs = td.path().join("src/lib.rs");
    write_file_all(&lib_rs, lib_src);

    let dur_start = lib_src.find("std::time::Duration::from_secs(60)").unwrap();
    let dur_end = dur_start + "std::time::Duration::from_secs(60)".len();
    let note_child = serde_json::json!({
        "message": "the lint level is defined here",
        "code": null,
        "level": "note",
        "spans": [{
            "file_name": "src/lib.rs",
            "byte_start": dur_start,
            "byte_end": dur_end,
            "line_start": 2,
            "line_end": 2,
            "column_start": 37,
            "column_end": 71,
            "is_primary": true,
            "text": [],
            "label": null,
            "suggested_replacement": null,
            "suggestion_applicability": null,
            "expansion": null
        }],
        "children": [],
        "rendered": null
    });
    let env = make_clippy_json_envelope(
        &td.path().join("Cargo.toml"),
        &lib_rs,
        &ClippySpanFixture {
            file_name: "src/lib.rs",
            line_start: 1,
            line_end: 1,
            byte_start: 0,
            byte_end: 10,
            lint_code: "clippy::duration_suboptimal_units",
            level: "warning",
            suggested_replacement: None,
        },
        vec![note_child],
    );
    let clippy_json = td.path().join("clippy_note.json");
    write_file_all(&clippy_json, serde_json::to_string(&env).unwrap());

    let res = run_modernize(
        td.path(),
        &[
            "--check",
            "--clippy-messages",
            clippy_json.to_str().unwrap(),
        ],
    );
    assert_eq!(
        res.code, 1,
        "child note span must not suppress real finding; stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
}

#[cfg(unix)]
#[test]
fn guidelines_list_terminates_on_symlink_directory_cycle() {
    use std::os::unix::fs::symlink;

    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
    );
    write_file_all(
        &td.path().join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.90\"\n",
    );
    write_file_all(&td.path().join("crates/a/src/lib.rs"), "pub fn f() {}\n");
    symlink(".", td.path().join("crates/a/loop_x")).unwrap();
    symlink(".", td.path().join("crates/a/loop_y")).unwrap();

    let res = run_modernize(td.path(), &["guidelines", "list", "--format", "compact"]);
    assert_eq!(
        res.code, 0,
        "symlink glob cycle must terminate cleanly; stderr: {}",
        res.stderr
    );
    assert!(!res.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn write_keep_refuses_escaping_config_symlink() {
    use std::os::unix::fs::symlink;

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

    let res = run_modernize(&ws, &["--write-keep", "--reason", "audit"]);
    assert_eq!(
        res.code, 2,
        "escaping --write-keep symlink must fail; stderr: {}",
        res.stderr
    );
    assert!(
        res.stderr.contains("escapes workspace root"),
        "{}",
        res.stderr
    );
    assert_eq!(fs::read_to_string(&outside_toml).unwrap(), "# untouched\n");
}

#[test]
fn fix_verify_checks_standalone_nested_crate() {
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

    write_file_all(
        &td.path().join("standalone/Cargo.toml"),
        "[package]\nname = \"standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    let broken_orig = "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\npub fn broken() -> u32 { \"not_a_u32\" }\n";
    let standalone_lib = td.path().join("standalone/src/lib.rs");
    write_file_all(&standalone_lib, broken_orig);

    let res = run_modernize(td.path(), &["--fix", "--verify"]);
    assert_eq!(
        res.code, 2,
        "standalone nested crate compile error must fail --verify; stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    assert!(res.stderr.contains("rolled back"), "{}", res.stderr);
    assert_eq!(
        fs::read_to_string(&standalone_lib).unwrap(),
        broken_orig,
        "standalone nested crate edit must be rolled back on --verify failure"
    );
}

#[test]
fn fix_verify_checks_standalone_consumer_via_path_attr() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[package]\nname = \"root_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&td.path().join("src/lib.rs"), "pub mod shared;\n");
    let shared_orig = "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n";
    let shared_path = td.path().join("src/shared.rs");
    write_file_all(&shared_path, shared_orig);

    write_file_all(
        &td.path().join("standalone/Cargo.toml"),
        "[package]\nname = \"standalone\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &td.path().join("standalone/src/lib.rs"),
        "#[path = \"../../src/shared.rs\"]\npub mod shared;\npub fn broken() -> u32 { \"bad\" }\n",
    );

    let res = run_modernize(td.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(
        res.code, 2,
        "broken standalone #[path] consumer must fail --verify; stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    assert!(res.stderr.contains("rolled back"), "{}", res.stderr);
    assert_eq!(
        fs::read_to_string(&shared_path).unwrap(),
        shared_orig,
        "shared.rs must be rolled back when standalone consumer fails --verify"
    );
}

#[test]
fn fix_verify_respects_no_implicit_prelude_in_out_of_line_submodule() {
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

    let res = run_modernize(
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
    assert_eq!(
        res.code, 0,
        "stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    assert_eq!(
        fs::read_to_string(&sub_path).unwrap(),
        sub_orig,
        "out-of-line submodule under #![no_implicit_prelude] must not be broken by prelude rules"
    );
}

#[test]
fn fix_verify_preserves_local_readme_false_and_nested_workspace_table() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/a\"]\nresolver = \"2\"\n\n[workspace.package]\nedition = \"2024\"\nrust-version = \"1.98\"\nreadme = false\n",
    );
    write_file_all(
        &td.path().join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\nreadme = false\n",
    );
    write_file_all(&td.path().join("crates/a/src/lib.rs"), "pub fn a() {}\n");

    let member_res = run_modernize(
        td.path(),
        &[
            "--rule",
            "cargo-workspace-pkg-inherit",
            "--fix",
            "--allow-dirty",
            "--verify",
        ],
    );
    assert_eq!(
        member_res.code, 0,
        "stdout: {}\nstderr: {}",
        member_res.stdout, member_res.stderr
    );
    let member_after = fs::read_to_string(td.path().join("crates/a/Cargo.toml")).unwrap();
    assert!(
        member_after.contains("readme = false") && !member_after.contains("readme.workspace"),
        "readme = false must remain local:\n{member_after}"
    );

    write_file_all(
        &td.path().join("nested/Cargo.toml"),
        "workspace.resolver = \"2\"\n\n[package]\nname = \"nested\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&td.path().join("nested/src/lib.rs"), "pub fn n() {}\n");
    let nested_res = run_modernize(
        &td.path().join("nested"),
        &[
            "--rule",
            "cargo-redundant-resolver-v2",
            "--fix",
            "--allow-dirty",
            "--verify",
        ],
    );
    assert_eq!(
        nested_res.code, 0,
        "stdout: {}\nstderr: {}",
        nested_res.stdout, nested_res.stderr
    );
    let nested_after = fs::read_to_string(td.path().join("nested/Cargo.toml")).unwrap();
    assert!(
        nested_after.contains("[workspace]") && !nested_after.contains("resolver"),
        "nested standalone crate must preserve [workspace] table:\n{nested_after}"
    );
}

#[test]
fn git_commit_range_diff_rejects_dirty_overlapping_file() {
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

    init_clean_git_repo(td.path());

    write_file_all(
        &td.path().join("src/lib.rs"),
        "pub fn a() -> std::time::Duration { std::time::Duration::from_secs(60) }\npub mod other;\n",
    );
    run_git(td.path(), &["add", "src/lib.rs"]);
    run_git(td.path(), &["commit", "-q", "-m", "add duration"]);

    write_file_all(&td.path().join("src/other.rs"), "pub fn o() -> u32 { 1 }\n");
    let ok_res = run_modernize(
        td.path(),
        &["--diff", "HEAD~1..HEAD", "--format", "compact"],
    );
    assert_eq!(
        ok_res.code, 0,
        "unrelated dirty file must not fail; stdout: {}\nstderr: {}",
        ok_res.stdout, ok_res.stderr
    );
    assert!(
        ok_res.stdout.contains("duration-units"),
        "stdout: {}",
        ok_res.stdout
    );

    write_file_all(
        &td.path().join("src/lib.rs"),
        "// inserted line 1\n// inserted line 2\npub fn a() -> std::time::Duration { std::time::Duration::from_secs(60) }\npub mod other;\n",
    );
    let err_res = run_modernize(
        td.path(),
        &["--diff", "HEAD~1..HEAD", "--format", "compact"],
    );
    assert_eq!(
        err_res.code, 2,
        "dirty overlapping file must fail --diff HEAD~1..HEAD; stdout: {}\nstderr: {}",
        err_res.stdout, err_res.stderr
    );
    assert!(
        err_res.stderr.contains("uncommitted changes"),
        "stderr: {}",
        err_res.stderr
    );
}

#[test]
fn fix_verify_preserves_c_abi_under_ed2024_glob_and_ed2015_no_std_shadowing() {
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
    let glob_res = run_modernize(td_glob.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(
        glob_res.code, 0,
        "stdout: {}\nstderr: {}",
        glob_res.stdout, glob_res.stderr
    );
    let lib_g = fs::read_to_string(td_glob.path().join("src/lib.rs")).unwrap();
    assert!(
        lib_g.contains("pub type Wire = ::core::ffi::c_int;"),
        "expected leading `::core::ffi::c_int` to preserve ABI:\n{lib_g}"
    );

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
    let ed15_res = run_modernize(td_ed15.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(
        ed15_res.code, 0,
        "stdout: {}\nstderr: {}",
        ed15_res.stdout, ed15_res.stderr
    );
    let lib_15 = fs::read_to_string(td_ed15.path().join("src/lib.rs")).unwrap();
    assert!(
        lib_15.contains("pub type Wire = ::std::os::raw::c_int;"),
        "Edition 2015 crate-root `pub mod std` must NOT be rewritten:\n{lib_15}"
    );
}

#[test]
fn fix_verify_intersects_shared_file_msrv_across_workspace_members() {
    let td = TempDir::new().unwrap();
    write_file_all(
        &td.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"new_pkg\", \"old_pkg\"]\nresolver = \"2\"\n",
    );
    write_file_all(
        &td.path().join("new_pkg/Cargo.toml"),
        "[package]\nname = \"new_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n\n[lib]\npath = \"../shared.rs\"\n",
    );
    write_file_all(
        &td.path().join("old_pkg/Cargo.toml"),
        "[package]\nname = \"old_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.85\"\n\n[lib]\npath = \"../shared.rs\"\n",
    );
    write_file_all(
        &td.path().join("shared.rs"),
        "pub fn one_min() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    let res = run_modernize(
        td.path(),
        &["-p", "new_pkg", "--fix", "--allow-dirty", "--verify"],
    );
    assert_eq!(
        res.code, 0,
        "stdout: {}\nstderr: {}",
        res.stdout, res.stderr
    );
    let shared_after = fs::read_to_string(td.path().join("shared.rs")).unwrap();
    assert!(
        shared_after.contains("Duration::from_secs(60)")
            && !shared_after.contains("Duration::from_mins"),
        "-p new_pkg must respect old_pkg's 1.85 MSRV on shared.rs:\n{shared_after}"
    );
}

#[test]
fn fix_verify_handles_no_implicit_prelude_ready_macro_and_manifest_feature_comments() {
    let td_combo = TempDir::new().unwrap();
    write_file_all(
        &td_combo.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\nresolver = \"2\"\n\n[workspace.dependencies]\nfoo = { version = \"1.0\", features = [\"a\"] }\n",
    );
    write_file_all(
        &td_combo.path().join("member/Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n\n[dependencies]\n",
    );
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
    let combo_res = run_modernize(td_combo.path(), &["--fix", "--allow-dirty", "--verify"]);
    assert_eq!(
        combo_res.code, 0,
        "stdout: {}\nstderr: {}",
        combo_res.stdout, combo_res.stderr
    );
    let lib_c = fs::read_to_string(td_combo.path().join("member/src/lib.rs")).unwrap();
    assert!(
        lib_c.contains("pub type Wire = ::core::ffi::c_int;")
            && lib_c.contains("::std::task::ready!(p);"),
        "expected leading `::` under no_implicit_prelude and trailing `;` on statement ready!:\n{lib_c}"
    );

    let td_m4 = TempDir::new().unwrap();
    write_file_all(
        &td_m4.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\"]\nresolver = \"2\"\n\n[workspace.dependencies]\nserde = { version = \"1.0\", features = [\"std\"] }\n",
    );
    let member_toml = "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n\n[dependencies]\nserde = { version = \"1.0\", features = [\n    # important feature comment\n    \"std\",\n    \"derive\",\n] }\n";
    write_file_all(&td_m4.path().join("a/Cargo.toml"), member_toml);
    write_file_all(&td_m4.path().join("a/src/lib.rs"), "pub fn a() {}\n");
    let m4_res = run_modernize(
        td_m4.path(),
        &[
            "--rule",
            "cargo-workspace-dep-inherit",
            "--fix",
            "--allow-dirty",
        ],
    );
    assert_eq!(
        m4_res.code, 0,
        "stdout: {}\nstderr: {}",
        m4_res.stdout, m4_res.stderr
    );
    let after_m4 = fs::read_to_string(Path::new(&td_m4.path().join("a/Cargo.toml"))).unwrap();
    assert!(
        after_m4.contains("# important feature comment"),
        "default --fix must not strip inline comments inside features array:\n{after_m4}"
    );
}

#[cfg(unix)]
#[test]
fn fix_dirty_git_tree_fails_before_scanning_while_dry_run_still_scans() {
    use std::os::unix::fs::symlink;

    let parent = TempDir::new().expect("tempdir");
    let outside_file = parent.path().join("outside.rs");
    write_file_all(&outside_file, "pub fn ext() {}\n");

    let ws_dir = parent.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        "[package]\nname = \"dirty-preflight\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        "pub mod escaped;\npub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
    );
    symlink(&outside_file, ws_dir.join("src/escaped.rs")).expect("symlink escape");
    init_clean_git_repo(&ws_dir);

    write_file_all(
        &ws_dir.join("src/lib.rs"),
        "pub mod escaped;\npub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n// dirty\n",
    );

    let dirty_fix = run_modernize(&ws_dir, &["--fix"]);
    assert_eq!(dirty_fix.code, 2, "stderr: {}", dirty_fix.stderr);
    assert!(
        dirty_fix.stderr.contains("dirty Git working tree"),
        "expected dirty-tree error: {}",
        dirty_fix.stderr
    );
    assert!(
        !dirty_fix.stderr.contains("escapes workspace root"),
        "dirty `--fix` must fail BEFORE scanning workspace; stderr: {}",
        dirty_fix.stderr
    );

    let dry_run = run_modernize(&ws_dir, &["--fix", "--dry-run"]);
    assert_eq!(dry_run.code, 0, "stderr: {}", dry_run.stderr);
    assert!(
        dry_run.stderr.contains("escapes workspace root"),
        "`--fix --dry-run` on dirty tree must still scan; stderr: {}",
        dry_run.stderr
    );
    assert!(
        dry_run.stdout.contains("dry-run: would apply 1 fix"),
        "stdout: {}",
        dry_run.stdout
    );
}
