//! Comprehensive end-to-end integration tests for workspace discovery, scanning, reporting,
//! panic isolation, and read-only safety using the built-in Ruff-model catalog:
//! - `RUSTUP_AUTO_INSTALL=0` & pure `toml_edit` static manifest fallback (`static-manifest`),
//! - MSRV collision (`min(rust-version, clippy.msrv)` + `warning:`), `publish = false` numeric
//!   `rust-toolchain.toml`, unpinned MSRV `MaybeIncorrect` cap, and newer-than-catalog `warning:`,
//! - `ScanScope` upward O(depth) target attachment (`#[cfg_attr(..., path = "...")]`,
//!   `mod` inside macro, `use super::*` across file + inline modules, without parsing unrelated siblings),
//! - shared-module deduplication and strictest `EnvTier` intersection (`lib` `#![no_std]` + `bin` `std`,
//!   `tests/common/mod.rs`),
//! - structural `Cargo.toml` rules (`cargo-redundant-resolver-v2`, `cargo-workspace-dep-inherit`),
//! - orphan `tests/ui/*.rs`, `include!("...")`, `@generated` (after BOM + license), non-UTF-8, `>2 MiB`,
//!   and `*.stderr`/`*.snap` exclusions,
//! - 64-bit `v1` structural alpha-normalized fingerprint stability,
//! - `catch_unwind` worker panic isolation (`CatalogBundle::clone_with_test_panic_rule`),
//! - `> 50` sites table collapse vs narrowed detailed view, `cargo_metadata::Message::parse_stream` JSON
//!   compatibility, hierarchical `.cargo-modernize.toml`, `--check` exit codes (`0`/`1`/`2`), and
//!   byte-for-byte workspace directory immutability.

use cargo_metadata::Message;
use cargo_metadata::diagnostic::DiagnosticLevel;
use cargo_modernize_core::{
    BehaviorSpec, CatalogBundle, CompiledTextRule, Confidence, DiscoveryOptions, EffectiveConfig,
    RuleDefault, RuleStatus, RustMinorVersion, ScanScope, TEST_PANIC_RULE_ID, TextRuleSpec,
    VerifiedBy, WorkspaceModel, scan_workspace,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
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

/// Snapshot of every file path and exact raw bytes under `root` to prove 100% read-only immutability.
fn snapshot_tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_path_buf();
                out.insert(rel, fs::read(&p).expect("read bytes"));
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}

#[test]
fn static_manifest_fallback_and_missing_version_source_exit_code() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/*"]
exclude = ["crates/ignored-member"]
resolver = "2"

[workspace.package]
edition = "2021"
rust-version = "1.85"

[workspace.dependencies]
serde = "1.0"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/alpha/Cargo.toml"),
        r#"[package]
name = "alpha"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true

[dependencies]
serde = "1.0"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/alpha/src/lib.rs"),
        r#"pub fn check_opt(v: Option<u32>) -> bool {
    v.map_or(false, |n| n > 3)
}
"#,
    );
    write_file_all(
        &ws_dir.join("crates/ignored-member/Cargo.toml"),
        r#"[package]
name = "ignored-member"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/ignored-member/src/lib.rs"),
        "pub fn ignored(x: Option<u32>) -> bool { x.map_or(false, |v| v == 1) }\n",
    );

    let before_snap = snapshot_tree_bytes(&ws_dir);

    // Force `cargo metadata` failure AND broken `rustc` to prove pure `toml_edit` static fallback works offline!
    let out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .env("CARGO_MODERNIZE_CARGO_BIN", "/nonexistent/cargo-binary")
        .env("CARGO_MODERNIZE_RUSTC_BIN", "/nonexistent/rustc-binary")
        .env("CLIPPY_CONF_DIR", "/nonexistent/clippy-dir")
        .args(["modernize", "--ignore-clippy-conf-dir"])
        .output()
        .expect("spawn cargo-modernize");

    assert!(
        out.status.success(),
        "expected exit 0 under static fallback; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "warnings belong in report header, not stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "format 1");
    assert!(
        lines[1].starts_with("basis: Rust 1.85") && lines[1].contains("static-manifest"),
        "expected static-manifest in basis line, got: {}",
        lines[1]
    );
    assert!(
        lines[2].starts_with("warning: ") && lines[2].contains("static Cargo.toml analysis"),
        "expected warning line immediately after basis:, got: {}",
        lines[2]
    );
    // Virtual workspace root `resolver = "2"` MUST NOT be flagged, while `alpha`'s `serde = "1.0"` and `map_or` ARE flagged,
    // and `ignored-member` (in `[workspace].exclude`) is untouched!
    assert!(!stdout.contains("cargo-redundant-resolver-v2"));
    assert!(stdout.contains("cargo-workspace-dep-inherit"));
    assert!(stdout.contains("option-is-some-and"));
    assert!(!stdout.contains("ignored-member"));

    // Tree must be byte-for-byte identical!
    assert_eq!(before_snap, snapshot_tree_bytes(&ws_dir));

    // Verify `--check` exits `1` when findings exist and `0` when clean!
    let check_dirty = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .env("CARGO_MODERNIZE_CARGO_BIN", "/nonexistent/cargo-binary")
        .env("CARGO_MODERNIZE_RUSTC_BIN", "/nonexistent/rustc-binary")
        .args(["modernize", "--check", "--ignore-clippy-conf-dir"])
        .output()
        .expect("spawn cargo-modernize --check");
    assert_eq!(
        check_dirty.status.code(),
        Some(1),
        "`--check` must exit 1 when findings exist"
    );

    // Now test a project with ZERO version sources and broken `rustc`: must fail with exit code 2!
    let no_ver_dir = tmp.path().join("no_version_ws");
    write_file_all(
        &no_ver_dir.join("Cargo.toml"),
        r#"[package]
name = "mystery"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file_all(&no_ver_dir.join("src/lib.rs"), "pub fn f() {}\n");

    let fail_out = Command::new(cargo_modernize_bin())
        .current_dir(&no_ver_dir)
        .env("CARGO_MODERNIZE_CARGO_BIN", "/nonexistent/cargo-binary")
        .env("CARGO_MODERNIZE_RUSTC_BIN", "/nonexistent/rustc-binary")
        .arg("--ignore-clippy-conf-dir")
        .output()
        .expect("spawn cargo-modernize");

    assert_eq!(
        fail_out.status.code(),
        Some(2),
        "expected exit 2 when Rust version cannot be determined from any source"
    );
    let err_text = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        err_text.contains("could not determine Rust version"),
        "unexpected stderr: {err_text}"
    );
}

#[test]
fn msrv_collision_publish_false_toolchain_and_newer_than_catalog_warning() {
    let tmp = TempDir::new().unwrap();

    // Case A: `rust-version = "1.85"` in Cargo.toml vs `msrv = "1.75"` in clippy.toml -> chooses `1.75` + `warning:`!
    let conflict_dir = tmp.path().join("msrv_conflict");
    write_file_all(
        &conflict_dir.join("Cargo.toml"),
        r#"[package]
name = "conflict-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    write_file_all(&conflict_dir.join("clippy.toml"), "msrv = \"1.75.0\"\n");
    write_file_all(
        &conflict_dir.join("src/lib.rs"),
        r#"use std::path::Path;
pub fn demo(x: Option<i32>, p: &str) -> bool {
    let _ = Path::new(p).try_exists();
    x.map_or(false, |v| v > 0)
}
"#,
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(&conflict_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("basis: Rust 1.75"),
        "expected min(1.85, 1.75) = 1.75 in basis:\n{stdout}"
    );
    assert!(
        stdout.contains("warning: package `conflict-pkg` has conflicting MSRV declarations")
            && stdout.contains("1.85")
            && stdout.contains("1.75"),
        "expected conflict warning with both values:\n{stdout}"
    );
    // `option-is-some-and` (1.70) fires; `fs-exists` (1.81) is suppressed because effective MSRV is 1.75!
    assert!(stdout.contains("option-is-some-and"));
    assert!(!stdout.contains("fs-exists"));

    // Case B: `publish = false` + numeric `rust-toolchain.toml` with target triple -> reliable (`msrv_reliable = true`)
    let app_dir = tmp.path().join("private_app");
    write_file_all(
        &app_dir.join("Cargo.toml"),
        r#"[package]
name = "private-app"
version = "0.1.0"
edition = "2021"
publish = false
"#,
    );
    write_file_all(
        &app_dir.join("rust-toolchain.toml"),
        r#"[toolchain]
channel = "1.85.0-x86_64-unknown-linux-gnu"
"#,
    );
    write_file_all(
        &app_dir.join("src/main.rs"),
        "fn main() { let _ = Some(1).map_or(false, |x| x == 1); }\n",
    );

    let app_out = Command::new(cargo_modernize_bin())
        .current_dir(&app_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .unwrap();
    assert!(app_out.status.success());
    let app_stdout = String::from_utf8(app_out.stdout).unwrap();
    assert!(app_stdout.contains("basis: Rust 1.85") && app_stdout.contains("publish = false"));
    assert!(!app_stdout.contains("raises minimum supported Rust version"));

    // Publishable library without `rust-version` and newer than catalog (`1.105` via `rust-toolchain`):
    let pub_dir = tmp.path().join("pub_lib");
    write_file_all(
        &pub_dir.join("Cargo.toml"),
        r#"[package]
name = "pub-lib"
version = "0.1.0"
edition = "2024"
"#,
    );
    write_file_all(&pub_dir.join("rust-toolchain"), "1.105.0\n");
    write_file_all(
        &pub_dir.join("src/lib.rs"),
        "pub fn f(x: Option<i32>) -> bool { x.map_or(false, |n| n > 0) }\n",
    );

    let pub_out = Command::new(cargo_modernize_bin())
        .current_dir(&pub_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .unwrap();
    assert!(pub_out.status.success());
    let pub_stdout = String::from_utf8(pub_out.stdout).unwrap();
    assert!(
        pub_stdout.contains("unreliable"),
        "expected unreliable basis on publishable crate without rust-version:\n{pub_stdout}"
    );
    assert!(
        pub_stdout.contains("raises minimum supported Rust version"),
        "expected unpinned MSRV note on findings:\n{pub_stdout}"
    );
    assert!(
        pub_stdout.contains("newer than catalog coverage"),
        "expected newer-than-catalog warning:\n{pub_stdout}"
    );
}

#[test]
fn scanscope_single_file_path_parses_only_ancestor_chain_and_resolves_super_imports() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("big_ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "big-crate"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );

    // Create 35 unrelated sibling modules (`src/sib_00.rs` .. `src/sib_34.rs`) PLUS a nested chain:
    // `src/lib.rs` -> `#[cfg_attr(all(), path = "nested_custom/mid.rs")] mod mid;`
    // -> inline `mod wrapper { decl_mod!(leaf); }` -> `src/nested_custom/mid/wrapper/leaf.rs`!
    let mut lib_src = String::from("pub use std::path::Path;\n");
    for i in 0..35 {
        let mname = format!("sib_{i:02}");
        lib_src.push_str(&format!("pub mod {mname};\n"));
        write_file_all(
            &ws_dir.join(format!("src/{mname}.rs")),
            format!(
                "pub fn {mname}_fn(x: Option<u32>) -> bool {{ x.map_or(false, |v| v == {i}) }}\n"
            ),
        );
    }
    lib_src.push_str("#[cfg_attr(all(), path = \"nested_custom/mid.rs\")]\npub mod mid;\n");
    write_file_all(&ws_dir.join("src/lib.rs"), &lib_src);

    write_file_all(
        &ws_dir.join("src/nested_custom/mid.rs"),
        r#"use super::*;

macro_rules! decl_submod {
    ($m:ident) => {
        pub mod $m;
    };
}

pub mod wrapper {
    use super::*;
    decl_submod!(leaf);
}
"#,
    );

    // Note: in `leaf.rs`, `Path::new(p).try_exists()` resolves `Path` via THREE `use super::*` hops
    // (`leaf.rs` -> `mid.rs::wrapper` -> `mid.rs` -> `lib.rs`)!
    let leaf_path = ws_dir.join("src/nested_custom/mid/wrapper/leaf.rs");
    write_file_all(
        &leaf_path,
        r#"use super::*;

pub fn target_leaf(opt: Option<usize>, p: &str) -> bool {
    let _ = Path::new(p).try_exists();
    opt.map_or(false, |n| n > 10)
}
"#,
    );

    let catalog = CatalogBundle::builtin().unwrap();
    let ws = WorkspaceModel::discover(&DiscoveryOptions {
        cwd: Some(ws_dir.clone()),
        ignore_clippy_conf_dir: true,
        ..Default::default()
    })
    .unwrap();
    let config = EffectiveConfig::load(
        &ws.workspace_root,
        &[ws.packages[0].pkg_dir.clone()],
        "0.1.0",
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        false,
    )
    .unwrap();

    let scope = ScanScope {
        packages: BTreeSet::new(),
        paths: vec![PathBuf::from("src/nested_custom/mid/wrapper/leaf.rs")],
        paths_are_exhaustive: true,
    };
    let report = scan_workspace(&ws, catalog, &config, &scope).unwrap();

    assert_eq!(report.stats.rust_files_scanned, 1);
    assert!(
        report.stats.discovery_rs_files_parsed <= 4,
        "upward O(depth) attachment must NOT parse the 35 unrelated sibling modules! parsed = {}",
        report.stats.discovery_rs_files_parsed
    );
    let matched_ids: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        matched_ids.contains("option-is-some-and"),
        "expected option-is-some-and in {matched_ids:?}"
    );
    assert!(
        matched_ids.contains("fs-exists"),
        "expected 3-hop `use super::*` resolution of `Path::new(p).try_exists()` in {matched_ids:?}"
    );
}

#[test]
fn shared_module_dedup_and_strictest_no_std_intersection() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("shared_ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "dual-target"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );
    // `src/lib.rs` is `#![no_std]` (`NoStd { alloc: false }`), while `src/main.rs` is `std` (`EnvTier::Std`),
    // and BOTH declare `mod shared;`!
    write_file_all(&ws_dir.join("src/lib.rs"), "#![no_std]\npub mod shared;\n");
    write_file_all(&ws_dir.join("src/main.rs"), "mod shared;\nfn main() {}\n");
    write_file_all(
        &ws_dir.join("src/shared.rs"),
        r#"pub fn helper(x: Option<u32>, p: &str) -> bool {
    let _only_if_std = std::path::Path::new(p).try_exists();
    x.map_or(false, |v| v == 7)
}
"#,
    );

    // Also share `tests/common/mod.rs` across TWO integration tests (`tests/it_a.rs` and `tests/it_b.rs`)!
    write_file_all(
        &ws_dir.join("tests/it_a.rs"),
        "mod common;\n#[test] fn a() { let _ = common::t(Some(1)); }\n",
    );
    write_file_all(
        &ws_dir.join("tests/it_b.rs"),
        "mod common;\n#[test] fn b() { let _ = common::t(Some(2)); }\n",
    );
    write_file_all(
        &ws_dir.join("tests/common/mod.rs"),
        "pub fn t(x: Option<u32>) -> bool { x.map_or(false, |v| v == 2) }\n",
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();

    // 1. `src/shared.rs` was scanned ONCE (so `option-is-some-and` appears ONCE for `src/shared.rs`)
    //    AND under strictest `no_std` (so `std`-tier `fs-exists` is hidden and counted in `hidden by no_std/env_tier: 1 site`)!
    assert_eq!(
        stdout.matches("src/shared.rs:").count(),
        1,
        "report:\n{stdout}"
    );
    assert!(
        !stdout.contains("fs-exists"),
        "std rule must be hidden in shared no_std+std module:\n{stdout}"
    );
    assert!(
        stdout.contains("hidden by no_std/env_tier: 1 site"),
        "expected hidden_by_env_tier signal in summary:\n{stdout}"
    );
    // 2. `tests/common/mod.rs` was ALSO scanned ONCE (not twice across `it_a` and `it_b`)!
    assert_eq!(
        stdout.matches("tests/common/mod.rs:").count(),
        1,
        "tests/common/mod.rs must be deduplicated across integration targets:\n{stdout}"
    );
}

#[test]
fn exclusions_for_orphan_rs_include_generated_snapshots_and_manifest_safety() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("safety_ws");
    // Virtual workspace with `resolver = "2"` + 2 members (`ed2021` with `resolver = "2"` and `ed2024` with `resolver = "2"`).
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/ed2021", "crates/ed2024"]
resolver = "2"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/ed2021/Cargo.toml"),
        r#"[package]
name = "ed2021"
version = "0.1.0"
edition = "2021"
rust-version = "1.88"
resolver = "2"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/ed2024/Cargo.toml"),
        r#"[package]
name = "ed2024"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
resolver = "2"
"#,
    );

    // `ed2021/src/lib.rs` includes `generated_table.rs` via `include!("generated_table.rs")`,
    // links `gen_mod.rs` (UTF-8 BOM + 20-line license + `@generated`), `bad_utf8.rs`, `huge.rs`,
    // and triggers one off-by-default rule (`size-of-prelude`: `std::mem::size_of::<u64>()`).
    write_file_all(
        &ws_dir.join("crates/ed2021/src/lib.rs"),
        r#"pub mod gen_mod;
pub mod bad_utf8;
pub mod huge;

include!("generated_table.rs");

pub fn real_code(x: Option<u32>) -> bool {
    let _ = std::mem::size_of::<u64>();
    x.map_or(false, |v| v == 1)
}
"#,
    );
    write_file_all(
        &ws_dir.join("crates/ed2021/src/generated_table.rs"),
        "pub fn from_include(x: Option<u32>) -> bool { x.map_or(false, |v| v == 9) }\n",
    );

    // UTF-8 BOM + 20 license lines + `@generated` on line 22 (`<= 30`):
    let mut gen_src = String::from("\u{FEFF}");
    for i in 1..=20 {
        gen_src.push_str(&format!("// Copyright line {i}\n"));
    }
    gen_src.push_str("// @generated by prost-build\n");
    gen_src.push_str("pub fn gen_fn(x: Option<u32>) -> bool { x.map_or(false, |v| v == 2) }\n");
    write_file_all(&ws_dir.join("crates/ed2021/src/gen_mod.rs"), gen_src);

    // Invalid UTF-8 `.rs`:
    write_file_all(
        &ws_dir.join("crates/ed2021/src/bad_utf8.rs"),
        [0xFF_u8, 0xFE, b'f', b'n'],
    );

    // `> 2 MiB` `.rs`:
    let huge_body = format!(
        "// {}\npub fn h(x: Option<u32>) -> bool {{ x.map_or(false, |v| v == 3) }}\n",
        "x".repeat(2 * 1024 * 1024 + 128)
    );
    write_file_all(&ws_dir.join("crates/ed2021/src/huge.rs"), huge_body);

    // Orphan `tests/ui/case.rs` containing BOTH AST pattern AND `--nocapture`!
    // Plus `.stderr`, `.stdout`, `.snap`, `.snap.new`, `.expect` containing `--nocapture`,
    // and ONE real `Makefile` containing `--nocapture` (`libtest-no-capture`, since 1.88)!
    write_file_all(
        &ws_dir.join("crates/ed2021/tests/ui/case.rs"),
        "// --nocapture\nfn main() { let _ = Some(1).map_or(false, |v| v == 1); }\n",
    );
    for snap_rel in [
        "crates/ed2021/tests/ui/case.stderr",
        "crates/ed2021/tests/ui/case.stdout",
        "crates/ed2021/tests/snapshots/out.snap",
        "crates/ed2021/tests/snapshots/out.snap.new",
        "crates/ed2021/tests/golden.expect",
    ] {
        write_file_all(&ws_dir.join(snap_rel), "cargo test -- --nocapture\n");
    }
    write_file_all(
        &ws_dir.join("Makefile"),
        "check:\n\tcargo test -- --nocapture\n",
    );

    write_file_all(&ws_dir.join("crates/ed2024/src/lib.rs"), "pub fn ok() {}\n");

    let out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();

    // 1. `cargo-redundant-resolver-v2` fires ONLY on `crates/ed2021/Cargo.toml` (1 site), NEVER on root virtual Cargo.toml or `ed2024`!
    assert_eq!(
        stdout.matches("crates/ed2021/Cargo.toml:").count(),
        1,
        "report:\n{stdout}"
    );
    assert!(!stdout.contains("crates/ed2024/Cargo.toml:"));
    // 2. `libtest-no-capture` fires ONLY on `Makefile` (1 site), NEVER on `tests/ui/case.rs` or `.stderr`/`.snap`/`.expect`!
    assert_eq!(stdout.matches("Makefile:").count(), 1, "report:\n{stdout}");
    assert!(!stdout.contains("case.rs:"));
    assert!(!stdout.contains("case.stderr"));
    assert!(!stdout.contains("out.snap"));
    assert!(!stdout.contains("golden.expect"));
    // 3. `generated_table.rs`, `gen_mod.rs`, `bad_utf8.rs`, and `huge.rs` produced ZERO findings and ALL appear in `summary:`!
    assert!(!stdout.contains("generated_table.rs:"));
    assert!(!stdout.contains("gen_mod.rs:"));
    assert!(
        stdout.contains("1 rule off by default (1 site)"),
        "report:\n{stdout}"
    );
    assert!(
        stdout.contains("outside module tree: 1 file"),
        "report:\n{stdout}"
    );
    assert!(
        stdout.contains("included via include!: 1 file"),
        "report:\n{stdout}"
    );
    assert!(
        stdout.contains("skipped generated: 1 file"),
        "report:\n{stdout}"
    );
    assert!(
        stdout.contains("skipped non-UTF-8: 1 file"),
        "report:\n{stdout}"
    );
    assert!(
        stdout.contains("skipped >2 MiB: 1 file"),
        "report:\n{stdout}"
    );
}

#[test]
fn fingerprint_v1_stability_json_cargo_metadata_roundtrip_table_collapse_and_panic_isolation() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("fp_ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "fp-pkg"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
"#,
    );
    write_file_all(
        &ws_dir.join("Makefile"),
        "ci:\n\tcargo test -- --nocapture\n",
    );
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"pub mod worker {
    pub struct Runner<'a, T>(&'a T);
    impl<'a, T: Sync> Runner<'a, T> {
        pub fn execute(&self, candidate_val: Option<u32>) -> bool {
            candidate_val.map_or(false, |item| {
                item > 42
            })
        }
    }
}
"#,
    );

    let run_json = |dir: &Path| -> Vec<serde_json::Value> {
        let out = Command::new(cargo_modernize_bin())
            .current_dir(dir)
            .args(["--format", "json", "--ignore-clippy-conf-dir"])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(out.stderr.is_empty());

        // Verify `cargo_metadata::Message::parse_stream` parses EVERY line without error
        // AND replacement-bearing messages place `suggested_replacement` in `children[0]` (`level == Help`),
        // leaving top-level `spans[0].suggested_replacement == None`!
        let parsed_msgs: Vec<Message> = Message::parse_stream(Cursor::new(&out.stdout))
            .map(|r| r.expect("valid cargo_metadata::Message"))
            .collect();
        // Sorted by `rel_path`: `Makefile` (`libtest-no-capture`), `src/lib.rs` (`option-is-some-and`), then `modernize-summary`!
        assert_eq!(parsed_msgs.len(), 3);
        match &parsed_msgs[0] {
            Message::CompilerMessage(cm) => {
                assert!(
                    cm.message.spans[0].suggested_replacement.is_none(),
                    "top-level span must leave suggested_replacement = None for rustfix compatibility"
                );
                assert_eq!(cm.message.children[0].level, DiagnosticLevel::Help);
                assert_eq!(
                    cm.message.children[0].spans[0]
                        .suggested_replacement
                        .as_deref(),
                    Some("--no-capture")
                );
            }
            other => panic!("expected CompilerMessage, got {other:?}"),
        }

        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .collect()
    };

    let json_before = run_json(&ws_dir);
    let fp_before = json_before[1]["modernize"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fp_before.len(), 16);

    // Rename local variables, rename lifetime/bounds on `impl`, add a neighbor function above,
    // AND add logging statements inside the closure block!
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"pub mod worker {
    pub fn brand_new_helper_above() -> usize {
        999
    }

    pub struct Runner<'x, U>(&'x U);
    impl<'x, U: Send + Sync + Clone> Runner<'x, U> {
        pub fn execute(&self, input_opt: Option<u32>) -> bool {
            eprintln!("about to check option");
            input_opt.map_or(false, |num| {
                eprintln!("logging inside closure: {num}");
                let _trace_tag = "abc";
                num > 42
            })
        }
    }
}
"#,
    );

    let json_after = run_json(&ws_dir);
    let fp_after = json_after[1]["modernize"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        fp_before, fp_after,
        "64-bit v1 fingerprint MUST survive local variable renames, added logs, and neighboring edits!"
    );

    // Test worker `catch_unwind` panic isolation via `CatalogBundle::clone_with_test_panic_rule`:
    // `src/panicky.rs` panics inside `TEST_PANIC_RULE_SPEC` while `src/lib.rs` still succeeds cleanly!
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"pub mod panicky;
pub const ONLY_CONST: usize = 1;
"#,
    );
    write_file_all(
        &ws_dir.join("src/panicky.rs"),
        "pub fn trigger_modernize_test_panic() {}\n",
    );
    {
        let panic_cat = CatalogBundle::builtin()
            .unwrap()
            .clone_with_test_panic_rule();
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir.clone()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .unwrap();
        let mut enabled = BTreeSet::new();
        enabled.insert(TEST_PANIC_RULE_ID.to_string());
        let cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.1.0",
            enabled,
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .unwrap();
        let report = scan_workspace(&ws, &panic_cat, &cfg, &ScanScope::default()).unwrap();
        assert_eq!(
            report.stats.panicked_locations.len(),
            1,
            "expected exactly 1 caught panic on src/panicky.rs: {:?}",
            report.stats.panicked_locations
        );
        assert!(
            report.stats.panicked_locations[0].contains("src/panicky.rs"),
            "unexpected panic record: {:?}",
            report.stats.panicked_locations[0]
        );
        // Meanwhile, `Makefile`'s `libtest-no-capture` finding STILL completed cleanly!
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "libtest-no-capture"),
            "non-panicking files must still emit findings!"
        );
    }

    // Finally, test `> 50` sites table collapse vs `--rule` narrowed detailed view AND `.cargo-modernize.toml`!
    let mut fifty_five = String::new();
    for i in 0..55 {
        fifty_five.push_str(&format!(
            "pub fn f_{i}(x: Option<u32>) -> bool {{ x.map_or(false, |v| v == {i}) }}\n"
        ));
    }
    write_file_all(&ws_dir.join("src/lib.rs"), &fifty_five);

    let collapsed = String::from_utf8(
        Command::new(cargo_modernize_bin())
            .current_dir(&ws_dir)
            .arg("--ignore-clippy-conf-dir")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        collapsed.contains("hint: >50 sites matched; narrow with --rule")
            && collapsed.contains("fixable")
            && collapsed.contains("--write-keep"),
        "expected table collapse >50 sites with fixable column and --write-keep hint:\n{collapsed}"
    );
    assert!(!collapsed.contains("src/lib.rs:1"));

    let narrowed = String::from_utf8(
        Command::new(cargo_modernize_bin())
            .current_dir(&ws_dir)
            .args(["--rule", "option-is-some-and", "--ignore-clippy-conf-dir"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(!narrowed.contains("hint: >50 sites matched"));
    assert!(narrowed.contains("src/lib.rs:1"));

    // Hierarchical `.cargo-modernize.toml` `disable = ["option-is-some-and", "libtest-no-capture"]`:
    let pkg_minor = env!("CARGO_PKG_VERSION")
        .rsplit_once('.')
        .map_or(env!("CARGO_PKG_VERSION"), |(minor, _)| minor);
    write_file_all(
        &ws_dir.join(".cargo-modernize.toml"),
        format!(
            "required-version = \"{pkg_minor}\"\ndisable = [\"option-is-some-and\", \"libtest-no-capture\"]\n"
        ),
    );
    let disabled_out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["--check", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        disabled_out.status.success(),
        "`--check` must exit 0 when all findings are disabled/clean"
    );
    let disabled_txt = String::from_utf8(disabled_out.stdout).unwrap();
    assert!(disabled_txt.contains("summary: 0 sites in 0 rules"));
}

#[test]
fn multi_package_mixed_msrv_edition_and_no_std_observable_reports() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("multi_ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/core-old", "crates/std-modern"]
resolver = "2"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/core-old/Cargo.toml"),
        r#"[package]
name = "core-old"
version = "0.1.0"
edition = "2021"
rust-version = "1.75"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/core-old/src/lib.rs"),
        r#"#![no_std]
pub fn check(v: Option<u8>) -> bool {
    v.map_or(false, |x| x > 1)
}
"#,
    );
    write_file_all(
        &ws_dir.join("crates/std-modern/Cargo.toml"),
        r#"[package]
name = "std-modern"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/std-modern/src/lib.rs"),
        r#"use std::path::Path;
pub fn build_cell(v: Option<usize>, p: &str) -> bool {
    let _ = Path::new(p).try_exists();
    v.map_or(false, |x| x == 0)
}
"#,
    );

    let text_out = String::from_utf8(
        Command::new(cargo_modernize_bin())
            .current_dir(&ws_dir)
            .arg("--ignore-clippy-conf-dir")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        text_out.contains("basis: [core-old] Rust 1.75")
            && text_out.contains("edition 2021")
            && text_out.contains("basis: [std-modern] Rust 1.88")
            && text_out.contains("edition 2024"),
        "expected distinct basis lines per package group:\n{text_out}"
    );
    assert!(text_out.contains("summary: 3 sites in 2 rules"));

    let json_out = String::from_utf8(
        Command::new(cargo_modernize_bin())
            .current_dir(&ws_dir)
            .args(["--format", "json", "--ignore-clippy-conf-dir"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let lines: Vec<serde_json::Value> = json_out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4); // 3 findings + 1 modernize-summary
    let summary_obj = lines.last().unwrap();
    assert_eq!(summary_obj["reason"], "modernize-summary");
    assert_eq!(summary_obj["basis"].as_array().unwrap().len(), 2);
}

#[test]
fn text_rules_scan_attached_rust_modules_while_excluding_orphan_rs_files() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "flag-check"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
"#,
    );
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"pub fn runner_args() -> &'static [&'static str] {
    &["--old-cli-flag"]
}
"#,
    );
    write_file_all(
        &ws_dir.join("tests/ui/unattached_case.rs"),
        "fn main() { let _ = \"--old-cli-flag\"; }\n",
    );
    write_file_all(
        &ws_dir.join("scripts/run.sh"),
        "#!/bin/sh\ncargo test -- --old-cli-flag\n",
    );

    let mut custom_cat = CatalogBundle::builtin().unwrap().clone();
    custom_cat.text_rules.push(
        CompiledTextRule::compile(&TextRuleSpec {
            id: "legacy-cli-flag".to_string(),
            aliases: Vec::new(),
            requires: Vec::new(),
            since: RustMinorVersion::new(1, 88),
            edition: None,
            confidence: Confidence::Check,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            behavior: BehaviorSpec::Keyword("none".to_string()),
            summary: "Replace `--old-cli-flag` with `--new-cli-flag`.".to_string(),
            explanation: None,
            keep_when: None,
            check_message: Some("invocation targets the modern test harness".to_string()),
            verified_by: Some(VerifiedBy::Reading),
            files: vec!["*".to_string()],
            exclude_files: Vec::new(),
            pattern: "--old-cli-flag".to_string(),
            replacement: Some("--new-cli-flag".to_string()),
        })
        .unwrap(),
    );

    let ws = WorkspaceModel::discover(&DiscoveryOptions {
        cwd: Some(ws_dir.clone()),
        ignore_clippy_conf_dir: true,
        ..Default::default()
    })
    .unwrap();
    let cfg = EffectiveConfig::load(
        &ws.workspace_root,
        &[ws.packages[0].pkg_dir.clone()],
        "0.1.0",
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        false,
    )
    .unwrap();
    let report = scan_workspace(&ws, &custom_cat, &cfg, &ScanScope::default()).unwrap();
    let mut hit_files: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "legacy-cli-flag")
        .map(|f| f.rel_path.clone())
        .collect();
    hit_files.sort();
    assert_eq!(hit_files, vec!["scripts/run.sh", "src/lib.rs"]);
}

#[test]
fn cross_file_mod_context_paired_cfg_attr_paths_and_explicit_relative_imports() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "mod-ctx-pkg"
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
"#,
    );

    // `#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]` crate root:
    // - `#[cfg(test)] mod ext_tests;` MUST inherit `under_cfg_test = true`, unlocking `EnvTier::Std` (`fs-exists`)!
    // - Paired `#[cfg_attr(unix, path = "sys/unix.rs")] #[cfg_attr(windows, path = "sys/windows.rs")] mod sys;`
    //   MUST attach BOTH files (`0` `outside_module_tree_files`!) and mark findings `cfg_guarded = true`!
    // - `#[clippy::msrv = "1.75"] mod legacy_msrv;` MUST cap effective MSRV to `1.75`, suppressing `1.81` `fs-exists`!
    // - `mod explicit_rel;` tests `use super::super::Path;` and `use crate::reexp::Path;` vs shadowed `struct Path;`!
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#[cfg(test)]
extern crate std;

pub use core::option::Option;
#[cfg(feature = "std")]
pub use std::path::Path;

pub mod reexp {
    #[cfg(feature = "std")]
    pub use std::path::Path;
}

#[cfg_attr(unix, path = "sys/unix.rs")]
#[cfg_attr(windows, path = "sys/windows.rs")]
pub mod sys;

#[cfg(test)]
mod ext_tests;

#[clippy::msrv = "1.75"]
#[cfg(feature = "std")]
pub mod legacy_msrv;

#[cfg(feature = "std")]
pub mod explicit_rel;
"#,
    );

    write_file_all(
        &ws_dir.join("src/sys/unix.rs"),
        r#"pub fn u(x: Option<u32>) -> bool {
    x.map_or(false, |v| v > 1)
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/sys/windows.rs"),
        r#"pub fn w(x: Option<u32>) -> bool {
    x.map_or(false, |v| v > 2)
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/ext_tests.rs"),
        r#"use std::path::Path;

pub fn test_helper(p: &str) {
    let _ = Path::new(p).try_exists();
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/legacy_msrv.rs"),
        r#"use std::path::Path;

pub fn capped_at_175(x: Option<u32>, p: &str) -> bool {
    let _ = Path::new(p).try_exists();
    x.map_or(false, |v| v > 3)
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/explicit_rel.rs"),
        r#"mod via_super {
    use super::super::Path;
    pub fn hit_super(p: &str) {
        let _ = Path::new(p).try_exists();
    }
}

mod via_crate {
    use crate::reexp::Path;
    pub fn hit_crate(p: &str) {
        let _ = Path::new(p).try_exists();
    }
}

mod shadowed {
    struct Path;
    impl Path {
        fn new(_: &str) -> Self { Self }
        fn try_exists(&self) -> bool { false }
    }
    pub fn must_not_match(p: &str) {
        let _local = Path::new(p).try_exists();
    }
}
"#,
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["--format", "json", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut hits: Vec<(String, String, bool)> = Vec::new();
    let mut outside_tree = usize::MAX;
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            let file = v["message"]["spans"][0]["file_name"]
                .as_str()
                .unwrap()
                .to_string();
            let rule = v["modernize"]["rule_id"].as_str().unwrap().to_string();
            let cfg_g = v["modernize"]["cfg_guarded"].as_bool().unwrap();
            hits.push((file, rule, cfg_g));
        } else if v["reason"] == "modernize-summary" {
            outside_tree = v["stats"]["outside_module_tree_files"].as_u64().unwrap() as usize;
        }
    }

    assert_eq!(
        outside_tree, 0,
        "both paired `cfg_attr(..., path)` files must be attached!"
    );

    // 1. Both `src/sys/unix.rs` and `src/sys/windows.rs` matched and inherited `cfg_guarded = true`:
    assert!(hits.contains(&(
        "src/sys/unix.rs".to_string(),
        "option-is-some-and".to_string(),
        true
    )));
    assert!(hits.contains(&(
        "src/sys/windows.rs".to_string(),
        "option-is-some-and".to_string(),
        true
    )));

    // 2. `src/ext_tests.rs` inherited `under_cfg_test = true`, unlocking `fs-exists` in `#![no_std]` crate!
    assert!(hits.contains(&(
        "src/ext_tests.rs".to_string(),
        "fs-exists".to_string(),
        true
    )));

    // 3. `src/legacy_msrv.rs` (`#[clippy::msrv = "1.75"]`) matched `1.70` `option-is-some-and`,
    //    but suppressed `1.81` `fs-exists`!
    assert!(
        hits.iter()
            .any(|(f, r, _)| f == "src/legacy_msrv.rs" && r == "option-is-some-and")
    );
    assert!(
        !hits
            .iter()
            .any(|(f, r, _)| f == "src/legacy_msrv.rs" && r == "fs-exists")
    );

    // 4. `src/explicit_rel.rs` matched BOTH `use super::super::Path` and `use crate::reexp::Path` (2 hits),
    //    and did NOT match `mod shadowed`'s local `struct Path`!
    let rel_hits: Vec<_> = hits
        .iter()
        .filter(|(f, r, _)| f == "src/explicit_rel.rs" && r == "fs-exists")
        .collect();
    assert_eq!(
        rel_hits.len(),
        2,
        "expected exact 2 hits (`via_super` + `via_crate`), 0 on `shadowed`: {hits:?}"
    );

    // 5. Restricted single-file upward attachment (`cargo modernize src/sys/windows.rs`) ALSO preserves `cfg_guarded = true`!
    let single_out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args([
            "--format",
            "json",
            "--ignore-clippy-conf-dir",
            "src/sys/windows.rs",
        ])
        .output()
        .unwrap();
    assert!(single_out.status.success());
    let single_stdout = String::from_utf8(single_out.stdout).unwrap();
    let single_msg: serde_json::Value = single_stdout
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|v| v["reason"] == "compiler-message")
        .expect("expected finding on src/sys/windows.rs");
    assert_eq!(single_msg["modernize"]["cfg_guarded"], true);
}

#[test]
fn workspace_exclude_respected_standalone_subcrates_isolated_and_explicit_excluded_path_scanned() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/member-a"]
exclude = ["fuzz"]
resolver = "2"

[workspace.dependencies]
serde = "1.0"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/member-a/Cargo.toml"),
        r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"

[dependencies]
serde = "1.0"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/member-a/src/lib.rs"),
        "pub fn clean() -> bool { true }\n",
    );

    // Standalone nested crate NOT in `members` and NOT in `exclude`:
    write_file_all(
        &ws_dir.join("examples/standalone-app/Cargo.toml"),
        r#"[package]
name = "standalone-app"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"

[dependencies]
serde = "1.0"
"#,
    );
    write_file_all(
        &ws_dir.join("examples/standalone-app/src/main.rs"),
        r#"fn main() {
    let opt = Some(5u32);
    let _ = opt.map_or(false, |v| v > 1);
}
"#,
    );

    // Excluded nested subworkspace `fuzz/` (`exclude = ["fuzz"]`):
    write_file_all(
        &ws_dir.join("fuzz/Cargo.toml"),
        r#"[package]
name = "fuzz-runner"
version = "0.0.0"
publish = false
edition = "2024"
rust-version = "1.85"

[workspace]
"#,
    );
    write_file_all(
        &ws_dir.join("fuzz/src/lib.rs"),
        r#"pub fn fuzz_entry(opt: Option<u8>) -> bool {
    opt.map_or(false, |b| b > 0)
}
"#,
    );

    // 1. Default workspace run:
    let def_out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["--format", "json", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        def_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&def_out.stderr)
    );
    let def_stdout = String::from_utf8(def_out.stdout).unwrap();
    let mut def_files = Vec::new();
    let mut def_outside = usize::MAX;
    for line in def_stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            def_files.push(
                v["message"]["spans"][0]["file_name"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        } else if v["reason"] == "modernize-summary" {
            def_outside = v["stats"]["outside_module_tree_files"].as_u64().unwrap() as usize;
        }
    }
    def_files.sort();
    assert_eq!(def_outside, 0);
    assert_eq!(
        def_files,
        vec![
            "crates/member-a/Cargo.toml",
            "examples/standalone-app/src/main.rs"
        ],
        "`member-a` gets `.workspace = true`, `standalone-app` gets AST finding without `.workspace = true`, and excluded `fuzz/` is skipped!"
    );

    // 2. Explicit `cargo modernize fuzz`: scans `fuzz/src/lib.rs` cleanly!
    let fuzz_out = Command::new(cargo_modernize_bin())
        .current_dir(&ws_dir)
        .args(["--format", "compact", "--ignore-clippy-conf-dir", "fuzz"])
        .output()
        .unwrap();
    assert!(
        fuzz_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fuzz_out.stderr)
    );
    let fuzz_txt = String::from_utf8(fuzz_out.stdout).unwrap();
    assert!(
        fuzz_txt.contains("fuzz/src/lib.rs:2:5: option-is-some-and"),
        "explicit `cargo modernize fuzz` must scan excluded subcrate:\n{fuzz_txt}"
    );
}

#[test]
fn libtest_no_capture_scans_mk_justfile_and_attached_rs_literals_only() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();

    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "nocap-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
"#,
    );
    write_file_all(
        &ws.join("src/lib.rs"),
        r#"// Comment mentioning --nocapture must be ignored.
pub const FLAG: &str = "--nocapture";
"#,
    );
    write_file_all(
        &ws.join("mk/test.mk"),
        "test:\n\tcargo test -- --nocapture\n",
    );
    write_file_all(
        &ws.join("justfile"),
        "test:\n    cargo test -- --nocapture\n",
    );
    write_file_all(
        &ws.join("fixtures/orphan_fixture.rs"),
        "pub const ORPHAN: &str = \"--nocapture\";\n",
    );
    write_file_all(
        &ws.join("tests/snapshots/out.snap"),
        "cargo test -- --nocapture\n",
    );
    write_file_all(
        &ws.join("tests/ui/err.stderr"),
        "cargo test -- --nocapture\n",
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args([
            "--rule",
            "libtest-no-capture",
            "--format",
            "json",
            "--ignore-clippy-conf-dir",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut hits: Vec<(String, u64)> = Vec::new();
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            let span = &v["message"]["spans"][0];
            hits.push((
                span["file_name"].as_str().unwrap().to_string(),
                span["line_start"].as_u64().unwrap(),
            ));
        }
    }
    hits.sort();
    assert_eq!(
        hits,
        vec![
            ("justfile".to_string(), 2),
            ("mk/test.mk".to_string(), 2),
            ("src/lib.rs".to_string(), 2),
        ],
        "expected hits on justfile, mk/test.mk, and attached src/lib.rs literal (line 2), ignoring comment, orphan .rs, .snap, and .stderr"
    );
}

#[test]
fn prunes_cargo_vendor_dir_without_dropping_crate_src_or_tests_vendor_dirs() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "vendor-mod-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.95"
"#,
    );
    write_file_all(&ws.join("src/lib.rs"), "pub mod vendor;\n");
    write_file_all(
        &ws.join("src/vendor/mod.rs"),
        r#"use std::time::Duration;
pub fn billing_timeout() -> Duration {
    Duration::from_secs(120)
}
"#,
    );
    write_file_all(
        &ws.join("tests/vendor/Makefile"),
        "test:\n\tcargo test -- --nocapture\n",
    );
    // Real Cargo vendor directory at workspace root: MUST be pruned!
    write_file_all(
        &ws.join("vendor/some-dep/Cargo.toml"),
        r#"[package]
name = "some-dep"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file_all(
        &ws.join("vendor/some-dep/src/lib.rs"),
        "use std::time::Duration;\npub fn d() -> Duration { Duration::from_secs(120) }\n",
    );
    write_file_all(
        &ws.join("vendor/some-dep/Makefile"),
        "test:\n\tcargo test -- --nocapture\n",
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args(["--format", "json", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut hits: Vec<(String, String)> = Vec::new();
    let mut outside_tree = usize::MAX;
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            let file = v["message"]["spans"][0]["file_name"]
                .as_str()
                .unwrap()
                .to_string();
            let rule = v["modernize"]["rule_id"].as_str().unwrap().to_string();
            hits.push((file, rule));
        } else if v["reason"] == "modernize-summary" {
            outside_tree = v["stats"]["outside_module_tree_files"].as_u64().unwrap() as usize;
        }
    }
    hits.sort();
    assert_eq!(
        hits,
        vec![
            (
                "src/vendor/mod.rs".to_string(),
                "duration-units".to_string()
            ),
            (
                "tests/vendor/Makefile".to_string(),
                "libtest-no-capture".to_string()
            ),
        ],
        "must scan crate's own src/vendor/ and tests/vendor/ while pruning workspace vendor/ crates"
    );
    assert_eq!(
        outside_tree, 0,
        "workspace vendor/some-dep/src/lib.rs must be pruned before outside-module-tree accounting"
    );
}

#[test]
fn vendor_pruning_handles_nested_test_fixtures_non_cargo_root_vendor_and_many_files() {
    // 1. Nested `tests/fixtures/vendor/` (even containing a fixture `Cargo.toml`) and a non-Cargo
    //    workspace-root `vendor/scripts/Makefile` MUST NOT be pruned.
    let tmp_non_cargo = TempDir::new().unwrap();
    let ws1 = tmp_non_cargo.path();
    write_file_all(
        &ws1.join("Cargo.toml"),
        "[package]\nname = \"non-cargo-vendor\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.95\"\n",
    );
    write_file_all(&ws1.join("src/lib.rs"), "pub fn ok() {}\n");
    write_file_all(
        &ws1.join("tests/fixtures/vendor/sample/Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\n",
    );
    write_file_all(
        &ws1.join("tests/fixtures/vendor/Makefile"),
        "test:\n\tcargo test -- --nocapture\n",
    );
    write_file_all(
        &ws1.join("vendor/scripts/Makefile"),
        "ci:\n\tcargo test -- --nocapture\n",
    );

    let out1 = Command::new(cargo_modernize_bin())
        .current_dir(ws1)
        .args(["--format", "json", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let mut files1: Vec<String> = String::from_utf8(out1.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["reason"] == "compiler-message")
        .map(|v| {
            v["message"]["spans"][0]["file_name"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    files1.sort();
    assert_eq!(
        files1,
        vec![
            "tests/fixtures/vendor/Makefile".to_string(),
            "vendor/scripts/Makefile".to_string(),
        ],
        "nested tests/fixtures/vendor/ and non-Cargo root vendor/scripts/ must not be pruned"
    );

    // 2. Cargo `vendor/` with >16 non-dir files before `dep-z/Cargo.toml` MUST still be pruned deterministically.
    let tmp_cargo = TempDir::new().unwrap();
    let ws2 = tmp_cargo.path();
    write_file_all(
        &ws2.join("Cargo.toml"),
        "[package]\nname = \"many-files-vendor\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.95\"\n",
    );
    write_file_all(&ws2.join("src/lib.rs"), "pub fn ok() {}\n");
    for i in 0..24 {
        write_file_all(&ws2.join(format!("vendor/00_note_{i:02}.txt")), "notice\n");
    }
    write_file_all(
        &ws2.join("vendor/zzz-dep/Cargo.toml"),
        "[package]\nname = \"zzz-dep\"\nversion = \"0.1.0\"\n",
    );
    write_file_all(
        &ws2.join("vendor/zzz-dep/Makefile"),
        "test:\n\tcargo test -- --nocapture\n",
    );

    let out2 = Command::new(cargo_modernize_bin())
        .current_dir(ws2)
        .args(["--format", "json", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let hits2: usize = String::from_utf8(out2.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["reason"] == "compiler-message")
        .count();
    assert_eq!(
        hits2, 0,
        "Cargo vendor/ with >16 sibling files before a vendored crate must still be pruned"
    );

    // 3. Under `--diff HEAD~1` (restricted-mode `changed_disk_paths`), edits inside Cargo `vendor/`
    //    MUST also be pruned without inflating `outside_module_tree_files` or firing on vendored text/manifests.
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .current_dir(ws2)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);
    write_file_all(
        &ws2.join("vendor/zzz-dep/src/lib.rs"),
        "pub fn vendored() {}\n",
    );
    write_file_all(
        &ws2.join("vendor/zzz-dep/Makefile"),
        "test:\n\tcargo test -- --nocapture\n# touched\n",
    );
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "touch vendor"]);

    let out3 = Command::new(cargo_modernize_bin())
        .current_dir(ws2)
        .args([
            "--diff",
            "HEAD~1",
            "--format",
            "json",
            "--ignore-clippy-conf-dir",
        ])
        .output()
        .unwrap();
    assert!(
        out3.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let stdout3 = String::from_utf8(out3.stdout).unwrap();
    let hits3: usize = stdout3
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["reason"] == "compiler-message")
        .count();
    let outside3: u64 = stdout3
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| v["reason"] == "modernize-summary")
        .and_then(|v| v["stats"]["outside_module_tree_files"].as_u64())
        .unwrap_or(999);
    assert_eq!(
        hits3, 0,
        "vendored Makefile touched in --diff must not fire"
    );
    assert_eq!(
        outside3, 0,
        "vendored .rs touched in --diff must not inflate outside_module_tree_files"
    );
}

#[test]
fn non_ascii_path_detailed_report_alignment_and_generated_parent_super_scope() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();

    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "utf8-gen-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.91"

[dependencies]
once_cell = "1"
"#,
    );
    write_file_all(
        &ws.join("src/lib.rs"),
        r#"pub mod a;
#[path = "модуль.rs"]
pub mod ru_mod;
pub mod gen_parent;
"#,
    );
    write_file_all(
        &ws.join("src/a.rs"),
        "use std::time::Duration;\npub fn f() -> Duration { Duration::from_secs(60) }\n",
    );
    write_file_all(
        &ws.join("src/модуль.rs"),
        "use std::time::Duration;\npub fn f() -> Duration { Duration::from_secs(60) }\n",
    );
    write_file_all(
        &ws.join("src/gen_parent.rs"),
        r#"// @generated
pub use once_cell::sync::OnceCell;
pub mod child;
"#,
    );
    write_file_all(
        &ws.join("src/gen_parent/child.rs"),
        r#"pub static CELL: super::OnceCell<u32> = super::OnceCell::new();
"#,
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args(["--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rendered = String::from_utf8(out.stdout).unwrap();

    // 1. Both `src/a.rs:2` and `src/модуль.rs:2` must align `Duration::from_secs(60)` at identical char columns.
    let dur_lines: Vec<&str> = rendered
        .lines()
        .filter(|l| l.contains("Duration::from_secs(60)"))
        .collect();
    assert_eq!(dur_lines.len(), 2, "rendered:\n{rendered}");
    let col0 = dur_lines[0]
        .split("Duration::from_secs(60)")
        .next()
        .unwrap()
        .chars()
        .count();
    let col1 = dur_lines[1]
        .split("Duration::from_secs(60)")
        .next()
        .unwrap()
        .chars()
        .count();
    assert_eq!(
        col0, col1,
        "non-ASCII path alignment broke:\n{}\n{}",
        dur_lines[0], dur_lines[1]
    );

    // 2. Hand-written `src/gen_parent/child.rs` under `@generated` `src/gen_parent.rs` must still
    //    resolve `super::OnceCell` and fire `std-once-lock`!
    assert!(
        rendered.contains("src/gen_parent/child.rs:1") && rendered.contains("std-once-lock"),
        "expected std-once-lock on child of @generated parent:\n{rendered}"
    );
}

#[test]
fn round3_audit_regressions_engine_rules_json_and_standalone_guidelines() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();

    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/app"]
resolver = "3"
"#,
    );
    write_file_all(
        &ws.join("crates/app/Cargo.toml"),
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"
rust-version = "1.100"
"#,
    );
    write_file_all(
        &ws.join("crates/app/src/lib.rs"),
        r#"pub mod cases;
pub mod ptr_macro;
"#,
    );
    // [P1-2] `ptr-addr-eq` inside `assert!` with NO `==` anywhere outside the macro.
    write_file_all(
        &ws.join("crates/app/src/ptr_macro.rs"),
        r#"pub fn same_ptr(a: &u32, b: &u32) {
    assert!(a as *const u32 as *const () == b as *const u32 as *const ());
}
"#,
    );
    write_file_all(
        &ws.join("crates/app/src/cases.rs"),
        r#"use std::hash::{BuildHasher, Hash, Hasher};
use std::io::Read;

/// ```
/// fn doc_let_else(opt: Option<u32>) {
///     let x = match opt {
///         Some(v) => v,
///         None => return,
///     };
///     let _ = x;
/// }
/// ```
pub fn io_read_cfg_must_not_fire(mut r: &[u8]) -> std::io::Result<String> {
    #[cfg(unix)]
    let mut s = String::with_capacity(64);
    #[cfg(not(unix))]
    let mut s = String::new();
    r.read_to_string(&mut s)?;
    Ok(s)
}

pub enum Choice {
    A(u32),
    B(u32),
    None,
}

pub fn let_else_or_pat_parenthesized(c: Choice) -> u32 {
    let v = match c {
        Choice::A(v) | Choice::B(v) => v,
        Choice::None => return 0,
    };
    v
}

pub fn let_else_cfg_two_stmt_rejected(c: Choice) -> u32 {
    #[cfg(unix)]
    let x = match c {
        Choice::A(v) | Choice::B(v) => v,
        Choice::None => return 0,
    };
    #[cfg(unix)]
    return x;
    #[cfg(not(unix))]
    return 1;
}

pub fn build_hasher_cfg_rejected<B: BuildHasher>(b1: &B, b2: &B, x: u32) -> u64 {
    #[cfg(unix)]
    let mut h = b1.build_hasher();
    #[cfg(not(unix))]
    let mut h = b2.build_hasher();
    x.hash(&mut h);
    h.finish()
}

pub struct StatefulHasher<B: BuildHasher> {
    pub state: B,
    pub counter: u64,
}

impl<B: BuildHasher> StatefulHasher<B> {
    fn next_val(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    pub fn hash_next_rejected(&mut self) -> u64 {
        let mut h = self.state.build_hasher();
        self.next_val().hash(&mut h);
        h.finish()
    }
}

pub fn bool_ok_or_tail_attr_rejected(ok: bool) -> Result<(), &'static str> {
    if !ok {
        return Err("bad");
    }
    #[allow(clippy::unnecessary_wraps)]
    Ok(())
}

pub struct Padded {
    pub pad: [i32; 4],
    pub scalar: i32,
}

impl Padded {
    pub fn chained_cast_rejected(&self) -> *const u8 {
        (&self.pad) as *const i32 as *const u8
    }

    #[allow(clippy::borrow_as_ptr)]
    pub fn allowed_by_borrow_as_ptr(&self) -> *const i32 {
        (&self.scalar) as *const i32
    }

    pub fn plain_cast_fires(&self) -> *const i32 {
        (&self.scalar) as *const i32
    }
}

pub const TEST_CMD: &str = "cargo test -- --nocapture";
"#,
    );
    // Non-Rust CI workflow file to verify non-AST text findings report `target.kind = ["text"]`.
    write_file_all(
        &ws.join(".github/workflows/ci.yml"),
        "jobs:\n  test:\n    steps:\n      - run: cargo test -- --nocapture\n",
    );
    // [P2-7] Standalone nested crate outside `[workspace].members`.
    write_file_all(
        &ws.join("examples/legacy/Cargo.toml"),
        r#"[package]
name = "legacy"
version = "0.1.0"
edition = "2021"
rust-version = "1.70"
"#,
    );
    write_file_all(&ws.join("examples/legacy/src/lib.rs"), "pub fn old() {}\n");

    let out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args(["--ignore-clippy-conf-dir", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let msgs: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|v: &serde_json::Value| v["reason"] == "compiler-message")
        .collect();

    let rule_ids: Vec<&str> = msgs
        .iter()
        .filter_map(|v| v["modernize"]["rule_id"].as_str())
        .collect();

    // [P1-2] ptr-addr-eq inside assert! fires without external `==`.
    assert!(
        rule_ids.contains(&"ptr-addr-eq"),
        "expected ptr-addr-eq inside assert!; got: {rule_ids:?}"
    );
    // [P0-2] io-read-to-string under #[cfg] rejected.
    assert!(
        !rule_ids.contains(&"io-read-to-string"),
        "io-read-to-string must not fire on #[cfg]-gated window; got: {rule_ids:?}"
    );
    // [P1-4] build-hasher-hash-one under #[cfg] and &self/&mut self call rejected.
    assert!(
        !rule_ids.contains(&"build-hasher-hash-one"),
        "build-hasher-hash-one must not fire on #[cfg] or call key; got: {rule_ids:?}"
    );
    // [P1-6] bool-ok-or with attribute on tail Ok(()) rejected.
    assert!(
        !rule_ids.contains(&"bool-ok-or"),
        "bool-ok-or must not fire when tail has outer attribute; got: {rule_ids:?}"
    );

    // [P1-5] & [P2-1] ptr-from-ref fires ONLY on `plain_cast_fires` (1 site).
    let ptr_findings: Vec<&serde_json::Value> = msgs
        .iter()
        .filter(|v| v["modernize"]["rule_id"] == "ptr-from-ref")
        .collect();
    assert_eq!(
        ptr_findings.len(),
        1,
        "expected exactly 1 ptr-from-ref finding, got: {ptr_findings:#?}"
    );

    // [P1-1] Multiline doc-example let-else replacement preserves `/// ` prefixes.
    let doc_let_else = msgs
        .iter()
        .find(|v| {
            v["modernize"]["rule_id"] == "let-else"
                && v["modernize"]["origin"]["kind"] == "doc_example"
        })
        .expect("expected doc_example let-else finding");
    let doc_repl = doc_let_else["message"]["children"][0]["spans"][0]["suggested_replacement"]
        .as_str()
        .expect("expected suggested_replacement on doc let-else");
    assert!(
        doc_repl.contains("\n/// "),
        "multiline doc replacement must preserve `/// ` prefix, got:\n{doc_repl}"
    );

    // [P1-3] Non-doc let-else fires ONLY on `let_else_or_pat_parenthesized` with parens around OR_PAT.
    let ast_let_else: Vec<&serde_json::Value> = msgs
        .iter()
        .filter(|v| {
            v["modernize"]["rule_id"] == "let-else" && v["modernize"]["origin"]["kind"] == "ast"
        })
        .collect();
    assert_eq!(
        ast_let_else.len(),
        1,
        "expected exactly 1 ast let-else (cfg 2-stmt must be rejected): {ast_let_else:#?}"
    );
    let or_pat_repl =
        ast_let_else[0]["message"]["children"][0]["spans"][0]["suggested_replacement"]
            .as_str()
            .expect("expected suggested_replacement on OR_PAT let-else");
    assert!(
        or_pat_repl.starts_with("let (Choice::A(v) | Choice::B(v)) = c else"),
        "top-level OR_PAT in let-else must be parenthesized, got:\n{or_pat_repl}"
    );

    // [P2-2] Text rule JSON finding preserves non-empty `modernize.requires` and accurate origin/target.
    let rs_text_msg = msgs
        .iter()
        .find(|v| {
            v["modernize"]["rule_id"] == "libtest-no-capture"
                && v["message"]["spans"][0]["file_name"]
                    .as_str()
                    .is_some_and(|p| p.ends_with("src/cases.rs"))
        })
        .expect("expected libtest-no-capture finding in src/cases.rs");
    assert_eq!(
        rs_text_msg["modernize"]["requires"],
        serde_json::json!(["1.88::note::libraries::pr139224"]),
        "text rule JSON must preserve requires"
    );
    assert_eq!(
        rs_text_msg["modernize"]["origin"]["kind"],
        serde_json::json!("text"),
        "text rule JSON must report origin.kind = \"text\""
    );
    assert_eq!(
        rs_text_msg["target"]["kind"],
        serde_json::json!(["lib"]),
        "text rule inside src/lib.rs keeps its real Rust target kind"
    );

    let ci_text_msg = msgs
        .iter()
        .find(|v| {
            v["modernize"]["rule_id"] == "libtest-no-capture"
                && v["message"]["spans"][0]["file_name"]
                    .as_str()
                    .is_some_and(|p| p.ends_with(".github/workflows/ci.yml"))
        })
        .expect("expected libtest-no-capture finding in .github/workflows/ci.yml");
    assert_eq!(
        ci_text_msg["modernize"]["origin"]["kind"],
        serde_json::json!("text"),
        "CI text rule JSON must report origin.kind = \"text\""
    );
    assert_eq!(
        ci_text_msg["target"]["kind"],
        serde_json::json!(["text"]),
        "CI text rule JSON must report target.kind = [\"text\"]"
    );
    assert_eq!(
        ci_text_msg["target"]["test"],
        serde_json::json!(false),
        "CI text rule JSON must report target.test = false"
    );

    // [P2-3] `explain os-str-display` is compact (pre-existing OsStr impls trimmed).
    let explain_out = Command::new(cargo_modernize_bin())
        .args(["explain", "os-str-display"])
        .output()
        .unwrap();
    assert!(explain_out.status.success());
    let explain_txt = String::from_utf8(explain_out.stdout).unwrap();
    assert!(
        explain_txt.len() < 4000 && explain_txt.lines().count() < 80,
        "explain os-str-display too large: {} bytes / {} lines",
        explain_txt.len(),
        explain_txt.lines().count()
    );

    // [P2-7] `-p legacy guidelines list` resolves standalone nested crate MSRV 1.70 / Ed 2021.
    let guide_out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args(["-p", "legacy", "guidelines", "list"])
        .output()
        .unwrap();
    assert!(
        guide_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&guide_out.stderr)
    );
    let guide_txt = String::from_utf8(guide_out.stdout).unwrap();
    assert!(
        guide_txt.contains("msrv <= 1.70") && guide_txt.contains("edition <= 2021"),
        "expected standalone crate bounds (1.70 / 2021), got:\n{guide_txt}"
    );
}

#[test]
fn scope_bare_sibling_glob_extern_glob_and_dev_dependencies_in_cfg_test() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "dev-glob-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.100"

[dev-dependencies]
tokio = "1"
futures-task = "0.3"
"#,
    );
    write_file_all(
        &ws.join("src/lib.rs"),
        r#"#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

pub fn non_test_code() {
    // Not under #[cfg(test)] — dev-only `futures-task` must not trigger here.
    let _ = futures_task::noop_waker_ref();
}

#[cfg(test)]
mod inline_tests {
    use proptest::prelude::*;

    fn run(fut: i32) {
        tokio::pin!(fut);
        let _ = fut;
        let _ = futures_task::noop_waker_ref();
    }
}
"#,
    );
    write_file_all(
        &ws.join("src/test_support.rs"),
        r#"pub(crate) use unit::*;

mod unit {
    pub fn helper() {}
}
"#,
    );
    write_file_all(
        &ws.join("src/tests.rs"),
        r#"use crate::test_support::*;

fn run_out_of_line(fut: i32) {
    tokio::pin!(fut);
    let _ = fut;
    let _ = futures_task::noop_waker_ref();
}
"#,
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args(["--enable", "pin-macro", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut findings: Vec<(String, String, usize)> = Vec::new();
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            let rule = v["modernize"]["rule_id"].as_str().unwrap().to_string();
            let file = v["message"]["spans"][0]["file_name"]
                .as_str()
                .unwrap()
                .to_string();
            let ln = v["message"]["spans"][0]["line_start"].as_u64().unwrap() as usize;
            findings.push((file, rule, ln));
        }
    }
    findings.sort();

    // Expect:
    // - `src/lib.rs`: inline `#[cfg(test)] mod inline_tests` finds BOTH `pin-macro` (past `use proptest::prelude::*;`)
    //   and `waker-noop` (via `[dev-dependencies]`), while `non_test_code()` on line 8 is NOT matched!
    // - `src/tests.rs`: out-of-line `#[cfg(test)] mod tests;` finds BOTH `pin-macro` (past bare `use unit::*;`)
    //   and `waker-noop` (via `[dev-dependencies]`).
    assert_eq!(
        findings,
        vec![
            ("src/lib.rs".to_string(), "pin-macro".to_string(), 16),
            ("src/lib.rs".to_string(), "waker-noop".to_string(), 18),
            ("src/tests.rs".to_string(), "pin-macro".to_string(), 4),
            ("src/tests.rs".to_string(), "waker-noop".to_string(), 6),
        ],
        "unexpected findings: {findings:#?}"
    );
}

#[test]
fn discovery_prunes_member_fixtures_and_cargo_fuzz_but_scans_user_catalog_dir() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();

    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/support"]
resolver = "3"
"#,
    );
    write_file_all(
        &ws.join("crates/support/Cargo.toml"),
        r#"[package]
name = "support"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
"#,
    );
    write_file_all(&ws.join("crates/support/src/lib.rs"), "pub fn ok() {}\n");

    // Nested fixture inside a known workspace member: must be pruned.
    write_file_all(
        &ws.join("crates/support/containers/apache/bar/Cargo.toml"),
        r#"[package]
name = "bar"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file_all(
        &ws.join("crates/support/containers/apache/bar/src/lib.rs"),
        "pub fn f() -> std::io::Error { std::io::Error::new(std::io::ErrorKind::Other, \"x\") }\n",
    );

    // Nightly cargo-fuzz harness: must be skipped by default.
    write_file_all(
        &ws.join("fuzz/Cargo.toml"),
        r#"[package]
name = "my-fuzz"
version = "0.0.0"
publish = false
edition = "2021"

[package.metadata]
cargo-fuzz = true
"#,
    );
    write_file_all(
        &ws.join("fuzz/src/lib.rs"),
        "pub fn f(o: Option<i32>) -> bool { o.map_or(false, |v| v > 0) }\n",
    );

    // User-authored standalone crate under `catalog/`: must NOT be hardcoded-skipped!
    write_file_all(
        &ws.join("catalog/subcrate/Cargo.toml"),
        r#"[package]
name = "catalog-subcrate"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
"#,
    );
    write_file_all(
        &ws.join("catalog/subcrate/src/lib.rs"),
        "pub fn f(o: Option<i32>) -> bool { o.map_or(false, |v| v > 0) }\n",
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args(["--format", "json", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut files: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            files.push(
                v["message"]["spans"][0]["file_name"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
    }
    assert_eq!(
        files,
        vec!["catalog/subcrate/src/lib.rs"],
        "member container fixture and cargo-fuzz must be pruned while user `catalog/subcrate` is scanned"
    );
}

#[test]
fn conditional_no_std_transitive_features_and_import_unused_downgrades() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();

    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "nostd-feat-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.88"

[features]
default = ["std"]
std = []
preserve_order = ["std"]
"#,
    );
    write_file_all(
        &ws.join("src/lib.rs"),
        r#"#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "preserve_order")]
pub type ImpliedStdHasher = std::collections::hash_map::RandomState;

#[cfg(feature = "std")]
pub type DirectStdHasher = std::collections::hash_map::RandomState;

#[cfg(feature = "std")]
pub mod unused_import_check {
    use core::ptr::addr_of;
    use std::fs::{File, OpenOptions};
    use std::path::Path;

    pub fn raw(x: &u32) -> *const u32 {
        addr_of!(*x)
    }

    pub fn create(path: &Path) -> std::io::Result<File> {
        OpenOptions::new().read(true).write(true).create_new(true).open(path)
    }
}
"#,
    );

    let out = Command::new(cargo_modernize_bin())
        .current_dir(ws)
        .args([
            "--rule",
            "std-hash-exports,raw-ref-op,file-create-new",
            "--format",
            "json",
            "--ignore-clippy-conf-dir",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut hits: Vec<(String, u64, String, Option<String>)> = Vec::new();
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            let rule = v["modernize"]["rule_id"].as_str().unwrap().to_string();
            let line_no = v["message"]["spans"][0]["line_start"].as_u64().unwrap();
            let app = v["modernize"]["applicability"]
                .as_str()
                .unwrap()
                .to_string();
            let repl = v["message"]["children"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|c| c["spans"].as_array())
                .and_then(|s| s.first())
                .and_then(|s| s["suggested_replacement"].as_str())
                .map(str::to_string);
            hits.push((rule, line_no, app, repl));
        }
    }
    hits.sort_by_key(|h| h.1);
    assert_eq!(hits.len(), 4, "expected 4 findings, got: {hits:#?}");
    assert_eq!(hits[0].0, "std-hash-exports");
    assert_eq!(hits[0].1, 4);
    assert_eq!(hits[1].0, "std-hash-exports");
    assert_eq!(hits[1].1, 7);
    assert_eq!(hits[2].0, "raw-ref-op");
    assert_eq!(
        hits[2].2, "MaybeIncorrect",
        "single-use imported `addr_of!` must downgrade to MaybeIncorrect"
    );
    assert_eq!(hits[3].0, "file-create-new");
    assert_eq!(
        hits[3].2, "MaybeIncorrect",
        "single-use imported `OpenOptions` must downgrade to MaybeIncorrect"
    );
    assert_eq!(
        hits[3].3.as_deref(),
        Some("File::create_new(path)"),
        "already-imported `File` should be reused"
    );
}

#[test]
fn cli_renders_io_error_chain_once_without_duplicating_or_dropping_cause() {
    let dir = TempDir::new().expect("temp dir");
    write_file_all(
        &dir.path().join("Cargo.toml"),
        r#"[package]
name = "err-chain-demo"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
"#,
    );
    write_file_all(&dir.path().join("src/lib.rs"), "pub fn ok() {}\n");

    let missing_clippy = dir.path().join("missing-clippy-messages.json");
    let expected_os_msg = fs::File::open(&missing_clippy)
        .expect_err("missing file must error")
        .to_string();

    let out = Command::new(cargo_modernize_bin())
        .current_dir(dir.path())
        .env("CARGO_MODERNIZE_CARGO_BIN", "/nonexistent/cargo-binary")
        .env("CARGO_MODERNIZE_RUSTC_BIN", "/nonexistent/rustc-binary")
        .args([
            "--ignore-clippy-conf-dir",
            "--clippy-messages",
            missing_clippy.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run cargo-modernize");

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with("error: failed to open `--clippy-messages` file "),
        "unexpected stderr prefix: {stderr}"
    );
    assert_eq!(
        stderr.matches(&expected_os_msg).count(),
        1,
        "OS cause `{expected_os_msg}` must appear exactly once in stderr: {stderr}"
    );
}
