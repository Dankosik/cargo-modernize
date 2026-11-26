//! Comprehensive end-to-end integration tests for `T03`:
//! - `RUSTUP_AUTO_INSTALL=0` & pure `toml_edit` static manifest fallback (`static-manifest`),
//! - MSRV collision (`min(rust-version, clippy.msrv)` + `warning:`), `publish = false` numeric `rust-toolchain.toml`,
//!   unpinned MSRV `MaybeIncorrect` cap, and newer-than-catalog `warning:`,
//! - `ScanScope` upward $O(\text{depth})$ target attachment (`#[cfg_attr(..., path = "...")]`, `mod` inside macro,
//!   `use super::*` across file + inline modules, without parsing unrelated sibling `.rs` files),
//! - shared-module deduplication and strictest `EnvTier` intersection (`lib` `#![no_std]` + `bin` `std`, `tests/common/mod.rs`),
//! - structural `Cargo.toml` rules (`manifest-rules.toml`),
//! - orphan `tests/ui/*.rs`, `include!("...")`, `@generated` (after BOM + license), non-UTF-8, `>2 MiB`, and `*.stderr`/`*.snap` exclusions,
//! - 64-bit `v1` structural $\alpha$-normalized fingerprint stability,
//! - silent `catch_unwind` panic isolation (`0` bytes on `stderr`, exit `0`, summary accounting),
//! - `> 50` sites table collapse vs narrowed detailed view, `cargo_metadata::Message::parse_stream` JSON compatibility,
//!   hierarchical `.cargo-renew.toml`, and byte-for-byte workspace directory immutability.

use cargo_metadata::Message;
use cargo_metadata::diagnostic::DiagnosticLevel;
use cargo_renew_core::{
    CatalogBundle, DiscoveryOptions, EffectiveConfig, ScanScope, WorkspaceModel, scan_workspace,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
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

/// Creates an external `--rules <dir>` test rule pack exercising AST (`core` + `std` + `default = "off"`),
/// `manifest-rules.toml`, and `text-rules.toml`.
fn write_sample_rules_dir(rules_dir: &Path) {
    // 1. Core rule (`1.70::lib::is_some_and`)
    write_file_all(
        &rules_dir.join("rules/option-is-some-and.toml"),
        r#"id = "option-is-some-and"
requires = ["1.70::lib::is_some_and"]
confidence = "exact"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
verified-by = "build"
message = "`map_or(false, f)` can be written with `is_some_and(f)`."
keep-when = "comparing side-by-side with `map_or(true, ...)`."

[[form]]
before = { expr = "$opt.map_or(false, $pred)" }
after = [{ expr = "$opt.is_some_and($pred)" }]
"#,
    );

    // 2. `std`-only rule (`1.80::lib::lazy_cell` with `crate-tier = "std"`) to test `#![no_std]` hiding (`EnvTier::Core`) and MSRV `1.75` vs `1.85`!
    write_file_all(
        &rules_dir.join("rules/std-lazylock-marker.toml"),
        r#"id = "std-lazylock-marker"
requires = ["1.80::lib::lazy_cell"]
crate-tier = "std"
confidence = "check"
check = "static cell initializes lazily on first access"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
verified-by = "build"
message = "`std::sync::OnceLock` static init can use `std::sync::LazyLock`."

[[form]]
before = { expr = "$p::new()" }
where = { p = "resolves_to(std::sync::OnceLock)" }
after = [{ expr = "std::sync::LazyLock::new(|| todo!())" }]
"#,
    );

    // 3. `default = "off"` rule to verify `1 rule off by default (M sites)` in `summary:`.
    write_file_all(
        &rules_dir.join("rules/off-by-default-demo.toml"),
        r#"id = "off-by-default-demo"
requires = ["1.70::lib::is_some_and"]
confidence = "check"
check = "receiver is Option"
verified-by = "build"
status = "stable"
default = "off"
behavior = "none"
semver = "none"
message = "Style-only rule disabled by default."

[[form]]
before = { expr = "$x.is_none()" }
"#,
    );

    // 4. Structural `Cargo.toml` rules (`manifest-rules.toml`).
    write_file_all(
        &rules_dir.join("manifest-rules.toml"),
        r#"[[rule]]
id = "cargo-redundant-resolver-v2"
since = "1.64"
edition = "2021"
confidence = "exact"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
detector = "redundant_resolver_v2"
summary = "`resolver = \"2\"` is already the default for Edition 2021 packages."
verified-by = "build"

[[rule]]
id = "cargo-workspace-dep-inheritance"
since = "1.64"
confidence = "exact"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
detector = "workspace_dependency_inheritance"
summary = "Dependency matches `[workspace.dependencies]` and can use `workspace = true`."
verified-by = "build"
"#,
    );

    // 5. Non-Rust `text-rules.toml` (matches any file containing `LEGACY_TOOLCHAIN_TOKEN` unless excluded!).
    write_file_all(
        &rules_dir.join("text-rules.toml"),
        r#"[[rule]]
id = "ci-legacy-token"
since = "1.64"
confidence = "check"
status = "stable"
default = "on"
behavior = "none"
files = ["*"]
pattern = "LEGACY_TOOLCHAIN_TOKEN"
replacement = "MODERN_TOOLCHAIN_TOKEN"
summary = "Replace legacy CI token."
"#,
    );
}

#[test]
fn static_manifest_fallback_and_missing_version_source_exit_code() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("ext_rules");
    write_sample_rules_dir(&rules_dir);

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

    // Force `cargo metadata` failure (`CARGO_RENEW_CARGO_BIN=/nonexistent/cargo`) AND broken `rustc`
    // (`CARGO_RENEW_RUSTC_BIN=/nonexistent/rustc`) to prove pure `toml_edit` static fallback works offline!
    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .env("CARGO_RENEW_CARGO_BIN", "/nonexistent/cargo-binary")
        .env("CARGO_RENEW_RUSTC_BIN", "/nonexistent/rustc-binary")
        .env("CLIPPY_CONF_DIR", "/nonexistent/clippy-dir")
        .args(["renew", "--rules"])
        .arg(&rules_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .expect("spawn cargo-renew");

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
    assert!(stdout.contains("cargo-workspace-dep-inheritance"));
    assert!(stdout.contains("option-is-some-and"));
    assert!(!stdout.contains("ignored-member"));

    // Tree must be byte-for-byte identical!
    assert_eq!(before_snap, snapshot_tree_bytes(&ws_dir));

    // Now test a project with ZERO version sources and broken `rustc`: must fail with non-zero exit code!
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

    let fail_out = Command::new(cargo_renew_bin())
        .current_dir(&no_ver_dir)
        .env("CARGO_RENEW_CARGO_BIN", "/nonexistent/cargo-binary")
        .env("CARGO_RENEW_RUSTC_BIN", "/nonexistent/rustc-binary")
        .arg("--ignore-clippy-conf-dir")
        .output()
        .expect("spawn cargo-renew");

    assert!(
        !fail_out.status.success(),
        "expected non-zero exit when Rust version cannot be determined from any source"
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
    let rules_dir = tmp.path().join("ext_rules");
    write_sample_rules_dir(&rules_dir);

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
        r#"pub fn demo(x: Option<i32>) -> bool {
    let _cell: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    x.map_or(false, |v| v > 0)
}
"#,
    );

    let out = Command::new(cargo_renew_bin())
        .current_dir(&conflict_dir)
        .arg("--rules")
        .arg(&rules_dir)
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
    // `option-is-some-and` (1.70) fires; `std-lazylock-marker` (1.80) is suppressed because effective MSRV is 1.75!
    assert!(stdout.contains("option-is-some-and"));
    assert!(!stdout.contains("std-lazylock-marker"));

    // Case B: `publish = false` + numeric `rust-toolchain.toml` with target triple -> reliable (`msrv_reliable = true`),
    // vs `publish` allowed + numeric `rust-toolchain.toml` -> unreliable + `raises minimum supported Rust version`!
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

    let app_out = Command::new(cargo_renew_bin())
        .current_dir(&app_dir)
        .arg("--rules")
        .arg(&rules_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .unwrap();
    assert!(app_out.status.success());
    let app_stdout = String::from_utf8(app_out.stdout).unwrap();
    assert!(app_stdout.contains("basis: Rust 1.85") && app_stdout.contains("publish = false"));
    assert!(!app_stdout.contains("raises minimum supported Rust version"));

    // Now make `publish` default (publishable library) without `rust-version` and newer than catalog (`1.105` via `rust-toolchain`):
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

    let pub_out = Command::new(cargo_renew_bin())
        .current_dir(&pub_dir)
        .arg("--rules")
        .arg(&rules_dir)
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
    let rules_dir = tmp.path().join("ext_rules");
    write_sample_rules_dir(&rules_dir);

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
    let mut lib_src = String::from("pub use std::sync::OnceLock;\n");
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

    // Note: in `leaf.rs`, `OnceLock::new()` is unqualified and imported via THREE `use super::*` hops
    // (`leaf.rs` -> `mid.rs::wrapper` -> `mid.rs` -> `lib.rs`)!
    let leaf_path = ws_dir.join("src/nested_custom/mid/wrapper/leaf.rs");
    write_file_all(
        &leaf_path,
        r#"use super::*;

pub fn target_leaf(opt: Option<usize>) -> bool {
    let _cell: OnceLock<usize> = OnceLock::new();
    opt.map_or(false, |n| n > 10)
}
"#,
    );

    let catalog = CatalogBundle::from_rules_dir(&rules_dir).unwrap();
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
    let report = scan_workspace(&ws, &catalog, &config, &scope).unwrap();

    assert_eq!(report.stats.rust_files_scanned, 1);
    assert!(
        report.stats.discovery_rs_files_parsed <= 4,
        "upward O(depth) attachment must NOT parse the 35 unrelated sibling modules! parsed = {}",
        report.stats.discovery_rs_files_parsed
    );
    // Both `option-is-some-and` AND `std-lazylock-marker` (via 3-hop `use super::*` resolving `OnceLock` -> `std::sync::OnceLock`!) MUST match!
    let matched_ids: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        matched_ids.contains("option-is-some-and"),
        "expected option-is-some-and in {matched_ids:?}"
    );
    assert!(
        matched_ids.contains("std-lazylock-marker"),
        "expected 3-hop `use super::*` resolution of `OnceLock::new()` in {matched_ids:?}"
    );
}

#[test]
fn shared_module_dedup_and_strictest_no_std_intersection() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("ext_rules");
    write_sample_rules_dir(&rules_dir);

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
    // `src/lib.rs` is `#![no_std]` (`EnvTier::Core`), while `src/main.rs` is `std` (`EnvTier::Std`),
    // and BOTH declare `mod shared;`!
    write_file_all(&ws_dir.join("src/lib.rs"), "#![no_std]\npub mod shared;\n");
    write_file_all(&ws_dir.join("src/main.rs"), "mod shared;\nfn main() {}\n");
    write_file_all(
        &ws_dir.join("src/shared.rs"),
        r#"pub fn helper(x: Option<u32>) -> bool {
    let _only_if_std = std::sync::OnceLock::new();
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

    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .arg("--rules")
        .arg(&rules_dir)
        .arg("--ignore-clippy-conf-dir")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();

    // 1. `src/shared.rs` was scanned ONCE (so `option-is-some-and` appears ONCE for `src/shared.rs`)
    //    AND under strictest `EnvTier::Core` (so `std-lazylock-marker` is hidden and counted in `hidden by no_std/env_tier: 1 site`)!
    assert_eq!(
        stdout.matches("src/shared.rs:").count(),
        1,
        "report:\n{stdout}"
    );
    assert!(
        !stdout.contains("std-lazylock-marker"),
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
    let rules_dir = tmp.path().join("ext_rules");
    write_sample_rules_dir(&rules_dir);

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
rust-version = "1.85"
resolver = "2"
"#,
    );
    write_file_all(
        &ws_dir.join("crates/ed2024/Cargo.toml"),
        r#"[package]
name = "ed2024"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
resolver = "2"
"#,
    );

    // `ed2021/src/lib.rs` includes `generated_table.rs` via `include!("generated_table.rs")`
    // and links `gen_mod.rs` (which has UTF-8 BOM + 20-line license header + `@generated` at line 22!)
    // and `bad_utf8.rs` (invalid UTF-8) and `huge.rs` (> 2 MiB).
    write_file_all(
        &ws_dir.join("crates/ed2021/src/lib.rs"),
        r#"pub mod gen_mod;
pub mod bad_utf8;
pub mod huge;

include!("generated_table.rs");

pub fn real_code(x: Option<u32>) -> bool {
    let _ = x.is_none();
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

    // Orphan `tests/ui/case.rs` containing BOTH AST pattern AND `LEGACY_TOOLCHAIN_TOKEN`!
    // Plus `tests/ui/case.stderr`, `snapshots/foo.snap`, `snapshots/foo.snap.new`, `foo.stdout`, `foo.expect`
    // containing `LEGACY_TOOLCHAIN_TOKEN`, and ONE real `Makefile` containing `LEGACY_TOOLCHAIN_TOKEN`!
    write_file_all(
        &ws_dir.join("crates/ed2021/tests/ui/case.rs"),
        "// LEGACY_TOOLCHAIN_TOKEN\nfn main() { let _ = Some(1).map_or(false, |v| v == 1); }\n",
    );
    for snap_rel in [
        "crates/ed2021/tests/ui/case.stderr",
        "crates/ed2021/tests/ui/case.stdout",
        "crates/ed2021/tests/snapshots/out.snap",
        "crates/ed2021/tests/snapshots/out.snap.new",
        "crates/ed2021/tests/golden.expect",
    ] {
        write_file_all(&ws_dir.join(snap_rel), "LEGACY_TOOLCHAIN_TOKEN\n");
    }
    write_file_all(
        &ws_dir.join("Makefile"),
        "check:\n\t# LEGACY_TOOLCHAIN_TOKEN\n",
    );

    write_file_all(&ws_dir.join("crates/ed2024/src/lib.rs"), "pub fn ok() {}\n");

    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .arg("--rules")
        .arg(&rules_dir)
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
    // 2. `ci-legacy-token` fires ONLY on `Makefile` (1 site), NEVER on `tests/ui/case.rs` or `.stderr`/`.snap`/`.expect`!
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
    let rules_dir = tmp.path().join("ext_rules");
    write_sample_rules_dir(&rules_dir);

    // Add a test rule invoking `__test_panic_detector` (`default = "off"`, enabled only when requested) to test silent `catch_unwind`.
    write_file_all(
        &rules_dir.join("rules/panic-probe.toml"),
        r#"id = "panic-probe"
requires = ["1.70::lib::is_some_and"]
confidence = "check"
check = "probe"
verified-by = "reading"
status = "stable"
default = "off"
behavior = "none"
semver = "none"
detector = "__test_panic_detector"
message = "Synthetic panic probe."
"#,
    );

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
        "ci:\n\t# LEGACY_TOOLCHAIN_TOKEN\n",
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
        let out = Command::new(cargo_renew_bin())
            .current_dir(dir)
            .args(["--rules"])
            .arg(&rules_dir)
            .args(["--format", "json", "--ignore-clippy-conf-dir"])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(out.stderr.is_empty());

        // Verify `cargo_metadata::Message::parse_stream` parses EVERY line without error
        // AND replacement-bearing messages place `suggested_replacement` in `children[0]` (`level == Help`),
        // leaving top-level `spans[0].suggested_replacement == None` (`design.md §4.7`, `Р2-1`)!
        let parsed_msgs: Vec<Message> = Message::parse_stream(Cursor::new(&out.stdout))
            .map(|r| r.expect("valid cargo_metadata::Message"))
            .collect();
        // Sorted by `rel_path`: `Makefile` (`ci-legacy-token` with replacement), `src/lib.rs` (`option-is-some-and`), then `renew-summary`!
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
                    Some("MODERN_TOOLCHAIN_TOKEN")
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
    let fp_before = json_before[1]["renew"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(fp_before.len(), 16);

    // Now rename local variables (`candidate_val` -> `input_opt`, `item` -> `num`), rename lifetime/bounds on `impl`,
    // add a neighbor function above, AND add logging statements inside the closure block!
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
    let fp_after = json_after[1]["renew"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        fp_before, fp_after,
        "64-bit v1 fingerprint MUST survive local variable renames, added logs, and neighboring edits!"
    );

    // Test panic isolation: add `src/panicky.rs` containing `panic_trigger_renew_sentinel()` and enable `panic-probe`!
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"pub mod panicky;
pub fn good(x: Option<u32>) -> bool { x.map_or(false, |v| v == 1) }
"#,
    );
    write_file_all(
        &ws_dir.join("src/panicky.rs"),
        "pub fn trigger_renew_test_panic() {}\n",
    );

    let panic_out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .arg("--rules")
        .arg(&rules_dir)
        .args(["--enable", "panic-probe", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(
        panic_out.status.success(),
        "caught detector panic must still return exit code 0"
    );
    assert!(
        panic_out.stderr.is_empty(),
        "silent panic hook must write 0 bytes to stderr! got: {}",
        String::from_utf8_lossy(&panic_out.stderr)
    );
    let panic_stdout = String::from_utf8(panic_out.stdout).unwrap();
    // `src/lib.rs` still produced its finding, AND `src/panicky.rs` is reported in `summary:`!
    assert!(panic_stdout.contains("src/lib.rs:2"));
    assert!(
        panic_stdout.contains("panics caught (please report): 1 [src/panicky.rs"),
        "expected panic location in summary:\n{panic_stdout}"
    );

    // Finally, test `> 50` sites table collapse vs `--rule` narrowed detailed view AND `.cargo-renew.toml`!
    let mut fifty_five = String::new();
    for i in 0..55 {
        fifty_five.push_str(&format!(
            "pub fn f_{i}(x: Option<u32>) -> bool {{ x.map_or(false, |v| v == {i}) }}\n"
        ));
    }
    write_file_all(&ws_dir.join("src/lib.rs"), &fifty_five);

    let collapsed = String::from_utf8(
        Command::new(cargo_renew_bin())
            .current_dir(&ws_dir)
            .arg("--rules")
            .arg(&rules_dir)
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
        Command::new(cargo_renew_bin())
            .current_dir(&ws_dir)
            .arg("--rules")
            .arg(&rules_dir)
            .args(["--rule", "option-is-some-and", "--ignore-clippy-conf-dir"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(!narrowed.contains("hint: >50 sites matched"));
    assert!(narrowed.contains("src/lib.rs:1"));

    // Hierarchical `.cargo-renew.toml` `disable = ["option-is-some-and", "ci-legacy-token"]`:
    write_file_all(
        &ws_dir.join(".cargo-renew.toml"),
        "required-version = \"0.1\"\ndisable = [\"option-is-some-and\", \"ci-legacy-token\"]\n",
    );
    let disabled_out = String::from_utf8(
        Command::new(cargo_renew_bin())
            .current_dir(&ws_dir)
            .arg("--rules")
            .arg(&rules_dir)
            .arg("--ignore-clippy-conf-dir")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(disabled_out.contains("summary: 0 sites in 0 rules"));
}

#[test]
fn multi_package_mixed_msrv_edition_and_no_std_observable_reports() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("ext_rules");
    write_sample_rules_dir(&rules_dir);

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
        r#"pub fn build_cell(v: Option<usize>) -> bool {
    let _c: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    v.map_or(false, |x| x == 0)
}
"#,
    );

    let text_out = String::from_utf8(
        Command::new(cargo_renew_bin())
            .current_dir(&ws_dir)
            .arg("--rules")
            .arg(&rules_dir)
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
        Command::new(cargo_renew_bin())
            .current_dir(&ws_dir)
            .args(["--rules"])
            .arg(&rules_dir)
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
    assert_eq!(lines.len(), 4); // 3 findings + 1 renew-summary
    let summary_obj = lines.last().unwrap();
    assert_eq!(summary_obj["reason"], "renew-summary");
    assert_eq!(summary_obj["basis"].as_array().unwrap().len(), 2);
}

#[test]
fn text_rules_scan_attached_rust_modules_while_excluding_orphan_rs_files() {
    let tmp = tempfile::tempdir().unwrap();
    let rules_dir = tmp.path().join("rules_pack");
    write_file_all(
        &rules_dir.join("triage.toml"),
        "covers = [\"1.56\", \"1.100\"]\n",
    );
    write_file_all(
        &rules_dir.join("text-rules.toml"),
        r#"[[rule]]
id = "legacy-cli-flag"
since = "1.88"
confidence = "check"
status = "stable"
default = "on"
behavior = "none"
verified-by = "reading"
summary = "Replace `--old-cli-flag` with `--new-cli-flag`."
check-message = "invocation targets the modern test harness"
files = ["*"]
pattern = "--old-cli-flag"
replacement = "--new-cli-flag"
"#,
    );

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

    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args(["--rules"])
        .arg(&rules_dir)
        .args(["--format", "json", "--ignore-clippy-conf-dir"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut hit_files = Vec::new();
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            hit_files.push(
                v["message"]["spans"][0]["file_name"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
    }
    hit_files.sort();
    assert_eq!(hit_files, vec!["scripts/run.sh", "src/lib.rs"]);
}

#[test]
fn cross_file_mod_context_paired_cfg_attr_paths_and_explicit_relative_imports() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_sample_rules_dir(&rules_dir);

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
    // - `#[cfg(test)] mod ext_tests;` MUST inherit `under_cfg_test = true`, unlocking `EnvTier::Std`!
    // - Paired `#[cfg_attr(unix, path = "sys/unix.rs")] #[cfg_attr(windows, path = "sys/windows.rs")] mod sys;`
    //   MUST attach BOTH files (`0` `outside_module_tree_files`!) and mark findings `cfg_guarded = true`!
    // - `#[clippy::msrv = "1.75"] mod legacy_msrv;` MUST cap effective MSRV to `1.75`, suppressing `1.80` `OnceLock` rule!
    // - `mod explicit_rel;` tests `use super::OnceLock;` and `use crate::reexp::OnceLock;` (`Exact`) vs `struct OnceLock;` (`Res::Local`)!
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#[cfg(test)]
extern crate std;

pub use core::option::Option;
#[cfg(feature = "std")]
pub use std::sync::OnceLock;

pub mod reexp {
    #[cfg(feature = "std")]
    pub use std::sync::OnceLock;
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
        r#"use std::sync::OnceLock;

pub fn test_helper() {
    let _c: OnceLock<u32> = OnceLock::new();
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/legacy_msrv.rs"),
        r#"use std::sync::OnceLock;

pub fn capped_at_175(x: Option<u32>) -> bool {
    let _c: OnceLock<u32> = OnceLock::new();
    x.map_or(false, |v| v > 3)
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/explicit_rel.rs"),
        r#"mod via_super {
    use super::super::OnceLock;
    pub fn hit_super() {
        let _c: OnceLock<u32> = OnceLock::new();
    }
}

mod via_crate {
    use crate::reexp::OnceLock;
    pub fn hit_crate() {
        let _c: OnceLock<u32> = OnceLock::new();
    }
}

mod shadowed {
    struct OnceLock;
    impl OnceLock {
        fn new() -> Self {
            Self
        }
    }
    pub fn must_not_match() {
        let _local = OnceLock::new();
    }
}
"#,
    );

    let out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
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
    let mut hits: Vec<(String, String, bool)> = Vec::new();
    let mut outside_tree = usize::MAX;
    for line in stdout.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["reason"] == "compiler-message" {
            let file = v["message"]["spans"][0]["file_name"]
                .as_str()
                .unwrap()
                .to_string();
            let rule = v["renew"]["rule_id"].as_str().unwrap().to_string();
            let cfg_g = v["renew"]["cfg_guarded"].as_bool().unwrap();
            hits.push((file, rule, cfg_g));
        } else if v["reason"] == "renew-summary" {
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

    // 2. `src/ext_tests.rs` inherited `under_cfg_test = true`, unlocking `std-lazylock-marker` in `#![no_std]` crate!
    assert!(hits.contains(&(
        "src/ext_tests.rs".to_string(),
        "std-lazylock-marker".to_string(),
        true
    )));

    // 3. `src/legacy_msrv.rs` (`#[clippy::msrv = "1.75"]`) matched `1.70` `option-is-some-and`,
    //    but suppressed `1.80` `std-lazylock-marker`!
    assert!(
        hits.iter()
            .any(|(f, r, _)| f == "src/legacy_msrv.rs" && r == "option-is-some-and")
    );
    assert!(
        !hits
            .iter()
            .any(|(f, r, _)| f == "src/legacy_msrv.rs" && r == "std-lazylock-marker")
    );

    // 4. `src/explicit_rel.rs` matched BOTH `use super::super::OnceLock` and `use crate::reexp::OnceLock` (2 hits),
    //    and did NOT match `mod shadowed`'s local `struct OnceLock`!
    let rel_hits: Vec<_> = hits
        .iter()
        .filter(|(f, r, _)| f == "src/explicit_rel.rs" && r == "std-lazylock-marker")
        .collect();
    assert_eq!(
        rel_hits.len(),
        2,
        "expected exact 2 hits (`via_super` + `via_crate`), 0 on `shadowed`: {hits:?}"
    );

    // 5. Restricted single-file upward attachment (`cargo renew src/sys/windows.rs`) ALSO preserves `cfg_guarded = true`!
    let single_out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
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
    assert_eq!(single_msg["renew"]["cfg_guarded"], true);
}

#[test]
fn workspace_exclude_respected_standalone_subcrates_isolated_and_explicit_excluded_path_scanned() {
    let tmp = TempDir::new().unwrap();
    let rules_dir = tmp.path().join("rules");
    write_sample_rules_dir(&rules_dir);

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
    // Must be auto-discovered with `is_workspace_member = false` (so `serde = "1.0"` does NOT trigger
    // `.workspace = true`, while its Rust code IS scanned and NOT marked `outside_module_tree`!).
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
    // Skipped on default `cargo renew`, scanned when explicitly targeted via `cargo renew fuzz`!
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
    let def_out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--format",
            "json",
            "--ignore-clippy-conf-dir",
        ])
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
        } else if v["reason"] == "renew-summary" {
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

    // 2. Explicit `cargo renew fuzz`: scans `fuzz/src/lib.rs` cleanly!
    let fuzz_out = Command::new(cargo_renew_bin())
        .current_dir(&ws_dir)
        .args([
            "--rules",
            rules_dir.to_str().unwrap(),
            "--format",
            "compact",
            "--ignore-clippy-conf-dir",
            "fuzz",
        ])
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
        "explicit `cargo renew fuzz` must scan excluded subcrate:\n{fuzz_txt}"
    );
}
