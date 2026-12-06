//! End-to-end integration tests for `cargo modernize guidelines list`, multi-ID `cargo modernize explain`,
//! and `cargo modernize why` using the built-in Open Knowledge Catalog (`C1 + C3 + C4` + manifest + text):
//! - `guidelines list` filters (`--msrv`, `--since`, `--edition`, `--impact`, `--class`, `--format json`),
//!   auto-detected workspace MSRV/edition, and 2-step progressive disclosure (`list` -> `explain <ids>`),
//! - multi-ID `explain <id1> <id2> ...` across AST (`C1` / `C3`), `C4` guideline-only, manifest,
//!   and text tracks, including legacy alias resolution (`duration-coarser-unit` -> `duration-units`),
//!   6-axis `behavior`, paired fixtures, `before-example`/`after-example`, and inventory `docs_url`,
//! - `why <id> <file:line[:col]>` across version/edition/`env_tier`/`targets`/prefilter/root-kind
//!   gates, Rust rule `ctx.reject(...)` diagnostics (shadowing, non-multiple duration), manifest
//!   `why`, standalone `#![no_std]` fixture outside Cargo workspace, `#[rustversion::since]` parity,
//!   and inline `// cargo-modernize: keep` reporting.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn cargo_modernize_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-modernize"))
}

fn write_file_all(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write file");
}

fn run_modernize(cwd: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(cargo_modernize_bin())
        .current_dir(cwd)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .args(args)
        .output()
        .expect("spawn cargo-modernize");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn guidelines_list_filters_json_and_workspace_auto_detection() {
    let tmp = TempDir::new().unwrap();

    // 1. Explicit `--msrv 1.100 --since 1.88 --edition 2024` (text): includes C1, C3, C4, and text tracks!
    let (ok, txt, err) = run_modernize(
        tmp.path(),
        &[
            "modernize",
            "guidelines",
            "list",
            "--msrv",
            "1.100",
            "--since",
            "1.88",
            "--edition",
            "2024",
        ],
    );
    assert!(ok, "stderr: {err}");
    assert!(txt.contains("drop-guard [1.100, C1, high, rust-ast]"));
    assert!(txt.contains("never-type [1.100, C4, high, guideline-only]"));
    assert!(txt.contains("duration-units [1.91, C1, high, rust-ast]"));
    assert!(txt.contains("strip-circumfix [1.98, C3, medium, rust-ast]"));
    assert!(txt.contains("libtest-no-capture [1.88, C1, medium, text]"));
    assert!(!txt.contains("option-is-some-and"));
    assert!(txt.contains("hint: run `cargo modernize explain <id1> [<id2> ...]`"));

    // 2. `--class c4 --impact high --format json`: strictly valid JSON array containing only C4 + high!
    let (ok_j, json_txt, err_j) = run_modernize(
        tmp.path(),
        &[
            "guidelines",
            "list",
            "--msrv",
            "1.100",
            "--edition",
            "2024",
            "--class",
            "c4",
            "--impact",
            "high",
            "--format",
            "json",
        ],
    );
    assert!(ok_j, "stderr: {err_j}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&json_txt).expect("valid JSON");
    assert!(
        rows.len() >= 10,
        "expected >= 10 high-impact C4 guidelines, got {}",
        rows.len()
    );
    for row in &rows {
        assert_eq!(row["class"], "C4");
        assert_eq!(row["impact"], "high");
        assert_eq!(row["track"], "guideline-only");
    }

    // 3. Auto-detect workspace MSRV (`1.75`) and edition (`2021`) when flags are omitted!
    let ws_dir = tmp.path().join("auto_ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "auto-guide"
version = "0.1.0"
edition = "2021"
rust-version = "1.75"
"#,
    );
    write_file_all(&ws_dir.join("src/lib.rs"), "pub fn ok() {}\n");

    let (ok_a, auto_txt, err_a) = run_modernize(&ws_dir, &["guidelines", "list"]);
    assert!(ok_a, "stderr: {err_a}");
    assert!(
        auto_txt.contains("msrv <= 1.75, edition <= 2021"),
        "expected auto-detected workspace MSRV/edition:\n{auto_txt}"
    );
    assert!(auto_txt.contains("option-is-some-and"));
    assert!(auto_txt.contains("async-fn-in-trait"));
    assert!(!auto_txt.contains("duration-units")); // 1.91 > 1.75
    assert!(!auto_txt.contains("let-chains")); // edition 2024 > 2021

    // 4. Mixed-MSRV workspace (`1.85` data crate + `1.98` engine crate):
    //    - at workspace root: uses max MSRV (`1.98`), so `--since 1.88` shows 1.88..=1.98 guidelines!
    //    - with `-p low-crate` or `cd low-crate`: narrows to `1.85`!
    let mixed_ws = tmp.path().join("mixed_ws");
    write_file_all(
        &mixed_ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"low-crate\", \"high-crate\"]\nresolver = \"2\"\n",
    );
    write_file_all(
        &mixed_ws.join("low-crate/Cargo.toml"),
        "[package]\nname = \"low-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.85\"\n",
    );
    write_file_all(&mixed_ws.join("low-crate/src/lib.rs"), "pub fn lo() {}\n");
    write_file_all(
        &mixed_ws.join("high-crate/Cargo.toml"),
        "[package]\nname = \"high-crate\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    );
    write_file_all(&mixed_ws.join("high-crate/src/lib.rs"), "pub fn hi() {}\n");

    let (ok_m1, root_txt, err_m1) =
        run_modernize(&mixed_ws, &["guidelines", "list", "--since", "1.88"]);
    assert!(ok_m1, "stderr: {err_m1}");
    assert!(
        root_txt.contains("members: [1.85/ed2021, 1.98/ed2024], since >= 1.88"),
        "workspace root should report exact per-member MSRV/edition pairs:\n{root_txt}"
    );
    assert!(root_txt.contains("duration-units"));

    let (ok_m2, pkg_txt, err_m2) =
        run_modernize(&mixed_ws, &["-p", "low-crate", "guidelines", "list"]);
    assert!(ok_m2, "stderr: {err_m2}");
    assert!(
        pkg_txt.contains("msrv <= 1.85, edition <= 2021"),
        "`-p low-crate` should narrow guidelines to low-crate MSRV/edition:\n{pkg_txt}"
    );

    let (ok_m3, sub_txt, err_m3) =
        run_modernize(&mixed_ws.join("low-crate"), &["guidelines", "list"]);
    assert!(ok_m3, "stderr: {err_m3}");
    assert!(
        sub_txt.contains("msrv <= 1.85, edition <= 2021"),
        "running inside member subdir should narrow guidelines to that member:\n{sub_txt}"
    );
}

#[test]
fn explain_renders_multi_id_aliases_c4_guidelines_fixtures_and_all_tracks() {
    let tmp = TempDir::new().unwrap();

    // 1. Multi-ID `cargo modernize explain` across:
    //    - legacy alias (`duration-coarser-unit` -> `duration-units`, C1 rust-ast with const_since + fixture)
    //    - 6-axis structured `[behavior]` (`bool-ok-or`, C3 rust-ast)
    //    - C4 knowledge guideline (`never-type`, guideline-only)
    //    - Cargo.toml manifest rule (`cargo-redundant-resolver-v2`)
    //    - Non-Rust text rule (`libtest-no-capture`, `cargo-build-warnings`)
    let (ok, stdout, stderr) = run_modernize(
        tmp.path(),
        &[
            "modernize",
            "explain",
            "duration-coarser-unit",
            "bool-ok-or",
            "never-type",
            "drop-guard",
            "cargo-redundant-resolver-v2",
            "libtest-no-capture",
            "cargo-build-warnings",
        ],
    );
    assert!(ok, "stderr: {stderr}");

    // Alias & C1 AST rule (`duration-units`):
    assert!(stdout.contains("note: `duration-coarser-unit` is an alias for `duration-units`"));
    assert!(stdout.contains("Rule: duration-units (track: rust-ast, class: C1, impact: high)"));
    assert!(stdout.contains("Minimum Rust version: 1.91"));
    assert!(stdout.contains("Const context: allowed (since Rust 1.91)"));
    assert!(stdout.contains("Duration::from_secs(5 * 60)"));
    assert!(stdout.contains("Duration::from_mins(5)"));
    assert!(stdout.contains(
        "https://doc.rust-lang.org/1.91.0/core/time/struct.Duration.html#method.from_mins"
    ));

    // C3 AST rule with 6-axis structured `[behavior]` (`bool-ok-or`):
    assert!(stdout.contains("Rule: bool-ok-or (track: rust-ast, class: C3, impact: medium)"));
    assert!(stdout.contains("type-inference:   may require type annotation"));

    // C4 Guideline-only entry (`never-type`) + promoted C1 entry (`drop-guard`):
    assert!(stdout.contains("Rule: never-type (track: guideline-only, class: C4, impact: high)"));
    assert!(stdout.contains("Rule: drop-guard (track: rust-ast, class: C1, impact: high)"));
    assert!(stdout.contains("core::mem::DropGuard"));
    assert!(stdout.contains("Rule: cargo-build-warnings (track: text)"));
    assert!(stdout.contains("1.97::note::cargo::pr16796"));
    assert!(stdout.contains("CARGO_BUILD_WARNINGS=deny"));

    // Manifest track (`cargo-redundant-resolver-v2`):
    assert!(stdout.contains("Rule: cargo-redundant-resolver-v2 (track: cargo-toml)"));
    assert!(stdout.contains("Edition requirement: 2021"));

    // Text track (`libtest-no-capture`):
    assert!(stdout.contains("Rule: libtest-no-capture (track: text)"));
    assert!(stdout.contains("--nocapture"));
    assert!(stdout.contains("--no-capture"));
}

#[test]
fn why_reports_exact_gates_prefilter_root_kind_rust_rejects_manifest_nostd_and_keep() {
    let tmp = TempDir::new().unwrap();
    let ws_dir = tmp.path().join("ws");
    write_file_all(
        &ws_dir.join("Cargo.toml"),
        r#"[package]
name = "demo-app"
version = "0.1.0"
edition = "2024"
rust-version = "1.91"
resolver = "2"
"#,
    );
    write_file_all(
        &ws_dir.join("build.rs"),
        r#"fn main() {
    println!("hello from build script");
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/lib.rs"),
        r#"pub mod no_ident;

pub mod shadowed {
    pub struct Duration;
    impl Duration {
        pub fn from_secs(n: u64) -> u64 { n }
    }

    pub fn call_local() -> u64 {
        Duration::from_secs(120)
    }
}

pub mod real_std {
    use std::time::Duration;

    pub fn non_multiple() -> Duration {
        Duration::from_secs(45)
    }

    pub fn kept_site() -> Duration {
        // cargo-modernize: keep duration-units — protocol timeout explicitly in seconds
        Duration::from_secs(120)
    }
}

pub mod option_cases {
    pub fn wrong_node_kind(x: Option<i32>) -> bool {
        match x { Some(v) => v > 0, None => false }
    }

    pub fn other_map_or(x: Option<i32>) -> bool {
        x.map_or(true, |v| v > 0)
    }
}

pub mod raw_str_keep_case {
    use std::time::Duration;

    pub fn not_a_keep_comment() -> (&'static str, Duration) {
        let _doc = "
// cargo-modernize: keep duration-units — inside a string literal!";
        (_doc, Duration::from_secs(45))
    }
}
"#,
    );
    write_file_all(
        &ws_dir.join("src/no_ident.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    );

    // (a) Version gate rejection (`--assume-rust-version 1.85` < `1.91`):
    let (ok_ver, out_ver, err_ver) = run_modernize(
        &ws_dir,
        &[
            "why",
            "--assume-rust-version",
            "1.85",
            "duration-coarser-unit",
            "src/lib.rs:18",
        ],
    );
    assert!(ok_ver, "stderr: {err_ver}");
    assert!(
        out_ver.contains("rejected by version gate")
            && out_ver.contains("1.91")
            && out_ver.contains("1.85"),
        "unexpected output:\n{out_ver}"
    );

    // (b) Cargo `targets = ["custom-build"]` gate rejection on `src/lib.rs`:
    let (ok_tgt, out_tgt, _) = run_modernize(
        &ws_dir,
        &["why", "build-script-cargo-directives", "src/lib.rs:18"],
    );
    assert!(ok_tgt);
    assert!(
        out_tgt.contains("rejected by targets gate") && out_tgt.contains("custom-build"),
        "unexpected output:\n{out_tgt}"
    );

    // (c) `build-script-cargo-directives` on `build.rs:2` passes target gate and reports no matching idiom:
    let (ok_det, out_det, _) = run_modernize(
        &ws_dir,
        &["why", "build-script-cargo-directives", "build.rs:2"],
    );
    assert!(ok_det);
    assert!(
        out_det.contains("Rust rule `build-script-cargo-directives`"),
        "unexpected output:\n{out_det}"
    );

    // (d) Identifier prefilter miss on `src/no_ident.rs:2` (`map_or` / `unwrap_or` absent from file):
    let (ok_pre, out_pre, _) =
        run_modernize(&ws_dir, &["why", "option-is-some-and", "src/no_ident.rs:2"]);
    assert!(ok_pre);
    assert!(
        out_pre.contains("rejected by prefilter gate") && out_pre.contains("map_or"),
        "unexpected output:\n{out_pre}"
    );

    // (e) Wrong AST root kind on `src/lib.rs:29` (`match` instead of `METHOD_CALL_EXPR`):
    let (ok_kind, out_kind, _) =
        run_modernize(&ws_dir, &["why", "option-is-some-and", "src/lib.rs:29"]);
    assert!(ok_kind);
    assert!(
        out_kind.contains("rejected by AST root-kind gate")
            && out_kind.contains("METHOD_CALL_EXPR"),
        "unexpected output:\n{out_kind}"
    );

    // (f) Local shadowing rejection via `ctx.reject(...)` on `src/lib.rs:10` (`shadowed::Duration::from_secs(120)`):
    let (ok_loc, out_loc, _) = run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:10"]);
    assert!(ok_loc);
    assert!(
        out_loc.contains("rejected by Rust rule `duration-units`")
            && out_loc.contains("does not resolve to `core::time::Duration`"),
        "unexpected output:\n{out_loc}"
    );

    // (g) Explicit numeric rejection via `ctx.reject(...)` on `src/lib.rs:18` (`Duration::from_secs(45)`):
    let (ok_num, out_num, _) = run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:18"]);
    assert!(ok_num);
    assert!(
        out_num.contains("rejected by Rust rule `duration-units`")
            && out_num.contains("smaller than 60 seconds"),
        "unexpected output:\n{out_num}"
    );

    // (h) Inline `// cargo-modernize: keep` suppression reported accurately on `src/lib.rs:23`!
    let (ok_keep, out_keep, _) =
        run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:23"]);
    assert!(ok_keep);
    assert!(
        out_keep.contains("suppressed by an inline `// cargo-modernize: keep` comment"),
        "unexpected output:\n{out_keep}"
    );

    // (i) Manifest rule on `Cargo.toml:6` in Edition 2024 rejected because Edition 2024 defaults to Resolver v3:
    let (ok_mf, out_mf, _) = run_modernize(
        &ws_dir,
        &["why", "cargo-redundant-resolver-v2", "Cargo.toml:6"],
    );
    assert!(ok_mf);
    assert!(
        out_mf.contains("RedundantResolverV2") && out_mf.contains("2021"),
        "unexpected output:\n{out_mf}"
    );

    // (j) `#![no_std]` `env_tier` rejection AND standalone `.rs` fixture outside Cargo workspace!
    let standalone_nostd = tmp.path().join("standalone_nostd.rs");
    write_file_all(
        &standalone_nostd,
        r#"#![no_std]

pub fn check_path(p: &str) -> bool {
    std::path::Path::new(p).try_exists().is_ok()
}
"#,
    );
    let (ok_ns, out_ns, err_ns) = run_modernize(
        tmp.path(),
        &[
            "why",
            "--assume-rust-version",
            "1.91",
            "fs-exists",
            &format!("{}:4", standalone_nostd.display()),
        ],
    );
    assert!(ok_ns, "stderr: {err_ns}");
    assert!(
        out_ns.contains("rejected by env_tier gate") && out_ns.contains("no_std"),
        "unexpected output:\n{out_ns}"
    );

    // (k) `#[rustversion::since(1.91)]` on a Rust 1.70 crate passes file-level MSRV gate and reaches `ctx.reject(...)`!
    let rv_ws = tmp.path().join("rv_ws");
    write_file_all(
        &rv_ws.join("Cargo.toml"),
        r#"[package]
name = "rv-pkg"
version = "0.1.0"
edition = "2024"
rust-version = "1.70"
"#,
    );
    write_file_all(
        &rv_ws.join("src/lib.rs"),
        r#"use std::time::Duration;

#[rustversion::since(1.91)]
pub fn unlocked_by_attr() -> Duration {
    Duration::from_secs(45)
}
"#,
    );
    let (ok_rv, out_rv, err_rv) = run_modernize(&rv_ws, &["why", "duration-units", "src/lib.rs:5"]);
    assert!(ok_rv, "stderr: {err_rv}");
    assert!(
        out_rv.contains("rejected by Rust rule `duration-units`")
            && out_rv.contains("smaller than 60 seconds"),
        "expected `#[rustversion::since(1.91)]` to pass version gate and reach rule rejection:\n{out_rv}"
    );

    // (l) `why` on a `C4` guideline-only entry explains clearly that it is a guideline (not CST-scanned)!
    let (ok_c4, out_c4, err_c4) = run_modernize(&ws_dir, &["why", "never-type", "src/lib.rs:18"]);
    assert!(ok_c4, "stderr: {err_c4}");
    assert!(
        out_c4.contains("guideline-only (`C4`)"),
        "expected C4 guideline-only message:\n{out_c4}"
    );

    // (m) `// cargo-modernize: keep` inside a string literal must NOT be treated as an inline keep by `why`!
    let (ok_str, out_str, err_str) =
        run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:43"]);
    assert!(ok_str, "stderr: {err_str}");
    assert!(
        !out_str.contains("suppressed by an inline") && out_str.contains("smaller than 60 seconds"),
        "string literal containing `// cargo-modernize: keep` must not fool `why`:\n{out_str}"
    );
}

#[test]
fn why_reports_applicability_and_downgrade_reason_under_clippy_expect() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "why-app"
version = "0.1.0"
edition = "2024"
rust-version = "1.95"
"#,
    );
    write_file_all(
        &ws.join("src/lib.rs"),
        r#"use std::time::Duration;

pub fn clean() -> Duration {
    Duration::from_secs(120)
}

#[expect(clippy::disallowed_methods)]
pub fn under_unrelated_expect() -> Duration {
    Duration::from_secs(120)
}

#[expect(clippy::all)]
pub fn under_broad_expect() -> Duration {
    Duration::from_secs(120)
}
"#,
    );

    let (ok_clean, out_clean, err_clean) =
        run_modernize(ws, &["why", "duration-units", "src/lib.rs:4"]);
    assert!(ok_clean, "stderr: {err_clean}");
    assert!(
        out_clean.contains("MATCHED on line 4:5 [MachineApplicable]"),
        "expected MachineApplicable in clean `why` output:\n{out_clean}"
    );

    // Unrelated #[expect(clippy::disallowed_methods)] must not downgrade `duration-units`.
    let (ok_unrel, out_unrel, err_unrel) =
        run_modernize(ws, &["why", "duration-units", "src/lib.rs:9"]);
    assert!(ok_unrel, "stderr: {err_unrel}");
    assert!(
        out_unrel.contains("MATCHED on line 9:5 [MachineApplicable]"),
        "unrelated #[expect(clippy::disallowed_methods)] should stay MachineApplicable:\n{out_unrel}"
    );

    let (ok_exp, out_exp, err_exp) = run_modernize(ws, &["why", "duration-units", "src/lib.rs:14"]);
    assert!(ok_exp, "stderr: {err_exp}");
    assert!(
        out_exp.contains("MATCHED on line 14:5 [MaybeIncorrect]")
            && out_exp.contains("under enclosing #[expect(clippy::all)]"),
        "expected MaybeIncorrect and downgrade explanation in `why` output:\n{out_exp}"
    );

    // Invoking `why` from an unrelated CWD with `--manifest-path` must resolve relative `<file:line>` against the manifest workspace.
    let other_cwd = TempDir::new().unwrap();
    let manifest_arg = ws.join("Cargo.toml").to_string_lossy().to_string();
    let (ok_ext, out_ext, err_ext) = run_modernize(
        other_cwd.path(),
        &[
            "--manifest-path",
            &manifest_arg,
            "why",
            "duration-units",
            "src/lib.rs:14",
        ],
    );
    assert!(ok_ext, "stderr: {err_ext}");
    assert!(
        out_ext.contains("MATCHED on line 14:5 [MaybeIncorrect]")
            && out_ext.contains("under enclosing #[expect(clippy::all)]"),
        "expected `--manifest-path` relative file resolution in `why`:\n{out_ext}"
    );
}

#[test]
fn aliases_and_cargo_build_warnings_text_rule_work_end_to_end() {
    let tmp = TempDir::new().unwrap();

    // Alias resolution: `vec-deque-truncate-front` -> `vec-deque-retain-back`
    // and `rpit-lifetime-capture` -> `precise-capturing`
    let (ok_alias, out_alias, err_alias) = run_modernize(
        tmp.path(),
        &[
            "explain",
            "vec-deque-truncate-front",
            "rpit-lifetime-capture",
        ],
    );
    assert!(ok_alias, "stderr: {err_alias}");
    assert!(
        out_alias.contains("Rule: vec-deque-retain-back") && out_alias.contains("retain_back"),
        "expected alias resolution to vec-deque-retain-back:\n{out_alias}"
    );
    assert!(
        out_alias.contains("Rule: precise-capturing") && out_alias.contains("use<..>"),
        "expected alias resolution to precise-capturing:\n{out_alias}"
    );

    // `cargo-build-warnings` text rule scans `.github/workflows/*.yml` when MSRV >= 1.97
    let ws = tmp.path().join("ci_ws");
    write_file_all(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"ci-ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.97\"\n",
    );
    write_file_all(&ws.join("src/lib.rs"), "pub fn ok() {}\n");
    write_file_all(
        &ws.join(".github/workflows/ci.yml"),
        "jobs:\n  test:\n    env:\n      RUSTFLAGS: \"-Dwarnings\"\n    steps:\n      - run: cargo test\n",
    );
    let (ok_scan, out_scan, err_scan) = run_modernize(&ws, &["--enable", "cargo-build-warnings"]);
    assert!(ok_scan, "stderr: {err_scan}");
    assert!(
        out_scan.contains("cargo-build-warnings") && out_scan.contains(".github/workflows/ci.yml"),
        "expected `cargo-build-warnings` finding on workflow file:\n{out_scan}"
    );
}

#[test]
fn summary_lists_off_by_default_rules_subworkspaces_guidelines_default_and_why_macro_fragments() {
    let tmp = TempDir::new().unwrap();

    // 1. `guidelines list` surfaces `default = "off"` in both text (`off`) and JSON (`"default": "off"`).
    let (ok_t, txt, err_t) = run_modernize(
        tmp.path(),
        &["guidelines", "list", "--msrv", "1.100", "--edition", "2024"],
    );
    assert!(ok_t, "stderr: {err_t}");
    assert!(
        txt.contains("pin-macro [1.68, C1, medium, rust-ast, off]"),
        "expected `, off` tag for pin-macro:\n{txt}"
    );
    assert!(
        txt.contains("size-of-prelude [1.80, C1, low, rust-ast, off]"),
        "expected `, off` tag for size-of-prelude:\n{txt}"
    );
    let (ok_j, json_out, err_j) = run_modernize(
        tmp.path(),
        &[
            "guidelines",
            "list",
            "--msrv",
            "1.100",
            "--edition",
            "2024",
            "--format",
            "json",
        ],
    );
    assert!(ok_j, "stderr: {err_j}");
    let rows: Vec<serde_json::Value> = serde_json::from_str(&json_out).unwrap();
    let pin_row = rows.iter().find(|r| r["id"] == "pin-macro").unwrap();
    assert_eq!(pin_row["default"], "off");
    let dur_row = rows.iter().find(|r| r["id"] == "duration-units").unwrap();
    assert_eq!(dur_row["default"], "on");

    // 2. Summary itemizes off-by-default rules and notes excluded non-vendor Cargo sub-workspaces.
    let ws = tmp.path().join("summary_ws");
    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = ["app"]
exclude = ["tools/subws"]
resolver = "2"
"#,
    );
    write_file_all(
        &ws.join("app/Cargo.toml"),
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2024"
rust-version = "1.100"
"#,
    );
    write_file_all(
        &ws.join("app/src/lib.rs"),
        r#"pub fn demo(mut b: bool) -> usize {
    b = !b;
    let _ = b;
    core::mem::size_of::<u32>()
}

proptest::proptest! {
    #[test]
    fn inside_macro(ok: bool) {
        let _x: Result<(), &str> = if ok { Ok(()) } else { Err("bad") };
        let _y = if ok { 1 } else { 2 };
    }
}
"#,
    );
    write_file_all(
        &ws.join("tools/subws/Cargo.toml"),
        r#"[workspace]
resolver = "3"

[package]
name = "subws"
version = "0.1.0"
edition = "2024"
rust-version = "1.100"
"#,
    );
    write_file_all(&ws.join("tools/subws/src/lib.rs"), "pub fn sub() {}\n");

    let (ok_s, out_s, err_s) = run_modernize(&ws, &[]);
    assert!(ok_s, "stderr: {err_s}");
    assert!(
        out_s.contains("2 rules off by default (2 sites) [bool-toggle: 1, size-of-prelude: 1; pass --enable <id>]"),
        "expected itemized off-by-default rules in summary:\n{out_s}"
    );
    assert!(
        out_s.contains("excluded sub-workspaces: 1 (tools/subws)"),
        "expected excluded sub-workspace notice in summary:\n{out_s}"
    );

    // Comma-separated `--enable bool-toggle,size-of-prelude` enables both cleanly.
    let (ok_en, out_en, err_en) = run_modernize(&ws, &["--enable", "bool-toggle,size-of-prelude"]);
    assert!(ok_en, "stderr: {err_en}");
    assert!(
        out_en.contains("bool-toggle") && out_en.contains("size-of-prelude"),
        "expected comma-delimited --enable to activate both rules:\n{out_en}"
    );

    // 3. `why` Gate 8 must inspect macro fragments (never emit a false AST root-kind gate on `if` inside `proptest!`).
    let (ok_why, out_why, err_why) =
        run_modernize(&ws, &["why", "bool-ok-or", "app/src/lib.rs:11"]);
    assert!(ok_why, "stderr: {err_why}");
    assert!(
        !out_why.contains("rejected by AST root-kind gate"),
        "`why` must inspect macro fragments instead of reporting false AST root-kind gate:\n{out_why}"
    );
    assert!(
        out_why.contains("inspected") && out_why.contains("line 11"),
        "expected Gate 8 to inspect the `if` inside `proptest!`:\n{out_why}"
    );

    // 4. `why <id> <file:line:col>` with an explicit column outside a finding's span on that line
    //    must report the column miss instead of silently returning the finding at another column.
    let (ok_col, out_col, err_col) = run_modernize(
        &ws,
        &[
            "--enable",
            "bool-toggle",
            "why",
            "bool-toggle",
            "app/src/lib.rs:2:1",
        ],
    );
    assert!(ok_col, "stderr: {err_col}");
    assert!(
        out_col.contains("did NOT match at 2:1"),
        "expected explicit column miss message:\n{out_col}"
    );
    let (ok_col_hit, out_col_hit, err_col_hit) = run_modernize(
        &ws,
        &[
            "--enable",
            "bool-toggle",
            "why",
            "bool-toggle",
            "app/src/lib.rs:2:5",
        ],
    );
    assert!(ok_col_hit, "stderr: {err_col_hit}");
    assert!(
        out_col_hit.contains("Result: rule `bool-toggle` MATCHED"),
        "expected explicit column hit message:\n{out_col_hit}"
    );
}
