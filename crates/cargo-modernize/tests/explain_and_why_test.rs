//! End-to-end integration tests for `cargo modernize guidelines list`, multi-ID `cargo modernize explain`,
//! and `cargo modernize why` using the built-in catalog.

mod common;

use common::{run_modernize, write_file_all};
use std::collections::BTreeSet;
use tempfile::TempDir;

#[test]
fn guidelines_list_filters_json_and_workspace_auto_detection() {
    let tmp = TempDir::new().unwrap();

    let txt_res = run_modernize(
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
    assert!(txt_res.success(), "stderr: {}", txt_res.stderr);
    assert!(
        txt_res
            .stdout
            .contains("drop-guard [1.100, C1, high, rust-ast]")
    );
    assert!(
        txt_res
            .stdout
            .contains("never-type [1.100, C4, high, guideline-only]")
    );
    assert!(
        txt_res
            .stdout
            .contains("duration-units [1.91, C1, high, rust-ast]")
    );
    assert!(
        txt_res
            .stdout
            .contains("strip-circumfix [1.98, C3, medium, rust-ast]")
    );
    assert!(
        txt_res
            .stdout
            .contains("libtest-no-capture [1.88, C1, medium, text]")
    );
    assert!(!txt_res.stdout.contains("option-is-some-and"));
    assert!(
        txt_res
            .stdout
            .contains("hint: run `cargo modernize explain <id1> [<id2> ...]`")
    );

    let json_res = run_modernize(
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
    assert!(json_res.success(), "stderr: {}", json_res.stderr);
    let rows: Vec<serde_json::Value> = serde_json::from_str(&json_res.stdout).expect("valid JSON");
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

    let auto_res = run_modernize(&ws_dir, &["guidelines", "list"]);
    assert!(auto_res.success(), "stderr: {}", auto_res.stderr);
    assert!(
        auto_res.stdout.contains("msrv <= 1.75, edition <= 2021"),
        "expected auto-detected workspace MSRV/edition:\n{}",
        auto_res.stdout
    );
    assert!(auto_res.stdout.contains("option-is-some-and"));
    assert!(auto_res.stdout.contains("async-fn-in-trait"));
    assert!(!auto_res.stdout.contains("duration-units"));
    assert!(!auto_res.stdout.contains("let-chains"));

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

    let root_res = run_modernize(&mixed_ws, &["guidelines", "list", "--since", "1.88"]);
    assert!(root_res.success(), "stderr: {}", root_res.stderr);
    assert!(
        root_res
            .stdout
            .contains("members: [1.85/ed2021, 1.98/ed2024], since >= 1.88"),
        "workspace root should report exact per-member MSRV/edition pairs:\n{}",
        root_res.stdout
    );
    assert!(root_res.stdout.contains("duration-units"));

    let pkg_res = run_modernize(&mixed_ws, &["-p", "low-crate", "guidelines", "list"]);
    assert!(pkg_res.success(), "stderr: {}", pkg_res.stderr);
    assert!(
        pkg_res.stdout.contains("msrv <= 1.85, edition <= 2021"),
        "`-p low-crate` should narrow guidelines to low-crate MSRV/edition:\n{}",
        pkg_res.stdout
    );

    let sub_res = run_modernize(&mixed_ws.join("low-crate"), &["guidelines", "list"]);
    assert!(sub_res.success(), "stderr: {}", sub_res.stderr);
    assert!(
        sub_res.stdout.contains("msrv <= 1.85, edition <= 2021"),
        "running inside member subdir should narrow guidelines to that member:\n{}",
        sub_res.stdout
    );
}

#[test]
fn explain_renders_multi_id_aliases_c4_guidelines_fixtures_and_all_tracks() {
    let tmp = TempDir::new().unwrap();

    let res = run_modernize(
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
    assert!(res.success(), "stderr: {}", res.stderr);
    let stdout = &res.stdout;

    assert!(stdout.contains("note: `duration-coarser-unit` is an alias for `duration-units`"));
    assert!(stdout.contains("Rule: duration-units (track: rust-ast, class: C1, impact: high)"));
    assert!(stdout.contains("Minimum Rust version: 1.91"));
    assert!(stdout.contains("Const context: allowed (since Rust 1.91)"));
    assert!(stdout.contains("Duration::from_secs(5 * 60)"));
    assert!(stdout.contains("Duration::from_mins(5)"));
    assert!(stdout.contains(
        "https://doc.rust-lang.org/1.91.0/core/time/struct.Duration.html#method.from_mins"
    ));

    assert!(stdout.contains("Rule: bool-ok-or (track: rust-ast, class: C3, impact: medium)"));
    assert!(stdout.contains("type-inference:   may require type annotation"));

    assert!(stdout.contains("Rule: never-type (track: guideline-only, class: C4, impact: high)"));
    assert!(stdout.contains("Rule: drop-guard (track: rust-ast, class: C1, impact: high)"));
    assert!(stdout.contains("core::mem::DropGuard"));
    assert!(stdout.contains("Rule: cargo-build-warnings (track: text)"));
    assert!(stdout.contains("1.97::note::cargo::pr16796"));
    assert!(stdout.contains("CARGO_BUILD_WARNINGS=deny"));

    assert!(stdout.contains("Rule: cargo-redundant-resolver-v2 (track: cargo-toml)"));
    assert!(stdout.contains("Edition requirement: 2021"));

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

    let ver = run_modernize(
        &ws_dir,
        &[
            "why",
            "--assume-rust-version",
            "1.85",
            "duration-coarser-unit",
            "src/lib.rs:18",
        ],
    );
    assert!(ver.success(), "stderr: {}", ver.stderr);
    assert!(
        ver.stdout.contains("rejected by version gate")
            && ver.stdout.contains("1.91")
            && ver.stdout.contains("1.85"),
        "unexpected output:\n{}",
        ver.stdout
    );

    let tgt = run_modernize(
        &ws_dir,
        &["why", "build-script-cargo-directives", "src/lib.rs:18"],
    );
    assert!(tgt.success());
    assert!(
        tgt.stdout.contains("rejected by targets gate") && tgt.stdout.contains("custom-build"),
        "unexpected output:\n{}",
        tgt.stdout
    );

    let det = run_modernize(
        &ws_dir,
        &["why", "build-script-cargo-directives", "build.rs:2"],
    );
    assert!(det.success());
    assert!(
        det.stdout
            .contains("Rust rule `build-script-cargo-directives`"),
        "unexpected output:\n{}",
        det.stdout
    );

    let pre = run_modernize(&ws_dir, &["why", "option-is-some-and", "src/no_ident.rs:2"]);
    assert!(pre.success());
    assert!(
        pre.stdout.contains("rejected by prefilter gate") && pre.stdout.contains("map_or"),
        "unexpected output:\n{}",
        pre.stdout
    );

    let kind = run_modernize(&ws_dir, &["why", "option-is-some-and", "src/lib.rs:29"]);
    assert!(kind.success());
    assert!(
        kind.stdout.contains("rejected by AST root-kind gate")
            && kind.stdout.contains("METHOD_CALL_EXPR"),
        "unexpected output:\n{}",
        kind.stdout
    );

    let loc = run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:10"]);
    assert!(loc.success());
    assert!(
        loc.stdout
            .contains("rejected by Rust rule `duration-units`")
            && loc
                .stdout
                .contains("does not resolve to `core::time::Duration`"),
        "unexpected output:\n{}",
        loc.stdout
    );

    let num = run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:18"]);
    assert!(num.success());
    assert!(
        num.stdout
            .contains("rejected by Rust rule `duration-units`")
            && num.stdout.contains("smaller than 60 seconds"),
        "unexpected output:\n{}",
        num.stdout
    );

    let keep = run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:23"]);
    assert!(keep.success());
    assert!(
        keep.stdout
            .contains("suppressed by an inline `// cargo-modernize: keep` comment"),
        "unexpected output:\n{}",
        keep.stdout
    );

    let mf = run_modernize(
        &ws_dir,
        &["why", "cargo-redundant-resolver-v2", "Cargo.toml:6"],
    );
    assert!(mf.success());
    assert!(
        mf.stdout.contains("RedundantResolverV2") && mf.stdout.contains("2021"),
        "unexpected output:\n{}",
        mf.stdout
    );

    let standalone_nostd = tmp.path().join("standalone_nostd.rs");
    write_file_all(
        &standalone_nostd,
        r#"#![no_std]

pub fn check_path(p: &str) -> bool {
    std::path::Path::new(p).try_exists().is_ok()
}
"#,
    );
    let ns = run_modernize(
        tmp.path(),
        &[
            "why",
            "--assume-rust-version",
            "1.91",
            "fs-exists",
            &format!("{}:4", standalone_nostd.display()),
        ],
    );
    assert!(ns.success(), "stderr: {}", ns.stderr);
    assert!(
        ns.stdout.contains("rejected by env_tier gate") && ns.stdout.contains("no_std"),
        "unexpected output:\n{}",
        ns.stdout
    );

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
    let rv = run_modernize(&rv_ws, &["why", "duration-units", "src/lib.rs:5"]);
    assert!(rv.success(), "stderr: {}", rv.stderr);
    assert!(
        rv.stdout.contains("rejected by Rust rule `duration-units`")
            && rv.stdout.contains("smaller than 60 seconds"),
        "expected `#[rustversion::since(1.91)]` to pass version gate and reach rule rejection:\n{}",
        rv.stdout
    );

    let c4 = run_modernize(&ws_dir, &["why", "never-type", "src/lib.rs:18"]);
    assert!(c4.success(), "stderr: {}", c4.stderr);
    assert!(
        c4.stdout.contains("guideline-only (`C4`)"),
        "expected C4 guideline-only message:\n{}",
        c4.stdout
    );

    let str_lit = run_modernize(&ws_dir, &["why", "duration-units", "src/lib.rs:43"]);
    assert!(str_lit.success(), "stderr: {}", str_lit.stderr);
    assert!(
        !str_lit.stdout.contains("suppressed by an inline")
            && str_lit.stdout.contains("smaller than 60 seconds"),
        "string literal containing `// cargo-modernize: keep` must not fool `why`:\n{}",
        str_lit.stdout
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

    let clean = run_modernize(ws, &["why", "duration-units", "src/lib.rs:4"]);
    assert!(clean.success(), "stderr: {}", clean.stderr);
    assert!(
        clean
            .stdout
            .contains("MATCHED on line 4:5 [MachineApplicable]"),
        "expected MachineApplicable in clean `why` output:\n{}",
        clean.stdout
    );

    let unrel = run_modernize(ws, &["why", "duration-units", "src/lib.rs:9"]);
    assert!(unrel.success(), "stderr: {}", unrel.stderr);
    assert!(
        unrel
            .stdout
            .contains("MATCHED on line 9:5 [MachineApplicable]"),
        "unrelated #[expect(clippy::disallowed_methods)] should stay MachineApplicable:\n{}",
        unrel.stdout
    );

    let exp = run_modernize(ws, &["why", "duration-units", "src/lib.rs:14"]);
    assert!(exp.success(), "stderr: {}", exp.stderr);
    assert!(
        exp.stdout.contains("MATCHED on line 14:5 [MaybeIncorrect]")
            && exp
                .stdout
                .contains("under enclosing #[expect(clippy::all)]"),
        "expected MaybeIncorrect and downgrade explanation in `why` output:\n{}",
        exp.stdout
    );

    let other_cwd = TempDir::new().unwrap();
    let manifest_arg = ws.join("Cargo.toml").to_string_lossy().to_string();
    let ext = run_modernize(
        other_cwd.path(),
        &[
            "--manifest-path",
            &manifest_arg,
            "why",
            "duration-units",
            "src/lib.rs:14",
        ],
    );
    assert!(ext.success(), "stderr: {}", ext.stderr);
    assert!(
        ext.stdout.contains("MATCHED on line 14:5 [MaybeIncorrect]")
            && ext
                .stdout
                .contains("under enclosing #[expect(clippy::all)]"),
        "expected `--manifest-path` relative file resolution in `why`:\n{}",
        ext.stdout
    );
}

#[test]
fn aliases_and_cargo_build_warnings_text_rule_work_end_to_end() {
    let tmp = TempDir::new().unwrap();

    let alias = run_modernize(
        tmp.path(),
        &[
            "explain",
            "vec-deque-truncate-front",
            "rpit-lifetime-capture",
        ],
    );
    assert!(alias.success(), "stderr: {}", alias.stderr);
    assert!(
        alias.stdout.contains("Rule: vec-deque-retain-back")
            && alias.stdout.contains("retain_back"),
        "expected alias resolution to vec-deque-retain-back:\n{}",
        alias.stdout
    );
    assert!(
        alias.stdout.contains("Rule: precise-capturing") && alias.stdout.contains("use<..>"),
        "expected alias resolution to precise-capturing:\n{}",
        alias.stdout
    );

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
    let scan = run_modernize(&ws, &["--enable", "cargo-build-warnings"]);
    assert!(scan.success(), "stderr: {}", scan.stderr);
    assert!(
        scan.stdout.contains("cargo-build-warnings")
            && scan.stdout.contains(".github/workflows/ci.yml"),
        "expected `cargo-build-warnings` finding on workflow file:\n{}",
        scan.stdout
    );
}

#[test]
fn summary_lists_off_by_default_rules_subworkspaces_guidelines_default_and_why_macro_fragments() {
    let tmp = TempDir::new().unwrap();

    let txt = run_modernize(
        tmp.path(),
        &["guidelines", "list", "--msrv", "1.100", "--edition", "2024"],
    );
    assert!(txt.success(), "stderr: {}", txt.stderr);
    assert!(
        txt.stdout
            .contains("pin-macro [1.68, C1, medium, rust-ast, off]"),
        "expected `, off` tag for pin-macro:\n{}",
        txt.stdout
    );
    assert!(
        txt.stdout
            .contains("size-of-prelude [1.80, C1, low, rust-ast, off]"),
        "expected `, off` tag for size-of-prelude:\n{}",
        txt.stdout
    );

    let json_res = run_modernize(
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
    assert!(json_res.success(), "stderr: {}", json_res.stderr);
    let rows: Vec<serde_json::Value> = serde_json::from_str(&json_res.stdout).unwrap();
    let pin_row = rows.iter().find(|r| r["id"] == "pin-macro").unwrap();
    assert_eq!(pin_row["default"], "off");
    let dur_row = rows.iter().find(|r| r["id"] == "duration-units").unwrap();
    assert_eq!(dur_row["default"], "on");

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

    let scan = run_modernize(&ws, &[]);
    assert!(scan.success(), "stderr: {}", scan.stderr);
    assert!(
        scan.stdout.contains(
            "2 rules off by default (2 sites) [bool-toggle: 1, size-of-prelude: 1; pass --enable <id>]"
        ),
        "expected itemized off-by-default rules in summary:\n{}",
        scan.stdout
    );
    assert!(
        scan.stdout
            .contains("excluded sub-workspaces: 1 (tools/subws)"),
        "expected excluded sub-workspace notice in summary:\n{}",
        scan.stdout
    );

    let enabled = run_modernize(&ws, &["--enable", "bool-toggle,size-of-prelude"]);
    assert!(enabled.success(), "stderr: {}", enabled.stderr);
    assert!(
        enabled.stdout.contains("bool-toggle") && enabled.stdout.contains("size-of-prelude"),
        "expected comma-delimited --enable to activate both rules:\n{}",
        enabled.stdout
    );

    let why_macro = run_modernize(&ws, &["why", "bool-ok-or", "app/src/lib.rs:11"]);
    assert!(why_macro.success(), "stderr: {}", why_macro.stderr);
    assert!(
        !why_macro.stdout.contains("rejected by AST root-kind gate"),
        "`why` must inspect macro fragments instead of reporting false AST root-kind gate:\n{}",
        why_macro.stdout
    );
    assert!(
        why_macro.stdout.contains("inspected") && why_macro.stdout.contains("line 11"),
        "expected Gate 8 to inspect the `if` inside `proptest!`:\n{}",
        why_macro.stdout
    );

    let col_miss = run_modernize(
        &ws,
        &[
            "--enable",
            "bool-toggle",
            "why",
            "bool-toggle",
            "app/src/lib.rs:2:1",
        ],
    );
    assert!(col_miss.success(), "stderr: {}", col_miss.stderr);
    assert!(
        col_miss.stdout.contains("did NOT match at 2:1"),
        "expected explicit column miss message:\n{}",
        col_miss.stdout
    );

    let col_hit = run_modernize(
        &ws,
        &[
            "--enable",
            "bool-toggle",
            "why",
            "bool-toggle",
            "app/src/lib.rs:2:5",
        ],
    );
    assert!(col_hit.success(), "stderr: {}", col_hit.stderr);
    assert!(
        col_hit
            .stdout
            .contains("Result: rule `bool-toggle` MATCHED"),
        "expected explicit column hit message:\n{}",
        col_hit.stdout
    );
}

#[test]
fn subcommands_reject_scan_only_and_unused_top_level_flags() {
    let tmp = TempDir::new().unwrap();
    for bad_args in [
        &["--summary", "guidelines", "list"][..],
        &["--since", "1.88", "guidelines", "list"][..],
        &["--format", "json", "guidelines", "list"][..],
        &["--format", "text", "guidelines", "list"][..],
        &["--limit", "5", "explain", "duration-units"][..],
        &["--rule", "duration-units", "explain", "duration-units"][..],
        &["--diff", "HEAD", "why", "duration-units", "src/lib.rs:1"][..],
        &["--clippy-messages", "clippy.json", "guidelines", "list"][..],
        &["--check", "explain", "duration-units"][..],
        &["-p", "demo", "explain", "duration-units"][..],
        &["--enable", "pin-macro", "guidelines", "list"][..],
    ] {
        let res = run_modernize(tmp.path(), bad_args);
        assert_eq!(
            res.code, 2,
            "expected exit 2 for {bad_args:?}, got {}; stdout={}\nstderr={}",
            res.code, res.stdout, res.stderr
        );
        assert!(
            res.stderr.contains("error:"),
            "expected error diagnostic on stderr for {bad_args:?}: {}",
            res.stderr
        );
    }
}

#[test]
fn rust_1_101_guidelines_explain_and_why_cstr_display() {
    let tmp = TempDir::new().unwrap();

    let list_101 = run_modernize(
        tmp.path(),
        &[
            "modernize",
            "guidelines",
            "list",
            "--msrv",
            "1.101",
            "--since",
            "1.101",
            "--edition",
            "2024",
            "--format",
            "compact",
        ],
    );
    assert!(list_101.success(), "stderr: {}", list_101.stderr);
    let compact_lines: Vec<&str> = list_101.stdout.lines().collect();
    assert_eq!(
        compact_lines.first().copied(),
        Some(
            "rust-modern-guidelines (13 entries; msrv <= 1.101, edition <= 2024, since >= 1.101):"
        ),
        "unexpected compact header:\n{}",
        list_101.stdout
    );
    let actual_ids: BTreeSet<&str> = compact_lines
        .iter()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let expected_ids: BTreeSet<&str> = BTreeSet::from([
        "sync-view",
        "cstr-display",
        "debug-builder-with",
        "vec-try-remove",
        "slice-split-once",
        "cargo-trim-paths",
        "optimize-attribute",
        "string-into-chars",
        "ptr-try-cast-aligned",
        "nonzero-ref-array-conversions",
        "ptr-cast-slice",
        "uint-funnel-shift",
        "cargo-default-profile",
    ]);
    assert_eq!(
        actual_ids, expected_ids,
        "unexpected Rust 1.101 guidelines compact list:\n{}",
        list_101.stdout
    );

    let json_101 = run_modernize(
        tmp.path(),
        &[
            "modernize",
            "guidelines",
            "list",
            "--msrv",
            "1.101",
            "--since",
            "1.101",
            "--edition",
            "2024",
            "--format",
            "json",
        ],
    );
    assert!(json_101.success(), "stderr: {}", json_101.stderr);
    let rows_101: Vec<serde_json::Value> =
        serde_json::from_str(&json_101.stdout).expect("valid JSON");
    assert_eq!(rows_101.len(), 13);
    assert_eq!(
        rows_101.iter().filter(|r| r["track"] == "rust-ast").count(),
        5
    );
    assert_eq!(
        rows_101
            .iter()
            .filter(|r| r["track"] == "guideline-only")
            .count(),
        8
    );

    let list_100 = run_modernize(
        tmp.path(),
        &[
            "modernize",
            "guidelines",
            "list",
            "--msrv",
            "1.100",
            "--since",
            "1.101",
            "--edition",
            "2024",
            "--format",
            "compact",
        ],
    );
    assert!(list_100.success(), "stderr: {}", list_100.stderr);
    let lines_100: Vec<&str> = list_100.stdout.lines().collect();
    assert_eq!(
        lines_100,
        vec!["rust-modern-guidelines (0 entries; msrv <= 1.100, edition <= 2024, since >= 1.101):"],
        "MSRV 1.100 must return 0 Rust 1.101 entries:\n{}",
        list_100.stdout
    );

    let exp = run_modernize(
        tmp.path(),
        &[
            "modernize",
            "explain",
            "sync-view",
            "cstr-display",
            "vec-try-remove",
            "slice-split-once",
            "debug-builder-with",
            "cargo-trim-paths",
            "optimize-attribute",
        ],
    );
    assert!(exp.success(), "stderr: {}", exp.stderr);
    let out = &exp.stdout;
    assert_eq!(
        out.matches("When to keep old form:").count(),
        7,
        "expected keep-when section for all 7 explained rules:\n{out}"
    );
    for needle in [
        "Rule: sync-view (track: rust-ast, class: C1, impact: high)",
        "SyncWrapper::new(fut)",
        "SyncView::new(fut)",
        "preserving SemVer compatibility where `sync_wrapper::SyncWrapper<T>` appears",
        "https://doc.rust-lang.org/1.101.0/core/sync/struct.SyncView.html",
        "Rule: cstr-display (track: rust-ast, class: C3, impact: medium)",
        "name.to_string_lossy()",
        "name.display()",
        "`c_str::Display`'s `Debug` delegates to `CStr::Debug`",
        "https://doc.rust-lang.org/1.101.0/core/ffi/struct.CStr.html#method.display",
        "Rule: vec-try-remove (track: rust-ast, class: C3, impact: medium)",
        "if idx < items.len()",
        "items.try_remove(idx)",
        "`String::remove(idx) -> char` lacks `try_remove`",
        "https://doc.rust-lang.org/1.101.0/alloc/vec/struct.Vec.html#method.try_remove",
        "Rule: slice-split-once (track: rust-ast, class: C3, impact: medium)",
        "bytes.iter().position(|&b| b == b':').map(|i| (&bytes[..i], &bytes[i + 1..]))",
        "bytes.split_once(|&b| b == b':')",
        "mutable subslices (`&mut s[..i]`) are needed",
        "https://doc.rust-lang.org/1.101.0/std/primitive.slice.html#method.split_once",
        "Rule: debug-builder-with (track: rust-ast, class: C3, impact: medium)",
        "&fmt::from_fn(|f| write!(f, \"{:#x}\", self.0))",
        ".field_with(\"val\", |f| write!(f, \"{:#x}\", self.0))",
        "calling 2-argument `DebugMap::entry(&k, &v)`",
        "https://doc.rust-lang.org/1.101.0/core/fmt/struct.DebugStruct.html#method.field_with",
        "Rule: cargo-trim-paths (track: guideline-only, class: C4, impact: high)",
        "trim-paths = \"object\"",
        "(`\"none\"`, `\"object\"`, or `\"all\"`)",
        "relying on exact custom `--remap-path-prefix` string formats",
        "https://github.com/rust-lang/cargo/pull/17488",
        "Rule: optimize-attribute (track: guideline-only, class: C4, impact: medium)",
        "#[optimize(size)]",
        "using `#[optimize(size)]`/`#[optimize(speed)]` under `-C opt-level=0`",
        "disables MIR optimizations, implies `#[inline(never)]`",
        "https://github.com/rust-lang/rust/issues/54882",
    ] {
        assert!(
            out.contains(needle),
            "expected `{needle}` in batched Rust 1.101 explain output:\n{out}"
        );
    }

    let ws = tmp.path().join("cstr_why_ws");
    write_file_all(
        &ws.join("Cargo.toml"),
        r#"[package]
name = "cstr-why"
version = "0.1.0"
edition = "2024"
rust-version = "1.101"
"#,
    );
    write_file_all(
        &ws.join("src/lib.rs"),
        r#"use std::ffi::CStr;

pub fn fmt_cstr(c: &CStr) -> String {
    format!("{}", c.to_string_lossy())
}
"#,
    );

    let why_os = run_modernize(&ws, &["why", "os-str-display", "src/lib.rs:4"]);
    assert!(why_os.success(), "stderr: {}", why_os.stderr);
    assert!(
        why_os
            .stdout
            .contains("rejected by Rust rule `os-str-display`")
            && why_os.stdout.contains(
                "`CStr` / `CString` `.display()` requires Rust 1.101 (handled by `cstr-display`)"
            ),
        "expected updated Rust 1.101 cstr-display redirect from `why os-str-display`:\n{}",
        why_os.stdout
    );

    let why_cstr = run_modernize(&ws, &["why", "cstr-display", "src/lib.rs:4"]);
    assert!(why_cstr.success(), "stderr: {}", why_cstr.stderr);
    assert!(
        why_cstr.stdout.contains("MATCHED on line 4"),
        "expected `why cstr-display` to match at MSRV 1.101:\n{}",
        why_cstr.stdout
    );

    let why_cstr_100 = run_modernize(
        &ws,
        &[
            "why",
            "--assume-rust-version",
            "1.100",
            "cstr-display",
            "src/lib.rs:4",
        ],
    );
    assert!(why_cstr_100.success(), "stderr: {}", why_cstr_100.stderr);
    assert!(
        why_cstr_100.stdout.contains("rejected by version gate")
            && why_cstr_100.stdout.contains("1.101")
            && why_cstr_100.stdout.contains("1.100"),
        "expected version gate rejection for `cstr-display` at MSRV 1.100:\n{}",
        why_cstr_100.stdout
    );
}
