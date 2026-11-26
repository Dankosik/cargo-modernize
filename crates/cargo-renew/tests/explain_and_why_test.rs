//! End-to-end integration tests for `T06`:
//! - `cargo renew explain <id>` across AST, `Cargo.toml` manifest, and non-Rust text rules,
//!   including legacy `aliases`, paired `<id>.rs` + `<id>.fixed.rs` fixtures, minimum Rust &
//!   `const` versions, 6-axis `behavior`, `semver`, `keep-when`, `check` + `verified-by`, and
//!   inventory `signature` + `docs_url`,
//! - `cargo renew why <id> <file:line[:col]>` across version/edition/`env_tier`/`targets` gates,
//!   detector-backed rules (naming the built-in detector), identifier prefilter misses, wrong AST
//!   node kinds, deep token mismatches inside matching node kinds, local/unresolved `resolves_to`
//!   paths, failed `when` predicates, manifest rules, and standalone fixture `.rs` files outside
//!   Cargo module trees (`T09` compatibility).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn cargo_renew_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cargo-renew"))
}

fn write_file_all(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write file");
}

fn run_renew(cwd: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(cargo_renew_bin())
        .current_dir(cwd)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .args(args)
        .output()
        .expect("spawn cargo-renew");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn setup_test_catalog(dir: &Path) {
    // 1. AST rule with `const_since`, `resolves_to`, `when` guard, legacy alias, and paired fixtures!
    write_file_all(
        &dir.join("rules/duration-coarser-unit.toml"),
        r#"id = "duration-coarser-unit"
aliases = ["duration-from-mins-old"]
message = "Use `Duration::from_mins` for exact whole-minute second counts."
requires = ["1.91::lib::duration_constructors_lite"]
confidence = "exact"
status = "stable"
default = "on"
earned = "MachineApplicable"
semver = "none"
behavior = "none"
keep-when = "A retry ladder intentionally writes every step in seconds for side-by-side comparison."

[[form]]
before.expr = "$ctor($n)"
where.ctor = "resolves_to(core::time::Duration::from_secs, std::time::Duration::from_secs)"
where.n = "int_literal"

[[form.after]]
when = "const_int($n) >= 60 && const_int($n) % 60 == 0"
compute.mins = "const_int($n) / 60"
expr = "Duration::from_mins($mins)"
"#,
    );

    write_file_all(
        &dir.join("fixtures/duration-coarser-unit.rs"),
        r#"use std::time::Duration;

pub fn timeout() -> Duration {
    Duration::from_secs(180) //~ duration-coarser-unit
}
"#,
    );
    write_file_all(
        &dir.join("fixtures/duration-coarser-unit.fixed.rs"),
        r#"use std::time::Duration;

pub fn timeout() -> Duration {
    Duration::from_mins(3) //~ duration-coarser-unit
}
"#,
    );

    // 2. AST rule with 6-axis `behavior`, `confidence = "check"`, `verified-by = "build"`, for structural mismatch tests.
    write_file_all(
        &dir.join("rules/option-is-some-and.toml"),
        r#"id = "option-is-some-and"
message = "Replace `.map_or(false, f)` on `Option` with `.is_some_and(f)`."
requires = ["1.70::lib::is_some_and"]
confidence = "check"
status = "stable"
verified-by = "build"
semver = "none"
keep-when = "Receiver is `Result<T, E>` on Rust < 1.70 or a custom type with its own `map_or`."

[check]
predicate = "type_of($opt, Option)"
message = "verify receiver `$opt` is `Option<T>`"

[behavior]
evaluation = "same"
drop-order = "Temporary receiver drop order can differ slightly in chained expressions."
panic-overflow = "same"
evaluation-count = "same"
type-inference = "Closure parameter changes from `T` to `T` on `Option::is_some_and`."
const-eval = "Not const-stable."

[[form]]
before.expr = "$opt.map_or(false, $pred)"
after = [{ expr = "$opt.is_some_and($pred)" }]
"#,
    );

    // 3. `std`-only AST rule (`1.70::lib::is_terminal` -> `std`) to test `#![no_std]` `env_tier` rejection!
    write_file_all(
        &dir.join("rules/std-only-is-terminal.toml"),
        r#"id = "std-only-is-terminal"
message = "Use `std::io::IsTerminal::is_terminal` instead of `atty::is`."
requires = ["1.70::lib::is_terminal"]
crate-tier = "std"
confidence = "exact"
status = "stable"
semver = "none"
behavior = "none"

[[form]]
before.expr = "atty_check($s)"
after = [{ expr = "std::io::IsTerminal::is_terminal(&$s)" }]
"#,
    );

    // 4. Detector-backed `build.rs` AST rule (`targets = ["custom-build"]`, `detector = "cargo_directives"`).
    write_file_all(
        &dir.join("rules/build-script-cargo-directives.toml"),
        r#"id = "build-script-cargo-directives"
message = "Use `cargo::` double-colon build script directives stabilized in Rust 1.77."
requires = ["1.77::note::cargo::pr13257"]
targets = ["custom-build"]
detector = "cargo_directives"
confidence = "exact"
status = "stable"
semver = "none"
behavior = "none"
after = [{ macro = "$updated_call" }]
"#,
    );

    // 5. `Cargo.toml` manifest rule (`manifest-rules.toml`).
    write_file_all(
        &dir.join("manifest-rules.toml"),
        r#"[[rule]]
id = "cargo-redundant-resolver-v2"
aliases = ["redundant-resolver-2"]
since = "1.64"
edition = "2021"
confidence = "exact"
status = "stable"
default = "on"
behavior = "none"
semver = "none"
detector = "redundant_resolver_v2"
summary = "`resolver = \"2\"` is already the default in Edition 2021 packages."
keep-when = "Virtual workspaces without `[package]` must keep `resolver = \"2\"`."
verified-by = "build"
requires = ["1.77::note::cargo::pr13257"]
"#,
    );

    // 6. Non-Rust text rule (`text-rules.toml`).
    write_file_all(
        &dir.join("text-rules.toml"),
        r#"[[rule]]
id = "ci-cargo-check-all-targets"
aliases = ["ci-old-flag"]
since = "1.70"
confidence = "check"
status = "stable"
default = "on"
behavior = "none"
summary = "Replace deprecated CI flag in Makefile."
keep-when = "Makefile intentionally pins legacy wrapper flag."
check-message = "verify CI Makefile target semantics"
verified-by = "reading"
files = ["Makefile", "*.mk"]
pattern = "--legacy-check-flag"
replacement = "--all-targets"
"#,
    );
}

#[test]
fn explain_renders_all_sections_aliases_fixtures_and_tracks() {
    let tmp = TempDir::new().unwrap();
    let cat_dir = tmp.path().join("cat");
    setup_test_catalog(&cat_dir);

    // 1. AST rule queried via legacy ALIAS (`cargo renew explain ...`):
    let (ok, stdout, stderr) = run_renew(
        tmp.path(),
        &[
            "renew",
            "explain",
            "--rules",
            cat_dir.to_str().unwrap(),
            "duration-from-mins-old",
        ],
    );
    assert!(ok, "stderr: {stderr}");
    assert!(
        stdout.contains("note: `duration-from-mins-old` is an alias for `duration-coarser-unit`")
    );
    assert!(stdout.contains("Rule: duration-coarser-unit (track: rust-ast)"));
    assert!(stdout.contains("Minimum Rust version: 1.91"));
    assert!(stdout.contains("Const context: allowed (since Rust 1.91)"));
    // Paired fixture before/after snippet:
    assert!(stdout.contains("Duration::from_secs(180)"));
    assert!(stdout.contains("Duration::from_mins(3)"));
    // Inventory signature & docs URL:
    assert!(stdout.contains("pub const fn from_mins(mins: u64) -> Duration"));
    assert!(stdout.contains(
        "https://doc.rust-lang.org/1.91.0/core/time/struct.Duration.html#method.from_mins"
    ));
    assert!(stdout.contains("SemVer impact: none"));
    assert!(stdout.contains("retry ladder intentionally writes every step in seconds"));

    // 2. AST rule with 6-axis structured `[behavior]` and `check` + `verified-by`:
    let (ok2, stdout2, stderr2) = run_renew(
        tmp.path(),
        &[
            "explain",
            "--rules",
            cat_dir.to_str().unwrap(),
            "option-is-some-and",
        ],
    );
    assert!(ok2, "stderr: {stderr2}");
    assert!(stdout2.contains("drop-order:       Temporary receiver drop order"));
    assert!(stdout2.contains("verify receiver `$opt` is `Option<T>` (verified-by = build)"));
    assert!(stdout2.contains(
        "https://doc.rust-lang.org/1.70.0/core/option/enum.Option.html#method.is_some_and"
    ));

    // 3. `Cargo.toml` manifest rule via alias:
    let (ok3, stdout3, stderr3) = run_renew(
        tmp.path(),
        &[
            "--rules",
            cat_dir.to_str().unwrap(),
            "explain",
            "redundant-resolver-2",
        ],
    );
    assert!(ok3, "stderr: {stderr3}");
    assert!(
        stdout3
            .contains("note: `redundant-resolver-2` is an alias for `cargo-redundant-resolver-v2`")
    );
    assert!(stdout3.contains("Rule: cargo-redundant-resolver-v2 (track: cargo-toml)"));
    assert!(stdout3.contains("Minimum Rust version: 1.64"));

    // 4. Non-Rust text rule:
    let (ok4, stdout4, stderr4) = run_renew(
        tmp.path(),
        &[
            "explain",
            "--rules",
            cat_dir.to_str().unwrap(),
            "ci-cargo-check-all-targets",
        ],
    );
    assert!(ok4, "stderr: {stderr4}");
    assert!(stdout4.contains("Rule: ci-cargo-check-all-targets (track: text)"));
    assert!(stdout4.contains("File globs: Makefile, *.mk"));
    assert!(stdout4.contains("--legacy-check-flag"));
}

#[test]
fn why_reports_exact_gate_prefilter_structural_scope_and_when_reasons() {
    let tmp = TempDir::new().unwrap();
    let cat_dir = tmp.path().join("cat");
    setup_test_catalog(&cat_dir);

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
        r#"pub mod shadowed {
    pub struct Duration;
    impl Duration {
        pub fn from_secs(n: u64) -> u64 { n }
    }

    pub fn call_local() -> u64 {
        Duration::from_secs(120)
    }
}

pub mod unresolved_mod {
    pub fn call_unknown() {
        use ext::*; let _ = Duration::from_secs(120);
    }
}

pub mod real_std {
    use std::time::Duration;

    pub fn non_multiple() -> Duration {
        Duration::from_secs(45)
    }
}

pub mod option_cases {
    pub fn wrong_node_kind(x: Option<i32>) -> bool {
        match x { Some(v) => v > 0, None => false }
    }

    pub fn wrong_bool_literal(x: Option<i32>) -> bool {
        x.map_or(true, |v| v > 0)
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
    // Attach `no_ident` to `src/lib.rs` so it's inside the Cargo module tree!
    let mut lib_src = fs::read_to_string(ws_dir.join("src/lib.rs")).unwrap();
    lib_src.push_str("\npub mod no_ident;\n");
    write_file_all(&ws_dir.join("src/lib.rs"), &lib_src);

    let rules_arg = cat_dir.to_str().unwrap();

    // (a) Version gate rejection (`--assume-rust-version 1.85` < `1.91`):
    let (ok_ver, out_ver, err_ver) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "--assume-rust-version",
            "1.85",
            "duration-coarser-unit",
            "src/lib.rs:22",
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
    let (ok_tgt, out_tgt, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "build-script-cargo-directives",
            "src/lib.rs:22",
        ],
    );
    assert!(ok_tgt);
    assert!(
        out_tgt.contains("rejected by target gate") && out_tgt.contains("custom-build"),
        "unexpected output:\n{out_tgt}"
    );

    // (c) Detector-backed rule on `build.rs` passes gates and names built-in detector `cargo_directives`:
    let (ok_det, out_det, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "build-script-cargo-directives",
            "build.rs:2",
        ],
    );
    assert!(ok_det);
    assert!(
        out_det.contains("built-in detector `cargo_directives`"),
        "unexpected output:\n{out_det}"
    );

    // (d) Identifier prefilter miss on `src/no_ident.rs:2` (`map_or` absent from file):
    let (ok_pre, out_pre, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "option-is-some-and",
            "src/no_ident.rs:2",
        ],
    );
    assert!(ok_pre);
    assert!(
        out_pre.contains("rejected by identifier prefilter") && out_pre.contains("map_or"),
        "unexpected output:\n{out_pre}"
    );

    // (e) Wrong AST node kind on `src/lib.rs:28` (`MATCH_EXPR` vs `METHOD_CALL_EXPR`):
    let (ok_kind, out_kind, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "option-is-some-and",
            "src/lib.rs:28",
        ],
    );
    assert!(ok_kind);
    assert!(
        out_kind.contains("METHOD_CALL_EXPR") && out_kind.contains("MATCH_EXPR"),
        "unexpected output:\n{out_kind}"
    );

    // (f) Deep token mismatch inside `METHOD_CALL_EXPR` on `src/lib.rs:32` (`true` vs `false`):
    let (ok_tok, out_tok, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "option-is-some-and",
            "src/lib.rs:32",
        ],
    );
    assert!(ok_tok);
    assert!(
        out_tok.contains("expected token `false`") && out_tok.contains("found `true`"),
        "unexpected output:\n{out_tok}"
    );

    // (g) Local shadowing in `resolves_to` on `src/lib.rs:8` (`shadowed::Duration::from_secs(120)`):
    let (ok_loc, out_loc, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "duration-coarser-unit",
            "src/lib.rs:8",
        ],
    );
    assert!(ok_loc);
    assert!(
        out_loc.contains("resolves_to") && out_loc.contains("Res::Local"),
        "unexpected output:\n{out_loc}"
    );

    // (h) Unresolved path in `resolves_to` on `src/lib.rs:14` (`MysteryType::from_secs(120)`):
    let (ok_unk, out_unk, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "duration-coarser-unit",
            "src/lib.rs:14",
        ],
    );
    assert!(ok_unk);
    assert!(
        out_unk.contains("resolves_to") && out_unk.contains("Res::Unknown"),
        "unexpected output:\n{out_unk}"
    );

    // (i) Failed `when` predicate on `src/lib.rs:22` (`Duration::from_secs(45)` -> `45 % 60 != 0`):
    let (ok_when, out_when, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "duration-coarser-unit",
            "src/lib.rs:22",
        ],
    );
    assert!(ok_when);
    assert!(
        out_when.contains("`when` predicate")
            && out_when.contains("evaluated to `false`")
            && out_when.contains("$n = `45`"),
        "unexpected output:\n{out_when}"
    );

    // (j) Manifest rule on `Cargo.toml:6` in Edition 2024 rejected because Edition 2024 defaults to Resolver v3!
    let (ok_mf, out_mf, _) = run_renew(
        &ws_dir,
        &[
            "why",
            "--rules",
            rules_arg,
            "cargo-redundant-resolver-v2",
            "Cargo.toml:6",
        ],
    );
    assert!(ok_mf);
    assert!(
        out_mf.contains("RedundantResolverV2") && out_mf.contains("2021"),
        "unexpected output:\n{out_mf}"
    );

    // (k) `#![no_std]` `env_tier` rejection AND standalone `.rs` fixture outside Cargo workspace:
    let standalone_nostd = tmp.path().join("standalone_nostd.rs");
    write_file_all(
        &standalone_nostd,
        r#"#![no_std]

pub fn check_tty(fd: u32) -> bool {
    atty_check(fd)
}
"#,
    );
    let (ok_ns, out_ns, err_ns) = run_renew(
        tmp.path(),
        &[
            "why",
            "--rules",
            rules_arg,
            "--assume-rust-version",
            "1.91",
            "std-only-is-terminal",
            &format!("{}:4", standalone_nostd.display()),
        ],
    );
    assert!(ok_ns, "stderr: {err_ns}");
    assert!(
        out_ns.contains("rejected by `env_tier` gate") && out_ns.contains("no_std"),
        "unexpected output:\n{out_ns}"
    );

    // (l) `Р5 §1.1` & `§2.5`: `why` parity with `engine.rs` under `#[rustversion::since]` on low-MSRV
    //     crate, shadowed `Ok`/`Err` on multi-root `result_map` detector, and `.rs` string-literal gate on text rules!
    let r5_ws = tmp.path().join("r5_why_ws");
    write_file_all(
        &r5_ws.join("Cargo.toml"),
        r#"[package]
name = "r5-why-pkg"
version = "0.1.0"
edition = "2024"
rust-version = "1.70"
"#,
    );
    write_file_all(
        &r5_ws.join("rules/rules/result-map.toml"),
        r#"id = "result-map"
message = "Use Result::map."
requires = ["1.64::lib::ready_macro"]
confidence = "check"
verified-by = "build"
status = "stable"
behavior = "none"
semver = "none"
detector = "result_map"

[[after]]
expr = "$scrut.map(|$ok_pat| $ok_body)"
"#,
    );
    fs::copy(
        std::path::Path::new(rules_arg).join("rules/duration-coarser-unit.toml"),
        r5_ws.join("rules/rules/duration-coarser-unit.toml"),
    )
    .unwrap();
    write_file_all(
        &r5_ws.join("rules/text-rules.toml"),
        r#"[[rule]]
id = "nocapture-rs-lit"
since = "1.70"
confidence = "exact"
status = "stable"
behavior = "none"
files = ["**/*.rs"]
pattern = "--nocapture"
summary = "Avoid legacy --nocapture flag."
"#,
    );
    write_file_all(
        &r5_ws.join("rules/triage.toml"),
        "covers = [\"1.64\", \"1.100\"]\n",
    );
    write_file_all(
        &r5_ws.join("src/lib.rs"),
        r#"use std::time::Duration;

#[rustversion::since(1.91)]
pub fn unlocked_by_attr() -> Duration {
    Duration::from_secs(45)
}

enum CustomOutcome {
    Ok(i32),
    Err(i32),
}

pub fn shadowed_ok(x: CustomOutcome) -> CustomOutcome {
    use CustomOutcome::{Err, Ok};
    match x {
        Ok(v) => Ok(v + 1),
        Err(e) => Err(e),
    }
}

pub fn text_lit_check() -> &'static str {
    // --nocapture in a comment must be rejected!
    "--nocapture"
}
"#,
    );
    let r5_rules_arg = r5_ws.join("rules").to_string_lossy().into_owned();

    // 1. Crate MSRV is 1.70 (< 1.91), yet `#[rustversion::since(1.91)]` unlocks line 5 so `why`
    //    traces all the way to the `when` predicate (`$n = `45``) instead of rejecting at Gate 1!
    let (ok_rv, out_rv, err_rv) = run_renew(
        &r5_ws,
        &[
            "why",
            "--rules",
            &r5_rules_arg,
            "duration-coarser-unit",
            "src/lib.rs:5",
        ],
    );
    assert!(ok_rv, "stderr: {err_rv}");
    assert!(
        out_rv.contains("`when` predicate") && out_rv.contains("$n = `45`"),
        "expected `#[rustversion::since(1.91)]` to pass Gate 1 and reach `when` trace:\n{out_rv}"
    );

    // 2. `result_map` detector sees `use CustomOutcome::{Err, Ok};` via real `DetectorCtx` in BOTH
    //    `scan_workspace` and `why`, rejecting shadowed `Ok`/`Err`!
    let (ok_rm, out_rm, _) = run_renew(
        &r5_ws,
        &[
            "why",
            "--rules",
            &r5_rules_arg,
            "result-map",
            "src/lib.rs:15",
        ],
    );
    assert!(ok_rm);
    assert!(
        out_rm.contains("built-in detector `result_map`, which did not match"),
        "expected shadowed `Ok`/`Err` to be rejected by `result_map` in `why`:\n{out_rm}"
    );

    // 3. Text rule on `.rs` rejects `// --nocapture` comment on line 22 (`Rust string-literal gate`)
    //    while matching `"--nocapture"` string literal on line 23!
    let (ok_tc, out_tc, _) = run_renew(
        &r5_ws,
        &[
            "why",
            "--rules",
            &r5_rules_arg,
            "nocapture-rs-lit",
            "src/lib.rs:22",
        ],
    );
    assert!(ok_tc);
    assert!(
        out_tc.contains("rejected by Rust string-literal gate"),
        "expected comment hit on `.rs` to be rejected by string-literal gate:\n{out_tc}"
    );
    let (ok_tl, out_tl, _) = run_renew(
        &r5_ws,
        &[
            "why",
            "--rules",
            &r5_rules_arg,
            "nocapture-rs-lit",
            "src/lib.rs:23",
        ],
    );
    assert!(ok_tl);
    assert!(
        out_tl.contains("MATCHED on line 23"),
        "expected string literal hit on `.rs` to match:\n{out_tl}"
    );
}
