use super::*;
use crate::catalog::CatalogBundle;

fn builtin_rule(id: &str) -> CompiledRule {
    CatalogBundle::builtin()
        .expect("builtin catalog")
        .ast_rules
        .iter()
        .find(|r| r.id() == id)
        .cloned()
        .unwrap_or_else(|| panic!("missing builtin rule `{id}`"))
}

#[test]
fn applicability_enforces_verified_by_dbg_clippy_expect_proc_macro_and_rustversion() {
    let dur_rule = builtin_rule("duration-units");
    let unsafe_ext_rule = builtin_rule("unsafe-extern");

    // 1. Pure exact C1 rule with resolved `Duration` -> `MachineApplicable` in normal code,
    //    inside allowlisted std macros (`assert_eq!`), and under UNRELATED `#[expect(clippy::...)]`,
    //    while downgrading to `MaybeIncorrect` inside `dbg!(...)`, custom macros, and RELATED
    //    `#[expect(clippy::duration_suboptimal_units)]` / broad `#[expect(clippy::all)]`.
    let src = r#"
use std::time::Duration;

pub fn exact_site() -> Duration {
    Duration::from_secs(120)
}

pub fn dbg_site() -> Duration {
    dbg!(Duration::from_secs(120))
}

#[expect(clippy::duration_suboptimal_units)]
pub fn expect_related_site() -> Duration {
    Duration::from_secs(120)
}

#[expect(clippy::too_many_lines, clippy::disallowed_methods)]
pub fn expect_unrelated_site() -> Duration {
    core::assert_eq!(Duration::from_secs(60), Duration::ZERO);
    Duration::from_secs(120)
}

#[expect(clippy::all)]
pub fn expect_group_site() -> Duration {
    Duration::from_secs(120)
}

pub fn custom_macro_site() {
    my_custom_macro!(Duration::from_secs(120));
}
"#;
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let out = scan_file_default(src, &fc, std::slice::from_ref(&dur_rule));
    assert_eq!(out.findings.len(), 7, "findings: {:?}", out.findings);
    assert_eq!(
        out.findings[0].applicability,
        Some(Applicability::MachineApplicable)
    );
    assert_eq!(
        out.findings[1].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(
        out.findings[1]
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("dbg!"))
    );
    assert_eq!(
        out.findings[2].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(out.findings[2].needs_clippy);
    assert!(
        out.findings[2]
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("clippy::duration_suboptimal_units"))
    );
    // `expect_unrelated_site`: both qualified `core::assert_eq!` arg and body call stay `MachineApplicable`!
    assert_eq!(
        out.findings[3].applicability,
        Some(Applicability::MachineApplicable),
        "qualified core::assert_eq! arg under unrelated #[expect(clippy::too_many_lines)] must stay MachineApplicable: {:?}",
        out.findings[3]
    );
    assert!(!out.findings[3].needs_clippy);
    assert_eq!(
        out.findings[4].applicability,
        Some(Applicability::MachineApplicable),
        "body under unrelated #[expect(clippy::disallowed_methods)] must stay MachineApplicable: {:?}",
        out.findings[4]
    );
    assert!(!out.findings[4].needs_clippy);
    // `#[expect(clippy::all)]`: broad group still downgrades!
    assert_eq!(
        out.findings[5].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(out.findings[5].needs_clippy);
    // Non-allowlisted custom macro downgrades with explicit reason!
    assert_eq!(
        out.findings[6].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(
        out.findings[6]
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("my_custom_macro!")),
        "custom macro downgrade must explain why: {:?}",
        out.findings[6].check_condition
    );

    // 2. Any rule with `verified-by = "reading"` or `"build"` MUST NOT be `MachineApplicable`.
    let let_else_rule = builtin_rule("let-else");
    let le_src = "pub fn f(o: Option<i32>) -> i32 { let x = match o { Some(x) => x, None => return 0 }; x }\n";
    let le_out = scan_file_default(le_src, &fc, std::slice::from_ref(&let_else_rule));
    assert_eq!(le_out.findings.len(), 1);
    assert_eq!(
        le_out.findings[0].applicability,
        Some(Applicability::MaybeIncorrect)
    );

    // 3. `introduces_new_syntax` rule (`unsafe-extern`) under proc-macro attr downgrades to `MaybeIncorrect`.
    let pm_src = "#[my_proc_macro::attr]\nextern \"C\" { fn foo(); }\n";
    let pm_out = scan_file_default(pm_src, &fc, std::slice::from_ref(&unsafe_ext_rule));
    assert_eq!(pm_out.findings.len(), 1);
    assert_eq!(
        pm_out.findings[0].applicability,
        Some(Applicability::MaybeIncorrect)
    );

    // 4. `#[rustversion::since(1.91)]` unlocks `duration-units` inside a Rust 1.70 crate.
    let low_fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 70), RustEdition::Edition2021);
    let rv_src = r#"
use std::time::Duration;
pub fn locked() -> Duration { Duration::from_secs(120) }
#[rustversion::since(1.91)]
pub fn unlocked() -> Duration { Duration::from_secs(120) }
"#;
    let rv_out = scan_file_default(rv_src, &low_fc, std::slice::from_ref(&dur_rule));
    assert_eq!(rv_out.findings.len(), 1);
    assert_eq!(rv_out.findings[0].start.line, 5);
}

#[test]
fn const_context_gating_allows_const_types_consts_and_skips_non_const_apis() {
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let rules = vec![
        builtin_rule("core-ffi-c-types"),
        builtin_rule("char-max-len"),
        builtin_rule("size-of-prelude"),
        builtin_rule("nonzero-min-max"),
        builtin_rule("nonzero-const-block"),
        builtin_rule("bool-ok-or"),
    ];
    let src = r#"
use core::num::NonZeroU32;
pub const C: std::os::raw::c_int = 0;
pub const SZ: usize = std::mem::size_of::<u64>();
pub const ONE: NonZeroU32 = NonZeroU32::new(1).unwrap();
pub const TEN: NonZeroU32 = NonZeroU32::new(10).unwrap();
pub const fn check(ok: bool) -> Result<(), ()> {
    if ok { Ok(()) } else { Err(()) }
}
"#;
    let out = scan_file_default(src, &fc, &rules);
    let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"core-ffi-c-types"), "ids={ids:?}");
    assert!(ids.contains(&"size-of-prelude"), "ids={ids:?}");
    assert!(ids.contains(&"nonzero-min-max"), "ids={ids:?}");
    assert!(
        !ids.contains(&"nonzero-const-block"),
        "already-const `NonZeroU32::new(10).unwrap()` must not match `nonzero-const-block`: {ids:?}"
    );
    assert!(
        !ids.contains(&"bool-ok-or"),
        "non-const `bool-ok-or` must not fire inside `const fn`: {ids:?}"
    );
}

#[test]
fn conflict_resolver_keeps_nested_hole_and_dedups_skeleton_overlap() {
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let rules = vec![builtin_rule("duration-units"), builtin_rule("bool-ok-or")];
    let src = r#"
use std::time::Duration;
pub fn f(valid: bool) -> Result<(), Duration> {
    if valid { Ok(()) } else { Err(Duration::from_secs(120)) }
}
"#;
    let out = scan_file_default(src, &fc, &rules);
    // `Duration::from_secs(120)` sits inside a preserved hole (`err_expr`) of `bool-ok-or`,
    // so both findings survive file-level conflict resolution!
    let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.contains(&"bool-ok-or"), "ids={ids:?}");
    assert!(ids.contains(&"duration-units"), "ids={ids:?}");
}

#[test]
fn stmt_list_and_attr_structural_sketches_are_scoped_and_non_empty() {
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let rules = vec![
        builtin_rule("bool-ok-or"),
        builtin_rule("io-read-to-string"),
        builtin_rule("cfg-boolean-literals"),
    ];

    // 1. `bool-ok-or` early-return pair (`STMT_LIST`-rooted) must ignore unrelated
    // statements added earlier in the same function and survive local variable renames.
    let ret_before = r#"
fn validate(ready: bool, err_code: u32) -> Result<(), u32> {
    if !ready {
        return Err(err_code);
    }
    Ok(())
}
"#;
    let ret_after = r#"
fn validate(is_ok: bool, code: u32) -> Result<(), u32> {
    let unrelated = 1 + 2;
    eprintln!("checking {unrelated}");
    if !is_ok {
        return Err(code);
    }
    Ok(())
}
"#;
    let out_ret_a = scan_file_default(ret_before, &fc, &rules);
    let out_ret_b = scan_file_default(ret_after, &fc, &rules);
    assert_eq!(out_ret_a.findings.len(), 1);
    assert_eq!(out_ret_b.findings.len(), 1);
    assert!(out_ret_a.findings[0].via_return_pair);
    assert_eq!(
        out_ret_a.findings[0].structural_sketch, out_ret_b.findings[0].structural_sketch,
        "STMT_LIST early-return sketch must not include unrelated statements in the function"
    );
    assert!(
        !out_ret_a.findings[0]
            .structural_sketch
            .contains("unrelated")
    );

    // 2. `io-read-to-string` (`STMT_LIST`-rooted) must sketch only its matched 2-statement
    // pair, surviving unrelated statements and distinguishing distinct reader expressions.
    let io_before = r#"
use std::io::Read;
fn load(mut reader: impl Read) -> std::io::Result<String> {
    let mut buf = String::new();
    reader.read_to_string(&mut buf)?;
    Ok(buf)
}
"#;
    let io_after = r#"
use std::io::Read;
fn load(mut src: impl Read) -> std::io::Result<String> {
    let setup = 99usize;
    let _ = setup;
    let mut out = String::new();
    src.read_to_string(&mut out)?;
    let _extra = out.len();
    Ok(out)
}
"#;
    let out_io_a = scan_file_default(io_before, &fc, &rules);
    let out_io_b = scan_file_default(io_after, &fc, &rules);
    assert_eq!(out_io_a.findings.len(), 1);
    assert_eq!(out_io_b.findings.len(), 1);
    assert_eq!(
        out_io_a.findings[0].structural_sketch,
        out_io_b.findings[0].structural_sketch
    );

    let io_two = r#"
use std::io::Read;
fn load_two(mut a: impl Read, mut b: impl Read) -> std::io::Result<(String, String)> {
    let mut s1 = String::new();
    a.read_to_string(&mut s1)?;
    let mut s2 = String::new();
    b.by_ref().read_to_string(&mut s2)?;
    Ok((s1, s2))
}
"#;
    let out_io_two = scan_file_default(io_two, &fc, &rules);
    assert_eq!(out_io_two.findings.len(), 2);
    assert_ne!(
        out_io_two.findings[0].structural_sketch, out_io_two.findings[1].structural_sketch,
        "distinct io-read-to-string pairs in one function must produce distinct sketches"
    );

    // 3. `cfg-boolean-literals` (`ATTR`-rooted) must produce non-empty distinct sketches.
    let cfg_src = r#"
#[cfg(all())]
fn always() {}
#[cfg(any())]
fn never() {}
"#;
    let out_cfg = scan_file_default(cfg_src, &fc, &rules);
    assert_eq!(out_cfg.findings.len(), 2);
    assert!(!out_cfg.findings[0].structural_sketch.is_empty());
    assert!(!out_cfg.findings[1].structural_sketch.is_empty());
    assert_ne!(
        out_cfg.findings[0].structural_sketch,
        out_cfg.findings[1].structural_sketch
    );
}

#[test]
fn doctest_uses_own_const_context_and_std_env_tier_even_on_nostd_const_fn() {
    let rules = vec![
        builtin_rule("const-option-unwrap"),
        builtin_rule("nonzero-min-max"),
        builtin_rule("nonzero-const-block"),
        builtin_rule("iter-repeat-n"),
    ];
    let src = r#"
#![no_std]

/// ```
/// use std::iter;
/// use std::num::NonZeroU32;
///
/// // Non-const code in a doctest on a `const fn`:
/// let x = Some(1);
/// let _ = match x { Some(v) => v, None => panic!() };
/// let _ = NonZeroU32::new(5).unwrap();
/// let _ = iter::repeat(1u8).take(4);
///
/// // Explicit `const fn` inside the doctest IS in const context:
/// const fn inner(o: Option<u32>) -> u32 {
///     match o { Some(v) => v, None => panic!() }
/// }
/// ```
pub const fn documented_const_fn() {}
"#;
    let mut fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc.env_tier = crate::context::EnvTier::NoStd { alloc: false };
    let out = scan_file_default(src, &fc, &rules);

    let const_unwrap_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "const-option-unwrap")
        .collect();
    assert_eq!(
        const_unwrap_hits.len(),
        1,
        "only `const fn inner` inside the doctest should match `const-option-unwrap`, not top-level non-const doctest code: {const_unwrap_hits:?}"
    );
    assert_eq!(
        const_unwrap_hits[0].suggested_replacement.as_deref(),
        Some("o.unwrap()")
    );

    let nz_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "nonzero-const-block")
        .collect();
    assert_eq!(
        nz_hits.len(),
        1,
        "non-const `NonZeroU32::new(5).unwrap()` in doctest on `const fn` must match `nonzero-const-block`: {nz_hits:?}"
    );
    assert_eq!(
        nz_hits[0].suggested_replacement.as_deref(),
        Some("const { NonZeroU32::new(5).unwrap() }")
    );

    let repeat_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "iter-repeat-n")
        .collect();
    assert_eq!(repeat_hits.len(), 1, "repeat hits: {repeat_hits:?}");
    assert_eq!(
        repeat_hits[0].suggested_replacement.as_deref(),
        Some("std::iter::repeat_n(1u8, 4)"),
        "doctest without `#![no_std]` in a `#![no_std]` crate should use `std::` tier"
    );
}

#[test]
fn nonzero_split_enforces_msrv_1_70_vs_1_83_alias_and_applicability() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    assert!(
        cat.has_rule("nonzero-const-min"),
        "legacy alias `nonzero-const-min` must still resolve"
    );
    let min_max = builtin_rule("nonzero-min-max");
    let const_blk = builtin_rule("nonzero-const-block");
    assert_eq!(min_max.meta.since, RustMinorVersion::new(1, 70));
    assert_eq!(const_blk.meta.since, RustMinorVersion::new(1, 83));
    assert!(
        min_max
            .meta
            .aliases
            .iter()
            .any(|a| a == "nonzero-const-min")
    );

    let src = r#"
use core::num::{NonZeroI32, NonZeroU32, NonZeroUsize};

struct Limits;
impl Limits {
    const MAX_PERMITS: usize = 64;
}

pub fn demo() -> Result<(), &'static str> {
    let _a = NonZeroUsize::new(1).unwrap();
    let _b = NonZeroU32::new(u32::MAX).expect("max");
    let _c = NonZeroU32::new(16).expect("nz");
    let _d = NonZeroUsize::new(32 * 1024).unwrap();
    let _d16 = NonZeroUsize::new(64 * 1024).unwrap();
    let _e = NonZeroUsize::new(Limits::MAX_PERMITS + 1).unwrap();
    let _f = NonZeroU32::new(8).ok_or("bad")?;
    let _g = NonZeroI32::new(i32::MIN).unwrap();
    Ok(())
}

#[expect(clippy::too_many_lines)]
pub fn unrelated_expect() -> NonZeroU32 {
    NonZeroU32::new(42).unwrap()
}

#[expect(clippy::unwrap_used)]
pub fn related_expect() -> NonZeroU32 {
    NonZeroU32::new(42).unwrap()
}
"#;
    let rules = vec![min_max, const_blk];

    // At MSRV 1.75: only `nonzero-min-max` (1.70) fires; `nonzero-const-block` (1.83) is silent.
    let fc_175 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 75), RustEdition::Edition2021);
    let out_175 = scan_file_default(src, &fc_175, &rules);
    assert!(
        out_175
            .findings
            .iter()
            .all(|f| f.rule_id == "nonzero-min-max"),
        "MSRV 1.75 must only emit nonzero-min-max: {:?}",
        out_175.findings
    );
    assert_eq!(out_175.findings.len(), 3);
    assert!(
        out_175
            .findings
            .iter()
            .all(|f| f.applicability == Some(Applicability::MachineApplicable))
    );

    // At MSRV 1.83: both fire; literal/pure-arith are MachineApplicable, const-path/.ok_or/expect(unwrap_used) are MaybeIncorrect.
    let fc_183 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 83), RustEdition::Edition2021);
    let out_183 = scan_file_default(src, &fc_183, &rules);
    let by_line = |line: usize| {
        out_183
            .findings
            .iter()
            .find(|f| f.start.line == line)
            .unwrap_or_else(|| panic!("missing finding on line {line}: {:?}", out_183.findings))
    };
    assert_eq!(by_line(10).rule_id, "nonzero-min-max");
    assert_eq!(
        by_line(10).applicability,
        Some(Applicability::MachineApplicable)
    );
    assert_eq!(by_line(11).rule_id, "nonzero-min-max");
    assert_eq!(
        by_line(11).suggested_replacement.as_deref(),
        Some("NonZeroU32::MAX")
    );
    assert_eq!(by_line(12).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(12).applicability,
        Some(Applicability::MachineApplicable)
    );
    assert_eq!(by_line(13).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(13).applicability,
        Some(Applicability::MachineApplicable)
    );
    assert_eq!(by_line(14).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(14).applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert_eq!(by_line(15).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(15).applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert_eq!(by_line(16).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(16).applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert_eq!(
        by_line(16).suggested_replacement.as_deref(),
        Some("const { NonZeroU32::new(8).unwrap() }")
    );
    assert_eq!(by_line(17).rule_id, "nonzero-min-max");
    assert_eq!(
        by_line(17).suggested_replacement.as_deref(),
        Some("NonZeroI32::MIN")
    );
    assert_eq!(by_line(23).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(23).applicability,
        Some(Applicability::MachineApplicable),
        "unrelated #[expect(clippy::too_many_lines)] must not downgrade nonzero-const-block"
    );
    assert_eq!(by_line(28).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(28).applicability,
        Some(Applicability::MaybeIncorrect),
        "related #[expect(clippy::unwrap_used)] must downgrade nonzero-const-block"
    );
    assert!(
        by_line(28)
            .check_condition
            .as_deref()
            .is_some_and(|n| n.contains("clippy::unwrap_used")),
        "check_condition: {:?}",
        by_line(28).check_condition
    );
}

#[test]
fn nested_macro_provenance_and_const_context_are_preserved() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let dur = cat
        .ast_rules
        .iter()
        .find(|r| r.meta.id == "duration-units")
        .unwrap()
        .clone();
    let nz_min = cat
        .ast_rules
        .iter()
        .find(|r| r.meta.id == "nonzero-min-max")
        .unwrap()
        .clone();
    let nz_blk = cat
        .ast_rules
        .iter()
        .find(|r| r.meta.id == "nonzero-const-block")
        .unwrap()
        .clone();
    let rules = vec![dur, nz_min, nz_blk];

    let src = r#"
use core::num::NonZeroU32;
use std::time::Duration;

pub fn demo(v: Vec<Duration>, x: NonZeroU32) -> Result<NonZeroU32, &'static str> {
    let _a = dbg!(vec![Duration::from_secs(60)]);
    let _b = my_macro!(vec![Duration::from_secs(60)]);
    tracing::info!(timeout = ?Duration::from_secs(60));
    std::assert_eq!(std::vec![Duration::from_secs(60)], v);
    let _c = std::vec![NonZeroU32::new(16).unwrap()];
    core::assert_eq!(x, NonZeroU32::new(16).unwrap());
    let _d = vec![Duration::from_secs(60)];
    let _e = assert_eq!(std::vec![Duration::from_secs(60)], v);
    let one = NonZeroU32::new(1).ok_or("bad")?;
    Ok(one)
}

pub const fn in_const_fn() {
    assert!(NonZeroU32::new(16).unwrap().get() > 0);
}

proptest! {
    const fn inside_macro_const() {
        assert!(NonZeroU32::new(16).unwrap().get() > 0);
    }
}
"#;
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let out = scan_file_default(src, &fc, &rules);
    let by_line = |line: usize| {
        out.findings
            .iter()
            .find(|f| f.start.line == line)
            .unwrap_or_else(|| panic!("missing finding on line {line}: {:?}", out.findings))
    };

    // Line 6: `dbg!(vec![Duration::from_secs(60)])` must stay MaybeIncorrect with `dbg!` note.
    assert_eq!(
        by_line(6).applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(
        by_line(6)
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("dbg!")),
        "expected dbg! note on line 6: {:?}",
        by_line(6).check_condition
    );

    // Line 7: `my_macro!(vec![Duration::from_secs(60)])` must stay MaybeIncorrect naming `my_macro!`.
    assert_eq!(
        by_line(7).applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(
        by_line(7)
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("my_macro!")),
        "expected my_macro! note on line 7: {:?}",
        by_line(7).check_condition
    );

    // Line 8: `tracing::info!` is a third-party macro, NOT a std pure macro -> MaybeIncorrect.
    assert_eq!(
        by_line(8).applicability,
        Some(Applicability::MaybeIncorrect)
    );

    // Line 9: nested qualified std pure macros `std::assert_eq!(std::vec![...], v)` remain MachineApplicable.
    assert_eq!(
        by_line(9).applicability,
        Some(Applicability::MachineApplicable)
    );

    // Lines 10 & 11: qualified `std::vec![...]` and `core::assert_eq!(...)`
    // in runtime `fn` match `nonzero-const-block` as MachineApplicable.
    assert_eq!(by_line(10).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(10).applicability,
        Some(Applicability::MachineApplicable)
    );
    assert_eq!(by_line(11).rule_id, "nonzero-const-block");
    assert_eq!(
        by_line(11).applicability,
        Some(Applicability::MachineApplicable)
    );

    // Lines 12 & 13: unqualified `vec![...]` and `assert_eq!(std::vec![...])` downgrade to
    // MaybeIncorrect because bare macro names can be shadowed by local `macro_rules!`.
    assert_eq!(
        by_line(12).applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert_eq!(
        by_line(13).applicability,
        Some(Applicability::MaybeIncorrect)
    );

    // Line 14: `NonZeroU32::new(1).ok_or("bad")?` belongs to `nonzero-min-max` (Rust 1.70).
    assert_eq!(by_line(14).rule_id, "nonzero-min-max");
    assert_eq!(
        by_line(14).suggested_replacement.as_deref(),
        Some("NonZeroU32::MIN")
    );

    // Lines 17 & 22: `assert!` inside `const fn` (direct and nested inside `proptest!`) must NOT fire `nonzero-const-block`.
    assert!(
        out.findings
            .iter()
            .all(|f| f.start.line != 17 && f.start.line != 22),
        "const fn macro args must not emit nonzero-const-block: {:?}",
        out.findings
    );
}

#[test]
fn nested_macro_context_const_block_parens_fragment_reindent_and_c3_expect_notes() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = |id: &str| {
        cat.ast_rules
            .iter()
            .find(|r| r.meta.id == id)
            .unwrap()
            .clone()
    };
    let rules = vec![
        rule("nonzero-const-block"),
        rule("bool-ok-or"),
        rule("option-is-some-and"),
        rule("duration-units"),
    ];
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    let src = r#"
use core::num::NonZeroU32;
use std::time::Duration;

// 1. Non-const `bool-ok-or` MUST be blocked inside custom macro inside `const fn`.
pub const fn const_custom_macro(ok: bool) -> Result<(), u32> {
    my_macro!(if ok { Ok(()) } else { Err(1) })
}

// 2. Nested item-macro (`proptest!` / `cfg_if!`) MUST preserve:
//    - local `SCREAMING_SNAKE_CASE` bindings into nested `vec![...]`
//    - `#[rustversion::before(1.80)]` MSRV cap
//    - `#[tokio::test]` proc-macro attribute -> `introduces_new_syntax` note on nested `vec![...]`
proptest! {
    fn outer_local_shadow() {
        let MAX_CAP = 5u32;
        let _ = vec![NonZeroU32::new(MAX_CAP).unwrap()];
    }

    #[rustversion::before(1.80)]
    fn legacy_msrv_in_macro() {
        let _ = Duration::from_secs(60);
    }

    #[tokio::test]
    async fn proc_macro_nested_vec() {
        let _ = vec![NonZeroU32::new(16).unwrap()];
    }
}

// 3. `bool-ok-or` starting on line 0 of a macro fragment MUST use the real host line indent!
pub fn fragment_line0_reindent(ok: bool) {
    assert_eq!(
        if !ok {
            Err(make_err(
                1,
                2,
            ))
        } else {
            Ok(())
        },
        Ok(()),
    );
}

// 4. `C3` rule (`option-is-some-and`) under related `#[expect(clippy::unnecessary_map_or)]`
//    MUST surface the exact lint-expectation warning in `check_condition`.
#[expect(clippy::unnecessary_map_or)]
pub fn c3_related_expect(opt: Option<u32>) -> bool {
    opt.map_or(false, |v| v > 0)
}

// 5. `nonzero-const-block` in block-terminating infix position MUST emit `(const { ... })`.
pub fn infix_tail(x: NonZeroU32) -> bool {
    NonZeroU32::new(16).unwrap() == x
}
"#;
    let out = scan_file_default(src, &fc, &rules);

    // 1. Line 7 (`my_macro!(if ok ...)` in `const fn`): NO `bool-ok-or`!
    assert!(
        out.findings.iter().all(|f| f.start.line != 7),
        "non-const bool-ok-or must not fire inside custom macro inside const fn: {:?}",
        out.findings
    );

    // 2a. Line 17 (`let MAX_CAP = 5u32; vec![NonZeroU32::new(MAX_CAP).unwrap()]` inside `proptest!`): NO hit!
    assert!(
        out.findings.iter().all(|f| f.start.line != 17),
        "SCREAMING_SNAKE_CASE local inside outer proptest! must block nested vec! nonzero-const-block: {:?}",
        out.findings
    );

    // 2b. Line 22 (`#[rustversion::before(1.80)]` inside `proptest!`): NO `duration-units` (1.91)!
    assert!(
        out.findings.iter().all(|f| f.start.line != 22),
        "#[rustversion::before(1.80)] inside proptest! must suppress 1.91 duration-units: {:?}",
        out.findings
    );

    // 2c. Line 27 (`#[tokio::test]` inside `proptest!` -> nested `vec!`): MUST report proc-macro note!
    let f27 = out
        .findings
        .iter()
        .find(|f| f.start.line == 27)
        .expect("expected finding on line 27");
    assert!(
        f27.check_condition
            .as_deref()
            .is_some_and(|c| c.contains("proc-macro attribute")),
        "expected proc-macro attribute note propagated from intermediate fragment host: {:?}",
        f27.check_condition
    );

    // 3. Line 34 (`if !ok` at byte 0 of `assert_eq!` fragment): continuation lines keep 8-space base indent!
    let f34 = out
        .findings
        .iter()
        .find(|f| f.rule_id == "bool-ok-or" && f.start.line == 34)
        .expect("expected bool-ok-or on line 34");
    assert_eq!(
        f34.suggested_replacement.as_deref(),
        Some("ok.ok_or_else(|| make_err(\n            1,\n            2,\n        ))"),
        "macro fragment line-0 reindent must preserve real 8-space host indent"
    );

    // 4. Line 50 (`C3` `option-is-some-and` under `#[expect(clippy::unnecessary_map_or)]`):
    let f50 = out
        .findings
        .iter()
        .find(|f| f.rule_id == "option-is-some-and" && f.start.line == 50)
        .expect("expected option-is-some-and on line 50");
    assert!(f50.needs_clippy);
    assert!(
        f50.check_condition
            .as_deref()
            .is_some_and(|c| c.contains("clippy::unnecessary_map_or")),
        "C3 rule under related #[expect] must expose exact lint name in check_condition: {:?}",
        f50.check_condition
    );

    // 5. Line 55 (`NonZeroU32::new(16).unwrap() == x` as tail expr): parenthesized `(const { ... })`!
    let f55 = out
        .findings
        .iter()
        .find(|f| f.rule_id == "nonzero-const-block" && f.start.line == 55)
        .expect("expected nonzero-const-block on line 55");
    assert_eq!(
        f55.suggested_replacement.as_deref(),
        Some("(const { NonZeroU32::new(16).unwrap() })")
    );
    assert_eq!(f55.applicability, Some(Applicability::MachineApplicable));
}

#[test]
fn bool_ok_or_handles_nested_if_let_inside_closure_and_block_conditions() {
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let rules = vec![builtin_rule("bool-ok-or")];
    let src = r#"
pub fn closure_cond(items: &[Option<i32>]) -> Result<(), &'static str> {
    if items.iter().any(|x| if let Some(v) = x { *v > 0 } else { false }) {
        Ok(())
    } else {
        Err("bad")
    }
}

pub fn block_cond(opt: Option<i32>) -> Result<(), &'static str> {
    if { if let Some(v) = opt { v > 0 } else { false } } {
        Ok(())
    } else {
        Err("bad")
    }
}

pub fn direct_if_let_negative(opt: Option<i32>) -> Result<(), &'static str> {
    if let Some(_v) = opt { Ok(()) } else { Err("bad") }
}

pub fn let_chain_negative(flag: bool, opt: Option<i32>) -> Result<(), &'static str> {
    if flag && let Some(_v) = opt { Ok(()) } else { Err("bad") }
}
"#;
    let out = scan_file_default(src, &fc, &rules);
    let lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
    assert_eq!(
        lines,
        vec![3, 11],
        "nested `if let` inside closure/block condition must still match `bool-ok-or`, while direct `if let` / let-chain must not: {:?}",
        out.findings
    );
}

#[test]
fn lazy_float_split_preserves_exact_parse_error_counts_for_tuples_and_invalid_floats() {
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let rules = [builtin_rule("duration-units")];
    let scope = ();

    let valid_tuple = "pub fn tuple_chain(t: ((i32, i32),)) -> i32 { t.0.1 }\n";
    let dual_valid = scan_file_dual(
        valid_tuple,
        &fc,
        &[&rules[0]],
        &[],
        &scope,
        ScanFileOptions { eager_stats: false },
        false,
    );
    assert_eq!(dual_valid.stats.parse_errors, 0);
    assert!(dual_valid.active_findings.is_empty());

    let invalid_float = "pub fn bad(x: i32) { let _ = x.1e0; }\n";
    let dual_bad = scan_file_dual(
        invalid_float,
        &fc,
        &[&rules[0]],
        &[],
        &scope,
        ScanFileOptions { eager_stats: false },
        false,
    );
    assert_eq!(dual_bad.stats.parse_errors, 1);
}

#[test]
fn synthetic_dispatch_rules_are_never_silently_dropped_by_legacy_gates() {
    use crate::rules::{
        DetectorFilter, DispatchHints, MacroDispatch, MacroNames, MethodDispatch, RuleCtx, RuleSpec,
    };
    use crate::syntax_adapter::{SyntaxKind, SyntaxNode};

    fn emit_self(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
        let _ = ctx.emit(n.text_range(), None);
    }

    static SYNTH_LEGACY_MAP: RuleSpec = RuleSpec {
        id: "synthetic-legacy-map",
        root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
        filter: DetectorFilter::all_idents(&["map"]),
        dispatch: DispatchHints {
            method_names: &["map"],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_DECL_MAP: RuleSpec = RuleSpec {
        id: "synthetic-decl-map",
        root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
        filter: DetectorFilter::all_idents(&["map"]),
        dispatch: DispatchHints {
            methods: &[MethodDispatch::any("map")],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_UNWRAP: RuleSpec = RuleSpec {
        id: "synthetic-unwrap",
        root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
        filter: DetectorFilter::all_idents(&["unwrap"]),
        dispatch: DispatchHints {
            method_names: &["unwrap"],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_IS_EMPTY: RuleSpec = RuleSpec {
        id: "synthetic-is-empty",
        root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
        filter: DetectorFilter::all_idents(&["is_empty"]),
        dispatch: DispatchHints {
            method_names: &["is_empty"],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_THEN: RuleSpec = RuleSpec {
        id: "synthetic-then",
        root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
        filter: DetectorFilter::all_idents(&["then"]),
        dispatch: DispatchHints {
            method_names: &["then"],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_LEGACY_ASSERT: RuleSpec = RuleSpec {
        id: "synthetic-legacy-assert",
        root_kinds: &[SyntaxKind::MACRO_CALL],
        filter: DetectorFilter::all_idents(&["assert"]),
        dispatch: DispatchHints {
            macro_names: MacroNames::Static(&["assert"]),
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_DECL_ASSERT: RuleSpec = RuleSpec {
        id: "synthetic-decl-assert",
        root_kinds: &[SyntaxKind::MACRO_CALL],
        filter: DetectorFilter::all_idents(&["assert"]),
        dispatch: DispatchHints {
            macros: &[MacroDispatch::any("assert")],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_LET_STMT: RuleSpec = RuleSpec {
        id: "synthetic-let-stmt",
        root_kinds: &[SyntaxKind::LET_STMT],
        filter: DetectorFilter::UNFILTERED,
        dispatch: DispatchHints::DEFAULT,
        check: emit_self,
    };

    let base_meta = builtin_rule("duration-units").meta;
    let synth = |spec: &'static RuleSpec| {
        let mut meta = (*base_meta).clone();
        meta.id = spec.id.to_string();
        meta.since = RustMinorVersion::new(1, 56);
        CompiledRule {
            meta: std::sync::Arc::new(meta),
            spec,
        }
    };

    let builtin_rules = vec![
        builtin_rule("result-option-inspect"),
        builtin_rule("iter-repeat-n"),
        builtin_rule("nonzero-min-max"),
        builtin_rule("nonzero-const-block"),
        builtin_rule("path-is-empty"),
        builtin_rule("int-lowest-highest-one"),
        builtin_rule("assert-matches"),
        builtin_rule("let-else"),
    ];

    let src = r#"
pub fn f(x: Foo, ok: bool) {
    let v: i32 = 1;
    x.map(1, 2);
    x.unwrap();
    x.is_empty();
    x.then(v);
    assert!(ok);
}
"#;
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    let mut legacy_rules = builtin_rules.clone();
    legacy_rules.extend([
        synth(&SYNTH_LEGACY_MAP),
        synth(&SYNTH_UNWRAP),
        synth(&SYNTH_IS_EMPTY),
        synth(&SYNTH_THEN),
        synth(&SYNTH_LEGACY_ASSERT),
        synth(&SYNTH_LET_STMT),
    ]);
    let legacy_out = scan_file_default(src, &fc, &legacy_rules);
    let legacy_hits: std::collections::BTreeSet<&str> = legacy_out
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in [
        "synthetic-legacy-map",
        "synthetic-unwrap",
        "synthetic-is-empty",
        "synthetic-then",
        "synthetic-legacy-assert",
        "synthetic-let-stmt",
    ] {
        assert!(
            legacy_hits.contains(expected),
            "synthetic rule `{expected}` was silently dropped by green dispatch; hits={legacy_hits:?}"
        );
    }

    let mut decl_rules = builtin_rules;
    decl_rules.extend([synth(&SYNTH_DECL_MAP), synth(&SYNTH_DECL_ASSERT)]);
    let decl_out = scan_file_default(src, &fc, &decl_rules);
    let decl_hits: std::collections::BTreeSet<&str> = decl_out
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in ["synthetic-decl-map", "synthetic-decl-assert"] {
        assert!(
            decl_hits.contains(expected),
            "declarative synthetic rule `{expected}` was silently dropped; hits={decl_hits:?}"
        );
    }
}

#[test]
fn collective_unused_import_downgrades_across_main_fragment_and_doc_example() {
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let fs_exists = builtin_rule("fs-exists");
    let raw_ref = builtin_rule("raw-ref-op");

    let main_src = r#"
use std::path::Path;

pub fn check_both() -> std::io::Result<bool> {
    let a = Path::new("a").try_exists()?;
    let b = Path::new("b").try_exists()?;
    Ok(a && b)
}
"#;
    let main_out = scan_file_default(main_src, &fc, std::slice::from_ref(&fs_exists));
    assert_eq!(main_out.findings.len(), 2, "{:?}", main_out.findings);
    for f in &main_out.findings {
        assert_eq!(
            f.applicability,
            Some(Applicability::MaybeIncorrect),
            "{f:?}"
        );
        assert!(
            f.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `Path` unused")),
            "expected collective unused-import note in main AST: {f:?}"
        );
    }

    let frag_src = r#"
use std::path::Path;

pub fn check_in_macros() -> std::io::Result<Vec<bool>> {
    Ok(std::vec![
        Path::new("a").try_exists()?,
        Path::new("b").try_exists()?,
    ])
}
"#;
    let frag_out = scan_file_default(frag_src, &fc, std::slice::from_ref(&fs_exists));
    assert_eq!(frag_out.findings.len(), 2, "{:?}", frag_out.findings);
    for f in &frag_out.findings {
        assert_eq!(
            f.applicability,
            Some(Applicability::MaybeIncorrect),
            "{f:?}"
        );
        assert!(
            f.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `Path` unused")),
            "expected collective unused-import note in macro fragment: {f:?}"
        );
    }

    let doc_src = r#"
/// ```
/// use std::path::Path;
/// use std::ptr;
///
/// fn demo(x: &mut i32) -> std::io::Result<()> {
///     let _a = Path::new("a").try_exists()?;
///     let _b = Path::new("b").try_exists()?;
///     let _p1 = ptr::addr_of!(*x);
///     let _p2 = ptr::addr_of_mut!(*x);
///     Ok(())
/// }
/// ```
pub fn documented() {}
"#;
    let doc_out = scan_file_default(doc_src, &fc, &[fs_exists, raw_ref]);
    let doc_fs: Vec<_> = doc_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "fs-exists")
        .collect();
    assert_eq!(
        doc_fs.len(),
        2,
        "doc fs-exists findings: {:?}",
        doc_out.findings
    );
    for f in &doc_fs {
        assert_eq!(
            f.applicability,
            Some(Applicability::MaybeIncorrect),
            "{f:?}"
        );
        assert_eq!(f.confidence, Confidence::Check, "{f:?}");
        assert_eq!(f.verified_by, Some(VerifiedBy::Build), "{f:?}");
        assert!(
            f.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `Path` unused")),
            "expected collective unused-import note inside DocExample: {f:?}"
        );
    }

    let mixed_src = r#"
use std::path::Path;

pub fn check_mixed() -> std::io::Result<bool> {
    let a = Path::new("a").try_exists()?;
    let b = dbg!(Path::new("b").try_exists()?);
    Ok(a && b)
}
"#;
    let mixed_out = scan_file_default(mixed_src, &fc, &[builtin_rule("fs-exists")]);
    assert_eq!(mixed_out.findings.len(), 2, "{:?}", mixed_out.findings);
    assert_eq!(
        mixed_out.findings[0].applicability,
        Some(Applicability::MachineApplicable),
        "MachineApplicable site must not downgrade when sibling MaybeIncorrect site keeps import used: {:?}",
        mixed_out.findings[0]
    );
    assert_eq!(
        mixed_out.findings[1].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(
        mixed_out.findings[1]
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("imported `Path` unused")),
        "MaybeIncorrect sibling must still carry collective unused-import note: {:?}",
        mixed_out.findings[1]
    );
    let doc_raw: Vec<_> = doc_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "raw-ref-op")
        .collect();
    assert_eq!(
        doc_raw.len(),
        2,
        "doc raw-ref findings: {:?}",
        doc_out.findings
    );
    for f in &doc_raw {
        assert_eq!(
            f.applicability,
            Some(Applicability::MaybeIncorrect),
            "{f:?}"
        );
        let cond = f
            .check_condition
            .as_deref()
            .expect("expected check_condition on raw-ref-op in DocExample");
        assert!(
            cond.contains("imported `ptr` unused"),
            "expected unused-import note on raw-ref-op in DocExample: {f:?}"
        );
        assert_eq!(
            cond.matches("imported `ptr` unused").count(),
            1,
            "unused-import note must not be duplicated: {cond}"
        );
    }
}

#[test]
fn escaping_control_flow_depth_cap_and_macro_token_bound_fail_closed() {
    use crate::syntax_adapter::{SyntaxKind, parse_source_file};

    let depth = 2_000usize;
    let mut deep_src = String::from("pub fn f() -> i32 { ");
    for _ in 0..depth {
        deep_src.push('(');
    }
    deep_src.push('1');
    for _ in 0..depth {
        deep_src.push(')');
    }
    deep_src.push_str(" }\n");
    let deep_hit = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let deep_parsed = parse_source_file(&deep_src, RustEdition::Edition2024);
            let outer_paren = deep_parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::PAREN_EXPR)
                .expect("outer paren expr");
            subtree_has_escaping_control_flow(&outer_paren)
        })
        .expect("spawn deep parse thread")
        .join()
        .expect("join deep parse thread");
    assert!(
        deep_hit,
        "2000-deep nested expression must fail closed without overflowing the stack"
    );

    let mut huge_macro = String::from("pub fn f(a: i32) { let _ = format!(\"\"");
    for _ in 0..4_500 {
        huge_macro.push_str(", a");
    }
    huge_macro.push_str("); }\n");
    let huge_parsed = parse_source_file(&huge_macro, RustEdition::Edition2024);
    let huge_mc = huge_parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
        .expect("macro call");
    assert!(
        subtree_has_escaping_control_flow(&huge_mc),
        "allowlisted macro with >4096 tokens must fail closed"
    );

    let small_parsed = parse_source_file(
        "pub fn f(a: i32) { let _ = format!(\"{a}\"); }\n",
        RustEdition::Edition2024,
    );
    let small_mc = small_parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
        .expect("macro call");
    assert!(
        !subtree_has_escaping_control_flow(&small_mc),
        "small allowlisted macro without control flow must remain clean"
    );
}

#[test]
fn msrv_attr_guard_avoids_false_positive_materialization_on_ordinary_msrv_ident() {
    use crate::syntax_adapter::parse_source_file_lazy;

    let check = |src: &str| {
        let (_lazy, green_summary) =
            parse_source_file_lazy(src, RustEdition::Edition2024, false, filter_ident_table());
        let summary = FileTokenSummary::from_green_data(green_summary);
        body_may_contain_msrv_attr(src, &summary)
    };

    assert!(
        !check("pub fn f() { let msrv = 1; }\n#[derive(Debug)]\npub struct S;\n"),
        "ordinary `let msrv = 1` + `#[derive(Debug)]` must NOT trigger MSRV red-tree materialization"
    );
    assert!(check("#[rustversion::since(1.91)]\npub fn f() {}\n"));
    assert!(check("#[clippy::msrv = \"1.91\"]\npub fn f() {}\n"));
    assert!(check("#![clippy::msrv = \"1.91\"]\n"));
    assert!(check(
        "#[cfg_attr(all(), clippy::msrv = \"1.91\")]\npub fn f() {}\n"
    ));
    assert!(check(
        "#[rustversion::attr(since(1.91), allow(dead_code))]\npub fn f() {}\n"
    ));
}
