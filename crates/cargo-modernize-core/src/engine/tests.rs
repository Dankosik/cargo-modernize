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
    assert_eq!(
        out.findings[5].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(out.findings[5].needs_clippy);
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

    let let_else_rule = builtin_rule("let-else");
    let le_src = "pub fn f(o: Option<i32>) -> i32 { let x = match o { Some(x) => x, None => return 0 }; x }\n";
    let le_out = scan_file_default(le_src, &fc, std::slice::from_ref(&let_else_rule));
    assert_eq!(le_out.findings.len(), 1);
    assert_eq!(
        le_out.findings[0].applicability,
        Some(Applicability::MaybeIncorrect)
    );

    let pm_src = "#[my_proc_macro::attr]\nextern \"C\" { fn foo(); }\n";
    let pm_out = scan_file_default(pm_src, &fc, std::slice::from_ref(&unsafe_ext_rule));
    assert_eq!(pm_out.findings.len(), 1);
    assert_eq!(
        pm_out.findings[0].applicability,
        Some(Applicability::MaybeIncorrect)
    );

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

    assert_eq!(
        by_line(8).applicability,
        Some(Applicability::MaybeIncorrect)
    );

    assert_eq!(
        by_line(9).applicability,
        Some(Applicability::MachineApplicable)
    );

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

    assert_eq!(
        by_line(12).applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert_eq!(
        by_line(13).applicability,
        Some(Applicability::MaybeIncorrect)
    );

    assert_eq!(by_line(14).rule_id, "nonzero-min-max");
    assert_eq!(
        by_line(14).suggested_replacement.as_deref(),
        Some("NonZeroU32::MIN")
    );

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

    assert!(
        out.findings.iter().all(|f| f.start.line != 7),
        "non-const bool-ok-or must not fire inside custom macro inside const fn: {:?}",
        out.findings
    );

    assert!(
        out.findings.iter().all(|f| f.start.line != 17),
        "SCREAMING_SNAKE_CASE local inside outer proptest! must block nested vec! nonzero-const-block: {:?}",
        out.findings
    );

    assert!(
        out.findings.iter().all(|f| f.start.line != 22),
        "#[rustversion::before(1.80)] inside proptest! must suppress 1.91 duration-units: {:?}",
        out.findings
    );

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
    let scope_env = ScopeScanEnv {
        parent_loader: &scope,
        external_aliases: ExternalAliasSummary::NONE,
    };
    let dual_valid = scan_file_dual(
        valid_tuple,
        &fc,
        &[&rules[0]],
        &[],
        scope_env,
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
        scope_env,
        ScanFileOptions { eager_stats: false },
        false,
    );
    assert_eq!(dual_bad.stats.parse_errors, 1);
}

#[test]
fn synthetic_dispatch_rules_are_never_silently_dropped_by_shape_gates() {
    use crate::rules::{
        DetectorFilter, DispatchHints, MacroDispatch, MethodDispatch, RuleCtx, RuleSpec,
    };
    use crate::syntax_adapter::{SyntaxKind, SyntaxNode};

    fn emit_self(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
        let _ = ctx.emit(n.text_range(), None);
    }

    static SYNTH_MAP: RuleSpec = RuleSpec {
        id: "synthetic-map",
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
            methods: &[MethodDispatch::any("unwrap")],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_IS_EMPTY: RuleSpec = RuleSpec {
        id: "synthetic-is-empty",
        root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
        filter: DetectorFilter::all_idents(&["is_empty"]),
        dispatch: DispatchHints {
            methods: &[MethodDispatch::any("is_empty")],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_THEN: RuleSpec = RuleSpec {
        id: "synthetic-then",
        root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
        filter: DetectorFilter::all_idents(&["then"]),
        dispatch: DispatchHints {
            methods: &[MethodDispatch::any("then")],
            ..DispatchHints::DEFAULT
        },
        check: emit_self,
    };
    static SYNTH_ASSERT: RuleSpec = RuleSpec {
        id: "synthetic-assert",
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

    let mut rules = vec![
        builtin_rule("result-option-inspect"),
        builtin_rule("iter-repeat-n"),
        builtin_rule("nonzero-min-max"),
        builtin_rule("nonzero-const-block"),
        builtin_rule("path-is-empty"),
        builtin_rule("int-lowest-highest-one"),
        builtin_rule("assert-matches"),
        builtin_rule("let-else"),
    ];
    rules.extend([
        synth(&SYNTH_MAP),
        synth(&SYNTH_UNWRAP),
        synth(&SYNTH_IS_EMPTY),
        synth(&SYNTH_THEN),
        synth(&SYNTH_ASSERT),
        synth(&SYNTH_LET_STMT),
    ]);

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

    let out = scan_file_default(src, &fc, &rules);
    let hits: std::collections::BTreeSet<&str> =
        out.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in [
        "synthetic-map",
        "synthetic-unwrap",
        "synthetic-is-empty",
        "synthetic-then",
        "synthetic-assert",
        "synthetic-let-stmt",
    ] {
        assert!(
            hits.contains(expected),
            "declarative synthetic rule `{expected}` was silently dropped by green dispatch; hits={hits:?}"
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

#[test]
fn green_dispatch_eliminates_wildcard_pollution_on_non_aliased_files() {
    use crate::syntax_adapter::{
        GreenDecision, parse_source_file_with_summary, walk_green_matching,
    };
    use std::collections::BTreeSet;
    use std::sync::Arc;

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let active: Vec<&CompiledRule> = cat.ast_rules.iter().collect();

    let matched_texts = |src: &str, deps: &[&str], kind: SyntaxKind| -> Vec<String> {
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc.known_deps = Some(Arc::new(
            deps.iter()
                .map(|s| (*s).to_string())
                .collect::<BTreeSet<_>>(),
        ));
        let (parsed, green_sum) = parse_source_file_with_summary(
            src,
            RustEdition::Edition2024,
            false,
            filter_ident_table(),
        );
        let summary = FileTokenSummary::from_green_data(green_sum);
        let dispatch = DispatchTable::build_dual(
            &active,
            &[],
            &fc,
            DispatchTarget {
                edition: RustEdition::Edition2024,
                target_kind: TargetKind::Lib,
                prune_by_node_kinds: true,
            },
            &summary,
            ExternalAliasSummary::NONE,
        );
        let mut hits = Vec::new();
        walk_green_matching(
            &parsed.root,
            MAX_AST_DEPTH,
            |view| {
                if view.kind() == kind && dispatch.matches_green(view) {
                    GreenDecision::MatchAndDescend
                } else {
                    GreenDecision::Descend
                }
            },
            |n| hits.push(n.text().to_string()),
        );
        hits
    };

    let oncelock_hits = matched_texts(
        "use std::sync::OnceLock;\nstatic X: OnceLock<u32> = OnceLock::new();\npub fn f(a: String, b: Vec<u32>) {}\n",
        &["once_cell"],
        SyntaxKind::PATH_TYPE,
    );
    assert!(
        oncelock_hits.is_empty(),
        "OnceLock + once_cell dep must not pollute PATH_TYPE dispatch: {oncelock_hits:?}"
    );

    let lazy_hits = matched_texts(
        "use once_cell::sync::Lazy;\nstatic X: Lazy<u32> = Lazy::new(|| 1);\npub fn f(a: String, b: usize) {}\n",
        &["once_cell"],
        SyntaxKind::PATH_TYPE,
    );
    assert_eq!(lazy_hits, vec!["Lazy<u32>"]);

    let pin_var_hits = matched_texts(
        "pub fn f() { let pin = 1; println!(\"{pin}\"); let _ = vec![1, 2]; }\n",
        &["futures", "tokio"],
        SyntaxKind::MACRO_CALL,
    );
    assert!(
        pin_var_hits.is_empty(),
        "local var `pin` with futures/tokio deps must not pollute MACRO_CALL dispatch: {pin_var_hits:?}"
    );

    let atty_call_hits = matched_texts(
        "use atty::is;\npub fn f() { let _ = is(atty::Stream::Stdout); let _ = foo(1); let _ = Some(1); }\n",
        &["atty"],
        SyntaxKind::CALL_EXPR,
    );
    assert_eq!(atty_call_hits, vec!["is(atty::Stream::Stdout)"]);

    let path_hits = matched_texts(
        "pub fn f() { let _ = std::collections::hash_map::DefaultHasher::new(); let _ = foo::bar; let _ = String::new(); }\npub fn g<T: std::future::Future>() {}\n",
        &[],
        SyntaxKind::PATH,
    );
    assert!(
        path_hits.iter().any(|s| s == "std::future::Future"),
        "expected Future path match: {path_hits:?}"
    );
    assert!(
        path_hits
            .iter()
            .any(|s| s == "std::collections::hash_map::DefaultHasher"),
        "expected hash_map path match: {path_hits:?}"
    );
    assert!(
        !path_hits.iter().any(|s| s == "foo::bar" || s == "String"),
        "unrelated PATH nodes must not materialize: {path_hits:?}"
    );

    let os_str_hits = matched_texts(
        "pub fn f(p: &std::path::Path, x: u32) { let _ = format!(\"plain {x}\"); let _ = format!(\"{}\", p.to_string_lossy()); }\n",
        &[],
        SyntaxKind::MACRO_CALL,
    );
    assert_eq!(os_str_hits, vec!["format!(\"{}\", p.to_string_lossy())"]);

    let io_err_macro_hits = matched_texts(
        "pub fn f(e: &std::io::Error, a: u32) { let _ = matches!(a, 1); let _ = matches!(e.raw_os_error(), Some(1)); }\n",
        &["libc"],
        SyntaxKind::MACRO_CALL,
    );
    assert_eq!(
        io_err_macro_hits,
        vec!["matches!(e.raw_os_error(), Some(1))"]
    );

    let io_err_bin_hits = matched_texts(
        "pub fn f(e: &std::io::Error, a: u32) -> bool { let _ = a + 1; e.raw_os_error() == Some(1) }\n",
        &["libc"],
        SyntaxKind::BIN_EXPR,
    );
    assert_eq!(io_err_bin_hits, vec!["e.raw_os_error() == Some(1)"]);

    let home_attr_hits = matched_texts(
        "#[derive(Debug)]\npub struct S;\n#[allow(deprecated)]\npub fn f() { let _ = std::env::home_dir(); }\n",
        &["home"],
        SyntaxKind::ATTR,
    );
    assert_eq!(home_attr_hits, vec!["#[allow(deprecated)]"]);

    let unrelated_match_hits = matched_texts(
        "pub fn f(a: Option<u32>, b: Result<u32, u32>, c: u32, flag: bool) -> u32 {\n    let _ = (Some(1), None::<u32>, Ok::<u32, u32>(1), Err::<u32, u32>(1));\n    if false { panic!(); }\n    let x = match c { 1 => 1, 2 => 2, _ => 3 };\n    let y = match flag { true => 1, false => 2 };\n    x + y\n}\n",
        &[],
        SyntaxKind::MATCH_EXPR,
    );
    assert!(
        unrelated_match_hits.is_empty(),
        "unrelated match expressions must not materialize: {unrelated_match_hits:?}"
    );
}

#[test]
fn aliased_imports_and_type_aliases_preserve_full_rule_recall() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let cases: &[(&str, &[&str], &str)] = &[
        (
            "std-lazy-lock",
            &["once_cell"],
            "use once_cell::sync::Lazy as MyLazy;\nstatic A: MyLazy<u32> = MyLazy::new(|| 1);\n",
        ),
        (
            "std-lazy-lock",
            &["once_cell"],
            "type AliasLazy<T> = once_cell::sync::Lazy<T>;\nstatic B: AliasLazy<u32> = AliasLazy::new(|| 1);\n",
        ),
        (
            "std-once-lock",
            &["once_cell"],
            "use once_cell::sync::OnceCell as MyCell;\nstatic C: MyCell<u32> = MyCell::new();\n",
        ),
        (
            "std-is-terminal",
            &["atty"],
            "use atty::is as my_is;\npub fn f() -> bool { my_is(atty::Stream::Stdout) }\n",
        ),
        (
            "std-is-terminal",
            &["atty"],
            "use atty::is;\npub fn f() -> bool { is(atty::Stream::Stdout) }\n",
        ),
        (
            "pin-macro",
            &["pin-utils"],
            "use pin_utils::pin_mut as my_pin;\npub fn f(x: u32) { my_pin!(x); }\n",
        ),
        (
            "pin-macro",
            &["futures"],
            "use futures::pin_mut as fp;\npub fn f(x: u32) { fp!(x); }\n",
        ),
        (
            "pin-macro",
            &["tokio"],
            "use tokio::pin as tp;\npub fn f(x: u32) { tp!(x); }\n",
        ),
        (
            "raw-ref-op",
            &[],
            "use core::ptr::addr_of as my_addr;\npub fn f(x: &u32) -> *const u32 { my_addr!(*x) }\n",
        ),
        (
            "drop-guard",
            &["scopeguard"],
            "use scopeguard::defer as my_defer;\npub fn f() { my_defer! { (); } }\n",
        ),
        (
            "drop-guard",
            &["scopeguard"],
            "use scopeguard::guard as my_guard;\npub fn f(x: u32) { let _g = my_guard(x, |_| {}); }\n",
        ),
        (
            "std-io-pipe",
            &["os_pipe"],
            "use os_pipe::pipe as my_pipe;\npub fn f() { let _ = my_pipe(); }\n",
        ),
        (
            "waker-noop",
            &["futures"],
            "use futures::task::noop_waker as nw;\npub fn f() { let _ = nw(); }\n",
        ),
        (
            "c-str-literals",
            &["cstr"],
            "use cstr::cstr as my_cstr;\npub fn f() { let _ = my_cstr!(\"hi\"); }\n",
        ),
        (
            "assert-matches",
            &["assert_matches"],
            "use assert_matches::assert_matches as my_am;\npub fn f(x: Option<u32>) { my_am!(x, Some(_)); }\n",
        ),
        (
            "std-lazy-lock",
            &["once_cell"],
            "extern crate once_cell as oc;\npub struct S(oc::sync::Lazy<u32>);\n",
        ),
        (
            "std-is-terminal",
            &["atty"],
            "extern crate atty as a;\npub fn f() -> bool { a::is(a::Stream::Stdout) }\n",
        ),
        (
            "assert-matches",
            &["assert_matches"],
            "extern crate assert_matches as am;\npub fn f(x: Option<u32>) { am::assert_matches!(x, Some(_)); }\n",
        ),
    ];

    for &(rule_id, deps, src) in cases {
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc.known_deps = Some(Arc::new(
            deps.iter()
                .map(|s| (*s).to_string())
                .collect::<BTreeSet<_>>(),
        ));
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(
            out.findings.iter().any(|f| f.rule_id == rule_id),
            "expected `{rule_id}` finding for aliased case:\n{src}\ngot: {:?}",
            out.findings
        );
    }

    let path_type_cases: &[(&str, &str, usize)] = &[
        (
            "std-lazy-lock",
            "type AliasLazy<T> = once_cell::sync::Lazy<T>;\npub struct S(AliasLazy<u32>);\n",
            2,
        ),
        (
            "std-lazy-lock",
            "use once_cell::sync::Lazy as MyLazy;\npub struct S(MyLazy<u32>);\n",
            2,
        ),
        (
            "std-once-lock",
            "type AliasCell<T> = once_cell::sync::OnceCell<T>;\npub struct C(AliasCell<u32>);\n",
            2,
        ),
        (
            "std-once-lock",
            "use once_cell::sync::OnceCell as MyCell;\npub struct C(MyCell<u32>);\n",
            2,
        ),
    ];
    for &(rule_id, src, expected_line) in path_type_cases {
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc.known_deps = Some(Arc::new(BTreeSet::from(["once_cell".to_string()])));
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(
            out.findings
                .iter()
                .any(|f| f.rule_id == rule_id && f.start.line == expected_line),
            "expected `{rule_id}` PATH_TYPE finding on line {expected_line} for:\n{src}\ngot: {:?}",
            out.findings
        );
    }
}

#[test]
fn cross_module_aliases_and_extern_crate_preserve_recall_and_why_parity() {
    use crate::config::EffectiveConfig;
    use crate::explain::{WhyOptions, explain_why_not_matched};
    use crate::scan_scope::{ScanScope, scan_workspace};
    use crate::workspace::{DiscoveryOptions, WorkspaceModel};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let config = EffectiveConfig {
        workspace_layer: None,
        package_layers: BTreeMap::new(),
        cli_enable: BTreeSet::new(),
        cli_disable: BTreeSet::new(),
        cli_only_rules: BTreeSet::new(),
        cli_preview: false,
    };

    let run_ws = |deps_toml: &str, files: &[(&str, &str)]| {
        let td = tempfile::TempDir::new().expect("tempdir");
        fs::create_dir_all(td.path().join("src")).expect("mkdir src");
        let manifest = format!(
            "[package]\nname = \"alias-ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n\n[dependencies]\n{deps_toml}\n"
        );
        fs::write(td.path().join("Cargo.toml"), manifest).expect("write Cargo.toml");
        for &(rel, body) in files {
            let path = td.path().join(rel);
            if let Some(par) = path.parent() {
                fs::create_dir_all(par).expect("mkdir parent");
            }
            fs::write(&path, body).expect("write rs file");
        }
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(td.path().to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover workspace");
        let report = scan_workspace(&ws, cat, &config, &ScanScope::all()).expect("scan workspace");
        (td, report)
    };

    let (td1, rep1) = run_ws(
        "assert_matches = \"1.5\"",
        &[
            (
                "src/lib.rs",
                "pub use assert_matches::assert_matches as my_am;\npub mod child;\n",
            ),
            (
                "src/child.rs",
                "use super::my_am;\npub fn f(x: Option<u32>) {\n    assert!(true);\n    my_am!(x, Some(_));\n}\n",
            ),
        ],
    );
    assert!(
        rep1.findings.iter().any(|f| f.rule_id == "assert-matches"
            && f.rel_path == "src/child.rs"
            && f.start.line == 4),
        "Counterexample #1 failed: expected `assert-matches` at src/child.rs:4, got: {:?}",
        rep1.findings
    );
    let why1 = explain_why_not_matched(
        cat,
        "assert-matches",
        &format!("{}:4", td1.path().join("src/child.rs").display()),
        &WhyOptions {
            ignore_clippy_conf_dir: true,
            ..Default::default()
        },
    )
    .expect("why1");
    assert!(
        why1.contains("MATCHED on line 4"),
        "Counterexample #1 why mismatch:\n{why1}"
    );

    let (td2, rep2) = run_ws(
        "atty = \"0.2\"",
        &[
            (
                "src/lib.rs",
                "pub use atty::is as is_tty;\npub mod child;\n",
            ),
            (
                "src/child.rs",
                "use super::is_tty;\npub fn f() -> bool {\n    is_tty(atty::Stream::Stdout)\n}\n",
            ),
        ],
    );
    assert!(
        rep2.findings.iter().any(|f| f.rule_id == "std-is-terminal"
            && f.rel_path == "src/child.rs"
            && f.start.line == 3),
        "Counterexample #2 failed: expected `std-is-terminal` at src/child.rs:3, got: {:?}",
        rep2.findings
    );
    let why2 = explain_why_not_matched(
        cat,
        "std-is-terminal",
        &format!("{}:3", td2.path().join("src/child.rs").display()),
        &WhyOptions {
            ignore_clippy_conf_dir: true,
            ..Default::default()
        },
    )
    .expect("why2");
    assert!(
        why2.contains("MATCHED on line 3"),
        "Counterexample #2 why mismatch:\n{why2}"
    );

    let (td3a, rep3a) = run_ws(
        "once_cell = \"1.19\"",
        &[
            (
                "src/lib.rs",
                "pub type SharedLazy<T> = once_cell::sync::Lazy<T>;\npub type SharedCell<T> = once_cell::sync::OnceCell<T>;\npub mod child;\n",
            ),
            (
                "src/child.rs",
                "use super::{SharedCell, SharedLazy};\npub struct S {\n    pub field: SharedLazy<u32>,\n}\npub struct C {\n    pub cell: SharedCell<u32>,\n}\nstatic OTHER: std::sync::OnceLock<u32> = std::sync::OnceLock::new();\n",
            ),
        ],
    );
    assert!(
        rep3a.findings.iter().any(|f| f.rule_id == "std-lazy-lock"
            && f.rel_path == "src/child.rs"
            && f.start.line == 3),
        "Counterexample #3a failed: expected `std-lazy-lock` at src/child.rs:3, got: {:?}",
        rep3a.findings
    );
    assert!(
        rep3a.findings.iter().any(|f| f.rule_id == "std-once-lock"
            && f.rel_path == "src/child.rs"
            && f.start.line == 6),
        "Counterexample #3a-cell failed: expected `std-once-lock` at src/child.rs:6, got: {:?}",
        rep3a.findings
    );
    let why3a = explain_why_not_matched(
        cat,
        "std-lazy-lock",
        &format!("{}:3", td3a.path().join("src/child.rs").display()),
        &WhyOptions {
            ignore_clippy_conf_dir: true,
            ..Default::default()
        },
    )
    .expect("why3a");
    assert!(
        why3a.contains("MATCHED on line 3"),
        "Counterexample #3a why mismatch:\n{why3a}"
    );

    let (_td3b, rep3b) = run_ws(
        "once_cell = \"1.19\"",
        &[
            (
                "src/lib.rs",
                "pub use once_cell::sync::Lazy as SharedLazy;\npub mod child;\n",
            ),
            (
                "src/child.rs",
                "pub struct S {\n    pub field: crate::SharedLazy<u32>,\n}\n",
            ),
        ],
    );
    assert!(
        rep3b.findings.iter().any(|f| f.rule_id == "std-lazy-lock"
            && f.rel_path == "src/child.rs"
            && f.start.line == 2),
        "Counterexample #3b failed: expected `std-lazy-lock` at src/child.rs:2, got: {:?}",
        rep3b.findings
    );

    let (_td4, rep4) = run_ws(
        "atty = \"0.2\"",
        &[
            ("src/lib.rs", "pub mod helpers;\npub mod child;\n"),
            ("src/helpers.rs", "pub use atty::is as is_tty;\n"),
            (
                "src/child.rs",
                "use crate::helpers::is_tty;\npub fn f() -> bool {\n    is_tty(atty::Stream::Stdout)\n}\npub fn g() -> bool {\n    crate::helpers::is_tty(atty::Stream::Stderr)\n}\n",
            ),
        ],
    );
    let child4_lines: Vec<usize> = rep4
        .findings
        .iter()
        .filter(|f| f.rule_id == "std-is-terminal" && f.rel_path == "src/child.rs")
        .map(|f| f.start.line)
        .collect();
    assert_eq!(
        child4_lines,
        vec![3, 6],
        "Sibling leaf re-export failed: got findings {:?}",
        rep4.findings
    );

    let (_td5, rep5) = run_ws(
        "atty = \"0.2\"",
        &[
            (
                "src/lib.rs",
                "mod helpers;\npub fn f() -> bool {\n    helpers::is_tty(atty::Stream::Stdout)\n}\n",
            ),
            ("src/helpers.rs", "pub use atty::is as is_tty;\n"),
        ],
    );
    assert!(
        rep5.findings.iter().any(|f| f.rule_id == "std-is-terminal"
            && f.rel_path == "src/lib.rs"
            && f.start.line == 3),
        "Child out-of-line module re-export failed: got {:?}",
        rep5.findings
    );

    let (td6, rep6) = run_ws(
        "once_cell = \"1.19\"\natty = \"0.2\"\nassert_matches = \"1.5\"",
        &[
            (
                "src/lib.rs",
                "pub extern crate once_cell as oc;\nextern crate atty as a;\npub use a::is as is_tty;\nextern crate assert_matches as am;\npub use am::assert_matches as my_am;\npub mod child;\n",
            ),
            (
                "src/child.rs",
                "use super::{is_tty, my_am, oc};\npub struct S(oc::sync::Lazy<u32>);\npub fn f(x: Option<u32>) {\n    my_am!(x, Some(_));\n}\npub fn g() -> bool {\n    is_tty(atty::Stream::Stdout)\n}\n",
            ),
        ],
    );
    let why6 = explain_why_not_matched(
        cat,
        "std-is-terminal",
        &format!("{}:7", td6.path().join("src/child.rs").display()),
        &WhyOptions {
            ignore_clippy_conf_dir: true,
            ..Default::default()
        },
    )
    .expect("why6");
    assert!(
        why6.contains("MATCHED on line 7"),
        "Cross-module extern crate why mismatch:\n{why6}"
    );
    let child6_rules: BTreeSet<&str> = rep6
        .findings
        .iter()
        .filter(|f| f.rel_path == "src/child.rs")
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        child6_rules,
        BTreeSet::from(["assert-matches", "std-is-terminal", "std-lazy-lock"]),
        "Cross-module extern crate aliases failed:\nwhy6={why6}\ngot {:?}",
        rep6.findings
    );

    let td_pin = tempfile::TempDir::new().expect("tempdir");
    fs::create_dir_all(td_pin.path().join("src")).expect("mkdir src");
    fs::write(
        td_pin.path().join("Cargo.toml"),
        "[package]\nname = \"pin-nodep\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        td_pin.path().join("src/lib.rs"),
        "pub fn f(x: u32) {\n    tokio::pin!(x);\n}\n",
    )
    .expect("write lib.rs");
    let ws_pin = WorkspaceModel::discover(&DiscoveryOptions {
        cwd: Some(td_pin.path().to_path_buf()),
        ignore_clippy_conf_dir: true,
        ..Default::default()
    })
    .expect("discover pin ws");
    let default_rep =
        scan_workspace(&ws_pin, cat, &config, &ScanScope::all()).expect("scan pin ws default");
    assert_eq!(
        default_rep.stats.off_by_default_rule_sites.get("pin-macro"),
        Some(&1),
        "expected default scan to record 1 off-by-default `pin-macro` site: {:?}",
        default_rep.stats.off_by_default_rule_sites
    );
    let pin_only_cfg = EffectiveConfig {
        workspace_layer: None,
        package_layers: BTreeMap::new(),
        cli_enable: BTreeSet::new(),
        cli_disable: BTreeSet::new(),
        cli_only_rules: BTreeSet::from(["pin-macro".to_string()]),
        cli_preview: false,
    };
    let pin_rep =
        scan_workspace(&ws_pin, cat, &pin_only_cfg, &ScanScope::all()).expect("scan pin ws");
    assert!(
        pin_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "pin-macro" && f.start.line == 2),
        "expected `pin-macro` finding without direct `tokio` Cargo.toml dep: {:?}",
        pin_rep.findings
    );
    let pin_why = explain_why_not_matched(
        cat,
        "pin-macro",
        &format!("{}:2", td_pin.path().join("src/lib.rs").display()),
        &WhyOptions {
            enable: vec!["pin-macro".to_string()],
            ignore_clippy_conf_dir: true,
            ..Default::default()
        },
    )
    .expect("why pin");
    assert!(
        pin_why.contains("MATCHED on line 2"),
        "expected `why pin-macro` match without direct `tokio` dep:\n{pin_why}"
    );
}

#[test]
fn unrelated_external_aliases_do_not_widen_dispatch_to_wildcards() {
    use crate::syntax_adapter::parse_source_file_with_summary;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let active: Vec<&CompiledRule> = cat.ast_rules.iter().collect();
    let mut fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc.known_deps = Some(Arc::new(BTreeSet::from([
        "assert_matches".to_string(),
        "atty".to_string(),
        "once_cell".to_string(),
    ])));

    let mut unrelated_ext = ExternalAliasSummary::NONE;
    unrelated_ext.record_use_ident("FmtResult", filter_ident_table());
    unrelated_ext.record_type_ident("Result", filter_ident_table());

    let src = "use crate::helpers::Config;\npub struct Holder(Config, std::sync::OnceLock<u32>);\npub fn f() {\n    assert!(true);\n    println!(\"hi\");\n    let _ = helper_call(atty::Stream::Stdout);\n}\n";
    let (_parsed, green_sum) =
        parse_source_file_with_summary(src, RustEdition::Edition2024, false, filter_ident_table());
    let summary = FileTokenSummary::from_green_data(green_sum);
    let dispatch = DispatchTable::build_dual(
        &active,
        &[],
        &fc,
        DispatchTarget {
            edition: RustEdition::Edition2024,
            target_kind: TargetKind::Lib,
            prune_by_node_kinds: true,
        },
        &summary,
        unrelated_ext,
    );
    assert!(
        !dispatch.macros.has_wildcard(),
        "unrelated external aliases must not widen MACRO_CALL dispatch to wildcard"
    );
    assert!(
        !dispatch.calls.has_wildcard(),
        "unrelated external aliases must not widen CALL_EXPR dispatch to wildcard"
    );
    assert_eq!(
        dispatch.kind_masks[SyntaxKind::PATH_TYPE as usize] & green_masks::WILDCARD,
        0,
        "unrelated external aliases must not widen PATH_TYPE dispatch to wildcard"
    );
}

#[test]
fn puzzle_a_local_enum_in_fn_body_and_why_trace_and_static_cache() {
    use crate::syntax_adapter::{LineIndex, Utf8BomText, parse_source_file_with_summary};

    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let assert_rule = builtin_rule("assert-matches");
    let enum_src = "#[test]\nfn t() {\n    enum LocalNoDebug { A }\n    let x = LocalNoDebug::A;\n    assert!(matches!(x, LocalNoDebug::A));\n}\n";
    let out = scan_file_default(enum_src, &fc, std::slice::from_ref(&assert_rule));
    assert!(
        out.findings.is_empty(),
        "local private non-Debug enum inside #[test] fn must suppress assert-matches: {:?}",
        out.findings
    );

    let (parsed, sum) = parse_source_file_with_summary(
        enum_src,
        RustEdition::Edition2024,
        false,
        filter_ident_table(),
    );
    let li = LineIndex::new(enum_src);
    let line_range = li.line_content_range(enum_src, 5).expect("line 5 range");
    let trace = trace_rule_rejects_on_line(&LineTraceInput {
        root: &parsed.root,
        bom: Utf8BomText::new(enum_src),
        raw_text: enum_src,
        line_index: &li,
        line_range: Some(&line_range),
        fenced_doc_spans: &sum.fenced_doc_spans,
        file_ctx: &fc,
        rule: &assert_rule,
        parent_loader: &(),
    });
    assert!(
        trace
            .rejects
            .iter()
            .any(|(_, msg)| msg.contains("private enum `LocalNoDebug` does not implement `Debug`")),
        "why trace must report LocalNoDebug rejection: {:?}",
        trace.rejects
    );

    let nz_rule = builtin_rule("nonzero-const-block");
    let nz_src = r#"
use core::num::NonZeroU32;
static MY_STATIC: u32 = 1;
const MY_CONST: u32 = 1;
pub fn from_static() -> NonZeroU32 {
    NonZeroU32::new(MY_STATIC).unwrap()
}
pub fn from_const() -> NonZeroU32 {
    NonZeroU32::new(MY_CONST).unwrap()
}
"#;
    let nz_out = scan_file_default(nz_src, &fc, std::slice::from_ref(&nz_rule));
    assert_eq!(nz_out.findings.len(), 1, "{:?}", nz_out.findings);
    assert_eq!(
        nz_out.findings[0].suggested_replacement.as_deref(),
        Some("const { NonZeroU32::new(MY_CONST).unwrap() }")
    );
}

#[test]
fn leaf_file_attributes_do_not_swallow_cross_module_aliases_and_macro_why_parity() {
    use crate::config::EffectiveConfig;
    use crate::explain::{WhyOptions, explain_why_not_matched};
    use crate::scan_scope::{ScanScope, scan_workspace};
    use crate::workspace::{DiscoveryOptions, WorkspaceModel};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let config = EffectiveConfig {
        workspace_layer: None,
        package_layers: BTreeMap::new(),
        cli_enable: BTreeSet::new(),
        cli_disable: BTreeSet::new(),
        cli_only_rules: BTreeSet::new(),
        cli_preview: false,
    };

    let run_ws = |msrv: &str, deps_toml: &str, files: &[(&str, &str)]| {
        let td = tempfile::TempDir::new().expect("tempdir");
        fs::create_dir_all(td.path().join("src")).expect("mkdir src");
        let manifest = format!(
            "[package]\nname = \"attr-leaf-ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"{msrv}\"\n\n[dependencies]\n{deps_toml}\n"
        );
        fs::write(td.path().join("Cargo.toml"), manifest).expect("write Cargo.toml");
        for &(rel, body) in files {
            let path = td.path().join(rel);
            if let Some(par) = path.parent() {
                fs::create_dir_all(par).expect("mkdir parent");
            }
            fs::write(&path, body).expect("write rs file");
        }
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(td.path().to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover workspace");
        let report = scan_workspace(&ws, cat, &config, &ScanScope::all()).expect("scan workspace");
        (td, report)
    };

    let (_td_use, rep_use) = run_ws(
        "1.98",
        "atty = \"0.2\"",
        &[
            ("src/lib.rs", "pub mod helpers;\npub mod child;\n"),
            (
                "src/helpers.rs",
                "#[cfg_attr(feature = \"ts\", ts(type = \"string\"))]\npub struct ApiId {}\n\npub use atty::is as is_tty;\n",
            ),
            (
                "src/child.rs",
                "use crate::helpers::is_tty;\npub fn f() -> bool {\n    is_tty(atty::Stream::Stdout)\n}\n",
            ),
        ],
    );
    assert!(
        rep_use
            .findings
            .iter()
            .any(|f| f.rule_id == "std-is-terminal"
                && f.rel_path == "src/child.rs"
                && f.start.line == 3),
        "expected `std-is-terminal` after leaf #[cfg_attr(..., ts(type = ...))], got: {:?}",
        rep_use.findings
    );

    let (_td_type, rep_type) = run_ws(
        "1.98",
        "once_cell = \"1.19\"",
        &[
            ("src/lib.rs", "pub mod helpers;\npub mod child;\n"),
            (
                "src/helpers.rs",
                "#[cfg_attr(any(), attr(use))]\npub struct Dummy {}\n\npub type SharedLazy<T> = once_cell::sync::Lazy<T>;\nconst _: usize = 1 as usize;\n",
            ),
            (
                "src/child.rs",
                "use crate::helpers::SharedLazy;\npub struct S(SharedLazy<u32>);\n",
            ),
        ],
    );
    assert!(
        rep_type
            .findings
            .iter()
            .any(|f| f.rule_id == "std-lazy-lock"
                && f.rel_path == "src/child.rs"
                && f.start.line == 2),
        "expected `std-lazy-lock` after leaf #[cfg_attr(any(), attr(use))], got: {:?}",
        rep_type.findings
    );

    let (_td_nested, rep_nested) = run_ws(
        "1.98",
        "atty = \"0.2\"\nonce_cell = \"1.19\"\nassert_matches = \"1.5\"",
        &[
            ("src/lib.rs", "pub mod helpers;\npub mod child;\n"),
            (
                "src/helpers.rs",
                concat!(
                    "#![allow(unused)]\n",
                    "#[doc = \"]\"]\n",
                    "#[cfg_attr(any(), attr([1, [2, use]], r#\"]\"#, type = \"str\"))]\n",
                    "pub use atty::is as is_tty;\n",
                    "#[cfg_attr(any(), attr(extern crate, \"]\"))]\n",
                    "pub type SharedLazy<T> = once_cell::sync::Lazy<T>;\n",
                    "#[cfg_attr(any(), attr(use))]\n",
                    "pub extern crate assert_matches as am;\n",
                    "#[cfg_attr(any(), attr(type = \"x\"))]\n",
                    "pub use am::assert_matches as my_am;\n",
                ),
            ),
            (
                "src/child.rs",
                concat!(
                    "use crate::helpers::{SharedLazy, is_tty, my_am};\n",
                    "pub struct S(SharedLazy<u32>);\n",
                    "pub fn f(x: Option<u32>) {\n",
                    "    my_am!(x, Some(_));\n",
                    "}\n",
                    "pub fn g() -> bool {\n",
                    "    is_tty(atty::Stream::Stdout)\n",
                    "}\n",
                ),
            ),
        ],
    );
    let nested_rules: BTreeSet<&str> = rep_nested
        .findings
        .iter()
        .filter(|f| f.rel_path == "src/child.rs")
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        nested_rules,
        BTreeSet::from(["assert-matches", "std-is-terminal", "std-lazy-lock"]),
        "nested brackets and `]` in attribute literals must not swallow leaf aliases: {:?}",
        rep_nested.findings
    );

    let (td_why_macro, _rep_why_macro) = run_ws(
        "1.78",
        "memoffset = \"0.9\"",
        &[
            (
                "src/lib.rs",
                "pub use memoffset::offset_of as my_off;\npub mod child;\n",
            ),
            (
                "src/child.rs",
                concat!(
                    "cfg_if::cfg_if! {\n",
                    "    if #[cfg(unix)] {\n",
                    "        pub fn f() -> usize {\n",
                    "            super::my_off!(Outer, inner.field)\n",
                    "        }\n",
                    "    }\n",
                    "}\n",
                ),
            ),
        ],
    );
    let why_macro = explain_why_not_matched(
        cat,
        "offset-of-macro",
        &format!("{}:4", td_why_macro.path().join("src/child.rs").display()),
        &WhyOptions {
            ignore_clippy_conf_dir: true,
            ..Default::default()
        },
    )
    .expect("why_macro");
    assert!(
        !why_macro.contains("rejected by prefilter gate"),
        "macro-wrapped `use super::...` must not fail prefilter gate in `why`:\n{why_macro}"
    );
    assert!(
        why_macro.contains("nested field paths in `core::mem::offset_of!` require Rust >= 1.82"),
        "expected rule rejection reason inside macro fragment in `why`:\n{why_macro}"
    );
}

#[test]
fn size_of_prelude_respects_let_chains_match_guard_and_intermediate_hosts() {
    let rule = builtin_rule("size-of-prelude");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

    let src = r#"
pub fn f(opt: Option<usize>, v: Option<u8>) -> usize {
    let mut acc = 0;
    if let Some(size_of) = opt && core::mem::size_of::<u32>() == size_of {
        acc += core::mem::size_of::<u32>() + size_of;
    } else {
        acc += core::mem::size_of::<u32>();
    }
    if core::mem::size_of::<u32>() > 0 && let Some(size_of) = opt {
        acc += size_of;
    }
    match v {
        Some(_) if let Some(size_of) = opt && core::mem::size_of::<u32>() == size_of => {
            acc += core::mem::size_of::<u32>() + size_of;
        }
        _ => {}
    }
    let _ = vec![{
        let size_of = 4usize;
        assert_eq!(core::mem::size_of::<u32>(), size_of);
    }];
    acc
}
"#;
    let out = scan_file_default(src, &fc, std::slice::from_ref(&rule));
    let hit_lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
    assert_eq!(
        hit_lines,
        vec![7, 9],
        "only `else` branch (line 7) and pre-binding conjunct (line 9) must match: {:?}",
        out.findings
    );
    for hit in &out.findings {
        assert_eq!(hit.applicability, Some(Applicability::MachineApplicable));
        assert_eq!(
            hit.suggested_replacement.as_deref(),
            Some("size_of::<u32>()")
        );
    }
}

#[test]
fn central_parent_slot_legality_guards_commaless_match_arms_and_else_if_branches() {
    let task_ready = builtin_rule("task-ready");
    let bool_ok_or = builtin_rule("bool-ok-or");
    let slice_split_off = builtin_rule("slice-split-off");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

    let src = concat!(
        "use std::task::Poll;\n",
        "\n",
        "pub fn ready_arms(sel: u8, poll: Poll<i32>) -> Poll<i32> {\n",
        "    let v = match sel {\n",
        "        0 => match poll { Poll::Ready(x) => x, Poll::Pending => return Poll::Pending }\n",
        "        1 => match poll { Poll::Ready(x) => x, Poll::Pending => return Poll::Pending },\n",
        "        _ => match poll { Poll::Ready(x) => x, Poll::Pending => return Poll::Pending }\n",
        "    };\n",
        "    Poll::Ready(v)\n",
        "}\n",
        "\n",
        "pub fn bool_arms(sel: u8, ok: bool) -> Result<(), u8> {\n",
        "    match sel {\n",
        "        0 => if ok { Ok(()) } else { Err(0) }\n",
        "        1 => if ok { Ok(()) } else { Err(1) },\n",
        "        _ => if ok { Ok(()) } else { Err(2) }\n",
        "    }\n",
        "}\n",
        "\n",
        "pub fn else_if_branches(flag: bool, ok: bool, mut tail: &[i32]) -> Result<i32, u8> {\n",
        "    let _res = if flag {\n",
        "        Ok(())\n",
        "    } else if ok {\n",
        "        Ok(())\n",
        "    } else {\n",
        "        Err(9)\n",
        "    };\n",
        "    let n = if flag {\n",
        "        0\n",
        "    } else if let Some((&x, rem)) = tail.split_last() {\n",
        "        tail = rem;\n",
        "        x\n",
        "    } else {\n",
        "        1\n",
        "    };\n",
        "    let _ = tail;\n",
        "    Ok(n)\n",
        "}\n",
    );

    let rules = vec![task_ready.clone(), bool_ok_or.clone(), slice_split_off];
    let out = scan_file_default(src, &fc, &rules);
    let summary: Vec<(&str, usize, Option<&str>)> = out
        .findings
        .iter()
        .map(|f| {
            (
                f.rule_id.as_str(),
                f.start.line,
                f.suggested_replacement.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("task-ready", 6, Some("std::task::ready!(poll)")),
            ("task-ready", 7, Some("std::task::ready!(poll)")),
            ("bool-ok-or", 15, Some("ok.ok_or(1)")),
            ("bool-ok-or", 16, Some("ok.ok_or(2)")),
            (
                "slice-split-off",
                30,
                Some(
                    "if let Some(&x) = tail.split_off_last() {\n        x\n    } else {\n        1\n    }"
                )
            ),
        ],
        "commaless non-final match arms and bare-expr else-if branches must be suppressed while comma-terminated, final, and if-expr replacements remain active: {:?}",
        out.findings
    );

    let (parsed, sum) = crate::syntax_adapter::parse_source_file_with_summary(
        src,
        RustEdition::Edition2024,
        false,
        crate::rules::filter_ident_table(),
    );
    let li = crate::syntax_adapter::LineIndex::new(src);
    for (rule, line_no, expected_reason) in [
        (
            &task_ready,
            5usize,
            "cannot replace a comma-less non-final `match` arm with a bare expression",
        ),
        (
            &bool_ok_or,
            14usize,
            "cannot replace a comma-less non-final `match` arm with a bare expression",
        ),
        (
            &bool_ok_or,
            23usize,
            "cannot replace an `else if` branch with a bare expression",
        ),
    ] {
        let line_range = li.line_content_range(src, line_no).expect("line range");
        let trace = trace_rule_rejects_on_line(&LineTraceInput {
            root: &parsed.root,
            bom: crate::syntax_adapter::Utf8BomText::new(src),
            raw_text: src,
            line_index: &li,
            line_range: Some(&line_range),
            fenced_doc_spans: &sum.fenced_doc_spans,
            file_ctx: &fc,
            rule,
            parent_loader: &(),
        });
        assert!(
            trace.rejects.iter().any(|(_, msg)| msg == expected_reason),
            "expected `{expected_reason}` for `{}` on line {line_no}, got: {:?}",
            rule.id(),
            trace.rejects
        );
    }
}

#[test]
fn size_of_prelude_suppresses_outer_local_value_shadowing_across_items_but_not_nested_mod() {
    let rule = builtin_rule("size-of-prelude");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    let src = r#"
pub fn demo(size_of: usize) -> usize {
    let _ = size_of;
    let a = const { core::mem::size_of::<u32>() };
    const B: usize = core::mem::size_of::<u32>();
    static C: usize = core::mem::size_of::<u32>();
    fn inner() -> usize {
        core::mem::size_of::<u32>()
    }
    struct S;
    impl S {
        fn method() -> usize {
            core::mem::size_of::<u32>()
        }
    }
    fn inner_with_use() -> usize {
        use core::mem::size_of;
        core::mem::size_of::<u32>()
    }
    mod inner_mod {
        pub fn f() -> usize {
            core::mem::size_of::<u32>()
        }
    }
    a + B + C + inner() + S::method() + inner_with_use() + inner_mod::f()
}
"#;
    let out = scan_file_default(src, &fc, std::slice::from_ref(&rule));
    let hit_lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
    assert_eq!(
        hit_lines,
        vec![18, 22],
        "`size-of-prelude` must suppress const block, const, static, nested fn, and nested impl method when outer param shadows `size_of`, while firing after inner `use` and inside nested `mod`: {:?}",
        out.findings
    );
}

#[test]
fn size_of_prelude_handles_use_sub_self_inner_items_and_closure_param_types() {
    let rule = builtin_rule("size-of-prelude");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    let src = r#"
pub fn outer(size_of: usize) -> usize {
    let _ = size_of;
    fn inner_sub_self() -> usize {
        use crate::m::size_of::{sub::self};
        core::mem::size_of::<u32>()
    }
    fn inner_fn_item() -> usize {
        fn size_of() -> usize { 0 }
        core::mem::size_of::<u32>()
    }
    fn inner_const_item() -> usize {
        const size_of: usize = 0;
        core::mem::size_of::<u32>()
    }
    fn inner_direct_self() -> usize {
        use core::mem::{size_of};
        core::mem::size_of::<u32>()
    }
    inner_sub_self() + inner_fn_item() + inner_const_item() + inner_direct_self()
}

pub fn closure_param_shadowing() {
    let _a = |size_of: [u8; core::mem::size_of::<u32>()]| { let _ = size_of; };
    let _b = |x: [u8; core::mem::size_of::<u32>()], size_of: usize| { let _ = (x, size_of); };
    let _c = |size_of: usize| -> [u8; core::mem::size_of::<u32>()] { let _ = size_of; [0; 4] };
    let _d = |other: [u8; core::mem::size_of::<u32>()]| { let _ = other; };
}
"#;
    let out = scan_file_default(src, &fc, std::slice::from_ref(&rule));
    let hit_lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
    assert_eq!(
        hit_lines,
        vec![18, 27],
        "`size-of-prelude` must suppress `use crate::m::size_of::{{sub::self}}`, inner `fn`/`const size_of`, and closure param/ret types shadowed by `size_of`, while firing on `use core::mem::{{size_of}}` and unshadowed closure param type: {:?}",
        out.findings
    );
}

#[test]
fn parent_slot_rejection_runs_before_oversized_macro_splice_bypass() {
    let bool_ok_or = builtin_rule("bool-ok-or");
    let task_ready = builtin_rule("task-ready");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

    let padding = "        let _pad = 0usize;\n".repeat(2600);
    assert!(padding.len() > 64 * 1024);
    let src = format!(
        "use std::task::Poll;\n\
         cfg_if::cfg_if! {{\n\
             if #[cfg(all())] {{\n\
                 pub fn oversized_else_if(a: bool, ok: bool) -> Result<(), u8> {{\n\
                     if a {{\n\
                         Ok(())\n\
                     }} else if ok {{ Ok(()) }} else {{ Err(9) }}\n\
                 }}\n\
                 pub fn oversized_match(p: Poll<u8>) -> Poll<u8> {{\n\
                     match p {{\n\
                         Poll::Ready(v) => match Poll::Ready(v) {{ Poll::Ready(x) => x, Poll::Pending => return Poll::Pending }}\n\
                         Poll::Pending => Poll::Pending,\n\
                     }}\n\
                 }}\n\
                 pub fn pad() {{\n\
         {padding}\
                 }}\n\
             }}\n\
         }}\n"
    );

    let rules = [bool_ok_or.clone(), task_ready.clone()];
    let out = scan_file_default(&src, &fc, &rules);
    assert!(
        out.findings.is_empty(),
        "oversized macro (> 64 KiB) must not bypass parent-slot rejection for `else if` or comma-less match arm: {:?}",
        out.findings
    );

    let (parsed, sum) = crate::syntax_adapter::parse_source_file_with_summary(
        &src,
        RustEdition::Edition2024,
        false,
        crate::rules::filter_ident_table(),
    );
    let li = crate::syntax_adapter::LineIndex::new(&src);
    for (rule, line_no, expected_reason) in [
        (
            &bool_ok_or,
            7usize,
            "cannot replace an `else if` branch with a bare expression",
        ),
        (
            &task_ready,
            11usize,
            "cannot replace a comma-less non-final `match` arm with a bare expression",
        ),
    ] {
        let line_range = li.line_content_range(&src, line_no).expect("line range");
        let trace = trace_rule_rejects_on_line(&LineTraceInput {
            root: &parsed.root,
            bom: crate::syntax_adapter::Utf8BomText::new(&src),
            raw_text: &src,
            line_index: &li,
            line_range: Some(&line_range),
            fenced_doc_spans: &sum.fenced_doc_spans,
            file_ctx: &fc,
            rule,
            parent_loader: &(),
        });
        assert!(
            trace.rejects.iter().any(|(_, msg)| msg == expected_reason),
            "expected `{expected_reason}` for `{}` on line {line_no} inside oversized macro, got: {:?}",
            rule.id(),
            trace.rejects
        );
    }
}

#[test]
fn dispatch_table_keeps_skip_atomic_idents_with_qualified_path_expr_gate() {
    let sync_view = builtin_rule("sync-view");
    let mut fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
    fc.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
        "sync_wrapper".to_string(),
    ])));
    let sample =
        "use sync_wrapper::SyncWrapper;\npub fn f(x: i32) { let _ = SyncWrapper::new(x); }\n";
    let (_parsed, green_summary) = crate::syntax_adapter::parse_source_file_with_summary(
        sample,
        RustEdition::Edition2024,
        false,
        crate::rules::filter_ident_table(),
    );
    let summary = FileTokenSummary::from_green_data(green_summary);
    let target = DispatchTarget {
        edition: RustEdition::Edition2024,
        target_kind: crate::engine::TargetKind::Lib,
        prune_by_node_kinds: false,
    };
    let active_sync = [&sync_view];
    let dispatch = DispatchTable::build_dual(
        &active_sync,
        &[],
        &fc,
        target,
        &summary,
        ExternalAliasSummary::NONE,
    );
    assert!(
        dispatch.has_kind(crate::syntax_adapter::SyntaxKind::PATH_EXPR),
        "`SYNC_VIEW` must register its qualified `PATH_EXPR` gate"
    );
    let filter = dispatch.fragment_filter();
    assert!(
        dispatch.fragment_extract_opts(&filter).skip_atomic_idents,
        "`SYNC_VIEW` qualified `PATH_EXPR` gate must preserve `skip_atomic_idents`"
    );

    let all_rules = &CatalogBundle::builtin().expect("builtin catalog").ast_rules;
    let all_refs: Vec<&CompiledRule> = all_rules.iter().collect();
    let all_dispatch = DispatchTable::build_dual(
        &all_refs,
        &[],
        &fc,
        target,
        &summary,
        ExternalAliasSummary::NONE,
    );
    let all_filter = all_dispatch.fragment_filter();
    assert!(
        all_dispatch
            .fragment_extract_opts(&all_filter)
            .skip_atomic_idents,
        "full builtin ruleset must preserve `skip_atomic_idents`"
    );
}
