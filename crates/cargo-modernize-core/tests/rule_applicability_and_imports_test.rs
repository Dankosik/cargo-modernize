use cargo_modernize_core::{
    Applicability, CatalogBundle, FileContext, RustEdition, RustMinorVersion, scan_file_default,
};
use std::collections::BTreeSet;
use std::sync::Arc;

fn default_ctx_1_100() -> FileContext {
    FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024)
}

#[test]
fn cfg_boolean_literals_matches_all_and_any_and_downgrades_comments() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = cat
        .ast_rules
        .iter()
        .find(|r| r.id() == "cfg-boolean-literals")
        .expect("cfg-boolean-literals rule exists");
    let src = "#[cfg(all())]\npub fn a() {}\n#[cfg(any())]\npub fn b() {}\n#[cfg(/* keep */ any())]\npub fn c() {}\n";
    let fc = default_ctx_1_100();
    let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
    assert_eq!(out.findings.len(), 3, "findings: {:?}", out.findings);
    assert_eq!(
        out.findings[0].suggested_replacement.as_deref(),
        Some("#[cfg(true)]")
    );
    assert_eq!(
        out.findings[0].applicability,
        Some(Applicability::MachineApplicable),
        "clean #[cfg(all())] must be MachineApplicable, not HasPlaceholders"
    );
    assert_eq!(
        out.findings[1].suggested_replacement.as_deref(),
        Some("#[cfg(false)]")
    );
    assert_eq!(
        out.findings[1].applicability,
        Some(Applicability::MachineApplicable),
        "clean #[cfg(any())] must be MachineApplicable, not HasPlaceholders"
    );
    assert_eq!(
        out.findings[2].suggested_replacement.as_deref(),
        Some("#[cfg(false)]")
    );
    assert_eq!(
        out.findings[2].applicability,
        Some(Applicability::MaybeIncorrect),
        "comment inside #[cfg(/* keep */ any())] must downgrade to MaybeIncorrect"
    );
}

#[test]
fn outer_attributes_preserved_by_trim_affix_result_flatten_and_task_ready() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rules: Vec<_> = cat
        .ast_rules
        .iter()
        .filter(|r| matches!(r.id(), "trim-affix" | "result-flatten" | "task-ready"))
        .cloned()
        .collect();
    let fc = default_ctx_1_100();

    let src = r#"
use core::task::Poll;

pub fn f<'a>(s: &'a str, r: Result<Result<i32, &'a str>, &'a str>, p: Poll<i32>) -> Poll<(&'a str, Result<i32, &'a str>, i32)> {
let a = #[allow(clippy::manual_strip)]
if let Some(rest) = s.strip_prefix("a") { rest } else { s };
let b = #[allow(clippy::redundant_pattern_matching)]
match r { Ok(inner) => inner, Err(e) => Err(e) };
let c = #[allow(clippy::manual_async_fn)]
match p { Poll::Ready(v) => v, Poll::Pending => return Poll::Pending };
Poll::Ready((a, b, c))
}
"#;
    let out = scan_file_default(src, &fc, &rules);
    assert_eq!(out.findings.len(), 3, "got: {:?}", out.findings);
    for f in &out.findings {
        let matched = &src[f.byte_range.clone()];
        assert!(
            !matched.contains("#[allow"),
            "rule `{}` clobbered outer attribute in span: {matched:?}",
            f.rule_id
        );
    }
}

#[test]
fn iter_repeat_n_and_nonzero_preserve_outer_attrs_comments_and_reject_iterator_count() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rules: Vec<_> = cat
        .ast_rules
        .iter()
        .filter(|r| {
            matches!(
                r.id(),
                "iter-repeat-n" | "nonzero-min-max" | "nonzero-const-block"
            )
        })
        .cloned()
        .collect();
    let fc = default_ctx_1_100();

    let src = r#"
use std::num::NonZeroU32;

pub fn demo(v: u8, n: usize, it: std::slice::Iter<'_, u8>) {
let _a = std::iter::repeat(
    v // trailing comment
).take(n);
let _b = (0..it.count()).map(|_| v);
let _c = #[allow(clippy::manual_repeat_n)]
    std::iter::repeat(1u8).take(n);
let _d = #[allow(clippy::manual_repeat_n)]
    (0..n).map(|_| 1u8);
let _e = #[allow(clippy::unwrap_used)]
    NonZeroU32::new(1).unwrap();
let _f = #[allow(clippy::unwrap_used)]
    NonZeroU32::new(42).unwrap();
}
"#;
    let out = scan_file_default(src, &fc, &rules);
    assert_eq!(
        out.findings.len(),
        5,
        "expected 5 findings (_a, _c, _d, _e, _f) while skipping consuming it.count(), got: {:?}",
        out.findings
    );
    assert_eq!(
        out.findings[0].suggested_replacement.as_deref(),
        Some("std::iter::repeat_n(v, n)")
    );
    assert_eq!(
        out.findings[0].applicability,
        Some(Applicability::MaybeIncorrect),
        "trailing comment inside repeat(...) must downgrade to MaybeIncorrect"
    );
    for f in &out.findings[1..] {
        let matched = &src[f.byte_range.clone()];
        assert!(
            !matched.contains("#[allow"),
            "rule `{}` clobbered outer attr: {matched:?}",
            f.rule_id
        );
        if let Some(repl) = &f.suggested_replacement {
            assert!(
                !repl.contains("#[allow"),
                "rule `{}` duplicated outer attr inside replacement: {repl:?}",
                f.rule_id
            );
        }
    }
    assert_eq!(
        out.findings[4].suggested_replacement.as_deref(),
        Some("const { NonZeroU32::new(42).unwrap() }")
    );
}

#[test]
fn outer_attributes_preserved_across_expression_and_method_rules() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let src = r#"
use std::fs::OpenOptions;
use std::io::{Error, ErrorKind};
use std::path::Path;

fn f(_v: &i32) {}

pub fn demo(
opt: Option<i32>,
res: Result<Result<i32, &str>, &str>,
s: &str,
cond: bool,
p: &Path,
x: u32,
val: &i32,
mut_val: &mut i32,
ptr_a: *const i32,
ptr_b: *const i32,
mut flag: bool,
) {
#[allow(unused)]
opt.map(|v| { f(&v); v });
#[allow(unused)]
opt.as_ref().map_or(&[][..], core::slice::from_ref);
#[allow(unused)]
core::mem::size_of::<u32>();
#[allow(unused)]
s.strip_prefix("a").unwrap_or(s);
#[allow(unused)]
res.and_then(|v| v);
#[allow(unused)]
cond.then_some(()).ok_or(0);
#[allow(unused)]
Error::new(ErrorKind::Other, "e");
#[allow(unused)]
OpenOptions::new().read(true).write(true).create_new(true).open(p);
#[allow(unused)]
u32::BITS - x.leading_zeros();
#[allow(unused)]
&*val as *const _;
#[allow(unused)]
&mut *mut_val as *mut _;
#[allow(unused)]
ptr_a as *const () == ptr_b as *const ();
#[allow(unused)]
flag = !flag;
}
"#;
    let out = scan_file_default(src, &fc, &cat.ast_rules);
    for expected in [
        "result-option-inspect",
        "option-as-slice",
        "size-of-prelude",
        "trim-affix",
        "result-flatten",
        "bool-ok-or",
        "io-error-other",
        "file-create-new",
        "uint-bit-width",
        "ptr-from-ref",
        "ptr-addr-eq",
        "bool-toggle",
    ] {
        let matching: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == expected)
            .collect();
        assert!(
            !matching.is_empty(),
            "expected finding for `{expected}` in {:?}",
            out.findings
        );
        for finding in matching {
            let slice = &src[finding.byte_range.clone()];
            assert!(
                !slice.contains("#[allow(unused)]"),
                "`{expected}` byte_range must exclude outer attribute `#[allow(unused)]`, got `{slice}`"
            );
            let repl = finding
                .suggested_replacement
                .as_deref()
                .unwrap_or_else(|| panic!("`{expected}` should emit a replacement"));
            assert!(
                !repl.contains("#[allow(unused)]"),
                "`{expected}` replacement must not duplicate outer attribute `#[allow(unused)]`, got `{repl}`"
            );
        }
    }
}

#[test]
fn file_create_new_applicability_distinguishes_read_write_from_write_only() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let fcn_src = r#"
use std::fs::OpenOptions;
use std::path::Path;
pub fn f(p: &Path) {
let _ = OpenOptions::new().read(true).write(true).create_new(true).open(p);
let _ = OpenOptions::new().write(true).create_new(true).open(p);
}
"#;
    let fcn_out = scan_file_default(fcn_src, &fc, &cat.ast_rules);
    assert_eq!(fcn_out.findings.len(), 2);
    assert_eq!(
        fcn_out.findings[0].applicability,
        Some(Applicability::MachineApplicable)
    );
    assert_eq!(
        fcn_out.findings[1].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert!(
        fcn_out.findings[1]
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("O_WRONLY"))
    );
}

#[test]
fn std_is_terminal_marks_atty_and_sealed_trait_maybe_incorrect() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let term_src = r#"
use is_terminal::IsTerminal;
pub fn t() -> (bool, bool) {
(atty::is(atty::Stream::Stdout), is_terminal::IsTerminal::is_terminal(&std::io::stdout()))
}
"#;
    let term_out = scan_file_default(term_src, &fc, &cat.ast_rules);
    let term_findings: Vec<_> = term_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "std-is-terminal")
        .collect();
    assert_eq!(term_findings.len(), 3);
    assert_eq!(
        term_findings[0].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert_eq!(
        term_findings[1].applicability,
        Some(Applicability::MaybeIncorrect)
    );
    assert_eq!(
        term_findings[2].applicability,
        Some(Applicability::MaybeIncorrect)
    );
}

#[test]
fn collective_unused_imports_downgrade_across_ast_and_macro_fragments() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let multi_unused_src = r#"
use std::ffi::CStr;
use std::fs::OpenOptions;
use std::io::{Error, ErrorKind};
use std::path::Path;

pub fn f(p1: &Path, p2: &Path) -> std::io::Result<()> {
let _ = OpenOptions::new().read(true).write(true).create_new(true).open(p1)?;
let _ = OpenOptions::new().read(true).write(true).create_new(true).open(p2)?;
let _ = (Error::new(ErrorKind::Other, "a"), Error::new(ErrorKind::Other, "b"));
let _ = std::vec![
    CStr::from_bytes_with_nul(b"a\0").unwrap(),
    CStr::from_bytes_with_nul(b"b\0").unwrap(),
];
Ok(())
}
"#;
    let mu_out = scan_file_default(multi_unused_src, &fc, &cat.ast_rules);
    assert_eq!(mu_out.findings.len(), 6, "findings: {:?}", mu_out.findings);
    assert!(
        mu_out
            .findings
            .iter()
            .all(|f| f.applicability == Some(Applicability::MaybeIncorrect)),
        "all 6 collective unused-import findings must downgrade to MaybeIncorrect: {:?}",
        mu_out.findings
    );
}

#[test]
fn last_import_use_removal_downgrades_nonzero_min_max_and_cstr_macro() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let mut fc_cstr = default_ctx_1_100();
    fc_cstr.known_deps = Some(Arc::new(BTreeSet::from(["cstr".to_string()])));
    let unused_imp_src = r#"
use core::num::NonZeroU32;
use core::primitive::u32;
use cstr::cstr;
pub fn f() -> (NonZeroU32, &'static core::ffi::CStr) {
(NonZeroU32::new(u32::MAX).unwrap(), cstr!("hi"))
}
"#;
    let ui_out = scan_file_default(unused_imp_src, &fc_cstr, &cat.ast_rules);
    let nz_hit = ui_out
        .findings
        .iter()
        .find(|f| f.rule_id == "nonzero-min-max")
        .expect("expected nonzero-min-max hit");
    assert_eq!(
        nz_hit.applicability,
        Some(Applicability::MaybeIncorrect),
        "removing last `use core::primitive::u32` use must downgrade: {nz_hit:?}"
    );
    let cstr_hit = ui_out
        .findings
        .iter()
        .find(|f| f.rule_id == "c-str-literals")
        .expect("expected c-str-literals hit");
    assert_eq!(
        cstr_hit.applicability,
        Some(Applicability::MaybeIncorrect),
        "removing last `use cstr::cstr` use must downgrade: {cstr_hit:?}"
    );
}

#[test]
fn cfg_test_only_import_usage_does_not_keep_outer_import_machine_applicable() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();

    let cfg_test_only = r#"
use std::task::Poll;
pub fn run(p: std::task::Poll<u32>) -> std::task::Poll<u32> {
let v = match p {
    Poll::Ready(x) => x,
    Poll::Pending => return Poll::Pending,
};
std::task::Poll::Ready(v)
}
#[cfg(test)]
mod tests {
use super::*;
fn t(p: Poll<u32>) -> Poll<u32> { p }
}
"#;
    let cto_out = scan_file_default(cfg_test_only, &fc, &cat.ast_rules);
    let cto_hit = cto_out
        .findings
        .iter()
        .find(|f| f.rule_id == "task-ready")
        .expect("expected task-ready hit");
    assert_eq!(
        cto_hit.applicability,
        Some(Applicability::MaybeIncorrect),
        "Poll usage inside #[cfg(test)] mod tests must NOT keep outer `use std::task::Poll` MachineApplicable: {cto_hit:?}"
    );

    let still_used_outside_cfg_test = r#"
use std::task::Poll;
pub fn run(p: Poll<u32>) -> Poll<u32> {
let v = match p {
    Poll::Ready(x) => x,
    Poll::Pending => return Poll::Pending,
};
Poll::Ready(v)
}
pub fn run2(p: Poll<u32>) -> Poll<u32> {
match p {
    Poll::Ready(x) => Poll::Ready(x),
    Poll::Pending => return Poll::Pending,
}
}
"#;
    let used_out = scan_file_default(still_used_outside_cfg_test, &fc, &cat.ast_rules);
    let used_hit = used_out
        .findings
        .iter()
        .find(|f| f.rule_id == "task-ready")
        .expect("expected task-ready hit when Poll remains used outside cfg(test)");
    assert_eq!(
        used_hit.applicability,
        Some(Applicability::MachineApplicable),
        "Poll still used outside #[cfg(test)] must keep task-ready MachineApplicable: {used_hit:?}"
    );
}

#[test]
fn expect_lint_attributes_downgrade_unsafe_and_unwrap_rules() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let expect_src = r#"
#[expect(unsafe_code)]
pub fn c() -> &'static std::ffi::CStr {
unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(b"ok\0") }
}
#[expect(clippy::unwrap_used)]
pub fn b(v: Box<i32>) -> core::ptr::NonNull<i32> {
core::ptr::NonNull::new(Box::into_raw(v)).unwrap()
}
"#;
    let exp_out = scan_file_default(expect_src, &fc, &cat.ast_rules);
    assert_eq!(
        exp_out.findings.len(),
        2,
        "findings: {:?}",
        exp_out.findings
    );
    assert!(
        exp_out
            .findings
            .iter()
            .all(|f| f.applicability == Some(Applicability::MaybeIncorrect)),
        "both #[expect] sites must downgrade to MaybeIncorrect: {:?}",
        exp_out.findings
    );
}

#[test]
fn edition_2024_expect_and_forbid_attributes_downgrade_unsafe_extern_and_attrs() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");

    let fc_185 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2021);
    let forbid_src = "#![forbid(unsafe_code)]\nextern \"C\" { pub fn abs(x: i32) -> i32; }\n";
    let forbid_out = scan_file_default(forbid_src, &fc_185, &cat.ast_rules);
    assert_eq!(forbid_out.findings.len(), 1);
    assert_eq!(
        forbid_out.findings[0].applicability,
        Some(Applicability::MaybeIncorrect)
    );

    let fc_198 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2021);
    let exp_2024_src = r#"
#[expect(unsafe_attr_outside_unsafe)]
#[no_mangle]
pub extern "C" fn sym_a() {}

#[expect(missing_unsafe_on_extern)]
extern "C" {
fn ext_a();
}
"#;
    let exp_out = scan_file_default(exp_2024_src, &fc_198, &cat.ast_rules);
    let attr_hit = exp_out
        .findings
        .iter()
        .find(|f| f.rule_id == "unsafe-attributes")
        .expect("expected unsafe-attributes hit");
    assert_eq!(attr_hit.applicability, Some(Applicability::MaybeIncorrect));
    let ext_hit = exp_out
        .findings
        .iter()
        .find(|f| f.rule_id == "unsafe-extern")
        .expect("expected unsafe-extern hit");
    assert_eq!(ext_hit.applicability, Some(Applicability::MaybeIncorrect));

    let crate_exp_src = r#"
#![expect(rust_2024_compatibility)]
#[no_mangle]
pub extern "C" fn sym_b() {}
extern "C" { fn ext_b(); }
"#;
    let cexp_out = scan_file_default(crate_exp_src, &fc_198, &cat.ast_rules);
    let crate_hits: Vec<_> = cexp_out
        .findings
        .iter()
        .filter(|f| matches!(f.rule_id.as_str(), "unsafe-attributes" | "unsafe-extern"))
        .collect();
    assert_eq!(
        crate_hits.len(),
        2,
        "expected both unsafe-attributes and unsafe-extern under rust_2024_compatibility: {crate_hits:?}"
    );
    for hit in crate_hits {
        assert_eq!(
            hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "crate-level rust_2024_compatibility expect must downgrade: {hit:?}"
        );
    }
}

#[test]
fn cfg_attr_allow_records_clippy_lints_only_for_true_predicate() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let cfg_false_allow = r#"
use std::time::Duration;
#[cfg_attr(false, allow(clippy::duration_suboptimal_units))]
pub fn f() -> Duration { Duration::from_secs(60) }
#[cfg_attr(any(), allow(clippy::duration_suboptimal_units))]
pub fn g() -> Duration { Duration::from_secs(120) }
#[cfg_attr(true, allow(clippy::duration_suboptimal_units))]
pub fn h() -> Duration { Duration::from_secs(180) }
"#;
    let cfa_out = scan_file_default(cfg_false_allow, &fc, &cat.ast_rules);
    let dur_hits: Vec<_> = cfa_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "duration-units")
        .collect();
    assert_eq!(
        dur_hits.len(),
        3,
        "all 3 sites emit findings, with only h() carrying allowed_clippy_lints: {dur_hits:?}"
    );
    assert!(
        dur_hits[0].allowed_clippy_lints.is_empty(),
        "cfg_attr(false, allow(...)) must not record allowed clippy lint: {:?}",
        dur_hits[0]
    );
    assert!(
        dur_hits[1].allowed_clippy_lints.is_empty(),
        "cfg_attr(any(), allow(...)) must not record allowed clippy lint: {:?}",
        dur_hits[1]
    );
    assert!(
        dur_hits[2]
            .allowed_clippy_lints
            .contains("clippy::duration_suboptimal_units"),
        "cfg_attr(true, allow(...)) must record allowed clippy lint: {:?}",
        dur_hits[2]
    );
}

#[test]
fn task_ready_unit_and_wildcard_arms_stay_maybe_incorrect() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let ready_src = r#"
use core::task::Poll;
fn generic_poll<T: Default>() -> Poll<T> { Poll::Ready(T::default()) }
pub fn f(p: Poll<&mut ()>, q: Poll<String>) -> Poll<()> {
match generic_poll() {
    Poll::Ready(()) => {}
    Poll::Pending => return Poll::Pending,
}
match p {
    Poll::Ready(()) => {}
    Poll::Pending => return Poll::Pending,
}
drop(p);
match q {
    Poll::Ready(_) => {}
    Poll::Pending => return Poll::Pending,
}
Poll::Ready(())
}
"#;
    let ready_out = scan_file_default(ready_src, &fc, &cat.ast_rules);
    let ready_hits: Vec<_> = ready_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "task-ready")
        .collect();
    assert_eq!(
        ready_hits.len(),
        3,
        "expected 3 task-ready hits: {ready_hits:?}"
    );
    for hit in &ready_hits {
        assert_eq!(
            hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "Poll::Ready(()) / Poll::Ready(_) must stay MaybeIncorrect: {hit:?}"
        );
    }
    assert!(
        ready_hits[2]
            .check_condition
            .as_deref()
            .is_some_and(|c| !c.contains("bind with `let _ =") && c.contains("does not move")),
        "wildcard check note must not advise `let _ =`: {:?}",
        ready_hits[2].check_condition
    );
}

#[test]
fn host_unsafe_block_around_allowlisted_macro_downgrades_with_unused_unsafe_note() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let host_unsafe_src = r#"
unsafe fn other_unsafe() {}
pub fn f(b: Box<u8>) {
unsafe {
    core::assert_eq!(
        core::ffi::CStr::from_bytes_with_nul_unchecked(b"hi\0"),
        c"hi"
    );
}
unsafe {
    core::assert_eq!(
        core::ffi::CStr::from_bytes_with_nul_unchecked(b"ok\0"),
        c"ok"
    );
    other_unsafe();
}
unsafe {
    core::assert_eq!(
        core::ptr::NonNull::new_unchecked(Box::into_raw(b)).is_aligned(),
        true
    );
}
}
"#;
    let hu_out = scan_file_default(host_unsafe_src, &fc, &cat.ast_rules);
    let cstr_hu: Vec<_> = hu_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "c-str-literals")
        .collect();
    assert_eq!(
        cstr_hu.len(),
        2,
        "both c-str-literals sites should be reported"
    );
    assert_eq!(cstr_hu[0].suggested_replacement.as_deref(), Some("c\"hi\""));
    assert_eq!(cstr_hu[1].suggested_replacement.as_deref(), Some("c\"ok\""));
    for hit in &cstr_hu {
        assert_eq!(hit.applicability, Some(Applicability::MaybeIncorrect));
        assert!(
            hit.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("unused_unsafe")),
            "expected unused_unsafe note: {hit:?}"
        );
    }
    let box_hu = hu_out
        .findings
        .iter()
        .find(|f| f.rule_id == "box-into-non-null")
        .expect("expected box-into-non-null hit");
    assert_eq!(box_hu.applicability, Some(Applicability::MaybeIncorrect));
    assert!(
        box_hu
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("unused_unsafe")),
        "expected unused_unsafe note: {box_hu:?}"
    );
}

#[test]
fn shadowed_outer_macro_downgrades_nested_allowlisted_macro_finding() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let nested_shadow_src = r#"
mod shadow {
#[macro_export]
macro_rules! assert_eq { ($e:expr) => { 1u8 }; }
pub use assert_eq;
}
use shadow as core;
use std::time::Duration;
pub fn f() -> u8 {
core::assert_eq!(std::vec![Duration::from_secs(60)])
}
"#;
    let ns_out = scan_file_default(nested_shadow_src, &fc, &cat.ast_rules);
    let ns_hit = ns_out
        .findings
        .iter()
        .find(|f| f.rule_id == "duration-units")
        .expect("expected duration-units finding");
    assert_eq!(
        ns_hit.applicability,
        Some(Applicability::MaybeIncorrect),
        "shadowed outer core::assert_eq! must downgrade inner std::vec! finding: {ns_hit:?}"
    );
}

#[test]
fn glob_import_forces_root_qualification_and_downgrades_macro_args() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let glob_src = r#"
mod fake {
pub mod core { pub mod ffi { pub type c_int = i64; } }
pub mod std {
    pub mod hash {}
    #[macro_export]
    macro_rules! vec { ($($t:tt)*) => { 0u8 }; }
    pub use vec;
}
}
pub mod m {
use super::fake::*;
pub type Wire = ::std::os::raw::c_int;
pub type Hasher = ::std::collections::hash_map::DefaultHasher;
pub fn mac() {
    let _ = std::vec![::std::time::Duration::from_secs(60)];
}
}
"#;
    let glob_out = scan_file_default(glob_src, &fc, &cat.ast_rules);
    let ffi_hit = glob_out
        .findings
        .iter()
        .find(|f| f.rule_id == "core-ffi-c-types")
        .expect("expected core-ffi-c-types finding");
    assert_eq!(
        ffi_hit.suggested_replacement.as_deref(),
        Some("::core::ffi"),
        "glob import must force leading `::core::ffi` to prevent ABI corruption: {ffi_hit:?}"
    );
    let hash_hit = glob_out
        .findings
        .iter()
        .find(|f| f.rule_id == "std-hash-exports")
        .expect("expected std-hash-exports finding");
    assert_eq!(
        hash_hit.suggested_replacement.as_deref(),
        Some("::std::hash"),
        "glob import must force leading `::std::hash`: {hash_hit:?}"
    );
    let mac_hit = glob_out
        .findings
        .iter()
        .find(|f| f.rule_id == "duration-units")
        .expect("expected duration-units finding inside std::vec!");
    assert_eq!(
        mac_hit.applicability,
        Some(Applicability::MaybeIncorrect),
        "glob import must downgrade std::vec! from MachineApplicable: {mac_hit:?}"
    );
}

#[test]
fn no_implicit_prelude_forces_leading_colons_on_root_paths() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
    let nip_src = r#"
#![no_implicit_prelude]
pub type Wire = ::std::os::raw::c_int;
pub type Hasher = ::std::collections::hash_map::DefaultHasher;
pub fn exists(p: &::std::path::Path) -> ::core::result::Result<bool, ::std::io::Error> {
::std::path::Path::try_exists(p)
}
"#;
    let nip_out = scan_file_default(nip_src, &fc, &cat.ast_rules);
    let nip_ffi = nip_out
        .findings
        .iter()
        .find(|f| f.rule_id == "core-ffi-c-types")
        .expect("expected core-ffi-c-types under no_implicit_prelude");
    assert_eq!(
        nip_ffi.suggested_replacement.as_deref(),
        Some("::core::ffi")
    );
    let nip_hash = nip_out
        .findings
        .iter()
        .find(|f| f.rule_id == "std-hash-exports")
        .expect("expected std-hash-exports under no_implicit_prelude");
    assert_eq!(
        nip_hash.suggested_replacement.as_deref(),
        Some("::std::hash")
    );
}
