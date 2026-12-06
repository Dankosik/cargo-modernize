use super::*;
use crate::catalog::CatalogBundle;
use crate::engine::scan_file_default;
use crate::inventory::RustMinorVersion;
use crate::rule::Applicability;

#[test]
fn cfg_boolean_literals_matches_all_and_any() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = cat
        .ast_rules
        .iter()
        .find(|r| r.id() == "cfg-boolean-literals")
        .expect("cfg-boolean-literals rule exists");
    let src = "#[cfg(all())]\npub fn a() {}\n#[cfg(any())]\npub fn b() {}\n#[cfg(/* keep */ any())]\npub fn c() {}\n";
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
    assert_eq!(out.findings.len(), 3, "findings: {:?}", out.findings);
    assert_eq!(
        out.findings[0].suggested_replacement.as_deref(),
        Some("#[cfg(true)]")
    );
    assert_eq!(
        out.findings[0].applicability,
        Some(crate::rule::Applicability::MachineApplicable),
        "clean #[cfg(all())] must be MachineApplicable, not HasPlaceholders"
    );
    assert_eq!(
        out.findings[1].suggested_replacement.as_deref(),
        Some("#[cfg(false)]")
    );
    assert_eq!(
        out.findings[1].applicability,
        Some(crate::rule::Applicability::MachineApplicable),
        "clean #[cfg(any())] must be MachineApplicable, not HasPlaceholders"
    );
    assert_eq!(
        out.findings[2].suggested_replacement.as_deref(),
        Some("#[cfg(false)]")
    );
    assert_eq!(
        out.findings[2].applicability,
        Some(crate::rule::Applicability::MaybeIncorrect),
        "comment inside #[cfg(/* keep */ any())] must downgrade to MaybeIncorrect"
    );
}

#[test]
fn nested_macro_fragments_use_relative_slice_without_panicking() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let src = r#"
use std::collections::BTreeMap;
pub fn demo(map: &BTreeMap<u32, Vec<&str>>) {
let key = 1u32;
let g = "const_foo";
let _stripped = g.strip_prefix("const_").unwrap_or(g);
assert_eq!(map[&key], vec!["INTEGER_SIGN_CAST", "INT_MIDPOINT"]);
}
"#;
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let out = scan_file_default(src, &fc, &cat.ast_rules);
    assert!(out.findings.iter().any(|f| f.rule_id == "trim-affix"));
}

#[test]
fn supersedes_resolves_task_ready_over_let_else_and_local_key_over_cell_update() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    let poll_src = r#"
use core::task::Poll;
pub fn poll_step(res: Poll<u32>) -> Poll<u32> {
let val = match res {
    Poll::Pending => return Poll::Pending,
    Poll::Ready(val) => val,
};
Poll::Ready(val + 1)
}
"#;
    let poll_out = scan_file_default(poll_src, &fc, &cat.ast_rules);
    let poll_ids: Vec<&str> = poll_out
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        poll_ids,
        vec!["task-ready"],
        "task-ready must supersede let-else on `let x = match ... {{ Poll::Pending => return Poll::Pending, Poll::Ready(x) => x }}`"
    );

    let tls_src = r#"
use std::cell::Cell;
fn inc(x: usize) -> usize { x + 1 }
thread_local! { static COUNT: Cell<usize> = const { Cell::new(0) }; }
pub fn bump() {
COUNT.with(|c| c.set(inc(c.get())));
}
"#;
    let tls_out = scan_file_default(tls_src, &fc, &cat.ast_rules);
    let tls_ids: Vec<&str> = tls_out
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        tls_ids,
        vec!["local-key-cell-update"],
        "local-key-cell-update must supersede inner cell-update"
    );
}

#[test]
fn edition_gates_protect_c_str_literals_and_async_guidelines() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = cat
        .ast_rules
        .iter()
        .find(|r| r.id() == "c-str-literals")
        .expect("c-str-literals rule exists");
    let src = r#"
use core::ffi::CStr;
pub fn f() -> &'static CStr {
CStr::from_bytes_with_nul(b"hello\0").unwrap()
}
"#;
    for (ed, expected_hits) in [
        (RustEdition::Edition2015, 0usize),
        (RustEdition::Edition2018, 0usize),
        (RustEdition::Edition2021, 1usize),
        (RustEdition::Edition2024, 1usize),
    ] {
        let fc = FileContext::default_for_tests(RustMinorVersion::new(1, 100), ed);
        let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
        assert_eq!(
            out.findings.len(),
            expected_hits,
            "c-str-literals edition gate mismatch for edition {ed}: {:?}",
            out.findings
        );
    }

    let ed2018_rows = crate::guidelines::list_guidelines(
        cat,
        &crate::guidelines::GuidelinesFilter {
            msrv: Some(RustMinorVersion::new(1, 100)),
            edition: Some(RustEdition::Edition2018),
            ..Default::default()
        },
    );
    assert!(
        !ed2018_rows.iter().any(|r| r.id == "c-str-literals"),
        "c-str-literals must be excluded for edition 2018 guidelines"
    );
    assert!(
        ed2018_rows.iter().any(|r| r.id == "async-fn-in-trait"),
        "async-fn-in-trait must be included for edition 2018 guidelines"
    );

    let ed2015_rows = crate::guidelines::list_guidelines(
        cat,
        &crate::guidelines::GuidelinesFilter {
            msrv: Some(RustMinorVersion::new(1, 100)),
            edition: Some(RustEdition::Edition2015),
            ..Default::default()
        },
    );
    assert!(
        !ed2015_rows
            .iter()
            .any(|r| matches!(r.id.as_str(), "async-fn-in-trait" | "async-closure")),
        "async guidelines must be excluded for edition 2015"
    );
}

#[test]
fn std_lazy_lock_oncelock_positive_and_negative_edge_cases() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = cat
        .ast_rules
        .iter()
        .find(|r| r.id() == "std-lazy-lock")
        .expect("std-lazy-lock rule exists");
    let fc = FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2024);

    let src = r#"
use std::sync::OnceLock;

static GOOD_MOD: OnceLock<String> = OnceLock::new();
pub fn read_good() -> &'static str {
GOOD_MOD.get_or_init(|| String::from("ok")).as_str()
}

pub fn read_good_local() -> &'static str {
static GOOD_LOCAL: OnceLock<String> = OnceLock::new();
GOOD_LOCAL.get_or_init(String::new).as_str()
}

pub struct S {
tag: &'static str,
}
impl S {
pub fn bad_self(&self) -> &'static str {
    static BAD_SELF: OnceLock<String> = OnceLock::new();
    BAD_SELF.get_or_init(|| self.tag.to_string()).as_str()
}
}

pub fn bad_fmt_capture(label: &str) -> &'static str {
static BAD_FMT: OnceLock<String> = OnceLock::new();
BAD_FMT.get_or_init(|| format!("prefix-{label}")).as_str()
}

pub fn bad_macro_capture(x: usize) -> &'static str {
static BAD_MACRO: OnceLock<String> = OnceLock::new();
BAD_MACRO.get_or_init(|| vec![x].len().to_string()).as_str()
}

static BAD_FALLIBLE: OnceLock<String> = OnceLock::new();
pub fn read_fallible() -> Result<&'static String, ()> {
BAD_FALLIBLE.get_or_try_init(|| Ok(String::new()))
}
"#;
    let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
    let lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
    assert_eq!(
        lines,
        vec![4, 10],
        "expected hits only on GOOD_MOD (line 4) and GOOD_LOCAL (line 10), got: {:?}",
        out.findings
    );
    assert!(
        out.findings
            .iter()
            .all(|f| f.suggested_replacement.is_none()),
        "OnceLock -> LazyLock must remain diagnostic-only"
    );
}

#[test]
fn std_lazy_lock_rejects_shadowing_generics_out_of_line_mod_and_qualified_refs() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = cat
        .ast_rules
        .iter()
        .find(|r| r.id() == "std-lazy-lock")
        .expect("std-lazy-lock rule exists");
    let fc = FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2024);

    // Out-of-line child module may access private module static via `super::X`.
    let out_of_line_src = r#"
use std::sync::OnceLock;
mod child;
static MOD_LOCK: OnceLock<u32> = OnceLock::new();
pub fn read() -> &'static u32 {
MOD_LOCK.get_or_init(|| 1)
}
"#;
    let out1 = scan_file_default(out_of_line_src, &fc, std::slice::from_ref(rule));
    assert!(
        out1.findings.is_empty(),
        "out-of-line child module must prevent module-level OnceLock hit: {:?}",
        out1.findings
    );

    // Shadowing, block leaks, qualified `super::X`, nested static shadowing, struct shorthand, and generics.
    let src = r#"
use std::sync::OnceLock;

static QUAL_X: OnceLock<u32> = OnceLock::new();
mod sub {
pub fn init() {
    let _ = super::QUAL_X.set(42);
}
}
pub fn use_qual() -> &'static u32 {
QUAL_X.get_or_init(|| 1)
}

static OUTER_SHADOWED: OnceLock<u32> = OnceLock::new();
pub fn inner_shadows_outer() -> &'static u32 {
static OUTER_SHADOWED: OnceLock<u32> = OnceLock::new();
OUTER_SHADOWED.get_or_init(|| 9)
}

pub struct Pair { x: u32 }

pub fn bad_captures<T: Default, const N: usize>(x: u32) -> u32 {
static SELF_SHADOW: OnceLock<u32> = OnceLock::new();
let a = *SELF_SHADOW.get_or_init(|| {
    let x = x + 1;
    x
});
static BLOCK_LEAK: OnceLock<u32> = OnceLock::new();
let b = *BLOCK_LEAK.get_or_init(|| {
    {
        let x = 1;
        let _ = x;
    }
    x
});
static SHORTHAND: OnceLock<Pair> = OnceLock::new();
let c = SHORTHAND.get_or_init(|| Pair { x }).x;
static GEN_TYPE: OnceLock<usize> = OnceLock::new();
let d = *GEN_TYPE.get_or_init(|| core::mem::size_of::<T>());
static GEN_CONST: OnceLock<usize> = OnceLock::new();
let e = *GEN_CONST.get_or_init(|| N + 1);
static GEN_FN_PATH: OnceLock<usize> = OnceLock::new();
let f = *GEN_FN_PATH.get_or_init(core::mem::size_of::<T>);
a + b + c + d as u32 + e as u32 + f as u32
}

pub struct Gen<T>(core::marker::PhantomData<T>);
impl<T> Gen<T> {
pub fn bad_self_ty() -> usize {
    static GEN_SELF: OnceLock<usize> = OnceLock::new();
    *GEN_SELF.get_or_init(|| core::mem::size_of::<Self>())
}
}
"#;
    let out2 = scan_file_default(src, &fc, std::slice::from_ref(rule));
    let lines: Vec<usize> = out2.findings.iter().map(|f| f.start.line).collect();
    assert_eq!(
        lines,
        vec![16],
        "only the inner `static OUTER_SHADOWED` on line 16 should fire, got: {:?}",
        out2.findings
    );
}

#[test]
fn outer_attributes_are_preserved_by_trim_affix_result_flatten_and_task_ready() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rules: Vec<_> = cat
        .ast_rules
        .iter()
        .filter(|r| matches!(r.id(), "trim-affix" | "result-flatten" | "task-ready"))
        .cloned()
        .collect();
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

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
fn std_lazy_lock_rejects_nongeneric_impl_self_record_expr_owner_shadow_and_local_items() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = cat
        .ast_rules
        .iter()
        .find(|r| r.id() == "std-lazy-lock")
        .expect("std-lazy-lock rule exists");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    let src = r#"
use std::sync::OnceLock;

pub struct Plain {
pub x: i32,
}

impl Plain {
fn make() -> i32 { 1 }

pub fn bad_self_record() -> &'static Self {
    static S1: OnceLock<Plain> = OnceLock::new();
    S1.get_or_init(|| Self { x: 1 })
}

pub fn bad_self_assoc_fn() -> &'static i32 {
    static S2: OnceLock<i32> = OnceLock::new();
    S2.get_or_init(|| Self::make())
}

pub fn ok_nested_impl_self() -> &'static i32 {
    static OK_NESTED: OnceLock<i32> = OnceLock::new();
    OK_NESTED.get_or_init(|| {
        struct Inner(i32);
        impl Inner {
            fn v() -> Self { Self(1) }
        }
        Inner::v().0
    })
}
}

pub fn bad_owner_scope_let_shadow(other: &OnceLock<i32>) -> i32 {
static S3: OnceLock<i32> = OnceLock::new();
#[allow(non_snake_case)]
let S3 = other;
*S3.get_or_init(|| 1)
}

static S4: OnceLock<i32> = OnceLock::new();
#[allow(non_snake_case)]
pub fn bad_param_shadow(S4: &OnceLock<i32>) -> i32 {
*S4.get_or_init(|| 1)
}

static S5: OnceLock<i32> = OnceLock::new();
pub fn bad_local_fn_item() -> i32 {
fn local_make() -> i32 { 42 }
*S5.get_or_init(|| local_make())
}

static S6: OnceLock<i32> = OnceLock::new();
pub fn bad_local_struct_item() -> i32 {
struct LocalHelper;
impl LocalHelper {
    fn val() -> i32 { 7 }
}
*S6.get_or_init(|| LocalHelper::val())
}
"#;
    let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
    let matched_texts: Vec<&str> = out
        .findings
        .iter()
        .map(|f| &src[f.byte_range.clone()])
        .collect();
    assert_eq!(
        matched_texts.len(),
        1,
        "only OK_NESTED should fire; got: {matched_texts:?}"
    );
    assert!(
        matched_texts[0].contains("OK_NESTED"),
        "expected OK_NESTED, got: {:?}",
        matched_texts[0]
    );
}

#[test]
fn iter_repeat_n_and_nonzero_rules_preserve_outer_attrs_comments_and_iterator_count() {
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
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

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
    // `_b` (`it.count()`) must NOT fire because `Iterator::count` consumes/mutates `it`.
    assert_eq!(
        out.findings.len(),
        5,
        "expected 5 findings (_a, _c, _d, _e, _f), got: {:?}",
        out.findings
    );
    assert_eq!(
        out.findings[0].suggested_replacement.as_deref(),
        Some("std::iter::repeat_n(v, n)")
    );
    assert_eq!(
        out.findings[0].applicability,
        Some(crate::rule::Applicability::MaybeIncorrect),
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
fn has_dependency_gates_crate_extensions_and_nested_offset_of_msrv() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let src = r##"
use is_terminal::IsTerminal;
use std::io::stdout;

lazy_static::lazy_static! {
static ref RE: u32 = 1;
}

pub struct Header {
pub tag: u8,
pub inner: Inner,
}
pub struct Inner {
pub len: usize,
}

pub fn crate_calls(res: Result<i32, i32>, f: &std::fs::File) -> (bool, usize, &'static core::ffi::CStr) {
assert_matches::assert_matches!(res, Ok(_));
let term = is_terminal::IsTerminal::is_terminal(&stdout());
let _ = fs2::FileExt::lock_exclusive(f);
let _ = fd_lock::RwLock::new(f);
let off = memoffset::offset_of!(Header, inner.len);
let c = cstr::cstr!(r#"hi "there""#);
let _ = stdout().is_terminal();
(term, off, c)
}
"##;
    // Empty dependency set: none of the external-crate detectors may fire.
    let mut fc_none =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc_none.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::new()));
    let out_none = scan_file_default(src, &fc_none, &cat.ast_rules);
    assert!(
        out_none.findings.is_empty(),
        "expected zero findings without declared crate deps, got: {:?}",
        out_none.findings
    );

    // With `memoffset` at MSRV 1.81: nested `inner.len` must stay silent until 1.82.
    let mut fc_181 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 81), RustEdition::Edition2024);
    fc_181.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
        "memoffset".to_string(),
    ])));
    let out_181 = scan_file_default(src, &fc_181, &cat.ast_rules);
    assert!(
        !out_181
            .findings
            .iter()
            .any(|f| f.rule_id == "offset-of-macro"),
        "nested `offset_of!` must not fire below MSRV 1.82"
    );

    // Full dependencies at MSRV 1.100: every gated rule fires cleanly.
    let mut fc_all =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc_all.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
        "lazy_static".to_string(),
        "is_terminal".to_string(),
        "cstr".to_string(),
        "assert_matches".to_string(),
        "fs2".to_string(),
        "fd_lock".to_string(),
        "memoffset".to_string(),
    ])));
    let out_all = scan_file_default(src, &fc_all, &cat.ast_rules);
    let ids: Vec<&str> = out_all
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in [
        "std-lazy-lock",
        "std-is-terminal",
        "c-str-literals",
        "assert-matches",
        "std-fs-file-lock",
        "offset-of-macro",
    ] {
        assert!(ids.contains(&expected), "missing `{expected}` in {ids:?}");
    }
    let cstr_finding = out_all
        .findings
        .iter()
        .find(|f| f.rule_id == "c-str-literals")
        .unwrap();
    assert_eq!(
        cstr_finding.suggested_replacement.as_deref(),
        Some("cr#\"hi \"there\"\"#")
    );
}

#[test]
fn generic_nonzero_msrv_let_chains_drop_order_and_raw_ref_op_precedence() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");

    // 1. Generic `NonZero::<u32>` is gated on 1.79+ (silent at 1.78, fires at 1.79).
    let nz_src = r#"
use core::num::{NonZero, NonZeroU32};
pub fn f() -> (NonZeroU32, NonZero<u32>) {
(NonZeroU32::new(1).unwrap(), NonZero::<u32>::new(1).unwrap())
}
"#;
    let fc_178 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 78), RustEdition::Edition2021);
    let out_178 = scan_file_default(nz_src, &fc_178, &cat.ast_rules);
    assert_eq!(out_178.findings.len(), 1);
    assert_eq!(
        out_178.findings[0].suggested_replacement.as_deref(),
        Some("NonZeroU32::MIN")
    );

    let fc_179 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 79), RustEdition::Edition2021);
    let out_179 = scan_file_default(nz_src, &fc_179, &cat.ast_rules);
    assert_eq!(out_179.findings.len(), 2);
    assert_eq!(
        out_179.findings[1].suggested_replacement.as_deref(),
        Some("NonZero::<u32>::MIN")
    );

    // 2. `let-chains` rejects lock guards in outer boolean cond and marks clean bool outer as MaybeIncorrect.
    let lc_src = r#"
use std::sync::Mutex;
pub fn lc(flag: bool, a: Option<i32>, mu: &Mutex<Option<i32>>) {
if flag {
    if let Some(x) = a {
        let _ = x;
    }
}
if mu.lock().unwrap().is_some() {
    if let Ok(g) = mu.try_lock() {
        let _ = *g;
    }
}
}
"#;
    let fc_lc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2024);
    let out_lc = scan_file_default(lc_src, &fc_lc, &cat.ast_rules);
    assert_eq!(
        out_lc.findings.len(),
        1,
        "expected only safe `flag` let-chain: {:?}",
        out_lc.findings
    );
    assert_eq!(out_lc.findings[0].rule_id, "let-chains");
    assert_eq!(
        out_lc.findings[0].applicability,
        Some(crate::rule::Applicability::MaybeIncorrect)
    );
    assert!(
        out_lc.findings[0]
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("drop order"))
    );

    // 3. `raw-ref-op` parenthesizes postfix receivers and works in `const fn`.
    let raw_src = r#"
use core::ptr::addr_of;
pub const fn p(x: &u32) -> *const i32 {
addr_of!(*x).cast::<i32>()
}
"#;
    let fc_182 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 82), RustEdition::Edition2021);
    let out_raw = scan_file_default(raw_src, &fc_182, &cat.ast_rules);
    assert_eq!(out_raw.findings.len(), 1);
    assert_eq!(out_raw.findings[0].rule_id, "raw-ref-op");
    assert_eq!(
        out_raw.findings[0].suggested_replacement.as_deref(),
        Some("(&raw const *x)")
    );
}

#[test]
fn filter_ident_table_fits_in_bitset_and_method_call_dispatch_covers_specs() {
    let tbl = filter_ident_table();
    assert!(
        tbl.len() <= 512,
        "filter_ident_table grew to {} entries, exceeding 512-bit ident_bits capacity",
        tbl.len()
    );
    for spec in all_rule_specs() {
        let cf = compiled_detector_filter(spec);
        assert_eq!(
            cf,
            CompiledDetectorFilter::compile(&spec.filter),
            "compiled_detector_filter mismatch for `{}`",
            spec.id
        );
    }
    assert!(method_call_names_for_rule("unknown-future-rule").is_empty());
    assert_eq!(method_call_names_for_rule("vec-from-fn"), &["collect"]);
    assert_eq!(method_call_names_for_rule("arc-into-inner"), &["ok"]);
}

#[test]
fn round2_outer_attributes_preserved_across_rules() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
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
fn round2_nostd_tier_and_const_metadata_invariants() {
    use crate::context::EnvTier;
    use crate::inventory::CrateTier;
    use crate::rule::{RuleDefault, VerifiedBy};

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let meta = |id: &str| {
        cat.entries
            .iter()
            .find(|m| m.id == id)
            .unwrap_or_else(|| panic!("missing passport `{id}`"))
    };

    // 1. `lang`/`note`/`edition`-only passports without `const = true` must NOT derive `const_allowed = true`.
    for id in [
        "async-fn-in-trait",
        "async-closure",
        "newly-unsafe-env-functions",
        "intoiterator-box-slice",
        "build-script-cargo-directives",
        "build-script-cargo-error",
        "cargo-check-cfg",
        "cargo-lints-unused-deps",
        "cargo-min-publish-age",
        "split-at-checked",
        "strict-provenance",
        "int-format-into",
        "slice-first-last-chunk",
    ] {
        assert!(
            !meta(id).const_allowed,
            "`{id}` must have `const_allowed == false`"
        );
    }

    // 2. Const-valid lang/edition/lib passports must have `const_allowed == true`.
    for id in [
        "never-type",
        "offset-of-macro",
        "let-chains",
        "let-else",
        "c-str-literals",
        "ptr-from-ref",
        "waker-noop",
        "exclusive-range-pattern",
        "trait-upcasting",
        "const-mut-refs-and-stdlib",
        "associated-type-bounds",
        "unsafe-attributes",
        "unsafe-extern",
        "precise-capturing",
        "expect-lint-attr",
        "if-let-guard",
        "cfg-boolean-literals",
        "generic-arg-infer",
        "static-mut-references",
        "gen-keyword-reservation",
    ] {
        assert!(
            meta(id).const_allowed,
            "`{id}` must have `const_allowed == true`"
        );
    }

    // 3. `crate_tier` and `default` metadata checks.
    for id in [
        "cfg-select",
        "trim-affix",
        "size-of-prelude",
        "core-range-copy",
        "allocator-api",
        "ptr-from-ref",
        "waker-noop",
        "slice-first-last-chunk",
        "exclusive-range-pattern",
    ] {
        assert_eq!(meta(id).crate_tier, CrateTier::Core, "`{id}` tier");
    }
    for id in [
        "intoiterator-box-slice",
        "arc-into-inner",
        "new-zeroed-uninit-alloc",
        "vec-push-mut",
    ] {
        assert_eq!(meta(id).crate_tier, CrateTier::Alloc, "`{id}` tier");
    }
    for id in [
        "newly-unsafe-env-functions",
        "std-fs-set-times",
        "rwlock-downgrade",
    ] {
        assert_eq!(meta(id).crate_tier, CrateTier::Std, "`{id}` tier");
    }
    assert_eq!(meta("result-option-inspect").default, RuleDefault::Off);
    assert_eq!(meta("pin-macro").verified_by, Some(VerifiedBy::Build));
    assert_eq!(
        meta("uint-bit-width").verified_by,
        Some(VerifiedBy::Reading)
    );
    assert_eq!(
        meta("int-lowest-highest-one").verified_by,
        Some(VerifiedBy::Reading)
    );

    // 4. Core-tier rules actually fire under `#![no_std]` (`EnvTier::NoStd { alloc: false }`).
    let nostd_src = r#"
#![no_std]
use core::task::Waker;

cfg_if::cfg_if! {
if #[cfg(unix)] { pub const A: usize = 1; } else { pub const A: usize = 2; }
}
pub const OFF: usize = memoffset::offset_of!(Pair, b);
pub struct Pair { pub a: u8, pub b: u32 }
pub const W: &Waker = futures_task::noop_waker_ref();
pub const fn ptr_const(x: &u32) -> *const u32 { &*x as *const _ }
pub fn runtime(s: &str) -> (&str, usize) {
(s.strip_prefix("x").unwrap_or(s), core::mem::size_of::<u32>())
}
"#;
    let mut fc_nostd =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc_nostd.env_tier = EnvTier::NoStd { alloc: false };
    let out_nostd = scan_file_default(nostd_src, &fc_nostd, &cat.ast_rules);
    let nostd_ids: Vec<&str> = out_nostd
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in [
        "cfg-select",
        "offset-of-macro",
        "waker-noop",
        "ptr-from-ref",
        "trim-affix",
        "size-of-prelude",
    ] {
        assert!(
            nostd_ids.contains(&expected),
            "`{expected}` failed to fire under `#![no_std]`: got {nostd_ids:?}"
        );
    }

    // 5. `ptr-from-ref` `&mut` in `const fn` requires MSRV >= 1.83 (`const_mut_refs`).
    let ptr_const_mut = "pub const fn pm(x: &mut u32) -> *mut u32 { &mut *x as *mut _ }\n";
    let fc_176 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 76), RustEdition::Edition2021);
    let out_176 = scan_file_default(ptr_const_mut, &fc_176, &cat.ast_rules);
    assert!(
        !out_176.findings.iter().any(|f| f.rule_id == "ptr-from-ref"),
        "`core::ptr::from_mut` in `const fn` must not fire below MSRV 1.83"
    );
    let fc_183 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 83), RustEdition::Edition2021);
    let out_183 = scan_file_default(ptr_const_mut, &fc_183, &cat.ast_rules);
    assert!(
        out_183.findings.iter().any(|f| f.rule_id == "ptr-from-ref"),
        "`core::ptr::from_mut` in `const fn` should fire at MSRV 1.83+"
    );

    // 6. `unsafe-extern` must still fire inside `const` blocks/items (`const = true`).
    let extern_in_const = "const _: () = { extern \"C\" { fn f(); } };\n";
    let out_extern = scan_file_default(extern_in_const, &fc_183, &cat.ast_rules);
    assert!(
        out_extern
            .findings
            .iter()
            .any(|f| f.rule_id == "unsafe-extern"),
        "`unsafe-extern` must fire inside const contexts"
    );
}

#[test]
fn round2_file_create_new_is_terminal_cstr_oncelock_and_waker_noop() {
    use crate::rule::Applicability;

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    // 1. `file-create-new`: `.read(true).write(true).create_new(true)` is MachineApplicable;
    //    write-only `.write(true).create_new(true)` is downgraded to MaybeIncorrect with O_WRONLY note.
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

    // 2. `std-is-terminal`: both `atty::is` (Windows FILE_TYPE_PIPE/msys- divergence) and `is_terminal::IsTerminal` (sealed) are MaybeIncorrect.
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

    // 3. `c-str-literals`: `#[macro_use]` `cstr!(b"...")` / `cstr!(br#"..."#)` and `.expect(dynamic)` rejection.
    let cstr_src = r##"
#[macro_use]
extern crate cstr;
use core::ffi::CStr;
fn dyn_msg() -> &'static str { "msg" }
pub fn c() -> (&'static CStr, &'static CStr, &'static CStr) {
let a = cstr!(b"hello");
let b = cstr!(br#"hi "q""#);
let neg = CStr::from_bytes_with_nul(b"ok\0").expect(dyn_msg());
(a, b, neg)
}
"##;
    let cstr_out = scan_file_default(cstr_src, &fc, &cat.ast_rules);
    let cstr_repls: Vec<Option<&str>> = cstr_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "c-str-literals")
        .map(|f| f.suggested_replacement.as_deref())
        .collect();
    assert_eq!(
        cstr_repls,
        vec![Some("c\"hello\""), Some("cr#\"hi \"q\"\"#")]
    );

    // 4. `std-once-lock`: `OnceCell::with_value(...)` fires in both sync and unsync.
    let oc_src = r#"
pub fn oc() {
let _a = once_cell::sync::OnceCell::with_value(1u32);
let _b = once_cell::unsync::OnceCell::with_value(2u32);
}
"#;
    let oc_out = scan_file_default(oc_src, &fc, &cat.ast_rules);
    assert_eq!(
        oc_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "std-once-lock")
            .count(),
        2
    );

    // 5. `waker-noop`: dependency gate + const gate (`noop_waker_ref` ok, owned `noop_waker` not const).
    let waker_src = r#"
use core::task::Waker;
pub const W1: &Waker = futures_task::noop_waker_ref();
pub const W2: Waker = futures_task::noop_waker();
pub fn w() -> Waker { futures::task::noop_waker() }
"#;
    let mut fc_no_deps = fc.clone();
    fc_no_deps.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::new()));
    let out_no_deps = scan_file_default(waker_src, &fc_no_deps, &cat.ast_rules);
    assert!(
        !out_no_deps
            .findings
            .iter()
            .any(|f| f.rule_id == "waker-noop"),
        "`waker-noop` must stay silent without futures dependency"
    );
    let mut fc_with_dep = fc.clone();
    fc_with_dep.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
        "futures-task".to_string(),
    ])));
    let out_with_dep = scan_file_default(waker_src, &fc_with_dep, &cat.ast_rules);
    let waker_repls: Vec<Option<&str>> = out_with_dep
        .findings
        .iter()
        .filter(|f| f.rule_id == "waker-noop")
        .map(|f| f.suggested_replacement.as_deref())
        .collect();
    assert_eq!(
        waker_repls,
        vec![
            Some("core::task::Waker::noop()"),
            Some("core::task::Waker::noop().clone()"),
        ],
        "expected const `noop_waker_ref()` and runtime `noop_waker()` only (skipping const `noop_waker()`)"
    );
}

#[test]
fn v033_audit_soundness_and_precision_regressions() {
    use crate::rule::Applicability;

    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    // 1. `nonzero-min-max`: renamed signed type (`NonZeroI8 as NonZeroU8`) and local `mod core`
    //    must NEVER trigger silent value corruption (`1 -> -128`, `7 -> 255`).
    let nz_src = r#"
mod case_a {
use std::num::NonZeroI8 as NonZeroU8;
pub const V: i8 = NonZeroU8::new(1).unwrap().get();
}
mod case_b {
use std::num::NonZeroU8;
mod core { pub mod primitive { pub mod u8 { pub const MAX: u8 = 7; } } }
pub const N: u8 = NonZeroU8::new(core::primitive::u8::MAX).unwrap().get();
}
"#;
    let nz_out = scan_file_default(nz_src, &fc, &cat.ast_rules);
    assert!(
        !nz_out
            .findings
            .iter()
            .any(|f| f.rule_id == "nonzero-min-max"),
        "nonzero-min-max must reject aliased signed NonZero and shadowed core::primitive: {:?}",
        nz_out.findings
    );

    // 2. Collective multi-site unused-import downgrading (main AST + macro fragments).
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

    // 3. Macro-fragment local shadowing (`std::vec![{ struct Duration; ... }]`) and
    //    opaque statement macro (`def_dur!();`) in block scope.
    let frag_shadow_src = r#"
use std::time::Duration;
macro_rules! def_dur {
() => {
    pub struct Duration;
    impl Duration { pub fn from_secs(_: u64) {} }
};
}
pub fn frag_local() {
let _ = std::vec![{
    struct Duration;
    impl Duration { fn from_secs(_: u64) {} }
    Duration::from_secs(60)
}];
}
pub fn macro_decl() {
def_dur!();
Duration::from_secs(60);
}
"#;
    let fs_out = scan_file_default(frag_shadow_src, &fc, &cat.ast_rules);
    let dur_hits: Vec<_> = fs_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "duration-units")
        .collect();
    assert_eq!(
        dur_hits.len(),
        1,
        "fragment-local `struct Duration` must be rejected; only `def_dur!()` site should remain: {dur_hits:?}"
    );
    assert_eq!(
        dur_hits[0].applicability,
        Some(Applicability::MaybeIncorrect),
        "opaque block macro `def_dur!()` must downgrade `duration-units` to MaybeIncorrect"
    );

    // 4. `unsafe-extern` under `#![forbid(unsafe_code)]` in Edition 2021 downgrades to MaybeIncorrect.
    let fc_ed2021 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2021);
    let ue_src = "#![forbid(unsafe_code)]\nextern \"C\" { pub fn abs(x: i32) -> i32; }\n";
    let ue_out = scan_file_default(ue_src, &fc_ed2021, &cat.ast_rules);
    assert_eq!(ue_out.findings.len(), 1);
    assert_eq!(
        ue_out.findings[0].applicability,
        Some(Applicability::MaybeIncorrect)
    );

    // 5. `build-script-cargo-directives` respects block-local `use my_log::println;`.
    let mut fc_build = fc.clone();
    fc_build.target_kind = TargetKind::CustomBuild;
    let build_src = r#"
mod my_log {
#[macro_export]
macro_rules! my_println { ($($t:tt)*) => {}; }
pub use crate::my_println as println;
}
fn main() {
use my_log::println;
println!("cargo:rerun-if-changed=foo");
}
"#;
    let build_out = scan_file_default(build_src, &fc_build, &cat.ast_rules);
    assert!(
        !build_out
            .findings
            .iter()
            .any(|f| f.rule_id == "build-script-cargo-directives"),
        "block-local `use my_log::println` must suppress build-script-cargo-directives: {:?}",
        build_out.findings
    );

    // 6. `#[expect(unsafe_code)]` on `c-str-literals` and `#[expect(clippy::unwrap_used)]` on `box-into-non-null`.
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

    // 7. `FOR_EXPR` iterable `break` escapes outer `loop` (not `for`), `if-let-guard` rejects
    //    subsequent guarded arms, and `is_safe_to_move_after` catches 3 live-borrow patterns.
    let cf_and_move_src = r#"
pub fn for_iter_break(cond: bool, stop: bool) -> Result<(), ()> {
loop {
    let _r: Result<(), ()> = if cond {
        Ok(())
    } else {
        Err(for _ in (if stop { break Ok(()) } else { 0..1 }) {})
    };
}
}
pub fn guarded_fallthrough(v: Option<Option<u32>>, n: &mut u32) {
match v {
    Some(s) => {
        if let Some(_) = s {}
    }
    _ if { *n += 1; false } => {}
    _ => {}
}
}
fn stash<'a>(v: &mut Vec<&'a [u8]>, b: &'a [u8]) { v.push(b); }
struct Holder<'a> { s: &'a [u8] }
pub fn live_borrows(buf: Vec<u8>, cond: bool) -> (String, String, String) {
let mut refs = Vec::new();
stash(&mut refs, &buf);
let s1 = String::from_utf8_lossy(&buf).into_owned();
let _ = refs.len();
let mut h = Holder { s: &[] };
h.s = &buf;
let s2 = String::from_utf8_lossy(&buf).into_owned();
let _ = h.s.len();
let mut slot = None;
if cond { slot = Some(buf.as_slice()); }
let s3 = String::from_utf8_lossy(&buf).into_owned();
let _ = slot;
(s1, s2, s3)
}
"#;
    let cm_out = scan_file_default(cf_and_move_src, &fc, &cat.ast_rules);
    assert!(
        !cm_out.findings.iter().any(|f| matches!(
            f.rule_id.as_str(),
            "bool-ok-or" | "if-let-guard" | "from-utf8-lossy-owned"
        )),
        "escaping FOR_EXPR iterable break, guarded fallthrough, and 3 live-borrow patterns must stay silent: {:?}",
        cm_out.findings
    );

    // 8. `std-future-primitives` rejects local `mod futures` even on grouped imports when `futures` dep exists.
    let mut fc_fut = fc.clone();
    fc_fut.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
        "futures".to_string(),
    ])));
    let local_fut_src = r#"
mod futures {
pub mod future {
    pub fn ready() -> u8 { 1 }
    pub fn pending() -> u8 { 2 }
}
}
use futures::future::{ready, pending};
use futures::{future::ready as r2};
pub fn sum() -> u8 { ready() + pending() + r2() }
"#;
    let fut_out = scan_file_default(local_fut_src, &fc_fut, &cat.ast_rules);
    assert!(
        !fut_out
            .findings
            .iter()
            .any(|f| f.rule_id == "std-future-primitives"),
        "grouped import from local `mod futures` must not fire std-future-primitives: {:?}",
        fut_out.findings
    );

    // 9. Edition 2015 `#![no_std]` allows implicit `core::` in `qualify_root_mod`, and
    //    `unsafe-attributes` preserves trailing `//` comment before `)`.
    let mut fc_ed2015_nostd =
        FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2015);
    fc_ed2015_nostd.env_tier = crate::context::EnvTier::NoStd { alloc: false };
    let ed2015_src = r#"#![no_std]
pub fn to_ptr(val: &i32) -> *const i32 {
&*val as *const _
}
#[export_name = "my_sym" // comment
]
pub extern "C" fn sym() {}
"#;
    let ed2015_out = scan_file_default(ed2015_src, &fc_ed2015_nostd, &cat.ast_rules);
    assert!(
        ed2015_out
            .findings
            .iter()
            .any(|f| f.rule_id == "ptr-from-ref"
                && f.suggested_replacement
                    .as_deref()
                    .is_some_and(|r| r.contains("core::ptr::from_ref"))),
        "Edition 2015 #![no_std] must emit core::ptr::from_ref without explicit extern crate core: {:?}",
        ed2015_out.findings
    );
    assert!(
        ed2015_out
            .findings
            .iter()
            .any(|f| f.rule_id == "unsafe-attributes"
                && f.suggested_replacement
                    .as_deref()
                    .is_some_and(|r| r.contains("unsafe(export_name = \"my_sym\" // comment\n)"))),
        "unsafe-attributes with trailing line comment must emit valid newline before `)`: {:?}",
        ed2015_out.findings
    );
}

#[test]
fn v035_audit_soundness_regressions() {
    use crate::rule::Applicability;
    let cat = crate::CatalogBundle::builtin().expect("builtin catalog");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    // 1. B1: `build-script-cargo-directives` recognizes `rustc-link-arg-cdylib` even with `links`.
    let mut fc_build = fc.clone();
    fc_build.target_kind = crate::context::TargetKind::CustomBuild;
    fc_build.has_links = true;
    let build_src = r#"fn main() {
println!("cargo:rustc-link-arg-cdylib=-Wl,-dead_strip");
}
"#;
    let build_out = scan_file_default(build_src, &fc_build, &cat.ast_rules);
    let build_hit = build_out
        .findings
        .iter()
        .find(|f| f.rule_id == "build-script-cargo-directives")
        .expect("expected build-script-cargo-directives hit");
    assert_eq!(
        build_hit.suggested_replacement.as_deref(),
        Some("\"cargo::rustc-link-arg-cdylib=-Wl,-dead_strip\""),
        "must NOT rewrite rustc-link-arg-cdylib to cargo::metadata"
    );
    assert_eq!(
        build_hit.applicability,
        Some(Applicability::MachineApplicable)
    );

    // 2. B2: Nested qualified macro under a shadowed outer macro must NOT stay MachineApplicable.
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

    // 3. B4 + S7: `task-ready` `Poll::Ready(()) => {}` must NOT be MachineApplicable, and
    //    `Poll::Ready(_) => {}` must not advise `let _ = ...`.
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

    // 4. S2: Host-AST `unsafe` block around allowlisted macro downgrades `c-str-literals`
    //    and `box-into-non-null` to MaybeIncorrect, including when a second unsafe op exists.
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

    // 5. S3: `nonzero-min-max` and `c-str-literals` Form B (`cstr!`) downgrade when removing last import use.
    let mut fc_cstr = fc.clone();
    fc_cstr.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
        "cstr".to_string(),
    ])));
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

    // 6. S6: `subtree_has_escaping_control_flow` rejects unknown nested macro inside `format!`.
    let nested_cf_src = r#"
macro_rules! bail_early {
() => {{
    if true { return String::from("early"); }
    "unused"
}};
}
pub fn f(cond: bool) -> String {
let _: Result<(), String> = if cond {
    Ok(())
} else {
    Err(format!("{}", bail_early!()))
};
String::from("late")
}
"#;
    let ncf_out = scan_file_default(nested_cf_src, &fc, &cat.ast_rules);
    assert!(
        !ncf_out.findings.iter().any(|f| f.rule_id == "bool-ok-or"),
        "unknown nested macro inside allowlisted format! must block closure lifting: {:?}",
        ncf_out.findings
    );
}

#[test]
fn v036_audit_soundness_and_precision_regressions() {
    use crate::rule::Applicability;
    let cat = crate::CatalogBundle::builtin().expect("builtin catalog");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

    // 1. B1: Glob imports & opaque item macros must force `::core` / `::std` qualification
    //    and downgrade `std::vec!` macro arguments from MachineApplicable.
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

    // 2. B2: Edition 2015 `#![no_std]` crate defining `pub mod std` at crate root must NOT
    //    rewrite `::std::os::raw::c_int` to `core::ffi::c_int`.
    let mut fc_2015_nostd =
        FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2015);
    fc_2015_nostd.env_tier = crate::context::EnvTier::NoStd { alloc: false };
    let ed15_src = r#"
#![no_std]
pub mod std {
pub mod os {
    pub mod raw {
        pub type c_int = i64;
    }
}
}
pub type Wire = ::std::os::raw::c_int;
"#;
    let ed15_out = scan_file_default(ed15_src, &fc_2015_nostd, &cat.ast_rules);
    assert!(
        !ed15_out
            .findings
            .iter()
            .any(|f| f.rule_id == "core-ffi-c-types"),
        "Edition 2015 crate-root `pub mod std` must suppress core-ffi-c-types: {:?}",
        ed15_out.findings
    );

    // 3. S4 + M1: Statement-position `match` without semicolon in `task-ready` Form 1 and
    //    `const-option-unwrap` must append `;`, while tail and already-semicoloned forms do not.
    let semi_src = r#"
use core::task::Poll;
pub fn poll_stmt(p: Poll<()>) -> Poll<()> {
match p {
    Poll::Ready(t) => t,
    Poll::Pending => return Poll::Pending,
}
let _ = 1;
Poll::Ready(())
}
pub fn poll_tail(p: Poll<u32>) -> Poll<u32> {
let v = match p {
    Poll::Ready(t) => t,
    Poll::Pending => return Poll::Pending,
};
Poll::Ready(v)
}
pub const fn unwrap_stmt(o: Option<()>) {
match o {
    Some(v) => v,
    None => panic!("boom"),
}
let _ = 1;
}
"#;
    let semi_out = scan_file_default(semi_src, &fc, &cat.ast_rules);
    let ready_hits: Vec<_> = semi_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "task-ready")
        .collect();
    assert_eq!(
        ready_hits.len(),
        2,
        "expected 2 task-ready hits: {ready_hits:?}"
    );
    assert_eq!(
        ready_hits[0].suggested_replacement.as_deref(),
        Some("std::task::ready!(p);"),
        "semicolonless statement match must emit trailing `;`"
    );
    assert_eq!(
        ready_hits[1].suggested_replacement.as_deref(),
        Some("std::task::ready!(p)"),
        "value-position match must NOT emit trailing `;`"
    );
    let unwrap_hit = semi_out
        .findings
        .iter()
        .find(|f| f.rule_id == "const-option-unwrap")
        .expect("expected const-option-unwrap hit");
    assert_eq!(
        unwrap_hit.suggested_replacement.as_deref(),
        Some("o.expect(\"boom\");"),
        "semicolonless statement const-option-unwrap must emit trailing `;`"
    );

    // 4. S5: `#![no_implicit_prelude]` must qualify root paths with leading `::`.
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

    // 5. S6: `build-script-cargo-directives` rejects inline `#[macro_use]` shadowing and
    //    downgrades external `#[macro_use] extern crate` / glob-shadowed `std::println!`.
    let mut fc_build = fc.clone();
    fc_build.target_kind = crate::context::TargetKind::CustomBuild;
    let macro_use_shadow = r#"
#[macro_use]
mod local {
macro_rules! println {
    ("cargo:rerun-if-changed=x") => { () };
}
}
fn main() {
println!("cargo:rerun-if-changed=x");
}
"#;
    let mu_out = scan_file_default(macro_use_shadow, &fc_build, &cat.ast_rules);
    assert!(
        !mu_out
            .findings
            .iter()
            .any(|f| f.rule_id == "build-script-cargo-directives"),
        "#[macro_use] mod defining println! must suppress build-script-cargo-directives: {:?}",
        mu_out.findings
    );
    let macro_use_ext = r#"
#[macro_use]
extern crate other;
fn main() {
println!("cargo:rerun-if-changed=x");
}
"#;
    let mue_out = scan_file_default(macro_use_ext, &fc_build, &cat.ast_rules);
    let mue_hit = mue_out
        .findings
        .iter()
        .find(|f| f.rule_id == "build-script-cargo-directives")
        .expect("expected downgraded finding");
    assert_eq!(mue_hit.applicability, Some(Applicability::MaybeIncorrect));

    // 6. S7: `#[expect(unsafe_attr_outside_unsafe)]`, `#[expect(missing_unsafe_on_extern)]`,
    //    and `#![expect(rust_2024_compatibility)]` downgrade `unsafe-attributes` / `unsafe-extern`.
    let fc_2021 =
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
    let exp_out = scan_file_default(exp_2024_src, &fc_2021, &cat.ast_rules);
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
    let cexp_out = scan_file_default(crate_exp_src, &fc_2021, &cat.ast_rules);
    for hit in cexp_out
        .findings
        .iter()
        .filter(|f| matches!(f.rule_id.as_str(), "unsafe-attributes" | "unsafe-extern"))
    {
        assert_eq!(
            hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "crate-level rust_2024_compatibility expect must downgrade: {hit:?}"
        );
    }

    // 7. S8: `import_may_become_unused_in_scope` must ignore uses inside `#[cfg(test)] mod tests`.
    let cfg_test_imp = r#"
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
    let _ = cfg_test_imp;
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

    // 8. S9: `#[cfg_attr(false/any(), allow(clippy::...))]` must NOT suppress findings.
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

    // 9. S12: `slice-as-array` preserves whitespace inside string literals in const length.
    let arr_ws_src = r#"
pub fn f(s: &[u8]) -> Option<&[u8; { "a b".len() }]> {
<&[u8; { "a b".len() }]>::try_from(s).ok()
}
"#;
    let arr_out = scan_file_default(arr_ws_src, &fc, &cat.ast_rules);
    let arr_hit = arr_out
        .findings
        .iter()
        .find(|f| f.rule_id == "slice-as-array")
        .expect("expected slice-as-array hit");
    assert_eq!(
        arr_hit.suggested_replacement.as_deref(),
        Some("s.as_array::<{ \"a b\".len() }>()")
    );

    // 10. M2 + M3: `OR_PAT` match guard & `{buf :?}` format capture block `from-utf8-lossy-owned`.
    let move_src = r#"
pub fn or_guard(x: Option<u8>, buf: Vec<u8>) -> bool {
match x {
    Some(1 | 2) if String::from_utf8_lossy(&buf).into_owned().len() > 0 => true,
    _ => false,
}
}
pub fn fmt_space(buf: Vec<u8>) {
let _s = String::from_utf8_lossy(&buf).into_owned();
println!("{buf :?}");
}
"#;
    let mv_out = scan_file_default(move_src, &fc, &cat.ast_rules);
    assert!(
        !mv_out
            .findings
            .iter()
            .any(|f| f.rule_id == "from-utf8-lossy-owned"),
        "OR_PAT guard and `{{buf :?}}` format capture must suppress move: {:?}",
        mv_out.findings
    );
}

fn method_call_names_for_rule(id: &str) -> &'static [&'static str] {
    find_rule_spec(id).map_or(&[], |s| s.dispatch.method_names)
}

#[test]
fn cfg_select_dispatch_gate_requires_cfg_if_dependency() {
    let spec = find_rule_spec("cfg-select").expect("cfg-select spec");
    let mut fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2024);
    fc.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::new()));
    assert!(
        !spec
            .dispatch
            .eligible_for_file(SyntaxKind::MACRO_CALL, &fc, false)
    );
    let mut deps = std::collections::BTreeSet::new();
    deps.insert("cfg_if".to_string());
    fc.known_deps = Some(std::sync::Arc::new(deps));
    assert!(
        spec.dispatch
            .eligible_for_file(SyntaxKind::MACRO_CALL, &fc, false)
    );
}

#[test]
fn bonus_hardening_repeat_n_import_fmt_hash_star_and_cfg_attr_macro_use() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);

    // 1. `repeat(v).take(n)` sites must record `removed_import_uses` for cross-site
    //    unused-import tracking (both bare `use std::iter::repeat` and module `use std::iter`).
    let repeat_src = r#"
use std::iter::{self, repeat};
pub fn both(x: u32, n: usize) -> (Vec<u32>, Vec<u32>) {
    (repeat(x).take(n).collect(), iter::repeat(x).take(n).collect())
}
"#;
    let rep_out = scan_file_default(repeat_src, &fc, &cat.ast_rules);
    let rep_hits: Vec<_> = rep_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "iter-repeat-n")
        .collect();
    assert_eq!(rep_hits.len(), 2, "expected 2 iter-repeat-n findings");
    assert_eq!(
        rep_hits[0].removed_import_uses.len(),
        1,
        "bare repeat(x).take(n) must record removed import use: {rep_hits:#?}"
    );
    assert_eq!(rep_hits[0].removed_import_uses[0].ident, "repeat");
    assert!(!rep_hits[0].removed_import_uses[0].require_path_qualifier);
    assert_eq!(
        rep_hits[1].removed_import_uses.len(),
        1,
        "iter::repeat(x).take(n) must record removed module import use: {rep_hits:#?}"
    );
    assert_eq!(rep_hits[1].removed_import_uses[0].ident, "iter");
    assert!(rep_hits[1].removed_import_uses[0].require_path_qualifier);

    // 2. `{:#.*}` must still advance positional argument tracking for `*` so the second arg
    //    (`os.to_string_lossy()`) is not misclassified as the plain `{}` Display target.
    let fmt_src = r#"
use std::ffi::OsStr;
pub fn fmt_hash_star(p: usize, os: &OsStr, z: &str) -> String {
    format!("{:#.*} {}", p, os.to_string_lossy(), z)
}
"#;
    let fmt_out = scan_file_default(fmt_src, &fc, &cat.ast_rules);
    assert!(
        !fmt_out
            .findings
            .iter()
            .any(|f| f.rule_id == "os-str-display"),
        "`{{:#.*}}` precision `*` consumes arg 0 and formats arg 1 with `#`, so arg 1 must not trigger os-str-display: {:?}",
        fmt_out.findings
    );

    // 3. `#[cfg_attr(all(unix, feature = "x"), macro_use)]` must recognize `macro_use` on a
    //    shadowing module, while `allow(a, macro_use)` inside `cfg_attr` must not false-match.
    let mut build_fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
    build_fc.target_kind = TargetKind::CustomBuild;
    let shadowed_build = r#"
#[cfg_attr(all(unix, feature = "x"), macro_use)]
mod local_macros {
    macro_rules! println { ($($t:tt)*) => {}; }
}
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
"#;
    let sh_out = scan_file_default(shadowed_build, &build_fc, &cat.ast_rules);
    assert!(
        !sh_out
            .findings
            .iter()
            .any(|f| f.rule_id == "build-script-cargo-directives"),
        "compound cfg_attr macro_use shadowing println! must suppress build-script-cargo-directives: {:?}",
        sh_out.findings
    );
    let benign_build = r#"
#[cfg_attr(all(unix, feature = "x"), allow(dead_code, macro_use))]
mod benign {
    macro_rules! println { ($($t:tt)*) => {}; }
}
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
"#;
    let bn_out = scan_file_default(benign_build, &build_fc, &cat.ast_rules);
    let bn_hit = bn_out
        .findings
        .iter()
        .find(|f| f.rule_id == "build-script-cargo-directives")
        .expect("allow(dead_code, macro_use) must not trigger attr_is_macro_use");
    assert_eq!(
        bn_hit.applicability,
        Some(Applicability::MachineApplicable),
        "allow(..., macro_use) must not downgrade build-script-cargo-directives: {bn_hit:#?}"
    );
}
