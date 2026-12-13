use cargo_modernize_core::{
    Applicability, CatalogBundle, FileContext, RustEdition, RustMinorVersion, TargetKind,
    scan_file_default,
};

fn default_ctx_1_100() -> FileContext {
    FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024)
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
    let fc = default_ctx_1_100();
    let out = scan_file_default(src, &fc, &cat.ast_rules);
    assert!(out.findings.iter().any(|f| f.rule_id == "trim-affix"));
}

#[test]
fn supersedes_resolves_task_ready_over_let_else_and_local_key_over_cell_update() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();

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
fn std_lazy_lock_rejects_nongeneric_impl_self_record_expr_owner_shadow_and_local_items() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rule = cat
        .ast_rules
        .iter()
        .find(|r| r.id() == "std-lazy-lock")
        .expect("std-lazy-lock rule exists");
    let fc = default_ctx_1_100();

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
fn let_chains_rejects_lock_guards_and_marks_bool_outer_maybe_incorrect() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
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
        Some(Applicability::MaybeIncorrect)
    );
    assert!(
        out_lc.findings[0]
            .check_condition
            .as_deref()
            .is_some_and(|c| c.contains("drop order"))
    );
}

#[test]
fn raw_ref_op_parenthesizes_postfix_receivers_in_const_fn() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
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
fn c_str_literals_handles_macro_use_cstr_and_rejects_dynamic_expect() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
}

#[test]
fn std_once_lock_matches_sync_and_unsync_with_value() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
}

#[test]
fn nonzero_min_max_rejects_aliased_signed_type_and_shadowed_core_primitive() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
}

#[test]
fn macro_fragment_local_shadow_is_rejected_and_opaque_stmt_macro_downgrades() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
}

#[test]
fn escaping_for_iter_break_guarded_fallthrough_and_live_borrows_suppress_rewrites() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
}

#[test]
fn unknown_nested_macro_inside_format_blocks_bool_ok_or_closure_lifting() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
fn or_pat_match_guard_and_spaced_format_capture_block_from_utf8_lossy_owned() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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

#[test]
fn statement_position_match_appends_semicolon_for_task_ready_and_const_option_unwrap() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
}

#[test]
fn slice_as_array_preserves_whitespace_inside_const_length_string_literal() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = default_ctx_1_100();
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
}

#[test]
fn os_str_display_tracks_format_hash_star_precision_argument() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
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
}

#[test]
fn build_script_cargo_directives_preserves_rustc_link_arg_cdylib_with_links() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let mut fc_build = default_ctx_1_100();
    fc_build.target_kind = TargetKind::CustomBuild;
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
}

#[test]
fn build_script_cargo_directives_respects_block_local_println_and_macro_use() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let mut fc_build = default_ctx_1_100();
    fc_build.target_kind = TargetKind::CustomBuild;

    let block_local_src = r#"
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
    let build_out = scan_file_default(block_local_src, &fc_build, &cat.ast_rules);
    assert!(
        !build_out
            .findings
            .iter()
            .any(|f| f.rule_id == "build-script-cargo-directives"),
        "block-local `use my_log::println` must suppress build-script-cargo-directives: {:?}",
        build_out.findings
    );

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
}

#[test]
fn build_script_cargo_directives_distinguishes_cfg_attr_macro_use_from_allow() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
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
