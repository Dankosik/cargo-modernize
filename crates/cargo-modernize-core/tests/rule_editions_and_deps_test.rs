use cargo_modernize_core::{
    CatalogBundle, EnvTier, FileContext, GuidelinesFilter, RustEdition, RustMinorVersion,
    list_guidelines, scan_file_default,
};
use std::collections::BTreeSet;
use std::sync::Arc;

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

    let ed2018_rows = list_guidelines(
        cat,
        &GuidelinesFilter {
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

    let ed2015_rows = list_guidelines(
        cat,
        &GuidelinesFilter {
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
    let mut fc_none =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc_none.known_deps = Some(Arc::new(BTreeSet::new()));
    let out_none = scan_file_default(src, &fc_none, &cat.ast_rules);
    assert!(
        out_none.findings.is_empty(),
        "expected zero findings without declared crate deps, got: {:?}",
        out_none.findings
    );

    let mut fc_181 =
        FileContext::default_for_tests(RustMinorVersion::new(1, 81), RustEdition::Edition2024);
    fc_181.known_deps = Some(Arc::new(BTreeSet::from(["memoffset".to_string()])));
    let out_181 = scan_file_default(src, &fc_181, &cat.ast_rules);
    assert!(
        !out_181
            .findings
            .iter()
            .any(|f| f.rule_id == "offset-of-macro"),
        "nested `offset_of!` must not fire below MSRV 1.82"
    );

    let mut fc_all =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc_all.known_deps = Some(Arc::new(BTreeSet::from([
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
        .expect("expected c-str-literals finding");
    assert_eq!(
        cstr_finding.suggested_replacement.as_deref(),
        Some("cr#\"hi \"there\"\"#")
    );
}

#[test]
fn generic_nonzero_min_max_requires_msrv_1_79() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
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
}

#[test]
fn core_tier_rules_fire_under_nostd_without_alloc() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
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
}

#[test]
fn const_context_gates_ptr_from_mut_msrv_and_allows_unsafe_extern() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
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
fn waker_noop_requires_futures_dep_and_skips_owned_waker_in_const() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let waker_src = r#"
use core::task::Waker;
pub const W1: &Waker = futures_task::noop_waker_ref();
pub const W2: Waker = futures_task::noop_waker();
pub fn w() -> Waker { futures::task::noop_waker() }
"#;
    let mut fc_no_deps = fc.clone();
    fc_no_deps.known_deps = Some(Arc::new(BTreeSet::new()));
    let out_no_deps = scan_file_default(waker_src, &fc_no_deps, &cat.ast_rules);
    assert!(
        !out_no_deps
            .findings
            .iter()
            .any(|f| f.rule_id == "waker-noop"),
        "`waker-noop` must stay silent without futures dependency"
    );

    let mut fc_with_dep = fc;
    fc_with_dep.known_deps = Some(Arc::new(BTreeSet::from(["futures-task".to_string()])));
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
fn std_future_primitives_rejects_grouped_imports_from_local_mod_futures() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let mut fc_fut =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fc_fut.known_deps = Some(Arc::new(BTreeSet::from(["futures".to_string()])));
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
}

#[test]
fn edition_2015_nostd_qualifies_core_and_preserves_unsafe_attr_line_comment() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let mut fc_ed2015_nostd =
        FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2015);
    fc_ed2015_nostd.env_tier = EnvTier::NoStd { alloc: false };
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
fn edition_2015_nostd_crate_root_mod_std_suppresses_core_ffi_c_types() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let mut fc_2015_nostd =
        FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2015);
    fc_2015_nostd.env_tier = EnvTier::NoStd { alloc: false };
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
}
