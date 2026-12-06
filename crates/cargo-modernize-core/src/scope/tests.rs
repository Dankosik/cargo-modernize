use super::*;
use crate::context::FileContext;
use crate::syntax_adapter::parse_source_file;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingLoader {
    calls: AtomicUsize,
    map: BTreeMap<String, Arc<ModuleScopeSummary>>,
    children: BTreeMap<(String, String), Vec<Arc<ModuleScopeSummary>>>,
    roots: BTreeMap<String, Arc<ModuleScopeSummary>>,
}

impl ParentScopeLoader for CountingLoader {
    fn load_parent_scopes(&self, scope_key: &str) -> Vec<Arc<ModuleScopeSummary>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.map.get(scope_key).cloned().into_iter().collect()
    }

    fn load_child_scopes(
        &self,
        parent_scope_key: &str,
        child_mod_name: &str,
    ) -> Vec<Arc<ModuleScopeSummary>> {
        self.children
            .get(&(parent_scope_key.to_string(), child_mod_name.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    fn load_crate_root_scope(&self, crate_root_key: &str) -> Option<Arc<ModuleScopeSummary>> {
        self.roots.get(crate_root_key).cloned()
    }
}

#[test]
fn lazy_parent_loader_supports_inline_item_list_and_cycle_guard() {
    let parent_src = r#"
use std::time::Duration as OuterDur;
mod inner {
    use std::time::Duration as InnerDur;
    mod child;
}
"#;
    let child_src = r#"
use super::*;
fn test_fn() {
    let _ = InnerDur::from_secs(60);
    let _ = OuterDur::from_secs(60);
}
"#;
    let parent_parsed = parse_source_file(parent_src, RustEdition::Edition2021);
    let child_parsed = parse_source_file(child_src, RustEdition::Edition2021);

    let parent_root = summarize_source_file_scopes(&parent_parsed.root, "src/lib.rs", None);
    let declaring = parent_root
        .inline_children
        .get("inner")
        .cloned()
        .expect("must find inline `mod inner`'s ITEM_LIST scope");
    assert_eq!(declaring.scope_key, "src/lib.rs::inner");
    assert!(declaring.out_of_line_mods.contains("child"));

    let mut map = BTreeMap::new();
    map.insert("src/inner/child.rs".to_string(), declaring);
    let cyclic = Arc::new(ModuleScopeSummary {
        body: Arc::new(ScopeBody {
            scope_key: "cycle_a".to_string(),
            bindings: FxHashMap::default(),
            cfg_guarded_bindings: FxHashSet::default(),
            local_globs: Vec::new(),
            bare_local_globs: Vec::new(),
            has_glob_super: true,
            has_unconditional_glob_super: true,
            has_glob_other: false,
            inline_parent: None,
            external_parent_key: Some("cycle_a".to_string()),
            out_of_line_mods: FxHashSet::default(),
            has_no_implicit_prelude: false,
            has_opaque_item_macro: false,
        }),
        inline_children: FxHashMap::default(),
    });
    map.insert("cycle_a".to_string(), cyclic);

    let loader = CountingLoader {
        calls: AtomicUsize::new(0),
        map,
        children: BTreeMap::new(),
        roots: BTreeMap::new(),
    };
    let child_scope = summarize_source_file_scopes(&child_parsed.root, "src/inner/child.rs", None);
    let fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2021);
    let call_exprs: Vec<SyntaxNode> = child_parsed
        .root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .collect();

    // `InnerDur::from_secs` resolves through `mod inner`'s `ITEM_LIST`.
    let p0 = call_exprs[0].first_child().unwrap();
    let (lc0, segs0) = extract_path_segments(&p0).unwrap();
    let res0 = resolve_path_at(
        lc0,
        &segs0,
        &p0,
        &child_scope,
        &EnvTier::Std,
        fctx.msrv,
        &fctx,
        &loader,
    );
    assert_eq!(
        res0,
        Res::Path("std::time::Duration::from_secs".to_string())
    );
    assert_eq!(loader.calls.load(Ordering::SeqCst), 1);

    // `OuterDur` is not in `mod inner`, and `mod inner` has no `use super::*`, so `OuterDur`
    // must not leak from `src/lib.rs`.
    let p1 = call_exprs[1].first_child().unwrap();
    let (lc1, segs1) = extract_path_segments(&p1).unwrap();
    let res1 = resolve_path_at(
        lc1,
        &segs1,
        &p1,
        &child_scope,
        &EnvTier::Std,
        fctx.msrv,
        &fctx,
        &loader,
    );
    assert_ne!(
        res1,
        Res::Path("std::time::Duration::from_secs".to_string())
    );

    // Verify cycle termination.
    let cyc_scope = summarize_source_file_scopes(
        &child_parsed.root,
        "cycle_start",
        Some("cycle_a".to_string()),
    );
    let res_cyc = resolve_path_at(
        lc0,
        &segs0,
        &p0,
        &cyc_scope,
        &EnvTier::Std,
        fctx.msrv,
        &fctx,
        &loader,
    );
    assert_eq!(res_cyc, Res::Unknown);
}

#[test]
fn no_std_prelude_excludes_vec_and_conflicting_cfg_use_returns_unknown() {
    let src = r#"
#[cfg(unix)]
use std::time::Duration;
#[cfg(windows)]
use custom_crate::Duration;

fn check() {
    let _ = Vec::new();
    let _ = Duration::from_secs(60);
}
"#;
    let parsed = parse_source_file(src, RustEdition::Edition2021);
    let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
    let mut fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2021);
    fctx.env_tier = EnvTier::NoStd { alloc: true };

    let calls: Vec<SyntaxNode> = parsed
        .root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .collect();
    let p_vec = calls[0].first_child().unwrap();
    let (lc_v, segs_v) = extract_path_segments(&p_vec).unwrap();
    let res_vec = resolve_path_at(
        lc_v,
        &segs_v,
        &p_vec,
        &scope,
        &fctx.env_tier,
        fctx.msrv,
        &fctx,
        &(),
    );
    assert_ne!(res_vec, Res::Path("alloc::vec::Vec::new".to_string()));

    let p_dur = calls[1].first_child().unwrap();
    let (lc_d, segs_d) = extract_path_segments(&p_dur).unwrap();
    let res_dur = resolve_path_at(
        lc_d,
        &segs_d,
        &p_dur,
        &scope,
        &fctx.env_tier,
        fctx.msrv,
        &fctx,
        &(),
    );
    assert_eq!(res_dur, Res::Unknown);
}

#[test]
fn resolves_explicit_super_crate_self_imports() {
    let root_src = r#"
pub mod prelude {
    pub use core::time::Duration;
}
pub mod local_types {
    pub struct Duration;
}
pub mod sub;
"#;
    let sub_src = r#"
use super::prelude::Duration as SuperDur;
use crate::prelude::*;
use crate::local_types::Duration as LocalDur;

fn check() {
    let _ = SuperDur::from_secs(60);
    let _ = Duration::from_secs(60);
    let _ = LocalDur::from_secs(60);
    let _ = super::prelude::Duration::from_secs(60);
}
"#;
    let root_parsed = parse_source_file(root_src, RustEdition::Edition2021);
    let sub_parsed = parse_source_file(sub_src, RustEdition::Edition2021);
    let root_scope = summarize_source_file_scopes(&root_parsed.root, "src/lib.rs", None);

    let sub_scope = summarize_source_file_scopes(
        &sub_parsed.root,
        "src/sub.rs",
        Some("src/sub.rs".to_string()),
    );
    let mut map = BTreeMap::new();
    map.insert("src/sub.rs".to_string(), Arc::clone(&root_scope));
    let mut children = BTreeMap::new();
    children.insert(
        ("src/lib.rs".to_string(), "sub".to_string()),
        vec![Arc::clone(&sub_scope)],
    );
    let mut roots = BTreeMap::new();
    roots.insert("src/lib.rs".to_string(), Arc::clone(&root_scope));
    let loader = CountingLoader {
        calls: AtomicUsize::new(0),
        map,
        children,
        roots,
    };

    let mut fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2021);
    fctx.display_path = "src/sub.rs".to_string();
    fctx.crate_root_keys = Arc::new(vec!["src/lib.rs".to_string()]);

    let calls: Vec<SyntaxNode> = sub_parsed
        .root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .collect();
    assert_eq!(calls.len(), 4);

    let resolve_call = |idx: usize| {
        let callee = calls[idx].first_child().unwrap();
        let (lc, segs) = extract_path_segments(&callee).unwrap();
        resolve_path_at(
            lc,
            &segs,
            &callee,
            &sub_scope,
            &EnvTier::Std,
            fctx.msrv,
            &fctx,
            &loader,
        )
    };

    assert_eq!(
        resolve_call(0),
        Res::Path("core::time::Duration::from_secs".to_string())
    );
    assert_eq!(
        resolve_call(1),
        Res::Path("core::time::Duration::from_secs".to_string())
    );
    assert_eq!(resolve_call(2), Res::Local);
    assert_eq!(
        resolve_call(3),
        Res::Path("core::time::Duration::from_secs".to_string())
    );
}

#[test]
fn unconditional_super_glob_resolves_alongside_external_glob_while_cfg_super_stays_unknown() {
    let src = r#"
use std::time::Duration;
#[cfg(unix)]
use std::num::NonZeroU32;

mod tests {
    use proptest::prelude::*;
    use super::*;

    fn check() {
        let _ = Duration::from_secs(60);
        let _ = NonZeroU32::new(1);
    }
}
"#;
    let parsed = parse_source_file(src, RustEdition::Edition2024);
    let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
    let fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let calls: Vec<SyntaxNode> = parsed
        .root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .collect();
    assert_eq!(calls.len(), 2);

    let resolve_call = |idx: usize| {
        let callee = calls[idx].first_child().unwrap();
        let (lc, segs) = extract_path_segments(&callee).unwrap();
        resolve_path_at(
            lc,
            &segs,
            &callee,
            &scope,
            &EnvTier::Std,
            fctx.msrv,
            &fctx,
            &(),
        )
    };
    assert_eq!(
        resolve_call(0),
        Res::Path("std::time::Duration::from_secs".to_string())
    );
    assert_eq!(resolve_call(1), Res::Unknown);
}

#[test]
fn for_binder_generic_type_param_shadows_prelude_and_imports() {
    let src = r#"
use std::time::Duration;
fn f() {
    let _c = for<Duration> |x: Duration| -> Duration { x };
    let _o: for<Option> fn(Option) -> Option;
}
"#;
    let parsed = parse_source_file(src, RustEdition::Edition2024);
    let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
    let fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    let path_types: Vec<SyntaxNode> = parsed
        .root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::PATH_TYPE)
        .collect();
    assert!(
        path_types.len() >= 4,
        "expected PATH_TYPE nodes inside for<...> binders, got {}",
        path_types.len()
    );
    for pt in &path_types {
        let path = pt.first_child().unwrap();
        let (lc, segs) = extract_path_segments(&path).unwrap();
        let res = resolve_path_at(
            lc,
            &segs,
            &path,
            &scope,
            &EnvTier::Std,
            fctx.msrv,
            &fctx,
            &(),
        );
        assert_eq!(
            res,
            Res::Local,
            "for<T> binder must shadow `{}` as Local",
            pt.text()
        );
    }
}

#[test]
fn bare_sibling_glob_before_mod_decl_does_not_poison_has_glob_other() {
    let support_src = r#"
#[cfg(test)]
pub(crate) use unit::*;

#[cfg(test)]
mod unit {
    pub fn helper() {}
}
"#;
    let tests_src = r#"
use crate::test_support::*;

fn check() {
    tokio::pin!(fut);
}
"#;
    let support_parsed = parse_source_file(support_src, RustEdition::Edition2024);
    let tests_parsed = parse_source_file(tests_src, RustEdition::Edition2024);

    let support_scope =
        summarize_source_file_scopes(&support_parsed.root, "src/test_support.rs", None);
    assert!(
        !support_scope.has_glob_other,
        "bare sibling glob `use unit::*;` before `mod unit` must not set has_glob_other"
    );
    assert_eq!(support_scope.bare_local_globs, vec![vec!["unit"]]);

    let tests_scope = summarize_source_file_scopes(&tests_parsed.root, "src/tests.rs", None);
    let root_parsed =
        parse_source_file("mod test_support;\nmod tests;\n", RustEdition::Edition2024);
    let root_scope = summarize_source_file_scopes(&root_parsed.root, "src/lib.rs", None);

    let mut children = BTreeMap::new();
    children.insert(
        ("src/lib.rs".to_string(), "test_support".to_string()),
        vec![Arc::clone(&support_scope)],
    );
    let mut roots = BTreeMap::new();
    roots.insert("src/lib.rs".to_string(), Arc::clone(&root_scope));
    let loader = CountingLoader {
        calls: AtomicUsize::new(0),
        map: BTreeMap::new(),
        children,
        roots,
    };

    let mut fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fctx.display_path = "src/tests.rs".to_string();
    fctx.crate_root_keys = Arc::new(vec!["src/lib.rs".to_string()]);
    fctx.known_deps = Some(Arc::new(["tokio".to_string()].into_iter().collect()));

    let mc = tests_parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
        .expect("macro call");
    let path = mc
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)
        .unwrap();
    let (lc, segs) = extract_path_segments(&path).unwrap();
    let res = resolve_path_at(
        lc,
        &segs,
        &path,
        &tests_scope,
        &EnvTier::Std,
        fctx.msrv,
        &fctx,
        &loader,
    );
    assert_eq!(res, Res::Path("tokio::pin".to_string()));
}
