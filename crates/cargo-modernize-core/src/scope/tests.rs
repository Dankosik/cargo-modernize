use super::*;
use crate::context::FileContext;
use crate::syntax_adapter::{FragmentEntryPoint, parse_snippet, parse_source_file};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingLoader {
    calls: AtomicUsize,
    map: BTreeMap<String, Vec<Arc<ModuleScopeSummary>>>,
    children: BTreeMap<(String, String), Vec<Arc<ModuleScopeSummary>>>,
    roots: BTreeMap<String, Arc<ModuleScopeSummary>>,
}

impl ParentScopeLoader for CountingLoader {
    fn load_parent_scopes(&self, scope_key: &str) -> Vec<Arc<ModuleScopeSummary>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.map.get(scope_key).cloned().unwrap_or_default()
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

fn resolve_in_file(
    leading_coloncolon: bool,
    segs: &[String],
    at_main_node: &SyntaxNode,
    file_scope: &Arc<ModuleScopeSummary>,
    fctx: &FileContext,
    parent_loader: &dyn ParentScopeLoader,
) -> Res {
    let env = ScopeResolveEnv {
        file_scope,
        effective_env_tier: &fctx.env_tier,
        effective_msrv: fctx.msrv,
        file_ctx: fctx,
        under_cfg_test: fctx.inherited.under_cfg_test,
        parent_loader,
    };
    env.resolve_path(leading_coloncolon, segs, at_main_node, None, &[])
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
    map.insert("src/inner/child.rs".to_string(), vec![declaring]);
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
    map.insert("cycle_a".to_string(), vec![cyclic]);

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

    let p0 = call_exprs[0].first_child().expect("callee 0");
    let (lc0, segs0) = extract_path_segments(&p0).expect("segs 0");
    let res0 = resolve_in_file(lc0, &segs0, &p0, &child_scope, &fctx, &loader);
    assert_eq!(
        res0,
        Res::Path("std::time::Duration::from_secs".to_string())
    );
    assert_eq!(loader.calls.load(Ordering::SeqCst), 1);

    let p1 = call_exprs[1].first_child().expect("callee 1");
    let (lc1, segs1) = extract_path_segments(&p1).expect("segs 1");
    let res1 = resolve_in_file(lc1, &segs1, &p1, &child_scope, &fctx, &loader);
    assert_ne!(
        res1,
        Res::Path("std::time::Duration::from_secs".to_string())
    );

    let cyc_scope = summarize_source_file_scopes(
        &child_parsed.root,
        "cycle_start",
        Some("cycle_a".to_string()),
    );
    let res_cyc = resolve_in_file(lc0, &segs0, &p0, &cyc_scope, &fctx, &loader);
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
    let p_vec = calls[0].first_child().expect("vec callee");
    let (lc_v, segs_v) = extract_path_segments(&p_vec).expect("vec segs");
    let res_vec = resolve_in_file(lc_v, &segs_v, &p_vec, &scope, &fctx, &());
    assert_ne!(res_vec, Res::Path("alloc::vec::Vec::new".to_string()));

    let p_dur = calls[1].first_child().expect("dur callee");
    let (lc_d, segs_d) = extract_path_segments(&p_dur).expect("dur segs");
    let res_dur = resolve_in_file(lc_d, &segs_d, &p_dur, &scope, &fctx, &());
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
    map.insert("src/sub.rs".to_string(), vec![Arc::clone(&root_scope)]);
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
        let callee = calls[idx].first_child().expect("callee");
        let (lc, segs) = extract_path_segments(&callee).expect("segs");
        resolve_in_file(lc, &segs, &callee, &sub_scope, &fctx, &loader)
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
        let callee = calls[idx].first_child().expect("callee");
        let (lc, segs) = extract_path_segments(&callee).expect("segs");
        resolve_in_file(lc, &segs, &callee, &scope, &fctx, &())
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
        let path = pt.first_child().expect("path");
        let (lc, segs) = extract_path_segments(&path).expect("segs");
        let res = resolve_in_file(lc, &segs, &path, &scope, &fctx, &());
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
        .expect("path");
    let (lc, segs) = extract_path_segments(&path).expect("segs");
    let res = resolve_in_file(lc, &segs, &path, &tests_scope, &fctx, &loader);
    assert_eq!(res, Res::Path("tokio::pin".to_string()));
}

#[test]
fn merge_scope_candidates_handles_empty_input_safely() {
    let reexports = ReexportsTable::builtin();
    assert_eq!(merge_scope_candidates(Vec::new(), reexports), None);
}

#[test]
fn scope_cst_depth_caps_fail_closed_without_stack_overflow() {
    let ed = RustEdition::Edition2024;

    let mut long_path = String::from("a");
    for _ in 0..(MAX_PATH_SEGMENTS + 20) {
        long_path.push_str("::a");
    }
    let path_node = parse_snippet(&long_path, FragmentEntryPoint::Expr, ed).expect("parse path");
    assert_eq!(extract_path_segments(&path_node), None);

    let mod_depth = MAX_INLINE_MOD_DEPTH + 10;
    let mut mod_src = String::new();
    for i in 0..mod_depth {
        mod_src.push_str(&format!("mod m{i} {{ "));
    }
    mod_src.push_str("fn leaf() { let _ = Duration::from_secs(1); }");
    for _ in 0..mod_depth {
        mod_src.push_str(" }");
    }
    let parsed_mods = parse_source_file(&mod_src, ed);
    let mod_scope = summarize_source_file_scopes(&parsed_mods.root, "src/deep_mods.rs", None);
    let mut cur = Arc::clone(&mod_scope);
    let mut indexed_depth = 0usize;
    while let Some(next) = cur.inline_children.values().next().cloned() {
        cur = next;
        indexed_depth += 1;
    }
    assert_eq!(indexed_depth, MAX_INLINE_MOD_DEPTH);

    let call = parsed_mods
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .expect("leaf call");
    let callee = call.first_child().expect("callee");
    let (lc, segs) = extract_path_segments(&callee).expect("segs");
    let fctx = FileContext::default_for_tests(RustMinorVersion::new(1, 100), ed);
    assert_eq!(
        resolve_in_file(lc, &segs, &callee, &mod_scope, &fctx, &()),
        Res::Unknown
    );

    let use_depth = MAX_USE_TREE_DEPTH + 10;
    let mut use_src = String::from("use ");
    for _ in 0..use_depth {
        use_src.push_str("a::{");
    }
    use_src.push_str("Item");
    for _ in 0..use_depth {
        use_src.push('}');
    }
    use_src.push(';');
    let parsed_use = parse_source_file(&use_src, ed);
    let use_scope = summarize_source_file_scopes(&parsed_use.root, "src/deep_use.rs", None);
    assert!(
        use_scope.has_glob_other,
        "exceeding MAX_USE_TREE_DEPTH must fail closed by marking has_glob_other"
    );
}

#[test]
fn step_super_scopes_deduplicates_diamond_parents_and_caps_super_chain() {
    let ed = RustEdition::Edition2024;
    let root_parsed = parse_source_file("use std::time::Duration;", ed);
    let root_scope = summarize_source_file_scopes(&root_parsed.root, "src/root.rs", None);

    let mut map: BTreeMap<String, Vec<Arc<ModuleScopeSummary>>> = BTreeMap::new();
    let mut prev_nodes = vec![Arc::clone(&root_scope)];
    for level in 1..=20 {
        let mut cur_nodes = Vec::new();
        for branch in 0..2 {
            let key = format!("src/l{level}_b{branch}.rs");
            let parsed = parse_source_file("", ed);
            let scope = summarize_source_file_scopes(&parsed.root, &key, Some(key.clone()));
            map.insert(key, prev_nodes.clone());
            cur_nodes.push(scope);
        }
        prev_nodes = cur_nodes;
    }

    let leaf_key = "src/leaf.rs".to_string();
    let super_chain = format!(
        "fn f() {{ let _ = {}Duration::from_secs(60); }}",
        "super::".repeat(21)
    );
    let leaf_parsed = parse_source_file(&super_chain, ed);
    let leaf_scope =
        summarize_source_file_scopes(&leaf_parsed.root, &leaf_key, Some(leaf_key.clone()));
    map.insert(leaf_key, prev_nodes);

    let loader = CountingLoader {
        calls: AtomicUsize::new(0),
        map,
        children: BTreeMap::new(),
        roots: BTreeMap::new(),
    };
    let fctx = FileContext::default_for_tests(RustMinorVersion::new(1, 100), ed);
    let call = leaf_parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .expect("call");
    let callee = call.first_child().expect("callee");
    let (lc, segs) = extract_path_segments(&callee).expect("segs");
    let res = resolve_in_file(lc, &segs, &callee, &leaf_scope, &fctx, &loader);
    assert_eq!(res, Res::Path("std::time::Duration::from_secs".to_string()));
    assert!(
        loader.calls.load(Ordering::SeqCst) <= 50,
        "diamond super traversal must deduplicate frontier instead of branching exponentially, got {} calls",
        loader.calls.load(Ordering::SeqCst)
    );

    let mut chain_map: BTreeMap<String, Vec<Arc<ModuleScopeSummary>>> = BTreeMap::new();
    let chain_len = 34usize;
    let mut prev_scope = Arc::clone(&root_scope);
    for level in 1..=chain_len {
        let key = format!("src/chain_{level}.rs");
        let parsed = parse_source_file("", ed);
        let scope = summarize_source_file_scopes(&parsed.root, &key, Some(key.clone()));
        chain_map.insert(key, vec![Arc::clone(&prev_scope)]);
        prev_scope = scope;
    }
    let chain_loader = CountingLoader {
        calls: AtomicUsize::new(0),
        map: chain_map,
        children: BTreeMap::new(),
        roots: BTreeMap::new(),
    };

    let at_cap_key = "src/chain_32.rs".to_string();
    let at_cap_src = format!(
        "fn f() {{ let _ = {}Duration::from_secs(60); }}",
        "super::".repeat(32)
    );
    let at_cap_parsed = parse_source_file(&at_cap_src, ed);
    let at_cap_scope =
        summarize_source_file_scopes(&at_cap_parsed.root, &at_cap_key, Some(at_cap_key.clone()));
    let at_cap_callee = at_cap_parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .and_then(|c| c.first_child())
        .expect("at-cap callee");
    let (alc, asegs) = extract_path_segments(&at_cap_callee).expect("at-cap segs");
    assert_eq!(
        resolve_in_file(
            alc,
            &asegs,
            &at_cap_callee,
            &at_cap_scope,
            &fctx,
            &chain_loader
        ),
        Res::Path("std::time::Duration::from_secs".to_string())
    );

    let calls_before_over_cap = chain_loader.calls.load(Ordering::SeqCst);
    let over_cap_key = format!("src/chain_{chain_len}.rs");
    let over_cap_src = format!(
        "fn f() {{ let _ = {}Duration::from_secs(60); }}",
        "super::".repeat(chain_len)
    );
    let over_cap_parsed = parse_source_file(&over_cap_src, ed);
    let over_cap_scope = summarize_source_file_scopes(
        &over_cap_parsed.root,
        &over_cap_key,
        Some(over_cap_key.clone()),
    );
    let over_cap_callee = over_cap_parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .and_then(|c| c.first_child())
        .expect("over-cap callee");
    let (olc, osegs) = extract_path_segments(&over_cap_callee).expect("over-cap segs");
    assert_eq!(
        resolve_in_file(
            olc,
            &osegs,
            &over_cap_callee,
            &over_cap_scope,
            &fctx,
            &chain_loader
        ),
        Res::Unknown
    );
    assert_eq!(
        chain_loader.calls.load(Ordering::SeqCst),
        calls_before_over_cap,
        "exceeding MAX_SUPER_STEPS must fail closed before querying parent_loader"
    );

    let mut fanout_map: BTreeMap<String, Vec<Arc<ModuleScopeSummary>>> = BTreeMap::new();
    let fanout_parents: Vec<Arc<ModuleScopeSummary>> = (0..65)
        .map(|i| {
            let parsed = parse_source_file("use std::time::Duration;", ed);
            summarize_source_file_scopes(&parsed.root, &format!("src/fan_{i}.rs"), None)
        })
        .collect();
    fanout_map.insert("src/fan_ok.rs".to_string(), fanout_parents[..64].to_vec());
    fanout_map.insert("src/fan_over.rs".to_string(), fanout_parents);
    let fanout_loader = CountingLoader {
        calls: AtomicUsize::new(0),
        map: fanout_map,
        children: BTreeMap::new(),
        roots: BTreeMap::new(),
    };
    let one_super_parsed =
        parse_source_file("fn f() { let _ = super::Duration::from_secs(60); }", ed);
    let one_super_callee = one_super_parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .and_then(|c| c.first_child())
        .expect("fanout callee");
    let (flc, fsegs) = extract_path_segments(&one_super_callee).expect("fanout segs");

    let fan_ok_scope = summarize_source_file_scopes(
        &one_super_parsed.root,
        "src/fan_ok.rs",
        Some("src/fan_ok.rs".to_string()),
    );
    assert_eq!(
        resolve_in_file(
            flc,
            &fsegs,
            &one_super_callee,
            &fan_ok_scope,
            &fctx,
            &fanout_loader
        ),
        Res::Path("std::time::Duration::from_secs".to_string())
    );

    let fan_over_scope = summarize_source_file_scopes(
        &one_super_parsed.root,
        "src/fan_over.rs",
        Some("src/fan_over.rs".to_string()),
    );
    assert_eq!(
        resolve_in_file(
            flc,
            &fsegs,
            &one_super_callee,
            &fan_over_scope,
            &fctx,
            &fanout_loader
        ),
        Res::Unknown
    );
}

#[test]
fn root_crate_qualification_and_macro_shadowing_handle_ancestors_blocks_and_editions() {
    let shadowed_src = r#"
mod core {}
mod inner {
    fn f() {
        let _ = x();
    }
}
"#;
    let parsed = parse_source_file(shadowed_src, RustEdition::Edition2024);
    let file_scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
    let anchor = parsed
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .expect("call anchor");
    let fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
    let qctx = RootCrateQualifyCtx {
        anchor: &anchor,
        fragment_node: None,
        intermediate_hosts: &[],
        file_scope: &file_scope,
        effective_env_tier: &EnvTier::NoStd { alloc: false },
        prelude_mode: PreludeMode::Implicit,
        file_ctx: &fctx,
        parent_loader: &(),
    };
    assert_eq!(
        qualify_root_mod(&qctx, "core::ffi", "std::ffi").as_deref(),
        Some("::core::ffi")
    );
    assert!(!is_macro_root_unshadowed(&MacroRootQuery {
        macro_path: "core::assert_eq",
        anchor: &anchor,
        fragment_node: None,
        intermediate_hosts: &[],
        file_scope: &file_scope,
        edition: RustEdition::Edition2024,
        prelude_mode: PreludeMode::Implicit,
        file_role: FileRole::CrateRoot,
    }));
    assert!(is_macro_root_unshadowed(&MacroRootQuery {
        macro_path: "::core::assert_eq",
        anchor: &anchor,
        fragment_node: None,
        intermediate_hosts: &[],
        file_scope: &file_scope,
        edition: RustEdition::Edition2024,
        prelude_mode: PreludeMode::Implicit,
        file_role: FileRole::CrateRoot,
    }));
    assert!(!is_macro_root_unshadowed(&MacroRootQuery {
        macro_path: "::core::assert_eq",
        anchor: &anchor,
        fragment_node: None,
        intermediate_hosts: &[],
        file_scope: &file_scope,
        edition: RustEdition::Edition2015,
        prelude_mode: PreludeMode::Implicit,
        file_role: FileRole::CrateRoot,
    }));

    let block_import_src = r#"
#![no_implicit_prelude]
fn f() {
    extern crate core;
    let _ = x();
}
"#;
    let parsed_imp = parse_source_file(block_import_src, RustEdition::Edition2024);
    let scope_imp = summarize_source_file_scopes(&parsed_imp.root, "src/lib.rs", None);
    let anchor_imp = parsed_imp
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .expect("call anchor");
    let qctx_imp = RootCrateQualifyCtx {
        anchor: &anchor_imp,
        fragment_node: None,
        intermediate_hosts: &[],
        file_scope: &scope_imp,
        effective_env_tier: &EnvTier::Std,
        prelude_mode: PreludeMode::NoImplicitPrelude,
        file_ctx: &fctx,
        parent_loader: &(),
    };
    assert_eq!(
        qualify_core_prefer(&qctx_imp, "core::ptr", "std::ptr").as_deref(),
        Some("core::ptr")
    );
}
