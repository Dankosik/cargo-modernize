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
    let under_cfg_test = LazyCfgTest::known(fctx.inherited.under_cfg_test);
    let env = ScopeResolveEnv {
        file_scope,
        effective_env_tier: &fctx.env_tier,
        effective_msrv: fctx.msrv,
        file_ctx: fctx,
        under_cfg_test: &under_cfg_test,
        parent_loader,
        block_cache: None,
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
        tree_alias_summary: ExternalAliasSummary::NONE,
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

#[test]
fn lazy_cfg_test_avoids_eval_for_normal_paths_and_handles_dev_deps_and_renames() {
    use std::collections::BTreeSet;

    let src = r#"
struct LocalThing;

fn check() {
    let _ = std::time::Duration::from_secs(60);
    let _ = Option::<u8>::None;
    let _ = serde::Serialize;
    let _ = LocalThing;
    let _ = dev_alias::TempDir::new();
}

mod bare_glob_mod {
    mod unit {
        pub fn helper() {}
    }
    use unit::*;

    fn check_glob() {
        let _ = helper();
    }
}
"#;
    let parsed = parse_source_file(src, RustEdition::Edition2024);
    let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);

    let mut fctx =
        FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
    fctx.known_deps = Some(Arc::new(BTreeSet::from(["serde".to_string()])));
    fctx.dev_known_deps = Some(Arc::new(BTreeSet::from([
        "serde".to_string(),
        "unit".to_string(),
        "tempfile".to_string(),
    ])));
    fctx.dep_renames = Arc::new(BTreeMap::new());
    fctx.dev_dep_renames = Arc::new(BTreeMap::from([(
        "dev_alias".to_string(),
        "tempfile".to_string(),
    )]));

    let calls: Vec<SyntaxNode> = parsed
        .root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
        .collect();
    assert!(calls.len() >= 3);
    let normal_anchor = &calls[0];
    let glob_anchor = calls.last().expect("glob call anchor");

    let (known_diff, rename_diff) = fctx.dev_deps_diff_parts();
    assert!(known_diff);
    assert!(rename_diff);

    let run_lazy = |anchor: &SyntaxNode, segs: &[&str], under_test: bool| -> (Res, usize) {
        let eval_calls = AtomicUsize::new(0);
        let eval = || {
            eval_calls.fetch_add(1, Ordering::SeqCst);
            under_test
        };
        let lazy = LazyCfgTest::lazy(false, known_diff, rename_diff, &eval);
        let env = ScopeResolveEnv {
            file_scope: &scope,
            effective_env_tier: &fctx.env_tier,
            effective_msrv: fctx.msrv,
            file_ctx: &fctx,
            under_cfg_test: &lazy,
            parent_loader: &(),
            block_cache: None,
        };
        let res = env.resolve_path_strs(false, segs, anchor, None, &[]);
        (res, eval_calls.load(Ordering::SeqCst))
    };

    let (res_std, calls_std) = run_lazy(normal_anchor, &["std", "time", "Duration"], false);
    assert_eq!(res_std, Res::Path("std::time::Duration".to_string()));
    assert_eq!(calls_std, 0, "std path must not evaluate under_cfg_test");

    let (res_opt, calls_opt) = run_lazy(normal_anchor, &["Option"], false);
    assert_eq!(res_opt, Res::Path("core::option::Option".to_string()));
    assert_eq!(
        calls_opt, 0,
        "prelude path must not evaluate under_cfg_test"
    );

    let (res_serde, calls_serde) = run_lazy(normal_anchor, &["serde", "Serialize"], false);
    assert_eq!(res_serde, Res::Path("serde::Serialize".to_string()));
    assert_eq!(
        calls_serde, 0,
        "unrenamed normal dep path must not evaluate under_cfg_test"
    );

    let (res_local, calls_local) = run_lazy(normal_anchor, &["LocalThing"], false);
    assert_eq!(res_local, Res::Local);
    assert_eq!(
        calls_local, 0,
        "local item must not evaluate under_cfg_test"
    );

    let (res_dev_out, calls_dev_out) = run_lazy(normal_anchor, &["dev_alias", "TempDir"], false);
    assert_eq!(res_dev_out, Res::Path("dev_alias::TempDir".to_string()));
    assert_eq!(calls_dev_out, 1);

    let (res_dev_in, calls_dev_in) = run_lazy(normal_anchor, &["dev_alias", "TempDir"], true);
    assert_eq!(res_dev_in, Res::Path("tempfile::TempDir".to_string()));
    assert_eq!(calls_dev_in, 1);

    let (res_glob_out, calls_glob_out) = run_lazy(glob_anchor, &["helper"], false);
    assert_eq!(
        res_glob_out,
        Res::Local,
        "outside #[cfg(test)], bare `use unit::*;` resolves to local `mod unit`"
    );
    assert_eq!(calls_glob_out, 1);

    let (res_glob_in, calls_glob_in) = run_lazy(glob_anchor, &["helper"], true);
    assert_eq!(
        res_glob_in,
        Res::Unknown,
        "under #[cfg(test)], dev-only dep `unit` makes bare `use unit::*;` ambiguous"
    );
    assert_eq!(calls_glob_in, 1);

    let (res_glob_std_out, _) = run_lazy(glob_anchor, &["std", "time", "Duration"], false);
    assert_eq!(
        res_glob_std_out,
        Res::Path("std::time::Duration".to_string()),
        "outside #[cfg(test)], local `use unit::*;` does not shadow std"
    );
    let (res_glob_std_in, _) = run_lazy(glob_anchor, &["std", "time", "Duration"], true);
    assert_eq!(
        res_glob_std_in,
        Res::Unknown,
        "under #[cfg(test)], dev-only dep glob `use unit::*;` must remain conservatively Unknown"
    );
}

#[test]
fn block_scope_resolution_and_cache_handle_unshadowed_shadowed_macros_and_local_items() {
    let ed = RustEdition::Edition2024;
    let fctx = FileContext::default_for_tests(RustMinorVersion::new(1, 100), ed);

    let resolve_calls_with_cache = |src: &str| -> (Vec<Res>, usize, Vec<Option<String>>) {
        let parsed = parse_source_file(src, ed);
        let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
        let cache = BlockScopeCache::new();
        let under_test = LazyCfgTest::known(false);
        let env = ScopeResolveEnv {
            file_scope: &scope,
            effective_env_tier: &fctx.env_tier,
            effective_msrv: fctx.msrv,
            file_ctx: &fctx,
            under_cfg_test: &under_test,
            parent_loader: &(),
            block_cache: Some(&cache),
        };
        let calls: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .collect();
        let mut results = Vec::new();
        let mut quals = Vec::new();
        for call in &calls {
            let callee = call.first_child().expect("callee");
            let res = with_path_segments(&callee, |lc, segs| {
                env.resolve_path_strs(lc, segs, &callee, None, &[])
            })
            .expect("callee path");
            results.push(res);
            let qctx = RootCrateQualifyCtx {
                anchor: call,
                fragment_node: None,
                intermediate_hosts: &[],
                file_scope: &scope,
                effective_env_tier: &fctx.env_tier,
                prelude_mode: PreludeMode::Implicit,
                file_ctx: &fctx,
                parent_loader: &(),
            };
            quals.push(qualify_core_prefer(&qctx, "core::pin", "std::pin"));
        }
        (results, cache.len(), quals)
    };

    let unshadowed_src = r#"
use std::time::Duration;
#[test]
fn test_with_std_macros() {
    assert_eq!(1, 1);
    assert!(true);
    println!("hi");
    let _ = format!("ok");
    let _ = vec![1, 2];
    let _ = dbg!(3);
    let _ = Duration::from_secs(60);
    let _ = Duration::from_millis(1000);
}
"#;
    let (res_unsh, cached_unsh, quals_unsh) = resolve_calls_with_cache(unshadowed_src);
    assert_eq!(
        res_unsh,
        vec![
            Res::Path("std::time::Duration::from_secs".to_string()),
            Res::Path("std::time::Duration::from_millis".to_string()),
        ]
    );
    assert_eq!(
        cached_unsh, 1,
        "repeated queries in one function must reuse one cached block entry"
    );
    assert_eq!(
        quals_unsh,
        vec![Some("core::pin".to_string()), Some("core::pin".to_string())]
    );

    let mod_shadowed_println = r#"
use std::time::Duration;
macro_rules! println { ($($t:tt)*) => {}; }
fn f() {
    println!("hi");
    let _ = Duration::from_secs(60);
}
"#;
    let (res_mod_sh, _, quals_mod_sh) = resolve_calls_with_cache(mod_shadowed_println);
    assert_eq!(
        res_mod_sh,
        vec![Res::Unknown],
        "module-level macro_rules! println must make sibling println! opaque"
    );
    assert_eq!(quals_mod_sh, vec![Some("::core::pin".to_string())]);

    let block_shadowed_assert = r#"
use std::time::Duration;
fn f() {
    macro_rules! assert_eq { ($($t:tt)*) => {}; }
    assert_eq!(1, 1);
    let _ = Duration::from_secs(60);
}
"#;
    let (res_blk_sh, _, quals_blk_sh) = resolve_calls_with_cache(block_shadowed_assert);
    assert_eq!(
        res_blk_sh,
        vec![Res::Unknown],
        "block-local macro_rules! assert_eq must make sibling assert_eq! opaque"
    );
    assert_eq!(quals_blk_sh, vec![Some("::core::pin".to_string())]);

    let use_shadowed_println = r#"
use std::time::Duration;
use custom::println;
fn f() {
    println!("hi");
    let _ = Duration::from_secs(60);
}
"#;
    let (res_use_sh, _, _) = resolve_calls_with_cache(use_shadowed_println);
    assert_eq!(
        res_use_sh,
        vec![Res::Unknown],
        "`use custom::println;` must make sibling println! opaque"
    );

    let local_use_and_struct = r#"
use std::time::Duration;
fn with_local_use() {
    use other::Duration;
    assert_eq!(1, 1);
    let _ = Duration::from_secs(60);
    let _ = Duration::from_millis(1000);
}
fn with_local_struct() {
    struct Duration;
    println!("hi");
    let _ = Duration::from_secs(60);
}
"#;
    let (res_local_items, cached_local, _) = resolve_calls_with_cache(local_use_and_struct);
    assert_eq!(
        res_local_items,
        vec![
            Res::Path("other::Duration::from_secs".to_string()),
            Res::Path("other::Duration::from_millis".to_string()),
            Res::Local,
        ]
    );
    assert_eq!(cached_local, 2);

    let opaque_custom = r#"
use std::time::Duration;
fn single_opaque() {
    foo!();
    let _ = Duration::from_secs(60);
}
fn two_opaque() {
    foo!();
    bar!();
    let _ = Duration::from_secs(60);
}
"#;
    let (res_opaque, _, quals_opaque) = resolve_calls_with_cache(opaque_custom);
    assert_eq!(res_opaque, vec![Res::Unknown, Res::Unknown]);
    assert_eq!(
        quals_opaque,
        vec![
            Some("::core::pin".to_string()),
            Some("::core::pin".to_string()),
        ]
    );

    let self_vs_sibling_src = r#"
use std::time::Duration;
fn only_self_opaque() {
    foo!(Duration::from_secs(60));
}
fn self_plus_sibling_opaque() {
    bar!();
    foo!(Duration::from_secs(60));
}
"#;
    let parsed_svs = parse_source_file(self_vs_sibling_src, ed);
    let scope_svs = summarize_source_file_scopes(&parsed_svs.root, "src/lib.rs", None);
    let cache_svs = BlockScopeCache::new();
    let under_test_svs = LazyCfgTest::known(false);
    let env_svs = ScopeResolveEnv {
        file_scope: &scope_svs,
        effective_env_tier: &fctx.env_tier,
        effective_msrv: fctx.msrv,
        file_ctx: &fctx,
        under_cfg_test: &under_test_svs,
        parent_loader: &(),
        block_cache: Some(&cache_svs),
    };
    let foo_macros: Vec<SyntaxNode> = parsed_svs
        .root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::MACRO_CALL && n.text().to_string().starts_with("foo!"))
        .collect();
    assert_eq!(foo_macros.len(), 2);
    assert_eq!(
        env_svs.resolve_path_strs(false, &["Duration", "from_secs"], &foo_macros[0], None, &[]),
        Res::Path("std::time::Duration::from_secs".to_string()),
        "enclosing opaque macro must not poison path anchored at itself"
    );
    assert_eq!(
        env_svs.resolve_path_strs(false, &["Duration", "from_secs"], &foo_macros[1], None, &[]),
        Res::Unknown,
        "distinct sibling opaque macro bar!() must poison path anchored at foo!()"
    );
}

#[test]
fn with_path_segments_handles_inline_overflow_and_max_cap() {
    let ed = RustEdition::Edition2024;
    let check = |expr: &str, want_cc: bool, want_segs: &[&str]| {
        let node = parse_snippet(expr, FragmentEntryPoint::Expr, ed).expect("parse expr");
        let got = with_path_segments(&node, |lc, segs| {
            (lc, segs.iter().map(|&s| s.to_string()).collect::<Vec<_>>())
        })
        .expect("path segments");
        let want: Vec<String> = want_segs.iter().map(|&s| s.to_string()).collect();
        assert_eq!(got, (want_cc, want), "expr `{expr}`");
    };

    check("r#Duration", false, &["Duration"]);
    check("::std::time::Duration", true, &["std", "time", "Duration"]);
    check(
        "a::b::c::d::e::f::g::h",
        false,
        &["a", "b", "c", "d", "e", "f", "g", "h"],
    );
    check(
        "::a::b::c::d::e::f::g::h::i::j",
        true,
        &["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"],
    );

    let anchor_expr = parse_snippet(
        "<Vec<u8> as IntoIterator>::into_iter",
        FragmentEntryPoint::Expr,
        ed,
    )
    .expect("parse anchored");
    assert_eq!(
        with_path_segments(&anchor_expr, |lc, s| (lc, s.len())),
        None
    );

    let exact_cap = (0..MAX_PATH_SEGMENTS)
        .map(|i| format!("s{i}"))
        .collect::<Vec<_>>()
        .join("::");
    let exact_node = parse_snippet(&exact_cap, FragmentEntryPoint::Expr, ed).expect("exact cap");
    assert_eq!(
        with_path_segments(&exact_node, |_, s| s.len()),
        Some(MAX_PATH_SEGMENTS)
    );

    let over_cap = (0..=MAX_PATH_SEGMENTS)
        .map(|i| format!("s{i}"))
        .collect::<Vec<_>>()
        .join("::");
    let over_node = parse_snippet(&over_cap, FragmentEntryPoint::Expr, ed).expect("over cap");
    assert_eq!(with_path_segments(&over_node, |_, s| s.len()), None);
}
