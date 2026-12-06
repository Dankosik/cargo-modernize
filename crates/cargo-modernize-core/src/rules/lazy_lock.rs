//! `std::sync::LazyLock` lifting rule (`std-lazy-lock`) with static capture and shadowing analysis.

use super::DispatchHints;
use crate::preds::Tri;
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::syntax_adapter::ast::{HasGenericParams, HasLoopBody, HasName, HasVisibility};
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast, ast_utils, non_noise_tokens,
    parse_string_token_value, strip_raw_ident,
};
use rustc_hash::FxHashSet;

pub(crate) const RULES: &[RuleSpec] = &[STD_LAZY_LOCK, STD_ONCE_LOCK];

// ============================================================================
// 8. `std-lazy-lock` (1.80::lib::lazy_cell, C1, `std` / `core::cell`)
// ============================================================================

pub(crate) const STD_LAZY_LOCK: RuleSpec = RuleSpec {
    id: "std-lazy-lock",
    root_kinds: &[
        SyntaxKind::STATIC,
        SyntaxKind::MACRO_CALL,
        SyntaxKind::PATH_TYPE,
    ],
    filter: DetectorFilter::any_ident(&["Lazy", "OnceLock", "lazy_static"]),
    dispatch: DispatchHints {
        dep_gate: Some(|rk, fc, _| match rk {
            SyntaxKind::MACRO_CALL => fc.has_dependency_anywhere("lazy_static"),
            SyntaxKind::PATH_TYPE => fc.has_dependency_anywhere("once_cell"),
            _ => true,
        }),
        ..DispatchHints::DEFAULT
    },
    check: check_std_lazy_lock,
};

pub(crate) const STD_ONCE_LOCK: RuleSpec = RuleSpec {
    id: "std-once-lock",
    root_kinds: &[SyntaxKind::PATH_TYPE, SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["OnceCell"]),
    dispatch: DispatchHints {
        call_names: &["new", "with_value"],
        dep_gate: Some(|_, fc, _| fc.has_dependency_anywhere("once_cell")),
        ..DispatchHints::DEFAULT
    },
    check: check_std_once_lock,
};

fn check_std_lazy_lock(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if let Some(mc) = ast::MacroCall::cast(n.clone()) {
        if !ctx.has_dependency("lazy_static", n) || !ctx.supports_std(n) {
            return;
        }
        let Some(path) = mc.path() else { return };
        let resolved = ctx.resolves_to_external_dep(path.syntax(), &["lazy_static::lazy_static"]);
        if resolved != Tri::No
            || (ast_utils::path_eq_segments(path.syntax(), &["lazy_static"])
                && (ctx.resolves_to(path.syntax(), &["lazy_static::lazy_static"]) == Tri::Unknown
                    || ctx.resolves_to(path.syntax(), &["lazy_static"]) == Tri::Yes))
        {
            let mut em = ctx
                .emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Reading);
            if resolved == Tri::Unknown {
                em = em.downgrade_to_check(
                    "opaque glob import in scope; verify `lazy_static!` resolves to external crate",
                );
            }
            let _ = em;
        }
        return;
    }

    if let Some(path_ty) = ast::PathType::cast(n.clone()) {
        if n.parent().is_some_and(|p| p.kind() == SyntaxKind::STATIC) {
            return;
        }
        if !ctx.has_dependency("once_cell", n) {
            return;
        }
        let Some(path) = path_ty.path() else { return };
        let targets: &[&str] = if ctx.supports_std(n) {
            &["once_cell::unsync::Lazy", "once_cell::sync::Lazy"]
        } else {
            &["once_cell::unsync::Lazy"]
        };
        let res = ctx.resolves_to_external_dep(path.syntax(), targets);
        if res != Tri::No {
            let mut em = ctx
                .emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Build);
            if res == Tri::Unknown {
                em = em.downgrade_to_check(
                    "opaque glob import in scope; verify `once_cell` path resolves to external crate",
                );
            }
            let _ = em;
        }
        return;
    }

    let Some(st) = ast::Static::cast(n.clone()) else {
        return;
    };
    let Some(ty) = st.ty() else {
        return;
    };
    let Some(path_ty) = ast::PathType::cast(ty.syntax().clone()) else {
        return;
    };
    let Some(path) = path_ty.path() else { return };

    // Form 1: `static X: once_cell::{sync,unsync}::Lazy<T> = Lazy::new(|| ...);`
    // (including `thread_local! { static X: once_cell::unsync::Lazy<T> = ...; }`).
    if ctx.has_dependency("once_cell", n) {
        let targets: &[&str] = if ctx.supports_std(n) {
            &["once_cell::unsync::Lazy", "once_cell::sync::Lazy"]
        } else {
            &["once_cell::unsync::Lazy"]
        };
        let res = ctx.resolves_to_external_dep(path.syntax(), targets);
        if res != Tri::No {
            let mut em = ctx
                .emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Build);
            if res == Tri::Unknown {
                em = em.downgrade_to_check(
                    "opaque glob import in scope; verify `once_cell` path resolves to external crate",
                );
            }
            let _ = em;
            return;
        }
    }

    // Form 2: Private `static X: std::sync::OnceLock<T> = OnceLock::new();` with a single
    // non-capturing `X.get_or_init(|| ...)` / `X.get_or_init(init_fn)` in its lexical owner scope.
    if !ctx.supports_std(n) {
        return;
    }
    if st.visibility().is_some() || st.mut_token().is_some() {
        return;
    }
    if static_has_external_linkage_attr(n) {
        ctx.reject(
            n,
            "static carries external linkage attribute (`no_mangle` / `export_name`)",
        );
        return;
    }
    if ctx.resolves_to(path.syntax(), &["std::sync::OnceLock"]) != Tri::Yes {
        return;
    }
    let Some(init) = st.body() else { return };
    let Some((init_callee, init_args)) = ast_utils::match_call(init.syntax()) else {
        return;
    };
    if !init_args.is_empty() {
        return;
    }
    let init_is_oncelock_new = ast::PathExpr::cast(ast_utils::peel_parens(&init_callee))
        .and_then(|pe| pe.path())
        .is_some_and(|p| {
            p.segment()
                .and_then(|s| s.name_ref())
                .and_then(|nr| nr.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == "new")
                && p.qualifier().is_some_and(|q| {
                    ctx.resolves_to(q.syntax(), &["std::sync::OnceLock"]) == Tri::Yes
                })
        });
    if !init_is_oncelock_new {
        return;
    }
    let Some(static_name) = st
        .name()
        .and_then(|nm| nm.ident_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
    else {
        return;
    };
    let Some(owner_scope) = n.ancestors().skip(1).find(|a| {
        matches!(
            a.kind(),
            SyntaxKind::BLOCK_EXPR | SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE
        )
    }) else {
        return;
    };

    // Out-of-line child modules (`mod sub;`) can access private parent-module statics via `super::X`.
    let is_mod_scope = matches!(
        owner_scope.kind(),
        SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE
    );
    if is_mod_scope
        && owner_scope
            .descendants()
            .filter_map(ast::Module::cast)
            .any(|m| m.syntax() != &owner_scope && m.item_list().is_none())
    {
        ctx.reject(
            n,
            format!(
                "`{static_name}` sits in a module with an out-of-line child `mod ...;`; cannot prove single `get_or_init` usage across files"
            ),
        );
        return;
    }

    let mut ref_nodes = Vec::new();
    if let Err(reason) = collect_oncelock_refs(
        &owner_scope,
        &owner_scope,
        n.text_range(),
        &static_name,
        is_mod_scope,
        false,
        &mut ref_nodes,
    ) {
        ctx.reject(n, format!("`{static_name}` {reason}"));
        return;
    }
    if ref_nodes.len() != 1 {
        ctx.reject(
            n,
            format!(
                "`OnceLock` static `{static_name}` has {} reference(s) in scope (requires single `get_or_init` site)",
                ref_nodes.len()
            ),
        );
        return;
    }
    let single_ref = &ref_nodes[0];
    // Climb plain parens to find direct `STATIC.get_or_init(arg)` receiver position.
    let mut cur = single_ref.clone();
    while let Some(p) = cur.parent() {
        if p.kind() == SyntaxKind::PAREN_EXPR {
            cur = p;
        } else {
            break;
        }
    }
    let Some(parent_call) = cur.parent() else {
        return;
    };
    let Some((recv, method_tok, call_args)) = ast_utils::match_method_call(&parent_call) else {
        ctx.reject(
            n,
            format!("`{static_name}` is not called directly with `.get_or_init(...)`"),
        );
        return;
    };
    if recv != cur || strip_raw_ident(method_tok.text()) != "get_or_init" || call_args.len() != 1 {
        ctx.reject(
            n,
            format!("`{static_name}` uses a method other than `.get_or_init(...)`"),
        );
        return;
    }

    let outer = collect_enclosing_outer_bindings(&parent_call, &owner_scope);
    let init_fn = ast_utils::peel_parens(&call_args[0]);
    let can_lift_to_static = if init_fn.kind() == SyntaxKind::PATH_EXPR {
        !expr_captures_outer(
            &init_fn,
            &outer,
            &FxHashSet::default(),
            outer.in_impl_or_trait,
        )
    } else if let Some(cl) = ast::ClosureExpr::cast(init_fn) {
        let zero_params = cl
            .param_list()
            .is_some_and(|pl| pl.params().next().is_none());
        let not_async = !cl
            .syntax()
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::ASYNC_KW);
        if zero_params
            && not_async
            && let Some(body) = cl.body()
        {
            !expr_captures_outer(
                body.syntax(),
                &outer,
                &FxHashSet::default(),
                outer.in_impl_or_trait,
            )
        } else {
            false
        }
    } else {
        false
    };

    if !can_lift_to_static {
        ctx.reject(
            n,
            "`get_or_init` initializer captures local variables, parameters, outer generics, or `self` and cannot become `static LazyLock::new`",
        );
        return;
    }
    ctx.emit(ast_utils::non_attr_range(n), None)
        .message("replace single-initializer `static OnceLock` with `std::sync::LazyLock` (stabilized in Rust 1.80)")
        .verified_by(VerifiedBy::Build);
}

fn static_has_external_linkage_attr(static_node: &SyntaxNode) -> bool {
    static_node
        .children()
        .filter(|c| c.kind() == SyntaxKind::ATTR)
        .any(|attr| {
            non_noise_tokens(&attr).any(|t| {
                t.kind() == SyntaxKind::IDENT
                    && matches!(strip_raw_ident(t.text()), "no_mangle" | "export_name")
            })
        })
}

fn decl_item_name(item: &SyntaxNode) -> Option<String> {
    if !matches!(
        item.kind(),
        SyntaxKind::STATIC
            | SyntaxKind::CONST
            | SyntaxKind::FN
            | SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::TYPE_ALIAS
            | SyntaxKind::TRAIT
            | SyntaxKind::MODULE
    ) {
        return None;
    }
    item.children()
        .find(|ch| ch.kind() == SyntaxKind::NAME)
        .and_then(|nm| nm.first_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
}

fn block_has_shadowing_item(block: &SyntaxNode, name: &str) -> bool {
    let Some(sl) = ast::BlockExpr::cast(block.clone()).and_then(|b| b.stmt_list()) else {
        return false;
    };
    sl.syntax().children().any(|c| {
        matches!(
            c.kind(),
            SyntaxKind::STATIC | SyntaxKind::CONST | SyntaxKind::FN
        ) && decl_item_name(&c).as_deref() == Some(name)
    })
}

fn collect_decl_item_names(container: &SyntaxNode, out: &mut FxHashSet<String>) {
    for child in container.children() {
        if let Some(name) = decl_item_name(&child) {
            out.insert(name);
        }
    }
}

fn pat_binds_name(pat: &SyntaxNode, name: &str) -> bool {
    let mut bound = FxHashSet::default();
    collect_pat_bindings(pat, &mut bound);
    bound.contains(name)
}

#[allow(clippy::too_many_arguments)]
fn collect_oncelock_refs(
    node: &SyntaxNode,
    owner_scope: &SyntaxNode,
    static_range: TextRange,
    static_name: &str,
    is_mod_scope: bool,
    bare_shadowed: bool,
    out: &mut Vec<SyntaxNode>,
) -> Result<(), &'static str> {
    if node.text_range() == static_range {
        return Ok(());
    }
    match node.kind() {
        SyntaxKind::MACRO_CALL => {
            if ast_utils::mentions_ident(node, static_name) {
                return Err(
                    "is referenced inside a macro call; cannot prove single `get_or_init` usage",
                );
            }
            return Ok(());
        }
        SyntaxKind::USE => {
            if ast_utils::mentions_ident(node, static_name) {
                return Err(
                    "is referenced by a `use` import; cannot prove single `get_or_init` usage",
                );
            }
            return Ok(());
        }
        SyntaxKind::PATH_EXPR => {
            if let Some((leading_cc, segs)) = extract_path_segments(node)
                && segs.last().map(String::as_str) == Some(static_name)
            {
                let is_bare = !leading_cc && segs.len() == 1 && !bare_shadowed;
                let is_qualified_mod_ref = is_mod_scope
                    && segs.len() >= 2
                    && !leading_cc
                    && matches!(segs[0].as_str(), "self" | "super" | "crate");
                if is_bare || is_qualified_mod_ref {
                    out.push(node.clone());
                }
            }
            // Still recurse into any generic args / child expressions if present.
        }
        SyntaxKind::MODULE if node != owner_scope => {
            // Bare `X` inside a nested inline `mod` cannot resolve to parent's `static X` without `use`
            // (which is caught above); qualified `super::X` / `crate::...::X` is still tracked!
            for child in node.children() {
                collect_oncelock_refs(
                    &child,
                    owner_scope,
                    static_range,
                    static_name,
                    is_mod_scope,
                    true,
                    out,
                )?;
            }
            return Ok(());
        }
        SyntaxKind::BLOCK_EXPR => {
            let mut shadowed = bare_shadowed
                || (node != owner_scope && block_has_shadowing_item(node, static_name));
            if let Some(sl) = ast::BlockExpr::cast(node.clone()).and_then(|b| b.stmt_list()) {
                for stmt in sl.syntax().children() {
                    if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                        if let Some(init) = ls.initializer() {
                            collect_oncelock_refs(
                                init.syntax(),
                                owner_scope,
                                static_range,
                                static_name,
                                is_mod_scope,
                                shadowed,
                                out,
                            )?;
                        }
                        if let Some(le) = ls.let_else() {
                            collect_oncelock_refs(
                                le.syntax(),
                                owner_scope,
                                static_range,
                                static_name,
                                is_mod_scope,
                                shadowed,
                                out,
                            )?;
                        }
                        if let Some(pat) = ls.pat()
                            && pat_binds_name(pat.syntax(), static_name)
                        {
                            shadowed = true;
                        }
                    } else {
                        collect_oncelock_refs(
                            &stmt,
                            owner_scope,
                            static_range,
                            static_name,
                            is_mod_scope,
                            shadowed,
                            out,
                        )?;
                    }
                }
            }
            return Ok(());
        }
        SyntaxKind::FN => {
            if let Some(f) = ast::Fn::cast(node.clone()) {
                let param_shadows = f.param_list().is_some_and(|pl| {
                    pl.params()
                        .filter_map(|p| p.pat())
                        .any(|pat| pat_binds_name(pat.syntax(), static_name))
                });
                let body_range = f.body().map(|b| b.syntax().text_range());
                for child in node.children() {
                    let child_shadowed = if body_range == Some(child.text_range()) {
                        bare_shadowed || param_shadows
                    } else {
                        bare_shadowed
                    };
                    collect_oncelock_refs(
                        &child,
                        owner_scope,
                        static_range,
                        static_name,
                        is_mod_scope,
                        child_shadowed,
                        out,
                    )?;
                }
                return Ok(());
            }
        }
        SyntaxKind::CLOSURE_EXPR => {
            if let Some(cl) = ast::ClosureExpr::cast(node.clone()) {
                let param_shadows = cl.param_list().is_some_and(|pl| {
                    pl.params()
                        .filter_map(|p| p.pat())
                        .any(|pat| pat_binds_name(pat.syntax(), static_name))
                });
                let body_range = cl.body().map(|b| b.syntax().text_range());
                for child in node.children() {
                    let child_shadowed = if body_range == Some(child.text_range()) {
                        bare_shadowed || param_shadows
                    } else {
                        bare_shadowed
                    };
                    collect_oncelock_refs(
                        &child,
                        owner_scope,
                        static_range,
                        static_name,
                        is_mod_scope,
                        child_shadowed,
                        out,
                    )?;
                }
                return Ok(());
            }
        }
        SyntaxKind::FOR_EXPR => {
            if let Some(fe) = ast::ForExpr::cast(node.clone()) {
                let pat_shadows = fe
                    .pat()
                    .is_some_and(|pat| pat_binds_name(pat.syntax(), static_name));
                if let Some(iter) = fe.iterable() {
                    collect_oncelock_refs(
                        iter.syntax(),
                        owner_scope,
                        static_range,
                        static_name,
                        is_mod_scope,
                        bare_shadowed,
                        out,
                    )?;
                }
                if let Some(body) = fe.loop_body() {
                    collect_oncelock_refs(
                        body.syntax(),
                        owner_scope,
                        static_range,
                        static_name,
                        is_mod_scope,
                        bare_shadowed || pat_shadows,
                        out,
                    )?;
                }
                return Ok(());
            }
        }
        SyntaxKind::MATCH_ARM => {
            if let Some(ma) = ast::MatchArm::cast(node.clone()) {
                let pat_shadows = ma
                    .pat()
                    .is_some_and(|pat| pat_binds_name(pat.syntax(), static_name));
                if let Some(g) = ma.guard() {
                    collect_oncelock_refs(
                        g.syntax(),
                        owner_scope,
                        static_range,
                        static_name,
                        is_mod_scope,
                        bare_shadowed || pat_shadows,
                        out,
                    )?;
                }
                if let Some(e) = ma.expr() {
                    collect_oncelock_refs(
                        e.syntax(),
                        owner_scope,
                        static_range,
                        static_name,
                        is_mod_scope,
                        bare_shadowed || pat_shadows,
                        out,
                    )?;
                }
                return Ok(());
            }
        }
        _ => {}
    }
    for child in node.children() {
        collect_oncelock_refs(
            &child,
            owner_scope,
            static_range,
            static_name,
            is_mod_scope,
            bare_shadowed,
            out,
        )?;
    }
    Ok(())
}

struct EnclosingOuterBindings {
    locals: FxHashSet<String>,
    local_items: FxHashSet<String>,
    generics: FxHashSet<String>,
    in_impl_or_trait: bool,
}

fn collect_pat_bindings(pat: &SyntaxNode, out: &mut FxHashSet<String>) {
    for ip in pat.descendants().filter_map(ast::IdentPat::cast) {
        if let Some(tok) = ip.name().and_then(|nm| nm.ident_token()) {
            let s = strip_raw_ident(tok.text());
            if s != "_" {
                out.insert(s.to_string());
            }
        }
    }
}

fn collect_type_and_const_generic_params(
    gpl: &ast::GenericParamList,
    out: &mut FxHashSet<String>,
) -> bool {
    let mut saw_any = false;
    for gp in gpl.generic_params() {
        if matches!(
            gp,
            ast::GenericParam::TypeParam(_) | ast::GenericParam::ConstParam(_)
        ) && let Some(tok) = gp
            .syntax()
            .children()
            .find(|c| c.kind() == SyntaxKind::NAME)
            .and_then(|nm| nm.first_token())
        {
            out.insert(strip_raw_ident(tok.text()).to_string());
            saw_any = true;
        }
    }
    saw_any
}

fn collect_enclosing_outer_bindings(
    at: &SyntaxNode,
    owner_scope: &SyntaxNode,
) -> EnclosingOuterBindings {
    let mut locals = FxHashSet::default();
    let mut local_items = FxHashSet::default();
    let mut generics = FxHashSet::default();
    let mut in_impl_or_trait = false;
    let mut strictly_inside_owner = true;
    let at_start = at.text_range().start();
    for anc in at.ancestors() {
        if anc == *owner_scope {
            strictly_inside_owner = false;
        }
        match anc.kind() {
            SyntaxKind::BLOCK_EXPR => {
                if let Some(blk) = ast::BlockExpr::cast(anc)
                    && let Some(sl) = blk.stmt_list()
                {
                    if strictly_inside_owner {
                        collect_decl_item_names(sl.syntax(), &mut local_items);
                    }
                    for stmt in sl.syntax().children() {
                        if stmt.text_range().end() <= at_start
                            && let Some(ls) = ast::LetStmt::cast(stmt)
                            && let Some(pat) = ls.pat()
                        {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::MODULE if strictly_inside_owner => {
                if let Some(m) = ast::Module::cast(anc)
                    && let Some(il) = m.item_list()
                {
                    collect_decl_item_names(il.syntax(), &mut local_items);
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(anc)
                    && let Some(cond) = ie.condition()
                {
                    for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                        if let Some(pat) = le.pat() {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(anc)
                    && let Some(cond) = we.condition()
                {
                    for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                        if let Some(pat) = le.pat() {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(anc)
                    && let Some(pat) = fe.pat()
                {
                    collect_pat_bindings(pat.syntax(), &mut locals);
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(anc)
                    && let Some(pat) = ma.pat()
                {
                    collect_pat_bindings(pat.syntax(), &mut locals);
                }
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(anc)
                    && let Some(pl) = cl.param_list()
                {
                    for p in pl.params() {
                        if let Some(pat) = p.pat() {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::FN => {
                if let Some(f) = ast::Fn::cast(anc) {
                    if let Some(pl) = f.param_list() {
                        for p in pl.params() {
                            if let Some(pat) = p.pat() {
                                collect_pat_bindings(pat.syntax(), &mut locals);
                            }
                        }
                    }
                    if let Some(gpl) = f.generic_param_list() {
                        collect_type_and_const_generic_params(&gpl, &mut generics);
                    }
                }
            }
            SyntaxKind::IMPL => {
                // Even non-generic `impl Foo` forbids using outer `Self` inside a `static` item (E0401).
                in_impl_or_trait = true;
                if let Some(im) = ast::Impl::cast(anc)
                    && let Some(gpl) = im.generic_param_list()
                {
                    collect_type_and_const_generic_params(&gpl, &mut generics);
                }
            }
            SyntaxKind::TRAIT => {
                in_impl_or_trait = true;
                if let Some(tr) = ast::Trait::cast(anc)
                    && let Some(gpl) = tr.generic_param_list()
                {
                    collect_type_and_const_generic_params(&gpl, &mut generics);
                }
            }
            _ => {}
        }
    }
    EnclosingOuterBindings {
        locals,
        local_items,
        generics,
        in_impl_or_trait,
    }
}

fn token_is_self_mod_path(tok: &SyntaxToken) -> bool {
    tok.parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .is_some_and(|p| {
            p.kind() == SyntaxKind::PATH
                && p.parent().is_some_and(|pp| pp.kind() == SyntaxKind::PATH)
        })
}

fn path_uses_outer_self_or_generic(
    path_node: &SyntaxNode,
    outer: &EnclosingOuterBindings,
    inner_shadowed: &FxHashSet<String>,
    forbid_self_ty: bool,
) -> bool {
    for tok in non_noise_tokens(path_node) {
        if tok.kind() == SyntaxKind::SELF_KW && !token_is_self_mod_path(&tok) {
            return true;
        }
        if forbid_self_ty && tok.kind() == SyntaxKind::SELF_TYPE_KW {
            return true;
        }
    }
    if let Some((leading_cc, segs)) = extract_path_segments(path_node)
        && !leading_cc
        && let Some(first) = segs.first()
        && (outer.generics.contains(first.as_str())
            || (outer.local_items.contains(first.as_str())
                && !inner_shadowed.contains(first.as_str())))
    {
        return true;
    }
    false
}

fn expr_captures_outer(
    node: &SyntaxNode,
    outer: &EnclosingOuterBindings,
    inner_shadowed: &FxHashSet<String>,
    forbid_self_ty: bool,
) -> bool {
    match node.kind() {
        SyntaxKind::BLOCK_EXPR => {
            let mut scope = inner_shadowed.clone();
            if let Some(sl) = ast::BlockExpr::cast(node.clone()).and_then(|b| b.stmt_list()) {
                collect_decl_item_names(sl.syntax(), &mut scope);
                for stmt in sl.syntax().children() {
                    if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                        if let Some(ty) = ls.ty()
                            && expr_captures_outer(ty.syntax(), outer, &scope, forbid_self_ty)
                        {
                            return true;
                        }
                        if let Some(init) = ls.initializer()
                            && expr_captures_outer(init.syntax(), outer, &scope, forbid_self_ty)
                        {
                            return true;
                        }
                        if let Some(le) = ls.let_else()
                            && expr_captures_outer(le.syntax(), outer, &scope, forbid_self_ty)
                        {
                            return true;
                        }
                        if let Some(pat) = ls.pat() {
                            collect_pat_bindings(pat.syntax(), &mut scope);
                        }
                    } else if expr_captures_outer(&stmt, outer, &scope, forbid_self_ty) {
                        return true;
                    }
                }
            }
            false
        }
        SyntaxKind::IMPL | SyntaxKind::TRAIT => node.children().any(|c| {
            let child_forbid_self = if c.kind() == SyntaxKind::ASSOC_ITEM_LIST {
                false
            } else {
                forbid_self_ty
            };
            expr_captures_outer(&c, outer, inner_shadowed, child_forbid_self)
        }),
        SyntaxKind::IF_EXPR => {
            let Some(ie) = ast::IfExpr::cast(node.clone()) else {
                return false;
            };
            let mut then_scope = inner_shadowed.clone();
            if let Some(cond) = ie.condition() {
                if expr_captures_outer(cond.syntax(), outer, inner_shadowed, forbid_self_ty) {
                    return true;
                }
                for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                    if let Some(pat) = le.pat() {
                        collect_pat_bindings(pat.syntax(), &mut then_scope);
                    }
                }
            }
            if let Some(tb) = ie.then_branch()
                && expr_captures_outer(tb.syntax(), outer, &then_scope, forbid_self_ty)
            {
                return true;
            }
            if let Some(eb) = ie.else_branch()
                && expr_captures_outer(eb.syntax(), outer, inner_shadowed, forbid_self_ty)
            {
                return true;
            }
            false
        }
        SyntaxKind::WHILE_EXPR => {
            let Some(we) = ast::WhileExpr::cast(node.clone()) else {
                return false;
            };
            let mut body_scope = inner_shadowed.clone();
            if let Some(cond) = we.condition() {
                if expr_captures_outer(cond.syntax(), outer, inner_shadowed, forbid_self_ty) {
                    return true;
                }
                for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                    if let Some(pat) = le.pat() {
                        collect_pat_bindings(pat.syntax(), &mut body_scope);
                    }
                }
            }
            we.loop_body().is_some_and(|b| {
                expr_captures_outer(b.syntax(), outer, &body_scope, forbid_self_ty)
            })
        }
        SyntaxKind::FOR_EXPR => {
            let Some(fe) = ast::ForExpr::cast(node.clone()) else {
                return false;
            };
            if let Some(iter) = fe.iterable()
                && expr_captures_outer(iter.syntax(), outer, inner_shadowed, forbid_self_ty)
            {
                return true;
            }
            let mut body_scope = inner_shadowed.clone();
            if let Some(pat) = fe.pat() {
                collect_pat_bindings(pat.syntax(), &mut body_scope);
            }
            fe.loop_body().is_some_and(|b| {
                expr_captures_outer(b.syntax(), outer, &body_scope, forbid_self_ty)
            })
        }
        SyntaxKind::MATCH_EXPR => {
            let Some(me) = ast::MatchExpr::cast(node.clone()) else {
                return false;
            };
            if let Some(scrut) = me.expr()
                && expr_captures_outer(scrut.syntax(), outer, inner_shadowed, forbid_self_ty)
            {
                return true;
            }
            if let Some(arms) = me.match_arm_list() {
                for arm in arms.arms() {
                    let mut arm_scope = inner_shadowed.clone();
                    if let Some(pat) = arm.pat() {
                        if expr_captures_outer(pat.syntax(), outer, inner_shadowed, forbid_self_ty)
                        {
                            return true;
                        }
                        collect_pat_bindings(pat.syntax(), &mut arm_scope);
                    }
                    if let Some(g) = arm.guard()
                        && expr_captures_outer(g.syntax(), outer, &arm_scope, forbid_self_ty)
                    {
                        return true;
                    }
                    if let Some(e) = arm.expr()
                        && expr_captures_outer(e.syntax(), outer, &arm_scope, forbid_self_ty)
                    {
                        return true;
                    }
                }
            }
            false
        }
        SyntaxKind::CLOSURE_EXPR => {
            let Some(cl) = ast::ClosureExpr::cast(node.clone()) else {
                return false;
            };
            let mut cl_scope = inner_shadowed.clone();
            if let Some(pl) = cl.param_list() {
                for p in pl.params() {
                    if let Some(ty) = p.ty()
                        && expr_captures_outer(ty.syntax(), outer, inner_shadowed, forbid_self_ty)
                    {
                        return true;
                    }
                    if let Some(pat) = p.pat() {
                        if expr_captures_outer(pat.syntax(), outer, inner_shadowed, forbid_self_ty)
                        {
                            return true;
                        }
                        collect_pat_bindings(pat.syntax(), &mut cl_scope);
                    }
                }
            }
            if let Some(rt) = cl.ret_type()
                && expr_captures_outer(rt.syntax(), outer, inner_shadowed, forbid_self_ty)
            {
                return true;
            }
            cl.body()
                .is_some_and(|b| expr_captures_outer(b.syntax(), outer, &cl_scope, forbid_self_ty))
        }
        SyntaxKind::PATH_EXPR => {
            if let Some((leading_cc, segs)) = extract_path_segments(node)
                && !leading_cc
                && segs.len() == 1
            {
                let name = segs[0].as_str();
                if outer.locals.contains(name) && !inner_shadowed.contains(name) {
                    return true;
                }
            }
            // Recurse into the child `PATH` (for `self`, `Self`, outer generics, local items, and
            // generic argument lists like `size_of::<T>()`).
            node.children()
                .any(|c| expr_captures_outer(&c, outer, inner_shadowed, forbid_self_ty))
        }
        SyntaxKind::PATH => {
            if node.parent().is_none_or(|p| p.kind() != SyntaxKind::PATH)
                && path_uses_outer_self_or_generic(node, outer, inner_shadowed, forbid_self_ty)
            {
                return true;
            }
            node.children()
                .any(|c| expr_captures_outer(&c, outer, inner_shadowed, forbid_self_ty))
        }
        SyntaxKind::MACRO_CALL => {
            if let Some(tt) = node.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE) {
                for tok in non_noise_tokens(&tt) {
                    if tok.kind() == SyntaxKind::SELF_KW {
                        return true;
                    }
                    if forbid_self_ty && tok.kind() == SyntaxKind::SELF_TYPE_KW {
                        return true;
                    }
                    if tok.kind() == SyntaxKind::IDENT {
                        let name = strip_raw_ident(tok.text());
                        if outer.generics.contains(name)
                            || ((outer.locals.contains(name) || outer.local_items.contains(name))
                                && !inner_shadowed.contains(name))
                        {
                            return true;
                        }
                    } else if tok.kind() == SyntaxKind::STRING
                        && let Some(s) = parse_string_token_value(&tok)
                        && outer.locals.iter().any(|loc| {
                            !inner_shadowed.contains(loc)
                                && (s.contains(&format!("{{{loc}}}"))
                                    || s.contains(&format!("{{{loc}:")))
                        })
                    {
                        return true;
                    }
                }
            }
            false
        }
        _ => node
            .children()
            .any(|c| expr_captures_outer(&c, outer, inner_shadowed, forbid_self_ty)),
    }
}

// ============================================================================
// 33. `std-once-lock` (1.70::lib::once_cell, C1, `core`/`std`)
// ============================================================================

fn parent_binding_has_explicit_ty(expr_node: &SyntaxNode) -> bool {
    let Some(parent) = expr_node.parent() else {
        return false;
    };
    if let Some(st) = ast::Static::cast(parent.clone()) {
        return st.ty().is_some();
    }
    if let Some(c) = ast::Const::cast(parent.clone()) {
        return c.ty().is_some();
    }
    if let Some(ls) = ast::LetStmt::cast(parent) {
        return ls.ty().is_some();
    }
    false
}

fn check_std_once_lock(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("once_cell", n) {
        return;
    }
    if let Some(path_ty) = ast::PathType::cast(n.clone()) {
        let Some(path) = path_ty.path() else { return };
        let unsync_res =
            ctx.resolves_to_external_dep(path.syntax(), &["once_cell::unsync::OnceCell"]);
        let sync_res = if ctx.supports_std(n) {
            ctx.resolves_to_external_dep(path.syntax(), &["once_cell::sync::OnceCell"])
        } else {
            Tri::No
        };
        let res = if unsync_res == Tri::Yes || sync_res == Tri::Yes {
            Tri::Yes
        } else if unsync_res == Tri::Unknown || sync_res == Tri::Unknown {
            Tri::Unknown
        } else {
            Tri::No
        };
        if res != Tri::No {
            let mut em = ctx
                .emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Build);
            if res == Tri::Unknown {
                em = em.downgrade_to_check(
                    "opaque glob import in scope; verify `once_cell` path resolves to external crate",
                );
            }
            let _ = em;
        }
        return;
    }

    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if parent_binding_has_explicit_ty(n) {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let valid_ctor = path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| match strip_raw_ident(t.text()) {
            "new" => args.is_empty(),
            "with_value" => args.len() == 1,
            _ => false,
        });
    if !valid_ctor {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let unsync_res = ctx.resolves_to_external_dep(qual.syntax(), &["once_cell::unsync::OnceCell"]);
    let sync_res = if ctx.supports_std(n) {
        ctx.resolves_to_external_dep(qual.syntax(), &["once_cell::sync::OnceCell"])
    } else {
        Tri::No
    };
    let res = if unsync_res == Tri::Yes || sync_res == Tri::Yes {
        Tri::Yes
    } else if unsync_res == Tri::Unknown || sync_res == Tri::Unknown {
        Tri::Unknown
    } else {
        Tri::No
    };
    if res != Tri::No {
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Build);
        if res == Tri::Unknown {
            em = em.downgrade_to_check(
                "opaque glob import in scope; verify `once_cell` path resolves to external crate",
            );
        }
        let _ = em;
    }
}
