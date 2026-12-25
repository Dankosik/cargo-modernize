//! Lexical value-capture lookup (`ItemBarrier`) and Rust name-resolution local-value shadowing
//! across statement lists, patterns, `let_chains`, closures, function parameters, item barriers,
//! modules, and macro fragment host chains.

use crate::syntax_adapter::ast::HasLoopBody;
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, pat_green_introduces_ident,
};

/// Innermost lexical binding (or item-scope barrier) resolved for an identifier at a syntax site.
#[derive(Debug, Clone)]
pub(crate) enum LexicalBinding {
    LetStmt(ast::LetStmt),
    ForPat(ast::ForExpr),
    IfLet(ast::LetExpr),
    WhileLet(ast::LetExpr),
    MatchGuardLet(ast::LetExpr),
    MatchArm(ast::MatchArm),
    ClosureParam(ast::Param),
    FnParam(ast::Param),
    ItemBarrier,
}

/// Cross-host lexical trail walking from a syntax node inside a macro/doc fragment out through
/// `intermediate_hosts` (innermost to outermost) to the enclosing `outer_anchor`.
#[derive(Clone, Copy)]
pub(crate) struct ScopeTrail<'a> {
    intermediate_hosts: &'a [SyntaxNode],
    outer_anchor: Option<&'a SyntaxNode>,
}

impl<'a> ScopeTrail<'a> {
    #[inline]
    pub(crate) fn new(
        site: &'a SyntaxNode,
        intermediate_hosts: &'a [SyntaxNode],
        scope_anchor: &'a SyntaxNode,
    ) -> Self {
        Self {
            intermediate_hosts,
            outer_anchor: (!std::ptr::eq(scope_anchor, site)).then_some(scope_anchor),
        }
    }

    #[inline]
    pub(crate) const fn empty() -> Self {
        Self {
            intermediate_hosts: &[],
            outer_anchor: None,
        }
    }

    #[inline]
    pub(crate) fn iter_sites<'b>(
        &'b self,
        site: &'b SyntaxNode,
    ) -> impl Iterator<Item = &'b SyntaxNode> {
        std::iter::once(site)
            .chain(self.intermediate_hosts.iter().rev())
            .chain(self.outer_anchor)
    }

    /// Value-capture lookup: resolves the innermost lexical value binding (or `ItemBarrier` at
    /// `fn`, `const {}`, or any non-macro `ast::Item`) across `site`, `intermediate_hosts`, and
    /// `outer_anchor`, returning the remaining outer trail for recursive initializer queries.
    pub(crate) fn find_binding(
        &self,
        ident: &str,
        site: &SyntaxNode,
    ) -> Option<(LexicalBinding, ScopeTrail<'a>)> {
        if let Some(binding) = walk_lexical_ancestors(ident, site, WalkMode::ValueCapture) {
            return Some((binding, *self));
        }
        for (idx, host) in self.intermediate_hosts.iter().enumerate().rev() {
            if let Some(binding) = walk_lexical_ancestors(ident, host, WalkMode::ValueCapture) {
                return Some((
                    binding,
                    ScopeTrail {
                        intermediate_hosts: self.intermediate_hosts.get(..idx).unwrap_or(&[]),
                        outer_anchor: self.outer_anchor,
                    },
                ));
            }
        }
        if let Some(anchor) = self.outer_anchor {
            return walk_lexical_ancestors(ident, anchor, WalkMode::ValueCapture)
                .map(|binding| (binding, Self::empty()));
        }
        None
    }

    /// Value-capture predicate: returns `true` when `ident` resolves to a capturable local value
    /// binding (excluding `ItemBarrier`) across `site`, `intermediate_hosts`, and `outer_anchor`.
    pub(crate) fn is_bound_as_local_value(&self, ident: &str, site: &SyntaxNode) -> bool {
        matches!(
            self.find_binding(ident, site),
            Some((binding, _)) if !matches!(binding, LexicalBinding::ItemBarrier)
        )
    }

    /// Name-resolution local-value shadowing predicate: returns `true` when an enclosing local
    /// `let`/param/pattern binding shadows bare `ident` in `rustc_resolve`, walking past
    /// `const {}`, `const`, `static`, `fn`, `impl`, and `trait` and stopping only at a child
    /// `mod` (`MODULE`) or an unconditional inner value-namespace item (`use`/`fn`/`const`/`static`)
    /// introducing `ident`.
    pub(crate) fn is_shadowed_by_local_value(&self, ident: &str, site: &SyntaxNode) -> bool {
        for start in self.iter_sites(site) {
            if let Some(hit) = walk_lexical_ancestors(ident, start, WalkMode::NameShadowing) {
                return !matches!(hit, LexicalBinding::ItemBarrier);
            }
        }
        false
    }

    pub(crate) fn outer_anchor(&self) -> Option<&'a SyntaxNode> {
        self.outer_anchor
    }

    pub(crate) fn intermediate_hosts(&self) -> &'a [SyntaxNode] {
        self.intermediate_hosts
    }

    /// Value-capture lookup for `self`: returns the innermost enclosing `ast::Fn` across hosts
    /// together with the remaining outer `ScopeTrail` for resolving items on that `fn`'s enclosing
    /// `impl`, stopping at `const {}` or any non-`FN`, non-macro `ast::Item` barrier.
    pub(crate) fn find_enclosing_fn_for_self(
        &self,
        site: &SyntaxNode,
    ) -> Option<(ast::Fn, ScopeTrail<'a>)> {
        enum FnLookup {
            Found(ast::Fn),
            Barrier,
            NotFound,
        }
        fn walk_fn_in_tree(start: &SyntaxNode) -> FnLookup {
            for anc in start.ancestors() {
                match anc.kind() {
                    SyntaxKind::FN => {
                        return ast::Fn::cast(anc).map_or(FnLookup::Barrier, FnLookup::Found);
                    }
                    SyntaxKind::BLOCK_EXPR
                        if anc
                            .children_with_tokens()
                            .any(|e| e.kind() == SyntaxKind::CONST_KW) =>
                    {
                        return FnLookup::Barrier;
                    }
                    kind if ast::Item::can_cast(kind) && kind != SyntaxKind::MACRO_CALL => {
                        return FnLookup::Barrier;
                    }
                    _ => {}
                }
            }
            FnLookup::NotFound
        }

        match walk_fn_in_tree(site) {
            FnLookup::Found(f) => return Some((f, *self)),
            FnLookup::Barrier => return None,
            FnLookup::NotFound => {}
        }
        for (idx, host) in self.intermediate_hosts.iter().enumerate().rev() {
            match walk_fn_in_tree(host) {
                FnLookup::Found(f) => {
                    return Some((
                        f,
                        ScopeTrail {
                            intermediate_hosts: self.intermediate_hosts.get(..idx).unwrap_or(&[]),
                            outer_anchor: self.outer_anchor,
                        },
                    ));
                }
                FnLookup::Barrier => return None,
                FnLookup::NotFound => {}
            }
        }
        if let Some(anchor) = self.outer_anchor
            && let FnLookup::Found(f) = walk_fn_in_tree(anchor)
        {
            return Some((f, Self::empty()));
        }
        None
    }
}

fn find_last_let_binding(
    stmt_list: &SyntaxNode,
    ident: &str,
    site_start: usize,
) -> Option<ast::LetStmt> {
    let mut found = None;
    for stmt in stmt_list.children() {
        if usize::from(stmt.text_range().end()) > site_start {
            break;
        }
        if let Some(ls) = ast::LetStmt::cast(stmt)
            && ls
                .pat()
                .is_some_and(|p| pat_green_introduces_ident(p.syntax(), ident))
        {
            found = Some(ls);
        }
    }
    found
}

fn find_param_binding(param_list: &ast::ParamList, ident: &str) -> Option<ast::Param> {
    param_list.params().find(|param| {
        param
            .pat()
            .is_some_and(|p| pat_green_introduces_ident(p.syntax(), ident))
    })
}

fn conjunct_let_expr(conj: &SyntaxNode) -> Option<ast::LetExpr> {
    let mut cur = conj.clone();
    loop {
        if let Some(le) = ast::LetExpr::cast(cur.clone()) {
            return Some(le);
        }
        if matches!(cur.kind(), SyntaxKind::BIN_EXPR | SyntaxKind::RANGE_EXPR) {
            cur = cur.children().find(|c| ast::Expr::can_cast(c.kind()))?;
        } else {
            return None;
        }
    }
}

/// Visits every top-level `&&` conjunct of `cond` in left-to-right evaluation order, passing
/// `Some(let_expr)` when the conjunct is a `let` expression and `None` otherwise, stopping
/// before the first conjunct whose end exceeds `max_end` when provided.
pub(crate) fn for_each_cond_conjunct(
    cond: &SyntaxNode,
    max_end: Option<u32>,
    mut f: impl FnMut(&SyntaxNode, Option<ast::LetExpr>),
) {
    for conj in ast_utils::flatten_bin_op(cond, SyntaxKind::AMP2) {
        if let Some(limit) = max_end
            && u32::from(conj.text_range().end()) > limit
        {
            break;
        }
        let le = conjunct_let_expr(&conj);
        f(&conj, le);
    }
}

/// Visits every top-level `&&` conjunct of `cond` that is a `let` expression in left-to-right
/// evaluation order (ignoring nested `if let` expressions inside closures or blocks), stopping
/// before the first conjunct whose end exceeds `max_end` when provided.
pub(crate) fn for_each_cond_let_expr(
    cond: &SyntaxNode,
    max_end: Option<u32>,
    mut f: impl FnMut(ast::LetExpr, &SyntaxNode),
) {
    for_each_cond_conjunct(cond, max_end, |conj, le| {
        if let Some(le) = le {
            f(le, conj);
        }
    });
}

/// Finds the innermost `let` conjunct in `cond` whose pattern introduces `ident` and is in scope
/// at `site_range` (either in `body` or in a later `&&` conjunct of `cond`).
fn find_let_cond_binding(
    body: Option<SyntaxNode>,
    cond: Option<ast::Expr>,
    site_range: TextRange,
    ident: &str,
) -> Option<ast::LetExpr> {
    let in_body = body.is_some_and(|b| b.text_range().contains_range(site_range));
    let cond = cond?;
    let in_cond = cond.syntax().text_range().contains_range(site_range);
    if !in_body && !in_cond {
        return None;
    }
    let max_end = (!in_body).then(|| u32::from(site_range.start()));
    let mut found = None;
    for_each_cond_let_expr(cond.syntax(), max_end, |le, _| {
        if le
            .pat()
            .is_some_and(|p| pat_green_introduces_ident(p.syntax(), ident))
        {
            found = Some(le);
        }
    });
    found
}

/// Returns `true` when any top-level `&&` conjunct of `cond` (ending `<= max_end` when provided)
/// is a `let` expression introducing `ident`.
pub(crate) fn cond_binds_ident_before(
    cond: &SyntaxNode,
    ident: &str,
    max_end: Option<u32>,
) -> bool {
    let mut found = false;
    for_each_cond_let_expr(cond, max_end, |le, _| {
        if !found
            && le
                .pat()
                .is_some_and(|p| pat_green_introduces_ident(p.syntax(), ident))
        {
            found = true;
        }
    });
    found
}

/// Returns `true` when any top-level `&&` conjunct of `cond` is a `let` expression introducing
/// `ident` into the guarded body (ignoring nested `if let` expressions inside closures or blocks).
pub(crate) fn cond_binds_ident_for_body(cond: &SyntaxNode, ident: &str) -> bool {
    cond_binds_ident_before(cond, ident, None)
}

fn stmt_list_declares_unconditional_value_item(stmt_list: &SyntaxNode, ident: &str) -> bool {
    for item in stmt_list.children() {
        if super::item_has_cfg_guard(&item) {
            continue;
        }
        match item.kind() {
            SyntaxKind::USE => {
                if let Some(tree) = item.children().find(|c| c.kind() == SyntaxKind::USE_TREE)
                    && super::use_tree_binds_unconditional_value_ident(&tree, ident)
                {
                    return true;
                }
            }
            SyntaxKind::FN | SyntaxKind::CONST | SyntaxKind::STATIC
                if ast_utils::child_name_ident(&item).as_deref() == Some(ident) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkMode {
    ValueCapture,
    NameShadowing,
}

fn walk_lexical_ancestors(
    ident: &str,
    site: &SyntaxNode,
    mode: WalkMode,
) -> Option<LexicalBinding> {
    let site_range = site.text_range();
    let site_start = usize::from(site_range.start());
    for anc in site.ancestors() {
        match anc.kind() {
            SyntaxKind::STMT_LIST => {
                if let Some(ls) = find_last_let_binding(&anc, ident, site_start) {
                    return Some(LexicalBinding::LetStmt(ls));
                }
                if mode == WalkMode::NameShadowing
                    && stmt_list_declares_unconditional_value_item(&anc, ident)
                {
                    return Some(LexicalBinding::ItemBarrier);
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(anc)
                    && fe
                        .loop_body()
                        .is_some_and(|b| b.syntax().text_range().contains_range(site_range))
                    && fe
                        .pat()
                        .is_some_and(|p| pat_green_introduces_ident(p.syntax(), ident))
                {
                    return Some(LexicalBinding::ForPat(fe));
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(anc)
                    && let Some(le) = find_let_cond_binding(
                        ie.then_branch().map(|b| b.syntax().clone()),
                        ie.condition(),
                        site_range,
                        ident,
                    )
                {
                    return Some(LexicalBinding::IfLet(le));
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(anc)
                    && let Some(le) = find_let_cond_binding(
                        we.loop_body().map(|b| b.syntax().clone()),
                        we.condition(),
                        site_range,
                        ident,
                    )
                {
                    return Some(LexicalBinding::WhileLet(le));
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(anc) {
                    let arm_expr = ma.expr();
                    let arm_guard = ma.guard();
                    if let Some(le) = find_let_cond_binding(
                        arm_expr.as_ref().map(|e| e.syntax().clone()),
                        arm_guard.as_ref().and_then(ast::MatchGuard::condition),
                        site_range,
                        ident,
                    ) {
                        return Some(LexicalBinding::MatchGuardLet(le));
                    }
                    let in_arm_scope = arm_expr
                        .is_some_and(|e| e.syntax().text_range().contains_range(site_range))
                        || arm_guard
                            .is_some_and(|g| g.syntax().text_range().contains_range(site_range));
                    if in_arm_scope
                        && ma
                            .pat()
                            .is_some_and(|p| pat_green_introduces_ident(p.syntax(), ident))
                    {
                        return Some(LexicalBinding::MatchArm(ma));
                    }
                }
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(anc) {
                    let in_scope = match mode {
                        WalkMode::ValueCapture => cl
                            .body()
                            .is_some_and(|b| b.syntax().text_range().contains_range(site_range)),
                        WalkMode::NameShadowing => {
                            cl.param_list().is_some_and(|pl| {
                                pl.syntax().text_range().contains_range(site_range)
                            }) || cl
                                .ret_type()
                                .is_some_and(|r| r.syntax().text_range().contains_range(site_range))
                                || cl.body().is_some_and(|b| {
                                    b.syntax().text_range().contains_range(site_range)
                                })
                        }
                    };
                    if in_scope
                        && let Some(param) = cl
                            .param_list()
                            .and_then(|pl| find_param_binding(&pl, ident))
                    {
                        return Some(LexicalBinding::ClosureParam(param));
                    }
                }
            }
            SyntaxKind::FN => {
                if let Some(fn_node) = ast::Fn::cast(anc) {
                    let in_scope = match mode {
                        WalkMode::ValueCapture => fn_node
                            .body()
                            .is_some_and(|b| b.syntax().text_range().contains_range(site_range)),
                        WalkMode::NameShadowing => !fn_node
                            .syntax()
                            .children()
                            .filter(|c| {
                                matches!(
                                    c.kind(),
                                    SyntaxKind::ATTR | SyntaxKind::GENERIC_PARAM_LIST
                                )
                            })
                            .any(|c| c.text_range().contains_range(site_range)),
                    };
                    if in_scope
                        && let Some(param) = fn_node
                            .param_list()
                            .and_then(|pl| find_param_binding(&pl, ident))
                    {
                        return Some(LexicalBinding::FnParam(param));
                    }
                }
                if mode == WalkMode::ValueCapture {
                    return Some(LexicalBinding::ItemBarrier);
                }
            }
            SyntaxKind::BLOCK_EXPR
                if mode == WalkMode::ValueCapture
                    && anc
                        .children_with_tokens()
                        .any(|e| e.kind() == SyntaxKind::CONST_KW) =>
            {
                return Some(LexicalBinding::ItemBarrier);
            }
            SyntaxKind::MODULE => {
                return Some(LexicalBinding::ItemBarrier);
            }
            kind if mode == WalkMode::ValueCapture
                && ast::Item::can_cast(kind)
                && kind != SyntaxKind::MACRO_CALL =>
            {
                return Some(LexicalBinding::ItemBarrier);
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{
        FragmentEntryPoint, RustEdition, parse_snippet, parse_source_file,
    };

    fn find_marker_call(root: &SyntaxNode, marker: &str) -> SyntaxNode {
        root.descendants()
            .find(|n| {
                n.kind() == SyntaxKind::CALL_EXPR
                    && n.text().to_string().starts_with(&format!("{marker}("))
            })
            .unwrap_or_else(|| panic!("missing marker call `{marker}(...)`"))
    }

    #[test]
    fn resolves_let_stmt_shadowing_and_let_else_boundaries() {
        let src = r#"
fn f(x: i32, opt: Option<i32>) {
    let x = init_first(x);
    let _ = after_first(x);
    let Some(x) = opt else {
        in_let_else(x);
        return;
    };
    after_let_else(x);
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);

        let init_site = find_marker_call(&parsed.root, "init_first");
        assert!(matches!(
            walk_lexical_ancestors("x", &init_site, WalkMode::ValueCapture),
            Some(LexicalBinding::FnParam(_))
        ));

        let after_first = find_marker_call(&parsed.root, "after_first");
        let Some(LexicalBinding::LetStmt(first_let)) =
            walk_lexical_ancestors("x", &after_first, WalkMode::ValueCapture)
        else {
            panic!("expected LetStmt for after_first");
        };
        assert!(first_let.syntax().text().to_string().contains("init_first"));

        let in_let_else = find_marker_call(&parsed.root, "in_let_else");
        let Some(LexicalBinding::LetStmt(else_seen)) =
            walk_lexical_ancestors("x", &in_let_else, WalkMode::ValueCapture)
        else {
            panic!("expected outer LetStmt inside let-else diverging block");
        };
        assert_eq!(else_seen.syntax(), first_let.syntax());

        let after_let_else = find_marker_call(&parsed.root, "after_let_else");
        let Some(LexicalBinding::LetStmt(after_seen)) =
            walk_lexical_ancestors("x", &after_let_else, WalkMode::ValueCapture)
        else {
            panic!("expected let-else LetStmt after statement");
        };
        assert!(after_seen.syntax().text().to_string().contains("Some(x)"));
    }

    #[test]
    fn resolves_let_chains_low_prec_rhs_and_rejects_nested_closure_if_let() {
        let src = r#"
fn f(opt: Option<i32>, a: bool, b: bool) {
    if before(x) && let Some(x) = scrut(x) && after_conj(x) {
        in_then(x);
    } else {
        in_else(x);
    }
    if let r = 0..in_range_rhs(r) {
        in_range_body(r);
    }
    if let flag = a || b {
        in_or_body(flag);
    }
    if (|| { if let Some(n) = opt { n > 0 } else { false } })() {
        in_nested_closure_then(n);
    }
    if { if let Some(m) = opt { m > 0 } else { false } } {
        in_nested_block_then(m);
    }
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let empty = ScopeTrail::empty();

        assert!(!empty.is_bound_as_local_value("x", &find_marker_call(&parsed.root, "before")));
        assert!(!empty.is_bound_as_local_value("x", &find_marker_call(&parsed.root, "scrut")));
        assert!(matches!(
            walk_lexical_ancestors(
                "x",
                &find_marker_call(&parsed.root, "after_conj"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::IfLet(_))
        ));
        assert!(matches!(
            walk_lexical_ancestors(
                "x",
                &find_marker_call(&parsed.root, "in_then"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::IfLet(_))
        ));
        assert!(!empty.is_bound_as_local_value("x", &find_marker_call(&parsed.root, "in_else")));

        assert!(
            !empty.is_bound_as_local_value("r", &find_marker_call(&parsed.root, "in_range_rhs"))
        );
        assert!(matches!(
            walk_lexical_ancestors(
                "r",
                &find_marker_call(&parsed.root, "in_range_body"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::IfLet(_))
        ));
        assert!(matches!(
            walk_lexical_ancestors(
                "flag",
                &find_marker_call(&parsed.root, "in_or_body"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::IfLet(_))
        ));

        assert!(!empty.is_bound_as_local_value(
            "n",
            &find_marker_call(&parsed.root, "in_nested_closure_then")
        ));
        assert!(
            !empty.is_bound_as_local_value(
                "m",
                &find_marker_call(&parsed.root, "in_nested_block_then")
            )
        );

        let ifs: Vec<ast::IfExpr> = parsed
            .root
            .descendants()
            .filter_map(ast::IfExpr::cast)
            .collect();
        let top_cond_chain = ifs[0].condition().expect("chain cond");
        assert!(cond_binds_ident_for_body(top_cond_chain.syntax(), "x"));
        let nested_closure_if = ifs
            .iter()
            .find(|ie| {
                ie.then_branch().is_some_and(|b| {
                    b.syntax()
                        .text()
                        .to_string()
                        .contains("in_nested_closure_then")
                })
            })
            .expect("nested closure if");
        assert!(!cond_binds_ident_for_body(
            nested_closure_if.condition().expect("cond").syntax(),
            "n"
        ));
        let nested_block_if = ifs
            .iter()
            .find(|ie| {
                ie.then_branch().is_some_and(|b| {
                    b.syntax()
                        .text()
                        .to_string()
                        .contains("in_nested_block_then")
                })
            })
            .expect("nested block if");
        assert!(!cond_binds_ident_for_body(
            nested_block_if.condition().expect("cond").syntax(),
            "m"
        ));
    }

    #[test]
    fn resolves_while_let_match_arm_guard_for_closure_item_barriers_and_name_shadowing() {
        let src = r#"
fn outer(p: i32, opt: Option<i32>, items: Vec<i32>) {
    while let Some(w) = next_item(w) && check_w(w) {
        in_while(w);
    }
    match opt {
        Some(a) if check_a(a) && let Some(g) = make_g(a) && check_g(g) => {
            in_arm_a(a);
            in_arm_g(g);
        }
        _ => {}
    }
    for item in make_iter(item) {
        in_for(item);
    }
    let _cl = |cp: i32| in_closure(cp);
    let outer_local = 1;
    let _ = const { in_const_block(outer_local) };
    fn inner() {
        in_inner_fn(outer_local);
        in_inner_fn_param(p);
    }
    const C: usize = in_const_item(outer_local);
    static S: usize = in_static_item(outer_local);
    struct Local;
    impl Local {
        fn method() {
            in_impl_method(p);
        }
    }
    trait Tr {
        fn trait_fn() {
            in_trait_fn(p);
        }
    }
    fn inner_with_use() {
        use core::mem::size_of as p;
        in_inner_use(p);
    }
    fn inner_with_cfg_use() {
        #[cfg(unix)]
        use core::mem::size_of as p;
        in_inner_cfg_use(p);
    }
    fn inner_with_glob() {
        use core::mem::*;
        in_inner_glob(p);
    }
    mod nested_mod {
        pub fn f() {
            in_nested_mod(p);
            in_nested_mod_local(outer_local);
        }
    }
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let empty = ScopeTrail::empty();

        assert!(!empty.is_bound_as_local_value("w", &find_marker_call(&parsed.root, "next_item")));
        assert!(matches!(
            walk_lexical_ancestors(
                "w",
                &find_marker_call(&parsed.root, "check_w"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::WhileLet(_))
        ));
        assert!(matches!(
            walk_lexical_ancestors(
                "w",
                &find_marker_call(&parsed.root, "in_while"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::WhileLet(_))
        ));

        assert!(matches!(
            walk_lexical_ancestors(
                "a",
                &find_marker_call(&parsed.root, "check_a"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::MatchArm(_))
        ));
        assert!(!empty.is_bound_as_local_value("g", &find_marker_call(&parsed.root, "make_g")));
        assert!(matches!(
            walk_lexical_ancestors(
                "g",
                &find_marker_call(&parsed.root, "check_g"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::MatchGuardLet(_))
        ));
        assert!(matches!(
            walk_lexical_ancestors(
                "a",
                &find_marker_call(&parsed.root, "in_arm_a"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::MatchArm(_))
        ));
        assert!(matches!(
            walk_lexical_ancestors(
                "g",
                &find_marker_call(&parsed.root, "in_arm_g"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::MatchGuardLet(_))
        ));

        assert!(
            !empty.is_bound_as_local_value("item", &find_marker_call(&parsed.root, "make_iter"))
        );
        assert!(matches!(
            walk_lexical_ancestors(
                "item",
                &find_marker_call(&parsed.root, "in_for"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::ForPat(_))
        ));

        assert!(matches!(
            walk_lexical_ancestors(
                "cp",
                &find_marker_call(&parsed.root, "in_closure"),
                WalkMode::ValueCapture
            ),
            Some(LexicalBinding::ClosureParam(_))
        ));

        for (ident, marker) in [
            ("outer_local", "in_const_block"),
            ("outer_local", "in_inner_fn"),
            ("p", "in_inner_fn_param"),
            ("outer_local", "in_const_item"),
            ("outer_local", "in_static_item"),
            ("p", "in_impl_method"),
            ("p", "in_trait_fn"),
        ] {
            let site = find_marker_call(&parsed.root, marker);
            assert!(
                matches!(
                    walk_lexical_ancestors(ident, &site, WalkMode::ValueCapture),
                    Some(LexicalBinding::ItemBarrier)
                ),
                "expected value-capture ItemBarrier for `{ident}` at `{marker}`"
            );
            assert!(
                !empty.is_bound_as_local_value(ident, &site),
                "ItemBarrier must not count as capturable local value for `{ident}` at `{marker}`"
            );
            assert!(
                empty.is_shadowed_by_local_value(ident, &site),
                "outer local `{ident}` must still shadow bare prelude/imports at `{marker}`"
            );
        }

        assert!(
            !empty.is_shadowed_by_local_value("p", &find_marker_call(&parsed.root, "in_inner_use")),
            "unconditional inner `use` overrides outer local param"
        );
        assert!(
            empty.is_shadowed_by_local_value(
                "p",
                &find_marker_call(&parsed.root, "in_inner_cfg_use")
            ),
            "cfg-guarded inner `use` must not unshadow outer local param"
        );
        assert!(
            empty.is_shadowed_by_local_value("p", &find_marker_call(&parsed.root, "in_inner_glob")),
            "glob import must not override outer local param"
        );
        assert!(
            !empty
                .is_shadowed_by_local_value("p", &find_marker_call(&parsed.root, "in_nested_mod")),
            "child `mod` resets lexical ribs for outer param"
        );
        assert!(
            !empty.is_shadowed_by_local_value(
                "outer_local",
                &find_marker_call(&parsed.root, "in_nested_mod_local")
            ),
            "child `mod` resets lexical ribs for outer `let`"
        );
    }

    #[test]
    fn scope_trail_respects_hosts_precedence_item_barriers_shadowing_and_self_fn() {
        let host_src = r#"
impl Demo {
    fn outer(self) {
        let x = 1;
        outer_macro!(placeholder);
    }
}
"#;
        let host_parsed = parse_source_file(host_src, RustEdition::Edition2024);
        let scope_anchor = host_parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .expect("outer macro");

        let mid_frag = parse_snippet(
            "{ let y = 2; inner_macro!(placeholder); }",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("mid frag");
        let mid_host = mid_frag
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .expect("inner macro");

        let leaf_expr = parse_snippet(
            "probe(x, y)",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("leaf expr");

        let trail = ScopeTrail::new(&leaf_expr, std::slice::from_ref(&mid_host), &scope_anchor);
        assert!(matches!(
            trail.find_binding("y", &leaf_expr),
            Some((LexicalBinding::LetStmt(_), _))
        ));
        assert!(trail.is_bound_as_local_value("y", &leaf_expr));
        assert!(matches!(
            trail.find_binding("x", &leaf_expr),
            Some((LexicalBinding::LetStmt(_), _))
        ));
        assert!(trail.is_bound_as_local_value("x", &leaf_expr));
        assert!(trail.is_shadowed_by_local_value("x", &leaf_expr));
        assert!(
            trail
                .find_enclosing_fn_for_self(&leaf_expr)
                .and_then(|(f, _)| f.param_list())
                .and_then(|pl| pl.self_param())
                .is_some(),
            "ScopeTrail must resolve enclosing `fn outer(self)` across macro hosts"
        );

        let barrier_leaf = parse_snippet(
            "const { probe(x) }",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("const block frag");
        let barrier_probe = find_marker_call(&barrier_leaf, "probe");
        let barrier_trail = ScopeTrail::new(
            &barrier_probe,
            std::slice::from_ref(&mid_host),
            &scope_anchor,
        );
        assert!(matches!(
            barrier_trail.find_binding("x", &barrier_probe),
            Some((LexicalBinding::ItemBarrier, _))
        ));
        assert!(!barrier_trail.is_bound_as_local_value("x", &barrier_probe));
        assert!(
            barrier_trail.is_shadowed_by_local_value("x", &barrier_probe),
            "`const {{}}` blocks value capture but does not reset name-resolution shadowing"
        );
        assert!(
            barrier_trail
                .find_enclosing_fn_for_self(&barrier_probe)
                .is_none(),
            "`const {{}}` must block `self` receiver lookup"
        );

        let barrier_mid = parse_snippet(
            "{ fn inner() { inner_macro!(placeholder); } }",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("barrier mid");
        let barrier_mid_host = barrier_mid
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .expect("inner macro in fn");
        let fn_mid_trail = ScopeTrail::new(
            &leaf_expr,
            std::slice::from_ref(&barrier_mid_host),
            &scope_anchor,
        );
        assert!(matches!(
            fn_mid_trail.find_binding("x", &leaf_expr),
            Some((LexicalBinding::ItemBarrier, _))
        ));
        assert!(!fn_mid_trail.is_bound_as_local_value("x", &leaf_expr));
        assert!(
            fn_mid_trail.is_shadowed_by_local_value("x", &leaf_expr),
            "nested `fn` inside macro blocks value capture but still shadows bare names"
        );
        assert!(
            fn_mid_trail
                .find_enclosing_fn_for_self(&leaf_expr)
                .and_then(|(f, _)| f.param_list())
                .and_then(|pl| pl.self_param())
                .is_none(),
            "nested `fn inner()` stops `self` lookup before outer `fn outer(self)`"
        );

        let mod_mid = parse_snippet(
            "{ mod sub { inner_macro!(placeholder); } }",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("mod mid");
        let mod_mid_host = mod_mid
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .expect("inner macro in mod");
        let mod_mid_trail = ScopeTrail::new(
            &leaf_expr,
            std::slice::from_ref(&mod_mid_host),
            &scope_anchor,
        );
        assert!(
            !mod_mid_trail.is_shadowed_by_local_value("x", &leaf_expr),
            "child `mod` inside intermediate host resets name-resolution shadowing"
        );
    }

    #[test]
    fn use_tree_sub_self_inner_items_and_closure_param_types_name_shadowing() {
        let src = r#"
fn outer(size_of: usize) {
    fn inner_sub_self() {
        use crate::m::size_of::{sub::self};
        probe_sub_self(size_of);
    }
    fn inner_direct_self() {
        use crate::m::size_of::{self};
        probe_direct_self(size_of);
    }
    fn inner_value_use() {
        use crate::m::{size_of};
        probe_value_use(size_of);
    }
    fn inner_fn_item() {
        fn size_of() {}
        probe_fn_item(size_of);
    }
    fn inner_const_item() {
        const size_of: usize = 0;
        probe_const_item(size_of);
    }
    fn inner_cfg_fn_item() {
        #[cfg(unix)]
        fn size_of() {}
        probe_cfg_fn_item(size_of);
    }
    let _ = (size_of, inner_sub_self, inner_direct_self, inner_value_use, inner_fn_item, inner_const_item, inner_cfg_fn_item);
}

fn closures() {
    let _a = |size_of: [u8; probe_cl_same_param()]| { let _ = size_of; };
    let _b = |x: [u8; probe_cl_later_param()], size_of: usize| { let _ = (x, size_of); };
    let _c = |size_of: usize| -> [u8; probe_cl_ret()] { let _ = size_of; [0; 4] };
    let _d = |other: [u8; probe_cl_unshadowed()]| { let _ = other; };
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let empty = ScopeTrail::empty();

        assert!(
            empty.is_shadowed_by_local_value(
                "size_of",
                &find_marker_call(&parsed.root, "probe_sub_self")
            ),
            "`use crate::m::size_of::{{sub::self}}` binds `sub`, not `size_of`, so outer local `size_of` still shadows"
        );
        assert!(
            empty.is_shadowed_by_local_value(
                "size_of",
                &find_marker_call(&parsed.root, "probe_direct_self")
            ),
            "`use crate::m::size_of::{{self}}` imports only a module (type namespace), so outer local `size_of` still shadows in the value namespace"
        );
        assert!(
            !empty.is_shadowed_by_local_value(
                "size_of",
                &find_marker_call(&parsed.root, "probe_value_use")
            ),
            "unconditional `use crate::m::{{size_of}}` may import a value item and overrides outer local `size_of`"
        );
        assert!(
            !empty.is_shadowed_by_local_value(
                "size_of",
                &find_marker_call(&parsed.root, "probe_fn_item")
            ),
            "unconditional inner `fn size_of` overrides outer local `size_of`"
        );
        assert!(
            !empty.is_shadowed_by_local_value(
                "size_of",
                &find_marker_call(&parsed.root, "probe_const_item")
            ),
            "unconditional inner `const size_of` overrides outer local `size_of`"
        );
        assert!(
            empty.is_shadowed_by_local_value(
                "size_of",
                &find_marker_call(&parsed.root, "probe_cfg_fn_item")
            ),
            "cfg-guarded inner `fn size_of` must not unshadow outer local `size_of`"
        );

        for marker in [
            "probe_cl_same_param",
            "probe_cl_later_param",
            "probe_cl_ret",
        ] {
            let site = find_marker_call(&parsed.root, marker);
            assert!(
                empty.is_shadowed_by_local_value("size_of", &site),
                "closure param `size_of` must shadow bare `size_of` at `{marker}`"
            );
            assert!(
                !empty.is_bound_as_local_value("size_of", &site),
                "closure param type/ret_type at `{marker}` must not be a value-capture binding"
            );
        }
        assert!(
            !empty.is_shadowed_by_local_value(
                "size_of",
                &find_marker_call(&parsed.root, "probe_cl_unshadowed")
            ),
            "closure without `size_of` parameter must not shadow `size_of`"
        );
    }
}
