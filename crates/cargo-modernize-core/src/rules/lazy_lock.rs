//! Lazy and one-time initialization modernization rules (`std-lazy-lock`, `std-once-lock`)
//! with static capture and shadowing analysis.

use super::shared::parent_binding_ty_mentions_external_dep;
use super::{
    DepGate, DetectorFilter, DispatchHints, KindGate, KindGateCond, MacroDispatch, RuleCtx,
    RuleSpec, pat_introduces_ident,
};
use crate::preds::Tri;
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::syntax_adapter::ast::{HasGenericParams, HasLoopBody, HasName, HasVisibility};
use crate::syntax_adapter::{
    AstNode, MAX_AST_DEPTH, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast, ast_utils,
    green_masks, non_noise_tokens, parse_string_token_value, strip_raw_ident,
};
use rustc_hash::FxHashSet;

pub(crate) const RULES: &[RuleSpec] = &[STD_LAZY_LOCK, STD_ONCE_LOCK];

const STD_LAZY_LOCK: RuleSpec = RuleSpec {
    id: "std-lazy-lock",
    root_kinds: &[
        SyntaxKind::STATIC,
        SyntaxKind::MACRO_CALL,
        SyntaxKind::PATH_TYPE,
    ],
    filter: DetectorFilter::any_ident(&["Lazy", "OnceLock", "lazy_static"]),
    dispatch: DispatchHints {
        macros: &[MacroDispatch::any("lazy_static")],
        kind_gates: &[KindGate::PathType(green_masks::PATH_TYPE_ONCE_CELL_LAZY)],
        deps: DepGate::PerKindAny(&[
            KindGateCond {
                kind: SyntaxKind::STATIC,
                any_dep: &[],
                any_ident: &["OnceLock"],
            },
            KindGateCond {
                kind: SyntaxKind::STATIC,
                any_dep: &["once_cell"],
                any_ident: &["Lazy"],
            },
            KindGateCond {
                kind: SyntaxKind::MACRO_CALL,
                any_dep: &["lazy_static"],
                any_ident: &["lazy_static"],
            },
            KindGateCond {
                kind: SyntaxKind::PATH_TYPE,
                any_dep: &["once_cell"],
                any_ident: &["Lazy"],
            },
        ]),
        widen_on_use_alias: true,
        ..DispatchHints::DEFAULT
    },
    check: check_std_lazy_lock,
};

const STD_ONCE_LOCK: RuleSpec = RuleSpec {
    id: "std-once-lock",
    root_kinds: &[SyntaxKind::PATH_TYPE, SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["OnceCell"]),
    dispatch: DispatchHints {
        call_names: &["new", "with_value"],
        kind_gates: &[KindGate::PathType(green_masks::PATH_TYPE_ONCE_CELL)],
        deps: DepGate::Any(&["once_cell"]),
        widen_on_use_alias: true,
        ..DispatchHints::DEFAULT
    },
    check: check_std_once_lock,
};

const ONCE_CELL_LAZY_TARGETS: [&str; 2] = ["once_cell::unsync::Lazy", "once_cell::sync::Lazy"];
const ONCE_CELL_TARGETS: [&str; 2] = ["once_cell::unsync::OnceCell", "once_cell::sync::OnceCell"];

fn active_once_cell_targets<'a>(
    n: &SyntaxNode,
    targets: &'a [&'a str; 2],
    ctx: &RuleCtx<'_>,
) -> &'a [&'a str] {
    if ctx.supports_std(n) {
        targets.as_slice()
    } else {
        &targets[..1]
    }
}

fn emit_once_cell_resolution(n: &SyntaxNode, res: Tri, ctx: &mut RuleCtx<'_>) -> bool {
    if res != Tri::No {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Build)
            .downgrade_if(
                res == Tri::Unknown,
                "opaque glob import in scope; verify `once_cell` path resolves to external crate",
            );
        true
    } else {
        false
    }
}

fn emit_once_cell_advisory(
    n: &SyntaxNode,
    path_node: &SyntaxNode,
    targets: &[&str; 2],
    ctx: &mut RuleCtx<'_>,
) -> bool {
    let active = active_once_cell_targets(n, targets, ctx);
    let res = ctx.resolves_to_external_dep(path_node, active);
    emit_once_cell_resolution(n, res, ctx)
}

fn check_std_lazy_lock(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if let Some(mc) = ast::MacroCall::cast(n.clone()) {
        check_lazy_static_macro(n, &mc, ctx);
        return;
    }
    if let Some(path_ty) = ast::PathType::cast(n.clone()) {
        check_once_cell_lazy_path_type(n, &path_ty, ctx);
        return;
    }
    if let Some(st) = ast::Static::cast(n.clone()) {
        check_static_lazy_lock(n, &st, ctx);
    }
}

fn check_lazy_static_macro(n: &SyntaxNode, mc: &ast::MacroCall, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("lazy_static", n) || !ctx.supports_std(n) {
        return;
    }
    let Some(path) = mc.path() else { return };
    let resolved = ctx.resolves_to_external_dep(path.syntax(), &["lazy_static::lazy_static"]);
    let is_match = resolved != Tri::No
        || (ast_utils::path_eq_segments(path.syntax(), &["lazy_static"])
            && (ctx.resolves_to(path.syntax(), &["lazy_static::lazy_static"]) == Tri::Unknown
                || ctx.resolves_to(path.syntax(), &["lazy_static"]) == Tri::Yes));
    if is_match {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading)
            .downgrade_if(
                resolved == Tri::Unknown,
                "opaque glob import in scope; verify `lazy_static!` resolves to external crate",
            );
    }
}

fn check_once_cell_lazy_path_type(n: &SyntaxNode, path_ty: &ast::PathType, ctx: &mut RuleCtx<'_>) {
    if n.parent().is_some_and(|p| p.kind() == SyntaxKind::STATIC) {
        return;
    }
    if !ctx.has_dependency("once_cell", n) {
        return;
    }
    let Some(path) = path_ty.path() else { return };
    emit_once_cell_advisory(n, path.syntax(), &ONCE_CELL_LAZY_TARGETS, ctx);
}

fn check_static_lazy_lock(n: &SyntaxNode, st: &ast::Static, ctx: &mut RuleCtx<'_>) {
    let Some(ty) = st.ty() else { return };
    let Some(path_ty) = ast::PathType::cast(ty.syntax().clone()) else {
        return;
    };
    let Some(path) = path_ty.path() else { return };

    if ctx.has_dependency("once_cell", n)
        && emit_once_cell_advisory(n, path.syntax(), &ONCE_CELL_LAZY_TARGETS, ctx)
    {
        return;
    }

    check_single_use_oncelock_static(n, st, &path, ctx);
}

fn check_single_use_oncelock_static(
    n: &SyntaxNode,
    st: &ast::Static,
    path: &ast::Path,
    ctx: &mut RuleCtx<'_>,
) {
    if !ctx.supports_std(n) || st.visibility().is_some() || st.mut_token().is_some() {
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
    if !is_oncelock_new_call(init.syntax(), ctx) {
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

    let is_mod_scope = matches!(
        owner_scope.kind(),
        SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE
    );
    if is_mod_scope && has_out_of_line_child_module(&owner_scope) {
        ctx.reject(
            n,
            format!(
                "`{static_name}` sits in a module with an out-of-line child `mod ...;`; cannot prove single `get_or_init` usage across files"
            ),
        );
        return;
    }

    let ref_nodes =
        match OnceLockRefScanner::new(&owner_scope, n.text_range(), &static_name, is_mod_scope)
            .scan()
        {
            Ok(refs) => refs,
            Err(reason) => {
                ctx.reject(n, format!("`{static_name}` {reason}"));
                return;
            }
        };
    let [single_ref] = ref_nodes.as_slice() else {
        ctx.reject(
            n,
            format!(
                "`OnceLock` static `{static_name}` has {} reference(s) in scope (requires single `get_or_init` site)",
                ref_nodes.len()
            ),
        );
        return;
    };
    let Some((parent_call, init_arg)) =
        extract_direct_get_or_init_call(single_ref, &static_name, n, ctx)
    else {
        return;
    };

    if !initializer_can_lift_to_static(&init_arg, &parent_call, &owner_scope) {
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

fn is_oncelock_new_call(init_node: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let Some((init_callee, init_args)) = ast_utils::match_call(init_node) else {
        return false;
    };
    if !init_args.is_empty() {
        return false;
    }
    ast::PathExpr::cast(ast_utils::peel_parens(&init_callee))
        .and_then(|pe| pe.path())
        .is_some_and(|p| {
            p.segment()
                .and_then(|s| s.name_ref())
                .and_then(|nr| nr.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == "new")
                && p.qualifier().is_some_and(|q| {
                    ctx.resolves_to(q.syntax(), &["std::sync::OnceLock"]) == Tri::Yes
                })
        })
}

fn has_out_of_line_child_module(owner_scope: &SyntaxNode) -> bool {
    owner_scope
        .descendants()
        .filter_map(ast::Module::cast)
        .any(|m| m.syntax() != owner_scope && m.item_list().is_none())
}

fn peel_enclosing_parens(node: &SyntaxNode) -> SyntaxNode {
    let mut cur = node.clone();
    while let Some(parent) = cur.parent() {
        if parent.kind() == SyntaxKind::PAREN_EXPR {
            cur = parent;
        } else {
            break;
        }
    }
    cur
}

fn extract_direct_get_or_init_call(
    single_ref: &SyntaxNode,
    static_name: &str,
    static_node: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<(SyntaxNode, SyntaxNode)> {
    let recv_expr = peel_enclosing_parens(single_ref);
    let parent_call = recv_expr.parent()?;
    let Some((recv, method_tok, call_args)) = ast_utils::match_method_call(&parent_call) else {
        ctx.reject(
            static_node,
            format!("`{static_name}` is not called directly with `.get_or_init(...)`"),
        );
        return None;
    };
    let [init_arg] = call_args.as_slice() else {
        ctx.reject(
            static_node,
            format!("`{static_name}` uses a method other than `.get_or_init(...)`"),
        );
        return None;
    };
    if recv != recv_expr || strip_raw_ident(method_tok.text()) != "get_or_init" {
        ctx.reject(
            static_node,
            format!("`{static_name}` uses a method other than `.get_or_init(...)`"),
        );
        return None;
    }
    Some((parent_call, init_arg.clone()))
}

fn initializer_can_lift_to_static(
    init_arg: &SyntaxNode,
    call_node: &SyntaxNode,
    owner_scope: &SyntaxNode,
) -> bool {
    let Some(outer) = collect_enclosing_outer_bindings(call_node, owner_scope) else {
        return false;
    };
    let init_fn = ast_utils::peel_parens(init_arg);
    if init_fn.kind() == SyntaxKind::PATH_EXPR {
        return !expr_captures_outer(&init_fn, &outer);
    }
    let Some(cl) = ast::ClosureExpr::cast(init_fn) else {
        return false;
    };
    let zero_params = cl
        .param_list()
        .is_some_and(|pl| pl.params().next().is_none());
    let not_async = cl.async_token().is_none();
    if zero_params
        && not_async
        && let Some(body) = cl.body()
    {
        !expr_captures_outer(body.syntax(), &outer)
    } else {
        false
    }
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

fn collect_decl_item_names(container: &SyntaxNode, out: &mut impl Extend<String>) {
    out.extend(
        container
            .children()
            .filter_map(|child| decl_item_name(&child)),
    );
}

fn collect_pat_bindings(pat: &SyntaxNode, out: &mut impl Extend<String>) {
    out.extend(
        pat.descendants()
            .filter_map(ast::IdentPat::cast)
            .filter_map(|ip| ip.name()?.ident_token())
            .map(|tok| strip_raw_ident(tok.text()).to_string())
            .filter(|name| name != "_"),
    );
}

fn collect_cond_let_bindings(cond: &SyntaxNode, out: &mut impl Extend<String>) {
    for le in cond.descendants().filter_map(ast::LetExpr::cast) {
        if let Some(pat) = le.pat() {
            collect_pat_bindings(pat.syntax(), out);
        }
    }
}

fn collect_param_bindings(param_list: &ast::ParamList, out: &mut impl Extend<String>) {
    for param in param_list.params() {
        if let Some(pat) = param.pat() {
            collect_pat_bindings(pat.syntax(), out);
        }
    }
}

fn collect_type_and_const_generic_params(gpl: &ast::GenericParamList, out: &mut FxHashSet<String>) {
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
        }
    }
}

struct RefWorkItem {
    node: SyntaxNode,
    bare_shadowed: bool,
    depth: usize,
}

struct OnceLockRefScanner<'a> {
    owner_scope: &'a SyntaxNode,
    static_range: TextRange,
    static_name: &'a str,
    is_mod_scope: bool,
    refs: Vec<SyntaxNode>,
    work: Vec<RefWorkItem>,
}

impl<'a> OnceLockRefScanner<'a> {
    fn new(
        owner_scope: &'a SyntaxNode,
        static_range: TextRange,
        static_name: &'a str,
        is_mod_scope: bool,
    ) -> Self {
        Self {
            owner_scope,
            static_range,
            static_name,
            is_mod_scope,
            refs: Vec::new(),
            work: vec![RefWorkItem {
                node: owner_scope.clone(),
                bare_shadowed: false,
                depth: 0,
            }],
        }
    }

    fn scan(mut self) -> Result<Vec<SyntaxNode>, &'static str> {
        while let Some(item) = self.work.pop() {
            if item.depth >= MAX_AST_DEPTH {
                return Err("exceeds AST depth limit; cannot prove single `get_or_init` usage");
            }
            if item.node.text_range() == self.static_range {
                continue;
            }
            let next_depth = item.depth + 1;
            match item.node.kind() {
                SyntaxKind::MACRO_CALL => {
                    if ast_utils::mentions_ident(&item.node, self.static_name) {
                        return Err(
                            "is referenced inside a macro call; cannot prove single `get_or_init` usage",
                        );
                    }
                }
                SyntaxKind::USE => {
                    if ast_utils::mentions_ident(&item.node, self.static_name) {
                        return Err(
                            "is referenced by a `use` import; cannot prove single `get_or_init` usage",
                        );
                    }
                }
                SyntaxKind::PATH_EXPR => {
                    self.record_path_expr_ref(&item.node, item.bare_shadowed);
                    self.enqueue_children(&item.node, item.bare_shadowed, next_depth);
                }
                SyntaxKind::MODULE if &item.node != self.owner_scope => {
                    self.enqueue_children(&item.node, true, next_depth);
                }
                SyntaxKind::BLOCK_EXPR => {
                    self.enqueue_block(&item.node, item.bare_shadowed, next_depth);
                }
                SyntaxKind::FN | SyntaxKind::CLOSURE_EXPR => {
                    self.enqueue_callable(&item.node, item.bare_shadowed, next_depth);
                }
                SyntaxKind::FOR_EXPR => {
                    if let Some(fe) = ast::ForExpr::cast(item.node.clone()) {
                        self.enqueue_for_expr(&fe, item.bare_shadowed, next_depth);
                    } else {
                        self.enqueue_children(&item.node, item.bare_shadowed, next_depth);
                    }
                }
                SyntaxKind::MATCH_ARM => {
                    if let Some(ma) = ast::MatchArm::cast(item.node.clone()) {
                        self.enqueue_match_arm(&ma, item.bare_shadowed, next_depth);
                    } else {
                        self.enqueue_children(&item.node, item.bare_shadowed, next_depth);
                    }
                }
                _ => {
                    self.enqueue_children(&item.node, item.bare_shadowed, next_depth);
                }
            }
        }
        Ok(self.refs)
    }

    fn record_path_expr_ref(&mut self, node: &SyntaxNode, bare_shadowed: bool) {
        if let Some((leading_cc, segs)) = extract_path_segments(node)
            && segs.last().map(String::as_str) == Some(self.static_name)
        {
            let is_bare = !leading_cc && segs.len() == 1 && !bare_shadowed;
            let is_qualified_mod_ref = self.is_mod_scope
                && segs.len() >= 2
                && !leading_cc
                && segs
                    .first()
                    .is_some_and(|first| matches!(first.as_str(), "self" | "super" | "crate"));
            if is_bare || is_qualified_mod_ref {
                self.refs.push(node.clone());
            }
        }
    }

    fn push_work(&mut self, node: SyntaxNode, bare_shadowed: bool, depth: usize) {
        self.work.push(RefWorkItem {
            node,
            bare_shadowed,
            depth,
        });
    }

    fn reverse_pushed(&mut self, start: usize) {
        if let Some(tail) = self.work.get_mut(start..) {
            tail.reverse();
        }
    }

    fn enqueue_children(&mut self, node: &SyntaxNode, bare_shadowed: bool, next_depth: usize) {
        let start = self.work.len();
        for child in node.children() {
            self.push_work(child, bare_shadowed, next_depth);
        }
        self.reverse_pushed(start);
    }

    fn enqueue_block(&mut self, node: &SyntaxNode, bare_shadowed: bool, next_depth: usize) {
        let mut shadowed = bare_shadowed
            || (node != self.owner_scope && block_has_shadowing_item(node, self.static_name));
        let Some(sl) = ast::BlockExpr::cast(node.clone()).and_then(|b| b.stmt_list()) else {
            return;
        };
        let start = self.work.len();
        for stmt in sl.syntax().children() {
            if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                if let Some(init) = ls.initializer() {
                    self.push_work(init.syntax().clone(), shadowed, next_depth);
                }
                if let Some(le) = ls.let_else() {
                    self.push_work(le.syntax().clone(), shadowed, next_depth);
                }
                if let Some(pat) = ls.pat()
                    && pat_introduces_ident(pat.syntax(), self.static_name)
                {
                    shadowed = true;
                }
            } else {
                self.push_work(stmt, shadowed, next_depth);
            }
        }
        self.reverse_pushed(start);
    }

    fn enqueue_callable(&mut self, node: &SyntaxNode, bare_shadowed: bool, next_depth: usize) {
        let (param_list, body_range) = if let Some(f) = ast::Fn::cast(node.clone()) {
            (f.param_list(), f.body().map(|b| b.syntax().text_range()))
        } else if let Some(cl) = ast::ClosureExpr::cast(node.clone()) {
            (cl.param_list(), cl.body().map(|b| b.syntax().text_range()))
        } else {
            (None, None)
        };
        let param_shadows = param_list.is_some_and(|pl| {
            pl.params()
                .filter_map(|p| p.pat())
                .any(|pat| pat_introduces_ident(pat.syntax(), self.static_name))
        });
        let start = self.work.len();
        for child in node.children() {
            let child_shadowed = if body_range == Some(child.text_range()) {
                bare_shadowed || param_shadows
            } else {
                bare_shadowed
            };
            self.push_work(child, child_shadowed, next_depth);
        }
        self.reverse_pushed(start);
    }

    fn enqueue_for_expr(&mut self, fe: &ast::ForExpr, bare_shadowed: bool, next_depth: usize) {
        let pat_shadows = fe
            .pat()
            .is_some_and(|pat| pat_introduces_ident(pat.syntax(), self.static_name));
        let start = self.work.len();
        if let Some(iter) = fe.iterable() {
            self.push_work(iter.syntax().clone(), bare_shadowed, next_depth);
        }
        if let Some(body) = fe.loop_body() {
            self.push_work(
                body.syntax().clone(),
                bare_shadowed || pat_shadows,
                next_depth,
            );
        }
        self.reverse_pushed(start);
    }

    fn enqueue_match_arm(&mut self, ma: &ast::MatchArm, bare_shadowed: bool, next_depth: usize) {
        let pat_shadows = ma
            .pat()
            .is_some_and(|pat| pat_introduces_ident(pat.syntax(), self.static_name));
        let arm_shadowed = bare_shadowed || pat_shadows;
        let start = self.work.len();
        if let Some(g) = ma.guard() {
            self.push_work(g.syntax().clone(), arm_shadowed, next_depth);
        }
        if let Some(e) = ma.expr() {
            self.push_work(e.syntax().clone(), arm_shadowed, next_depth);
        }
        self.reverse_pushed(start);
    }
}

struct EnclosingOuterBindings {
    locals: FxHashSet<String>,
    local_items: FxHashSet<String>,
    generics: FxHashSet<String>,
    in_impl_or_trait: bool,
}

fn collect_enclosing_outer_bindings(
    at: &SyntaxNode,
    owner_scope: &SyntaxNode,
) -> Option<EnclosingOuterBindings> {
    let mut locals = FxHashSet::default();
    let mut local_items = FxHashSet::default();
    let mut generics = FxHashSet::default();
    let mut in_impl_or_trait = false;
    let mut strictly_inside_owner = true;
    let at_start = at.text_range().start();

    for (depth, anc) in at.ancestors().enumerate() {
        if depth >= MAX_AST_DEPTH {
            return None;
        }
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
                    collect_cond_let_bindings(cond.syntax(), &mut locals);
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(anc)
                    && let Some(cond) = we.condition()
                {
                    collect_cond_let_bindings(cond.syntax(), &mut locals);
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
                    collect_param_bindings(&pl, &mut locals);
                }
            }
            SyntaxKind::FN => {
                if let Some(f) = ast::Fn::cast(anc) {
                    if let Some(pl) = f.param_list() {
                        collect_param_bindings(&pl, &mut locals);
                    }
                    if let Some(gpl) = f.generic_param_list() {
                        collect_type_and_const_generic_params(&gpl, &mut generics);
                    }
                }
            }
            SyntaxKind::IMPL => {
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

    Some(EnclosingOuterBindings {
        locals,
        local_items,
        generics,
        in_impl_or_trait,
    })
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

enum CaptureStep {
    Visit {
        node: SyntaxNode,
        forbid_self_ty: bool,
        depth: usize,
    },
    EnterScope(Vec<String>),
    AddBindings(Vec<String>),
    ExitScope,
}

struct CaptureChecker<'a> {
    outer: &'a EnclosingOuterBindings,
    shadowed: FxHashSet<String>,
    undo: Vec<String>,
    scope_checkpoints: Vec<usize>,
    steps: Vec<CaptureStep>,
}

fn expr_captures_outer(root: &SyntaxNode, outer: &EnclosingOuterBindings) -> bool {
    CaptureChecker::new(root, outer).check()
}

impl<'a> CaptureChecker<'a> {
    fn new(root: &SyntaxNode, outer: &'a EnclosingOuterBindings) -> Self {
        Self {
            outer,
            shadowed: FxHashSet::default(),
            undo: Vec::new(),
            scope_checkpoints: Vec::new(),
            steps: vec![CaptureStep::Visit {
                node: root.clone(),
                forbid_self_ty: outer.in_impl_or_trait,
                depth: 0,
            }],
        }
    }

    fn check(mut self) -> bool {
        while let Some(step) = self.steps.pop() {
            match step {
                CaptureStep::EnterScope(bindings) => self.enter_scope(bindings),
                CaptureStep::AddBindings(bindings) => self.add_shadowed(bindings),
                CaptureStep::ExitScope => self.exit_scope(),
                CaptureStep::Visit {
                    node,
                    forbid_self_ty,
                    depth,
                } => {
                    if depth >= MAX_AST_DEPTH {
                        return true;
                    }
                    if self.visit_node(&node, forbid_self_ty, depth + 1) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn visit_node(&mut self, node: &SyntaxNode, forbid_self_ty: bool, next_depth: usize) -> bool {
        match node.kind() {
            SyntaxKind::BLOCK_EXPR => {
                self.enqueue_block(node, forbid_self_ty, next_depth);
            }
            SyntaxKind::IMPL | SyntaxKind::TRAIT => {
                self.enqueue_impl_or_trait(node, forbid_self_ty, next_depth);
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(node.clone()) {
                    self.enqueue_if_expr(&ie, forbid_self_ty, next_depth);
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(node.clone()) {
                    self.enqueue_while_expr(&we, forbid_self_ty, next_depth);
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(node.clone()) {
                    self.enqueue_for_expr(&fe, forbid_self_ty, next_depth);
                }
            }
            SyntaxKind::MATCH_EXPR => {
                if let Some(me) = ast::MatchExpr::cast(node.clone()) {
                    self.enqueue_match_expr(&me, forbid_self_ty, next_depth);
                }
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(node.clone()) {
                    self.enqueue_closure_expr(&cl, forbid_self_ty, next_depth);
                }
            }
            SyntaxKind::PATH_EXPR => {
                if self.path_expr_captures_local(node) {
                    return true;
                }
                self.enqueue_children(node, forbid_self_ty, next_depth);
            }
            SyntaxKind::PATH => {
                if node.parent().is_none_or(|p| p.kind() != SyntaxKind::PATH)
                    && self.path_uses_outer_self_or_generic(node, forbid_self_ty)
                {
                    return true;
                }
                self.enqueue_children(node, forbid_self_ty, next_depth);
            }
            SyntaxKind::MACRO_CALL => {
                return self.macro_call_captures_outer(node, forbid_self_ty);
            }
            _ => {
                self.enqueue_children(node, forbid_self_ty, next_depth);
            }
        }
        false
    }

    fn enter_scope(&mut self, bindings: Vec<String>) {
        self.scope_checkpoints.push(self.undo.len());
        self.add_shadowed(bindings);
    }

    fn add_shadowed(&mut self, bindings: Vec<String>) {
        for name in bindings {
            if self.shadowed.insert(name.clone()) {
                self.undo.push(name);
            }
        }
    }

    fn exit_scope(&mut self) {
        if let Some(checkpoint) = self.scope_checkpoints.pop() {
            while self.undo.len() > checkpoint {
                if let Some(name) = self.undo.pop() {
                    self.shadowed.remove(&name);
                }
            }
        }
    }

    fn push_visit(&mut self, node: SyntaxNode, forbid_self_ty: bool, depth: usize) {
        self.steps.push(CaptureStep::Visit {
            node,
            forbid_self_ty,
            depth,
        });
    }

    fn push_scoped_visit(
        &mut self,
        bindings: Vec<String>,
        node: SyntaxNode,
        forbid_self_ty: bool,
        depth: usize,
    ) {
        self.steps.push(CaptureStep::EnterScope(bindings));
        self.push_visit(node, forbid_self_ty, depth);
        self.steps.push(CaptureStep::ExitScope);
    }

    fn reverse_pushed(&mut self, start: usize) {
        if let Some(tail) = self.steps.get_mut(start..) {
            tail.reverse();
        }
    }

    fn enqueue_children(&mut self, node: &SyntaxNode, forbid_self_ty: bool, next_depth: usize) {
        let start = self.steps.len();
        for child in node.children() {
            self.push_visit(child, forbid_self_ty, next_depth);
        }
        self.reverse_pushed(start);
    }

    fn enqueue_block(&mut self, node: &SyntaxNode, forbid_self_ty: bool, next_depth: usize) {
        let Some(sl) = ast::BlockExpr::cast(node.clone()).and_then(|b| b.stmt_list()) else {
            return;
        };
        let mut decl_items = Vec::new();
        collect_decl_item_names(sl.syntax(), &mut decl_items);

        let start = self.steps.len();
        self.steps.push(CaptureStep::EnterScope(decl_items));
        for stmt in sl.syntax().children() {
            if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                if let Some(ty) = ls.ty() {
                    self.push_visit(ty.syntax().clone(), forbid_self_ty, next_depth);
                }
                if let Some(init) = ls.initializer() {
                    self.push_visit(init.syntax().clone(), forbid_self_ty, next_depth);
                }
                if let Some(le) = ls.let_else() {
                    self.push_visit(le.syntax().clone(), forbid_self_ty, next_depth);
                }
                if let Some(pat) = ls.pat() {
                    let mut bindings = Vec::new();
                    collect_pat_bindings(pat.syntax(), &mut bindings);
                    if !bindings.is_empty() {
                        self.steps.push(CaptureStep::AddBindings(bindings));
                    }
                }
            } else {
                self.push_visit(stmt, forbid_self_ty, next_depth);
            }
        }
        self.steps.push(CaptureStep::ExitScope);
        self.reverse_pushed(start);
    }

    fn enqueue_impl_or_trait(
        &mut self,
        node: &SyntaxNode,
        forbid_self_ty: bool,
        next_depth: usize,
    ) {
        let start = self.steps.len();
        for child in node.children() {
            let child_forbid_self = if child.kind() == SyntaxKind::ASSOC_ITEM_LIST {
                false
            } else {
                forbid_self_ty
            };
            self.push_visit(child, child_forbid_self, next_depth);
        }
        self.reverse_pushed(start);
    }

    fn enqueue_if_expr(&mut self, ie: &ast::IfExpr, forbid_self_ty: bool, next_depth: usize) {
        let start = self.steps.len();
        let mut then_bindings = Vec::new();
        if let Some(cond) = ie.condition() {
            self.push_visit(cond.syntax().clone(), forbid_self_ty, next_depth);
            collect_cond_let_bindings(cond.syntax(), &mut then_bindings);
        }
        if let Some(tb) = ie.then_branch() {
            self.push_scoped_visit(
                then_bindings,
                tb.syntax().clone(),
                forbid_self_ty,
                next_depth,
            );
        }
        if let Some(eb) = ie.else_branch() {
            self.push_visit(eb.syntax().clone(), forbid_self_ty, next_depth);
        }
        self.reverse_pushed(start);
    }

    fn enqueue_while_expr(&mut self, we: &ast::WhileExpr, forbid_self_ty: bool, next_depth: usize) {
        let start = self.steps.len();
        let mut body_bindings = Vec::new();
        if let Some(cond) = we.condition() {
            self.push_visit(cond.syntax().clone(), forbid_self_ty, next_depth);
            collect_cond_let_bindings(cond.syntax(), &mut body_bindings);
        }
        if let Some(body) = we.loop_body() {
            self.push_scoped_visit(
                body_bindings,
                body.syntax().clone(),
                forbid_self_ty,
                next_depth,
            );
        }
        self.reverse_pushed(start);
    }

    fn enqueue_for_expr(&mut self, fe: &ast::ForExpr, forbid_self_ty: bool, next_depth: usize) {
        let start = self.steps.len();
        if let Some(iter) = fe.iterable() {
            self.push_visit(iter.syntax().clone(), forbid_self_ty, next_depth);
        }
        if let Some(body) = fe.loop_body() {
            let mut body_bindings = Vec::new();
            if let Some(pat) = fe.pat() {
                collect_pat_bindings(pat.syntax(), &mut body_bindings);
            }
            self.push_scoped_visit(
                body_bindings,
                body.syntax().clone(),
                forbid_self_ty,
                next_depth,
            );
        }
        self.reverse_pushed(start);
    }

    fn enqueue_match_expr(&mut self, me: &ast::MatchExpr, forbid_self_ty: bool, next_depth: usize) {
        let start = self.steps.len();
        if let Some(scrut) = me.expr() {
            self.push_visit(scrut.syntax().clone(), forbid_self_ty, next_depth);
        }
        if let Some(arms) = me.match_arm_list() {
            for arm in arms.arms() {
                let mut arm_bindings = Vec::new();
                if let Some(pat) = arm.pat() {
                    self.push_visit(pat.syntax().clone(), forbid_self_ty, next_depth);
                    collect_pat_bindings(pat.syntax(), &mut arm_bindings);
                }
                let guard = arm.guard();
                let expr = arm.expr();
                if guard.is_some() || expr.is_some() {
                    self.steps.push(CaptureStep::EnterScope(arm_bindings));
                    if let Some(g) = guard {
                        self.push_visit(g.syntax().clone(), forbid_self_ty, next_depth);
                    }
                    if let Some(e) = expr {
                        self.push_visit(e.syntax().clone(), forbid_self_ty, next_depth);
                    }
                    self.steps.push(CaptureStep::ExitScope);
                }
            }
        }
        self.reverse_pushed(start);
    }

    fn enqueue_closure_expr(
        &mut self,
        cl: &ast::ClosureExpr,
        forbid_self_ty: bool,
        next_depth: usize,
    ) {
        let start = self.steps.len();
        let mut cl_bindings = Vec::new();
        if let Some(pl) = cl.param_list() {
            for p in pl.params() {
                if let Some(ty) = p.ty() {
                    self.push_visit(ty.syntax().clone(), forbid_self_ty, next_depth);
                }
                if let Some(pat) = p.pat() {
                    self.push_visit(pat.syntax().clone(), forbid_self_ty, next_depth);
                    collect_pat_bindings(pat.syntax(), &mut cl_bindings);
                }
            }
        }
        if let Some(rt) = cl.ret_type() {
            self.push_visit(rt.syntax().clone(), forbid_self_ty, next_depth);
        }
        if let Some(body) = cl.body() {
            self.push_scoped_visit(
                cl_bindings,
                body.syntax().clone(),
                forbid_self_ty,
                next_depth,
            );
        }
        self.reverse_pushed(start);
    }

    fn path_expr_captures_local(&self, node: &SyntaxNode) -> bool {
        let Some((leading_cc, segs)) = extract_path_segments(node) else {
            return false;
        };
        if leading_cc {
            return false;
        }
        let [name] = segs.as_slice() else {
            return false;
        };
        self.outer.locals.contains(name.as_str()) && !self.shadowed.contains(name.as_str())
    }

    fn path_uses_outer_self_or_generic(
        &self,
        path_node: &SyntaxNode,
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
            && (self.outer.generics.contains(first.as_str())
                || (self.outer.local_items.contains(first.as_str())
                    && !self.shadowed.contains(first.as_str())))
        {
            return true;
        }
        false
    }

    fn macro_call_captures_outer(&self, node: &SyntaxNode, forbid_self_ty: bool) -> bool {
        let Some(tt) = node.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE) else {
            return false;
        };
        for tok in non_noise_tokens(&tt) {
            if tok.kind() == SyntaxKind::SELF_KW {
                return true;
            }
            if forbid_self_ty && tok.kind() == SyntaxKind::SELF_TYPE_KW {
                return true;
            }
            if tok.kind() == SyntaxKind::IDENT {
                let name = strip_raw_ident(tok.text());
                if self.outer.generics.contains(name)
                    || ((self.outer.locals.contains(name) || self.outer.local_items.contains(name))
                        && !self.shadowed.contains(name))
                {
                    return true;
                }
            } else if tok.kind() == SyntaxKind::STRING
                && let Some(s) = parse_string_token_value(&tok)
                && self.outer.locals.iter().any(|loc| {
                    !self.shadowed.contains(loc)
                        && (s.contains(&format!("{{{loc}}}")) || s.contains(&format!("{{{loc}:")))
                })
            {
                return true;
            }
        }
        false
    }
}

fn check_std_once_lock(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("once_cell", n) {
        return;
    }
    if let Some(path_ty) = ast::PathType::cast(n.clone()) {
        let Some(path) = path_ty.path() else { return };
        emit_once_cell_advisory(n, path.syntax(), &ONCE_CELL_TARGETS, ctx);
        return;
    }

    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    let Some((qual, _seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    let valid_ctor = match strip_raw_ident(leaf.text()) {
        "new" => args.is_empty(),
        "with_value" => args.len() == 1,
        _ => false,
    };
    if !valid_ctor {
        return;
    }
    let once_cell_targets = active_once_cell_targets(n, &ONCE_CELL_TARGETS, ctx);
    let res = ctx.resolves_to_external_dep(qual.syntax(), once_cell_targets);
    if res == Tri::No || parent_binding_ty_mentions_external_dep(n, once_cell_targets, ctx) {
        return;
    }
    emit_once_cell_resolution(n, res, ctx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::FileContext;
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;
    use crate::syntax_adapter::{
        FragmentEntryPoint, RustEdition, parse_snippet, parse_source_file,
    };
    use std::collections::BTreeSet;
    use std::sync::Arc;

    fn file_ctx_with_deps(deps: &[&str]) -> FileContext {
        let set: BTreeSet<String> = deps.iter().map(|d| (*d).to_string()).collect();
        FileContext::builder(
            "src/lib.rs",
            RustMinorVersion::new(1, 100),
            RustEdition::Edition2024,
        )
        .known_deps(Some(Arc::new(set)), None)
        .build()
    }

    #[test]
    fn rules_declare_declarative_dep_gates() {
        let no_deps = file_ctx_with_deps(&[]);
        let lazy_static_only = file_ctx_with_deps(&["lazy_static"]);
        let once_cell_only = file_ctx_with_deps(&["once_cell"]);

        assert!(STD_LAZY_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::STATIC,
            &no_deps,
            |id| id == "OnceLock"
        ));
        assert!(!STD_LAZY_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::MACRO_CALL,
            &no_deps,
            |id| id == "lazy_static"
        ));
        assert!(STD_LAZY_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::MACRO_CALL,
            &lazy_static_only,
            |id| id == "lazy_static"
        ));
        assert!(!STD_LAZY_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::MACRO_CALL,
            &lazy_static_only,
            |id| id == "OnceLock"
        ));
        assert!(!STD_LAZY_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::PATH_TYPE,
            &lazy_static_only,
            |id| id == "Lazy"
        ));
        assert!(STD_LAZY_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::PATH_TYPE,
            &once_cell_only,
            |id| id == "Lazy"
        ));
        assert!(!STD_LAZY_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::PATH_TYPE,
            &once_cell_only,
            |id| id == "OnceLock"
        ));

        assert!(!STD_ONCE_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::PATH_TYPE,
            &no_deps,
            |_| false
        ));
        assert!(!STD_ONCE_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::CALL_EXPR,
            &lazy_static_only,
            |_| false
        ));
        assert!(STD_ONCE_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::PATH_TYPE,
            &once_cell_only,
            |_| false
        ));
        assert!(STD_ONCE_LOCK.dispatch.eligible_for_file_with(
            SyntaxKind::CALL_EXPR,
            &once_cell_only,
            |_| false
        ));
    }

    #[test]
    fn oncelock_ref_scanner_fails_closed_at_max_ast_depth() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "std-lazy-lock")
            .expect("std-lazy-lock rule exists");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let build_src = |depth: usize| {
            let mut src = String::from(
                "use std::sync::OnceLock;\n\
                 static S: OnceLock<u32> = OnceLock::new();\n\
                 pub fn read() -> &'static u32 { S.get_or_init(|| 1) }\n\
                 pub fn other() -> u32 { ",
            );
            for _ in 0..depth {
                src.push('(');
            }
            src.push('0');
            for _ in 0..depth {
                src.push(')');
            }
            src.push_str(" }\n");
            src
        };

        let shallow_src = build_src(8);
        let shallow_out = scan_file_default(&shallow_src, &fc, std::slice::from_ref(rule));
        assert_eq!(shallow_out.findings.len(), 1);

        let deep_src = build_src(MAX_AST_DEPTH + 40);
        let parsed = parse_source_file(&deep_src, RustEdition::Edition2024);
        let static_node = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::STATIC)
            .expect("static item");
        let scan_res =
            OnceLockRefScanner::new(&parsed.root, static_node.text_range(), "S", true).scan();
        assert!(
            scan_res.is_err_and(|msg| msg.contains("depth limit")),
            "deep CST must fail closed in OnceLockRefScanner"
        );

        let deep_out = scan_file_default(&deep_src, &fc, std::slice::from_ref(rule));
        assert!(
            deep_out.findings.is_empty(),
            "deep CST must suppress OnceLock lifting finding: {:?}",
            deep_out.findings
        );
    }

    #[test]
    fn capture_checker_fails_closed_at_max_ast_depth() {
        let outer = EnclosingOuterBindings {
            locals: FxHashSet::default(),
            local_items: FxHashSet::default(),
            generics: FxHashSet::default(),
            in_impl_or_trait: false,
        };
        let build_expr = |depth: usize| {
            let mut s = String::with_capacity(depth * 2 + 1);
            for _ in 0..depth {
                s.push('(');
            }
            s.push('1');
            for _ in 0..depth {
                s.push(')');
            }
            s
        };

        let shallow = parse_snippet(
            &build_expr(8),
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("shallow expr");
        assert!(!expr_captures_outer(&shallow, &outer));

        let deep = parse_snippet(
            &build_expr(MAX_AST_DEPTH + 40),
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("deep expr");
        assert!(
            expr_captures_outer(&deep, &outer),
            "deep expression must fail closed as capturing outer state"
        );
    }

    #[test]
    fn enclosing_outer_bindings_fails_closed_at_max_ast_depth() {
        let build_nested = |depth: usize| {
            let mut src = String::from("fn f(outer_x: u32) { ");
            for _ in 0..depth {
                src.push_str("{ ");
            }
            src.push_str("let _ = outer_x;");
            for _ in 0..depth {
                src.push_str(" }");
            }
            src.push_str(" }\n");
            src
        };

        let shallow = parse_source_file(&build_nested(8), RustEdition::Edition2024);
        let shallow_leaf = shallow
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::PATH_EXPR)
            .expect("shallow leaf");
        let bindings = collect_enclosing_outer_bindings(&shallow_leaf, &shallow.root)
            .expect("shallow ancestors succeed");
        assert!(bindings.locals.contains("outer_x"));

        let deep_levels = (MAX_AST_DEPTH / 2) + 40;
        let deep = parse_source_file(&build_nested(deep_levels), RustEdition::Edition2024);
        let deep_leaf = deep
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::PATH_EXPR)
            .expect("deep leaf");
        assert!(deep_leaf.ancestors().count() > MAX_AST_DEPTH);
        assert!(
            collect_enclosing_outer_bindings(&deep_leaf, &deep.root).is_none(),
            "ancestor chain exceeding MAX_AST_DEPTH must fail closed"
        );
    }

    #[test]
    fn capture_checker_preserves_outer_shadowing_across_inner_blocks() {
        let mut locals = FxHashSet::default();
        locals.insert("x".to_string());
        let outer = EnclosingOuterBindings {
            locals,
            local_items: FxHashSet::default(),
            generics: FxHashSet::default(),
            in_impl_or_trait: false,
        };

        let shadowed_after_inner = parse_snippet(
            "{ let x = 1; { let x = 2; let _ = x; } x }",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("shadowed expr");
        assert!(!expr_captures_outer(&shadowed_after_inner, &outer));

        let leaked_after_inner = parse_snippet(
            "{ { let x = 1; let _ = x; } x }",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("leaked expr");
        assert!(expr_captures_outer(&leaked_after_inner, &outer));
    }

    #[test]
    fn std_once_lock_dedups_parenthesized_typed_binding_and_fires_on_infer_ty() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "std-once-lock")
            .expect("std-once-lock rule exists");
        let fc = file_ctx_with_deps(&["once_cell"]);

        let src = r#"
use once_cell::sync::OnceCell;

pub fn bindings() {
    let _inferred_ty: _ = OnceCell::new();
    let _paren_typed: OnceCell<u32> = (OnceCell::new());
    let _unrelated: Vec<u8> = Vec::new();
}
"#;
        let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
        let hits: Vec<(usize, &str)> = out
            .findings
            .iter()
            .map(|f| (f.start.line, &src[f.byte_range.clone()]))
            .collect();
        assert_eq!(
            hits,
            vec![(5, "OnceCell::new()"), (6, "OnceCell<u32>")],
            "expected exactly one finding per binding: {:?}",
            out.findings
        );
    }
}
