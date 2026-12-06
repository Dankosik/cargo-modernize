//! Pure structural AST & scope-resolution predicates used by Rust modernization rules.

use crate::context::{EnvTier, FileContext};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, apply_dep_rename, extract_path_segments,
    resolve_path_at_in_context_with_prefix,
};
use crate::syntax_adapter::ast::{HasLoopBody, HasName};
use crate::syntax_adapter::{
    AstNode, RustEdition, SyntaxKind, SyntaxNode, ast, ast_utils, is_any_literal_node,
    is_float_literal_node, is_noise_kind, non_noise_tokens, parse_int_literal_node,
    strip_plain_parens, strip_raw_ident,
};
use std::sync::Arc;

/// Three-valued logic outcome for lexical path resolution and context checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    #[inline]
    pub(crate) const fn from_bool(v: bool) -> Self {
        if v { Self::Yes } else { Self::No }
    }
}

/// Read-only lexical scope context for path/pattern resolution queries.
pub(crate) struct PredEvalContext<'a> {
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub effective_env_tier: &'a EnvTier,
    pub effective_msrv: RustMinorVersion,
    pub file_ctx: &'a FileContext,
    pub under_cfg_test: bool,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub to_main_node: &'a dyn Fn(&SyntaxNode) -> SyntaxNode,
    pub to_fragment_node: &'a dyn Fn(&SyntaxNode) -> Option<SyntaxNode>,
    pub intermediate_hosts: &'a [SyntaxNode],
}

/// Resolves `node` against canonical target paths (`&["core::time::Duration", "std::time::Duration"]`).
pub(crate) fn eval_resolves_to_node(
    node: &SyntaxNode,
    targets: &[&str],
    ctx: &PredEvalContext<'_>,
) -> Tri {
    let stripped = strip_plain_parens(node);
    let Some((leading_cc, segs)) = extract_path_segments(&stripped) else {
        return Tri::No;
    };
    let main_at = (ctx.to_main_node)(&stripped);
    let frag_at = (ctx.to_fragment_node)(&stripped);
    let reexports = ReexportsTable::builtin();

    match resolve_path_at_in_context_with_prefix(
        leading_cc,
        &segs,
        &main_at,
        frag_at.as_ref(),
        ctx.intermediate_hosts,
        ctx.file_scope,
        ctx.effective_env_tier,
        ctx.effective_msrv,
        ctx.file_ctx,
        ctx.under_cfg_test,
        ctx.parent_loader,
    ) {
        Res::Path(found) => {
            Tri::from_bool(targets.iter().any(|t| reexports.matches_target(&found, t)))
        }
        Res::Local => Tri::No,
        Res::Unknown => {
            let last = segs.last().map(String::as_str).unwrap_or_default();
            let matching_target = targets.iter().any(|t| {
                let tail = t.rsplit("::").next().unwrap_or_default();
                tail.strip_suffix('*')
                    .map_or(tail == last, |prefix| last.starts_with(prefix))
            });
            let is_bare_or_local_rel = segs.len() == 1
                || (!leading_cc
                    && segs
                        .first()
                        .is_some_and(|h| matches!(h.as_str(), "self" | "super" | "crate")));
            let is_known_external_dep = segs.len() >= 2
                && !leading_cc
                && ctx.file_ctx.edition >= RustEdition::Edition2018
                && {
                    let first = segs[0].as_str();
                    let rest: Vec<&str> = segs[1..].iter().map(String::as_str).collect();
                    let candidate = apply_dep_rename(
                        first,
                        &rest,
                        ctx.file_ctx.dep_renames_for_context(ctx.under_cfg_test),
                    );
                    targets
                        .iter()
                        .any(|t| reexports.matches_target(&candidate, t))
                        && ctx
                            .file_ctx
                            .has_dependency_in_context(first, ctx.under_cfg_test)
                };
            let is_std_or_prim_root = !leading_cc
                && segs.len() >= 2
                && matches!(
                    segs[0].as_str(),
                    "std"
                        | "core"
                        | "alloc"
                        | "u8"
                        | "u16"
                        | "u32"
                        | "u64"
                        | "u128"
                        | "usize"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "i128"
                        | "isize"
                        | "f32"
                        | "f64"
                        | "bool"
                        | "char"
                        | "str"
                )
                && {
                    let joined = segs.join("::");
                    targets.iter().any(|t| reexports.matches_target(&joined, t))
                };
            let is_prelude_rooted = !leading_cc
                && segs.len() >= 2
                && crate::scope::lookup_prelude_item(
                    segs[0].as_str(),
                    ctx.file_ctx.edition,
                    ctx.effective_env_tier,
                    ctx.effective_msrv,
                )
                .is_some_and(|pre| {
                    let mut full = String::from(pre);
                    for s in &segs[1..] {
                        full.push_str("::");
                        full.push_str(s);
                    }
                    targets.iter().any(|t| reexports.matches_target(&full, t))
                });
            if (matching_target && is_bare_or_local_rel)
                || is_known_external_dep
                || is_std_or_prim_root
                || is_prelude_rooted
            {
                Tri::Unknown
            } else {
                Tri::No
            }
        }
    }
}

/// Strictly pure value expression: guaranteed side-effect-free, panic-free, and safe to evaluate
/// eagerly without changing `Drop` order (literals, uppercase unit/enum-variant paths, immutable
/// references to pure values, tuples/arrays of pure values, literal prefix ops, and `Some`/`Ok`/`Err`
/// wrappers over pure values). Never treats arbitrary local bindings, struct literals, or user
/// `Type::new()` / `Type::default()` calls as pure.
pub(crate) fn is_pure_value_expr(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL => true,
        SyntaxKind::PATH_EXPR | SyntaxKind::PATH => is_pure_unit_or_variant_path(&n),
        SyntaxKind::REF_EXPR => {
            !n.children_with_tokens()
                .any(|e| matches!(e.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW))
                && n.children()
                    .filter(|c| ast::Expr::can_cast(c.kind()))
                    .all(|c| is_pure_value_expr(&c))
        }
        SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_pure_value_expr(&c)),
        SyntaxKind::PREFIX_EXPR => {
            parse_int_literal_node(&n).is_some()
                || is_float_literal_node(&n)
                || (n
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::BANG)
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| is_any_literal_node(&c)))
        }
        SyntaxKind::CALL_EXPR => is_pure_value_call_expr(&n),
        _ => false,
    }
}

fn is_pure_unit_or_variant_path(node: &SyntaxNode) -> bool {
    let Some((_lc, segs)) = extract_path_segments(node) else {
        return false;
    };
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    // Only accept known stdlib `Copy` (no-`Drop`) unit values/variants — never arbitrary user
    // unit structs/variants (`MyError`, `MyError::Variant`) whose `impl Drop` would run eagerly
    // on the `Ok(())` path when lifted into `bool::ok_or(err)`.
    matches!(
        seg_refs.as_slice(),
        ["None"]
            | ["Option", "None"]
            | ["core" | "std", "option", "Option", "None"]
            | ["core" | "std", "fmt", "Error"]
    )
}

fn is_pure_value_call_expr(call: &SyntaxNode) -> bool {
    let Some(callee) = call.first_child() else {
        return false;
    };
    let Some((_leading_cc, segs)) = extract_path_segments(&callee) else {
        return false;
    };
    let Some(last) = segs.last().map(String::as_str) else {
        return false;
    };
    let Some(arg_list) = call.children().find(|c| c.kind() == SyntaxKind::ARG_LIST) else {
        return false;
    };
    let args: Vec<SyntaxNode> = arg_list
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .collect();

    // Only stdlib Option/Result tuple-variant wrappers over already-pure arguments;
    // never trust arbitrary user `Type::new()`, `Type::default()`, or PascalCase functions.
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if matches!(last, "Some" | "Ok" | "Err")
        && (seg_refs.len() == 1
            || matches!(
                seg_refs.as_slice(),
                ["Option" | "Result", _]
                    | ["core" | "std", "option", "Option", _]
                    | ["core" | "std", "result", "Result", _]
            ))
    {
        return args.iter().all(is_pure_value_expr);
    }

    false
}

/// Pure memory place expression (`x`, `x.field`, `x.0`, `*x` where inner is place) safe for multiplicity changes.
pub(crate) fn is_place_expr(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::PATH_EXPR | SyntaxKind::NAME_REF => true,
        SyntaxKind::FIELD_EXPR => n
            .children()
            .find(|c| c.kind() != SyntaxKind::ATTR)
            .is_some_and(|base| is_place_expr(&base)),
        SyntaxKind::PREFIX_EXPR => {
            n.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::STAR)
                && n.last_child().is_some_and(|base| is_place_expr(&base))
        }
        _ => false,
    }
}

/// Returns `true` when `a` and `b` have identical non-noise tokens AND are pure/place expressions.
pub(crate) fn same_pure_expr(a: &SyntaxNode, b: &SyntaxNode) -> bool {
    (is_pure_value_expr(a) || is_place_expr(a)) && ast_utils::same_tokens(a, b)
}

/// `let pat = expr` or `&&` conjunction containing a `LET_EXPR` outside nested blocks/closures
/// (including `ra_ap_parser` trees where a low-precedence RHS like `let _x = a || b` or
/// `let _r = 0..10` parses with `LET_EXPR` as the leftmost child of `BIN_EXPR`/`RANGE_EXPR`).
pub(crate) fn is_let_condition(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    if n.kind() == SyntaxKind::LET_EXPR {
        return true;
    }
    if n.kind() == SyntaxKind::BIN_EXPR {
        if n.children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::AMP2)
        {
            return n
                .children()
                .filter(|c| ast::Expr::can_cast(c.kind()))
                .any(|c| is_let_condition(&c));
        }
        return n
            .children()
            .find(|c| ast::Expr::can_cast(c.kind()))
            .is_some_and(|lhs| is_let_condition(&lhs));
    }
    if n.kind() == SyntaxKind::RANGE_EXPR {
        return n
            .children()
            .find(|c| ast::Expr::can_cast(c.kind()))
            .is_some_and(|lhs| is_let_condition(&lhs));
    }
    false
}

/// Extracts bare variable name from `IDENT_PAT` (`x` or `mut x` -> `Some("x")`) or single-segment
/// variable `PATH_EXPR` / `PATH` (`x` -> `Some("x")`), failing on `ref`, `@`, `_`, or paths with `::`/generics.
pub(crate) fn extract_binding_ident_str(node: &SyntaxNode) -> Option<String> {
    let node = strip_plain_parens(node);
    if node.kind() == SyntaxKind::NAME || node.kind() == SyntaxKind::NAME_REF {
        let tok = node.first_token()?;
        let ident = strip_raw_ident(tok.text());
        return (ident != "_").then(|| ident.to_string());
    }
    if matches!(node.kind(), SyntaxKind::PATH_EXPR | SyntaxKind::PATH) {
        let mut toks = non_noise_tokens(&node);
        let first = toks.next()?;
        if toks.next().is_some() || first.kind() != SyntaxKind::IDENT {
            return None;
        }
        let ident = strip_raw_ident(first.text());
        if ident == "_" || ident.starts_with(|c: char| c.is_ascii_uppercase()) {
            return None;
        }
        return Some(ident.to_string());
    }
    if node.kind() != SyntaxKind::IDENT_PAT {
        return None;
    }
    let has_ref_or_at = node
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::REF_KW | SyntaxKind::AT))
        || node.children().any(|c| ast::Pat::can_cast(c.kind()));
    if has_ref_or_at {
        return None;
    }
    let tok = node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)?
        .first_token()?;
    let ident = strip_raw_ident(tok.text());
    (ident != "_").then(|| ident.to_string())
}

/// Checks whether `expr` sits in the tail return value position of its enclosing `fn`, closure, or `async` block.
pub(crate) fn expr_is_tail_of_callable(expr: &SyntaxNode) -> bool {
    let Some(par) = expr.parent() else {
        return false;
    };
    match par.kind() {
        SyntaxKind::STMT_LIST => {
            par.last_child().as_ref() == Some(expr)
                && par.parent().is_some_and(|b| block_is_tail_of_callable(&b))
        }
        SyntaxKind::IF_EXPR => {
            par.first_child().as_ref() != Some(expr) && expr_is_tail_of_callable(&par)
        }
        SyntaxKind::MATCH_ARM => par
            .parent()
            .and_then(|arm_list| arm_list.parent())
            .is_some_and(|m| expr_is_tail_of_callable(&m)),
        SyntaxKind::PAREN_EXPR => expr_is_tail_of_callable(&par),
        SyntaxKind::RETURN_EXPR | SyntaxKind::CLOSURE_EXPR => true,
        _ => false,
    }
}

pub(crate) fn block_is_tail_of_callable(block: &SyntaxNode) -> bool {
    if block.kind() != SyntaxKind::BLOCK_EXPR {
        return false;
    }
    if block
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::CONST_KW | SyntaxKind::TRY_KW))
    {
        return false;
    }
    if block
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::ASYNC_KW)
    {
        return true;
    }
    let Some(par) = block.parent() else {
        return false;
    };
    match par.kind() {
        SyntaxKind::FN | SyntaxKind::CLOSURE_EXPR => true,
        _ => expr_is_tail_of_callable(block),
    }
}

/// Checks that `var_ident` can be moved at `moved_site` without causing reuse after move in:
/// - sibling expressions of the same statement (e.g. `(f(&buf), buf.len())`),
/// - subsequent statements in the current or any enclosing `STMT_LIST` (accounting for
///   self-shadowing `let var_ident = ...;` within the same block, while still checking outer
///   scopes when `var_ident` was declared outside),
/// - repeated loop iterations (`loop` / `while` / `for` when `var_ident` is outer),
/// - enclosing closures (moving a captured outer binding turns `Fn`/`FnMut` into `FnOnce`).
pub(crate) fn is_safe_to_move_after(var_ident: &str, moved_site: &SyntaxNode) -> bool {
    if !is_ident_unused_after(var_ident, moved_site) {
        return false;
    }
    if has_prior_local_macro_capture_used_after(var_ident, moved_site) {
        return false;
    }
    !has_live_borrow_alias_after(var_ident, moved_site)
}

/// Checks whether an enclosing block defines a local `macro_rules! name { ... }` before
/// `moved_site` whose body mentions `var_ident` and any statement/expression after `moved_site`
/// invokes `name!(...)` (a local macro can expand to a use of `var_ident` without naming it at
/// the call site).
fn has_prior_local_macro_capture_used_after(var_ident: &str, moved_site: &SyntaxNode) -> bool {
    let mut cur = moved_site.clone();
    while let Some(parent) = cur.parent() {
        if parent.kind() == SyntaxKind::STMT_LIST {
            let mut captured_macros: Vec<String> = Vec::new();
            let mut saw_cur = false;
            for child in parent.children() {
                if child == cur {
                    saw_cur = true;
                    continue;
                }
                if !saw_cur {
                    if let Some(mr) = ast::MacroRules::cast(child)
                        && let Some(name) = mr.name()
                        && ast_utils::mentions_ident(mr.syntax(), var_ident)
                    {
                        let name_txt = name.text();
                        captured_macros.push(strip_raw_ident(name_txt).to_string());
                    }
                } else if !captured_macros.is_empty()
                    && subtree_invokes_any_macro(&child, &captured_macros)
                {
                    return true;
                }
            }
        }
        if matches!(
            parent.kind(),
            SyntaxKind::FN | SyntaxKind::ITEM_LIST | SyntaxKind::SOURCE_FILE
        ) {
            break;
        }
        cur = parent;
    }
    false
}

fn subtree_invokes_any_macro(node: &SyntaxNode, names: &[String]) -> bool {
    for desc in node.descendants() {
        if let Some(mc) = ast::MacroCall::cast(desc)
            && let Some(path) = mc.path()
            && let Some((false, segs)) = extract_path_segments(path.syntax())
            && segs.len() == 1
            && names.iter().any(|n| n == &segs[0])
        {
            return true;
        }
    }
    false
}

fn is_ident_unused_after(var_ident: &str, moved_site: &SyntaxNode) -> bool {
    let mut cur = moved_site.clone();
    let mut cur_shadows_in_parent_stmt_list = false;
    let mut from_match_guard = false;

    while let Some(parent) = cur.parent() {
        let was_from_guard = from_match_guard;
        from_match_guard = false;
        match parent.kind() {
            SyntaxKind::STMT_LIST => {
                if !cur_shadows_in_parent_stmt_list {
                    let mut next_sib = cur.next_sibling();
                    while let Some(sib) = next_sib {
                        if sib.kind() == SyntaxKind::LET_STMT {
                            for child in sib.children() {
                                if !ast::Pat::can_cast(child.kind())
                                    && !ast::Type::can_cast(child.kind())
                                    && ast_utils::mentions_ident(&child, var_ident)
                                {
                                    return false;
                                }
                            }
                            if let Some(pat) = sib.children().find(|c| ast::Pat::can_cast(c.kind()))
                                && pat_binds_ident(&pat, var_ident)
                            {
                                break;
                            }
                        } else if ast_utils::mentions_ident(&sib, var_ident) {
                            return false;
                        }
                        next_sib = sib.next_sibling();
                    }
                }
                cur_shadows_in_parent_stmt_list = false;
                if stmt_list_introduces_before(&parent, &cur, var_ident) {
                    return true;
                }
            }
            SyntaxKind::LET_STMT => {
                for child in parent.children() {
                    if child != cur
                        && !ast::Pat::can_cast(child.kind())
                        && !ast::Type::can_cast(child.kind())
                        && ast_utils::mentions_ident(&child, var_ident)
                    {
                        return false;
                    }
                }
                if let Some(pat) = parent.children().find(|c| ast::Pat::can_cast(c.kind()))
                    && pat_binds_ident(&pat, var_ident)
                {
                    cur_shadows_in_parent_stmt_list = true;
                }
            }
            SyntaxKind::LOOP_EXPR => return false,
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(parent.clone())
                    && we.loop_body().is_some_and(|b| b.syntax() == &cur)
                    && we
                        .condition()
                        .is_some_and(|c| cond_binds_ident(c.syntax(), var_ident))
                {
                    return true;
                }
                return false;
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(parent.clone()) {
                    if fe.loop_body().is_some_and(|b| b.syntax() == &cur) {
                        if fe
                            .pat()
                            .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident))
                        {
                            return true;
                        }
                        return false;
                    }
                    // Moving inside `for _ in <iterable>` runs once, but `loop_body` must not use it.
                    if !fe
                        .pat()
                        .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident))
                        && fe
                            .loop_body()
                            .is_some_and(|b| ast_utils::mentions_ident(b.syntax(), var_ident))
                    {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(parent.clone())
                    && cl.param_list().is_some_and(|pl| {
                        pl.params().any(|p| {
                            p.pat()
                                .is_some_and(|pat| pat_binds_ident(pat.syntax(), var_ident))
                        })
                    })
                {
                    return true;
                }
                return false;
            }
            SyntaxKind::FN
            | SyntaxKind::CONST
            | SyntaxKind::STATIC
            | SyntaxKind::SOURCE_FILE
            | SyntaxKind::ITEM_LIST => return true,
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(parent.clone()) {
                    let is_then = ie.then_branch().is_some_and(|b| b.syntax() == &cur);
                    let is_else = ie.else_branch().is_some_and(|eb| eb.syntax() == &cur);
                    if is_then {
                        if ie
                            .condition()
                            .is_some_and(|c| cond_binds_ident(c.syntax(), var_ident))
                        {
                            return true;
                        }
                    } else if !is_else {
                        // Moving inside the `if` condition: `cond_binds_ident` only shadows
                        // `var_ident` inside `then_branch`, NEVER inside `else_branch`!
                        if !cond_binds_ident(&cur, var_ident)
                            && ie
                                .then_branch()
                                .is_some_and(|b| ast_utils::mentions_ident(b.syntax(), var_ident))
                        {
                            return false;
                        }
                        if ie
                            .else_branch()
                            .is_some_and(|eb| ast_utils::mentions_ident(eb.syntax(), var_ident))
                        {
                            return false;
                        }
                    }
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(parent.clone()) {
                    let arm_binds = ma
                        .pat()
                        .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident));
                    if ma.guard().is_some_and(|g| g.syntax() == &cur) {
                        // Pattern bindings are borrowed immutably for the duration of a match guard (E0507 on move).
                        if arm_binds {
                            return false;
                        }
                        // Or-patterns (`A | B if guard`) may evaluate the guard more than once (E0382 on move).
                        if ma.pat().is_some_and(|p| {
                            p.syntax()
                                .descendants()
                                .any(|d| d.kind() == SyntaxKind::OR_PAT)
                        }) {
                            return false;
                        }
                        if ma
                            .expr()
                            .is_some_and(|e| ast_utils::mentions_ident(e.syntax(), var_ident))
                        {
                            return false;
                        }
                        from_match_guard = true;
                    } else if arm_binds {
                        return true;
                    }
                }
            }
            SyntaxKind::MATCH_ARM_LIST => {
                if was_from_guard {
                    // If a guard evaluates to `false`, subsequent arms still execute and can read `var_ident` (E0382).
                    let mut next_arm = cur.next_sibling();
                    while let Some(sib) = next_arm {
                        if let Some(ma) = ast::MatchArm::cast(sib.clone()) {
                            let sib_binds = ma
                                .pat()
                                .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident));
                            if !sib_binds && ast_utils::mentions_ident(&sib, var_ident) {
                                return false;
                            }
                        } else if ast_utils::mentions_ident(&sib, var_ident) {
                            return false;
                        }
                        next_arm = sib.next_sibling();
                    }
                }
            }
            SyntaxKind::MATCH_EXPR => {
                if let Some(me) = ast::MatchExpr::cast(parent.clone())
                    && me.expr().is_some_and(|e| e.syntax() == &cur)
                    && me
                        .match_arm_list()
                        .is_some_and(|al| ast_utils::mentions_ident(al.syntax(), var_ident))
                {
                    return false;
                }
            }
            SyntaxKind::RECORD_EXPR_FIELD_LIST => {
                for sib in parent.children() {
                    if sib == cur {
                        continue;
                    }
                    if let Some(rf) = ast::RecordExprField::cast(sib.clone()) {
                        if rf
                            .expr()
                            .is_some_and(|e| ast_utils::mentions_ident(e.syntax(), var_ident))
                        {
                            return false;
                        }
                    } else if ast_utils::mentions_ident(&sib, var_ident) {
                        return false;
                    }
                }
            }
            SyntaxKind::BLOCK_EXPR
            | SyntaxKind::EXPR_STMT
            | SyntaxKind::PAREN_EXPR
            | SyntaxKind::TRY_EXPR
            | SyntaxKind::AWAIT_EXPR
            | SyntaxKind::RETURN_EXPR
            | SyntaxKind::BREAK_EXPR
            | SyntaxKind::RECORD_EXPR_FIELD
            | SyntaxKind::MATCH_GUARD
            | SyntaxKind::LET_ELSE
            | SyntaxKind::LET_EXPR => {}
            _ => {
                for sib in parent.children() {
                    if sib == cur
                        || matches!(
                            sib.kind(),
                            SyntaxKind::NAME_REF | SyntaxKind::NAME | SyntaxKind::GENERIC_ARG_LIST
                        )
                        || ast::Pat::can_cast(sib.kind())
                        || ast::Type::can_cast(sib.kind())
                    {
                        continue;
                    }
                    if ast_utils::mentions_ident(&sib, var_ident) {
                        return false;
                    }
                }
            }
        }
        cur = parent;
    }
    true
}

/// Checks whether an earlier binding, assignment, closure, `async` block, or pattern in an
/// enclosing scope created a borrow/view referencing `var_ident` (directly or transitively)
/// that is still used after `moved_site` (`E0505`).
fn has_live_borrow_alias_after(var_ident: &str, moved_site: &SyntaxNode) -> bool {
    let site_start = moved_site.text_range().start();
    // Collect enclosing scopes from `moved_site` up to the defining scope of `var_ident` (inclusive),
    // then replay them top-down so transitive aliases across nested blocks are tracked in order.
    let mut scopes: Vec<(SyntaxNode, SyntaxNode)> = Vec::new();
    let mut cur = moved_site.clone();
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            SyntaxKind::STMT_LIST => {
                let defines_here = stmt_list_introduces_before(&parent, &cur, var_ident);
                scopes.push((parent.clone(), cur.clone()));
                if defines_here {
                    break;
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(parent.clone())
                    && ie.then_branch().is_some_and(|b| b.syntax() == &cur)
                {
                    if ie
                        .condition()
                        .is_some_and(|c| cond_binds_ident(c.syntax(), var_ident))
                    {
                        break;
                    }
                    scopes.push((parent.clone(), cur.clone()));
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(parent.clone())
                    && we.loop_body().is_some_and(|b| b.syntax() == &cur)
                {
                    if we
                        .condition()
                        .is_some_and(|c| cond_binds_ident(c.syntax(), var_ident))
                    {
                        break;
                    }
                    scopes.push((parent.clone(), cur.clone()));
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(parent.clone())
                    && fe.loop_body().is_some_and(|b| b.syntax() == &cur)
                {
                    if fe
                        .pat()
                        .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident))
                    {
                        break;
                    }
                    scopes.push((parent.clone(), cur.clone()));
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(parent.clone())
                    && ma.expr().is_some_and(|e| e.syntax() == &cur)
                {
                    if ma
                        .pat()
                        .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident))
                    {
                        break;
                    }
                    scopes.push((parent.clone(), cur.clone()));
                }
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(parent.clone())
                    && cl.param_list().is_some_and(|pl| {
                        pl.params().any(|p| {
                            p.pat()
                                .is_some_and(|pat| pat_binds_ident(pat.syntax(), var_ident))
                        })
                    })
                {
                    break;
                }
            }
            SyntaxKind::FN
            | SyntaxKind::CONST
            | SyntaxKind::STATIC
            | SyntaxKind::SOURCE_FILE
            | SyntaxKind::ITEM_LIST => break,
            _ => {}
        }
        cur = parent;
    }

    let mut borrow_aliases: Vec<String> = Vec::new();
    let mut raii_borrow_guards: Vec<(String, crate::syntax_adapter::TextRange, SyntaxNode)> =
        Vec::new();
    for (scope, child) in scopes.into_iter().rev() {
        match scope.kind() {
            SyntaxKind::STMT_LIST => {
                let limit = child.text_range().start().min(site_start);
                for stmt in scope.children() {
                    if stmt.text_range().start() >= limit {
                        break;
                    }
                    if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                        let Some(pat) = ls.pat() else { continue };
                        let Some(init) = ls.initializer() else {
                            continue;
                        };
                        let init_syn = init.syntax();
                        let borrows_var = ast_utils::mentions_ident(init_syn, var_ident)
                            && (pat_has_any_ref(pat.syntax())
                                || expr_may_borrow_ident(init_syn, var_ident));
                        let propagates_alias = !borrows_var
                            && borrow_aliases
                                .iter()
                                .any(|a| expr_may_propagate_borrow_alias(init_syn, a));
                        if pat_binds_ident(pat.syntax(), var_ident) {
                            // Previous aliases borrowed an older shadowed `var_ident`, not the new binding.
                            borrow_aliases.clear();
                            raii_borrow_guards.clear();
                        } else {
                            borrow_aliases.retain(|a| !pat_binds_ident(pat.syntax(), a));
                        }
                        if borrows_var || propagates_alias {
                            let prev_len = borrow_aliases.len();
                            collect_pat_bound_idents(pat.syntax(), &mut borrow_aliases);
                            if expr_may_construct_raii_guard(init_syn) {
                                for bound in &borrow_aliases[prev_len..] {
                                    raii_borrow_guards.push((
                                        bound.clone(),
                                        stmt.text_range(),
                                        scope.clone(),
                                    ));
                                }
                            }
                        }
                        // Also record container-stashed borrows inside `let` initializers
                        // (e.g. `let _ = refs.push(&buf);` or `let prev = slot.replace(&buf);`).
                        collect_borrow_aliases_from_expr(init_syn, var_ident, &mut borrow_aliases);
                    } else if let Some(es) = ast::ExprStmt::cast(stmt)
                        && let Some(expr) = es.expr()
                    {
                        collect_borrow_aliases_from_expr(
                            expr.syntax(),
                            var_ident,
                            &mut borrow_aliases,
                        );
                    }
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(scope)
                    && let Some(cond) = ie.condition()
                {
                    propagate_let_expr_aliases(cond.syntax(), var_ident, &mut borrow_aliases);
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(scope)
                    && let Some(cond) = we.condition()
                {
                    propagate_let_expr_aliases(cond.syntax(), var_ident, &mut borrow_aliases);
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(scope)
                    && let (Some(pat), Some(iter_expr)) = (fe.pat(), fe.iterable())
                {
                    let iter_syn = iter_expr.syntax();
                    let borrows = (ast_utils::mentions_ident(iter_syn, var_ident)
                        && (pat_has_any_ref(pat.syntax())
                            || expr_may_borrow_ident(iter_syn, var_ident)))
                        || borrow_aliases
                            .iter()
                            .any(|a| expr_may_propagate_borrow_alias(iter_syn, a));
                    if borrows {
                        collect_pat_bound_idents(pat.syntax(), &mut borrow_aliases);
                    }
                }
            }
            SyntaxKind::MATCH_ARM
                if let Some(ma) = ast::MatchArm::cast(scope)
                    && let Some(pat) = ma.pat()
                    && let Some(scrut) = ma
                        .syntax()
                        .ancestors()
                        .find_map(ast::MatchExpr::cast)
                        .and_then(|me| me.expr()) =>
            {
                let scrut_syn = scrut.syntax();
                let borrows = (ast_utils::mentions_ident(scrut_syn, var_ident)
                    && (pat_has_any_ref(pat.syntax())
                        || expr_may_borrow_ident(scrut_syn, var_ident)))
                    || borrow_aliases
                        .iter()
                        .any(|a| expr_may_propagate_borrow_alias(scrut_syn, a));
                if borrows {
                    collect_pat_bound_idents(pat.syntax(), &mut borrow_aliases);
                }
            }
            _ => {}
        }
    }

    if raii_borrow_guards.iter().any(|(guard, def_range, scope)| {
        guard != var_ident
            && !raii_guard_explicitly_dropped_before(
                guard,
                u32::from(def_range.end()),
                u32::from(site_start),
                scope,
            )
    }) {
        return true;
    }

    borrow_aliases
        .iter()
        .any(|alias| alias != var_ident && !is_ident_unused_after(alias, moved_site))
}

fn collect_borrow_aliases_from_expr(
    expr: &SyntaxNode,
    var_ident: &str,
    borrow_aliases: &mut Vec<String>,
) {
    let expr_syn = strip_plain_parens(expr);
    let expr_borrows = |arg: &SyntaxNode, aliases: &[String]| {
        (ast_utils::mentions_ident(arg, var_ident) && expr_may_borrow_ident(arg, var_ident))
            || aliases
                .iter()
                .any(|a| expr_may_propagate_borrow_alias(arg, a))
    };

    if let Some(bin) = ast::BinExpr::cast(expr_syn.clone())
        && bin.op_kind() == Some(ast::BinaryOp::Assignment { op: None })
        && let (Some(lhs), Some(rhs)) = (bin.lhs(), bin.rhs())
        && let Some(lhs_root) = extract_place_root_ident(lhs.syntax())
        && lhs_root != var_ident
    {
        if expr_borrows(rhs.syntax(), borrow_aliases)
            && !borrow_aliases.iter().any(|existing| existing == &lhs_root)
        {
            borrow_aliases.push(lhs_root);
        }
        return;
    }

    if let Some((recv, _m, args)) = ast_utils::match_method_call(&expr_syn)
        && let Some(recv_root) = extract_place_root_ident(&recv)
        && recv_root != var_ident
    {
        // Track container-stashed borrows such as `refs.push(&buf)` or `opt.replace(&buf)`.
        if args.iter().any(|arg| expr_borrows(arg, borrow_aliases))
            && !borrow_aliases.iter().any(|existing| existing == &recv_root)
        {
            borrow_aliases.push(recv_root);
        }
        return;
    }

    if let Some((_callee, args)) = ast_utils::match_call(&expr_syn)
        && args.len() >= 2
    {
        // Track free-function stashes such as `stash(&mut refs, &buf)` where one argument is
        // `&mut <place>` and another borrows `var_ident` (or an existing borrow alias).
        let mut mut_targets = Vec::new();
        let mut has_borrowed_arg = false;
        for arg in &args {
            let peeled = strip_plain_parens(arg);
            if let Some(re) = ast::RefExpr::cast(peeled.clone())
                && re.mut_token().is_some()
                && let Some(inner) = re.expr()
                && let Some(root) = extract_place_root_ident(inner.syntax())
                && root != var_ident
            {
                mut_targets.push(root);
            } else if expr_borrows(arg, borrow_aliases) {
                has_borrowed_arg = true;
            }
        }
        if has_borrowed_arg {
            for root in mut_targets {
                if !borrow_aliases.iter().any(|existing| existing == &root) {
                    borrow_aliases.push(root);
                }
            }
        }
        return;
    }

    // Track conditional/block branch stashes such as `if cond { slot = Some(&buf); }`.
    match expr_syn.kind() {
        SyntaxKind::BLOCK_EXPR => {
            if let Some(be) = ast::BlockExpr::cast(expr_syn)
                && let Some(sl) = be.stmt_list()
            {
                for stmt in sl.statements() {
                    if let ast::Stmt::ExprStmt(es) = stmt
                        && let Some(sub) = es.expr()
                    {
                        collect_borrow_aliases_from_expr(sub.syntax(), var_ident, borrow_aliases);
                    }
                }
                if let Some(tail) = sl.tail_expr() {
                    collect_borrow_aliases_from_expr(tail.syntax(), var_ident, borrow_aliases);
                }
            }
        }
        SyntaxKind::IF_EXPR => {
            if let Some(ie) = ast::IfExpr::cast(expr_syn) {
                if let Some(tb) = ie.then_branch() {
                    collect_borrow_aliases_from_expr(tb.syntax(), var_ident, borrow_aliases);
                }
                if let Some(eb) = ie.else_branch() {
                    match eb {
                        ast::ElseBranch::Block(b) => {
                            collect_borrow_aliases_from_expr(b.syntax(), var_ident, borrow_aliases);
                        }
                        ast::ElseBranch::IfExpr(nested) => {
                            collect_borrow_aliases_from_expr(
                                nested.syntax(),
                                var_ident,
                                borrow_aliases,
                            );
                        }
                    }
                }
            }
        }
        SyntaxKind::MATCH_EXPR => {
            if let Some(me) = ast::MatchExpr::cast(expr_syn)
                && let Some(arm_list) = me.match_arm_list()
            {
                for arm in arm_list.arms() {
                    if let Some(body) = arm.expr() {
                        collect_borrow_aliases_from_expr(body.syntax(), var_ident, borrow_aliases);
                    }
                }
            }
        }
        _ => {}
    }
}

fn expr_may_construct_raii_guard(expr: &SyntaxNode) -> bool {
    let mut cur = strip_plain_parens(expr);
    loop {
        match cur.kind() {
            SyntaxKind::TRY_EXPR => {
                let Some(inner) = ast::TryExpr::cast(cur).and_then(|e| e.expr()) else {
                    return true;
                };
                cur = strip_plain_parens(inner.syntax());
            }
            SyntaxKind::AWAIT_EXPR => {
                let Some(inner) = ast::AwaitExpr::cast(cur).and_then(|e| e.expr()) else {
                    return true;
                };
                cur = strip_plain_parens(inner.syntax());
            }
            SyntaxKind::CALL_EXPR
            | SyntaxKind::METHOD_CALL_EXPR
            | SyntaxKind::RECORD_EXPR
            | SyntaxKind::MACRO_EXPR
            | SyntaxKind::TUPLE_EXPR
            | SyntaxKind::ARRAY_EXPR
            | SyntaxKind::BLOCK_EXPR
            | SyntaxKind::IF_EXPR
            | SyntaxKind::MATCH_EXPR => return true,
            _ => return false,
        }
    }
}

fn raii_guard_explicitly_dropped_before(
    guard: &str,
    after_def: u32,
    before_site: u32,
    scope: &SyntaxNode,
) -> bool {
    for stmt in scope.children() {
        let r = stmt.text_range();
        if u32::from(r.start()) < after_def || u32::from(r.end()) > before_site {
            continue;
        }
        if let Some(es) = ast::ExprStmt::cast(stmt)
            && let Some(expr) = es.expr()
            && let Some((callee, args)) = ast_utils::match_call(expr.syntax())
            && args.len() == 1
            && (ast_utils::path_eq_segments(&callee, &["drop"])
                || ast_utils::path_eq_segments(&callee, &["core", "mem", "drop"])
                || ast_utils::path_eq_segments(&callee, &["std", "mem", "drop"]))
            && extract_binding_ident_str(&args[0]).as_deref() == Some(guard)
        {
            return true;
        }
    }
    false
}

fn extract_place_root_ident(expr: &SyntaxNode) -> Option<String> {
    let mut cur = strip_plain_parens(expr);
    loop {
        match cur.kind() {
            SyntaxKind::PATH_EXPR | SyntaxKind::NAME_REF => {
                return extract_binding_ident_str(&cur);
            }
            SyntaxKind::FIELD_EXPR | SyntaxKind::INDEX_EXPR => {
                let base = cur.children().find(|c| c.kind() != SyntaxKind::ATTR)?;
                cur = strip_plain_parens(&base);
            }
            _ => return None,
        }
    }
}

fn pat_has_any_ref(pat: &SyntaxNode) -> bool {
    pat.descendants_with_tokens()
        .any(|el| el.kind() == SyntaxKind::REF_KW)
}

fn propagate_let_expr_aliases(
    cond: &SyntaxNode,
    var_ident: &str,
    borrow_aliases: &mut Vec<String>,
) {
    for desc in cond.descendants() {
        if let Some(le) = ast::LetExpr::cast(desc)
            && let (Some(pat), Some(expr)) = (le.pat(), le.expr())
        {
            let expr_syn = expr.syntax();
            let borrows = (ast_utils::mentions_ident(expr_syn, var_ident)
                && (pat_has_any_ref(pat.syntax()) || expr_may_borrow_ident(expr_syn, var_ident)))
                || borrow_aliases
                    .iter()
                    .any(|a| expr_may_propagate_borrow_alias(expr_syn, a));
            if borrows {
                collect_pat_bound_idents(pat.syntax(), borrow_aliases);
            }
        }
    }
}

fn expr_may_borrow_ident(expr: &SyntaxNode, var_ident: &str) -> bool {
    for desc in expr.descendants() {
        if desc.kind() == SyntaxKind::REF_EXPR && ast_utils::mentions_ident(&desc, var_ident) {
            return true;
        }
        if let Some(cl) = ast::ClosureExpr::cast(desc.clone()) {
            let is_move = desc
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::MOVE_KW);
            let param_shadows = cl.param_list().is_some_and(|pl| {
                pl.params().any(|p| {
                    p.pat()
                        .is_some_and(|pat| pat_binds_ident(pat.syntax(), var_ident))
                })
            });
            if !is_move
                && !param_shadows
                && cl
                    .body()
                    .is_some_and(|b| ast_utils::mentions_ident(b.syntax(), var_ident))
            {
                return true;
            }
        }
        if desc.kind() == SyntaxKind::BLOCK_EXPR
            && desc
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::ASYNC_KW)
            && !desc
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::MOVE_KW)
            && ast_utils::mentions_ident(&desc, var_ident)
        {
            return true;
        }
        if let Some((recv, m, _args)) = ast_utils::match_method_call(&desc)
            && ast_utils::mentions_ident(&recv, var_ident)
        {
            let m_name = strip_raw_ident(m.text());
            if m_name.starts_with("as_")
                || matches!(
                    m_name,
                    "iter"
                        | "iter_mut"
                        | "chunks"
                        | "chunks_mut"
                        | "chunks_exact"
                        | "chunks_exact_mut"
                        | "rchunks"
                        | "rchunks_mut"
                        | "rchunks_exact"
                        | "rchunks_exact_mut"
                        | "chunk_by"
                        | "chunk_by_mut"
                        | "windows"
                        | "split"
                        | "split_mut"
                        | "split_at"
                        | "split_at_mut"
                        | "split_at_checked"
                        | "split_at_mut_checked"
                        | "split_first"
                        | "split_first_mut"
                        | "split_last"
                        | "split_last_mut"
                        | "split_inclusive"
                        | "split_inclusive_mut"
                        | "splitn"
                        | "splitn_mut"
                        | "rsplit"
                        | "rsplit_mut"
                        | "rsplitn"
                        | "rsplitn_mut"
                        | "strip_prefix"
                        | "strip_suffix"
                        | "strip_circumfix"
                        | "trim_ascii"
                        | "trim_ascii_start"
                        | "trim_ascii_end"
                        | "get"
                        | "get_mut"
                        | "get_unchecked"
                        | "get_unchecked_mut"
                        | "get_disjoint_mut"
                        | "first"
                        | "first_mut"
                        | "first_chunk"
                        | "first_chunk_mut"
                        | "last"
                        | "last_mut"
                        | "last_chunk"
                        | "last_chunk_mut"
                        | "deref"
                        | "deref_mut"
                        | "borrow"
                        | "borrow_mut"
                        | "utf8_chunks"
                )
            {
                return true;
            }
        }
    }
    false
}

fn expr_may_propagate_borrow_alias(expr: &SyntaxNode, alias: &str) -> bool {
    if !ast_utils::mentions_ident(expr, alias) {
        return false;
    }
    if expr_may_borrow_ident(expr, alias) {
        return true;
    }
    let e = strip_plain_parens(expr);
    if let Some((_recv, m, _args)) = ast_utils::match_method_call(&e)
        && matches!(
            strip_raw_ident(m.text()),
            "len"
                | "is_empty"
                | "capacity"
                | "is_ascii"
                | "starts_with"
                | "ends_with"
                | "contains"
                | "eq"
                | "ne"
                | "cmp"
                | "partial_cmp"
                | "to_vec"
                | "to_owned"
                | "to_string"
                | "into_owned"
                | "count"
        )
    {
        return false;
    }
    if let Some(bin) = ast::BinExpr::cast(e)
        && matches!(
            bin.op_kind(),
            Some(ast::BinaryOp::ArithOp(_) | ast::BinaryOp::CmpOp(_) | ast::BinaryOp::LogicOp(_))
        )
    {
        return false;
    }
    true
}

fn collect_pat_bound_idents(pat: &SyntaxNode, out: &mut Vec<String>) {
    for desc in pat.descendants() {
        if let Some(ip) = ast::IdentPat::cast(desc)
            && let Some(tok) = ip.name().and_then(|n| n.ident_token())
        {
            let name = strip_raw_ident(tok.text());
            if name != "_" && !out.iter().any(|existing| existing == name) {
                out.push(name.to_string());
            }
        }
    }
}

fn stmt_list_introduces_before(
    stmt_list: &SyntaxNode,
    before_stmt: &SyntaxNode,
    var_ident: &str,
) -> bool {
    let limit = before_stmt.text_range().start();
    for stmt in stmt_list.children() {
        if stmt.text_range().start() >= limit {
            break;
        }
        if stmt.kind() == SyntaxKind::LET_STMT
            && let Some(pat) = stmt.children().find(|c| ast::Pat::can_cast(c.kind()))
            && pat_binds_ident(&pat, var_ident)
        {
            return true;
        }
    }
    false
}

fn cond_binds_ident(cond: &SyntaxNode, var_ident: &str) -> bool {
    for desc in cond.descendants() {
        if let Some(le) = ast::LetExpr::cast(desc)
            && le
                .pat()
                .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident))
        {
            return true;
        }
    }
    false
}

/// Checks that `var_ident` is NOT read or mutated in any statement following `last_matched_stmt`
/// within the same `STMT_LIST` (accounting for shadowing `let var_ident = init;` after checking `init`).
pub(crate) fn is_unused_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
    let Some(stmt) = climb_to_stmt_in_list(last_matched_stmt) else {
        return false;
    };
    let mut next_sib = stmt.next_sibling();
    while let Some(sib) = next_sib {
        if sib.kind() == SyntaxKind::LET_STMT {
            for child in sib.children() {
                if !ast::Pat::can_cast(child.kind()) && ast_utils::mentions_ident(&child, var_ident)
                {
                    return false;
                }
            }
            if let Some(pat) = sib.children().find(|c| ast::Pat::can_cast(c.kind()))
                && pat_binds_ident(&pat, var_ident)
            {
                return true;
            }
        } else if ast_utils::mentions_ident(&sib, var_ident) {
            return false;
        }
        next_sib = sib.next_sibling();
    }
    true
}

/// Conservatively checks whether `var_ident` may be mutated (or passed to a macro / `&mut` /
/// assignment / method call) in any statement following `last_matched_stmt` within the same `STMT_LIST`.
pub(crate) fn is_mutated_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
    let Some(stmt) = climb_to_stmt_in_list(last_matched_stmt) else {
        return true;
    };
    let mut next_sib = stmt.next_sibling();
    while let Some(sib) = next_sib {
        if sib.kind() == SyntaxKind::LET_STMT {
            for child in sib.children() {
                if !ast::Pat::can_cast(child.kind()) && subtree_may_mutate_var(&child, var_ident) {
                    return true;
                }
            }
            if let Some(pat) = sib.children().find(|c| ast::Pat::can_cast(c.kind()))
                && pat_binds_ident(&pat, var_ident)
            {
                return false;
            }
        } else if subtree_may_mutate_var(&sib, var_ident) {
            return true;
        }
        next_sib = sib.next_sibling();
    }
    false
}

fn climb_to_stmt_in_list(node: &SyntaxNode) -> Option<SyntaxNode> {
    let mut stmt = node.clone();
    while stmt
        .parent()
        .is_some_and(|p| p.kind() != SyntaxKind::STMT_LIST)
    {
        stmt = stmt.parent()?;
    }
    (stmt.parent().map(|p| p.kind()) == Some(SyntaxKind::STMT_LIST)).then_some(stmt)
}

const KNOWN_READONLY_STR_METHODS: &[&str] = &[
    "len",
    "is_empty",
    "as_str",
    "as_bytes",
    "chars",
    "bytes",
    "lines",
    "trim",
    "trim_start",
    "trim_end",
    "contains",
    "starts_with",
    "ends_with",
    "find",
    "split",
    "parse",
    "clone",
    "into_bytes",
];

fn is_known_readonly_macro(mc: &ast::MacroCall) -> bool {
    let Some(path) = mc.path() else {
        return false;
    };
    let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
        return false;
    };
    let leaf = match segs.as_slice() {
        [only] => only.as_str(),
        [root, leaf] if root == "core" || root == "std" => leaf.as_str(),
        _ => return false,
    };
    matches!(
        leaf,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "assert_matches"
            | "debug_assert_matches"
            | "format"
            | "format_args"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "dbg"
            | "panic"
            | "todo"
            | "unimplemented"
            | "unreachable"
            | "matches"
    )
}

fn readonly_macro_tt_may_mutate_var(mc: &ast::MacroCall, var_ident: &str) -> bool {
    let Some(tt) = mc.token_tree() else {
        return true;
    };
    let tokens: Vec<_> = tt
        .syntax()
        .descendants_with_tokens()
        .filter_map(|el| el.into_token())
        .filter(|t| !is_noise_kind(t.kind()))
        .collect();
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind() != SyntaxKind::IDENT || strip_raw_ident(tok.text()) != var_ident {
            continue;
        }
        // Preceded by `mut` (e.g. `&mut s`) -> mutates.
        if i > 0 && tokens[i - 1].kind() == SyntaxKind::MUT_KW {
            return true;
        }
        // Followed by assignment operator (`s = ...`, `s += ...`).
        if let Some(next) = tokens.get(i + 1) {
            if matches!(
                next.kind(),
                SyntaxKind::EQ
                    | SyntaxKind::PLUSEQ
                    | SyntaxKind::MINUSEQ
                    | SyntaxKind::STAREQ
                    | SyntaxKind::SLASHEQ
                    | SyntaxKind::PERCENTEQ
                    | SyntaxKind::AMPEQ
                    | SyntaxKind::PIPEEQ
                    | SyntaxKind::CARETEQ
                    | SyntaxKind::SHLEQ
                    | SyntaxKind::SHREQ
            ) {
                return true;
            }
            // Followed by `.method(...)` where `method` is not a known read-only method.
            if next.kind() == SyntaxKind::DOT
                && let Some(m_tok) = tokens.get(i + 2)
                && m_tok.kind() == SyntaxKind::IDENT
            {
                let m = strip_raw_ident(m_tok.text());
                let is_call = tokens
                    .get(i + 3)
                    .is_some_and(|t| matches!(t.kind(), SyntaxKind::L_PAREN | SyntaxKind::COLON2));
                if is_call && !KNOWN_READONLY_STR_METHODS.contains(&m) {
                    return true;
                }
            }
        }
    }
    false
}

fn subtree_may_mutate_var(root: &SyntaxNode, var_ident: &str) -> bool {
    for node in root.descendants() {
        match node.kind() {
            SyntaxKind::MACRO_CALL if ast_utils::mentions_ident(&node, var_ident) => {
                if let Some(mc) = ast::MacroCall::cast(node.clone())
                    && is_known_readonly_macro(&mc)
                    && !readonly_macro_tt_may_mutate_var(&mc, var_ident)
                {
                    continue;
                }
                return true;
            }
            SyntaxKind::REF_EXPR
                if node
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::MUT_KW)
                    && ast_utils::mentions_ident(&node, var_ident) =>
            {
                return true;
            }
            SyntaxKind::BIN_EXPR => {
                let is_assign = node.children_with_tokens().any(|e| {
                    matches!(
                        e.kind(),
                        SyntaxKind::EQ
                            | SyntaxKind::PLUSEQ
                            | SyntaxKind::MINUSEQ
                            | SyntaxKind::STAREQ
                            | SyntaxKind::SLASHEQ
                            | SyntaxKind::PERCENTEQ
                            | SyntaxKind::AMPEQ
                            | SyntaxKind::PIPEEQ
                            | SyntaxKind::CARETEQ
                            | SyntaxKind::SHLEQ
                            | SyntaxKind::SHREQ
                    )
                });
                if is_assign
                    && node
                        .first_child()
                        .is_some_and(|lhs| ast_utils::mentions_ident(&lhs, var_ident))
                {
                    return true;
                }
            }
            SyntaxKind::METHOD_CALL_EXPR => {
                if let Some((recv, m_tok, _)) = ast_utils::match_method_call(&node)
                    && ast_utils::path_eq_segments(&ast_utils::peel_parens(&recv), &[var_ident])
                {
                    let m = strip_raw_ident(m_tok.text());
                    // Common read-only methods on `String`/`str` do not require `mut`; anything else conservatively may mutate.
                    if !KNOWN_READONLY_STR_METHODS.contains(&m) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn pat_binds_ident(pat: &SyntaxNode, var_ident: &str) -> bool {
    pat.descendants()
        .filter(|n| n.kind() == SyntaxKind::IDENT_PAT)
        .any(|ip| {
            ip.children()
                .find(|c| c.kind() == SyntaxKind::NAME)
                .and_then(|n| n.first_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == var_ident)
        })
}

/// Target primitive integer type for exact Rust checked constant-expression evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstIntTy {
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
    I8,
    I16,
    I32,
    I64,
    I128,
    Isize,
}

impl ConstIntTy {
    pub(crate) const fn prim_name(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::U128 => "u128",
            Self::Usize => "usize",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::I128 => "i128",
            Self::Isize => "isize",
        }
    }

    pub(crate) fn from_suffix(s: &str) -> Option<Self> {
        match s {
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "u128" => Some(Self::U128),
            "usize" => Some(Self::Usize),
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "i128" => Some(Self::I128),
            "isize" => Some(Self::Isize),
            _ => None,
        }
    }
}

/// Evaluated constant integer value at a specific Rust primitive width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstIntVal {
    Unsigned(u128),
    Signed(i128),
}

impl ConstIntVal {
    pub(crate) const fn is_zero(self) -> bool {
        match self {
            Self::Unsigned(v) => v == 0,
            Self::Signed(v) => v == 0,
        }
    }

    pub(crate) const fn as_u128(self) -> Option<u128> {
        match self {
            Self::Unsigned(v) => Some(v),
            Self::Signed(v) if v >= 0 => Some(v as u128),
            Self::Signed(_) => None,
        }
    }
}

/// Result of target-typed constant integer evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypedConstInt {
    pub value: ConstIntVal,
    pub suffix: Option<String>,
    /// True when `usize`/`isize` expressions evaluate identically on both 32-bit and 64-bit targets
    /// (always `true` for fixed-width primitive types).
    pub portable_ptr_width: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixedIntWidth {
    U8,
    U16,
    U32,
    U64,
    U128,
    I8,
    I16,
    I32,
    I64,
    I128,
}

impl FixedIntWidth {
    const fn is_unsigned(self) -> bool {
        matches!(
            self,
            Self::U8 | Self::U16 | Self::U32 | Self::U64 | Self::U128
        )
    }

    fn fit_unsigned(self, v: u128) -> Option<ConstIntVal> {
        match self {
            Self::U8 => u8::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U16 => u16::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U32 => u32::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U64 => u64::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U128 => Some(ConstIntVal::Unsigned(v)),
            _ => None,
        }
    }

    fn fit_signed(self, v: i128) -> Option<ConstIntVal> {
        match self {
            Self::I8 => i8::try_from(v).ok().map(|x| ConstIntVal::Signed(x as i128)),
            Self::I16 => i16::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(x as i128)),
            Self::I32 => i32::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(x as i128)),
            Self::I64 => i64::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(x as i128)),
            Self::I128 => Some(ConstIntVal::Signed(v)),
            _ => None,
        }
    }

    fn checked_neg(self, v: ConstIntVal) -> Option<ConstIntVal> {
        let ConstIntVal::Signed(x) = v else {
            return None;
        };
        match self {
            Self::I8 => (x as i8)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I16 => (x as i16)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I32 => (x as i32)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I64 => (x as i64)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I128 => x.checked_neg().map(ConstIntVal::Signed),
            _ => None,
        }
    }

    fn eval_bin(self, op: SyntaxKind, l: ConstIntVal, r: ConstIntVal) -> Option<ConstIntVal> {
        macro_rules! eval_u {
            ($ty:ty, $l:expr, $r:expr) => {{
                let a = $l as $ty;
                let b = $r as $ty;
                let res: $ty = match op {
                    SyntaxKind::PLUS => a.checked_add(b)?,
                    SyntaxKind::MINUS => a.checked_sub(b)?,
                    SyntaxKind::STAR => a.checked_mul(b)?,
                    SyntaxKind::SLASH => a.checked_div(b)?,
                    SyntaxKind::PERCENT => a.checked_rem(b)?,
                    SyntaxKind::AMP => a & b,
                    SyntaxKind::PIPE => a | b,
                    SyntaxKind::CARET => a ^ b,
                    _ => return None,
                };
                Some(ConstIntVal::Unsigned(res as u128))
            }};
        }
        macro_rules! eval_i {
            ($ty:ty, $l:expr, $r:expr) => {{
                let a = $l as $ty;
                let b = $r as $ty;
                let res: $ty = match op {
                    SyntaxKind::PLUS => a.checked_add(b)?,
                    SyntaxKind::MINUS => a.checked_sub(b)?,
                    SyntaxKind::STAR => a.checked_mul(b)?,
                    SyntaxKind::SLASH => a.checked_div(b)?,
                    SyntaxKind::PERCENT => a.checked_rem(b)?,
                    SyntaxKind::AMP => a & b,
                    SyntaxKind::PIPE => a | b,
                    SyntaxKind::CARET => a ^ b,
                    _ => return None,
                };
                Some(ConstIntVal::Signed(res as i128))
            }};
        }
        match (self, l, r) {
            (Self::U8, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u8, a, b),
            (Self::U16, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u16, a, b),
            (Self::U32, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u32, a, b),
            (Self::U64, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u64, a, b),
            (Self::U128, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u128, a, b),
            (Self::I8, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i8, a, b),
            (Self::I16, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i16, a, b),
            (Self::I32, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i32, a, b),
            (Self::I64, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i64, a, b),
            (Self::I128, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i128, a, b),
            _ => None,
        }
    }

    fn eval_shift(self, op: SyntaxKind, l: ConstIntVal, shift: u32) -> Option<ConstIntVal> {
        macro_rules! shift_u {
            ($ty:ty, $l:expr) => {{
                let a = $l as $ty;
                let res: $ty = match op {
                    SyntaxKind::SHL => a.checked_shl(shift)?,
                    SyntaxKind::SHR => a.checked_shr(shift)?,
                    _ => return None,
                };
                Some(ConstIntVal::Unsigned(res as u128))
            }};
        }
        macro_rules! shift_i {
            ($ty:ty, $l:expr) => {{
                let a = $l as $ty;
                let res: $ty = match op {
                    SyntaxKind::SHL => a.checked_shl(shift)?,
                    SyntaxKind::SHR => a.checked_shr(shift)?,
                    _ => return None,
                };
                Some(ConstIntVal::Signed(res as i128))
            }};
        }
        match (self, l) {
            (Self::U8, ConstIntVal::Unsigned(a)) => shift_u!(u8, a),
            (Self::U16, ConstIntVal::Unsigned(a)) => shift_u!(u16, a),
            (Self::U32, ConstIntVal::Unsigned(a)) => shift_u!(u32, a),
            (Self::U64, ConstIntVal::Unsigned(a)) => shift_u!(u64, a),
            (Self::U128, ConstIntVal::Unsigned(a)) => shift_u!(u128, a),
            (Self::I8, ConstIntVal::Signed(a)) => shift_i!(i8, a),
            (Self::I16, ConstIntVal::Signed(a)) => shift_i!(i16, a),
            (Self::I32, ConstIntVal::Signed(a)) => shift_i!(i32, a),
            (Self::I64, ConstIntVal::Signed(a)) => shift_i!(i64, a),
            (Self::I128, ConstIntVal::Signed(a)) => shift_i!(i128, a),
            _ => None,
        }
    }
}

/// Evaluates a constant integer AST expression (`100`, `60 * 5`, `1 << 4_u8`, etc.) using exact
/// checked Rust arithmetic for `ty`, rejecting any intermediate overflow/underflow/shift-overflow
/// or mismatched integer suffixes.
pub(crate) fn eval_const_int_typed(node: &SyntaxNode, ty: ConstIntTy) -> Option<TypedConstInt> {
    let expected_suffix = ty.prim_name();
    match ty {
        ConstIntTy::U8 => {
            eval_fixed_width(node, FixedIntWidth::U8, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U16 => {
            eval_fixed_width(node, FixedIntWidth::U16, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U32 => {
            eval_fixed_width(node, FixedIntWidth::U32, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U64 => {
            eval_fixed_width(node, FixedIntWidth::U64, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U128 => {
            eval_fixed_width(node, FixedIntWidth::U128, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I8 => {
            eval_fixed_width(node, FixedIntWidth::I8, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I16 => {
            eval_fixed_width(node, FixedIntWidth::I16, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I32 => {
            eval_fixed_width(node, FixedIntWidth::I32, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I64 => {
            eval_fixed_width(node, FixedIntWidth::I64, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I128 => {
            eval_fixed_width(node, FixedIntWidth::I128, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::Usize => {
            let (v64, suffix) = eval_fixed_width(node, FixedIntWidth::U64, expected_suffix)?;
            let portable = eval_fixed_width(node, FixedIntWidth::U32, expected_suffix)
                .is_some_and(|(v32, _)| v32 == v64)
                && eval_fixed_width(node, FixedIntWidth::U16, expected_suffix)
                    .is_some_and(|(v16, _)| v16 == v64);
            Some(TypedConstInt {
                value: v64,
                suffix,
                portable_ptr_width: portable,
            })
        }
        ConstIntTy::Isize => {
            let (v64, suffix) = eval_fixed_width(node, FixedIntWidth::I64, expected_suffix)?;
            let portable = eval_fixed_width(node, FixedIntWidth::I32, expected_suffix)
                .is_some_and(|(v32, _)| v32 == v64)
                && eval_fixed_width(node, FixedIntWidth::I16, expected_suffix)
                    .is_some_and(|(v16, _)| v16 == v64);
            Some(TypedConstInt {
                value: v64,
                suffix,
                portable_ptr_width: portable,
            })
        }
    }
}

fn eval_fixed_width(
    node: &SyntaxNode,
    width: FixedIntWidth,
    expected_suffix: &str,
) -> Option<(ConstIntVal, Option<String>)> {
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        if let Some(ref suf) = p.suffix
            && suf != expected_suffix
        {
            return None;
        }
        let val = if width.is_unsigned() {
            if p.is_negative {
                return None;
            }
            width.fit_unsigned(p.unsigned?)?
        } else {
            width.fit_signed(p.signed?)?
        };
        return Some((val, p.suffix));
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            if op.kind() != SyntaxKind::MINUS || width.is_unsigned() {
                return None;
            }
            let (v, s) = eval_fixed_width(&n.last_child()?, width, expected_suffix)?;
            Some((width.checked_neg(v)?, s))
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let lhs = kids.next()?;
            let rhs = kids.next()?;
            if kids.next().is_some() {
                return None;
            }
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            if matches!(op.kind(), SyntaxKind::SHL | SyntaxKind::SHR) {
                let (l, ls) = eval_fixed_width(&lhs, width, expected_suffix)?;
                let shift = eval_shift_rhs(&rhs)?;
                // Shift result inherits ONLY the LHS type/suffix; RHS has an independent integer type.
                return Some((width.eval_shift(op.kind(), l, shift)?, ls));
            }
            let (l, ls) = eval_fixed_width(&lhs, width, expected_suffix)?;
            let (r, rs) = eval_fixed_width(&rhs, width, expected_suffix)?;
            let suffix = merge_int_suffix(ls, rs)?;
            Some((width.eval_bin(op.kind(), l, r)?, suffix))
        }
        _ => None,
    }
}

/// Evaluates the RHS shift amount of `<<` / `>>` using its own inferred integer type (defaulting
/// to `i32` when unsuffixed, matching Rust's integer literal fallback).
fn eval_shift_rhs(rhs: &SyntaxNode) -> Option<u32> {
    let mut inferred: Option<ConstIntTy> = None;
    collect_expr_int_suffix(rhs, &mut inferred).ok()?;
    let rhs_ty = inferred.unwrap_or(ConstIntTy::I32);
    let eval = eval_const_int_typed(rhs, rhs_ty)?;
    if !eval.portable_ptr_width {
        return None;
    }
    u32::try_from(eval.value.as_u128()?).ok()
}

fn collect_expr_int_suffix(node: &SyntaxNode, acc: &mut Option<ConstIntTy>) -> Result<(), ()> {
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        if let Some(ref suf) = p.suffix {
            let ty = ConstIntTy::from_suffix(suf).ok_or(())?;
            if let Some(prev) = *acc {
                if prev != ty {
                    return Err(());
                }
            } else {
                *acc = Some(ty);
            }
        }
        return Ok(());
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            if let Some(inner) = n.last_child() {
                collect_expr_int_suffix(&inner, acc)?;
            }
            Ok(())
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let lhs = kids.next().ok_or(())?;
            let rhs = kids.next().ok_or(())?;
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))
                .ok_or(())?;
            collect_expr_int_suffix(&lhs, acc)?;
            if !matches!(op.kind(), SyntaxKind::SHL | SyntaxKind::SHR) {
                collect_expr_int_suffix(&rhs, acc)?;
            }
            Ok(())
        }
        _ => Err(()),
    }
}

/// Merges two optional suffixes for non-shift binary ops, returning `None` if both exist and disagree.
fn merge_int_suffix(a: Option<String>, b: Option<String>) -> Option<Option<String>> {
    match (a, b) {
        (Some(x), Some(y)) if x == y => Some(Some(x)),
        (Some(_), Some(_)) => None,
        (Some(x), None) | (None, Some(x)) => Some(Some(x)),
        (None, None) => Some(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{
        FragmentEntryPoint, RustEdition, parse_snippet, parse_source_file,
    };

    #[test]
    fn eval_const_int_typed_checked_arithmetic_and_shift_semantics() {
        let ed = RustEdition::Edition2024;
        let e1 = parse_snippet("60 * 5", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&e1, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(300),
                suffix: None,
                portable_ptr_width: true,
            })
        );
        let e2 = parse_snippet("3600_u64 * 2", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&e2, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(7200),
                suffix: Some("u64".to_string()),
                portable_ptr_width: true,
            })
        );
        let div0 = parse_snippet("10 / 0", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(eval_const_int_typed(&div0, ConstIntTy::U64), None);

        // Intermediate overflow / underflow / shift overflow MUST return `None`.
        for (src, ty) in [
            ("200_u8 + 100_u8 - 250_u8", ConstIntTy::U8),
            ("1 - 2 + 5", ConstIntTy::U32),
            ("(1 << 8) - 255", ConstIntTy::U8),
            ("10 - 20 + 70", ConstIntTy::U64),
            ("-(-128_i8)", ConstIntTy::I8),
            ("-128_i8 / -1_i8", ConstIntTy::I8),
            ("-0", ConstIntTy::U32),
            ("1_u8 + 1_u16", ConstIntTy::U8),
            ("-(128_i8)", ConstIntTy::I8),
            ("1 << ((1_usize << 32) >> 31)", ConstIntTy::U32),
        ] {
            let expr = parse_snippet(src, FragmentEntryPoint::Expr, ed).unwrap();
            assert_eq!(
                eval_const_int_typed(&expr, ty),
                None,
                "expected overflow/invalid rejection for `{src}` as {ty:?}"
            );
        }

        // Valid signed boundary negation `(-128_i8)` and parenthesized non-overflow `-(10_i8)`.
        let min_i8 = parse_snippet("(-128_i8)", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&min_i8, ConstIntTy::I8).map(|r| r.value),
            Some(ConstIntVal::Signed(-128))
        );
        let neg_paren_i8 = parse_snippet("-(10_i8)", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&neg_paren_i8, ConstIntTy::I8).map(|r| r.value),
            Some(ConstIntVal::Signed(-10))
        );

        // Shift RHS has an independent integer type and MUST NOT leak its suffix onto the result.
        let shift_u8 = parse_snippet("60 << 2_u8", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&shift_u8, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(240),
                suffix: None,
                portable_ptr_width: true,
            })
        );

        // Wrapping bit shift at target width matches exact Rust semantics (`3600u64 << 60 == 0`, `2u8 << 7 == 0`).
        let shl_wrap_u64 = parse_snippet("3600 << 60", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&shl_wrap_u64, ConstIntTy::U64).map(|r| r.value),
            Some(ConstIntVal::Unsigned(0))
        );
        let shl_wrap_u8 = parse_snippet("2_u8 << 7", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&shl_wrap_u8, ConstIntTy::U8).map(|r| r.value),
            Some(ConstIntVal::Unsigned(0))
        );

        // `usize` portability distinguishes values fitting 32-bit vs 64-bit-only.
        let wide_usize = parse_snippet("1 << 32", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&wide_usize, ConstIntTy::Usize),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(1u128 << 32),
                suffix: None,
                portable_ptr_width: false,
            })
        );
        // Full `u128` range > `i128::MAX` works.
        let big_u128 = parse_snippet(
            "170141183460469231731687303715884105729",
            FragmentEntryPoint::Expr,
            ed,
        )
        .unwrap();
        assert_eq!(
            eval_const_int_typed(&big_u128, ConstIntTy::U128).map(|r| r.value),
            Some(ConstIntVal::Unsigned(
                170_141_183_460_469_231_731_687_303_715_884_105_729
            ))
        );
    }

    #[test]
    fn unused_and_mutated_after_stmt_slice_handle_shadowing_and_mutation() {
        let src = r#"
fn f() {
    let mut s = String::new();
    let _ = s.len();
    let s = 1;
    let _ = s;
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let let_s = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::LET_STMT)
            .unwrap();
        assert!(!is_unused_after_stmt_slice("s", &let_s));
        assert!(!is_mutated_after_stmt_slice("s", &let_s));

        let src_mut = r#"
fn g() {
    let mut s = String::new();
    s.push('!');
}
"#;
        let parsed2 = parse_source_file(src_mut, RustEdition::Edition2024);
        let let_s2 = parsed2
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::LET_STMT)
            .unwrap();
        assert!(is_mutated_after_stmt_slice("s", &let_s2));
    }

    #[test]
    fn is_safe_to_move_after_tracks_transitive_closure_and_assign_borrow_aliases() {
        let find_move_call = |src: &str| {
            let parsed = parse_source_file(src, RustEdition::Edition2024);
            parsed
                .root
                .descendants()
                .find(|n| {
                    n.kind() == SyntaxKind::CALL_EXPR
                        && n.text().to_string().starts_with("consume(")
                })
                .expect("expected consume(...) call")
        };

        let unsafe_cases = [
            // Closure capturing `buf` by shared borrow.
            "fn f(buf: Vec<u8>) { let g = || buf.len(); consume(&buf); let _ = g(); }",
            // `async` block capturing `buf` by shared borrow.
            "fn f(buf: Vec<u8>) { let fut = async { buf.len() }; consume(&buf); drop(fut); }",
            // Transitive borrow alias across two `let` bindings.
            "fn f(buf: Vec<u8>) { let s = &buf[..]; let sub = &s[1..]; consume(&buf); let _ = sub.len(); }",
            // Copy of an existing reference alias (`let sub = s;`).
            "fn f(buf: Vec<u8>) { let s = &buf[..]; let sub = s; consume(&buf); let _ = sub.len(); }",
            // Borrowing slice method (`trim_ascii`, `split_at`).
            "fn f(buf: Vec<u8>) { let t = buf.trim_ascii(); consume(&buf); let _ = t.len(); }",
            // Borrow introduced via assignment (`view = &buf`).
            "fn f(buf: Vec<u8>) { let mut v: &[u8] = &[]; v = &buf; consume(&buf); let _ = v.len(); }",
            // Borrow propagated across nested `if let` block.
            "fn f(buf: Vec<u8>) { let opt = Some(&buf); if let Some(v) = opt { consume(&buf); let _ = v.len(); } }",
        ];
        for src in unsafe_cases {
            let site = find_move_call(src);
            assert!(
                !is_safe_to_move_after("buf", &site),
                "expected unsafe move for: {src}"
            );
        }

        let safe_cases = [
            // Scalar query does not borrow `buf` after the statement.
            "fn f(buf: Vec<u8>) { let n = buf.len(); consume(&buf); let _ = n; }",
            // Alias shadowed by non-borrowing `let` before the move.
            "fn f(buf: Vec<u8>) { let v = &buf; let v = 42usize; consume(&buf); let _ = v; }",
            // Scalar query on an alias does not keep the borrow alive.
            "fn f(buf: Vec<u8>) { let s = &buf[..]; let n = s.len() + 1; consume(&buf); let _ = n; }",
            // Inner `if let` binds a fresh `buf`; outer `view` borrows only the outer `buf`.
            "fn f(buf: Vec<u8>, other: Option<Vec<u8>>) { let v = &buf; if let Some(buf) = other { consume(&buf); let _ = v.len(); } }",
        ];
        for src in safe_cases {
            let site = find_move_call(src);
            assert!(
                is_safe_to_move_after("buf", &site),
                "expected safe move for: {src}"
            );
        }
    }
}
