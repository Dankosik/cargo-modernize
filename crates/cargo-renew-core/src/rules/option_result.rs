//! `Option` and `Result` combinator modernization rules.

use crate::preds::{Tri, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::rules::{
    DetectorFilter, RuleCtx, RuleSpec, adapt_ref_pred_for_mut_ref, is_result_variant_path,
};
use crate::sugg;
use crate::syntax_adapter::ast::HasName;
use crate::syntax_adapter::{AstNode, SyntaxKind, SyntaxNode, ast, ast_utils, strip_raw_ident};

pub(crate) const RULES: &[RuleSpec] = &[
    RESULT_FLATTEN,
    MAP_OR_DEFAULT,
    OPTION_TAKE_IF,
    OPTION_IS_NONE_OR,
    OPTION_IS_SOME_AND,
    OPTION_GET_OR_INSERT_DEFAULT,
];

// ============================================================================
// 6. `result-flatten` (1.89::lib::result_flattening, C3)
// ============================================================================

pub(crate) const RESULT_FLATTEN: RuleSpec = RuleSpec {
    id: "result-flatten",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::any_ident(&["and_then", "Err"]),
    check: check_result_flatten,
};

fn extract_result_tuple_pat_ident(
    pat: &SyntaxNode,
    variant: &str,
    ctx: &RuleCtx<'_>,
) -> Option<String> {
    let stripped = ast_utils::peel_parens(pat);
    let tp = ast::TupleStructPat::cast(stripped)?;
    let path = tp.path()?;
    if !is_result_variant_path(path.syntax(), variant, ctx) {
        return None;
    }
    let mut fields = tp.fields();
    let only = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let ast::Pat::IdentPat(ip) = only else {
        return None;
    };
    if ip.ref_token().is_some() || ip.mut_token().is_some() || ip.pat().is_some() {
        return None;
    }
    let name = ip.name()?.ident_token()?;
    let ident = strip_raw_ident(name.text());
    if ident == "_" {
        return None;
    }
    Some(ident.to_string())
}

fn check_result_flatten(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if n.kind() == SyntaxKind::MATCH_EXPR {
        let Some(me) = ast::MatchExpr::cast(n.clone()) else {
            return;
        };
        let Some(scrutinee) = me.expr() else {
            return;
        };
        let Some(arms) = ast_utils::unguarded_match_arms(n) else {
            return;
        };
        if arms.len() != 2 {
            return;
        }
        let mut saw_ok = false;
        let mut saw_err = false;
        for (pat, body) in &arms {
            let body_inner = ast_utils::peel_blocks_and_parens(body);
            if let Some(ok_var) = extract_result_tuple_pat_ident(pat, "Ok", ctx)
                && ast_utils::path_eq_segments(&body_inner, &[&ok_var])
            {
                saw_ok = true;
            } else if let Some(err_var) = extract_result_tuple_pat_ident(pat, "Err", ctx)
                && let Some((callee, c_args)) = ast_utils::match_call(&body_inner)
                && c_args.len() == 1
                && is_result_variant_path(&callee, "Err", ctx)
                && ast_utils::path_eq_segments(&ast_utils::peel_parens(&c_args[0]), &[&err_var])
            {
                saw_err = true;
            } else {
                return;
            }
        }
        if !saw_ok || !saw_err {
            return;
        }
        let repl = format!("{}.flatten()", sugg::recv(scrutinee.syntax()));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![scrutinee.syntax().text_range()]);
        return;
    }

    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "and_then" || args.len() != 1 {
        return;
    }
    let arg = ast_utils::peel_parens(&args[0]);
    let is_identity_closure = ast_utils::match_closure_1(&arg).is_some_and(|(param, body)| {
        ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(&body), &[&param])
    });
    let is_identity_fn = ast_utils::path_eq_segments(&arg, &["core", "convert", "identity"])
        || ast_utils::path_eq_segments(&arg, &["std", "convert", "identity"])
        || ast_utils::path_eq_segments(&arg, &["convert", "identity"])
        || (ast_utils::path_eq_segments(&arg, &["identity"])
            && ctx.resolves_to(&arg, &["core::convert::identity", "std::convert::identity"])
                == Tri::Yes);
    if !is_identity_closure && !is_identity_fn {
        return;
    }
    let repl = format!("{}.flatten()", sugg::recv(&recv));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
}

// ============================================================================
// 16. `map-or-default` (1.98::lib::result_option_map_or_default, C3)
// ============================================================================

pub(crate) const MAP_OR_DEFAULT: RuleSpec = RuleSpec {
    id: "map-or-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["unwrap_or_default", "map_or_else"]),
    check: check_map_or_default,
};

fn is_default_supplier(arg: &SyntaxNode) -> bool {
    let a = ast_utils::peel_parens(arg);
    let is_default_path = |p: &SyntaxNode| {
        ast_utils::path_eq_segments(p, &["Default", "default"])
            || ast_utils::path_eq_segments(p, &["core", "default", "Default", "default"])
            || ast_utils::path_eq_segments(p, &["std", "default", "Default", "default"])
    };
    if is_default_path(&a) {
        return true;
    }
    if let Some(cl) = ast::ClosureExpr::cast(a)
        && cl.async_token().is_none()
        && cl.const_token().is_none()
        && cl.ret_type().is_none()
        && let Some(pl) = cl.param_list()
        && let Some(body) = cl.body()
    {
        let params: Vec<ast::Param> = pl.params().collect();
        let params_ok = match params.as_slice() {
            [] => true,
            [only] => only
                .pat()
                .is_some_and(|p| p.syntax().kind() == SyntaxKind::WILDCARD_PAT),
            _ => false,
        };
        if params_ok
            && let Some((callee, c_args)) =
                ast_utils::match_call(&ast_utils::peel_blocks_and_parens(body.syntax()))
            && c_args.is_empty()
            && is_default_path(&callee)
        {
            return true;
        }
    }
    false
}

fn check_map_or_default(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if m_name == "unwrap_or_default" && args.is_empty() {
        let Some((inner_recv, map_args, via_ufcs, _qual)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        else {
            return;
        };
        if map_args.len() != 1 {
            return;
        }
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.map_or_default({})",
            sugg::recv(&inner_recv),
            sugg::reindent_node(&map_args[0], target_indent, ctx)
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
    } else if m_name == "map_or_else" && args.len() == 2 && is_default_supplier(&args[0]) {
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.map_or_default({})",
            sugg::recv(&recv),
            sugg::reindent_node(&args[1], target_indent, ctx)
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
    }
}

// ============================================================================
// 18. `option-take-if` (1.80::lib::option_take_if, C3)
// ============================================================================

pub(crate) const OPTION_TAKE_IF: RuleSpec = RuleSpec {
    id: "option-take-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["as_ref", "is_some_and", "take"]),
    check: check_option_take_if,
};

fn check_option_take_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.is_unshadowed_prelude("None", n) == Tri::No {
        return;
    }
    let Some(if_expr) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    if super::is_else_if_branch(n) {
        ctx.reject(
            n,
            "cannot replace an `else if` branch with a bare expression",
        );
        return;
    }
    let (Some(cond), Some(then_b), Some(ast::ElseBranch::Block(else_b))) = (
        if_expr.condition(),
        if_expr.then_branch(),
        if_expr.else_branch(),
    ) else {
        return;
    };
    let Some((as_ref_call, cm, c_args)) = ast_utils::match_method_call(cond.syntax()) else {
        return;
    };
    if strip_raw_ident(cm.text()) != "is_some_and" || c_args.len() != 1 {
        return;
    }
    let Some((opt_recv, am, a_args)) = ast_utils::match_method_call(&as_ref_call) else {
        return;
    };
    if strip_raw_ident(am.text()) != "as_ref" || !a_args.is_empty() {
        return;
    }
    let then_inner = ast_utils::peel_blocks_and_parens(then_b.syntax());
    let Some((take_recv, tm, t_args)) = ast_utils::match_method_call(&then_inner) else {
        return;
    };
    if strip_raw_ident(tm.text()) != "take"
        || !t_args.is_empty()
        || !same_pure_expr(&opt_recv, &take_recv)
    {
        return;
    }
    if !ast_utils::path_eq_segments(
        &ast_utils::peel_blocks_and_parens(else_b.syntax()),
        &["None"],
    ) {
        return;
    }
    let Some(adapted_pred) = adapt_ref_pred_for_mut_ref(&c_args[0]) else {
        ctx.reject(
            n,
            "predicate pattern/type expects `&T` and is incompatible with `Option::take_if`'s `&mut T` parameter",
        );
        return;
    };
    let repl = format!("{}.take_if({adapted_pred})", sugg::recv(&opt_recv));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![opt_recv.text_range(), c_args[0].text_range()]);
}

// ============================================================================
// 7. `option-is-none-or` (1.82::lib::is_none_or, C3)
// ============================================================================

pub(crate) const OPTION_IS_NONE_OR: RuleSpec = RuleSpec {
    id: "option-is-none-or",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    check: check_option_is_none_or,
};

fn check_option_is_none_or(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if m_name == "map_or"
        && args.len() == 2
        && ast_utils::peel_blocks_and_parens(&args[0]).text() == "true"
    {
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.is_none_or({})",
            sugg::recv(&recv),
            sugg::reindent_node(&args[1], target_indent, ctx)
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
    } else if m_name == "unwrap_or"
        && args.len() == 1
        && ast_utils::peel_blocks_and_parens(&args[0]).text() == "true"
        && let Some((inner_recv, map_args, via_ufcs, _)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        && map_args.len() == 1
    {
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.is_none_or({})",
            sugg::recv(&inner_recv),
            sugg::reindent_node(&map_args[0], target_indent, ctx)
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
    }
}

// ============================================================================
// 6. `option-is-some-and` (1.70::lib::is_some_and, C3)
// ============================================================================

pub(crate) const OPTION_IS_SOME_AND: RuleSpec = RuleSpec {
    id: "option-is-some-and",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    check: check_option_is_some_and,
};

fn check_option_is_some_and(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if m_name == "map_or" && args.len() == 2 && ast_utils::peel_parens(&args[0]).text() == "false" {
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.is_some_and({})",
            sugg::recv(&recv),
            sugg::reindent_node(&args[1], target_indent, ctx)
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
    } else if m_name == "unwrap_or"
        && args.len() == 1
        && ast_utils::peel_parens(&args[0]).text() == "false"
        && let Some((inner_recv, map_args, via_ufcs, _)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        && map_args.len() == 1
    {
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.is_some_and({})",
            sugg::recv(&inner_recv),
            sugg::reindent_node(&map_args[0], target_indent, ctx)
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
    }
}

// ============================================================================
// 17. `option-get-or-insert-default` (1.83::lib::option_get_or_insert_default, C3)
// ============================================================================

pub(crate) const OPTION_GET_OR_INSERT_DEFAULT: RuleSpec = RuleSpec {
    id: "option-get-or-insert-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["get_or_insert_with", "default"]),
    check: check_option_get_or_insert_default,
};

fn check_option_get_or_insert_default(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "get_or_insert_with" || args.len() != 1 {
        return;
    }
    let arg = ast_utils::peel_parens(&args[0]);
    let is_default_fn = ast_utils::path_eq_segments(&arg, &["Default", "default"])
        || ast_utils::path_eq_segments(&arg, &["core", "default", "Default", "default"])
        || ast_utils::path_eq_segments(&arg, &["std", "default", "Default", "default"]);
    if !is_default_fn {
        return;
    }
    let repl = format!("{}.get_or_insert_default()", sugg::recv(&recv));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
}
