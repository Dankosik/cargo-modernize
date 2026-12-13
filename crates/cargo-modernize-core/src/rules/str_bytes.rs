//! String, `char`, `CStr`, and byte-slice modernization rules.

use super::{
    DepGate, DetectorFilter, DispatchHints, KindGate, KindGateCond, MacroDispatch, MethodDispatch,
    MethodShape, RecvShape, RuleCtx, RuleSpec, expr_needs_trailing_semi, is_else_if_branch,
    is_option_variant_path, is_result_variant_path, pat_introduces_ident, with_optional_semi,
};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{
    Tri, expr_is_tail_of_callable, extract_binding_ident_str, is_place_expr, is_safe_to_move_after,
    same_pure_expr,
};
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasLoopBody, HasName};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, RustEdition, SyntaxKind, SyntaxNode, TextRange, ast,
    ast_utils, green_masks, is_noise_kind, literal_pattern_bytes, parse_int_literal_node,
    parse_snippet, parse_string_literal_value, parse_string_token_value, strip_raw_ident,
    token_tree_inner_range,
};

pub(crate) const RULES: &[RuleSpec] = &[
    TRIM_AFFIX,
    FLOOR_CHAR_BOUNDARY,
    BYTE_SLICE_TRIM_ASCII,
    STRIP_CIRCUMFIX,
    C_STR_LITERALS,
    FROM_UTF8_LOSSY_OWNED,
    CHAR_MAX_LEN,
    STRING_LEAK,
    STR_FROM_UTF8,
    OS_STR_DISPLAY,
];

const TRIM_AFFIX: RuleSpec = RuleSpec {
    id: "trim-affix",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["strip_prefix", "strip_suffix"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "unwrap_or",
                shape: MethodShape::args(1).with_recv(RecvShape::MethodCallOrCall),
            },
            MethodDispatch {
                name: "unwrap_or_else",
                shape: MethodShape::args(1).with_recv(RecvShape::MethodCallOrCall),
            },
        ],
        kind_gates: &[KindGate::IfExpr(green_masks::IF_TRIM_AFFIX)],
        ..DispatchHints::DEFAULT
    },
    check: check_trim_affix,
};

fn strip_affix_replacement(method_name: &str) -> Option<(&'static str, bool)> {
    match method_name {
        "strip_prefix" => Some(("trim_prefix", true)),
        "strip_suffix" => Some(("trim_suffix", false)),
        _ => None,
    }
}

fn trim_affix_matches_receiver(s: &SyntaxNode, fallback: &SyntaxNode, is_prefix: bool) -> bool {
    let fb = ast_utils::peel_blocks_and_parens(fallback);
    if same_pure_expr(s, &fb) {
        return true;
    }
    if fb.kind() == SyntaxKind::REF_EXPR
        && !fb
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MUT_KW)
        && fb
            .last_child()
            .is_some_and(|inner| same_pure_expr(s, &inner))
    {
        return true;
    }
    if let Some((fb_recv, fb_m, fb_args)) = ast_utils::match_method_call(&fb)
        && fb_args.is_empty()
        && same_pure_expr(s, &fb_recv)
    {
        let m_name = strip_raw_ident(fb_m.text());
        if m_name == "as_str" || m_name == "as_slice" || (is_prefix && m_name == "as_path") {
            return true;
        }
    }
    false
}

fn match_zero_arg_closure(expr: &SyntaxNode) -> Option<SyntaxNode> {
    let stripped = ast_utils::peel_parens(expr);
    let closure = ast::ClosureExpr::cast(stripped)?;
    if closure.async_token().is_some()
        || closure.const_token().is_some()
        || closure.ret_type().is_some()
    {
        return None;
    }
    if closure.param_list()?.params().next().is_some() {
        return None;
    }
    Some(closure.body()?.syntax().clone())
}

fn extract_strip_bound_ident(pat: &ast::Pat, is_prefix: bool, ctx: &RuleCtx<'_>) -> Option<String> {
    let stripped_pat = ast_utils::peel_parens(pat.syntax());
    let tp = ast::TupleStructPat::cast(stripped_pat)?;
    let path = tp.path()?;
    let is_some = is_option_variant_path(path.syntax(), "Some", path.syntax(), ctx);
    let is_ok = is_prefix && is_result_variant_path(path.syntax(), "Ok", ctx);
    if !is_some && !is_ok {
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
    let tok = ip.name()?.ident_token()?;
    let ident = strip_raw_ident(tok.text());
    (ident != "_").then(|| ident.to_string())
}

fn emit_trim_affix(
    n: &SyntaxNode,
    recv: &SyntaxNode,
    pat_arg: &SyntaxNode,
    replacement_method: &str,
    ctx: &mut RuleCtx<'_>,
) {
    let repl = format!(
        "{}.{replacement_method}({})",
        sugg::recv(recv),
        pat_arg.text()
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range(), pat_arg.text_range()]);
}

fn check_trim_affix_if_let(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if is_else_if_branch(n) {
        return;
    }
    let Some(ie) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    let (Some(cond), Some(then_br), Some(ast::ElseBranch::Block(else_br))) =
        (ie.condition(), ie.then_branch(), ie.else_branch())
    else {
        return;
    };
    let cond_node = ast_utils::peel_parens(cond.syntax());
    let Some(le) = ast::LetExpr::cast(cond_node) else {
        return;
    };
    let (Some(pat), Some(scrutinee)) = (le.pat(), le.expr()) else {
        return;
    };
    let Some((s, m1, a1)) = ast_utils::match_method_call(scrutinee.syntax()) else {
        return;
    };
    let [pat_arg] = a1.as_slice() else {
        return;
    };
    let Some((replacement_method, is_prefix)) = strip_affix_replacement(strip_raw_ident(m1.text()))
    else {
        return;
    };
    let Some(bound) = extract_strip_bound_ident(&pat, is_prefix, ctx) else {
        return;
    };
    let then_inner = ast_utils::peel_blocks_and_parens(then_br.syntax());
    if !ast_utils::path_eq_segments(&then_inner, &[&bound]) {
        return;
    }
    let else_inner = ast_utils::peel_blocks_and_parens(else_br.syntax());
    if else_inner.kind() == SyntaxKind::BLOCK_EXPR {
        return;
    }
    if !trim_affix_matches_receiver(&s, &else_inner, is_prefix) {
        ctx.reject(n, "`else` branch does not match stripped receiver");
        return;
    }
    emit_trim_affix(n, &s, pat_arg, replacement_method, ctx);
}

fn check_trim_affix_unwrap(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else {
        return;
    };
    let fallback = match strip_raw_ident(m.text()) {
        "unwrap_or" => arg.clone(),
        "unwrap_or_else" => {
            let Some(body) = match_zero_arg_closure(arg) else {
                return;
            };
            body
        }
        _ => return,
    };
    let Some((s, m1, a1)) = ast_utils::match_method_call(&recv) else {
        return;
    };
    let [pat_arg] = a1.as_slice() else {
        return;
    };
    let Some((replacement_method, is_prefix)) = strip_affix_replacement(strip_raw_ident(m1.text()))
    else {
        return;
    };
    if !trim_affix_matches_receiver(&s, &fallback, is_prefix) {
        ctx.reject(n, "`unwrap_or` fallback does not match stripped receiver");
        return;
    }
    emit_trim_affix(n, &s, pat_arg, replacement_method, ctx);
}

fn check_trim_affix(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::IF_EXPR => check_trim_affix_if_let(n, ctx),
        SyntaxKind::METHOD_CALL_EXPR => check_trim_affix_unwrap(n, ctx),
        _ => {}
    }
}

const FLOOR_CHAR_BOUNDARY: RuleSpec = RuleSpec {
    id: "floor-char-boundary",
    root_kinds: &[SyntaxKind::WHILE_EXPR],
    filter: DetectorFilter::all_idents(&["is_char_boundary"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_floor_char_boundary,
};

fn extract_single_block_expr(blk: &ast::BlockExpr) -> Option<SyntaxNode> {
    let mut stmts = blk
        .stmt_list()?
        .syntax()
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR);
    let only = stmts.next()?;
    if stmts.next().is_some() {
        return None;
    }
    if only.kind() == SyntaxKind::EXPR_STMT {
        only.first_child()
    } else {
        Some(only)
    }
}

fn is_int_literal(node: &SyntaxNode, expected: i128) -> bool {
    parse_int_literal_node(&ast_utils::peel_parens(node)).and_then(|i| i.signed) == Some(expected)
}

fn extract_decrement_place(stmt_inner: &SyntaxNode) -> Option<SyntaxNode> {
    if let Some((lhs, step_rhs)) = ast_utils::match_bin_op(stmt_inner, SyntaxKind::MINUSEQ) {
        return is_int_literal(&step_rhs, 1).then_some(lhs);
    }
    let (lhs, rhs) = ast_utils::match_bin_op(stmt_inner, SyntaxKind::EQ)?;
    let rhs_inner = ast_utils::peel_parens(&rhs);
    let is_dec =
        if let Some((sub_l, sub_r)) = ast_utils::match_bin_op(&rhs_inner, SyntaxKind::MINUS) {
            same_pure_expr(&lhs, &sub_l) && is_int_literal(&sub_r, 1)
        } else if let Some((sub_recv, sub_m, sub_args)) = ast_utils::match_method_call(&rhs_inner)
            && let [step_arg] = sub_args.as_slice()
        {
            strip_raw_ident(sub_m.text()) == "saturating_sub"
                && same_pure_expr(&lhs, &sub_recv)
                && is_int_literal(step_arg, 1)
        } else {
            false
        };
    is_dec.then_some(lhs)
}

fn is_idx_gt_zero(clause: &SyntaxNode, idx_lhs: &SyntaxNode) -> bool {
    if let Some((l, r)) = ast_utils::match_bin_op(clause, SyntaxKind::R_ANGLE) {
        same_pure_expr(&l, idx_lhs) && is_int_literal(&r, 0)
    } else if let Some((l, r)) = ast_utils::match_bin_op(clause, SyntaxKind::L_ANGLE) {
        is_int_literal(&l, 0) && same_pure_expr(&r, idx_lhs)
    } else if let Some((l, r)) = ast_utils::match_bin_op(clause, SyntaxKind::NEQ) {
        (same_pure_expr(&l, idx_lhs) && is_int_literal(&r, 0))
            || (is_int_literal(&l, 0) && same_pure_expr(&r, idx_lhs))
    } else {
        false
    }
}

fn unwrap_negated_expr(clause: &SyntaxNode) -> Option<SyntaxNode> {
    if clause.kind() == SyntaxKind::PREFIX_EXPR
        && clause
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
    {
        clause.last_child()
    } else {
        None
    }
}

fn extract_is_char_boundary_call(
    cond: &SyntaxNode,
    idx_lhs: &SyntaxNode,
    while_node: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<SyntaxNode> {
    let clauses = ast_utils::flatten_bin_op(cond, SyntaxKind::AMP2);
    if clauses.len() > 2 {
        ctx.reject(
            while_node,
            "while condition has extra clauses beyond `i > 0 && !s.is_char_boundary(i)`",
        );
        return None;
    }
    match clauses.as_slice() {
        [only] => unwrap_negated_expr(only),
        [a, b] => {
            if let Some(inner) = unwrap_negated_expr(b)
                && is_idx_gt_zero(a, idx_lhs)
            {
                Some(inner)
            } else if let Some(inner) = unwrap_negated_expr(a)
                && is_idx_gt_zero(b, idx_lhs)
            {
                Some(inner)
            } else {
                ctx.reject(
                    while_node,
                    "extra while-loop condition is not `i > 0` / `i != 0`",
                );
                None
            }
        }
        _ => None,
    }
}

fn check_floor_char_boundary(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(we) = ast::WhileExpr::cast(n.clone()) else {
        return;
    };
    let (Some(cond), Some(body)) = (we.condition(), we.loop_body()) else {
        return;
    };
    let Some(stmt_inner) = extract_single_block_expr(&body) else {
        return;
    };
    let Some(idx_lhs) = extract_decrement_place(&stmt_inner) else {
        return;
    };
    if !is_place_expr(&idx_lhs) {
        return;
    }
    let Some(call) = extract_is_char_boundary_call(cond.syntax(), &idx_lhs, n, ctx) else {
        return;
    };
    let Some((s_recv, cm, c_args)) = ast_utils::match_method_call(&call) else {
        return;
    };
    let [idx_arg] = c_args.as_slice() else {
        return;
    };
    if strip_raw_ident(cm.text()) != "is_char_boundary" || !same_pure_expr(&idx_lhs, idx_arg) {
        return;
    }
    if !is_place_expr(&s_recv) {
        ctx.reject(
            n,
            "receiver expression in `while !s.is_char_boundary(i)` is not a stable place and may have side effects across loop iterations",
        );
        return;
    }
    let (repl, repl_kind) = with_optional_semi(
        format!(
            "{} = {}.floor_char_boundary({})",
            idx_lhs.text(),
            sugg::recv(&s_recv),
            idx_lhs.text()
        ),
        expr_needs_trailing_semi(n),
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(repl_kind)
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![s_recv.text_range(), idx_lhs.text_range()]);
}

const BYTE_SLICE_TRIM_ASCII: RuleSpec = RuleSpec {
    id: "byte-slice-trim-ascii",
    root_kinds: &[SyntaxKind::WHILE_EXPR],
    filter: DetectorFilter::all_idents(&["is_ascii_whitespace"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_byte_slice_trim_ascii,
};

fn check_byte_slice_trim_ascii(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(we) = ast::WhileExpr::cast(n.clone()) else {
        return;
    };
    let (Some(cond), Some(body)) = (we.condition(), we.loop_body()) else {
        return;
    };
    let Some(let_expr) = ast::LetExpr::cast(cond.syntax().clone()) else {
        return;
    };
    let (Some(pat), Some(scrut)) = (let_expr.pat(), let_expr.expr()) else {
        return;
    };
    let Some((slice_recv, sm, s_args)) = ast_utils::match_method_call(scrut.syntax()) else {
        return;
    };
    if !s_args.is_empty() {
        return;
    }
    let replacement_method = match strip_raw_ident(sm.text()) {
        "split_first" => "trim_ascii_start",
        "split_last" => "trim_ascii_end",
        _ => return,
    };
    let Some(inner_some) = ast_utils::extract_tuple_pat_1(pat.syntax(), "Some") else {
        return;
    };
    let Some(tuple_pat) = ast::TuplePat::cast(inner_some) else {
        return;
    };
    let fields: Vec<ast::Pat> = tuple_pat.fields().collect();
    let [elem_pat, rest_pat] = fields.as_slice() else {
        return;
    };
    let (Some(elem_id), Some(rest_id)) = (
        extract_binding_ident_str(elem_pat.syntax()),
        extract_binding_ident_str(rest_pat.syntax()),
    ) else {
        return;
    };
    let Some(if_node) = extract_single_block_expr(&body) else {
        return;
    };
    let Some(if_expr) = ast::IfExpr::cast(if_node) else {
        return;
    };
    let (Some(if_cond), Some(then_b), Some(ast::ElseBranch::Block(else_b))) = (
        if_expr.condition(),
        if_expr.then_branch(),
        if_expr.else_branch(),
    ) else {
        return;
    };
    let Some((ws_recv, ws_m, ws_args)) = ast_utils::match_method_call(if_cond.syntax()) else {
        return;
    };
    if strip_raw_ident(ws_m.text()) != "is_ascii_whitespace"
        || !ws_args.is_empty()
        || !ast_utils::path_eq_segments(&ast_utils::peel_parens(&ws_recv), &[&elem_id])
    {
        return;
    }
    let Some(then_inner) = extract_single_block_expr(&then_b) else {
        return;
    };
    let Some((assign_lhs, assign_rhs)) = ast_utils::match_bin_op(&then_inner, SyntaxKind::EQ)
    else {
        return;
    };
    if !same_pure_expr(&assign_lhs, &slice_recv)
        || !ast_utils::path_eq_segments(&ast_utils::peel_parens(&assign_rhs), &[&rest_id])
    {
        return;
    }
    let Some(else_inner) = extract_single_block_expr(&else_b) else {
        return;
    };
    let Some(brk) = ast::BreakExpr::cast(else_inner) else {
        return;
    };
    if brk.lifetime().is_some() || brk.expr().is_some() {
        ctx.reject(n, "`else` branch uses labeled or value `break`");
        return;
    }
    let (repl, repl_kind) = with_optional_semi(
        format!(
            "{} = {}.{replacement_method}()",
            slice_recv.text(),
            sugg::recv(&slice_recv),
        ),
        expr_needs_trailing_semi(n),
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(repl_kind)
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![slice_recv.text_range()]);
}

const STRIP_CIRCUMFIX: RuleSpec = RuleSpec {
    id: "strip-circumfix",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::any_ident(&["strip_prefix", "strip_suffix", "starts_with"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "and_then",
                shape: MethodShape::args(1),
            },
            MethodDispatch {
                name: "strip_suffix",
                shape: MethodShape::args(1).with_recv(RecvShape::TryExpr),
            },
        ],
        kind_gates: &[KindGate::BinExpr(green_masks::BIN_STRIP_CIRCUMFIX)],
        ..DispatchHints::DEFAULT
    },
    check: check_strip_circumfix,
};

fn check_strip_circumfix_and_then(
    n: &SyntaxNode,
    recv: &SyntaxNode,
    arg: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
    let Some((s, m1, a1)) = ast_utils::match_method_call(recv) else {
        return;
    };
    let Some((param, body)) = ast_utils::match_closure_1(arg) else {
        return;
    };
    let body = ast_utils::peel_blocks_and_parens(&body);
    let Some((r2, m2, a2)) = ast_utils::match_method_call(&body) else {
        return;
    };
    let ([arg1], [arg2]) = (a1.as_slice(), a2.as_slice()) else {
        return;
    };
    if !ast_utils::path_eq_segments(&r2, &[&param]) {
        return;
    }
    let (p, q, lazy_arg, reversed_order) =
        match (strip_raw_ident(m1.text()), strip_raw_ident(m2.text())) {
            ("strip_prefix", "strip_suffix") => (arg1, arg2, arg2, false),
            ("strip_suffix", "strip_prefix") => (arg2, arg1, arg2, true),
            _ => return,
        };
    if ast_utils::mentions_ident(q, &param) || ast_utils::mentions_ident(p, &param) {
        ctx.reject(n, "pattern references closure parameter");
        return;
    }
    if subtree_has_escaping_control_flow(lazy_arg) {
        ctx.reject(
            n,
            "second pattern contains escaping control flow and cannot be lifted out of `and_then`",
        );
        return;
    }
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}.strip_circumfix({}, {})",
        sugg::recv(&s),
        sugg::reindent_node(p, target_indent, ctx),
        sugg::reindent_node(q, target_indent, ctx)
    );
    let verified_by = if reversed_order {
        VerifiedBy::Reading
    } else {
        VerifiedBy::Build
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![s.text_range(), p.text_range(), q.text_range()])
        .downgrade_if(
            reversed_order,
            "reverses evaluation order from `(suffix, prefix)` to `(prefix, suffix)` and evaluates both eagerly",
        )
        .verified_by(verified_by);
}

fn check_strip_circumfix_try_chain(
    n: &SyntaxNode,
    recv: &SyntaxNode,
    suffix_arg: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
    if recv.kind() != SyntaxKind::TRY_EXPR {
        return;
    }
    let Some(inner) = recv.first_child() else {
        return;
    };
    let Some((s, m1, a1)) = ast_utils::match_method_call(&inner) else {
        return;
    };
    let [prefix_arg] = a1.as_slice() else {
        return;
    };
    if strip_raw_ident(m1.text()) != "strip_prefix" {
        return;
    }
    let try_removal_safe = n
        .parent()
        .is_some_and(|p| matches!(p.kind(), SyntaxKind::TRY_EXPR | SyntaxKind::RETURN_EXPR))
        || expr_is_tail_of_callable(n);
    if !try_removal_safe {
        ctx.reject(
            n,
            "removing `?` from `strip_prefix(p)?.strip_suffix(q)` would change early-return control flow",
        );
        return;
    }
    if subtree_has_escaping_control_flow(suffix_arg) {
        ctx.reject(
            n,
            "suffix pattern contains escaping control flow that previously ran only when `strip_prefix` matched",
        );
        return;
    }
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}.strip_circumfix({}, {})",
        sugg::recv(&s),
        sugg::reindent_node(prefix_arg, target_indent, ctx),
        sugg::reindent_node(suffix_arg, target_indent, ctx)
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![
            s.text_range(),
            prefix_arg.text_range(),
            suffix_arg.text_range(),
        ]);
}

fn check_strip_circumfix_starts_ends_with(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ast_utils::match_bin_op(n, SyntaxKind::AMP2).is_none() {
        return;
    }
    if n.parent().is_some_and(|p| {
        p.kind() == SyntaxKind::BIN_EXPR && ast_utils::match_bin_op(&p, SyntaxKind::AMP2).is_some()
    }) {
        return;
    }
    let terms = ast_utils::flatten_bin_op(n, SyntaxKind::AMP2);
    if terms.len() < 2 {
        return;
    }
    for pair in terms.windows(2) {
        let [lhs, rhs] = pair else {
            continue;
        };
        let (Some((s1, m1, a1)), Some((s2, m2, a2))) = (
            ast_utils::match_method_call(lhs),
            ast_utils::match_method_call(rhs),
        ) else {
            continue;
        };
        let ([prefix_arg], [suffix_arg]) = (a1.as_slice(), a2.as_slice()) else {
            continue;
        };
        if strip_raw_ident(m1.text()) != "starts_with"
            || strip_raw_ident(m2.text()) != "ends_with"
            || !same_pure_expr(&s1, &s2)
        {
            continue;
        }
        let gap_start: usize = lhs.text_range().end().into();
        let gap_end: usize = rhs.text_range().start().into();
        if let Some(gap) = ctx.tree_text.get(gap_start..gap_end)
            && gap.contains(['(', ')'])
        {
            continue;
        }
        let pair_span = TextRange::new(lhs.text_range().start(), rhs.text_range().end());
        if subtree_has_escaping_control_flow(suffix_arg) {
            ctx.reject(
                n,
                "suffix pattern contains escaping control flow that previously ran only when `starts_with` was true",
            );
            continue;
        }
        if !patterns_cannot_overlap(prefix_arg, suffix_arg) {
            ctx.reject(
                n,
                "prefix and suffix patterns may overlap; `starts_with(p) && ends_with(q)` differs from `strip_circumfix(p, q).is_some()` on short overlapping inputs",
            );
            continue;
        }
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.strip_circumfix({}, {}).is_some()",
            sugg::recv(&s1),
            sugg::reindent_node(prefix_arg, target_indent, ctx),
            sugg::reindent_node(suffix_arg, target_indent, ctx)
        );
        ctx.emit(pair_span, Some(repl))
            .verified_by(VerifiedBy::Reading)
            .preserved_holes(vec![
                s1.text_range(),
                prefix_arg.text_range(),
                suffix_arg.text_range(),
            ]);
    }
}

fn check_strip_circumfix(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::METHOD_CALL_EXPR => {
            let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
                return;
            };
            let [arg] = args.as_slice() else {
                return;
            };
            match strip_raw_ident(m.text()) {
                "and_then" => check_strip_circumfix_and_then(n, &recv, arg, ctx),
                "strip_suffix" => check_strip_circumfix_try_chain(n, &recv, arg, ctx),
                _ => {}
            }
        }
        SyntaxKind::BIN_EXPR => check_strip_circumfix_starts_ends_with(n, ctx),
        _ => {}
    }
}

fn patterns_cannot_overlap(p: &SyntaxNode, q: &SyntaxNode) -> bool {
    let (Some(pb), Some(qb)) = (literal_pattern_bytes(p), literal_pattern_bytes(q)) else {
        return false;
    };
    if pb.is_empty() || qb.is_empty() {
        return false;
    }
    let max_k = pb.len().min(qb.len());
    !(1..=max_k).any(|k| qb.get(..k).is_some_and(|prefix| pb.ends_with(prefix)))
}

const C_STR_LITERALS: RuleSpec = RuleSpec {
    id: "c-str-literals",
    root_kinds: &[
        SyntaxKind::METHOD_CALL_EXPR,
        SyntaxKind::CALL_EXPR,
        SyntaxKind::BLOCK_EXPR,
        SyntaxKind::MACRO_CALL,
    ],
    filter: DetectorFilter::any_ident(&[
        "from_bytes_with_nul",
        "from_bytes_with_nul_unchecked",
        "cstr",
    ]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "unwrap",
                shape: MethodShape::ANY.with_recv(RecvShape::CallExpr),
            },
            MethodDispatch {
                name: "expect",
                shape: MethodShape::ANY.with_recv(RecvShape::CallExpr),
            },
        ],
        call_names: &["from_bytes_with_nul_unchecked"],
        macros: &[MacroDispatch::any("cstr")],
        kind_gates: &[KindGate::CStrBlock],
        deps: DepGate::PerKindAny(&[KindGateCond {
            kind: SyntaxKind::MACRO_CALL,
            any_dep: &["cstr"],
            any_ident: &["cstr"],
        }]),
        widen_on_use_alias: true,
        ..DispatchHints::DEFAULT
    },
    check: check_c_str_literals,
};

fn emit_cstr_from_bytes_call(
    emit_node: &SyntaxNode,
    call_expr: &SyntaxNode,
    expected_fn: &str,
    ctx: &mut RuleCtx<'_>,
) {
    let Some((callee, c_args)) = ast_utils::match_call(call_expr) else {
        return;
    };
    let [arg] = c_args.as_slice() else {
        return;
    };
    let Some((qual, _seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    if strip_raw_ident(leaf.text()) != expected_fn {
        return;
    }
    let res = ctx.resolves_to(qual.syntax(), &["core::ffi::CStr", "std::ffi::CStr"]);
    if res == Tri::No {
        return;
    }
    let lit_text = ast_utils::peel_parens(arg).text().to_string();
    let Some(body) = extract_c_str_literal_body(&lit_text) else {
        ctx.reject(
            emit_node,
            "byte string literal does not end with a single unescaped NUL terminator (`\\0` / `\\x00`) without interior NULs",
        );
        return;
    };
    let repl = format!("c\"{body}\"");
    let emit_range = ast_utils::non_attr_range(emit_node);
    let is_unchecked = expected_fn == "from_bytes_with_nul_unchecked";
    let inside_enclosing_unsafe = is_unchecked
        && emit_node.kind() != SyntaxKind::BLOCK_EXPR
        && ctx.is_inside_enclosing_unsafe(emit_node);
    let enclosing_unsafe_expect = is_unchecked && ctx.node_ctx(emit_node).enclosing_unsafe_expect;
    let needs_build_verify = res != Tri::Yes || inside_enclosing_unsafe || enclosing_unsafe_expect;
    let eb = ctx
        .emit(emit_range, Some(repl))
        .const_ok(true)
        .track_removed_import(qual.syntax())
        .downgrade_if(res != Tri::Yes, "verify `CStr` resolves to `core::ffi::CStr`")
        .downgrade_if(
            inside_enclosing_unsafe,
            "replacing `CStr::from_bytes_with_nul_unchecked` with safe `c\"...\"` inside an `unsafe` block may leave `unused_unsafe` under `-D warnings`",
        )
        .downgrade_if(
            enclosing_unsafe_expect,
            "under enclosing #[expect(unsafe_code)] / #[expect(unused_unsafe)]: verify replacing unsafe `CStr::from_bytes_with_nul_unchecked` with `c\"...\"` does not leave an unfulfilled lint expectation",
        );
    if needs_build_verify {
        eb.verified_by(VerifiedBy::Build);
    }
}

fn plain_unsafe_block_single_tail(block: &SyntaxNode) -> Option<SyntaxNode> {
    let b = ast::BlockExpr::cast(block.clone())?;
    if b.unsafe_token().is_none() || b.label().is_some() {
        return None;
    }
    if b.syntax().children_with_tokens().any(|el| {
        matches!(
            el.kind(),
            SyntaxKind::ASYNC_KW | SyntaxKind::TRY_KW | SyntaxKind::CONST_KW | SyntaxKind::GEN_KW
        )
    }) {
        return None;
    }
    let stmt_list = b.stmt_list()?;
    if stmt_list
        .syntax()
        .children()
        .any(|c| c.kind() == SyntaxKind::ATTR)
        || stmt_list.statements().next().is_some()
    {
        return None;
    }
    stmt_list.tail_expr().map(|e| e.syntax().clone())
}

fn is_sole_tail_of_unsafe_block(expr: &SyntaxNode) -> bool {
    let mut cur = expr.clone();
    while let Some(p) = cur.parent() {
        if p.kind() == SyntaxKind::PAREN_EXPR {
            cur = p;
        } else if p.kind() == SyntaxKind::STMT_LIST
            && let Some(blk) = p.parent().filter(|gp| gp.kind() == SyntaxKind::BLOCK_EXPR)
        {
            return plain_unsafe_block_single_tail(&blk)
                .is_some_and(|tail| ast_utils::peel_parens(&tail) == ast_utils::peel_parens(expr));
        } else {
            return false;
        }
    }
    false
}

fn check_cstr_macro_call(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("cstr", n) {
        return;
    }
    let Some(macro_expr) = n.parent().filter(|p| p.kind() == SyntaxKind::MACRO_EXPR) else {
        return;
    };
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    let resolved = ctx.resolves_to(path.syntax(), &["cstr::cstr"]);
    let is_cstr_macro = resolved == Tri::Yes
        || (ast_utils::path_eq_segments(path.syntax(), &["cstr"])
            && (resolved == Tri::Unknown || ctx.resolves_to(path.syntax(), &["cstr"]) == Tri::Yes));
    if !is_cstr_macro {
        return;
    }
    let Some(raw_inner) = ast_utils::macro_tt_interior(&mc) else {
        return;
    };
    let Ok(lit_expr) = parse_snippet(raw_inner.trim(), FragmentEntryPoint::Expr, ctx.edition())
    else {
        return;
    };
    if lit_expr.kind() != SyntaxKind::LITERAL {
        return;
    }
    let Some(tok) = lit_expr.first_token() else {
        return;
    };
    let repl = match tok.kind() {
        SyntaxKind::STRING => {
            let Some(unescaped) = parse_string_token_value(&tok) else {
                return;
            };
            if unescaped.contains('\0') {
                ctx.reject(n, "`cstr!` string literal contains an interior NUL");
                return;
            }
            format!("c{}", tok.text())
        }
        SyntaxKind::BYTE_STRING => {
            let Some(after_b) = tok.text().strip_prefix('b') else {
                return;
            };
            let ok = if after_b.starts_with('r') {
                !after_b.contains('\0')
            } else if let Some(body) = after_b.strip_circumfix('"', '"') {
                byte_literal_body_has_no_nul(body)
            } else {
                false
            };
            if !ok {
                ctx.reject(n, "`cstr!` byte string literal contains an interior NUL");
                return;
            }
            format!("c{after_b}")
        }
        _ => return,
    };
    let emit_range = ast_utils::non_attr_range(&macro_expr);
    let eb = ctx
        .emit(emit_range, Some(repl))
        .const_ok(true)
        .track_removed_import(path.syntax())
        .downgrade_if(
            resolved != Tri::Yes,
            "verify `cstr!` resolves to `cstr::cstr`",
        );
    if resolved != Tri::Yes {
        eb.verified_by(VerifiedBy::Build);
    }
}

fn check_c_str_literals(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::METHOD_CALL_EXPR => {
            let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
                return;
            };
            let valid_unwrap = match (strip_raw_ident(m.text()), args.as_slice()) {
                ("unwrap", []) => true,
                ("expect", [msg]) => parse_string_literal_value(msg).is_some(),
                _ => false,
            };
            if valid_unwrap {
                emit_cstr_from_bytes_call(n, &recv, "from_bytes_with_nul", ctx);
            }
        }
        SyntaxKind::BLOCK_EXPR => {
            let Some(tail) = plain_unsafe_block_single_tail(n) else {
                return;
            };
            emit_cstr_from_bytes_call(n, &tail, "from_bytes_with_nul_unchecked", ctx);
        }
        SyntaxKind::CALL_EXPR => {
            if is_sole_tail_of_unsafe_block(n) {
                return;
            }
            emit_cstr_from_bytes_call(n, n, "from_bytes_with_nul_unchecked", ctx);
        }
        SyntaxKind::MACRO_CALL => check_cstr_macro_call(n, ctx),
        _ => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ByteLiteralNuls {
    None,
    Single { start: usize, end: usize },
    Invalid,
}

fn scan_byte_literal_nuls(inner: &str) -> ByteLiteralNuls {
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut nul_span: Option<(usize, usize)> = None;

    while let Some(&b) = bytes.get(i) {
        if b == 0 {
            return ByteLiteralNuls::Invalid;
        }
        if b != b'\\' {
            i += 1;
            continue;
        }
        let Some(&next) = bytes.get(i + 1) else {
            return ByteLiteralNuls::Invalid;
        };
        match next {
            b'0' => {
                if nul_span.is_some() {
                    return ByteLiteralNuls::Invalid;
                }
                nul_span = Some((i, i + 2));
                i += 2;
            }
            b'x' => {
                let Some(hex) = bytes.get(i + 2..i + 4) else {
                    return ByteLiteralNuls::Invalid;
                };
                if hex == b"00" {
                    if nul_span.is_some() {
                        return ByteLiteralNuls::Invalid;
                    }
                    nul_span = Some((i, i + 4));
                }
                i += 4;
            }
            _ => i += 2,
        }
    }
    match nul_span {
        Some((start, end)) => ByteLiteralNuls::Single { start, end },
        None => ByteLiteralNuls::None,
    }
}

fn byte_literal_body_has_no_nul(inner: &str) -> bool {
    scan_byte_literal_nuls(inner) == ByteLiteralNuls::None
}

fn extract_c_str_literal_body(lit_text: &str) -> Option<&str> {
    let inner = lit_text.strip_circumfix("b\"", '"')?;
    match scan_byte_literal_nuls(inner) {
        ByteLiteralNuls::Single { start, end } if end == inner.len() => inner.get(..start),
        ByteLiteralNuls::None | ByteLiteralNuls::Single { .. } | ByteLiteralNuls::Invalid => None,
    }
}

const FROM_UTF8_LOSSY_OWNED: RuleSpec = RuleSpec {
    id: "from-utf8-lossy-owned",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["from_utf8_lossy"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "into_owned",
                shape: MethodShape::args(0).with_recv(RecvShape::CallExpr),
            },
            MethodDispatch {
                name: "to_string",
                shape: MethodShape::args(0).with_recv(RecvShape::CallExpr),
            },
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_from_utf8_lossy_owned,
};

fn extract_borrowed_owned_arg(arg_node: &SyntaxNode) -> Option<SyntaxNode> {
    let arg = ast_utils::peel_parens(arg_node);
    if arg.kind() == SyntaxKind::REF_EXPR
        && !arg
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MUT_KW)
    {
        return arg
            .last_child()
            .map(|c| ast_utils::peel_parens(&c))
            .filter(|inner| {
                !matches!(
                    inner.kind(),
                    SyntaxKind::INDEX_EXPR
                        | SyntaxKind::ARRAY_EXPR
                        | SyntaxKind::LITERAL
                        | SyntaxKind::RANGE_EXPR
                        | SyntaxKind::TUPLE_EXPR
                        | SyntaxKind::RECORD_EXPR
                )
            });
    }
    if let Some((sl_recv, sl_m, sl_args)) = ast_utils::match_method_call(&arg)
        && strip_raw_ident(sl_m.text()) == "as_slice"
        && sl_args.is_empty()
    {
        return Some(ast_utils::peel_parens(&sl_recv));
    }
    None
}

fn check_from_utf8_lossy_owned(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if !args.is_empty() || !matches!(strip_raw_ident(m.text()), "into_owned" | "to_string") {
        return;
    }
    let Some((callee, c_args)) = ast_utils::match_call(&recv) else {
        return;
    };
    let [arg_node] = c_args.as_slice() else {
        return;
    };
    let Some((qual, _seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    if strip_raw_ident(leaf.text()) != "from_utf8_lossy" {
        return;
    }
    let res = ctx.resolves_to(
        qual.syntax(),
        &["alloc::string::String", "std::string::String"],
    );
    if res == Tri::No {
        return;
    }
    let Some(owned) = extract_borrowed_owned_arg(arg_node) else {
        ctx.reject(
            n,
            "argument to `String::from_utf8_lossy` does not look like a borrowed owned `Vec<u8>`",
        );
        return;
    };
    if let Some(reason) = non_vec_u8_expr_reason(&owned, n) {
        ctx.reject(n, reason);
        return;
    }
    if let Some(ident) = extract_binding_ident_str(&owned)
        && !is_safe_to_move_after(&ident, n)
    {
        ctx.reject(
            n,
            format!("`{ident}` may still be used after this point and cannot be moved into `from_utf8_lossy_owned`"),
        );
        return;
    }
    if let Some(root_ident) = extract_field_root_ident(&owned)
        && !is_safe_to_move_after(&root_ident, n)
    {
        ctx.reject(
            n,
            format!(
                "`{root_ident}` is still used after this point; moving `{}` may fail borrow check",
                owned.text()
            ),
        );
        return;
    }
    let repl = format!(
        "{}::from_utf8_lossy_owned({})",
        qual.syntax().text(),
        owned.text()
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![owned.text_range()])
        .downgrade_if(
            ast::FieldExpr::can_cast(owned.kind()),
            "verify parent struct is owned (not borrowed) and does not implement `Drop` (E0509)",
        );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MoveTarget {
    WholeValue,
    Field,
}

impl MoveTarget {
    const fn noun(self) -> &'static str {
        match self {
            Self::WholeValue => "",
            Self::Field => "field out of ",
        }
    }

    const fn requires_vec_u8(self) -> bool {
        matches!(self, Self::WholeValue)
    }
}

enum BindingCheck {
    NotFound,
    Owned,
    Rejected(String),
}

fn find_last_let_binding(
    stmt_list: &SyntaxNode,
    ident: &str,
    site_start: usize,
) -> Option<ast::LetStmt> {
    let mut found = None;
    for stmt in stmt_list.children() {
        if usize::from(stmt.text_range().start()) >= site_start {
            break;
        }
        if let Some(ls) = ast::LetStmt::cast(stmt)
            && ls
                .pat()
                .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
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
            .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
    })
}

fn type_is_borrowed_or_shared(ty: &ast::Type) -> bool {
    match ty {
        ast::Type::RefType(_) | ast::Type::PtrType(_) => true,
        ast::Type::PathType(pt) => pt
            .path()
            .and_then(|p| extract_path_segments(p.syntax()))
            .and_then(|(_, segs)| segs.last().cloned())
            .is_some_and(|leaf| matches!(leaf.as_str(), "Arc" | "Rc" | "Cow")),
        _ => false,
    }
}

fn pat_binds_ident_by_ref(pat: &SyntaxNode, ident: &str) -> bool {
    pat.descendants().any(|desc| {
        ast::IdentPat::cast(desc).is_some_and(|ip| {
            ip.ref_token().is_some()
                && ip
                    .name()
                    .and_then(|nm| nm.ident_token())
                    .is_some_and(|t| strip_raw_ident(t.text()) == ident)
        })
    })
}

#[derive(Clone, Copy)]
struct BindingQuery<'a> {
    ident: &'a str,
    target: MoveTarget,
    depth: u8,
}

fn check_let_stmt_binding(
    stmt_list: &SyntaxNode,
    site_start: usize,
    query: BindingQuery<'_>,
) -> BindingCheck {
    let Some(ls) = find_last_let_binding(stmt_list, query.ident, site_start) else {
        return BindingCheck::NotFound;
    };
    let noun = query.target.noun();
    if ls
        .pat()
        .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), query.ident))
    {
        return BindingCheck::Rejected(format!(
            "cannot move {noun}borrowed `ref` binding `{}` into `String::from_utf8_lossy_owned`",
            query.ident
        ));
    }
    let bad_ty = ls.ty().is_some_and(|ty| {
        type_is_borrowed_or_shared(&ty)
            || (query.target.requires_vec_u8() && type_is_non_vec_u8(&ty))
    });
    let bad_init = ls.initializer().is_some_and(|init| {
        let init_syn = init.syntax();
        (query.target.requires_vec_u8() && expr_produces_non_vec_u8(init_syn))
            || expr_yields_borrowed_item_at(init_syn, ls.syntax(), query.depth)
    });
    if bad_ty || bad_init {
        return BindingCheck::Rejected(format!(
            "cannot move {noun}borrowed or non-`Vec<u8>` `{}` into `String::from_utf8_lossy_owned`",
            query.ident
        ));
    }
    BindingCheck::Owned
}

fn check_pattern_source_binding(
    pat: &SyntaxNode,
    source: Option<(SyntaxNode, SyntaxNode)>,
    kind_label: &str,
    query: BindingQuery<'_>,
) -> BindingCheck {
    if !pat_introduces_ident(pat, query.ident) {
        return BindingCheck::NotFound;
    }
    let pat_has_ref = pat_binds_ident_by_ref(pat, query.ident);
    let source_borrowed = source.is_some_and(|(expr, src_site)| {
        expr_yields_borrowed_item_at(&expr, &src_site, query.depth)
    });
    if pat_has_ref || source_borrowed {
        BindingCheck::Rejected(format!(
            "cannot move {}borrowed {kind_label} `{}` into `String::from_utf8_lossy_owned`",
            query.target.noun(),
            query.ident
        ))
    } else {
        BindingCheck::Owned
    }
}

fn check_param_list_binding(
    param_list: Option<ast::ParamList>,
    kind_label: &str,
    query: BindingQuery<'_>,
) -> BindingCheck {
    let Some(param) = param_list.and_then(|pl| find_param_binding(&pl, query.ident)) else {
        return BindingCheck::NotFound;
    };
    let rejected = param
        .pat()
        .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), query.ident))
        || param.ty().is_some_and(|ty| {
            type_is_borrowed_or_shared(&ty)
                || (query.target.requires_vec_u8() && type_is_non_vec_u8(&ty))
        });
    if rejected {
        BindingCheck::Rejected(format!(
            "cannot move {}borrowed or non-`Vec<u8>` {kind_label} `{}`",
            query.target.noun(),
            query.ident
        ))
    } else {
        BindingCheck::Owned
    }
}

fn check_let_cond_binding(
    body: Option<ast::BlockExpr>,
    cond: Option<ast::Expr>,
    owner_site: &SyntaxNode,
    site_range: TextRange,
    kind_label: &str,
    query: BindingQuery<'_>,
) -> BindingCheck {
    let Some(body) = body else {
        return BindingCheck::NotFound;
    };
    if !body.syntax().text_range().contains_range(site_range) {
        return BindingCheck::NotFound;
    }
    let Some(le) = cond.and_then(|c| find_let_expr_binding_ident(c.syntax(), query.ident)) else {
        return BindingCheck::NotFound;
    };
    let Some(pat) = le.pat() else {
        return BindingCheck::NotFound;
    };
    let source = le.expr().map(|e| (e.syntax().clone(), owner_site.clone()));
    check_pattern_source_binding(pat.syntax(), source, kind_label, query)
}

fn borrowed_binding_reason(
    ident: &str,
    site: &SyntaxNode,
    target: MoveTarget,
    depth: u8,
) -> Option<String> {
    let site_range = site.text_range();
    let site_start = usize::from(site_range.start());
    let query = BindingQuery {
        ident,
        target,
        depth,
    };
    for anc in site.ancestors() {
        let mut stop_at_fn = false;
        let outcome = if anc.kind() == SyntaxKind::STMT_LIST {
            check_let_stmt_binding(&anc, site_start, query)
        } else if let Some(fe) = ast::ForExpr::cast(anc.clone()) {
            if fe
                .loop_body()
                .is_some_and(|b| b.syntax().text_range().contains_range(site_range))
                && let Some(pat) = fe.pat()
            {
                let source = fe
                    .iterable()
                    .map(|it| (it.syntax().clone(), fe.syntax().clone()));
                check_pattern_source_binding(pat.syntax(), source, "loop item", query)
            } else {
                BindingCheck::NotFound
            }
        } else if let Some(ie) = ast::IfExpr::cast(anc.clone()) {
            check_let_cond_binding(
                ie.then_branch(),
                ie.condition(),
                ie.syntax(),
                site_range,
                "`if let` binding",
                query,
            )
        } else if let Some(we) = ast::WhileExpr::cast(anc.clone()) {
            check_let_cond_binding(
                we.loop_body(),
                we.condition(),
                we.syntax(),
                site_range,
                "`while let` binding",
                query,
            )
        } else if let Some(ma) = ast::MatchArm::cast(anc.clone()) {
            if let Some(pat) = ma.pat() {
                let source = ma
                    .syntax()
                    .ancestors()
                    .find_map(ast::MatchExpr::cast)
                    .and_then(|me| me.expr().map(|e| (e.syntax().clone(), me.syntax().clone())));
                check_pattern_source_binding(pat.syntax(), source, "match binding", query)
            } else {
                BindingCheck::NotFound
            }
        } else if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
            check_param_list_binding(cl.param_list(), "closure parameter", query)
        } else if let Some(fn_node) = ast::Fn::cast(anc) {
            stop_at_fn = true;
            check_param_list_binding(fn_node.param_list(), "parameter", query)
        } else {
            BindingCheck::NotFound
        };

        match outcome {
            BindingCheck::NotFound => {
                if stop_at_fn {
                    break;
                }
            }
            BindingCheck::Owned => return None,
            BindingCheck::Rejected(reason) => return Some(reason),
        }
    }
    None
}

fn peel_field_base(owned: &SyntaxNode) -> Option<SyntaxNode> {
    let mut cur = ast_utils::peel_parens(owned);
    ast::FieldExpr::cast(cur.clone())?;
    while let Some(fe) = ast::FieldExpr::cast(cur.clone()) {
        let base = fe.expr()?;
        cur = ast_utils::peel_parens(base.syntax());
    }
    Some(cur)
}

fn borrowed_field_root_reason(owned: &SyntaxNode, site: &SyntaxNode) -> Option<String> {
    let cur = peel_field_base(owned)?;
    if matches!(cur.kind(), SyntaxKind::PREFIX_EXPR | SyntaxKind::INDEX_EXPR) {
        return Some(
            "cannot move field out of a dereferenced or indexed container into `String::from_utf8_lossy_owned`"
                .to_string(),
        );
    }
    if ast::PathExpr::cast(cur.clone()).is_some_and(|pe| pe.syntax().text() == "self") {
        for anc in site.ancestors() {
            if let Some(fn_node) = ast::Fn::cast(anc) {
                if let Some(sp) = fn_node.param_list().and_then(|pl| pl.self_param())
                    && (sp.amp_token().is_some()
                        || sp.ty().is_some_and(|ty| type_is_borrowed_or_shared(&ty)))
                {
                    return Some(
                        "cannot move field out of borrowed or shared `self` receiver into `String::from_utf8_lossy_owned`"
                            .to_string(),
                    );
                }
                break;
            }
        }
        return None;
    }
    let ident = extract_binding_ident_str(&cur)?;
    borrowed_binding_reason(&ident, site, MoveTarget::Field, 4)
}

fn expr_yields_borrowed_item_at(expr: &SyntaxNode, site: &SyntaxNode, depth: u8) -> bool {
    if expr_yields_borrowed_item(expr) {
        return true;
    }
    let Some(next_depth) = depth.checked_sub(1) else {
        return false;
    };
    let e = ast_utils::peel_parens(expr);
    if let Some(ident) = extract_binding_ident_str(&e) {
        return borrowed_binding_reason(&ident, site, MoveTarget::Field, next_depth).is_some();
    }
    false
}

fn expr_yields_borrowed_item(expr: &SyntaxNode) -> bool {
    let e = ast_utils::peel_parens(expr);
    if e.kind() == SyntaxKind::REF_EXPR {
        return true;
    }
    if let Some((_recv, m, _args)) = ast_utils::match_method_call(&e) {
        return matches!(
            strip_raw_ident(m.text()),
            "iter"
                | "iter_mut"
                | "as_ref"
                | "as_mut"
                | "as_deref"
                | "as_deref_mut"
                | "values"
                | "values_mut"
                | "keys"
                | "get"
                | "get_mut"
                | "first"
                | "last"
        );
    }
    false
}

fn find_let_expr_binding_ident(cond: &SyntaxNode, ident: &str) -> Option<ast::LetExpr> {
    cond.descendants()
        .filter_map(ast::LetExpr::cast)
        .find(|le| {
            le.pat()
                .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
        })
}

fn extract_field_root_ident(owned: &SyntaxNode) -> Option<String> {
    let cur = peel_field_base(owned)?;
    if ast::PathExpr::cast(cur.clone()).is_some_and(|pe| pe.syntax().text() == "self") {
        return Some("self".to_string());
    }
    extract_binding_ident_str(&cur)
}

fn is_const_or_static_path(owned: &SyntaxNode) -> bool {
    let cur = ast_utils::peel_parens(owned);
    if cur.kind() != SyntaxKind::PATH_EXPR {
        return false;
    }
    let Some((_, segs)) = extract_path_segments(&cur) else {
        return false;
    };
    if segs.len() > 1 {
        return true;
    }
    segs.first().is_some_and(|s| {
        s.chars().any(|c| c.is_ascii_uppercase()) && !s.chars().any(|c| c.is_ascii_lowercase())
    })
}

fn type_is_non_vec_u8(ty: &ast::Type) -> bool {
    match ty {
        ast::Type::RefType(_) | ast::Type::ArrayType(_) | ast::Type::SliceType(_) => true,
        ast::Type::PathType(pt) => pt
            .path()
            .and_then(|p| extract_path_segments(p.syntax()))
            .and_then(|(_, segs)| segs.last().cloned())
            .is_some_and(|leaf| {
                matches!(
                    leaf.as_str(),
                    "Bytes"
                        | "BytesMut"
                        | "BString"
                        | "BStr"
                        | "CStr"
                        | "CString"
                        | "OsStr"
                        | "OsString"
                        | "Cow"
                        | "Box"
                        | "Arc"
                        | "Rc"
                        | "SmallVec"
                        | "TinyVec"
                        | "ArrayVec"
                )
            }),
        _ => false,
    }
}

fn expr_produces_non_vec_u8(expr: &SyntaxNode) -> bool {
    let mut cur = ast_utils::peel_parens(expr);
    loop {
        if let Some(te) = ast::TryExpr::cast(cur.clone())
            && let Some(inner) = te.expr()
        {
            cur = ast_utils::peel_parens(inner.syntax());
            continue;
        }
        if let Some(ae) = ast::AwaitExpr::cast(cur.clone())
            && let Some(inner) = ae.expr()
        {
            cur = ast_utils::peel_parens(inner.syntax());
            continue;
        }
        if let Some((recv, m, _)) = ast_utils::match_method_call(&cur)
            && matches!(strip_raw_ident(m.text()), "unwrap" | "expect" | "clone")
        {
            cur = ast_utils::peel_parens(&recv);
            continue;
        }
        break;
    }
    if matches!(
        cur.kind(),
        SyntaxKind::ARRAY_EXPR
            | SyntaxKind::LITERAL
            | SyntaxKind::REF_EXPR
            | SyntaxKind::INDEX_EXPR
    ) {
        return true;
    }
    if let Some((_, m, _)) = ast_utils::match_method_call(&cur)
        && matches!(
            strip_raw_ident(m.text()),
            "to_bytes"
                | "to_bytes_with_nul"
                | "as_bytes_with_nul"
                | "bytes"
                | "chunk"
                | "freeze"
                | "split_to"
                | "split_off"
                | "copy_to_bytes"
                | "slice"
                | "as_bytes"
                | "as_bstr"
                | "as_slice"
                | "as_ref"
                | "to_be_bytes"
                | "to_le_bytes"
                | "to_ne_bytes"
                | "into_bytes_mut"
                | "into_boxed_slice"
                | "into_c_string"
        )
    {
        return true;
    }
    if let Some((callee, _)) = ast_utils::match_call(&cur)
        && let Some((_, segs)) = extract_path_segments(&ast_utils::peel_parens(&callee))
        && let [.., ty_seg, _] = segs.as_slice()
        && matches!(
            ty_seg.as_str(),
            "Bytes"
                | "BytesMut"
                | "BString"
                | "CString"
                | "CStr"
                | "Box"
                | "Arc"
                | "Rc"
                | "Cow"
                | "SmallVec"
                | "TinyVec"
                | "ArrayVec"
        )
    {
        return true;
    }
    false
}

fn non_vec_u8_expr_reason(owned: &SyntaxNode, site: &SyntaxNode) -> Option<String> {
    if is_const_or_static_path(owned) {
        return Some(
            "constant or static path cannot be moved by value as an owned `Vec<u8>` into `String::from_utf8_lossy_owned`"
                .to_string(),
        );
    }
    if let Some(reason) = borrowed_field_root_reason(owned, site) {
        return Some(reason);
    }
    if expr_produces_non_vec_u8(owned) {
        return Some(
            "argument expression produces a non-`Vec<u8>` byte container (e.g. `[u8; N]` / `Bytes` / `BytesMut`)"
                .to_string(),
        );
    }
    let ident = extract_binding_ident_str(owned)?;
    borrowed_binding_reason(&ident, site, MoveTarget::WholeValue, 4)
}

const CHAR_MAX_LEN: RuleSpec = RuleSpec {
    id: "char-max-len",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["encode_utf8", "encode_utf16"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "encode_utf8",
                shape: MethodShape::args(1),
            },
            MethodDispatch {
                name: "encode_utf16",
                shape: MethodShape::args(1),
            },
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_char_max_len,
};

fn check_char_max_len(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((_recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg_node] = args.as_slice() else {
        return;
    };
    let (expected_len, const_name) = match strip_raw_ident(m.text()) {
        "encode_utf8" => (4i128, "char::MAX_LEN_UTF8"),
        "encode_utf16" => (2i128, "char::MAX_LEN_UTF16"),
        _ => return,
    };
    let arg = ast_utils::peel_parens(arg_node);
    let arr_node = if arg.kind() == SyntaxKind::REF_EXPR {
        arg.last_child().map(|c| ast_utils::peel_parens(&c))
    } else {
        Some(arg)
    };
    let Some(arr_node) = arr_node else { return };
    if arr_node.kind() != SyntaxKind::ARRAY_EXPR
        || !arr_node
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::SEMICOLON)
    {
        return;
    }
    let exprs: Vec<SyntaxNode> = arr_node
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .collect();
    let [_, len_expr] = exprs.as_slice() else {
        return;
    };
    if parse_int_literal_node(len_expr).and_then(|i| i.signed) != Some(expected_len) {
        return;
    }
    let char_res = ctx.is_primitive_unshadowed("char", n);
    if char_res == Tri::No {
        ctx.reject(n, "`char` primitive is shadowed in local scope");
        return;
    }
    let eb = ctx
        .emit(len_expr.text_range(), Some(const_name.to_string()))
        .downgrade_on_unknown(char_res, "char");
    if char_res == Tri::Unknown {
        eb.verified_by(VerifiedBy::Build);
    }
}

const STRING_LEAK: RuleSpec = RuleSpec {
    id: "string-leak",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["Box", "leak", "into_boxed_str"]),
    dispatch: DispatchHints {
        call_names: &["leak"],
        ..DispatchHints::DEFAULT
    },
    check: check_string_leak,
};

fn check_string_leak(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else {
        return;
    };
    let Some((qual, _seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    if strip_raw_ident(leaf.text()) != "leak" {
        return;
    }
    if ctx.resolves_to(qual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]) == Tri::No {
        return;
    }
    let Some((s_recv, m, m_args)) = ast_utils::match_method_call(arg) else {
        return;
    };
    if strip_raw_ident(m.text()) != "into_boxed_str" || !m_args.is_empty() {
        return;
    }
    let repl = format!("{}.leak()", sugg::recv(&s_recv));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![s_recv.text_range()]);
}

const STR_FROM_UTF8: RuleSpec = RuleSpec {
    id: "str-from-utf8",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&[
        "from_utf8",
        "from_utf8_mut",
        "from_utf8_unchecked",
        "from_utf8_unchecked_mut",
    ]),
    dispatch: DispatchHints {
        call_names: &[
            "from_utf8",
            "from_utf8_mut",
            "from_utf8_unchecked",
            "from_utf8_unchecked_mut",
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_str_from_utf8,
};

fn check_str_from_utf8(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if args.len() != 1 {
        return;
    }
    let Some((qual, _seg, fn_tok)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    let fn_name = strip_raw_ident(fn_tok.text());
    if !matches!(
        fn_name,
        "from_utf8" | "from_utf8_mut" | "from_utf8_unchecked" | "from_utf8_unchecked_mut"
    ) {
        return;
    }
    let Some((_lc, q_segs)) = extract_path_segments(qual.syntax()) else {
        return;
    };
    let [root, leaf] = q_segs.as_slice() else {
        return;
    };
    if !matches!((root.as_str(), leaf.as_str()), ("std" | "core", "str")) {
        return;
    }
    let source_res = ctx.resolves_to(qual.syntax(), &["core::str", "std::str"]);
    if source_res == Tri::No {
        ctx.reject(n, "`std::str` / `core::str` is shadowed in scope");
        return;
    }
    let target_res = ctx.is_str_primitive_unshadowed(fn_name, n);
    if target_res == Tri::No {
        ctx.reject(n, "`str` is shadowed by a local or foreign item in scope");
        return;
    }
    let ambiguous = source_res != Tri::Yes || target_res != Tri::Yes;
    let eb = ctx
        .emit(qual.syntax().text_range(), Some("str".to_string()))
        .replacement_kind(ReplacementKind::Path)
        .downgrade_if(
            ambiguous,
            "opaque glob import in scope; verify `std::str`/`core::str` and primitive `str` are not shadowed",
        );
    if ambiguous {
        eb.verified_by(VerifiedBy::Build);
    }
}

const OS_STR_DISPLAY: RuleSpec = RuleSpec {
    id: "os-str-display",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["to_string_lossy"]),
    dispatch: DispatchHints {
        macros: &[
            MacroDispatch {
                name: "format",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "format_args",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "write",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "writeln",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "print",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "println",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "eprint",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "eprintln",
                required_tt_ident: Some("to_string_lossy"),
            },
            MacroDispatch {
                name: "panic",
                required_tt_ident: Some("to_string_lossy"),
            },
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_os_str_display,
};

fn fmt_macro_format_arg_index(path: &ast::Path) -> Option<usize> {
    let (_lc, segs) = extract_path_segments(path.syntax())?;
    let leaf = match segs.as_slice() {
        [only] => only.as_str(),
        [root, leaf] if root == "core" || root == "std" => leaf.as_str(),
        _ => return None,
    };
    match leaf {
        "write" | "writeln" => Some(1),
        "format" | "format_args" | "print" | "println" | "eprint" | "eprintln" | "panic" => Some(0),
        _ => None,
    }
}

fn split_named_fmt_arg(
    src: &str,
    start: usize,
    end: usize,
    edition: RustEdition,
) -> (Option<String>, usize, usize) {
    let Some(slice) = src.get(start..end) else {
        return (None, start, start);
    };
    let lead_ws = slice.len() - slice.trim_start().len();
    let trail_ws = slice.len() - slice.trim_end().len();
    let s = start.saturating_add(lead_ws);
    let e = end.saturating_sub(trail_ws);
    let Some(trimmed) = src.get(s..e).filter(|t| !t.is_empty()) else {
        return (None, s, e);
    };
    let lexed = LexedBuffer::new(trimmed, edition);
    let mut first_ident: Option<String> = None;
    for idx in 0..lexed.len() {
        let k = lexed.kind(idx);
        if is_noise_kind(k) {
            continue;
        }
        if first_ident.is_none() {
            if k == SyntaxKind::IDENT {
                let r = lexed.text_range(idx);
                let Some(ident_raw) = trimmed.get(r.start..r.end) else {
                    break;
                };
                first_ident = Some(strip_raw_ident(ident_raw).to_string());
                continue;
            }
            break;
        }
        if k == SyntaxKind::EQ {
            let eq_end = lexed.text_range(idx).end;
            let Some(rest) = trimmed.get(eq_end..) else {
                break;
            };
            let rest_ws = rest.len() - rest.trim_start().len();
            return (first_ident, s + eq_end + rest_ws, e);
        }
        break;
    }
    (None, s, e)
}

fn record_fmt_spec_arg_refs(
    spec: &str,
    named_map: &[(&str, usize)],
    next_pos: &mut usize,
    non_display_refs: &mut Vec<usize>,
) {
    let mut rest = spec;
    let mut chars = rest.chars();
    let c0 = chars.next();
    let after_c0 = chars.as_str();
    if matches!(chars.next(), Some('<' | '^' | '>')) {
        rest = chars.as_str();
    } else if matches!(c0, Some('<' | '^' | '>')) {
        rest = after_c0;
    }
    if let Some(r) = rest.strip_prefix(['+', '-']) {
        rest = r;
    }
    if let Some(r) = rest.strip_prefix('#') {
        rest = r;
    }
    if let Some(r) = rest.strip_prefix('0') {
        rest = r;
    }
    rest = consume_fmt_count(rest, named_map, non_display_refs);
    if let Some(after_dot) = rest.strip_prefix('.') {
        if after_dot.starts_with('*') {
            non_display_refs.push(*next_pos);
            *next_pos += 1;
        } else {
            let _ = consume_fmt_count(after_dot, named_map, non_display_refs);
        }
    }
}

fn consume_fmt_count<'a>(
    s: &'a str,
    named_map: &[(&str, usize)],
    non_display_refs: &mut Vec<usize>,
) -> &'a str {
    if let Some((param, after_dollar)) = s.split_once('$')
        && !param.is_empty()
        && param
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        if param.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(idx) = param.parse::<usize>() {
                non_display_refs.push(idx);
            }
        } else if let Some(&(_, idx)) = named_map.iter().find(|&&(n, _)| n == param) {
            non_display_refs.push(idx);
        }
        return after_dollar;
    }
    s.trim_start_matches(|c: char| c.is_ascii_digit())
}

fn parse_display_only_arg_flags(
    fmt_str: &str,
    num_args: usize,
    named_map: &[(&str, usize)],
) -> Option<Vec<bool>> {
    let mut used_display = vec![false; num_args];
    let mut used_non_display = vec![false; num_args];
    let bytes = fmt_str.as_bytes();
    let mut i = 0usize;
    let mut next_pos = 0usize;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'{' => {
                if bytes.get(i + 1) == Some(&b'{') {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let rest = fmt_str.get(start..)?;
                let rel_end = rest.find('}')?;
                let inside = rest.get(..rel_end)?;
                i = start + rel_end + 1;
                let (arg_part, spec_part) = inside.split_once(':').unwrap_or((inside, ""));
                let target_idx: Option<usize> = if arg_part.is_empty() {
                    let idx = next_pos;
                    next_pos += 1;
                    Some(idx)
                } else if arg_part.bytes().all(|ch| ch.is_ascii_digit()) {
                    arg_part.parse::<usize>().ok()
                } else {
                    named_map
                        .iter()
                        .find(|&&(n, _)| n == arg_part)
                        .map(|&(_, idx)| idx)
                };
                let is_display = spec_part.is_empty();
                if !is_display {
                    let mut extra_non_display = Vec::new();
                    record_fmt_spec_arg_refs(
                        spec_part,
                        named_map,
                        &mut next_pos,
                        &mut extra_non_display,
                    );
                    for idx in extra_non_display {
                        if let Some(slot) = used_non_display.get_mut(idx) {
                            *slot = true;
                        }
                    }
                }
                if let Some(idx) = target_idx {
                    let slot = if is_display {
                        used_display.get_mut(idx)
                    } else {
                        used_non_display.get_mut(idx)
                    };
                    if let Some(flag) = slot {
                        *flag = true;
                    }
                }
            }
            b'}' => {
                if bytes.get(i + 1) == Some(&b'}') {
                    i += 2;
                    continue;
                }
                return None;
            }
            _ => i += 1,
        }
    }
    Some(
        used_display
            .into_iter()
            .zip(used_non_display)
            .map(|(d, nd)| d && !nd)
            .collect(),
    )
}

fn type_is_cstr(ty: &ast::Type) -> bool {
    match ty {
        ast::Type::RefType(rt) => rt.ty().is_some_and(|inner| type_is_cstr(&inner)),
        ast::Type::PathType(pt) => pt
            .path()
            .and_then(|p| extract_path_segments(p.syntax()))
            .and_then(|(_, segs)| segs.last().cloned())
            .is_some_and(|leaf| matches!(leaf.as_str(), "CStr" | "CString")),
        _ => false,
    }
}

fn expr_produces_cstr(expr: &SyntaxNode) -> bool {
    let cur = ast_utils::peel_parens(expr);
    if let Some((_, m, _)) = ast_utils::match_method_call(&cur)
        && matches!(strip_raw_ident(m.text()), "as_c_str" | "into_c_string")
    {
        return true;
    }
    if let Some((callee, _)) = ast_utils::match_call(&cur)
        && let Some((_, segs)) = extract_path_segments(&ast_utils::peel_parens(&callee))
        && let [.., ty_seg, _] = segs.as_slice()
        && matches!(ty_seg.as_str(), "CStr" | "CString")
    {
        return true;
    }
    false
}

fn looks_like_cstr_receiver(recv: &SyntaxNode, site: &SyntaxNode) -> bool {
    if expr_produces_cstr(recv) {
        return true;
    }
    let Some(ident) = extract_binding_ident_str(recv) else {
        return false;
    };
    let site_start = usize::from(site.text_range().start());
    for anc in site.ancestors() {
        if anc.kind() == SyntaxKind::STMT_LIST {
            if let Some(ls) = find_last_let_binding(&anc, &ident, site_start) {
                return ls.ty().is_some_and(|ty| type_is_cstr(&ty))
                    || ls
                        .initializer()
                        .is_some_and(|init| expr_produces_cstr(init.syntax()));
            }
        } else if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
            if let Some(param) = cl
                .param_list()
                .and_then(|pl| find_param_binding(&pl, &ident))
            {
                return param.ty().is_some_and(|ty| type_is_cstr(&ty));
            }
        } else if let Some(fn_node) = ast::Fn::cast(anc) {
            if let Some(param) = fn_node
                .param_list()
                .and_then(|pl| find_param_binding(&pl, &ident))
            {
                return param.ty().is_some_and(|ty| type_is_cstr(&ty));
            }
            break;
        }
    }
    false
}

fn check_os_str_display_arg(
    n: &SyntaxNode,
    interior: &str,
    interior_start: usize,
    val_range: std::ops::Range<usize>,
    is_display_only: bool,
    ctx: &mut RuleCtx<'_>,
) {
    let val_s = val_range.start;
    let Some(val_src) = interior.get(val_range).filter(|s| !s.is_empty()) else {
        return;
    };
    if !val_src.contains("to_string_lossy") {
        return;
    }
    let Ok(val_node) = parse_snippet(val_src, FragmentEntryPoint::Expr, ctx.edition()) else {
        return;
    };
    let peeled = ast_utils::peel_parens(&val_node);
    if ast::MethodCallExpr::cast(peeled.clone())
        .and_then(|mc_expr| mc_expr.generic_arg_list())
        .is_some()
    {
        return;
    }
    let Some((recv, m, m_args)) = ast_utils::match_method_call(&peeled) else {
        return;
    };
    if strip_raw_ident(m.text()) != "to_string_lossy" || !m_args.is_empty() {
        return;
    }
    if !is_display_only {
        ctx.reject(
            n,
            "`OsStr::display()` formats non-Display specifiers (such as `{:?}`) differently from `to_string_lossy()`",
        );
        return;
    }
    if looks_like_cstr_receiver(&recv, n) {
        ctx.reject(n, "`CStr` / `CString` does not have a `.display()` method");
        return;
    }
    let Some(span_start) = interior_start
        .checked_add(val_s)
        .and_then(|o| o.checked_add(usize::from(peeled.text_range().start())))
    else {
        return;
    };
    let Some(span_end) = interior_start
        .checked_add(val_s)
        .and_then(|o| o.checked_add(usize::from(peeled.text_range().end())))
    else {
        return;
    };
    if ctx.tree_text.get(span_start..span_end) != Some(peeled.text().to_string().as_str()) {
        return;
    }
    let (Ok(start_u32), Ok(end_u32)) = (u32::try_from(span_start), u32::try_from(span_end)) else {
        return;
    };
    let repl = format!("{}.display()", sugg::recv(&recv));
    ctx.emit(TextRange::new(start_u32.into(), end_u32.into()), Some(repl))
        .verified_by(VerifiedBy::Build);
}

fn check_os_str_display(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    let Some(fmt_idx) = fmt_macro_format_arg_index(&path) else {
        return;
    };
    let Some(tt) = mc.token_tree() else { return };
    let Some(inner_range) = token_tree_inner_range(tt.syntax()) else {
        return;
    };
    let interior_start = inner_range.start;
    let Some(interior) = ctx.tree_text.get(inner_range) else {
        return;
    };
    if !interior.contains("to_string_lossy") {
        return;
    }
    let arg_spans = ast_utils::split_top_level_comma_spans(interior, ctx.edition());
    let Some(&(fmt_s, fmt_e)) = arg_spans.get(fmt_idx) else {
        return;
    };
    let Some(value_arg_spans) = arg_spans
        .get(fmt_idx.saturating_add(1)..)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let Some(fmt_src) = interior.get(fmt_s..fmt_e).map(str::trim) else {
        return;
    };
    let Ok(fmt_node) = parse_snippet(fmt_src, FragmentEntryPoint::Expr, ctx.edition()) else {
        return;
    };
    let Some(fmt_str) = parse_string_literal_value(&fmt_node) else {
        return;
    };

    let parsed_args: Vec<(Option<String>, usize, usize)> = value_arg_spans
        .iter()
        .map(|&(s, e)| split_named_fmt_arg(interior, s, e, ctx.edition()))
        .collect();
    let named_map: Vec<(&str, usize)> = parsed_args
        .iter()
        .enumerate()
        .filter_map(|(i, (name, _, _))| name.as_deref().map(|nm| (nm, i)))
        .collect();
    let Some(display_only_flags) =
        parse_display_only_arg_flags(&fmt_str, parsed_args.len(), &named_map)
    else {
        return;
    };

    for (i, &(_, val_s, val_e)) in parsed_args.iter().enumerate() {
        let is_display_only = display_only_flags.get(i).copied().unwrap_or(false);
        check_os_str_display_arg(
            n,
            interior,
            interior_start,
            val_s..val_e,
            is_display_only,
            ctx,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::FileContext;
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;
    use crate::rule::Applicability;

    #[test]
    fn rules_declare_declarative_dispatch_hints() {
        for spec in RULES {
            if spec.root_kinds.contains(&SyntaxKind::METHOD_CALL_EXPR) {
                assert!(
                    !spec.dispatch.methods.is_empty(),
                    "`{}` must declare `dispatch.methods`",
                    spec.id
                );
            }
        }
        assert_eq!(
            TRIM_AFFIX.dispatch.kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_TRIM_AFFIX
        );
        assert_eq!(
            STRIP_CIRCUMFIX.dispatch.kind_mask_for(SyntaxKind::BIN_EXPR),
            green_masks::BIN_STRIP_CIRCUMFIX
        );
        assert_eq!(
            C_STR_LITERALS
                .dispatch
                .kind_mask_for(SyntaxKind::BLOCK_EXPR),
            1
        );
        assert_eq!(
            C_STR_LITERALS.dispatch.deps,
            DepGate::PerKindAny(&[KindGateCond {
                kind: SyntaxKind::MACRO_CALL,
                any_dep: &["cstr"],
                any_ident: &["cstr"],
            }])
        );
        assert_eq!(
            C_STR_LITERALS.dispatch.macros,
            &[MacroDispatch::any("cstr")]
        );
        const { assert!(C_STR_LITERALS.dispatch.widen_on_use_alias) };
    }

    #[test]
    fn malformed_multibyte_utf8_macro_token_trees_do_not_panic() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
            "cstr".to_string(),
        ])));
        let cases = [
            "fn f(os: &std::ffi::OsStr) { let _ = os.to_string_lossy(); let _ = format!(\"€",
            "use cstr::cstr;\nfn f() { let _ = cstr!(\"€",
        ];
        for src in cases {
            let parsed = crate::syntax_adapter::parse_source_file(src, RustEdition::Edition2024);
            let has_non_boundary_tt = parsed.root.descendants().any(|n| {
                ast::MacroCall::cast(n)
                    .and_then(|mc| mc.token_tree())
                    .is_some_and(|tt| {
                        let raw = tt.syntax().text().to_string();
                        raw.len() >= 2 && !raw.is_char_boundary(raw.len() - 1)
                    })
            });
            assert!(
                has_non_boundary_tt,
                "test input must exercise a non-char-boundary TOKEN_TREE end: {src:?}"
            );
            let out = scan_file_default(src, &fc, &cat.ast_rules);
            assert!(
                !out.findings
                    .iter()
                    .any(|f| matches!(f.rule_id.as_str(), "os-str-display" | "c-str-literals")),
                "malformed unclosed UTF-8 token tree must fail closed without panicking: {:?}",
                out.findings
            );
        }
    }

    #[test]
    fn split_named_fmt_arg_handles_invalid_and_multibyte_bounds_without_panicking() {
        let src = "€ = x";
        assert_eq!(
            split_named_fmt_arg(src, 1, 4, RustEdition::Edition2024),
            (None, 1, 1)
        );
        assert_eq!(
            split_named_fmt_arg(src, 10, 20, RustEdition::Edition2024),
            (None, 10, 10)
        );
        assert_eq!(
            split_named_fmt_arg(
                "val = os.to_string_lossy()",
                0,
                26,
                RustEdition::Edition2024
            ),
            (Some("val".to_string()), 6, 26)
        );
    }

    #[test]
    fn extract_c_str_literal_body_and_nul_scanner_edge_cases() {
        assert_eq!(extract_c_str_literal_body(r#"b"hello\0""#), Some("hello"));
        assert_eq!(extract_c_str_literal_body(r#"b"hello\x00""#), Some("hello"));
        assert_eq!(extract_c_str_literal_body(r#"b"hello\\0""#), None);
        assert_eq!(extract_c_str_literal_body(r#"b"a\0b\0""#), None);
        assert_eq!(extract_c_str_literal_body(r#"b"a\x0""#), None);
        assert_eq!(extract_c_str_literal_body("b\"a\0\""), None);
        assert!(byte_literal_body_has_no_nul(r#"plain\x41\\0"#));
        assert!(!byte_literal_body_has_no_nul(r#"bad\x00"#));
    }

    #[test]
    fn c_str_literals_collective_unused_import_downgrades_across_multiple_sites() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let all_removed = r#"
use core::ffi::CStr;
pub fn both() -> (&'static core::ffi::CStr, &'static core::ffi::CStr) {
    (
        CStr::from_bytes_with_nul(b"a\0").unwrap(),
        CStr::from_bytes_with_nul(b"b\0").unwrap(),
    )
}
"#;
        let out_all = scan_file_default(all_removed, &fc, &cat.ast_rules);
        let hits_all: Vec<_> = out_all
            .findings
            .iter()
            .filter(|f| f.rule_id == "c-str-literals")
            .collect();
        assert_eq!(hits_all.len(), 2);
        for hit in hits_all {
            assert_eq!(hit.applicability, Some(Applicability::MaybeIncorrect));
            assert_eq!(hit.verified_by, Some(VerifiedBy::Build));
            assert!(
                hit.check_condition
                    .as_deref()
                    .is_some_and(|c| c.contains("imported `CStr` unused")),
                "expected collective unused import note: {hit:?}"
            );
        }

        let import_kept = r#"
use core::ffi::CStr;
pub fn kept() -> &'static CStr {
    CStr::from_bytes_with_nul(b"a\0").unwrap()
}
"#;
        let out_kept = scan_file_default(import_kept, &fc, &cat.ast_rules);
        let hit_kept = out_kept
            .findings
            .iter()
            .find(|f| f.rule_id == "c-str-literals")
            .expect("expected c-str-literals finding");
        assert_eq!(
            hit_kept.applicability,
            Some(Applicability::MachineApplicable)
        );
    }
}
