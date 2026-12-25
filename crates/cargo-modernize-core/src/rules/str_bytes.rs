//! String, `char`, `CStr`, and byte-slice modernization rules.

use super::{
    Arg0Shape, DepGate, DetectorFilter, DispatchHints, KindGate, KindGateCond, MacroDispatch,
    MethodDispatch, MethodShape, RecvShape, RuleCtx, RuleSpec, expr_needs_trailing_semi,
    is_option_variant_path, is_result_variant_path, with_optional_semi,
};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{
    Tri, expr_is_tail_of_callable, extract_binding_ident_str, extract_move_ident_str,
    is_place_expr, same_pure_expr,
};
use crate::rule::VerifiedBy;
use crate::scope::{
    LexicalBinding, ScopeTrail, extract_path_segments, use_tree_binds_value_ident,
    with_path_segments,
};
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasArgList, HasGenericArgs, HasLoopBody, HasName};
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
    CSTR_DISPLAY,
    DEBUG_BUILDER_WITH,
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
        kind_gates: &[KindGate::IfExpr(green_masks::IF_LET_WITH_ELSE_BLOCK)],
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
    if let Some(reason) = non_vec_u8_expr_reason(&owned, n, ctx) {
        ctx.reject(n, reason);
        return;
    }
    if let Some(ident) = extract_move_ident_str(&owned)
        && !ctx.is_safe_to_move_after(&ident, n)
    {
        ctx.reject(
            n,
            format!("`{ident}` may still be used after this point and cannot be moved into `from_utf8_lossy_owned`"),
        );
        return;
    }
    if let Some(root_ident) = extract_field_root_ident(&owned)
        && !ctx.is_safe_to_move_after(&root_ident, n)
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

fn peel_paren_type(ty: &ast::Type) -> Option<ast::Type> {
    let mut cur = ty.clone();
    let mut depth = 0usize;
    while let ast::Type::ParenType(pt) = cur {
        depth += 1;
        if depth > 64 {
            return None;
        }
        cur = pt.ty()?;
    }
    Some(cur)
}

fn type_is_borrowed_or_shared(ty: &ast::Type) -> bool {
    let Some(cur) = peel_paren_type(ty) else {
        return true;
    };
    match cur {
        ast::Type::RefType(_) | ast::Type::PtrType(_) => true,
        ast::Type::PathType(pt) => pt
            .path()
            .and_then(|p| extract_path_segments(p.syntax()))
            .and_then(|(_, segs)| segs.last().cloned())
            .is_some_and(|leaf| matches!(leaf.as_str(), "Arc" | "Rc" | "Cow" | "Pin")),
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

fn check_pattern_source_reason(
    pat: &SyntaxNode,
    source: Option<(SyntaxNode, SyntaxNode)>,
    kind_label: &str,
    query: BindingQuery<'_>,
    trail: ScopeTrail<'_>,
) -> Option<String> {
    let pat_has_ref = pat_binds_ident_by_ref(pat, query.ident);
    let source_borrowed = source.is_some_and(|(expr, src_site)| {
        expr_yields_borrowed_item_at(&expr, &src_site, query.depth, trail)
    });
    (pat_has_ref || source_borrowed).then(|| {
        format!(
            "cannot move {}borrowed {kind_label} `{}` into `String::from_utf8_lossy_owned`",
            query.target.noun(),
            query.ident
        )
    })
}

fn check_param_reason(
    param: &ast::Param,
    kind_label: &str,
    query: BindingQuery<'_>,
) -> Option<String> {
    let rejected = param
        .pat()
        .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), query.ident))
        || param.ty().is_some_and(|ty| {
            type_is_borrowed_or_shared(&ty)
                || (query.target.requires_vec_u8() && type_is_non_vec_u8(&ty))
        });
    rejected.then(|| {
        format!(
            "cannot move {}borrowed or non-`Vec<u8>` {kind_label} `{}`",
            query.target.noun(),
            query.ident
        )
    })
}

fn borrowed_binding_reason(
    ident: &str,
    site: &SyntaxNode,
    target: MoveTarget,
    depth: u8,
    trail: ScopeTrail<'_>,
) -> Option<String> {
    let query = BindingQuery {
        ident,
        target,
        depth,
    };
    let (binding, next_trail) = trail.find_binding(ident, site)?;
    match binding {
        LexicalBinding::LetStmt(ls) => {
            let noun = target.noun();
            if ls
                .pat()
                .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident))
            {
                return Some(format!(
                    "cannot move {noun}borrowed `ref` binding `{ident}` into `String::from_utf8_lossy_owned`"
                ));
            }
            let bad_ty = ls.ty().is_some_and(|ty| {
                type_is_borrowed_or_shared(&ty)
                    || (target.requires_vec_u8() && type_is_non_vec_u8(&ty))
            });
            let bad_init = ls.initializer().is_some_and(|init| {
                let init_syn = init.syntax();
                (target.requires_vec_u8() && expr_produces_non_vec_u8(init_syn))
                    || expr_yields_borrowed_item_at(init_syn, ls.syntax(), depth, next_trail)
            });
            (bad_ty || bad_init).then(|| {
                format!(
                    "cannot move {noun}borrowed or non-`Vec<u8>` `{ident}` into `String::from_utf8_lossy_owned`"
                )
            })
        }
        LexicalBinding::ForPat(fe) => {
            let pat = fe.pat()?;
            let source = fe
                .iterable()
                .map(|it| (it.syntax().clone(), fe.syntax().clone()));
            check_pattern_source_reason(pat.syntax(), source, "loop item", query, next_trail)
        }
        LexicalBinding::IfLet(le) => {
            let pat = le.pat()?;
            let source = le.expr().map(|e| (e.syntax().clone(), le.syntax().clone()));
            check_pattern_source_reason(pat.syntax(), source, "`if let` binding", query, next_trail)
        }
        LexicalBinding::WhileLet(le) => {
            let pat = le.pat()?;
            let source = le.expr().map(|e| (e.syntax().clone(), le.syntax().clone()));
            check_pattern_source_reason(
                pat.syntax(),
                source,
                "`while let` binding",
                query,
                next_trail,
            )
        }
        LexicalBinding::MatchGuardLet(le) => {
            let pat = le.pat()?;
            let source = le.expr().map(|e| (e.syntax().clone(), le.syntax().clone()));
            check_pattern_source_reason(
                pat.syntax(),
                source,
                "`match` guard `if let` binding",
                query,
                next_trail,
            )
        }
        LexicalBinding::MatchArm(ma) => {
            let pat = ma.pat()?;
            let source = ma
                .syntax()
                .ancestors()
                .find_map(ast::MatchExpr::cast)
                .and_then(|me| me.expr().map(|e| (e.syntax().clone(), me.syntax().clone())));
            check_pattern_source_reason(pat.syntax(), source, "match binding", query, next_trail)
        }
        LexicalBinding::ClosureParam(param) => {
            check_param_reason(&param, "closure parameter", query)
        }
        LexicalBinding::FnParam(param) => check_param_reason(&param, "parameter", query),
        LexicalBinding::ItemBarrier => None,
    }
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

fn type_is_bare_ident(ty: &ast::Type, expected: &str) -> bool {
    let Some(ast::Type::PathType(pt)) = peel_paren_type(ty) else {
        return false;
    };
    let Some(path) = pt.path() else {
        return false;
    };
    let Some(seg) = path.segment() else {
        return false;
    };
    if !seg
        .syntax()
        .children()
        .all(|c| c.kind() == SyntaxKind::NAME_REF)
    {
        return false;
    }
    with_path_segments(path.syntax(), |leading_cc, segs| {
        !leading_cc && segs == [expected]
    })
    .unwrap_or(false)
}

fn type_is_std_vec_u8_path(ctx: &RuleCtx<'_>, ty: &ast::Type, impl_trail: ScopeTrail<'_>) -> bool {
    let Some(ast::Type::PathType(pt)) = peel_paren_type(ty) else {
        return false;
    };
    let Some(path) = pt.path() else {
        return false;
    };
    if ctx.resolves_to_in_trail(
        path.syntax(),
        &["alloc::vec::Vec", "std::vec::Vec"],
        impl_trail,
    ) != Tri::Yes
    {
        return false;
    }
    let Some(gal) = path.segment().and_then(|seg| seg.generic_arg_list()) else {
        return false;
    };
    let mut args = gal.generic_args();
    let Some(ast::GenericArg::TypeArg(ta)) = args.next() else {
        return false;
    };
    args.next().is_none() && ta.ty().is_some_and(|elem| type_is_bare_ident(&elem, "u8"))
}

fn self_receiver_is_owned_self(
    site: &SyntaxNode,
    target: MoveTarget,
    ctx: &RuleCtx<'_>,
    trail: ScopeTrail<'_>,
) -> bool {
    let Some((fn_node, fn_trail)) = trail.find_enclosing_fn_for_self(site) else {
        return false;
    };
    let Some(sp) = fn_node.param_list().and_then(|pl| pl.self_param()) else {
        return false;
    };
    if sp.amp_token().is_some() || !sp.ty().is_none_or(|ty| type_is_bare_ident(&ty, "Self")) {
        return false;
    }
    let Some(assoc_list) = fn_node
        .syntax()
        .parent()
        .filter(|p| p.kind() == SyntaxKind::ASSOC_ITEM_LIST)
    else {
        return false;
    };
    let Some(imp) = assoc_list.parent().and_then(ast::Impl::cast) else {
        return false;
    };
    let Some(self_ty) = imp.self_ty() else {
        return false;
    };
    if type_is_borrowed_or_shared(&self_ty) {
        return false;
    }
    if target.requires_vec_u8()
        && (imp.trait_().is_none() || !type_is_std_vec_u8_path(ctx, &self_ty, fn_trail))
    {
        return false;
    }
    true
}

fn borrowed_field_root_reason(
    owned: &SyntaxNode,
    site: &SyntaxNode,
    ctx: &RuleCtx<'_>,
    trail: ScopeTrail<'_>,
) -> Option<String> {
    let cur = peel_field_base(owned)?;
    if matches!(cur.kind(), SyntaxKind::PREFIX_EXPR | SyntaxKind::INDEX_EXPR) {
        return Some(
            "cannot move field out of a dereferenced or indexed container into `String::from_utf8_lossy_owned`"
                .to_string(),
        );
    }
    if ast_utils::is_self_path_expr(&cur) {
        if !self_receiver_is_owned_self(site, MoveTarget::Field, ctx, trail) {
            return Some(
                "cannot move field out of non-owned `self` receiver into `String::from_utf8_lossy_owned`"
                    .to_string(),
            );
        }
        return None;
    }
    let ident = extract_binding_ident_str(&cur)?;
    borrowed_binding_reason(&ident, site, MoveTarget::Field, 4, trail)
}

fn expr_yields_borrowed_item_at(
    expr: &SyntaxNode,
    site: &SyntaxNode,
    depth: u8,
    trail: ScopeTrail<'_>,
) -> bool {
    if expr_yields_borrowed_item(expr) {
        return true;
    }
    let Some(next_depth) = depth.checked_sub(1) else {
        return false;
    };
    let e = ast_utils::peel_parens(expr);
    if let Some(ident) = extract_binding_ident_str(&e) {
        return borrowed_binding_reason(&ident, site, MoveTarget::Field, next_depth, trail)
            .is_some();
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

fn extract_field_root_ident(owned: &SyntaxNode) -> Option<String> {
    let cur = peel_field_base(owned)?;
    extract_move_ident_str(&cur)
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
    let Some(cur) = peel_paren_type(ty) else {
        return true;
    };
    match cur {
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

fn non_vec_u8_expr_reason(
    owned: &SyntaxNode,
    site: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<String> {
    if is_const_or_static_path(owned) {
        return Some(
            "constant or static path cannot be moved by value as an owned `Vec<u8>` into `String::from_utf8_lossy_owned`"
                .to_string(),
        );
    }
    let trail = ctx.lexical_scope(site);
    if let Some(reason) = borrowed_field_root_reason(owned, site, ctx, trail) {
        return Some(reason);
    }
    if ast_utils::is_self_path_expr(owned) {
        if !self_receiver_is_owned_self(site, MoveTarget::WholeValue, ctx, trail) {
            return Some(
                "cannot move non-owned `self` receiver into `String::from_utf8_lossy_owned`"
                    .to_string(),
            );
        }
        return None;
    }
    if expr_produces_non_vec_u8(owned) {
        return Some(
            "argument expression produces a non-`Vec<u8>` byte container (e.g. `[u8; N]` / `Bytes` / `BytesMut`)"
                .to_string(),
        );
    }
    let ident = extract_binding_ident_str(owned)?;
    borrowed_binding_reason(&ident, site, MoveTarget::WholeValue, 4, trail)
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

const FMT_TO_STRING_LOSSY_MACROS: &[MacroDispatch] = &[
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
];

const OS_STR_DISPLAY: RuleSpec = RuleSpec {
    id: "os-str-display",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["to_string_lossy"]),
    dispatch: DispatchHints {
        macros: FMT_TO_STRING_LOSSY_MACROS,
        ..DispatchHints::DEFAULT
    },
    check: check_os_str_display,
};

const CSTR_DISPLAY: RuleSpec = RuleSpec {
    id: "cstr-display",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["to_string_lossy"]),
    dispatch: DispatchHints {
        macros: FMT_TO_STRING_LOSSY_MACROS,
        ..DispatchHints::DEFAULT
    },
    check: check_cstr_display,
};

fn fmt_macro_format_arg_index(path: &ast::Path) -> Option<usize> {
    let (_lc, segs) = extract_path_segments(path.syntax())?;
    let leaf = match segs.as_slice() {
        [only] => only.as_str(),
        [root, leaf] if root == "core" || root == "std" => leaf.as_str(),
        [root, leaf] if root == "alloc" && leaf == "format" => "format",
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
        if k == SyntaxKind::EQ && (idx + 1 >= lexed.len() || lexed.kind(idx + 1) != SyntaxKind::EQ)
        {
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
) -> Option<()> {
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
    if !rest.starts_with("0$")
        && let Some(r) = rest.strip_prefix('0')
    {
        rest = r;
    }
    rest = consume_fmt_count(rest, named_map, non_display_refs)?;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let after_prec = if let Some(after_star) = after_dot.strip_prefix('*') {
            non_display_refs.push(*next_pos);
            *next_pos += 1;
            after_star
        } else {
            consume_fmt_count(after_dot, named_map, non_display_refs)?
        };
        if after_prec.contains('$') {
            return None;
        }
    } else if rest.contains(['$', '.']) {
        return None;
    }
    Some(())
}

fn consume_fmt_count<'a>(
    s: &'a str,
    named_map: &[(&str, usize)],
    non_display_refs: &mut Vec<usize>,
) -> Option<&'a str> {
    let head = s.split_once('.').map_or(s, |(before_dot, _)| before_dot);
    if let Some(dollar_idx) = head.find('$') {
        let param = s.get(..dollar_idx)?;
        let after_dollar = s.get(dollar_idx + 1..)?;
        if param.is_empty() || !param.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        if param.bytes().all(|b| b.is_ascii_digit()) {
            let idx = param.parse::<usize>().ok()?;
            non_display_refs.push(idx);
        } else if let Some(&(_, idx)) = named_map.iter().find(|&&(n, _)| n == param) {
            non_display_refs.push(idx);
        }
        return Some(after_dollar);
    }
    Some(s.trim_start_matches(|c: char| c.is_ascii_digit()))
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
                    )?;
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

const MAX_CSTR_RESOLVE_DEPTH: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CstrExpect {
    Direct,
    UnwrappedOptionOrResult,
    IterElem,
}

fn first_type_arg(seg: &ast::PathSegment) -> Option<ast::Type> {
    seg.generic_arg_list().and_then(|gal| {
        gal.generic_args().find_map(|arg| match arg {
            ast::GenericArg::TypeArg(ta) => ta.ty(),
            _ => None,
        })
    })
}

fn type_matches_cstr(ty: &ast::Type, expect: CstrExpect) -> bool {
    let mut cur = ty.clone();
    let mut mode = expect;
    loop {
        match cur {
            ast::Type::RefType(rt) => {
                let Some(inner) = rt.ty() else {
                    return false;
                };
                cur = inner;
            }
            ast::Type::ParenType(pt) => {
                let Some(inner) = pt.ty() else {
                    return false;
                };
                cur = inner;
            }
            ast::Type::SliceType(st) if mode == CstrExpect::IterElem => {
                let Some(inner) = st.ty() else {
                    return false;
                };
                cur = inner;
                mode = CstrExpect::Direct;
            }
            ast::Type::ArrayType(at) if mode == CstrExpect::IterElem => {
                let Some(inner) = at.ty() else {
                    return false;
                };
                cur = inner;
                mode = CstrExpect::Direct;
            }
            ast::Type::PathType(pt) => {
                let Some(seg) = pt.path().and_then(|p| p.segment()) else {
                    return false;
                };
                let Some(leaf_tok) = seg.name_ref().and_then(|nr| nr.ident_token()) else {
                    return false;
                };
                let leaf = strip_raw_ident(leaf_tok.text());
                match mode {
                    CstrExpect::Direct => {
                        if matches!(leaf, "CStr" | "CString") && seg.generic_arg_list().is_none() {
                            return true;
                        }
                        let inner_ty = match leaf {
                            "Box" | "Arc" | "Rc" | "Cow" => first_type_arg(&seg),
                            _ => None,
                        };
                        let Some(next) = inner_ty else {
                            return false;
                        };
                        cur = next;
                    }
                    CstrExpect::UnwrappedOptionOrResult => {
                        if matches!(leaf, "Option" | "Result") {
                            let Some(next) = first_type_arg(&seg) else {
                                return false;
                            };
                            cur = next;
                            mode = CstrExpect::Direct;
                        } else {
                            cur = ast::Type::PathType(pt);
                            mode = CstrExpect::Direct;
                        }
                    }
                    CstrExpect::IterElem => {
                        let (next, next_mode) = match leaf {
                            "Vec" | "VecDeque" | "Option" | "Result" => {
                                (first_type_arg(&seg), CstrExpect::Direct)
                            }
                            "Box" | "Arc" | "Rc" | "Cow" => {
                                (first_type_arg(&seg), CstrExpect::IterElem)
                            }
                            _ => (None, CstrExpect::Direct),
                        };
                        let Some(next) = next else {
                            return false;
                        };
                        cur = next;
                        mode = next_mode;
                    }
                }
            }
            _ => return false,
        }
    }
}

struct PeeledCstrExpr {
    base: SyntaxNode,
    unwrapped: bool,
    fallback_is_cstr: bool,
}

fn peel_cstr_expr(expr: &SyntaxNode, depth: u8) -> PeeledCstrExpr {
    let mut cur = ast_utils::peel_parens(expr);
    let mut unwrapped = false;
    let mut fallback_is_cstr = false;
    loop {
        if cur.kind() == SyntaxKind::REF_EXPR
            && !cur
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::RAW_KW)
            && let Some(inner) = cur.last_child()
        {
            cur = ast_utils::peel_parens(&inner);
            continue;
        }
        if let Some(pe) = ast::PrefixExpr::cast(cur.clone())
            && pe.op_token().is_some_and(|t| t.kind() == SyntaxKind::STAR)
            && let Some(inner) = pe.expr()
        {
            cur = ast_utils::peel_parens(inner.syntax());
            continue;
        }
        if let Some(te) = ast::TryExpr::cast(cur.clone())
            && let Some(inner) = te.expr()
        {
            unwrapped = true;
            cur = ast_utils::peel_parens(inner.syntax());
            continue;
        }
        if let Some(tail) = plain_unsafe_block_single_tail(&cur) {
            cur = ast_utils::peel_parens(&tail);
            continue;
        }
        if let Some((recv, m, args)) = ast_utils::match_method_call(&cur) {
            match (strip_raw_ident(m.text()), args.as_slice()) {
                ("clone" | "to_owned" | "as_deref", []) => {
                    cur = ast_utils::peel_parens(&recv);
                    continue;
                }
                ("unwrap" | "ok" | "unwrap_or_default", []) | ("expect", [_]) => {
                    unwrapped = true;
                    cur = ast_utils::peel_parens(&recv);
                    continue;
                }
                ("unwrap_or", [fallback]) => {
                    if let Some(next_depth) = depth.checked_sub(1)
                        && expr_produces_cstr_depth(fallback, next_depth)
                    {
                        fallback_is_cstr = true;
                    }
                    unwrapped = true;
                    cur = ast_utils::peel_parens(&recv);
                    continue;
                }
                _ => {}
            }
        }
        break;
    }
    PeeledCstrExpr {
        base: cur,
        unwrapped,
        fallback_is_cstr,
    }
}

fn expr_base_produces_cstr(base: &SyntaxNode) -> bool {
    if base.kind() == SyntaxKind::LITERAL
        && base
            .children_with_tokens()
            .any(|el| el.kind() == SyntaxKind::C_STRING)
    {
        return true;
    }
    if let Some((_, m, args)) = ast_utils::match_method_call(base)
        && args.is_empty()
        && matches!(strip_raw_ident(m.text()), "as_c_str" | "into_c_string")
    {
        return true;
    }
    if let Some((callee, _)) = ast_utils::match_call(base)
        && let Some((_, segs)) = extract_path_segments(&ast_utils::peel_parens(&callee))
        && let [.., ty_seg, fn_seg] = segs.as_slice()
        && matches!(ty_seg.as_str(), "CStr" | "CString")
        && matches!(
            fn_seg.as_str(),
            "new"
                | "from_ptr"
                | "from_bytes_with_nul"
                | "from_bytes_with_nul_unchecked"
                | "from_bytes_until_nul"
                | "from_vec_with_nul"
                | "from_vec_with_nul_unchecked"
                | "from_vec_unchecked"
                | "from_raw"
                | "default"
        )
    {
        return true;
    }
    false
}

fn expr_produces_cstr_depth(expr: &SyntaxNode, depth: u8) -> bool {
    let peeled = peel_cstr_expr(expr, depth);
    peeled.fallback_is_cstr || expr_base_produces_cstr(&peeled.base)
}

fn expr_produces_cstr(expr: &SyntaxNode) -> bool {
    expr_produces_cstr_depth(expr, MAX_CSTR_RESOLVE_DEPTH)
}

fn pat_binds_ident_inside_err(pat: &SyntaxNode, ident: &str) -> bool {
    pat.descendants().any(|desc| {
        let Some(ip) = ast::IdentPat::cast(desc) else {
            return false;
        };
        let binds_ident = ip
            .name()
            .and_then(|nm| nm.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == ident);
        if !binds_ident {
            return false;
        }
        for anc in ip.syntax().ancestors() {
            if let Some(tsp) = ast::TupleStructPat::cast(anc.clone())
                && tsp
                    .path()
                    .and_then(|p| p.segment())
                    .and_then(|seg| seg.name_ref())
                    .and_then(|nr| nr.ident_token())
                    .is_some_and(|tok| strip_raw_ident(tok.text()) == "Err")
            {
                return true;
            }
            if anc == *pat {
                break;
            }
        }
        false
    })
}

fn extract_uppercase_single_path_ident(node: &SyntaxNode) -> Option<String> {
    let peeled = ast_utils::peel_parens(node);
    let (path, seg, leaf) = ast_utils::match_path_expr_leaf(&peeled)?;
    if path.qualifier().is_some()
        || seg
            .syntax()
            .first_token()
            .is_some_and(|t| t.kind() == SyntaxKind::COLON2)
        || seg.generic_arg_list().is_some()
    {
        return None;
    }
    let ident = strip_raw_ident(leaf.text());
    ident
        .starts_with(|c: char| c.is_ascii_uppercase())
        .then(|| ident.to_string())
}

enum ConstStaticSearch {
    Found(bool),
    ModuleBarrier,
    NotFound,
}

fn find_const_or_static_cstr_in_tree(
    ident: &str,
    start: &SyntaxNode,
    expect: CstrExpect,
) -> ConstStaticSearch {
    for anc in start.ancestors() {
        match anc.kind() {
            SyntaxKind::STMT_LIST | SyntaxKind::ITEM_LIST | SyntaxKind::SOURCE_FILE => {
                let mut saw_shadowing_item = false;
                for child in anc.children() {
                    if let Some(c) = ast::Const::cast(child.clone())
                        && c.name()
                            .and_then(|nm| nm.ident_token())
                            .is_some_and(|t| strip_raw_ident(t.text()) == ident)
                    {
                        let is_cstr = c.ty().is_some_and(|ty| type_matches_cstr(&ty, expect))
                            || (expect != CstrExpect::IterElem
                                && c.body().is_some_and(|b| expr_produces_cstr(b.syntax())));
                        return ConstStaticSearch::Found(is_cstr);
                    }
                    if let Some(s) = ast::Static::cast(child.clone())
                        && s.name()
                            .and_then(|nm| nm.ident_token())
                            .is_some_and(|t| strip_raw_ident(t.text()) == ident)
                    {
                        let is_cstr = s.ty().is_some_and(|ty| type_matches_cstr(&ty, expect))
                            || (expect != CstrExpect::IterElem
                                && s.body().is_some_and(|b| expr_produces_cstr(b.syntax())));
                        return ConstStaticSearch::Found(is_cstr);
                    }
                    if let Some(u) = ast::Use::cast(child.clone())
                        && u.use_tree()
                            .is_some_and(|ut| use_tree_binds_value_ident(ut.syntax(), ident))
                    {
                        saw_shadowing_item = true;
                    }
                    if child.kind() == SyntaxKind::FN
                        && ast_utils::child_name_ident(&child).as_deref() == Some(ident)
                    {
                        saw_shadowing_item = true;
                    }
                }
                if saw_shadowing_item {
                    return ConstStaticSearch::Found(false);
                }
            }
            SyntaxKind::MODULE => return ConstStaticSearch::ModuleBarrier,
            _ => {}
        }
    }
    ConstStaticSearch::NotFound
}

fn find_const_or_static_cstr(
    ident: &str,
    site: &SyntaxNode,
    expect: CstrExpect,
    trail: ScopeTrail<'_>,
) -> bool {
    for start in trail.iter_sites(site) {
        match find_const_or_static_cstr_in_tree(ident, start, expect) {
            ConstStaticSearch::Found(yes) => return yes,
            ConstStaticSearch::ModuleBarrier => return false,
            ConstStaticSearch::NotFound => {}
        }
    }
    false
}

fn peel_cstr_iterable_expr(expr: &SyntaxNode) -> SyntaxNode {
    let mut cur = ast_utils::peel_parens(expr);
    loop {
        if cur.kind() == SyntaxKind::REF_EXPR
            && !cur
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::RAW_KW)
            && let Some(inner) = cur.last_child()
        {
            cur = ast_utils::peel_parens(&inner);
            continue;
        }
        if let Some((recv, m, args)) = ast_utils::match_method_call(&cur)
            && args.is_empty()
            && matches!(
                strip_raw_ident(m.text()),
                "iter" | "iter_mut" | "into_iter" | "as_slice"
            )
        {
            cur = ast_utils::peel_parens(&recv);
            continue;
        }
        break;
    }
    cur
}

fn binding_is_cstr_at(
    binding: LexicalBinding,
    ident: &str,
    expect: CstrExpect,
    trail: ScopeTrail<'_>,
    depth: u8,
) -> bool {
    match binding {
        LexicalBinding::LetStmt(ls) => {
            if ls.ty().is_some_and(|ty| type_matches_cstr(&ty, expect)) {
                return true;
            }
            let Some(init) = ls.initializer() else {
                return false;
            };
            if ls
                .pat()
                .is_some_and(|p| pat_binds_ident_inside_err(p.syntax(), ident))
            {
                return false;
            }
            let init_expect = if ls.let_else().is_some() {
                if expect == CstrExpect::IterElem {
                    return false;
                }
                CstrExpect::UnwrappedOptionOrResult
            } else {
                expect
            };
            if init_expect != CstrExpect::IterElem && expr_produces_cstr(init.syntax()) {
                return true;
            }
            let Some(next_depth) = depth.checked_sub(1) else {
                return false;
            };
            looks_like_cstr_expr_at(init.syntax(), ls.syntax(), init_expect, trail, next_depth)
        }
        LexicalBinding::ClosureParam(param) | LexicalBinding::FnParam(param) => {
            param.ty().is_some_and(|ty| type_matches_cstr(&ty, expect))
        }
        LexicalBinding::IfLet(le)
        | LexicalBinding::WhileLet(le)
        | LexicalBinding::MatchGuardLet(le) => {
            if expect == CstrExpect::IterElem {
                return false;
            }
            let Some(pat) = le.pat() else {
                return false;
            };
            if pat_binds_ident_inside_err(pat.syntax(), ident) {
                return false;
            }
            let Some(scrut) = le.expr() else {
                return false;
            };
            let Some(next_depth) = depth.checked_sub(1) else {
                return false;
            };
            looks_like_cstr_expr_at(
                scrut.syntax(),
                le.syntax(),
                CstrExpect::UnwrappedOptionOrResult,
                trail,
                next_depth,
            )
        }
        LexicalBinding::MatchArm(ma) => {
            if expect == CstrExpect::IterElem {
                return false;
            }
            let Some(pat) = ma.pat() else {
                return false;
            };
            if pat_binds_ident_inside_err(pat.syntax(), ident) {
                return false;
            }
            let Some(me) = ma.syntax().ancestors().find_map(ast::MatchExpr::cast) else {
                return false;
            };
            let Some(scrut) = me.expr() else {
                return false;
            };
            let Some(next_depth) = depth.checked_sub(1) else {
                return false;
            };
            looks_like_cstr_expr_at(
                scrut.syntax(),
                me.syntax(),
                CstrExpect::UnwrappedOptionOrResult,
                trail,
                next_depth,
            )
        }
        LexicalBinding::ForPat(fe) => {
            if expect == CstrExpect::IterElem {
                return false;
            }
            let Some(iterable) = fe.iterable() else {
                return false;
            };
            let Some(next_depth) = depth.checked_sub(1) else {
                return false;
            };
            let peeled_iter = peel_cstr_iterable_expr(iterable.syntax());
            looks_like_cstr_expr_at(
                &peeled_iter,
                fe.syntax(),
                CstrExpect::IterElem,
                trail,
                next_depth,
            )
        }
        LexicalBinding::ItemBarrier => false,
    }
}

fn looks_like_cstr_expr_at(
    expr: &SyntaxNode,
    site: &SyntaxNode,
    expect: CstrExpect,
    trail: ScopeTrail<'_>,
    depth: u8,
) -> bool {
    if expect == CstrExpect::IterElem {
        let base = peel_cstr_iterable_expr(expr);
        if let Some(arr) = ast::ArrayExpr::cast(base.clone())
            && arr.exprs().next().is_some()
            && arr.exprs().all(|e| expr_produces_cstr(e.syntax()))
        {
            return true;
        }
        if let Some(ident) = extract_binding_ident_str(&base) {
            return trail
                .find_binding(&ident, site)
                .is_some_and(|(binding, next_trail)| {
                    binding_is_cstr_at(binding, &ident, CstrExpect::IterElem, next_trail, depth)
                });
        }
        if let Some(const_ident) = extract_uppercase_single_path_ident(&base) {
            return find_const_or_static_cstr(&const_ident, site, CstrExpect::IterElem, trail);
        }
        return false;
    }

    let peeled = peel_cstr_expr(expr, depth);
    if peeled.fallback_is_cstr || expr_base_produces_cstr(&peeled.base) {
        return true;
    }
    let next_expect = if peeled.unwrapped {
        CstrExpect::UnwrappedOptionOrResult
    } else {
        expect
    };
    if let Some(ident) = extract_binding_ident_str(&peeled.base) {
        return trail
            .find_binding(&ident, site)
            .is_some_and(|(binding, next_trail)| {
                binding_is_cstr_at(binding, &ident, next_expect, next_trail, depth)
            });
    }
    if let Some(const_ident) = extract_uppercase_single_path_ident(&peeled.base) {
        return find_const_or_static_cstr(&const_ident, site, next_expect, trail);
    }
    false
}

fn looks_like_cstr_receiver(recv: &SyntaxNode, site: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    looks_like_cstr_expr_at(
        recv,
        site,
        CstrExpect::Direct,
        ctx.lexical_scope(site),
        MAX_CSTR_RESOLVE_DEPTH,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DisplayLossyMode {
    OsStrOrPath,
    CStr,
}

fn check_display_lossy_arg(
    n: &SyntaxNode,
    interior: &str,
    interior_start: usize,
    val_range: std::ops::Range<usize>,
    is_display_only: bool,
    mode: DisplayLossyMode,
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
        let reason = match mode {
            DisplayLossyMode::OsStrOrPath => {
                "`OsStr::display()` formats non-Display specifiers (such as `{:?}`) differently from `to_string_lossy()`"
            }
            DisplayLossyMode::CStr => {
                "non-empty format specifiers are conservatively skipped for `CStr::display()` (`{:?}` delegates to `CStr::Debug`, which differs from `to_string_lossy()`)"
            }
        };
        ctx.reject(n, reason);
        return;
    }
    match mode {
        DisplayLossyMode::OsStrOrPath => {
            if looks_like_cstr_receiver(&recv, n, ctx) {
                ctx.reject(
                    n,
                    "`CStr` / `CString` `.display()` requires Rust 1.101 (handled by `cstr-display`)",
                );
                return;
            }
        }
        DisplayLossyMode::CStr => {
            if ctx.supports_std(n) && !looks_like_cstr_receiver(&recv, n, ctx) {
                ctx.reject(
                    n,
                    "receiver is not recognized as `CStr` / `CString` in `std` crate (handled by `os-str-display` for `OsStr`/`Path`)",
                );
                return;
            }
        }
    }
    let Some(base) = interior_start.checked_add(val_s) else {
        return;
    };
    let Some(span_start) = base.checked_add(usize::from(peeled.text_range().start())) else {
        return;
    };
    let Some(span_end) = base.checked_add(usize::from(peeled.text_range().end())) else {
        return;
    };
    if ctx.tree_text.get(span_start..span_end) != Some(peeled.text().to_string().as_str()) {
        return;
    }
    let (Ok(start_u32), Ok(end_u32)) = (u32::try_from(span_start), u32::try_from(span_end)) else {
        return;
    };
    let peeled_recv = ast_utils::peel_parens(&recv);
    let recv_hole = base
        .checked_add(usize::from(peeled_recv.text_range().start()))
        .zip(base.checked_add(usize::from(peeled_recv.text_range().end())))
        .and_then(|(rs, re)| u32::try_from(rs).ok().zip(u32::try_from(re).ok()))
        .map(|(rs, re)| TextRange::new(rs.into(), re.into()));
    let repl = format!("{}.display()", sugg::recv(&recv));
    let eb = ctx
        .emit(TextRange::new(start_u32.into(), end_u32.into()), Some(repl))
        .verified_by(VerifiedBy::Build);
    if let Some(hole) = recv_hole {
        eb.preserved_holes(vec![hole]);
    }
}

fn check_display_lossy_macro(n: &SyntaxNode, ctx: &mut RuleCtx<'_>, mode: DisplayLossyMode) {
    if mode == DisplayLossyMode::OsStrOrPath && !ctx.supports_std(n) {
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
        check_display_lossy_arg(
            n,
            interior,
            interior_start,
            val_s..val_e,
            is_display_only,
            mode,
            ctx,
        );
    }
}

fn check_os_str_display(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    check_display_lossy_macro(n, ctx, DisplayLossyMode::OsStrOrPath);
}

fn check_cstr_display(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    check_display_lossy_macro(n, ctx, DisplayLossyMode::CStr);
}

const DEBUG_BUILDER_WITH: RuleSpec = RuleSpec {
    id: "debug-builder-with",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["from_fn"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "field",
                shape: MethodShape {
                    arg_counts: (1 << 1) | (1 << 2),
                    recv: RecvShape::Any,
                    arg0: Arg0Shape::Any,
                },
            },
            MethodDispatch {
                name: "entry",
                shape: MethodShape::args(1),
            },
            MethodDispatch {
                name: "key",
                shape: MethodShape::args(1),
            },
            MethodDispatch {
                name: "value",
                shape: MethodShape::args(1),
            },
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_debug_builder_with,
};

fn check_debug_builder_with(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(mc) = ast::MethodCallExpr::cast(n.clone()) else {
        return;
    };
    if mc.receiver().is_none() {
        return;
    }
    let Some(name_ref) = mc.name_ref() else {
        return;
    };
    let Some(m_tok) = name_ref.ident_token() else {
        return;
    };
    let Some(arg_list) = mc.arg_list() else {
        return;
    };
    let args: Vec<SyntaxNode> = arg_list.args().map(|a| a.syntax().clone()).collect();
    let (target_method, name_arg, val_arg) = match (strip_raw_ident(m_tok.text()), args.as_slice())
    {
        ("field", [name_arg, val_arg]) => ("field_with", Some(name_arg), val_arg),
        ("field", [val_arg]) => ("field_with", None, val_arg),
        ("entry", [val_arg]) => ("entry_with", None, val_arg),
        ("key", [val_arg]) => ("key_with", None, val_arg),
        ("value", [val_arg]) => ("value_with", None, val_arg),
        _ => return,
    };

    let val_peeled = ast_utils::peel_parens(val_arg);
    if val_peeled.kind() != SyntaxKind::REF_EXPR {
        return;
    }
    let is_mut_or_raw_ref = val_peeled.children_with_tokens().any(|e| {
        matches!(
            e.kind(),
            SyntaxKind::MUT_KW | SyntaxKind::RAW_KW | SyntaxKind::CONST_KW
        )
    });
    let Some(ref_inner) = val_peeled.last_child() else {
        return;
    };
    let Some((callee, call_args)) = ast_utils::match_call(&ref_inner) else {
        return;
    };
    let [cb] = call_args.as_slice() else {
        return;
    };
    let callee_peeled = ast_utils::peel_parens(&callee);
    let Some((path, seg, leaf)) = ast_utils::match_path_expr_leaf(&callee_peeled) else {
        return;
    };
    let res = ctx.resolves_to(&callee_peeled, &["core::fmt::from_fn", "std::fmt::from_fn"]);
    if res == Tri::No {
        return;
    }
    if path.qualifier().is_none()
        && seg
            .syntax()
            .first_token()
            .is_none_or(|t| t.kind() != SyntaxKind::COLON2)
        && ctx.is_shadowed_by_local_value(strip_raw_ident(leaf.text()), &callee_peeled)
    {
        ctx.reject(n, "local value shadows `fmt::from_fn`");
        return;
    }
    if is_mut_or_raw_ref {
        ctx.reject(
            n,
            "only shared `&fmt::from_fn(...)` references are rewritten to `*_with(...)`",
        );
        return;
    }
    if mc.generic_arg_list().is_some() {
        ctx.reject(
            n,
            "turbofish generic arguments on debug builder method cannot be preserved on `*_with`",
        );
        return;
    }
    if seg.generic_arg_list().is_some() {
        ctx.reject(
            n,
            "turbofish generic arguments on `fmt::from_fn::<...>` cannot be transferred to `*_with`",
        );
        return;
    }

    let span = TextRange::new(
        name_ref.syntax().text_range().start(),
        arg_list.syntax().text_range().end(),
    );
    let target_indent = ctx.line_indent_at(usize::from(span.start()));
    let cb_rendered = sugg::reindent_node(cb, target_indent, ctx);
    let close = if sugg::ends_with_line_comment(&cb_rendered) {
        "\n)"
    } else {
        ")"
    };
    let (repl, holes) = match name_arg {
        Some(name_arg) => {
            let name_rendered = sugg::reindent_node(name_arg, target_indent, ctx);
            (
                format!("{target_method}({name_rendered}, {cb_rendered}{close}"),
                vec![name_arg.text_range(), cb.text_range()],
            )
        }
        None => (
            format!("{target_method}({cb_rendered}{close}"),
            vec![cb.text_range()],
        ),
    };
    ctx.emit(span, Some(repl))
        .preserved_holes(holes)
        .track_removed_import(&callee_peeled)
        .downgrade_on_unknown(res, "core::fmt::from_fn")
        .verified_by(VerifiedBy::Build);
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
            green_masks::IF_LET_WITH_ELSE_BLOCK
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
        assert_eq!(OS_STR_DISPLAY.dispatch.macros, FMT_TO_STRING_LOSSY_MACROS);
        assert_eq!(CSTR_DISPLAY.dispatch.macros, FMT_TO_STRING_LOSSY_MACROS);
        assert_eq!(
            DEBUG_BUILDER_WITH
                .dispatch
                .methods
                .iter()
                .map(|m| m.name)
                .collect::<Vec<_>>(),
            vec!["field", "entry", "key", "value"]
        );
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

    #[test]
    fn cstr_display_and_os_str_display_do_not_overlap_in_std() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let src = r#"
use std::ffi::{CStr, CString, OsStr};

pub fn both(os: &OsStr, c: &CStr, cs: CString) -> (String, String, String, String) {
    let a = format!("{}", os.to_string_lossy());
    let b = format!("{}", c.to_string_lossy());
    let d = format!("{}", c"hello".to_string_lossy());
    let e = format!("{}", cs.as_c_str().to_string_lossy());
    (a, b, d, e)
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let os_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "os-str-display")
            .collect();
        let cstr_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "cstr-display")
            .collect();

        assert_eq!(os_hits.len(), 1, "expected 1 os-str-display: {os_hits:#?}");
        assert_eq!(
            os_hits[0].suggested_replacement.as_deref(),
            Some("os.display()")
        );
        assert_eq!(
            cstr_hits.len(),
            3,
            "expected 3 cstr-display hits: {cstr_hits:#?}"
        );
        let cstr_repls: Vec<Option<&str>> = cstr_hits
            .iter()
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            cstr_repls,
            vec![
                Some("c.display()"),
                Some("c\"hello\".display()"),
                Some("cs.as_c_str().display()"),
            ]
        );
        for o in &os_hits {
            for c in &cstr_hits {
                assert!(
                    o.byte_range.end <= c.byte_range.start
                        || c.byte_range.end <= o.byte_range.start,
                    "os-str-display and cstr-display spans must never overlap: {o:?} vs {c:?}"
                );
            }
        }
    }

    #[test]
    fn cstr_display_runs_in_no_std_and_skips_os_str_display() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        fc.env_tier = crate::context::EnvTier::NoStd { alloc: true };
        let src = r#"
#![no_std]
extern crate alloc;

pub fn fmt_unknown(val: &CustomWrapper) -> alloc::string::String {
    alloc::format!("{}", val.to_string_lossy())
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(
            !out.findings.iter().any(|f| f.rule_id == "os-str-display"),
            "os-str-display must not emit in #![no_std]: {:?}",
            out.findings
        );
        let cstr_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "cstr-display")
            .collect();
        assert_eq!(
            cstr_hits.len(),
            1,
            "expected cstr-display in #![no_std]: {cstr_hits:#?}"
        );
        assert_eq!(
            cstr_hits[0].suggested_replacement.as_deref(),
            Some("val.display()")
        );
    }

    #[test]
    fn msrv_1_100_suppresses_cstr_display_and_debug_builder_with() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let src = r#"
use core::ffi::CStr;
use core::fmt::{self, from_fn};
use std::ffi::OsStr;

pub fn f(c: &CStr, os: &OsStr, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
    let _ = format!("{} {}", c.to_string_lossy(), os.to_string_lossy());
    fmt.debug_map()
        .key(&from_fn(|f| f.write_str("k")))
        .value(&fmt::from_fn(|f| f.write_str("v")))
        .finish()
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(
            !out.findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "cstr-display" | "debug-builder-with")),
            "1.101 rules must be suppressed at MSRV 1.100: {:?}",
            out.findings
        );
        let os_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "os-str-display")
            .collect();
        assert_eq!(
            os_hits.len(),
            1,
            "os-str-display must still emit only for os at MSRV 1.100: {os_hits:#?}"
        );
        assert_eq!(
            os_hits[0].suggested_replacement.as_deref(),
            Some("os.display()")
        );
    }

    #[test]
    fn debug_builder_with_tracks_collective_unused_imports() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let all_removed = r#"
use core::fmt::{self, from_fn};

pub fn both(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_map()
        .key(&from_fn(|f| f.write_str("k")))
        .value(&from_fn(|f| f.write_str("v")))
        .finish()
}
"#;
        let out_all = scan_file_default(all_removed, &fc, &cat.ast_rules);
        let hits_all: Vec<_> = out_all
            .findings
            .iter()
            .filter(|f| f.rule_id == "debug-builder-with")
            .collect();
        assert_eq!(hits_all.len(), 2, "expected 2 hits: {hits_all:#?}");
        for hit in hits_all {
            assert!(
                hit.check_condition
                    .as_deref()
                    .is_some_and(|c| c.contains("imported `from_fn` unused")),
                "expected collective unused import note for `from_fn`: {hit:?}"
            );
        }

        let import_kept = r#"
use core::fmt::{self, from_fn};

pub fn kept(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let _ = from_fn(|f| f.write_str("still_used"));
    f.debug_tuple("T")
        .field(&from_fn(|f| f.write_str("x")))
        .finish()
}
"#;
        let out_kept = scan_file_default(import_kept, &fc, &cat.ast_rules);
        let hit_kept = out_kept
            .findings
            .iter()
            .find(|f| f.rule_id == "debug-builder-with")
            .expect("expected debug-builder-with finding");
        assert!(
            !hit_kept
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `from_fn` unused")),
            "must not warn about unused `from_fn` when still referenced: {hit_kept:?}"
        );
    }

    #[test]
    fn debug_builder_with_chained_calls_have_disjoint_spans_and_fix_in_one_pass() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let src = concat!(
            "use core::fmt;\n",
            "pub fn f(f: &mut fmt::Formatter<'_>) -> fmt::Result {\n",
            "    f.debug_map().key(&fmt::from_fn(|f| f.write_str(\"k\"))).value(&fmt::from_fn(|f| f.write_str(\"v\"))).finish()\n",
            "}\n",
        );
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "debug-builder-with")
            .collect();
        assert_eq!(hits.len(), 2, "expected 2 chained hits: {hits:#?}");
        assert!(
            hits[0].byte_range.end < hits[1].byte_range.start,
            "chained spans must be strictly disjoint: {:?} vs {:?}",
            hits[0].byte_range,
            hits[1].byte_range
        );

        let mut fixed = src.to_string();
        for hit in hits.iter().rev() {
            let repl = hit
                .suggested_replacement
                .as_deref()
                .expect("replacement expected");
            fixed.replace_range(hit.byte_range.clone(), repl);
        }
        let expected = concat!(
            "use core::fmt;\n",
            "pub fn f(f: &mut fmt::Formatter<'_>) -> fmt::Result {\n",
            "    f.debug_map().key_with(|f| f.write_str(\"k\")).value_with(|f| f.write_str(\"v\")).finish()\n",
            "}\n",
        );
        assert_eq!(fixed, expected);

        let rescan = scan_file_default(&fixed, &fc, &cat.ast_rules);
        assert!(
            !rescan
                .findings
                .iter()
                .any(|f| f.rule_id == "debug-builder-with"),
            "fixed chained code must rescan cleanly: {:?}",
            rescan.findings
        );
    }

    #[test]
    fn os_str_display_why_reject_references_cstr_display_and_const_skips_debug_builder_with() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let os_rule = cat
            .ast_rules
            .iter()
            .find(|r| r.meta.id == "os-str-display")
            .expect("os-str-display rule");
        let src = "use core::ffi::CStr;\npub fn f(c: &CStr) -> String {\n    format!(\"{}\", c.to_string_lossy())\n}\n";
        let (parsed, sum) = crate::syntax_adapter::parse_source_file_with_summary(
            src,
            RustEdition::Edition2024,
            false,
            crate::rules::filter_ident_table(),
        );
        let li = crate::syntax_adapter::LineIndex::new(src);
        let line_range = li.line_content_range(src, 3).expect("line 3 range");
        let trace = crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
            root: &parsed.root,
            bom: crate::syntax_adapter::Utf8BomText::new(src),
            raw_text: src,
            line_index: &li,
            line_range: Some(&line_range),
            fenced_doc_spans: &sum.fenced_doc_spans,
            file_ctx: &fc,
            rule: os_rule,
            parent_loader: &(),
        });
        assert!(
            trace.rejects.iter().any(|(_, msg)| {
                msg == "`CStr` / `CString` `.display()` requires Rust 1.101 (handled by `cstr-display`)"
            }),
            "expected os-str-display why reject referencing cstr-display: {:?}",
            trace.rejects
        );

        let const_src = r#"
use core::fmt;
const fn bad(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("T").field(&fmt::from_fn(|f| f.write_str("a"))).finish()
}
"#;
        let const_out = scan_file_default(const_src, &fc, &cat.ast_rules);
        assert!(
            !const_out
                .findings
                .iter()
                .any(|f| f.rule_id == "debug-builder-with"),
            "debug-builder-with must not emit inside const fn: {:?}",
            const_out.findings
        );
    }

    #[test]
    fn cstr_display_handles_transparent_ref_clone_and_nested_macro_without_os_str_overlap() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let src = r#"
use core::ffi::CStr;

pub fn check(c: &CStr) {
    let _a = format!("{}", (&c).to_string_lossy());
    let _b = format!("{}", c.clone().to_string_lossy());
    assert_eq!(format!("{}", c.to_string_lossy()), "ok");
}
"#;
        let fc_101 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let out_101 = scan_file_default(src, &fc_101, &cat.ast_rules);
        let cstr_hits: Vec<Option<&str>> = out_101
            .findings
            .iter()
            .filter(|f| f.rule_id == "cstr-display")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            cstr_hits,
            vec![
                Some("(&c).display()"),
                Some("c.clone().display()"),
                Some("c.display()"),
            ],
            "expected all three cstr-display hits at MSRV 1.101: {:?}",
            out_101.findings
        );
        assert!(
            !out_101
                .findings
                .iter()
                .any(|f| f.rule_id == "os-str-display"),
            "os-str-display must not fire on transparent CStr receivers in std: {:?}",
            out_101.findings
        );

        let fc_100 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let out_100 = scan_file_default(src, &fc_100, &cat.ast_rules);
        assert!(
            !out_100
                .findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "cstr-display" | "os-str-display")),
            "neither cstr-display nor os-str-display may fire at MSRV 1.100: {:?}",
            out_100.findings
        );
    }

    #[test]
    fn debug_builder_with_skips_builder_method_turbofish() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let src = r#"
use core::fmt;

pub fn check(builder: &mut fmt::DebugStruct<'_, '_>) {
    builder.field::<()>("a", &fmt::from_fn(|f| f.write_str("a")));
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(
            !out.findings
                .iter()
                .any(|f| f.rule_id == "debug-builder-with"),
            "builder method turbofish must not fire debug-builder-with: {:?}",
            out.findings
        );
    }

    #[test]
    fn cstr_display_respects_nested_macro_intermediate_hosts() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc_100 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let fc_101 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let nested_inner_cstr = r#"
use core::ffi::CStr;

pub fn check() {
    let _ = vec![{
        let c: &CStr = c"ok";
        assert_eq!(format!("{}", c.to_string_lossy()), "ok");
    }];
}
"#;
        let out_100 = scan_file_default(nested_inner_cstr, &fc_100, &cat.ast_rules);
        assert!(
            !out_100
                .findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "cstr-display" | "os-str-display")),
            "nested fragment CStr must suppress os-str-display at MSRV 1.100: {:?}",
            out_100.findings
        );
        let out_101 = scan_file_default(nested_inner_cstr, &fc_101, &cat.ast_rules);
        let hits_101: Vec<(&str, Option<&str>)> = out_101
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "cstr-display" | "os-str-display"))
            .map(|f| (f.rule_id.as_str(), f.suggested_replacement.as_deref()))
            .collect();
        assert_eq!(
            hits_101,
            vec![("cstr-display", Some("c.display()"))],
            "nested fragment CStr must emit cstr-display only at MSRV 1.101: {:?}",
            out_101.findings
        );

        let nested_shadow_os = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn check(c: &CStr, os: &OsStr) {
    let _ = c;
    let _ = vec![{
        let c: &OsStr = os;
        assert_eq!(format!("{}", c.to_string_lossy()), "ok");
    }];
}
"#;
        for (msrv_label, fc) in [("1.100", &fc_100), ("1.101", &fc_101)] {
            let out = scan_file_default(nested_shadow_os, fc, &cat.ast_rules);
            let hits: Vec<(&str, Option<&str>)> = out
                .findings
                .iter()
                .filter(|f| matches!(f.rule_id.as_str(), "cstr-display" | "os-str-display"))
                .map(|f| (f.rule_id.as_str(), f.suggested_replacement.as_deref()))
                .collect();
            assert_eq!(
                hits,
                vec![("os-str-display", Some("c.display()"))],
                "nested fragment OsStr shadow must emit os-str-display only at MSRV {msrv_label}: {:?}",
                out.findings
            );
        }

        let nested_closure_capture = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer_closure(c: &CStr) {
    let _ = vec![|other: &OsStr| {
        let _ = other;
        assert_eq!(format!("{}", c.to_string_lossy()), "ok");
    }];
}
"#;
        let cl_out_101 = scan_file_default(nested_closure_capture, &fc_101, &cat.ast_rules);
        let cl_hits_101: Vec<(&str, Option<&str>)> = cl_out_101
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "cstr-display" | "os-str-display"))
            .map(|f| (f.rule_id.as_str(), f.suggested_replacement.as_deref()))
            .collect();
        assert_eq!(
            cl_hits_101,
            vec![("cstr-display", Some("c.display()"))],
            "closure with unrelated param must still inherit outer CStr param: {:?}",
            cl_out_101.findings
        );
    }

    #[test]
    fn cstr_display_stops_at_inner_fn_boundaries() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc_100 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let fc_101 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let inner_fn_isolation = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

fn get_os() -> &'static OsStr {
    OsStr::new("ok")
}

pub fn outer(c: &CStr) {
    let _ = c;
    fn inner_param(c: &OsStr) {
        let _ = format!("{}", c.to_string_lossy());
    }
    fn inner_untyped_let() {
        let c = get_os();
        let _ = format!("{}", c.to_string_lossy());
    }
    let _ = vec![{
        fn inner_fragment_item() {
            let _ = format!("{}", c.to_string_lossy());
        }
    }];
    let _ = vec![{
        fn inner_nested_fragment_item() {
            assert_eq!(format!("{}", c.to_string_lossy()), "ok");
        }
    }];
    let _ = (inner_param, inner_untyped_let);
}
"#;
        for (msrv_label, fc) in [("1.100", &fc_100), ("1.101", &fc_101)] {
            let out = scan_file_default(inner_fn_isolation, fc, &cat.ast_rules);
            let hits: Vec<(&str, Option<&str>)> = out
                .findings
                .iter()
                .filter(|f| matches!(f.rule_id.as_str(), "cstr-display" | "os-str-display"))
                .map(|f| (f.rule_id.as_str(), f.suggested_replacement.as_deref()))
                .collect();
            assert_eq!(
                hits,
                vec![
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                ],
                "inner fn items must not inherit outer fn CStr param at MSRV {msrv_label}: {:?}",
                out.findings
            );
        }
    }

    fn assert_display_lossy_hits(
        cat: &CatalogBundle,
        src: &str,
        minor: u32,
        expected: &[(&str, Option<&str>)],
        context: &str,
    ) {
        let fc = FileContext::default_for_tests(
            RustMinorVersion::new(1, minor),
            RustEdition::Edition2024,
        );
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let actual: Vec<(&str, Option<&str>)> = out
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "cstr-display" | "os-str-display"))
            .map(|f| (f.rule_id.as_str(), f.suggested_replacement.as_deref()))
            .collect();
        assert_eq!(
            actual, expected,
            "{context} (MSRV 1.{minor}): {:?}",
            out.findings
        );
    }

    #[test]
    fn cstr_display_peels_try_unsafe_block_unwrap_expect_and_clone_initializers() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let src = r#"
use std::ffi::{CStr, CString, NulError};

pub fn check(p: *const std::ffi::c_char) -> Result<(), NulError> {
    let a = CString::new("a")?;
    let _ = format!("{}", a.to_string_lossy());
    let b = unsafe { CStr::from_ptr(p) };
    let _ = format!("{}", b.to_string_lossy());
    let c = CString::new("b").unwrap();
    let _ = format!("{}", c.to_string_lossy());
    let d = CString::new("c").expect("ok");
    let _ = format!("{}", d.to_string_lossy());
    let e = c"d".clone();
    let _ = format!("{}", e.to_string_lossy());
    let f = CString::new("f")?.clone();
    let _ = format!("{}", f.to_string_lossy());
    Ok(())
}
"#;
        assert_display_lossy_hits(
            cat,
            src,
            101,
            &[
                ("cstr-display", Some("a.display()")),
                ("cstr-display", Some("b.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("d.display()")),
                ("cstr-display", Some("e.display()")),
                ("cstr-display", Some("f.display()")),
            ],
            "expected cstr-display on all peeled CStr/CString initializers",
        );
        assert_display_lossy_hits(
            cat,
            src,
            100,
            &[],
            "neither cstr-display nor os-str-display may fire",
        );
    }

    #[test]
    fn cstr_display_handles_self_shadowing_let_and_typed_opaque_initializer() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let shadow_format = r#"
use core::ffi::CStr;

pub fn shadow_format(c: &CStr) -> String {
    let c = format!("{}", c.to_string_lossy());
    c
}
"#;
        assert_display_lossy_hits(
            cat,
            shadow_format,
            101,
            &[("cstr-display", Some("c.display()"))],
            "self-shadowing `let c = format!(...)` must resolve RHS `c` to outer `&CStr`",
        );
        assert_display_lossy_hits(
            cat,
            shadow_format,
            100,
            &[],
            "self-shadowing `let c = format!(...)` must emit nothing",
        );

        let shadow_to_cstr = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn shadow_to_cstr(c: &OsStr) -> &'static CStr {
    let c: &CStr = {
        let _ = format!("{}", c.to_string_lossy());
        c"ok"
    };
    c
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                shadow_to_cstr,
                minor,
                &[("os-str-display", Some("c.display()"))],
                "self-shadowing `let c: &CStr = { ... }` must resolve RHS `c` to outer `&OsStr`",
            );
        }

        let let_else_shadow = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn let_else_shadow(c: &CStr, os_opt: Option<&OsStr>) {
    let Some(c) = os_opt else {
        let _ = format!("{}", c.to_string_lossy());
        return;
    };
    let _ = format!("{}", c.to_string_lossy());
}
"#;
        assert_display_lossy_hits(
            cat,
            let_else_shadow,
            100,
            &[("os-str-display", Some("c.display()"))],
            "`let ... else` must keep outer `&CStr` inside `else` and shadow after",
        );
        assert_display_lossy_hits(
            cat,
            let_else_shadow,
            101,
            &[
                ("cstr-display", Some("c.display()")),
                ("os-str-display", Some("c.display()")),
            ],
            "`let ... else` must emit cstr-display in `else` and os-str-display after",
        );

        let typed_opaque_adjacent = r#"
use core::ffi::CStr;

pub fn typed_opaque(get_c: fn() -> &'static CStr) -> String {
    let c: &CStr = get_c();format!("{}", c.to_string_lossy())
}
"#;
        assert_display_lossy_hits(
            cat,
            typed_opaque_adjacent,
            101,
            &[("cstr-display", Some("c.display()"))],
            "typed `let c: &CStr = get_c();format!(...)` must resolve `c` via `ls.ty()` at exact statement end boundary",
        );
        assert_display_lossy_hits(
            cat,
            typed_opaque_adjacent,
            100,
            &[],
            "typed `let c: &CStr = get_c();format!(...)` must emit nothing",
        );

        let same_block_shadow = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn same_block_shadow(get_c: fn() -> &'static CStr, os: &OsStr) {
    let c: &CStr = get_c();
    let _ = c;
    let c: &OsStr = os;
    let _ = format!("{}", c.to_string_lossy());
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                same_block_shadow,
                minor,
                &[("os-str-display", Some("c.display()"))],
                "later same-block `let c: &OsStr` must win over earlier `let c: &CStr`",
            );
        }
    }

    #[test]
    fn cstr_display_handles_closure_parameter_annotations_and_shadowing() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let closure_cstr = r#"
use core::ffi::CStr;

pub fn closure_cstr() {
    let _f = |c: &CStr| format!("{}", c.to_string_lossy());
}
"#;
        assert_display_lossy_hits(
            cat,
            closure_cstr,
            101,
            &[("cstr-display", Some("c.display()"))],
            "typed `&CStr` closure param must emit cstr-display",
        );
        assert_display_lossy_hits(
            cat,
            closure_cstr,
            100,
            &[],
            "typed `&CStr` closure param must emit nothing",
        );

        let closure_shadows = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer(c: &CStr) {
    let _ = c;
    let _typed = |c: &OsStr| format!("{}", c.to_string_lossy());
    let _untyped = |c| format!("{}", c.to_string_lossy());
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                closure_shadows,
                minor,
                &[
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                ],
                "typed non-CStr and untyped closure params must shadow outer `&CStr`",
            );
        }
    }

    #[test]
    fn cstr_display_resolves_three_layer_nested_macro_shadowing_innermost_first() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let outer_cstr_inner_os = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn check(get_c: fn() -> &'static CStr, os: &OsStr) {
    let _ = vec![{
        let c: &CStr = get_c();
        let _ = c;
        dbg!({
            let c: &OsStr = os;
            assert_eq!(format!("{}", c.to_string_lossy()), "ok");
        });
    }];
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                outer_cstr_inner_os,
                minor,
                &[("os-str-display", Some("c.display()"))],
                "3-layer inner `&OsStr` must override outer `&CStr`",
            );
        }

        let outer_os_inner_cstr = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn check(get_c: fn() -> &'static CStr, os: &OsStr) {
    let _ = vec![{
        let c: &OsStr = os;
        let _ = c;
        dbg!({
            let c: &CStr = get_c();
            assert_eq!(format!("{}", c.to_string_lossy()), "ok");
        });
    }];
}
"#;
        assert_display_lossy_hits(
            cat,
            outer_os_inner_cstr,
            100,
            &[],
            "3-layer inner `&CStr` must suppress os-str-display",
        );
        assert_display_lossy_hits(
            cat,
            outer_os_inner_cstr,
            101,
            &[("cstr-display", Some("c.display()"))],
            "3-layer inner `&CStr` must override outer `&OsStr`",
        );
    }

    #[test]
    fn cstr_display_respects_pattern_binding_shadows_and_non_shadowed_positions() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let shadowed = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer<'a>(
    c: &CStr,
    os_opt: Option<&'a OsStr>,
    os_slice: &[&'a OsStr],
    mut iter: impl Iterator<Item = &'a OsStr>,
) {
    let _ = c;
    if let Some(c) = os_opt {
        let _ = format!("{}", c.to_string_lossy());
    }
    while let Some(c) = iter.next() {
        let _ = format!("{}", c.to_string_lossy());
    }
    for c in os_slice {
        let _ = format!("{}", c.to_string_lossy());
    }
    match os_opt {
        Some(c) => {
            let _ = format!("{}", c.to_string_lossy());
        }
        None => {}
    }
    match os_opt {
        Some(c) if !format!("{}", c.to_string_lossy()).is_empty() => {}
        _ => {}
    }
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                shadowed,
                minor,
                &[
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                ],
                "if-let/while-let/for/match/match-guard pattern bindings must shadow outer `&CStr`",
            );
        }

        let non_shadowed = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer<'a>(
    c: &CStr,
    os_opt: Option<&'a OsStr>,
    os_slice: &[&'a OsStr],
    mut iter: impl Iterator<Item = &'a OsStr>,
) {
    for c in format!("{}", c.to_string_lossy()).bytes() {
        let _ = c;
    }
    for other in os_slice {
        let _ = (other, format!("{}", c.to_string_lossy()));
    }
    if let Some(c) = os_opt {
        let _ = c;
    } else {
        let _ = format!("{}", c.to_string_lossy());
    }
    if let Some(other) = os_opt {
        let _ = (other, format!("{}", c.to_string_lossy()));
    }
    while let Some(c) = Some(format!("{}", c.to_string_lossy())) {
        let _ = c;
        break;
    }
    while let Some(other) = iter.next() {
        let _ = (other, format!("{}", c.to_string_lossy()));
    }
    match os_opt {
        Some(other) => {
            let _ = (other, format!("{}", c.to_string_lossy()));
        }
        None => {}
    }
    match (os_opt, 0) {
        (c, pat_macro!(format!("{}", c.to_string_lossy()))) => {
            let _ = c;
        }
        _ => {}
    }
}
"#;
        assert_display_lossy_hits(
            cat,
            non_shadowed,
            100,
            &[],
            "non-shadowed positions must keep outer `&CStr` and emit nothing",
        );
        assert_display_lossy_hits(
            cat,
            non_shadowed,
            101,
            &[
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
            ],
            "non-shadowed positions must inherit outer `&CStr` and emit cstr-display",
        );
    }

    #[test]
    fn cstr_display_stops_at_module_static_and_const_item_barriers() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let barriers = r#"
use core::ffi::CStr;

top_macro!(format!("{}", os.to_string_lossy()));

pub fn outer(c: &CStr) {
    let _ = c;
    const K: fn() -> String = || format!("{}", c.to_string_lossy());
    static S: fn() -> String = || format!("{}", c.to_string_lossy());
    mod inner {
        item_macro!(format!("{}", c.to_string_lossy()));
    }
    let _ = (K, S);
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                barriers,
                minor,
                &[
                    ("os-str-display", Some("os.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                ],
                "top-level macro and const/static/mod item barriers must not resolve as CStr",
            );
        }

        let inner_cstr_inside_barrier = r#"
use core::ffi::CStr;

pub fn outer(c: &CStr) {
    let _ = c;
    static S: fn() -> String = || {
        let c = c"ok";
        format!("{}", c.to_string_lossy())
    };
    let _ = S;
}
"#;
        assert_display_lossy_hits(
            cat,
            inner_cstr_inside_barrier,
            100,
            &[],
            "local CStr binding inside static barrier must emit nothing",
        );
        assert_display_lossy_hits(
            cat,
            inner_cstr_inside_barrier,
            101,
            &[("cstr-display", Some("c.display()"))],
            "local CStr binding inside static barrier must emit cstr-display",
        );
    }

    #[test]
    fn cstr_display_ignores_nested_if_let_inside_if_and_while_conditions() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let src = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer<'a>(
    c: &CStr,
    os_opt: Option<&'a OsStr>,
    mut iter: impl Iterator<Item = &'a OsStr>,
) {
    if (|| {
        if let Some(c) = os_opt {
            !c.is_empty()
        } else {
            true
        }
    })() {
        let _ = format!("{}", c.to_string_lossy());
    }
    if {
        if let Some(c) = os_opt {
            !c.is_empty()
        } else {
            true
        }
    } {
        let _ = format!("{}", c.to_string_lossy());
    }
    while (|| {
        if let Some(c) = iter.next() {
            !c.is_empty()
        } else {
            false
        }
    })() {
        let _ = format!("{}", c.to_string_lossy());
        break;
    }
    while {
        if let Some(c) = iter.next() {
            !c.is_empty()
        } else {
            false
        }
    } {
        let _ = format!("{}", c.to_string_lossy());
        break;
    }
}
"#;
        assert_display_lossy_hits(
            cat,
            src,
            100,
            &[],
            "nested if-let inside closure/block in if/while condition must keep outer `&CStr` and emit nothing",
        );
        assert_display_lossy_hits(
            cat,
            src,
            101,
            &[
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
            ],
            "nested if-let inside closure/block in if/while condition must keep outer `&CStr`",
        );
    }

    #[test]
    fn cstr_display_handles_edition_2024_let_chains_and_low_prec_rhs() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let chained_shadow = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn chained_shadow<'a>(
    c: &CStr,
    os_opt: Option<&'a OsStr>,
    mut iter: impl Iterator<Item = &'a OsStr>,
) {
    let _ = c;
    if let Some(c) = os_opt && !format!("{}", c.to_string_lossy()).is_empty() {
        let _ = c;
    }
    while let Some(c) = iter.next() && !format!("{}", c.to_string_lossy()).is_empty() {
        let _ = c;
        break;
    }
    if let Some(c) = os_opt && let Some(_len) = Some(format!("{}", c.to_string_lossy()).len()) {
        let _ = c;
    }
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                chained_shadow,
                minor,
                &[
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                ],
                "later conjuncts in if/while let_chains must see shadowed binding",
            );
        }

        let chained_unshadowed = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn chained_unshadowed<'a>(
    c: &CStr,
    os_opt: Option<&'a OsStr>,
    mut iter: impl Iterator<Item = &'a OsStr>,
) {
    if !format!("{}", c.to_string_lossy()).is_empty() && let Some(c) = os_opt {
        let _ = c;
    }
    if let Some(c) = Some(format!("{}", c.to_string_lossy())) && true {
        let _ = c;
    }
    while !format!("{}", c.to_string_lossy()).is_empty() && let Some(c) = iter.next() {
        let _ = c;
        break;
    }
    while let Some(c) = Some(format!("{}", c.to_string_lossy())) && true {
        let _ = c;
        break;
    }
}
"#;
        assert_display_lossy_hits(
            cat,
            chained_unshadowed,
            100,
            &[],
            "earlier conjunct and own scrutinee in let_chains must keep outer `&CStr`",
        );
        assert_display_lossy_hits(
            cat,
            chained_unshadowed,
            101,
            &[
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
            ],
            "earlier conjunct and own scrutinee in let_chains must keep outer `&CStr`",
        );

        let low_prec_rhs = r#"
use core::ffi::CStr;

pub fn low_prec_let_rhs(c: &CStr, flag: bool, other: bool) {
    if let c = 0..10 {
        let _ = format!("{}", c.to_string_lossy());
    }
    if let c = flag || other {
        let _ = format!("{}", c.to_string_lossy());
    }
    if let c = 0..format!("{}", c.to_string_lossy()).len() {
        let _ = c;
    }
}
"#;
        assert_display_lossy_hits(
            cat,
            low_prec_rhs,
            100,
            &[
                ("os-str-display", Some("c.display()")),
                ("os-str-display", Some("c.display()")),
            ],
            "low-precedence let RHS must shadow in body while preserving outer `&CStr` in RHS",
        );
        assert_display_lossy_hits(
            cat,
            low_prec_rhs,
            101,
            &[
                ("os-str-display", Some("c.display()")),
                ("os-str-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
            ],
            "low-precedence let RHS must shadow in body while preserving outer `&CStr` in RHS",
        );
    }

    #[test]
    fn from_utf8_lossy_owned_respects_let_chains_and_shadowing() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let borrowed_in_chain = r#"
pub fn outer(v: Vec<u8>, slice: &[Vec<u8>]) {
    if let Some(v) = slice.first() && !String::from_utf8_lossy(&v).into_owned().is_empty() {}
    while let Some(v) = slice.first() && !String::from_utf8_lossy(&v).into_owned().is_empty() {
        break;
    }
}
"#;
        let out_chain = scan_file_default(borrowed_in_chain, &fc, &cat.ast_rules);
        assert!(
            !out_chain
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "borrowed let_chain binding must not trigger from-utf8-lossy-owned in later conjunct: {:?}",
            out_chain.findings
        );
        let lossy_rule = cat
            .ast_rules
            .iter()
            .find(|r| r.meta.id == "from-utf8-lossy-owned")
            .expect("from-utf8-lossy-owned rule");
        let (parsed_chain, sum_chain) = crate::syntax_adapter::parse_source_file_with_summary(
            borrowed_in_chain,
            RustEdition::Edition2024,
            false,
            crate::rules::filter_ident_table(),
        );
        let li_chain = crate::syntax_adapter::LineIndex::new(borrowed_in_chain);
        for (line_no, expected_kind) in [(3, "`if let` binding"), (4, "`while let` binding")] {
            let line_range = li_chain
                .line_content_range(borrowed_in_chain, line_no)
                .expect("line range");
            let trace = crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
                root: &parsed_chain.root,
                bom: crate::syntax_adapter::Utf8BomText::new(borrowed_in_chain),
                raw_text: borrowed_in_chain,
                line_index: &li_chain,
                line_range: Some(&line_range),
                fenced_doc_spans: &sum_chain.fenced_doc_spans,
                file_ctx: &fc,
                rule: lossy_rule,
                parent_loader: &(),
            });
            let expected_msg = format!(
                "cannot move borrowed {expected_kind} `v` into `String::from_utf8_lossy_owned`"
            );
            assert!(
                trace.rejects.iter().any(|(_, msg)| msg == &expected_msg),
                "line {line_no} must reject specifically as borrowed {expected_kind}, got: {:?}",
                trace.rejects
            );
        }

        let double_shadow_borrowed_last = r#"
pub fn double_shadow_borrowed_last(owned_opt: Option<Vec<u8>>, slice: &[Vec<u8>]) -> String {
    if let Some(v) = owned_opt && let Some(v) = slice.first() {
        return String::from_utf8_lossy(&v).into_owned();
    }
    String::new()
}
"#;
        let out_double = scan_file_default(double_shadow_borrowed_last, &fc, &cat.ast_rules);
        assert!(
            !out_double
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "double-shadowing let_chain with borrowed second binding must not fire: {:?}",
            out_double.findings
        );

        let chained_borrowed_dep = r#"
pub fn chained_borrowed_dep(x: Option<Vec<u8>>, slice: &[Option<Vec<u8>>]) -> String {
    let _ = x;
    if let Some(x) = slice.first() && let Some(v) = x {
        return String::from_utf8_lossy(&v).into_owned();
    }
    String::new()
}
"#;
        let out_dep = scan_file_default(chained_borrowed_dep, &fc, &cat.ast_rules);
        assert!(
            !out_dep
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "let_chain binding scrutinee referencing earlier borrowed conjunct must not fire: {:?}",
            out_dep.findings
        );

        let positive_twins = r#"
pub fn double_shadow_owned_last(owned_opt: Option<Vec<u8>>, slice: &[Vec<u8>]) -> String {
    if let Some(v) = slice.first() && let Some(v) = owned_opt {
        return String::from_utf8_lossy(&v).into_owned();
    }
    String::new()
}

pub fn nested_cond_let_does_not_shadow_owned(v: Vec<u8>, slice: &[Vec<u8>]) -> String {
    if (|| {
        if let Some(v) = slice.first() {
            !v.is_empty()
        } else {
            true
        }
    })() {
        return String::from_utf8_lossy(&v).into_owned();
    }
    String::new()
}
"#;
        let out_pos = scan_file_default(positive_twins, &fc, &cat.ast_rules);
        let pos_repls: Vec<Option<&str>> = out_pos
            .findings
            .iter()
            .filter(|f| f.rule_id == "from-utf8-lossy-owned")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            pos_repls,
            vec![
                Some("String::from_utf8_lossy_owned(v)"),
                Some("String::from_utf8_lossy_owned(v)"),
            ],
            "owned later shadow and unshadowed outer Vec<u8> must still fire: {:?}",
            out_pos.findings
        );
    }

    #[test]
    fn cstr_display_macro_fragment_shadows_and_item_const_barriers_do_not_leak_outer_cstr() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let fragment_shadows_and_barriers = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer<'a>(
    c: &CStr,
    os_opt: Option<&'a OsStr>,
    os_slice: &[&'a OsStr],
    mut iter: impl Iterator<Item = &'a OsStr>,
) {
    let _ = c;
    let _ = vec![{
        for c in os_slice {
            let _ = format!("{}", c.to_string_lossy());
        }
    }];
    let _ = vec![{
        if let Some(c) = os_opt {
            let _ = format!("{}", c.to_string_lossy());
        }
    }];
    let _ = vec![{
        while let Some(c) = iter.next() {
            let _ = format!("{}", c.to_string_lossy());
        }
    }];
    let _ = vec![{
        match os_opt {
            Some(c) => {
                let _ = format!("{}", c.to_string_lossy());
            }
            None => {}
        }
    }];
    struct Local;
    impl Local {
        def_method!(format!("{}", c.to_string_lossy()));
    }
    let _ = vec![{
        struct FragLocal;
        impl FragLocal {
            def_method!(format!("{}", c.to_string_lossy()));
        }
    }];
    let _ = vec![{
        trait FragTrait {
            def_method!(format!("{}", c.to_string_lossy()));
        }
    }];
    let _: fn() -> String = const { || format!("{}", c.to_string_lossy()) };
    let _ = vec![{
        let _: fn() -> String = const { || format!("{}", c.to_string_lossy()) };
    }];
    let _ = vec![{
        const K: fn() -> String = || format!("{}", c.to_string_lossy());
        let _ = K;
    }];
    let _ = vec![{
        let _cl = |c| format!("{}", c.to_string_lossy());
    }];
}
"#;
        let expected_eleven = [
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
            ("os-str-display", Some("c.display()")),
        ];
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                fragment_shadows_and_barriers,
                minor,
                &expected_eleven,
                "macro-fragment shadows and impl/trait/const/inline-const barriers must not leak outer `&CStr`",
            );
        }

        let const_block_positive_twins = r#"
use core::ffi::CStr;

pub fn outer(c: &CStr) {
    let _: fn() -> String = const {
        || {
            let c = c"ok";
            format!("{}", c.to_string_lossy())
        }
    };
    {
        const SIBLING: i32 = 1;
        let _ = SIBLING;
        let _ = format!("{}", c.to_string_lossy());
    }
}
"#;
        assert_display_lossy_hits(
            cat,
            const_block_positive_twins,
            100,
            &[],
            "local CStr inside inline const and outer CStr beside sibling const item must emit nothing",
        );
        assert_display_lossy_hits(
            cat,
            const_block_positive_twins,
            101,
            &[
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
            ],
            "local CStr inside inline const and outer CStr beside sibling const item must emit cstr-display",
        );
    }

    #[test]
    fn type_is_cstr_handles_deeply_nested_ref_types_iteratively() {
        let refs = "&".repeat(512);
        let src = format!(
            "fn f(c: {refs}core::ffi::CStr, os: {refs}std::ffi::OsStr) {{ let _ = (c, os); }}\n"
        );
        let parsed = crate::syntax_adapter::parse_source_file(&src, RustEdition::Edition2024);
        assert_eq!(parsed.error_count, 0);
        let mut param_tys = parsed
            .root
            .descendants()
            .filter_map(ast::Param::cast)
            .filter_map(|p| p.ty());
        let cstr_ty = param_tys.next().expect("cstr param type");
        let os_ty = param_tys.next().expect("os param type");
        assert!(type_matches_cstr(&cstr_ty, CstrExpect::Direct));
        assert!(!type_matches_cstr(&os_ty, CstrExpect::Direct));
    }

    #[test]
    fn cstr_display_respects_match_guard_if_let_shadowing_and_conjunct_order() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let guard_if_let_shadowed = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer<'a>(c: &CStr, os_opt: Option<&'a OsStr>) {
    let _ = c;
    match os_opt {
        _ if let Some(c) = os_opt => {
            let _ = format!("{}", c.to_string_lossy());
        }
        _ => {}
    }
    let _ = vec![{
        match os_opt {
            _ if let Some(c) = os_opt => {
                let _ = format!("{}", c.to_string_lossy());
            }
            _ => {}
        }
    }];
    match os_opt {
        _ if let Some(c) = os_opt && !format!("{}", c.to_string_lossy()).is_empty() => {
            let _ = c;
        }
        _ => {}
    }
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                guard_if_let_shadowed,
                minor,
                &[
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                    ("os-str-display", Some("c.display()")),
                ],
                "match guard `if let` bindings must shadow outer `&CStr` in arm body, macro fragment, and later guard conjunct",
            );
        }

        let guard_unshadowed = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer<'a>(c: &CStr, os_opt: Option<&'a OsStr>) {
    match os_opt {
        _ if !format!("{}", c.to_string_lossy()).is_empty() && let Some(c) = os_opt => {
            let _ = c;
        }
        _ => {}
    }
    match os_opt {
        _ if let Some(c) = Some(format!("{}", c.to_string_lossy())) => {
            let _ = c;
        }
        _ => {}
    }
}
"#;
        assert_display_lossy_hits(
            cat,
            guard_unshadowed,
            100,
            &[],
            "earlier guard conjunct and guard scrutinee must keep outer `&CStr` and emit nothing",
        );
        assert_display_lossy_hits(
            cat,
            guard_unshadowed,
            101,
            &[
                ("cstr-display", Some("c.display()")),
                ("cstr-display", Some("c.display()")),
            ],
            "earlier guard conjunct and guard scrutinee must keep outer `&CStr` and emit cstr-display",
        );
    }

    #[test]
    fn cstr_display_match_arm_attr_does_not_inherit_arm_pattern_binding() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let arm_attr_src = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn outer<'a>(c: &CStr, os_opt: Option<&'a OsStr>) {
    match os_opt {
        #[my_attr(format!("{}", c.to_string_lossy()))]
        Some(c) => {
            let _ = c;
        }
        None => {}
    }
}
"#;
        assert_display_lossy_hits(
            cat,
            arm_attr_src,
            100,
            &[],
            "match arm outer attribute must not inherit arm pattern binding and must emit nothing",
        );
        assert_display_lossy_hits(
            cat,
            arm_attr_src,
            101,
            &[("cstr-display", Some("c.display()"))],
            "match arm outer attribute must resolve `c` to outer `&CStr` and emit cstr-display",
        );
    }

    #[test]
    fn from_utf8_lossy_owned_respects_match_guard_if_let_shadowing() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let borrowed_guard_cases = r#"
pub fn guard_borrowed_arm(v: Vec<u8>, slice: &[Vec<u8>]) -> String {
    match () {
        _ if let Some(v) = slice.first() => String::from_utf8_lossy(&v).into_owned(),
        _ => String::from_utf8_lossy(&v).into_owned(),
    }
}

pub fn guard_shadows_owned_pat(owned_opt: Option<Vec<u8>>, slice: &[Vec<u8>]) -> String {
    match owned_opt {
        Some(v) if let Some(v) = slice.first() => String::from_utf8_lossy(&v).into_owned(),
        _ => String::new(),
    }
}

pub fn guard_borrowed_later_conjunct(slice: &[Vec<u8>]) -> String {
    match () {
        _ if let Some(v) = slice.first() && !String::from_utf8_lossy(&v).into_owned().is_empty() => String::new(),
        _ => String::new(),
    }
}
"#;
        let out_borrowed = scan_file_default(borrowed_guard_cases, &fc, &cat.ast_rules);
        let borrowed_hits: Vec<_> = out_borrowed
            .findings
            .iter()
            .filter(|f| f.rule_id == "from-utf8-lossy-owned")
            .map(|f| (f.start.line, f.suggested_replacement.as_deref()))
            .collect();
        assert_eq!(
            borrowed_hits,
            vec![(5, Some("String::from_utf8_lossy_owned(v)"))],
            "only the fallback arm using outer owned `v` may trigger from-utf8-lossy-owned; borrowed match guard `if let` bindings must not fire: {:?}",
            out_borrowed.findings
        );

        let lossy_rule = cat
            .ast_rules
            .iter()
            .find(|r| r.meta.id == "from-utf8-lossy-owned")
            .expect("from-utf8-lossy-owned rule");
        let (parsed, sum) = crate::syntax_adapter::parse_source_file_with_summary(
            borrowed_guard_cases,
            RustEdition::Edition2024,
            false,
            crate::rules::filter_ident_table(),
        );
        let li = crate::syntax_adapter::LineIndex::new(borrowed_guard_cases);
        let expected_msg = "cannot move borrowed `match` guard `if let` binding `v` into `String::from_utf8_lossy_owned`";
        for line_no in [4, 11, 18] {
            let line_range = li
                .line_content_range(borrowed_guard_cases, line_no)
                .expect("line range");
            let trace = crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
                root: &parsed.root,
                bom: crate::syntax_adapter::Utf8BomText::new(borrowed_guard_cases),
                raw_text: borrowed_guard_cases,
                line_index: &li,
                line_range: Some(&line_range),
                fenced_doc_spans: &sum.fenced_doc_spans,
                file_ctx: &fc,
                rule: lossy_rule,
                parent_loader: &(),
            });
            assert!(
                trace.rejects.iter().any(|(_, msg)| msg == expected_msg),
                "line {line_no} must reject specifically as borrowed `match` guard `if let` binding, got: {:?}",
                trace.rejects
            );
        }

        let owned_guard_twins = r#"
pub fn owned_guard_direct(v: &[u8], owned_opt: Option<Vec<u8>>) -> String {
    let _ = v;
    match () {
        _ if let Some(v) = owned_opt => String::from_utf8_lossy(&v).into_owned(),
        _ => String::new(),
    }
}

pub fn owned_guard_shadows_borrowed_pat(owned_opt: Option<Vec<u8>>, slice: &[Vec<u8>]) -> String {
    match slice.first() {
        Some(v) if let Some(v) = owned_opt => String::from_utf8_lossy(&v).into_owned(),
        _ => String::new(),
    }
}
"#;
        let out_owned = scan_file_default(owned_guard_twins, &fc, &cat.ast_rules);
        let owned_repls: Vec<Option<&str>> = out_owned
            .findings
            .iter()
            .filter(|f| f.rule_id == "from-utf8-lossy-owned")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            owned_repls,
            vec![
                Some("String::from_utf8_lossy_owned(v)"),
                Some("String::from_utf8_lossy_owned(v)"),
            ],
            "owned match guard `if let` bindings must emit from-utf8-lossy-owned: {:?}",
            out_owned.findings
        );
    }

    #[test]
    fn debug_builder_with_respects_local_value_shadowing_aliases_globs_std_no_std_and_reindent() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let local_shadows = r#"
use core::fmt::{self, from_fn};
use core::fmt::from_fn as ff;

pub fn shadow_let(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let from_fn = |n: u32| n + 1;
    let ff = |n: u32| n + 2;
    f.debug_struct("ShadowLet")
        .field("a", &from_fn(41))
        .field("b", &ff(40))
        .finish()
}

pub fn shadow_fn_param(f: &mut fmt::Formatter<'_>, from_fn: fn(u32) -> u32) -> fmt::Result {
    f.debug_struct("ShadowParam")
        .field("a", &from_fn(1))
        .finish()
}

pub fn shadow_closure_param(f: &mut fmt::Formatter<'_>) {
    let _cl = |from_fn: fn(u32) -> u32| {
        f.debug_struct("ShadowClosure")
            .field("a", &from_fn(1))
            .finish()
    };
}

pub fn shadow_if_let(f: &mut fmt::Formatter<'_>, opt: Option<fn(u32) -> u32>) -> fmt::Result {
    if let Some(from_fn) = opt {
        f.debug_struct("ShadowIfLet")
            .field("a", &from_fn(1))
            .finish()?;
    }
    Ok(())
}

pub fn shadow_in_macro_fragment(f: &mut fmt::Formatter<'_>) {
    let from_fn = |n: u32| n + 1;
    let _ = vec![
        f.debug_struct("ShadowMacro")
            .field("a", &from_fn(41))
            .finish(),
    ];
}
"#;
        let out_shadows = scan_file_default(local_shadows, &fc, &cat.ast_rules);
        assert!(
            !out_shadows
                .findings
                .iter()
                .any(|f| f.rule_id == "debug-builder-with"),
            "locally value-bound `from_fn` / aliased `ff` must not fire debug-builder-with: {:?}",
            out_shadows.findings
        );

        let glob_src = r#"
use core::fmt::*;

pub fn via_glob(f: &mut Formatter<'_>) -> Result {
    let _ = from_fn(|f| f.write_str("kept"));
    f.debug_tuple("G")
        .field(&from_fn(|f| f.write_str("g")))
        .finish()
}
"#;
        let out_glob = scan_file_default(glob_src, &fc, &cat.ast_rules);
        let glob_hits: Vec<_> = out_glob
            .findings
            .iter()
            .filter(|f| f.rule_id == "debug-builder-with")
            .collect();
        assert_eq!(glob_hits.len(), 1, "expected 1 glob hit: {glob_hits:#?}");
        assert_eq!(
            glob_hits[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(
            glob_hits[0]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("opaque glob import in scope")),
            "glob import must downgrade with opaque glob note: {:?}",
            glob_hits[0]
        );

        let alias_and_std_src = r#"
use core::fmt::from_fn as ff;

pub fn via_alias_and_std(f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let _ = ff(|f| f.write_str("kept"));
    f.debug_struct("S")
        .field("a", &ff(|f| f.write_str("a")))
        .field("b", &std::fmt::from_fn(|f| f.write_str("b")))
        .finish()
}
"#;
        let out_alias = scan_file_default(alias_and_std_src, &fc, &cat.ast_rules);
        let alias_repls: Vec<Option<&str>> = out_alias
            .findings
            .iter()
            .filter(|f| f.rule_id == "debug-builder-with")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            alias_repls,
            vec![
                Some("field_with(\"a\", |f| f.write_str(\"a\"))"),
                Some("field_with(\"b\", |f| f.write_str(\"b\"))"),
            ],
            "aliased and std::fmt::from_fn calls must emit debug-builder-with: {:?}",
            out_alias.findings
        );

        let mut fc_no_std =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        fc_no_std.env_tier = crate::context::EnvTier::NoStd { alloc: false };
        let no_std_src = r#"
#![no_std]
use core::fmt;

pub fn core_only(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_list()
        .entry(&fmt::from_fn(|f| f.write_str("ok")))
        .finish()
}
"#;
        let out_no_std = scan_file_default(no_std_src, &fc_no_std, &cat.ast_rules);
        let no_std_repls: Vec<Option<&str>> = out_no_std
            .findings
            .iter()
            .filter(|f| f.rule_id == "debug-builder-with")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            no_std_repls,
            vec![Some("entry_with(|f| f.write_str(\"ok\"))")],
            "debug-builder-with must work in pure #![no_std]: {:?}",
            out_no_std.findings
        );

        let multiline_src = concat!(
            "use core::fmt;\n",
            "pub fn multiline(f: &mut fmt::Formatter<'_>, x: u32) -> fmt::Result {\n",
            "    f.debug_struct(\"M\")\n",
            "        .field(\n",
            "            \"a\",\n",
            "            &fmt::from_fn(|f| {\n",
            "                write!(f, \"{x:#x}\") // inner comment\n",
            "            }),\n",
            "        )\n",
            "        .field(\n",
            "            \"b\",\n",
            "            &fmt::from_fn(\n",
            "                |f| f.write_str(\"b\") // trailing comment\n",
            "            ),\n",
            "        )\n",
            "        .finish()\n",
            "}\n",
        );
        let out_ml = scan_file_default(multiline_src, &fc, &cat.ast_rules);
        let ml_hits: Vec<_> = out_ml
            .findings
            .iter()
            .filter(|f| f.rule_id == "debug-builder-with")
            .collect();
        assert_eq!(ml_hits.len(), 2, "expected 2 multiline hits: {ml_hits:#?}");
        assert!(
            ml_hits[0]
                .check_condition
                .as_deref()
                .is_none_or(|c| !c.contains("inline comments")),
            "inner closure comment must be preserved without dropped-comment note: {:?}",
            ml_hits[0]
        );
        assert!(
            ml_hits[1]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("inline comments that would be dropped")),
            "trailing comment outside closure hole must be flagged as dropped: {:?}",
            ml_hits[1]
        );
        let mut fixed = multiline_src.to_string();
        for hit in ml_hits.iter().rev() {
            let repl = hit
                .suggested_replacement
                .as_deref()
                .expect("expected replacement for multiline debug-builder-with");
            fixed.replace_range(hit.byte_range.clone(), repl);
        }
        let expected_fixed = concat!(
            "use core::fmt;\n",
            "pub fn multiline(f: &mut fmt::Formatter<'_>, x: u32) -> fmt::Result {\n",
            "    f.debug_struct(\"M\")\n",
            "        .field_with(\"a\", |f| {\n",
            "            write!(f, \"{x:#x}\") // inner comment\n",
            "        })\n",
            "        .field_with(\"b\", |f| f.write_str(\"b\"))\n",
            "        .finish()\n",
            "}\n",
        );
        assert_eq!(fixed, expected_fixed);
        let reparsed = crate::syntax_adapter::parse_source_file(&fixed, RustEdition::Edition2024);
        assert_eq!(
            reparsed.error_count, 0,
            "reindented multiline replacement must parse with zero errors:\n{fixed}"
        );
    }

    #[test]
    fn cstr_display_recognizes_all_seven_receiver_shapes_and_rejects_err_and_into_string() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        let all_seven_forms = r#"
use std::borrow::Cow;
use std::ffi::{CStr, CString};
use std::rc::Rc;
use std::sync::Arc;

const APP_NAME: &CStr = c"app";
static STATIC_NAME: &CStr = c"static_app";

pub fn all_shapes(
    c: &CStr,
    boxed: Box<CStr>,
    ref_boxed: &Box<CStr>,
    arced: Arc<CStr>,
    rced: Rc<CStr>,
    cowed: Cow<'_, CStr>,
    bytes: &[u8],
) {
    let _ = format!("{}", APP_NAME.to_string_lossy());
    let _ = format!("{}", STATIC_NAME.to_string_lossy());
    let alias = c;
    let _ = format!("{}", alias.to_string_lossy());
    let r = &c"hello";
    let _ = format!("{}", r.to_string_lossy());
    let owned = c"hello".to_owned();
    let _ = format!("{}", owned.to_string_lossy());
    let _ = format!("{}", boxed.to_string_lossy());
    let _ = format!("{}", ref_boxed.to_string_lossy());
    let _ = format!("{}", arced.to_string_lossy());
    let _ = format!("{}", rced.to_string_lossy());
    let _ = format!("{}", cowed.to_string_lossy());
    if let Ok(cs) = CString::new(bytes) {
        let _ = format!("{}", cs.to_string_lossy());
    }
    match CStr::from_bytes_until_nul(bytes) {
        Ok(cs) => {
            let _ = format!("{}", cs.to_string_lossy());
        }
        Err(_) => {}
    }
    if let Some(cs) = CString::new(bytes).ok() {
        let _ = format!("{}", cs.to_string_lossy());
    }
    let def = CString::new(bytes).unwrap_or_default();
    let _ = format!("{}", def.to_string_lossy());
    assert_eq!(format!("{}", APP_NAME.to_string_lossy()), "app");
    {
        const LOCAL_NAME: &CStr = c"local";
        let _ = format!("{}", LOCAL_NAME.to_string_lossy());
    }
    while let Ok(cs) = CString::new(bytes) {
        let _ = format!("{}", cs.to_string_lossy());
        break;
    }
    match () {
        _ if let Ok(cs) = CString::new(bytes) => {
            let _ = format!("{}", cs.to_string_lossy());
        }
        _ => {}
    }
    let _ = vec![{
        let frag_alias = c;
        assert_eq!(format!("{}", frag_alias.to_string_lossy()), "ok");
    }];
}
"#;
        assert_display_lossy_hits(
            cat,
            all_seven_forms,
            100,
            &[],
            "all 7 CStr/CString shapes must emit 0 findings (no false os-str-display) at MSRV 1.100",
        );
        assert_display_lossy_hits(
            cat,
            all_seven_forms,
            101,
            &[
                ("cstr-display", Some("APP_NAME.display()")),
                ("cstr-display", Some("STATIC_NAME.display()")),
                ("cstr-display", Some("alias.display()")),
                ("cstr-display", Some("r.display()")),
                ("cstr-display", Some("owned.display()")),
                ("cstr-display", Some("boxed.display()")),
                ("cstr-display", Some("ref_boxed.display()")),
                ("cstr-display", Some("arced.display()")),
                ("cstr-display", Some("rced.display()")),
                ("cstr-display", Some("cowed.display()")),
                ("cstr-display", Some("cs.display()")),
                ("cstr-display", Some("cs.display()")),
                ("cstr-display", Some("cs.display()")),
                ("cstr-display", Some("def.display()")),
                ("cstr-display", Some("APP_NAME.display()")),
                ("cstr-display", Some("LOCAL_NAME.display()")),
                ("cstr-display", Some("cs.display()")),
                ("cstr-display", Some("cs.display()")),
                ("cstr-display", Some("frag_alias.display()")),
            ],
            "all 7 CStr/CString shapes must emit cstr-display only at MSRV 1.101",
        );

        let neg_cases = r#"
use std::ffi::{CStr, CString, OsStr};

const NAME: &CStr = c"app";

pub fn negatives(cs: CString, c: &CStr, bytes: &[u8], os: &'static OsStr) {
    let _ = NAME;
    if let Err(e) = CString::new(bytes) {
        let _ = format!("{}", e.to_string_lossy());
    }
    match CStr::from_bytes_until_nul(bytes) {
        Ok(_) => {}
        Err(e) => {
            let _ = format!("{}", e.to_string_lossy());
        }
    }
    let s1 = CString::into_string(cs).unwrap();
    let _ = format!("{}", s1.to_string_lossy());
    let s2 = CStr::to_str(c).unwrap();
    let _ = format!("{}", s2.to_string_lossy());
    {
        const NAME: &OsStr = os;
        let _ = format!("{}", NAME.to_string_lossy());
    }
}

mod isolated {
    pub fn no_parent_const_leak() {
        let _ = format!("{}", NAME.to_string_lossy());
    }
}
"#;
        let fc_101 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let out_neg = scan_file_default(neg_cases, &fc_101, &cat.ast_rules);
        assert!(
            !out_neg.findings.iter().any(|f| f.rule_id == "cstr-display"),
            "Err(e), CString::into_string, CStr::to_str, and shadowed const must not trigger cstr-display: {:?}",
            out_neg.findings
        );
        let into_str_expr = parse_snippet(
            "CString::into_string(cs)",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("parse CString::into_string");
        let to_str_expr = parse_snippet(
            "CStr::to_str(c)",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("parse CStr::to_str");
        assert!(!expr_produces_cstr(&into_str_expr));
        assert!(!expr_produces_cstr(&to_str_expr));
    }

    #[test]
    fn fmt_parser_handles_unicode_width_param_eq2_expr_and_fails_closed_on_unknown_dollar() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        assert_eq!(
            split_named_fmt_arg("a == b", 0, 6, RustEdition::Edition2024),
            (None, 0, 6)
        );
        assert_eq!(
            parse_display_only_arg_flags("{:@$.*} {}", 3, &[]),
            None,
            "unrecognized width `$` specifier must fail closed"
        );
        assert_eq!(
            parse_display_only_arg_flags("{:.@$} {}", 2, &[]),
            None,
            "unrecognized precision `$` specifier must fail closed"
        );
        assert_eq!(
            parse_display_only_arg_flags("{:1$2$} {}", 3, &[]),
            None,
            "duplicate width `$` specifier must fail closed"
        );

        let unicode_width_src = r#"
use core::ffi::CStr;
use std::ffi::OsStr;

pub fn check(c: &CStr, os: &OsStr) -> (String, String) {
    let α = 10usize;
    let a = format!("{:α$.*} {:?} {}", 2, "hi", c.to_string_lossy(), "ok");
    let b = format!("{:α$.*} {:?} {}", 2, "hi", os.to_string_lossy(), "ok");
    (a, b)
}
"#;
        for minor in [100, 101] {
            assert_display_lossy_hits(
                cat,
                unicode_width_src,
                minor,
                &[],
                "Unicode width `$` before `.*` must keep `{:?}` aligned so neither cstr-display nor os-str-display rewrites",
            );
        }

        let eq2_src = r#"
use core::ffi::CStr;

pub fn check_eq(a: i32, b: i32, c: &CStr) -> String {
    format!("{a} {} {}", a == b, c.to_string_lossy())
}
"#;
        assert_display_lossy_hits(
            cat,
            eq2_src,
            101,
            &[("cstr-display", Some("c.display()"))],
            "`a == b` must not be parsed as named format arg `a = ...`",
        );
    }

    #[test]
    fn from_utf8_lossy_owned_prevents_boom_liveness_and_macro_fragment_e0382() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let boom_liveness = r#"
pub fn post_if_reuse_with_nested_closure_if_let(v: Vec<u8>, slice: &[Vec<u8>]) -> usize {
    if (|| {
        if let Some(v) = slice.first() {
            !v.is_empty()
        } else {
            true
        }
    })() {
        let _ = String::from_utf8_lossy(&v).into_owned();
    }
    v.len()
}

pub fn while_loop_reuse_with_nested_closure_if_let(v: Vec<u8>, slice: &[Vec<u8>]) {
    while (|| {
        if let Some(v) = slice.first() {
            !v.is_empty()
        } else {
            false
        }
    })() {
        let _ = String::from_utf8_lossy(&v).into_owned();
    }
}
"#;
        let out_boom = scan_file_default(boom_liveness, &fc, &cat.ast_rules);
        assert!(
            !out_boom
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "post-if and while-loop reuse with nested closure `if let` in condition must emit 0 findings: {:?}",
            out_boom.findings
        );

        let macro_fragment_unsafe = r#"
pub fn borrowed_slice_in_macro(v: &[u8]) {
    assert_eq!(String::from_utf8_lossy(&v).into_owned(), "ok");
}

pub fn reused_vec_after_macro(v: Vec<u8>) -> usize {
    assert_eq!(String::from_utf8_lossy(&v).into_owned(), "ok");
    v.len()
}

pub fn reused_vec_in_intermediate_host() {
    let _ = vec![{
        let v = Vec::new();
        assert_eq!(String::from_utf8_lossy(&v).into_owned(), "ok");
        v.len()
    }];
}

pub struct Holder {
    buf: Vec<u8>,
}

impl Holder {
    pub fn borrowed_self_in_macro(&self) {
        assert_eq!(String::from_utf8_lossy(&self.buf).into_owned(), "ok");
    }
}
"#;
        let out_macro_unsafe = scan_file_default(macro_fragment_unsafe, &fc, &cat.ast_rules);
        assert!(
            !out_macro_unsafe
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "borrowed slice, post-macro reuse, intermediate-host reuse, and `&self.buf` inside macro fragments must emit 0 findings: {:?}",
            out_macro_unsafe.findings
        );

        let macro_fragment_safe = r#"
pub fn last_use_vec_in_macro(v: Vec<u8>) {
    assert_eq!(String::from_utf8_lossy(&v).into_owned(), "ok");
}

pub fn local_shadow_inside_macro(v: Vec<u8>) -> usize {
    let _ = vec![{
        let v = Vec::new();
        String::from_utf8_lossy(&v).into_owned()
    }];
    v.len()
}

pub struct OwnedHolder {
    buf: Vec<u8>,
}

impl OwnedHolder {
    pub fn owned_self_in_macro(self) {
        assert_eq!(String::from_utf8_lossy(&self.buf).into_owned(), "ok");
    }
}
"#;
        let out_macro_safe = scan_file_default(macro_fragment_safe, &fc, &cat.ast_rules);
        let safe_repls: Vec<Option<&str>> = out_macro_safe
            .findings
            .iter()
            .filter(|f| f.rule_id == "from-utf8-lossy-owned")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            safe_repls,
            vec![
                Some("String::from_utf8_lossy_owned(v)"),
                Some("String::from_utf8_lossy_owned(v)"),
                Some("String::from_utf8_lossy_owned(self.buf)"),
            ],
            "owned last-use Vec<u8>, fragment-local shadow, and owned `self.buf` inside macro fragments must still emit: {:?}",
            out_macro_safe.findings
        );

        let extra_unsafe = r#"
pub fn sibling_assert(v: Vec<u8>) {
    assert_eq!(String::from_utf8_lossy(&v).into_owned().len(), v.len());
}

pub fn sibling_vec(v: Vec<u8>) -> Vec<usize> {
    vec![String::from_utf8_lossy(&v).into_owned().len(), v.len()]
}

pub fn host_alias_in_macro(v: Vec<u8>) {
    let alias = &v;
    assert_eq!(String::from_utf8_lossy(&v).into_owned().len(), alias.len());
}

pub fn host_alias_in_vec_block(v: Vec<u8>) -> Vec<usize> {
    let alias = &v;
    vec![{
        let _ = String::from_utf8_lossy(&v).into_owned();
        alias.len()
    }]
}

pub fn match_guard_if_let_alias(v: Vec<u8>) -> usize {
    match () {
        _ if let Some(alias) = Some(&v) => {
            let _ = String::from_utf8_lossy(&v).into_owned();
            alias.len()
        }
        _ => 0,
    }
}

pub struct OwnedBuf {
    buf: Vec<u8>,
}

impl OwnedBuf {
    pub fn reused_self_field_direct(self) -> usize {
        let _ = String::from_utf8_lossy(&self.buf).into_owned();
        self.buf.len()
    }

    pub fn reused_self_field_assert_sibling(self) {
        assert_eq!(
            String::from_utf8_lossy(&self.buf).into_owned().len(),
            self.buf.len()
        );
    }

    pub fn reused_self_field_after_assert(self) -> usize {
        assert_eq!(String::from_utf8_lossy(&self.buf).into_owned(), "ok");
        self.buf.len()
    }
}

pub trait VecExt {
    fn reused_self(self) -> usize;
    fn reused_self_in_assert(self);
    fn borrowed_self(&self) -> String;
}

impl VecExt for Vec<u8> {
    fn reused_self(self) -> usize {
        let _ = String::from_utf8_lossy(&self).into_owned();
        self.len()
    }

    fn reused_self_in_assert(self) {
        assert_eq!(String::from_utf8_lossy(&self).into_owned().len(), self.len());
    }

    fn borrowed_self(&self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}
"#;
        let out_extra = scan_file_default(extra_unsafe, &fc, &cat.ast_rules);
        assert!(
            !out_extra
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "sibling macro args, host borrow aliases, match-guard `if let` borrow aliases, and reused/borrowed `self` must emit 0 findings: {:?}",
            out_extra.findings
        );

        let guard_raii_pin_and_nested_unsafe = r#"
pub struct G<'a>(pub &'a Vec<u8>);
impl Drop for G<'_> {
    fn drop(&mut self) {}
}

pub fn match_guard_scrutinee_alias(v: Vec<u8>) -> usize {
    match &v {
        alias if !String::from_utf8_lossy(&v).into_owned().is_empty() => alias.len(),
        _ => 0,
    }
}

pub fn match_guard_chained_alias(v: Vec<u8>) -> usize {
    match &v {
        alias if let Some(a2) = Some(alias)
            && !String::from_utf8_lossy(&v).into_owned().is_empty() =>
        {
            a2.len()
        }
        _ => 0,
    }
}

pub fn match_guard_raii(v: Vec<u8>) {
    match () {
        _ if let Some(_g) = Some(G(&v)) => {
            let _ = String::from_utf8_lossy(&v).into_owned();
        }
        _ => {}
    }
}

pub fn if_let_raii(v: Vec<u8>) {
    if let Some(_g) = Some(G(&v)) {
        let _ = String::from_utf8_lossy(&v).into_owned();
    }
}

pub fn if_let_wildcard_raii(v: Vec<u8>) {
    if let Some(_) = Some(G(&v)) {
        let _ = String::from_utf8_lossy(&v).into_owned();
    }
}

pub fn match_scrutinee_raii(v: Vec<u8>) {
    match Some(G(&v)) {
        Some(_g) => {
            let _ = String::from_utf8_lossy(&v).into_owned();
        }
        None => {}
    }
}

cfg_if::cfg_if! {
    if #[cfg(all())] {
        pub fn nested_cfg_if_sibling_reuse(v: Vec<u8>) {
            assert_eq!(String::from_utf8_lossy(&v).into_owned().len(), v.len());
        }
    }
}

pub fn format_inline_capture(v: Vec<u8>) -> String {
    format!("{v} {}", String::from_utf8_lossy(&v).into_owned())
}

pub struct PinnedHolder {
    buf: Vec<u8>,
}

impl PinnedHolder {
    pub fn pinned_field(self: std::pin::Pin<&mut Self>) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

pub trait PinVecExt {
    fn borrowed_mut_self(&mut self) -> String;
    fn explicit_ref_self(self: &Self) -> String;
    fn pinned_self(self: std::pin::Pin<&mut Self>) -> String;
    fn boxed_self(self: Box<Self>) -> String;
}

impl PinVecExt for Vec<u8> {
    fn borrowed_mut_self(&mut self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }

    fn explicit_ref_self(self: &Self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }

    fn pinned_self(self: std::pin::Pin<&mut Self>) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }

    fn boxed_self(self: Box<Self>) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

pub type Pinned<'a, T> = std::pin::Pin<&'a mut T>;

impl PinnedHolder {
    pub fn pinned_alias_field(self: Pinned<'_, Self>) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

pub struct MacroFieldSelf {
    buf: Vec<u8>,
}

impl MacroFieldSelf {
    def_method!(String::from_utf8_lossy(&self.buf).into_owned());
}

pub struct MacroWholeSelf;

impl MacroWholeSelf {
    def_method!(String::from_utf8_lossy(&self).into_owned());
}

/// ```ignore
/// let _ = String::from_utf8_lossy(&self.buf).into_owned();
/// ```
pub fn doc_self_field_snippet() {}

/// ```ignore
/// let _ = String::from_utf8_lossy(&self).into_owned();
/// ```
pub fn doc_self_whole_snippet() {}
"#;
        let out_guard_raii =
            scan_file_default(guard_raii_pin_and_nested_unsafe, &fc, &cat.ast_rules);
        assert!(
            !out_guard_raii
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "match guard borrow aliases, branch RAII guards, nested cfg_if sibling reuse, inline format capture, Pin<&mut Self>, Box<Self>, aliased Pin receiver, macro-generated self method, and doctest self snippet must emit 0 findings: {:?}",
            out_guard_raii.findings
        );

        let dir = tempfile::TempDir::new().expect("temp dir");
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"self_fail_closed\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.101\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::create_dir_all(dir.path().join("src")).expect("create src");
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"pub struct MacroFieldSelf {
    buf: Vec<u8>,
}

impl MacroFieldSelf {
    def_method!(String::from_utf8_lossy(&self.buf).into_owned());
}

pub struct MacroWholeSelf;

impl MacroWholeSelf {
    def_method!(String::from_utf8_lossy(&self).into_owned());
}

/// ```ignore
/// let _ = String::from_utf8_lossy(&self.buf).into_owned();
/// ```
pub fn doc_self_field_snippet() {}

/// ```ignore
/// let _ = String::from_utf8_lossy(&self).into_owned();
/// ```
pub fn doc_self_whole_snippet() {}
"#,
        )
        .expect("write src/lib.rs");
        let why_opts = crate::explain::WhyOptions {
            manifest_path: Some(dir.path().join("Cargo.toml")),
            cwd: Some(dir.path().to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        };
        for line in [6usize, 12, 16, 21] {
            let loc = format!("src/lib.rs:{line}");
            let rep = crate::explain::explain_why_not_matched(
                cat,
                "from-utf8-lossy-owned",
                &loc,
                &why_opts,
            )
            .expect("explain why");
            assert!(
                rep.contains("non-owned `self` receiver"),
                "expected non-owned `self` rejection (unmasked by liveness) at {loc}, got:\n{rep}"
            );
        }

        let nested_field_format_and_owned_self_safe = r#"
/* padding to guarantee non-zero host file offsets for nested macro fragments */
pub struct Other {
    pub v: usize,
}

pub fn nested_ok(v: Vec<u8>) {
    let _ = vec![{
        assert_eq!(String::from_utf8_lossy(&v).into_owned(), "ok");
    }];
}

pub fn field_sibling_ok(v: Vec<u8>, other: Other) {
    assert_eq!(String::from_utf8_lossy(&v).into_owned().len(), other.v);
}

pub fn format_non_capturing_ok(v: Vec<u8>) -> String {
    format!("{}", String::from_utf8_lossy(&v).into_owned())
}

pub trait VecExtOwned {
    fn owned_self(self) -> String;
    fn mut_owned_self(self) -> String;
    fn explicit_owned_self(self: Self) -> String;
    fn explicit_paren_self(self: (Self)) -> String;
}

impl VecExtOwned for Vec<u8> {
    fn owned_self(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }

    fn mut_owned_self(mut self) -> String {
        self.clear();
        String::from_utf8_lossy(&self).into_owned()
    }

    fn explicit_owned_self(self: Self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }

    fn explicit_paren_self(self: (Self)) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}
"#;
        let out_positive_extra =
            scan_file_default(nested_field_format_and_owned_self_safe, &fc, &cat.ast_rules);
        let pos_repls: Vec<Option<&str>> = out_positive_extra
            .findings
            .iter()
            .filter(|f| f.rule_id == "from-utf8-lossy-owned")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            pos_repls,
            vec![
                Some("String::from_utf8_lossy_owned(v)"),
                Some("String::from_utf8_lossy_owned(v)"),
                Some("String::from_utf8_lossy_owned(v)"),
                Some("String::from_utf8_lossy_owned(self)"),
                Some("String::from_utf8_lossy_owned(self)"),
                Some("String::from_utf8_lossy_owned(self)"),
                Some("String::from_utf8_lossy_owned(self)"),
            ],
            "nested safe macro move, `.v` field sibling, non-capturing format!, and owned `self`/`mut self`/`self: Self`/`self: (Self)` must all emit: {:?}",
            out_positive_extra.findings
        );
    }

    #[test]
    fn debug_builder_with_respects_cross_item_local_value_shadowing() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let src = r#"
use std::fmt::{self, from_fn};

pub fn outer(from_fn: usize) {
    let _ = from_fn;
    fn inner(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S")
            .field("x", &from_fn(|w| w.write_str("a")))
            .finish()
    }
    fn inner_reimport(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use std::fmt::from_fn;
        f.debug_struct("S")
            .field("y", &from_fn(|w| w.write_str("b")))
            .finish()
    }
    mod inner_mod {
        use std::fmt::{self, from_fn};
        pub fn fmt_it(f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("S")
                .field("z", &from_fn(|w| w.write_str("c")))
                .finish()
        }
    }
    let _ = (inner, inner_reimport, inner_mod::fmt_it);
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let repls: Vec<Option<&str>> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "debug-builder-with")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            repls,
            vec![
                Some(r#"field_with("y", |w| w.write_str("b"))"#),
                Some(r#"field_with("z", |w| w.write_str("c"))"#),
            ],
            "outer `from_fn` param must suppress nested `fn inner` while inner `use` and nested `mod` still match: {:?}",
            out.findings
        );
    }

    #[test]
    fn from_utf8_lossy_owned_rejects_borrowed_impl_self_ty() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let src = r#"
use std::ops::Deref;

pub struct Wrapper(Vec<u8>);
pub trait Ext {
    fn lossy(self) -> String;
}

pub trait DefaultExt: Deref<Target = [u8]> + Sized {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

impl Ext for &Wrapper {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}

impl Ext for (&mut Wrapper) {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}

impl Ext for &Vec<u8> {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

impl Ext for [u8; 4] {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

impl Ext for ([u8; 4]) {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

pub trait BlanketExt {
    fn lossy(self) -> String;
}

impl<T: Deref<Target = [u8]>> BlanketExt for T {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

pub struct MyBuf(Vec<u8>);
impl MyBuf {
    fn into_lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

impl Ext for MyBuf {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

impl Ext for heapless::Vec<u8, 64> {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

mod shadowed_vec {
    pub struct Vec<T>(pub std::vec::Vec<T>);
    impl Vec<u8> {
        pub fn into_lossy(self) -> String {
            String::from_utf8_lossy(&self).into_owned()
        }
    }
    impl super::Ext for Vec<u8> {
        fn lossy(self) -> String {
            use std::vec::Vec;
            let _ = Vec::<u8>::new();
            std::format!("{}", String::from_utf8_lossy(&self).into_owned())
        }
    }
}

impl Ext for Vec<u8> {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self).into_owned()
    }
}

impl Ext for Wrapper {
    fn lossy(self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "from-utf8-lossy-owned")
            .collect();
        assert_eq!(
            hits.len(),
            2,
            "only `impl Ext for Vec<u8>` and field-move `impl Ext for Wrapper` may emit `from-utf8-lossy-owned`: {:?}",
            hits
        );
        assert!(
            hits.iter().all(|h| h.start.line >= 92),
            "findings must be inside `impl Ext for Vec<u8>` and `impl Ext for Wrapper`: {:?}",
            hits
        );
    }

    #[test]
    fn cstr_display_recognizes_deref_option_result_for_and_respects_const_use_shadowing() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc_100 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let fc_101 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let cstr_src = r#"
use std::ffi::{CStr, CString, NulError};

pub fn cstr_shapes(
    c: &CStr,
    boxed: Box<CStr>,
    opt_c: Option<&CStr>,
    res_c: Result<CString, NulError>,
    list: &[&CStr],
) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!("{}", (*boxed).to_string_lossy()));
    out.push(format!("{}", (*c).to_string_lossy()));
    if let Some(x) = opt_c {
        out.push(format!("{}", x.to_string_lossy()));
    }
    if let Ok(x) = res_c {
        out.push(format!("{}", x.to_string_lossy()));
    }
    out.push(format!("{}", opt_c.unwrap().to_string_lossy()));
    out.push(format!("{}", opt_c.unwrap_or(c"").to_string_lossy()));
    for item in list {
        out.push(format!("{}", item.to_string_lossy()));
    }
    for item in list.iter() {
        out.push(format!("{}", item.to_string_lossy()));
    }
    let Some(unwrapped_else) = opt_c else {
        return out;
    };
    out.push(format!("{}", unwrapped_else.to_string_lossy()));
    out
}
"#;
        let out_100 = scan_file_default(cstr_src, &fc_100, &cat.ast_rules);
        assert!(
            !out_100
                .findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "os-str-display" | "cstr-display")),
            "no CStr shape may false-fire os-str-display at MSRV 1.100: {:?}",
            out_100.findings
        );
        let out_101 = scan_file_default(cstr_src, &fc_101, &cat.ast_rules);
        let cstr_hits: Vec<_> = out_101
            .findings
            .iter()
            .filter(|f| f.rule_id == "cstr-display")
            .collect();
        let os_hits: Vec<_> = out_101
            .findings
            .iter()
            .filter(|f| f.rule_id == "os-str-display")
            .collect();
        assert_eq!(
            cstr_hits.len(),
            9,
            "all 9 CStr shapes must emit cstr-display at 1.101: {cstr_hits:?}"
        );
        assert!(
            os_hits.is_empty(),
            "0 os-str-display hits expected on CStr shapes: {os_hits:?}"
        );

        let shadowed_const_src = r#"
use std::ffi::CStr;

const CONST_NAME: &CStr = c"app";

mod other_mod {
    use std::ffi::OsString;
    use std::sync::LazyLock;
    pub static CONST_NAME: LazyLock<OsString> = LazyLock::new(|| OsString::from("os"));
    pub mod SELF_ONLY_MOD {}
    pub struct COEXIST_TYPE {}
}

const SELF_ONLY_MOD: &CStr = c"cstr";
use other_mod::COEXIST_TYPE;
const COEXIST_TYPE: &CStr = c"coexist";

pub fn shadowed_const_by_use_static() -> String {
    use other_mod::CONST_NAME;
    format!("{}", CONST_NAME.to_string_lossy())
}

pub fn module_self_use_does_not_shadow_const() -> String {
    use other_mod::SELF_ONLY_MOD::{self};
    format!("{}", SELF_ONLY_MOD.to_string_lossy())
}

pub fn same_scope_type_use_before_cstr_const() -> (COEXIST_TYPE, String) {
    (
        COEXIST_TYPE {},
        format!("{}", COEXIST_TYPE.to_string_lossy()),
    )
}
"#;
        let sh_100 = scan_file_default(shadowed_const_src, &fc_100, &cat.ast_rules);
        assert_eq!(
            sh_100
                .findings
                .iter()
                .filter(|f| f.rule_id == "os-str-display")
                .count(),
            1,
            "at MSRV 1.100 only value-shadowed OsString static fires os-str-display, not CStr consts: {:?}",
            sh_100.findings
        );
        let sh_101 = scan_file_default(shadowed_const_src, &fc_101, &cat.ast_rules);
        assert_eq!(
            sh_101
                .findings
                .iter()
                .filter(|f| f.rule_id == "cstr-display")
                .count(),
            2,
            "module-only `use ...::{{self}}` and same-scope type `use` before `const` must preserve CStr consts while value `use` shadows `CONST_NAME`: {:?}",
            sh_101.findings
        );
        assert_eq!(
            sh_101
                .findings
                .iter()
                .filter(|f| f.rule_id == "os-str-display")
                .count(),
            1,
            "shadowed OsString static should still route to os-str-display: {:?}",
            sh_101.findings
        );
    }

    #[test]
    fn debug_builder_with_records_why_rejection_for_local_shadow_and_tracks_use_self_import() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let db_rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "debug-builder-with")
            .expect("debug-builder-with rule");

        let shadow_src = r#"use core::fmt::{self, from_fn};

pub fn demo(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let from_fn = |n: u32| n + 1;
    let helper = |n: u32| n + 2;
    f.debug_struct("S")
        .field("a", &from_fn(41))
        .field("b", &helper(41))
        .finish()
}
"#;
        let shadow_out = scan_file_default(shadow_src, &fc, &cat.ast_rules);
        assert!(
            shadow_out
                .findings
                .iter()
                .all(|f| f.rule_id != "debug-builder-with"),
            "shadowed `from_fn` must not emit finding: {:?}",
            shadow_out.findings
        );
        let parsed = crate::syntax_adapter::parse_source_file(shadow_src, fc.edition);
        let sum = crate::syntax_adapter::scan_green_tree_summary(
            &parsed.root,
            false,
            crate::rules::filter_ident_table(),
        );
        let li = crate::syntax_adapter::LineIndex::new(shadow_src);
        let line_range = li.line_content_range(shadow_src, 7).expect("line 7 range");
        let trace = crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
            root: &parsed.root,
            bom: crate::syntax_adapter::Utf8BomText::new(shadow_src),
            raw_text: shadow_src,
            line_index: &li,
            line_range: Some(&line_range),
            fenced_doc_spans: &sum.fenced_doc_spans,
            file_ctx: &fc,
            rule: db_rule,
            parent_loader: &(),
        });
        assert!(
            trace
                .rejects
                .iter()
                .any(|(_, msg)| msg.contains("local value shadows `fmt::from_fn`")),
            "expected explicit why rejection for local shadowing: {:?}",
            trace.rejects
        );
        let helper_range = li.line_content_range(shadow_src, 8).expect("line 8 range");
        let helper_trace =
            crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
                root: &parsed.root,
                bom: crate::syntax_adapter::Utf8BomText::new(shadow_src),
                raw_text: shadow_src,
                line_index: &li,
                line_range: Some(&helper_range),
                fenced_doc_spans: &sum.fenced_doc_spans,
                file_ctx: &fc,
                rule: db_rule,
                parent_loader: &(),
            });
        assert!(
            helper_trace.rejects.is_empty(),
            "unrelated local `helper` must not emit bogus `local value shadows` rejection: {:?}",
            helper_trace.rejects
        );

        let use_self_src = r#"
use core::fmt::self;

pub fn demo(f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("S")
        .field("a", &fmt::from_fn(|w| w.write_str("ok")))
        .finish()
}
"#;
        let out = scan_file_default(use_self_src, &fc, &cat.ast_rules);
        let hit = out
            .findings
            .iter()
            .find(|f| f.rule_id == "debug-builder-with")
            .expect("debug-builder-with should fire");
        assert!(
            hit.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `fmt` unused")),
            "`use core::fmt::self;` becoming unused after removing `fmt::from_fn` must attach unused-import note: {hit:?}"
        );
    }
}
