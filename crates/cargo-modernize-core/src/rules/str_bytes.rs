//! String, `char`, `CStr`, and byte-slice modernization rules.

use super::{DispatchHints, KindGreenGate, MacroNames};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{
    Tri, expr_is_tail_of_callable, extract_binding_ident_str, is_place_expr, is_safe_to_move_after,
    same_pure_expr,
};
use crate::rule::VerifiedBy;
use crate::rules::{
    DetectorFilter, RuleCtx, RuleSpec, is_result_variant_path, pat_introduces_ident,
};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasLoopBody, HasName};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, RustEdition, SyntaxKind, SyntaxNode, TextRange, ast,
    ast_utils, is_noise_kind, literal_pattern_bytes, parse_int_literal_node, parse_snippet,
    parse_string_literal_value, parse_string_token_value, strip_raw_ident,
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

// ============================================================================
// 9. `trim-affix` (1.100::lib::trim_prefix_suffix, C3 — strictly `strip_*.unwrap_or`)
// ============================================================================

pub(crate) const TRIM_AFFIX: RuleSpec = RuleSpec {
    id: "trim-affix",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["strip_prefix", "strip_suffix"]),
    dispatch: DispatchHints {
        method_names: &["unwrap_or", "unwrap_or_else"],
        if_expr_mask: green_masks::IF_TRIM_AFFIX,
        ..DispatchHints::DEFAULT
    },
    check: check_trim_affix,
};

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

fn check_trim_affix(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if n.kind() == SyntaxKind::IF_EXPR {
        if super::is_else_if_branch(n) {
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
        if a1.len() != 1 {
            return;
        }
        let (replacement_method, is_prefix) = match strip_raw_ident(m1.text()) {
            "strip_prefix" => ("trim_prefix", true),
            "strip_suffix" => ("trim_suffix", false),
            _ => return,
        };
        // Accept `if let Some(r) = s.strip_prefix(p)` (and `if let Ok(r) = p.strip_prefix(base)` for `Path`).
        let bound = {
            let stripped_pat = ast_utils::peel_parens(pat.syntax());
            let Some(tp) = ast::TupleStructPat::cast(stripped_pat) else {
                return;
            };
            let Some(path) = tp.path() else {
                return;
            };
            let is_some = (ast_utils::path_eq_segments(path.syntax(), &["Some"])
                && ctx.is_unshadowed_prelude("Some", path.syntax()) != Tri::No)
                || (ast_utils::path_eq_segments(path.syntax(), &["Option", "Some"])
                    && ctx.is_unshadowed_prelude("Option", path.syntax()) != Tri::No)
                || ast_utils::path_eq_segments(
                    path.syntax(),
                    &["core", "option", "Option", "Some"],
                )
                || ast_utils::path_eq_segments(path.syntax(), &["std", "option", "Option", "Some"]);
            let is_ok = is_prefix && is_result_variant_path(path.syntax(), "Ok", ctx);
            if !is_some && !is_ok {
                return;
            }
            let mut fields = tp.fields();
            let Some(only) = fields.next() else {
                return;
            };
            if fields.next().is_some() {
                return;
            }
            let ast::Pat::IdentPat(ip) = only else {
                return;
            };
            if ip.ref_token().is_some() || ip.mut_token().is_some() || ip.pat().is_some() {
                return;
            }
            let Some(tok) = ip.name().and_then(|nm| nm.ident_token()) else {
                return;
            };
            let ident = strip_raw_ident(tok.text());
            if ident == "_" {
                return;
            }
            ident.to_string()
        };
        let then_inner = ast_utils::peel_blocks_and_parens(then_br.syntax());
        if !ast_utils::path_eq_segments(&then_inner, &[&bound]) {
            return;
        }
        // Reject blocks with statements/attributes (`peel_blocks_and_parens` leaves multi-stmt blocks unpeeled).
        let else_inner = ast_utils::peel_blocks_and_parens(else_br.syntax());
        if else_inner.kind() == SyntaxKind::BLOCK_EXPR {
            return;
        }
        if !trim_affix_matches_receiver(&s, &else_inner, is_prefix) {
            ctx.reject(n, "`else` branch does not match stripped receiver");
            return;
        }
        let repl = format!("{}.{replacement_method}({})", sugg::recv(&s), a1[0].text());
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![s.text_range(), a1[0].text_range()]);
        return;
    }

    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if (m_name != "unwrap_or" && m_name != "unwrap_or_else") || args.len() != 1 {
        return;
    }
    let Some((s, m1, a1)) = ast_utils::match_method_call(&recv) else {
        return;
    };
    if a1.len() != 1 {
        return;
    }
    let (replacement_method, is_prefix) = match strip_raw_ident(m1.text()) {
        "strip_prefix" => ("trim_prefix", true),
        "strip_suffix" => ("trim_suffix", false),
        _ => return,
    };
    let fallback = if m_name == "unwrap_or_else" {
        let Some(body) = match_zero_arg_closure(&args[0]) else {
            return;
        };
        body
    } else {
        args[0].clone()
    };
    if !trim_affix_matches_receiver(&s, &fallback, is_prefix) {
        ctx.reject(n, "`unwrap_or` fallback does not match stripped receiver");
        return;
    }
    let repl = format!("{}.{replacement_method}({})", sugg::recv(&s), a1[0].text());
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![s.text_range(), a1[0].text_range()]);
}

// ============================================================================
// 19. `floor-char-boundary` (1.91::lib::round_char_boundary, C3)
// ============================================================================

pub(crate) const FLOOR_CHAR_BOUNDARY: RuleSpec = RuleSpec {
    id: "floor-char-boundary",
    root_kinds: &[SyntaxKind::WHILE_EXPR],
    filter: DetectorFilter::all_idents(&["is_char_boundary"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_floor_char_boundary,
};

fn check_floor_char_boundary(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(we) = ast::WhileExpr::cast(n.clone()) else {
        return;
    };
    let (Some(cond), Some(body)) = (we.condition(), we.loop_body()) else {
        return;
    };
    let body_stmts: Vec<SyntaxNode> = body
        .stmt_list()
        .map(|sl| {
            sl.syntax()
                .children()
                .filter(|c| c.kind() != SyntaxKind::ATTR)
                .collect()
        })
        .unwrap_or_default();
    if body_stmts.len() != 1 {
        return;
    }
    let stmt_inner = if body_stmts[0].kind() == SyntaxKind::EXPR_STMT {
        let Some(first) = body_stmts[0].first_child() else {
            return;
        };
        first
    } else {
        body_stmts[0].clone()
    };
    // Accept `i -= 1`, `i = i - 1`, or `i = i.saturating_sub(1)`.
    let is_one = |e: &SyntaxNode| {
        parse_int_literal_node(&ast_utils::peel_parens(e)).and_then(|i| i.signed) == Some(1)
    };
    let idx_lhs = if let Some((lhs, step_rhs)) =
        ast_utils::match_bin_op(&stmt_inner, SyntaxKind::MINUSEQ)
    {
        if !is_one(&step_rhs) {
            return;
        }
        lhs
    } else if let Some((lhs, rhs)) = ast_utils::match_bin_op(&stmt_inner, SyntaxKind::EQ) {
        let rhs_inner = ast_utils::peel_parens(&rhs);
        let is_dec = if let Some((sub_l, sub_r)) =
            ast_utils::match_bin_op(&rhs_inner, SyntaxKind::MINUS)
        {
            same_pure_expr(&lhs, &sub_l) && is_one(&sub_r)
        } else if let Some((sub_recv, sub_m, sub_args)) = ast_utils::match_method_call(&rhs_inner) {
            strip_raw_ident(sub_m.text()) == "saturating_sub"
                && sub_args.len() == 1
                && same_pure_expr(&lhs, &sub_recv)
                && is_one(&sub_args[0])
        } else {
            false
        };
        if !is_dec {
            return;
        }
        lhs
    } else {
        return;
    };
    if !is_place_expr(&idx_lhs) {
        return;
    }
    // Condition MUST be strictly `!s.is_char_boundary(i)` OR `i > 0 && !s.is_char_boundary(i)`
    // (or `0 < i` / `i != 0` / `0 != i`, in either order). Reject any extra condition like `i > min_bound`!
    let clauses = ast_utils::flatten_bin_op(cond.syntax(), SyntaxKind::AMP2);
    if clauses.len() > 2 {
        ctx.reject(
            n,
            "while condition has extra clauses beyond `i > 0 && !s.is_char_boundary(i)`",
        );
        return;
    }
    let is_idx_gt_zero = |c: &SyntaxNode| -> bool {
        let is_zero = |e: &SyntaxNode| {
            parse_int_literal_node(&ast_utils::peel_parens(e)).and_then(|i| i.signed) == Some(0)
        };
        if let Some((l, r)) = ast_utils::match_bin_op(c, SyntaxKind::R_ANGLE) {
            same_pure_expr(&l, &idx_lhs) && is_zero(&r)
        } else if let Some((l, r)) = ast_utils::match_bin_op(c, SyntaxKind::L_ANGLE) {
            is_zero(&l) && same_pure_expr(&r, &idx_lhs)
        } else if let Some((l, r)) = ast_utils::match_bin_op(c, SyntaxKind::NEQ) {
            (same_pure_expr(&l, &idx_lhs) && is_zero(&r))
                || (is_zero(&l) && same_pure_expr(&r, &idx_lhs))
        } else {
            false
        }
    };
    let unwrap_neg_call = |c: &SyntaxNode| -> Option<SyntaxNode> {
        if c.kind() == SyntaxKind::PREFIX_EXPR
            && c.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::BANG)
        {
            c.last_child()
        } else {
            None
        }
    };
    let call = match clauses.as_slice() {
        [only] => {
            let Some(inner) = unwrap_neg_call(only) else {
                return;
            };
            inner
        }
        [a, b] => {
            if let Some(inner) = unwrap_neg_call(b)
                && is_idx_gt_zero(a)
            {
                inner
            } else if let Some(inner) = unwrap_neg_call(a)
                && is_idx_gt_zero(b)
            {
                inner
            } else {
                ctx.reject(n, "extra while-loop condition is not `i > 0` / `i != 0`");
                return;
            }
        }
        _ => return,
    };
    let Some((s_recv, cm, c_args)) = ast_utils::match_method_call(&call) else {
        return;
    };
    if strip_raw_ident(cm.text()) != "is_char_boundary"
        || c_args.len() != 1
        || !same_pure_expr(&idx_lhs, &c_args[0])
    {
        return;
    }
    if !is_place_expr(&s_recv) {
        ctx.reject(
            n,
            "receiver expression in `while !s.is_char_boundary(i)` is not a stable place and may have side effects across loop iterations",
        );
        return;
    }
    let parent_is_semi_stmt = n.parent().is_some_and(|p| {
        p.kind() == SyntaxKind::EXPR_STMT
            && p.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::SEMICOLON)
    });
    let needs_semi = n
        .parent()
        .is_some_and(|p| p.kind() == SyntaxKind::EXPR_STMT && !parent_is_semi_stmt);
    let semi = if needs_semi { ";" } else { "" };
    let repl = format!(
        "{} = {}.floor_char_boundary({}){semi}",
        idx_lhs.text(),
        sugg::recv(&s_recv),
        idx_lhs.text()
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(if needs_semi {
            ReplacementKind::Stmts
        } else {
            ReplacementKind::Expr
        })
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![s_recv.text_range(), idx_lhs.text_range()]);
}

// ============================================================================
// 12. `byte-slice-trim-ascii` (1.80::lib::byte_slice_trim_ascii, C3)
// ============================================================================

pub(crate) const BYTE_SLICE_TRIM_ASCII: RuleSpec = RuleSpec {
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
    // Pattern `Some((elem, rest))`
    let Some(inner_some) = ast_utils::extract_tuple_pat_1(pat.syntax(), "Some") else {
        return;
    };
    let Some(tuple_pat) = ast::TuplePat::cast(inner_some) else {
        return;
    };
    let fields: Vec<ast::Pat> = tuple_pat.fields().collect();
    if fields.len() != 2 {
        return;
    }
    let (Some(elem_id), Some(rest_id)) = (
        extract_binding_ident_str(fields[0].syntax()),
        extract_binding_ident_str(fields[1].syntax()),
    ) else {
        return;
    };

    // Body: single `if elem.is_ascii_whitespace() { slice = rest; } else { break; }`
    let body_stmts: Vec<SyntaxNode> = body
        .stmt_list()
        .map(|sl| {
            sl.syntax()
                .children()
                .filter(|c| c.kind() != SyntaxKind::ATTR)
                .collect()
        })
        .unwrap_or_default();
    if body_stmts.len() != 1 {
        return;
    }
    let if_node = if body_stmts[0].kind() == SyntaxKind::EXPR_STMT {
        let Some(first) = body_stmts[0].first_child() else {
            return;
        };
        first
    } else {
        body_stmts[0].clone()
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
    let extract_single_block_expr = |blk: &ast::BlockExpr| -> Option<SyntaxNode> {
        let stmts: Vec<SyntaxNode> = blk
            .stmt_list()?
            .syntax()
            .children()
            .filter(|c| c.kind() != SyntaxKind::ATTR)
            .collect();
        if stmts.len() != 1 {
            return None;
        }
        if stmts[0].kind() == SyntaxKind::EXPR_STMT {
            stmts[0].first_child()
        } else {
            Some(stmts[0].clone())
        }
    };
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
    // Must be an unlabeled `break` without value (NEVER delete `break 'outer;`!).
    let Some(brk) = ast::BreakExpr::cast(else_inner) else {
        return;
    };
    if brk.lifetime().is_some() || brk.expr().is_some() {
        ctx.reject(n, "`else` branch uses labeled or value `break`");
        return;
    }
    let parent_is_semi_stmt = n.parent().is_some_and(|p| {
        p.kind() == SyntaxKind::EXPR_STMT
            && p.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::SEMICOLON)
    });
    let needs_semi = n
        .parent()
        .is_some_and(|p| p.kind() == SyntaxKind::EXPR_STMT && !parent_is_semi_stmt);
    let semi = if needs_semi { ";" } else { "" };
    let repl = format!(
        "{} = {}.{replacement_method}(){semi}",
        slice_recv.text(),
        sugg::recv(&slice_recv),
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(if needs_semi {
            ReplacementKind::Stmts
        } else {
            ReplacementKind::Expr
        })
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![slice_recv.text_range()]);
}

// ============================================================================
// 2. `strip-circumfix` (1.98::lib::strip_circumfix, C3)
// ============================================================================

pub(crate) const STRIP_CIRCUMFIX: RuleSpec = RuleSpec {
    id: "strip-circumfix",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::any_ident(&["strip_prefix", "strip_suffix", "starts_with"]),
    dispatch: DispatchHints {
        method_names: &["and_then", "strip_suffix"],
        bin_expr_mask: green_masks::BIN_STRIP_CIRCUMFIX,
        ..DispatchHints::DEFAULT
    },
    check: check_strip_circumfix,
};

fn check_strip_circumfix(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if let Some((recv, m, args)) = ast_utils::match_method_call(n)
        && args.len() == 1
    {
        let name = strip_raw_ident(m.text());
        if name == "and_then" {
            let Some((s, m1, a1)) = ast_utils::match_method_call(&recv) else {
                return;
            };
            let Some((param, body)) = ast_utils::match_closure_1(&args[0]) else {
                return;
            };
            let body = ast_utils::peel_blocks_and_parens(&body);
            let Some((r2, m2, a2)) = ast_utils::match_method_call(&body) else {
                return;
            };
            if a1.len() == 1 && a2.len() == 1 && ast_utils::path_eq_segments(&r2, &[&param]) {
                let (p, q, lazy_arg, reversed_order) =
                    match (strip_raw_ident(m1.text()), strip_raw_ident(m2.text())) {
                        ("strip_prefix", "strip_suffix") => (&a1[0], &a2[0], &a2[0], false),
                        ("strip_suffix", "strip_prefix") => (&a2[0], &a1[0], &a2[0], true),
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
                let mut eb = ctx
                    .emit(ast_utils::non_attr_range(n), Some(repl))
                    .preserved_holes(vec![s.text_range(), p.text_range(), q.text_range()]);
                if reversed_order {
                    eb = eb
                        .downgrade_to_check(
                            "reverses evaluation order from `(suffix, prefix)` to `(prefix, suffix)` and evaluates both eagerly",
                        )
                        .verified_by(VerifiedBy::Reading);
                } else {
                    eb = eb.verified_by(VerifiedBy::Build);
                }
                let _ = eb;
            }
        } else if name == "strip_suffix"
            && recv.kind() == SyntaxKind::TRY_EXPR
            && let Some(inner) = recv.first_child()
            && let Some((s, m1, a1)) = ast_utils::match_method_call(&inner)
            && strip_raw_ident(m1.text()) == "strip_prefix"
            && a1.len() == 1
        {
            // Removing `?` from `s.strip_prefix(p)?.strip_suffix(q)` is ONLY control-flow equivalent
            // when the outer expression itself immediately propagates or returns `Option` (`...?`,
            // `return ...`, or callable tail expression) — NOT inside `.unwrap_or(...)` or `if let ... else`!
            let try_removal_safe = n.parent().is_some_and(|p| {
                matches!(p.kind(), SyntaxKind::TRY_EXPR | SyntaxKind::RETURN_EXPR)
            }) || expr_is_tail_of_callable(n);
            if !try_removal_safe {
                ctx.reject(
                    n,
                    "removing `?` from `strip_prefix(p)?.strip_suffix(q)` would change early-return control flow",
                );
                return;
            }
            if subtree_has_escaping_control_flow(&args[0]) {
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
                sugg::reindent_node(&a1[0], target_indent, ctx),
                sugg::reindent_node(&args[0], target_indent, ctx)
            );
            ctx.emit(ast_utils::non_attr_range(n), Some(repl))
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![
                    s.text_range(),
                    a1[0].text_range(),
                    args[0].text_range(),
                ]);
        }
    } else if n.kind() == SyntaxKind::BIN_EXPR
        && ast_utils::match_bin_op(n, SyntaxKind::AMP2).is_some()
    {
        // Only run on the outermost `&&` chain so nested `&&` pairs are inspected once.
        if n.parent().is_some_and(|p| {
            p.kind() == SyntaxKind::BIN_EXPR
                && ast_utils::match_bin_op(&p, SyntaxKind::AMP2).is_some()
        }) {
            return;
        }
        let terms = ast_utils::flatten_bin_op(n, SyntaxKind::AMP2);
        if terms.len() < 2 {
            return;
        }
        for pair in terms.windows(2) {
            let lhs = &pair[0];
            let rhs = &pair[1];
            let (Some((s1, m1, a1)), Some((s2, m2, a2))) = (
                ast_utils::match_method_call(lhs),
                ast_utils::match_method_call(rhs),
            ) else {
                continue;
            };
            if strip_raw_ident(m1.text()) != "starts_with"
                || strip_raw_ident(m2.text()) != "ends_with"
                || a1.len() != 1
                || a2.len() != 1
                || !same_pure_expr(&s1, &s2)
            {
                continue;
            }
            // Do not bridge across explicit parentheses like `(a && s.starts_with(p)) && s.ends_with(q)`.
            let gap_start: usize = lhs.text_range().end().into();
            let gap_end: usize = rhs.text_range().start().into();
            if let Some(gap) = ctx.tree_text.get(gap_start..gap_end)
                && gap.contains(['(', ')'])
            {
                continue;
            }
            let pair_span = TextRange::new(lhs.text_range().start(), rhs.text_range().end());
            if subtree_has_escaping_control_flow(&a2[0]) {
                ctx.reject(
                    n,
                    "suffix pattern contains escaping control flow that previously ran only when `starts_with` was true",
                );
                continue;
            }
            // `s.starts_with(p) && s.ends_with(q)` is NOT equivalent to `s.strip_circumfix(p, q).is_some()`
            // when `p` and `q` can overlap (e.g. `s = "\""` with `p = '"', q = '"'`, or `s = "aba"` with `"ab"`, `"ba"`).
            if !patterns_cannot_overlap(&a1[0], &a2[0]) {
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
                sugg::reindent_node(&a1[0], target_indent, ctx),
                sugg::reindent_node(&a2[0], target_indent, ctx)
            );
            ctx.emit(pair_span, Some(repl))
                .verified_by(VerifiedBy::Reading)
                .preserved_holes(vec![
                    s1.text_range(),
                    a1[0].text_range(),
                    a2[0].text_range(),
                ]);
        }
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
    !(1..=max_k).any(|k| pb.ends_with(&qb[..k]))
}

// ============================================================================
// 19. `c-str-literals` (1.77::lang::c_str_literals, C1)
// ============================================================================

pub(crate) const C_STR_LITERALS: RuleSpec = RuleSpec {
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
        method_names: &["unwrap", "expect"],
        call_names: &["from_bytes_with_nul_unchecked"],
        kind_gate: KindGreenGate::CStrBlock,
        dep_gate: Some(|rk, fc, _| {
            rk != SyntaxKind::MACRO_CALL || fc.has_dependency_anywhere("cstr")
        }),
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
    if c_args.len() != 1 {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == expected_fn)
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(qual.syntax(), &["core::ffi::CStr", "std::ffi::CStr"]);
    if res == Tri::No {
        return;
    }
    let lit_text = ast_utils::peel_parens(&c_args[0]).text().to_string();
    let Some(body) = extract_c_str_literal_body(&lit_text) else {
        ctx.reject(
            emit_node,
            "byte string literal does not end with a single unescaped NUL terminator (`\\0` / `\\x00`) without interior NULs",
        );
        return;
    };
    let repl = format!("c\"{body}\"");
    let emit_range = ast_utils::non_attr_range(emit_node);
    let enclosing_unsafe_expect = ctx.node_ctx(emit_node).enclosing_unsafe_expect;
    let inside_enclosing_unsafe = expected_fn == "from_bytes_with_nul_unchecked"
        && emit_node.kind() != SyntaxKind::BLOCK_EXPR
        && ctx.is_inside_enclosing_unsafe(emit_node);
    let mut eb = ctx.emit(emit_range, Some(repl)).const_ok(true);
    let mut notes = Vec::new();
    if res != Tri::Yes {
        notes.push("verify `CStr` resolves to `core::ffi::CStr`".to_string());
    }
    if expected_fn == "from_bytes_with_nul_unchecked" {
        if inside_enclosing_unsafe {
            notes.push(
                "replacing `CStr::from_bytes_with_nul_unchecked` with safe `c\"...\"` inside an `unsafe` block may leave `unused_unsafe` under `-D warnings`"
                    .to_string(),
            );
        }
        if enclosing_unsafe_expect {
            notes.push(
                "under enclosing #[expect(unsafe_code)] / #[expect(unused_unsafe)]: verify replacing unsafe `CStr::from_bytes_with_nul_unchecked` with `c\"...\"` does not leave an unfulfilled lint expectation"
                    .to_string(),
            );
        }
    }
    if let Some((lc, segs)) = extract_path_segments(qual.syntax())
        && !lc
        && let Some(lead) = segs.first().map(String::as_str)
        && !matches!(lead, "std" | "core")
    {
        eb = eb.removes_import(lead, segs.len() >= 2);
        if super::import_may_become_unused(emit_node, lead, emit_range, segs.len() >= 2, |_| false)
        {
            notes.push(format!(
                "replacing `CStr::{expected_fn}` with `c\"...\"` may leave imported `{lead}` unused under `-D warnings`"
            ));
        }
    }
    if !notes.is_empty() {
        eb = eb
            .downgrade_to_check(notes.join("; "))
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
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

fn check_c_str_literals(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::METHOD_CALL_EXPR => {
            let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
                return;
            };
            let m_name = strip_raw_ident(m.text());
            // Only drop `.expect(msg)` under MachineApplicable when `msg` is a pure string literal
            // (never drop arbitrary side-effecting expressions!).
            let valid_unwrap = (m_name == "unwrap" && args.is_empty())
                || (m_name == "expect"
                    && args.len() == 1
                    && parse_string_literal_value(&args[0]).is_some());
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
        SyntaxKind::MACRO_CALL => {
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
                    && (resolved == Tri::Unknown
                        || ctx.resolves_to(path.syntax(), &["cstr"]) == Tri::Yes));
            if !is_cstr_macro {
                return;
            }
            let Some(raw_tt) = mc.token_tree().map(|tt| tt.syntax().text().to_string()) else {
                return;
            };
            if raw_tt.len() < 2 {
                return;
            }
            let inner = raw_tt[1..raw_tt.len() - 1].trim();
            let Ok(lit_expr) = parse_snippet(inner, FragmentEntryPoint::Expr, ctx.edition()) else {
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
                    let txt = tok.text();
                    let Some(after_b) = txt.strip_prefix('b') else {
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
            let mut eb = ctx.emit(emit_range, Some(repl)).const_ok(true);
            let mut notes = Vec::new();
            if resolved != Tri::Yes {
                notes.push("verify `cstr!` resolves to `cstr::cstr`".to_string());
            }
            if let Some((lc, segs)) = extract_path_segments(path.syntax())
                && !lc
                && let Some(lead) = segs.first().map(String::as_str)
                && !matches!(lead, "std" | "core")
            {
                let require_qual = segs.len() >= 2;
                eb = eb.removes_import(lead, require_qual);
                if super::import_may_become_unused(
                    &macro_expr,
                    lead,
                    emit_range,
                    require_qual,
                    |_| false,
                ) {
                    notes.push(format!(
                        "replacing `cstr!` with `c\"...\"` may leave imported `{lead}` unused under `-D warnings`"
                    ));
                }
            }
            if !notes.is_empty() {
                eb = eb
                    .downgrade_to_check(notes.join("; "))
                    .verified_by(VerifiedBy::Build);
            }
            let _ = eb;
        }
        _ => {}
    }
}

fn byte_literal_body_has_no_nul(inner: &str) -> bool {
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0 {
            return false;
        }
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return false;
            }
            match bytes[i + 1] {
                b'0' => return false,
                b'x' => {
                    if i + 3 >= bytes.len() || (bytes[i + 2] == b'0' && bytes[i + 3] == b'0') {
                        return false;
                    }
                    i += 4;
                }
                _ => i += 2,
            }
        } else {
            i += 1;
        }
    }
    true
}

/// Validates a non-raw byte string literal `b"..."` for conversion to `c"..."`:
/// - Must end with an unescaped `\0` or `\x00` (even number of preceding backslashes).
/// - Must contain NO interior unescaped `\0` or `\x00` (nor literal NUL byte `0x00`).
fn extract_c_str_literal_body(lit_text: &str) -> Option<&str> {
    let inner = lit_text.strip_circumfix("b\"", '"')?;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut last_nul_start: Option<(usize, usize)> = None;
    let mut nul_count = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0 {
            return None;
        }
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            match bytes[i + 1] {
                b'0' => {
                    nul_count += 1;
                    last_nul_start = Some((i, i + 2));
                    i += 2;
                }
                b'x' => {
                    if i + 3 >= bytes.len() {
                        return None;
                    }
                    if bytes[i + 2] == b'0' && bytes[i + 3] == b'0' {
                        nul_count += 1;
                        last_nul_start = Some((i, i + 4));
                    }
                    i += 4;
                }
                _ => {
                    i += 2;
                }
            }
        } else {
            i += 1;
        }
    }

    if nul_count == 1
        && let Some((nul_start, nul_end)) = last_nul_start
        && nul_end == bytes.len()
    {
        return inner.get(..nul_start);
    }
    None
}

// ============================================================================
// 11. `from-utf8-lossy-owned` (1.99::lib::string_from_utf8_lossy_owned, C1)
// ============================================================================

pub(crate) const FROM_UTF8_LOSSY_OWNED: RuleSpec = RuleSpec {
    id: "from-utf8-lossy-owned",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["from_utf8_lossy"]),
    dispatch: DispatchHints {
        method_names: &["into_owned", "to_string"],
        ..DispatchHints::DEFAULT
    },
    check: check_from_utf8_lossy_owned,
};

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
    if c_args.len() != 1 {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "from_utf8_lossy")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(
        qual.syntax(),
        &["alloc::string::String", "std::string::String"],
    );
    if res == Tri::No {
        return;
    }
    // Only suggest `String::from_utf8_lossy_owned` when the input is `&owned_candidate` (excluding
    // unsized slices `&buf[..n]`, array literals `&[1, 2]`, and byte literals `&b"..."`) or `v.as_slice()`.
    let arg = ast_utils::peel_parens(&c_args[0]);
    let owned_arg = if arg.kind() == SyntaxKind::REF_EXPR
        && !arg
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MUT_KW)
    {
        arg.last_child()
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
            })
    } else if let Some((sl_recv, sl_m, sl_args)) = ast_utils::match_method_call(&arg)
        && strip_raw_ident(sl_m.text()) == "as_slice"
        && sl_args.is_empty()
    {
        Some(ast_utils::peel_parens(&sl_recv))
    } else {
        None
    };
    let Some(owned) = owned_arg else {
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
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![owned.text_range()]);
    if ast::FieldExpr::can_cast(owned.kind()) {
        eb = eb.downgrade_to_check(
            "verify parent struct is owned (not borrowed) and does not implement `Drop` (E0509)",
        );
    }
    let _ = eb;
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

fn borrowed_binding_reason(
    ident: &str,
    site: &SyntaxNode,
    for_field: bool,
    depth: u8,
) -> Option<String> {
    let site_range = site.text_range();
    let site_start = site_range.start();
    let noun = if for_field { "field out of " } else { "" };
    for anc in site.ancestors() {
        if anc.kind() == SyntaxKind::STMT_LIST {
            let mut found = None;
            for stmt in anc.children() {
                if stmt.text_range().start() >= site_start {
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
            if let Some(ls) = found {
                if ls
                    .pat()
                    .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident))
                {
                    return Some(format!(
                        "cannot move {noun}borrowed `ref` binding `{ident}` into `String::from_utf8_lossy_owned`"
                    ));
                }
                if ls.ty().is_some_and(|ty| {
                    type_is_borrowed_or_shared(&ty) || (!for_field && type_is_non_vec_u8(&ty))
                }) {
                    return Some(format!(
                        "cannot move {noun}borrowed or non-`Vec<u8>` `{ident}` into `String::from_utf8_lossy_owned`"
                    ));
                }
                if ls.initializer().is_some_and(|init| {
                    let init_syn = init.syntax();
                    (!for_field && expr_produces_non_vec_u8(init_syn))
                        || expr_yields_borrowed_item_at(init_syn, ls.syntax(), depth)
                }) {
                    return Some(format!(
                        "cannot move {noun}borrowed or non-`Vec<u8>` `{ident}` into `String::from_utf8_lossy_owned`"
                    ));
                }
                return None;
            }
        } else if let Some(fe) = ast::ForExpr::cast(anc.clone()) {
            if fe
                .loop_body()
                .is_some_and(|b| b.syntax().text_range().contains_range(site_range))
                && fe
                    .pat()
                    .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
            {
                let pat_has_ref = fe
                    .pat()
                    .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident));
                let iter_is_borrowed = fe.iterable().is_some_and(|it| {
                    expr_yields_borrowed_item_at(it.syntax(), fe.syntax(), depth)
                });
                if pat_has_ref || iter_is_borrowed {
                    return Some(format!(
                        "cannot move {noun}borrowed loop item `{ident}` into `String::from_utf8_lossy_owned`"
                    ));
                }
                return None;
            }
        } else if let Some(ie) = ast::IfExpr::cast(anc.clone()) {
            if ie
                .then_branch()
                .is_some_and(|b| b.syntax().text_range().contains_range(site_range))
                && let Some(cond) = ie.condition()
                && let Some(le) = find_let_expr_binding_ident(cond.syntax(), ident)
            {
                let pat_has_ref = le
                    .pat()
                    .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident));
                let init_borrowed = le
                    .expr()
                    .is_some_and(|e| expr_yields_borrowed_item_at(e.syntax(), ie.syntax(), depth));
                if pat_has_ref || init_borrowed {
                    return Some(format!(
                        "cannot move {noun}borrowed `if let` binding `{ident}` into `String::from_utf8_lossy_owned`"
                    ));
                }
                return None;
            }
        } else if let Some(we) = ast::WhileExpr::cast(anc.clone()) {
            if we
                .loop_body()
                .is_some_and(|b| b.syntax().text_range().contains_range(site_range))
                && let Some(cond) = we.condition()
                && let Some(le) = find_let_expr_binding_ident(cond.syntax(), ident)
            {
                let pat_has_ref = le
                    .pat()
                    .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident));
                let init_borrowed = le
                    .expr()
                    .is_some_and(|e| expr_yields_borrowed_item_at(e.syntax(), we.syntax(), depth));
                if pat_has_ref || init_borrowed {
                    return Some(format!(
                        "cannot move {noun}borrowed `while let` binding `{ident}` into `String::from_utf8_lossy_owned`"
                    ));
                }
                return None;
            }
        } else if let Some(ma) = ast::MatchArm::cast(anc.clone()) {
            if ma
                .pat()
                .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
            {
                let pat_has_ref = ma
                    .pat()
                    .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident));
                let scrut_borrowed = ma
                    .syntax()
                    .ancestors()
                    .find_map(ast::MatchExpr::cast)
                    .and_then(|me| me.expr().map(|e| (me, e)))
                    .is_some_and(|(me, e)| {
                        expr_yields_borrowed_item_at(e.syntax(), me.syntax(), depth)
                    });
                if pat_has_ref || scrut_borrowed {
                    return Some(format!(
                        "cannot move {noun}borrowed match binding `{ident}` into `String::from_utf8_lossy_owned`"
                    ));
                }
                return None;
            }
        } else if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
            if let Some(pl) = cl.param_list() {
                for param in pl.params() {
                    if param
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    {
                        if param
                            .pat()
                            .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident))
                            || param.ty().is_some_and(|ty| {
                                type_is_borrowed_or_shared(&ty)
                                    || (!for_field && type_is_non_vec_u8(&ty))
                            })
                        {
                            return Some(format!(
                                "cannot move {noun}borrowed or non-`Vec<u8>` closure parameter `{ident}`"
                            ));
                        }
                        return None;
                    }
                }
            }
        } else if let Some(fn_node) = ast::Fn::cast(anc) {
            if let Some(pl) = fn_node.param_list() {
                for param in pl.params() {
                    if param
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    {
                        if param
                            .pat()
                            .is_some_and(|p| pat_binds_ident_by_ref(p.syntax(), ident))
                            || param.ty().is_some_and(|ty| {
                                type_is_borrowed_or_shared(&ty)
                                    || (!for_field && type_is_non_vec_u8(&ty))
                            })
                        {
                            return Some(format!(
                                "cannot move {noun}borrowed or non-`Vec<u8>` parameter `{ident}`"
                            ));
                        }
                        return None;
                    }
                }
            }
            break;
        }
    }
    None
}

fn borrowed_field_root_reason(owned: &SyntaxNode, site: &SyntaxNode) -> Option<String> {
    let mut cur = ast_utils::peel_parens(owned);
    ast::FieldExpr::cast(cur.clone())?;
    while let Some(fe) = ast::FieldExpr::cast(cur.clone()) {
        let base = fe.expr()?;
        cur = ast_utils::peel_parens(base.syntax());
    }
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
    borrowed_binding_reason(&ident, site, true, 4)
}

fn expr_yields_borrowed_item_at(expr: &SyntaxNode, site: &SyntaxNode, depth: u8) -> bool {
    if expr_yields_borrowed_item(expr) {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let e = ast_utils::peel_parens(expr);
    if let Some(ident) = extract_binding_ident_str(&e) {
        return borrowed_binding_reason(&ident, site, true, depth - 1).is_some();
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
    let mut cur = ast_utils::peel_parens(owned);
    ast::FieldExpr::cast(cur.clone())?;
    while let Some(fe) = ast::FieldExpr::cast(cur.clone()) {
        let base = fe.expr()?;
        cur = ast_utils::peel_parens(base.syntax());
    }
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
        && segs.len() >= 2
        && matches!(
            segs[segs.len() - 2].as_str(),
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
    borrowed_binding_reason(&ident, site, false, 4)
}

// ============================================================================
// 12. `char-max-len` (1.93::lib::char_max_len_assoc, C1)
// ============================================================================

pub(crate) const CHAR_MAX_LEN: RuleSpec = RuleSpec {
    id: "char-max-len",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["encode_utf8", "encode_utf16"]),
    dispatch: DispatchHints {
        method_names: &["encode_utf8", "encode_utf16"],
        ..DispatchHints::DEFAULT
    },
    check: check_char_max_len,
};

fn check_char_max_len(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((_recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if args.len() != 1 {
        return;
    }
    let (expected_len, const_name) = match strip_raw_ident(m.text()) {
        "encode_utf8" => (4i128, "char::MAX_LEN_UTF8"),
        "encode_utf16" => (2i128, "char::MAX_LEN_UTF16"),
        _ => return,
    };
    let arg = ast_utils::peel_parens(&args[0]);
    let arr_node = if arg.kind() == SyntaxKind::REF_EXPR {
        arg.last_child().map(|c| ast_utils::peel_parens(&c))
    } else {
        Some(arg)
    };
    let Some(arr_node) = arr_node else { return };
    if arr_node.kind() != SyntaxKind::ARRAY_EXPR {
        return;
    }
    // Expect `[0; 4]` / `[0u8; 4]` (repeat array expression with `;`).
    if !arr_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::SEMICOLON)
    {
        return;
    }
    let exprs: Vec<SyntaxNode> = arr_node
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .collect();
    if exprs.len() != 2 {
        return;
    }
    if parse_int_literal_node(&exprs[1]).and_then(|i| i.signed) == Some(expected_len) {
        let char_res = ctx.is_primitive_unshadowed("char", n);
        if char_res == Tri::No {
            ctx.reject(n, "`char` primitive is shadowed in local scope");
            return;
        }
        let mut eb = ctx.emit(exprs[1].text_range(), Some(const_name.to_string()));
        if char_res == Tri::Unknown {
            eb = eb
                .downgrade_to_check("opaque glob import in scope; verify `char` is not shadowed")
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
    }
}

// ============================================================================
// 23. `string-leak` (1.72::lib::string_leak, C3)
// ============================================================================

pub(crate) const STRING_LEAK: RuleSpec = RuleSpec {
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
    if args.len() != 1 {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "leak")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    if ctx.resolves_to(qual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]) == Tri::No {
        return;
    }
    let Some((s_recv, m, m_args)) = ast_utils::match_method_call(&args[0]) else {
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

// ============================================================================
// `str-from-utf8` (1.87::lib::inherent_str_constructors, C1)
// ============================================================================

pub(crate) const STR_FROM_UTF8: RuleSpec = RuleSpec {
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
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(seg) = path.segment() else { return };
    let Some(fn_tok) = seg.name_ref().and_then(|nr| nr.ident_token()) else {
        return;
    };
    let fn_name = strip_raw_ident(fn_tok.text());
    if !matches!(
        fn_name,
        "from_utf8" | "from_utf8_mut" | "from_utf8_unchecked" | "from_utf8_unchecked_mut"
    ) {
        return;
    }
    let Some(qual) = path.qualifier() else {
        return;
    };
    let Some((_lc, q_segs)) = extract_path_segments(qual.syntax()) else {
        return;
    };
    if !matches!(
        q_segs
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["std", "str"] | ["core", "str"]
    ) {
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
    let mut eb = ctx
        .emit(qual.syntax().text_range(), Some("str".to_string()))
        .replacement_kind(ReplacementKind::Path);
    if source_res != Tri::Yes || target_res != Tri::Yes {
        eb = eb
            .downgrade_to_check(
                "opaque glob import in scope; verify `std::str`/`core::str` and primitive `str` are not shadowed",
            )
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

// ============================================================================
// `os-str-display` (1.87::lib::os_str_display, C3 — `OsStr::display` 1.87 / `Path::display` 1.0)
// ============================================================================

pub(crate) const OS_STR_DISPLAY: RuleSpec = RuleSpec {
    id: "os-str-display",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["to_string_lossy"]),
    dispatch: DispatchHints {
        macro_names: MacroNames::Static(&[
            "format",
            "format_args",
            "write",
            "writeln",
            "print",
            "println",
            "eprint",
            "eprintln",
            "panic",
        ]),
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

fn split_top_level_args(src: &str, edition: RustEdition) -> Vec<(usize, usize)> {
    let lexed = LexedBuffer::new(src, edition);
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut seg_start = 0usize;
    for idx in 0..lexed.len() {
        match lexed.kind(idx) {
            SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY => depth += 1,
            SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY => depth -= 1,
            SyntaxKind::COMMA if depth == 0 => {
                let r = lexed.text_range(idx);
                out.push((seg_start, r.start));
                seg_start = r.end;
            }
            _ => {}
        }
    }
    if seg_start <= src.len() && !src[seg_start..].trim().is_empty() {
        out.push((seg_start, src.len()));
    }
    out
}

/// Parses optional `name = <expr>` prefix on a format argument, returning `(Option<name>, val_start, val_end)`.
fn split_named_fmt_arg(
    src: &str,
    start: usize,
    end: usize,
    edition: RustEdition,
) -> (Option<String>, usize, usize) {
    let slice = &src[start..end];
    let lead_ws = slice.len() - slice.trim_start().len();
    let trail_ws = slice.len() - slice.trim_end().len();
    let s = start + lead_ws;
    let e = end.saturating_sub(trail_ws);
    if s >= e {
        return (None, s, e);
    }
    let trimmed = &src[s..e];
    let lexed = LexedBuffer::new(trimmed, edition);
    let mut first_ident: Option<(String, usize)> = None;
    for idx in 0..lexed.len() {
        let k = lexed.kind(idx);
        if is_noise_kind(k) {
            continue;
        }
        if first_ident.is_none() {
            if k == SyntaxKind::IDENT {
                let r = lexed.text_range(idx);
                first_ident = Some((strip_raw_ident(&trimmed[r.start..r.end]).to_string(), r.end));
                continue;
            }
            break;
        }
        if k == SyntaxKind::EQ {
            let eq_end = lexed.text_range(idx).end;
            let rest = &trimmed[eq_end..];
            let rest_ws = rest.len() - rest.trim_start().len();
            return (first_ident.map(|(n, _)| n), s + eq_end + rest_ws, e);
        }
        break;
    }
    (None, s, e)
}

/// Returns `(is_pure_display, extra_arg_refs)` for a Rust format specifier after `:`.
/// Pure Display requires empty `type` (no `?`, `x`, `X`, `o`, `b`, `p`, `e`, `E`) and no `#`.
fn analyze_fmt_spec(
    spec: &str,
    named_map: &[(&str, usize)],
    next_pos: &mut usize,
    non_display_refs: &mut Vec<usize>,
) -> bool {
    if spec.is_empty() {
        return true;
    }
    let mut rest = spec;
    // Optional [[fill]align]
    let mut chars = rest.chars();
    let c0 = chars.next();
    let c1 = chars.next();
    if let Some(ch1) = c1
        && matches!(ch1, '<' | '^' | '>')
    {
        rest = chars.as_str();
    } else if let Some(ch0) = c0
        && matches!(ch0, '<' | '^' | '>')
    {
        rest = &rest[ch0.len_utf8()..];
    }
    // Optional sign `+` / `-`
    if let Some(r) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-')) {
        rest = r;
    }
    // `#` is never valid for Display-only formatting
    if rest.starts_with('#') {
        return false;
    }
    // Optional `0`
    if let Some(r) = rest.strip_prefix('0') {
        rest = r;
    }
    // Optional width (`count` = `integer` | `parameter$`)
    rest = consume_fmt_count(rest, named_map, non_display_refs);
    // Optional `.precision` (`*` | `count`)
    if let Some(after_dot) = rest.strip_prefix('.') {
        if let Some(after_star) = after_dot.strip_prefix('*') {
            non_display_refs.push(*next_pos);
            *next_pos += 1;
            rest = after_star;
        } else {
            rest = consume_fmt_count(after_dot, named_map, non_display_refs);
        }
    }
    // Only accept plain `{}` (empty format spec). Width/alignment/precision (`{:>5}`, `{:10}`,
    // `{:.2}`) still advance positional/named argument tracking above, but are rejected because
    // on Windows `std::ffi::os_str::Display` delegates to `core::wtf8::Wtf8::fmt`, which writes
    // directly without `pad()` or precision truncation after an unpaired UTF-16 surrogate.
    let _ = rest;
    false
}

fn consume_fmt_count<'a>(
    s: &'a str,
    named_map: &[(&str, usize)],
    non_display_refs: &mut Vec<usize>,
) -> &'a str {
    if let Some(dollar) = s.find('$') {
        let param = &s[..dollar];
        if !param.is_empty()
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
            return &s[dollar + 1..];
        }
    }
    let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    &s[digits..]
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
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if bytes.get(i + 1) == Some(&b'{') {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let rel_end = fmt_str[start..].find('}')?;
                let inside = &fmt_str[start..start + rel_end];
                i = start + rel_end + 1;
                let (arg_part, spec_part) = match inside.split_once(':') {
                    Some((a, s)) => (a, s),
                    None => (inside, ""),
                };
                let target_idx: Option<usize> = if arg_part.is_empty() {
                    let idx = next_pos;
                    next_pos += 1;
                    Some(idx)
                } else if arg_part.bytes().all(|b| b.is_ascii_digit()) {
                    arg_part.parse::<usize>().ok()
                } else {
                    named_map
                        .iter()
                        .find(|&&(n, _)| n == arg_part)
                        .map(|&(_, idx)| idx)
                };
                let mut extra_non_display = Vec::new();
                let is_display =
                    analyze_fmt_spec(spec_part, named_map, &mut next_pos, &mut extra_non_display);
                for idx in extra_non_display {
                    if let Some(slot) = used_non_display.get_mut(idx) {
                        *slot = true;
                    }
                }
                if let Some(idx) = target_idx
                    && idx < num_args
                {
                    if is_display {
                        used_display[idx] = true;
                    } else {
                        used_non_display[idx] = true;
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
        && segs.len() >= 2
        && matches!(segs[segs.len() - 2].as_str(), "CStr" | "CString")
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
    let site_start = site.text_range().start();
    for anc in site.ancestors() {
        if anc.kind() == SyntaxKind::STMT_LIST {
            let mut found = None;
            for stmt in anc.children() {
                if stmt.text_range().start() >= site_start {
                    break;
                }
                if let Some(ls) = ast::LetStmt::cast(stmt)
                    && ls
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), &ident))
                {
                    found = Some(ls);
                }
            }
            if let Some(ls) = found {
                return ls.ty().is_some_and(|ty| type_is_cstr(&ty))
                    || ls
                        .initializer()
                        .is_some_and(|init| expr_produces_cstr(init.syntax()));
            }
        } else if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
            if let Some(pl) = cl.param_list() {
                for param in pl.params() {
                    if param
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), &ident))
                    {
                        return param.ty().is_some_and(|ty| type_is_cstr(&ty));
                    }
                }
            }
        } else if let Some(fn_node) = ast::Fn::cast(anc) {
            if let Some(pl) = fn_node.param_list() {
                for param in pl.params() {
                    if param
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), &ident))
                    {
                        return param.ty().is_some_and(|ty| type_is_cstr(&ty));
                    }
                }
            }
            break;
        }
    }
    false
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
    let tt_start = usize::from(tt.syntax().text_range().start());
    let tt_raw = tt.syntax().text().to_string();
    if tt_raw.len() < 2 {
        return;
    }
    let interior = &tt_raw[1..tt_raw.len() - 1];
    let arg_spans = split_top_level_args(interior, ctx.edition());
    if arg_spans.len() <= fmt_idx + 1 {
        return;
    }
    let (fmt_s, fmt_e) = arg_spans[fmt_idx];
    let fmt_src = interior[fmt_s..fmt_e].trim();
    let Ok(fmt_node) = parse_snippet(fmt_src, FragmentEntryPoint::Expr, ctx.edition()) else {
        return;
    };
    let Some(fmt_str) = parse_string_literal_value(&fmt_node) else {
        return;
    };

    let value_arg_spans = &arg_spans[fmt_idx + 1..];
    let mut parsed_args: Vec<(Option<String>, usize, usize)> =
        Vec::with_capacity(value_arg_spans.len());
    for &(s, e) in value_arg_spans {
        parsed_args.push(split_named_fmt_arg(interior, s, e, ctx.edition()));
    }
    let named_map: Vec<(&str, usize)> = parsed_args
        .iter()
        .enumerate()
        .filter_map(|(i, (name, _, _))| name.as_deref().map(|n| (n, i)))
        .collect();
    let Some(display_only_flags) =
        parse_display_only_arg_flags(&fmt_str, parsed_args.len(), &named_map)
    else {
        return;
    };

    for (i, &(_, val_s, val_e)) in parsed_args.iter().enumerate() {
        if val_s >= val_e {
            continue;
        }
        let val_src = &interior[val_s..val_e];
        if !val_src.contains("to_string_lossy") {
            continue;
        }
        let Ok(val_node) = parse_snippet(val_src, FragmentEntryPoint::Expr, ctx.edition()) else {
            continue;
        };
        let peeled = ast_utils::peel_parens(&val_node);
        if ast::MethodCallExpr::cast(peeled.clone())
            .and_then(|mc_expr| mc_expr.generic_arg_list())
            .is_some()
        {
            continue;
        }
        let Some((recv, m, m_args)) = ast_utils::match_method_call(&peeled) else {
            continue;
        };
        if strip_raw_ident(m.text()) != "to_string_lossy" || !m_args.is_empty() {
            continue;
        }
        if !display_only_flags[i] {
            ctx.reject(
                n,
                "`OsStr::display()` formats non-Display specifiers (such as `{:?}`) differently from `to_string_lossy()`",
            );
            continue;
        }
        if looks_like_cstr_receiver(&recv, n) {
            ctx.reject(n, "`CStr` / `CString` does not have a `.display()` method");
            continue;
        }
        let span_start = tt_start + 1 + val_s + usize::from(peeled.text_range().start());
        let span_end = tt_start + 1 + val_s + usize::from(peeled.text_range().end());
        if ctx.tree_text.get(span_start..span_end) != Some(peeled.text().to_string().as_str()) {
            continue;
        }
        let repl = format!("{}.display()", sugg::recv(&recv));
        ctx.emit(
            TextRange::new((span_start as u32).into(), (span_end as u32).into()),
            Some(repl),
        )
        .verified_by(VerifiedBy::Build);
    }
}
