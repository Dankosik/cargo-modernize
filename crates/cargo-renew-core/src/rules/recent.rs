//! Executable Rust CST rules for releases `1.88..=1.100` (`C1` and safe `C3`).

use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{
    Tri, eval_const_int_ast, expr_is_tail_of_callable, extract_binding_ident_str, is_let_condition,
    is_place_expr, is_pure_value_expr, is_unused_after_stmt_slice, same_pure_expr,
};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasLoopBody, HasName};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, RustEdition, SyntaxKind, SyntaxNode, TextRange, ast,
    ast_utils, is_noise_kind, literal_pattern_bytes, non_noise_tokens, parse_int_literal_node,
    parse_snippet, strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] = &[
    DURATION_UNITS,
    STRIP_CIRCUMFIX,
    BOOL_OK_OR,
    ASSERT_MATCHES,
    ARRAY_WINDOWS,
    RESULT_FLATTEN,
    CELL_UPDATE,
    IF_LET_GUARD,
    TRIM_AFFIX,
    BOOL_TOGGLE,
    FROM_UTF8_LOSSY_OWNED,
    CHAR_MAX_LEN,
    CFG_BOOLEAN_LITERALS,
    SLICE_AS_ARRAY,
    BOX_INTO_NON_NULL,
    MAP_OR_DEFAULT,
    VEC_FROM_FN,
    NON_NULL_FROM_REF,
    FLOOR_CHAR_BOUNDARY,
    PATH_IS_EMPTY,
    CFG_SELECT,
    LOCAL_KEY_CELL_UPDATE,
];

// ============================================================================
// 1. `duration-units` (1.91::lib::duration_constructors_lite, C1)
// ============================================================================

pub(crate) const DURATION_UNITS: RuleSpec = RuleSpec {
    id: "duration-units",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["from_secs"]),
    scans_macro_defs: false,
    check: check_duration_units,
};

fn check_duration_units(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
    let is_from_secs = path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "from_secs");
    if !is_from_secs {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(
        qual.syntax(),
        &[
            "core::time::Duration",
            "std::time::Duration",
            "tokio::time::Duration",
        ],
    );
    if res == Tri::No {
        ctx.reject(
            n,
            "qualifier does not resolve to `core::time::Duration` / `std::time::Duration`",
        );
        return;
    }
    let arg = ast_utils::peel_parens(&args[0]);
    let Some((secs, suffix)) = eval_const_int_ast(&arg) else {
        ctx.reject(
            n,
            "argument to `Duration::from_secs` is not a constant integer expression",
        );
        return;
    };
    if secs < 60 {
        ctx.reject(n, "duration is smaller than 60 seconds");
        return;
    }
    let suf = suffix.as_deref().unwrap_or("");
    let (method, rendered_arg) = if secs % 3600 == 0 {
        ("from_hours", format!("{}{suf}", secs / 3600))
    } else if secs % 60 == 0 {
        ("from_mins", format!("{}{suf}", secs / 60))
    } else {
        ctx.reject(n, "second count is not an exact multiple of 60 or 3600");
        return;
    };
    let repl = format!("{}::{method}({rendered_arg})", qual.syntax().text());
    let mut eb = ctx.emit(n.text_range(), Some(repl)).specificity(30);
    if res == Tri::Unknown {
        eb = eb
            .downgrade_to_check("verify `Duration` resolves to `core::time::Duration`")
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

// ============================================================================
// 2. `strip-circumfix` (1.98::lib::strip_circumfix, C3)
// ============================================================================

pub(crate) const STRIP_CIRCUMFIX: RuleSpec = RuleSpec {
    id: "strip-circumfix",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::any_ident(&["strip_prefix", "strip_suffix", "starts_with"]),
    scans_macro_defs: false,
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
                let (p, q, lazy_arg) =
                    match (strip_raw_ident(m1.text()), strip_raw_ident(m2.text())) {
                        ("strip_prefix", "strip_suffix") => (&a1[0], &a2[0], &a2[0]),
                        ("strip_suffix", "strip_prefix") => (&a2[0], &a1[0], &a2[0]),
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
                let repl = format!(
                    "{}.strip_circumfix({}, {})",
                    sugg::recv(&s),
                    p.text(),
                    q.text()
                );
                ctx.emit(n.text_range(), Some(repl))
                    .verified_by(VerifiedBy::Build)
                    .preserved_holes(vec![s.text_range(), p.text_range(), q.text_range()]);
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
            let repl = format!(
                "{}.strip_circumfix({}, {})",
                sugg::recv(&s),
                a1[0].text(),
                args[0].text()
            );
            ctx.emit(n.text_range(), Some(repl))
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![
                    s.text_range(),
                    a1[0].text_range(),
                    args[0].text_range(),
                ]);
        }
    } else if let Some((lhs, rhs)) = ast_utils::match_bin_op(n, SyntaxKind::AMP2)
        && let (Some((s1, m1, a1)), Some((s2, m2, a2))) = (
            ast_utils::match_method_call(&lhs),
            ast_utils::match_method_call(&rhs),
        )
        && strip_raw_ident(m1.text()) == "starts_with"
        && strip_raw_ident(m2.text()) == "ends_with"
        && a1.len() == 1
        && a2.len() == 1
        && same_pure_expr(&s1, &s2)
    {
        if subtree_has_escaping_control_flow(&a2[0]) {
            ctx.reject(
                n,
                "suffix pattern contains escaping control flow that previously ran only when `starts_with` was true",
            );
            return;
        }
        // `s.starts_with(p) && s.ends_with(q)` is NOT equivalent to `s.strip_circumfix(p, q).is_some()`
        // when `p` and `q` can overlap (e.g. `s = "\""` with `p = '"', q = '"'`, or `s = "aba"` with `"ab"`, `"ba"`).
        if !patterns_cannot_overlap(&a1[0], &a2[0]) {
            ctx.reject(
                n,
                "prefix and suffix patterns may overlap; `starts_with(p) && ends_with(q)` differs from `strip_circumfix(p, q).is_some()` on short overlapping inputs",
            );
            return;
        }
        let repl = format!(
            "{}.strip_circumfix({}, {}).is_some()",
            sugg::recv(&s1),
            a1[0].text(),
            a2[0].text()
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Reading)
            .preserved_holes(vec![
                s1.text_range(),
                a1[0].text_range(),
                a2[0].text_range(),
            ]);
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
// 3. `bool-ok-or` (1.98::lib::bool_to_result, C1/C3)
// ============================================================================

pub(crate) const BOOL_OK_OR: RuleSpec = RuleSpec {
    id: "bool-ok-or",
    root_kinds: &[
        SyntaxKind::IF_EXPR,
        SyntaxKind::METHOD_CALL_EXPR,
        SyntaxKind::STMT_LIST,
    ],
    filter: DetectorFilter::any_ident(&["Ok", "Err", "then_some"]),
    scans_macro_defs: false,
    check: check_bool_ok_or,
};

fn is_ok_unit(expr: &SyntaxNode) -> bool {
    let e = ast_utils::peel_blocks_and_parens(expr);
    ast_utils::extract_call_1(&e, &["Ok"])
        .or_else(|| ast_utils::extract_call_1(&e, &["core", "result", "Result", "Ok"]))
        .or_else(|| ast_utils::extract_call_1(&e, &["std", "result", "Result", "Ok"]))
        .is_some_and(|arg| ast_utils::peel_parens(&arg).text() == "()")
}

fn extract_err_arg(expr: &SyntaxNode) -> Option<SyntaxNode> {
    let e = ast_utils::peel_blocks_and_parens(expr);
    ast_utils::extract_call_1(&e, &["Err"])
        .or_else(|| ast_utils::extract_call_1(&e, &["core", "result", "Result", "Err"]))
        .or_else(|| ast_utils::extract_call_1(&e, &["std", "result", "Result", "Err"]))
}

/// Returns `true` when inverting `cond` (for reversed `if cond { Err(e) } else { Ok(()) }` or
/// early-return `if cond { return Err(e); } Ok(())`) stays concise and readable:
/// - `!inner` (removes negation),
/// - `a == b` / `a != b` (flips equality without introducing `!`),
/// - a simple boolean flag/field (`flag`, `self.expired`), never calls/method chains (`!x.is_none()`,
///   `!s.trim().is_empty()`, `!matches!(...)`) or compound/ordering expressions (`!(a && !b)`, `!(x > max)`).
fn cond_negates_cleanly(cond: &SyntaxNode) -> bool {
    if cond.text().to_string().contains('\n') {
        return false;
    }
    let stripped = ast_utils::peel_parens(cond);
    if matches!(
        stripped.kind(),
        SyntaxKind::PATH_EXPR | SyntaxKind::FIELD_EXPR
    ) {
        return true;
    }
    if stripped.kind() == SyntaxKind::PREFIX_EXPR
        && stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
        && stripped.last_child().is_some()
    {
        return true;
    }
    if stripped.kind() == SyntaxKind::BIN_EXPR {
        return stripped
            .children_with_tokens()
            .filter_map(|e| e.into_token())
            .find(|t| !crate::syntax_adapter::is_noise_kind(t.kind()))
            .is_some_and(|op| matches!(op.kind(), SyntaxKind::EQ2 | SyntaxKind::NEQ));
    }
    false
}

/// Returns `true` when `stmt_list` has an earlier `if ... { return Err(...); }` guard before the
/// final guard pair, so rewriting only the last guard would break vertical validation symmetry.
fn has_preceding_err_return_guard(stmt_list: &SyntaxNode) -> bool {
    let stmts: Vec<SyntaxNode> = stmt_list
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if stmts.len() < 3 {
        return false;
    }
    for stmt in &stmts[..stmts.len() - 2] {
        let if_node = if stmt.kind() == SyntaxKind::EXPR_STMT {
            let Some(first) = stmt.first_child() else {
                continue;
            };
            first
        } else {
            stmt.clone()
        };
        let Some(if_expr) = ast::IfExpr::cast(if_node) else {
            continue;
        };
        if if_expr.else_branch().is_some() {
            continue;
        }
        let Some(then_blk) = if_expr.then_branch() else {
            continue;
        };
        let Some(inner_sl) = then_blk.stmt_list() else {
            continue;
        };
        let inner_stmts: Vec<SyntaxNode> = inner_sl
            .syntax()
            .children()
            .filter(|c| c.kind() != SyntaxKind::ATTR)
            .collect();
        let Some(last_stmt) = inner_stmts.last() else {
            continue;
        };
        let only = if last_stmt.kind() == SyntaxKind::EXPR_STMT {
            let Some(first) = last_stmt.first_child() else {
                continue;
            };
            first
        } else {
            last_stmt.clone()
        };
        if let Some(ret) = ast::ReturnExpr::cast(only)
            && ret
                .expr()
                .is_some_and(|e| extract_err_arg(e.syntax()).is_some())
        {
            return true;
        }
    }
    false
}

fn check_bool_ok_or(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    // Form A: `cond.then_some(()).ok_or(e)` / `cond.then_some(()).ok_or_else(f)`
    if let Some((recv, m, args)) = ast_utils::match_method_call(n)
        && args.len() == 1
    {
        let m_name = strip_raw_ident(m.text());
        if matches!(m_name, "ok_or" | "ok_or_else")
            && let Some((cond, m1, a1)) = ast_utils::match_method_call(&recv)
            && strip_raw_ident(m1.text()) == "then_some"
            && a1.len() == 1
            && ast_utils::peel_parens(&a1[0]).text() == "()"
        {
            let repl = format!("{}.{m_name}({})", sugg::recv(&cond), args[0].text());
            ctx.emit(n.text_range(), Some(repl))
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![cond.text_range(), args[0].text_range()]);
        }
        return;
    }

    // Form B: `if cond { Ok(()) } else { Err(e) }` and reversed
    if let Some(if_expr) = ast::IfExpr::cast(n.clone()) {
        if super::is_else_if_branch(n) {
            ctx.reject(
                n,
                "cannot replace an `else if` branch with a bare expression",
            );
            return;
        }
        if ctx.is_unshadowed_prelude("Ok", n) == Tri::No
            || ctx.is_unshadowed_prelude("Err", n) == Tri::No
        {
            ctx.reject(n, "`Ok` or `Err` is shadowed in scope");
            return;
        }
        let (Some(cond), Some(then_b), Some(ast::ElseBranch::Block(else_b))) = (
            if_expr.condition(),
            if_expr.then_branch(),
            if_expr.else_branch(),
        ) else {
            return;
        };
        if is_let_condition(cond.syntax()) {
            ctx.reject(n, "`if let` condition cannot use `bool::ok_or`");
            return;
        }
        let (negate, err_expr) = if is_ok_unit(then_b.syntax())
            && let Some(e) = extract_err_arg(else_b.syntax())
        {
            (false, e)
        } else if is_ok_unit(else_b.syntax())
            && let Some(e) = extract_err_arg(then_b.syntax())
        {
            (true, e)
        } else {
            return;
        };
        if negate && !cond_negates_cleanly(cond.syntax()) {
            ctx.reject(
                n,
                "negating condition for `bool::ok_or` produces less readable `(!(...))`",
            );
            return;
        }
        let recv = if negate {
            sugg::negate_recv(cond.syntax())
        } else {
            sugg::recv(cond.syntax())
        };
        let repl = if is_pure_value_expr(&err_expr) {
            format!("{recv}.ok_or({})", err_expr.text())
        } else if subtree_has_escaping_control_flow(&err_expr) {
            ctx.reject(
                n,
                "error expression contains escaping control flow (`?`/`.await`/`return`/`break`) and cannot be wrapped in `ok_or_else(|| ...)`",
            );
            return;
        } else {
            format!("{recv}.ok_or_else(|| {})", err_expr.text())
        };
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![cond.syntax().text_range(), err_expr.text_range()]);
        return;
    }

    // Form C: Early-return pair at tail of callable: `if !cond { return Err(e); } Ok(())`
    if n.kind() == SyntaxKind::STMT_LIST
        && let Some((cond, ret_val, tail_val, span)) = ast_utils::match_if_return_pair(n)
        && expr_is_tail_of_callable(&tail_val)
        && !is_let_condition(&cond)
        && ctx.is_unshadowed_prelude("Ok", n) != Tri::No
        && ctx.is_unshadowed_prelude("Err", n) != Tri::No
        && is_ok_unit(&tail_val)
        && let Some(err_expr) = extract_err_arg(&ret_val)
    {
        if !cond_negates_cleanly(&cond) {
            ctx.reject(
                n,
                "early-return guard condition does not simplify cleanly under negation (keep `if ... { return Err(...); }` for readability)",
            );
            return;
        }
        if has_preceding_err_return_guard(n) {
            ctx.reject(
                n,
                "preceded by another `if ... { return Err(...); }` guard in the same block; keeping final guard preserves validation symmetry",
            );
            return;
        }
        let recv = sugg::negate_recv(&cond);
        let repl = if is_pure_value_expr(&err_expr) {
            format!("{recv}.ok_or({})", err_expr.text())
        } else if subtree_has_escaping_control_flow(&err_expr) {
            ctx.reject(
                n,
                "error expression contains escaping control flow (`?`/`.await`/`return`/`break`) and cannot be wrapped in `ok_or_else(|| ...)`",
            );
            return;
        } else {
            format!("{recv}.ok_or_else(|| {})", err_expr.text())
        };
        ctx.emit(span, Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_return_pair(true)
            .preserved_holes(vec![cond.text_range(), err_expr.text_range()]);
    }
}

// ============================================================================
// 4. `assert-matches` (1.96::lib::assert_matches, C3)
// ============================================================================

pub(crate) const ASSERT_MATCHES: RuleSpec = RuleSpec {
    id: "assert-matches",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["assert", "debug_assert"]),
    scans_macro_defs: false,
    check: check_assert_matches,
};

fn check_assert_matches(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.in_const(n) == Some(true) {
        ctx.reject(n, "`assert_matches!` is not usable in `const` context");
        return;
    }
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    let (core_m, std_m) = if ast_utils::path_eq_segments(path.syntax(), &["assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["core", "assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["std", "assert"])
    {
        ("core::assert_matches", "std::assert_matches")
    } else if ast_utils::path_eq_segments(path.syntax(), &["debug_assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["core", "debug_assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["std", "debug_assert"])
    {
        ("core::debug_assert_matches", "std::debug_assert_matches")
    } else {
        return;
    };

    let Some(tt) = mc.token_tree() else { return };
    let tt_text = tt.syntax().text().to_string();
    let Some(inner) = tt_text.get(1..tt_text.len().saturating_sub(1)) else {
        return;
    };
    let (cond_src, rest_msg) = ast_utils::split_first_top_comma(inner, ctx.edition());
    let Ok(cond_expr) = parse_snippet(cond_src, FragmentEntryPoint::Expr, ctx.edition()) else {
        return;
    };
    let cond_expr = ast_utils::peel_parens(&cond_expr);

    let edition = ctx.edition();
    let extract_matches_args = |e: &SyntaxNode| -> Option<String> {
        let mac = ast::MacroExpr::cast(e.clone()).and_then(|me| me.macro_call())?;
        let mp = mac.path()?;
        let is_m = ast_utils::path_eq_segments(mp.syntax(), &["matches"])
            || ast_utils::path_eq_segments(mp.syntax(), &["core", "matches"])
            || ast_utils::path_eq_segments(mp.syntax(), &["std", "matches"]);
        if !is_m {
            return None;
        }
        let mtt = mac.token_tree()?.syntax().text().to_string();
        let inner_raw = mtt.get(1..mtt.len().saturating_sub(1))?;
        Some(strip_trailing_comma_before_comments(inner_raw, edition))
    };

    if let Some(m_args_raw) = extract_matches_args(&cond_expr) {
        let Some(qual) = sugg::qualify_root_mod(ctx, n, core_m, std_m) else {
            return;
        };
        let indent = ctx.line_indent(n);
        let msg_raw = rest_msg.filter(|m| !m.trim().is_empty());
        let is_multiline = m_args_raw.contains('\n') || msg_raw.is_some_and(|m| m.contains('\n'));
        let repl = if is_multiline {
            let arg_indent = format!("{indent}    ");
            let args_block = reindent_multiline_block(&m_args_raw, &arg_indent);
            match msg_raw {
                Some(m) => {
                    let msg_block = reindent_multiline_block(m, &arg_indent);
                    if sugg::ends_with_line_comment(&args_block) {
                        format!(
                            "{qual}!(\n{args_block}\n{arg_indent}, {}\n{indent})",
                            msg_block.trim_start()
                        )
                    } else {
                        format!("{qual}!(\n{args_block},\n{msg_block}\n{indent})")
                    }
                }
                None => format!("{qual}!(\n{args_block}\n{indent})"),
            }
        } else {
            let m_args = m_args_raw.trim();
            match msg_raw.map(str::trim) {
                Some(m) => {
                    let tail = if sugg::ends_with_line_comment(m) {
                        format!("\n{indent})")
                    } else {
                        ")".to_string()
                    };
                    if sugg::ends_with_line_comment(m_args) {
                        format!("{qual}!({m_args}\n{indent}    , {m}{tail}")
                    } else {
                        format!("{qual}!({m_args}, {m}{tail}")
                    }
                }
                None => {
                    if sugg::ends_with_line_comment(m_args) {
                        format!("{qual}!({m_args}\n{indent})")
                    } else {
                        format!("{qual}!({m_args})")
                    }
                }
            }
        };
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build);
    } else if count_all_matches_tree(&cond_expr, &extract_matches_args).is_some_and(|c| c >= 2) {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
    }
}

/// Removes a trailing comma before any trailing whitespace/comments inside macro arguments,
/// preventing double commas when appending a format message to `assert_matches!`.
fn strip_trailing_comma_before_comments(raw: &str, edition: RustEdition) -> String {
    let lexed = LexedBuffer::new(raw, edition);
    for idx in (0..lexed.len()).rev() {
        let kind = lexed.kind(idx);
        if is_noise_kind(kind) {
            continue;
        }
        if kind == SyntaxKind::COMMA {
            let range = lexed.text_range(idx);
            let mut out = String::with_capacity(raw.len().saturating_sub(range.len()));
            out.push_str(&raw[..range.start]);
            out.push_str(&raw[range.end..]);
            return out;
        }
        break;
    }
    raw.to_string()
}

/// Re-indents a multi-line macro argument snippet to `target_indent` while preserving relative
/// indentation of nested lines.
fn reindent_multiline_block(raw: &str, target_indent: &str) -> String {
    let all_lines: Vec<&str> = raw.lines().collect();
    let start = all_lines
        .iter()
        .position(|l| !l.trim().is_empty())
        .unwrap_or(all_lines.len());
    let end = all_lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .map_or(start, |i| i + 1);
    let kept = &all_lines[start..end];
    if kept.is_empty() {
        return String::new();
    }
    let first_has_no_indent = kept.len() > 1
        && start == 0
        && !raw.starts_with(['\n', '\r'])
        && kept[0].bytes().take_while(|&b| b == b' ').count() == 0;
    let scan_slice = if first_has_no_indent {
        &kept[1..]
    } else {
        kept
    };
    let min_indent = scan_slice
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.bytes().take_while(|&b| b == b' ').count())
        .min()
        .unwrap_or(0);

    let mut out = Vec::with_capacity(kept.len());
    for (idx, &line) in kept.iter().enumerate() {
        if line.trim().is_empty() {
            out.push(String::new());
        } else if idx == 0 && first_has_no_indent {
            out.push(format!("{target_indent}{}", line.trim_end()));
        } else {
            let leading = line.bytes().take_while(|&b| b == b' ').count();
            let stripped = &line[leading.min(min_indent)..];
            out.push(format!("{target_indent}{}", stripped.trim_end()));
        }
    }
    out.join("\n")
}

fn count_all_matches_tree(
    expr: &SyntaxNode,
    extract_matches_args: &impl Fn(&SyntaxNode) -> Option<String>,
) -> Option<usize> {
    let e = ast_utils::peel_parens(expr);
    if extract_matches_args(&e).is_some() {
        return Some(1);
    }
    if let Some((lhs, rhs)) = ast_utils::match_bin_op(&e, SyntaxKind::AMP2)
        .or_else(|| ast_utils::match_bin_op(&e, SyntaxKind::PIPE2))
    {
        let a = count_all_matches_tree(&lhs, extract_matches_args)?;
        let b = count_all_matches_tree(&rhs, extract_matches_args)?;
        return Some(a + b);
    }
    None
}

// ============================================================================
// 5. `array-windows` (1.94::lib::array_windows, C3)
// ============================================================================

pub(crate) const ARRAY_WINDOWS: RuleSpec = RuleSpec {
    id: "array-windows",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["windows"]),
    scans_macro_defs: false,
    check: check_array_windows,
};

fn check_array_windows(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "windows" || args.len() != 1 {
        return;
    }
    let Some(int_lit) = parse_int_literal_node(&args[0]) else {
        ctx.reject(
            n,
            "`windows(...)` argument is not a constant integer literal",
        );
        return;
    };
    let Some(val) = int_lit
        .unsigned
        .or_else(|| int_lit.signed.and_then(|v| u128::try_from(v).ok()))
    else {
        return;
    };
    if val == 0 {
        ctx.reject(
            n,
            "`windows(0)` always panics and cannot use `array_windows::<0>()`",
        );
        return;
    }
    let repl = format!("{}.array_windows::<{val}>()", sugg::recv(&recv));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
}

// ============================================================================
// 6. `result-flatten` (1.89::lib::result_flattening, C3)
// ============================================================================

pub(crate) const RESULT_FLATTEN: RuleSpec = RuleSpec {
    id: "result-flatten",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::any_ident(&["and_then", "Err"]),
    scans_macro_defs: false,
    check: check_result_flatten,
};

fn is_result_variant_path(path: &SyntaxNode, variant: &str, ctx: &RuleCtx<'_>) -> bool {
    if ast_utils::path_eq_segments(path, &[variant]) {
        return ctx.is_unshadowed_prelude(variant, path) != Tri::No;
    }
    if ast_utils::path_eq_segments(path, &["Result", variant]) {
        return ctx.is_unshadowed_prelude("Result", path) != Tri::No;
    }
    ast_utils::path_eq_segments(path, &["core", "result", "Result", variant])
        || ast_utils::path_eq_segments(path, &["std", "result", "Result", variant])
}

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
// 7. `cell-update` (1.88::lib::cell_update, C3)
// ============================================================================

pub(crate) const CELL_UPDATE: RuleSpec = RuleSpec {
    id: "cell-update",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["set", "get"]),
    scans_macro_defs: false,
    check: check_cell_update,
};

fn check_cell_update(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "set" || args.len() != 1 {
        return;
    }
    if !(is_place_expr(&recv) || is_pure_value_expr(&recv)) {
        return;
    }
    // Pattern 1: `c.set(f(c.get()))`
    if let Some((callee, c_args)) = ast_utils::match_call(&args[0])
        && c_args.len() == 1
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(&c_args[0])
        && strip_raw_ident(gm.text()) == "get"
        && g_args.is_empty()
        && same_pure_expr(&recv, &get_recv)
        && callee.kind() == SyntaxKind::PATH_EXPR
    {
        let repl = format!("{}.update({})", sugg::recv(&recv), callee.text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), callee.text_range()]);
        return;
    }
    // Pattern 2: `c.set(c.get() <op> rhs)`
    if args[0].kind() == SyntaxKind::BIN_EXPR
        && let Some(lhs) = args[0].first_child()
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(&lhs)
        && strip_raw_ident(gm.text()) == "get"
        && g_args.is_empty()
        && same_pure_expr(&recv, &get_recv)
    {
        let rhs_opt = args[0]
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .nth(1);
        let Some(rhs) = rhs_opt else { return };
        if subtree_has_escaping_control_flow(&rhs) {
            ctx.reject(
                n,
                "right-hand side contains escaping control flow and cannot be moved into `Cell::update` closure",
            );
            return;
        }
        let Some(&param) = ["v", "cur", "val", "prev", "x"]
            .iter()
            .find(|&&cand| !ast_utils::mentions_ident(&rhs, cand))
        else {
            ctx.reject(n, "could not pick non-shadowing closure parameter name");
            return;
        };
        let full_arg = args[0].text().to_string();
        let lhs_txt = lhs.text().to_string();
        if let Some(rest) = full_arg.strip_prefix(&lhs_txt) {
            let repl = format!("{}.update(|{param}| {param}{rest})", sugg::recv(&recv));
            ctx.emit(n.text_range(), Some(repl))
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![recv.text_range()]);
        }
    }
}

// ============================================================================
// 8. `if-let-guard` (1.95::lang::if_let_guard, C3 with fallthrough safety gate)
// ============================================================================

pub(crate) const IF_LET_GUARD: RuleSpec = RuleSpec {
    id: "if-let-guard",
    root_kinds: &[SyntaxKind::MATCH_ARM],
    filter: DetectorFilter::tokens(&[SyntaxKind::MATCH_KW, SyntaxKind::IF_KW, SyntaxKind::LET_KW]),
    scans_macro_defs: false,
    check: check_if_let_guard,
};

fn is_irrefutable_catch_all_pat(pat: &SyntaxNode) -> bool {
    let p = ast_utils::peel_parens(pat);
    if p.kind() == SyntaxKind::WILDCARD_PAT {
        return true;
    }
    if let Some(ip) = ast::IdentPat::cast(p) {
        // Plain identifier binding like `other => {}` without `@ subpat` is irrefutable catch-all,
        // provided it isn't a capitalized enum variant or constant (`None`, `Foo`).
        if ip.pat().is_none()
            && let Some(tok) = ip.name().and_then(|nm| nm.ident_token())
        {
            let name = strip_raw_ident(tok.text());
            return name == "_" || name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_');
        }
    }
    false
}

fn check_if_let_guard(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(arm) = ast::MatchArm::cast(n.clone()) else {
        return;
    };
    if arm.guard().is_some() {
        ctx.reject(n, "match arm already has a guard");
        return;
    }
    let Some(body) = arm.expr() else { return };
    let body_peeled = ast_utils::peel_blocks_and_parens(body.syntax());
    let Some(if_expr) = ast::IfExpr::cast(body_peeled) else {
        return;
    };
    let Some(cond) = if_expr.condition() else {
        return;
    };
    if !is_let_condition(cond.syntax()) {
        return;
    }
    // Only suggest lifting `if let` into a match guard when:
    // 1. There is NO `else` branch.
    // 2. There is a subsequent unguarded irrefutable catch-all arm (`_ => {}` / `_ => ()`)
    //    so failing the guard remains exhaustive (avoiding E0004 non-exhaustive match!).
    // 3. Every subsequent arm up to that catch-all has an empty body (`{}` / `()`), preventing
    //    silent fallthrough behavior changes!
    if if_expr.else_branch().is_some() {
        ctx.reject(n, "`if let` has an `else` branch");
        return;
    }
    let mut has_catch_all_wildcard = false;
    let mut next = n.next_sibling();
    while let Some(sib) = next {
        if let Some(sib_arm) = ast::MatchArm::cast(sib.clone())
            && let Some(sib_body) = sib_arm.expr()
        {
            let compact: String = sib_body
                .syntax()
                .text()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if compact != "()" && compact != "{}" {
                ctx.reject(
                    n,
                    "subsequent match arm has non-empty body; lifting `if let` into a guard would change fallthrough semantics",
                );
                return;
            }
            if sib_arm.guard().is_none()
                && sib_arm
                    .pat()
                    .is_some_and(|p| is_irrefutable_catch_all_pat(p.syntax()))
            {
                has_catch_all_wildcard = true;
                break;
            }
        }
        next = sib.next_sibling();
    }
    if !has_catch_all_wildcard {
        ctx.reject(
            n,
            "no subsequent unguarded wildcard arm (`_ => {}`); lifting `if let` into a guard would make the match non-exhaustive (E0004)",
        );
        return;
    }
    // Emit diagnostic-only (check with `cargo check` for `E0507` move out of borrowed binding).
    ctx.emit(ast_utils::non_attr_range(n), None)
        .verified_by(VerifiedBy::Build);
}

// ============================================================================
// 9. `trim-affix` (1.100::lib::trim_prefix_suffix, C3 — strictly `strip_*.unwrap_or`)
// ============================================================================

pub(crate) const TRIM_AFFIX: RuleSpec = RuleSpec {
    id: "trim-affix",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["strip_prefix", "strip_suffix"]),
    scans_macro_defs: false,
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
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![s.text_range(), a1[0].text_range()]);
}

// ============================================================================
// 10. `bool-toggle` (1.100::lib::bool_toggle, C3)
// ============================================================================

pub(crate) const BOOL_TOGGLE: RuleSpec = RuleSpec {
    id: "bool-toggle",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::EQ, SyntaxKind::BANG]),
    scans_macro_defs: false,
    check: check_bool_toggle,
};

fn check_bool_toggle(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((lhs, rhs)) = ast_utils::match_bin_op(n, SyntaxKind::EQ) else {
        return;
    };
    if !is_place_expr(&lhs) {
        return;
    }
    let rhs = ast_utils::peel_parens(&rhs);
    if rhs.kind() != SyntaxKind::PREFIX_EXPR
        || !rhs
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
    {
        return;
    }
    let Some(inner) = rhs.last_child() else {
        return;
    };
    if !same_pure_expr(&lhs, &inner) {
        return;
    }
    let repl = format!("{}.toggle()", sugg::recv(&lhs));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![lhs.text_range()]);
}

// ============================================================================
// 11. `from-utf8-lossy-owned` (1.99::lib::string_from_utf8_lossy_owned, C1)
// ============================================================================

pub(crate) const FROM_UTF8_LOSSY_OWNED: RuleSpec = RuleSpec {
    id: "from-utf8-lossy-owned",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["from_utf8_lossy"]),
    scans_macro_defs: false,
    check: check_from_utf8_lossy_owned,
};

fn check_from_utf8_lossy_owned(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if !args.is_empty()
        || !matches!(
            strip_raw_ident(m.text()),
            "into_owned" | "to_owned" | "to_string"
        )
    {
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
    if let Some(ident) = extract_binding_ident_str(&owned)
        && !is_unused_after_stmt_slice(&ident, n)
    {
        ctx.reject(
            n,
            format!("`{ident}` is still used later in the block and cannot be moved into `from_utf8_lossy_owned`"),
        );
        return;
    }
    let repl = format!(
        "{}::from_utf8_lossy_owned({})",
        qual.syntax().text(),
        owned.text()
    );
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![owned.text_range()]);
}

// ============================================================================
// 12. `char-max-len` (1.93::lib::char_max_len_assoc, C1)
// ============================================================================

pub(crate) const CHAR_MAX_LEN: RuleSpec = RuleSpec {
    id: "char-max-len",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["encode_utf8", "encode_utf16"]),
    scans_macro_defs: false,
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
        ctx.emit(exprs[1].text_range(), Some(const_name.to_string()));
    }
}

// ============================================================================
// 13. `cfg-boolean-literals` (1.88::lang::cfg_boolean_literals, C1)
// ============================================================================

pub(crate) const CFG_BOOLEAN_LITERALS: RuleSpec = RuleSpec {
    id: "cfg-boolean-literals",
    root_kinds: &[SyntaxKind::ATTR],
    filter: DetectorFilter::any_ident(&["cfg", "cfg_attr"]),
    scans_macro_defs: false,
    check: check_cfg_boolean_literals,
};

fn check_cfg_boolean_literals(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let toks: Vec<_> = non_noise_tokens(n).collect();
    let (Some(first), Some(last)) = (toks.first(), toks.last()) else {
        return;
    };
    let compact: String = toks.iter().map(|t| t.text()).collect();
    let span = TextRange::new(first.text_range().start(), last.text_range().end());
    if compact == "#[cfg(all())]" {
        ctx.emit(span, Some("#[cfg(true)]".to_string()))
            .replacement_kind(ReplacementKind::Attr);
    } else if compact == "#[cfg(any())]" {
        ctx.emit(span, Some("#[cfg(false)]".to_string()))
            .replacement_kind(ReplacementKind::Attr);
    }
}

// ============================================================================
// 14. `slice-as-array` (1.93::lib::core_slice_as_array, C3)
// ============================================================================

pub(crate) const SLICE_AS_ARRAY: RuleSpec = RuleSpec {
    id: "slice-as-array",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_from", "ok"]),
    scans_macro_defs: false,
    check: check_slice_as_array,
};

fn check_slice_as_array(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "ok" || !args.is_empty() {
        return;
    }
    let Some((callee, c_args)) = ast_utils::match_call(&recv) else {
        return;
    };
    if c_args.len() != 1 {
        return;
    }
    let callee_txt: String = callee
        .text()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    // Matches `<&[T; N]>::try_from(s).ok()` or `<&mut [T; N]>::try_from(s).ok()`
    if !callee_txt.ends_with(">::try_from") {
        return;
    }
    let Some(inner) = callee_txt
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix(">::try_from"))
    else {
        return;
    };
    let (method, arr_part) = if let Some(rest) = inner.strip_prefix("&mut[") {
        ("as_mut_array", rest)
    } else if let Some(rest) = inner.strip_prefix("&[") {
        ("as_array", rest)
    } else {
        return;
    };
    let Some(body) = arr_part.strip_suffix(']') else {
        return;
    };
    let Some((_ty, len_str)) = body.rsplit_once(';') else {
        return;
    };
    if len_str.is_empty() {
        return;
    }
    let repl = format!("{}.{method}::<{len_str}>()", sugg::recv(&c_args[0]));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![c_args[0].text_range()]);
}

// ============================================================================
// 15. `box-into-non-null` (1.99::lib::box_vec_non_null, C1)
// ============================================================================

pub(crate) const BOX_INTO_NON_NULL: RuleSpec = RuleSpec {
    id: "box-into-non-null",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["into_raw", "from_raw"]),
    scans_macro_defs: false,
    check: check_box_into_non_null,
};

fn check_box_into_non_null(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    // Pattern A: `NonNull::new_unchecked(Box::into_raw(b))`
    if let Some((callee, args)) = ast_utils::match_call(n)
        && args.len() == 1
        && let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
        && let Some(path) = pe.path()
        && let Some(qual) = path.qualifier()
        && let Some(seg) = path
            .segment()
            .and_then(|s| s.name_ref())
            .and_then(|nr| nr.ident_token())
    {
        let seg_name = strip_raw_ident(seg.text());
        if seg_name == "new_unchecked" {
            let nn_res =
                ctx.resolves_to(qual.syntax(), &["core::ptr::NonNull", "std::ptr::NonNull"]);
            if nn_res != Tri::No
                && let Some((box_callee, box_args)) = ast_utils::match_call(&args[0])
                && box_args.len() == 1
                && let Some(bpe) = ast::PathExpr::cast(ast_utils::peel_parens(&box_callee))
                && let Some(bpath) = bpe.path()
                && let Some(bqual) = bpath.qualifier()
                && bpath
                    .segment()
                    .and_then(|s| s.name_ref())
                    .and_then(|nr| nr.ident_token())
                    .is_some_and(|t| strip_raw_ident(t.text()) == "into_raw")
            {
                let box_res =
                    ctx.resolves_to(bqual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]);
                if box_res != Tri::No {
                    let repl = format!(
                        "{}::into_non_null({})",
                        bqual.syntax().text(),
                        box_args[0].text()
                    );
                    let mut eb = ctx
                        .emit(n.text_range(), Some(repl))
                        .preserved_holes(vec![box_args[0].text_range()]);
                    if nn_res != Tri::Yes || box_res != Tri::Yes {
                        eb = eb
                            .downgrade_to_check(
                                "verify `NonNull` and `Box` resolve to standard library types",
                            )
                            .verified_by(VerifiedBy::Build);
                    }
                    let _ = eb;
                    return;
                }
            }
        }
        // Pattern B: `Box::from_raw(p.as_ptr())` (C3: receiver `p` must be `NonNull<T>`!)
        if seg_name == "from_raw"
            && ctx.resolves_to(qual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]) != Tri::No
            && let Some((p_recv, pm, p_args)) = ast_utils::match_method_call(&args[0])
            && strip_raw_ident(pm.text()) == "as_ptr"
            && p_args.is_empty()
        {
            let repl = format!("{}::from_non_null({})", qual.syntax().text(), p_recv.text());
            ctx.emit(n.text_range(), Some(repl))
                .downgrade_to_check(
                    "verify `p` in `Box::from_raw(p.as_ptr())` has type `NonNull<T>`",
                )
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![p_recv.text_range()]);
            return;
        }
    }

    // Pattern C: `NonNull::new(Box::into_raw(b)).unwrap()`
    if let Some((recv, m, args)) = ast_utils::match_method_call(n)
        && strip_raw_ident(m.text()) == "unwrap"
        && args.is_empty()
        && let Some((callee, c_args)) = ast_utils::match_call(&recv)
        && c_args.len() == 1
        && let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
        && let Some(path) = pe.path()
        && let Some(qual) = path.qualifier()
        && path
            .segment()
            .and_then(|s| s.name_ref())
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        let nn_res = ctx.resolves_to(qual.syntax(), &["core::ptr::NonNull", "std::ptr::NonNull"]);
        if nn_res != Tri::No
            && let Some((box_callee, box_args)) = ast_utils::match_call(&c_args[0])
            && box_args.len() == 1
            && let Some(bpe) = ast::PathExpr::cast(ast_utils::peel_parens(&box_callee))
            && let Some(bpath) = bpe.path()
            && let Some(bqual) = bpath.qualifier()
            && bpath
                .segment()
                .and_then(|s| s.name_ref())
                .and_then(|nr| nr.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == "into_raw")
        {
            let box_res =
                ctx.resolves_to(bqual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]);
            if box_res != Tri::No {
                let repl = format!(
                    "{}::into_non_null({})",
                    bqual.syntax().text(),
                    box_args[0].text()
                );
                let mut eb = ctx
                    .emit(n.text_range(), Some(repl))
                    .preserved_holes(vec![box_args[0].text_range()]);
                if nn_res != Tri::Yes || box_res != Tri::Yes {
                    eb = eb
                        .downgrade_to_check(
                            "verify `NonNull` and `Box` resolve to standard library types",
                        )
                        .verified_by(VerifiedBy::Build);
                }
                let _ = eb;
            }
        }
    }
}

// ============================================================================
// 16. `map-or-default` (1.98::lib::result_option_map_or_default, C3)
// ============================================================================

pub(crate) const MAP_OR_DEFAULT: RuleSpec = RuleSpec {
    id: "map-or-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["unwrap_or_default", "map_or_else"]),
    scans_macro_defs: false,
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
        let repl = format!(
            "{}.map_or_default({})",
            sugg::recv(&inner_recv),
            map_args[0].text()
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
    } else if m_name == "map_or_else" && args.len() == 2 && is_default_supplier(&args[0]) {
        let repl = format!("{}.map_or_default({})", sugg::recv(&recv), args[1].text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
    }
}

// ============================================================================
// 17. `vec-from-fn` (1.100::lib::vec_from_fn, C1)
// ============================================================================

pub(crate) const VEC_FROM_FN: RuleSpec = RuleSpec {
    id: "vec-from-fn",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["map", "collect"]),
    scans_macro_defs: false,
    check: check_vec_from_fn,
};

fn check_vec_from_fn(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    use crate::syntax_adapter::ast::RangeItem;
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "collect" || !args.is_empty() {
        return;
    }
    // Require explicit `collect::<Vec<_>>()` / `collect::<std::vec::Vec<T>>()` turbofish!
    // Must strictly match a `Vec` top-level path type (NEVER `Result<Vec<_>, _>`, `Option<Vec<_>>`, `SmallVec<_>`, etc.).
    let mc = ast::MethodCallExpr::cast(n.clone());
    let Some(gal) = mc.and_then(|c| c.generic_arg_list()) else {
        return;
    };
    let mut g_args = gal.generic_args();
    let Some(ast::GenericArg::TypeArg(first_ty_arg)) = g_args.next() else {
        return;
    };
    if g_args.next().is_some() {
        return;
    }
    let Some(ast::Type::PathType(vec_pt)) = first_ty_arg.ty() else {
        return;
    };
    let Some(vec_path) = vec_pt.path() else {
        return;
    };
    let Some((_lc, segs)) = extract_path_segments(vec_path.syntax()) else {
        return;
    };
    let is_vec_path = matches!(
        segs.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["Vec"] | ["std", "vec", "Vec"] | ["alloc", "vec", "Vec"]
    );
    if !is_vec_path {
        return;
    }
    if segs.len() == 1
        && ctx.resolves_to(vec_path.syntax(), &["alloc::vec::Vec", "std::vec::Vec"]) == Tri::No
    {
        return;
    }
    let elem_turbofish = vec_path
        .segment()
        .and_then(|s| s.generic_arg_list())
        .and_then(|inner_gal| {
            let mut it = inner_gal.generic_args();
            let first = it.next()?;
            if it.next().is_some() {
                return Some(None); // e.g. `Vec<T, MyAlloc>` -> skip!
            }
            let txt = first.syntax().text().to_string();
            if txt.trim() == "_" {
                Some(Some(String::new()))
            } else {
                Some(Some(format!("::<{}>", txt.trim())))
            }
        });
    let elem_suffix = match elem_turbofish {
        Some(Some(s)) => s,
        Some(None) => return, // custom allocator `Vec<T, A>`
        None => String::new(),
    };

    let Some((range_node, m1, a1)) = ast_utils::match_method_call(&recv) else {
        return;
    };
    if strip_raw_ident(m1.text()) != "map" || a1.len() != 1 {
        return;
    }
    let Some(range) = ast::RangeExpr::cast(ast_utils::peel_parens(&range_node)) else {
        return;
    };
    if range.op_kind() != Some(ast::RangeOp::Exclusive) {
        return;
    }
    let (Some(start), Some(end)) = (range.start(), range.end()) else {
        return;
    };
    let Some(start_lit) = parse_int_literal_node(start.syntax()) else {
        return;
    };
    if start_lit.signed != Some(0) || !matches!(start_lit.suffix.as_deref(), None | Some("usize")) {
        ctx.reject(n, "range start must be `0` or `0usize` for `Vec::from_fn`");
        return;
    }
    let vec_prefix = if segs.len() == 1 {
        sugg::qualify(ctx, n, "alloc::vec::Vec", "Vec")
    } else {
        segs.join("::")
    };
    let repl = format!(
        "{vec_prefix}{elem_suffix}::from_fn({}, {})",
        end.syntax().text(),
        a1[0].text()
    );
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![end.syntax().text_range(), a1[0].text_range()]);
}

// ============================================================================
// 18. `non-null-from-ref` (1.89::lib::non_null_from_ref, C1)
// ============================================================================

pub(crate) const NON_NULL_FROM_REF: RuleSpec = RuleSpec {
    id: "non-null-from-ref",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["NonNull", "from"]),
    scans_macro_defs: false,
    check: check_non_null_from_ref,
};

fn check_non_null_from_ref(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
        .is_some_and(|t| strip_raw_ident(t.text()) == "from")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(qual.syntax(), &["core::ptr::NonNull", "std::ptr::NonNull"]);
    if res == Tri::No {
        return;
    }
    let arg = ast_utils::peel_parens(&args[0]);
    if arg.kind() != SyntaxKind::REF_EXPR
        || arg
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::RAW_KW)
    {
        return;
    }
    let is_mut = arg
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::MUT_KW);
    let method = if is_mut { "from_mut" } else { "from_ref" };
    let repl = format!("{}::{method}({})", qual.syntax().text(), args[0].text());
    let mut eb = ctx
        .emit(n.text_range(), Some(repl))
        .preserved_holes(vec![args[0].text_range()]);
    if res != Tri::Yes {
        eb = eb
            .downgrade_to_check("verify `NonNull` resolves to `core::ptr::NonNull`")
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

// ============================================================================
// 19. `floor-char-boundary` (1.91::lib::round_char_boundary, C3)
// ============================================================================

pub(crate) const FLOOR_CHAR_BOUNDARY: RuleSpec = RuleSpec {
    id: "floor-char-boundary",
    root_kinds: &[SyntaxKind::WHILE_EXPR],
    filter: DetectorFilter::all_idents(&["is_char_boundary"]),
    scans_macro_defs: false,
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
// 20. `path-is-empty` (1.98::lib::path_is_empty, C1)
// ============================================================================

pub(crate) const PATH_IS_EMPTY: RuleSpec = RuleSpec {
    id: "path-is-empty",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["as_os_str", "is_empty"]),
    scans_macro_defs: false,
    check: check_path_is_empty,
};

fn check_path_is_empty(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "is_empty" || !args.is_empty() {
        return;
    }
    let Some((path_recv, m1, a1)) = ast_utils::match_method_call(&recv) else {
        return;
    };
    if strip_raw_ident(m1.text()) != "as_os_str" || !a1.is_empty() {
        return;
    }
    let repl = format!("{}.is_empty()", sugg::recv(&path_recv));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![path_recv.text_range()]);
}

// ============================================================================
// 21. `cfg-select` (1.95::lang::cfg_select, C1)
// ============================================================================

pub(crate) const CFG_SELECT: RuleSpec = RuleSpec {
    id: "cfg-select",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["cfg_if"]),
    scans_macro_defs: false,
    check: check_cfg_select,
};

fn check_cfg_select(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    if ast_utils::path_eq_segments(path.syntax(), &["cfg_if"])
        || ast_utils::path_eq_segments(path.syntax(), &["cfg_if", "cfg_if"])
    {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
    }
}

// ============================================================================
// 22. `local-key-cell-update` (1.99::lib::local_key_cell_update, C3)
// ============================================================================

pub(crate) const LOCAL_KEY_CELL_UPDATE: RuleSpec = RuleSpec {
    id: "local-key-cell-update",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["with", "set", "get"]),
    scans_macro_defs: false,
    check: check_local_key_cell_update,
};

fn check_local_key_cell_update(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "with" || args.len() != 1 {
        return;
    }
    let Some((param, body)) = ast_utils::match_closure_1(&args[0]) else {
        return;
    };
    let body = ast_utils::peel_blocks_and_parens(&body);
    let Some((set_recv, sm, s_args)) = ast_utils::match_method_call(&body) else {
        return;
    };
    if strip_raw_ident(sm.text()) != "set"
        || s_args.len() != 1
        || !ast_utils::path_eq_segments(&set_recv, &[&param])
    {
        return;
    }
    if let Some((callee, c_args)) = ast_utils::match_call(&s_args[0])
        && c_args.len() == 1
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(&c_args[0])
        && strip_raw_ident(gm.text()) == "get"
        && g_args.is_empty()
        && ast_utils::path_eq_segments(&get_recv, &[&param])
        && callee.kind() == SyntaxKind::PATH_EXPR
        && !ast_utils::mentions_ident(&callee, &param)
    {
        let repl = format!("{}.update({})", sugg::recv(&recv), callee.text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), callee.text_range()]);
    }
}
