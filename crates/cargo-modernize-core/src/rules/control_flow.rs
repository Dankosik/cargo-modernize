//! Control-flow and branching modernization rules (`let-else`, `bool-ok-or`, `task-ready`, `if-let-guard`, `const-option-unwrap`, `bool-toggle`).

use super::{DispatchHints, KindGreenGate};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{
    Tri, expr_is_tail_of_callable, extract_binding_ident_str, is_let_condition, is_place_expr,
    is_pure_value_expr, is_unused_after_stmt_slice,
};
use crate::rule::VerifiedBy;
use crate::rules::{
    DetectorFilter, RuleCtx, RuleSpec, import_may_become_unused, pat_introduces_ident,
};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasLoopBody, HasName};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, SyntaxKind, SyntaxNode, ast, ast_utils, non_noise_tokens,
    parse_snippet, parse_string_literal_value, strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] = &[
    LET_ELSE,
    LET_CHAINS,
    BOOL_OK_OR,
    TASK_READY,
    IF_LET_GUARD,
    CONST_OPTION_UNWRAP,
    BOOL_TOGGLE,
];

// ============================================================================
// 1. `let-else` (1.65::lang::let_else, C1)
// ============================================================================

pub(crate) const LET_ELSE: RuleSpec = RuleSpec {
    id: "let-else",
    root_kinds: &[SyntaxKind::LET_STMT],
    filter: DetectorFilter::tokens(&[SyntaxKind::LET_KW, SyntaxKind::MATCH_KW]),
    dispatch: DispatchHints {
        kind_gate: KindGreenGate::LetElse,
        ..DispatchHints::DEFAULT
    },
    check: check_let_else,
};

fn check_let_else(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(let_s) = ast::LetStmt::cast(n.clone()) else {
        return;
    };
    if let_s.let_else().is_some() || let_s.ty().is_some() {
        return;
    }
    let (Some(lhs), Some(ast::Expr::MatchExpr(m))) = (let_s.pat(), let_s.initializer()) else {
        return;
    };
    let Some(scrut) = m.expr() else { return };
    let Some(arms) = ast_utils::unguarded_match_arms(m.syntax()) else {
        return;
    };
    if arms.len() != 2 {
        return;
    }

    let is_var = |e: &SyntaxNode| extract_binding_ident_str(e).is_some();
    let (ok, div) = if empty_or_discard_pat(&arms[1].0)
        && ast_utils::expr_diverges(&arms[1].1)
        && is_var(&arms[0].1)
    {
        (&arms[0], &arms[1].1)
    } else if empty_or_discard_pat(&arms[0].0)
        && ast_utils::expr_diverges(&arms[0].1)
        && is_var(&arms[1].1)
    {
        (&arms[1], &arms[0].1)
    } else {
        return;
    };

    let peeled_ok_pat = ast_utils::peel_parens(&ok.0);
    if peeled_ok_pat.kind() == SyntaxKind::WILDCARD_PAT
        || ast::IdentPat::cast(peeled_ok_pat).is_some_and(|ip| ip.pat().is_none())
    {
        ctx.reject(
            n,
            "non-diverging match arm pattern is irrefutable and cannot become `let ... else`",
        );
        return;
    }
    let Some(ok_val_id) = extract_binding_ident_str(&ok.1) else {
        return;
    };
    // Ensure `ok.1` is actually bound by `ok.0` (avoid rewriting `match flag { Flag::Yes => outer, ... }`),
    // AND reject patterns introducing extra non-wildcard bindings (e.g. `Some((x, y)) => x`) because
    // `let Some((x, y)) = a else { ... };` leaks `y` into the enclosing scope (shadowing outer `y`
    // and extending `Drop` lifetimes).
    if !pat_introduces_ident(&ok.0, &ok_val_id) {
        ctx.reject(
            n,
            "ok arm expression is not a binding introduced by the arm pattern",
        );
        return;
    }
    if pat_introduces_other_binding(&ok.0, &ok_val_id) {
        ctx.reject(
            n,
            "ok arm pattern introduces extra bindings beyond the returned value that would leak into the enclosing scope",
        );
        return;
    }

    let lhs_has_mut = matches!(&lhs, ast::Pat::IdentPat(ip) if ip.mut_token().is_some());
    let same =
        !lhs_has_mut && extract_binding_ident_str(lhs.syntax()).is_some_and(|a| a == ok_val_id);

    let target_indent = ctx.line_indent(n);
    let scrut_indent = ctx.line_indent(scrut.syntax());
    let div_indent = ctx.line_indent(div);
    let ed = ctx.edition();

    let repl = if same {
        sugg::format_let_else(
            &ok.0,
            scrut.syntax(),
            div,
            target_indent,
            scrut_indent,
            div_indent,
            ed,
        )
    } else if let Some(renamed_pat) = try_rename_single_binding_in_pat(&ok.0, &ok_val_id, &lhs) {
        let parsed_pat =
            parse_snippet(&renamed_pat, FragmentEntryPoint::Pattern, ctx.edition()).ok();
        if let Some(new_pat_node) = parsed_pat {
            sugg::format_let_else(
                &new_pat_node,
                scrut.syntax(),
                div,
                target_indent,
                scrut_indent,
                div_indent,
                ed,
            )
        } else {
            return;
        }
    } else {
        // Expanding one `let` statement into two (`let ... else { ... }; let <lhs> = <ok_val>;`)
        // would leave any outer attribute (e.g. `#[cfg(...)]` / `#[expect(...)]`) attached only
        // to the first statement.
        if ast_utils::non_attr_range(n).start() > n.text_range().start() {
            ctx.reject(
                n,
                "outer attributes on `let` cannot be preserved when expanding into two statements",
            );
            return;
        }
        // Fallback `let <pat> = <scrut> else { ... }; let <lhs> = <ok_val>;` leaks `<ok_val>` into the
        // enclosing scope, so ONLY allow it when `<ok_val>` is never referenced after this statement!
        if !is_unused_after_stmt_slice(&ok_val_id, n) {
            ctx.reject(
                n,
                format!(
                    "arm binding `{ok_val_id}` would shadow a binding used later in this block"
                ),
            );
            return;
        }
        let mut r = sugg::format_let_else(
            &ok.0,
            scrut.syntax(),
            div,
            target_indent,
            scrut_indent,
            div_indent,
            ed,
        );
        r.push_str(&format!(" let {} = {};", lhs.syntax().text(), ok.1.text()));
        r
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(ReplacementKind::Stmts)
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![
            ok.0.text_range(),
            scrut.syntax().text_range(),
            div.text_range(),
        ]);
}

/// Returns `true` when `pat` is a simple irrefutable destructuring pattern (`x`, `mut x`, `_`,
/// `(a, b)`, `(mut a, _)`) that can be substituted directly into an outer pattern without altering
/// match refutability or introducing `ref`/`@` conflicts.
fn is_substitutable_lhs_pat(pat: &ast::Pat) -> bool {
    match pat {
        ast::Pat::IdentPat(ip) => ip.ref_token().is_none() && ip.pat().is_none(),
        ast::Pat::WildcardPat(_) => true,
        ast::Pat::TuplePat(tp) => tp.fields().all(|f| is_substitutable_lhs_pat(&f)),
        _ => false,
    }
}

/// If `lhs` is a simple irrefutable pattern (`x`, `mut x`, `_`, `(a, b)`) and `pat` contains
/// exactly one simple `IdentPat` binding `old_ident` (without `ref`/`mut`/`@`), returns `pat`'s
/// source text with that binding replaced by `lhs`.
///
/// Preserves struct-pattern field names when `old_ident` is a shorthand `RecordPatField`
/// (`Pair { x, .. }` + `let y` -> `Pair { x: y, .. }`, never `Pair { y, .. }`).
fn try_rename_single_binding_in_pat(
    pat: &SyntaxNode,
    old_ident: &str,
    lhs: &ast::Pat,
) -> Option<String> {
    if !is_substitutable_lhs_pat(lhs) {
        return None;
    }
    let matches: Vec<ast::IdentPat> = pat
        .descendants()
        .filter_map(ast::IdentPat::cast)
        .filter(|ip| {
            ip.name()
                .and_then(|nm| nm.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == old_ident)
        })
        .collect();
    if matches.len() != 1 {
        return None;
    }
    let target = &matches[0];
    if target.ref_token().is_some() || target.pat().is_some() || target.mut_token().is_some() {
        return None;
    }
    let is_record_shorthand = target
        .syntax()
        .parent()
        .and_then(ast::RecordPatField::cast)
        .is_some_and(|rpf| rpf.name_ref().is_none());
    let replacement = if is_record_shorthand {
        let same_field_ident = match lhs {
            ast::Pat::IdentPat(ip) => ip
                .name()
                .and_then(|nm| nm.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == old_ident),
            _ => false,
        };
        if same_field_ident {
            lhs.syntax().text().to_string()
        } else {
            let field_tok = target.name()?.ident_token()?;
            format!("{}: {}", field_tok.text(), lhs.syntax().text())
        }
    } else {
        lhs.syntax().text().to_string()
    };
    let pat_start: usize = pat.text_range().start().into();
    let rel_start: usize = usize::from(target.syntax().text_range().start()) - pat_start;
    let rel_end: usize = usize::from(target.syntax().text_range().end()) - pat_start;
    let raw = pat.text().to_string();
    let mut out = String::with_capacity(raw.len() + replacement.len());
    out.push_str(raw.get(..rel_start)?);
    out.push_str(&replacement);
    out.push_str(raw.get(rel_end..)?);
    Some(out)
}

fn empty_or_discard_pat(pat: &SyntaxNode) -> bool {
    let mut compact = String::new();
    for t in non_noise_tokens(pat) {
        if t.kind() == SyntaxKind::IDENT {
            compact.push_str(strip_raw_ident(t.text()));
        } else {
            compact.push_str(t.text());
        }
    }
    if compact == "_" {
        return true;
    }
    let head = compact
        .strip_suffix("(())")
        .or_else(|| compact.strip_suffix("(_)"))
        .or_else(|| compact.strip_suffix("(..)"))
        .unwrap_or(&compact);
    head.starts_with(|c: char| c.is_ascii_uppercase())
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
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
    dispatch: DispatchHints {
        method_names: &["ok_or", "ok_or_else"],
        stmt_list_mask: green_masks::STMT_LIST_BOOL_OK_OR,
        if_expr_mask: green_masks::IF_BOOL_OK_OR,
        ..DispatchHints::DEFAULT
    },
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

fn format_bool_ok_or_call(
    recv: &str,
    method: &str,
    closure_prefix: &str,
    arg_txt: &str,
    target_indent: &str,
    in_fragment: bool,
) -> String {
    let single = format!("{recv}.{method}({closure_prefix}{arg_txt})");
    if in_fragment && !single.contains('\n') && target_indent.len() + single.len() > 100 {
        let inner_indent = format!("{target_indent}{}", sugg::indent_step(target_indent));
        format!("{recv}.{method}(\n{inner_indent}{closure_prefix}{arg_txt},\n{target_indent})")
    } else {
        single
    }
}

fn cond_contains_temp_guard_call(cond: &SyntaxNode) -> bool {
    cond.descendants().any(|d| {
        ast_utils::match_method_call(&d).is_some_and(|(_, m, args)| {
            args.is_empty()
                && matches!(
                    strip_raw_ident(m.text()),
                    "borrow"
                        | "borrow_mut"
                        | "try_borrow"
                        | "try_borrow_mut"
                        | "lock"
                        | "try_lock"
                        | "read"
                        | "write"
                        | "try_read"
                        | "try_write"
                )
        })
    })
}

fn check_bool_ok_or(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let in_fragment = matches!(ctx.coord, crate::engine::CoordMapper::Fragment { .. });
    // Form A: `cond.then_some(()).ok_or(e)` / `cond.then_some(()).ok_or_else(f)`
    if let Some((recv, m, args)) = ast_utils::match_method_call_if_name(n, &["ok_or", "ok_or_else"])
        && args.len() == 1
    {
        let m_name = strip_raw_ident(m.text());
        if let Some((cond, _, a1)) = ast_utils::match_method_call_if_name(&recv, &["then_some"])
            && a1.len() == 1
            && ast_utils::peel_parens(&a1[0]).text() == "()"
        {
            let target_indent = ctx.line_indent(n);
            let repl = format_bool_ok_or_call(
                &sugg::recv(&cond),
                m_name,
                "",
                &sugg::reindent_node(&args[0], target_indent, ctx),
                target_indent,
                in_fragment,
            );
            ctx.emit(ast_utils::non_attr_range(n), Some(repl))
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
        if cond_contains_temp_guard_call(cond.syntax()) {
            ctx.reject(
                n,
                "condition creates a temporary borrow/lock guard whose lifetime would extend across `ok_or`/`ok_or_else` (risking `RefCell` `BorrowMutError` or `Mutex` deadlock/panic)",
            );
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
        if ctx.is_unshadowed_prelude("Ok", n) == Tri::No
            || ctx.is_unshadowed_prelude("Err", n) == Tri::No
        {
            ctx.reject(n, "`Ok` or `Err` is shadowed in scope");
            return;
        }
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
        let target_indent = ctx.line_indent(n);
        let err_txt = sugg::reindent_node(&err_expr, target_indent, ctx);
        let is_pure = is_pure_value_expr(&err_expr);
        let repl = if is_pure {
            format_bool_ok_or_call(&recv, "ok_or", "", &err_txt, target_indent, in_fragment)
        } else if subtree_has_escaping_control_flow(&err_expr) {
            ctx.reject(
                n,
                "error expression contains escaping control flow (`?`/`.await`/`return`/`break`) and cannot be wrapped in `ok_or_else(|| ...)`",
            );
            return;
        } else {
            format_bool_ok_or_call(
                &recv,
                "ok_or_else",
                "|| ",
                &err_txt,
                target_indent,
                in_fragment,
            )
        };
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![cond.syntax().text_range(), err_expr.text_range()]);
        if !is_pure
            && !expr_is_tail_of_callable(n)
            && extract_binding_ident_str(&ast_utils::peel_parens(&err_expr)).is_some()
        {
            em = em
                .downgrade_to_check(
                    "closure `|| err` moves and drops the local error value at call time even on `Ok(())`; verify `Drop` timing is acceptable",
                )
                .verified_by(VerifiedBy::Reading);
        }
        let _ = em;
        return;
    }

    // Form C: Early-return pair at tail of callable: `if !cond { return Err(e); } Ok(())`
    if n.kind() == SyntaxKind::STMT_LIST
        && let Some((cond, ret_val, tail_val, span)) = ast_utils::match_if_return_pair(n)
        && is_ok_unit(&tail_val)
        && let Some(err_expr) = extract_err_arg(&ret_val)
        && expr_is_tail_of_callable(&tail_val)
        && !is_let_condition(&cond)
        && ctx.is_unshadowed_prelude("Ok", n) != Tri::No
        && ctx.is_unshadowed_prelude("Err", n) != Tri::No
    {
        if !cond_negates_cleanly(&cond) {
            ctx.reject(
                n,
                "early-return guard condition does not simplify cleanly under negation (keep `if ... { return Err(...); }` for readability)",
            );
            return;
        }
        if cond_contains_temp_guard_call(&cond) {
            ctx.reject(
                n,
                "condition creates a temporary borrow/lock guard whose lifetime would extend across `ok_or`/`ok_or_else` (risking `RefCell` `BorrowMutError` or `Mutex` deadlock/panic)",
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
        let target_indent = ctx.line_indent_at(span.start().into());
        let err_txt = sugg::reindent_node(&err_expr, target_indent, ctx);
        let repl = if is_pure_value_expr(&err_expr) {
            format_bool_ok_or_call(&recv, "ok_or", "", &err_txt, target_indent, in_fragment)
        } else if subtree_has_escaping_control_flow(&err_expr) {
            ctx.reject(
                n,
                "error expression contains escaping control flow (`?`/`.await`/`return`/`break`) and cannot be wrapped in `ok_or_else(|| ...)`",
            );
            return;
        } else {
            format_bool_ok_or_call(
                &recv,
                "ok_or_else",
                "|| ",
                &err_txt,
                target_indent,
                in_fragment,
            )
        };
        ctx.emit(span, Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_return_pair(true)
            .preserved_holes(vec![cond.text_range(), err_expr.text_range()]);
    }
}

// ============================================================================
// 15. `task-ready` (1.64::lib::ready_macro, C1)
// ============================================================================

pub(crate) const TASK_READY: RuleSpec = RuleSpec {
    id: "task-ready",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Ready", "Pending"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_task_ready,
};

fn pending_return_expr(pat: &SyntaxNode, val: &SyntaxNode) -> Option<SyntaxNode> {
    let pat_ok = ast_utils::path_eq_segments(pat, &["Poll", "Pending"])
        || ast_utils::path_eq_segments(pat, &["Pending"])
        || ast_utils::path_eq_segments(pat, &["core", "task", "Poll", "Pending"])
        || ast_utils::path_eq_segments(pat, &["std", "task", "Poll", "Pending"]);
    if !pat_ok {
        return None;
    }
    let v = ast_utils::peel_blocks_and_parens(val);
    let ret = ast::ReturnExpr::cast(v)?;
    let re = ret.expr()?;
    let rs = re.syntax();
    let ret_ok = ast_utils::path_eq_segments(rs, &["Poll", "Pending"])
        || ast_utils::path_eq_segments(rs, &["Pending"])
        || ast_utils::path_eq_segments(rs, &["core", "task", "Poll", "Pending"])
        || ast_utils::path_eq_segments(rs, &["std", "task", "Poll", "Pending"]);
    ret_ok.then(|| rs.clone())
}

fn record_task_ready_removed_imports<'a>(
    mut eb: super::EmitBuilder<'a>,
    arms: &[(SyntaxNode, SyntaxNode)],
) -> super::EmitBuilder<'a> {
    for (pat, _) in arms {
        if let Some((lc, segs)) = extract_path_segments(pat)
            && !lc
            && let Some(lead) = segs.first().map(String::as_str)
            && !matches!(lead, "std" | "core")
        {
            eb = eb.removes_import(lead, segs.len() >= 2);
        }
    }
    eb
}

fn task_ready_unused_import_note(
    n: &SyntaxNode,
    emit_range: crate::syntax_adapter::TextRange,
    arms: &[(SyntaxNode, SyntaxNode)],
) -> Option<String> {
    for (pat, _) in arms {
        if let Some((lc, segs)) = extract_path_segments(pat)
            && !lc
            && let Some(lead) = segs.first().map(String::as_str)
            && !matches!(lead, "std" | "core")
            && import_may_become_unused(n, lead, emit_range, segs.len() >= 2, |_| false)
        {
            return Some(format!(
                "replacing `match` with `ready!` may leave imported `{lead}` unused under `-D warnings`"
            ));
        }
    }
    None
}

fn check_task_ready(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(me) = ast::MatchExpr::cast(n.clone()) else {
        return;
    };
    let Some(scrut) = me.expr() else { return };
    if ast::RefExpr::cast(ast_utils::peel_parens(scrut.syntax())).is_some() {
        ctx.reject(n, "`ready!` requires owned `Poll<T>`, not `&Poll<T>`");
        return;
    }

    // Form 1: 2-arm unwrap `match expr { Poll::Ready(t) => t, Poll::Pending => return Poll::Pending }`
    if let Some(arms) = ast_utils::unguarded_match_arms(n)
        && arms.len() == 2
    {
        let is_ready_id = |(pat, val): &(SyntaxNode, SyntaxNode)| -> bool {
            let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat, "Ready") else {
                return false;
            };
            let Some(p_id) = extract_binding_ident_str(&inner_p) else {
                return false;
            };
            ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(val), &[&p_id])
        };
        let pending_arm = if is_ready_id(&arms[0])
            && let Some(ret_expr) = pending_return_expr(&arms[1].0, &arms[1].1)
        {
            Some((&arms[1].0, ret_expr))
        } else if is_ready_id(&arms[1])
            && let Some(ret_expr) = pending_return_expr(&arms[0].0, &arms[0].1)
        {
            Some((&arms[0].0, ret_expr))
        } else {
            None
        };
        if let Some((pending_pat, pending_ret)) = pending_arm {
            let pat_res = ctx.resolves_to(
                pending_pat,
                &["core::task::Poll::Pending", "std::task::Poll::Pending"],
            );
            let ret_res = ctx.resolves_to(
                &pending_ret,
                &["core::task::Poll::Pending", "std::task::Poll::Pending"],
            );
            if pat_res == Tri::No || ret_res == Tri::No {
                ctx.reject(
                    n,
                    "`Poll::Pending` pattern or return value does not resolve to `core::task::Poll::Pending`",
                );
                return;
            }
            let Some(qual) =
                sugg::qualify_root_mod(ctx, n, "core::task::ready", "std::task::ready")
            else {
                return;
            };
            let needs_semi = expr_needs_trailing_semi(n);
            let (repl, repl_kind) = if needs_semi {
                (
                    format!("{qual}!({});", scrut.syntax().text()),
                    ReplacementKind::Stmts,
                )
            } else {
                (
                    format!("{qual}!({})", scrut.syntax().text()),
                    ReplacementKind::Expr,
                )
            };
            let emit_range = ast_utils::non_attr_range(n);
            let mut eb = ctx
                .emit(emit_range, Some(repl))
                .replacement_kind(repl_kind)
                .preserved_holes(vec![scrut.syntax().text_range()]);
            eb = record_task_ready_removed_imports(eb, &arms);
            let mut notes = Vec::new();
            if pat_res != Tri::Yes || ret_res != Tri::Yes {
                notes.push(
                    "verify `Poll::Pending` resolves to `core::task::Poll::Pending`".to_string(),
                );
            }
            if let Some(unused_note) = task_ready_unused_import_note(n, emit_range, &arms) {
                notes.push(unused_note);
            }
            if !notes.is_empty() {
                eb = eb
                    .downgrade_to_check(notes.join("; "))
                    .verified_by(VerifiedBy::Build);
            }
            let _ = eb;
            return;
        }

        // Form 1b: Statement-position `match expr { Poll::Pending => return Poll::Pending, Poll::Ready(() | _) => {} }`
        #[derive(Clone, Copy)]
        enum EmptyReadyPat {
            Unit,
            Wildcard,
        }
        let empty_ready_kind = |(pat, val): &(SyntaxNode, SyntaxNode)| -> Option<EmptyReadyPat> {
            let inner_p = ast_utils::extract_tuple_pat_1(pat, "Ready")?;
            let peeled_p = ast_utils::peel_parens(&inner_p);
            let pat_kind = match peeled_p.kind() {
                SyntaxKind::TUPLE_PAT
                    if ast::TuplePat::cast(peeled_p.clone())
                        .is_some_and(|tp| tp.fields().next().is_none()) =>
                {
                    EmptyReadyPat::Unit
                }
                SyntaxKind::WILDCARD_PAT => EmptyReadyPat::Wildcard,
                _ => return None,
            };
            let is_empty_block = ast::BlockExpr::cast(val.clone()).is_some_and(|be| {
                be.stmt_list().is_some_and(|sl| {
                    sl.statements().next().is_none()
                        && sl.tail_expr().is_none()
                        && !sl.syntax().descendants_with_tokens().any(|el| {
                            el.into_token()
                                .is_some_and(|t| t.kind() == SyntaxKind::COMMENT)
                        })
                })
            });
            is_empty_block.then_some(pat_kind)
        };
        let stmt_ready_match = if let Some(kind) = empty_ready_kind(&arms[0])
            && let Some(ret_expr) = pending_return_expr(&arms[1].0, &arms[1].1)
        {
            Some((kind, &arms[1].0, ret_expr))
        } else if let Some(kind) = empty_ready_kind(&arms[1])
            && let Some(ret_expr) = pending_return_expr(&arms[0].0, &arms[0].1)
        {
            Some((kind, &arms[0].0, ret_expr))
        } else {
            None
        };
        if let Some((pat_kind, pending_pat, pending_ret)) = stmt_ready_match {
            let parent = n.parent();
            let in_stmt_pos = parent.as_ref().is_some_and(|p| {
                p.kind() == SyntaxKind::EXPR_STMT || p.kind() == SyntaxKind::STMT_LIST
            });
            if in_stmt_pos {
                let pat_res = ctx.resolves_to(
                    pending_pat,
                    &["core::task::Poll::Pending", "std::task::Poll::Pending"],
                );
                let ret_res = ctx.resolves_to(
                    &pending_ret,
                    &["core::task::Poll::Pending", "std::task::Poll::Pending"],
                );
                if pat_res == Tri::No || ret_res == Tri::No {
                    ctx.reject(
                        n,
                        "`Poll::Pending` pattern or return value does not resolve to `core::task::Poll::Pending`",
                    );
                    return;
                }
                let res = if pat_res == Tri::Yes && ret_res == Tri::Yes {
                    Tri::Yes
                } else {
                    Tri::Unknown
                };
                let Some(qual) =
                    sugg::qualify_root_mod(ctx, n, "core::task::ready", "std::task::ready")
                else {
                    return;
                };
                let parent_has_semi = parent
                    .as_ref()
                    .and_then(|p| ast::ExprStmt::cast(p.clone()))
                    .is_some_and(|es| es.semicolon_token().is_some());
                let (repl, repl_kind) = if parent_has_semi {
                    (
                        format!("{qual}!({})", scrut.syntax().text()),
                        ReplacementKind::Expr,
                    )
                } else {
                    (
                        format!("{qual}!({});", scrut.syntax().text()),
                        ReplacementKind::Stmts,
                    )
                };
                let emit_range = ast_utils::non_attr_range(n);
                let mut eb = ctx
                    .emit(emit_range, Some(repl))
                    .replacement_kind(repl_kind)
                    .preserved_holes(vec![scrut.syntax().text_range()]);
                eb = record_task_ready_removed_imports(eb, &arms);
                let mut notes = Vec::new();
                match pat_kind {
                    EmptyReadyPat::Wildcard => {
                        notes.push(
                            "matching `Poll::Ready(_)` does not move the payload, whereas `ready!(...)` moves and drops it immediately (may trigger `E0382`, change `Drop` order, or warn on `#[must_use]` — use `let Poll::Ready(_) = ... else { return Poll::Pending; };` on Rust 1.65+ to preserve in-place matching)"
                                .to_string(),
                        );
                    }
                    EmptyReadyPat::Unit => {
                        notes.push(
                            "replacing `Poll::Ready(()) => {}` with `ready!(...);` removes the `()` type-inference constraint and moves the payload out of `Poll` (can break generic `Poll<T>` calls or match-ergonomics borrows like `Poll<&mut ()>`)"
                                .to_string(),
                        );
                    }
                }
                if res != Tri::Yes {
                    notes.push("verify `Poll` resolves to `core::task::Poll`".to_string());
                }
                if let Some(unused_note) = task_ready_unused_import_note(n, emit_range, &arms) {
                    notes.push(unused_note);
                }
                if !notes.is_empty() {
                    eb = eb
                        .downgrade_to_check(notes.join("; "))
                        .verified_by(VerifiedBy::Build);
                }
                let _ = eb;
                return;
            }
        }
    }

    // Form 2: Multi-arm `match expr { Poll::Ready(p1) => e1, ..., Poll::Pending => return Poll::Pending }`
    // -> `match core::task::ready!(expr) { p1 => e1, ... }`
    let Some(arm_list) = me.match_arm_list() else {
        return;
    };
    let raw_arms: Vec<ast::MatchArm> = arm_list.arms().collect();
    if raw_arms.len() < 3 {
        return;
    }
    let mut pending_pair: Option<(SyntaxNode, SyntaxNode)> = None;
    let mut ready_arms: Vec<(SyntaxNode, Option<SyntaxNode>, SyntaxNode)> = Vec::new();
    for arm in &raw_arms {
        if arm
            .syntax()
            .children()
            .any(|c| c.kind() == SyntaxKind::ATTR)
        {
            return;
        }
        let (Some(pat), Some(expr)) = (arm.pat(), arm.expr()) else {
            return;
        };
        if arm.guard().is_none()
            && let Some(ret_expr) = pending_return_expr(pat.syntax(), expr.syntax())
        {
            if pending_pair.is_some() {
                return;
            }
            pending_pair = Some((pat.syntax().clone(), ret_expr));
        } else if let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat.syntax(), "Ready") {
            let guard = arm.guard().map(|g| g.syntax().clone());
            ready_arms.push((inner_p, guard, expr.syntax().clone()));
        } else {
            return;
        }
    }
    let Some((pending_pat, pending_ret)) = pending_pair else {
        return;
    };
    if ready_arms.len() < 2 {
        return;
    }
    let pat_res = ctx.resolves_to(
        &pending_pat,
        &["core::task::Poll::Pending", "std::task::Poll::Pending"],
    );
    let ret_res = ctx.resolves_to(
        &pending_ret,
        &["core::task::Poll::Pending", "std::task::Poll::Pending"],
    );
    if pat_res == Tri::No || ret_res == Tri::No {
        ctx.reject(
            n,
            "`Poll::Pending` pattern or return value does not resolve to `core::task::Poll::Pending`",
        );
        return;
    }
    let res = if pat_res == Tri::Yes && ret_res == Tri::Yes {
        Tri::Yes
    } else {
        Tri::Unknown
    };
    let Some(qual) = sugg::qualify_root_mod(ctx, n, "core::task::ready", "std::task::ready") else {
        return;
    };
    let indent = ctx.line_indent(n);
    let arm_indent = format!("{indent}{}", sugg::indent_step(indent));
    let mut repl = format!("match {qual}!({}) {{\n", scrut.syntax().text());
    let mut holes = vec![scrut.syntax().text_range()];
    for (inner_p, guard, body) in &ready_arms {
        holes.push(inner_p.text_range());
        if let Some(g_node) = guard {
            holes.push(g_node.text_range());
        }
        holes.push(body.text_range());
        let g = guard
            .as_ref()
            .map_or_else(String::new, |gn| format!(" {}", gn.text()));
        let body_txt = sugg::reindent_node(body, &arm_indent, ctx);
        let comma = if body.kind() == SyntaxKind::BLOCK_EXPR {
            ""
        } else {
            ","
        };
        repl.push_str(&format!(
            "{arm_indent}{}{g} => {body_txt}{comma}\n",
            inner_p.text()
        ));
    }
    repl.push_str(&format!("{indent}}}"));
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
    for raw_arm in &raw_arms {
        if let Some(pat) = raw_arm.pat()
            && let Some((lc, segs)) = extract_path_segments(pat.syntax())
            && !lc
            && let Some(lead) = segs.first().map(String::as_str)
            && !matches!(lead, "std" | "core")
        {
            eb = eb.removes_import(lead, segs.len() >= 2);
        }
    }
    if res != Tri::Yes {
        eb = eb.downgrade_to_check("verify `Poll` resolves to `core::task::Poll`");
    }
    let _ = eb;
}

// ============================================================================
// 8. `if-let-guard` (1.95::lang::if_let_guard, C3 with fallthrough safety gate)
// ============================================================================

pub(crate) const IF_LET_GUARD: RuleSpec = RuleSpec {
    id: "if-let-guard",
    root_kinds: &[SyntaxKind::MATCH_ARM],
    filter: DetectorFilter::tokens(&[SyntaxKind::MATCH_KW, SyntaxKind::IF_KW, SyntaxKind::LET_KW]),
    dispatch: DispatchHints {
        kind_gate: KindGreenGate::IfLetGuard,
        ..DispatchHints::DEFAULT
    },
    check: check_if_let_guard,
};

fn pat_introduces_other_binding(pat: &SyntaxNode, allowed_ident: &str) -> bool {
    for desc in pat.descendants() {
        if let Some(ip) = ast::IdentPat::cast(desc)
            && let Some(tok) = ip.name().and_then(|nm| nm.ident_token())
        {
            let name = strip_raw_ident(tok.text());
            if name != "_" && name != allowed_ident {
                return true;
            }
        }
    }
    false
}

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
            if sib_arm.guard().is_some() {
                ctx.reject(
                    n,
                    "subsequent match arm has a guard; lifting `if let` into a guard would evaluate that guard on fallthrough and may trigger side effects",
                );
                return;
            }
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
    // Pattern bindings are immutable for the duration of a match guard (`E0596` on mutable borrow):
    // reject when the lifted `if let` condition takes `&mut` or calls a mutating method (e.g. `items.get_mut(i)`)
    // on any variable bound by the arm pattern.
    if let Some(arm_pat) = arm.pat()
        && guard_cond_mutably_borrows_pat_binding(cond.syntax(), arm_pat.syntax())
    {
        ctx.reject(
            n,
            "lifted `if let` condition mutably borrows a pattern binding, which is forbidden in match guards (E0596)",
        );
        return;
    }
    // Emit diagnostic-only (check with `cargo check` for `E0507`/`E0596` on borrowed pattern bindings).
    ctx.emit(ast_utils::non_attr_range(n), None)
        .verified_by(VerifiedBy::Build);
}

fn guard_cond_mutably_borrows_pat_binding(cond: &SyntaxNode, arm_pat: &SyntaxNode) -> bool {
    let mut bound_idents: Vec<String> = Vec::new();
    for desc in arm_pat.descendants() {
        if let Some(ip) = ast::IdentPat::cast(desc)
            && let Some(tok) = ip.name().and_then(|nm| nm.ident_token())
        {
            let name = strip_raw_ident(tok.text());
            if name != "_" && !bound_idents.iter().any(|b| b == name) {
                bound_idents.push(name.to_string());
            }
        }
    }
    if bound_idents.is_empty() {
        return false;
    }
    for desc in cond.descendants() {
        if desc.kind() == SyntaxKind::REF_EXPR
            && desc
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::MUT_KW)
            && bound_idents
                .iter()
                .any(|b| ast_utils::mentions_ident(&desc, b))
        {
            return true;
        }
        if let Some(bin) = ast::BinExpr::cast(desc.clone())
            && matches!(bin.op_kind(), Some(ast::BinaryOp::Assignment { .. }))
            && let Some(lhs) = bin.lhs()
            && bound_idents
                .iter()
                .any(|b| ast_utils::mentions_ident(lhs.syntax(), b))
        {
            return true;
        }
        if let Some((recv, m, _args)) = ast_utils::match_method_call(&desc) {
            let m_name = strip_raw_ident(m.text());
            let looks_mutating = m_name.ends_with("_mut")
                || m_name.contains("_mut_")
                || matches!(
                    m_name,
                    "push"
                        | "push_str"
                        | "push_front"
                        | "push_back"
                        | "pop"
                        | "pop_front"
                        | "pop_back"
                        | "insert"
                        | "remove"
                        | "swap_remove"
                        | "take"
                        | "replace"
                        | "drain"
                        | "clear"
                        | "retain"
                        | "append"
                        | "extend"
                        | "truncate"
                        | "sort"
                        | "sort_by"
                        | "sort_unstable"
                        | "reverse"
                        | "dedup"
                        | "resize"
                        | "fill"
                        | "next"
                        | "next_back"
                        | "read"
                        | "read_exact"
                        | "read_to_end"
                        | "read_to_string"
                        | "write"
                        | "write_all"
                        | "flush"
                        | "seek"
                        | "entry"
                        | "or_insert"
                        | "or_insert_with"
                        | "or_default"
                        | "split_off"
                        | "split_off_first"
                        | "split_off_last"
                );
            if looks_mutating
                && bound_idents
                    .iter()
                    .any(|b| ast_utils::mentions_ident(&recv, b))
            {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// 4. `const-option-unwrap` (1.83::const::const_option, C1)
// ============================================================================

pub(crate) const CONST_OPTION_UNWRAP: RuleSpec = RuleSpec {
    id: "const-option-unwrap",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Some", "None", "panic"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_const_option_unwrap,
};

fn check_const_option_unwrap(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.in_const(n) != Some(true)
        || ctx.is_unshadowed_prelude("Some", n) == Tri::No
        || ctx.is_unshadowed_prelude("None", n) == Tri::No
    {
        return;
    }
    let Some(scrut) = ast::MatchExpr::cast(n.clone()).and_then(|m| m.expr()) else {
        return;
    };
    if ast::RefExpr::cast(ast_utils::peel_parens(scrut.syntax())).is_some() {
        return;
    }
    let Some(arms) = ast_utils::unguarded_match_arms(n) else {
        return;
    };
    if arms.len() != 2 {
        return;
    }

    let is_some_id = |(pat, val): &(SyntaxNode, SyntaxNode)| -> bool {
        let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat, "Some") else {
            return false;
        };
        let Some(p_id) = extract_binding_ident_str(&inner_p) else {
            return false;
        };
        ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(val), &[&p_id])
    };
    let extract_none_panic = |(pat, val): &(SyntaxNode, SyntaxNode)| -> Option<Option<String>> {
        if !ast_utils::path_eq_segments(pat, &["None"]) {
            return None;
        }
        let body = ast_utils::peel_blocks_and_parens(val);
        let mac = ast::MacroExpr::cast(body).and_then(|me| me.macro_call())?;
        let mp = mac.path()?;
        if !(ast_utils::path_eq_segments(mp.syntax(), &["panic"])
            || ast_utils::path_eq_segments(mp.syntax(), &["core", "panic"])
            || ast_utils::path_eq_segments(mp.syntax(), &["std", "panic"]))
        {
            return None;
        }
        let raw_tt = mac.token_tree()?.syntax().text().to_string();
        let inner = raw_tt
            .get(1..raw_tt.len().saturating_sub(1))?
            .trim()
            .trim_end_matches(',')
            .trim_end();
        if inner.is_empty() {
            return Some(None);
        }
        let lit = parse_snippet(inner, FragmentEntryPoint::Expr, ctx.edition()).ok()?;
        let unescaped = parse_string_literal_value(&lit)?;
        // Reject both `{var}` and escaped `{{`/`}}` (`expect` prints braces literally, `panic!` formats them!).
        (!unescaped.contains(['{', '}'])).then(|| Some(inner.to_string()))
    };

    let msg_opt = if is_some_id(&arms[0]) {
        extract_none_panic(&arms[1])
    } else if is_some_id(&arms[1]) {
        extract_none_panic(&arms[0])
    } else {
        None
    };
    let Some(msg) = msg_opt else { return };
    let recv = sugg::recv(scrut.syntax());
    let base_repl = match msg {
        None => format!("{recv}.unwrap()"),
        Some(m) => format!("{recv}.expect({m})"),
    };
    let (repl, repl_kind) = if expr_needs_trailing_semi(n) {
        (format!("{base_repl};"), ReplacementKind::Stmts)
    } else {
        (base_repl, ReplacementKind::Expr)
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(repl_kind)
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![scrut.syntax().text_range()]);
}

/// Returns `true` when a block-like expression (`match`/`if`) stands as a statement without a
/// trailing semicolon (`EXPR_STMT` with no `;`), so replacing it with a non-block expression
/// (`ready!(...)`, `opt.unwrap()`) must append `;` to stay syntactically valid.
fn expr_needs_trailing_semi(n: &SyntaxNode) -> bool {
    n.parent()
        .and_then(ast::ExprStmt::cast)
        .is_some_and(|es| es.semicolon_token().is_none())
}

// ============================================================================
// 10. `bool-toggle` (1.100::lib::bool_toggle, C3)
// ============================================================================

pub(crate) const BOOL_TOGGLE: RuleSpec = RuleSpec {
    id: "bool-toggle",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::EQ, SyntaxKind::BANG]),
    dispatch: DispatchHints {
        bin_expr_mask: green_masks::BIN_BOOL_TOGGLE,
        ..DispatchHints::DEFAULT
    },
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
    let outer_span = ast_utils::non_attr_range(n);
    let lhs_range = ast_utils::range_within_outer(outer_span, &lhs);
    if !ast_utils::same_tokens_in_range(&lhs, lhs_range, &inner) {
        return;
    }
    let Some(lhs_txt) = ctx
        .tree_text
        .get(usize::from(lhs_range.start())..usize::from(lhs_range.end()))
    else {
        return;
    };
    let repl = format!("{}.toggle()", sugg::recv_text(&lhs, lhs_txt));
    ctx.emit(outer_span, Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![lhs_range]);
}

// ============================================================================
// 24. `let-chains` (1.88::lang::let_chains + Edition 2024, C3)
// ============================================================================

pub(crate) const LET_CHAINS: RuleSpec = RuleSpec {
    id: "let-chains",
    root_kinds: &[SyntaxKind::IF_EXPR, SyntaxKind::WHILE_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::IF_KW, SyntaxKind::LET_KW]),
    dispatch: DispatchHints {
        if_expr_mask: green_masks::IF_LET_CHAINS,
        ..DispatchHints::DEFAULT
    },
    check: check_let_chains,
};

fn single_nested_if_without_else(if_expr: &ast::IfExpr) -> Option<ast::IfExpr> {
    if if_expr.else_branch().is_some() {
        return None;
    }
    let then_blk = if_expr.then_branch()?;
    // Skip `async`/`unsafe`/`try`/`const`/`label:` blocks with modifiers.
    if then_blk.syntax().children_with_tokens().any(|el| match el {
        crate::syntax_adapter::NodeOrToken::Token(t) => !t.kind().is_trivia(),
        crate::syntax_adapter::NodeOrToken::Node(sub) => sub.kind() != SyntaxKind::STMT_LIST,
    }) {
        return None;
    }
    let stmt_list = then_blk.stmt_list()?;
    if stmt_list
        .syntax()
        .children()
        .any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return None;
    }
    let mut children = stmt_list.syntax().children();
    let only = children.next()?;
    if children.next().is_some() {
        return None;
    }
    let inner_node = if only.kind() == SyntaxKind::EXPR_STMT {
        if only.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return None;
        }
        only.first_child()?
    } else {
        only
    };
    if inner_node.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    let inner_if = ast::IfExpr::cast(inner_node)?;
    if inner_if.else_branch().is_some() {
        return None;
    }
    // Preserve comments inside the outer `if` block outside the inner `if` expression.
    let inner_range = inner_if.syntax().text_range();
    let has_dropped_comment = then_blk.syntax().descendants_with_tokens().any(|el| {
        matches!(
            el,
            crate::syntax_adapter::NodeOrToken::Token(ref t)
                if matches!(
                    t.kind(),
                    SyntaxKind::COMMENT
                        | SyntaxKind::DOC_COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                ) && !(inner_range.start() <= t.text_range().start()
                    && t.text_range().end() <= inner_range.end())
        )
    });
    if has_dropped_comment {
        return None;
    }
    Some(inner_if)
}

fn cond_calls_lock_or_borrow_guard(cond: &SyntaxNode) -> bool {
    cond.descendants().any(|sub| {
        ast_utils::match_method_call(&sub).is_some_and(|(_, m, _)| {
            matches!(
                strip_raw_ident(m.text()),
                "lock"
                    | "try_lock"
                    | "read"
                    | "try_read"
                    | "write"
                    | "try_write"
                    | "borrow"
                    | "try_borrow"
                    | "borrow_mut"
                    | "try_borrow_mut"
            )
        })
    })
}

fn chain_has_bool_lock_or_borrow_guard(conds: &[SyntaxNode]) -> bool {
    conds
        .iter()
        .any(|c| !is_let_condition(c) && cond_calls_lock_or_borrow_guard(c))
}

fn collect_collapsible_if_chain(outer: &ast::IfExpr) -> Option<(Vec<SyntaxNode>, SyntaxNode)> {
    let first_cond = outer.condition()?.syntax().clone();
    let mut conds = vec![first_cond];
    let mut current = outer.clone();
    while let Some(next_if) = single_nested_if_without_else(&current) {
        let next_cond = next_if.condition()?.syntax().clone();
        conds.push(next_cond);
        current = next_if;
    }
    if conds.len() < 2 {
        return None;
    }
    let inner_then = current.then_branch()?.syntax().clone();
    Some((conds, inner_then))
}

fn chain_drops_comments(outer: &SyntaxNode, conds: &[SyntaxNode], inner_then: &SyntaxNode) -> bool {
    let outer_start = ast_utils::non_attr_range(outer).start();
    outer.descendants_with_tokens().any(|el| {
        let crate::syntax_adapter::NodeOrToken::Token(ref t) = el else {
            return false;
        };
        if !matches!(
            t.kind(),
            SyntaxKind::COMMENT
                | SyntaxKind::DOC_COMMENT
                | SyntaxKind::INNER_DOC_COMMENT
                | SyntaxKind::OUTER_DOC_COMMENT
        ) {
            return false;
        }
        let tr = t.text_range();
        if tr.end() <= outer_start {
            return false;
        }
        let in_preserved = conds.iter().chain(std::iter::once(inner_then)).any(|node| {
            let nr = node.text_range();
            nr.start() <= tr.start() && tr.end() <= nr.end()
        });
        !in_preserved
    })
}

fn let_expr_rhs_needs_parens(rhs: &SyntaxNode) -> bool {
    match rhs.kind() {
        // In Rust let-chains (`if let pat = rhs && ...`), any RHS whose precedence is at or below
        // `&&` must be parenthesized: `||`, `&&`, assignments, ranges (`..`/`..=`), closures,
        // and control-flow expressions (`return`/`break`/`continue`/`yeet`/`become`).
        SyntaxKind::RANGE_EXPR
        | SyntaxKind::CLOSURE_EXPR
        | SyntaxKind::RETURN_EXPR
        | SyntaxKind::BREAK_EXPR
        | SyntaxKind::CONTINUE_EXPR
        | SyntaxKind::YEET_EXPR
        | SyntaxKind::BECOME_EXPR => true,
        SyntaxKind::BIN_EXPR => rhs.children_with_tokens().any(|e| {
            matches!(
                e.kind(),
                SyntaxKind::PIPE2
                    | SyntaxKind::AMP2
                    | SyntaxKind::EQ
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
        }),
        _ => false,
    }
}

fn is_handled_by_outer_let_chain(if_node: &SyntaxNode) -> bool {
    let mut cur = if_node.parent();
    // Climb through optional `EXPR_STMT` -> `STMT_LIST` -> `BLOCK_EXPR` -> parent `IF_EXPR`.
    if cur
        .as_ref()
        .is_some_and(|p| p.kind() == SyntaxKind::EXPR_STMT)
    {
        cur = cur.and_then(|p| p.parent());
    }
    let Some(stmt_list) = cur.filter(|p| p.kind() == SyntaxKind::STMT_LIST) else {
        return false;
    };
    let Some(outer_if_node) = stmt_list.parent().and_then(|b| b.parent()) else {
        return false;
    };
    let Some(outer_if) = ast::IfExpr::cast(outer_if_node) else {
        return false;
    };
    let Some((conds, inner_then)) = collect_collapsible_if_chain(&outer_if) else {
        return false;
    };
    if !conds.iter().any(is_let_condition) {
        return false;
    }
    if chain_has_bool_lock_or_borrow_guard(&conds) {
        return false;
    }
    if chain_drops_comments(outer_if.syntax(), &conds, &inner_then) {
        return false;
    }
    single_nested_if_without_else(&outer_if).is_some_and(|inner| inner.syntax() == if_node)
}

fn is_low_prec_non_and_expr(node: &SyntaxNode) -> bool {
    match node.kind() {
        SyntaxKind::RANGE_EXPR => true,
        SyntaxKind::BIN_EXPR => node.children_with_tokens().any(|e| {
            matches!(
                e.kind(),
                SyntaxKind::PIPE2
                    | SyntaxKind::EQ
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
        }),
        _ => false,
    }
}

/// When `ra_ap_parser` parses a standalone `if let pat = a || b` or `if let pat = 0..10`,
/// `LET_EXPR` binds tighter than `||`/`..`/`=`, producing `BIN_EXPR`/`RANGE_EXPR` whose leftmost
/// expression is `LET_EXPR(let pat = a)`. Returns `(rhs_start, rhs_end)` of the full true RHS
/// (`a || b` / `0..10`) relative to the tree so it can be parenthesized in a `let` chain.
fn split_let_rhs_byte_range(peeled: &SyntaxNode) -> Option<(usize, usize)> {
    if let Some(let_expr) = ast::LetExpr::cast(peeled.clone())
        && let Some(rhs) = let_expr.expr()
        && let_expr_rhs_needs_parens(rhs.syntax())
    {
        return Some((
            usize::from(rhs.syntax().text_range().start()),
            usize::from(rhs.syntax().text_range().end()),
        ));
    }
    if !is_low_prec_non_and_expr(peeled) {
        return None;
    }
    let mut cur = peeled.clone();
    loop {
        if let Some(let_expr) = ast::LetExpr::cast(cur.clone()) {
            let first_rhs = let_expr.expr()?;
            return Some((
                usize::from(first_rhs.syntax().text_range().start()),
                usize::from(peeled.text_range().end()),
            ));
        }
        if matches!(cur.kind(), SyntaxKind::BIN_EXPR | SyntaxKind::RANGE_EXPR) {
            cur = cur.children().find(|c| ast::Expr::can_cast(c.kind()))?;
        } else {
            return None;
        }
    }
}

fn format_let_chain_cond(cond: &SyntaxNode, target_indent: &str, ctx: &RuleCtx<'_>) -> String {
    let peeled = ast_utils::peel_parens(cond);
    // In Rust let-chains, low-precedence RHS expressions inside `let pat = rhs` must be
    // parenthesized to remain valid syntax and preserve grouping.
    if let Some((abs_start, abs_end)) = split_let_rhs_byte_range(&peeled) {
        let cond_start = usize::from(cond.text_range().start());
        if abs_start >= cond_start && abs_end >= abs_start {
            let rhs_start = abs_start - cond_start;
            let rhs_end = abs_end - cond_start;
            let full = cond.text().to_string();
            if let (Some(before), Some(mid), Some(after)) = (
                full.get(..rhs_start),
                full.get(rhs_start..rhs_end),
                full.get(rhs_end..),
            ) {
                let wrapped = format!("{before}({mid}){after}");
                return sugg::reindent_multiline_expr(
                    &wrapped,
                    ctx.line_indent(cond),
                    target_indent,
                    ctx.edition(),
                );
            }
        }
    }
    let rendered = sugg::reindent_node(cond, target_indent, ctx);
    let is_or = !is_let_condition(&peeled)
        && peeled.kind() == SyntaxKind::BIN_EXPR
        && peeled
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::PIPE2);
    if is_or {
        // Wrap `||` unless `cond` itself is an outer `PAREN_EXPR` (not `(a == 1) || (b == 2)`).
        if cond.kind() == SyntaxKind::PAREN_EXPR {
            rendered
        } else {
            format!("({})", rendered.trim())
        }
    } else {
        rendered
    }
}

fn negate_guard_for_while_chain(cond: &SyntaxNode) -> Option<String> {
    if !cond_negates_cleanly(cond) {
        return None;
    }
    let stripped = ast_utils::peel_parens(cond);
    if stripped.kind() == SyntaxKind::PREFIX_EXPR
        && stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
        && let Some(inner) = stripped.last_child()
    {
        let inner = ast_utils::peel_parens(&inner);
        let txt = inner.text().to_string();
        if inner.kind() == SyntaxKind::BIN_EXPR
            && inner
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::PIPE2)
        {
            return Some(format!("({txt})"));
        }
        return Some(txt);
    }
    if stripped.kind() == SyntaxKind::BIN_EXPR
        && let Some(bin) = ast::BinExpr::cast(stripped.clone())
        && let (Some(lhs), Some(op), Some(rhs)) = (bin.lhs(), bin.op_token(), bin.rhs())
    {
        let flipped = match op.kind() {
            SyntaxKind::EQ2 => "!=",
            SyntaxKind::NEQ => "==",
            _ => return None,
        };
        return Some(format!(
            "{} {flipped} {}",
            lhs.syntax().text(),
            rhs.syntax().text()
        ));
    }
    Some(format!("!{}", stripped.text()))
}

fn check_while_let_break_chain(we: &ast::WhileExpr, ctx: &mut RuleCtx<'_>) {
    let n = we.syntax();
    let Some(while_cond) = we.condition() else {
        return;
    };
    if !is_let_condition(while_cond.syntax()) {
        return;
    }
    let Some(loop_body) = we.loop_body() else {
        return;
    };
    if loop_body
        .syntax()
        .children_with_tokens()
        .any(|el| match el {
            crate::syntax_adapter::NodeOrToken::Token(t) => !t.kind().is_trivia(),
            crate::syntax_adapter::NodeOrToken::Node(sub) => sub.kind() != SyntaxKind::STMT_LIST,
        })
    {
        return;
    }
    let Some(stmt_list) = loop_body.stmt_list() else {
        return;
    };
    if stmt_list
        .syntax()
        .children()
        .any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return;
    }
    let stmts: Vec<SyntaxNode> = stmt_list.syntax().children().collect();
    if stmts.len() < 2 {
        return;
    }
    let first = &stmts[0];
    let first_if_node = if first.kind() == SyntaxKind::EXPR_STMT {
        if first.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return;
        }
        let Some(inner) = first.first_child() else {
            return;
        };
        inner
    } else {
        first.clone()
    };
    if first_if_node
        .children()
        .any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return;
    }
    let Some(guard_if) = ast::IfExpr::cast(first_if_node) else {
        return;
    };
    if guard_if.else_branch().is_some() {
        ctx.reject(n, "leading `if` inside `while let` has an `else` branch");
        return;
    }
    let (Some(guard_cond), Some(guard_then)) = (guard_if.condition(), guard_if.then_branch())
    else {
        return;
    };
    if is_let_condition(guard_cond.syntax()) {
        ctx.reject(
            n,
            "leading `if let` break guard cannot be negated into `while let ... && ...`",
        );
        return;
    }
    // Check that `guard_then` contains ONLY an unlabeled, value-less `break;`
    if guard_then
        .syntax()
        .children_with_tokens()
        .any(|el| match el {
            crate::syntax_adapter::NodeOrToken::Token(t) => !t.kind().is_trivia(),
            crate::syntax_adapter::NodeOrToken::Node(sub) => sub.kind() != SyntaxKind::STMT_LIST,
        })
    {
        return;
    }
    let Some(gt_sl) = guard_then.stmt_list() else {
        return;
    };
    if gt_sl
        .syntax()
        .children()
        .any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return;
    }
    let mut gt_children = gt_sl.syntax().children();
    let Some(only_gt) = gt_children.next() else {
        return;
    };
    if gt_children.next().is_some() {
        return;
    }
    let brk_node = if only_gt.kind() == SyntaxKind::EXPR_STMT {
        if only_gt.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return;
        }
        let Some(inner) = only_gt.first_child() else {
            return;
        };
        inner
    } else {
        only_gt
    };
    let Some(brk) = ast::BreakExpr::cast(brk_node) else {
        return;
    };
    if brk.lifetime().is_some() || brk.expr().is_some() {
        ctx.reject(
            n,
            "labeled or value-bearing `break` cannot be folded into `while let` condition",
        );
        return;
    }
    if cond_calls_lock_or_borrow_guard(guard_cond.syntax()) {
        ctx.reject(
            n,
            "break guard calls a lock/borrow guard method whose temporary lifetime would extend across the `while let` chain",
        );
        return;
    }
    let Some(negated_guard) = negate_guard_for_while_chain(guard_cond.syntax()) else {
        ctx.reject(
            n,
            "break guard condition does not simplify cleanly under negation for `while let` chain",
        );
        return;
    };

    // Reject if any comment inside `first` (between `if` and `break;`) or between `{` and `stmts[1]` would be dropped.
    let kept_start = stmts[1].text_range().start();
    let dropped_comment = first.descendants_with_tokens().any(|el| {
        matches!(
            el,
            crate::syntax_adapter::NodeOrToken::Token(ref t)
                if matches!(
                    t.kind(),
                    SyntaxKind::COMMENT
                        | SyntaxKind::DOC_COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                )
        )
    }) || loop_body.syntax().descendants_with_tokens().any(|el| {
        matches!(
            el,
            crate::syntax_adapter::NodeOrToken::Token(ref t)
                if matches!(
                    t.kind(),
                    SyntaxKind::COMMENT
                        | SyntaxKind::DOC_COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                ) && t.text_range().end() <= kept_start
                    && !(while_cond.syntax().text_range().start() <= t.text_range().start()
                        && t.text_range().end() <= while_cond.syntax().text_range().end())
        )
    });
    if dropped_comment {
        ctx.reject(
            n,
            "comments inside leading `if ... { break; }` would be dropped",
        );
        return;
    }

    let target_indent = ctx.line_indent(n);
    let label_prefix = we
        .label()
        .map_or_else(String::new, |lbl| format!("{} ", lbl.syntax().text()));
    let rendered_while_cond = format_let_chain_cond(while_cond.syntax(), target_indent, ctx);
    let body_text = loop_body.syntax().text().to_string();
    let body_start = usize::from(loop_body.syntax().text_range().start());
    let first_end = usize::from(first.text_range().end()) - body_start;
    let rest_raw = body_text.get(first_end..).unwrap_or("");
    let rest_trimmed = rest_raw
        .strip_prefix("\r\n")
        .or_else(|| rest_raw.strip_prefix('\n'))
        .unwrap_or(rest_raw);
    let new_body = if rest_trimmed.starts_with('}') || rest_trimmed.starts_with('\n') {
        format!("{{{rest_trimmed}")
    } else {
        format!("{{\n{rest_trimmed}")
    };
    let repl = format!("{label_prefix}while {rendered_while_cond} && {negated_guard} {new_body}");
    let mut holes = vec![while_cond.syntax().text_range()];
    for st in &stmts[1..] {
        holes.push(st.text_range());
    }
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .downgrade_to_check(
            "verify temporary drop order when folding `if ... { break; }` into `while let` chain",
        )
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(holes);
}

fn check_let_chains(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if let Some(we) = ast::WhileExpr::cast(n.clone()) {
        check_while_let_break_chain(&we, ctx);
        return;
    }
    let Some(outer) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    if is_handled_by_outer_let_chain(n) {
        return;
    }
    let Some((conds, inner_then)) = collect_collapsible_if_chain(&outer) else {
        if outer
            .condition()
            .is_some_and(|c| is_let_condition(c.syntax()))
            && outer.else_branch().is_some()
        {
            ctx.reject(
                n,
                "`if let` has an `else` branch and cannot collapse into a `let` chain",
            );
        }
        return;
    };
    if !conds.iter().any(is_let_condition) {
        return;
    }
    if chain_has_bool_lock_or_borrow_guard(&conds) {
        ctx.reject(
            n,
            "boolean condition in chain calls a lock/borrow guard method whose temporary lifetime would extend across the `let` chain",
        );
        return;
    }
    if chain_drops_comments(n, &conds, &inner_then) {
        ctx.reject(
            n,
            "comments between collapsed `if` conditions would be dropped",
        );
        return;
    }
    let has_bool_cond = conds.iter().any(|c| !is_let_condition(c));
    let target_indent = ctx.line_indent(n);
    let rendered_conds: Vec<String> = conds
        .iter()
        .map(|c| format_let_chain_cond(c, target_indent, ctx))
        .collect();
    let body_txt = sugg::reindent_node(&inner_then, target_indent, ctx);
    let repl = format!("if {} {body_txt}", rendered_conds.join(" && "));
    let mut holes: Vec<_> = conds.iter().map(SyntaxNode::text_range).collect();
    holes.push(inner_then.text_range());

    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(holes);
    if has_bool_cond {
        eb = eb.downgrade_to_check(
            "verify temporary drop order in boolean condition when collapsing into a `let` chain",
        );
    }
    let _ = eb;
}
