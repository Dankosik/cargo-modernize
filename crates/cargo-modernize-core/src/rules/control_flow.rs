//! Control-flow and branching modernization rules (`let-else`, `let-chains`, `bool-ok-or`, `task-ready`, `if-let-guard`, `const-option-unwrap`, `bool-toggle`).

use super::{
    DetectorFilter, DispatchHints, KindGate, MethodDispatch, MethodShape, RawEmission, RecvShape,
    RuleCtx, RuleSpec, expr_needs_trailing_semi, is_else_if_branch, pat_introduces_ident,
    with_optional_semi,
};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{
    Tri, expr_is_tail_of_callable, extract_binding_ident_str, is_let_condition, is_place_expr,
    is_pure_value_expr, is_unused_after_stmt_slice,
};
use crate::rule::VerifiedBy;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasLoopBody, HasName};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils,
    is_assignment_op_kind, non_noise_tokens, parse_snippet, parse_string_literal_value,
    strip_raw_ident,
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

const LOCK_OR_BORROW_GUARD_METHODS: &[&str] = &[
    "borrow",
    "borrow_mut",
    "try_borrow",
    "try_borrow_mut",
    "lock",
    "try_lock",
    "read",
    "write",
    "try_read",
    "try_write",
];

const MUTATING_GUARD_METHODS: &[&str] = &[
    "push",
    "push_str",
    "push_front",
    "push_back",
    "pop",
    "pop_front",
    "pop_back",
    "insert",
    "remove",
    "swap_remove",
    "take",
    "replace",
    "drain",
    "clear",
    "retain",
    "append",
    "extend",
    "truncate",
    "sort",
    "sort_by",
    "sort_unstable",
    "reverse",
    "dedup",
    "resize",
    "fill",
    "next",
    "next_back",
    "read",
    "read_exact",
    "read_to_end",
    "read_to_string",
    "write",
    "write_all",
    "flush",
    "seek",
    "entry",
    "or_insert",
    "or_insert_with",
    "or_default",
    "split_off",
    "split_off_first",
    "split_off_last",
];

const TEMP_GUARD_REJECT_MSG: &str = "condition creates a temporary borrow/lock guard whose lifetime would extend across `ok_or`/`ok_or_else` (risking `RefCell` `BorrowMutError` or `Mutex` deadlock/panic)";

fn has_attr_child(node: &SyntaxNode) -> bool {
    node.children().any(|c| c.kind() == SyntaxKind::ATTR)
}

fn unwrap_expr_stmt(node: &SyntaxNode) -> Option<SyntaxNode> {
    if node.kind() == SyntaxKind::EXPR_STMT {
        node.first_child()
    } else {
        Some(node.clone())
    }
}

fn unwrap_unattributed_expr_stmt(node: &SyntaxNode) -> Option<SyntaxNode> {
    if node.kind() == SyntaxKind::EXPR_STMT {
        if has_attr_child(node) {
            return None;
        }
        node.first_child()
    } else {
        Some(node.clone())
    }
}

const LET_ELSE: RuleSpec = RuleSpec {
    id: "let-else",
    root_kinds: &[SyntaxKind::LET_STMT],
    filter: DetectorFilter::tokens(&[SyntaxKind::LET_KW, SyntaxKind::MATCH_KW]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::LetElse],
        ..DispatchHints::DEFAULT
    },
    check: check_let_else,
};

struct LetElseParts<'a> {
    lhs: &'a ast::Pat,
    ok_pat: &'a SyntaxNode,
    ok_val: &'a SyntaxNode,
    ok_val_id: &'a str,
    scrut: &'a SyntaxNode,
    div: &'a SyntaxNode,
}

fn extract_let_else_arms<'a>(
    arm0: &'a (SyntaxNode, SyntaxNode),
    arm1: &'a (SyntaxNode, SyntaxNode),
) -> Option<(&'a (SyntaxNode, SyntaxNode), &'a SyntaxNode)> {
    let is_var = |e: &SyntaxNode| extract_binding_ident_str(e).is_some();
    if empty_or_discard_pat(&arm1.0) && ast_utils::expr_diverges(&arm1.1) && is_var(&arm0.1) {
        Some((arm0, &arm1.1))
    } else if empty_or_discard_pat(&arm0.0) && ast_utils::expr_diverges(&arm0.1) && is_var(&arm1.1)
    {
        Some((arm1, &arm0.1))
    } else {
        None
    }
}

fn render_let_else_replacement(
    n: &SyntaxNode,
    parts: &LetElseParts<'_>,
    ctx: &mut RuleCtx<'_>,
) -> Option<String> {
    let lhs_has_mut = matches!(parts.lhs, ast::Pat::IdentPat(ip) if ip.mut_token().is_some());
    let same_binding = !lhs_has_mut
        && extract_binding_ident_str(parts.lhs.syntax()).is_some_and(|a| a == parts.ok_val_id);

    let target_indent = ctx.line_indent(n);
    let scrut_indent = ctx.line_indent(parts.scrut);
    let div_indent = ctx.line_indent(parts.div);
    let ed = ctx.edition();

    if same_binding {
        return Some(sugg::format_let_else(
            parts.ok_pat,
            parts.scrut,
            parts.div,
            target_indent,
            scrut_indent,
            div_indent,
            ed,
        ));
    }
    if let Some(renamed_pat) =
        try_rename_single_binding_in_pat(parts.ok_pat, parts.ok_val_id, parts.lhs)
    {
        let new_pat_node = parse_snippet(&renamed_pat, FragmentEntryPoint::Pattern, ed).ok()?;
        return Some(sugg::format_let_else(
            &new_pat_node,
            parts.scrut,
            parts.div,
            target_indent,
            scrut_indent,
            div_indent,
            ed,
        ));
    }
    if ast_utils::non_attr_range(n).start() > n.text_range().start() {
        ctx.reject(
            n,
            "outer attributes on `let` cannot be preserved when expanding into two statements",
        );
        return None;
    }
    if !is_unused_after_stmt_slice(parts.ok_val_id, n) {
        ctx.reject(
            n,
            format!(
                "arm binding `{}` would shadow a binding used later in this block",
                parts.ok_val_id
            ),
        );
        return None;
    }
    let mut r = sugg::format_let_else(
        parts.ok_pat,
        parts.scrut,
        parts.div,
        target_indent,
        scrut_indent,
        div_indent,
        ed,
    );
    r.push_str(&format!(
        " let {} = {};",
        parts.lhs.syntax().text(),
        parts.ok_val.text()
    ));
    Some(r)
}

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
    let [arm0, arm1] = arms.as_slice() else {
        return;
    };
    let Some((ok, div)) = extract_let_else_arms(arm0, arm1) else {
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

    let parts = LetElseParts {
        lhs: &lhs,
        ok_pat: &ok.0,
        ok_val: &ok.1,
        ok_val_id: &ok_val_id,
        scrut: scrut.syntax(),
        div,
    };
    let Some(repl) = render_let_else_replacement(n, &parts, ctx) else {
        return;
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

fn is_substitutable_lhs_pat(pat: &ast::Pat) -> bool {
    match pat {
        ast::Pat::IdentPat(ip) => ip.ref_token().is_none() && ip.pat().is_none(),
        ast::Pat::WildcardPat(_) => true,
        ast::Pat::TuplePat(tp) => tp.fields().all(|f| is_substitutable_lhs_pat(&f)),
        _ => false,
    }
}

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
    let [target] = matches.as_slice() else {
        return None;
    };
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
    let pat_start = usize::from(pat.text_range().start());
    let rel_start = usize::from(target.syntax().text_range().start()).checked_sub(pat_start)?;
    let rel_end = usize::from(target.syntax().text_range().end()).checked_sub(pat_start)?;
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

const BOOL_OK_OR: RuleSpec = RuleSpec {
    id: "bool-ok-or",
    root_kinds: &[
        SyntaxKind::IF_EXPR,
        SyntaxKind::METHOD_CALL_EXPR,
        SyntaxKind::STMT_LIST,
    ],
    filter: DetectorFilter::any_ident(&["Ok", "Err", "then_some"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "ok_or",
                shape: MethodShape::args(1).with_recv(RecvShape::MethodNamed("then_some")),
            },
            MethodDispatch {
                name: "ok_or_else",
                shape: MethodShape::args(1).with_recv(RecvShape::MethodNamed("then_some")),
            },
        ],
        kind_gates: &[
            KindGate::IfExpr(green_masks::IF_BOOL_OK_OR),
            KindGate::StmtList(green_masks::STMT_LIST_BOOL_OK_OR),
        ],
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

fn has_preceding_err_return_guard(stmt_list: &SyntaxNode) -> bool {
    let stmts: Vec<SyntaxNode> = stmt_list
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    let [prefix @ .., _, _] = stmts.as_slice() else {
        return false;
    };
    for stmt in prefix {
        let Some(if_node) = unwrap_expr_stmt(stmt) else {
            continue;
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
        let Some(only) = unwrap_expr_stmt(last_stmt) else {
            continue;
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
            args.is_empty() && LOCK_OR_BORROW_GUARD_METHODS.contains(&strip_raw_ident(m.text()))
        })
    })
}

fn format_bool_ok_or_or_else(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    recv: &str,
    err_expr: &SyntaxNode,
    indent_offset: usize,
    in_fragment: bool,
) -> Option<(String, bool)> {
    let target_indent = ctx.line_indent_at(indent_offset);
    let err_txt = sugg::reindent_node(err_expr, target_indent, ctx);
    let is_pure = is_pure_value_expr(err_expr);
    if is_pure {
        Some((
            format_bool_ok_or_call(recv, "ok_or", "", &err_txt, target_indent, in_fragment),
            true,
        ))
    } else if subtree_has_escaping_control_flow(err_expr) {
        ctx.reject(
            n,
            "error expression contains escaping control flow (`?`/`.await`/`return`/`break`) and cannot be wrapped in `ok_or_else(|| ...)`",
        );
        None
    } else {
        Some((
            format_bool_ok_or_call(
                recv,
                "ok_or_else",
                "|| ",
                &err_txt,
                target_indent,
                in_fragment,
            ),
            false,
        ))
    }
}

fn check_bool_ok_or(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let in_fragment = matches!(ctx.coord, crate::engine::CoordMapper::Fragment { .. });
    match n.kind() {
        SyntaxKind::METHOD_CALL_EXPR => check_bool_ok_or_then_some(n, ctx, in_fragment),
        SyntaxKind::IF_EXPR => check_bool_ok_or_if_expr(n, ctx, in_fragment),
        SyntaxKind::STMT_LIST => check_bool_ok_or_return_pair(n, ctx, in_fragment),
        _ => {}
    }
}

fn check_bool_ok_or_then_some(n: &SyntaxNode, ctx: &mut RuleCtx<'_>, in_fragment: bool) {
    let Some((recv, m, args)) = ast_utils::match_method_call_if_name(n, &["ok_or", "ok_or_else"])
    else {
        return;
    };
    let [arg] = args.as_slice() else { return };
    let Some((cond, _, a1)) = ast_utils::match_method_call_if_name(&recv, &["then_some"]) else {
        return;
    };
    let [then_arg] = a1.as_slice() else { return };
    if ast_utils::peel_parens(then_arg).text() != "()" {
        return;
    }
    let m_name = strip_raw_ident(m.text());
    let target_indent = ctx.line_indent(n);
    let repl = format_bool_ok_or_call(
        &sugg::recv(&cond),
        m_name,
        "",
        &sugg::reindent_node(arg, target_indent, ctx),
        target_indent,
        in_fragment,
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![cond.text_range(), arg.text_range()]);
}

fn check_bool_ok_or_if_expr(n: &SyntaxNode, ctx: &mut RuleCtx<'_>, in_fragment: bool) {
    let Some(if_expr) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    if is_else_if_branch(n) {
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
    let is_why = ctx.why_rejects.is_some();
    if is_why {
        if is_let_condition(cond.syntax()) {
            ctx.reject(n, "`if let` condition cannot use `bool::ok_or`");
            return;
        }
        if cond_contains_temp_guard_call(cond.syntax()) {
            ctx.reject(n, TEMP_GUARD_REJECT_MSG);
            return;
        }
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
    if !is_why && (is_let_condition(cond.syntax()) || cond_contains_temp_guard_call(cond.syntax()))
    {
        return;
    }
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
    let Some((repl, is_pure)) = format_bool_ok_or_or_else(
        n,
        ctx,
        &recv,
        &err_expr,
        n.text_range().start().into(),
        in_fragment,
    ) else {
        return;
    };
    let moves_local_err = !is_pure
        && !expr_is_tail_of_callable(n)
        && extract_binding_ident_str(&ast_utils::peel_parens(&err_expr)).is_some();
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(if moves_local_err {
            VerifiedBy::Reading
        } else {
            VerifiedBy::Build
        })
        .preserved_holes(vec![cond.syntax().text_range(), err_expr.text_range()])
        .downgrade_if(
            moves_local_err,
            "closure `|| err` moves and drops the local error value at call time even on `Ok(())`; verify `Drop` timing is acceptable",
        );
}

fn check_bool_ok_or_return_pair(n: &SyntaxNode, ctx: &mut RuleCtx<'_>, in_fragment: bool) {
    let Some((cond, ret_val, tail_val, span)) = ast_utils::match_if_return_pair(n) else {
        return;
    };
    if !is_ok_unit(&tail_val) {
        return;
    }
    let Some(err_expr) = extract_err_arg(&ret_val) else {
        return;
    };
    if !expr_is_tail_of_callable(&tail_val)
        || is_let_condition(&cond)
        || ctx.is_unshadowed_prelude("Ok", n) == Tri::No
        || ctx.is_unshadowed_prelude("Err", n) == Tri::No
    {
        return;
    }
    if !cond_negates_cleanly(&cond) {
        ctx.reject(
            n,
            "early-return guard condition does not simplify cleanly under negation (keep `if ... { return Err(...); }` for readability)",
        );
        return;
    }
    if cond_contains_temp_guard_call(&cond) {
        ctx.reject(n, TEMP_GUARD_REJECT_MSG);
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
    let Some((repl, _)) =
        format_bool_ok_or_or_else(n, ctx, &recv, &err_expr, span.start().into(), in_fragment)
    else {
        return;
    };
    ctx.emit(span, Some(repl))
        .verified_by(VerifiedBy::Build)
        .via_return_pair(true)
        .preserved_holes(vec![cond.text_range(), err_expr.text_range()]);
}

const TASK_READY: RuleSpec = RuleSpec {
    id: "task-ready",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Ready", "Pending"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::MatchExpr(green_masks::MATCH_TASK_READY)],
        ..DispatchHints::DEFAULT
    },
    check: check_task_ready,
};

#[derive(Clone, Copy)]
enum EmptyReadyPat {
    Unit,
    Wildcard,
}

fn is_poll_pending_path(node: &SyntaxNode) -> bool {
    ast_utils::path_eq_segments(node, &["Poll", "Pending"])
        || ast_utils::path_eq_segments(node, &["Pending"])
        || ast_utils::path_eq_segments(node, &["core", "task", "Poll", "Pending"])
        || ast_utils::path_eq_segments(node, &["std", "task", "Poll", "Pending"])
}

fn pending_return_expr(pat: &SyntaxNode, val: &SyntaxNode) -> Option<SyntaxNode> {
    if !is_poll_pending_path(pat) {
        return None;
    }
    let v = ast_utils::peel_blocks_and_parens(val);
    let ret = ast::ReturnExpr::cast(v)?;
    let re = ret.expr()?;
    let rs = re.syntax();
    is_poll_pending_path(rs).then(|| rs.clone())
}

fn resolve_poll_pending_and_qual(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    pending_pat: &SyntaxNode,
    pending_ret: &SyntaxNode,
) -> Option<(Tri, String)> {
    const TARGETS: &[&str] = &["core::task::Poll::Pending", "std::task::Poll::Pending"];
    let pat_res = ctx.resolves_to(pending_pat, TARGETS);
    let ret_res = ctx.resolves_to(pending_ret, TARGETS);
    if pat_res == Tri::No || ret_res == Tri::No {
        ctx.reject(
            n,
            "`Poll::Pending` pattern or return value does not resolve to `core::task::Poll::Pending`",
        );
        return None;
    }
    let res = if pat_res == Tri::Yes && ret_res == Tri::Yes {
        Tri::Yes
    } else {
        Tri::Unknown
    };
    let qual = sugg::qualify_root_mod(ctx, n, "core::task::ready", "std::task::ready")?;
    Some((res, qual))
}

fn track_removed_pat_import<'a>(eb: &'a mut RawEmission, pat: &SyntaxNode) -> &'a mut RawEmission {
    if let Some(tsp) = ast::TupleStructPat::cast(pat.clone())
        && let Some(path) = tsp.path()
    {
        return eb.track_removed_import(path.syntax());
    }
    eb.track_removed_import(pat)
}

fn track_task_ready_pat_imports<'a>(
    mut eb: &'a mut RawEmission,
    pats: impl IntoIterator<Item = SyntaxNode>,
    pending_ret: &SyntaxNode,
) -> &'a mut RawEmission {
    for pat in pats {
        eb = track_removed_pat_import(eb, &pat);
    }
    eb.track_removed_import(pending_ret)
}

fn is_ready_identity_arm((pat, val): &(SyntaxNode, SyntaxNode)) -> bool {
    let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat, "Ready") else {
        return false;
    };
    let Some(p_id) = extract_binding_ident_str(&inner_p) else {
        return false;
    };
    ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(val), &[&p_id])
}

fn empty_ready_pat((pat, val): &(SyntaxNode, SyntaxNode)) -> Option<EmptyReadyPat> {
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

    if let Some(arms) = ast_utils::unguarded_match_arms(n)
        && let [arm0, arm1] = arms.as_slice()
    {
        if !try_check_task_ready_unwrap(n, scrut.syntax(), [arm0, arm1], ctx) {
            check_task_ready_empty_stmt(n, scrut.syntax(), [arm0, arm1], ctx);
        }
        return;
    }

    check_task_ready_multi_arm(n, &me, scrut.syntax(), ctx);
}

fn try_check_task_ready_unwrap(
    n: &SyntaxNode,
    scrut: &SyntaxNode,
    arms @ [arm0, arm1]: [&(SyntaxNode, SyntaxNode); 2],
    ctx: &mut RuleCtx<'_>,
) -> bool {
    let pending_arm = if is_ready_identity_arm(arm0)
        && let Some(ret_expr) = pending_return_expr(&arm1.0, &arm1.1)
    {
        Some((&arm1.0, ret_expr))
    } else if is_ready_identity_arm(arm1)
        && let Some(ret_expr) = pending_return_expr(&arm0.0, &arm0.1)
    {
        Some((&arm0.0, ret_expr))
    } else {
        None
    };
    let Some((pending_pat, pending_ret)) = pending_arm else {
        return false;
    };
    let Some((res, qual)) = resolve_poll_pending_and_qual(n, ctx, pending_pat, &pending_ret) else {
        return true;
    };
    let (repl, repl_kind) = with_optional_semi(
        format!("{qual}!({})", scrut.text()),
        expr_needs_trailing_semi(n),
    );
    let eb = track_task_ready_pat_imports(
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .replacement_kind(repl_kind)
            .preserved_holes(vec![scrut.text_range()])
            .downgrade_on_unknown(res, "core::task::Poll::Pending"),
        arms.into_iter().map(|(pat, _)| pat.clone()),
        &pending_ret,
    );
    if res == Tri::Unknown {
        eb.verified_by(VerifiedBy::Build);
    }
    true
}

fn check_task_ready_empty_stmt(
    n: &SyntaxNode,
    scrut: &SyntaxNode,
    arms @ [arm0, arm1]: [&(SyntaxNode, SyntaxNode); 2],
    ctx: &mut RuleCtx<'_>,
) {
    let stmt_ready_match = if let Some(kind) = empty_ready_pat(arm0)
        && let Some(ret_expr) = pending_return_expr(&arm1.0, &arm1.1)
    {
        Some((kind, &arm1.0, ret_expr))
    } else if let Some(kind) = empty_ready_pat(arm1)
        && let Some(ret_expr) = pending_return_expr(&arm0.0, &arm0.1)
    {
        Some((kind, &arm0.0, ret_expr))
    } else {
        None
    };
    let Some((pat_kind, pending_pat, pending_ret)) = stmt_ready_match else {
        return;
    };
    let parent = n.parent();
    let in_stmt_pos = parent
        .as_ref()
        .is_some_and(|p| p.kind() == SyntaxKind::EXPR_STMT || p.kind() == SyntaxKind::STMT_LIST);
    if !in_stmt_pos {
        return;
    }
    let Some((res, qual)) = resolve_poll_pending_and_qual(n, ctx, pending_pat, &pending_ret) else {
        return;
    };
    let parent_has_semi = parent
        .as_ref()
        .and_then(|p| ast::ExprStmt::cast(p.clone()))
        .is_some_and(|es| es.semicolon_token().is_some());
    let (repl, repl_kind) =
        with_optional_semi(format!("{qual}!({})", scrut.text()), !parent_has_semi);
    let pat_note = match pat_kind {
        EmptyReadyPat::Wildcard => {
            "matching `Poll::Ready(_)` does not move the payload, whereas `ready!(...)` moves and drops it immediately (may trigger `E0382`, change `Drop` order, or warn on `#[must_use]` — use `let Poll::Ready(_) = ... else { return Poll::Pending; };` on Rust 1.65+ to preserve in-place matching)"
        }
        EmptyReadyPat::Unit => {
            "replacing `Poll::Ready(()) => {}` with `ready!(...);` removes the `()` type-inference constraint and moves the payload out of `Poll` (can break generic `Poll<T>` calls or match-ergonomics borrows like `Poll<&mut ()>`)"
        }
    };
    track_task_ready_pat_imports(
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .replacement_kind(repl_kind)
            .preserved_holes(vec![scrut.text_range()])
            .downgrade_to_check(pat_note)
            .downgrade_on_unknown(res, "core::task::Poll")
            .verified_by(VerifiedBy::Build),
        arms.into_iter().map(|(pat, _)| pat.clone()),
        &pending_ret,
    );
}

fn check_task_ready_multi_arm(
    n: &SyntaxNode,
    me: &ast::MatchExpr,
    scrut: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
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
        if has_attr_child(arm.syntax()) {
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
    let Some((res, qual)) = resolve_poll_pending_and_qual(n, ctx, &pending_pat, &pending_ret)
    else {
        return;
    };
    let indent = ctx.line_indent(n);
    let arm_indent = format!("{indent}{}", sugg::indent_step(indent));
    let mut repl = format!("match {qual}!({}) {{\n", scrut.text());
    let mut holes = vec![scrut.text_range()];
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
    track_task_ready_pat_imports(
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(holes)
            .downgrade_on_unknown(res, "core::task::Poll"),
        raw_arms
            .iter()
            .filter_map(|arm| arm.pat().map(|pat| pat.syntax().clone())),
        &pending_ret,
    );
}

const IF_LET_GUARD: RuleSpec = RuleSpec {
    id: "if-let-guard",
    root_kinds: &[SyntaxKind::MATCH_ARM],
    filter: DetectorFilter::tokens(&[SyntaxKind::MATCH_KW, SyntaxKind::IF_KW, SyntaxKind::LET_KW]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::IfLetGuard],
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
    if let Some(ip) = ast::IdentPat::cast(p)
        && ip.pat().is_none()
        && let Some(tok) = ip.name().and_then(|nm| nm.ident_token())
    {
        let name = strip_raw_ident(tok.text());
        return name == "_" || name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_');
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
            if sib_arm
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
    if let Some(arm_pat) = arm.pat()
        && guard_cond_mutably_borrows_pat_binding(cond.syntax(), arm_pat.syntax())
    {
        ctx.reject(
            n,
            "lifted `if let` condition mutably borrows a pattern binding, which is forbidden in match guards (E0596)",
        );
        return;
    }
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
                || MUTATING_GUARD_METHODS.contains(&m_name);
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

const CONST_OPTION_UNWRAP: RuleSpec = RuleSpec {
    id: "const-option-unwrap",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Some", "None", "panic"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::MatchExpr(green_masks::MATCH_CONST_OPTION_UNWRAP)],
        ..DispatchHints::DEFAULT
    },
    check: check_const_option_unwrap,
};

fn check_const_option_unwrap(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(scrut) = ast::MatchExpr::cast(n.clone()).and_then(|m| m.expr()) else {
        return;
    };
    if ast::RefExpr::cast(ast_utils::peel_parens(scrut.syntax())).is_some() {
        return;
    }
    let Some(arms) = ast_utils::unguarded_match_arms(n) else {
        return;
    };
    let [arm0, arm1] = arms.as_slice() else {
        return;
    };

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
        let has_format_braces = unescaped.contains(['{', '}']);
        (!has_format_braces).then(|| Some(inner.to_string()))
    };

    let msg_opt = if is_some_id(arm0) {
        extract_none_panic(arm1)
    } else if is_some_id(arm1) {
        extract_none_panic(arm0)
    } else {
        None
    };
    let Some(msg) = msg_opt else { return };
    if ctx.in_const(n) != Some(true)
        || ctx.is_unshadowed_prelude("Some", n) == Tri::No
        || ctx.is_unshadowed_prelude("None", n) == Tri::No
    {
        return;
    }
    let recv = sugg::recv(scrut.syntax());
    let base_repl = match msg {
        None => format!("{recv}.unwrap()"),
        Some(m) => format!("{recv}.expect({m})"),
    };
    let (repl, repl_kind) = with_optional_semi(base_repl, expr_needs_trailing_semi(n));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(repl_kind)
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![scrut.syntax().text_range()]);
}

const BOOL_TOGGLE: RuleSpec = RuleSpec {
    id: "bool-toggle",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::EQ, SyntaxKind::BANG]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::BinExpr(green_masks::BIN_BOOL_TOGGLE)],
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

const LET_CHAINS: RuleSpec = RuleSpec {
    id: "let-chains",
    root_kinds: &[SyntaxKind::IF_EXPR, SyntaxKind::WHILE_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::IF_KW, SyntaxKind::LET_KW]),
    dispatch: DispatchHints {
        kind_gates: &[
            KindGate::IfExpr(green_masks::IF_LET_CHAINS),
            KindGate::WhileLetChain,
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_let_chains,
};

fn single_nested_if_without_else(if_expr: &ast::IfExpr) -> Option<ast::IfExpr> {
    if if_expr.else_branch().is_some() {
        return None;
    }
    let then_blk = if_expr.then_branch()?;
    let stmt_list = ast_utils::plain_block_stmt_list(&then_blk)?;
    let mut children = stmt_list.syntax().children();
    let only = children.next()?;
    if children.next().is_some() {
        return None;
    }
    let inner_node = unwrap_unattributed_expr_stmt(&only)?;
    if has_attr_child(&inner_node) {
        return None;
    }
    let inner_if = ast::IfExpr::cast(inner_node)?;
    if inner_if.else_branch().is_some() {
        return None;
    }
    if ast_utils::has_comment_outside(then_blk.syntax(), &[inner_if.syntax().text_range()]) {
        return None;
    }
    Some(inner_if)
}

fn cond_calls_lock_or_borrow_guard(cond: &SyntaxNode) -> bool {
    cond.descendants().any(|sub| {
        ast_utils::match_method_call(&sub).is_some_and(|(_, m, _)| {
            LOCK_OR_BORROW_GUARD_METHODS.contains(&strip_raw_ident(m.text()))
        })
    })
}

fn chain_has_bool_lock_or_borrow_guard(conds: &[SyntaxNode]) -> bool {
    conds
        .iter()
        .any(|c| !is_let_condition(c) && cond_calls_lock_or_borrow_guard(c))
}

fn collect_collapsible_if_chain_with_first(
    outer: &ast::IfExpr,
    first_inner: ast::IfExpr,
) -> Option<(Vec<SyntaxNode>, SyntaxNode)> {
    let first_cond = outer.condition()?.syntax().clone();
    let second_cond = first_inner.condition()?.syntax().clone();
    let mut conds = vec![first_cond, second_cond];
    let mut current = first_inner;
    while let Some(next_if) = single_nested_if_without_else(&current) {
        let next_cond = next_if.condition()?.syntax().clone();
        conds.push(next_cond);
        current = next_if;
    }
    let inner_then = current.then_branch()?.syntax().clone();
    Some((conds, inner_then))
}

fn collect_collapsible_if_chain(outer: &ast::IfExpr) -> Option<(Vec<SyntaxNode>, SyntaxNode)> {
    let first_inner = single_nested_if_without_else(outer)?;
    collect_collapsible_if_chain_with_first(outer, first_inner)
}

fn chain_drops_comments(outer: &SyntaxNode, conds: &[SyntaxNode], inner_then: &SyntaxNode) -> bool {
    let outer_start = ast_utils::non_attr_range(outer).start();
    let outer_end = outer.text_range().end();
    if outer_start > outer_end {
        return false;
    }
    let kept: Vec<TextRange> = conds
        .iter()
        .chain(std::iter::once(inner_then))
        .map(SyntaxNode::text_range)
        .collect();
    ast_utils::has_comment_outside_in_span(outer, TextRange::new(outer_start, outer_end), &kept)
}

fn let_expr_rhs_needs_parens(rhs: &SyntaxNode) -> bool {
    match rhs.kind() {
        SyntaxKind::RANGE_EXPR
        | SyntaxKind::CLOSURE_EXPR
        | SyntaxKind::RETURN_EXPR
        | SyntaxKind::BREAK_EXPR
        | SyntaxKind::CONTINUE_EXPR
        | SyntaxKind::YEET_EXPR
        | SyntaxKind::BECOME_EXPR => true,
        SyntaxKind::BIN_EXPR => rhs.children_with_tokens().any(|e| {
            matches!(e.kind(), SyntaxKind::PIPE2 | SyntaxKind::AMP2)
                || is_assignment_op_kind(e.kind())
        }),
        _ => false,
    }
}

fn is_handled_by_outer_let_chain(if_node: &SyntaxNode) -> bool {
    let mut cur = if_node.parent();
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
    let Some(first_inner) = single_nested_if_without_else(&outer_if) else {
        return false;
    };
    if first_inner.syntax() != if_node {
        return false;
    }
    let Some((conds, inner_then)) = collect_collapsible_if_chain_with_first(&outer_if, first_inner)
    else {
        return false;
    };
    conds.iter().any(is_let_condition)
        && !chain_has_bool_lock_or_borrow_guard(&conds)
        && !chain_drops_comments(outer_if.syntax(), &conds, &inner_then)
}

fn is_low_prec_non_and_expr(node: &SyntaxNode) -> bool {
    match node.kind() {
        SyntaxKind::RANGE_EXPR => true,
        SyntaxKind::BIN_EXPR => node
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::PIPE2 || is_assignment_op_kind(e.kind())),
        _ => false,
    }
}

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
            let start = usize::from(first_rhs.syntax().text_range().start());
            let end = usize::from(peeled.text_range().end());
            return (start <= end).then_some((start, end));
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
    if let Some((abs_start, abs_end)) = split_let_rhs_byte_range(&peeled) {
        let cond_start = usize::from(cond.text_range().start());
        if let (Some(rhs_start), Some(rhs_end)) = (
            abs_start.checked_sub(cond_start),
            abs_end.checked_sub(cond_start),
        ) && rhs_end >= rhs_start
        {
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

struct WhileBreakGuard {
    first_stmt: SyntaxNode,
    kept_stmt_ranges: Vec<TextRange>,
    cond: SyntaxNode,
}

fn extract_leading_break_guard(
    loop_body: &ast::BlockExpr,
    while_node: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<WhileBreakGuard> {
    let stmt_list = ast_utils::plain_block_stmt_list(loop_body)?;
    let stmts: Vec<SyntaxNode> = stmt_list.syntax().children().collect();
    let [first, tail @ ..] = stmts.as_slice() else {
        return None;
    };
    if tail.is_empty() {
        return None;
    }
    let first_if_node = unwrap_unattributed_expr_stmt(first)?;
    if has_attr_child(&first_if_node) {
        return None;
    }
    let guard_if = ast::IfExpr::cast(first_if_node)?;
    if guard_if.else_branch().is_some() {
        ctx.reject(
            while_node,
            "leading `if` inside `while let` has an `else` branch",
        );
        return None;
    }
    let (guard_cond, guard_then) = (guard_if.condition()?, guard_if.then_branch()?);
    if is_let_condition(guard_cond.syntax()) {
        ctx.reject(
            while_node,
            "leading `if let` break guard cannot be negated into `while let ... && ...`",
        );
        return None;
    }
    let gt_sl = ast_utils::plain_block_stmt_list(&guard_then)?;
    let mut gt_children = gt_sl.syntax().children();
    let only_gt = gt_children.next()?;
    if gt_children.next().is_some() {
        return None;
    }
    let brk_node = unwrap_unattributed_expr_stmt(&only_gt)?;
    let brk = ast::BreakExpr::cast(brk_node)?;
    if brk.lifetime().is_some() || brk.expr().is_some() {
        ctx.reject(
            while_node,
            "labeled or value-bearing `break` cannot be folded into `while let` condition",
        );
        return None;
    }
    Some(WhileBreakGuard {
        first_stmt: first.clone(),
        kept_stmt_ranges: tail.iter().map(SyntaxNode::text_range).collect(),
        cond: guard_cond.syntax().clone(),
    })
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
    let Some(guard) = extract_leading_break_guard(&loop_body, n, ctx) else {
        return;
    };
    if cond_calls_lock_or_borrow_guard(&guard.cond) {
        ctx.reject(
            n,
            "break guard calls a lock/borrow guard method whose temporary lifetime would extend across the `while let` chain",
        );
        return;
    }
    let Some(negated_guard) = negate_guard_for_while_chain(&guard.cond) else {
        ctx.reject(
            n,
            "break guard condition does not simplify cleanly under negation for `while let` chain",
        );
        return;
    };
    let Some(first_kept_range) = guard.kept_stmt_ranges.first() else {
        return;
    };
    let body_start = loop_body.syntax().text_range().start();
    let kept_start = first_kept_range.start();
    if kept_start < body_start {
        return;
    }
    let body_lead_span = TextRange::new(body_start, kept_start);
    let dropped_comment = ast_utils::has_any_comment(&guard.first_stmt)
        || ast_utils::has_comment_outside_in_span(
            loop_body.syntax(),
            body_lead_span,
            &[while_cond.syntax().text_range()],
        );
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
    let new_body = sugg::block_without_first_stmt(loop_body.syntax(), &guard.first_stmt);
    let repl = format!("{label_prefix}while {rendered_while_cond} && {negated_guard} {new_body}");
    let mut holes = Vec::with_capacity(1 + guard.kept_stmt_ranges.len());
    holes.push(while_cond.syntax().text_range());
    holes.extend(guard.kept_stmt_ranges);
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

    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(holes)
        .downgrade_if(
            has_bool_cond,
            "verify temporary drop order in boolean condition when collapsing into a `let` chain",
        );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::CatalogBundle;
    use crate::context::FileContext;
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;
    use crate::rule::{Applicability, Confidence};
    use crate::syntax_adapter::{RustEdition, parse_source_file};

    #[test]
    fn dispatch_hints_preserve_exact_green_gates_and_method_shapes() {
        assert_eq!(LET_ELSE.dispatch.kind_mask_for(SyntaxKind::LET_STMT), 1);
        assert_eq!(
            LET_ELSE
                .dispatch
                .extra_required_node_kinds(SyntaxKind::LET_STMT),
            &[SyntaxKind::MATCH_EXPR]
        );

        assert_eq!(
            LET_CHAINS.dispatch.kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_LET_CHAINS
        );
        assert_eq!(
            LET_CHAINS
                .dispatch
                .extra_required_node_kinds(SyntaxKind::IF_EXPR),
            &[SyntaxKind::LET_EXPR]
        );
        assert_eq!(
            LET_CHAINS.dispatch.kind_mask_for(SyntaxKind::WHILE_EXPR),
            green_masks::WILDCARD
        );
        assert_eq!(
            LET_CHAINS
                .dispatch
                .extra_required_node_kinds(SyntaxKind::WHILE_EXPR),
            &[
                SyntaxKind::LET_EXPR,
                SyntaxKind::IF_EXPR,
                SyntaxKind::BREAK_EXPR,
            ]
        );

        assert_eq!(
            BOOL_OK_OR.dispatch.kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_BOOL_OK_OR
        );
        assert_eq!(
            BOOL_OK_OR.dispatch.kind_mask_for(SyntaxKind::STMT_LIST),
            green_masks::STMT_LIST_BOOL_OK_OR
        );
        assert_eq!(
            BOOL_OK_OR
                .dispatch
                .extra_required_node_kinds(SyntaxKind::STMT_LIST),
            &[SyntaxKind::IF_EXPR, SyntaxKind::RETURN_EXPR]
        );
        let expected_shape = MethodShape::args(1).with_recv(RecvShape::MethodNamed("then_some"));
        assert_eq!(
            BOOL_OK_OR.dispatch.methods,
            &[
                MethodDispatch {
                    name: "ok_or",
                    shape: expected_shape,
                },
                MethodDispatch {
                    name: "ok_or_else",
                    shape: expected_shape,
                },
            ]
        );

        assert_eq!(
            IF_LET_GUARD.dispatch.kind_mask_for(SyntaxKind::MATCH_ARM),
            1
        );
        assert_eq!(
            IF_LET_GUARD
                .dispatch
                .extra_required_node_kinds(SyntaxKind::MATCH_ARM),
            &[SyntaxKind::LET_EXPR, SyntaxKind::IF_EXPR]
        );

        assert_eq!(
            BOOL_TOGGLE.dispatch.kind_mask_for(SyntaxKind::BIN_EXPR),
            green_masks::BIN_BOOL_TOGGLE
        );
        assert_eq!(
            BOOL_TOGGLE
                .dispatch
                .extra_required_node_kinds(SyntaxKind::BIN_EXPR),
            &[SyntaxKind::PREFIX_EXPR]
        );
    }

    #[test]
    fn split_let_rhs_byte_range_captures_low_precedence_let_rhs() {
        for (src, expected_rhs) in [
            (
                "fn f(a: bool, b: bool) { if let true = a || b {} }",
                "a || b",
            ),
            ("fn f() { if let _r = 0..10 {} }", "0..10"),
            ("fn f() { if let _f = || true {} }", "|| true"),
        ] {
            let parsed = parse_source_file(src, RustEdition::Edition2024);
            let if_expr = parsed
                .root
                .descendants()
                .find_map(ast::IfExpr::cast)
                .expect("if expr");
            let cond = if_expr.condition().expect("if condition");
            let peeled = ast_utils::peel_parens(cond.syntax());
            let (start, end) =
                split_let_rhs_byte_range(&peeled).expect("low-precedence let RHS span");
            assert_eq!(src.get(start..end), Some(expected_rhs), "src={src}");
        }
    }

    #[test]
    fn task_ready_tracks_removed_imports_collectively_and_downgrades_glob() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);

        let multi_src = r#"
use core::task::Poll;

pub fn both(a: core::task::Poll<i32>, b: core::task::Poll<i32>) -> core::task::Poll<i32> {
    let x = match a {
        Poll::Ready(v) => v,
        Poll::Pending => return Poll::Pending,
    };
    let y = match b {
        Poll::Ready(v) => v,
        Poll::Pending => return Poll::Pending,
    };
    core::task::Poll::Ready(x + y)
}
"#;
        let multi_out = scan_file_default(multi_src, &fc, &cat.ast_rules);
        let hits: Vec<_> = multi_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "task-ready")
            .collect();
        assert_eq!(hits.len(), 2, "expected 2 task-ready hits: {hits:?}");
        for hit in &hits {
            assert_eq!(hit.applicability, Some(Applicability::MaybeIncorrect));
            assert_eq!(hit.confidence, Confidence::Check);
            assert_eq!(hit.verified_by, Some(VerifiedBy::Build));
            assert!(
                hit.check_condition
                    .as_deref()
                    .is_some_and(|c| c.contains("imported `Poll` unused")),
                "expected collective unused-import note: {hit:?}"
            );
        }

        let glob_src = r#"
use external_prelude::*;

pub fn via_glob(p: core::task::Poll<i32>) -> core::task::Poll<i32> {
    let x = match p {
        core::task::Poll::Ready(v) => v,
        core::task::Poll::Pending => return core::task::Poll::Pending,
    };
    core::task::Poll::Ready(x)
}
"#;
        let glob_out = scan_file_default(glob_src, &fc, &cat.ast_rules);
        let glob_hit = glob_out
            .findings
            .iter()
            .find(|f| f.rule_id == "task-ready")
            .expect("expected task-ready hit under glob import");
        assert_eq!(glob_hit.applicability, Some(Applicability::MaybeIncorrect));
        assert_eq!(glob_hit.verified_by, Some(VerifiedBy::Build));
        assert!(
            glob_hit
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("opaque glob import in scope")),
            "expected downgrade_on_unknown note: {glob_hit:?}"
        );
    }
}
