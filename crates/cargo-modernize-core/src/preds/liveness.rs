//! Lexical liveness, borrow-alias, and `String`/`str` mutation predicates over statement lists.

use super::expr::extract_binding_ident_str;
use crate::scope::extract_path_segments;
use crate::syntax_adapter::ast::{HasArgList, HasLoopBody, HasName};
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, is_assignment_op_kind,
    is_noise_kind, pat_green_introduces_ident, strip_plain_parens, strip_raw_ident,
};

const MAX_ALIAS_EXPR_DEPTH: usize = 64;

struct EnclosingScope {
    scope: SyntaxNode,
    child: SyntaxNode,
}

struct RaiiBorrowGuard {
    binding: String,
    def_range: TextRange,
    scope: SyntaxNode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AliasScanOutcome {
    Complete,
    DepthExceeded,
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
                        return fe
                            .pat()
                            .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident));
                    }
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
                        if arm_binds {
                            return false;
                        }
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

fn has_live_borrow_alias_after(var_ident: &str, moved_site: &SyntaxNode) -> bool {
    let site_start = moved_site.text_range().start();
    let mut scopes: Vec<EnclosingScope> = Vec::new();
    let mut cur = moved_site.clone();
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            SyntaxKind::STMT_LIST => {
                let defines_here = stmt_list_introduces_before(&parent, &cur, var_ident);
                scopes.push(EnclosingScope {
                    scope: parent.clone(),
                    child: cur.clone(),
                });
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
                    scopes.push(EnclosingScope {
                        scope: parent.clone(),
                        child: cur.clone(),
                    });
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
                    scopes.push(EnclosingScope {
                        scope: parent.clone(),
                        child: cur.clone(),
                    });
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
                    scopes.push(EnclosingScope {
                        scope: parent.clone(),
                        child: cur.clone(),
                    });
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
                    scopes.push(EnclosingScope {
                        scope: parent.clone(),
                        child: cur.clone(),
                    });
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
    let mut raii_borrow_guards: Vec<RaiiBorrowGuard> = Vec::new();
    for EnclosingScope { scope, child } in scopes.into_iter().rev() {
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
                        let borrows_or_propagates = pat_expr_borrows_or_propagates(
                            pat.syntax(),
                            init_syn,
                            var_ident,
                            &borrow_aliases,
                        );
                        if pat_binds_ident(pat.syntax(), var_ident) {
                            borrow_aliases.clear();
                            raii_borrow_guards.clear();
                        } else {
                            borrow_aliases.retain(|a| !pat_binds_ident(pat.syntax(), a));
                        }
                        if borrows_or_propagates {
                            let prev_len = borrow_aliases.len();
                            collect_pat_bound_idents(pat.syntax(), &mut borrow_aliases);
                            if expr_may_construct_raii_guard(init_syn) {
                                for bound in &borrow_aliases[prev_len..] {
                                    raii_borrow_guards.push(RaiiBorrowGuard {
                                        binding: bound.clone(),
                                        def_range: stmt.text_range(),
                                        scope: scope.clone(),
                                    });
                                }
                            }
                        }
                        if collect_borrow_aliases_from_expr(
                            init_syn,
                            var_ident,
                            &mut borrow_aliases,
                            0,
                        ) == AliasScanOutcome::DepthExceeded
                        {
                            return true;
                        }
                    } else if let Some(es) = ast::ExprStmt::cast(stmt)
                        && let Some(expr) = es.expr()
                        && collect_borrow_aliases_from_expr(
                            expr.syntax(),
                            var_ident,
                            &mut borrow_aliases,
                            0,
                        ) == AliasScanOutcome::DepthExceeded
                    {
                        return true;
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
                    && pat_expr_borrows_or_propagates(
                        pat.syntax(),
                        iter_expr.syntax(),
                        var_ident,
                        &borrow_aliases,
                    )
                {
                    collect_pat_bound_idents(pat.syntax(), &mut borrow_aliases);
                }
            }
            SyntaxKind::MATCH_ARM
                if let Some(ma) = ast::MatchArm::cast(scope)
                    && let Some(pat) = ma.pat()
                    && let Some(scrut) = ma
                        .syntax()
                        .ancestors()
                        .find_map(ast::MatchExpr::cast)
                        .and_then(|me| me.expr())
                    && pat_expr_borrows_or_propagates(
                        pat.syntax(),
                        scrut.syntax(),
                        var_ident,
                        &borrow_aliases,
                    ) =>
            {
                collect_pat_bound_idents(pat.syntax(), &mut borrow_aliases);
            }
            _ => {}
        }
    }

    if raii_borrow_guards.iter().any(|guard| {
        guard.binding != var_ident
            && !raii_guard_explicitly_dropped_before(
                &guard.binding,
                u32::from(guard.def_range.end()),
                u32::from(site_start),
                &guard.scope,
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
    depth: usize,
) -> AliasScanOutcome {
    if depth > MAX_ALIAS_EXPR_DEPTH {
        return AliasScanOutcome::DepthExceeded;
    }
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
        return AliasScanOutcome::Complete;
    }

    if let Some(mc) = ast::MethodCallExpr::cast(expr_syn.clone())
        && let Some(recv) = mc.receiver()
        && let Some(recv_root) = extract_place_root_ident(recv.syntax())
        && recv_root != var_ident
        && let Some(arg_list) = mc.arg_list()
    {
        if arg_list
            .args()
            .any(|arg| expr_borrows(arg.syntax(), borrow_aliases))
            && !borrow_aliases.iter().any(|existing| existing == &recv_root)
        {
            borrow_aliases.push(recv_root);
        }
        return AliasScanOutcome::Complete;
    }

    if let Some(call) = ast::CallExpr::cast(expr_syn.clone())
        && let Some(arg_list) = call.arg_list()
        && arg_list.args().nth(1).is_some()
    {
        let mut mut_targets = Vec::new();
        let mut has_borrowed_arg = false;
        for arg in arg_list.args() {
            let peeled = strip_plain_parens(arg.syntax());
            if let Some(re) = ast::RefExpr::cast(peeled)
                && re.mut_token().is_some()
                && let Some(inner) = re.expr()
                && let Some(root) = extract_place_root_ident(inner.syntax())
                && root != var_ident
            {
                mut_targets.push(root);
            } else if expr_borrows(arg.syntax(), borrow_aliases) {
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
        return AliasScanOutcome::Complete;
    }

    match expr_syn.kind() {
        SyntaxKind::BLOCK_EXPR => {
            if let Some(be) = ast::BlockExpr::cast(expr_syn)
                && let Some(sl) = be.stmt_list()
            {
                for stmt in sl.statements() {
                    if let ast::Stmt::ExprStmt(es) = stmt
                        && let Some(sub) = es.expr()
                        && collect_borrow_aliases_from_expr(
                            sub.syntax(),
                            var_ident,
                            borrow_aliases,
                            depth + 1,
                        ) == AliasScanOutcome::DepthExceeded
                    {
                        return AliasScanOutcome::DepthExceeded;
                    }
                }
                if let Some(tail) = sl.tail_expr()
                    && collect_borrow_aliases_from_expr(
                        tail.syntax(),
                        var_ident,
                        borrow_aliases,
                        depth + 1,
                    ) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
            }
        }
        SyntaxKind::IF_EXPR => {
            if let Some(ie) = ast::IfExpr::cast(expr_syn) {
                if let Some(tb) = ie.then_branch()
                    && collect_borrow_aliases_from_expr(
                        tb.syntax(),
                        var_ident,
                        borrow_aliases,
                        depth + 1,
                    ) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
                if let Some(eb) = ie.else_branch() {
                    let next = match eb {
                        ast::ElseBranch::Block(b) => b.syntax().clone(),
                        ast::ElseBranch::IfExpr(nested) => nested.syntax().clone(),
                    };
                    if collect_borrow_aliases_from_expr(&next, var_ident, borrow_aliases, depth + 1)
                        == AliasScanOutcome::DepthExceeded
                    {
                        return AliasScanOutcome::DepthExceeded;
                    }
                }
            }
        }
        SyntaxKind::MATCH_EXPR => {
            if let Some(me) = ast::MatchExpr::cast(expr_syn)
                && let Some(arm_list) = me.match_arm_list()
            {
                for arm in arm_list.arms() {
                    if let Some(body) = arm.expr()
                        && collect_borrow_aliases_from_expr(
                            body.syntax(),
                            var_ident,
                            borrow_aliases,
                            depth + 1,
                        ) == AliasScanOutcome::DepthExceeded
                    {
                        return AliasScanOutcome::DepthExceeded;
                    }
                }
            }
        }
        _ => {}
    }
    AliasScanOutcome::Complete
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

fn pat_expr_borrows_or_propagates(
    pat: &SyntaxNode,
    expr: &SyntaxNode,
    var_ident: &str,
    borrow_aliases: &[String],
) -> bool {
    (ast_utils::mentions_ident(expr, var_ident)
        && (pat_has_any_ref(pat) || expr_may_borrow_ident(expr, var_ident)))
        || borrow_aliases
            .iter()
            .any(|a| expr_may_propagate_borrow_alias(expr, a))
}

fn propagate_let_expr_aliases(
    cond: &SyntaxNode,
    var_ident: &str,
    borrow_aliases: &mut Vec<String>,
) {
    for desc in cond.descendants() {
        if let Some(le) = ast::LetExpr::cast(desc)
            && let (Some(pat), Some(expr)) = (le.pat(), le.expr())
            && pat_expr_borrows_or_propagates(
                pat.syntax(),
                expr.syntax(),
                var_ident,
                borrow_aliases,
            )
        {
            collect_pat_bound_idents(pat.syntax(), borrow_aliases);
        }
    }
}

fn is_borrowing_method_name(m_name: &str) -> bool {
    m_name.starts_with("as_")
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
        if let Some(mc) = ast::MethodCallExpr::cast(desc)
            && let Some(m_tok) = mc.name_ref().and_then(|nr| nr.ident_token())
            && is_borrowing_method_name(strip_raw_ident(m_tok.text()))
            && let Some(recv) = mc.receiver()
            && ast_utils::mentions_ident(recv.syntax(), var_ident)
        {
            return true;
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
    if let Some(mc) = ast::MethodCallExpr::cast(e.clone())
        && let Some(m) = mc.name_ref().and_then(|nr| nr.ident_token())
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

fn any_subsequent_stmt_matches(
    var_ident: &str,
    last_matched_stmt: &SyntaxNode,
    mut pred: impl FnMut(&SyntaxNode, &str) -> bool,
) -> bool {
    let Some(stmt) = climb_to_stmt_in_list(last_matched_stmt) else {
        return true;
    };
    let mut next_sib = stmt.next_sibling();
    while let Some(sib) = next_sib {
        if sib.kind() == SyntaxKind::LET_STMT {
            for child in sib.children() {
                if !ast::Pat::can_cast(child.kind()) && pred(&child, var_ident) {
                    return true;
                }
            }
            if let Some(pat) = sib.children().find(|c| ast::Pat::can_cast(c.kind()))
                && pat_binds_ident(&pat, var_ident)
            {
                return false;
            }
        } else if pred(&sib, var_ident) {
            return true;
        }
        next_sib = sib.next_sibling();
    }
    false
}

/// Checks that `var_ident` is NOT read or mutated in any statement following `last_matched_stmt`
/// within the same `STMT_LIST` (accounting for shadowing `let var_ident = init;` after checking `init`).
pub(crate) fn is_unused_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
    !any_subsequent_stmt_matches(var_ident, last_matched_stmt, ast_utils::mentions_ident)
}

/// Conservatively checks whether a `String`/`str` binding `var_ident` may be mutated (or passed to
/// an unknown macro / `&mut` / assignment / non-read-only method call) in any statement following
/// `last_matched_stmt` within the same `STMT_LIST`.
pub(crate) fn is_str_mutated_after_stmt_slice(
    var_ident: &str,
    last_matched_stmt: &SyntaxNode,
) -> bool {
    any_subsequent_stmt_matches(var_ident, last_matched_stmt, subtree_may_mutate_str_var)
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

fn readonly_macro_tt_may_mutate_str_var(mc: &ast::MacroCall, var_ident: &str) -> bool {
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
        if i > 0 && tokens[i - 1].kind() == SyntaxKind::MUT_KW {
            return true;
        }
        if let Some(next) = tokens.get(i + 1) {
            if is_assignment_op_kind(next.kind()) {
                return true;
            }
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

fn subtree_may_mutate_str_var(root: &SyntaxNode, var_ident: &str) -> bool {
    for node in root.descendants() {
        match node.kind() {
            SyntaxKind::MACRO_CALL if ast_utils::mentions_ident(&node, var_ident) => {
                if let Some(mc) = ast::MacroCall::cast(node)
                    && is_known_readonly_macro(&mc)
                    && !readonly_macro_tt_may_mutate_str_var(&mc, var_ident)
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
                let is_assign = node
                    .children_with_tokens()
                    .any(|e| is_assignment_op_kind(e.kind()));
                if is_assign
                    && node
                        .first_child()
                        .is_some_and(|lhs| ast_utils::mentions_ident(&lhs, var_ident))
                {
                    return true;
                }
            }
            SyntaxKind::METHOD_CALL_EXPR => {
                if let Some(mc) = ast::MethodCallExpr::cast(node)
                    && let Some(m_tok) = mc.name_ref().and_then(|nr| nr.ident_token())
                    && !KNOWN_READONLY_STR_METHODS.contains(&strip_raw_ident(m_tok.text()))
                    && let Some(recv) = mc.receiver()
                    && ast_utils::path_eq_segments(
                        &ast_utils::peel_parens(recv.syntax()),
                        &[var_ident],
                    )
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[inline]
fn pat_binds_ident(pat: &SyntaxNode, var_ident: &str) -> bool {
    pat_green_introduces_ident(pat, var_ident)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{RustEdition, parse_source_file};

    fn find_consume_call(src: &str) -> SyntaxNode {
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        parsed
            .root
            .descendants()
            .find(|n| {
                n.kind() == SyntaxKind::CALL_EXPR && n.text().to_string().starts_with("consume(")
            })
            .expect("expected consume(...) call")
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
            .expect("let_s");
        assert!(!is_unused_after_stmt_slice("s", &let_s));
        assert!(!is_str_mutated_after_stmt_slice("s", &let_s));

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
            .expect("let_s2");
        assert!(is_str_mutated_after_stmt_slice("s", &let_s2));
    }

    #[test]
    fn is_safe_to_move_after_tracks_transitive_closure_and_assign_borrow_aliases() {
        let unsafe_cases = [
            "fn f(buf: Vec<u8>) { let g = || buf.len(); consume(&buf); let _ = g(); }",
            "fn f(buf: Vec<u8>) { let fut = async { buf.len() }; consume(&buf); drop(fut); }",
            "fn f(buf: Vec<u8>) { let s = &buf[..]; let sub = &s[1..]; consume(&buf); let _ = sub.len(); }",
            "fn f(buf: Vec<u8>) { let s = &buf[..]; let sub = s; consume(&buf); let _ = sub.len(); }",
            "fn f(buf: Vec<u8>) { let t = buf.trim_ascii(); consume(&buf); let _ = t.len(); }",
            "fn f(buf: Vec<u8>) { let mut v: &[u8] = &[]; v = &buf; consume(&buf); let _ = v.len(); }",
            "fn f(buf: Vec<u8>) { let opt = Some(&buf); if let Some(v) = opt { consume(&buf); let _ = v.len(); } }",
        ];
        for src in unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                !is_safe_to_move_after("buf", &site),
                "expected unsafe move for: {src}"
            );
        }

        let safe_cases = [
            "fn f(buf: Vec<u8>) { let n = buf.len(); consume(&buf); let _ = n; }",
            "fn f(buf: Vec<u8>) { let v = &buf; let v = 42usize; consume(&buf); let _ = v; }",
            "fn f(buf: Vec<u8>) { let s = &buf[..]; let n = s.len() + 1; consume(&buf); let _ = n; }",
            "fn f(buf: Vec<u8>, other: Option<Vec<u8>>) { let v = &buf; if let Some(buf) = other { consume(&buf); let _ = v.len(); } }",
        ];
        for src in safe_cases {
            let site = find_consume_call(src);
            assert!(
                is_safe_to_move_after("buf", &site),
                "expected safe move for: {src}"
            );
        }
    }

    #[test]
    fn deeply_nested_borrow_alias_expr_fails_closed_without_stack_overflow() {
        let build_nested_if = |depth: usize, inner_stmt: &str| {
            let mut src = String::from("fn f(buf: Vec<u8>, c: bool) { let mut slot = None; ");
            for _ in 0..depth {
                src.push_str("if c { ");
            }
            src.push_str(inner_stmt);
            for _ in 0..depth {
                src.push_str(" }");
            }
            src.push_str(" consume(&buf); let _ = slot; }");
            src
        };

        let shallow_no_borrow = build_nested_if(4, "noop();");
        let shallow_site = find_consume_call(&shallow_no_borrow);
        assert!(
            is_safe_to_move_after("buf", &shallow_site),
            "shallow nested `if` without borrowing `buf` must allow moving `buf`"
        );

        let deep_depth = MAX_ALIAS_EXPR_DEPTH + 40;
        let deep_no_borrow = build_nested_if(deep_depth, "noop();");
        let deep_no_borrow_site = find_consume_call(&deep_no_borrow);
        assert!(
            !is_safe_to_move_after("buf", &deep_no_borrow_site),
            "exceeding MAX_ALIAS_EXPR_DEPTH without any borrow must still fail closed"
        );

        let deep_with_borrow = build_nested_if(deep_depth, "slot = Some(&buf);");
        let deep_with_borrow_site = find_consume_call(&deep_with_borrow);
        assert!(
            !is_safe_to_move_after("buf", &deep_with_borrow_site),
            "exceeding MAX_ALIAS_EXPR_DEPTH with an inner borrow must fail closed"
        );
    }
}
