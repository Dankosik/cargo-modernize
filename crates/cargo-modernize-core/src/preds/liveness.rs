//! Lexical liveness, borrow-alias, and `String`/`str` mutation predicates over statement lists.

use super::expr::extract_binding_ident_str;
use crate::scope::{
    ScopeTrail, cond_binds_ident_before, cond_binds_ident_for_body, extract_path_segments,
    for_each_cond_conjunct, for_each_cond_let_expr,
};
use crate::syntax_adapter::ast::{HasArgList, HasLoopBody, HasName};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, RustEdition, SyntaxKind, SyntaxNode, TextRange, WalkEvent, ast,
    ast_utils, is_assignment_op_kind, is_noise_kind, parse_snippet, pat_green_introduces_ident,
    strip_plain_parens, strip_raw_ident,
};
use std::ops::Range;

const MAX_ALIAS_EXPR_DEPTH: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum IfRole {
    Then,
    Cond,
    Else,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchArmRole {
    Expr,
    Guard,
}

enum EnclosingScope {
    StmtList {
        scope: SyntaxNode,
        child: SyntaxNode,
    },
    If {
        if_expr: ast::IfExpr,
        role: IfRole,
    },
    While {
        while_expr: ast::WhileExpr,
    },
    MatchArm {
        arm: ast::MatchArm,
        role: MatchArmRole,
    },
}

#[derive(Clone, PartialEq, Eq)]
enum AliasCheckFrom {
    Site(SyntaxNode),
    MatchArmGuard(SyntaxNode),
}

impl AliasCheckFrom {
    fn text_range(&self) -> TextRange {
        match self {
            Self::Site(node) | Self::MatchArmGuard(node) => node.text_range(),
        }
    }

    fn lift_to(&mut self, boundary: Self) {
        if boundary.text_range().contains_range(self.text_range()) {
            *self = boundary;
        }
    }
}

#[derive(Clone)]
struct BorrowAlias {
    ident: String,
    check_from: AliasCheckFrom,
    def_scope: Option<SyntaxNode>,
    may_have_drop: bool,
}

enum RaiiBorrowGuard {
    Named {
        binding: String,
        def_end: u32,
        scope: SyntaxNode,
    },
    StoredIn {
        target: String,
    },
    Unaddressed,
}

enum PatternScope<'a> {
    LetStmt { stmt_list: &'a SyntaxNode },
    BranchScope { boundary: AliasCheckFrom },
}

struct BorrowAliasState {
    moved_site: SyntaxNode,
    borrow_aliases: Vec<BorrowAlias>,
    raii_borrow_guards: Vec<RaiiBorrowGuard>,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AliasScanOutcome {
    Complete,
    DepthExceeded,
}

enum CollectedBorrowAliases {
    Aliases {
        borrow_aliases: Vec<BorrowAlias>,
        raii_borrow_guards: Vec<RaiiBorrowGuard>,
    },
    DepthExceeded,
}

/// Enclosing macro/doc fragment host chain for cross-host move liveness checks.
#[derive(Clone, Copy)]
pub(crate) struct MoveHostContext<'a> {
    pub(crate) site_offset: usize,
    pub(crate) intermediate_hosts: &'a [SyntaxNode],
    pub(crate) intermediate_host_offsets: &'a [usize],
    pub(crate) outer_anchor: Option<&'a SyntaxNode>,
}

/// Checks that `var_ident` can be moved at `moved_site` without causing reuse after move in:
/// - sibling expressions of the same statement (e.g. `(f(&buf), buf.len())`),
/// - subsequent statements in the current or any enclosing `STMT_LIST` (accounting for
///   self-shadowing `let var_ident = ...;` within the same block, while still checking outer
///   scopes when `var_ident` was declared outside),
/// - repeated loop iterations (`loop` / `while` / `for` when `var_ident` is outer),
/// - enclosing closures (moving a captured outer binding turns `Fn`/`FnMut` into `FnOnce`).
fn is_safe_to_move_after(var_ident: &str, moved_site: &SyntaxNode) -> bool {
    if !is_ident_unused_after(var_ident, moved_site) {
        return false;
    }
    if has_prior_local_macro_capture_used_after(var_ident, moved_site) {
        return false;
    }
    !has_live_borrow_alias_after(var_ident, moved_site)
}

/// Cross-host move liveness check walking from `moved_site` inside a macro/doc fragment out
/// through `hosts.intermediate_hosts` and `hosts.outer_anchor`, rejecting moves when `var_ident`
/// is reused in sibling macro arguments, after any enclosing macro host, or aliased by an active
/// host-scope borrow referenced inside or after the macro.
pub(crate) fn is_safe_to_move_across_hosts(
    var_ident: &str,
    moved_site: &SyntaxNode,
    hosts: &MoveHostContext<'_>,
) -> bool {
    if !is_safe_to_move_after(var_ident, moved_site) {
        return false;
    }
    if hosts.intermediate_hosts.is_empty() && hosts.outer_anchor.is_none() {
        return true;
    }
    if ScopeTrail::empty()
        .find_binding(var_ident, moved_site)
        .is_some()
    {
        return true;
    }
    if hosts.intermediate_hosts.len() != hosts.intermediate_host_offsets.len() {
        return false;
    }
    let Some(mut child_abs_span) = root_abs_span(moved_site, hosts.site_offset) else {
        return false;
    };
    for (host, &host_offset) in hosts
        .intermediate_hosts
        .iter()
        .zip(hosts.intermediate_host_offsets.iter())
        .rev()
    {
        if !is_safe_to_move_at_host(var_ident, host, &child_abs_span, host_offset) {
            return false;
        }
        if ScopeTrail::empty().find_binding(var_ident, host).is_some() {
            return true;
        }
        let Some(next_span) = root_abs_span(host, host_offset) else {
            return false;
        };
        child_abs_span = next_span;
    }
    if let Some(anchor) = hosts.outer_anchor
        && !is_safe_to_move_at_host(var_ident, anchor, &child_abs_span, 0)
    {
        return false;
    }
    true
}

fn root_abs_span(node: &SyntaxNode, tree_offset: usize) -> Option<Range<usize>> {
    let root = node.ancestors().last().unwrap_or_else(|| node.clone());
    let r = root.text_range();
    let start = tree_offset.checked_add(usize::from(r.start()))?;
    let end = tree_offset.checked_add(usize::from(r.end()))?;
    Some(start..end)
}

fn macro_host_tt_mentions_ident_outside(
    tt: &SyntaxNode,
    var_ident: &str,
    child_abs_span: &Range<usize>,
    host_tree_offset: usize,
) -> bool {
    let check_self = var_ident == "self";
    let mut prev_non_noise_kind: Option<SyntaxKind> = None;
    for el in tt.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        let kind = tok.kind();
        if is_noise_kind(kind) {
            continue;
        }
        let prev_kind = prev_non_noise_kind;
        prev_non_noise_kind = Some(kind);

        let (Some(tok_start), Some(tok_end)) = (
            host_tree_offset.checked_add(usize::from(tok.text_range().start())),
            host_tree_offset.checked_add(usize::from(tok.text_range().end())),
        ) else {
            return true;
        };
        if tok_start >= child_abs_span.start && tok_end <= child_abs_span.end {
            continue;
        }
        if kind == SyntaxKind::IDENT && strip_raw_ident(tok.text()) == var_ident {
            if prev_kind == Some(SyntaxKind::DOT) {
                continue;
            }
            return true;
        }
        if check_self && kind == SyntaxKind::SELF_KW {
            return true;
        }
        if kind == SyntaxKind::STRING
            && tok.text().contains('{')
            && ast_utils::format_string_captures_ident(tok.text(), var_ident)
        {
            return true;
        }
    }
    false
}

fn is_safe_to_move_at_host(
    var_ident: &str,
    host: &SyntaxNode,
    child_abs_span: &Range<usize>,
    host_tree_offset: usize,
) -> bool {
    if !is_ident_unused_after(var_ident, host) {
        return false;
    }
    if has_prior_local_macro_capture_used_after(var_ident, host) {
        return false;
    }
    let host_tt = (host.kind() == SyntaxKind::MACRO_CALL)
        .then(|| host.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE))
        .flatten();
    if let Some(ref tt) = host_tt
        && macro_host_tt_mentions_ident_outside(tt, var_ident, child_abs_span, host_tree_offset)
    {
        return false;
    }
    let CollectedBorrowAliases::Aliases {
        borrow_aliases,
        raii_borrow_guards,
    } = collect_live_borrow_aliases_before(var_ident, host)
    else {
        return false;
    };
    if has_live_raii_borrow_guard(u32::from(host.text_range().start()), &raii_borrow_guards) {
        return false;
    }
    let host_check = AliasCheckFrom::Site(host.clone());
    if let Some(ref tt) = host_tt
        && borrow_aliases.iter().any(|alias| {
            alias.check_from == host_check && ast_utils::mentions_ident(tt, &alias.ident)
        })
    {
        return false;
    }
    !borrow_aliases
        .iter()
        .any(|alias| !is_alias_unused_after(alias))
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
    is_ident_unused_after_from(var_ident, moved_site, false)
}

fn is_alias_unused_after(alias: &BorrowAlias) -> bool {
    match &alias.check_from {
        AliasCheckFrom::Site(node) => is_ident_unused_after_from(&alias.ident, node, false),
        AliasCheckFrom::MatchArmGuard(arm) => is_ident_unused_after_from(&alias.ident, arm, true),
    }
}

fn is_ident_unused_after_from(
    var_ident: &str,
    moved_site: &SyntaxNode,
    start_from_guard: bool,
) -> bool {
    let site_start = u32::from(moved_site.text_range().start());
    let mut cur = moved_site.clone();
    let mut cur_shadows_in_parent_stmt_list = false;
    let mut from_match_guard = start_from_guard;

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
                        .is_some_and(|c| cond_binds_ident_for_body(c.syntax(), var_ident))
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
                            .is_some_and(|c| cond_binds_ident_for_body(c.syntax(), var_ident))
                        {
                            return true;
                        }
                    } else if !is_else {
                        let mut bound_before = false;
                        let mut shadowed_after = false;
                        for_each_cond_let_expr(&cur, None, |le, conj| {
                            if le
                                .pat()
                                .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident))
                            {
                                if u32::from(conj.text_range().end()) <= site_start {
                                    bound_before = true;
                                } else {
                                    shadowed_after = true;
                                }
                            }
                        });
                        if !shadowed_after
                            && ie
                                .then_branch()
                                .is_some_and(|b| ast_utils::mentions_ident(b.syntax(), var_ident))
                        {
                            return false;
                        }
                        if bound_before {
                            return true;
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
                    } else if arm_binds
                        || ma
                            .guard()
                            .and_then(|g| g.condition())
                            .is_some_and(|c| cond_binds_ident_for_body(c.syntax(), var_ident))
                    {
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
            SyntaxKind::BIN_EXPR
                if ast::BinExpr::cast(parent.clone()).is_some_and(|b| {
                    b.op_kind() == Some(ast::BinaryOp::LogicOp(ast::LogicOp::And))
                }) =>
            {
                if let Some(bin) = ast::BinExpr::cast(parent.clone()) {
                    if bin.lhs().is_some_and(|lhs| lhs.syntax() == &cur) {
                        if bin
                            .rhs()
                            .is_some_and(|rhs| ast_utils::mentions_ident(rhs.syntax(), var_ident))
                        {
                            return false;
                        }
                    } else if let Some(lhs) = bin.lhs() {
                        for conj in ast_utils::flatten_bin_op(lhs.syntax(), SyntaxKind::AMP2) {
                            if conj.kind() != SyntaxKind::LET_EXPR
                                && ast_utils::mentions_ident(&conj, var_ident)
                            {
                                return false;
                            }
                        }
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

fn has_live_raii_borrow_guard(site_start: u32, raii_borrow_guards: &[RaiiBorrowGuard]) -> bool {
    raii_borrow_guards.iter().any(|guard| match guard {
        RaiiBorrowGuard::Unaddressed | RaiiBorrowGuard::StoredIn { .. } => true,
        RaiiBorrowGuard::Named {
            binding,
            def_end,
            scope,
        } => !raii_guard_explicitly_dropped_before(binding, *def_end, site_start, scope),
    })
}

fn has_live_borrow_alias_after(var_ident: &str, moved_site: &SyntaxNode) -> bool {
    let CollectedBorrowAliases::Aliases {
        borrow_aliases,
        raii_borrow_guards,
    } = collect_live_borrow_aliases_before(var_ident, moved_site)
    else {
        return true;
    };
    if has_live_raii_borrow_guard(
        u32::from(moved_site.text_range().start()),
        &raii_borrow_guards,
    ) {
        return true;
    }
    borrow_aliases
        .iter()
        .any(|alias| !is_alias_unused_after(alias))
}

fn collect_live_borrow_aliases_before(
    var_ident: &str,
    moved_site: &SyntaxNode,
) -> CollectedBorrowAliases {
    let site_start = moved_site.text_range().start();
    let site_start_u32 = u32::from(site_start);
    let mut scopes: Vec<EnclosingScope> = Vec::new();
    let mut cur = moved_site.clone();
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            SyntaxKind::STMT_LIST => {
                let defines_here = stmt_list_introduces_before(&parent, &cur, var_ident);
                scopes.push(EnclosingScope::StmtList {
                    scope: parent.clone(),
                    child: cur.clone(),
                });
                if defines_here {
                    break;
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(parent.clone()) {
                    let role = if ie.then_branch().is_some_and(|b| b.syntax() == &cur) {
                        Some(IfRole::Then)
                    } else if ie.condition().is_some_and(|c| c.syntax() == &cur) {
                        Some(IfRole::Cond)
                    } else if ie.else_branch().is_some_and(|eb| eb.syntax() == &cur) {
                        Some(IfRole::Else)
                    } else {
                        None
                    };
                    if let Some(role) = role {
                        let binds_var = role != IfRole::Else
                            && ie.condition().is_some_and(|c| {
                                let max_end = (role == IfRole::Cond).then_some(site_start_u32);
                                cond_binds_ident_before(c.syntax(), var_ident, max_end)
                            });
                        scopes.push(EnclosingScope::If { if_expr: ie, role });
                        if binds_var {
                            break;
                        }
                    }
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(parent.clone())
                    && we.loop_body().is_some_and(|b| b.syntax() == &cur)
                {
                    let binds_var = we
                        .condition()
                        .is_some_and(|c| cond_binds_ident_for_body(c.syntax(), var_ident));
                    scopes.push(EnclosingScope::While { while_expr: we });
                    if binds_var {
                        break;
                    }
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(parent.clone())
                    && fe.loop_body().is_some_and(|b| b.syntax() == &cur)
                    && fe
                        .pat()
                        .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident))
                {
                    break;
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(parent.clone()) {
                    let role = if ma.expr().is_some_and(|e| e.syntax() == &cur) {
                        Some(MatchArmRole::Expr)
                    } else if ma.guard().is_some_and(|g| g.syntax() == &cur) {
                        Some(MatchArmRole::Guard)
                    } else {
                        None
                    };
                    if let Some(role) = role {
                        let pat_binds = ma
                            .pat()
                            .is_some_and(|p| pat_binds_ident(p.syntax(), var_ident));
                        let max_end = (role == MatchArmRole::Guard).then_some(site_start_u32);
                        let guard_binds = ma.guard().and_then(|g| g.condition()).is_some_and(|c| {
                            cond_binds_ident_before(c.syntax(), var_ident, max_end)
                        });
                        scopes.push(EnclosingScope::MatchArm { arm: ma, role });
                        if pat_binds || guard_binds {
                            break;
                        }
                    }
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

    let mut state = BorrowAliasState::new(moved_site.clone());
    for enclosing in scopes.into_iter().rev() {
        match enclosing {
            EnclosingScope::StmtList { scope, child } => {
                let limit = child.text_range().start().min(site_start);
                for stmt in scope.children() {
                    if stmt.text_range().start() >= limit {
                        break;
                    }
                    if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                        let Some(pat) = ls.pat() else { continue };
                        let init = ls.initializer();
                        if state.record_pattern_binding(
                            pat.syntax(),
                            init.as_ref().map(AstNode::syntax),
                            stmt.text_range(),
                            &PatternScope::LetStmt { stmt_list: &scope },
                            var_ident,
                        ) == AliasScanOutcome::DepthExceeded
                        {
                            return CollectedBorrowAliases::DepthExceeded;
                        }
                    } else if let Some(es) = ast::ExprStmt::cast(stmt.clone())
                        && let Some(expr) = es.expr()
                    {
                        if collect_borrow_aliases_from_expr(
                            expr.syntax(),
                            Some(var_ident),
                            &mut state,
                            0,
                        ) == AliasScanOutcome::DepthExceeded
                        {
                            return CollectedBorrowAliases::DepthExceeded;
                        }
                    } else if let Some(mc) = ast::MacroCall::cast(stmt)
                        && collect_borrow_aliases_from_macro_call(
                            &mc,
                            Some(var_ident),
                            &mut state,
                            0,
                        ) == AliasScanOutcome::DepthExceeded
                    {
                        return CollectedBorrowAliases::DepthExceeded;
                    }
                }
            }
            EnclosingScope::If { if_expr, role } => {
                if let Some(cond) = if_expr.condition() {
                    match role {
                        IfRole::Then => {
                            let boundary = AliasCheckFrom::Site(if_expr.syntax().clone());
                            if state.propagate_cond_aliases(
                                cond.syntax(),
                                None,
                                &boundary,
                                var_ident,
                            ) == AliasScanOutcome::DepthExceeded
                            {
                                return CollectedBorrowAliases::DepthExceeded;
                            }
                        }
                        IfRole::Cond => {
                            let boundary = AliasCheckFrom::Site(cond.syntax().clone());
                            if state.propagate_cond_aliases(
                                cond.syntax(),
                                Some(site_start_u32),
                                &boundary,
                                var_ident,
                            ) == AliasScanOutcome::DepthExceeded
                            {
                                return CollectedBorrowAliases::DepthExceeded;
                            }
                        }
                        IfRole::Else => {
                            if state.propagate_else_cond_effects(cond.syntax(), var_ident)
                                == AliasScanOutcome::DepthExceeded
                            {
                                return CollectedBorrowAliases::DepthExceeded;
                            }
                        }
                    }
                }
            }
            EnclosingScope::While { while_expr } => {
                if let Some(cond) = while_expr.condition() {
                    let boundary = AliasCheckFrom::Site(while_expr.syntax().clone());
                    if state.propagate_cond_aliases(cond.syntax(), None, &boundary, var_ident)
                        == AliasScanOutcome::DepthExceeded
                    {
                        return CollectedBorrowAliases::DepthExceeded;
                    }
                }
            }
            EnclosingScope::MatchArm { arm, role } => {
                let match_expr = arm.syntax().ancestors().find_map(ast::MatchExpr::cast);
                let scrut = match_expr.as_ref().and_then(ast::MatchExpr::expr);
                if let Some(s) = &scrut
                    && collect_borrow_aliases_from_expr(s.syntax(), Some(var_ident), &mut state, 0)
                        == AliasScanOutcome::DepthExceeded
                {
                    return CollectedBorrowAliases::DepthExceeded;
                }
                if let Some(arm_list) = match_expr.as_ref().and_then(ast::MatchExpr::match_arm_list)
                {
                    for prior in arm_list.arms() {
                        if prior.syntax() == arm.syntax() {
                            break;
                        }
                        let Some(prior_guard) = prior.guard().and_then(|g| g.condition()) else {
                            continue;
                        };
                        let mut env = ScopedAliasEnv::new(&mut state, Some(var_ident));
                        if let Some(prior_pat) = prior.pat() {
                            env.bind_scrutinee_pat(prior_pat.syntax(), scrut.as_ref());
                        }
                        if env.scan_cond(prior_guard.syntax(), 0) == AliasScanOutcome::DepthExceeded
                        {
                            return CollectedBorrowAliases::DepthExceeded;
                        }
                    }
                }
                let boundary = match role {
                    MatchArmRole::Expr => AliasCheckFrom::Site(
                        match_expr
                            .as_ref()
                            .map_or_else(|| arm.syntax().clone(), |me| me.syntax().clone()),
                    ),
                    MatchArmRole::Guard => AliasCheckFrom::MatchArmGuard(arm.syntax().clone()),
                };
                if let Some(pat) = arm.pat()
                    && state.record_pattern_binding_with_scan(
                        pat.syntax(),
                        scrut.as_ref().map(AstNode::syntax),
                        pat.syntax().text_range(),
                        &PatternScope::BranchScope {
                            boundary: boundary.clone(),
                        },
                        var_ident,
                        false,
                    ) == AliasScanOutcome::DepthExceeded
                {
                    return CollectedBorrowAliases::DepthExceeded;
                }
                if let Some(cond) = arm.guard().and_then(|g| g.condition()) {
                    let max_end = (role == MatchArmRole::Guard).then_some(site_start_u32);
                    if state.propagate_cond_aliases(cond.syntax(), max_end, &boundary, var_ident)
                        == AliasScanOutcome::DepthExceeded
                    {
                        return CollectedBorrowAliases::DepthExceeded;
                    }
                }
            }
        }
    }

    CollectedBorrowAliases::Aliases {
        borrow_aliases: state.borrow_aliases,
        raii_borrow_guards: state.raii_borrow_guards,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopedRaiiMode {
    Ignore,
    RecordUnaddressedOnOuter,
}

struct ScopedAliasEnv<'a> {
    outer: &'a mut BorrowAliasState,
    local: BorrowAliasState,
    local_bound: Vec<String>,
    has_outer_state_ref: bool,
    active_var: Option<&'a str>,
    raii_mode: ScopedRaiiMode,
}

impl<'a> ScopedAliasEnv<'a> {
    fn new(outer: &'a mut BorrowAliasState, var_ident: Option<&'a str>) -> Self {
        Self::with_raii_mode(outer, var_ident, ScopedRaiiMode::Ignore)
    }

    fn for_else_cond(outer: &'a mut BorrowAliasState, var_ident: &'a str) -> Self {
        Self::with_raii_mode(
            outer,
            Some(var_ident),
            ScopedRaiiMode::RecordUnaddressedOnOuter,
        )
    }

    fn with_raii_mode(
        outer: &'a mut BorrowAliasState,
        var_ident: Option<&'a str>,
        raii_mode: ScopedRaiiMode,
    ) -> Self {
        let local = BorrowAliasState {
            moved_site: outer.moved_site.clone(),
            borrow_aliases: outer.borrow_aliases.clone(),
            raii_borrow_guards: Vec::new(),
        };
        Self {
            outer,
            local,
            local_bound: Vec::new(),
            has_outer_state_ref: false,
            active_var: var_ident,
            raii_mode,
        }
    }

    fn note_outer_state_ref(&mut self) {
        if !self.has_outer_state_ref {
            self.has_outer_state_ref = true;
            if self
                .local
                .raii_borrow_guards
                .iter()
                .any(|g| matches!(g, RaiiBorrowGuard::StoredIn { .. }))
            {
                self.outer
                    .raii_borrow_guards
                    .push(RaiiBorrowGuard::Unaddressed);
            }
        }
    }

    fn propagate_local_updates(&mut self, prev_alias_len: usize, prev_raii_len: usize) {
        for alias in self.local.borrow_aliases.iter().skip(prev_alias_len) {
            if !self.local_bound.iter().any(|b| b == &alias.ident) {
                self.outer
                    .push_alias(alias.ident.clone(), None, alias.may_have_drop);
            }
        }
        for guard in self.local.raii_borrow_guards.iter().skip(prev_raii_len) {
            match guard {
                RaiiBorrowGuard::Unaddressed => {
                    self.outer
                        .raii_borrow_guards
                        .push(RaiiBorrowGuard::Unaddressed);
                }
                RaiiBorrowGuard::StoredIn { .. } if self.has_outer_state_ref => {
                    self.outer
                        .raii_borrow_guards
                        .push(RaiiBorrowGuard::Unaddressed);
                }
                RaiiBorrowGuard::StoredIn { target }
                    if !self.local_bound.iter().any(|b| b == target) =>
                {
                    self.outer
                        .raii_borrow_guards
                        .push(RaiiBorrowGuard::StoredIn {
                            target: target.clone(),
                        });
                }
                RaiiBorrowGuard::Named { .. } | RaiiBorrowGuard::StoredIn { .. } => {}
            }
        }
    }

    fn scan_expr(&mut self, expr: &SyntaxNode, depth: usize) -> AliasScanOutcome {
        if !self.has_outer_state_ref
            && expr_may_reference_outer_state(expr, self.active_var, &self.local_bound)
        {
            self.note_outer_state_ref();
        }
        let prev_alias_len = self.local.borrow_aliases.len();
        let prev_raii_len = self.local.raii_borrow_guards.len();
        if collect_borrow_aliases_from_expr(expr, self.active_var, &mut self.local, depth)
            == AliasScanOutcome::DepthExceeded
        {
            return AliasScanOutcome::DepthExceeded;
        }
        self.propagate_local_updates(prev_alias_len, prev_raii_len);
        AliasScanOutcome::Complete
    }

    fn scan_macro_call(&mut self, mc: &ast::MacroCall, depth: usize) -> AliasScanOutcome {
        self.note_outer_state_ref();
        let prev_alias_len = self.local.borrow_aliases.len();
        let prev_raii_len = self.local.raii_borrow_guards.len();
        if collect_borrow_aliases_from_macro_call(mc, self.active_var, &mut self.local, depth)
            == AliasScanOutcome::DepthExceeded
        {
            return AliasScanOutcome::DepthExceeded;
        }
        self.propagate_local_updates(prev_alias_len, prev_raii_len);
        AliasScanOutcome::Complete
    }

    fn bind_pat(&mut self, pat: &SyntaxNode, borrows: bool, may_have_drop: bool) {
        if self.active_var.is_some_and(|v| pat_binds_ident(pat, v)) {
            self.active_var = None;
        }
        self.local
            .borrow_aliases
            .retain(|alias| !pat_binds_ident(pat, &alias.ident));
        let mut new_bindings = Vec::new();
        collect_pat_bound_idents(pat, &mut new_bindings);
        for bound in new_bindings {
            if borrows {
                self.local.push_alias(bound.clone(), None, may_have_drop);
            }
            if !self.local_bound.iter().any(|b| b == &bound) {
                self.local_bound.push(bound);
            }
        }
    }

    fn bind_scrutinee_pat(&mut self, pat: &SyntaxNode, scrut: Option<&ast::Expr>) {
        if !self.has_outer_state_ref
            && scrut.is_some_and(|s| {
                expr_may_reference_outer_state(s.syntax(), self.active_var, &self.local_bound)
            })
        {
            self.note_outer_state_ref();
        }
        let borrows = scrut.is_some_and(|s| {
            pat_expr_borrows_or_propagates(
                pat,
                s.syntax(),
                self.active_var,
                &self.local.borrow_aliases,
            )
        });
        let may_drop = borrows
            && scrut
                .is_some_and(|s| expr_may_carry_raii_guard(s.syntax(), &self.local.borrow_aliases));
        self.bind_pat(pat, borrows, may_drop);
    }

    fn scan_pat_expr(
        &mut self,
        pat: &SyntaxNode,
        expr: Option<&SyntaxNode>,
        else_block: Option<&SyntaxNode>,
        depth: usize,
    ) -> AliasScanOutcome {
        if let Some(e) = expr
            && self.scan_expr(e, depth) == AliasScanOutcome::DepthExceeded
        {
            return AliasScanOutcome::DepthExceeded;
        }
        let borrows = expr.is_some_and(|e| {
            pat_expr_borrows_or_propagates(pat, e, self.active_var, &self.local.borrow_aliases)
        });
        let may_drop = borrows
            && expr.is_some_and(|e| expr_may_carry_raii_guard(e, &self.local.borrow_aliases));
        if let Some(eb) = else_block
            && self.scan_expr(eb, depth) == AliasScanOutcome::DepthExceeded
        {
            return AliasScanOutcome::DepthExceeded;
        }
        if self.raii_mode == ScopedRaiiMode::RecordUnaddressedOnOuter && may_drop {
            self.outer
                .raii_borrow_guards
                .push(RaiiBorrowGuard::Unaddressed);
        }
        self.bind_pat(pat, borrows, may_drop);
        AliasScanOutcome::Complete
    }

    fn scan_cond(&mut self, cond: &SyntaxNode, depth: usize) -> AliasScanOutcome {
        let mut outcome = AliasScanOutcome::Complete;
        for_each_cond_conjunct(cond, None, |conj, let_expr| {
            if outcome == AliasScanOutcome::DepthExceeded {
                return;
            }
            if let Some(le) = let_expr {
                let (Some(pat), Some(expr)) = (le.pat(), le.expr()) else {
                    return;
                };
                outcome = self.scan_pat_expr(pat.syntax(), Some(expr.syntax()), None, depth);
            } else {
                outcome = self.scan_expr(conj, depth);
            }
        });
        outcome
    }
}

fn collect_borrow_aliases_from_children(
    node: &SyntaxNode,
    var_ident: Option<&str>,
    state: &mut BorrowAliasState,
    depth: usize,
) -> AliasScanOutcome {
    if depth > MAX_ALIAS_EXPR_DEPTH {
        return AliasScanOutcome::DepthExceeded;
    }
    for child in node.children() {
        if ast::Expr::can_cast(child.kind()) {
            if collect_borrow_aliases_from_expr(&child, var_ident, state, depth + 1)
                == AliasScanOutcome::DepthExceeded
            {
                return AliasScanOutcome::DepthExceeded;
            }
        } else if matches!(
            child.kind(),
            SyntaxKind::ARG_LIST
                | SyntaxKind::RECORD_EXPR_FIELD_LIST
                | SyntaxKind::RECORD_EXPR_FIELD
        ) && collect_borrow_aliases_from_children(&child, var_ident, state, depth + 1)
            == AliasScanOutcome::DepthExceeded
        {
            return AliasScanOutcome::DepthExceeded;
        }
    }
    AliasScanOutcome::Complete
}

fn is_known_non_retaining_write_method(m_name: &str) -> bool {
    matches!(
        m_name,
        "extend_from_slice" | "copy_from_slice" | "write_all" | "write_fmt" | "push_str"
    )
}

fn expr_may_reference_outer_state(
    expr: &SyntaxNode,
    active_var: Option<&str>,
    local_bound: &[String],
) -> bool {
    for desc in expr.descendants() {
        match desc.kind() {
            SyntaxKind::MACRO_EXPR | SyntaxKind::MACRO_CALL => return true,
            SyntaxKind::PATH_EXPR => {
                if ast_utils::is_self_path_expr(&desc) {
                    return true;
                }
                let is_call_callee = desc
                    .parent()
                    .and_then(ast::CallExpr::cast)
                    .and_then(|c| c.expr())
                    .is_some_and(|e| e.syntax() == &desc);
                let Some((leading_cc, segs)) = extract_path_segments(&desc) else {
                    return true;
                };
                if !leading_cc && segs.len() == 1 {
                    let name = segs[0].as_str();
                    if Some(name) == active_var
                        || local_bound.iter().any(|b| b == name)
                        || name == "None"
                    {
                        continue;
                    }
                    if is_call_callee
                        && name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                        && desc.ancestors().any(|a| a.kind() == SyntaxKind::FN)
                        && !ScopeTrail::empty().is_bound_as_local_value(name, &desc)
                    {
                        continue;
                    }
                    return true;
                }
                let seg_strs: Vec<&str> = segs.iter().map(String::as_str).collect();
                if is_call_callee
                    && matches!(
                        seg_strs.as_slice(),
                        [
                            "Vec" | "VecDeque" | "String" | "Box" | "Option" | "Result",
                            "new" | "with_capacity" | "default" | "Some" | "Ok" | "Err"
                        ]
                    )
                {
                    continue;
                }
                if matches!(
                    seg_strs.as_slice(),
                    ["Option", "None"] | ["core" | "std", "option", "Option", "None"]
                ) {
                    continue;
                }
                return true;
            }
            _ => {}
        }
    }
    false
}

fn record_mut_arg_transfers(
    callee_or_recv: Option<&SyntaxNode>,
    arg_list: &ast::ArgList,
    var_ident: Option<&str>,
    non_retaining_method: bool,
    state: &mut BorrowAliasState,
    expr_borrows: &impl Fn(&SyntaxNode, &[BorrowAlias]) -> bool,
) {
    let callee_borrows = !non_retaining_method
        && callee_or_recv.is_some_and(|node| expr_borrows(node, &state.borrow_aliases));
    let mut mut_targets: Vec<(usize, bool, Option<String>)> = Vec::new();
    let mut plain_targets: Vec<(usize, Option<String>)> = Vec::new();
    let mut arg_borrows: Vec<bool> = Vec::new();
    for (idx, arg) in arg_list.args().enumerate() {
        let peeled_arg = strip_plain_parens(arg.syntax());
        let mut saw_mut_ref = false;
        for desc in arg.syntax().descendants() {
            if let Some(re) = ast::RefExpr::cast(desc)
                && re.mut_token().is_some()
            {
                saw_mut_ref = true;
                let is_composite = re.syntax() != &peeled_arg;
                match re
                    .expr()
                    .and_then(|inner| extract_place_root_ident(inner.syntax()))
                {
                    Some(root) if Some(root.as_str()) == var_ident => {}
                    Some(root) => mut_targets.push((idx, is_composite, Some(root))),
                    None => mut_targets.push((idx, is_composite, None)),
                }
            }
        }
        if !saw_mut_ref && peeled_arg.kind() != SyntaxKind::LITERAL {
            let root_expr = ast::RefExpr::cast(peeled_arg.clone())
                .and_then(|re| re.expr())
                .map_or_else(|| peeled_arg.clone(), |inner| inner.syntax().clone());
            match extract_place_root_ident(&root_expr) {
                Some(root) if Some(root.as_str()) == var_ident => {}
                Some(root) => plain_targets.push((idx, Some(root))),
                None => plain_targets.push((idx, None)),
            }
        }
        arg_borrows.push(expr_borrows(arg.syntax(), &state.borrow_aliases));
    }
    let record_target = |state: &mut BorrowAliasState, target: Option<String>| match target {
        Some(root) => {
            state.raii_borrow_guards.push(RaiiBorrowGuard::StoredIn {
                target: root.clone(),
            });
            state.push_alias(root, None, true);
        }
        None => {
            state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
        }
    };
    for (idx, is_composite, target) in mut_targets {
        let other_borrows = callee_borrows
            || (is_composite && arg_borrows.get(idx).copied().unwrap_or(false))
            || arg_borrows.iter().enumerate().any(|(j, &b)| j != idx && b);
        if other_borrows {
            record_target(state, target);
        }
    }
    for (idx, target) in plain_targets {
        let other_borrows = callee_borrows
            || (!non_retaining_method
                && arg_borrows.iter().enumerate().any(|(j, &b)| j != idx && b));
        if other_borrows {
            record_target(state, target);
        }
    }
}

fn call_callee_may_capture_outer_holder(callee: &SyntaxNode) -> bool {
    let peeled = strip_plain_parens(callee);
    if peeled.kind() != SyntaxKind::PATH_EXPR {
        return true;
    }
    let Some((leading_cc, segs)) = extract_path_segments(&peeled) else {
        return true;
    };
    if !leading_cc && segs.len() == 1 {
        let name = segs[0].as_str();
        if peeled.ancestors().any(|a| a.kind() == SyntaxKind::FN) {
            return ScopeTrail::empty().is_bound_as_local_value(name, &peeled);
        }
        return !matches!(name, "Some" | "Ok" | "Err");
    }
    false
}

fn record_expr_side_effect_aliases(
    expr_syn: &SyntaxNode,
    var_ident: Option<&str>,
    state: &mut BorrowAliasState,
) {
    let expr_borrows = |arg: &SyntaxNode, aliases: &[BorrowAlias]| {
        var_ident
            .is_some_and(|v| ast_utils::mentions_ident(arg, v) && expr_may_borrow_ident(arg, v))
            || aliases
                .iter()
                .any(|a| expr_may_propagate_borrow_alias(arg, &a.ident))
    };

    if let Some(bin) = ast::BinExpr::cast(expr_syn.clone())
        && let Some(ast::BinaryOp::Assignment { op }) = bin.op_kind()
        && let (Some(lhs), Some(rhs)) = (bin.lhs(), bin.rhs())
        && expr_borrows(rhs.syntax(), &state.borrow_aliases)
    {
        match extract_place_root_ident(lhs.syntax()) {
            Some(lhs_root) if Some(lhs_root.as_str()) == var_ident => {}
            Some(lhs_root) => {
                let lhs_peeled = strip_plain_parens(lhs.syntax());
                let lhs_is_projected = matches!(
                    lhs_peeled.kind(),
                    SyntaxKind::FIELD_EXPR | SyntaxKind::INDEX_EXPR | SyntaxKind::PREFIX_EXPR
                );
                let stores_raii = op.is_some()
                    || lhs_is_projected
                    || expr_may_carry_raii_guard(rhs.syntax(), &state.borrow_aliases);
                if stores_raii {
                    state.raii_borrow_guards.push(RaiiBorrowGuard::StoredIn {
                        target: lhs_root.clone(),
                    });
                }
                state.push_alias(lhs_root, None, stores_raii);
            }
            None => {
                state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
            }
        }
    }

    if let Some(mc) = ast::MethodCallExpr::cast(expr_syn.clone())
        && let Some(arg_list) = mc.arg_list()
    {
        let recv = mc.receiver();
        let non_retaining = mc
            .name_ref()
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| {
                let m = strip_raw_ident(t.text());
                is_known_non_retaining_write_method(m) || is_known_non_borrowing_method(m)
            });
        let mut borrowed_arg = false;
        let mut borrowed_raii_arg = false;
        for arg in arg_list.args() {
            if expr_borrows(arg.syntax(), &state.borrow_aliases) {
                borrowed_arg = true;
                if expr_may_carry_raii_guard(arg.syntax(), &state.borrow_aliases) {
                    borrowed_raii_arg = true;
                }
            }
        }
        if borrowed_arg {
            let stores_raii = borrowed_raii_arg || !non_retaining;
            match recv
                .as_ref()
                .and_then(|r| extract_place_root_ident(r.syntax()))
            {
                Some(recv_root) if Some(recv_root.as_str()) == var_ident => {}
                Some(recv_root) => {
                    if stores_raii {
                        state.raii_borrow_guards.push(RaiiBorrowGuard::StoredIn {
                            target: recv_root.clone(),
                        });
                    }
                    state.push_alias(recv_root, None, stores_raii);
                }
                None if stores_raii => {
                    state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
                }
                None => {}
            }
        }
        record_mut_arg_transfers(
            recv.as_ref().map(AstNode::syntax),
            &arg_list,
            var_ident,
            non_retaining,
            state,
            &expr_borrows,
        );
    }

    if let Some(call) = ast::CallExpr::cast(expr_syn.clone())
        && let Some(arg_list) = call.arg_list()
    {
        let callee = call.expr();
        if let Some(callee_expr) = callee.as_ref()
            && arg_list
                .args()
                .any(|arg| expr_borrows(arg.syntax(), &state.borrow_aliases))
            && call_callee_may_capture_outer_holder(callee_expr.syntax())
        {
            state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
        }
        record_mut_arg_transfers(
            callee.as_ref().map(AstNode::syntax),
            &arg_list,
            var_ident,
            false,
            state,
            &expr_borrows,
        );
    }
}

fn std_macro_leaf_name(mc: &ast::MacroCall) -> Option<String> {
    let path = mc.path()?;
    let (_lc, segs) = extract_path_segments(path.syntax())?;
    match segs.as_slice() {
        [only] => Some(only.clone()),
        [root, leaf] if matches!(root.as_str(), "core" | "std" | "alloc") => Some(leaf.clone()),
        _ => None,
    }
}

fn macro_tt_mentions_tracked(
    tt: &SyntaxNode,
    var_ident: Option<&str>,
    aliases: &[BorrowAlias],
) -> bool {
    var_ident.is_some_and(|v| ast_utils::mentions_ident(tt, v))
        || aliases
            .iter()
            .any(|a| ast_utils::mentions_ident(tt, &a.ident))
}

fn is_known_std_expr_arg_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "debug_assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "dbg"
            | "vec"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "format"
            | "format_args"
            | "matches"
    )
}

fn is_known_non_borrowing_macro(name: &str) -> bool {
    matches!(
        name,
        "format"
            | "stringify"
            | "concat"
            | "include_str"
            | "include_bytes"
            | "env"
            | "option_env"
            | "line"
            | "column"
            | "file"
            | "module_path"
            | "cfg"
            | "matches"
    )
}

fn strip_format_named_arg_prefix(trimmed: &str) -> &str {
    let Some((lhs, rhs)) = trimmed.split_once('=') else {
        return trimmed;
    };
    if rhs.starts_with('=') {
        return trimmed;
    }
    let name = strip_raw_ident(lhs.trim());
    let mut chars = name.chars();
    let is_ident = chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
        && chars.all(|c| c == '_' || c.is_alphanumeric());
    if is_ident { rhs.trim() } else { trimmed }
}

fn parse_macro_arg_expr(raw: &str, is_format_like: bool) -> Option<SyntaxNode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if is_format_like {
        strip_format_named_arg_prefix(trimmed)
    } else {
        trimmed
    };
    if candidate.is_empty() {
        return None;
    }
    parse_snippet(
        candidate,
        FragmentEntryPoint::Expr,
        RustEdition::Edition2024,
    )
    .ok()
}

fn collect_borrow_aliases_from_macro_call(
    mc: &ast::MacroCall,
    var_ident: Option<&str>,
    state: &mut BorrowAliasState,
    depth: usize,
) -> AliasScanOutcome {
    if depth > MAX_ALIAS_EXPR_DEPTH {
        return AliasScanOutcome::DepthExceeded;
    }
    let Some(tt) = mc.token_tree() else {
        return AliasScanOutcome::Complete;
    };
    if !macro_tt_mentions_tracked(tt.syntax(), var_ident, &state.borrow_aliases) {
        return AliasScanOutcome::Complete;
    }
    let Some(name) = std_macro_leaf_name(mc) else {
        state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
        return AliasScanOutcome::Complete;
    };
    if !is_known_std_expr_arg_macro(&name) {
        state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
        return AliasScanOutcome::Complete;
    }
    let Some(interior) = ast_utils::macro_tt_interior(mc) else {
        state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
        return AliasScanOutcome::Complete;
    };
    if name == "matches" {
        let spans = ast_utils::split_top_level_comma_spans(&interior, RustEdition::Edition2024);
        let (Some(&(s0, e0)), Some(&(s1, _))) = (spans.first(), spans.get(1)) else {
            state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
            return AliasScanOutcome::Complete;
        };
        let (Some(scrut), Some(rest)) = (interior.get(s0..e0), interior.get(s1..)) else {
            state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
            return AliasScanOutcome::Complete;
        };
        let rest_trimmed = rest.trim().trim_end_matches(',').trim();
        let synthetic = format!("match ({scrut}) {{ {rest_trimmed} => true, _ => false }}");
        let Ok(match_expr) = parse_snippet(
            &synthetic,
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        ) else {
            state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
            return AliasScanOutcome::Complete;
        };
        return collect_borrow_aliases_from_expr(&match_expr, var_ident, state, depth + 1);
    }
    let is_format_like = matches!(
        name.as_str(),
        "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "format"
            | "format_args"
    );
    let spans = ast_utils::split_top_level_comma_spans(&interior, RustEdition::Edition2024);
    for (s, e) in spans {
        let Some(arg_raw) = interior.get(s..e) else {
            continue;
        };
        if let Some(arg_expr) = parse_macro_arg_expr(arg_raw, is_format_like) {
            if collect_borrow_aliases_from_expr(&arg_expr, var_ident, state, depth + 1)
                == AliasScanOutcome::DepthExceeded
            {
                return AliasScanOutcome::DepthExceeded;
            }
        } else if !arg_raw.trim().is_empty()
            && (var_ident.is_some_and(|v| arg_raw.contains(v))
                || state
                    .borrow_aliases
                    .iter()
                    .any(|a| arg_raw.contains(&a.ident)))
        {
            state.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
        }
    }
    AliasScanOutcome::Complete
}

fn collect_borrow_aliases_from_expr(
    expr: &SyntaxNode,
    var_ident: Option<&str>,
    state: &mut BorrowAliasState,
    depth: usize,
) -> AliasScanOutcome {
    if depth > MAX_ALIAS_EXPR_DEPTH {
        return AliasScanOutcome::DepthExceeded;
    }
    let expr_syn = strip_plain_parens(expr);

    match expr_syn.kind() {
        SyntaxKind::BLOCK_EXPR => {
            if expr_syn
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::CONST_KW)
            {
                return AliasScanOutcome::Complete;
            }
            if let Some(be) = ast::BlockExpr::cast(expr_syn)
                && let Some(sl) = be.stmt_list()
            {
                let mut env = ScopedAliasEnv::new(state, var_ident);
                for stmt in sl.statements() {
                    match stmt {
                        ast::Stmt::LetStmt(ls) => {
                            let init = ls.initializer();
                            let else_blk = ls.let_else().and_then(|le| le.block_expr());
                            if let Some(pat) = ls.pat() {
                                if env.scan_pat_expr(
                                    pat.syntax(),
                                    init.as_ref().map(AstNode::syntax),
                                    else_blk.as_ref().map(AstNode::syntax),
                                    depth + 1,
                                ) == AliasScanOutcome::DepthExceeded
                                {
                                    return AliasScanOutcome::DepthExceeded;
                                }
                            } else {
                                if let Some(init) = init
                                    && env.scan_expr(init.syntax(), depth + 1)
                                        == AliasScanOutcome::DepthExceeded
                                {
                                    return AliasScanOutcome::DepthExceeded;
                                }
                                if let Some(else_blk) = else_blk
                                    && env.scan_expr(else_blk.syntax(), depth + 1)
                                        == AliasScanOutcome::DepthExceeded
                                {
                                    return AliasScanOutcome::DepthExceeded;
                                }
                            }
                        }
                        ast::Stmt::ExprStmt(es) => {
                            if let Some(sub) = es.expr()
                                && env.scan_expr(sub.syntax(), depth + 1)
                                    == AliasScanOutcome::DepthExceeded
                            {
                                return AliasScanOutcome::DepthExceeded;
                            }
                        }
                        ast::Stmt::Item(ast::Item::MacroCall(mc)) => {
                            if env.scan_macro_call(&mc, depth + 1)
                                == AliasScanOutcome::DepthExceeded
                            {
                                return AliasScanOutcome::DepthExceeded;
                            }
                        }
                        ast::Stmt::Item(_) => {}
                    }
                }
                if let Some(tail) = sl.tail_expr()
                    && env.scan_expr(tail.syntax(), depth + 1) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
            }
            AliasScanOutcome::Complete
        }
        SyntaxKind::CLOSURE_EXPR => {
            if let Some(cl) = ast::ClosureExpr::cast(expr_syn) {
                let mut env = ScopedAliasEnv::new(state, var_ident);
                env.note_outer_state_ref();
                if let Some(pl) = cl.param_list() {
                    for param in pl.params() {
                        if let Some(pat) = param.pat() {
                            env.bind_pat(pat.syntax(), false, false);
                        }
                    }
                }
                if let Some(body) = cl.body()
                    && env.scan_expr(body.syntax(), depth + 1) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
            }
            AliasScanOutcome::Complete
        }
        SyntaxKind::IF_EXPR => {
            if let Some(ie) = ast::IfExpr::cast(expr_syn) {
                {
                    let mut env = ScopedAliasEnv::new(state, var_ident);
                    if let Some(cond) = ie.condition()
                        && env.scan_cond(cond.syntax(), depth + 1)
                            == AliasScanOutcome::DepthExceeded
                    {
                        return AliasScanOutcome::DepthExceeded;
                    }
                    if let Some(tb) = ie.then_branch()
                        && env.scan_expr(tb.syntax(), depth + 1) == AliasScanOutcome::DepthExceeded
                    {
                        return AliasScanOutcome::DepthExceeded;
                    }
                }
                if let Some(eb) = ie.else_branch() {
                    let next = match eb {
                        ast::ElseBranch::Block(b) => b.syntax().clone(),
                        ast::ElseBranch::IfExpr(nested) => nested.syntax().clone(),
                    };
                    if collect_borrow_aliases_from_expr(&next, var_ident, state, depth + 1)
                        == AliasScanOutcome::DepthExceeded
                    {
                        return AliasScanOutcome::DepthExceeded;
                    }
                }
            }
            AliasScanOutcome::Complete
        }
        SyntaxKind::WHILE_EXPR => {
            if let Some(we) = ast::WhileExpr::cast(expr_syn) {
                let mut env = ScopedAliasEnv::new(state, var_ident);
                if let Some(cond) = we.condition()
                    && env.scan_cond(cond.syntax(), depth + 1) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
                if let Some(body) = we.loop_body()
                    && env.scan_expr(body.syntax(), depth + 1) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
            }
            AliasScanOutcome::Complete
        }
        SyntaxKind::FOR_EXPR => {
            if let Some(fe) = ast::ForExpr::cast(expr_syn) {
                let mut env = ScopedAliasEnv::new(state, var_ident);
                let iter = fe.iterable();
                if let Some(pat) = fe.pat() {
                    if env.scan_pat_expr(
                        pat.syntax(),
                        iter.as_ref().map(AstNode::syntax),
                        None,
                        depth + 1,
                    ) == AliasScanOutcome::DepthExceeded
                    {
                        return AliasScanOutcome::DepthExceeded;
                    }
                } else if let Some(iter) = iter
                    && env.scan_expr(iter.syntax(), depth + 1) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
                if let Some(body) = fe.loop_body()
                    && env.scan_expr(body.syntax(), depth + 1) == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
            }
            AliasScanOutcome::Complete
        }
        SyntaxKind::MATCH_EXPR => {
            if let Some(me) = ast::MatchExpr::cast(expr_syn) {
                let scrut = me.expr();
                if let Some(s) = &scrut
                    && collect_borrow_aliases_from_expr(s.syntax(), var_ident, state, depth + 1)
                        == AliasScanOutcome::DepthExceeded
                {
                    return AliasScanOutcome::DepthExceeded;
                }
                if let Some(arm_list) = me.match_arm_list() {
                    for arm in arm_list.arms() {
                        let mut env = ScopedAliasEnv::new(state, var_ident);
                        if let Some(pat) = arm.pat() {
                            env.bind_scrutinee_pat(pat.syntax(), scrut.as_ref());
                        }
                        if let Some(gc) = arm.guard().and_then(|g| g.condition())
                            && env.scan_cond(gc.syntax(), depth + 1)
                                == AliasScanOutcome::DepthExceeded
                        {
                            return AliasScanOutcome::DepthExceeded;
                        }
                        if let Some(body) = arm.expr()
                            && env.scan_expr(body.syntax(), depth + 1)
                                == AliasScanOutcome::DepthExceeded
                        {
                            return AliasScanOutcome::DepthExceeded;
                        }
                    }
                }
            }
            AliasScanOutcome::Complete
        }
        SyntaxKind::MACRO_EXPR => {
            if let Some(mc) = ast::MacroExpr::cast(expr_syn).and_then(|me| me.macro_call()) {
                return collect_borrow_aliases_from_macro_call(&mc, var_ident, state, depth + 1);
            }
            AliasScanOutcome::Complete
        }
        _ => {
            if collect_borrow_aliases_from_children(&expr_syn, var_ident, state, depth)
                == AliasScanOutcome::DepthExceeded
            {
                return AliasScanOutcome::DepthExceeded;
            }
            record_expr_side_effect_aliases(&expr_syn, var_ident, state);
            AliasScanOutcome::Complete
        }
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
            SyntaxKind::REF_EXPR => {
                let Some(inner) = ast::RefExpr::cast(cur).and_then(|e| e.expr()) else {
                    return true;
                };
                cur = strip_plain_parens(inner.syntax());
            }
            SyntaxKind::CAST_EXPR => {
                let Some(inner) = ast::CastExpr::cast(cur).and_then(|e| e.expr()) else {
                    return true;
                };
                cur = strip_plain_parens(inner.syntax());
            }
            SyntaxKind::FIELD_EXPR => {
                let Some(inner) = ast::FieldExpr::cast(cur).and_then(|e| e.expr()) else {
                    return true;
                };
                cur = strip_plain_parens(inner.syntax());
            }
            SyntaxKind::INDEX_EXPR => {
                let Some(inner) = ast::IndexExpr::cast(cur).and_then(|e| e.base()) else {
                    return true;
                };
                cur = strip_plain_parens(inner.syntax());
            }
            SyntaxKind::PREFIX_EXPR => {
                let Some(pe) = ast::PrefixExpr::cast(cur) else {
                    return true;
                };
                if pe.op_kind() != Some(ast::UnaryOp::Deref) {
                    return false;
                }
                let Some(inner) = pe.expr() else {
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
            | SyntaxKind::MATCH_EXPR
            | SyntaxKind::LOOP_EXPR
            | SyntaxKind::RANGE_EXPR => return true,
            _ => return false,
        }
    }
}

fn expr_contains_ref_to_raii_guard(expr: &SyntaxNode) -> bool {
    expr.descendants().any(|node| {
        ast::RefExpr::cast(node)
            .and_then(|re| re.expr())
            .is_some_and(|inner| expr_may_construct_raii_guard(inner.syntax()))
    })
}

fn expr_may_carry_raii_guard(expr: &SyntaxNode, aliases: &[BorrowAlias]) -> bool {
    expr_may_construct_raii_guard(expr)
        || expr_contains_ref_to_raii_guard(expr)
        || aliases
            .iter()
            .any(|a| a.may_have_drop && expr_may_propagate_borrow_alias(expr, &a.ident))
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
            SyntaxKind::PREFIX_EXPR => {
                let pe = ast::PrefixExpr::cast(cur)?;
                if pe.op_kind() != Some(ast::UnaryOp::Deref) {
                    return None;
                }
                let inner = pe.expr()?;
                cur = strip_plain_parens(inner.syntax());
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
    var_ident: Option<&str>,
    borrow_aliases: &[BorrowAlias],
) -> bool {
    var_ident.is_some_and(|v| {
        ast_utils::mentions_ident(expr, v)
            && (pat_has_any_ref(pat) || expr_may_borrow_ident(expr, v))
    }) || borrow_aliases
        .iter()
        .any(|a| expr_may_propagate_borrow_alias(expr, &a.ident))
}

impl BorrowAliasState {
    fn new(moved_site: SyntaxNode) -> Self {
        Self {
            moved_site,
            borrow_aliases: Vec::new(),
            raii_borrow_guards: Vec::new(),
        }
    }

    fn push_alias(&mut self, ident: String, def_scope: Option<SyntaxNode>, may_have_drop: bool) {
        let check_from = AliasCheckFrom::Site(self.moved_site.clone());
        if let Some(existing) = self.borrow_aliases.iter_mut().find(|existing| {
            existing.ident == ident
                && existing.def_scope == def_scope
                && existing.check_from == check_from
        }) {
            existing.may_have_drop |= may_have_drop;
        } else {
            self.borrow_aliases.push(BorrowAlias {
                ident,
                check_from,
                def_scope,
                may_have_drop,
            });
        }
    }

    fn transition_shadowed_raii_guards(&mut self, pat: &SyntaxNode, def_start: u32) {
        self.raii_borrow_guards.retain_mut(|guard| match guard {
            RaiiBorrowGuard::Named {
                binding,
                def_end,
                scope,
            } if pat_binds_ident(pat, binding) => {
                if raii_guard_explicitly_dropped_before(binding, *def_end, def_start, scope) {
                    false
                } else {
                    *guard = RaiiBorrowGuard::Unaddressed;
                    true
                }
            }
            RaiiBorrowGuard::Named { .. }
            | RaiiBorrowGuard::StoredIn { .. }
            | RaiiBorrowGuard::Unaddressed => true,
        });
    }

    fn update_shadowed_borrow_aliases(
        &mut self,
        pat: &SyntaxNode,
        pattern_scope: &PatternScope<'_>,
    ) {
        match pattern_scope {
            PatternScope::LetStmt { stmt_list } => {
                let outer_boundary = AliasCheckFrom::Site(
                    stmt_list.parent().unwrap_or_else(|| (*stmt_list).clone()),
                );
                self.borrow_aliases.retain_mut(|alias| {
                    if pat_binds_ident(pat, &alias.ident) {
                        if alias.def_scope.as_ref() == Some(*stmt_list) {
                            return false;
                        }
                        alias.check_from.lift_to(outer_boundary.clone());
                    }
                    true
                });
            }
            PatternScope::BranchScope { boundary } => {
                for alias in &mut self.borrow_aliases {
                    if pat_binds_ident(pat, &alias.ident) {
                        alias.check_from.lift_to(boundary.clone());
                    }
                }
            }
        }
    }

    fn record_pattern_binding(
        &mut self,
        pat: &SyntaxNode,
        expr: Option<&SyntaxNode>,
        def_range: TextRange,
        pattern_scope: &PatternScope<'_>,
        var_ident: &str,
    ) -> AliasScanOutcome {
        self.record_pattern_binding_with_scan(pat, expr, def_range, pattern_scope, var_ident, true)
    }

    fn record_pattern_binding_with_scan(
        &mut self,
        pat: &SyntaxNode,
        expr: Option<&SyntaxNode>,
        def_range: TextRange,
        pattern_scope: &PatternScope<'_>,
        var_ident: &str,
        scan_expr: bool,
    ) -> AliasScanOutcome {
        if pat_binds_ident(pat, var_ident) {
            self.borrow_aliases.clear();
            self.raii_borrow_guards.clear();
            return AliasScanOutcome::Complete;
        }
        if scan_expr
            && let Some(e) = expr
            && collect_borrow_aliases_from_expr(e, Some(var_ident), self, 0)
                == AliasScanOutcome::DepthExceeded
        {
            return AliasScanOutcome::DepthExceeded;
        }
        let borrows = expr.is_some_and(|e| {
            pat_expr_borrows_or_propagates(pat, e, Some(var_ident), &self.borrow_aliases)
        });
        let may_drop =
            borrows && expr.is_some_and(|e| expr_may_carry_raii_guard(e, &self.borrow_aliases));
        self.transition_shadowed_raii_guards(pat, u32::from(def_range.start()));
        self.update_shadowed_borrow_aliases(pat, pattern_scope);
        if !borrows {
            return AliasScanOutcome::Complete;
        }
        let mut new_bindings = Vec::new();
        collect_pat_bound_idents(pat, &mut new_bindings);
        let def_scope = match pattern_scope {
            PatternScope::LetStmt { stmt_list } => Some((*stmt_list).clone()),
            PatternScope::BranchScope { .. } => None,
        };
        for bound in &new_bindings {
            self.push_alias(bound.clone(), def_scope.clone(), may_drop);
        }
        if may_drop {
            match pattern_scope {
                PatternScope::BranchScope { .. } => {
                    self.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
                }
                PatternScope::LetStmt { stmt_list } => {
                    if pat_has_any_ref(pat) || expr.is_some_and(expr_contains_ref_to_raii_guard) {
                        self.raii_borrow_guards.push(RaiiBorrowGuard::Unaddressed);
                    } else {
                        let def_end = u32::from(def_range.end());
                        for bound in new_bindings {
                            self.raii_borrow_guards.push(RaiiBorrowGuard::Named {
                                binding: bound,
                                def_end,
                                scope: (*stmt_list).clone(),
                            });
                        }
                    }
                }
            }
        }
        AliasScanOutcome::Complete
    }

    fn propagate_cond_aliases(
        &mut self,
        cond: &SyntaxNode,
        max_end: Option<u32>,
        boundary: &AliasCheckFrom,
        var_ident: &str,
    ) -> AliasScanOutcome {
        let mut outcome = AliasScanOutcome::Complete;
        for_each_cond_conjunct(cond, max_end, |conj, let_expr| {
            if outcome == AliasScanOutcome::DepthExceeded {
                return;
            }
            if let Some(le) = let_expr {
                let (Some(pat), Some(expr)) = (le.pat(), le.expr()) else {
                    return;
                };
                outcome = self.record_pattern_binding(
                    pat.syntax(),
                    Some(expr.syntax()),
                    conj.text_range(),
                    &PatternScope::BranchScope {
                        boundary: boundary.clone(),
                    },
                    var_ident,
                );
            } else {
                outcome = collect_borrow_aliases_from_expr(conj, Some(var_ident), self, 0);
            }
        });
        outcome
    }

    fn propagate_else_cond_effects(
        &mut self,
        cond: &SyntaxNode,
        var_ident: &str,
    ) -> AliasScanOutcome {
        ScopedAliasEnv::for_else_cond(self, var_ident).scan_cond(cond, 0)
    }
}

fn is_known_non_borrowing_method(m_name: &str) -> bool {
    matches!(
        m_name,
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
            | "to_string"
            | "count"
    )
}

fn expr_may_borrow_ident(expr: &SyntaxNode, var_ident: &str) -> bool {
    let mut preorder = expr.preorder();
    while let Some(ev) = preorder.next() {
        let WalkEvent::Enter(desc) = ev else {
            continue;
        };
        if desc.kind() == SyntaxKind::BLOCK_EXPR
            && desc
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::CONST_KW)
        {
            preorder.skip_subtree();
            continue;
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
            if param_shadows {
                preorder.skip_subtree();
                continue;
            }
            if !is_move
                && cl
                    .body()
                    .is_some_and(|b| ast_utils::mentions_ident(b.syntax(), var_ident))
            {
                return true;
            }
        }
        if desc.kind() == SyntaxKind::REF_EXPR && ast_utils::mentions_ident(&desc, var_ident) {
            return true;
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
        if let Some(mc) = ast::MethodCallExpr::cast(desc.clone())
            && let Some(m_tok) = mc.name_ref().and_then(|nr| nr.ident_token())
            && !is_known_non_borrowing_method(strip_raw_ident(m_tok.text()))
            && let Some(recv) = mc.receiver()
            && ast_utils::mentions_ident(recv.syntax(), var_ident)
        {
            return true;
        }
        if let Some(mc) = ast::MacroCall::cast(desc)
            && let Some(tt) = mc.token_tree()
            && ast_utils::mentions_ident(tt.syntax(), var_ident)
            && !std_macro_leaf_name(&mc).is_some_and(|n| is_known_non_borrowing_macro(&n))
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
    let e = strip_plain_parens(expr);
    if let Some(bin) = ast::BinExpr::cast(e.clone())
        && matches!(bin.op_kind(), Some(ast::BinaryOp::Assignment { .. }))
    {
        return false;
    }
    if expr_may_borrow_ident(expr, alias) {
        return true;
    }
    if let Some(mc) = ast::MethodCallExpr::cast(e.clone())
        && let Some(m) = mc.name_ref().and_then(|nr| nr.ident_token())
        && is_known_non_borrowing_method(strip_raw_ident(m.text()))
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
    let Some(leaf) = std_macro_leaf_name(mc) else {
        return false;
    };
    matches!(
        leaf.as_str(),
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

    #[test]
    fn is_safe_to_move_after_rejects_nested_closure_or_block_if_let_in_cond() {
        let unsafe_cases = [
            "fn f(v: Vec<u8>, opt: Option<u8>) { if (|| { if let Some(v) = opt { v > 0 } else { false } })() { consume(&v); } let _ = v.len(); }",
            "fn f(v: Vec<u8>, opt: Option<u8>) { if { if let Some(v) = opt { v > 0 } else { false } } { consume(&v); } let _ = v.len(); }",
            "fn f(v: Vec<u8>, opt: Option<u8>) { while (|| { if let Some(v) = opt { v > 0 } else { false } })() { consume(&v); } let _ = v.len(); }",
            "fn f(v: Vec<u8>, opt: Option<u8>) { while { if let Some(v) = opt { v > 0 } else { false } } { consume(&v); } }",
        ];
        for src in unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                !is_safe_to_move_after("v", &site),
                "nested closure/block `if let` in condition must not shadow outer `v`: {src}"
            );
        }

        let safe_cases = [
            "fn f(v: Vec<u8>, opt: Option<Vec<u8>>) { if let Some(v) = opt { consume(&v); } let _ = v.len(); }",
            "fn f(v: Vec<u8>, flag: bool, opt: Option<Vec<u8>>) { if flag && let Some(v) = opt { consume(&v); } let _ = v.len(); }",
            "fn f(v: Vec<u8>, mut it: impl Iterator<Item = Vec<u8>>) { while let Some(v) = it.next() { consume(&v); } let _ = v.len(); }",
        ];
        for src in safe_cases {
            let site = find_consume_call(src);
            assert!(
                is_safe_to_move_after("v", &site),
                "top-level `if let`/`while let` binding `v` must allow moving inner `v`: {src}"
            );
        }
    }

    #[test]
    fn is_safe_to_move_after_tracks_match_guard_if_let_borrow_aliases_and_shadowing() {
        let unsafe_cases = [
            "fn f(v: Vec<u8>) -> usize { match () { _ if let Some(alias) = Some(&v) => { consume(&v); alias.len() } _ => 0 } }",
            "fn f(opt: Option<Vec<u8>>) -> usize { match opt { Some(v) if let Some(alias) = Some(&v) => { consume(&v); alias.len() } _ => 0 } }",
            "fn f(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { match () { _ if let Some(v) = opt && let Some(alias) = Some(&v) => { consume(&v); alias.len() } _ => 0 } }",
            "fn f(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { if let Some(v) = opt && let Some(alias) = Some(&v) { consume(&v); alias.len() } else { 0 } }",
        ];
        for src in unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                !is_safe_to_move_after("v", &site),
                "expected match guard / let-chain borrow alias to block move: {src}"
            );
        }

        let safe_cases = [
            "fn f(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let alias = &v; match () { _ if let Some(v) = opt => { consume(&v); alias.len() } _ => 0 } }",
            "fn f(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { match () { _ if let Some(v) = opt => { consume(&v); } _ => {} } v.len() }",
        ];
        for src in safe_cases {
            let site = find_consume_call(src);
            assert!(
                is_safe_to_move_after("v", &site),
                "guard-shadowed `v` must allow moving inner `v`: {src}"
            );
        }
    }

    #[test]
    fn is_safe_to_move_after_tracks_match_guard_aliases_and_branch_raii_guards() {
        let unsafe_cases = [
            "fn f(v: Vec<u8>) -> usize { match &v { alias if !consume(&v).is_empty() => alias.len(), _ => 0 } }",
            "fn f(v: Vec<u8>) -> usize { match &v { alias if let Some(a2) = Some(alias) && !consume(&v).is_empty() => a2.len(), _ => 0 } }",
            "fn f(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let alias = &v; let _ = match () { _ if !consume(&v).is_empty() && let Some(v) = opt => v.len(), _ => 0 }; alias.len() }",
            "fn f(v: Vec<u8>) { match () { _ if let Some(_g) = Some(G(&v)) => { consume(&v); } _ => {} } }",
            "fn f(v: Vec<u8>) { match () { _ if let Some(g) = Some(G(&v)) => { drop(g); consume(&v); } _ => {} } }",
            "fn f(v: Vec<u8>) { if let Some(_g) = Some(G(&v)) { consume(&v); } }",
            "fn f(v: Vec<u8>) { if let Some(g) = Some(G(&v)) { drop(g); consume(&v); } }",
            "fn f(v: Vec<u8>) { if let Some(_) = Some(G(&v)) { consume(&v); } }",
            "fn f(v: Vec<u8>) { match Some(G(&v)) { Some(_g) => { consume(&v); } None => {} } }",
            "fn f(v: Vec<u8>) { match Some(G(&v)) { Some(g) => { drop(g); consume(&v); } None => {} } }",
            "fn f(v: Vec<u8>) { match Some(G(&v)) { Some(_) => { consume(&v); } None => {} } }",
            "fn f(v: Vec<u8>) { if let Some((_g, _)) = Some((1, G(&v))) { drop(_g); consume(&v); } }",
            "fn f(opt: Option<Vec<u8>>) { while let Some(v) = opt.clone() && let Some(_g) = Some(G(&v)) { consume(&v); } }",
            "fn f(opt: Option<Vec<u8>>) { while let Some(v) = opt.clone() && let Some(g) = Some(G(&v)) { drop(g); consume(&v); } }",
            "fn f(v: Vec<u8>) { let g = G(&v); let g = 0; drop(g); consume(&v); }",
            "fn f(v: Vec<u8>) { let g = G(&v); let g: i32; g = 0; drop(g); consume(&v); }",
            "fn f(v: Vec<u8>) { let ref g = G(&v); drop(g); consume(&v); }",
            "fn f(v: Vec<u8>) { if let Some(g) = Some(G(&v)) { let g = 0; drop(g); consume(&v); } }",
            "fn f(v: Vec<u8>, other: Option<i32>) { if let Some(g) = Some(G(&v)) && let Some(g) = other { drop(g); consume(&v); } }",
            "fn f(v: Vec<u8>) { if let Some(_g) = Some(G(&v)) { } else { consume(&v); } }",
            "fn f(v: Vec<u8>, flag: bool) { if let Some(_g) = Some(G(&v)) { } else if flag { consume(&v); } }",
            "fn f(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let r = &v; if let Some(v) = opt { let _ = v; } else { consume(&v); } r.len() }",
        ];
        for src in unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                !is_safe_to_move_after("v", &site),
                "expected match guard borrow alias or RAII guard to block move: {src}"
            );
        }

        let safe_cases = [
            "fn f(v: Vec<u8>) { let g = G(&v); drop(g); consume(&v); }",
            "fn f(v: Vec<u8>) { let g = G(&v); drop(g); let g = 0; consume(&v); }",
            "fn f(v: Vec<u8>, other: Vec<u8>) { if let Some(_) = Some(G(&v)) { let v = other; consume(&v); } }",
            "fn f(v: Vec<u8>, other: Option<Vec<u8>>) { if let Some(_) = Some(G(&v)) && let Some(v) = other { consume(&v); } }",
            "fn f(opt: Option<Vec<u8>>) { while let Some(v) = opt.clone() && let Some(n) = Some(v.len()) { consume(&v); let _ = n; } }",
            "fn f(v: Vec<u8>, opt: Option<usize>) { if let Some(_n) = opt { } else { consume(&v); } }",
        ];
        for src in safe_cases {
            let site = find_consume_call(src);
            assert!(
                is_safe_to_move_after("v", &site),
                "explicitly dropped, non-borrowing, or inner-shadowed guard must allow move: {src}"
            );
        }
    }

    #[test]
    fn is_safe_to_move_after_preserves_outer_borrow_aliases_across_inner_shadowing() {
        let unsafe_cases = [
            "fn f1(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; if let Some(r) = other && !consume(&v).is_empty() { let _ = r; } r.len() }",
            "fn f1_else(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; if let Some(r) = other && !consume(&v).is_empty() { r } else { r.len() } }",
            "fn f2(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match () { _ if let Some(r) = other && !consume(&v).is_empty() => { let _ = r; } _ => {} } r.len() }",
            "fn f2_later_arm(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match () { _ if let Some(r) = other && !consume(&v).is_empty() => r, _ => r.len() } }",
            "fn f3(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match other { Some(r) if !consume(&v).is_empty() => { let _ = r; } _ => {} } r.len() }",
            "fn f3_later_arm(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match other { Some(r) if !consume(&v).is_empty() => r, _ => r.len() } }",
            "fn f_if_body(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; if let Some(r) = other { consume(&v); let _ = r; } r.len() }",
            "fn f_block(v: Vec<u8>) -> usize { let r = &v; { let r = 0usize; consume(&v); let _ = r; } r.len() }",
            "fn f_double_shadow(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; if let Some(r) = other { let r = 0usize; consume(&v); let _ = r; } r.len() }",
            "fn f_rebind_propagates(v: Vec<u8>) { let r = &v; { let r = r; consume(&v); let _ = r.len(); } }",
        ];
        for src in unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                is_ident_unused_after("v", &site),
                "test must reach borrow-alias analysis rather than failing in is_ident_unused_after: {src}"
            );
            assert!(
                !is_safe_to_move_after("v", &site),
                "inner-scope shadowing must preserve live outer borrow alias: {src}"
            );
        }

        let safe_cases = [
            "fn f1_safe(v: Vec<u8>, other: Option<usize>) { let r = &v; if let Some(r) = other && !consume(&v).is_empty() { let _ = r; } }",
            "fn f2_safe(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match () { _ if let Some(r) = other && !consume(&v).is_empty() => r, _ => 0 } }",
            "fn f3_safe(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match other { Some(r) if !consume(&v).is_empty() => r, _ => 0 } }",
            "fn f_if_body_safe(v: Vec<u8>, other: Option<usize>) { let r = &v; if let Some(r) = other { consume(&v); let _ = r; } }",
            "fn f_block_safe(v: Vec<u8>) { let r = &v; { let r = 0usize; consume(&v); let _ = r; } }",
            "fn f_match_arm_safe(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match other { Some(r) => { consume(&v); r } None => r.len() } }",
        ];
        for src in safe_cases {
            let site = find_consume_call(src);
            assert!(
                is_safe_to_move_after("v", &site),
                "outer borrow alias unused after shadowing scope exits must allow move: {src}"
            );
        }
    }

    #[test]
    fn cond_guard_while_and_max_end_branches_are_independently_reachable() {
        let alias_only_rejects = [
            "fn f_if_cond_alias(v: Vec<u8>) -> usize { if let Some(a) = Some(&v) && !consume(&v).is_empty() { a.len() } else { 0 } }",
            "fn f_if_cond_ref_alias(v: Vec<u8>) -> usize { if let r = &v && !consume(&v).is_empty() { r.len() } else { 0 } }",
            "fn f_guard_alias(v: Vec<u8>) -> usize { match () { _ if let Some(a) = Some(&v) && !consume(&v).is_empty() => a.len(), _ => 0 } }",
            "fn f_while_raii(opt: Option<Vec<u8>>) { while let Some(v) = opt.clone() && let Some(_g) = Some(G(&v)) { consume(&v); } }",
            "fn f_if_cond_max_end(v: Vec<u8>, other: Option<usize>) { let r = &v; if !consume(&v).is_empty() && !r.is_empty() && let Some(r) = other { let _ = r; } }",
            "fn f_guard_max_end(v: Vec<u8>, other: Option<usize>) -> usize { let r = &v; match () { _ if !consume(&v).is_empty() && !r.is_empty() && let Some(r) = other => r, _ => 0 } }",
            "fn f_if_ascent_max_end(v: Vec<u8>) -> usize { let r = &v; if let Some(v) = Some(consume(&v)) { let _ = v; } r.len() }",
            "fn f_guard_ascent_max_end(v: Vec<u8>) -> usize { let r = &v; match () { _ if let Some(v) = Some(consume(&v)) => 0, _ => 0 }; r.len() }",
        ];
        for src in alias_only_rejects {
            let site = find_consume_call(src);
            assert!(
                is_ident_unused_after("v", &site),
                "must pass is_ident_unused_after so only borrow-alias / RAII analysis rejects: {src}"
            );
            assert!(
                !is_safe_to_move_after("v", &site),
                "expected borrow-alias / RAII branch to reject: {src}"
            );
        }
    }

    #[test]
    fn is_safe_to_move_across_hosts_uses_intermediate_offsets_format_captures_and_dot_fields() {
        use crate::syntax_adapter::{FragmentEntryPoint, parse_snippet};

        let src = concat!(
            "/* padding to ensure non-zero host offsets */\n",
            "pub fn nested_ok(v: Vec<u8>) {\n",
            "    let _ = vec![{\n",
            "        assert_eq!(consume(&v), \"ok\");\n",
            "    }];\n",
            "}\n",
        );
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let outer_vec = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .expect("outer vec!");
        let block_src = "{\n        assert_eq!(consume(&v), \"ok\");\n    }";
        let block_offset = src.find(block_src).expect("block offset");
        assert!(block_offset > 0);
        let block_frag = parse_snippet(
            block_src,
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .expect("parse block frag");
        let inner_assert = block_frag
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .expect("inner assert_eq!");
        let leaf_src = "consume(&v)";
        let leaf_offset = src.find(leaf_src).expect("leaf offset");
        let leaf_frag = parse_snippet(leaf_src, FragmentEntryPoint::Expr, RustEdition::Edition2024)
            .expect("parse leaf frag");

        let real_hosts = MoveHostContext {
            site_offset: leaf_offset,
            intermediate_hosts: std::slice::from_ref(&inner_assert),
            intermediate_host_offsets: &[block_offset],
            outer_anchor: Some(&outer_vec),
        };
        assert!(
            is_safe_to_move_across_hosts("v", &leaf_frag, &real_hosts),
            "accurate intermediate_host_offsets must allow safe nested move"
        );

        let zeroed_hosts = MoveHostContext {
            site_offset: leaf_offset,
            intermediate_hosts: std::slice::from_ref(&inner_assert),
            intermediate_host_offsets: &[0],
            outer_anchor: Some(&outer_vec),
        };
        assert!(
            !is_safe_to_move_across_hosts("v", &leaf_frag, &zeroed_hosts),
            "zeroed intermediate_host_offsets must fail to align child span and reject"
        );

        for (macro_src, expected) in [
            (
                "fn f(v: Vec<u8>) { let _ = format!(\"{v} {}\", consume(&v)); }",
                false,
            ),
            (
                "fn f(v: Vec<u8>) { let _ = format!(\"{}\", consume(&v)); }",
                true,
            ),
            (
                "fn f(v: Vec<u8>, other: S) { assert_eq!(consume(&v), other.v); }",
                true,
            ),
            (
                "fn f(v: Vec<u8>) { assert_eq!(consume(&v), v.len()); }",
                false,
            ),
        ] {
            let p = parse_source_file(macro_src, RustEdition::Edition2024);
            let mc = p
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
                .expect("macro call");
            let off = macro_src.find("consume(&v)").expect("consume offset");
            let leaf = parse_snippet(
                "consume(&v)",
                FragmentEntryPoint::Expr,
                RustEdition::Edition2024,
            )
            .expect("parse leaf");
            let ctx = MoveHostContext {
                site_offset: off,
                intermediate_hosts: &[],
                intermediate_host_offsets: &[],
                outer_anchor: Some(&mc),
            };
            assert_eq!(
                is_safe_to_move_across_hosts("v", &leaf, &ctx),
                expected,
                "unexpected cross-host liveness for: {macro_src}"
            );
        }
    }

    #[test]
    fn expr_before_pat_evaluation_order_and_ref_extended_raii_temporaries() {
        let alias_only_unsafe_cases = [
            "fn f_let_self_shadow_assign(v: Vec<u8>) -> usize { let mut slot = None; { let slot = (slot = Some(&v)); let _ = slot; consume(&v); } slot.unwrap().len() }",
            "fn f_let_shadow_method_alias(v: Vec<u8>) -> usize { let mut h = Holder::new(); let r = &v; let r = h.count(r); let _ = r; consume(&v); h.len() }",
            "fn f_if_let_self_shadow_assign(v: Vec<u8>) -> usize { let mut slot = None; if let slot = (slot = Some(&v)) { let _ = slot; consume(&v); } slot.unwrap().len() }",
            "fn f_else_let_assign(v: Vec<u8>) -> usize { let mut slot = None; if let () = (slot = Some(&v)) && false { 0 } else { consume(&v); slot.unwrap().len() } }",
            "fn f_else_outer_alias_assigned_in_cond(v: Vec<u8>) -> usize { let mut slot = None; let r = &v; if let () = (slot = Some(r)) && false { 0 } else { consume(&v); slot.unwrap().len() } }",
            "fn f_else_chained_alias_assign(v: Vec<u8>) -> usize { let mut slot = None; if let a = &v && let () = (slot = Some(a)) && false { 0 } else { consume(&v); slot.unwrap().len() } }",
            "fn f_else_chained_alias_past_v_shadow(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut slot = None; if let a = &v && let Some(v) = opt && let () = (slot = Some(a)) && false { let _ = v; 0 } else { consume(&v); slot.unwrap().len() } }",
            "fn f_else_non_let_method_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if let a = &v && h.store(a) { 0 } else { consume(&v); h.len() } }",
            "fn f_else_non_let_block_conjunct(v: Vec<u8>) -> usize { let mut slot = None; if let a = &v && { slot = Some(a); false } { 0 } else { consume(&v); slot.unwrap().len() } }",
            "fn f_else_negated_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if !h.store(&v) { 0 } else { consume(&v); h.len() } }",
            "fn f_then_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if h.store(&v) { consume(&v); } h.len() }",
            "fn f_cond_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if let a = &v && h.store(a) && let a = 0usize && !consume(&v).is_empty() { let _ = a; 0 } else { h.len() } }",
            "fn f_guard_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); match () { _ if h.store(&v) => { consume(&v); } _ => {} } h.len() }",
            "fn f_while_non_let_conjunct(opt: Option<Vec<u8>>) { while let Some(v) = opt.clone() && let mut h = Holder::new() && h.store(&v) { consume(&v); let _ = h.len(); } }",
            "fn f_or_non_let_conjunct(v: Vec<u8>, flag: bool) -> usize { let mut h = Holder::new(); if flag || h.store(&v) { consume(&v); } h.len() }",
            "fn f_not_and_non_let_conjunct(v: Vec<u8>, flag: bool) -> usize { let mut h = Holder::new(); if !(flag && h.store(&v)) { 0 } else { consume(&v); h.len() } }",
            "fn f_cmp_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if h.count(&v) > 0 { consume(&v); } h.len() }",
            "fn f_chained_method_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if h.store_opt(&v).is_some() { consume(&v); } h.len() }",
            "fn f_try_non_let_conjunct(v: Vec<u8>) -> Result<usize, ()> { let mut h = Holder::new(); if h.store_res(&v)? { consume(&v); } Ok(h.len()) }",
            "async fn f_await_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if h.store_async(&v).await { consume(&v); } h.len() }",
            "fn f_block_let_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if { let _ = h.store(&v); false } { 0 } else { consume(&v); h.len() } }",
            "fn f_block_let_local_alias_escape(v: Vec<u8>) -> usize { let mut refs = Vec::new(); if { let a = &v[..]; refs.push(a); true } { consume(&v); } refs.len() }",
            "fn f_block_let_else_escape(v: Vec<u8>, opt: Option<()>) -> usize { let mut h = Holder::new(); if 'b: { let Some(()) = opt else { h.store(&v); break 'b true; }; false } { consume(&v); } h.len() }",
            "fn f_scan_pat_expr_post_order(v: Vec<u8>) -> usize { let mut slot = None; let mut refs = Vec::new(); if let Some(b) = { let ref r = v; slot = Some(r); slot } { refs.push(b); } consume(&v); refs.len() }",
            "fn f_let_stmt_post_order(v: Vec<u8>) -> usize { let mut slot = None; let mut refs = Vec::new(); let b = { let ref r = v; slot = Some(r); slot }; refs.push(b); drop(b); consume(&v); refs.len() }",
            "fn f_nested_if_else_isolation(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); if let Some(v) = opt { h.note(&v); } else { h.store(&v); } consume(&v); h.len() }",
            "fn f_nested_match_arm_isolation(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); match opt { Some(v) => h.note(&v), None => { h.store(&v); } } consume(&v); h.len() }",
            "fn f_nested_if_cond_non_let_conjunct(v: Vec<u8>) -> usize { let mut h = Holder::new(); if { if h.store(&v) { true } else { false } } { consume(&v); } h.len() }",
            "fn f_nested_if_let_local_alias_escape(v: Vec<u8>) -> usize { let mut refs = Vec::new(); if let Some(a) = v.first() { refs.push(a); } consume(&v); refs.len() }",
            "fn f_nested_while_let_local_alias_escape(v: Vec<u8>) -> usize { let mut refs = Vec::new(); while let Some(a) = v.first() { refs.push(a); break; } consume(&v); refs.len() }",
            "fn f_nested_for_local_alias_escape(v: Vec<u8>) -> usize { let mut refs = Vec::new(); for a in v.chunks(2) { refs.push(a); } consume(&v); refs.len() }",
            "fn f_nested_match_local_alias_escape(v: Vec<u8>) -> usize { let mut refs = Vec::new(); match v.first() { Some(a) => refs.push(a), None => {} } consume(&v); refs.len() }",
            "fn f_nested_match_guard_local_alias_escape(v: Vec<u8>) -> usize { let mut h = Holder::new(); match () { _ if let a = &v && h.store(a) => {} _ => {} } consume(&v); h.len() }",
            "async fn f_awaited_async_block_escape(v: Vec<u8>) -> usize { let mut h = Holder::new(); if async { h.store(&v) }.await { consume(&v); } h.len() }",
            "fn f_higher_order_closure_escape(v: Vec<u8>, opt: Option<()>) -> usize { let mut h = Holder::new(); if opt.is_some_and(|()| h.store(&v)) { consume(&v); } h.len() }",
            "fn f_iife_closure_escape(v: Vec<u8>) -> usize { let mut h = Holder::new(); if (|| h.store(&v))() { consume(&v); } h.len() }",
            "fn f_call_arg_list_escape(v: Vec<u8>) -> usize { let mut h = Holder::new(); if check_bool(h.store(&v)) { consume(&v); } h.len() }",
            "fn f_record_field_escape(v: Vec<u8>) -> usize { let mut h = Holder::new(); let _ = Flag { ok: h.store(&v) }; consume(&v); h.len() }",
            "fn f_assign_rhs_nested_escape(v: Vec<u8>) -> usize { let mut h = Holder::new(); let mut x = false; x = h.store(&v); let _ = x; consume(&v); h.len() }",
            "fn f_post_order_lhs_index_then_rhs(v: Vec<u8>) -> usize { let mut a = Holder::new(); let mut slots: [Option<&[u8]>; 2] = [None, None]; slots[a.store_idx(&v)] = a.get(); consume(&v); slots[0].unwrap().len() }",
            "fn f_post_order_recv_index_then_arg(v: Vec<u8>) -> usize { let mut a = Holder::new(); let mut b = [Holder::new(), Holder::new()]; if b[a.store_idx(&v)].store(a.get().unwrap()) { consume(&v); } b[0].len() }",
            "fn f_post_order_call_mut_index_then_arg(v: Vec<u8>) -> usize { let mut a = Holder::new(); let mut slots = [Holder::new()]; store_into(&mut slots[a.store_idx(&v)], a.get().unwrap()); consume(&v); slots[0].len() }",
            "fn f_match_scrutinee_assign(v: Vec<u8>) -> usize { let mut slot = None; match (slot = Some(&v)) { () => { consume(&v); } } slot.unwrap().len() }",
            "fn f_match_scrutinee_shadow_assign(v: Vec<u8>) -> usize { let mut slot = None; match (slot = Some(&v)) { slot => { let _ = slot; consume(&v); } } slot.unwrap().len() }",
        ];
        for src in alias_only_unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                is_ident_unused_after("v", &site),
                "alias test must reach borrow-alias analysis rather than failing in is_ident_unused_after: {src}"
            );
            let CollectedBorrowAliases::Aliases { borrow_aliases, .. } =
                collect_live_borrow_aliases_before("v", &site)
            else {
                panic!("alias test must not fail via DepthExceeded: {src}");
            };
            assert!(
                borrow_aliases
                    .iter()
                    .any(|alias| !is_alias_unused_after(alias)),
                "expected live borrow alias (independently of RAII guards) to reject move: {src}"
            );
            assert!(
                !is_safe_to_move_after("v", &site),
                "expected expr-before-pat borrow alias to reject move: {src}"
            );
        }

        let raii_unsafe_cases = [
            "fn f_ref_raii_named(v: Vec<u8>) { let _g = &G(&v); consume(&v); }",
            "fn f_ref_raii_wildcard(v: Vec<u8>) { let _ = &G(&v); consume(&v); }",
            "fn f_ref_raii_dropped_ref(v: Vec<u8>) { let g = &G(&v); drop(g); consume(&v); }",
            "fn f_some_ref_raii(v: Vec<u8>) { let g = Some(&G(&v)); drop(g); consume(&v); }",
            "fn f_tuple_elem_ref_raii(v: Vec<u8>) { let (g,) = (&G(&v),); drop(g); consume(&v); }",
            "fn f_ref_tuple_raii(v: Vec<u8>) { let (g,) = &(G(&v),); drop(g); consume(&v); }",
            "fn f_if_let_ref_raii(v: Vec<u8>) { if let Some(_g) = &Some(G(&v)) { consume(&v); } }",
            "fn f_else_ref_raii(v: Vec<u8>) { if let Some(_g) = &Some(G(&v)) {} else { consume(&v); } }",
            "fn f_match_ref_raii(v: Vec<u8>) { match &Some(G(&v)) { Some(_g) => { consume(&v); } None => {} } }",
            "fn f_deref_ref_raii(v: Vec<u8>) { let _s = &*G(&v); consume(&v); }",
            "fn f_deref_ref_raii_dropped(v: Vec<u8>) { let s = &*G(&v); drop(s); consume(&v); }",
            "fn f_some_deref_ref_raii(v: Vec<u8>) { let s = Some(&*G(&v)); drop(s); consume(&v); }",
            "fn f_if_let_deref_ref_raii(v: Vec<u8>) { if let _s = &*G(&v) { consume(&v); } }",
            "fn f_else_deref_ref_raii(v: Vec<u8>) { if let [1] = &*G(&v) {} else { consume(&v); } }",
            "fn f_match_deref_ref_raii(v: Vec<u8>) { match &*G(&v) { _s => { consume(&v); } } }",
            "fn f_index_slice_ref_raii(v: Vec<u8>) { let _s = &G(&v)[..]; consume(&v); }",
            "fn f_index_slice_ref_raii_dropped(v: Vec<u8>) { let s = &G(&v)[..]; drop(s); consume(&v); }",
            "fn f_index_array_ref_raii(v: Vec<u8>) { let _s = &[G(&v)][0]; consume(&v); }",
            "fn f_field_tuple_ref_raii(v: Vec<u8>) { let _s = &(G(&v),).0; consume(&v); }",
            "fn f_field_tuple_ref_raii_dropped(v: Vec<u8>) { let s = &(G(&v),).0; drop(s); consume(&v); }",
            "fn f_field_guard_ref_raii(v: Vec<u8>) { let _s = &G(&v).0; consume(&v); }",
            "fn f_field_tuple_owned_raii(v: Vec<u8>) { let _g = (G(&v),).0; consume(&v); }",
            "fn f_cast_dyn_ref_raii(v: Vec<u8>) { let _s = &G(&v) as &dyn core::fmt::Debug; consume(&v); }",
            "fn f_cast_ptr_ref_raii(v: Vec<u8>) { let _s = &G(&v) as *const G<'_>; consume(&v); }",
            "fn f_cast_ptr_ref_raii_dropped(v: Vec<u8>) { let s = &G(&v) as *const G<'_>; drop(s); consume(&v); }",
        ];
        for src in raii_unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                is_ident_unused_after("v", &site),
                "RAII test must pass is_ident_unused_after: {src}"
            );
            assert!(
                !is_safe_to_move_after("v", &site),
                "expected ref-extended or projected RAII temporary to reject move: {src}"
            );
        }

        let safe_cases = [
            "fn f_wildcard_raii_dropped_at_semi(v: Vec<u8>) { let _ = G(&v); consume(&v); }",
            "fn f_named_raii_dropped(v: Vec<u8>) { let g = G(&v); drop(g); consume(&v); }",
            "fn f_named_raii_slice_arg_dropped(v: Vec<u8>) { let g = G(&v[..]); drop(g); consume(&v); }",
            "fn f_unused_plain_ref(v: Vec<u8>) { let _r = &v; consume(&v); }",
            "fn f_unused_index_ref(v: Vec<u8>) { let _r = &v[..]; consume(&v); }",
            "fn f_unused_deref_ref(v: Vec<u8>) { let _r = &*v; consume(&v); }",
            "fn f_unused_field_ref(v: (Vec<u8>,)) { let _r = &v.0; consume(&v); }",
            "fn f_unused_cast_ref(v: Vec<u8>) { let _r = &v as &[u8]; consume(&v); }",
            "fn f_unused_not_prefix(v: Vec<u8>) { let _b = !(&v).is_empty(); consume(&v); }",
            "fn f_cond_shadow_else_outer_v(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { if let Some(v) = opt && !consume(&v).is_empty() { 0 } else { v.len() } }",
            "fn f_let_shadow_v_borrows_outer(v: Vec<u8>) -> usize { let mut slot = None; let v = { slot = Some(&v); Vec::new() }; consume(&v); slot.unwrap().len() }",
            "fn f_else_does_not_leak_cond_binding(v: Vec<u8>) { if let r = &v { let _ = r; } else { consume(&v); } }",
            "fn f_else_does_not_pollute_outer_same_name(v: Vec<u8>) -> usize { let r = 0usize; if let r = &v { let _ = r; } else { consume(&v); } r }",
            "fn f_else_cond_bound_assign_does_not_pollute_outer(v: Vec<u8>) -> usize { let r = 0usize; if let mut r = None && let () = (r = Some(&v)) && false { let _ = r; 0 } else { consume(&v); r } }",
            "fn f_else_cond_shadow_clears_outer_alias_in_cond(v: Vec<u8>) -> usize { let mut slot = None; let r = &v; if let r = 0usize && let () = (slot = Some(r)) && false { 0 } else { consume(&v); slot.unwrap() } }",
            "fn f_else_shadowed_v_note_does_not_alias_outer_v(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); if let Some(v) = opt && let () = (h.note(&v)) && false { 0 } else { consume(&v); h.len() } }",
            "fn f_nested_block_shadows_v_in_cond(v: Vec<u8>) -> usize { let mut h = Holder::new(); if { let v = Vec::new(); h.note(&v); false } { 0 } else { consume(&v); h.len() } }",
            "fn f_nested_if_let_shadows_v(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); if let Some(v) = opt { h.note(&v); } consume(&v); h.len() }",
            "fn f_nested_if_let_chain_shadows_v(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); if let Some(v) = opt && h.note_bool(&v) { h.note(&v); } consume(&v); h.len() }",
            "fn f_nested_while_let_shadows_v(v: Vec<u8>, mut opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); while let Some(v) = opt.take() { h.note(&v); } consume(&v); h.len() }",
            "fn f_nested_for_shadows_v(v: Vec<u8>, items: Vec<Vec<u8>>) -> usize { let mut h = Holder::new(); for v in items { h.note(&v); } consume(&v); h.len() }",
            "fn f_nested_match_shadows_v(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); match opt { Some(v) => h.note(&v), None => {} } consume(&v); h.len() }",
            "fn f_closure_param_shadows_v(v: Vec<u8>, opt: Option<Vec<u8>>) -> usize { let mut h = Holder::new(); if opt.is_some_and(|v| h.note_bool(&v)) { consume(&v); } h.len() }",
            "fn f_const_block_barrier(v: Vec<u8>) -> usize { let h = Holder::new(); let _ = const { struct H; impl H { const fn store(&self, _: &[u8]) {} } const h: H = H; const v: [u8; 0] = []; h.store(&v); }; consume(&v); h.len() }",
        ];
        for src in safe_cases {
            let site = find_consume_call(src);
            assert!(
                is_safe_to_move_after("v", &site),
                "expected safe move precision control to allow move: {src}"
            );
        }

        let make_deep = |leaf: &str| {
            let mut out = String::new();
            let depth = MAX_ALIAS_EXPR_DEPTH + 20;
            for _ in 0..depth {
                out.push_str("{ ");
            }
            out.push_str(leaf);
            for _ in 0..depth {
                out.push_str(" }");
            }
            out
        };
        let deep_unit = make_deep("()");
        let deep_false = make_deep("false");
        for template in [
            format!("fn f_deep_let(v: Vec<u8>) {{ let () = {deep_unit}; consume(&v); }}"),
            format!(
                "fn f_deep_let_else(v: Vec<u8>, opt: Option<()>) {{ if 'b: {{ let Some(()) = opt else {{ {deep_unit}; break 'b true; }}; false }} {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_then_sticky(v: Vec<u8>) {{ if let () = {deep_unit} && true {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_non_let_then_sticky(v: Vec<u8>) {{ if {deep_false} && true {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_cond(v: Vec<u8>) {{ if let () = {deep_unit} && !consume(&v).is_empty() {{}} }}"
            ),
            format!(
                "fn f_deep_else(v: Vec<u8>) {{ if let () = {deep_unit} && false {{}} else {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_non_let_else(v: Vec<u8>) {{ if {deep_false} {{}} else {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_or_else(v: Vec<u8>) {{ if false || {deep_false} {{}} else {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_not_and_else(v: Vec<u8>) {{ if !(true && {deep_false}) {{}} else {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_while(opt: Option<Vec<u8>>) {{ while let Some(v) = opt.clone() && let () = {deep_unit} {{ consume(&v); }} }}"
            ),
            format!(
                "fn f_deep_match(v: Vec<u8>) {{ match {deep_unit} {{ () => {{ consume(&v); }} }} }}"
            ),
            format!(
                "fn f_deep_guard(v: Vec<u8>) {{ match () {{ _ if let () = {deep_unit} => {{ consume(&v); }} _ => {{}} }} }}"
            ),
        ] {
            let site = find_consume_call(&template);
            assert!(
                is_ident_unused_after("v", &site),
                "deep scrutinee test must pass is_ident_unused_after"
            );
            assert!(
                matches!(
                    collect_live_borrow_aliases_before("v", &site),
                    CollectedBorrowAliases::DepthExceeded
                ),
                "deep scrutinee must fail closed specifically via DepthExceeded"
            );
            assert!(
                !is_safe_to_move_after("v", &site),
                "deep scrutinee exceeding MAX_ALIAS_EXPR_DEPTH must fail closed"
            );
        }
    }

    #[test]
    fn move_liveness_tracks_prior_match_guards_side_effect_raii_macros_and_borrowing_methods() {
        let unsafe_cases = [
            (
                "prior_match_arm_guard_store",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h = Holder::new();
    match () {
        () if h.store_false(&v) => (String::new(), 0),
        () => {
            let s = consume(&v);
            (s, h.len())
        }
    }
}
"#,
            ),
            (
                "raii_guard_assigned_via_stmt",
                r#"
fn f(v: Vec<u8>) -> String {
    let _g;
    _g = Guard(&v);
    consume(&v)
}
"#,
            ),
            (
                "raii_guard_pushed_into_vec",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut guards = Vec::new();
    guards.push(Guard(&v));
    consume(&v)
}
"#,
            ),
            (
                "raii_guard_pushed_in_nested_block",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut guards = Vec::new();
    {
        guards.push(Guard(&v));
    }
    consume(&v)
}
"#,
            ),
            (
                "raii_guard_from_loop_break",
                r#"
fn f(v: Vec<u8>) -> String {
    let _g = loop { break Guard(&v); };
    consume(&v)
}
"#,
            ),
            (
                "raii_guard_in_range_expr",
                r#"
fn f(v: Vec<u8>) -> String {
    let _r = ..Guard(&v);
    consume(&v)
}
"#,
            ),
            (
                "vec_macro_borrow_alias",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let refs = vec![&v];
    let s = consume(&v);
    (s, refs.len())
}
"#,
            ),
            (
                "assert_macro_side_effect_store",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h = Holder::new();
    assert!(h.store(&v));
    let s = consume(&v);
    (s, h.len())
}
"#,
            ),
            (
                "unknown_stmt_macro_mentioning_v",
                r#"
fn f(v: Vec<u8>) -> String {
    stash_macro!(v);
    consume(&v)
}
"#,
            ),
            (
                "slice_split_once_and_split_first_chunk_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let chunk = v.split_first_chunk::<4>();
    let s = consume(&v);
    (s, chunk.map_or(0, |(c, _)| c.len()))
}
"#,
            ),
            (
                "rust_1_101_slice_split_once_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let parts = v.split_once(|&b| b == b':');
    let s = consume(&v);
    (s, parts.map_or(0, |(a, _)| a.len()))
}
"#,
            ),
            (
                "format_args_borrows_v_inline",
                r#"
fn f(v: Vec<u8>) -> String {
    let args = format_args!("{v:?}");
    let s = consume(&v);
    let _ = args.to_string();
    s
}
"#,
            ),
            (
                "format_args_borrows_v_positional",
                r#"
fn f(v: Vec<u8>) -> String {
    let args = format_args!("{:?}", v);
    let s = consume(&v);
    let _ = args.to_string();
    s
}
"#,
            ),
            (
                "matches_guard_stores_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h = Vec::new();
    let _ = matches!(0, _ if { h.push(&v); true });
    let s = consume(&v);
    (s, h.len())
}
"#,
            ),
            (
                "matches_pat_and_guard_stores_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h = Vec::new();
    let _ = matches!(&v, x if { h.push(x); true });
    let s = consume(&v);
    (s, h.len())
}
"#,
            ),
            (
                "qualified_user_format_macro_borrows",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let r = my_mod::format!(v);
    let s = consume(&v);
    (s, r.len())
}
"#,
            ),
            (
                "qualified_user_assert_macro_side_effect",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h = Vec::new();
    my_mod::assert!(h, v);
    let s = consume(&v);
    (s, h.len())
}
"#,
            ),
            (
                "moved_local_raii_guard_pushed_into_outer_vec",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut guards = Vec::new();
    {
        let g = Guard(&v);
        guards.push(g);
    }
    consume(&v)
}
"#,
            ),
            (
                "field_assignment_into_drop_holder",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut h = Holder(&[]);
    h.0 = &v;
    consume(&v)
}
"#,
            ),
            (
                "method_store_into_drop_holder",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut h = Holder::new();
    h.store(&v);
    consume(&v)
}
"#,
            ),
            (
                "mut_ref_helper_store_into_drop_holder",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut h = Holder::new();
    store_into(&mut h, &v);
    consume(&v)
}
"#,
            ),
            (
                "option_ref_to_owned_preserves_inner_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let r = Some(&v);
    let r2 = r.to_owned();
    let s = consume(&v);
    (s, r2.unwrap().len())
}
"#,
            ),
            (
                "slice_of_refs_to_vec_preserves_inner_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let refs = [&v[..]];
    let refs2 = refs.to_vec();
    let s = consume(&v);
    (s, refs2[0].len())
}
"#,
            ),
            (
                "cow_slice_of_refs_into_owned_preserves_inner_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let c = std::borrow::Cow::Borrowed(&[&v[..]][..]);
    let refs2 = c.into_owned();
    let s = consume(&v);
    (s, refs2[0].len())
}
"#,
            ),
            (
                "deref_box_borrow_assignment",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut slot: Box<&[u8]> = Box::new(&[]);
    *slot = &v;
    let s = consume(&v);
    (s, slot.len())
}
"#,
            ),
            (
                "deref_drop_holder_assignment",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut b = Box::new(Holder(&[]));
    *b = Holder(&v);
    consume(&v)
}
"#,
            ),
            (
                "deref_mut_receiver_push",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    let p = &mut holder;
    (*p).push(&v);
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "mem_swap_two_mut_refs_transfers_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h: &[u8] = &[];
    let mut r: &[u8] = &v;
    std::mem::swap(&mut h, &mut r);
    let s = consume(&v);
    (s, h.len())
}
"#,
            ),
            (
                "nested_block_local_mut_ref_pushes_into_outer_holder",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    {
        let p = &mut holder;
        p.push(&v);
    }
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "nested_block_deref_box_mut_ref_pushes_into_outer_holder",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    let pp = Box::new(&mut holder);
    {
        let p = *pp;
        p.push(&v);
    }
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "nested_block_mutex_guard_pushes_into_outer_holder",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let holder = std::sync::Mutex::new(Vec::new());
    {
        let mut g = holder.lock().unwrap();
        g.push(&v);
    }
    let s = consume(&v);
    (s, holder.lock().unwrap().len())
}
"#,
            ),
            (
                "if_let_option_take_mut_ref_pushes_into_outer_holder",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    let mut opt = Some(&mut holder);
    if let Some(p) = opt.take() {
        p.push(&v);
    }
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "nested_block_shared_cell_ref_sets_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let slot = std::cell::Cell::new(&[][..]);
    {
        let p = &slot;
        p.set(&v);
    }
    let s = consume(&v);
    (s, slot.get().len())
}
"#,
            ),
            (
                "nested_block_deferred_assign_mut_ref_pushes_into_outer_holder",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    {
        let p;
        p = &mut holder;
        p.push(&v);
    }
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "closure_param_mut_ref_pushes_into_outer_holder",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holders = vec![Vec::new()];
    holders.iter_mut().for_each(|p| p.push(&v));
    let s = consume(&v);
    (s, holders[0].len())
}
"#,
            ),
            (
                "method_call_mut_arg_stores_borrow_on_temp_receiver",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h = Vec::new();
    Helper::new().store(&mut h, &v);
    let s = consume(&v);
    (s, h.len())
}
"#,
            ),
            (
                "single_arg_borrowing_closure_mut_arg_stores_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut h = Vec::new();
    let stash = |dst: &mut Vec<&[u8]>| dst.push(&v);
    stash(&mut h);
    let s = consume(&v);
    (s, h.len())
}
"#,
            ),
            (
                "method_chain_mutex_lock_push_stores_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let holder = std::sync::Mutex::new(Vec::new());
    holder.lock().unwrap().push(&v);
    let s = consume(&v);
    (s, holder.lock().unwrap().len())
}
"#,
            ),
            (
                "deref_refcell_borrow_mut_assignment",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let slot = std::cell::RefCell::new(&[][..]);
    *slot.borrow_mut() = &v;
    let s = consume(&v);
    (s, slot.borrow().len())
}
"#,
            ),
            (
                "mem_swap_deref_refcell_borrow_mut",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let slot = std::cell::RefCell::new(&[][..]);
    let mut r: &[u8] = &v;
    std::mem::swap(&mut *slot.borrow_mut(), &mut r);
    let s = consume(&v);
    (s, slot.borrow().len())
}
"#,
            ),
            (
                "nested_mut_ref_in_option_arg",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    store_opt(Some(&mut holder), &v);
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "for_loop_over_vec_macro_mut_handles",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    for p in vec![&mut holder] {
        p.push(&v);
    }
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "scoped_handles_vec_push_mut_holder",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    {
        let mut handles = Vec::new();
        handles.push(&mut holder);
        handles[0].push(&v);
    }
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "scoped_loop_back_edge_handle_transfer",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let holder = std::cell::Cell::new(&[][..]);
    {
        let d1 = std::cell::Cell::new(&[][..]);
        let d2 = std::cell::Cell::new(&[][..]);
        let mut p = &d1;
        let mut q = &d2;
        for _ in 0..2 {
            p = q;
            q = &holder;
        }
        p.set(&v);
    }
    let s = consume(&v);
    (s, holder.get().len())
}
"#,
            ),
            (
                "scoped_inner_shadowing_handle_transfer",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    {
        let mut dummy = Vec::new();
        let mut p = &mut dummy;
        {
            let dummy = &mut holder;
            p = dummy;
        }
        p.push(&v);
    }
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "cell_set_ufcs_shared_ref_stores_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let slot = std::cell::Cell::new(&[][..]);
    std::cell::Cell::set(&slot, &v);
    let s = consume(&v);
    (s, slot.get().len())
}
"#,
            ),
            (
                "vec_push_ufcs_prebound_mut_handle_stores_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    let dst = &mut holder;
    Vec::push(dst, &v);
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "composite_tuple_arg_mut_ref_and_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    store_pair((&mut holder, &v));
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "local_closure_capturing_outer_holder_called_with_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Vec::new();
    let mut stash = |x| holder.push(x);
    stash(&v);
    let s = consume(&v);
    (s, holder.len())
}
"#,
            ),
            (
                "uppercase_local_closure_smuggles_outer_cell_into_scoped_block",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let holder = std::cell::Cell::new(&[][..]);
    let r = &holder;
    let Get = || r;
    {
        let p = Get();
        p.set(&v);
    }
    let s = consume(&v);
    (s, holder.get().len())
}
"#,
            ),
            (
                "compound_add_assign_stores_borrow",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let mut holder = Collector(Vec::new());
    holder += &v;
    let s = consume(&v);
    (s, holder.0.len())
}
"#,
            ),
        ];
        for (name, src) in unsafe_cases {
            let site = find_consume_call(src);
            assert!(
                !is_safe_to_move_after("v", &site),
                "case `{name}` must reject moving `v`"
            );
        }

        let safe_cases = [
            (
                "local_block_raii_vec_drops_before_move",
                r#"
fn f(v: Vec<u8>) -> String {
    {
        let mut local_guards = Vec::new();
        let g = Guard(&v);
        local_guards.push(g);
    }
    consume(&v)
}
"#,
            ),
            (
                "assert_read_only_len_before_move",
                r#"
fn f(v: Vec<u8>) -> String {
    assert!(!v.is_empty());
    assert_eq!(&v, b"hi");
    consume(&v)
}
"#,
            ),
            (
                "format_named_arg_colliding_with_outer_var_before_move",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let x = 1usize;
    let _msg = format!("{x:?}", x = &v);
    let s = consume(&v);
    (s, x)
}
"#,
            ),
            (
                "matches_without_guard_side_effects_before_move",
                r#"
fn f(v: Vec<u8>) -> String {
    if matches!(v.len(), 0 | 1) {
        return String::new();
    }
    consume(&v)
}
"#,
            ),
            (
                "non_borrowing_len_alias_before_move",
                r#"
fn f(v: Vec<u8>) -> (String, usize) {
    let n = v.len();
    let s = consume(&v);
    (s, n)
}
"#,
            ),
            (
                "dead_slice_writer_before_move",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut dst = Vec::new();
    dst.extend_from_slice(&v);
    consume(&v)
}
"#,
            ),
            (
                "mut_ref_to_dead_borrow_alias_with_non_borrowing_other_arg",
                r#"
fn f(v: Vec<u8>) -> String {
    let mut r: &[u8] = &v;
    advance(&mut r, 1);
    consume(&v)
}
"#,
            ),
        ];
        for (name, src) in safe_cases {
            let site = find_consume_call(src);
            assert!(
                is_safe_to_move_after("v", &site),
                "case `{name}` must remain safe to move `v`"
            );
        }
    }
}
