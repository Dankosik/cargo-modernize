//! Shared AST, scope, import, and reusable rule-pattern helpers across Rust CST domains.

use super::ctx::RuleCtx;
use crate::preds::{Tri, extract_binding_ident_str, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasLoopBody, HasName};
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast, ast_utils, strip_plain_parens,
    strip_raw_ident,
};

const MAX_USE_TREE_DEPTH: usize = 32;

/// Returns `true` when `n` is an `IF_EXPR` standing directly as the `else if` branch of an outer
/// `IF_EXPR`. Replacing such a branch with a bare non-`if` expression produces syntactically invalid
/// Rust (`if a { ... } else expr`).
pub(crate) fn is_else_if_branch(n: &SyntaxNode) -> bool {
    n.parent().and_then(ast::IfExpr::cast).is_some_and(|outer| {
        matches!(
            outer.else_branch(),
            Some(ast::ElseBranch::IfExpr(ref inner)) if inner.syntax() == n
        )
    })
}

/// Returns `true` when `n` stands directly as the body expression of a comma-less non-final
/// `match` arm. Replacing a block-like expression (`if` / `match`) in that slot with a bare
/// expression produces syntactically invalid Rust without a separating comma before the next arm.
pub(crate) fn is_commaless_non_final_match_arm(n: &SyntaxNode) -> bool {
    n.parent().and_then(ast::MatchArm::cast).is_some_and(|arm| {
        arm.expr().is_some_and(|e| e.syntax() == n)
            && arm.comma_token().is_none()
            && arm
                .syntax()
                .next_sibling()
                .is_some_and(|s| s.kind() == SyntaxKind::MATCH_ARM)
    })
}

/// Returns `true` when `expr_node` (peeling outer parentheses) is the initializer or body of a
/// `static`, `const`, or `let` binding whose explicit type annotation mentions a `PathType`
/// resolving to one of `targets` (so the `PATH_TYPE` pass already emits a finding).
pub(crate) fn parent_binding_ty_mentions_external_dep(
    expr_node: &SyntaxNode,
    targets: &[&str],
    ctx: &RuleCtx<'_>,
) -> bool {
    let mut cur = expr_node.clone();
    while let Some(parent) = cur.parent() {
        if parent.kind() == SyntaxKind::PAREN_EXPR {
            cur = parent;
            continue;
        }
        let ty = if let Some(st) = ast::Static::cast(parent.clone()) {
            st.body()
                .filter(|b| b.syntax() == &cur)
                .and_then(|_| st.ty())
        } else if let Some(c) = ast::Const::cast(parent.clone()) {
            c.body().filter(|b| b.syntax() == &cur).and_then(|_| c.ty())
        } else if let Some(ls) = ast::LetStmt::cast(parent) {
            ls.initializer()
                .filter(|init| init.syntax() == &cur)
                .and_then(|_| ls.ty())
        } else {
            return false;
        };
        let Some(ty) = ty else {
            return false;
        };
        return ty.syntax().descendants().any(|desc| {
            ast::PathType::cast(desc)
                .and_then(|pt| pt.path())
                .is_some_and(|p| ctx.resolves_to_external_dep(p.syntax(), targets) != Tri::No)
        });
    }
    false
}

/// Returns `true` when `pat` binds `ident` as an identifier pattern anywhere within it.
#[inline]
pub(crate) fn pat_introduces_ident(pat: &SyntaxNode, ident: &str) -> bool {
    crate::syntax_adapter::pat_green_introduces_ident(pat, ident)
}

/// Returns `true` when `ident` is introduced as a local value binding (`let`, function/closure
/// parameter, `for`, `match` arm, or `if let`/`while let` pattern) enclosing `at_node`.
pub(crate) fn is_bound_as_local_value(ident: &str, at_node: &SyntaxNode) -> bool {
    let site_start = at_node.text_range().start();
    let mut cur = at_node.clone();
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            SyntaxKind::STMT_LIST => {
                let limit = cur.text_range().start().min(site_start);
                for stmt in parent.children() {
                    if stmt.text_range().start() >= limit {
                        break;
                    }
                    if let Some(ls) = ast::LetStmt::cast(stmt)
                        && ls
                            .pat()
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    {
                        return true;
                    }
                }
            }
            SyntaxKind::FN => {
                if let Some(func) = ast::Fn::cast(parent.clone())
                    && let Some(pl) = func.param_list()
                    && pl.params().any(|p| {
                        p.pat()
                            .is_some_and(|pat| pat_introduces_ident(pat.syntax(), ident))
                    })
                {
                    return true;
                }
                break;
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(parent.clone())
                    && let Some(pl) = cl.param_list()
                    && pl.params().any(|p| {
                        p.pat()
                            .is_some_and(|pat| pat_introduces_ident(pat.syntax(), ident))
                    })
                {
                    return true;
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(parent.clone())
                    && fe.loop_body().is_some_and(|b| b.syntax() == &cur)
                    && fe
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                {
                    return true;
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(parent.clone())
                    && ma
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    && ma.pat().is_none_or(|p| p.syntax() != &cur)
                {
                    return true;
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(parent.clone())
                    && ie.then_branch().is_some_and(|b| b.syntax() == &cur)
                    && let Some(cond) = ie.condition()
                    && cond.syntax().descendants().any(|d| {
                        ast::LetExpr::cast(d)
                            .and_then(|le| le.pat())
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    })
                {
                    return true;
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(parent.clone())
                    && we.loop_body().is_some_and(|b| b.syntax() == &cur)
                    && let Some(cond) = we.condition()
                    && cond.syntax().descendants().any(|d| {
                        ast::LetExpr::cast(d)
                            .and_then(|le| le.pat())
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    })
                {
                    return true;
                }
            }
            SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE | SyntaxKind::ITEM_LIST => break,
            _ => {}
        }
        cur = parent;
    }
    false
}

/// Finds the nearest enclosing `STMT_LIST` / `ITEM_LIST` / `SOURCE_FILE` containing a `use` item
/// that binds `ident`.
pub(crate) fn find_import_scope_root(site: &SyntaxNode, ident: &str) -> Option<SyntaxNode> {
    site.ancestors().find(|anc| {
        matches!(
            anc.kind(),
            SyntaxKind::STMT_LIST | SyntaxKind::ITEM_LIST | SyntaxKind::SOURCE_FILE
        ) && anc.children().any(|c| {
            ast::Use::cast(c)
                .and_then(|u| u.use_tree())
                .is_some_and(|ut| use_tree_binds_ident(&ut, None, ident, 0))
        })
    })
}

pub(crate) fn import_may_become_unused_in_scope(
    scope_root: &SyntaxNode,
    ident: &str,
    excluded_ranges: &[TextRange],
    require_path_qualifier: bool,
    ignore_token: impl Fn(&SyntaxToken) -> bool,
) -> bool {
    for el in scope_root.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        if tok.kind() != SyntaxKind::IDENT || strip_raw_ident(tok.text()) != ident {
            continue;
        }
        let tr = tok.text_range();
        if excluded_ranges
            .iter()
            .any(|ex| tr.start() >= ex.start() && tr.end() <= ex.end())
        {
            continue;
        }
        if tok.parent_ancestors().any(|a| a.kind() == SyntaxKind::USE) {
            continue;
        }
        if token_under_nested_mod_or_cfg(&tok, scope_root) {
            continue;
        }
        let Some(nr) = tok.parent().filter(|p| p.kind() == SyntaxKind::NAME_REF) else {
            if !tok
                .parent_ancestors()
                .any(|a| a.kind() == SyntaxKind::TOKEN_TREE)
            {
                continue;
            }
            if tok
                .prev_token()
                .is_some_and(|pt| pt.kind() == SyntaxKind::COLON2)
            {
                continue;
            }
            if require_path_qualifier {
                let followed_by_cc = tok
                    .next_token()
                    .is_some_and(|nt| nt.kind() == SyntaxKind::COLON2);
                if !followed_by_cc {
                    continue;
                }
            }
            if ignore_token(&tok) {
                continue;
            }
            return false;
        };
        if let Some(gp) = nr.parent() {
            if matches!(
                gp.kind(),
                SyntaxKind::FIELD_EXPR | SyntaxKind::METHOD_CALL_EXPR
            ) {
                continue;
            }
            if gp.kind() == SyntaxKind::PATH_SEGMENT
                && gp
                    .parent()
                    .and_then(ast::Path::cast)
                    .is_some_and(|p| p.qualifier().is_some())
            {
                continue;
            }
            if require_path_qualifier {
                let is_path_qual = gp.kind() == SyntaxKind::PATH_SEGMENT
                    && gp
                        .parent()
                        .filter(|p| p.kind() == SyntaxKind::PATH)
                        .and_then(|p| p.parent())
                        .is_some_and(|outer| outer.kind() == SyntaxKind::PATH);
                if !is_path_qual {
                    continue;
                }
            }
        }
        if ignore_token(&tok) {
            continue;
        }
        return false;
    }
    true
}

fn token_under_nested_mod_or_cfg(tok: &SyntaxToken, scope_root: &SyntaxNode) -> bool {
    for anc in tok.parent_ancestors() {
        if &anc == scope_root {
            break;
        }
        if anc.kind() == SyntaxKind::MODULE {
            return true;
        }
        let has_conditional_cfg =
            anc.children()
                .filter(|c| c.kind() == SyntaxKind::ATTR)
                .any(|attr| {
                    let compact = crate::context::compact_attr_tokens(&attr);
                    if let Some(inner) = compact
                        .strip_prefix("#[cfg(")
                        .or_else(|| compact.strip_prefix("#![cfg("))
                        .and_then(|s| s.strip_suffix(")]"))
                    {
                        !matches!(inner.trim(), "all()" | "true")
                    } else {
                        compact.starts_with("#[rustversion::")
                            || compact.starts_with("#![rustversion::")
                    }
                });
        if has_conditional_cfg {
            return true;
        }
    }
    false
}

fn use_tree_binds_ident(
    ut: &ast::UseTree,
    parent_last_seg: Option<&str>,
    ident: &str,
    depth: usize,
) -> bool {
    if depth >= MAX_USE_TREE_DEPTH {
        return false;
    }
    let cur_last_owned: Option<String> = ut.path().and_then(|p| {
        let seg = p.segment()?;
        if seg.self_token().is_some() {
            return parent_last_seg.map(str::to_string);
        }
        seg.name_ref()
            .and_then(|nr| nr.ident_token())
            .map(|t| strip_raw_ident(t.text()).to_string())
    });
    let cur_last = cur_last_owned.as_deref().or(parent_last_seg);
    if let Some(list) = ut.use_tree_list() {
        return list
            .use_trees()
            .any(|sub| use_tree_binds_ident(&sub, cur_last, ident, depth + 1));
    }
    if ut.star_token().is_some() {
        return false;
    }
    if let Some(rename) = ut.rename() {
        return rename
            .name()
            .and_then(|n| n.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == ident);
    }
    cur_last == Some(ident)
}

/// Structural classification of a top-level `USE_TREE` matching one of `source_prefixes` and `target_items`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UseTreeMatch {
    SingleItem {
        prefix_node: SyntaxNode,
        prefix_range: TextRange,
        leaf_item: String,
    },
    AllMatchingList {
        prefix_node: SyntaxNode,
        prefix_range: TextRange,
    },
    PartialMatchingList {
        prefix_node: SyntaxNode,
    },
    Glob {
        prefix_node: SyntaxNode,
        prefix_range: TextRange,
    },
}

/// Pure structural classifier for top-level `use <prefix>::<item>`, `use <prefix>::{...}`, and
/// `use <prefix>::*` items used by external-crate and stdlib-reexport migration rules.
pub(crate) fn classify_top_level_use_tree(
    node: &SyntaxNode,
    source_prefixes: &[&[&str]],
    target_items: &[&str],
) -> Option<UseTreeMatch> {
    if node
        .ancestors()
        .skip(1)
        .any(|a| a.kind() == SyntaxKind::USE_TREE)
    {
        return None;
    }
    classify_use_tree_inner(node, source_prefixes, target_items)
}

fn classify_use_tree_inner(
    node: &SyntaxNode,
    source_prefixes: &[&[&str]],
    target_items: &[&str],
) -> Option<UseTreeMatch> {
    let ut = ast::UseTree::cast(node.clone())?;
    let path = ut.path()?;
    let (_leading, segs) = extract_path_segments(path.syntax())?;

    for &prefix in source_prefixes {
        if segs.len() == prefix.len() + 1
            && segs
                .iter()
                .zip(prefix.iter())
                .all(|(actual, expected)| actual == expected)
        {
            if ut.use_tree_list().is_some() || ut.star_token().is_some() {
                continue;
            }
            let leaf = &segs[prefix.len()];
            if !target_items.contains(&leaf.as_str()) {
                continue;
            }
            let qual = path.qualifier()?;
            return Some(UseTreeMatch::SingleItem {
                prefix_node: qual.syntax().clone(),
                prefix_range: qual.syntax().text_range(),
                leaf_item: leaf.clone(),
            });
        }

        if segs.len() == prefix.len()
            && segs
                .iter()
                .zip(prefix.iter())
                .all(|(actual, expected)| actual == expected)
        {
            if let Some(list) = ut.use_tree_list() {
                let mut saw_any = false;
                let mut has_match = false;
                let mut all_match = true;
                for sub in list.use_trees() {
                    saw_any = true;
                    let is_target = sub.use_tree_list().is_none()
                        && sub.star_token().is_none()
                        && sub
                            .path()
                            .and_then(|sp| extract_path_segments(sp.syntax()))
                            .is_some_and(|(lc, s)| {
                                !lc && s.len() == 1 && target_items.contains(&s[0].as_str())
                            });
                    if is_target {
                        has_match = true;
                    } else {
                        all_match = false;
                    }
                }
                if saw_any && all_match {
                    return Some(UseTreeMatch::AllMatchingList {
                        prefix_node: path.syntax().clone(),
                        prefix_range: path.syntax().text_range(),
                    });
                }
                if has_match {
                    return Some(UseTreeMatch::PartialMatchingList {
                        prefix_node: path.syntax().clone(),
                    });
                }
                return None;
            }
            if ut.star_token().is_some() {
                return Some(UseTreeMatch::Glob {
                    prefix_node: path.syntax().clone(),
                    prefix_range: path.syntax().text_range(),
                });
            }
        }
    }
    None
}

struct AdaptedMutRefPred {
    rendered: String,
    may_change_ref_dispatch: bool,
}

fn adapt_ref_pred_for_mut_ref(pred: &SyntaxNode) -> Option<AdaptedMutRefPred> {
    let p = strip_plain_parens(pred);
    if let Some(cl) = ast::ClosureExpr::cast(p.clone()) {
        let param_list = cl.param_list()?;
        let mut params = param_list.params();
        let only = params.next()?;
        if params.next().is_some() {
            return None;
        }
        let pat = only.pat()?;
        if matches!(pat, ast::Pat::RefPat(_)) {
            return None;
        }
        let explicit_mut_ty = if let Some(ty) = only.ty() {
            let ty_txt: String = ty
                .syntax()
                .text()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if !ty_txt.starts_with("&mut") {
                return None;
            }
            true
        } else {
            false
        };
        let may_change_ref_dispatch = if explicit_mut_ty {
            false
        } else if let Some(param_name) = extract_binding_ident_str(pat.syntax())
            && let Some(body) = cl.body()
        {
            closure_param_may_change_ref_dispatch(body.syntax(), &param_name)
        } else {
            false
        };
        return Some(AdaptedMutRefPred {
            rendered: pred.text().to_string(),
            may_change_ref_dispatch,
        });
    }
    if p.kind() == SyntaxKind::PATH_EXPR {
        let param = ["x", "v", "item"]
            .into_iter()
            .find(|&cand| !ast_utils::mentions_ident(&p, cand))?;
        return Some(AdaptedMutRefPred {
            rendered: format!("|{param}| {}(&*{param})", p.text()),
            may_change_ref_dispatch: false,
        });
    }
    None
}

fn closure_param_may_change_ref_dispatch(body: &SyntaxNode, param_name: &str) -> bool {
    for desc in body.descendants() {
        if desc.kind() != SyntaxKind::PATH_EXPR {
            continue;
        }
        if !ast_utils::path_eq_segments(&desc, &[param_name]) {
            continue;
        }
        let mut node = desc;
        while let Some(par) = node.parent() {
            if par.kind() == SyntaxKind::PAREN_EXPR {
                node = par;
            } else {
                break;
            }
        }
        let Some(parent) = node.parent() else {
            return true;
        };
        let safe_deref = parent.kind() == SyntaxKind::PREFIX_EXPR
            && parent
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::STAR);
        let safe_field = parent.kind() == SyntaxKind::FIELD_EXPR
            && parent
                .children()
                .find(|c| c.kind() != SyntaxKind::ATTR)
                .as_ref()
                == Some(&node);
        let safe_index = parent.kind() == SyntaxKind::INDEX_EXPR
            && parent
                .children()
                .find(|c| ast::Expr::can_cast(c.kind()))
                .as_ref()
                == Some(&node);
        if !(safe_deref || safe_field || safe_index) {
            return true;
        }
    }
    false
}

fn pred_captures_receiver_ident(pred: &SyntaxNode, recv: &SyntaxNode) -> bool {
    let mut cur = strip_plain_parens(recv);
    while let Some(fe) = ast::FieldExpr::cast(cur.clone()) {
        let Some(base) = fe.expr() else { break };
        cur = strip_plain_parens(base.syntax());
    }
    let Some(root_ident) = extract_binding_ident_str(&cur) else {
        return false;
    };
    let p = strip_plain_parens(pred);
    if let Some(cl) = ast::ClosureExpr::cast(p) {
        let shadowed = cl.param_list().is_some_and(|pl| {
            pl.params().any(|param| {
                param
                    .pat()
                    .is_some_and(|pat| pat_introduces_ident(pat.syntax(), &root_ident))
            })
        });
        if shadowed {
            return false;
        }
        return cl
            .body()
            .is_some_and(|b| ast_utils::mentions_ident(b.syntax(), &root_ident));
    }
    ast_utils::mentions_ident(pred, &root_ident)
}

/// Extracts `(leading_ident, require_path_qualifier)` for a non-`::`-prefixed path whose leading
/// segment is not a standard root crate (`std` / `core` / `alloc`).
pub(crate) fn removed_import_from_path(path: &SyntaxNode) -> Option<(String, bool)> {
    let (lc, segs) = extract_path_segments(path)?;
    if lc {
        return None;
    }
    let lead = segs.first()?.as_str();
    if matches!(lead, "std" | "core" | "alloc") {
        return None;
    }
    Some((lead.to_string(), segs.len() >= 2))
}

/// Returns `true` when a block-like expression (`match`/`if`) stands as a statement without a
/// trailing semicolon (`EXPR_STMT` with no `;`), so replacing it with a non-block expression
/// (`ready!(...)`, `opt.unwrap()`) must append `;` to stay syntactically valid.
pub(crate) fn expr_needs_trailing_semi(n: &SyntaxNode) -> bool {
    n.parent()
        .and_then(ast::ExprStmt::cast)
        .is_some_and(|es| es.semicolon_token().is_none())
}

/// Appends `;` and switches to `ReplacementKind::Stmts` when `needs_semi` is `true`.
pub(crate) fn with_optional_semi(expr: String, needs_semi: bool) -> (String, ReplacementKind) {
    if needs_semi {
        (format!("{expr};"), ReplacementKind::Stmts)
    } else {
        (expr, ReplacementKind::Expr)
    }
}

/// Returns `true` when `path` refers to `Option::{variant}` (`Some`/`None`, `Option::Some`/`None`,
/// or `core`/`std::option::Option::...`) without shadowing at `at_node`.
pub(crate) fn is_option_variant_path(
    path: &SyntaxNode,
    variant: &str,
    at_node: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> bool {
    if ast_utils::path_eq_segments(path, &[variant]) {
        return ctx.is_unshadowed_prelude(variant, at_node) != Tri::No;
    }
    if ast_utils::path_eq_segments(path, &["Option", variant]) {
        return ctx.is_unshadowed_prelude("Option", at_node) != Tri::No;
    }
    ast_utils::path_eq_segments(path, &["core", "option", "Option", variant])
        || ast_utils::path_eq_segments(path, &["std", "option", "Option", variant])
}

/// Syntactic check for `Option::{variant}` (`Some`/`None`, `Option::...`, `core`/`std::option::Option::...`).
pub(crate) fn is_option_variant_path_syntactic(path: &SyntaxNode, variant: &str) -> bool {
    ast_utils::path_eq_segments(path, &[variant])
        || ast_utils::path_eq_segments(path, &["Option", variant])
        || ast_utils::path_eq_segments(path, &["core", "option", "Option", variant])
        || ast_utils::path_eq_segments(path, &["std", "option", "Option", variant])
}

/// Returns `true` when `path` refers to `Result::{variant}` (`Ok`/`Err`, `Result::Ok`/`Err`, or
/// `core`/`std::result::Result::...`) without shadowing in the current lexical scope.
pub(crate) fn is_result_variant_path(path: &SyntaxNode, variant: &str, ctx: &RuleCtx<'_>) -> bool {
    if ast_utils::path_eq_segments(path, &[variant]) {
        return ctx.is_unshadowed_prelude(variant, path) != Tri::No;
    }
    if ast_utils::path_eq_segments(path, &["Result", variant]) {
        return ctx.is_unshadowed_prelude("Result", path) != Tri::No;
    }
    ast_utils::path_eq_segments(path, &["core", "result", "Result", variant])
        || ast_utils::path_eq_segments(path, &["std", "result", "Result", variant])
}

/// Lazy target module qualification strategy for `ModuleReexportMigration`.
#[derive(Clone, Copy)]
pub(crate) enum TargetPrefixMode {
    RootMod {
        core_path: &'static str,
        std_path: &'static str,
    },
    CorePrefer {
        core_path: &'static str,
        std_path: &'static str,
    },
}

impl TargetPrefixMode {
    fn resolve(self, ctx: &RuleCtx<'_>, n: &SyntaxNode) -> Option<String> {
        match self {
            Self::RootMod {
                core_path,
                std_path,
            } => crate::sugg::qualify_root_mod(ctx, n, core_path, std_path),
            Self::CorePrefer {
                core_path,
                std_path,
            } => crate::sugg::qualify_core_prefer(ctx, n, core_path, std_path),
        }
    }
}

/// Specification for migrating paths and `use` trees from a deprecated stdlib module prefix
/// (e.g. `std::os::raw` -> `core::ffi`, `std::collections::hash_map` -> `std::hash`).
pub(crate) struct ModuleReexportMigration<'a> {
    pub source_segs: [&'a str; 3],
    pub source_path: &'a str,
    pub target_prefix: TargetPrefixMode,
    pub items: &'a [&'a str],
    pub glob_downgrade_note: Option<&'static str>,
}

/// Shared detector for migrating 3-segment module paths and `use` trees (`core-ffi-c-types` and
/// `std-hash-exports`).
pub(crate) fn check_module_reexport_migration(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    spec: &ModuleReexportMigration<'_>,
) {
    let emit_migrated =
        |ctx: &mut RuleCtx<'_>, range: TextRange, source_res: Tri, target_prefix: String| {
            let eb = ctx
                .emit(range, Some(target_prefix))
                .replacement_kind(ReplacementKind::Path)
                .downgrade_on_unknown(source_res, spec.source_path);
            if source_res == Tri::Unknown {
                eb.verified_by(VerifiedBy::Build);
            }
        };

    if let Some(path) = ast::Path::cast(n.clone()) {
        if n.ancestors().any(|a| a.kind() == SyntaxKind::USE_TREE) {
            return;
        }
        let Some((_leading, segs)) = extract_path_segments(path.syntax()) else {
            return;
        };
        if let [a, b, c, item] = segs.as_slice()
            && a == spec.source_segs[0]
            && b == spec.source_segs[1]
            && c == spec.source_segs[2]
            && spec.items.contains(&item.as_str())
            && let Some(qual) = path.qualifier()
        {
            let source_res = ctx.resolves_to(qual.syntax(), &[spec.source_path]);
            if source_res == Tri::No {
                ctx.reject(n, format!("`{}` is shadowed in scope", spec.source_path));
                return;
            }
            let Some(target_prefix) = spec.target_prefix.resolve(ctx, n) else {
                return;
            };
            emit_migrated(ctx, qual.syntax().text_range(), source_res, target_prefix);
        }
        return;
    }

    let prefixes: &[&[&str]] = &[&spec.source_segs];
    let Some(matched) = classify_use_tree_inner(n, prefixes, spec.items) else {
        return;
    };
    let (prefix_node, range_opt, is_glob) = match matched {
        UseTreeMatch::SingleItem {
            prefix_node,
            prefix_range,
            ..
        }
        | UseTreeMatch::AllMatchingList {
            prefix_node,
            prefix_range,
        } => (prefix_node, Some(prefix_range), false),
        UseTreeMatch::Glob {
            prefix_node,
            prefix_range,
        } => (prefix_node, Some(prefix_range), true),
        UseTreeMatch::PartialMatchingList { .. } => return,
    };

    let source_res = ctx.resolves_to(&prefix_node, &[spec.source_path]);
    if source_res == Tri::No {
        ctx.reject(n, format!("`{}` is shadowed in scope", spec.source_path));
        return;
    }
    let Some(prefix_range) = range_opt else {
        return;
    };
    if is_glob {
        if let Some(glob_note) = spec.glob_downgrade_note {
            let Some(target_prefix) = spec.target_prefix.resolve(ctx, n) else {
                return;
            };
            ctx.emit(prefix_range, Some(target_prefix))
                .replacement_kind(ReplacementKind::Path)
                .downgrade_to_check(glob_note);
        }
    } else {
        let Some(target_prefix) = spec.target_prefix.resolve(ctx, n) else {
            return;
        };
        emit_migrated(ctx, prefix_range, source_res, target_prefix);
    }
}

/// Shared detector for `if recv.<peek>().is_some_and(pred) { recv.<pop>() } else { None }`
/// (`option-take-if`, `vec-pop-if`, and `vec-deque-pop-if`).
pub(crate) fn check_conditional_pop_or_take(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    variants: &[(&str, &str, &str)],
    type_label: &str,
) {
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
    let Some((peek_call, _, c_args)) =
        ast_utils::match_method_call_if_name(cond.syntax(), &["is_some_and"])
    else {
        return;
    };
    if c_args.len() != 1 {
        return;
    }
    let Some((v_recv, lm, l_args)) = ast_utils::match_method_call(&peek_call) else {
        return;
    };
    if !l_args.is_empty() {
        return;
    }
    let peek_name = strip_raw_ident(lm.text());
    let then_inner = ast_utils::peel_blocks_and_parens(then_b.syntax());
    let Some((pop_recv, pm, p_args)) = ast_utils::match_method_call(&then_inner) else {
        return;
    };
    if !p_args.is_empty() || !same_pure_expr(&v_recv, &pop_recv) {
        return;
    }
    let pop_name = strip_raw_ident(pm.text());
    let Some((_, _, target_method)) = variants
        .iter()
        .find(|&&(pk, pp, _)| pk == peek_name && pp == pop_name)
    else {
        return;
    };
    let else_inner = ast_utils::peel_blocks_and_parens(else_b.syntax());
    if !ast_utils::path_eq_segments(&else_inner, &["None"])
        || ctx.is_unshadowed_prelude("None", n) == Tri::No
    {
        return;
    }
    if pred_captures_receiver_ident(&c_args[0], &v_recv) {
        ctx.reject(
            n,
            format!(
                "predicate captures the receiver, which would cause a conflicting mutable borrow (E0502) in `{type_label}::{target_method}`"
            ),
        );
        return;
    }
    let Some(adapted_pred) = adapt_ref_pred_for_mut_ref(&c_args[0]) else {
        ctx.reject(
            n,
            format!(
                "predicate pattern/type expects `&T` and is incompatible with `{type_label}::{target_method}`'s `&mut T` parameter"
            ),
        );
        return;
    };
    if adapted_pred.may_change_ref_dispatch {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .downgrade_to_check(format!(
                "predicate parameter changes from `&T` to `&mut T`; verify no distinct `&mut T` trait impl changes dispatch before rewriting to `{type_label}::{target_method}`"
            ))
            .verified_by(VerifiedBy::Reading)
            .preserved_holes(vec![v_recv.text_range(), c_args[0].text_range()]);
        return;
    }
    let repl = format!(
        "{}.{target_method}({})",
        sugg::recv(&v_recv),
        adapted_pred.rendered
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![v_recv.text_range(), c_args[0].text_range()]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{RustEdition, parse_source_file};

    #[test]
    fn classify_top_level_use_tree_covers_single_all_partial_glob_and_skips_nested() {
        let src = r#"
use futures::future::ready;
use futures_util::future::{poll_fn, pending};
use futures::future::{ready, Either};
use futures::future::*;
use futures::{future::ready};
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let trees: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::USE_TREE)
            .collect();
        let prefixes: &[&[&str]] = &[&["futures", "future"], &["futures_util", "future"]];
        let items = &["poll_fn", "pending", "ready"];

        let matches: Vec<UseTreeMatch> = trees
            .iter()
            .filter_map(|ut| classify_top_level_use_tree(ut, prefixes, items))
            .collect();
        assert_eq!(matches.len(), 4, "matches: {matches:?}");
        assert!(matches!(
            &matches[0],
            UseTreeMatch::SingleItem { leaf_item, .. } if leaf_item == "ready"
        ));
        assert!(matches!(&matches[1], UseTreeMatch::AllMatchingList { .. }));
        assert!(matches!(
            &matches[2],
            UseTreeMatch::PartialMatchingList { .. }
        ));
        assert!(matches!(&matches[3], UseTreeMatch::Glob { .. }));
    }

    #[test]
    fn use_tree_binds_ident_enforces_depth_cap() {
        let make_nested_use = |depth: usize| {
            let mut s = String::from("use ");
            for i in 0..depth {
                s.push_str(&format!("m{i}::{{"));
            }
            s.push_str("Target");
            for _ in 0..depth {
                s.push('}');
            }
            s.push_str(";\n");
            s
        };

        let shallow_parsed = parse_source_file(&make_nested_use(2), RustEdition::Edition2024);
        let shallow_ut = shallow_parsed
            .root
            .descendants()
            .find_map(ast::UseTree::cast)
            .expect("shallow use tree");
        assert!(use_tree_binds_ident(&shallow_ut, None, "Target", 0));

        let deep_parsed = parse_source_file(&make_nested_use(40), RustEdition::Edition2024);
        let deep_ut = deep_parsed
            .root
            .descendants()
            .find_map(ast::UseTree::cast)
            .expect("deep use tree");
        assert!(
            !use_tree_binds_ident(&deep_ut, None, "Target", 0),
            "nested use tree beyond MAX_USE_TREE_DEPTH must stop without recursing unboundedly"
        );
    }
}
