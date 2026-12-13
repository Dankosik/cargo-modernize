//! SemVer surface classification (`Body`, `InternalItem`, `PublicSurface`) and `const` context detection.

use crate::syntax_adapter::{AstNode, SyntaxKind, SyntaxNode, ast};
use serde::{Deserialize, Serialize};

/// Position of a matched AST node relative to the crate's public SemVer contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemverPosition {
    /// Inside the body of a function/const/static that does not leak opaque auto-traits.
    Body,
    /// Item or signature without unrestricted `pub` (e.g. private, `pub(crate)`, `pub(super)`, or under `#[cfg(test)]`).
    InternalItem,
    /// Unrestricted `pub` signature/item outside `#[cfg(test)]`, `impl` of a trait on a type,
    /// or body of `pub fn -> impl Trait` / `pub async fn`.
    PublicSurface,
}

/// Classifies `main_node` into `Body`, `InternalItem`, or `PublicSurface`.
pub(crate) fn classify_semver_position(
    main_node: &SyntaxNode,
    is_published_api_target: bool,
    under_cfg_test: bool,
) -> (SemverPosition, bool) {
    if !is_published_api_target || under_cfg_test {
        if is_strictly_inside_value_body(main_node) {
            return (SemverPosition::Body, false);
        }
        return (SemverPosition::InternalItem, false);
    }

    if let Some(enclosing_fn) = find_enclosing_body_owner(main_node) {
        if enclosing_fn.kind() == SyntaxKind::FN
            && has_unrestricted_pub_or_trait_impl(&enclosing_fn)
        {
            let is_async = enclosing_fn
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::ASYNC_KW);
            let returns_impl_trait = enclosing_fn
                .children()
                .find(|c| c.kind() == SyntaxKind::RET_TYPE)
                .is_some_and(|rt| {
                    rt.descendants()
                        .any(|d| d.kind() == SyntaxKind::IMPL_TRAIT_TYPE)
                });
            if is_async || returns_impl_trait {
                return (SemverPosition::Body, true);
            }
        }
        return (SemverPosition::Body, false);
    }

    for anc in main_node.ancestors() {
        match anc.kind() {
            SyntaxKind::FN
            | SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::UNION
            | SyntaxKind::TRAIT
            | SyntaxKind::TYPE_ALIAS
            | SyntaxKind::CONST
            | SyntaxKind::STATIC => {
                if has_unrestricted_pub_or_trait_impl(&anc) {
                    return (SemverPosition::PublicSurface, false);
                }
                return (SemverPosition::InternalItem, false);
            }
            SyntaxKind::IMPL if is_trait_impl(&anc) => {
                return (SemverPosition::PublicSurface, false);
            }
            _ => {}
        }
    }

    (SemverPosition::InternalItem, false)
}

fn is_strictly_inside_value_body(node: &SyntaxNode) -> bool {
    find_enclosing_body_owner(node).is_some()
}

fn find_enclosing_body_owner(node: &SyntaxNode) -> Option<SyntaxNode> {
    for anc in node.ancestors() {
        if let Some(parent) = anc.parent() {
            match parent.kind() {
                SyntaxKind::FN if anc.kind() == SyntaxKind::BLOCK_EXPR => {
                    return Some(parent);
                }
                SyntaxKind::CONST | SyntaxKind::STATIC if ast::Expr::can_cast(anc.kind()) => {
                    return Some(parent);
                }
                _ => {}
            }
        }
    }
    None
}

fn has_unrestricted_pub_or_trait_impl(item: &SyntaxNode) -> bool {
    if is_unrestricted_pub(item) {
        return true;
    }
    if let Some(assoc_list) = item.parent()
        && assoc_list.kind() == SyntaxKind::ASSOC_ITEM_LIST
        && let Some(owner) = assoc_list.parent()
    {
        if owner.kind() == SyntaxKind::TRAIT && is_unrestricted_pub(&owner) {
            return true;
        }
        if owner.kind() == SyntaxKind::IMPL && is_trait_impl(&owner) {
            return true;
        }
    }
    false
}

/// Unrestricted `pub` (excludes `pub(crate)`, `pub(super)`, `pub(in ...)`).
pub(crate) fn is_unrestricted_pub(node: &SyntaxNode) -> bool {
    let Some(vis) = node.children().find(|c| c.kind() == SyntaxKind::VISIBILITY) else {
        return false;
    };
    let has_pub = vis
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::PUB_KW);
    let has_restriction = vis
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::L_PAREN);
    has_pub && !has_restriction
}

fn is_trait_impl(impl_node: &SyntaxNode) -> bool {
    impl_node.kind() == SyntaxKind::IMPL
        && impl_node
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::FOR_KW)
}

/// Evaluates whether `node` is inside a `const`-evaluated context:
/// `const fn`, `const`, `static`, `const {}`, `[T; N]` (`ARRAY_TYPE`), `[v; N]` (`ARRAY_EXPR` length),
/// const pattern, enum discriminant (`VARIANT`), `CONST_ARG`, or `CONST_PARAM` default.
/// Returns `None` (`Unknown`) when the tree ends before `SOURCE_FILE` (e.g. inside a macro fragment)
/// without hitting a decisive ancestor.
pub(crate) fn check_in_const(node: &SyntaxNode) -> Option<bool> {
    let mut prev: Option<SyntaxNode> = None;
    for anc in node.ancestors() {
        let has_tok = |k: SyntaxKind| anc.children_with_tokens().any(|e| e.kind() == k);
        match anc.kind() {
            SyntaxKind::ATTR => return Some(false),
            SyntaxKind::CONST
            | SyntaxKind::STATIC
            | SyntaxKind::CONST_ARG
            | SyntaxKind::CONST_PARAM
            | SyntaxKind::CONST_BLOCK_PAT => return Some(true),
            SyntaxKind::VARIANT => {
                if prev
                    .as_ref()
                    .is_some_and(|ch| ast::Expr::can_cast(ch.kind()))
                {
                    return Some(true);
                }
            }
            SyntaxKind::ARRAY_TYPE => {
                if let Some(ref ch) = prev
                    && (ch.kind() == SyntaxKind::CONST_ARG || ast::Expr::can_cast(ch.kind()))
                {
                    return Some(true);
                }
            }
            SyntaxKind::ARRAY_EXPR => {
                if has_tok(SyntaxKind::SEMICOLON)
                    && let Some(ref ch) = prev
                {
                    let expr_children: Vec<SyntaxNode> = anc
                        .children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .collect();
                    if expr_children.len() == 2 && expr_children[1] == *ch {
                        return Some(true);
                    }
                }
            }
            SyntaxKind::BLOCK_EXPR if has_tok(SyntaxKind::CONST_KW) => return Some(true),
            SyntaxKind::FN => return Some(has_tok(SyntaxKind::CONST_KW)),
            SyntaxKind::CLOSURE_EXPR | SyntaxKind::SOURCE_FILE => return Some(false),
            _ => {}
        }
        prev = Some(anc);
    }
    None
}
