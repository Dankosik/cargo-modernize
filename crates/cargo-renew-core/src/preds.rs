//! Pure structural AST & scope-resolution predicates used by Rust modernization rules.

use crate::context::{EnvTier, FileContext};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, extract_path_segments, resolve_path_at,
};
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, ast, ast_utils, is_any_literal_node, is_float_literal_node,
    is_noise_kind, non_noise_tokens, parse_int_literal_node, strip_plain_parens, strip_raw_ident,
};
use std::sync::Arc;

/// Three-valued logic outcome for lexical path resolution and context checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    #[inline]
    pub const fn from_bool(v: bool) -> Self {
        if v { Self::Yes } else { Self::No }
    }

    #[inline]
    pub const fn negate(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Unknown => Self::Unknown,
        }
    }

    #[inline]
    pub const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Yes, Self::Yes) => Self::Yes,
            _ => Self::Unknown,
        }
    }

    #[inline]
    pub const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::No, Self::No) => Self::No,
            _ => Self::Unknown,
        }
    }
}

/// Read-only lexical scope context for path/pattern resolution queries.
pub struct PredEvalContext<'a> {
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub effective_env_tier: &'a EnvTier,
    pub effective_msrv: RustMinorVersion,
    pub file_ctx: &'a FileContext,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub to_main_node: &'a dyn Fn(&SyntaxNode) -> SyntaxNode,
}

/// Resolves `node` against canonical target paths (`&["core::time::Duration", "std::time::Duration"]`).
pub fn eval_resolves_to_node(
    node: &SyntaxNode,
    targets: &[&str],
    ctx: &PredEvalContext<'_>,
    check_notes: &mut Vec<String>,
) -> Tri {
    let stripped = strip_plain_parens(node);
    let Some((leading_cc, segs)) = extract_path_segments(&stripped) else {
        return Tri::No;
    };
    let main_at = (ctx.to_main_node)(&stripped);
    let reexports = ReexportsTable::builtin();

    match resolve_path_at(
        leading_cc,
        &segs,
        &main_at,
        ctx.file_scope,
        ctx.effective_env_tier,
        ctx.effective_msrv,
        ctx.file_ctx,
        ctx.parent_loader,
    ) {
        Res::Path(found) => {
            Tri::from_bool(targets.iter().any(|t| reexports.matches_target(&found, t)))
        }
        Res::Local => Tri::No,
        Res::Unknown => {
            let last = segs.last().map(String::as_str).unwrap_or_default();
            let matching_target = targets.iter().find(|t| {
                let tail = t.rsplit("::").next().unwrap_or_default();
                tail.strip_suffix('*')
                    .map_or(tail == last, |prefix| last.starts_with(prefix))
            });
            let is_bare_or_local_rel = segs.len() == 1
                || (!leading_cc
                    && segs
                        .first()
                        .is_some_and(|h| matches!(h.as_str(), "self" | "super" | "crate")));
            if let Some(target_example) = matching_target
                && is_bare_or_local_rel
            {
                let disp = segs.join("::");
                check_notes.push(format!("`{disp}` here resolves to `{target_example}`"));
                Tri::Unknown
            } else {
                Tri::No
            }
        }
    }
}

/// Pure value expression: guaranteed side-effect-free, panic-free, and non-`Drop`-calling
/// (literals, paths, references to pure values, tuples/arrays/struct literals of pure values,
/// pure tuple-struct / enum-variant constructors, and zero-argument value `Type::new()` / `Type::default()`).
pub fn is_pure_value_expr(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL | SyntaxKind::PATH_EXPR | SyntaxKind::PATH => true,
        SyntaxKind::REF_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_pure_value_expr(&c)),
        SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_pure_value_expr(&c)),
        SyntaxKind::PREFIX_EXPR => {
            parse_int_literal_node(&n).is_some()
                || is_float_literal_node(&n)
                || (n
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::BANG)
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| is_any_literal_node(&c)))
        }
        SyntaxKind::RECORD_EXPR => n
            .children()
            .find(|c| c.kind() == SyntaxKind::RECORD_EXPR_FIELD_LIST)
            .is_some_and(|fl| {
                fl.children()
                    .filter(|f| f.kind() == SyntaxKind::RECORD_EXPR_FIELD)
                    .all(|f| {
                        f.children()
                            .filter(|c| ast::Expr::can_cast(c.kind()))
                            .all(|c| is_pure_value_expr(&c))
                    })
            }),
        SyntaxKind::CALL_EXPR => is_pure_value_call_expr(&n),
        _ => false,
    }
}

fn is_impure_or_shared_identity_type(ty_name: &str) -> bool {
    matches!(
        ty_name,
        "Box"
            | "Rc"
            | "Arc"
            | "Weak"
            | "Cell"
            | "RefCell"
            | "UnsafeCell"
            | "OnceCell"
            | "OnceLock"
            | "LazyCell"
            | "LazyLock"
            | "Mutex"
            | "RwLock"
            | "Condvar"
            | "Barrier"
            | "Instant"
            | "SystemTime"
            | "Uuid"
            | "ThreadRng"
            | "RandomState"
            | "DefaultHasher"
    ) || ty_name.starts_with("Atomic")
        || ty_name.ends_with("Mutex")
        || ty_name.ends_with("RwLock")
        || ty_name.ends_with("Cell")
}

fn is_pure_value_call_expr(call: &SyntaxNode) -> bool {
    let Some(callee) = call.first_child() else {
        return false;
    };
    let Some((_leading_cc, segs)) = extract_path_segments(&callee) else {
        return false;
    };
    let Some(last) = segs.last().map(String::as_str) else {
        return false;
    };
    let Some(arg_list) = call.children().find(|c| c.kind() == SyntaxKind::ARG_LIST) else {
        return false;
    };
    let args: Vec<SyntaxNode> = arg_list
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .collect();

    if last.starts_with(|c: char| c.is_ascii_uppercase())
        && !is_impure_or_shared_identity_type(last)
    {
        return args.iter().all(is_pure_value_expr);
    }

    if args.is_empty()
        && segs.len() >= 2
        && matches!(last, "new" | "default")
        && let Some(ty_seg) = segs.get(segs.len() - 2).map(String::as_str)
    {
        return ty_seg.starts_with(|c: char| c.is_ascii_uppercase())
            && !is_impure_or_shared_identity_type(ty_seg);
    }

    false
}

/// Pure memory place expression (`x`, `x.field`, `x.0`, `*x` where inner is place) safe for multiplicity changes.
pub fn is_place_expr(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::PATH_EXPR | SyntaxKind::NAME_REF => true,
        SyntaxKind::FIELD_EXPR => n.first_child().is_some_and(|base| is_place_expr(&base)),
        SyntaxKind::PREFIX_EXPR => {
            n.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::STAR)
                && n.last_child().is_some_and(|base| is_place_expr(&base))
        }
        _ => false,
    }
}

/// Returns `true` when `a` and `b` have identical non-noise tokens AND are pure/place expressions.
pub fn same_pure_expr(a: &SyntaxNode, b: &SyntaxNode) -> bool {
    (is_pure_value_expr(a) || is_place_expr(a)) && ast_utils::same_tokens(a, b)
}

/// Syntactic constant expression (`LITERAL`, `SCREAMING_SNAKE_CASE` const path, arithmetic/bitwise
/// operators over constant expressions, or primitive `as` casts thereof).
pub fn is_const_expr_shape(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL => true,
        SyntaxKind::PATH_EXPR => n.last_token().is_some_and(|tok| {
            let ident = strip_raw_ident(tok.text());
            !ident.is_empty()
                && ident.chars().any(|c| c.is_ascii_uppercase())
                && ident
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        }),
        SyntaxKind::BIN_EXPR | SyntaxKind::PREFIX_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_const_expr_shape(&c)),
        SyntaxKind::CAST_EXPR => n.first_child().is_some_and(|e| is_const_expr_shape(&e)),
        _ => false,
    }
}

/// `let pat = expr` or `&&` conjunction containing a `LET_EXPR` outside nested blocks/closures.
pub fn is_let_condition(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    if n.kind() == SyntaxKind::LET_EXPR {
        return true;
    }
    if n.kind() == SyntaxKind::BIN_EXPR
        && n.children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::AMP2)
    {
        return n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .any(|c| is_let_condition(&c));
    }
    false
}

/// Checks if `pat_node` is a genuine variable `IDENT_PAT` (rejecting `PATH_PAT`, `LITERAL_PAT`,
/// `@` subpatterns, `ref`, uppercase unit variants/consts, and scope-resolved consts/variants).
pub fn is_valid_binding_ident_pat(
    pat_node: &SyntaxNode,
    allow_mut: bool,
    ctx: &PredEvalContext<'_>,
) -> bool {
    if pat_node.kind() != SyntaxKind::IDENT_PAT {
        return false;
    }
    let has_ref = pat_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::REF_KW);
    let has_mut = pat_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::MUT_KW);
    let has_at = pat_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::AT)
        || pat_node.children().any(|c| ast::Pat::can_cast(c.kind()));

    if has_ref || has_at || (!allow_mut && has_mut) {
        return false;
    }

    let Some(name_node) = pat_node.children().find(|c| c.kind() == SyntaxKind::NAME) else {
        return false;
    };
    let Some(tok) = name_node.first_token() else {
        return false;
    };
    let ident = strip_raw_ident(tok.text());
    if ident.is_empty() || ident == "_" {
        return false;
    }

    if !has_mut {
        if ident.starts_with(|c: char| c.is_ascii_uppercase()) {
            return false;
        }
        let main_at = (ctx.to_main_node)(pat_node);
        if crate::scope::resolves_to_pat_const_or_variant(
            ident,
            &main_at,
            ctx.file_scope,
            ctx.effective_env_tier,
            ctx.effective_msrv,
            ctx.file_ctx,
            ctx.parent_loader,
        ) {
            return false;
        }
    }
    true
}

/// Extracts bare variable name from `IDENT_PAT` (`x` or `mut x` -> `Some("x")`) or single-segment
/// variable `PATH_EXPR` / `PATH` (`x` -> `Some("x")`), failing on `ref`, `@`, `_`, or paths with `::`/generics.
pub fn extract_binding_ident_str(node: &SyntaxNode) -> Option<String> {
    let node = strip_plain_parens(node);
    if node.kind() == SyntaxKind::NAME || node.kind() == SyntaxKind::NAME_REF {
        let tok = node.first_token()?;
        let ident = strip_raw_ident(tok.text());
        return (ident != "_").then(|| ident.to_string());
    }
    if matches!(node.kind(), SyntaxKind::PATH_EXPR | SyntaxKind::PATH) {
        let mut toks = non_noise_tokens(&node);
        let first = toks.next()?;
        if toks.next().is_some() || first.kind() != SyntaxKind::IDENT {
            return None;
        }
        let ident = strip_raw_ident(first.text());
        if ident == "_" || ident.starts_with(|c: char| c.is_ascii_uppercase()) {
            return None;
        }
        return Some(ident.to_string());
    }
    if node.kind() != SyntaxKind::IDENT_PAT {
        return None;
    }
    let has_ref_or_at = node
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::REF_KW | SyntaxKind::AT))
        || node.children().any(|c| ast::Pat::can_cast(c.kind()));
    if has_ref_or_at {
        return None;
    }
    let tok = node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)?
        .first_token()?;
    let ident = strip_raw_ident(tok.text());
    (ident != "_").then(|| ident.to_string())
}

/// Checks whether `expr` sits in the tail return value position of its enclosing `fn`, closure, or `async` block.
pub fn expr_is_tail_of_callable(expr: &SyntaxNode) -> bool {
    let Some(par) = expr.parent() else {
        return false;
    };
    match par.kind() {
        SyntaxKind::STMT_LIST => {
            par.last_child().as_ref() == Some(expr)
                && par.parent().is_some_and(|b| block_is_tail_of_callable(&b))
        }
        SyntaxKind::IF_EXPR => {
            par.first_child().as_ref() != Some(expr) && expr_is_tail_of_callable(&par)
        }
        SyntaxKind::MATCH_ARM => par
            .parent()
            .and_then(|arm_list| arm_list.parent())
            .is_some_and(|m| expr_is_tail_of_callable(&m)),
        SyntaxKind::PAREN_EXPR => expr_is_tail_of_callable(&par),
        SyntaxKind::RETURN_EXPR | SyntaxKind::CLOSURE_EXPR => true,
        _ => false,
    }
}

pub fn block_is_tail_of_callable(block: &SyntaxNode) -> bool {
    if block.kind() != SyntaxKind::BLOCK_EXPR {
        return false;
    }
    if block
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::CONST_KW | SyntaxKind::TRY_KW))
    {
        return false;
    }
    if block
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::ASYNC_KW)
    {
        return true;
    }
    let Some(par) = block.parent() else {
        return false;
    };
    match par.kind() {
        SyntaxKind::FN | SyntaxKind::CLOSURE_EXPR => true,
        _ => expr_is_tail_of_callable(block),
    }
}

/// Checks that `var_ident` is NOT read or mutated in any statement following `last_matched_stmt`
/// within the same `STMT_LIST` (accounting for shadowing `let var_ident = init;` after checking `init`).
pub fn is_unused_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
    let Some(stmt) = climb_to_stmt_in_list(last_matched_stmt) else {
        return false;
    };
    let mut next_sib = stmt.next_sibling();
    while let Some(sib) = next_sib {
        if sib.kind() == SyntaxKind::LET_STMT {
            for child in sib.children() {
                if !ast::Pat::can_cast(child.kind()) && ast_utils::mentions_ident(&child, var_ident)
                {
                    return false;
                }
            }
            if let Some(pat) = sib.children().find(|c| ast::Pat::can_cast(c.kind()))
                && pat_binds_ident(&pat, var_ident)
            {
                return true;
            }
        } else if ast_utils::mentions_ident(&sib, var_ident) {
            return false;
        }
        next_sib = sib.next_sibling();
    }
    true
}

/// Conservatively checks whether `var_ident` may be mutated (or passed to a macro / `&mut` /
/// assignment / method call) in any statement following `last_matched_stmt` within the same `STMT_LIST`.
pub fn is_mutated_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
    let Some(stmt) = climb_to_stmt_in_list(last_matched_stmt) else {
        return true;
    };
    let mut next_sib = stmt.next_sibling();
    while let Some(sib) = next_sib {
        if sib.kind() == SyntaxKind::LET_STMT {
            for child in sib.children() {
                if !ast::Pat::can_cast(child.kind()) && subtree_may_mutate_var(&child, var_ident) {
                    return true;
                }
            }
            if let Some(pat) = sib.children().find(|c| ast::Pat::can_cast(c.kind()))
                && pat_binds_ident(&pat, var_ident)
            {
                return false;
            }
        } else if subtree_may_mutate_var(&sib, var_ident) {
            return true;
        }
        next_sib = sib.next_sibling();
    }
    false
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

fn subtree_may_mutate_var(root: &SyntaxNode, var_ident: &str) -> bool {
    for node in root.descendants() {
        match node.kind() {
            SyntaxKind::MACRO_CALL if ast_utils::mentions_ident(&node, var_ident) => return true,
            SyntaxKind::REF_EXPR
                if node
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::MUT_KW)
                    && ast_utils::mentions_ident(&node, var_ident) =>
            {
                return true;
            }
            SyntaxKind::BIN_EXPR => {
                let is_assign = node.children_with_tokens().any(|e| {
                    matches!(
                        e.kind(),
                        SyntaxKind::EQ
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
                });
                if is_assign
                    && node
                        .first_child()
                        .is_some_and(|lhs| ast_utils::mentions_ident(&lhs, var_ident))
                {
                    return true;
                }
            }
            SyntaxKind::METHOD_CALL_EXPR => {
                if let Some((recv, m_tok, _)) = ast_utils::match_method_call(&node)
                    && ast_utils::path_eq_segments(&ast_utils::peel_parens(&recv), &[var_ident])
                {
                    let m = strip_raw_ident(m_tok.text());
                    // Common read-only methods on `String`/`str` do not require `mut`; anything else conservatively may mutate.
                    let known_readonly = matches!(
                        m,
                        "len"
                            | "is_empty"
                            | "as_str"
                            | "as_bytes"
                            | "chars"
                            | "bytes"
                            | "lines"
                            | "trim"
                            | "trim_start"
                            | "trim_end"
                            | "contains"
                            | "starts_with"
                            | "ends_with"
                            | "find"
                            | "split"
                            | "parse"
                            | "clone"
                            | "into_bytes"
                    );
                    if !known_readonly {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn pat_binds_ident(pat: &SyntaxNode, var_ident: &str) -> bool {
    pat.descendants()
        .filter(|n| n.kind() == SyntaxKind::IDENT_PAT)
        .any(|ip| {
            ip.children()
                .find(|c| c.kind() == SyntaxKind::NAME)
                .and_then(|n| n.first_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == var_ident)
        })
}

/// Evaluates a constant integer AST expression (`100`, `60 * 5`, `1 << 10`, etc.) using checked `i128` arithmetic.
pub fn eval_const_int_ast(node: &SyntaxNode) -> Option<(i128, Option<String>)> {
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        return Some((p.signed?, p.suffix));
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            let (v, s) = eval_const_int_ast(&n.last_child()?)?;
            match op.kind() {
                SyntaxKind::MINUS => Some((v.checked_neg()?, s)),
                SyntaxKind::BANG => Some((!v, s)),
                _ => None,
            }
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let (l, ls) = eval_const_int_ast(&kids.next()?)?;
            let (r, rs) = eval_const_int_ast(&kids.next()?)?;
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            let suffix = merge_int_suffix(ls, rs);
            let val = match op.kind() {
                SyntaxKind::PLUS => l.checked_add(r)?,
                SyntaxKind::MINUS => l.checked_sub(r)?,
                SyntaxKind::STAR => l.checked_mul(r)?,
                SyntaxKind::SLASH if r != 0 => l.checked_div(r)?,
                SyntaxKind::PERCENT if r != 0 => l.checked_rem(r)?,
                SyntaxKind::SHL => {
                    let shift = u32::try_from(r).ok()?;
                    l.checked_shl(shift)?
                }
                SyntaxKind::SHR => {
                    let shift = u32::try_from(r).ok()?;
                    l.checked_shr(shift)?
                }
                SyntaxKind::AMP => l & r,
                SyntaxKind::PIPE => l | r,
                SyntaxKind::CARET => l ^ r,
                _ => return None,
            };
            Some((val, suffix))
        }
        _ => None,
    }
}

fn merge_int_suffix(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) if x == y => Some(x),
        (Some(x), None) | (None, Some(x)) => Some(x),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{
        FragmentEntryPoint, RustEdition, parse_snippet, parse_source_file,
    };

    #[test]
    fn eval_const_int_checked_arithmetic() {
        let ed = RustEdition::Edition2024;
        let e1 = parse_snippet("60 * 5", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(eval_const_int_ast(&e1), Some((300, None)));
        let e2 = parse_snippet("3600_u64 * 2", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_ast(&e2),
            Some((7200, Some("u64".to_string())))
        );
        let div0 = parse_snippet("10 / 0", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(eval_const_int_ast(&div0), None);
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
            .unwrap();
        assert!(!is_unused_after_stmt_slice("s", &let_s));
        assert!(!is_mutated_after_stmt_slice("s", &let_s));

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
            .unwrap();
        assert!(is_mutated_after_stmt_slice("s", &let_s2));
    }
}
