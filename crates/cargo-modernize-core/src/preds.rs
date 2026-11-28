//! Pure structural AST & scope-resolution predicates used by Rust modernization rules.

use crate::context::{EnvTier, FileContext};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, apply_dep_rename, extract_path_segments,
    resolve_path_at_in_context,
};
use crate::syntax_adapter::{
    AstNode, RustEdition, SyntaxKind, SyntaxNode, ast, ast_utils, is_any_literal_node,
    is_float_literal_node, is_noise_kind, non_noise_tokens, parse_int_literal_node,
    strip_plain_parens, strip_raw_ident,
};
use std::sync::Arc;

/// Three-valued logic outcome for lexical path resolution and context checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    #[inline]
    pub(crate) const fn from_bool(v: bool) -> Self {
        if v { Self::Yes } else { Self::No }
    }
}

/// Read-only lexical scope context for path/pattern resolution queries.
pub(crate) struct PredEvalContext<'a> {
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub effective_env_tier: &'a EnvTier,
    pub effective_msrv: RustMinorVersion,
    pub file_ctx: &'a FileContext,
    pub under_cfg_test: bool,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub to_main_node: &'a dyn Fn(&SyntaxNode) -> SyntaxNode,
}

/// Resolves `node` against canonical target paths (`&["core::time::Duration", "std::time::Duration"]`).
pub(crate) fn eval_resolves_to_node(
    node: &SyntaxNode,
    targets: &[&str],
    ctx: &PredEvalContext<'_>,
) -> Tri {
    let stripped = strip_plain_parens(node);
    let Some((leading_cc, segs)) = extract_path_segments(&stripped) else {
        return Tri::No;
    };
    let main_at = (ctx.to_main_node)(&stripped);
    let reexports = ReexportsTable::builtin();

    match resolve_path_at_in_context(
        leading_cc,
        &segs,
        &main_at,
        ctx.file_scope,
        ctx.effective_env_tier,
        ctx.effective_msrv,
        ctx.file_ctx,
        ctx.under_cfg_test,
        ctx.parent_loader,
    ) {
        Res::Path(found) => {
            Tri::from_bool(targets.iter().any(|t| reexports.matches_target(&found, t)))
        }
        Res::Local => Tri::No,
        Res::Unknown => {
            let last = segs.last().map(String::as_str).unwrap_or_default();
            let matching_target = targets.iter().any(|t| {
                let tail = t.rsplit("::").next().unwrap_or_default();
                tail.strip_suffix('*')
                    .map_or(tail == last, |prefix| last.starts_with(prefix))
            });
            let is_bare_or_local_rel = segs.len() == 1
                || (!leading_cc
                    && segs
                        .first()
                        .is_some_and(|h| matches!(h.as_str(), "self" | "super" | "crate")));
            let is_known_external_dep = segs.len() >= 2
                && !leading_cc
                && ctx.file_ctx.edition >= RustEdition::Edition2018
                && {
                    let first = segs[0].as_str();
                    let rest: Vec<&str> = segs[1..].iter().map(String::as_str).collect();
                    let candidate = apply_dep_rename(
                        first,
                        &rest,
                        ctx.file_ctx.dep_renames_for_context(ctx.under_cfg_test),
                    );
                    targets
                        .iter()
                        .any(|t| reexports.matches_target(&candidate, t))
                        && ctx
                            .file_ctx
                            .has_dependency_in_context(first, ctx.under_cfg_test)
                };
            if (matching_target && is_bare_or_local_rel) || is_known_external_dep {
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
pub(crate) fn is_pure_value_expr(node: &SyntaxNode) -> bool {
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
pub(crate) fn is_place_expr(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::PATH_EXPR | SyntaxKind::NAME_REF => true,
        SyntaxKind::FIELD_EXPR => n
            .children()
            .find(|c| c.kind() != SyntaxKind::ATTR)
            .is_some_and(|base| is_place_expr(&base)),
        SyntaxKind::PREFIX_EXPR => {
            n.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::STAR)
                && n.last_child().is_some_and(|base| is_place_expr(&base))
        }
        _ => false,
    }
}

/// Returns `true` when `a` and `b` have identical non-noise tokens AND are pure/place expressions.
pub(crate) fn same_pure_expr(a: &SyntaxNode, b: &SyntaxNode) -> bool {
    (is_pure_value_expr(a) || is_place_expr(a)) && ast_utils::same_tokens(a, b)
}

/// `let pat = expr` or `&&` conjunction containing a `LET_EXPR` outside nested blocks/closures
/// (including `ra_ap_parser` trees where a low-precedence RHS like `let _x = a || b` or
/// `let _r = 0..10` parses with `LET_EXPR` as the leftmost child of `BIN_EXPR`/`RANGE_EXPR`).
pub(crate) fn is_let_condition(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    if n.kind() == SyntaxKind::LET_EXPR {
        return true;
    }
    if n.kind() == SyntaxKind::BIN_EXPR {
        if n.children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::AMP2)
        {
            return n
                .children()
                .filter(|c| ast::Expr::can_cast(c.kind()))
                .any(|c| is_let_condition(&c));
        }
        return n
            .children()
            .find(|c| ast::Expr::can_cast(c.kind()))
            .is_some_and(|lhs| is_let_condition(&lhs));
    }
    if n.kind() == SyntaxKind::RANGE_EXPR {
        return n
            .children()
            .find(|c| ast::Expr::can_cast(c.kind()))
            .is_some_and(|lhs| is_let_condition(&lhs));
    }
    false
}

/// Extracts bare variable name from `IDENT_PAT` (`x` or `mut x` -> `Some("x")`) or single-segment
/// variable `PATH_EXPR` / `PATH` (`x` -> `Some("x")`), failing on `ref`, `@`, `_`, or paths with `::`/generics.
pub(crate) fn extract_binding_ident_str(node: &SyntaxNode) -> Option<String> {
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
pub(crate) fn expr_is_tail_of_callable(expr: &SyntaxNode) -> bool {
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

pub(crate) fn block_is_tail_of_callable(block: &SyntaxNode) -> bool {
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
pub(crate) fn is_unused_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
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
pub(crate) fn is_mutated_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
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

/// Target primitive integer type for exact Rust checked constant-expression evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstIntTy {
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
    I8,
    I16,
    I32,
    I64,
    I128,
    Isize,
}

impl ConstIntTy {
    pub(crate) const fn prim_name(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::U128 => "u128",
            Self::Usize => "usize",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::I128 => "i128",
            Self::Isize => "isize",
        }
    }

    pub(crate) fn from_suffix(s: &str) -> Option<Self> {
        match s {
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "u128" => Some(Self::U128),
            "usize" => Some(Self::Usize),
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "i128" => Some(Self::I128),
            "isize" => Some(Self::Isize),
            _ => None,
        }
    }
}

/// Evaluated constant integer value at a specific Rust primitive width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstIntVal {
    Unsigned(u128),
    Signed(i128),
}

impl ConstIntVal {
    pub(crate) const fn is_zero(self) -> bool {
        match self {
            Self::Unsigned(v) => v == 0,
            Self::Signed(v) => v == 0,
        }
    }

    pub(crate) const fn as_u128(self) -> Option<u128> {
        match self {
            Self::Unsigned(v) => Some(v),
            Self::Signed(v) if v >= 0 => Some(v as u128),
            Self::Signed(_) => None,
        }
    }
}

/// Result of target-typed constant integer evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypedConstInt {
    pub value: ConstIntVal,
    pub suffix: Option<String>,
    /// True when `usize`/`isize` expressions evaluate identically on both 32-bit and 64-bit targets
    /// (always `true` for fixed-width primitive types).
    pub portable_ptr_width: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixedIntWidth {
    U8,
    U16,
    U32,
    U64,
    U128,
    I8,
    I16,
    I32,
    I64,
    I128,
}

impl FixedIntWidth {
    const fn is_unsigned(self) -> bool {
        matches!(
            self,
            Self::U8 | Self::U16 | Self::U32 | Self::U64 | Self::U128
        )
    }

    fn fit_unsigned(self, v: u128) -> Option<ConstIntVal> {
        match self {
            Self::U8 => u8::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U16 => u16::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U32 => u32::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U64 => u64::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Unsigned(x as u128)),
            Self::U128 => Some(ConstIntVal::Unsigned(v)),
            _ => None,
        }
    }

    fn fit_signed(self, v: i128) -> Option<ConstIntVal> {
        match self {
            Self::I8 => i8::try_from(v).ok().map(|x| ConstIntVal::Signed(x as i128)),
            Self::I16 => i16::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(x as i128)),
            Self::I32 => i32::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(x as i128)),
            Self::I64 => i64::try_from(v)
                .ok()
                .map(|x| ConstIntVal::Signed(x as i128)),
            Self::I128 => Some(ConstIntVal::Signed(v)),
            _ => None,
        }
    }

    fn checked_neg(self, v: ConstIntVal) -> Option<ConstIntVal> {
        let ConstIntVal::Signed(x) = v else {
            return None;
        };
        match self {
            Self::I8 => (x as i8)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I16 => (x as i16)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I32 => (x as i32)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I64 => (x as i64)
                .checked_neg()
                .map(|r| ConstIntVal::Signed(r as i128)),
            Self::I128 => x.checked_neg().map(ConstIntVal::Signed),
            _ => None,
        }
    }

    fn eval_bin(self, op: SyntaxKind, l: ConstIntVal, r: ConstIntVal) -> Option<ConstIntVal> {
        macro_rules! eval_u {
            ($ty:ty, $l:expr, $r:expr) => {{
                let a = $l as $ty;
                let b = $r as $ty;
                let res: $ty = match op {
                    SyntaxKind::PLUS => a.checked_add(b)?,
                    SyntaxKind::MINUS => a.checked_sub(b)?,
                    SyntaxKind::STAR => a.checked_mul(b)?,
                    SyntaxKind::SLASH => a.checked_div(b)?,
                    SyntaxKind::PERCENT => a.checked_rem(b)?,
                    SyntaxKind::AMP => a & b,
                    SyntaxKind::PIPE => a | b,
                    SyntaxKind::CARET => a ^ b,
                    _ => return None,
                };
                Some(ConstIntVal::Unsigned(res as u128))
            }};
        }
        macro_rules! eval_i {
            ($ty:ty, $l:expr, $r:expr) => {{
                let a = $l as $ty;
                let b = $r as $ty;
                let res: $ty = match op {
                    SyntaxKind::PLUS => a.checked_add(b)?,
                    SyntaxKind::MINUS => a.checked_sub(b)?,
                    SyntaxKind::STAR => a.checked_mul(b)?,
                    SyntaxKind::SLASH => a.checked_div(b)?,
                    SyntaxKind::PERCENT => a.checked_rem(b)?,
                    SyntaxKind::AMP => a & b,
                    SyntaxKind::PIPE => a | b,
                    SyntaxKind::CARET => a ^ b,
                    _ => return None,
                };
                Some(ConstIntVal::Signed(res as i128))
            }};
        }
        match (self, l, r) {
            (Self::U8, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u8, a, b),
            (Self::U16, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u16, a, b),
            (Self::U32, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u32, a, b),
            (Self::U64, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u64, a, b),
            (Self::U128, ConstIntVal::Unsigned(a), ConstIntVal::Unsigned(b)) => eval_u!(u128, a, b),
            (Self::I8, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i8, a, b),
            (Self::I16, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i16, a, b),
            (Self::I32, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i32, a, b),
            (Self::I64, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i64, a, b),
            (Self::I128, ConstIntVal::Signed(a), ConstIntVal::Signed(b)) => eval_i!(i128, a, b),
            _ => None,
        }
    }

    fn eval_shift(self, op: SyntaxKind, l: ConstIntVal, shift: u32) -> Option<ConstIntVal> {
        macro_rules! shift_u {
            ($ty:ty, $l:expr) => {{
                let a = $l as $ty;
                let res: $ty = match op {
                    SyntaxKind::SHL => a.checked_shl(shift)?,
                    SyntaxKind::SHR => a.checked_shr(shift)?,
                    _ => return None,
                };
                Some(ConstIntVal::Unsigned(res as u128))
            }};
        }
        macro_rules! shift_i {
            ($ty:ty, $l:expr) => {{
                let a = $l as $ty;
                let res: $ty = match op {
                    SyntaxKind::SHL => a.checked_shl(shift)?,
                    SyntaxKind::SHR => a.checked_shr(shift)?,
                    _ => return None,
                };
                Some(ConstIntVal::Signed(res as i128))
            }};
        }
        match (self, l) {
            (Self::U8, ConstIntVal::Unsigned(a)) => shift_u!(u8, a),
            (Self::U16, ConstIntVal::Unsigned(a)) => shift_u!(u16, a),
            (Self::U32, ConstIntVal::Unsigned(a)) => shift_u!(u32, a),
            (Self::U64, ConstIntVal::Unsigned(a)) => shift_u!(u64, a),
            (Self::U128, ConstIntVal::Unsigned(a)) => shift_u!(u128, a),
            (Self::I8, ConstIntVal::Signed(a)) => shift_i!(i8, a),
            (Self::I16, ConstIntVal::Signed(a)) => shift_i!(i16, a),
            (Self::I32, ConstIntVal::Signed(a)) => shift_i!(i32, a),
            (Self::I64, ConstIntVal::Signed(a)) => shift_i!(i64, a),
            (Self::I128, ConstIntVal::Signed(a)) => shift_i!(i128, a),
            _ => None,
        }
    }
}

/// Evaluates a constant integer AST expression (`100`, `60 * 5`, `1 << 4_u8`, etc.) using exact
/// checked Rust arithmetic for `ty`, rejecting any intermediate overflow/underflow/shift-overflow
/// or mismatched integer suffixes.
pub(crate) fn eval_const_int_typed(node: &SyntaxNode, ty: ConstIntTy) -> Option<TypedConstInt> {
    let expected_suffix = ty.prim_name();
    match ty {
        ConstIntTy::U8 => {
            eval_fixed_width(node, FixedIntWidth::U8, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U16 => {
            eval_fixed_width(node, FixedIntWidth::U16, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U32 => {
            eval_fixed_width(node, FixedIntWidth::U32, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U64 => {
            eval_fixed_width(node, FixedIntWidth::U64, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::U128 => {
            eval_fixed_width(node, FixedIntWidth::U128, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I8 => {
            eval_fixed_width(node, FixedIntWidth::I8, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I16 => {
            eval_fixed_width(node, FixedIntWidth::I16, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I32 => {
            eval_fixed_width(node, FixedIntWidth::I32, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I64 => {
            eval_fixed_width(node, FixedIntWidth::I64, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::I128 => {
            eval_fixed_width(node, FixedIntWidth::I128, expected_suffix).map(|(value, suffix)| {
                TypedConstInt {
                    value,
                    suffix,
                    portable_ptr_width: true,
                }
            })
        }
        ConstIntTy::Usize => {
            let (v64, suffix) = eval_fixed_width(node, FixedIntWidth::U64, expected_suffix)?;
            let portable = eval_fixed_width(node, FixedIntWidth::U32, expected_suffix)
                .is_some_and(|(v32, _)| v32 == v64);
            Some(TypedConstInt {
                value: v64,
                suffix,
                portable_ptr_width: portable,
            })
        }
        ConstIntTy::Isize => {
            let (v64, suffix) = eval_fixed_width(node, FixedIntWidth::I64, expected_suffix)?;
            let portable = eval_fixed_width(node, FixedIntWidth::I32, expected_suffix)
                .is_some_and(|(v32, _)| v32 == v64);
            Some(TypedConstInt {
                value: v64,
                suffix,
                portable_ptr_width: portable,
            })
        }
    }
}

fn eval_fixed_width(
    node: &SyntaxNode,
    width: FixedIntWidth,
    expected_suffix: &str,
) -> Option<(ConstIntVal, Option<String>)> {
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        if let Some(ref suf) = p.suffix
            && suf != expected_suffix
        {
            return None;
        }
        let val = if width.is_unsigned() {
            if p.is_negative {
                return None;
            }
            width.fit_unsigned(p.unsigned?)?
        } else {
            width.fit_signed(p.signed?)?
        };
        return Some((val, p.suffix));
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            if op.kind() != SyntaxKind::MINUS || width.is_unsigned() {
                return None;
            }
            let (v, s) = eval_fixed_width(&n.last_child()?, width, expected_suffix)?;
            Some((width.checked_neg(v)?, s))
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let lhs = kids.next()?;
            let rhs = kids.next()?;
            if kids.next().is_some() {
                return None;
            }
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            if matches!(op.kind(), SyntaxKind::SHL | SyntaxKind::SHR) {
                let (l, ls) = eval_fixed_width(&lhs, width, expected_suffix)?;
                let shift = eval_shift_rhs(&rhs)?;
                // Shift result inherits ONLY the LHS type/suffix; RHS has an independent integer type.
                return Some((width.eval_shift(op.kind(), l, shift)?, ls));
            }
            let (l, ls) = eval_fixed_width(&lhs, width, expected_suffix)?;
            let (r, rs) = eval_fixed_width(&rhs, width, expected_suffix)?;
            let suffix = merge_int_suffix(ls, rs)?;
            Some((width.eval_bin(op.kind(), l, r)?, suffix))
        }
        _ => None,
    }
}

/// Evaluates the RHS shift amount of `<<` / `>>` using its own inferred integer type (defaulting
/// to `i32` when unsuffixed, matching Rust's integer literal fallback).
fn eval_shift_rhs(rhs: &SyntaxNode) -> Option<u32> {
    let mut inferred: Option<ConstIntTy> = None;
    collect_expr_int_suffix(rhs, &mut inferred).ok()?;
    let rhs_ty = inferred.unwrap_or(ConstIntTy::I32);
    let eval = eval_const_int_typed(rhs, rhs_ty)?;
    if !eval.portable_ptr_width {
        return None;
    }
    u32::try_from(eval.value.as_u128()?).ok()
}

fn collect_expr_int_suffix(node: &SyntaxNode, acc: &mut Option<ConstIntTy>) -> Result<(), ()> {
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        if let Some(ref suf) = p.suffix {
            let ty = ConstIntTy::from_suffix(suf).ok_or(())?;
            if let Some(prev) = *acc {
                if prev != ty {
                    return Err(());
                }
            } else {
                *acc = Some(ty);
            }
        }
        return Ok(());
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            if let Some(inner) = n.last_child() {
                collect_expr_int_suffix(&inner, acc)?;
            }
            Ok(())
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let lhs = kids.next().ok_or(())?;
            let rhs = kids.next().ok_or(())?;
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))
                .ok_or(())?;
            collect_expr_int_suffix(&lhs, acc)?;
            if !matches!(op.kind(), SyntaxKind::SHL | SyntaxKind::SHR) {
                collect_expr_int_suffix(&rhs, acc)?;
            }
            Ok(())
        }
        _ => Err(()),
    }
}

/// Merges two optional suffixes for non-shift binary ops, returning `None` if both exist and disagree.
fn merge_int_suffix(a: Option<String>, b: Option<String>) -> Option<Option<String>> {
    match (a, b) {
        (Some(x), Some(y)) if x == y => Some(Some(x)),
        (Some(_), Some(_)) => None,
        (Some(x), None) | (None, Some(x)) => Some(Some(x)),
        (None, None) => Some(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{
        FragmentEntryPoint, RustEdition, parse_snippet, parse_source_file,
    };

    #[test]
    fn eval_const_int_typed_checked_arithmetic_and_shift_semantics() {
        let ed = RustEdition::Edition2024;
        let e1 = parse_snippet("60 * 5", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&e1, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(300),
                suffix: None,
                portable_ptr_width: true,
            })
        );
        let e2 = parse_snippet("3600_u64 * 2", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&e2, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(7200),
                suffix: Some("u64".to_string()),
                portable_ptr_width: true,
            })
        );
        let div0 = parse_snippet("10 / 0", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(eval_const_int_typed(&div0, ConstIntTy::U64), None);

        // Intermediate overflow / underflow / shift overflow MUST return `None`.
        for (src, ty) in [
            ("200_u8 + 100_u8 - 250_u8", ConstIntTy::U8),
            ("1 - 2 + 5", ConstIntTy::U32),
            ("(1 << 8) - 255", ConstIntTy::U8),
            ("10 - 20 + 70", ConstIntTy::U64),
            ("-(-128_i8)", ConstIntTy::I8),
            ("-128_i8 / -1_i8", ConstIntTy::I8),
            ("-0", ConstIntTy::U32),
            ("1_u8 + 1_u16", ConstIntTy::U8),
            ("-(128_i8)", ConstIntTy::I8),
            ("1 << ((1_usize << 32) >> 31)", ConstIntTy::U32),
        ] {
            let expr = parse_snippet(src, FragmentEntryPoint::Expr, ed).unwrap();
            assert_eq!(
                eval_const_int_typed(&expr, ty),
                None,
                "expected overflow/invalid rejection for `{src}` as {ty:?}"
            );
        }

        // Valid signed boundary negation `(-128_i8)` and parenthesized non-overflow `-(10_i8)`.
        let min_i8 = parse_snippet("(-128_i8)", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&min_i8, ConstIntTy::I8).map(|r| r.value),
            Some(ConstIntVal::Signed(-128))
        );
        let neg_paren_i8 = parse_snippet("-(10_i8)", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&neg_paren_i8, ConstIntTy::I8).map(|r| r.value),
            Some(ConstIntVal::Signed(-10))
        );

        // Shift RHS has an independent integer type and MUST NOT leak its suffix onto the result.
        let shift_u8 = parse_snippet("60 << 2_u8", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&shift_u8, ConstIntTy::U64),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(240),
                suffix: None,
                portable_ptr_width: true,
            })
        );

        // Wrapping bit shift at target width matches exact Rust semantics (`3600u64 << 60 == 0`, `2u8 << 7 == 0`).
        let shl_wrap_u64 = parse_snippet("3600 << 60", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&shl_wrap_u64, ConstIntTy::U64).map(|r| r.value),
            Some(ConstIntVal::Unsigned(0))
        );
        let shl_wrap_u8 = parse_snippet("2_u8 << 7", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&shl_wrap_u8, ConstIntTy::U8).map(|r| r.value),
            Some(ConstIntVal::Unsigned(0))
        );

        // `usize` portability distinguishes values fitting 32-bit vs 64-bit-only.
        let wide_usize = parse_snippet("1 << 32", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(
            eval_const_int_typed(&wide_usize, ConstIntTy::Usize),
            Some(TypedConstInt {
                value: ConstIntVal::Unsigned(1u128 << 32),
                suffix: None,
                portable_ptr_width: false,
            })
        );
        // Full `u128` range > `i128::MAX` works.
        let big_u128 = parse_snippet(
            "170141183460469231731687303715884105729",
            FragmentEntryPoint::Expr,
            ed,
        )
        .unwrap();
        assert_eq!(
            eval_const_int_typed(&big_u128, ConstIntTy::U128).map(|r| r.value),
            Some(ConstIntVal::Unsigned(
                170_141_183_460_469_231_731_687_303_715_884_105_729
            ))
        );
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
