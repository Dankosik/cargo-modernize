//! Numeric (`NonZero*`) and time (`Duration`) modernization rules.

use super::{DispatchHints, KindGreenGate};
use crate::inventory::RustMinorVersion;
use crate::preds::{ConstIntTy, ConstIntVal, Tri, eval_const_int_typed, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::sugg;
use crate::syntax_adapter::ast::{HasGenericArgs, HasGenericParams, HasLoopBody, HasName};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, ast, ast_utils, is_noise_kind, parse_int_literal_node,
    parse_string_literal_value, strip_raw_ident,
};
use rustc_hash::FxHashSet;

pub(crate) const RULES: &[RuleSpec] = &[
    NONZERO_MIN_MAX,
    NONZERO_CONST_BLOCK,
    DURATION_UNITS,
    INT_LOWEST_HIGHEST_ONE,
    UINT_BIT_WIDTH,
];

// ============================================================================
// 14a. `nonzero-min-max` (1.70::lib::nonzero_min_max, C1)
// 14b. `nonzero-const-block` (1.79::lang::inline_const + 1.83::const::const_option, C1)
// ============================================================================

const NONZERO_IDENTS: &[&str] = &[
    "NonZeroU8",
    "NonZeroU16",
    "NonZeroU32",
    "NonZeroU64",
    "NonZeroU128",
    "NonZeroUsize",
    "NonZeroI8",
    "NonZeroI16",
    "NonZeroI32",
    "NonZeroI64",
    "NonZeroI128",
    "NonZeroIsize",
    "NonZero",
];

pub(crate) const NONZERO_MIN_MAX: RuleSpec = RuleSpec {
    id: "nonzero-min-max",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::TRY_EXPR],
    filter: DetectorFilter::any_ident(NONZERO_IDENTS),
    dispatch: DispatchHints {
        method_names: &["unwrap", "expect"],
        kind_gate: KindGreenGate::NonZeroTry,
        ..DispatchHints::DEFAULT
    },
    check: check_nonzero_min_max,
};

pub(crate) const NONZERO_CONST_BLOCK: RuleSpec = RuleSpec {
    id: "nonzero-const-block",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::TRY_EXPR],
    filter: DetectorFilter::any_ident(NONZERO_IDENTS),
    dispatch: DispatchHints {
        method_names: &["unwrap", "expect"],
        kind_gate: KindGreenGate::NonZeroTry,
        ..DispatchHints::DEFAULT
    },
    check: check_nonzero_const_block,
};

#[derive(Debug, Clone, Copy)]
struct NonZeroSpec {
    nz_name: &'static str,
    targets: [&'static str; 2],
    prim_targets: [&'static str; 2],
    int_ty: ConstIntTy,
    is_unsigned: bool,
}

const NONZERO_SPECS: &[NonZeroSpec] = &[
    NonZeroSpec {
        nz_name: "NonZeroU8",
        targets: ["core::num::NonZeroU8", "std::num::NonZeroU8"],
        prim_targets: ["core::primitive::u8", "std::primitive::u8"],
        int_ty: ConstIntTy::U8,
        is_unsigned: true,
    },
    NonZeroSpec {
        nz_name: "NonZeroU16",
        targets: ["core::num::NonZeroU16", "std::num::NonZeroU16"],
        prim_targets: ["core::primitive::u16", "std::primitive::u16"],
        int_ty: ConstIntTy::U16,
        is_unsigned: true,
    },
    NonZeroSpec {
        nz_name: "NonZeroU32",
        targets: ["core::num::NonZeroU32", "std::num::NonZeroU32"],
        prim_targets: ["core::primitive::u32", "std::primitive::u32"],
        int_ty: ConstIntTy::U32,
        is_unsigned: true,
    },
    NonZeroSpec {
        nz_name: "NonZeroU64",
        targets: ["core::num::NonZeroU64", "std::num::NonZeroU64"],
        prim_targets: ["core::primitive::u64", "std::primitive::u64"],
        int_ty: ConstIntTy::U64,
        is_unsigned: true,
    },
    NonZeroSpec {
        nz_name: "NonZeroU128",
        targets: ["core::num::NonZeroU128", "std::num::NonZeroU128"],
        prim_targets: ["core::primitive::u128", "std::primitive::u128"],
        int_ty: ConstIntTy::U128,
        is_unsigned: true,
    },
    NonZeroSpec {
        nz_name: "NonZeroUsize",
        targets: ["core::num::NonZeroUsize", "std::num::NonZeroUsize"],
        prim_targets: ["core::primitive::usize", "std::primitive::usize"],
        int_ty: ConstIntTy::Usize,
        is_unsigned: true,
    },
    NonZeroSpec {
        nz_name: "NonZeroI8",
        targets: ["core::num::NonZeroI8", "std::num::NonZeroI8"],
        prim_targets: ["core::primitive::i8", "std::primitive::i8"],
        int_ty: ConstIntTy::I8,
        is_unsigned: false,
    },
    NonZeroSpec {
        nz_name: "NonZeroI16",
        targets: ["core::num::NonZeroI16", "std::num::NonZeroI16"],
        prim_targets: ["core::primitive::i16", "std::primitive::i16"],
        int_ty: ConstIntTy::I16,
        is_unsigned: false,
    },
    NonZeroSpec {
        nz_name: "NonZeroI32",
        targets: ["core::num::NonZeroI32", "std::num::NonZeroI32"],
        prim_targets: ["core::primitive::i32", "std::primitive::i32"],
        int_ty: ConstIntTy::I32,
        is_unsigned: false,
    },
    NonZeroSpec {
        nz_name: "NonZeroI64",
        targets: ["core::num::NonZeroI64", "std::num::NonZeroI64"],
        prim_targets: ["core::primitive::i64", "std::primitive::i64"],
        int_ty: ConstIntTy::I64,
        is_unsigned: false,
    },
    NonZeroSpec {
        nz_name: "NonZeroI128",
        targets: ["core::num::NonZeroI128", "std::num::NonZeroI128"],
        prim_targets: ["core::primitive::i128", "std::primitive::i128"],
        int_ty: ConstIntTy::I128,
        is_unsigned: false,
    },
    NonZeroSpec {
        nz_name: "NonZeroIsize",
        targets: ["core::num::NonZeroIsize", "std::num::NonZeroIsize"],
        prim_targets: ["core::primitive::isize", "std::primitive::isize"],
        int_ty: ConstIntTy::Isize,
        is_unsigned: false,
    },
];

fn lookup_nonzero_spec(name: &str) -> Option<NonZeroSpec> {
    NONZERO_SPECS.iter().copied().find(|s| s.nz_name == name)
}

fn lookup_nonzero_spec_by_prim(prim: &str) -> Option<NonZeroSpec> {
    NONZERO_SPECS
        .iter()
        .copied()
        .find(|s| s.int_ty.prim_name() == prim)
}

fn nonzero_resolve_targets(spec: NonZeroSpec, is_generic: bool) -> &'static [&'static str] {
    if is_generic {
        &["core::num::NonZero", "std::num::NonZero"]
    } else {
        NONZERO_SPECS
            .iter()
            .find(|s| s.nz_name == spec.nz_name)
            .map_or(&[], |s| &s.targets[..])
    }
}

enum NonZeroPrimRef {
    Bare(&'static str, SyntaxNode),
    Qualified(SyntaxNode),
}

impl NonZeroPrimRef {
    fn resolve(&self, spec: NonZeroSpec, ctx: &RuleCtx<'_>) -> Tri {
        match self {
            Self::Bare(prim, at) => ctx.is_primitive_unshadowed(prim, at),
            Self::Qualified(path_node) => ctx.resolves_to(path_node, &spec.prim_targets),
        }
    }
}

struct NonZeroNewMatch {
    qual: ast::Path,
    spec: NonZeroSpec,
    arg: SyntaxNode,
    generic_prim: Option<NonZeroPrimRef>,
}

/// Extracts `NonZero*::new(arg)` or `NonZero::<T>::new(arg)`.
fn match_nonzero_new_call(expr: &SyntaxNode) -> Option<NonZeroNewMatch> {
    let (callee, c_args) = ast_utils::match_call(expr)?;
    if c_args.len() != 1 {
        return None;
    }
    let pe = ast::PathExpr::cast(ast_utils::peel_parens(&callee))?;
    let path = pe.path()?;
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        return None;
    }
    let qual = path.qualifier()?;
    let (_lc, segs) = extract_path_segments(qual.syntax())?;
    let last = segs.last()?.as_str();
    let (spec, generic_prim) = if last == "NonZero" {
        let gen_list = qual.segment()?.generic_arg_list()?;
        let mut g_args = gen_list.generic_args();
        let Some(ast::GenericArg::TypeArg(ta)) = g_args.next() else {
            return None;
        };
        if g_args.next().is_some() {
            return None;
        }
        let ty_path = ast::PathType::cast(ta.ty()?.syntax().clone())?.path()?;
        let (ty_lc, ty_segs) = extract_path_segments(ty_path.syntax())?;
        let (prim, is_bare) = match ty_segs.as_slice() {
            [prim] if !ty_lc => (prim.as_str(), true),
            [root, prim_mod, prim]
                if matches!(root.as_str(), "core" | "std") && prim_mod == "primitive" =>
            {
                (prim.as_str(), false)
            }
            _ => return None,
        };
        let spec = lookup_nonzero_spec_by_prim(prim)?;
        let prim_ref = if is_bare {
            NonZeroPrimRef::Bare(spec.int_ty.prim_name(), ty_path.syntax().clone())
        } else {
            NonZeroPrimRef::Qualified(ty_path.syntax().clone())
        };
        (spec, Some(prim_ref))
    } else {
        (lookup_nonzero_spec(last)?, None)
    };
    Some(NonZeroNewMatch {
        qual,
        spec,
        arg: c_args.into_iter().next()?,
        generic_prim,
    })
}

/// Extracts `NonZero*::new(arg).ok_or("<lit>")?`.
fn match_nonzero_ok_or_try(n: &SyntaxNode) -> Option<NonZeroNewMatch> {
    let try_expr = ast::TryExpr::cast(n.clone())?;
    let inner = try_expr.expr()?;
    let (recv, m, args) = ast_utils::match_method_call(&ast_utils::peel_parens(inner.syntax()))?;
    if strip_raw_ident(m.text()) != "ok_or"
        || args.len() != 1
        || parse_string_literal_value(&ast_utils::peel_parens(&args[0])).is_none()
    {
        return None;
    }
    match_nonzero_new_call(&recv)
}

fn is_unwrap_or_literal_expect(method_name: &str, args: &[SyntaxNode]) -> bool {
    match method_name {
        "unwrap" => args.is_empty(),
        "expect" => {
            args.len() == 1
                && parse_string_literal_value(&ast_utils::peel_parens(&args[0])).is_some()
        }
        _ => false,
    }
}

/// Returns `(assoc_name, prim_ref)` when `arg` is a constant boundary matching `spec`
/// (`1` for unsigned `::MIN`, `<prim>::MAX` for `::MAX`, `<signed_prim>::MIN` for signed `::MIN`).
/// `prim_ref` must be verified against local shadowing (both bare `u8::MAX` and qualified
/// `core::primitive::u8::MAX`, which could resolve to a local `mod core`).
fn nonzero_min_max_assoc(
    spec: NonZeroSpec,
    arg: &SyntaxNode,
) -> Option<(&'static str, Option<NonZeroPrimRef>)> {
    let peeled = ast_utils::peel_parens(arg);
    if spec.is_unsigned
        && let Some(eval) = eval_const_int_typed(&peeled, spec.int_ty)
        && eval.portable_ptr_width
        && eval.value == ConstIntVal::Unsigned(1)
    {
        return Some(("MIN", None));
    }
    if let Some(pe) = ast::PathExpr::cast(peeled)
        && let Some(path) = pe.path()
        && let Some((lc, segs)) = extract_path_segments(path.syntax())
    {
        let prim_and_assoc = match segs.as_slice() {
            [prim, assoc] if !lc => Some((prim.as_str(), assoc.as_str(), true)),
            [root, prim_mod, prim, assoc]
                if matches!(root.as_str(), "core" | "std") && prim_mod == "primitive" =>
            {
                Some((prim.as_str(), assoc.as_str(), false))
            }
            _ => None,
        };
        if let Some((prim, assoc, is_bare)) = prim_and_assoc
            && prim == spec.int_ty.prim_name()
        {
            let prim_ref = if is_bare {
                Some(NonZeroPrimRef::Bare(spec.int_ty.prim_name(), arg.clone()))
            } else {
                let qual_node = path.qualifier()?.syntax().clone();
                Some(NonZeroPrimRef::Qualified(qual_node))
            };
            if assoc == "MAX" {
                return Some(("MAX", prim_ref));
            }
            if !spec.is_unsigned && assoc == "MIN" {
                return Some(("MIN", prim_ref));
            }
        }
    }
    None
}

fn check_nonzero_min_max(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if n.kind() == SyntaxKind::TRY_EXPR {
        let Some(m) = match_nonzero_ok_or_try(n) else {
            return;
        };
        let is_generic = m.generic_prim.is_some();
        if is_generic && ctx.node_ctx(n).effective_msrv < RustMinorVersion::new(1, 79) {
            ctx.reject(n, "`core::num::NonZero<T>` requires Rust >= 1.79");
            return;
        }
        let Some((assoc, arg_prim)) = nonzero_min_max_assoc(m.spec, &m.arg) else {
            return;
        };
        if let Some(ref gp) = m.generic_prim
            && gp.resolve(m.spec, ctx) == Tri::No
        {
            ctx.reject(
                n,
                "primitive integer type argument is shadowed in local scope",
            );
            return;
        }
        if let Some(ref ap) = arg_prim
            && ap.resolve(m.spec, ctx) == Tri::No
        {
            ctx.reject(
                n,
                "primitive integer constant path is shadowed in local scope",
            );
            return;
        }
        let res = ctx.resolves_to(m.qual.syntax(), nonzero_resolve_targets(m.spec, is_generic));
        if res == Tri::No {
            return;
        }
        let repl = format!("{}::{assoc}", m.qual.syntax().text());
        let note = if res == Tri::Yes {
            "removes fallible `.ok_or(...)?` error path; verify surrounding return type and error inference still compile"
        } else {
            "verify `NonZero*` resolves to the exact standard library `core::num` type and removing `.ok_or(...)?` still compiles"
        };
        let _ = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .const_ok(true)
            .downgrade_to_check(note)
            .verified_by(VerifiedBy::Build);
        return;
    }

    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if !is_unwrap_or_literal_expect(m_name, &args) {
        return;
    }
    let Some(nz) = match_nonzero_new_call(&recv) else {
        return;
    };
    let is_generic = nz.generic_prim.is_some();
    if is_generic && ctx.node_ctx(n).effective_msrv < RustMinorVersion::new(1, 79) {
        ctx.reject(n, "`core::num::NonZero<T>` requires Rust >= 1.79");
        return;
    }
    let Some((assoc, arg_prim)) = nonzero_min_max_assoc(nz.spec, &nz.arg) else {
        return;
    };
    let gen_prim_res = nz
        .generic_prim
        .as_ref()
        .map_or(Tri::Yes, |gp| gp.resolve(nz.spec, ctx));
    if gen_prim_res == Tri::No {
        ctx.reject(
            n,
            "primitive integer type argument is shadowed in local scope",
        );
        return;
    }
    let arg_prim_res = arg_prim
        .as_ref()
        .map_or(Tri::Yes, |ap| ap.resolve(nz.spec, ctx));
    if arg_prim_res == Tri::No {
        ctx.reject(
            n,
            "primitive integer constant path is shadowed in local scope",
        );
        return;
    }
    let res = ctx.resolves_to(
        nz.qual.syntax(),
        nonzero_resolve_targets(nz.spec, is_generic),
    );
    if res == Tri::No {
        return;
    }
    let repl = format!("{}::{assoc}", nz.qual.syntax().text());
    let emit_range = ast_utils::non_attr_range(n);
    let mut eb = ctx.emit(emit_range, Some(repl)).const_ok(true);
    let mut notes = Vec::new();
    if res != Tri::Yes || gen_prim_res != Tri::Yes || arg_prim_res != Tri::Yes {
        notes.push(
            "verify `NonZero*` and primitive integer type resolve to exact standard library items"
                .to_string(),
        );
    }
    if !is_generic && let Some(NonZeroPrimRef::Bare(prim, _)) = arg_prim.as_ref() {
        eb = eb.removes_import(*prim, false);
        if super::import_may_become_unused(n, prim, emit_range, false, |_| false) {
            notes.push(format!(
                "removing `{prim}::{assoc}` may leave imported `{prim}` unused under `-D warnings`"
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

fn is_screaming_const_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn collect_generic_param_names(
    list: Option<ast::GenericParamList>,
    disallowed: &mut FxHashSet<String>,
) {
    let Some(list) = list else { return };
    for param in list.generic_params() {
        match param {
            ast::GenericParam::TypeParam(tp) => {
                if let Some(name) = tp.name() {
                    disallowed.insert(strip_raw_ident(name.text()).to_string());
                }
            }
            ast::GenericParam::ConstParam(cp) => {
                if let Some(name) = cp.name() {
                    disallowed.insert(strip_raw_ident(name.text()).to_string());
                }
            }
            ast::GenericParam::LifetimeParam(_) => {}
        }
    }
}

fn collect_pat_name_tokens(pat_root: &SyntaxNode, disallowed: &mut FxHashSet<String>) {
    for name in pat_root
        .descendants()
        .filter(|d| d.kind() == SyntaxKind::NAME)
    {
        disallowed.insert(strip_raw_ident(&name.text().to_string()).to_string());
    }
}

fn collect_non_const_path_idents_from_tree(
    anchor: &SyntaxNode,
    disallowed: &mut FxHashSet<String>,
) {
    let mut root = anchor.clone();
    let mut prev: Option<SyntaxNode> = None;
    for anc in anchor.ancestors() {
        root = anc.clone();
        if let Some(f) = ast::Fn::cast(anc.clone()) {
            collect_generic_param_names(f.generic_param_list(), disallowed);
            if let Some(pl) = f.param_list() {
                collect_pat_name_tokens(pl.syntax(), disallowed);
            }
        } else if let Some(im) = ast::Impl::cast(anc.clone()) {
            collect_generic_param_names(im.generic_param_list(), disallowed);
        } else if let Some(tr) = ast::Trait::cast(anc.clone()) {
            collect_generic_param_names(tr.generic_param_list(), disallowed);
        } else if let Some(st) = ast::Struct::cast(anc.clone()) {
            collect_generic_param_names(st.generic_param_list(), disallowed);
        } else if let Some(en) = ast::Enum::cast(anc.clone()) {
            collect_generic_param_names(en.generic_param_list(), disallowed);
        } else if let Some(un) = ast::Union::cast(anc.clone()) {
            collect_generic_param_names(un.generic_param_list(), disallowed);
        } else if let Some(ta) = ast::TypeAlias::cast(anc.clone()) {
            collect_generic_param_names(ta.generic_param_list(), disallowed);
        } else if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
            if let Some(pl) = cl.param_list() {
                collect_pat_name_tokens(pl.syntax(), disallowed);
            }
        } else if let Some(ie) = ast::IfExpr::cast(anc.clone()) {
            let in_else = prev
                .as_ref()
                .zip(ie.else_branch())
                .is_some_and(|(p, eb)| match eb {
                    ast::ElseBranch::Block(b) => b.syntax() == p,
                    ast::ElseBranch::IfExpr(i) => i.syntax() == p,
                });
            if !in_else && let Some(cond) = ie.condition() {
                for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                    if let Some(pat) = le.pat() {
                        collect_pat_name_tokens(pat.syntax(), disallowed);
                    }
                }
            }
        } else if let Some(we) = ast::WhileExpr::cast(anc.clone()) {
            if let Some(cond) = we.condition() {
                for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                    if let Some(pat) = le.pat() {
                        collect_pat_name_tokens(pat.syntax(), disallowed);
                    }
                }
            }
        } else if let Some(fe) = ast::ForExpr::cast(anc.clone()) {
            if prev
                .as_ref()
                .zip(fe.loop_body())
                .is_some_and(|(p, b)| b.syntax() == p)
                && let Some(pat) = fe.pat()
            {
                collect_pat_name_tokens(pat.syntax(), disallowed);
            }
        } else if let Some(arm) = ast::MatchArm::cast(anc.clone()) {
            if let Some(pat) = arm.pat()
                && prev.as_ref() != Some(pat.syntax())
            {
                collect_pat_name_tokens(pat.syntax(), disallowed);
            }
        } else if anc.kind() == SyntaxKind::STMT_LIST {
            let cur_stmt_start = prev.as_ref().map(|p| p.text_range().start());
            for stmt in anc.children() {
                if cur_stmt_start.is_some_and(|cs| stmt.text_range().end() > cs) {
                    continue;
                }
                if let Some(ls) = ast::LetStmt::cast(stmt)
                    && let Some(pat) = ls.pat()
                {
                    collect_pat_name_tokens(pat.syntax(), disallowed);
                }
            }
        }
        prev = Some(anc);
    }

    // Reject any `static` item declared in the same file/fragment (`static` cannot be read in `const`).
    for st in root.descendants().filter_map(ast::Static::cast) {
        if let Some(name) = st.name() {
            disallowed.insert(strip_raw_ident(name.text()).to_string());
        }
    }
}

fn collect_non_const_path_idents(node: &SyntaxNode, ctx: &RuleCtx<'_>) -> FxHashSet<String> {
    let mut disallowed = FxHashSet::default();
    collect_non_const_path_idents_from_tree(node, &mut disallowed);
    for ih in ctx.intermediate_hosts() {
        collect_non_const_path_idents_from_tree(ih, &mut disallowed);
    }
    let host_anchor = ctx.scope_anchor_for(node);
    if host_anchor != node {
        collect_non_const_path_idents_from_tree(host_anchor, &mut disallowed);
    }
    disallowed
}

/// Returns `true` when replacing `n` with a block expression `const { ... }` requires surrounding
/// parentheses `(const { ... })` because `n` stands at the leftmost position of an infix expression
/// (`BIN_EXPR`, `RANGE_EXPR`, `CAST_EXPR`) directly inside a statement (`STMT_LIST` / `EXPR_STMT`)
/// or `MATCH_ARM` body, where Rust's parser terminates an `ExpressionWithBlock` before infix ops.
fn const_block_needs_parens(n: &SyntaxNode) -> bool {
    let mut cur = n.clone();
    let mut crossed_infix = false;
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            SyntaxKind::BIN_EXPR | SyntaxKind::RANGE_EXPR | SyntaxKind::CAST_EXPR => {
                let first_expr = parent.children().find(|c| ast::Expr::can_cast(c.kind()));
                if first_expr.as_ref() == Some(&cur) {
                    crossed_infix = true;
                    cur = parent;
                } else {
                    return false;
                }
            }
            SyntaxKind::STMT_LIST | SyntaxKind::EXPR_STMT => return crossed_infix,
            SyntaxKind::MATCH_ARM => {
                return crossed_infix
                    && ast::MatchArm::cast(parent)
                        .and_then(|arm| arm.expr())
                        .is_some_and(|e| e.syntax() == &cur);
            }
            _ => return false,
        }
    }
    false
}

fn format_const_block(inner: &str, needs_parens: bool) -> String {
    if needs_parens {
        format!("(const {{ {inner} }})")
    } else {
        format!("const {{ {inner} }}")
    }
}

/// Returns `(all_valid, has_const_path)` for an expression composed strictly of integer literals,
/// concrete SCREAMING_SNAKE_CASE constant paths, parentheses, unary `-`, and arithmetic/bitwise ops.
fn inspect_const_path_expr(node: &SyntaxNode, disallowed: &FxHashSet<String>) -> (bool, bool) {
    let e = ast_utils::peel_parens(node);
    if parse_int_literal_node(&e).is_some() {
        return (true, false);
    }
    match e.kind() {
        SyntaxKind::PATH_EXPR => {
            if e.descendants()
                .any(|d| d.kind() == SyntaxKind::GENERIC_ARG_LIST)
            {
                return (false, false);
            }
            let Some(pe) = ast::PathExpr::cast(e) else {
                return (false, false);
            };
            let Some(path) = pe.path() else {
                return (false, false);
            };
            let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
                return (false, false);
            };
            let Some(first) = segs.first().map(String::as_str) else {
                return (false, false);
            };
            let Some(last) = segs.last().map(String::as_str) else {
                return (false, false);
            };
            if first == "Self" || (segs.len() == 1 && first == "self") {
                return (false, false);
            }
            if segs.iter().any(|s| disallowed.contains(s)) {
                return (false, false);
            }
            // Reject `u8::MIN`..`usize::MIN` (always 0, so `NonZero*::new(u*::MIN)` always panics).
            if last == "MIN"
                && segs.len() >= 2
                && matches!(
                    segs[segs.len() - 2].as_str(),
                    "u8" | "u16" | "u32" | "u64" | "u128" | "usize"
                )
            {
                return (false, false);
            }
            if !is_screaming_const_ident(last) {
                return (false, false);
            }
            (true, true)
        }
        SyntaxKind::PREFIX_EXPR => {
            let Some(op) = e
                .children_with_tokens()
                .filter_map(|el| el.into_token())
                .find(|t| !is_noise_kind(t.kind()))
            else {
                return (false, false);
            };
            if op.kind() != SyntaxKind::MINUS {
                return (false, false);
            }
            let Some(inner) = e.last_child() else {
                return (false, false);
            };
            inspect_const_path_expr(&inner, disallowed)
        }
        SyntaxKind::BIN_EXPR => {
            let Some(op) = e
                .children_with_tokens()
                .filter_map(|el| el.into_token())
                .find(|t| !is_noise_kind(t.kind()))
            else {
                return (false, false);
            };
            let valid_op = matches!(
                op.kind(),
                SyntaxKind::PLUS
                    | SyntaxKind::MINUS
                    | SyntaxKind::STAR
                    | SyntaxKind::SLASH
                    | SyntaxKind::PERCENT
                    | SyntaxKind::SHL
                    | SyntaxKind::SHR
                    | SyntaxKind::AMP
                    | SyntaxKind::PIPE
                    | SyntaxKind::CARET
            );
            if !valid_op {
                return (false, false);
            }
            let mut kids = e.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let (Some(lhs), Some(rhs)) = (kids.next(), kids.next()) else {
                return (false, false);
            };
            if kids.next().is_some() {
                return (false, false);
            }
            let (l_ok, l_path) = inspect_const_path_expr(&lhs, disallowed);
            let (r_ok, r_path) = inspect_const_path_expr(&rhs, disallowed);
            (l_ok && r_ok, l_path || r_path)
        }
        _ => (false, false),
    }
}

fn check_nonzero_const_block(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let in_const = ctx.in_const(n);
    if in_const != Some(false) {
        if in_const == Some(true) {
            ctx.reject(n, "expression is already inside a `const` context");
        }
        return;
    }
    // Defense in depth: avoid double-wrapping if already inside an inline `const { ... }`.
    let inside_const_block = n.ancestors().any(|a| {
        a.kind() == SyntaxKind::BLOCK_EXPR
            && a.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::CONST_KW)
    });
    if inside_const_block {
        ctx.reject(
            n,
            "expression is already wrapped in a `const { ... }` block",
        );
        return;
    }

    let needs_parens = const_block_needs_parens(n);

    // Form C: `NonZero*::new(<proven_nonzero_lit>).ok_or("<lit>")?` -> `const { NonZero*::new(<arg>).unwrap() }`
    if n.kind() == SyntaxKind::TRY_EXPR {
        let Some(nz) = match_nonzero_ok_or_try(n) else {
            return;
        };
        let is_generic = nz.generic_prim.is_some();
        if let Some(ref gp) = nz.generic_prim
            && gp.resolve(nz.spec, ctx) == Tri::No
        {
            ctx.reject(
                n,
                "primitive integer type argument is shadowed in local scope",
            );
            return;
        }
        // Defer boundary forms (`1` -> `::MIN`, `<prim>::MAX` -> `::MAX`, `<signed>::MIN` -> `::MIN`)
        // to `nonzero-min-max` (Rust 1.70).
        if nonzero_min_max_assoc(nz.spec, &nz.arg).is_some() {
            ctx.reject(
                n,
                "constant boundary is handled by `nonzero-min-max` (Rust 1.70)",
            );
            return;
        }
        let Some(eval) = eval_const_int_typed(&nz.arg, nz.spec.int_ty) else {
            return;
        };
        if eval.value.is_zero() {
            return;
        }
        let res = ctx.resolves_to(
            nz.qual.syntax(),
            nonzero_resolve_targets(nz.spec, is_generic),
        );
        if res == Tri::No {
            return;
        }
        let inner = format!(
            "{}::new({}).unwrap()",
            nz.qual.syntax().text(),
            nz.arg.text()
        );
        let repl = format_const_block(&inner, needs_parens);
        let note = if res == Tri::Yes {
            "removes fallible `.ok_or(...)?` error path; verify surrounding return type and error inference still compile"
        } else {
            "verify `NonZero*` resolves to the exact standard library `core::num` type and removing `.ok_or(...)?` still compiles"
        };
        let _ = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .downgrade_to_check(note)
            .verified_by(VerifiedBy::Build);
        return;
    }

    // Forms A & B: `NonZero*::new(<const_nonzero>).unwrap()` / `.expect("<lit>")`
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if !is_unwrap_or_literal_expect(m_name, &args) {
        return;
    }
    let Some(nz) = match_nonzero_new_call(&recv) else {
        return;
    };
    let is_generic = nz.generic_prim.is_some();
    let gen_prim_res = nz
        .generic_prim
        .as_ref()
        .map_or(Tri::Yes, |gp| gp.resolve(nz.spec, ctx));
    if gen_prim_res == Tri::No {
        ctx.reject(
            n,
            "primitive integer type argument is shadowed in local scope",
        );
        return;
    }
    // Defer boundary forms (`1` -> `::MIN`, `<prim>::MAX` -> `::MAX`, `<signed>::MIN` -> `::MIN`)
    // to `nonzero-min-max` (Rust 1.70), even when `nonzero-const-block` is queried on its own.
    if nonzero_min_max_assoc(nz.spec, &nz.arg).is_some() {
        ctx.reject(
            n,
            "constant boundary is handled by `nonzero-min-max` (Rust 1.70)",
        );
        return;
    }
    let res = ctx.resolves_to(
        nz.qual.syntax(),
        nonzero_resolve_targets(nz.spec, is_generic),
    );
    if res == Tri::No {
        return;
    }

    let range = ast_utils::non_attr_range(n);
    let expr_text = &ctx.tree_text[usize::from(range.start())..usize::from(range.end())];

    // Form A: proven non-zero integer literal / exact target-width literal arithmetic -> MachineApplicable.
    if let Some(eval) = eval_const_int_typed(&nz.arg, nz.spec.int_ty) {
        if eval.value.is_zero() {
            return;
        }
        let repl = format_const_block(expr_text, needs_parens);
        let mut eb = ctx.emit(range, Some(repl));
        if res != Tri::Yes || gen_prim_res != Tri::Yes {
            eb = eb
                .downgrade_to_check("verify `NonZero*` resolves to `core::num::NonZero*`")
                .verified_by(VerifiedBy::Build);
        } else if !eval.portable_ptr_width {
            eb = eb
                .downgrade_to_check("verify constant fits target pointer width")
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
        return;
    }

    // Form B: pure const-path expression (e.g. `Semaphore::MAX_PERMITS + 1`) -> MaybeIncorrect (build-verified).
    let disallowed = collect_non_const_path_idents(n, ctx);
    let (all_valid, has_const_path) = inspect_const_path_expr(&nz.arg, &disallowed);
    if all_valid && has_const_path {
        let repl = format_const_block(expr_text, needs_parens);
        let note = if res == Tri::Yes {
            "verify constant expression is non-zero and valid in a `const` block"
        } else {
            "verify `NonZero*` resolves to `core::num::NonZero*` and constant expression is non-zero in a `const` block"
        };
        let _ = ctx
            .emit(range, Some(repl))
            .downgrade_to_check(note)
            .verified_by(VerifiedBy::Build);
    }
}

// ============================================================================
// 1. `duration-units` (1.91::lib::duration_constructors_lite, C1)
// ============================================================================

pub(crate) const DURATION_UNITS: RuleSpec = RuleSpec {
    id: "duration-units",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["from_secs"]),
    dispatch: DispatchHints {
        call_names: &["from_secs"],
        ..DispatchHints::DEFAULT
    },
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
    if expr_has_additive_op(&arg) {
        ctx.reject(
            n,
            "composite additive duration expression preserves mixed-unit readability",
        );
        return;
    }
    let Some(eval) = eval_const_int_typed(&arg, ConstIntTy::U64) else {
        ctx.reject(
            n,
            "argument to `Duration::from_secs` is not a valid `u64` constant integer expression",
        );
        return;
    };
    let Some(secs) = eval.value.as_u128() else {
        ctx.reject(n, "duration seconds must be non-negative");
        return;
    };
    if secs < 60 {
        ctx.reject(n, "duration is smaller than 60 seconds");
        return;
    }
    let suf = eval.suffix.as_deref().unwrap_or("");
    let (method, rendered_arg) = if secs % 3600 == 0 {
        if let Some(preserved) = preserve_multiday_hour_factors(&arg, secs) {
            ("from_hours", preserved)
        } else if is_opaque_multiday_product(&arg, secs) {
            ctx.reject(
                n,
                "multi-factor day/year duration expression preserves unit readability",
            );
            return;
        } else {
            ("from_hours", format!("{}{suf}", secs / 3600))
        }
    } else if secs % 60 == 0 {
        ("from_mins", format!("{}{suf}", secs / 60))
    } else {
        ctx.reject(n, "second count is not an exact multiple of 60 or 3600");
        return;
    };
    let repl = format!("{}::{method}({rendered_arg})", qual.syntax().text());
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .specificity(30);
    if res == Tri::Unknown {
        eb = eb
            .downgrade_to_check("verify `Duration` resolves to `core::time::Duration`")
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

fn expr_has_additive_op(expr: &SyntaxNode) -> bool {
    expr.descendants().any(|node| {
        ast::BinExpr::cast(node).is_some_and(|bin| {
            matches!(
                bin.op_kind(),
                Some(ast::BinaryOp::ArithOp(
                    ast::ArithOp::Add | ast::ArithOp::Sub
                ))
            )
        })
    })
}

/// For self-documenting multi-day/year products ending in `* 60 * 60` or `* 3600` (e.g.
/// `10 * 365 * 24 * 60 * 60` or `14 * 24 * 60 * 60`), strips only the seconds-per-hour tail so
/// `Duration::from_hours(10 * 365 * 24)` / `Duration::from_hours(14 * 24)` preserves the author's
/// day/year factors instead of erasing them into `87600` / `336`.
fn preserve_multiday_hour_factors(arg: &SyntaxNode, secs: u128) -> Option<String> {
    if secs < 86_400 {
        return None;
    }
    let bin = ast::BinExpr::cast(arg.clone())?;
    if bin.op_kind() != Some(ast::BinaryOp::ArithOp(ast::ArithOp::Mul)) {
        return None;
    }
    let (lhs, rhs) = (bin.lhs()?, bin.rhs()?);
    let rhs_val = eval_const_int_typed(rhs.syntax(), ConstIntTy::U64)?
        .value
        .as_u128()?;
    let prefix = if rhs_val == 3600 {
        ast_utils::peel_parens(lhs.syntax())
    } else if rhs_val == 60 {
        let inner_bin = ast::BinExpr::cast(ast_utils::peel_parens(lhs.syntax()))?;
        if inner_bin.op_kind() != Some(ast::BinaryOp::ArithOp(ast::ArithOp::Mul)) {
            return None;
        }
        let (ll, lr) = (inner_bin.lhs()?, inner_bin.rhs()?);
        let lr_val = eval_const_int_typed(lr.syntax(), ConstIntTy::U64)?
            .value
            .as_u128()?;
        if lr_val != 60 {
            return None;
        }
        ast_utils::peel_parens(ll.syntax())
    } else {
        return None;
    };
    // Only preserve when the remaining prefix itself has multiple factors (e.g. `14 * 24`, `10 * 365 * 24`).
    let prefix_bin = ast::BinExpr::cast(prefix.clone())?;
    if prefix_bin.op_kind() != Some(ast::BinaryOp::ArithOp(ast::ArithOp::Mul)) {
        return None;
    }
    let prefix_val = eval_const_int_typed(&prefix, ConstIntTy::U64)?
        .value
        .as_u128()?;
    (prefix_val == secs / 3600).then(|| prefix.text().to_string())
}

fn is_opaque_multiday_product(arg: &SyntaxNode, secs: u128) -> bool {
    if secs <= 86_400 {
        return false;
    }
    let mul_count = arg
        .descendants()
        .filter(|node| {
            ast::BinExpr::cast(node.clone())
                .is_some_and(|b| b.op_kind() == Some(ast::BinaryOp::ArithOp(ast::ArithOp::Mul)))
        })
        .count();
    if mul_count >= 3 {
        return true;
    }
    // Preserve multi-day products written with `86_400` (seconds/day) or reordered day/year
    // chains like `3600 * 24 * 7` instead of folding them into opaque hour totals (`168`).
    if mul_count >= 1 && expr_has_const_factor(arg, &[86_400]) {
        return true;
    }
    mul_count >= 2 && expr_has_const_factor(arg, &[24, 365])
}

fn expr_has_const_factor(arg: &SyntaxNode, targets: &[u128]) -> bool {
    arg.descendants().any(|node| {
        node.kind() == SyntaxKind::LITERAL
            && eval_const_int_typed(&node, ConstIntTy::U64)
                .and_then(|e| e.value.as_u128())
                .is_some_and(|v| targets.contains(&v))
    })
}

// ============================================================================
// 28. `int-lowest-highest-one` (1.97::lib::int_lowest_highest_one, C3)
// 29. `uint-bit-width` (1.97::lib::uint_bit_width, C3)
// ============================================================================

pub(crate) const INT_LOWEST_HIGHEST_ONE: RuleSpec = RuleSpec {
    id: "int-lowest-highest-one",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["trailing_zeros", "leading_zeros"]),
    dispatch: DispatchHints {
        method_names: &["then"],
        if_expr_mask: green_masks::IF_INT_LOWEST_HIGHEST_ONE,
        ..DispatchHints::DEFAULT
    },
    check: check_int_lowest_highest_one,
};

pub(crate) const UINT_BIT_WIDTH: RuleSpec = RuleSpec {
    id: "uint-bit-width",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::all_idents(&["BITS", "leading_zeros"]),
    dispatch: DispatchHints {
        bin_expr_mask: green_masks::BIN_UINT_BIT_WIDTH,
        ..DispatchHints::DEFAULT
    },
    check: check_uint_bit_width,
};

const UNSIGNED_INT_TYS: &[&str] = &["u8", "u16", "u32", "u64", "u128", "usize"];
const SIGNED_INT_TYS: &[&str] = &["i8", "i16", "i32", "i64", "i128", "isize"];

fn parse_int_bits_path(expr: &SyntaxNode, unsigned_only: bool) -> bool {
    let peeled = ast_utils::peel_parens(expr);
    let Some(pe) = ast::PathExpr::cast(peeled) else {
        return false;
    };
    let Some(path) = pe.path() else {
        return false;
    };
    let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
        return false;
    };
    let ty = match segs.as_slice() {
        [ty, bits] if bits == "BITS" => ty.as_str(),
        [root, prim, ty, bits]
            if (root == "core" || root == "std") && prim == "primitive" && bits == "BITS" =>
        {
            ty.as_str()
        }
        _ => return false,
    };
    UNSIGNED_INT_TYS.contains(&ty) || (!unsigned_only && SIGNED_INT_TYS.contains(&ty))
}

fn match_int_lit_val(expr: &SyntaxNode, expected: u128) -> bool {
    parse_int_literal_node(&ast_utils::peel_parens(expr)).is_some_and(|p| {
        p.unsigned == Some(expected)
            || i128::try_from(expected).is_ok_and(|signed| p.signed == Some(signed))
    })
}

fn match_nonzero_cond(cond: &SyntaxNode, expected_eq_zero: bool) -> Option<SyntaxNode> {
    let op = if expected_eq_zero {
        SyntaxKind::EQ2
    } else {
        SyntaxKind::NEQ
    };
    let (lhs, rhs) = ast_utils::match_bin_op(cond, op)?;
    if match_int_lit_val(&rhs, 0) {
        Some(ast_utils::peel_parens(&lhs))
    } else if match_int_lit_val(&lhs, 0) {
        Some(ast_utils::peel_parens(&rhs))
    } else {
        None
    }
}

fn match_leading_zeros_0(expr: &SyntaxNode) -> Option<SyntaxNode> {
    let (recv, m, args) = ast_utils::match_method_call(expr)?;
    if strip_raw_ident(m.text()) == "leading_zeros" && args.is_empty() {
        Some(recv)
    } else {
        None
    }
}

fn match_one_pos_expr(expr: &SyntaxNode) -> Option<(&'static str, SyntaxNode)> {
    let e = ast_utils::peel_blocks_and_parens(expr);
    if let Some((recv, m, args)) = ast_utils::match_method_call(&e)
        && strip_raw_ident(m.text()) == "trailing_zeros"
        && args.is_empty()
    {
        return Some(("lowest_one", recv));
    }
    if let Some((lhs, rhs)) = ast_utils::match_bin_op(&e, SyntaxKind::MINUS) {
        // Form 1: `(T::BITS - 1) - x.leading_zeros()`
        if let Some(recv) = match_leading_zeros_0(&rhs)
            && let Some((bits_expr, one_expr)) = ast_utils::match_bin_op(&lhs, SyntaxKind::MINUS)
            && parse_int_bits_path(&bits_expr, false)
            && match_int_lit_val(&one_expr, 1)
        {
            return Some(("highest_one", recv));
        }
        // Form 2: `(T::BITS - x.leading_zeros()) - 1`
        if match_int_lit_val(&rhs, 1)
            && let Some((bits_expr, lz_expr)) = ast_utils::match_bin_op(&lhs, SyntaxKind::MINUS)
            && parse_int_bits_path(&bits_expr, false)
            && let Some(recv) = match_leading_zeros_0(&lz_expr)
        {
            return Some(("highest_one", recv));
        }
    }
    None
}

fn check_int_lowest_highest_one(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if n.kind() == SyntaxKind::METHOD_CALL_EXPR {
        let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
            return;
        };
        if strip_raw_ident(m.text()) != "then" || args.len() != 1 {
            return;
        }
        let Some(target_x) = match_nonzero_cond(&recv, false) else {
            return;
        };
        let Some(closure) = ast::ClosureExpr::cast(ast_utils::peel_parens(&args[0])) else {
            return;
        };
        if closure.async_token().is_some()
            || closure.const_token().is_some()
            || closure
                .param_list()
                .is_none_or(|pl| pl.params().next().is_some())
        {
            return;
        }
        let Some(body) = closure.body() else { return };
        let Some((method, bit_recv)) = match_one_pos_expr(body.syntax()) else {
            return;
        };
        if !same_pure_expr(&target_x, &bit_recv) {
            return;
        }
        let repl = format!("{}.{method}()", sugg::recv(&target_x));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .specificity(30)
            .verified_by(VerifiedBy::Reading)
            .preserved_holes(vec![target_x.text_range()]);
        return;
    }

    let Some(if_expr) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    if super::is_else_if_branch(n) {
        ctx.reject(
            n,
            "cannot replace an `else if` branch with a bare expression",
        );
        return;
    }
    let (Some(cond), Some(then_blk), Some(ast::ElseBranch::Block(else_blk))) = (
        if_expr.condition(),
        if_expr.then_branch(),
        if_expr.else_branch(),
    ) else {
        return;
    };
    if ctx.is_unshadowed_prelude("None", n) == Tri::No
        || ctx.is_unshadowed_prelude("Some", n) == Tri::No
    {
        return;
    }
    let (target_x, zero_node, some_node) = if let Some(x) = match_nonzero_cond(cond.syntax(), true)
    {
        (x, then_blk.syntax(), else_blk.syntax())
    } else if let Some(x) = match_nonzero_cond(cond.syntax(), false) {
        (x, else_blk.syntax(), then_blk.syntax())
    } else {
        return;
    };
    let zero_peeled = ast_utils::peel_blocks_and_parens(zero_node);
    let zero_is_none = ast::PathExpr::cast(zero_peeled.clone())
        .and_then(|pe| pe.path())
        .and_then(|p| p.segment())
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "None")
        && ctx.resolves_to(
            &zero_peeled,
            &["core::option::Option::None", "std::option::Option::None"],
        ) != Tri::No;
    if !zero_is_none {
        return;
    }
    let some_peeled = ast_utils::peel_blocks_and_parens(some_node);
    let Some((callee, some_args)) = ast_utils::match_call(&some_peeled) else {
        return;
    };
    if some_args.len() != 1
        || ctx.resolves_to(
            &ast_utils::peel_parens(&callee),
            &["core::option::Option::Some", "std::option::Option::Some"],
        ) == Tri::No
    {
        return;
    }
    let Some((method, bit_recv)) = match_one_pos_expr(&some_args[0]) else {
        return;
    };
    if !same_pure_expr(&target_x, &bit_recv) {
        return;
    }
    let repl = format!("{}.{method}()", sugg::recv(&target_x));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .specificity(30)
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![target_x.text_range()]);
}

fn check_uint_bit_width(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((lhs, rhs)) = ast_utils::match_bin_op(n, SyntaxKind::MINUS) else {
        return;
    };
    if !parse_int_bits_path(&lhs, true) {
        return;
    }
    let Some(recv) = match_leading_zeros_0(&rhs) else {
        return;
    };
    let repl = format!("{}.bit_width()", sugg::recv(&recv));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![recv.text_range()]);
}
