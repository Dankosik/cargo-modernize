//! Slice, `Vec`, and iterator modernization rules.

use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{Tri, is_unused_after_stmt_slice, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec, adapt_ref_pred_for_mut_ref};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasName, RangeItem};
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, is_float_literal_node,
    parse_int_literal_node, strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] = &[
    ITER_REPEAT_N,
    VEC_POP_IF,
    VEC_DEQUE_POP_IF,
    VEC_FROM_FN,
    SLICE_AS_ARRAY,
    ARRAY_WINDOWS,
    BUILD_HASHER_HASH_ONE,
];

// ============================================================================
// 16. `iter-repeat-n` (1.82::lib::iter_repeat_n, C1)
// ============================================================================

pub(crate) const ITER_REPEAT_N: RuleSpec = RuleSpec {
    id: "iter-repeat-n",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["take", "map"]),
    check: check_iter_repeat_n,
};

/// Pure deterministic stdlib empty constructors (excludes third-party crate types and
/// `HashMap`/`HashSet`, whose `::new()` seeds a fresh `RandomState` per call whereas
/// `repeat_n` clones one `RandomState` seed into all `n` copies).
const KNOWN_PURE_EMPTY_CTOR_TYPES: &[&str] = &[
    "String",
    "Vec",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    "BinaryHeap",
    "LinkedList",
    "OsString",
    "PathBuf",
];

const KNOWN_PURE_WRAPPER_CTORS: &[&str] = &["Some", "Ok", "Err", "Borrowed"];

/// Strict purity check for `(0..n).map(|_| expr)` -> `iter::repeat_n(expr, n)`:
/// guarantees `expr` has zero side effects, cannot panic on `n == 0` (e.g. unary `-x`),
/// and does NOT construct distinct shared-identity/randomly-seeded objects
/// (like `HashMap::new()`, `Mutex::new()`, `TempDir::new()`, `span()`, `rng.gen()`).
fn is_strictly_repeatable_pure_expr(node: &SyntaxNode) -> bool {
    let n = ast_utils::peel_blocks_and_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL | SyntaxKind::PATH_EXPR | SyntaxKind::PATH => true,
        SyntaxKind::REF_EXPR => {
            !n.children_with_tokens()
                .any(|e| matches!(e.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW))
                && n.children()
                    .filter(|c| ast::Expr::can_cast(c.kind()))
                    .all(|c| is_strictly_repeatable_pure_expr(&c))
        }
        SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_strictly_repeatable_pure_expr(&c)),
        SyntaxKind::PREFIX_EXPR => {
            parse_int_literal_node(&n).is_some()
                || is_float_literal_node(&n)
                || (n
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::BANG)
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| is_strictly_repeatable_pure_expr(&c)))
        }
        SyntaxKind::CALL_EXPR => {
            let Some((callee, args)) = ast_utils::match_call(&n) else {
                return false;
            };
            let Some((_lc, segs)) = extract_path_segments(&callee) else {
                return false;
            };
            let Some(last) = segs.last().map(String::as_str) else {
                return false;
            };
            if KNOWN_PURE_WRAPPER_CTORS.contains(&last) {
                return args.iter().all(is_strictly_repeatable_pure_expr);
            }
            if args.is_empty()
                && matches!(last, "new" | "default")
                && segs.len() >= 2
                && let Some(ty_seg) = segs.get(segs.len() - 2).map(String::as_str)
            {
                return KNOWN_PURE_EMPTY_CTOR_TYPES.contains(&ty_seg);
            }
            false
        }
        _ => false,
    }
}

/// Returns `true` when `node` references any runtime binding or borrowed value (as opposed to
/// pure literals and deterministic empty constructors) that could observe mutation or conflict
/// with borrows if evaluated before the range upper bound `n`.
fn expr_reads_runtime_binding(node: &SyntaxNode) -> bool {
    let n = ast_utils::peel_blocks_and_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL => false,
        SyntaxKind::PATH_EXPR | SyntaxKind::PATH | SyntaxKind::REF_EXPR => true,
        SyntaxKind::CALL_EXPR => ast_utils::match_call(&n)
            .is_none_or(|(_, args)| args.iter().any(expr_reads_runtime_binding)),
        SyntaxKind::PREFIX_EXPR
            if parse_int_literal_node(&n).is_some() || is_float_literal_node(&n) =>
        {
            false
        }
        _ => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .any(|c| expr_reads_runtime_binding(&c)),
    }
}

/// Conservatively returns `true` when `node` may mutate state or borrow mutably (calls, macros,
/// `&mut`, assignments, or non-read-only methods).
fn expr_may_mutate_state(node: &SyntaxNode) -> bool {
    for desc in node.descendants() {
        match desc.kind() {
            SyntaxKind::CALL_EXPR | SyntaxKind::MACRO_CALL => return true,
            SyntaxKind::REF_EXPR
                if desc
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::MUT_KW) =>
            {
                return true;
            }
            SyntaxKind::BIN_EXPR
                if desc.children_with_tokens().any(|e| {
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
                }) =>
            {
                return true;
            }
            SyntaxKind::METHOD_CALL_EXPR => {
                let is_readonly = ast_utils::match_method_call(&desc).is_some_and(|(_, m, _)| {
                    matches!(
                        strip_raw_ident(m.text()),
                        "len"
                            | "min"
                            | "max"
                            | "saturating_add"
                            | "saturating_sub"
                            | "wrapping_add"
                            | "wrapping_sub"
                    )
                });
                if !is_readonly {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn format_repeat_n_call(qual: &str, val_txt: &str, count_txt: &str) -> String {
    let sep = if sugg::ends_with_line_comment(val_txt) {
        "\n, "
    } else {
        ", "
    };
    let close = if sugg::ends_with_line_comment(count_txt) {
        "\n)"
    } else {
        ")"
    };
    format!("{qual}({val_txt}{sep}{count_txt}{close}")
}

fn check_iter_repeat_n(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if args.len() != 1 {
        return;
    }

    // Form 1: `iter::repeat(v).take(n)` -> `iter::repeat_n(v, n)`
    if m_name == "take" {
        let Some((callee, c_args)) = ast_utils::match_call(&recv) else {
            return;
        };
        if c_args.len() != 1 {
            return;
        }
        if let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
            && pe
                .path()
                .and_then(|p| p.segment())
                .and_then(|s| s.generic_arg_list())
                .is_some()
        {
            ctx.reject(
                n,
                "`iter::repeat::<T>` carries explicit turbofish generic arguments",
            );
            return;
        }
        let res = ctx.resolves_to(&callee, &["core::iter::repeat", "std::iter::repeat"]);
        if res == Tri::No {
            return;
        }
        let Some(qual) =
            sugg::qualify_root_mod(ctx, n, "core::iter::repeat_n", "std::iter::repeat_n")
        else {
            return;
        };
        let val_txt = c_args[0].text().to_string();
        let count_txt = args[0].text().to_string();
        let repl = format_repeat_n_call(&qual, &val_txt, &count_txt);
        let mut eb = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![c_args[0].text_range(), args[0].text_range()]);
        if res != Tri::Yes {
            eb = eb.downgrade_to_check("verify `repeat` resolves to `core::iter::repeat`");
        }
        let _ = eb;
        return;
    }

    // Form 2: `(0..n).map(|_| pure_expr)` -> `iter::repeat_n(pure_expr, n)`
    if m_name == "map" {
        let Some(range) = ast::RangeExpr::cast(ast_utils::peel_parens(&recv)) else {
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
        if start_lit.signed != Some(0)
            || !matches!(start_lit.suffix.as_deref(), None | Some("usize"))
        {
            ctx.reject(
                n,
                "range start must be `0` or `0usize` for `iter::repeat_n`",
            );
            return;
        }
        if let Some(end_lit) = parse_int_literal_node(end.syntax())
            && !matches!(end_lit.suffix.as_deref(), None | Some("usize"))
        {
            ctx.reject(
                n,
                "range upper bound has non-`usize` integer suffix for `iter::repeat_n`",
            );
            return;
        }
        if let Some(cast) = ast::CastExpr::cast(ast_utils::peel_parens(end.syntax()))
            && cast
                .ty()
                .is_some_and(|t| !ast_utils::path_eq_segments(t.syntax(), &["usize"]))
        {
            ctx.reject(
                n,
                "range upper bound is cast to a non-`usize` type for `iter::repeat_n`",
            );
            return;
        }
        let Some(cl) = ast::ClosureExpr::cast(ast_utils::peel_parens(&args[0])) else {
            return;
        };
        if cl
            .syntax()
            .children_with_tokens()
            .any(|e| matches!(e.kind(), SyntaxKind::ASYNC_KW | SyntaxKind::CONST_KW))
        {
            return;
        }
        if cl.ret_type().is_some() {
            ctx.reject(
                n,
                "closure carries an explicit return type annotation required for type inference",
            );
            return;
        }
        let Some(pl) = cl.param_list() else { return };
        let mut params = pl.params();
        let Some(only_param) = params.next() else {
            return;
        };
        if params.next().is_some() {
            return;
        }
        if let Some(p_ty) = only_param.ty()
            && !ast_utils::path_eq_segments(p_ty.syntax(), &["usize"])
        {
            ctx.reject(
                n,
                "closure parameter has a non-`usize` type annotation for `iter::repeat_n`",
            );
            return;
        }
        let Some(pat) = only_param.pat() else { return };
        let Some(body) = cl.body() else { return };
        let param_unused = match pat {
            ast::Pat::WildcardPat(_) => true,
            ast::Pat::IdentPat(ref ip) => {
                ip.name().and_then(|nm| nm.ident_token()).is_some_and(|t| {
                    let name = strip_raw_ident(t.text());
                    name.starts_with('_') && !ast_utils::mentions_ident(body.syntax(), name)
                })
            }
            _ => false,
        };
        if !param_unused {
            return;
        }
        let peeled_body = ast_utils::peel_blocks_and_parens(body.syntax());
        if subtree_has_escaping_control_flow(&peeled_body)
            || !is_strictly_repeatable_pure_expr(&peeled_body)
        {
            ctx.reject(
                n,
                "closure body in `(0..n).map(|_| ...)` is not strictly repeatable-pure (may have side effects or construct distinct objects)",
            );
            return;
        }
        if expr_reads_runtime_binding(&peeled_body) && expr_may_mutate_state(end.syntax()) {
            ctx.reject(
                n,
                "moving repeated value before a potentially mutating upper bound `n` changes evaluation order or borrowing",
            );
            return;
        }
        let Some(qual) =
            sugg::qualify_root_mod(ctx, n, "core::iter::repeat_n", "std::iter::repeat_n")
        else {
            return;
        };
        let body_txt = peeled_body.text().to_string();
        let end_txt = end.syntax().text().to_string();
        let repl = format_repeat_n_call(&qual, &body_txt, &end_txt);
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .downgrade_to_check(
                "verify upper bound is `usize` and repeated value implements `Clone`",
            )
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![peeled_body.text_range(), end.syntax().text_range()]);
    }
}

// ============================================================================
// 13. `vec-pop-if` (1.86::lib::vec_pop_if, C3)
// ============================================================================

pub(crate) const VEC_POP_IF: RuleSpec = RuleSpec {
    id: "vec-pop-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["last", "pop"]),
    check: check_vec_pop_if,
};

pub(crate) const VEC_DEQUE_POP_IF: RuleSpec = RuleSpec {
    id: "vec-deque-pop-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["pop_front", "pop_back"]),
    check: check_vec_deque_pop_if,
};

fn check_collection_pop_if(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    variants: &[(&str, &str, &str)],
    type_label: &str,
) {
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
    let (Some(cond), Some(then_b)) = (if_expr.condition(), if_expr.then_branch()) else {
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
    if let Some(ast::ElseBranch::Block(else_b)) = if_expr.else_branch() {
        let else_inner = ast_utils::peel_blocks_and_parens(else_b.syntax());
        if !ast_utils::path_eq_segments(&else_inner, &["None"]) {
            return;
        }
        if ctx.is_unshadowed_prelude("None", n) == Tri::No {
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
        let repl = format!("{}.{target_method}({adapted_pred})", sugg::recv(&v_recv));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![v_recv.text_range(), c_args[0].text_range()]);
    }
}

fn check_vec_pop_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    check_collection_pop_if(n, ctx, &[("last", "pop", "pop_if")], "Vec");
}

fn check_vec_deque_pop_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    check_collection_pop_if(
        n,
        ctx,
        &[
            ("front", "pop_front", "pop_front_if"),
            ("back", "pop_back", "pop_back_if"),
        ],
        "VecDeque",
    );
}

// ============================================================================
// 17. `vec-from-fn` (1.100::lib::vec_from_fn, C1)
// ============================================================================

pub(crate) const VEC_FROM_FN: RuleSpec = RuleSpec {
    id: "vec-from-fn",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["map", "collect"]),
    check: check_vec_from_fn,
};

fn extract_enclosing_vec_type(collect_node: &SyntaxNode) -> Option<ast::Type> {
    let mut cur = collect_node.clone();
    loop {
        let parent = cur.parent()?;
        match parent.kind() {
            SyntaxKind::PAREN_EXPR => {
                cur = parent;
            }
            SyntaxKind::LET_STMT => {
                let ls = ast::LetStmt::cast(parent)?;
                let init = ls.initializer()?;
                if init.syntax() == &cur {
                    return ls.ty();
                }
                return None;
            }
            SyntaxKind::RETURN_EXPR => {
                let ret = ast::ReturnExpr::cast(parent.clone())?;
                if ret.expr().is_some_and(|e| e.syntax() == &cur) {
                    for anc in parent.ancestors().skip(1) {
                        if let Some(f) = ast::Fn::cast(anc.clone()) {
                            return f.ret_type().and_then(|rt| rt.ty());
                        }
                        if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
                            return cl.ret_type().and_then(|rt| rt.ty());
                        }
                        if anc.kind() == SyntaxKind::BLOCK_EXPR
                            && anc
                                .children_with_tokens()
                                .any(|el| el.kind() == SyntaxKind::ASYNC_KW)
                        {
                            return None;
                        }
                    }
                }
                return None;
            }
            SyntaxKind::STMT_LIST => {
                let tail = parent.last_child()?;
                if tail != cur {
                    return None;
                }
                let blk = parent.parent()?;
                if blk.kind() != SyntaxKind::BLOCK_EXPR {
                    return None;
                }
                if blk.children_with_tokens().any(|el| {
                    matches!(
                        el.kind(),
                        SyntaxKind::ASYNC_KW | SyntaxKind::TRY_KW | SyntaxKind::CONST_KW
                    )
                }) {
                    return None;
                }
                let blk_parent = blk.parent()?;
                if let Some(f) = ast::Fn::cast(blk_parent.clone()) {
                    return f.ret_type().and_then(|rt| rt.ty());
                }
                if let Some(cl) = ast::ClosureExpr::cast(blk_parent) {
                    return cl.ret_type().and_then(|rt| rt.ty());
                }
                cur = blk;
            }
            _ => return None,
        }
    }
}

fn check_vec_from_fn(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    use crate::syntax_adapter::ast::RangeItem;
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "collect" || !args.is_empty() {
        return;
    }

    // Match the inner `(0..end).map(f)` first so `why` reports precise reasons only on real candidates.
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
    if let Some(end_lit) = parse_int_literal_node(end.syntax())
        && !matches!(end_lit.suffix.as_deref(), None | Some("usize"))
    {
        ctx.reject(
            n,
            "range end literal has non-`usize` suffix incompatible with `Vec::from_fn`",
        );
        return;
    }
    if let Some(cl) = ast::ClosureExpr::cast(ast_utils::peel_parens(&a1[0]))
        && let Some(first_param) = cl.param_list().and_then(|pl| pl.params().next())
        && let Some(param_ty) = first_param.ty()
    {
        let ty_txt = param_ty.syntax().text().to_string();
        let trimmed = ty_txt.trim();
        if trimmed != "usize" && trimmed != "_" {
            ctx.reject(
                n,
                format!("closure parameter type `{trimmed}` is not `usize`"),
            );
            return;
        }
    }

    // Require an explicit `Vec` type either via `collect::<Vec<...>>()` turbofish or via an
    // enclosing `let x: Vec<T> = ...` / `fn f() -> Vec<T>` annotation (NEVER `Result<Vec<_>, _>`,
    // `Option<Vec<_>>`, `SmallVec<_>`, etc.).
    let mc = ast::MethodCallExpr::cast(n.clone());
    let (vec_ty, from_turbofish) = if let Some(gal) = mc.and_then(|c| c.generic_arg_list()) {
        let mut g_args = gal.generic_args();
        let Some(ast::GenericArg::TypeArg(first_ty_arg)) = g_args.next() else {
            return;
        };
        if g_args.next().is_some() {
            return;
        }
        let Some(ty) = first_ty_arg.ty() else {
            return;
        };
        (ty, true)
    } else if let Some(ty) = extract_enclosing_vec_type(n) {
        (ty, false)
    } else {
        ctx.reject(
            n,
            "`collect()` has no explicit `Vec` turbofish or enclosing `let`/`fn` `Vec<T>` type annotation",
        );
        return;
    };

    let ast::Type::PathType(vec_pt) = vec_ty else {
        ctx.reject(n, "target collection type is not `Vec`");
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
        ctx.reject(n, "target collection type is not `Vec`");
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
            if !from_turbofish {
                return Some(Some(String::new()));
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
        Some(None) => {
            ctx.reject(
                n,
                "custom allocator `Vec<T, A>` is not supported by `Vec::from_fn`",
            );
            return;
        }
        None => String::new(),
    };
    let vec_prefix = if segs.len() == 1 {
        sugg::qualify(ctx, n, "alloc::vec::Vec", "Vec")
    } else {
        segs.join("::")
    };
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{vec_prefix}{elem_suffix}::from_fn({}, {})",
        end.syntax().text(),
        sugg::reindent_node(&a1[0], target_indent, ctx)
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![end.syntax().text_range(), a1[0].text_range()]);
}

// ============================================================================
// 14. `slice-as-array` (1.93::lib::core_slice_as_array, C3)
// ============================================================================

pub(crate) const SLICE_AS_ARRAY: RuleSpec = RuleSpec {
    id: "slice-as-array",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_from", "ok"]),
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
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![c_args[0].text_range()]);
}

// ============================================================================
// 5. `array-windows` (1.94::lib::array_windows, C3)
// ============================================================================

pub(crate) const ARRAY_WINDOWS: RuleSpec = RuleSpec {
    id: "array-windows",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["windows"]),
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
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
}

// ============================================================================
// 7. `build-hasher-hash-one` (1.71::lib::build_hasher_simple_hash_one, C3)
// ============================================================================

pub(crate) const BUILD_HASHER_HASH_ONE: RuleSpec = RuleSpec {
    id: "build-hasher-hash-one",
    root_kinds: &[SyntaxKind::STMT_LIST],
    filter: DetectorFilter::all_idents(&["build_hasher", "hash", "finish"]),
    check: check_build_hasher_hash_one,
};

fn is_mut_ref_to_ident(expr: &SyntaxNode, ident: &str) -> bool {
    let arg = ast_utils::peel_parens(expr);
    arg.kind() == SyntaxKind::REF_EXPR
        && arg
            .children_with_tokens()
            .any(|el| el.kind() == SyntaxKind::MUT_KW)
        && arg.last_child().is_some_and(|inner| {
            ast_utils::path_eq_segments(&ast_utils::peel_parens(&inner), &[ident])
        })
}

fn is_finish_call_on(expr: &SyntaxNode, ident: &str) -> bool {
    let peeled = ast_utils::peel_parens(expr);
    let Some((recv, m, args)) = ast_utils::match_method_call(&peeled) else {
        return false;
    };
    strip_raw_ident(m.text()) == "finish"
        && args.is_empty()
        && ast_utils::path_eq_segments(&ast_utils::peel_parens(&recv), &[ident])
}

fn render_ref_arg(key: &SyntaxNode) -> String {
    let peeled = ast_utils::peel_parens(key);
    // Only omit `&` when `key` is already a shared `&expr` reference (NOT `&mut expr` and NOT a
    // bare variable `key_mut: &mut T` passed to `Hash::hash`, which `hash_one(key_mut)` would move).
    if peeled.kind() == SyntaxKind::REF_EXPR {
        let is_mut_or_raw = peeled
            .children_with_tokens()
            .any(|el| matches!(el.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW));
        if !is_mut_or_raw {
            return key.text().to_string();
        }
        return format!("&({})", key.text());
    }
    if matches!(
        peeled.kind(),
        SyntaxKind::BIN_EXPR
            | SyntaxKind::CAST_EXPR
            | SyntaxKind::RANGE_EXPR
            | SyntaxKind::CLOSURE_EXPR
            | SyntaxKind::IF_EXPR
            | SyntaxKind::MATCH_EXPR
    ) {
        format!("&({})", key.text())
    } else {
        format!("&{}", key.text())
    }
}

fn stmt_list_has_dropped_comment(
    stmt_list: &SyntaxNode,
    span: TextRange,
    preserved: &[TextRange],
) -> bool {
    stmt_list.descendants_with_tokens().any(|el| {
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
        if tr.end() <= span.start() || tr.start() >= span.end() {
            return false;
        }
        !preserved
            .iter()
            .any(|hr| hr.start() <= tr.start() && tr.end() <= hr.end())
    })
}

fn check_build_hasher_hash_one(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let stmts: Vec<SyntaxNode> = n
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if stmts.len() < 3 {
        return;
    }

    for win in stmts.windows(3) {
        let Some(let_h) = ast::LetStmt::cast(win[0].clone()) else {
            continue;
        };
        if let_h.let_else().is_some() || let_h.ty().is_some() {
            continue;
        }
        let Some(ast::Pat::IdentPat(ip)) = let_h.pat() else {
            continue;
        };
        if ip.mut_token().is_none() || ip.ref_token().is_some() || ip.pat().is_some() {
            continue;
        }
        let Some(h_name) = ip
            .name()
            .and_then(|nm| nm.ident_token())
            .map(|t| strip_raw_ident(t.text()).to_string())
        else {
            continue;
        };
        let Some(init) = let_h.initializer() else {
            continue;
        };
        let Some((bh_recv, bh_m, bh_args)) = ast_utils::match_method_call(init.syntax()) else {
            continue;
        };
        if strip_raw_ident(bh_m.text()) != "build_hasher"
            || !bh_args.is_empty()
            || ast_utils::mentions_ident(&bh_recv, &h_name)
        {
            continue;
        }
        if ast::MethodCallExpr::cast(ast_utils::peel_parens(init.syntax()))
            .and_then(|mc| mc.generic_arg_list())
            .is_some()
        {
            continue;
        }

        // Reject if any collapsed statement carries outer or inner attributes (e.g. `#[cfg(...)]`
        // or `#[expect(...)]` on `win[0]` would otherwise be attached to the collapsed `win[1..=2]`).
        if win[0].descendants().any(|c| c.kind() == SyntaxKind::ATTR)
            || win[1].descendants().any(|c| c.kind() == SyntaxKind::ATTR)
            || win[2].descendants().any(|c| c.kind() == SyntaxKind::ATTR)
        {
            continue;
        }

        // Step 2: `key.hash(&mut h);` or `Hash::hash(&key, &mut h);`
        if win[1].kind() != SyntaxKind::EXPR_STMT {
            continue;
        }
        let Some(hash_expr) = win[1].first_child() else {
            continue;
        };
        let key_opt = if let Some((key_recv, hm, h_args)) = ast_utils::match_method_call(&hash_expr)
            && strip_raw_ident(hm.text()) == "hash"
            && h_args.len() == 1
            && is_mut_ref_to_ident(&h_args[0], &h_name)
        {
            Some(key_recv)
        } else if let Some((callee, c_args)) = ast_utils::match_call(&hash_expr)
            && c_args.len() == 2
            && is_mut_ref_to_ident(&c_args[1], &h_name)
            && ctx.resolves_to(
                &ast_utils::peel_parens(&callee),
                &["core::hash::Hash::hash", "std::hash::Hash::hash"],
            ) != Tri::No
            && ast::PathExpr::cast(ast_utils::peel_parens(&callee))
                .and_then(|pe| pe.path())
                .and_then(|p| p.segment())
                .and_then(|s| s.name_ref())
                .and_then(|nr| nr.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == "hash")
        {
            Some(c_args[0].clone())
        } else {
            None
        };
        let Some(key_node) = key_opt else {
            continue;
        };
        if ast_utils::mentions_ident(&key_node, &h_name) {
            continue;
        }
        // Evaluating `key_node` inside `bh_recv.hash_one(&key_node)` borrows `bh_recv` across the
        // evaluation of `key_node`; reject call/block/macro/await expressions that could mutably
        // borrow the same owner (e.g. `self.state.hash_one(&self.next_val())` -> E0502).
        if key_node.descendants().any(|c| {
            matches!(
                c.kind(),
                SyntaxKind::CALL_EXPR
                    | SyntaxKind::METHOD_CALL_EXPR
                    | SyntaxKind::MACRO_EXPR
                    | SyntaxKind::BLOCK_EXPR
                    | SyntaxKind::AWAIT_EXPR
            )
        }) {
            ctx.reject(
                &win[1],
                "hash key expression contains a call/block that may conflict with borrowing the `BuildHasher` receiver",
            );
            continue;
        }

        // Step 3: `let digest = h.finish();`, `return h.finish();`, or tail `h.finish()`
        let call_expr_str = format!(
            "{}.hash_one({})",
            sugg::recv(&bh_recv),
            render_ref_arg(&key_node)
        );
        let repl_opt = if let Some(let_fin) = ast::LetStmt::cast(win[2].clone()) {
            if let_fin.let_else().is_some() {
                None
            } else if let Some(fin_init) = let_fin.initializer()
                && is_finish_call_on(fin_init.syntax(), &h_name)
            {
                let s2_start = usize::from(win[2].text_range().start());
                let init_start = usize::from(fin_init.syntax().text_range().start()) - s2_start;
                let init_end = usize::from(fin_init.syntax().text_range().end()) - s2_start;
                let s2_txt = win[2].text().to_string();
                match (s2_txt.get(..init_start), s2_txt.get(init_end..)) {
                    (Some(pre), Some(suf)) => Some(format!("{pre}{call_expr_str}{suf}")),
                    _ => None,
                }
            } else {
                None
            }
        } else if win[2].kind() == SyntaxKind::EXPR_STMT {
            let has_semi = win[2]
                .children_with_tokens()
                .any(|el| el.kind() == SyntaxKind::SEMICOLON);
            win[2].first_child().and_then(|inner| {
                if let Some(ret) = ast::ReturnExpr::cast(inner.clone())
                    && let Some(ret_e) = ret.expr()
                    && is_finish_call_on(ret_e.syntax(), &h_name)
                {
                    Some(format!(
                        "return {call_expr_str}{}",
                        if has_semi { ";" } else { "" }
                    ))
                } else if !has_semi && is_finish_call_on(&inner, &h_name) {
                    Some(call_expr_str.clone())
                } else {
                    None
                }
            })
        } else if let Some(ret) = ast::ReturnExpr::cast(win[2].clone())
            && let Some(ret_e) = ret.expr()
            && is_finish_call_on(ret_e.syntax(), &h_name)
        {
            Some(format!("return {call_expr_str}"))
        } else if is_finish_call_on(&win[2], &h_name) {
            Some(call_expr_str.clone())
        } else {
            None
        };
        let Some(repl) = repl_opt else {
            continue;
        };

        if !is_unused_after_stmt_slice(&h_name, &win[2]) {
            ctx.reject(
                &win[2],
                format!("hasher `{h_name}` is still used after `finish()`"),
            );
            continue;
        }

        let span = TextRange::new(win[0].text_range().start(), win[2].text_range().end());
        let holes = vec![bh_recv.text_range(), key_node.text_range()];
        if stmt_list_has_dropped_comment(n, span, &holes) {
            ctx.reject(
                &win[0],
                "comments between or inside collapsed hasher statements would be dropped",
            );
            continue;
        }
        ctx.emit(span, Some(repl))
            .replacement_kind(ReplacementKind::Stmts)
            .verified_by(VerifiedBy::Build)
            .preserved_holes(holes);
    }
}
