//! Slice, `Vec`, and iterator modernization rules.

use super::{DispatchHints, KindGreenGate};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{Tri, extract_binding_ident_str, is_unused_after_stmt_slice, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::rules::{
    DetectorFilter, RuleCtx, RuleSpec, adapt_ref_pred_for_mut_ref, import_may_become_unused,
    pat_introduces_ident,
};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasLoopBody, HasName, RangeItem};
use crate::syntax_adapter::green_masks;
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
    STD_HASH_EXPORTS,
    SLICE_SPLIT_OFF,
];

// ============================================================================
// 16. `iter-repeat-n` (1.82::lib::iter_repeat_n, C1)
// ============================================================================

pub(crate) const ITER_REPEAT_N: RuleSpec = RuleSpec {
    id: "iter-repeat-n",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["take", "map"]),
    dispatch: DispatchHints {
        method_names: &["take", "map"],
        kind_gate: KindGreenGate::IterRepeatN,
        ..DispatchHints::DEFAULT
    },
    check: check_iter_repeat_n,
};

/// Pure deterministic stdlib empty constructors (excludes third-party crate types and
/// `HashMap`/`HashSet`, whose `::new()` seeds a fresh `RandomState` per call whereas
/// `repeat_n` clones one `RandomState` seed into all `n` copies).
/// Each entry maps canonical type paths that must be verified via `ctx.resolves_to(...)` so
/// locally shadowed types like `struct Vec;` are never treated as pure.
const KNOWN_PURE_EMPTY_CTOR_PATHS: &[&str] = &[
    "alloc::string::String",
    "std::string::String",
    "alloc::vec::Vec",
    "std::vec::Vec",
    "alloc::collections::BTreeMap",
    "alloc::collections::btree_map::BTreeMap",
    "std::collections::BTreeMap",
    "std::collections::btree_map::BTreeMap",
    "alloc::collections::BTreeSet",
    "alloc::collections::btree_set::BTreeSet",
    "std::collections::BTreeSet",
    "std::collections::btree_set::BTreeSet",
    "alloc::collections::VecDeque",
    "alloc::collections::vec_deque::VecDeque",
    "std::collections::VecDeque",
    "std::collections::vec_deque::VecDeque",
    "alloc::collections::BinaryHeap",
    "alloc::collections::binary_heap::BinaryHeap",
    "std::collections::BinaryHeap",
    "std::collections::binary_heap::BinaryHeap",
    "alloc::collections::LinkedList",
    "alloc::collections::linked_list::LinkedList",
    "std::collections::LinkedList",
    "std::collections::linked_list::LinkedList",
    "std::ffi::OsString",
    "std::path::PathBuf",
];

const KNOWN_PURE_WRAPPER_PATHS: &[&str] = &[
    "core::option::Option::Some",
    "std::option::Option::Some",
    "core::result::Result::Ok",
    "std::result::Result::Ok",
    "core::result::Result::Err",
    "std::result::Result::Err",
    "alloc::borrow::Cow::Borrowed",
    "std::borrow::Cow::Borrowed",
];

/// Strict purity check for `(0..n).map(|_| expr)` -> `iter::repeat_n(expr, n)`:
/// guarantees `expr` has zero side effects, cannot panic on `n == 0` (e.g. unary `-x`),
/// and does NOT construct distinct shared-identity/randomly-seeded objects
/// (like `HashMap::new()`, `Mutex::new()`, `TempDir::new()`, `span()`, `rng.gen()`).
fn is_strictly_repeatable_pure_expr(node: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let n = ast_utils::peel_blocks_and_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL | SyntaxKind::PATH_EXPR | SyntaxKind::PATH => true,
        SyntaxKind::REF_EXPR => {
            !n.children_with_tokens()
                .any(|e| matches!(e.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW))
                && n.children()
                    .filter(|c| ast::Expr::can_cast(c.kind()))
                    .all(|c| is_strictly_repeatable_pure_expr(&c, ctx))
        }
        SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_strictly_repeatable_pure_expr(&c, ctx)),
        SyntaxKind::PREFIX_EXPR => {
            parse_int_literal_node(&n).is_some()
                || is_float_literal_node(&n)
                || (n
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::BANG)
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| is_strictly_repeatable_pure_expr(&c, ctx)))
        }
        SyntaxKind::CALL_EXPR => {
            let Some((callee, args)) = ast_utils::match_call(&n) else {
                return false;
            };
            let peeled_callee = ast_utils::peel_parens(&callee);
            if ctx.resolves_to(&peeled_callee, KNOWN_PURE_WRAPPER_PATHS) == Tri::Yes {
                return args
                    .iter()
                    .all(|a| is_strictly_repeatable_pure_expr(a, ctx));
            }
            if args.is_empty()
                && let Some(pe) = ast::PathExpr::cast(peeled_callee)
                && let Some(path) = pe.path()
                && path
                    .segment()
                    .and_then(|s| s.name_ref())
                    .and_then(|nr| nr.ident_token())
                    .is_some_and(|t| matches!(strip_raw_ident(t.text()), "new" | "default"))
                && let Some(qual) = path.qualifier()
            {
                return ctx.resolves_to(qual.syntax(), KNOWN_PURE_EMPTY_CTOR_PATHS) == Tri::Yes;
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
        let mut notes = Vec::new();
        if res != Tri::Yes {
            notes.push("verify `repeat` resolves to `core::iter::repeat`".to_string());
        }
        if let Some((lc, segs)) = extract_path_segments(&ast_utils::peel_parens(&callee))
            && !lc
            && let Some(lead) = segs.first().map(String::as_str)
            && !matches!(lead, "std" | "core")
            && import_may_become_unused(
                n,
                lead,
                ast_utils::non_attr_range(n),
                segs.len() >= 2,
                |_| false,
            )
        {
            notes.push(format!(
                "replacing `repeat` with `repeat_n` may leave imported `{lead}` unused under `-D warnings`"
            ));
        }
        if !notes.is_empty() {
            eb = eb.downgrade_to_check(notes.join("; "));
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
            || !is_strictly_repeatable_pure_expr(&peeled_body, ctx)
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
    dispatch: DispatchHints {
        if_expr_mask: green_masks::IF_CONDITIONAL_POP_OR_TAKE,
        ..DispatchHints::DEFAULT
    },
    check: check_vec_pop_if,
};

pub(crate) const VEC_DEQUE_POP_IF: RuleSpec = RuleSpec {
    id: "vec-deque-pop-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["pop_front", "pop_back"]),
    dispatch: DispatchHints {
        if_expr_mask: green_masks::IF_CONDITIONAL_POP_OR_TAKE,
        ..DispatchHints::DEFAULT
    },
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
        if crate::rules::pred_captures_receiver_ident(&c_args[0], &v_recv) {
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
    dispatch: DispatchHints {
        method_names: &["collect"],
        ..DispatchHints::DEFAULT
    },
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
    dispatch: DispatchHints {
        method_names: &["ok"],
        ..DispatchHints::DEFAULT
    },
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
    // Matches `<&[T; N]>::try_from(s).ok()` or `<&mut [T; N]>::try_from(s).ok()`
    // via typed AST inspection so string-literal whitespace inside const generics (e.g. `{"a b".len()}`) is preserved.
    let callee_peeled = ast_utils::peel_parens(&callee);
    let Some(path_expr) = ast::PathExpr::cast(callee_peeled) else {
        return;
    };
    let Some(path) = path_expr.path() else {
        return;
    };
    let Some(seg) = path.segment() else { return };
    let is_try_from = seg
        .name_ref()
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "try_from")
        && seg.generic_arg_list().is_none();
    if !is_try_from {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    if qual.qualifier().is_some() {
        return;
    }
    let Some(anchor) = qual.segment().and_then(|qs| qs.type_anchor()) else {
        return;
    };
    // Reject `<&[T; N] as CustomTrait>::try_from(s).ok()` (only match inherent/blanket `<&[T; N]>::try_from`).
    if anchor.as_token().is_some() {
        return;
    }
    let Some(ast::Type::RefType(ref_ty)) = anchor.ty() else {
        return;
    };
    if ref_ty.lifetime().is_some() {
        return;
    }
    let method = if ref_ty.mut_token().is_some() {
        "as_mut_array"
    } else {
        "as_array"
    };
    let Some(ast::Type::ArrayType(arr_ty)) = ref_ty.ty() else {
        return;
    };
    let Some(const_arg) = arr_ty.const_arg() else {
        return;
    };
    let raw_len = const_arg.syntax().text().to_string();
    let len_trimmed = raw_len.trim();
    if len_trimmed.is_empty() {
        return;
    }
    let len_turbofish = match const_arg.expr() {
        Some(ast::Expr::BlockExpr(_) | ast::Expr::Literal(_) | ast::Expr::PathExpr(_)) => {
            len_trimmed.to_string()
        }
        Some(_) => format!("{{ {len_trimmed} }}"),
        None => len_trimmed.to_string(),
    };
    let repl = format!("{}.{method}::<{len_turbofish}>()", sugg::recv(&c_args[0]));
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
    dispatch: DispatchHints {
        method_names: &["windows"],
        ..DispatchHints::DEFAULT
    },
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
    if let Some(parent) = n.parent()
        && let Some((p_recv, p_m, p_args)) = ast_utils::match_method_call(&parent)
        && p_recv == *n
        && strip_raw_ident(p_m.text()) == "map"
        && p_args.len() == 1
        && ast_utils::peel_parens(&p_args[0]).kind() == SyntaxKind::PATH_EXPR
    {
        ctx.reject(
            n,
            "`.windows(N).map(<fn>)` passes `&[T]` directly to a function or constructor that may not accept `&[T; N]`",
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
    dispatch: DispatchHints {
        stmt_list_mask: green_masks::STMT_LIST_BUILD_HASHER_HASH_ONE,
        ..DispatchHints::DEFAULT
    },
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

// ============================================================================
// `std-hash-exports` (1.76::lib::std_hash_exports, C1)
// ============================================================================

pub(crate) const STD_HASH_EXPORTS: RuleSpec = RuleSpec {
    id: "std-hash-exports",
    root_kinds: &[SyntaxKind::USE_TREE, SyntaxKind::PATH],
    filter: DetectorFilter::all_idents(&["std", "collections", "hash_map"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_std_hash_exports,
};

const STD_HASH_REEXPORT_NAMES: &[&str] = &["DefaultHasher", "RandomState"];

fn check_std_hash_exports(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        ctx.reject(
            n,
            "`std::hash` requires `std` availability (outside `std` cfg in `#![no_std]` crate)",
        );
        return;
    }
    let Some(std_hash) = sugg::qualify_root_mod(ctx, n, "std::hash", "std::hash") else {
        return;
    };
    let match_prefix = |p: &ast::Path| -> Option<(bool, SyntaxNode, TextRange, Option<String>)> {
        let (leading, segs) = extract_path_segments(p.syntax())?;
        match segs.as_slice() {
            [a, b, c] if a == "std" && b == "collections" && c == "hash_map" => {
                Some((leading, p.syntax().clone(), p.syntax().text_range(), None))
            }
            [a, b, c, item] if a == "std" && b == "collections" && c == "hash_map" => {
                let q = p.qualifier()?;
                Some((
                    leading,
                    q.syntax().clone(),
                    q.syntax().text_range(),
                    Some(item.clone()),
                ))
            }
            _ => None,
        }
    };

    if let Some(path) = ast::Path::cast(n.clone()) {
        if n.ancestors().any(|a| a.kind() == SyntaxKind::USE_TREE) {
            return;
        }
        if let Some((_leading, prefix_node, qual_range, Some(item))) = match_prefix(&path)
            && STD_HASH_REEXPORT_NAMES.contains(&item.as_str())
        {
            let source_res = ctx.resolves_to(&prefix_node, &["std::collections::hash_map"]);
            if source_res == Tri::No {
                ctx.reject(n, "`std::collections::hash_map` is shadowed in scope");
                return;
            }
            let mut eb = ctx
                .emit(qual_range, Some(std_hash))
                .replacement_kind(ReplacementKind::Path);
            if source_res != Tri::Yes {
                eb = eb
                    .downgrade_to_check(
                        "opaque glob import in scope; verify `std::collections::hash_map` is not shadowed",
                    )
                    .verified_by(VerifiedBy::Build);
            }
            let _ = eb;
        }
        return;
    }

    let Some(ut) = ast::UseTree::cast(n.clone()) else {
        return;
    };
    let Some(path) = ut.path() else { return };
    let Some((_leading, prefix_node, prefix_range, leaf_opt)) = match_prefix(&path) else {
        return;
    };
    let source_res = ctx.resolves_to(&prefix_node, &["std::collections::hash_map"]);
    if source_res == Tri::No {
        ctx.reject(n, "`std::collections::hash_map` is shadowed in scope");
        return;
    }

    if let Some(leaf) = leaf_opt {
        if ut.use_tree_list().is_none()
            && ut.star_token().is_none()
            && STD_HASH_REEXPORT_NAMES.contains(&leaf.as_str())
        {
            let mut eb = ctx
                .emit(prefix_range, Some(std_hash))
                .replacement_kind(ReplacementKind::Path);
            if source_res != Tri::Yes {
                eb = eb
                    .downgrade_to_check(
                        "opaque glob import in scope; verify `std::collections::hash_map` is not shadowed",
                    )
                    .verified_by(VerifiedBy::Build);
            }
            let _ = eb;
        }
    } else if let Some(list) = ut.use_tree_list() {
        let mut saw_any = false;
        let all_valid = list.use_trees().all(|sub| {
            saw_any = true;
            sub.use_tree_list().is_none()
                && sub.star_token().is_none()
                && sub
                    .path()
                    .and_then(|sp| extract_path_segments(sp.syntax()))
                    .is_some_and(|(lc, s)| {
                        !lc && s.len() == 1 && STD_HASH_REEXPORT_NAMES.contains(&s[0].as_str())
                    })
        });
        if saw_any && all_valid {
            let mut eb = ctx
                .emit(prefix_range, Some(std_hash))
                .replacement_kind(ReplacementKind::Path);
            if source_res != Tri::Yes {
                eb = eb
                    .downgrade_to_check(
                        "opaque glob import in scope; verify `std::collections::hash_map` is not shadowed",
                    )
                    .verified_by(VerifiedBy::Build);
            }
            let _ = eb;
        }
    }
}

// ============================================================================
// `slice-split-off` (1.87::lib::slice_take, C3)
// ============================================================================

pub(crate) const SLICE_SPLIT_OFF: RuleSpec = RuleSpec {
    id: "slice-split-off",
    root_kinds: &[SyntaxKind::WHILE_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["split_first", "split_last"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_slice_split_off,
};

fn check_slice_split_off(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.in_const(n) == Some(true) {
        ctx.reject(n, "`split_off_first` / `split_off_last` is not const-fn");
        return;
    }
    let (kw_prefix, cond_expr, body_blk, else_tail): (
        String,
        ast::Expr,
        ast::BlockExpr,
        Option<SyntaxNode>,
    ) = if let Some(we) = ast::WhileExpr::cast(n.clone()) {
        let (Some(c), Some(b)) = (we.condition(), we.loop_body()) else {
            return;
        };
        let lbl = we
            .label()
            .map_or_else(String::new, |l| format!("{} ", l.syntax().text()));
        (format!("{lbl}while"), c, b, None)
    } else if let Some(ie) = ast::IfExpr::cast(n.clone()) {
        if super::is_else_if_branch(n) {
            return;
        }
        let (Some(c), Some(b)) = (ie.condition(), ie.then_branch()) else {
            return;
        };
        let else_node = ie.else_branch().map(|eb| match eb {
            ast::ElseBranch::Block(b) => b.syntax().clone(),
            ast::ElseBranch::IfExpr(i) => i.syntax().clone(),
        });
        ("if".to_string(), c, b, else_node)
    } else {
        return;
    };

    let Some(let_expr) = ast::LetExpr::cast(ast_utils::peel_parens(cond_expr.syntax())) else {
        return;
    };
    let (Some(pat), Some(scrut)) = (let_expr.pat(), let_expr.expr()) else {
        return;
    };
    let Some((recv, m, m_args)) = ast_utils::match_method_call(scrut.syntax()) else {
        return;
    };
    if !m_args.is_empty() {
        return;
    }
    let replacement_method = match strip_raw_ident(m.text()) {
        "split_first" => "split_off_first",
        "split_last" => "split_off_last",
        _ => return,
    };
    let Some(slice_ident) = extract_binding_ident_str(&recv) else {
        ctx.reject(
            n,
            "slice receiver must be a simple local identifier for `split_off_*`",
        );
        return;
    };
    let Some(inner_tuple) = ast_utils::extract_tuple_pat_1(pat.syntax(), "Some") else {
        return;
    };
    if ctx.is_unshadowed_prelude("Some", n) == Tri::No {
        ctx.reject(n, "`Some` is shadowed in scope");
        return;
    }
    let Some(tp) = ast::TuplePat::cast(ast_utils::peel_parens(&inner_tuple)) else {
        return;
    };
    let fields: Vec<ast::Pat> = tp.fields().collect();
    if fields.len() != 2 {
        return;
    }
    let elem_pat = &fields[0];
    let ast::Pat::IdentPat(rest_ip) = &fields[1] else {
        return;
    };
    if rest_ip.ref_token().is_some() || rest_ip.mut_token().is_some() || rest_ip.pat().is_some() {
        return;
    }
    let Some(rest_tok) = rest_ip.name().and_then(|nm| nm.ident_token()) else {
        return;
    };
    let rest_ident = strip_raw_ident(rest_tok.text());
    if rest_ident == "_" || rest_ident == slice_ident {
        return;
    }
    if pat_introduces_ident(elem_pat.syntax(), rest_ident)
        || pat_introduces_ident(elem_pat.syntax(), &slice_ident)
    {
        return;
    }

    // Body block must have no modifiers or inner attrs, and its first statement must be `<slice> = <rest>;`.
    if body_blk.syntax().children_with_tokens().any(|el| match el {
        crate::syntax_adapter::NodeOrToken::Token(t) => !t.kind().is_trivia(),
        crate::syntax_adapter::NodeOrToken::Node(sub) => sub.kind() != SyntaxKind::STMT_LIST,
    }) {
        return;
    }
    let Some(stmt_list) = body_blk.stmt_list() else {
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
    let Some(first_stmt) = stmts.first() else {
        return;
    };
    if first_stmt.kind() != SyntaxKind::EXPR_STMT
        || first_stmt.children().any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return;
    }
    let Some(assign_expr) = first_stmt.first_child().and_then(ast::BinExpr::cast) else {
        return;
    };
    if !assign_expr
        .op_token()
        .is_some_and(|t| t.kind() == SyntaxKind::EQ)
    {
        return;
    }
    let (Some(lhs), Some(rhs)) = (assign_expr.lhs(), assign_expr.rhs()) else {
        return;
    };
    if !ast_utils::path_eq_segments(&ast_utils::peel_parens(lhs.syntax()), &[&slice_ident])
        || !ast_utils::path_eq_segments(&ast_utils::peel_parens(rhs.syntax()), &[rest_ident])
    {
        return;
    }

    // `rest` must not be referenced anywhere after `slice = rest;`.
    if stmts[1..]
        .iter()
        .any(|s| ast_utils::mentions_ident(s, rest_ident))
    {
        ctx.reject(
            n,
            format!("tail slice `{rest_ident}` is still used after reassigning `{slice_ident}`"),
        );
        return;
    }

    // Preserve any comments in or before the removed `slice = rest;` statement.
    let cut_end = first_stmt.text_range().end();
    let drops_comment = body_blk.syntax().descendants_with_tokens().any(|el| {
        matches!(
            el,
            crate::syntax_adapter::NodeOrToken::Token(ref t)
                if matches!(
                    t.kind(),
                    SyntaxKind::COMMENT
                        | SyntaxKind::DOC_COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                ) && t.text_range().end() <= cut_end
        )
    });
    if drops_comment {
        ctx.reject(n, "comments around slice reassignment would be dropped");
        return;
    }

    let body_text = body_blk.syntax().text().to_string();
    let body_start = usize::from(body_blk.syntax().text_range().start());
    let first_end = usize::from(first_stmt.text_range().end()) - body_start;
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
    let else_part = else_tail
        .as_ref()
        .map_or_else(String::new, |eb| format!(" else {}", eb.text()));
    let repl = format!(
        "{kw_prefix} let Some({}) = {}.{}() {new_body}{else_part}",
        elem_pat.syntax().text(),
        recv.text(),
        replacement_method
    );
    let mut holes = vec![elem_pat.syntax().text_range(), recv.text_range()];
    for st in &stmts[1..] {
        holes.push(st.text_range());
    }
    if let Some(eb) = else_tail {
        holes.push(eb.text_range());
    }
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
}
