//! Memory, pointer, cell, synchronization, and `core::ffi` modernization rules.

use super::{DispatchHints, KindGreenGate};
use crate::engine::subtree_has_escaping_control_flow;
use crate::inventory::RustMinorVersion;
use crate::preds::{Tri, is_place_expr, is_pure_value_expr, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec, import_may_become_unused};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasName, HasVisibility};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, parse_snippet,
    strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] = &[
    ARC_UNWRAP_OR_CLONE,
    ARC_INTO_INNER,
    CELL_UPDATE,
    LOCAL_KEY_CELL_UPDATE,
    LOCAL_KEY_CELL_METHODS,
    BOX_INTO_NON_NULL,
    NON_NULL_FROM_REF,
    PTR_FROM_REF,
    PTR_ADDR_EQ,
    SIZE_OF_PRELUDE,
    CORE_FFI_C_TYPES,
    DROP_GUARD,
    RAW_REF_OP,
    OFFSET_OF_MACRO,
    WAKER_NOOP,
    FUTURE_PRELUDE,
    STD_FUTURE_PRIMITIVES,
];

// ============================================================================
// 10. `arc-unwrap-or-clone` (1.76::lib::arc_unwrap_or_clone, C1)
// ============================================================================

pub(crate) const ARC_UNWRAP_OR_CLONE: RuleSpec = RuleSpec {
    id: "arc-unwrap-or-clone",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_unwrap", "unwrap_or_else", "clone"]),
    dispatch: DispatchHints {
        method_names: &["unwrap_or_else"],
        ..DispatchHints::DEFAULT
    },
    check: check_arc_unwrap_or_clone,
};

fn check_arc_unwrap_or_clone(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "unwrap_or_else" || args.len() != 1 {
        return;
    }
    let Some((callee, c_args)) = ast_utils::match_call(&recv) else {
        return;
    };
    if c_args.len() != 1 {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "try_unwrap")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(
        qual.syntax(),
        &[
            "alloc::sync::Arc",
            "std::sync::Arc",
            "alloc::rc::Rc",
            "std::rc::Rc",
        ],
    );
    if res == Tri::No {
        return;
    }
    let Some((param, body)) = ast_utils::match_closure_1(&args[0]) else {
        return;
    };
    let body = ast_utils::peel_blocks_and_parens(&body);
    let Some((cl_recv, cl_m, cl_args)) = ast_utils::match_method_call(&body) else {
        return;
    };
    if strip_raw_ident(cl_m.text()) != "clone" || !cl_args.is_empty() {
        return;
    }
    let inner_recv = ast_utils::peel_parens(&cl_recv);
    let deref_matches = inner_recv.kind() == SyntaxKind::PREFIX_EXPR
        && inner_recv
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::STAR)
        && inner_recv
            .last_child()
            .is_some_and(|x| ast_utils::path_eq_segments(&ast_utils::peel_parens(&x), &[&param]));
    if !deref_matches {
        return;
    }
    let repl = format!(
        "{}::unwrap_or_clone({})",
        qual.syntax().text(),
        c_args[0].text()
    );
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![c_args[0].text_range()]);
    // Without type information we cannot prove `(*p).clone()` resolves to `core::clone::Clone::clone`
    // rather than an inherent `fn clone(&self)` method (E0277 or silent dispatch change).
    let note = if res != Tri::Yes {
        "verify `Arc`/`Rc` resolves to stdlib and inner type implements `Clone` without a distinct inherent `clone` method"
    } else {
        "verify inner type implements `Clone` and does not define a distinct inherent `clone` method"
    };
    eb = eb.downgrade_to_check(note).verified_by(VerifiedBy::Build);
    let _ = eb;
}

// ============================================================================
// 10b. `arc-into-inner` (1.70::lib::arc_into_inner, 1.70::lib::rc_into_inner, C1)
// ============================================================================

pub(crate) const ARC_INTO_INNER: RuleSpec = RuleSpec {
    id: "arc-into-inner",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_unwrap", "ok"]),
    dispatch: DispatchHints {
        method_names: &["ok"],
        ..DispatchHints::DEFAULT
    },
    check: check_arc_into_inner,
};

fn check_arc_into_inner(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ast::MethodCallExpr::cast(n.clone())
        .and_then(|mc| mc.generic_arg_list())
        .is_some()
    {
        return;
    }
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
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(seg) = path.segment() else { return };
    if seg.generic_arg_list().is_some()
        || !seg
            .name_ref()
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "try_unwrap")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    if qual
        .segment()
        .and_then(|s| s.generic_arg_list())
        .is_some_and(|gal| gal.generic_args().count() > 1)
    {
        return;
    }
    let res = ctx.resolves_to(
        qual.syntax(),
        &[
            "alloc::sync::Arc",
            "std::sync::Arc",
            "alloc::rc::Rc",
            "std::rc::Rc",
        ],
    );
    if res == Tri::No {
        return;
    }
    let repl = format!("{}::into_inner({})", qual.syntax().text(), c_args[0].text());
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![c_args[0].text_range()]);
    if res != Tri::Yes {
        eb = eb.downgrade_to_check("verify `Arc` / `Rc` resolves to standard library type");
    }
    let _ = eb;
}

// ============================================================================
// 7. `cell-update` (1.88::lib::cell_update, C3)
// ============================================================================

pub(crate) const CELL_UPDATE: RuleSpec = RuleSpec {
    id: "cell-update",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["set", "get"]),
    dispatch: DispatchHints {
        method_names: &["set"],
        ..DispatchHints::DEFAULT
    },
    check: check_cell_update,
};

fn check_cell_update(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "set" || args.len() != 1 {
        return;
    }
    if !(is_place_expr(&recv) || is_pure_value_expr(&recv)) {
        return;
    }
    // Pattern 1: `c.set(f(c.get()))`
    if let Some((callee, c_args)) = ast_utils::match_call(&args[0])
        && c_args.len() == 1
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(&c_args[0])
        && strip_raw_ident(gm.text()) == "get"
        && g_args.is_empty()
        && same_pure_expr(&recv, &get_recv)
        && callee.kind() == SyntaxKind::PATH_EXPR
    {
        let repl = format!("{}.update({})", sugg::recv(&recv), callee.text());
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), callee.text_range()]);
        return;
    }
    // Pattern 2: `c.set(c.get() <op> rhs)`
    if args[0].kind() == SyntaxKind::BIN_EXPR
        && let Some(lhs) = args[0].first_child()
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(&lhs)
        && strip_raw_ident(gm.text()) == "get"
        && g_args.is_empty()
        && same_pure_expr(&recv, &get_recv)
    {
        let rhs_opt = args[0]
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .nth(1);
        let Some(rhs) = rhs_opt else { return };
        if subtree_has_escaping_control_flow(&rhs) {
            ctx.reject(
                n,
                "right-hand side contains escaping control flow and cannot be moved into `Cell::update` closure",
            );
            return;
        }
        let Some(&param) = ["v", "cur", "val", "prev", "x"]
            .iter()
            .find(|&&cand| !ast_utils::mentions_ident(&rhs, cand))
        else {
            ctx.reject(n, "could not pick non-shadowing closure parameter name");
            return;
        };
        let full_arg = args[0].text().to_string();
        let lhs_txt = lhs.text().to_string();
        if let Some(rest) = full_arg.strip_prefix(&lhs_txt) {
            let repl = format!("{}.update(|{param}| {param}{rest})", sugg::recv(&recv));
            ctx.emit(ast_utils::non_attr_range(n), Some(repl))
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![recv.text_range()]);
        }
    }
}

// ============================================================================
// 22. `local-key-cell-update` (1.99::lib::local_key_cell_update, C3)
// ============================================================================

pub(crate) const LOCAL_KEY_CELL_UPDATE: RuleSpec = RuleSpec {
    id: "local-key-cell-update",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["with", "set", "get"]),
    dispatch: DispatchHints {
        method_names: &["with"],
        ..DispatchHints::DEFAULT
    },
    check: check_local_key_cell_update,
};

fn check_local_key_cell_update(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "with" || args.len() != 1 {
        return;
    }
    let Some((param, body)) = ast_utils::match_closure_1(&args[0]) else {
        return;
    };
    let body = ast_utils::peel_blocks_and_parens(&body);
    let Some((set_recv, sm, s_args)) = ast_utils::match_method_call(&body) else {
        return;
    };
    if strip_raw_ident(sm.text()) != "set"
        || s_args.len() != 1
        || !ast_utils::path_eq_segments(&set_recv, &[&param])
    {
        return;
    }
    if let Some((callee, c_args)) = ast_utils::match_call(&s_args[0])
        && c_args.len() == 1
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(&c_args[0])
        && strip_raw_ident(gm.text()) == "get"
        && g_args.is_empty()
        && ast_utils::path_eq_segments(&get_recv, &[&param])
        && callee.kind() == SyntaxKind::PATH_EXPR
        && !ast_utils::mentions_ident(&callee, &param)
    {
        let repl = format!("{}.update({})", sugg::recv(&recv), callee.text());
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), callee.text_range()]);
    }
}

// ============================================================================
// 15. `box-into-non-null` (1.99::lib::box_vec_non_null, C1)
// ============================================================================

pub(crate) const BOX_INTO_NON_NULL: RuleSpec = RuleSpec {
    id: "box-into-non-null",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["into_raw", "from_raw"]),
    dispatch: DispatchHints {
        method_names: &["unwrap"],
        call_names: &["new_unchecked", "from_raw"],
        ..DispatchHints::DEFAULT
    },
    check: check_box_into_non_null,
};

fn box_qual_has_custom_alloc(qual: &ast::Path) -> bool {
    qual.segment()
        .and_then(|s| s.generic_arg_list())
        .is_some_and(|gal| gal.generic_args().count() > 1)
}

fn check_box_into_non_null(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    // Pattern A: `NonNull::new_unchecked(Box::into_raw(b))`
    if let Some((callee, args)) = ast_utils::match_call(n)
        && args.len() == 1
        && let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
        && let Some(path) = pe.path()
        && let Some(qual) = path.qualifier()
        && let Some(path_seg) = path.segment()
        && let Some(seg) = path_seg.name_ref().and_then(|nr| nr.ident_token())
    {
        let seg_name = strip_raw_ident(seg.text());
        if seg_name == "new_unchecked"
            && path_seg.generic_arg_list().is_none()
            && qual.segment().and_then(|s| s.generic_arg_list()).is_none()
        {
            let nn_res =
                ctx.resolves_to(qual.syntax(), &["core::ptr::NonNull", "std::ptr::NonNull"]);
            if nn_res != Tri::No
                && let Some((box_callee, box_args)) = ast_utils::match_call(&args[0])
                && box_args.len() == 1
                && let Some(bpe) = ast::PathExpr::cast(ast_utils::peel_parens(&box_callee))
                && let Some(bpath) = bpe.path()
                && let Some(bqual) = bpath.qualifier()
                && !box_qual_has_custom_alloc(&bqual)
                && let Some(bseg) = bpath.segment()
                && bseg.generic_arg_list().is_none()
                && bseg
                    .name_ref()
                    .and_then(|nr| nr.ident_token())
                    .is_some_and(|t| strip_raw_ident(t.text()) == "into_raw")
            {
                let box_res =
                    ctx.resolves_to(bqual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]);
                if box_res != Tri::No {
                    // Check whether `n` is the sole expression inside an unattributed `unsafe { ... }` block
                    // so we can remove the now-unnecessary `unsafe` wrapper cleanly (avoiding `unused_unsafe`).
                    let solo_unsafe_block = sole_unsafe_block_enclosing(n);
                    let emit_node = solo_unsafe_block.as_ref().unwrap_or(n);
                    let inside_other_unsafe =
                        solo_unsafe_block.is_none() && ctx.is_inside_enclosing_unsafe(n);
                    let repl = format!(
                        "{}::into_non_null({})",
                        bqual.syntax().text(),
                        box_args[0].text()
                    );
                    let enclosing_unsafe_expect = ctx.node_ctx(emit_node).enclosing_unsafe_expect;
                    let mut eb = ctx
                        .emit(ast_utils::non_attr_range(emit_node), Some(repl))
                        .preserved_holes(vec![box_args[0].text_range()]);
                    let mut notes = Vec::new();
                    if nn_res != Tri::Yes || box_res != Tri::Yes {
                        notes.push(
                            "verify `NonNull` and `Box` resolve to standard library types"
                                .to_string(),
                        );
                    }
                    if inside_other_unsafe {
                        notes.push(
                            "replacing `NonNull::new_unchecked` with safe `Box::into_non_null` may leave an `unused_unsafe` block under `-D warnings`"
                                .to_string(),
                        );
                    }
                    if solo_unsafe_block.is_some()
                        && !box_arg_provably_safe_outside_unsafe(&box_args[0], n)
                    {
                        notes.push(
                            "verify the inner `Box` expression does not itself require `unsafe` before removing the enclosing `unsafe` block"
                                .to_string(),
                        );
                    }
                    if enclosing_unsafe_expect {
                        notes.push(
                            "under enclosing #[expect(unsafe_code)] / #[expect(unused_unsafe)]: verify replacing unsafe `NonNull::new_unchecked` with `Box::into_non_null` does not leave an unfulfilled lint expectation"
                                .to_string(),
                        );
                    }
                    if let Some((lead, is_mod_qual)) = non_null_removed_import_info(qual.syntax()) {
                        eb = eb.removes_import(lead.clone(), is_mod_qual);
                        if import_may_become_unused(
                            emit_node,
                            &lead,
                            emit_node.text_range(),
                            is_mod_qual,
                            |_| false,
                        ) {
                            notes.push(format!(
                                "removing `NonNull::new_unchecked` may leave imported `{lead}` unused under `-D warnings`"
                            ));
                        }
                    }
                    if !notes.is_empty() {
                        eb = eb
                            .downgrade_to_check(notes.join("; "))
                            .verified_by(VerifiedBy::Build);
                    }
                    let _ = eb;
                    return;
                }
            }
        }
        // Pattern B: `Box::from_raw(p.as_ptr())` (C3: receiver `p` must be `NonNull<T>`!)
        if seg_name == "from_raw"
            && path_seg.generic_arg_list().is_none()
            && !box_qual_has_custom_alloc(&qual)
            && ctx.resolves_to(qual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]) != Tri::No
            && let Some((p_recv, pm, p_args)) = ast_utils::match_method_call(&args[0])
            && strip_raw_ident(pm.text()) == "as_ptr"
            && p_args.is_empty()
        {
            let repl = format!("{}::from_non_null({})", qual.syntax().text(), p_recv.text());
            ctx.emit(ast_utils::non_attr_range(n), Some(repl))
                .downgrade_to_check(
                    "verify `p` in `Box::from_raw(p.as_ptr())` has type `NonNull<T>`",
                )
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![p_recv.text_range()]);
            return;
        }
    }

    // Pattern C: `NonNull::new(Box::into_raw(b)).unwrap()`
    if let Some((recv, m, args)) = ast_utils::match_method_call(n)
        && strip_raw_ident(m.text()) == "unwrap"
        && args.is_empty()
        && let Some((callee, c_args)) = ast_utils::match_call(&recv)
        && c_args.len() == 1
        && let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
        && let Some(path) = pe.path()
        && let Some(qual) = path.qualifier()
        && qual.segment().and_then(|s| s.generic_arg_list()).is_none()
        && let Some(path_seg) = path.segment()
        && path_seg.generic_arg_list().is_none()
        && path_seg
            .name_ref()
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        let nn_res = ctx.resolves_to(qual.syntax(), &["core::ptr::NonNull", "std::ptr::NonNull"]);
        if nn_res != Tri::No
            && let Some((box_callee, box_args)) = ast_utils::match_call(&c_args[0])
            && box_args.len() == 1
            && let Some(bpe) = ast::PathExpr::cast(ast_utils::peel_parens(&box_callee))
            && let Some(bpath) = bpe.path()
            && let Some(bqual) = bpath.qualifier()
            && !box_qual_has_custom_alloc(&bqual)
            && let Some(bseg) = bpath.segment()
            && bseg.generic_arg_list().is_none()
            && bseg
                .name_ref()
                .and_then(|nr| nr.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == "into_raw")
        {
            let box_res =
                ctx.resolves_to(bqual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]);
            if box_res != Tri::No {
                let repl = format!(
                    "{}::into_non_null({})",
                    bqual.syntax().text(),
                    box_args[0].text()
                );
                let mut eb = ctx
                    .emit(ast_utils::non_attr_range(n), Some(repl))
                    .preserved_holes(vec![box_args[0].text_range()]);
                let mut notes = Vec::new();
                if nn_res != Tri::Yes || box_res != Tri::Yes {
                    notes.push(
                        "verify `NonNull` and `Box` resolve to standard library types".to_string(),
                    );
                }
                if let Some((lead, is_mod_qual)) = non_null_removed_import_info(qual.syntax()) {
                    eb = eb.removes_import(lead.clone(), is_mod_qual);
                    if import_may_become_unused(n, &lead, n.text_range(), is_mod_qual, |_| false) {
                        notes.push(format!(
                            "removing `NonNull::new` may leave imported `{lead}` unused under `-D warnings`"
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
        }
    }
}

fn box_arg_provably_safe_outside_unsafe(arg: &SyntaxNode, at_node: &SyntaxNode) -> bool {
    let peeled = ast_utils::peel_parens(arg);
    if peeled.kind() == SyntaxKind::PATH_EXPR
        && let Some((false, segs)) = extract_path_segments(&peeled)
        && segs.len() == 1
    {
        return super::is_bound_as_local_value(&segs[0], at_node);
    }
    false
}

fn sole_unsafe_block_enclosing(expr: &SyntaxNode) -> Option<SyntaxNode> {
    let mut cur = expr.clone();
    while let Some(p) = cur.parent() {
        if p.kind() == SyntaxKind::PAREN_EXPR {
            cur = p;
        } else {
            break;
        }
    }
    let stmt_list = cur.parent()?;
    if stmt_list.kind() != SyntaxKind::STMT_LIST {
        return None;
    }
    let block = stmt_list.parent()?;
    if block.kind() != SyntaxKind::BLOCK_EXPR
        || !block
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::UNSAFE_KW)
        || block
            .children_with_tokens()
            .any(|e| matches!(e.kind(), SyntaxKind::LABEL | SyntaxKind::ATTR))
    {
        return None;
    }
    let be = ast::BlockExpr::cast(block.clone())?;
    let sl = be.stmt_list()?;
    if sl.statements().next().is_some()
        || sl.tail_expr().is_none_or(|t| t.syntax() != &cur)
        || block.descendants_with_tokens().any(|el| {
            el.into_token().is_some_and(|t| {
                matches!(
                    t.kind(),
                    SyntaxKind::COMMENT
                        | SyntaxKind::DOC_COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                )
            })
        })
    {
        return None;
    }
    Some(block)
}

fn non_null_removed_import_info(qual: &SyntaxNode) -> Option<(String, bool)> {
    let (lc, segs) = extract_path_segments(qual)?;
    if lc {
        return None;
    }
    let lead = segs.first()?.as_str();
    if matches!(lead, "core" | "std" | "alloc") {
        return None;
    }
    Some((lead.to_string(), segs.len() >= 2))
}

// ============================================================================
// 18. `non-null-from-ref` (1.89::lib::non_null_from_ref, C1)
// ============================================================================

pub(crate) const NON_NULL_FROM_REF: RuleSpec = RuleSpec {
    id: "non-null-from-ref",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["NonNull", "from"]),
    dispatch: DispatchHints {
        call_names: &["from"],
        ..DispatchHints::DEFAULT
    },
    check: check_non_null_from_ref,
};

fn check_non_null_from_ref(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "from")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(qual.syntax(), &["core::ptr::NonNull", "std::ptr::NonNull"]);
    if res == Tri::No {
        return;
    }
    let arg = ast_utils::peel_parens(&args[0]);
    if arg.kind() != SyntaxKind::REF_EXPR
        || arg
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::RAW_KW)
    {
        return;
    }
    let is_mut = arg
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::MUT_KW);
    let method = if is_mut { "from_mut" } else { "from_ref" };
    let repl = format!("{}::{method}({})", qual.syntax().text(), args[0].text());
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![args[0].text_range()]);
    if res != Tri::Yes {
        eb = eb.downgrade_to_check("verify `NonNull` resolves to `core::ptr::NonNull`");
    }
    let _ = eb;
}

// ============================================================================
// 18b. `ptr-from-ref` (1.76::lib::ptr_from_ref, C3, `const = true`)
// ============================================================================

pub(crate) const PTR_FROM_REF: RuleSpec = RuleSpec {
    id: "ptr-from-ref",
    root_kinds: &[SyntaxKind::CAST_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::AS_KW, SyntaxKind::AMP]),
    dispatch: DispatchHints {
        kind_gate: KindGreenGate::PtrFromRef,
        ..DispatchHints::DEFAULT
    },
    check: check_ptr_from_ref,
};

fn check_ptr_from_ref(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(cast) = ast::CastExpr::cast(n.clone()) else {
        return;
    };
    // Skip chained pointer-reinterpreting casts like `(&arr as *const c_int) as *const T`:
    // the outer raw-pointer cast indicates type punning where `ptr::from_ref::<c_int>(&arr)`
    // breaks compilation (`E0308`) when `arr` is an array or different type.
    let mut cur = n.clone();
    while let Some(parent) = cur.parent() {
        if parent.kind() == SyntaxKind::PAREN_EXPR {
            cur = parent;
            continue;
        }
        if let Some(outer_cast) = ast::CastExpr::cast(parent)
            && outer_cast.expr().is_some_and(|e| e.syntax() == &cur)
            && outer_cast
                .ty()
                .is_some_and(|t| ast::PtrType::can_cast(t.syntax().kind()))
        {
            ctx.reject(
                n,
                "chained raw-pointer cast indicates type punning; keep `as` or use `.cast()`",
            );
            return;
        }
        break;
    }
    let (Some(expr), Some(ty)) = (cast.expr(), cast.ty()) else {
        return;
    };
    let peeled_expr = ast_utils::peel_parens(expr.syntax());
    if peeled_expr.kind() != SyntaxKind::REF_EXPR
        || peeled_expr
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::RAW_KW)
    {
        return;
    }
    // `let p = &temp() as *const T;` extends the temporary's lifetime to the enclosing block,
    // whereas `let p = core::ptr::from_ref(&temp());` drops the temporary at the semicolon,
    // creating a dangling pointer (UB) that still compiles! Reject any non-place or constant operand.
    let Some(ref_operand) = peeled_expr.last_child() else {
        return;
    };
    if !is_non_temp_ptr_place(&ref_operand) {
        ctx.reject(
            n,
            "operand may produce a temporary whose lifetime is extended by `&expr as *const _`, whereas `core::ptr::from_ref` drops it at the semicolon (dangling pointer UB)",
        );
        return;
    }
    let expr_is_mut = peeled_expr
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::MUT_KW);

    let Some(ptr_ty) = ast::PtrType::cast(ty.syntax().clone()) else {
        return;
    };
    let ptr_is_mut = ptr_ty.mut_token().is_some();
    if ptr_is_mut && !expr_is_mut {
        return;
    }
    let Some(pointee) = ptr_ty.ty() else { return };

    // Only accept `*const _` / `*mut _` (inferred pointee — zero coercion risk) or a plain concrete
    // `PATH_TYPE` (excluding `str`, `c_void`, `()` / unsized `dyn` / slice `[T]` which perform
    // unsized or type-changing coercions).
    let turbofish = match pointee {
        ast::Type::InferType(_) => String::new(),
        ast::Type::PathType(ref pt) => {
            let Some(p) = pt.path() else { return };
            let Some((_lc, segs)) = extract_path_segments(p.syntax()) else {
                return;
            };
            if segs
                .last()
                .is_some_and(|s| matches!(s.as_str(), "str" | "c_void"))
            {
                return;
            }
            format!("::<{}>", pt.syntax().text())
        }
        _ => return,
    };

    let fn_name = if ptr_is_mut {
        "from_mut"
    } else if expr_is_mut {
        // `&mut x as *const _` -> `core::ptr::from_ref(&x)` would drop mut borrow; skip ambiguous coercion.
        return;
    } else {
        "from_ref"
    };
    let outer_span = ast_utils::non_attr_range(n);
    let expr_range = ast_utils::range_within_outer(outer_span, &peeled_expr);
    let Some(arg_txt) = ctx
        .tree_text
        .get(usize::from(expr_range.start())..usize::from(expr_range.end()))
    else {
        return;
    };
    let std_fallback = if ctx.edition() == crate::syntax_adapter::RustEdition::Edition2015 {
        "std::ptr"
    } else {
        "core::ptr"
    };
    let Some(ptr_mod) = sugg::qualify_root_mod(ctx, n, "core::ptr", std_fallback) else {
        return;
    };
    let repl = format!("{ptr_mod}::{fn_name}{turbofish}({arg_txt})");
    let const_ok = !ptr_is_mut || ctx.node_ctx(n).effective_msrv >= RustMinorVersion::new(1, 83);
    ctx.emit(outer_span, Some(repl))
        .const_ok(const_ok)
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![expr_range]);
}

/// Returns `true` only when `operand` (inside `&operand` / `&mut operand`) refers to an existing
/// memory place rather than an rvalue temporary (like `String::from("x")`, `Guard`, or a `const`
/// item whose value creates a temporary when borrowed).
fn is_non_temp_ptr_place(operand: &SyntaxNode) -> bool {
    let peeled = ast_utils::peel_parens(operand);
    match peeled.kind() {
        SyntaxKind::PATH_EXPR => {
            let Some((_lc, segs)) = extract_path_segments(&peeled) else {
                return false;
            };
            // Reject multi-segment paths (could be `MOD::CONST` or `Enum::Unit`) and uppercase
            // identifiers (unit structs like `Guard` or `CONST_VAL` items create temporaries!).
            segs.len() == 1
                && segs[0].starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                && segs[0] != "_"
        }
        SyntaxKind::FIELD_EXPR => peeled
            .children()
            .find(|c| c.kind() != SyntaxKind::ATTR)
            .is_some_and(|base| is_non_temp_ptr_place(&base)),
        SyntaxKind::INDEX_EXPR => peeled
            .children()
            .find(|c| ast::Expr::can_cast(c.kind()))
            .is_some_and(|base| is_non_temp_ptr_place(&base)),
        SyntaxKind::PREFIX_EXPR => {
            peeled
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::STAR)
                && peeled
                    .last_child()
                    .is_some_and(|base| is_non_temp_ptr_place(&base))
        }
        _ => false,
    }
}

// ============================================================================
// 22. `ptr-addr-eq` (1.76::lib::ptr_addr_eq, C3)
// ============================================================================

pub(crate) const PTR_ADDR_EQ: RuleSpec = RuleSpec {
    id: "ptr-addr-eq",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::AS_KW, SyntaxKind::EQ]),
    dispatch: DispatchHints {
        bin_expr_mask: green_masks::BIN_PTR_ADDR_EQ,
        ..DispatchHints::DEFAULT
    },
    check: check_ptr_addr_eq,
};

fn check_ptr_addr_eq(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((lhs, rhs)) = ast_utils::match_bin_op(n, SyntaxKind::EQ2) else {
        return;
    };
    let unwrap_ptr_cast = |e: &SyntaxNode| -> Option<SyntaxNode> {
        let cast = ast::CastExpr::cast(ast_utils::peel_parens(e))?;
        let ty_compact: String = cast
            .ty()?
            .syntax()
            .text()
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        // Form A: `(a as *const T as usize) == (b as *const U as usize)`
        let candidate = if ty_compact == "usize" {
            let inner = ast_utils::peel_parens(cast.expr()?.syntax());
            let ptr_cast = ast::CastExpr::cast(inner)?;
            let ptr_ty: String = ptr_cast
                .ty()?
                .syntax()
                .text()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if ptr_ty.starts_with("*const") || ptr_ty.starts_with("*mut") {
                ast_utils::peel_parens(ptr_cast.expr()?.syntax())
            } else {
                return None;
            }
        } else if matches!(
            ty_compact.as_str(),
            "*const()"
                | "*mut()"
                | "*constc_void"
                | "*mutc_void"
                | "*constcore::ffi::c_void"
                | "*mutcore::ffi::c_void"
                | "*conststd::ffi::c_void"
                | "*mutstd::ffi::c_void"
                | "*conststd::os::raw::c_void"
                | "*mutstd::os::raw::c_void"
        ) {
            // Form B: `a as *const () == b as *const ()` (or `c_void`)
            ast_utils::peel_parens(cast.expr()?.syntax())
        } else {
            return None;
        };
        // Never unwrap integer/bool/char/string literals like `0usize as *const ()`.
        if candidate.kind() == SyntaxKind::LITERAL {
            return None;
        }
        Some(candidate)
    };
    if let (Some(a), Some(b)) = (unwrap_ptr_cast(&lhs), unwrap_ptr_cast(&rhs)) {
        let Some(qual) = sugg::qualify_root_mod(ctx, n, "core::ptr::addr_eq", "std::ptr::addr_eq")
        else {
            return;
        };
        let outer_span = ast_utils::non_attr_range(n);
        let a_range = ast_utils::range_within_outer(outer_span, &a);
        let Some(a_txt) = ctx
            .tree_text
            .get(usize::from(a_range.start())..usize::from(a_range.end()))
        else {
            return;
        };
        let repl = format!("{qual}({a_txt}, {})", b.text());
        ctx.emit(outer_span, Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![a_range, b.text_range()]);
    }
}

// ============================================================================
// 24. `size-of-prelude` (1.80::lib::size_of_prelude, C1, `default = "off"`)
// ============================================================================

pub(crate) const SIZE_OF_PRELUDE: RuleSpec = RuleSpec {
    id: "size-of-prelude",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&["size_of", "size_of_val", "align_of", "align_of_val"]),
    dispatch: DispatchHints {
        call_names: &["size_of", "size_of_val", "align_of", "align_of_val"],
        ..DispatchHints::DEFAULT
    },
    check: check_size_of_prelude,
};

fn check_size_of_prelude(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((callee, _args)) = ast_utils::match_call(n) else {
        return;
    };
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(qual) = path.qualifier() else {
        return;
    };
    let Some(seg) = path.segment() else { return };
    let Some(fn_tok) = seg.name_ref().and_then(|nr| nr.ident_token()) else {
        return;
    };
    let fn_name = strip_raw_ident(fn_tok.text());
    if !matches!(
        fn_name,
        "size_of" | "size_of_val" | "align_of" | "align_of_val"
    ) {
        return;
    }
    if !(ast_utils::path_eq_segments(qual.syntax(), &["std", "mem"])
        || ast_utils::path_eq_segments(qual.syntax(), &["core", "mem"]))
    {
        return;
    }
    let source_res = ctx.resolves_to(qual.syntax(), &["core::mem", "std::mem"]);
    if source_res == Tri::No {
        ctx.reject(n, "`std::mem` / `core::mem` is shadowed in scope");
        return;
    }
    let prelude_res = ctx.is_unshadowed_prelude(fn_name, n);
    if prelude_res == Tri::No {
        return;
    }
    let span = ast_utils::non_attr_range(n);
    let Some(call_text) = ctx
        .tree_text
        .get(usize::from(span.start())..usize::from(span.end()))
    else {
        return;
    };
    let prefix = format!("{}::", qual.syntax().text());
    if let Some(stripped) = call_text.strip_prefix(&prefix) {
        let mut eb = ctx.emit(span, Some(stripped.to_string()));
        if source_res != Tri::Yes || prelude_res != Tri::Yes {
            eb = eb
                .downgrade_to_check(
                    "opaque glob import or item macro in scope; verify `std::mem`/`core::mem` and prelude item are not shadowed",
                )
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
    }
}

// ============================================================================
// 3. `core-ffi-c-types` (1.64::lib::core_ffi_c, C1)
// ============================================================================

pub(crate) const CORE_FFI_C_TYPES: RuleSpec = RuleSpec {
    id: "core-ffi-c-types",
    root_kinds: &[SyntaxKind::USE_TREE, SyntaxKind::PATH],
    filter: DetectorFilter::all_idents(&["std", "os", "raw"]),
    dispatch: DispatchHints {
        kind_gate: KindGreenGate::CoreFfiPath,
        ..DispatchHints::DEFAULT
    },
    check: check_core_ffi_c_types,
};

const C_FFI_TYPE_NAMES: &[&str] = &[
    "c_char",
    "c_double",
    "c_float",
    "c_int",
    "c_long",
    "c_longlong",
    "c_schar",
    "c_short",
    "c_uchar",
    "c_uint",
    "c_ulong",
    "c_ulonglong",
    "c_ushort",
    "c_void",
];

fn check_core_ffi_c_types(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let std_fallback = if ctx.edition() == crate::syntax_adapter::RustEdition::Edition2015 {
        "std::ffi"
    } else {
        "core::ffi"
    };
    let Some(ffi_prefix) = sugg::qualify_root_mod(ctx, n, "core::ffi", std_fallback) else {
        return;
    };
    let match_prefix = |p: &ast::Path| -> Option<(bool, SyntaxNode, TextRange, Option<String>)> {
        let (leading, segs) = extract_path_segments(p.syntax())?;
        match segs.as_slice() {
            [a, b, c] if a == "std" && b == "os" && c == "raw" => {
                Some((leading, p.syntax().clone(), p.syntax().text_range(), None))
            }
            [a, b, c, item] if a == "std" && b == "os" && c == "raw" => {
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
            && C_FFI_TYPE_NAMES.contains(&item.as_str())
        {
            let source_res = ctx.resolves_to(&prefix_node, &["std::os::raw"]);
            if source_res == Tri::No {
                ctx.reject(n, "`std::os::raw` is shadowed in scope");
                return;
            }
            let mut eb = ctx
                .emit(qual_range, Some(ffi_prefix))
                .replacement_kind(ReplacementKind::Path);
            if source_res != Tri::Yes {
                eb = eb
                    .downgrade_to_check(
                        "opaque glob import in scope; verify `std::os::raw` is not shadowed",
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
    let source_res = ctx.resolves_to(&prefix_node, &["std::os::raw"]);
    if source_res == Tri::No {
        ctx.reject(n, "`std::os::raw` is shadowed in scope");
        return;
    }

    if let Some(leaf) = leaf_opt {
        if ut.use_tree_list().is_none()
            && ut.star_token().is_none()
            && C_FFI_TYPE_NAMES.contains(&leaf.as_str())
        {
            let mut eb = ctx
                .emit(prefix_range, Some(ffi_prefix))
                .replacement_kind(ReplacementKind::Path);
            if source_res != Tri::Yes {
                eb = eb
                    .downgrade_to_check(
                        "opaque glob import in scope; verify `std::os::raw` is not shadowed",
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
                        !lc && s.len() == 1 && C_FFI_TYPE_NAMES.contains(&s[0].as_str())
                    })
        });
        if saw_any && all_valid {
            let mut eb = ctx
                .emit(prefix_range, Some(ffi_prefix))
                .replacement_kind(ReplacementKind::Path);
            if source_res != Tri::Yes {
                eb = eb
                    .downgrade_to_check(
                        "opaque glob import in scope; verify `std::os::raw` is not shadowed",
                    )
                    .verified_by(VerifiedBy::Build);
            }
            let _ = eb;
        }
    } else if ut.star_token().is_some() {
        ctx.emit(prefix_range, Some(ffi_prefix))
            .replacement_kind(ReplacementKind::Path)
            .downgrade_to_check(
                "`core::ffi::*` also exports `CStr`/`FromBytesWithNulError`; check for name clashes",
            );
    }
}

// ============================================================================
// 27. `drop-guard` (1.100::lib::drop_guard, C1 advisory for `scopeguard`)
// ============================================================================

pub(crate) const DROP_GUARD: RuleSpec = RuleSpec {
    id: "drop-guard",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["guard", "defer"]),
    dispatch: DispatchHints {
        dep_gate: Some(|_, fc, _| fc.has_dependency_anywhere("scopeguard")),
        ..DispatchHints::DEFAULT
    },
    check: check_drop_guard,
};

fn check_drop_guard(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("scopeguard", n) {
        return;
    }
    let res = if let Some((callee, args)) = ast_utils::match_call(n) {
        if args.len() == 2 {
            ctx.resolves_to_external_dep(&ast_utils::peel_parens(&callee), &["scopeguard::guard"])
        } else {
            Tri::No
        }
    } else if let Some(mc) = ast::MacroCall::cast(n.clone())
        && let Some(path) = mc.path()
    {
        ctx.resolves_to_external_dep(path.syntax(), &["scopeguard::defer"])
    } else {
        Tri::No
    };
    if res != Tri::No {
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
        if res == Tri::Unknown {
            em = em.downgrade_to_check(
                "opaque glob import in scope; verify `scopeguard` path resolves to external crate",
            );
        }
        let _ = em;
    }
}

// ============================================================================
// 28. `raw-ref-op` (1.82::lang::raw_ref_op, C1)
// ============================================================================

pub(crate) const RAW_REF_OP: RuleSpec = RuleSpec {
    id: "raw-ref-op",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["addr_of", "addr_of_mut"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_raw_ref_op,
};

pub(super) fn macro_tt_interior(mc: &ast::MacroCall) -> Option<String> {
    let raw = mc.token_tree()?.syntax().text().to_string();
    if raw.len() < 2 {
        return None;
    }
    let valid_delims = (raw.starts_with('(') && raw.ends_with(')'))
        || (raw.starts_with('[') && raw.ends_with(']'))
        || (raw.starts_with('{') && raw.ends_with('}'));
    valid_delims.then(|| raw[1..raw.len() - 1].to_string())
}

fn check_raw_ref_op(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(macro_expr) = n.parent().filter(|p| p.kind() == SyntaxKind::MACRO_EXPR) else {
        return;
    };
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    let op = if ctx.resolves_to(path.syntax(), &["core::ptr::addr_of", "std::ptr::addr_of"])
        == Tri::Yes
    {
        "&raw const"
    } else if ctx.resolves_to(
        path.syntax(),
        &["core::ptr::addr_of_mut", "std::ptr::addr_of_mut"],
    ) == Tri::Yes
    {
        "&raw mut"
    } else {
        return;
    };
    let Some(interior) = macro_tt_interior(&mc) else {
        return;
    };
    let trimmed = interior.trim();
    if trimmed.is_empty() {
        return;
    }
    let (expr_src, extra) = ast_utils::split_first_top_comma(trimmed, ctx.edition());
    if extra.is_some_and(|rest| !rest.trim().is_empty()) {
        return;
    }
    let expr_src = expr_src.trim();
    if expr_src.is_empty() {
        return;
    }
    let Ok(parsed_inner) = parse_snippet(expr_src, FragmentEntryPoint::Expr, ctx.edition()) else {
        return;
    };
    let peeled_inner = ast_utils::peel_parens(&parsed_inner);
    let inner_has_outer_parens = peeled_inner != parsed_inner;
    let needs_inner_parens = !inner_has_outer_parens
        && matches!(
            peeled_inner.kind(),
            SyntaxKind::BIN_EXPR
                | SyntaxKind::CAST_EXPR
                | SyntaxKind::RANGE_EXPR
                | SyntaxKind::CLOSURE_EXPR
                | SyntaxKind::RETURN_EXPR
                | SyntaxKind::BREAK_EXPR
        );
    let rendered_operand = if needs_inner_parens {
        format!("({expr_src})")
    } else {
        expr_src.to_string()
    };

    let needs_outer_parens = macro_expr.parent().is_some_and(|p| match p.kind() {
        SyntaxKind::METHOD_CALL_EXPR => ast::MethodCallExpr::cast(p)
            .and_then(|m| m.receiver())
            .is_some_and(|r| r.syntax() == &macro_expr),
        SyntaxKind::FIELD_EXPR => ast::FieldExpr::cast(p)
            .and_then(|f| f.expr())
            .is_some_and(|e| e.syntax() == &macro_expr),
        SyntaxKind::INDEX_EXPR => ast::IndexExpr::cast(p)
            .and_then(|idx| idx.base())
            .is_some_and(|b| b.syntax() == &macro_expr),
        SyntaxKind::CALL_EXPR => ast::CallExpr::cast(p)
            .and_then(|c| c.expr())
            .is_some_and(|e| e.syntax() == &macro_expr),
        SyntaxKind::TRY_EXPR | SyntaxKind::AWAIT_EXPR => true,
        _ => false,
    });

    let repl = if needs_outer_parens {
        format!("({op} {rendered_operand})")
    } else {
        format!("{op} {rendered_operand}")
    };
    let mut em = ctx.emit(ast_utils::non_attr_range(&macro_expr), Some(repl));
    if let Some((lc, segs)) = extract_path_segments(path.syntax())
        && !lc
        && let Some(lead) = segs.first().map(String::as_str)
        && !matches!(lead, "core" | "std")
    {
        em = em.removes_import(lead, segs.len() >= 2);
        if import_may_become_unused(n, lead, macro_expr.text_range(), segs.len() >= 2, |tok| {
            tok.parent_ancestors()
                .find_map(ast::MacroCall::cast)
                .and_then(|other_mc| other_mc.path())
                .and_then(|p| extract_path_segments(p.syntax()))
                .and_then(|(_, s)| s.last().cloned())
                .is_some_and(|leaf| matches!(leaf.as_str(), "addr_of" | "addr_of_mut"))
        }) {
            em = em
                .downgrade_to_check(format!(
                    "removing `{}` may leave imported `{lead}` unused under `-D warnings`",
                    path.syntax().text()
                ))
                .verified_by(VerifiedBy::Build);
        }
    }
    let _ = em;
}

// ============================================================================
// 29. `local-key-cell-methods` (1.73::lib::local_key_cell_methods, C3)
// ============================================================================

pub(crate) const LOCAL_KEY_CELL_METHODS: RuleSpec = RuleSpec {
    id: "local-key-cell-methods",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["with"]),
    dispatch: DispatchHints {
        method_names: &["with"],
        ..DispatchHints::DEFAULT
    },
    check: check_local_key_cell_methods,
};

fn peel_closure_stmt_body(body: &SyntaxNode) -> (SyntaxNode, bool) {
    let peeled = ast_utils::peel_blocks_and_parens(body);
    if peeled.kind() == SyntaxKind::BLOCK_EXPR
        && peeled.children_with_tokens().all(|el| match el {
            crate::syntax_adapter::NodeOrToken::Token(t) => t.kind().is_trivia(),
            crate::syntax_adapter::NodeOrToken::Node(sub) => sub.kind() == SyntaxKind::STMT_LIST,
        })
        && let Some(stmt_list) = peeled
            .children()
            .find(|c| c.kind() == SyntaxKind::STMT_LIST)
        && !stmt_list.children().any(|c| c.kind() == SyntaxKind::ATTR)
    {
        let mut children = stmt_list.children();
        if let Some(only) = children.next()
            && children.next().is_none()
            && only.kind() == SyntaxKind::EXPR_STMT
            && !only.children().any(|c| c.kind() == SyntaxKind::ATTR)
            && let Some(inner) = only.first_child()
        {
            let has_semi = only
                .children_with_tokens()
                .any(|el| el.kind() == SyntaxKind::SEMICOLON);
            return (ast_utils::peel_parens(&inner), has_semi);
        }
    }
    (peeled, false)
}

fn check_local_key_cell_methods(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "with" || args.len() != 1 {
        return;
    }
    let Some(closure) = ast::ClosureExpr::cast(ast_utils::peel_parens(&args[0])) else {
        return;
    };
    if closure.async_token().is_some()
        || closure.const_token().is_some()
        || closure.ret_type().is_some()
    {
        return;
    }
    let Some(param_list) = closure.param_list() else {
        return;
    };
    let mut params = param_list.params();
    let Some(only_param) = params.next() else {
        return;
    };
    if params.next().is_some() || only_param.ty().is_some() {
        return;
    }
    let Some(ast::Pat::IdentPat(ip)) = only_param.pat() else {
        return;
    };
    if ip.ref_token().is_some() || ip.mut_token().is_some() || ip.pat().is_some() {
        return;
    }
    let Some(param_tok) = ip.name().and_then(|nm| nm.ident_token()) else {
        return;
    };
    let param_raw = param_tok.text();
    let param = strip_raw_ident(param_raw);
    if param == "_" {
        return;
    }
    let Some(body_expr) = closure.body() else {
        return;
    };
    let body_raw = body_expr.syntax().clone();
    let (body, had_semi) = peel_closure_stmt_body(&body_raw);
    let body_range = body.text_range();
    let drops_comment = body_raw.descendants_with_tokens().any(|el| {
        matches!(
            el,
            crate::syntax_adapter::NodeOrToken::Token(ref t)
                if matches!(
                    t.kind(),
                    SyntaxKind::COMMENT
                        | SyntaxKind::DOC_COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                ) && !(body_range.start() <= t.text_range().start()
                    && t.text_range().end() <= body_range.end())
        )
    });
    if drops_comment {
        ctx.reject(n, "comments inside closure block would be dropped");
        return;
    }
    let target_indent = ctx.line_indent(n);

    // RefCell deref-assignment shortcut: `KEY.with(|s| *s.borrow_mut() = val)` -> `KEY.set(val)`
    if let Some(bin) = ast::BinExpr::cast(body.clone())
        && bin.op_token().is_some_and(|t| t.kind() == SyntaxKind::EQ)
        && let (Some(lhs), Some(rhs)) = (bin.lhs(), bin.rhs())
    {
        let lhs_peeled = ast_utils::peel_parens(lhs.syntax());
        if let Some(prefix) = ast::PrefixExpr::cast(lhs_peeled)
            && prefix
                .op_token()
                .is_some_and(|t| t.kind() == SyntaxKind::STAR)
            && let Some(deref_inner) = prefix.expr()
            && let Some((cell_var, bm, b_args)) =
                ast_utils::match_method_call(&ast_utils::peel_parens(deref_inner.syntax()))
            && strip_raw_ident(bm.text()) == "borrow_mut"
            && b_args.is_empty()
            && ast_utils::path_eq_segments(&cell_var, &[param])
        {
            if ast_utils::mentions_ident(rhs.syntax(), param) {
                ctx.reject(
                    n,
                    "assigned value references the thread-local cell parameter and cannot be moved into `LocalKey::set`",
                );
                return;
            }
            if subtree_has_escaping_control_flow(rhs.syntax()) {
                ctx.reject(
                    n,
                    "assigned value contains escaping control flow and cannot be moved into `LocalKey::set`",
                );
                return;
            }
            let borrow_has_comment = lhs.syntax().descendants_with_tokens().any(|el| {
                matches!(
                    el,
                    crate::syntax_adapter::NodeOrToken::Token(ref t)
                        if matches!(
                            t.kind(),
                            SyntaxKind::COMMENT
                                | SyntaxKind::DOC_COMMENT
                                | SyntaxKind::INNER_DOC_COMMENT
                                | SyntaxKind::OUTER_DOC_COMMENT
                        )
                )
            });
            if borrow_has_comment {
                ctx.reject(
                    n,
                    "comments inside `.borrow_mut()` assignment would be dropped",
                );
                return;
            }
            let v_txt = sugg::reindent_node(rhs.syntax(), target_indent, ctx);
            let repl = format!("{}.set({v_txt})", sugg::recv(&recv));
            ctx.emit(ast_utils::non_attr_range(n), Some(repl))
                .downgrade_to_check(
                    "`LocalKey::set` skips running the `thread_local!` lazy initializer on first access (unlike `.with(...)`) and changes drop/borrow timing; verify initializer side effects are not required",
                )
                .verified_by(VerifiedBy::Reading)
                .preserved_holes(vec![recv.text_range(), rhs.syntax().text_range()]);
            return;
        }
    }

    let Some((c_recv, cm, c_args)) = ast_utils::match_method_call(&body) else {
        return;
    };
    let cm_name = strip_raw_ident(cm.text());

    // Cell direct shortcuts: `c.get()`, `c.take()`, `c.set(v)`, `c.replace(v)`
    if ast_utils::path_eq_segments(&c_recv, &[param]) {
        let repl_opt = match (cm_name, c_args.len()) {
            ("get" | "take", 0) => Some((
                format!("{}.{cm_name}()", sugg::recv(&recv)),
                vec![recv.text_range()],
            )),
            ("set" | "replace", 1)
                if !ast_utils::mentions_ident(&c_args[0], param)
                    && !subtree_has_escaping_control_flow(&c_args[0]) =>
            {
                let v_txt = sugg::reindent_node(&c_args[0], target_indent, ctx);
                Some((
                    format!("{}.{cm_name}({v_txt})", sugg::recv(&recv)),
                    vec![recv.text_range(), c_args[0].text_range()],
                ))
            }
            _ => None,
        };
        if let Some((repl, holes)) = repl_opt {
            let final_repl = if had_semi && cm_name != "set" {
                // Semicolon in block dropped the value of `get`/`take`/`replace`; keep unit semantics.
                format!("{{ let _ = {repl}; }}")
            } else {
                repl
            };
            let mut eb = ctx
                .emit(ast_utils::non_attr_range(n), Some(final_repl))
                .preserved_holes(holes);
            if cm_name == "set" {
                eb = eb
                    .downgrade_to_check(
                        "`LocalKey::set` skips running the `thread_local!` lazy initializer on first access (unlike `.with(...)`); verify initializer side effects are not required",
                    )
                    .verified_by(VerifiedBy::Reading);
            } else {
                eb = eb.verified_by(VerifiedBy::Build);
            }
            let _ = eb;
        }
        return;
    }

    // RefCell borrow shortcuts: `KEY.with(|s| s.borrow().foo(...))` / `s.borrow_mut().foo(...)`
    if !matches!(cm_name, "map" | "map_split" | "filter_map" | "leak")
        && let Some((cell_var, bm, b_args)) = ast_utils::match_method_call(&c_recv)
        && b_args.is_empty()
        && ast_utils::path_eq_segments(&cell_var, &[param])
        && !c_args.iter().any(|a| ast_utils::mentions_ident(a, param))
    {
        let target = match strip_raw_ident(bm.text()) {
            "borrow" => "with_borrow",
            "borrow_mut" => "with_borrow_mut",
            _ => return,
        };
        let borrow_has_comment = c_recv.descendants_with_tokens().any(|el| {
            matches!(
                el,
                crate::syntax_adapter::NodeOrToken::Token(ref t)
                    if matches!(
                        t.kind(),
                        SyntaxKind::COMMENT
                            | SyntaxKind::DOC_COMMENT
                            | SyntaxKind::INNER_DOC_COMMENT
                            | SyntaxKind::OUTER_DOC_COMMENT
                    )
            )
        });
        if borrow_has_comment {
            ctx.reject(n, "comments inside `.borrow()` call would be dropped");
            return;
        }
        let b_start = usize::from(body.text_range().start());
        let recv_end = usize::from(c_recv.text_range().end()) - b_start;
        let body_text = body.text().to_string();
        let Some(suffix) = body_text.get(recv_end..) else {
            return;
        };
        let move_prefix = if closure.move_token().is_some() {
            "move "
        } else {
            ""
        };
        let closure_body = if had_semi {
            format!("{{ {param_raw}{suffix}; }}")
        } else {
            format!("{param_raw}{suffix}")
        };
        let repl = format!(
            "{}.{target}({move_prefix}|{param_raw}| {closure_body})",
            sugg::recv(&recv)
        );
        let mut holes = vec![recv.text_range()];
        holes.extend(c_args.iter().map(SyntaxNode::text_range));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(holes);
    }
}

// ============================================================================
// 30. `offset-of-macro` (1.77::lib::offset_of, C1 advisory for `memoffset`)
// ============================================================================

pub(crate) const OFFSET_OF_MACRO: RuleSpec = RuleSpec {
    id: "offset-of-macro",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["offset_of"]),
    dispatch: DispatchHints {
        dep_gate: Some(|_, fc, _| fc.has_dependency_anywhere("memoffset")),
        ..DispatchHints::DEFAULT
    },
    check: check_offset_of_macro,
};

fn check_offset_of_macro(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("memoffset", n) {
        return;
    }
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    let res = ctx.resolves_to_external_dep(path.syntax(), &["memoffset::offset_of"]);
    if res == Tri::No {
        return;
    }
    let Some(interior) = macro_tt_interior(&mc) else {
        return;
    };
    let (ty_src, Some(field_tail)) = ast_utils::split_first_top_comma(&interior, ctx.edition())
    else {
        return;
    };
    if ty_src.trim().is_empty() {
        return;
    }
    let (field_src, extra) = ast_utils::split_first_top_comma(field_tail, ctx.edition());
    let field_trimmed = field_src.trim();
    if field_trimmed.is_empty() || extra.is_some_and(|r| !r.trim().is_empty()) {
        return;
    }
    if field_trimmed.contains('.') && ctx.node_ctx(n).effective_msrv < RustMinorVersion::new(1, 82)
    {
        ctx.reject(
            n,
            "nested field paths in `core::mem::offset_of!` require Rust >= 1.82",
        );
        return;
    }
    let mut em = ctx
        .emit(ast_utils::non_attr_range(n), None)
        .verified_by(VerifiedBy::Build);
    if res == Tri::Unknown {
        em = em.downgrade_to_check(
            "opaque glob import in scope; verify `memoffset::offset_of!` resolves to external crate",
        );
    }
    let _ = em;
}

// ============================================================================
// 31. `waker-noop` (1.85::lib::noop_waker, C1 for `futures`/`futures-task`)
// ============================================================================

pub(crate) const WAKER_NOOP: RuleSpec = RuleSpec {
    id: "waker-noop",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&["noop_waker", "noop_waker_ref"]),
    dispatch: DispatchHints {
        dep_gate: Some(|_, fc, _| {
            fc.has_dependency_anywhere("futures")
                || fc.has_dependency_anywhere("futures-task")
                || fc.has_dependency_anywhere("futures-util")
        }),
        ..DispatchHints::DEFAULT
    },
    check: check_waker_noop,
};

fn check_waker_noop(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !(ctx.has_dependency("futures", n)
        || ctx.has_dependency("futures-task", n)
        || ctx.has_dependency("futures-util", n))
    {
        return;
    }
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if !args.is_empty() {
        return;
    }
    let peeled = ast_utils::peel_parens(&callee);
    let ref_res = ctx.resolves_to_external_dep(
        &peeled,
        &[
            "futures::task::noop_waker_ref",
            "futures_task::noop_waker_ref",
            "futures_util::task::noop_waker_ref",
        ],
    );
    let is_ref = ref_res != Tri::No;
    let owned_res = if is_ref {
        Tri::No
    } else {
        ctx.resolves_to_external_dep(
            &peeled,
            &[
                "futures::task::noop_waker",
                "futures_task::noop_waker",
                "futures_util::task::noop_waker",
            ],
        )
    };
    let is_owned = owned_res != Tri::No;
    if !is_ref && !is_owned {
        return;
    }
    let glob_uncertain = ref_res == Tri::Unknown || owned_res == Tri::Unknown;
    let std_fallback = if ctx.edition() == crate::syntax_adapter::RustEdition::Edition2015 {
        "std::task"
    } else {
        "core::task"
    };
    let Some(task_mod) = sugg::qualify_root_mod(ctx, n, "core::task", std_fallback) else {
        return;
    };
    let repl = if is_ref {
        format!("{task_mod}::Waker::noop()")
    } else {
        format!("{task_mod}::Waker::noop().clone()")
    };
    let mut em = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .const_ok(is_ref)
        .verified_by(VerifiedBy::Build);
    if glob_uncertain {
        em = em.downgrade_to_check(
            "opaque glob import in scope; verify `noop_waker` resolves to external crate",
        );
    }
    let _ = em;
}

// ============================================================================
// `future-prelude` (1.85::lib::prelude_2024 + edition-2024::prelude, C1)
// ============================================================================

pub(crate) const FUTURE_PRELUDE: RuleSpec = RuleSpec {
    id: "future-prelude",
    root_kinds: &[SyntaxKind::USE, SyntaxKind::PATH],
    filter: DetectorFilter::any_ident(&["Future", "IntoFuture"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_future_prelude,
};

fn check_future_prelude(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    // Form A: Redundant `use std::future::Future as _;` / `use core::future::IntoFuture as _;`
    if let Some(use_item) = ast::Use::cast(n.clone()) {
        if use_item.visibility().is_some() || n.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return;
        }
        let Some(ut) = use_item.use_tree() else {
            return;
        };
        if ut.use_tree_list().is_some() || ut.star_token().is_some() {
            return;
        }
        let Some(rename) = ut.rename() else {
            return;
        };
        if rename.underscore_token().is_none() {
            return;
        }
        let Some(path) = ut.path() else { return };
        let Some((lc, segs)) = extract_path_segments(path.syntax()) else {
            return;
        };
        let leaf = match segs
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["std" | "core", "future", item @ ("Future" | "IntoFuture")] => *item,
            _ => return,
        };
        let targets: &[&str] = if leaf == "Future" {
            &["core::future::Future", "std::future::Future"]
        } else {
            &["core::future::IntoFuture", "std::future::IntoFuture"]
        };
        let source_res = if lc {
            Tri::Yes
        } else {
            ctx.resolves_to(path.syntax(), targets)
        };
        if source_res == Tri::No {
            ctx.reject(n, format!("`std::future::{leaf}` is shadowed in scope"));
            return;
        }
        let prelude_res = ctx.is_unshadowed_prelude(leaf, n);
        if prelude_res == Tri::No {
            ctx.reject(
                n,
                format!("`{leaf}` is shadowed in scope, so `use ... as _;` is required"),
            );
            return;
        }
        // Delete the entire line when the `use` item sits alone on its line; otherwise delete `n`.
        let node_range = n.text_range();
        let raw_start = usize::from(node_range.start());
        let raw_end = usize::from(node_range.end());
        let line_start = ctx.tree_text[..raw_start]
            .rfind('\n')
            .map_or(0, |idx| idx + 1);
        let leading_only_ws = ctx.tree_text[line_start..raw_start]
            .bytes()
            .all(|b| b == b' ' || b == b'\t');
        let after = &ctx.tree_text[raw_end..];
        let trailing_nl_len = if after.starts_with("\r\n") {
            2
        } else if after.starts_with('\n') {
            1
        } else {
            0
        };
        let span = if leading_only_ws && trailing_nl_len > 0 {
            TextRange::new(
                u32::try_from(line_start)
                    .unwrap_or(node_range.start().into())
                    .into(),
                u32::try_from(raw_end + trailing_nl_len)
                    .unwrap_or(node_range.end().into())
                    .into(),
            )
        } else {
            node_range
        };
        let mut eb = ctx
            .emit(span, Some(String::new()))
            .replacement_kind(ReplacementKind::RawTokens);
        if source_res != Tri::Yes || prelude_res != Tri::Yes {
            eb = eb
                .downgrade_to_check(format!(
                    "opaque glob import or item macro in scope; verify `std::future::{leaf}` and prelude item are not shadowed"
                ))
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
        return;
    }

    // Form B: Qualified `std::future::Future` / `core::future::IntoFuture` outside `use` trees
    let Some(path) = ast::Path::cast(n.clone()) else {
        return;
    };
    if n.ancestors().any(|a| a.kind() == SyntaxKind::USE_TREE) {
        return;
    }
    let Some((lc, segs)) = extract_path_segments(n) else {
        return;
    };
    let leaf = match segs
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["std" | "core", "future", item @ ("Future" | "IntoFuture")] => *item,
        _ => return,
    };
    let targets: &[&str] = if leaf == "Future" {
        &["core::future::Future", "std::future::Future"]
    } else {
        &["core::future::IntoFuture", "std::future::IntoFuture"]
    };
    let source_res = if lc {
        Tri::Yes
    } else {
        ctx.resolves_to(n, targets)
    };
    if source_res == Tri::No {
        ctx.reject(n, format!("`std::future::{leaf}` is shadowed in scope"));
        return;
    }
    let prelude_res = ctx.is_unshadowed_prelude(leaf, n);
    if prelude_res == Tri::No {
        ctx.reject(n, format!("`{leaf}` is shadowed in scope"));
        return;
    }
    let Some(leaf_name_ref) = path.segment().and_then(|s| s.name_ref()) else {
        return;
    };
    // Replace only `std::future::Future` (preserving any `<Output = ...>` generic args on `Future`).
    let replace_span = TextRange::new(
        path.syntax().text_range().start(),
        leaf_name_ref.syntax().text_range().end(),
    );
    let mut eb = ctx
        .emit(replace_span, Some(leaf.to_string()))
        .replacement_kind(ReplacementKind::Path);
    if source_res != Tri::Yes || prelude_res != Tri::Yes {
        eb = eb
            .downgrade_to_check(format!(
                "opaque glob import in scope; verify `std::future::{leaf}` is not shadowed"
            ))
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

// ============================================================================
// `std-future-primitives` (1.64::lib::future_poll_fn, C1 for `futures`/`futures-util`)
// ============================================================================

pub(crate) const STD_FUTURE_PRIMITIVES: RuleSpec = RuleSpec {
    id: "std-future-primitives",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::USE_TREE],
    filter: DetectorFilter::any_ident(&["poll_fn", "pending", "ready"]),
    dispatch: DispatchHints {
        call_names: &["poll_fn", "pending", "ready"],
        dep_gate: Some(|_, fc, _| {
            fc.has_dependency_anywhere("futures") || fc.has_dependency_anywhere("futures-util")
        }),
        ..DispatchHints::DEFAULT
    },
    check: check_std_future_primitives,
};

const STD_FUTURE_PRIMITIVE_NAMES: &[&str] = &["poll_fn", "pending", "ready"];

fn check_std_future_primitives(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !(ctx.has_dependency("futures", n) || ctx.has_dependency("futures-util", n)) {
        return;
    }
    let std_fallback = if ctx.edition() == crate::syntax_adapter::RustEdition::Edition2015 {
        "std::future"
    } else {
        "core::future"
    };
    let Some(future_mod) = sugg::qualify_root_mod(ctx, n, "core::future", std_fallback) else {
        return;
    };

    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        if n.ancestors()
            .skip(1)
            .any(|a| a.kind() == SyntaxKind::USE_TREE)
        {
            return;
        }
        let Some(path) = ut.path() else { return };
        let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
            return;
        };
        match segs
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["futures" | "futures_util", "future", item]
                if ut.use_tree_list().is_none()
                    && ut.star_token().is_none()
                    && STD_FUTURE_PRIMITIVE_NAMES.contains(item) =>
            {
                let res = ctx.resolves_to_external_dep(
                    path.syntax(),
                    &[
                        "futures::future::poll_fn",
                        "futures::future::pending",
                        "futures::future::ready",
                        "futures_util::future::poll_fn",
                        "futures_util::future::pending",
                        "futures_util::future::ready",
                    ],
                );
                if res != Tri::No
                    && let Some(qual) = path.qualifier()
                {
                    let mut em = ctx
                        .emit(qual.syntax().text_range(), Some(future_mod))
                        .replacement_kind(ReplacementKind::Path);
                    if res == Tri::Unknown {
                        em = em.downgrade_to_check(
                            "opaque glob import in scope; verify import resolves to `futures` / `futures_util`",
                        );
                    }
                    let _ = em;
                }
            }
            ["futures" | "futures_util", "future"] if ut.use_tree_list().is_some() => {
                let res = ctx.resolves_to_external_dep(
                    path.syntax(),
                    &["futures::future", "futures_util::future"],
                );
                if res == Tri::No {
                    return;
                }
                let list = ut.use_tree_list().unwrap();
                let mut saw_any = false;
                let mut has_target = false;
                let mut all_targets = true;
                for sub in list.use_trees() {
                    saw_any = true;
                    let is_single_target = sub.use_tree_list().is_none()
                        && sub.star_token().is_none()
                        && sub
                            .path()
                            .and_then(|sp| extract_path_segments(sp.syntax()))
                            .is_some_and(|(lc, s)| {
                                !lc && s.len() == 1
                                    && STD_FUTURE_PRIMITIVE_NAMES.contains(&s[0].as_str())
                            });
                    if is_single_target {
                        has_target = true;
                    } else {
                        all_targets = false;
                    }
                }
                if saw_any && all_targets {
                    let mut em = ctx
                        .emit(path.syntax().text_range(), Some(future_mod))
                        .replacement_kind(ReplacementKind::Path);
                    if res == Tri::Unknown {
                        em = em.downgrade_to_check(
                            "opaque glob import in scope; verify import resolves to `futures` / `futures_util`",
                        );
                    }
                    let _ = em;
                } else if has_target {
                    ctx.emit(ast_utils::non_attr_range(n), None)
                        .verified_by(VerifiedBy::Build);
                }
            }
            [root @ ("futures" | "futures_util")]
                if ut.use_tree_list().is_some()
                    && use_tree_contains_nested_future_primitive(&ut) =>
            {
                let res = ctx.resolves_crate_root_to_external_dep(root, path.syntax());
                if res != Tri::No {
                    ctx.emit(ast_utils::non_attr_range(n), None)
                        .verified_by(VerifiedBy::Build);
                }
            }
            _ => {}
        }
        return;
    }

    // Qualified calls: `futures::future::pending::<()>()` / `futures_util::future::poll_fn(...)`
    // (Bare imported calls are already updated via the `USE_TREE` import rewrite above.)
    let Some((callee, _args)) = ast_utils::match_call(n) else {
        return;
    };
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(qual) = path.qualifier() else {
        return;
    };
    let Some(seg) = path.segment() else { return };
    let Some(fn_tok) = seg.name_ref().and_then(|nr| nr.ident_token()) else {
        return;
    };
    let fn_name = strip_raw_ident(fn_tok.text());
    if !STD_FUTURE_PRIMITIVE_NAMES.contains(&fn_name) {
        return;
    }
    let target_f = format!("futures::future::{fn_name}");
    let target_fu = format!("futures_util::future::{fn_name}");
    let res = ctx.resolves_to_external_dep(path.syntax(), &[&target_f, &target_fu]);
    if res == Tri::No {
        return;
    }
    let mut em = ctx
        .emit(qual.syntax().text_range(), Some(future_mod))
        .replacement_kind(ReplacementKind::Path);
    if res == Tri::Unknown {
        em = em.downgrade_to_check(
            "opaque glob import in scope; verify path resolves to `futures` / `futures_util`",
        );
    }
    let _ = em;
}

fn use_tree_contains_nested_future_primitive(ut: &ast::UseTree) -> bool {
    let Some(list) = ut.use_tree_list() else {
        return false;
    };
    for sub in list.use_trees() {
        let Some(sp) = sub.path() else { continue };
        let Some((lc, segs)) = extract_path_segments(sp.syntax()) else {
            continue;
        };
        if lc {
            continue;
        }
        match segs
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["future", item]
                if sub.use_tree_list().is_none()
                    && sub.star_token().is_none()
                    && STD_FUTURE_PRIMITIVE_NAMES.contains(item) =>
            {
                return true;
            }
            ["future"] if sub.use_tree_list().is_some() => {
                if let Some(inner) = sub.use_tree_list()
                    && inner.use_trees().any(|leaf_ut| {
                        leaf_ut.use_tree_list().is_none()
                            && leaf_ut.star_token().is_none()
                            && leaf_ut
                                .path()
                                .and_then(|lp| extract_path_segments(lp.syntax()))
                                .is_some_and(|(llc, ls)| {
                                    !llc && ls.len() == 1
                                        && STD_FUTURE_PRIMITIVE_NAMES.contains(&ls[0].as_str())
                                })
                    })
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}
