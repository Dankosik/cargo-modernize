//! Memory, pointer, cell, synchronization, and `core::ffi` modernization rules.

use super::{
    Arg0Shape, DepGate, DetectorFilter, DispatchHints, KindGate, KindGateCond, MacroDispatch,
    MethodDispatch, MethodShape, ModuleReexportMigration, RecvShape, RuleCtx, RuleSpec,
    TargetPrefixMode, UseTreeMatch, check_module_reexport_migration, classify_top_level_use_tree,
    parent_binding_ty_mentions_external_dep,
};
use crate::engine::subtree_has_escaping_control_flow;
use crate::inventory::RustMinorVersion;
use crate::preds::{Tri, is_place_expr, is_pure_value_expr, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasVisibility};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, green_masks,
    parse_snippet, strip_raw_ident,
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
    SYNC_VIEW,
];

const ARC_UNWRAP_OR_CLONE: RuleSpec = RuleSpec {
    id: "arc-unwrap-or-clone",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_unwrap", "unwrap_or_else", "clone"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "unwrap_or_else",
            shape: MethodShape::args(1)
                .with_recv(RecvShape::CallExpr)
                .with_arg0(Arg0Shape::ClosureExpr),
        }],
        ..DispatchHints::DEFAULT
    },
    check: check_arc_unwrap_or_clone,
};

fn check_arc_unwrap_or_clone(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else { return };
    if strip_raw_ident(m.text()) != "unwrap_or_else" {
        return;
    }
    let Some((callee, c_args)) = ast_utils::match_call(&recv) else {
        return;
    };
    let [c_arg] = c_args.as_slice() else { return };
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
    let Some((param, body)) = ast_utils::match_closure_1(arg) else {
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
        c_arg.text()
    );
    let note = if res != Tri::Yes {
        "verify `Arc`/`Rc` resolves to stdlib and inner type implements `Clone` without a distinct inherent `clone` method"
    } else {
        "verify inner type implements `Clone` and does not define a distinct inherent `clone` method"
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![c_arg.text_range()])
        .downgrade_to_check(note)
        .verified_by(VerifiedBy::Build);
}

const ARC_INTO_INNER: RuleSpec = RuleSpec {
    id: "arc-into-inner",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_unwrap", "ok"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "ok",
            shape: MethodShape::args(0).with_recv(RecvShape::CallExpr),
        }],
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
    let [c_arg] = c_args.as_slice() else { return };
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
    let repl = format!("{}::into_inner({})", qual.syntax().text(), c_arg.text());
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![c_arg.text_range()])
        .downgrade_on_unknown(res, "Arc/Rc");
}

const CELL_UPDATE: RuleSpec = RuleSpec {
    id: "cell-update",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["set", "get"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "set",
            shape: MethodShape::args(1),
        }],
        ..DispatchHints::DEFAULT
    },
    check: check_cell_update,
};

fn check_cell_update(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else { return };
    if strip_raw_ident(m.text()) != "set" {
        return;
    }
    if !(is_place_expr(&recv) || is_pure_value_expr(&recv)) {
        return;
    }
    if let Some((callee, c_args)) = ast_utils::match_call(arg)
        && let [c_arg] = c_args.as_slice()
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(c_arg)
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
    if arg.kind() == SyntaxKind::BIN_EXPR
        && let Some(lhs) = arg.first_child()
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(&lhs)
        && strip_raw_ident(gm.text()) == "get"
        && g_args.is_empty()
        && same_pure_expr(&recv, &get_recv)
    {
        let Some(rhs) = arg
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .nth(1)
        else {
            return;
        };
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
        let full_arg = arg.text().to_string();
        let lhs_txt = lhs.text().to_string();
        if let Some(rest) = full_arg.strip_prefix(&lhs_txt) {
            let repl = format!("{}.update(|{param}| {param}{rest})", sugg::recv(&recv));
            ctx.emit(ast_utils::non_attr_range(n), Some(repl))
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![recv.text_range()]);
        }
    }
}

const LOCAL_KEY_CELL_UPDATE: RuleSpec = RuleSpec {
    id: "local-key-cell-update",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["with", "set", "get"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "with",
            shape: MethodShape::args(1).with_arg0(Arg0Shape::ClosureExpr),
        }],
        ..DispatchHints::DEFAULT
    },
    check: check_local_key_cell_update,
};

fn check_local_key_cell_update(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else { return };
    if strip_raw_ident(m.text()) != "with" {
        return;
    }
    let Some((param, body)) = ast_utils::match_closure_1(arg) else {
        return;
    };
    let body = ast_utils::peel_blocks_and_parens(&body);
    let Some((set_recv, sm, s_args)) = ast_utils::match_method_call(&body) else {
        return;
    };
    let [s_arg] = s_args.as_slice() else { return };
    if strip_raw_ident(sm.text()) != "set" || !ast_utils::path_eq_segments(&set_recv, &[&param]) {
        return;
    }
    if let Some((callee, c_args)) = ast_utils::match_call(s_arg)
        && let [c_arg] = c_args.as_slice()
        && let Some((get_recv, gm, g_args)) = ast_utils::match_method_call(c_arg)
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

const BOX_INTO_NON_NULL: RuleSpec = RuleSpec {
    id: "box-into-non-null",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["into_raw", "from_raw"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "unwrap",
            shape: MethodShape::args(0).with_recv(RecvShape::CallExpr),
        }],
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

fn match_box_into_raw(expr: &SyntaxNode) -> Option<(ast::Path, SyntaxNode)> {
    let (box_callee, box_args) = ast_utils::match_call(expr)?;
    if box_args.len() != 1 {
        return None;
    }
    let (bqual, bseg, bleaf) = ast_utils::match_qualified_path_expr(&box_callee)?;
    if box_qual_has_custom_alloc(&bqual)
        || bseg.generic_arg_list().is_some()
        || strip_raw_ident(bleaf.text()) != "into_raw"
    {
        return None;
    }
    Some((bqual, box_args.into_iter().next()?))
}

fn emit_box_into_non_null(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    nn_qual: &ast::Path,
    box_arg_call: &SyntaxNode,
    is_unchecked: bool,
) {
    let nn_res = ctx.resolves_to(
        nn_qual.syntax(),
        &["core::ptr::NonNull", "std::ptr::NonNull"],
    );
    if nn_res == Tri::No {
        return;
    }
    let Some((bqual, box_arg)) = match_box_into_raw(box_arg_call) else {
        return;
    };
    let box_res = ctx.resolves_to(bqual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]);
    if box_res == Tri::No {
        return;
    }
    let solo_unsafe_block = is_unchecked
        .then(|| sole_unsafe_block_enclosing(n))
        .flatten();
    let emit_node = solo_unsafe_block.as_ref().unwrap_or(n);
    let inside_other_unsafe =
        is_unchecked && solo_unsafe_block.is_none() && ctx.is_inside_enclosing_unsafe(n);
    let enclosing_unsafe_expect = is_unchecked && ctx.node_ctx(emit_node).enclosing_unsafe_expect;
    let repl = format!(
        "{}::into_non_null({})",
        bqual.syntax().text(),
        box_arg.text()
    );
    let mut notes = Vec::new();
    if nn_res != Tri::Yes || box_res != Tri::Yes {
        notes.push("verify `NonNull` and `Box` resolve to standard library types".to_string());
    }
    if is_unchecked {
        if inside_other_unsafe {
            notes.push(
                "replacing `NonNull::new_unchecked` with safe `Box::into_non_null` may leave an `unused_unsafe` block under `-D warnings`"
                    .to_string(),
            );
        }
        if solo_unsafe_block.is_some() && !box_arg_provably_safe_outside_unsafe(&box_arg, n, ctx) {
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
    }
    ctx.emit(ast_utils::non_attr_range(emit_node), Some(repl))
        .preserved_holes(vec![box_arg.text_range()])
        .track_removed_import(nn_qual.syntax())
        .downgrade_with_notes(&notes, VerifiedBy::Build);
}

fn check_box_into_non_null(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if let Some((callee, args)) = ast_utils::match_call(n)
        && let [arg] = args.as_slice()
        && let Some((qual, path_seg, leaf)) = ast_utils::match_qualified_path_expr(&callee)
        && path_seg.generic_arg_list().is_none()
    {
        match strip_raw_ident(leaf.text()) {
            "new_unchecked" if qual.segment().and_then(|s| s.generic_arg_list()).is_none() => {
                emit_box_into_non_null(n, ctx, &qual, arg, true);
                return;
            }
            "from_raw"
                if !box_qual_has_custom_alloc(&qual)
                    && ctx
                        .resolves_to(qual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"])
                        != Tri::No
                    && let Some((p_recv, pm, p_args)) = ast_utils::match_method_call(arg)
                    && strip_raw_ident(pm.text()) == "as_ptr"
                    && p_args.is_empty() =>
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
            _ => {}
        }
    }

    if let Some((recv, m, args)) = ast_utils::match_method_call(n)
        && strip_raw_ident(m.text()) == "unwrap"
        && args.is_empty()
        && let Some((callee, c_args)) = ast_utils::match_call(&recv)
        && let [c_arg] = c_args.as_slice()
        && let Some((qual, path_seg, leaf)) = ast_utils::match_qualified_path_expr(&callee)
        && qual.segment().and_then(|s| s.generic_arg_list()).is_none()
        && path_seg.generic_arg_list().is_none()
        && strip_raw_ident(leaf.text()) == "new"
    {
        emit_box_into_non_null(n, ctx, &qual, c_arg, false);
    }
}

fn box_arg_provably_safe_outside_unsafe(
    arg: &SyntaxNode,
    at_node: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> bool {
    let peeled = ast_utils::peel_parens(arg);
    if peeled.kind() == SyntaxKind::PATH_EXPR
        && let Some((false, segs)) = extract_path_segments(&peeled)
        && let [seg] = segs.as_slice()
    {
        return ctx.is_bound_as_local_value(seg, at_node);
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
        || ast_utils::has_any_comment(&block)
    {
        return None;
    }
    Some(block)
}

const NON_NULL_FROM_REF: RuleSpec = RuleSpec {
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
    let [arg_node] = args.as_slice() else { return };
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
    let arg = ast_utils::peel_parens(arg_node);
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
    let repl = format!("{}::{method}({})", qual.syntax().text(), arg_node.text());
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![arg_node.text_range()])
        .downgrade_on_unknown(res, "core::ptr::NonNull");
}

const PTR_FROM_REF: RuleSpec = RuleSpec {
    id: "ptr-from-ref",
    root_kinds: &[SyntaxKind::CAST_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::AS_KW, SyntaxKind::AMP]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::PtrFromRef],
        ..DispatchHints::DEFAULT
    },
    check: check_ptr_from_ref,
};

fn is_chained_raw_ptr_cast(n: &SyntaxNode) -> bool {
    let mut cur = n.clone();
    while let Some(parent) = cur.parent() {
        if parent.kind() == SyntaxKind::PAREN_EXPR {
            cur = parent;
            continue;
        }
        return ast::CastExpr::cast(parent).is_some_and(|outer_cast| {
            outer_cast.expr().is_some_and(|e| e.syntax() == &cur)
                && outer_cast
                    .ty()
                    .is_some_and(|t| ast::PtrType::can_cast(t.syntax().kind()))
        });
    }
    false
}

fn check_ptr_from_ref(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(cast) = ast::CastExpr::cast(n.clone()) else {
        return;
    };
    if is_chained_raw_ptr_cast(n) {
        ctx.reject(
            n,
            "chained raw-pointer cast indicates type punning; keep `as` or use `.cast()`",
        );
        return;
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
    let fn_name = match (ptr_is_mut, expr_is_mut) {
        (true, true) => "from_mut",
        (false, false) => "from_ref",
        _ => return,
    };
    let Some(pointee) = ptr_ty.ty() else { return };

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

    let outer_span = ast_utils::non_attr_range(n);
    let expr_range = ast_utils::range_within_outer(outer_span, &peeled_expr);
    let Some(arg_txt) = ctx
        .tree_text
        .get(usize::from(expr_range.start())..usize::from(expr_range.end()))
    else {
        return;
    };
    let Some(ptr_mod) = sugg::qualify_core_prefer(ctx, n, "core::ptr", "std::ptr") else {
        return;
    };
    let repl = format!("{ptr_mod}::{fn_name}{turbofish}({arg_txt})");
    let const_ok = !ptr_is_mut || ctx.node_ctx(n).effective_msrv >= RustMinorVersion::new(1, 83);
    ctx.emit(outer_span, Some(repl))
        .const_ok(const_ok)
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![expr_range]);
}

fn is_non_temp_ptr_place(operand: &SyntaxNode) -> bool {
    let peeled = ast_utils::peel_parens(operand);
    match peeled.kind() {
        SyntaxKind::PATH_EXPR => {
            let Some((_lc, segs)) = extract_path_segments(&peeled) else {
                return false;
            };
            let [seg] = segs.as_slice() else {
                return false;
            };
            seg.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') && seg != "_"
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

const PTR_ADDR_EQ: RuleSpec = RuleSpec {
    id: "ptr-addr-eq",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::AS_KW, SyntaxKind::EQ]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::BinExpr(green_masks::BIN_PTR_ADDR_EQ)],
        ..DispatchHints::DEFAULT
    },
    check: check_ptr_addr_eq,
};

fn unwrap_ptr_cast(e: &SyntaxNode) -> Option<SyntaxNode> {
    let cast = ast::CastExpr::cast(ast_utils::peel_parens(e))?;
    let ty_compact: String = cast
        .ty()?
        .syntax()
        .text()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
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
        ast_utils::peel_parens(cast.expr()?.syntax())
    } else {
        return None;
    };
    if candidate.kind() == SyntaxKind::LITERAL {
        return None;
    }
    Some(candidate)
}

fn check_ptr_addr_eq(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((lhs, rhs)) = ast_utils::match_bin_op(n, SyntaxKind::EQ2) else {
        return;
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

const SIZE_OF_PRELUDE: RuleSpec = RuleSpec {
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
        let uncertain = source_res != Tri::Yes || prelude_res != Tri::Yes;
        let eb = ctx.emit(span, Some(stripped.to_string())).downgrade_if(
            uncertain,
            "opaque glob import or item macro in scope; verify `std::mem`/`core::mem` and prelude item are not shadowed",
        );
        if uncertain {
            eb.verified_by(VerifiedBy::Build);
        }
    }
}

const CORE_FFI_C_TYPES: RuleSpec = RuleSpec {
    id: "core-ffi-c-types",
    root_kinds: &[SyntaxKind::USE_TREE, SyntaxKind::PATH],
    filter: DetectorFilter::all_idents(&["std", "os", "raw"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::Path(green_masks::PATH_CORE_FFI_C_TYPE)],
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
    check_module_reexport_migration(
        n,
        ctx,
        &ModuleReexportMigration {
            source_segs: ["std", "os", "raw"],
            source_path: "std::os::raw",
            target_prefix: TargetPrefixMode::CorePrefer {
                core_path: "core::ffi",
                std_path: "std::ffi",
            },
            items: C_FFI_TYPE_NAMES,
            glob_downgrade_note: Some(
                "`core::ffi::*` also exports `CStr`/`FromBytesWithNulError`; check for name clashes",
            ),
        },
    );
}

const DROP_GUARD: RuleSpec = RuleSpec {
    id: "drop-guard",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["guard", "defer"]),
    dispatch: DispatchHints {
        bare_call_names: &["guard"],
        macros: &[MacroDispatch::any("defer")],
        deps: DepGate::PerKindAny(&[
            KindGateCond {
                kind: SyntaxKind::CALL_EXPR,
                any_dep: &["scopeguard"],
                any_ident: &["guard"],
            },
            KindGateCond {
                kind: SyntaxKind::MACRO_CALL,
                any_dep: &["scopeguard"],
                any_ident: &["defer"],
            },
        ]),
        widen_on_use_alias: true,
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
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading)
            .downgrade_on_unknown(res, "scopeguard");
    }
}

const RAW_REF_OP: RuleSpec = RuleSpec {
    id: "raw-ref-op",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["addr_of", "addr_of_mut"]),
    dispatch: DispatchHints {
        macros: &[
            MacroDispatch::any("addr_of"),
            MacroDispatch::any("addr_of_mut"),
        ],
        widen_on_use_alias: true,
        ..DispatchHints::DEFAULT
    },
    check: check_raw_ref_op,
};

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
    let Some(interior) = ast_utils::macro_tt_interior(&mc) else {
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
    ctx.emit(ast_utils::non_attr_range(&macro_expr), Some(repl))
        .track_removed_import(path.syntax());
}

const LOCAL_KEY_CELL_METHODS: RuleSpec = RuleSpec {
    id: "local-key-cell-methods",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["with"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "with",
            shape: MethodShape::args(1).with_arg0(Arg0Shape::ClosureExpr),
        }],
        ..DispatchHints::DEFAULT
    },
    check: check_local_key_cell_methods,
};

struct LocalKeyWithSite<'a> {
    node: &'a SyntaxNode,
    recv: SyntaxNode,
    closure: ast::ClosureExpr,
    param_raw: &'a str,
    param: &'a str,
    body: SyntaxNode,
    had_semi: bool,
}

fn peel_closure_stmt_body(body: &SyntaxNode) -> (SyntaxNode, bool) {
    let peeled = ast_utils::peel_blocks_and_parens(body);
    if let Some(block) = ast::BlockExpr::cast(peeled.clone())
        && let Some(stmt_list) = ast_utils::plain_block_stmt_list(&block)
    {
        let mut children = stmt_list.syntax().children();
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
    let [arg] = args.as_slice() else { return };
    if strip_raw_ident(m.text()) != "with" {
        return;
    }
    let Some(ast_utils::SimpleClosure1 {
        closure,
        param_tok,
        body: body_raw,
    }) = ast_utils::match_simple_closure_1(arg)
    else {
        return;
    };
    let param_raw = param_tok.text();
    let param = strip_raw_ident(param_raw);
    let (body, had_semi) = peel_closure_stmt_body(&body_raw);
    if ast_utils::has_comment_outside(&body_raw, &[body.text_range()]) {
        ctx.reject(n, "comments inside closure block would be dropped");
        return;
    }
    let site = LocalKeyWithSite {
        node: n,
        recv,
        closure,
        param_raw,
        param,
        body,
        had_semi,
    };

    if site.body.kind() == SyntaxKind::BIN_EXPR {
        check_local_key_refcell_assign(&site, ctx);
        return;
    }
    let Some((c_recv, cm, c_args)) = ast_utils::match_method_call(&site.body) else {
        return;
    };
    let cm_name = strip_raw_ident(cm.text());
    if ast_utils::path_eq_segments(&c_recv, &[site.param]) {
        check_local_key_cell_direct(&site, cm_name, &c_args, ctx);
    } else {
        check_local_key_refcell_borrow(&site, &c_recv, cm_name, &c_args, ctx);
    }
}

fn check_local_key_refcell_assign(site: &LocalKeyWithSite<'_>, ctx: &mut RuleCtx<'_>) {
    let Some(bin) = ast::BinExpr::cast(site.body.clone()) else {
        return;
    };
    if !bin.op_token().is_some_and(|t| t.kind() == SyntaxKind::EQ) {
        return;
    }
    let (Some(lhs), Some(rhs)) = (bin.lhs(), bin.rhs()) else {
        return;
    };
    let lhs_peeled = ast_utils::peel_parens(lhs.syntax());
    let Some(prefix) = ast::PrefixExpr::cast(lhs_peeled) else {
        return;
    };
    if !prefix
        .op_token()
        .is_some_and(|t| t.kind() == SyntaxKind::STAR)
    {
        return;
    }
    let Some(deref_inner) = prefix.expr() else {
        return;
    };
    let Some((cell_var, bm, b_args)) =
        ast_utils::match_method_call(&ast_utils::peel_parens(deref_inner.syntax()))
    else {
        return;
    };
    if strip_raw_ident(bm.text()) != "borrow_mut"
        || !b_args.is_empty()
        || !ast_utils::path_eq_segments(&cell_var, &[site.param])
    {
        return;
    }
    if ast_utils::mentions_ident(rhs.syntax(), site.param) {
        ctx.reject(
            site.node,
            "assigned value references the thread-local cell parameter and cannot be moved into `LocalKey::set`",
        );
        return;
    }
    if subtree_has_escaping_control_flow(rhs.syntax()) {
        ctx.reject(
            site.node,
            "assigned value contains escaping control flow and cannot be moved into `LocalKey::set`",
        );
        return;
    }
    if ast_utils::has_any_comment(lhs.syntax()) {
        ctx.reject(
            site.node,
            "comments inside `.borrow_mut()` assignment would be dropped",
        );
        return;
    }
    let target_indent = ctx.line_indent(site.node);
    let v_txt = sugg::reindent_node(rhs.syntax(), target_indent, ctx);
    let repl = format!("{}.set({v_txt})", sugg::recv(&site.recv));
    ctx.emit(ast_utils::non_attr_range(site.node), Some(repl))
        .downgrade_to_check(
            "`LocalKey::set` skips running the `thread_local!` lazy initializer on first access (unlike `.with(...)`) and changes drop/borrow timing; verify initializer side effects are not required",
        )
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![site.recv.text_range(), rhs.syntax().text_range()]);
}

fn check_local_key_cell_direct(
    site: &LocalKeyWithSite<'_>,
    cm_name: &str,
    c_args: &[SyntaxNode],
    ctx: &mut RuleCtx<'_>,
) {
    let target_indent = ctx.line_indent(site.node);
    let repl_opt = match (cm_name, c_args) {
        ("get" | "take", []) => Some((
            format!("{}.{cm_name}()", sugg::recv(&site.recv)),
            vec![site.recv.text_range()],
        )),
        ("set" | "replace", [val])
            if !ast_utils::mentions_ident(val, site.param)
                && !subtree_has_escaping_control_flow(val) =>
        {
            let v_txt = sugg::reindent_node(val, target_indent, ctx);
            Some((
                format!("{}.{cm_name}({v_txt})", sugg::recv(&site.recv)),
                vec![site.recv.text_range(), val.text_range()],
            ))
        }
        _ => None,
    };
    let Some((repl, holes)) = repl_opt else {
        return;
    };
    let final_repl = if site.had_semi && cm_name != "set" {
        format!("{{ let _ = {repl}; }}")
    } else {
        repl
    };
    let (verified_by, is_set) = if cm_name == "set" {
        (VerifiedBy::Reading, true)
    } else {
        (VerifiedBy::Build, false)
    };
    ctx.emit(ast_utils::non_attr_range(site.node), Some(final_repl))
        .preserved_holes(holes)
        .verified_by(verified_by)
        .downgrade_if(
            is_set,
            "`LocalKey::set` skips running the `thread_local!` lazy initializer on first access (unlike `.with(...)`); verify initializer side effects are not required",
        );
}

fn check_local_key_refcell_borrow(
    site: &LocalKeyWithSite<'_>,
    c_recv: &SyntaxNode,
    cm_name: &str,
    c_args: &[SyntaxNode],
    ctx: &mut RuleCtx<'_>,
) {
    if matches!(cm_name, "map" | "map_split" | "filter_map" | "leak") {
        return;
    }
    let Some((cell_var, bm, b_args)) = ast_utils::match_method_call(c_recv) else {
        return;
    };
    if !b_args.is_empty()
        || !ast_utils::path_eq_segments(&cell_var, &[site.param])
        || c_args
            .iter()
            .any(|a| ast_utils::mentions_ident(a, site.param))
    {
        return;
    }
    let target = match strip_raw_ident(bm.text()) {
        "borrow" => "with_borrow",
        "borrow_mut" => "with_borrow_mut",
        _ => return,
    };
    if ast_utils::has_any_comment(c_recv) {
        ctx.reject(
            site.node,
            "comments inside `.borrow()` call would be dropped",
        );
        return;
    }
    let b_start = usize::from(site.body.text_range().start());
    let Some(recv_end) = usize::from(c_recv.text_range().end()).checked_sub(b_start) else {
        return;
    };
    let body_text = site.body.text().to_string();
    let Some(suffix) = body_text.get(recv_end..) else {
        return;
    };
    let move_prefix = if site.closure.move_token().is_some() {
        "move "
    } else {
        ""
    };
    let closure_body = if site.had_semi {
        format!("{{ {}{suffix}; }}", site.param_raw)
    } else {
        format!("{}{suffix}", site.param_raw)
    };
    let repl = format!(
        "{}.{target}({move_prefix}|{}| {closure_body})",
        sugg::recv(&site.recv),
        site.param_raw,
    );
    let mut holes = vec![site.recv.text_range()];
    holes.extend(c_args.iter().map(SyntaxNode::text_range));
    ctx.emit(ast_utils::non_attr_range(site.node), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
}

const OFFSET_OF_MACRO: RuleSpec = RuleSpec {
    id: "offset-of-macro",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["offset_of"]),
    dispatch: DispatchHints {
        macros: &[MacroDispatch::any("offset_of")],
        deps: DepGate::Any(&["memoffset"]),
        widen_on_use_alias: true,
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
    let Some(interior) = ast_utils::macro_tt_interior(&mc) else {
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
    ctx.emit(ast_utils::non_attr_range(n), None)
        .verified_by(VerifiedBy::Build)
        .downgrade_on_unknown(res, "memoffset::offset_of!");
}

const WAKER_NOOP: RuleSpec = RuleSpec {
    id: "waker-noop",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&["noop_waker", "noop_waker_ref"]),
    dispatch: DispatchHints {
        bare_call_names: &["noop_waker", "noop_waker_ref"],
        deps: DepGate::Any(&["futures", "futures-task", "futures-util"]),
        widen_on_use_alias: true,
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
    let (is_ref, res) = if ref_res != Tri::No {
        (true, ref_res)
    } else {
        let owned_res = ctx.resolves_to_external_dep(
            &peeled,
            &[
                "futures::task::noop_waker",
                "futures_task::noop_waker",
                "futures_util::task::noop_waker",
            ],
        );
        if owned_res == Tri::No {
            return;
        }
        (false, owned_res)
    };
    let Some(task_mod) = sugg::qualify_core_prefer(ctx, n, "core::task", "std::task") else {
        return;
    };
    let repl = if is_ref {
        format!("{task_mod}::Waker::noop()")
    } else {
        format!("{task_mod}::Waker::noop().clone()")
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .const_ok(is_ref)
        .verified_by(VerifiedBy::Build)
        .downgrade_on_unknown(res, "noop_waker");
}

const FUTURE_PRELUDE: RuleSpec = RuleSpec {
    id: "future-prelude",
    root_kinds: &[SyntaxKind::USE, SyntaxKind::PATH],
    filter: DetectorFilter::any_ident(&["Future", "IntoFuture"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::Path(green_masks::PATH_FUTURE_PRELUDE)],
        ..DispatchHints::DEFAULT
    },
    check: check_future_prelude,
};

struct FuturePreludeMatch {
    leaf: &'static str,
    uncertain: bool,
}

fn resolve_future_prelude_path(
    path: &SyntaxNode,
    at_node: &SyntaxNode,
    prelude_shadow_msg: impl FnOnce(&'static str) -> String,
    ctx: &mut RuleCtx<'_>,
) -> Option<FuturePreludeMatch> {
    let (lc, segs) = extract_path_segments(path)?;
    let leaf = match segs.as_slice() {
        [root, future, item] if matches!(root.as_str(), "std" | "core") && future == "future" => {
            match item.as_str() {
                "Future" => "Future",
                "IntoFuture" => "IntoFuture",
                _ => return None,
            }
        }
        _ => return None,
    };
    let targets: &[&str] = if leaf == "Future" {
        &["core::future::Future", "std::future::Future"]
    } else {
        &["core::future::IntoFuture", "std::future::IntoFuture"]
    };
    let source_res = if lc {
        Tri::Yes
    } else {
        ctx.resolves_to(path, targets)
    };
    if source_res == Tri::No {
        ctx.reject(
            at_node,
            format!("`std::future::{leaf}` is shadowed in scope"),
        );
        return None;
    }
    let prelude_res = ctx.is_unshadowed_prelude(leaf, at_node);
    if prelude_res == Tri::No {
        ctx.reject(at_node, prelude_shadow_msg(leaf));
        return None;
    }
    Some(FuturePreludeMatch {
        leaf,
        uncertain: source_res != Tri::Yes || prelude_res != Tri::Yes,
    })
}

fn full_line_delete_span(tree_text: &str, node_range: TextRange) -> TextRange {
    let raw_start = usize::from(node_range.start());
    let raw_end = usize::from(node_range.end());
    let Some(before) = tree_text.get(..raw_start) else {
        return node_range;
    };
    let Some(after) = tree_text.get(raw_end..) else {
        return node_range;
    };
    let line_start = before.rfind('\n').map_or(0, |idx| idx + 1);
    let leading_only_ws = before
        .get(line_start..)
        .is_some_and(|s| s.bytes().all(|b| b == b' ' || b == b'\t'));
    let trailing_nl_len = if after.starts_with("\r\n") {
        2
    } else if after.starts_with('\n') {
        1
    } else {
        0
    };
    if leading_only_ws
        && trailing_nl_len > 0
        && let Some(line_end) = raw_end.checked_add(trailing_nl_len)
        && let (Ok(start), Ok(end)) = (u32::try_from(line_start), u32::try_from(line_end))
    {
        TextRange::new(start.into(), end.into())
    } else {
        node_range
    }
}

fn check_future_prelude_use(use_item: ast::Use, n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
    let Some(matched) = resolve_future_prelude_path(
        path.syntax(),
        n,
        |leaf| format!("`{leaf}` is shadowed in scope, so `use ... as _;` is required"),
        ctx,
    ) else {
        return;
    };
    let span = full_line_delete_span(ctx.tree_text, n.text_range());
    let eb = ctx
        .emit(span, Some(String::new()))
        .replacement_kind(ReplacementKind::RawTokens)
        .downgrade_if_with(matched.uncertain, || {
            format!(
                "opaque glob import or item macro in scope; verify `std::future::{}` and prelude item are not shadowed",
                matched.leaf
            )
        });
    if matched.uncertain {
        eb.verified_by(VerifiedBy::Build);
    }
}

fn check_future_prelude_path(path: ast::Path, n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if n.ancestors().any(|a| a.kind() == SyntaxKind::USE_TREE) {
        return;
    }
    let Some(matched) =
        resolve_future_prelude_path(n, n, |leaf| format!("`{leaf}` is shadowed in scope"), ctx)
    else {
        return;
    };
    let Some(leaf_name_ref) = path.segment().and_then(|s| s.name_ref()) else {
        return;
    };
    let replace_span = TextRange::new(
        path.syntax().text_range().start(),
        leaf_name_ref.syntax().text_range().end(),
    );
    let eb = ctx
        .emit(replace_span, Some(matched.leaf.to_string()))
        .replacement_kind(ReplacementKind::Path)
        .downgrade_if_with(matched.uncertain, || {
            format!(
                "opaque glob import in scope; verify `std::future::{}` is not shadowed",
                matched.leaf
            )
        });
    if matched.uncertain {
        eb.verified_by(VerifiedBy::Build);
    }
}

fn check_future_prelude(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if let Some(use_item) = ast::Use::cast(n.clone()) {
        check_future_prelude_use(use_item, n, ctx);
    } else if let Some(path) = ast::Path::cast(n.clone()) {
        check_future_prelude_path(path, n, ctx);
    }
}

const STD_FUTURE_PRIMITIVES: RuleSpec = RuleSpec {
    id: "std-future-primitives",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::USE_TREE],
    filter: DetectorFilter::any_ident(&["poll_fn", "pending", "ready"]),
    dispatch: DispatchHints {
        call_names: &["poll_fn", "pending", "ready"],
        deps: DepGate::Any(&["futures", "futures-util"]),
        ..DispatchHints::DEFAULT
    },
    check: check_std_future_primitives,
};

const STD_FUTURE_PRIMITIVE_NAMES: &[&str] = &["poll_fn", "pending", "ready"];
const FUTURE_PRIMITIVE_PREFIXES: &[&[&str]] =
    &[&["futures", "future"], &["futures_util", "future"]];
const FUTURE_PRIMITIVE_TARGETS: &[&str] = &["futures::future", "futures_util::future"];

fn is_single_future_primitive_use_tree(ut: &ast::UseTree) -> bool {
    ut.use_tree_list().is_none()
        && ut.star_token().is_none()
        && ut
            .path()
            .and_then(|sp| extract_path_segments(sp.syntax()))
            .is_some_and(|(lc, s)| {
                !lc && matches!(
                    s.as_slice(),
                    [only] if STD_FUTURE_PRIMITIVE_NAMES.contains(&only.as_str())
                )
            })
}

fn check_std_future_primitives(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !(ctx.has_dependency("futures", n) || ctx.has_dependency("futures-util", n)) {
        return;
    }
    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        check_std_future_primitives_use_tree(ut, n, ctx);
    } else {
        check_std_future_primitives_call(n, ctx);
    }
}

fn check_std_future_primitives_use_tree(ut: ast::UseTree, n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if n.ancestors()
        .skip(1)
        .any(|a| a.kind() == SyntaxKind::USE_TREE)
    {
        return;
    }
    match classify_top_level_use_tree(n, FUTURE_PRIMITIVE_PREFIXES, STD_FUTURE_PRIMITIVE_NAMES) {
        Some(
            UseTreeMatch::SingleItem {
                prefix_node,
                prefix_range,
                ..
            }
            | UseTreeMatch::AllMatchingList {
                prefix_node,
                prefix_range,
            },
        ) => {
            let res = ctx.resolves_to_external_dep(&prefix_node, FUTURE_PRIMITIVE_TARGETS);
            if res != Tri::No
                && let Some(future_mod) =
                    sugg::qualify_core_prefer(ctx, n, "core::future", "std::future")
            {
                ctx.emit(prefix_range, Some(future_mod))
                    .replacement_kind(ReplacementKind::Path)
                    .downgrade_on_unknown(res, "futures / futures_util");
            }
            return;
        }
        Some(UseTreeMatch::PartialMatchingList { prefix_node }) => {
            if ctx.resolves_to_external_dep(&prefix_node, FUTURE_PRIMITIVE_TARGETS) != Tri::No {
                ctx.emit(ast_utils::non_attr_range(n), None)
                    .verified_by(VerifiedBy::Build);
            }
            return;
        }
        Some(UseTreeMatch::Glob { .. }) => return,
        None => {}
    }

    let Some(path) = ut.path() else { return };
    let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
        return;
    };
    if let [root] = segs.as_slice()
        && matches!(root.as_str(), "futures" | "futures_util")
        && ut.use_tree_list().is_some()
        && use_tree_contains_nested_future_primitive(&ut)
        && ctx.resolves_crate_root_to_external_dep(root, path.syntax()) != Tri::No
    {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Build);
    }
}

fn check_std_future_primitives_call(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((callee, _args)) = ast_utils::match_call(n) else {
        return;
    };
    let Some((path, _seg, fn_tok)) = ast_utils::match_path_expr_leaf(&callee) else {
        return;
    };
    let Some(qual) = path.qualifier() else {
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
    let Some(future_mod) = sugg::qualify_core_prefer(ctx, n, "core::future", "std::future") else {
        return;
    };
    ctx.emit(qual.syntax().text_range(), Some(future_mod))
        .replacement_kind(ReplacementKind::Path)
        .downgrade_on_unknown(res, "futures / futures_util");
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
        match segs.as_slice() {
            [first, item]
                if first == "future"
                    && sub.use_tree_list().is_none()
                    && sub.star_token().is_none()
                    && STD_FUTURE_PRIMITIVE_NAMES.contains(&item.as_str()) =>
            {
                return true;
            }
            [first]
                if first == "future"
                    && let Some(inner) = sub.use_tree_list()
                    && inner
                        .use_trees()
                        .any(|leaf_ut| is_single_future_primitive_use_tree(&leaf_ut)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

const SYNC_VIEW: RuleSpec = RuleSpec {
    id: "sync-view",
    root_kinds: &[
        SyntaxKind::PATH_TYPE,
        SyntaxKind::CALL_EXPR,
        SyntaxKind::PATH_EXPR,
    ],
    filter: DetectorFilter::all_idents(&["SyncWrapper"]),
    dispatch: DispatchHints {
        call_names: green_masks::SYNC_WRAPPER_CTOR_NAMES,
        kind_gates: &[
            KindGate::PathType(green_masks::PATH_TYPE_SYNC_WRAPPER),
            KindGate::PathExpr(green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR),
        ],
        deps: DepGate::Any(&["sync_wrapper"]),
        widen_on_use_alias: true,
        ..DispatchHints::DEFAULT
    },
    check: check_sync_view,
};

fn sync_wrapper_ctor_arity(name: &str) -> Option<usize> {
    match name {
        "default" => Some(0),
        "new" | "from_mut" | "from_pin_mut" | "into_inner" | "from" => Some(1),
        _ => None,
    }
}

fn is_call_expr_callee(n: &SyntaxNode) -> bool {
    let mut cur = n.clone();
    while let Some(parent) = cur.parent() {
        if parent.kind() == SyntaxKind::PAREN_EXPR {
            cur = parent;
            continue;
        }
        return ast::CallExpr::cast(parent)
            .and_then(|call| call.expr())
            .is_some_and(|callee| callee.syntax() == &cur);
    }
    false
}

fn emit_sync_wrapper_advisory(n: &SyntaxNode, res: Tri, ctx: &mut RuleCtx<'_>) {
    if res != Tri::No {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading)
            .downgrade_on_unknown(res, "sync_wrapper::SyncWrapper");
    }
}

fn emit_sync_wrapper_expr_if_resolved(n: &SyntaxNode, qual: &ast::Path, ctx: &mut RuleCtx<'_>) {
    let res = ctx.resolves_to_external_dep(qual.syntax(), &["sync_wrapper::SyncWrapper"]);
    if res == Tri::No
        || parent_binding_ty_mentions_external_dep(n, &["sync_wrapper::SyncWrapper"], ctx)
    {
        return;
    }
    emit_sync_wrapper_advisory(n, res, ctx);
}

fn check_sync_view(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("sync_wrapper", n) {
        return;
    }
    if let Some(path_ty) = ast::PathType::cast(n.clone()) {
        let Some(path) = path_ty.path() else { return };
        let res = ctx.resolves_to_external_dep(path.syntax(), &["sync_wrapper::SyncWrapper"]);
        emit_sync_wrapper_advisory(n, res, ctx);
        return;
    }

    if n.kind() == SyntaxKind::PATH_EXPR {
        if is_call_expr_callee(n) {
            return;
        }
        let Some((qual, _seg, leaf)) = ast_utils::match_qualified_path_expr(n) else {
            return;
        };
        if sync_wrapper_ctor_arity(strip_raw_ident(leaf.text())).is_none() {
            return;
        }
        emit_sync_wrapper_expr_if_resolved(n, &qual, ctx);
        return;
    }

    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    let Some((qual, _seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    let Some(expected_arity) = sync_wrapper_ctor_arity(strip_raw_ident(leaf.text())) else {
        return;
    };
    if args.len() != expected_arity {
        return;
    }
    emit_sync_wrapper_expr_if_resolved(n, &qual, ctx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::{EnvTier, FileContext};
    use crate::engine::scan_file_default;
    use crate::rule::CompiledRule;
    use crate::syntax_adapter::RustEdition;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    fn sync_view_rule() -> &'static CompiledRule {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        cat.ast_rules
            .iter()
            .find(|r| r.id() == "sync-view")
            .expect("sync-view rule exists")
    }

    fn sync_wrapper_ctx(msrv: RustMinorVersion, env_tier: EnvTier, deps: &[&str]) -> FileContext {
        let set: BTreeSet<String> = deps.iter().map(|d| (*d).to_string()).collect();
        FileContext::builder("src/lib.rs", msrv, RustEdition::Edition2024)
            .env_tier(env_tier, false)
            .known_deps(Some(Arc::new(set)), None)
            .build()
    }

    #[test]
    fn sync_view_fires_in_no_std_at_1_101_and_suppressed_at_1_100() {
        let rule = sync_view_rule();
        let src = r#"
#![no_std]
use sync_wrapper::SyncWrapper;

pub struct Holder<T>(pub SyncWrapper<T>);

pub fn make(v: u32) {
    let _w = SyncWrapper::new(v);
}
"#;
        let ctx_101 = sync_wrapper_ctx(
            RustMinorVersion::new(1, 101),
            EnvTier::NoStd { alloc: false },
            &["sync_wrapper"],
        );
        let out_101 = scan_file_default(src, &ctx_101, std::slice::from_ref(rule));
        assert_eq!(out_101.findings.len(), 2, "{:?}", out_101.findings);
        assert!(
            out_101
                .findings
                .iter()
                .all(|f| f.suggested_replacement.is_none())
        );

        let ctx_100 = sync_wrapper_ctx(
            RustMinorVersion::new(1, 100),
            EnvTier::NoStd { alloc: false },
            &["sync_wrapper"],
        );
        let out_100 = scan_file_default(src, &ctx_100, std::slice::from_ref(rule));
        assert!(
            out_100.findings.is_empty(),
            "sync-view must be suppressed at MSRV 1.100: {:?}",
            out_100.findings
        );
    }

    #[test]
    fn sync_view_suppressed_when_sync_wrapper_dependency_absent() {
        let rule = sync_view_rule();
        let src = r#"
use sync_wrapper::SyncWrapper;

pub struct Holder(pub SyncWrapper<u32>);

pub fn make() {
    let _w = SyncWrapper::new(1u32);
}
"#;
        let no_deps = sync_wrapper_ctx(RustMinorVersion::new(1, 101), EnvTier::Std, &[]);
        assert!(!SYNC_VIEW.dispatch.eligible_for_file_with(
            SyntaxKind::PATH_TYPE,
            &no_deps,
            |_| false
        ));
        assert!(!SYNC_VIEW.dispatch.eligible_for_file_with(
            SyntaxKind::CALL_EXPR,
            &no_deps,
            |_| false
        ));
        assert!(!SYNC_VIEW.dispatch.eligible_for_file_with(
            SyntaxKind::PATH_EXPR,
            &no_deps,
            |_| false
        ));
        let out = scan_file_default(src, &no_deps, std::slice::from_ref(rule));
        assert!(
            out.findings.is_empty(),
            "sync-view must not fire without sync_wrapper dependency: {:?}",
            out.findings
        );
    }

    #[test]
    fn sync_view_fires_on_use_alias_in_type_and_call_positions() {
        assert!(
            SYNC_VIEW
                .dispatch
                .path_type_matches_alias(|id| id == "SyncWrapper", false)
        );
        assert!(
            !SYNC_VIEW
                .dispatch
                .path_type_matches_alias(|id| id == "OnceCell", false)
        );

        let rule = sync_view_rule();
        let src = r#"
use core::pin::Pin;
use sync_wrapper::SyncWrapper as Alias;

pub struct Holder<T>(pub Alias<T>);

pub fn calls(v: &mut u32, p: Pin<&mut u32>) {
    let w = Alias::new(1u32);
    let _r = Alias::from_mut(v);
    let _p = Alias::from_pin_mut(p);
    let _inner = Alias::into_inner(w);
}
"#;
        let ctx = sync_wrapper_ctx(
            RustMinorVersion::new(1, 101),
            EnvTier::Std,
            &["sync_wrapper"],
        );
        let out = scan_file_default(src, &ctx, std::slice::from_ref(rule));
        assert_eq!(out.findings.len(), 5, "{:?}", out.findings);
    }

    #[test]
    fn sync_view_dedups_typed_binding_without_hiding_untyped_or_into_inner() {
        let rule = sync_view_rule();
        let src = r#"
use sync_wrapper::SyncWrapper;

static S: SyncWrapper<u32> = SyncWrapper::new(1);
const C: SyncWrapper<u32> = SyncWrapper::new(2);

pub fn bindings(v: &mut u32) {
    let x: SyncWrapper<u32> = SyncWrapper::new(1);
    let _r: &mut SyncWrapper<u32> = SyncWrapper::from_mut(v);
    let _inner: u32 = SyncWrapper::into_inner(x);
    let _turbo = sync_wrapper::SyncWrapper::<u32>::new(3);
}
"#;
        let ctx = sync_wrapper_ctx(
            RustMinorVersion::new(1, 101),
            EnvTier::Std,
            &["sync_wrapper"],
        );
        let out = scan_file_default(src, &ctx, std::slice::from_ref(rule));
        let hits: Vec<(usize, &str)> = out
            .findings
            .iter()
            .map(|f| (f.start.line, &src[f.byte_range.clone()]))
            .collect();
        assert_eq!(
            hits,
            vec![
                (4, "SyncWrapper<u32>"),
                (5, "SyncWrapper<u32>"),
                (8, "SyncWrapper<u32>"),
                (9, "SyncWrapper<u32>"),
                (10, "SyncWrapper::into_inner(x)"),
                (11, "sync_wrapper::SyncWrapper::<u32>::new(3)"),
            ],
            "{:?}",
            out.findings
        );
    }

    #[test]
    fn sync_view_works_in_const_fn() {
        let rule = sync_view_rule();
        let src = r#"
use sync_wrapper::SyncWrapper;

pub const fn wrap(v: u32) -> SyncWrapper<u32> {
    let w = SyncWrapper::new(v);
    w
}
"#;
        let ctx = sync_wrapper_ctx(
            RustMinorVersion::new(1, 101),
            EnvTier::NoStd { alloc: false },
            &["sync_wrapper"],
        );
        let out = scan_file_default(src, &ctx, std::slice::from_ref(rule));
        let lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
        assert_eq!(lines, vec![4, 5], "{:?}", out.findings);
    }

    #[test]
    fn sync_view_ignores_local_shadow_and_std_sync_view() {
        let rule = sync_view_rule();
        let src = r#"
pub fn already_migrated(v: u32) -> core::sync::SyncView<u32> {
    let _ = std::sync::SyncView::new(v);
    core::sync::SyncView::new(v)
}

mod shadowed {
    pub struct SyncWrapper<T>(pub T);
    impl<T> SyncWrapper<T> {
        pub fn new(v: T) -> Self {
            Self(v)
        }
    }
    pub fn make() -> SyncWrapper<u32> {
        let _w: SyncWrapper<u32> = SyncWrapper::new(1);
        SyncWrapper::new(2)
    }
}
"#;
        let ctx = sync_wrapper_ctx(
            RustMinorVersion::new(1, 101),
            EnvTier::Std,
            &["sync_wrapper"],
        );
        let out = scan_file_default(src, &ctx, std::slice::from_ref(rule));
        assert!(out.findings.is_empty(), "{:?}", out.findings);
    }

    #[test]
    fn sync_view_ignores_wrong_arity_constructor_calls() {
        let rule = sync_view_rule();
        let src = r#"
use sync_wrapper::SyncWrapper;

pub fn wrong_arity() {
    let _zero = SyncWrapper::new();
    let _two = SyncWrapper::new(1, 2);
    let _paren_zero = (SyncWrapper::new)();
    let _from_zero = SyncWrapper::from();
    let _from_two = SyncWrapper::from(1, 2);
    let _default_one = SyncWrapper::<u32>::default(1);
}
"#;
        let ctx = sync_wrapper_ctx(
            RustMinorVersion::new(1, 101),
            EnvTier::Std,
            &["sync_wrapper"],
        );
        let out = scan_file_default(src, &ctx, std::slice::from_ref(rule));
        assert!(
            out.findings.is_empty(),
            "wrong-arity SyncWrapper calls must not fire sync-view: {:?}",
            out.findings
        );
    }

    #[test]
    fn sync_view_detects_from_default_and_fn_item_path_exprs() {
        let rule = sync_view_rule();
        let src = r#"
use sync_wrapper::SyncWrapper;
use sync_wrapper::SyncWrapper as Sw;

pub fn constructors_and_fn_items(v: u32, opt: Option<u32>) {
    let _from = SyncWrapper::from(v);
    let _default = SyncWrapper::<u32>::default();
    let _alias_from = Sw::from(v);
    let _alias_default = Sw::<u32>::default();
    let _mapped = opt.map(SyncWrapper::new);
    let _mapped_alias = opt.map(Sw::from);
    let _paren_call = (SyncWrapper::new)(v);
    let _typed_from: SyncWrapper<u32> = SyncWrapper::from(v);
    let _typed_default: SyncWrapper<u32> = SyncWrapper::default();
    let _typed_fn: fn(u32) -> SyncWrapper<u32> = SyncWrapper::new;
}

mod shadowed {
    pub struct SyncWrapper<T>(pub T);
    impl<T> SyncWrapper<T> {
        pub fn new(v: T) -> Self {
            Self(v)
        }
    }
    pub fn mapped(opt: Option<u32>) -> Option<SyncWrapper<u32>> {
        opt.map(SyncWrapper::new)
    }
}
"#;
        let ctx = sync_wrapper_ctx(
            RustMinorVersion::new(1, 101),
            EnvTier::Std,
            &["sync_wrapper"],
        );
        let out = scan_file_default(src, &ctx, std::slice::from_ref(rule));
        let hits: Vec<(usize, &str)> = out
            .findings
            .iter()
            .map(|f| (f.start.line, &src[f.byte_range.clone()]))
            .collect();
        assert_eq!(
            hits,
            vec![
                (6, "SyncWrapper::from(v)"),
                (7, "SyncWrapper::<u32>::default()"),
                (8, "Sw::from(v)"),
                (9, "Sw::<u32>::default()"),
                (10, "SyncWrapper::new"),
                (11, "Sw::from"),
                (12, "(SyncWrapper::new)(v)"),
                (13, "SyncWrapper<u32>"),
                (14, "SyncWrapper<u32>"),
                (15, "SyncWrapper<u32>"),
            ],
            "{:?}",
            out.findings
        );
    }

    #[test]
    fn sync_view_ctor_names_stay_in_parity_with_arity_and_green_mask() {
        assert_eq!(
            SYNC_VIEW.dispatch.call_names,
            green_masks::SYNC_WRAPPER_CTOR_NAMES
        );
        for &name in green_masks::SYNC_WRAPPER_CTOR_NAMES {
            assert!(
                sync_wrapper_ctor_arity(name).is_some(),
                "missing arity for `{name}` in sync_wrapper_ctor_arity"
            );
        }
    }

    #[test]
    fn box_into_non_null_rejects_commaless_non_final_match_arm_unsafe_block() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "box-into-non-null")
            .expect("box-into-non-null rule");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let src = r#"
use core::ptr::NonNull;

pub fn commaless_non_final(flag: bool, b: Box<u32>, fallback: NonNull<u32>) -> NonNull<u32> {
    match flag {
        true => unsafe { NonNull::new_unchecked(Box::into_raw(b)) }
        false => fallback,
    }
}

pub fn comma_terminated(flag: bool, b: Box<u32>, fallback: NonNull<u32>) -> NonNull<u32> {
    match flag {
        true => unsafe { NonNull::new_unchecked(Box::into_raw(b)) },
        false => fallback,
    }
}
"#;
        let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
        assert_eq!(
            out.findings.len(),
            1,
            "only comma-terminated arm may emit box-into-non-null replacement: {:?}",
            out.findings
        );
        assert!(
            src[out.findings[0].byte_range.clone()].contains("NonNull::new_unchecked")
                && out.findings[0].start.line >= 12,
            "finding must be in comma_terminated, got {:?}",
            out.findings[0]
        );
    }
}
