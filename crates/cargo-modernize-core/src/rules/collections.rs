//! Slice, `Vec`, and iterator modernization rules.

use super::{
    Arg0Shape, DetectorFilter, DispatchHints, KindGate, MethodDispatch, MethodShape,
    ModuleReexportMigration, RecvShape, RuleCtx, RuleSpec, TargetPrefixMode,
    check_conditional_pop_or_take, check_module_reexport_migration, is_option_variant_path,
    pat_introduces_ident, pred_captures_receiver_ident,
};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{
    Tri, extract_binding_ident_str, is_place_expr, is_unused_after_stmt_slice, same_pure_expr,
};
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasLoopBody, HasName, RangeItem};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, MAX_AST_DEPTH, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast, ast_utils,
    is_assignment_op_kind, is_float_literal_node, parse_int_literal_node, strip_raw_ident,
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
    VEC_TRY_REMOVE,
    SLICE_SPLIT_ONCE,
];

const ITER_REPEAT_N: RuleSpec = RuleSpec {
    id: "iter-repeat-n",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["take", "map"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "take",
                shape: MethodShape::args(1).with_recv(RecvShape::CallExpr),
            },
            MethodDispatch {
                name: "map",
                shape: MethodShape::args(1).with_recv(RecvShape::RangeExpr),
            },
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_iter_repeat_n,
};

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

fn is_strictly_repeatable_pure_expr(node: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    fn walk(node: &SyntaxNode, ctx: &RuleCtx<'_>, depth: usize) -> bool {
        if depth >= MAX_AST_DEPTH {
            return false;
        }
        let n = ast_utils::peel_blocks_and_parens(node);
        match n.kind() {
            SyntaxKind::LITERAL | SyntaxKind::PATH_EXPR | SyntaxKind::PATH => true,
            SyntaxKind::REF_EXPR => {
                !n.children_with_tokens()
                    .any(|e| matches!(e.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW))
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| walk(&c, ctx, depth + 1))
            }
            SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
                .children()
                .filter(|c| ast::Expr::can_cast(c.kind()))
                .all(|c| walk(&c, ctx, depth + 1)),
            SyntaxKind::PREFIX_EXPR => {
                parse_int_literal_node(&n).is_some()
                    || is_float_literal_node(&n)
                    || (n
                        .children_with_tokens()
                        .any(|e| e.kind() == SyntaxKind::BANG)
                        && n.children()
                            .filter(|c| ast::Expr::can_cast(c.kind()))
                            .all(|c| walk(&c, ctx, depth + 1)))
            }
            SyntaxKind::CALL_EXPR => {
                let Some((callee, args)) = ast_utils::match_call(&n) else {
                    return false;
                };
                let peeled_callee = ast_utils::peel_parens(&callee);
                if ctx.resolves_to(&peeled_callee, KNOWN_PURE_WRAPPER_PATHS) == Tri::Yes {
                    return args.iter().all(|a| walk(a, ctx, depth + 1));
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

    walk(node, ctx, 0)
}

fn expr_reads_runtime_binding(node: &SyntaxNode) -> bool {
    fn walk(node: &SyntaxNode, depth: usize) -> bool {
        if depth >= MAX_AST_DEPTH {
            return true;
        }
        let n = ast_utils::peel_blocks_and_parens(node);
        match n.kind() {
            SyntaxKind::LITERAL => false,
            SyntaxKind::PATH_EXPR | SyntaxKind::PATH | SyntaxKind::REF_EXPR => true,
            SyntaxKind::CALL_EXPR => ast_utils::match_call(&n)
                .is_none_or(|(_, args)| args.iter().any(|a| walk(a, depth + 1))),
            SyntaxKind::PREFIX_EXPR
                if parse_int_literal_node(&n).is_some() || is_float_literal_node(&n) =>
            {
                false
            }
            _ => n
                .children()
                .filter(|c| ast::Expr::can_cast(c.kind()))
                .any(|c| walk(&c, depth + 1)),
        }
    }

    walk(node, 0)
}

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
                if desc
                    .children_with_tokens()
                    .any(|e| is_assignment_op_kind(e.kind())) =>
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

fn check_iter_repeat_take(
    n: &SyntaxNode,
    recv: &SyntaxNode,
    count_arg: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
    let Some((callee, c_args)) = ast_utils::match_call(recv) else {
        return;
    };
    let [val_arg] = c_args.as_slice() else {
        return;
    };
    let peeled_callee = ast_utils::peel_parens(&callee);
    if let Some(pe) = ast::PathExpr::cast(peeled_callee.clone())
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
    let Some(qual) = sugg::qualify_root_mod(ctx, n, "core::iter::repeat_n", "std::iter::repeat_n")
    else {
        return;
    };
    let val_txt = val_arg.text().to_string();
    let count_txt = count_arg.text().to_string();
    let repl = format_repeat_n_call(&qual, &val_txt, &count_txt);
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![val_arg.text_range(), count_arg.text_range()])
        .track_removed_import(&peeled_callee)
        .downgrade_on_unknown(res, "core::iter::repeat");
}

fn extract_usize_zero_range_end(
    n: &SyntaxNode,
    recv: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<ast::Expr> {
    let range = ast::RangeExpr::cast(ast_utils::peel_parens(recv))?;
    if range.op_kind() != Some(ast::RangeOp::Exclusive) {
        return None;
    }
    let (start, end) = (range.start()?, range.end()?);
    let start_lit = parse_int_literal_node(start.syntax())?;
    if start_lit.signed != Some(0) || !matches!(start_lit.suffix.as_deref(), None | Some("usize")) {
        ctx.reject(
            n,
            "range start must be `0` or `0usize` for `iter::repeat_n`",
        );
        return None;
    }
    if let Some(end_lit) = parse_int_literal_node(end.syntax())
        && !matches!(end_lit.suffix.as_deref(), None | Some("usize"))
    {
        ctx.reject(
            n,
            "range upper bound has non-`usize` integer suffix for `iter::repeat_n`",
        );
        return None;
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
        return None;
    }
    Some(end)
}

fn extract_unused_param_closure_body(
    n: &SyntaxNode,
    closure_arg: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<SyntaxNode> {
    let cl = ast::ClosureExpr::cast(ast_utils::peel_parens(closure_arg))?;
    if cl
        .syntax()
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::ASYNC_KW | SyntaxKind::CONST_KW))
    {
        return None;
    }
    if cl.ret_type().is_some() {
        ctx.reject(
            n,
            "closure carries an explicit return type annotation required for type inference",
        );
        return None;
    }
    let pl = cl.param_list()?;
    let mut params = pl.params();
    let only_param = params.next()?;
    if params.next().is_some() {
        return None;
    }
    if let Some(p_ty) = only_param.ty()
        && !ast_utils::path_eq_segments(p_ty.syntax(), &["usize"])
    {
        ctx.reject(
            n,
            "closure parameter has a non-`usize` type annotation for `iter::repeat_n`",
        );
        return None;
    }
    let pat = only_param.pat()?;
    let body = cl.body()?;
    let param_unused = match pat {
        ast::Pat::WildcardPat(_) => true,
        ast::Pat::IdentPat(ref ip) => ip.name().and_then(|nm| nm.ident_token()).is_some_and(|t| {
            let name = strip_raw_ident(t.text());
            name.starts_with('_') && !ast_utils::mentions_ident(body.syntax(), name)
        }),
        _ => false,
    };
    param_unused.then(|| ast_utils::peel_blocks_and_parens(body.syntax()))
}

fn check_iter_repeat_range_map(
    n: &SyntaxNode,
    recv: &SyntaxNode,
    map_arg: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
    let Some(end) = extract_usize_zero_range_end(n, recv, ctx) else {
        return;
    };
    let Some(peeled_body) = extract_unused_param_closure_body(n, map_arg, ctx) else {
        return;
    };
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
    let Some(qual) = sugg::qualify_root_mod(ctx, n, "core::iter::repeat_n", "std::iter::repeat_n")
    else {
        return;
    };
    let body_txt = peeled_body.text().to_string();
    let end_txt = end.syntax().text().to_string();
    let repl = format_repeat_n_call(&qual, &body_txt, &end_txt);
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .downgrade_to_check("verify upper bound is `usize` and repeated value implements `Clone`")
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![peeled_body.text_range(), end.syntax().text_range()]);
}

fn check_iter_repeat_n(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else {
        return;
    };
    match strip_raw_ident(m.text()) {
        "take" => check_iter_repeat_take(n, &recv, arg, ctx),
        "map" => check_iter_repeat_range_map(n, &recv, arg, ctx),
        _ => {}
    }
}

const VEC_POP_IF: RuleSpec = RuleSpec {
    id: "vec-pop-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["last", "pop"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::IfExpr(green_masks::IF_CONDITIONAL_POP_OR_TAKE)],
        ..DispatchHints::DEFAULT
    },
    check: check_vec_pop_if,
};

const VEC_DEQUE_POP_IF: RuleSpec = RuleSpec {
    id: "vec-deque-pop-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["pop_front", "pop_back"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::IfExpr(green_masks::IF_CONDITIONAL_POP_OR_TAKE)],
        ..DispatchHints::DEFAULT
    },
    check: check_vec_deque_pop_if,
};

fn check_vec_pop_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    check_conditional_pop_or_take(n, ctx, &[("last", "pop", "pop_if")], "Vec");
}

fn check_vec_deque_pop_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    check_conditional_pop_or_take(
        n,
        ctx,
        &[
            ("front", "pop_front", "pop_front_if"),
            ("back", "pop_back", "pop_back_if"),
        ],
        "VecDeque",
    );
}

const VEC_FROM_FN: RuleSpec = RuleSpec {
    id: "vec-from-fn",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["map", "collect"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "collect",
            shape: MethodShape::args(0).with_recv(RecvShape::MethodNamed("map")),
        }],
        ..DispatchHints::DEFAULT
    },
    check: check_vec_from_fn,
};

struct TargetVecType {
    prefix: String,
    elem_suffix: String,
}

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

fn extract_vec_from_fn_map_parts(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<(ast::Expr, SyntaxNode)> {
    let (recv, m, args) = ast_utils::match_method_call(n)?;
    if strip_raw_ident(m.text()) != "collect" || !args.is_empty() {
        return None;
    }
    let (range_node, m1, a1) = ast_utils::match_method_call(&recv)?;
    if strip_raw_ident(m1.text()) != "map" {
        return None;
    }
    let [map_arg] = a1.as_slice() else {
        return None;
    };
    let range = ast::RangeExpr::cast(ast_utils::peel_parens(&range_node))?;
    if range.op_kind() != Some(ast::RangeOp::Exclusive) {
        return None;
    }
    let (start, end) = (range.start()?, range.end()?);
    let start_lit = parse_int_literal_node(start.syntax())?;
    if start_lit.signed != Some(0) || !matches!(start_lit.suffix.as_deref(), None | Some("usize")) {
        ctx.reject(n, "range start must be `0` or `0usize` for `Vec::from_fn`");
        return None;
    }
    if let Some(end_lit) = parse_int_literal_node(end.syntax())
        && !matches!(end_lit.suffix.as_deref(), None | Some("usize"))
    {
        ctx.reject(
            n,
            "range end literal has non-`usize` suffix incompatible with `Vec::from_fn`",
        );
        return None;
    }
    if let Some(cl) = ast::ClosureExpr::cast(ast_utils::peel_parens(map_arg))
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
            return None;
        }
    }
    Some((end, map_arg.clone()))
}

fn extract_target_vec_type(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) -> Option<TargetVecType> {
    let mc = ast::MethodCallExpr::cast(n.clone());
    let (vec_ty, from_turbofish) = if let Some(gal) = mc.and_then(|c| c.generic_arg_list()) {
        let mut g_args = gal.generic_args();
        let ast::GenericArg::TypeArg(first_ty_arg) = g_args.next()? else {
            return None;
        };
        if g_args.next().is_some() {
            return None;
        }
        (first_ty_arg.ty()?, true)
    } else if let Some(ty) = extract_enclosing_vec_type(n) {
        (ty, false)
    } else {
        ctx.reject(
            n,
            "`collect()` has no explicit `Vec` turbofish or enclosing `let`/`fn` `Vec<T>` type annotation",
        );
        return None;
    };

    let ast::Type::PathType(vec_pt) = vec_ty else {
        ctx.reject(n, "target collection type is not `Vec`");
        return None;
    };
    let vec_path = vec_pt.path()?;
    let (_lc, segs) = extract_path_segments(vec_path.syntax())?;
    let is_vec_path = match segs.as_slice() {
        [a] => a == "Vec",
        [a, b, c] => (a == "std" || a == "alloc") && b == "vec" && c == "Vec",
        _ => false,
    };
    if !is_vec_path {
        ctx.reject(n, "target collection type is not `Vec`");
        return None;
    }
    if segs.len() == 1
        && ctx.resolves_to(vec_path.syntax(), &["alloc::vec::Vec", "std::vec::Vec"]) == Tri::No
    {
        return None;
    }
    let mut elem_suffix = String::new();
    if let Some(inner_gal) = vec_path.segment().and_then(|s| s.generic_arg_list()) {
        let mut it = inner_gal.generic_args();
        if let Some(first) = it.next() {
            if it.next().is_some() {
                ctx.reject(
                    n,
                    "custom allocator `Vec<T, A>` is not supported by `Vec::from_fn`",
                );
                return None;
            }
            if from_turbofish {
                let txt = first.syntax().text().to_string();
                let trimmed = txt.trim();
                if trimmed != "_" {
                    elem_suffix = format!("::<{trimmed}>");
                }
            }
        }
    }
    let prefix = if segs.len() == 1 {
        sugg::qualify(ctx, n, "alloc::vec::Vec", "Vec")
    } else {
        segs.join("::")
    };
    Some(TargetVecType {
        prefix,
        elem_suffix,
    })
}

fn check_vec_from_fn(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((end, map_arg)) = extract_vec_from_fn_map_parts(n, ctx) else {
        return;
    };
    let Some(target) = extract_target_vec_type(n, ctx) else {
        return;
    };
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}{}::from_fn({}, {})",
        target.prefix,
        target.elem_suffix,
        end.syntax().text(),
        sugg::reindent_node(&map_arg, target_indent, ctx)
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![end.syntax().text_range(), map_arg.text_range()]);
}

const SLICE_AS_ARRAY: RuleSpec = RuleSpec {
    id: "slice-as-array",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_from", "ok"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "ok",
            shape: MethodShape::args(0).with_recv(RecvShape::CallExpr),
        }],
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
    let [slice_arg] = c_args.as_slice() else {
        return;
    };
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
    let repl = format!("{}.{method}::<{len_turbofish}>()", sugg::recv(slice_arg));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![slice_arg.text_range()]);
}

const ARRAY_WINDOWS: RuleSpec = RuleSpec {
    id: "array-windows",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["windows"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "windows",
            shape: MethodShape::args(1),
        }],
        ..DispatchHints::DEFAULT
    },
    check: check_array_windows,
};

fn check_array_windows(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "windows" {
        return;
    }
    let [win_arg] = args.as_slice() else {
        return;
    };
    let Some(int_lit) = parse_int_literal_node(win_arg) else {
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
        && let [map_arg] = p_args.as_slice()
        && ast_utils::peel_parens(map_arg).kind() == SyntaxKind::PATH_EXPR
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

const BUILD_HASHER_HASH_ONE: RuleSpec = RuleSpec {
    id: "build-hasher-hash-one",
    root_kinds: &[SyntaxKind::STMT_LIST],
    filter: DetectorFilter::all_idents(&["build_hasher", "hash", "finish"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::StmtList(
            green_masks::STMT_LIST_BUILD_HASHER_HASH_ONE,
        )],
        ..DispatchHints::DEFAULT
    },
    check: check_build_hasher_hash_one,
};

struct BuildHasherInit {
    hasher_name: String,
    build_hasher_recv: SyntaxNode,
}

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

fn match_build_hasher_init(stmt: &SyntaxNode) -> Option<BuildHasherInit> {
    let let_h = ast::LetStmt::cast(stmt.clone())?;
    if let_h.let_else().is_some() || let_h.ty().is_some() {
        return None;
    }
    let ast::Pat::IdentPat(ip) = let_h.pat()? else {
        return None;
    };
    if ip.mut_token().is_none() || ip.ref_token().is_some() || ip.pat().is_some() {
        return None;
    }
    let hasher_name = ip
        .name()
        .and_then(|nm| nm.ident_token())
        .map(|t| strip_raw_ident(t.text()).to_string())?;
    let init = let_h.initializer()?;
    let (build_hasher_recv, bh_m, bh_args) = ast_utils::match_method_call(init.syntax())?;
    if strip_raw_ident(bh_m.text()) != "build_hasher"
        || !bh_args.is_empty()
        || ast_utils::mentions_ident(&build_hasher_recv, &hasher_name)
    {
        return None;
    }
    if ast::MethodCallExpr::cast(ast_utils::peel_parens(init.syntax()))
        .and_then(|mc| mc.generic_arg_list())
        .is_some()
    {
        return None;
    }
    Some(BuildHasherInit {
        hasher_name,
        build_hasher_recv,
    })
}

fn match_hash_key_stmt(
    stmt: &SyntaxNode,
    hasher_name: &str,
    ctx: &RuleCtx<'_>,
) -> Option<SyntaxNode> {
    if stmt.kind() != SyntaxKind::EXPR_STMT {
        return None;
    }
    let hash_expr = stmt.first_child()?;
    let key_node = if let Some((key_recv, hm, h_args)) = ast_utils::match_method_call(&hash_expr)
        && strip_raw_ident(hm.text()) == "hash"
        && let [hasher_arg] = h_args.as_slice()
        && is_mut_ref_to_ident(hasher_arg, hasher_name)
    {
        key_recv
    } else if let Some((callee, c_args)) = ast_utils::match_call(&hash_expr)
        && let [key_arg, hasher_arg] = c_args.as_slice()
        && is_mut_ref_to_ident(hasher_arg, hasher_name)
        && ctx.resolves_to(
            &ast_utils::peel_parens(&callee),
            &["core::hash::Hash::hash", "std::hash::Hash::hash"],
        ) != Tri::No
        && ast_utils::match_path_expr_leaf(&callee)
            .is_some_and(|(_, _, t)| strip_raw_ident(t.text()) == "hash")
    {
        key_arg.clone()
    } else {
        return None;
    };
    (!ast_utils::mentions_ident(&key_node, hasher_name)).then_some(key_node)
}

fn render_finish_replacement(
    stmt: &SyntaxNode,
    hasher_name: &str,
    call_expr_str: &str,
) -> Option<String> {
    if let Some(let_fin) = ast::LetStmt::cast(stmt.clone()) {
        if let_fin.let_else().is_some() {
            return None;
        }
        let fin_init = let_fin.initializer()?;
        if !is_finish_call_on(fin_init.syntax(), hasher_name) {
            return None;
        }
        let s2_start = usize::from(stmt.text_range().start());
        let init_start =
            usize::from(fin_init.syntax().text_range().start()).checked_sub(s2_start)?;
        let init_end = usize::from(fin_init.syntax().text_range().end()).checked_sub(s2_start)?;
        let s2_txt = stmt.text().to_string();
        let pre = s2_txt.get(..init_start)?;
        let suf = s2_txt.get(init_end..)?;
        return Some(format!("{pre}{call_expr_str}{suf}"));
    }
    if stmt.kind() == SyntaxKind::EXPR_STMT {
        let has_semi = stmt
            .children_with_tokens()
            .any(|el| el.kind() == SyntaxKind::SEMICOLON);
        let inner = stmt.first_child()?;
        if let Some(ret) = ast::ReturnExpr::cast(inner.clone())
            && let Some(ret_e) = ret.expr()
            && is_finish_call_on(ret_e.syntax(), hasher_name)
        {
            return Some(format!(
                "return {call_expr_str}{}",
                if has_semi { ";" } else { "" }
            ));
        }
        if !has_semi && is_finish_call_on(&inner, hasher_name) {
            return Some(call_expr_str.to_string());
        }
        return None;
    }
    if let Some(ret) = ast::ReturnExpr::cast(stmt.clone())
        && let Some(ret_e) = ret.expr()
        && is_finish_call_on(ret_e.syntax(), hasher_name)
    {
        return Some(format!("return {call_expr_str}"));
    }
    is_finish_call_on(stmt, hasher_name).then(|| call_expr_str.to_string())
}

fn key_expr_may_conflict_with_hasher_borrow(key_node: &SyntaxNode) -> bool {
    key_node.descendants().any(|c| {
        matches!(
            c.kind(),
            SyntaxKind::CALL_EXPR
                | SyntaxKind::METHOD_CALL_EXPR
                | SyntaxKind::MACRO_EXPR
                | SyntaxKind::BLOCK_EXPR
                | SyntaxKind::AWAIT_EXPR
        )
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
        let [stmt0, stmt1, stmt2] = win else {
            continue;
        };
        let Some(init) = match_build_hasher_init(stmt0) else {
            continue;
        };
        let Some(key_node) = match_hash_key_stmt(stmt1, &init.hasher_name, ctx) else {
            continue;
        };
        let call_expr_str = format!(
            "{}.hash_one({})",
            sugg::recv(&init.build_hasher_recv),
            render_ref_arg(&key_node)
        );
        let Some(repl) = render_finish_replacement(stmt2, &init.hasher_name, &call_expr_str) else {
            continue;
        };
        if [stmt0, stmt1, stmt2]
            .iter()
            .any(|st| st.descendants().any(|c| c.kind() == SyntaxKind::ATTR))
        {
            continue;
        }
        if key_expr_may_conflict_with_hasher_borrow(&key_node) {
            ctx.reject(
                stmt1,
                "hash key expression contains a call/block that may conflict with borrowing the `BuildHasher` receiver",
            );
            continue;
        }
        if !is_unused_after_stmt_slice(&init.hasher_name, stmt2) {
            ctx.reject(
                stmt2,
                format!(
                    "hasher `{}` is still used after `finish()`",
                    init.hasher_name
                ),
            );
            continue;
        }

        let span = TextRange::new(stmt0.text_range().start(), stmt2.text_range().end());
        let holes = vec![init.build_hasher_recv.text_range(), key_node.text_range()];
        if ast_utils::has_comment_outside_in_span(n, span, &holes) {
            ctx.reject(
                stmt0,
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

const STD_HASH_EXPORTS: RuleSpec = RuleSpec {
    id: "std-hash-exports",
    root_kinds: &[SyntaxKind::USE_TREE, SyntaxKind::PATH],
    filter: DetectorFilter::all_idents(&["std", "collections", "hash_map"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::Path(green_masks::PATH_STD_HASH_EXPORTS)],
        ..DispatchHints::DEFAULT
    },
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
    check_module_reexport_migration(
        n,
        ctx,
        &ModuleReexportMigration {
            source_segs: ["std", "collections", "hash_map"],
            source_path: "std::collections::hash_map",
            target_prefix: TargetPrefixMode::RootMod {
                core_path: "std::hash",
                std_path: "std::hash",
            },
            items: STD_HASH_REEXPORT_NAMES,
            glob_downgrade_note: None,
        },
    );
}

const SLICE_SPLIT_OFF: RuleSpec = RuleSpec {
    id: "slice-split-off",
    root_kinds: &[SyntaxKind::WHILE_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["split_first", "split_last"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::IfExpr(green_masks::IF_SLICE_SPLIT_OFF)],
        ..DispatchHints::DEFAULT
    },
    check: check_slice_split_off,
};

struct SplitOffControlHeader {
    kw_prefix: String,
    cond_expr: ast::Expr,
    body_blk: ast::BlockExpr,
    else_tail: Option<SyntaxNode>,
}

struct SplitOffCondition {
    recv: SyntaxNode,
    slice_ident: String,
    elem_pat: ast::Pat,
    rest_ident: String,
    replacement_method: &'static str,
}

fn extract_split_off_header(n: &SyntaxNode) -> Option<SplitOffControlHeader> {
    if let Some(we) = ast::WhileExpr::cast(n.clone()) {
        let (cond_expr, body_blk) = (we.condition()?, we.loop_body()?);
        let lbl = we
            .label()
            .map_or_else(String::new, |l| format!("{} ", l.syntax().text()));
        return Some(SplitOffControlHeader {
            kw_prefix: format!("{lbl}while"),
            cond_expr,
            body_blk,
            else_tail: None,
        });
    }
    let ie = ast::IfExpr::cast(n.clone())?;
    let (cond_expr, body_blk) = (ie.condition()?, ie.then_branch()?);
    let else_tail = ie.else_branch().map(|eb| match eb {
        ast::ElseBranch::Block(b) => b.syntax().clone(),
        ast::ElseBranch::IfExpr(i) => i.syntax().clone(),
    });
    Some(SplitOffControlHeader {
        kw_prefix: "if".to_string(),
        cond_expr,
        body_blk,
        else_tail,
    })
}

fn extract_split_off_condition(
    n: &SyntaxNode,
    cond_expr: &ast::Expr,
    ctx: &mut RuleCtx<'_>,
) -> Option<SplitOffCondition> {
    let let_expr = ast::LetExpr::cast(ast_utils::peel_parens(cond_expr.syntax()))?;
    let (pat, scrut) = (let_expr.pat()?, let_expr.expr()?);
    let (recv, m, m_args) = ast_utils::match_method_call(scrut.syntax())?;
    if !m_args.is_empty() {
        return None;
    }
    let replacement_method = match strip_raw_ident(m.text()) {
        "split_first" => "split_off_first",
        "split_last" => "split_off_last",
        _ => return None,
    };
    let Some(slice_ident) = extract_binding_ident_str(&recv) else {
        ctx.reject(
            n,
            "slice receiver must be a simple local identifier for `split_off_*`",
        );
        return None;
    };
    let inner_tuple = ast_utils::extract_tuple_pat_1(pat.syntax(), "Some")?;
    if ctx.is_unshadowed_prelude("Some", n) == Tri::No {
        ctx.reject(n, "`Some` is shadowed in scope");
        return None;
    }
    let tp = ast::TuplePat::cast(ast_utils::peel_parens(&inner_tuple))?;
    let mut fields = tp.fields();
    let (Some(elem_pat), Some(rest_pat), None) = (fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    let ast::Pat::IdentPat(rest_ip) = rest_pat else {
        return None;
    };
    if rest_ip.ref_token().is_some() || rest_ip.mut_token().is_some() || rest_ip.pat().is_some() {
        return None;
    }
    let rest_tok = rest_ip.name().and_then(|nm| nm.ident_token())?;
    let rest_ident = strip_raw_ident(rest_tok.text());
    if rest_ident == "_" || rest_ident == slice_ident {
        return None;
    }
    if pat_introduces_ident(elem_pat.syntax(), rest_ident)
        || pat_introduces_ident(elem_pat.syntax(), &slice_ident)
    {
        return None;
    }
    Some(SplitOffCondition {
        recv,
        slice_ident,
        elem_pat,
        rest_ident: rest_ident.to_string(),
        replacement_method,
    })
}

fn is_slice_reassignment_stmt(stmt: &SyntaxNode, slice_ident: &str, rest_ident: &str) -> bool {
    if stmt.kind() != SyntaxKind::EXPR_STMT || stmt.children().any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return false;
    }
    let Some(assign_expr) = stmt.first_child().and_then(ast::BinExpr::cast) else {
        return false;
    };
    if !assign_expr
        .op_token()
        .is_some_and(|t| t.kind() == SyntaxKind::EQ)
    {
        return false;
    }
    let (Some(lhs), Some(rhs)) = (assign_expr.lhs(), assign_expr.rhs()) else {
        return false;
    };
    ast_utils::path_eq_segments(&ast_utils::peel_parens(lhs.syntax()), &[slice_ident])
        && ast_utils::path_eq_segments(&ast_utils::peel_parens(rhs.syntax()), &[rest_ident])
}

fn check_slice_split_off(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(header) = extract_split_off_header(n) else {
        return;
    };
    let Some(cond) = extract_split_off_condition(n, &header.cond_expr, ctx) else {
        return;
    };
    let Some(stmt_list) = ast_utils::plain_block_stmt_list(&header.body_blk) else {
        return;
    };
    let stmts: Vec<SyntaxNode> = stmt_list.syntax().children().collect();
    let Some((first_stmt, rest_stmts)) = stmts.split_first() else {
        return;
    };
    if !is_slice_reassignment_stmt(first_stmt, &cond.slice_ident, &cond.rest_ident) {
        return;
    }
    if rest_stmts
        .iter()
        .any(|s| ast_utils::mentions_ident(s, &cond.rest_ident))
    {
        ctx.reject(
            n,
            format!(
                "tail slice `{}` is still used after reassigning `{}`",
                cond.rest_ident, cond.slice_ident
            ),
        );
        return;
    }

    let cut_span = TextRange::new(
        header.body_blk.syntax().text_range().start(),
        first_stmt.text_range().end(),
    );
    if ast_utils::has_comment_outside_in_span(header.body_blk.syntax(), cut_span, &[]) {
        ctx.reject(n, "comments around slice reassignment would be dropped");
        return;
    }

    let new_body = sugg::block_without_first_stmt(header.body_blk.syntax(), first_stmt);
    let else_part = header
        .else_tail
        .as_ref()
        .map_or_else(String::new, |eb| format!(" else {}", eb.text()));
    let repl = format!(
        "{} let Some({}) = {}.{}() {new_body}{else_part}",
        header.kw_prefix,
        cond.elem_pat.syntax().text(),
        cond.recv.text(),
        cond.replacement_method
    );
    let mut holes = vec![cond.elem_pat.syntax().text_range(), cond.recv.text_range()];
    for st in rest_stmts {
        holes.push(st.text_range());
    }
    if let Some(eb) = header.else_tail {
        holes.push(eb.text_range());
    }
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
}

fn match_plain_method_call(
    node: &SyntaxNode,
) -> Option<(SyntaxNode, SyntaxToken, Vec<SyntaxNode>)> {
    let mc = ast::MethodCallExpr::cast(ast_utils::peel_parens(node))?;
    if mc.generic_arg_list().is_some() {
        return None;
    }
    ast_utils::match_method_call(mc.syntax())
}

fn reindented_recv(expr: &SyntaxNode, target_indent: &str, ctx: &RuleCtx<'_>) -> String {
    let inner = ast_utils::peel_parens(expr);
    let reindented = sugg::reindent_node(&inner, target_indent, ctx);
    sugg::recv_text(&inner, &reindented)
}

fn match_option_some_call(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> Option<SyntaxNode> {
    let peeled = ast_utils::peel_blocks_and_parens(expr);
    let (callee, args) = ast_utils::match_call(&peeled)?;
    let [arg] = <[SyntaxNode; 1]>::try_from(args).ok()?;
    let pe = ast::PathExpr::cast(ast_utils::peel_parens(&callee))?;
    let path = pe.path()?;
    is_option_variant_path(path.syntax(), "Some", path.syntax(), ctx).then_some(arg)
}

fn is_option_none_expr(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let peeled = ast_utils::peel_blocks_and_parens(expr);
    let Some(pe) = ast::PathExpr::cast(peeled) else {
        return false;
    };
    let Some(path) = pe.path() else {
        return false;
    };
    is_option_variant_path(path.syntax(), "None", path.syntax(), ctx)
}

fn closure_has_disallowed_modifier(cl: &ast::ClosureExpr, reject_move: bool) -> bool {
    if cl.ret_type().is_some() {
        return true;
    }
    cl.syntax().children_with_tokens().any(|e| {
        matches!(
            e.kind(),
            SyntaxKind::ASYNC_KW
                | SyntaxKind::CONST_KW
                | SyntaxKind::STATIC_KW
                | SyntaxKind::GEN_KW
                | SyntaxKind::FOR_BINDER
                | SyntaxKind::ATTR
        ) || (reject_move && e.kind() == SyntaxKind::MOVE_KW)
    })
}

const VEC_TRY_REMOVE: RuleSpec = RuleSpec {
    id: "vec-try-remove",
    root_kinds: &[SyntaxKind::IF_EXPR, SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["len", "remove"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "then",
            shape: MethodShape::args(1)
                .with_recv(RecvShape::BinExpr)
                .with_arg0(Arg0Shape::ClosureExpr),
        }],
        kind_gates: &[KindGate::IfExpr(green_masks::IF_VEC_TRY_REMOVE)],
        ..DispatchHints::DEFAULT
    },
    check: check_vec_try_remove,
};

struct VecBoundsCheck {
    vec_recv: SyntaxNode,
    idx_expr: SyntaxNode,
    in_bounds_when_true: bool,
}

fn match_len_call_recv(expr: &SyntaxNode) -> Option<SyntaxNode> {
    let (recv, m, args) = match_plain_method_call(expr)?;
    (strip_raw_ident(m.text()) == "len" && args.is_empty()).then_some(recv)
}

fn match_vec_bounds_check(cond: &SyntaxNode) -> Option<VecBoundsCheck> {
    let peeled = ast_utils::peel_parens(cond);
    let bin = ast::BinExpr::cast(peeled)?;
    let op = bin.op_token()?.kind();
    let (lhs, rhs) = (bin.lhs()?.syntax().clone(), bin.rhs()?.syntax().clone());
    match op {
        SyntaxKind::L_ANGLE => {
            let vec_recv = match_len_call_recv(&rhs)?;
            Some(VecBoundsCheck {
                vec_recv,
                idx_expr: lhs,
                in_bounds_when_true: true,
            })
        }
        SyntaxKind::R_ANGLE => {
            let vec_recv = match_len_call_recv(&lhs)?;
            Some(VecBoundsCheck {
                vec_recv,
                idx_expr: rhs,
                in_bounds_when_true: true,
            })
        }
        SyntaxKind::GTEQ => {
            let vec_recv = match_len_call_recv(&rhs)?;
            Some(VecBoundsCheck {
                vec_recv,
                idx_expr: lhs,
                in_bounds_when_true: false,
            })
        }
        SyntaxKind::LTEQ => {
            let vec_recv = match_len_call_recv(&lhs)?;
            Some(VecBoundsCheck {
                vec_recv,
                idx_expr: rhs,
                in_bounds_when_true: false,
            })
        }
        _ => None,
    }
}

fn emit_vec_try_remove_if_matched(
    n: &SyntaxNode,
    bounds: &VecBoundsCheck,
    remove_expr: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
    let remove_peeled = ast_utils::peel_blocks_and_parens(remove_expr);
    let Some((rem_recv, rem_m, rem_args)) = match_plain_method_call(&remove_peeled) else {
        return;
    };
    if strip_raw_ident(rem_m.text()) != "remove" {
        return;
    }
    let [rem_idx] = rem_args.as_slice() else {
        return;
    };
    let rem_idx_peeled = ast_utils::peel_parens(rem_idx);
    let idx_is_valid = if let Some(lit) = parse_int_literal_node(&rem_idx_peeled) {
        if lit.is_negative || !matches!(lit.suffix.as_deref(), None | Some("usize")) {
            ctx.reject(n, "index literal is not a non-negative `usize` literal");
            return;
        }
        true
    } else {
        is_place_expr(&rem_idx_peeled)
    };
    if !idx_is_valid {
        ctx.reject(
            n,
            "index expression is neither a place expression nor a non-negative `usize` literal",
        );
        return;
    }
    if !is_place_expr(&bounds.vec_recv) || !ast_utils::same_tokens(&bounds.vec_recv, &rem_recv) {
        ctx.reject(
            n,
            "receiver in `len()` check does not match pure receiver in `remove(...)`",
        );
        return;
    }
    if !ast_utils::same_tokens(&bounds.idx_expr, rem_idx) {
        ctx.reject(
            n,
            "index in bounds check does not match pure index in `remove(...)`",
        );
        return;
    }
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}.try_remove({})",
        reindented_recv(&rem_recv, target_indent, ctx),
        sugg::reindent_node(rem_idx, target_indent, ctx),
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![rem_recv.text_range(), rem_idx.text_range()]);
}

fn check_vec_try_remove_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(ie) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    let (Some(cond), Some(then_br), Some(ast::ElseBranch::Block(else_br))) =
        (ie.condition(), ie.then_branch(), ie.else_branch())
    else {
        return;
    };
    let Some(bounds) = match_vec_bounds_check(cond.syntax()) else {
        return;
    };
    let (some_branch, none_branch) = if bounds.in_bounds_when_true {
        (then_br.syntax(), else_br.syntax())
    } else {
        (else_br.syntax(), then_br.syntax())
    };
    if !is_option_none_expr(none_branch, ctx) {
        return;
    }
    let Some(some_arg) = match_option_some_call(some_branch, ctx) else {
        return;
    };
    emit_vec_try_remove_if_matched(n, &bounds, &some_arg, ctx);
}

fn check_vec_try_remove_then(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = match_plain_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "then" {
        return;
    }
    let [arg] = args.as_slice() else {
        return;
    };
    let Some(bounds) = match_vec_bounds_check(&recv) else {
        return;
    };
    if !bounds.in_bounds_when_true {
        return;
    }
    let Some(cl) = ast::ClosureExpr::cast(ast_utils::peel_parens(arg)) else {
        return;
    };
    if closure_has_disallowed_modifier(&cl, true) {
        return;
    }
    if cl
        .param_list()
        .is_none_or(|pl| pl.params().next().is_some())
    {
        return;
    }
    let Some(body) = cl.body() else {
        return;
    };
    emit_vec_try_remove_if_matched(n, &bounds, body.syntax(), ctx);
}

fn check_vec_try_remove(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::IF_EXPR => check_vec_try_remove_if(n, ctx),
        SyntaxKind::METHOD_CALL_EXPR => check_vec_try_remove_then(n, ctx),
        _ => {}
    }
}

const SLICE_SPLIT_ONCE: RuleSpec = RuleSpec {
    id: "slice-split-once",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter {
        required_tokens: &[],
        required_all_idents: &["iter"],
        required_any_ident: &["position", "rposition"],
        required_target_kind: None,
    },
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "map",
                shape: MethodShape::args(1)
                    .with_recv(RecvShape::MethodNamed("position"))
                    .with_arg0(Arg0Shape::ClosureExpr),
            },
            MethodDispatch {
                name: "map",
                shape: MethodShape::args(1)
                    .with_recv(RecvShape::MethodNamed("rposition"))
                    .with_arg0(Arg0Shape::ClosureExpr),
            },
        ],
        kind_gates: &[KindGate::IfExpr(green_masks::IF_LET_WITH_ELSE_BLOCK)],
        ..DispatchHints::DEFAULT
    },
    check: check_slice_split_once,
};

struct IterPositionCall {
    slice_recv: SyntaxNode,
    pred_arg: SyntaxNode,
    target_method: &'static str,
}

fn match_iter_position_call(expr: &SyntaxNode) -> Option<IterPositionCall> {
    let (iter_call, pos_m, pos_args) = match_plain_method_call(expr)?;
    let target_method = match strip_raw_ident(pos_m.text()) {
        "position" => "split_once",
        "rposition" => "rsplit_once",
        _ => return None,
    };
    let [pred_arg] = pos_args.as_slice() else {
        return None;
    };
    let (slice_recv, iter_m, iter_args) = match_plain_method_call(&iter_call)?;
    if strip_raw_ident(iter_m.text()) != "iter" || !iter_args.is_empty() {
        return None;
    }
    Some(IterPositionCall {
        slice_recv,
        pred_arg: pred_arg.clone(),
        target_method,
    })
}

fn extract_plain_binding_ident(pat: &ast::Pat) -> Option<String> {
    let ip = ast::IdentPat::cast(ast_utils::peel_pat_parens(pat.syntax()))?;
    if ip.ref_token().is_some()
        || ip.pat().is_some()
        || ip.syntax().children().any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return None;
    }
    let tok = ip.name()?.ident_token()?;
    let ident = strip_raw_ident(tok.text());
    (ident != "_").then(|| ident.to_string())
}

fn match_imm_ref_range_index(expr: &SyntaxNode) -> Option<(SyntaxNode, ast::RangeExpr)> {
    let ref_node = ast_utils::peel_parens(expr);
    if ref_node.kind() != SyntaxKind::REF_EXPR {
        return None;
    }
    if ref_node.children_with_tokens().any(|e| {
        matches!(
            e.kind(),
            SyntaxKind::MUT_KW | SyntaxKind::RAW_KW | SyntaxKind::CONST_KW
        )
    }) {
        return None;
    }
    let ref_expr = ast::RefExpr::cast(ref_node)?;
    let inner = ast_utils::peel_parens(ref_expr.expr()?.syntax());
    let index_expr = ast::IndexExpr::cast(inner)?;
    let base = index_expr.base()?.syntax().clone();
    let range = ast::RangeExpr::cast(ast_utils::peel_parens(index_expr.index()?.syntax()))?;
    Some((base, range))
}

fn is_bare_ident_expr(expr: &SyntaxNode, ident: &str) -> bool {
    let peeled = ast_utils::peel_parens(expr);
    peeled.kind() == SyntaxKind::PATH_EXPR && ast_utils::path_eq_segments(&peeled, &[ident])
}

fn is_usize_one_literal(expr: &SyntaxNode) -> bool {
    parse_int_literal_node(expr).is_some_and(|lit| {
        !lit.is_negative
            && lit.unsigned == Some(1)
            && matches!(lit.suffix.as_deref(), None | Some("usize"))
    })
}

fn is_ident_plus_one(expr: &SyntaxNode, ident: &str) -> bool {
    let Some((lhs, rhs)) = ast_utils::match_bin_op(expr, SyntaxKind::PLUS) else {
        return false;
    };
    (is_bare_ident_expr(&lhs, ident) && is_usize_one_literal(&rhs))
        || (is_usize_one_literal(&lhs) && is_bare_ident_expr(&rhs, ident))
}

fn emit_slice_split_once_if_matched(
    n: &SyntaxNode,
    pos: &IterPositionCall,
    idx_ident: &str,
    tuple_expr: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
    let peeled_tuple = ast_utils::peel_blocks_and_parens(tuple_expr);
    let Some(tuple) = ast::TupleExpr::cast(peeled_tuple) else {
        return;
    };
    let mut fields = tuple.fields();
    let (Some(first), Some(second), None) = (fields.next(), fields.next(), fields.next()) else {
        return;
    };
    let Some((prefix_base, prefix_range)) = match_imm_ref_range_index(first.syntax()) else {
        return;
    };
    let Some((suffix_base, suffix_range)) = match_imm_ref_range_index(second.syntax()) else {
        return;
    };
    if prefix_range.op_kind() != Some(ast::RangeOp::Exclusive)
        || prefix_range.start().is_some()
        || !prefix_range
            .end()
            .is_some_and(|e| is_bare_ident_expr(e.syntax(), idx_ident))
    {
        return;
    }
    if suffix_range.op_kind() != Some(ast::RangeOp::Exclusive)
        || suffix_range.end().is_some()
        || !suffix_range
            .start()
            .is_some_and(|s| is_ident_plus_one(s.syntax(), idx_ident))
    {
        return;
    }
    if ast_utils::mentions_ident(&pos.slice_recv, idx_ident) {
        return;
    }
    if !same_pure_expr(&pos.slice_recv, &prefix_base)
        || !same_pure_expr(&pos.slice_recv, &suffix_base)
    {
        ctx.reject(
            n,
            "slice expressions in `iter().position(..)` and `&s[..i]` / `&s[i + 1..]` do not match the same pure receiver",
        );
        return;
    }
    if pred_captures_receiver_ident(&pos.pred_arg, &pos.slice_recv) {
        ctx.reject(
            n,
            "predicate references the slice receiver, which could rebind or mutate it during iteration",
        );
        return;
    }
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}.{}({})",
        reindented_recv(&pos.slice_recv, target_indent, ctx),
        pos.target_method,
        sugg::reindent_node(&pos.pred_arg, target_indent, ctx),
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![pos.slice_recv.text_range(), pos.pred_arg.text_range()]);
}

fn check_slice_split_once_map(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = match_plain_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "map" {
        return;
    }
    let [arg] = args.as_slice() else {
        return;
    };
    let Some(pos) = match_iter_position_call(&recv) else {
        return;
    };
    let Some(cl) = ast::ClosureExpr::cast(ast_utils::peel_parens(arg)) else {
        return;
    };
    if closure_has_disallowed_modifier(&cl, false) {
        return;
    }
    let Some(pl) = cl.param_list() else {
        return;
    };
    let mut params = pl.params();
    let (Some(only_param), None) = (params.next(), params.next()) else {
        return;
    };
    if only_param.ty().is_some()
        || only_param
            .syntax()
            .children()
            .any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return;
    }
    let Some(pat) = only_param.pat() else {
        return;
    };
    let Some(idx_ident) = extract_plain_binding_ident(&pat) else {
        return;
    };
    let Some(body) = cl.body() else {
        return;
    };
    emit_slice_split_once_if_matched(n, &pos, &idx_ident, body.syntax(), ctx);
}

fn check_slice_split_once_if_let(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(ie) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    let (Some(cond), Some(then_br), Some(ast::ElseBranch::Block(else_br))) =
        (ie.condition(), ie.then_branch(), ie.else_branch())
    else {
        return;
    };
    let Some(le) = ast::LetExpr::cast(ast_utils::peel_parens(cond.syntax())) else {
        return;
    };
    let (Some(pat), Some(scrutinee)) = (le.pat(), le.expr()) else {
        return;
    };
    let Some(pos) = match_iter_position_call(scrutinee.syntax()) else {
        return;
    };
    let Some(tp) = ast::TupleStructPat::cast(ast_utils::peel_pat_parens(pat.syntax())) else {
        return;
    };
    let Some(pat_path) = tp.path() else {
        return;
    };
    if !is_option_variant_path(pat_path.syntax(), "Some", pat_path.syntax(), ctx) {
        return;
    }
    let mut fields = tp.fields();
    let (Some(only_field), None) = (fields.next(), fields.next()) else {
        return;
    };
    let Some(idx_ident) = extract_plain_binding_ident(&only_field) else {
        return;
    };
    if !is_option_none_expr(else_br.syntax(), ctx) {
        return;
    }
    let Some(some_arg) = match_option_some_call(then_br.syntax(), ctx) else {
        return;
    };
    emit_slice_split_once_if_matched(n, &pos, &idx_ident, &some_arg, ctx);
}

fn check_slice_split_once(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::METHOD_CALL_EXPR => check_slice_split_once_map(n, ctx),
        SyntaxKind::IF_EXPR => check_slice_split_once_if_let(n, ctx),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::{EnvTier, FileContext};
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;
    use crate::rule::{Applicability, Confidence};
    use crate::syntax_adapter::{RustEdition, parse_source_file};

    #[test]
    fn rules_declare_declarative_dispatch_hints() {
        for spec in RULES {
            if spec.root_kinds.contains(&SyntaxKind::METHOD_CALL_EXPR) {
                assert!(
                    !spec.dispatch.methods.is_empty(),
                    "`{}` must declare `dispatch.methods`",
                    spec.id
                );
            }
        }
        assert_eq!(
            ITER_REPEAT_N.dispatch.methods,
            &[
                MethodDispatch {
                    name: "take",
                    shape: MethodShape::args(1).with_recv(RecvShape::CallExpr),
                },
                MethodDispatch {
                    name: "map",
                    shape: MethodShape::args(1).with_recv(RecvShape::RangeExpr),
                },
            ]
        );
        assert_eq!(
            VEC_FROM_FN.dispatch.methods,
            &[MethodDispatch {
                name: "collect",
                shape: MethodShape::args(0).with_recv(RecvShape::MethodNamed("map")),
            }]
        );

        for spec in [&VEC_POP_IF, &VEC_DEQUE_POP_IF] {
            assert_eq!(
                spec.dispatch.kind_mask_for(SyntaxKind::IF_EXPR),
                green_masks::IF_CONDITIONAL_POP_OR_TAKE
            );
            assert_eq!(
                spec.dispatch.extra_required_node_kinds(SyntaxKind::IF_EXPR),
                &[SyntaxKind::METHOD_CALL_EXPR]
            );
        }

        assert_eq!(
            BUILD_HASHER_HASH_ONE
                .dispatch
                .kind_mask_for(SyntaxKind::STMT_LIST),
            green_masks::STMT_LIST_BUILD_HASHER_HASH_ONE
        );
        assert_eq!(
            BUILD_HASHER_HASH_ONE
                .dispatch
                .extra_required_node_kinds(SyntaxKind::STMT_LIST),
            &[SyntaxKind::LET_STMT, SyntaxKind::METHOD_CALL_EXPR]
        );

        assert_eq!(
            VEC_TRY_REMOVE.dispatch.methods,
            &[MethodDispatch {
                name: "then",
                shape: MethodShape::args(1)
                    .with_recv(RecvShape::BinExpr)
                    .with_arg0(Arg0Shape::ClosureExpr),
            }]
        );
        assert_eq!(
            VEC_TRY_REMOVE.dispatch.kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_VEC_TRY_REMOVE
        );
        assert_eq!(
            VEC_TRY_REMOVE
                .dispatch
                .extra_required_node_kinds(SyntaxKind::IF_EXPR),
            &[SyntaxKind::BIN_EXPR, SyntaxKind::METHOD_CALL_EXPR]
        );

        assert_eq!(
            SLICE_SPLIT_ONCE.dispatch.methods,
            &[
                MethodDispatch {
                    name: "map",
                    shape: MethodShape::args(1)
                        .with_recv(RecvShape::MethodNamed("position"))
                        .with_arg0(Arg0Shape::ClosureExpr),
                },
                MethodDispatch {
                    name: "map",
                    shape: MethodShape::args(1)
                        .with_recv(RecvShape::MethodNamed("rposition"))
                        .with_arg0(Arg0Shape::ClosureExpr),
                },
            ]
        );
        assert_eq!(
            SLICE_SPLIT_ONCE.dispatch.kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_LET_WITH_ELSE_BLOCK
        );
        assert_eq!(
            SLICE_SPLIT_ONCE
                .dispatch
                .extra_required_node_kinds(SyntaxKind::IF_EXPR),
            &[SyntaxKind::LET_EXPR, SyntaxKind::METHOD_CALL_EXPR]
        );
    }

    #[test]
    fn iter_repeat_n_tracks_collective_unused_imports_and_downgrades_glob() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);

        let single_src = r#"
use std::iter::repeat;

pub fn single(x: u32, n: usize) -> Vec<u32> {
    repeat(x).take(n).collect()
}
"#;
        let single_out = scan_file_default(single_src, &fc, &cat.ast_rules);
        let single_hit = single_out
            .findings
            .iter()
            .find(|f| f.rule_id == "iter-repeat-n")
            .expect("expected single iter-repeat-n hit");
        assert_eq!(
            single_hit.applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(single_hit.confidence, Confidence::Check);
        assert_eq!(single_hit.verified_by, Some(VerifiedBy::Build));
        assert!(
            single_hit
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `repeat` unused")),
            "expected unused-import note: {single_hit:?}"
        );

        let multi_src = r#"
use std::iter::repeat;

pub fn pair(a: u32, b: u32, n: usize) -> (Vec<u32>, Vec<u32>) {
    (repeat(a).take(n).collect(), repeat(b).take(n).collect())
}
"#;
        let multi_out = scan_file_default(multi_src, &fc, &cat.ast_rules);
        let multi_hits: Vec<_> = multi_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "iter-repeat-n")
            .collect();
        assert_eq!(multi_hits.len(), 2, "hits: {multi_hits:?}");
        for hit in &multi_hits {
            assert!(
                hit.check_condition
                    .as_deref()
                    .is_some_and(|c| c.contains("imported `repeat` unused")),
                "expected collective unused-import note: {hit:?}"
            );
        }

        let retained_src = r#"
use std::iter::repeat;

pub fn keep_import(a: u32, n: usize) -> (Vec<u32>, std::iter::Repeat<u32>) {
    (repeat(a).take(n).collect(), repeat(a))
}
"#;
        let retained_out = scan_file_default(retained_src, &fc, &cat.ast_rules);
        let retained_hit = retained_out
            .findings
            .iter()
            .find(|f| f.rule_id == "iter-repeat-n")
            .expect("expected iter-repeat-n hit with retained repeat import");
        assert!(
            !retained_hit
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `repeat` unused")),
            "retained repeat import must not carry unused-import note: {retained_hit:?}"
        );

        let glob_src = r#"
use opaque_prelude::*;

pub fn via_glob(x: u32, n: usize) -> Vec<u32> {
    repeat(x).take(n).collect()
}
"#;
        let glob_out = scan_file_default(glob_src, &fc, &cat.ast_rules);
        let glob_hit = glob_out
            .findings
            .iter()
            .find(|f| f.rule_id == "iter-repeat-n")
            .expect("expected iter-repeat-n hit under glob import");
        assert_eq!(glob_hit.applicability, Some(Applicability::MaybeIncorrect));
        assert_eq!(glob_hit.verified_by, Some(VerifiedBy::Build));
        assert!(
            glob_hit
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("opaque glob import in scope")),
            "expected downgrade_on_unknown note: {glob_hit:?}"
        );
    }

    #[test]
    fn build_hasher_hash_one_covers_typed_let_return_and_tail_forms() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
        let src = r#"
use std::hash::{BuildHasher, Hash, Hasher};

pub fn typed_let<B: BuildHasher>(bh: &B, key: &str) -> u64 {
    let mut h = bh.build_hasher();
    key.hash(&mut h);
    let digest: u64 = h.finish();
    digest
}

pub fn return_no_semi<B: BuildHasher>(bh: &B, key: &str) -> u64 {
    let mut h = bh.build_hasher();
    key.hash(&mut h);
    return h.finish()
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "build-hasher-hash-one")
            .collect();
        assert_eq!(hits.len(), 2, "hits: {hits:?}");
        assert_eq!(
            hits[0].suggested_replacement.as_deref(),
            Some("let digest: u64 = bh.hash_one(&key);")
        );
        assert_eq!(
            hits[1].suggested_replacement.as_deref(),
            Some("return bh.hash_one(&key)")
        );
    }

    #[test]
    fn expr_reads_runtime_binding_fails_closed_past_max_ast_depth() {
        let open = "[".repeat(MAX_AST_DEPTH + 4);
        let close = "]".repeat(MAX_AST_DEPTH + 4);
        let src = format!("fn f() {{ let _ = {open}0u8{close}; }}");
        let parsed = parse_source_file(&src, RustEdition::Edition2024);
        let array = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::ARRAY_EXPR)
            .expect("outer array expr");
        assert!(expr_reads_runtime_binding(&array));
    }

    #[test]
    fn vec_try_remove_and_slice_split_once_respect_msrv_env_tier_and_const() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let src = r#"
pub fn both(v: &mut Vec<i32>, i: usize, s: &[u8]) -> (Option<i32>, Option<(&[u8], &[u8])>) {
    let a = if i < v.len() { Some(v.remove(i)) } else { None };
    let b = s.iter().position(|&x| x == b':').map(|k| (&s[..k], &s[k + 1..]));
    (a, b)
}
"#;

        let fc_100 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let out_100 = scan_file_default(src, &fc_100, &cat.ast_rules);
        assert!(
            !out_100
                .findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "vec-try-remove" | "slice-split-once")),
            "neither 1.101 rule may fire at MSRV 1.100: {:?}",
            out_100.findings
        );

        let mut fc_core =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        fc_core.env_tier = EnvTier::NoStd { alloc: false };
        let out_core = scan_file_default(src, &fc_core, &cat.ast_rules);
        let core_ids: Vec<&str> = out_core
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "vec-try-remove" | "slice-split-once"))
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(
            core_ids,
            vec!["slice-split-once"],
            "#![no_std] without alloc must emit slice-split-once and skip vec-try-remove: {:?}",
            out_core.findings
        );

        let mut fc_alloc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        fc_alloc.env_tier = EnvTier::NoStd { alloc: true };
        let out_alloc = scan_file_default(src, &fc_alloc, &cat.ast_rules);
        let alloc_ids: Vec<&str> = out_alloc
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "vec-try-remove" | "slice-split-once"))
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(
            alloc_ids,
            vec!["vec-try-remove", "slice-split-once"],
            "#![no_std] with alloc must emit both rules: {:?}",
            out_alloc.findings
        );

        let const_src = r#"
pub const fn in_const(v: &mut Vec<i32>, i: usize, s: &[u8]) -> (Option<i32>, Option<(&[u8], &[u8])>) {
    let a = if i < v.len() { Some(v.remove(i)) } else { None };
    let b = (i < v.len()).then(|| v.remove(i));
    let c = s.iter().position(|&x| x == b':').map(|k| (&s[..k], &s[k + 1..]));
    let d = if let Some(k) = s.iter().rposition(|&x| x == b':') {
        Some((&s[..k], &s[k + 1..]))
    } else {
        None
    };
    (a.or(b), c.or(d))
}
"#;
        let fc_101 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let out_const = scan_file_default(const_src, &fc_101, &cat.ast_rules);
        assert!(
            !out_const
                .findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "vec-try-remove" | "slice-split-once")),
            "const fn must suppress both vec-try-remove and slice-split-once: {:?}",
            out_const.findings
        );
    }

    #[test]
    fn vec_try_remove_and_slice_split_once_green_gates_and_guard_boundaries() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let positive_src = r#"
pub fn edge_positives(v: &mut Vec<i32>, i: usize, s: &[u8]) {
    let _ = if (i < v.len()) { Option::Some(v.remove(i)) } else { Option::None };
    let _ = ((v.len() > i)).then(|| { v.remove(i) });
    let _ = s.iter().position(|&b| b == b':').map(|mut k| { (&s[..k], &s[1_usize + k..]) });
    let _ = if let core::option::Option::Some(k) = s.iter().rposition(|&b| b == b':') {
        core::option::Option::Some((&s[..k], &s[k + 1..]))
    } else {
        core::option::Option::None
    };
}
"#;
        let out_pos = scan_file_default(positive_src, &fc, &cat.ast_rules);
        let pos_hits: Vec<(&str, Option<&str>)> = out_pos
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "vec-try-remove" | "slice-split-once"))
            .map(|f| (f.rule_id.as_str(), f.suggested_replacement.as_deref()))
            .collect();
        assert_eq!(
            pos_hits,
            vec![
                ("vec-try-remove", Some("v.try_remove(i)")),
                ("vec-try-remove", Some("v.try_remove(i)")),
                ("slice-split-once", Some("s.split_once(|&b| b == b':')")),
                ("slice-split-once", Some("s.rsplit_once(|&b| b == b':')")),
            ],
            "unexpected positive edge findings: {out_pos:?}"
        );

        let negative_src = r#"
pub fn edge_negatives(v: &mut Vec<i32>, i: usize, s: &mut [u8], end: usize) {
    let _ = if i < v.len::<()>() { Some(v.remove(i)) } else { None };
    let _ = if i < v.len() { Some(v.remove::<()>(i)) } else { None };
    let _ = (i < v.len()).then::<i32>(|| v.remove(i));
    let _ = (i < v.len()).then(|x| v.remove(i));
    let _ = (i < v.len()).then(move || v.remove(i));
    let _ = (i < v.len()).then(const || v.remove(i));
    let _ = (i >= v.len()).then(|| v.remove(i));
    let _ = if 0u32 < v.len() { Some(v.remove(0u32)) } else { None };
    let _ = s.iter::<()>().position(|&b| b == b':').map(|k| (&s[..k], &s[k + 1..]));
    let _ = s.iter().position::<_>(|&b| b == b':').map(|k| (&s[..k], &s[k + 1..]));
    let _ = s.iter().position(|&b| b == b':').map::<_, _>(|k| (&s[..k], &s[k + 1..]));
    let _ = s.iter().position(|&b| b == b':').map(|k| (&mut s[..k], &mut s[k + 1..]));
    let _ = s.iter().position(|&b| b == b':').map(|k| (&raw const s[..k], &s[k + 1..]));
    let _ = s.iter().position(|&b| b == b':').map(|k| (&s[..k], &s[k + 1u32..]));
    let _ = s.iter().position(|&b| b == b':').map(|k| (&s[1..k], &s[k + 1..]));
    let _ = s.iter().position(|&b| b == b':').map(|k| (&s[..k], &s[k + 1..end]));
    let _ = s.iter().position(|&b| b == b':').map(|k: usize| (&s[..k], &s[k + 1..]));
    let _ = s.iter().position(|&b| b == b':').map(async |k| (&s[..k], &s[k + 1..]));
    let _ = s.into_iter().position(|&b| b == b':').map(|k| (&s[..k], &s[k + 1..]));
    let _ = if let Some(ref k) = s.iter().position(|&b| b == b':') {
        Some((&s[..k], &s[k + 1..]))
    } else {
        None
    };
}
"#;
        let out_neg = scan_file_default(negative_src, &fc, &cat.ast_rules);
        let neg_hits: Vec<_> = out_neg
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "vec-try-remove" | "slice-split-once"))
            .collect();
        assert!(
            neg_hits.is_empty(),
            "guarded negative edge cases must not match: {neg_hits:#?}"
        );
    }

    #[test]
    fn vec_try_remove_reindents_multiline_index_and_rejects_commaless_match_arms() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let multiline_src = concat!(
            "pub struct State { pub idx: usize }\n",
            "pub fn multiline_idx(v: &mut Vec<i32>, state: &State) -> Option<i32> {\n",
            "    if state.idx < v.len() {\n",
            "        Some(v.remove(\n",
            "            state\n",
            "                .idx,\n",
            "        ))\n",
            "    } else {\n",
            "        None\n",
            "    }\n",
            "}\n",
        );
        let out = scan_file_default(multiline_src, &fc, &cat.ast_rules);
        let hit = out
            .findings
            .iter()
            .find(|f| f.rule_id == "vec-try-remove")
            .expect("expected vec-try-remove finding");
        assert_eq!(
            hit.suggested_replacement.as_deref(),
            Some("v.try_remove(state\n        .idx)"),
            "multiline index must be reindented relative to target `if` line"
        );

        let match_src = concat!(
            "pub fn f(flag: bool, v: &mut Vec<i32>, i: usize, s: &[u8]) -> (Option<i32>, Option<(&[u8], &[u8])>) {\n",
            "    let a = match flag {\n",
            "        true => if i < v.len() { Some(v.remove(i)) } else { None }\n",
            "        false => None,\n",
            "    };\n",
            "    let b = match flag {\n",
            "        true => if let Some(k) = s.iter().position(|&b| b == b':') { Some((&s[..k], &s[k + 1..])) } else { None }\n",
            "        false => None,\n",
            "    };\n",
            "    (a, b)\n",
            "}\n",
        );
        let (parsed, sum) = crate::syntax_adapter::parse_source_file_with_summary(
            match_src,
            RustEdition::Edition2024,
            false,
            crate::rules::filter_ident_table(),
        );
        let li = crate::syntax_adapter::LineIndex::new(match_src);
        for (rule_id, line_no) in [("vec-try-remove", 3usize), ("slice-split-once", 7usize)] {
            let rule = cat
                .ast_rules
                .iter()
                .find(|r| r.id() == rule_id)
                .expect("rule exists");
            let line_range = li
                .line_content_range(match_src, line_no)
                .expect("line range");
            let trace = crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
                root: &parsed.root,
                bom: crate::syntax_adapter::Utf8BomText::new(match_src),
                raw_text: match_src,
                line_index: &li,
                line_range: Some(&line_range),
                fenced_doc_spans: &sum.fenced_doc_spans,
                file_ctx: &fc,
                rule,
                parent_loader: &(),
            });
            assert!(
                trace.rejects.iter().any(|(_, msg)| {
                    msg == "cannot replace a comma-less non-final `match` arm with a bare expression"
                }),
                "expected commaless match arm reject for `{rule_id}`: {:?}",
                trace.rejects
            );
        }
    }

    #[test]
    fn const_fn_why_rejects_only_matching_vec_try_remove_and_slice_split_once() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);
        let src = concat!(
            "pub const fn f(a: usize, b: usize, v: &mut Vec<i32>, i: usize, s: &[u8]) -> (usize, Option<i32>, Option<(&[u8], &[u8])>) {\n",
            "    let unrelated = if a < b { 1 } else { 2 };\n",
            "    let matched_vec = if i < v.len() { Some(v.remove(i)) } else { None };\n",
            "    let matched_slice = if let Some(k) = s.iter().position(|&x| x == b':') { Some((&s[..k], &s[k + 1..])) } else { None };\n",
            "    (unrelated, matched_vec, matched_slice)\n",
            "}\n",
        );
        let (parsed, sum) = crate::syntax_adapter::parse_source_file_with_summary(
            src,
            RustEdition::Edition2024,
            false,
            crate::rules::filter_ident_table(),
        );
        let li = crate::syntax_adapter::LineIndex::new(src);
        let trace_line = |rule_id: &str, line_no: usize| {
            let rule = cat
                .ast_rules
                .iter()
                .find(|r| r.id() == rule_id)
                .expect("rule exists");
            let line_range = li.line_content_range(src, line_no).expect("line range");
            crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
                root: &parsed.root,
                bom: crate::syntax_adapter::Utf8BomText::new(src),
                raw_text: src,
                line_index: &li,
                line_range: Some(&line_range),
                fenced_doc_spans: &sum.fenced_doc_spans,
                file_ctx: &fc,
                rule,
                parent_loader: &(),
            })
        };

        for rule_id in ["vec-try-remove", "slice-split-once"] {
            let unrelated_trace = trace_line(rule_id, 2);
            assert!(
                unrelated_trace.rejects.is_empty(),
                "unrelated `if` in `const fn` must emit zero rejections for `{rule_id}`: {:?}",
                unrelated_trace.rejects
            );
        }

        let vec_const_trace = trace_line("vec-try-remove", 3);
        assert!(
            vec_const_trace
                .rejects
                .iter()
                .any(|(_, msg)| msg == "rule replacement is not allowed in `const` context"),
            "matching `vec-try-remove` in `const fn` must hit central const reject: {:?}",
            vec_const_trace.rejects
        );

        let slice_const_trace = trace_line("slice-split-once", 4);
        assert!(
            slice_const_trace
                .rejects
                .iter()
                .any(|(_, msg)| msg == "rule replacement is not allowed in `const` context"),
            "matching `slice-split-once` in `const fn` must hit central const reject: {:?}",
            slice_const_trace.rejects
        );
    }

    #[test]
    fn vec_try_remove_rejects_negative_float_literal_and_reindents_multiline_receivers() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let neg_float_src = concat!(
            "pub fn float_idx(v: &mut Vec<i32>) -> Option<i32> {\n",
            "    if -1.0 < v.len() { Some(v.remove(-1.0)) } else { None }\n",
            "}\n",
        );
        let neg_out = scan_file_default(neg_float_src, &fc, &cat.ast_rules);
        assert!(
            !neg_out
                .findings
                .iter()
                .any(|f| f.rule_id == "vec-try-remove"),
            "negative float literal `-1.0` must not match vec-try-remove: {:?}",
            neg_out.findings
        );

        let multiline_recv_src = concat!(
            "pub struct State<'a> { pub items: Vec<i32>, pub ptr: &'a mut Vec<i32>, pub idx: usize }\n",
            "pub fn multiline_recvs(state: &mut State<'_>) -> (Option<i32>, Option<i32>) {\n",
            "    let a = if state.idx < state.items.len() {\n",
            "        Some(\n",
            "            state\n",
            "                .items\n",
            "                .remove(\n",
            "                    state\n",
            "                        .idx,\n",
            "                ),\n",
            "        )\n",
            "    } else {\n",
            "        None\n",
            "    };\n",
            "    let b = if state.idx < (*state.ptr).len() {\n",
            "        Some(\n",
            "            (*state\n",
            "                .ptr)\n",
            "                .remove(state.idx),\n",
            "        )\n",
            "    } else {\n",
            "        None\n",
            "    };\n",
            "    (a, b)\n",
            "}\n",
        );
        let out = scan_file_default(multiline_recv_src, &fc, &cat.ast_rules);
        let repls: Vec<Option<&str>> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "vec-try-remove")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            repls,
            vec![
                Some("state\n        .items.try_remove(state\n        .idx)"),
                Some("(*state\n        .ptr).try_remove(state.idx)"),
            ],
            "multiline receivers and deref precedence must reindent symmetrically: {:?}",
            out.findings
        );
    }

    #[test]
    fn slice_split_once_guards_predicate_receiver_capture_and_matches_parenthesized_pats() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let parens_src = concat!(
            "pub fn paren_pats(s: &[u8]) -> [Option<(&[u8], &[u8])>; 4] {\n",
            "    let a = if let (Some(i)) = s.iter().position(|&b| b == b':') {\n",
            "        Some((&s[..i], &s[i + 1..]))\n",
            "    } else {\n",
            "        None\n",
            "    };\n",
            "    let b = if let Some((i)) = s.iter().rposition(|&b| b == b'/') {\n",
            "        Some((&s[..i], &s[i + 1..]))\n",
            "    } else {\n",
            "        None\n",
            "    };\n",
            "    let c = s.iter().position(|&b| b == b'=').map(|(i)| (&s[..i], &s[i + 1..]));\n",
            "    let d = s.iter().position(|&s| s == b';').map(|i| (&s[..i], &s[i + 1..]));\n",
            "    [a, b, c, d]\n",
            "}\n",
        );
        let parens_out = scan_file_default(parens_src, &fc, &cat.ast_rules);
        let paren_repls: Vec<Option<&str>> = parens_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "slice-split-once")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            paren_repls,
            vec![
                Some("s.split_once(|&b| b == b':')"),
                Some("s.rsplit_once(|&b| b == b'/')"),
                Some("s.split_once(|&b| b == b'=')"),
                Some("s.split_once(|&s| s == b';')"),
            ],
            "parenthesized patterns and shadowed closure params must match: {:?}",
            parens_out.findings
        );

        let capture_src = concat!(
            "pub struct Holder<'a> { pub s: &'a [u8] }\n",
            "pub fn mutating_preds<'a>(mut s: &'a [u8], other: &'a [u8]) -> [Option<(&'a [u8], &'a [u8])>; 4] {\n",
            "    let a = s.iter().position(|&b| { if b == b'!' { s = other; } b == b':' }).map(|i| (&s[..i], &s[i + 1..]));\n",
            "    let b = if let Some(i) = s.iter().position(|&b| { if b == b'!' { s = other; } b == b':' }) { Some((&s[..i], &s[i + 1..])) } else { None };\n",
            "    let mut st = Holder { s };\n",
            "    let c = st.s.iter().position(|&b| { if b == b'!' { st.s = other; } b == b':' }).map(|i| (&st.s[..i], &st.s[i + 1..]));\n",
            "    let d = if let Some(i) = st.s.iter().position(|&b| { if b == b'!' { st.s = other; } b == b':' }) { Some((&st.s[..i], &st.s[i + 1..])) } else { None };\n",
            "    [a, b, c, d]\n",
            "}\n",
        );
        let cap_out = scan_file_default(capture_src, &fc, &cat.ast_rules);
        assert!(
            !cap_out
                .findings
                .iter()
                .any(|f| f.rule_id == "slice-split-once"),
            "predicates capturing or reassigning slice receiver must not match: {:?}",
            cap_out.findings
        );

        let (parsed, sum) = crate::syntax_adapter::parse_source_file_with_summary(
            capture_src,
            RustEdition::Edition2024,
            false,
            crate::rules::filter_ident_table(),
        );
        let li = crate::syntax_adapter::LineIndex::new(capture_src);
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "slice-split-once")
            .expect("slice-split-once rule exists");
        for line_no in [3usize, 4, 6, 7] {
            let line_range = li
                .line_content_range(capture_src, line_no)
                .expect("line range");
            let trace = crate::engine::trace_rule_rejects_on_line(&crate::engine::LineTraceInput {
                root: &parsed.root,
                bom: crate::syntax_adapter::Utf8BomText::new(capture_src),
                raw_text: capture_src,
                line_index: &li,
                line_range: Some(&line_range),
                fenced_doc_spans: &sum.fenced_doc_spans,
                file_ctx: &fc,
                rule,
                parent_loader: &(),
            });
            assert!(
                trace.rejects.iter().any(|(_, msg)| {
                    msg == "predicate references the slice receiver, which could rebind or mutate it during iteration"
                }),
                "line {line_no} must report receiver-capture rejection: {:?}",
                trace.rejects
            );
        }
    }

    #[test]
    fn self_receiver_capture_suppresses_slice_split_once_and_vec_pop_if() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let src = r#"
pub struct SliceHolder<'a> {
    pub s: &'a [u8],
}

impl<'a> SliceHolder<'a> {
    pub fn split_mutating_self(&mut self, other: &'a [u8]) -> Option<(&[u8], &[u8])> {
        self.s
            .iter()
            .position(|&b| {
                if b == b'!' {
                    self.s = other;
                }
                b == b':'
            })
            .map(|i| (&self.s[..i], &self.s[i + 1..]))
    }
}

pub struct VecHolder {
    pub v: Vec<i32>,
    pub ready: bool,
}

impl VecHolder {
    fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn pop_if_ready(&mut self) -> Option<i32> {
        if self.v.last().is_some_and(|x| self.is_ready() && *x > 0) {
            self.v.pop()
        } else {
            None
        }
    }
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(
            !out.findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "slice-split-once" | "vec-pop-if")),
            "predicates capturing `self` must suppress `slice-split-once` and `vec-pop-if`: {:?}",
            out.findings
        );
    }

    #[test]
    fn uppercase_and_qualified_receiver_captures_and_non_usize_keys_and_shadowed_core_option_rejected()
     {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let src = r#"
#[allow(non_snake_case)]
pub fn split_upper<'a>(mut S: &'a [u8], other: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    S.iter()
        .position(|&b| {
            if b == b'!' {
                S = other;
            }
            b == b':'
        })
        .map(|i| (&S[..i], &S[i + 1..]))
}

#[allow(non_snake_case)]
pub fn pop_upper(V: &mut Vec<i32>) -> Option<i32> {
    if V.last().is_some_and(|x| V.len() > 1 && *x > 0) {
        V.pop()
    } else {
        None
    }
}

pub fn pop_else_if_ref_dispatch(flag: bool, v: &mut Vec<String>) -> Option<String> {
    if flag {
        None
    } else if v.last().is_some_and(|s| s.is_empty()) {
        v.pop()
    } else {
        None
    }
}

pub struct CustomKeyMap;
impl CustomKeyMap {
    pub fn len(&self) -> u32 { 10 }
    pub fn remove(&mut self, _: u32) -> i32 { 0 }
}

pub struct TupleKeyMap;
impl TupleKeyMap {
    pub fn len(&self) -> (u8, u8) { (1, 1) }
    pub fn remove(&mut self, _: (u8, u8)) -> i32 { 0 }
}

pub fn non_usize_index_exprs(m: &mut CustomKeyMap, t: &mut TupleKeyMap) -> (Option<i32>, Option<i32>) {
    let a = if !0u32 < m.len() { Some(m.remove(!0u32)) } else { None };
    let b = if (0, 0) < t.len() { Some(t.remove((0, 0))) } else { None };
    (a, b)
}

mod shadowed_core {
    mod core {
        pub mod option {
            pub enum Option<T> {
                Some(T),
                None,
            }
        }
    }

    pub fn vec_shadowed_core(v: &mut Vec<i32>, i: usize) -> core::option::Option<i32> {
        if i < v.len() {
            core::option::Option::Some(v.remove(i))
        } else {
            core::option::Option::None
        }
    }

    pub fn slice_shadowed_core(s: &[u8]) -> core::option::Option<(&[u8], &[u8])> {
        if let Some(i) = s.iter().position(|&b| b == b':') {
            core::option::Option::Some((&s[..i], &s[i + 1..]))
        } else {
            core::option::Option::None
        }
    }
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(
            !out.findings.iter().any(|f| matches!(
                f.rule_id.as_str(),
                "slice-split-once" | "vec-pop-if" | "vec-try-remove"
            )),
            "expected 0 findings for uppercase capture, else-if ref dispatch, non-usize keys, and shadowed core::option::Option: {:?}",
            out.findings
        );
    }
}
