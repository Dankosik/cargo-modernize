//! Memory, pointer, cell, synchronization, and `core::ffi` modernization rules.

use crate::engine::subtree_has_escaping_control_flow;
use crate::inventory::RustMinorVersion;
use crate::preds::{Tri, is_place_expr, is_pure_value_expr, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, parse_snippet,
    strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] = &[
    ARC_UNWRAP_OR_CLONE,
    CELL_UPDATE,
    LOCAL_KEY_CELL_UPDATE,
    LOCAL_KEY_CELL_METHODS,
    BOX_INTO_NON_NULL,
    NON_NULL_FROM_REF,
    PTR_ADDR_EQ,
    SIZE_OF_PRELUDE,
    CORE_FFI_C_TYPES,
    DROP_GUARD,
    RAW_REF_OP,
    OFFSET_OF_MACRO,
];

// ============================================================================
// 10. `arc-unwrap-or-clone` (1.76::lib::arc_unwrap_or_clone, C1)
// ============================================================================

pub(crate) const ARC_UNWRAP_OR_CLONE: RuleSpec = RuleSpec {
    id: "arc-unwrap-or-clone",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_unwrap", "unwrap_or_else", "clone"]),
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
        .emit(n.text_range(), Some(repl))
        .preserved_holes(vec![c_args[0].text_range()]);
    if res != Tri::Yes {
        eb = eb
            .downgrade_to_check("verify `Arc` / `Rc` resolves to standard library type")
            .verified_by(VerifiedBy::Build);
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
        ctx.emit(n.text_range(), Some(repl))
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
            ctx.emit(n.text_range(), Some(repl))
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
        ctx.emit(n.text_range(), Some(repl))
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
    check: check_box_into_non_null,
};

fn check_box_into_non_null(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    // Pattern A: `NonNull::new_unchecked(Box::into_raw(b))`
    if let Some((callee, args)) = ast_utils::match_call(n)
        && args.len() == 1
        && let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
        && let Some(path) = pe.path()
        && let Some(qual) = path.qualifier()
        && let Some(seg) = path
            .segment()
            .and_then(|s| s.name_ref())
            .and_then(|nr| nr.ident_token())
    {
        let seg_name = strip_raw_ident(seg.text());
        if seg_name == "new_unchecked" {
            let nn_res =
                ctx.resolves_to(qual.syntax(), &["core::ptr::NonNull", "std::ptr::NonNull"]);
            if nn_res != Tri::No
                && let Some((box_callee, box_args)) = ast_utils::match_call(&args[0])
                && box_args.len() == 1
                && let Some(bpe) = ast::PathExpr::cast(ast_utils::peel_parens(&box_callee))
                && let Some(bpath) = bpe.path()
                && let Some(bqual) = bpath.qualifier()
                && bpath
                    .segment()
                    .and_then(|s| s.name_ref())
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
                        .emit(n.text_range(), Some(repl))
                        .preserved_holes(vec![box_args[0].text_range()]);
                    if nn_res != Tri::Yes || box_res != Tri::Yes {
                        eb = eb
                            .downgrade_to_check(
                                "verify `NonNull` and `Box` resolve to standard library types",
                            )
                            .verified_by(VerifiedBy::Build);
                    }
                    let _ = eb;
                    return;
                }
            }
        }
        // Pattern B: `Box::from_raw(p.as_ptr())` (C3: receiver `p` must be `NonNull<T>`!)
        if seg_name == "from_raw"
            && ctx.resolves_to(qual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]) != Tri::No
            && let Some((p_recv, pm, p_args)) = ast_utils::match_method_call(&args[0])
            && strip_raw_ident(pm.text()) == "as_ptr"
            && p_args.is_empty()
        {
            let repl = format!("{}::from_non_null({})", qual.syntax().text(), p_recv.text());
            ctx.emit(n.text_range(), Some(repl))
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
        && path
            .segment()
            .and_then(|s| s.name_ref())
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
            && bpath
                .segment()
                .and_then(|s| s.name_ref())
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
                    .emit(n.text_range(), Some(repl))
                    .preserved_holes(vec![box_args[0].text_range()]);
                if nn_res != Tri::Yes || box_res != Tri::Yes {
                    eb = eb
                        .downgrade_to_check(
                            "verify `NonNull` and `Box` resolve to standard library types",
                        )
                        .verified_by(VerifiedBy::Build);
                }
                let _ = eb;
            }
        }
    }
}

// ============================================================================
// 18. `non-null-from-ref` (1.89::lib::non_null_from_ref, C1)
// ============================================================================

pub(crate) const NON_NULL_FROM_REF: RuleSpec = RuleSpec {
    id: "non-null-from-ref",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["NonNull", "from"]),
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
        .emit(n.text_range(), Some(repl))
        .preserved_holes(vec![args[0].text_range()]);
    if res != Tri::Yes {
        eb = eb
            .downgrade_to_check("verify `NonNull` resolves to `core::ptr::NonNull`")
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

// ============================================================================
// 22. `ptr-addr-eq` (1.76::lib::ptr_addr_eq, C3)
// ============================================================================

pub(crate) const PTR_ADDR_EQ: RuleSpec = RuleSpec {
    id: "ptr-addr-eq",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::tokens(&[SyntaxKind::AS_KW, SyntaxKind::EQ2]),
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
        let repl = format!("{qual}({}, {})", a.text(), b.text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![a.text_range(), b.text_range()]);
    }
}

// ============================================================================
// 24. `size-of-prelude` (1.80::lib::size_of_prelude, C1, `default = "off"`)
// ============================================================================

pub(crate) const SIZE_OF_PRELUDE: RuleSpec = RuleSpec {
    id: "size-of-prelude",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&["size_of", "size_of_val", "align_of", "align_of_val"]),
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
    if ctx.is_unshadowed_prelude(fn_name, n) != Tri::Yes {
        return;
    }
    let call_text = n.text().to_string();
    let prefix = format!("{}::", qual.syntax().text());
    if let Some(stripped) = call_text.strip_prefix(&prefix) {
        ctx.emit(n.text_range(), Some(stripped.to_string()));
    }
}

// ============================================================================
// 3. `core-ffi-c-types` (1.64::lib::core_ffi_c, C1)
// ============================================================================

pub(crate) const CORE_FFI_C_TYPES: RuleSpec = RuleSpec {
    id: "core-ffi-c-types",
    root_kinds: &[SyntaxKind::USE_TREE, SyntaxKind::PATH],
    filter: DetectorFilter::all_idents(&["std", "os", "raw"]),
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
    let match_prefix = |p: &ast::Path| -> Option<(TextRange, Option<String>)> {
        let (_leading, segs) = extract_path_segments(p.syntax())?;
        match segs.as_slice() {
            [a, b, c] if a == "std" && b == "os" && c == "raw" => {
                Some((p.syntax().text_range(), None))
            }
            [a, b, c, item] if a == "std" && b == "os" && c == "raw" => {
                Some((p.qualifier()?.syntax().text_range(), Some(item.clone())))
            }
            _ => None,
        }
    };

    if let Some(path) = ast::Path::cast(n.clone()) {
        if n.ancestors().any(|a| a.kind() == SyntaxKind::USE_TREE) {
            return;
        }
        if let Some((qual_range, Some(item))) = match_prefix(&path)
            && C_FFI_TYPE_NAMES.contains(&item.as_str())
        {
            ctx.emit(qual_range, Some(ffi_prefix))
                .replacement_kind(ReplacementKind::Path);
        }
        return;
    }

    let Some(ut) = ast::UseTree::cast(n.clone()) else {
        return;
    };
    let Some(path) = ut.path() else { return };
    let Some((prefix_range, leaf_opt)) = match_prefix(&path) else {
        return;
    };

    if let Some(leaf) = leaf_opt {
        if ut.use_tree_list().is_none()
            && ut.star_token().is_none()
            && C_FFI_TYPE_NAMES.contains(&leaf.as_str())
        {
            ctx.emit(prefix_range, Some(ffi_prefix))
                .replacement_kind(ReplacementKind::Path);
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
            ctx.emit(prefix_range, Some(ffi_prefix))
                .replacement_kind(ReplacementKind::Path);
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
    check: check_drop_guard,
};

fn check_drop_guard(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.file_ctx.has_dependency("scopeguard") {
        return;
    }
    let matched = if let Some((callee, args)) = ast_utils::match_call(n) {
        args.len() == 2
            && ctx.resolves_to(&ast_utils::peel_parens(&callee), &["scopeguard::guard"]) == Tri::Yes
    } else if let Some(mc) = ast::MacroCall::cast(n.clone())
        && let Some(path) = mc.path()
    {
        ctx.resolves_to(path.syntax(), &["scopeguard::defer"]) == Tri::Yes
    } else {
        false
    };
    if matched {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
    }
}

// ============================================================================
// 28. `raw-ref-op` (1.82::lang::raw_ref_op, C1)
// ============================================================================

pub(crate) const RAW_REF_OP: RuleSpec = RuleSpec {
    id: "raw-ref-op",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["addr_of", "addr_of_mut"]),
    check: check_raw_ref_op,
};

fn macro_tt_interior(mc: &ast::MacroCall) -> Option<String> {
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
        SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::FIELD_EXPR | SyntaxKind::INDEX_EXPR => {
            p.first_child().as_ref() == Some(&macro_expr)
        }
        SyntaxKind::TRY_EXPR | SyntaxKind::AWAIT_EXPR => true,
        SyntaxKind::CALL_EXPR => p.first_child().as_ref() == Some(&macro_expr),
        _ => false,
    });

    let repl = if needs_outer_parens {
        format!("({op} {rendered_operand})")
    } else {
        format!("{op} {rendered_operand}")
    };
    ctx.emit(ast_utils::non_attr_range(&macro_expr), Some(repl));
}

// ============================================================================
// 29. `local-key-cell-methods` (1.73::lib::local_key_cell_methods, C3)
// ============================================================================

pub(crate) const LOCAL_KEY_CELL_METHODS: RuleSpec = RuleSpec {
    id: "local-key-cell-methods",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["with"]),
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
    let Some((param, body_raw)) = ast_utils::match_closure_1(&args[0]) else {
        return;
    };
    let (body, had_semi) = peel_closure_stmt_body(&body_raw);
    let Some((c_recv, cm, c_args)) = ast_utils::match_method_call(&body) else {
        return;
    };
    let cm_name = strip_raw_ident(cm.text());
    let target_indent = ctx.line_indent(n);

    // Cell direct shortcuts: `c.get()`, `c.take()`, `c.set(v)`, `c.replace(v)`
    if ast_utils::path_eq_segments(&c_recv, &[&param]) {
        let repl_opt = match (cm_name, c_args.len()) {
            ("get" | "take", 0) => Some((
                format!("{}.{cm_name}()", sugg::recv(&recv)),
                vec![recv.text_range()],
            )),
            ("set" | "replace", 1)
                if !ast_utils::mentions_ident(&c_args[0], &param)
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
            ctx.emit(n.text_range(), Some(final_repl))
                .verified_by(VerifiedBy::Build)
                .preserved_holes(holes);
        }
        return;
    }

    // RefCell borrow shortcuts: `KEY.with(|s| s.borrow().foo(...))` / `s.borrow_mut().foo(...)`
    if !matches!(cm_name, "map" | "map_split" | "filter_map" | "leak")
        && let Some((cell_var, bm, b_args)) = ast_utils::match_method_call(&c_recv)
        && b_args.is_empty()
        && ast_utils::path_eq_segments(&cell_var, &[&param])
        && !c_args.iter().any(|a| ast_utils::mentions_ident(a, &param))
    {
        let target = match strip_raw_ident(bm.text()) {
            "borrow" => "with_borrow",
            "borrow_mut" => "with_borrow_mut",
            _ => return,
        };
        let b_start = usize::from(body.text_range().start());
        let recv_end = usize::from(c_recv.text_range().end()) - b_start;
        let body_text = body.text().to_string();
        let Some(suffix) = body_text.get(recv_end..) else {
            return;
        };
        let closure_body = if had_semi {
            format!("{{ {param}{suffix}; }}")
        } else {
            format!("{param}{suffix}")
        };
        let repl = format!("{}.{target}(|{param}| {closure_body})", sugg::recv(&recv));
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), body.text_range()]);
    }
}

// ============================================================================
// 30. `offset-of-macro` (1.77::lib::offset_of, C1 advisory for `memoffset`)
// ============================================================================

pub(crate) const OFFSET_OF_MACRO: RuleSpec = RuleSpec {
    id: "offset-of-macro",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["offset_of"]),
    check: check_offset_of_macro,
};

fn check_offset_of_macro(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.file_ctx.has_dependency("memoffset") {
        return;
    }
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    if ctx.resolves_to(path.syntax(), &["memoffset::offset_of"]) != Tri::Yes {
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
    ctx.emit(ast_utils::non_attr_range(n), None)
        .verified_by(VerifiedBy::Build);
}
