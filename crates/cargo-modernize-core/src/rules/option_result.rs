//! `Option` and `Result` combinator modernization rules.

use super::{DispatchHints, KindGreenGate};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{Tri, extract_binding_ident_str, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::rules::{
    DetectorFilter, RuleCtx, RuleSpec, adapt_ref_pred_for_mut_ref, is_result_variant_path,
    pat_introduces_ident,
};
use crate::scope::extract_path_segments;
use crate::sugg;
use crate::syntax_adapter::ast::HasName;
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{AstNode, SyntaxKind, SyntaxNode, ast, ast_utils, strip_raw_ident};

pub(crate) const RULES: &[RuleSpec] = &[
    RESULT_FLATTEN,
    MAP_OR_DEFAULT,
    OPTION_TAKE_IF,
    OPTION_IS_NONE_OR,
    OPTION_IS_SOME_AND,
    OPTION_GET_OR_INSERT_DEFAULT,
    OPTION_AS_SLICE,
    RESULT_OPTION_INSPECT,
    OPTION_UNZIP,
];

// ============================================================================
// 6. `result-flatten` (1.89::lib::result_flattening, C3)
// ============================================================================

pub(crate) const RESULT_FLATTEN: RuleSpec = RuleSpec {
    id: "result-flatten",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::any_ident(&["and_then", "Err"]),
    dispatch: DispatchHints {
        method_names: &["and_then"],
        ..DispatchHints::DEFAULT
    },
    check: check_result_flatten,
};

fn extract_result_tuple_pat_ident(
    pat: &SyntaxNode,
    variant: &str,
    ctx: &RuleCtx<'_>,
) -> Option<String> {
    let stripped = ast_utils::peel_parens(pat);
    let tp = ast::TupleStructPat::cast(stripped)?;
    let path = tp.path()?;
    if !is_result_variant_path(path.syntax(), variant, ctx) {
        return None;
    }
    let mut fields = tp.fields();
    let only = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let ast::Pat::IdentPat(ip) = only else {
        return None;
    };
    if ip.ref_token().is_some() || ip.mut_token().is_some() || ip.pat().is_some() {
        return None;
    }
    let name = ip.name()?.ident_token()?;
    let ident = strip_raw_ident(name.text());
    if ident == "_" {
        return None;
    }
    Some(ident.to_string())
}

fn check_result_flatten(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if n.kind() == SyntaxKind::MATCH_EXPR {
        let Some(me) = ast::MatchExpr::cast(n.clone()) else {
            return;
        };
        let Some(scrutinee) = me.expr() else {
            return;
        };
        let Some(arms) = ast_utils::unguarded_match_arms(n) else {
            return;
        };
        if arms.len() != 2 {
            return;
        }
        let mut saw_ok = false;
        let mut saw_err = false;
        for (pat, body) in &arms {
            let body_inner = ast_utils::peel_blocks_and_parens(body);
            if let Some(ok_var) = extract_result_tuple_pat_ident(pat, "Ok", ctx)
                && ast_utils::path_eq_segments(&body_inner, &[&ok_var])
            {
                saw_ok = true;
            } else if let Some(err_var) = extract_result_tuple_pat_ident(pat, "Err", ctx)
                && let Some((callee, c_args)) = ast_utils::match_call(&body_inner)
                && c_args.len() == 1
                && is_result_variant_path(&callee, "Err", ctx)
                && ast_utils::path_eq_segments(&ast_utils::peel_parens(&c_args[0]), &[&err_var])
            {
                saw_err = true;
            } else {
                return;
            }
        }
        if !saw_ok || !saw_err {
            return;
        }
        let repl = format!("{}.flatten()", sugg::recv(scrutinee.syntax()));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![scrutinee.syntax().text_range()]);
        return;
    }

    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "and_then" || args.len() != 1 {
        return;
    }
    let arg = ast_utils::peel_parens(&args[0]);
    let is_identity_closure = ast_utils::match_closure_1(&arg).is_some_and(|(param, body)| {
        ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(&body), &[&param])
    });
    let is_identity_fn = ast_utils::path_eq_segments(&arg, &["core", "convert", "identity"])
        || ast_utils::path_eq_segments(&arg, &["std", "convert", "identity"])
        || ast_utils::path_eq_segments(&arg, &["convert", "identity"])
        || (ast_utils::path_eq_segments(&arg, &["identity"])
            && ctx.resolves_to(&arg, &["core::convert::identity", "std::convert::identity"])
                == Tri::Yes);
    if !is_identity_closure && !is_identity_fn {
        return;
    }
    if is_syntactically_option_expr(&recv, ctx) || expr_returns_fn_option(n, ctx) {
        ctx.reject(
            n,
            "receiver appears to be `Option<Option<T>>` (`Option::flatten` stabilized in Rust 1.40), not `Result<Result<T, E>, E>`",
        );
        return;
    }
    let repl = format!("{}.flatten()", sugg::recv(&recv));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
}

fn is_option_variant_expr(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let e = ast_utils::peel_blocks_and_parens(expr);
    if (ast_utils::path_eq_segments(&e, &["None"])
        && ctx.is_unshadowed_prelude("None", &e) != Tri::No)
        || ast_utils::path_eq_segments(&e, &["core", "option", "Option", "None"])
        || ast_utils::path_eq_segments(&e, &["std", "option", "Option", "None"])
    {
        return true;
    }
    if let Some((callee, c_args)) = ast_utils::match_call(&e)
        && c_args.len() == 1
    {
        let c = ast_utils::peel_parens(&callee);
        return (ast_utils::path_eq_segments(&c, &["Some"])
            && ctx.is_unshadowed_prelude("Some", &c) != Tri::No)
            || ast_utils::path_eq_segments(&c, &["core", "option", "Option", "Some"])
            || ast_utils::path_eq_segments(&c, &["std", "option", "Option", "Some"]);
    }
    false
}

fn is_syntactically_option_expr(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let e = ast_utils::peel_parens(expr);
    if is_option_variant_expr(&e, ctx) {
        return true;
    }
    if let Some((callee, _)) = ast_utils::match_call(&e)
        && ctx.resolves_to(&callee, &["std::env::var_os"]) == Tri::Yes
    {
        return true;
    }
    let Some((recv, m, args)) = ast_utils::match_method_call(&e) else {
        return false;
    };
    match strip_raw_ident(m.text()) {
        "ok" | "err" if args.is_empty() => true,
        "or" if args.len() == 1 => {
            is_option_variant_expr(&args[0], ctx) || is_syntactically_option_expr(&recv, ctx)
        }
        "or_else" if args.len() == 1 => {
            let a = ast_utils::peel_parens(&args[0]);
            if let Some(cl) = ast::ClosureExpr::cast(a)
                && let Some(body) = cl.body()
                && is_option_variant_expr(body.syntax(), ctx)
            {
                return true;
            }
            is_syntactically_option_expr(&recv, ctx)
        }
        "cloned" | "copied" | "as_ref" | "as_mut" | "as_deref" | "as_deref_mut" | "filter"
        | "map" | "and_then" => is_syntactically_option_expr(&recv, ctx),
        _ => false,
    }
}

fn expr_returns_fn_option(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let mut cur = expr.clone();
    let fn_node = loop {
        let Some(parent) = cur.parent() else {
            return false;
        };
        match parent.kind() {
            SyntaxKind::PAREN_EXPR | SyntaxKind::RETURN_EXPR => {}
            SyntaxKind::STMT_LIST => {
                // Only tail expression (no following siblings, not an EXPR_STMT with `;`).
                if cur.next_sibling().is_some() {
                    return false;
                }
            }
            SyntaxKind::BLOCK_EXPR => {
                if parent
                    .children_with_tokens()
                    .any(|e| matches!(e.kind(), SyntaxKind::ASYNC_KW | SyntaxKind::TRY_KW))
                {
                    return false;
                }
            }
            SyntaxKind::IF_EXPR => {
                let Some(ie) = ast::IfExpr::cast(parent.clone()) else {
                    return false;
                };
                let is_branch = ie.then_branch().is_some_and(|b| b.syntax() == &cur)
                    || ie.else_branch().is_some_and(|b| b.syntax() == &cur);
                if !is_branch {
                    return false;
                }
            }
            SyntaxKind::MATCH_ARM => {
                let Some(ma) = ast::MatchArm::cast(parent.clone()) else {
                    return false;
                };
                if !ma.expr().is_some_and(|e| e.syntax() == &cur) {
                    return false;
                }
            }
            SyntaxKind::MATCH_ARM_LIST | SyntaxKind::MATCH_EXPR => {}
            SyntaxKind::FN => break ast::Fn::cast(parent),
            _ => return false,
        }
        cur = parent;
    };
    let Some(fn_node) = fn_node else {
        return false;
    };
    let Some(ret_ty) = fn_node.ret_type().and_then(|rt| rt.ty()) else {
        return false;
    };
    let ast::Type::PathType(pt) = ret_ty else {
        return false;
    };
    let Some(path) = pt.path() else {
        return false;
    };
    let Some((_, segs)) = extract_path_segments(path.syntax()) else {
        return false;
    };
    match segs
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["Option"] => ctx.is_unshadowed_prelude("Option", path.syntax()) != Tri::No,
        ["core" | "std", "option", "Option"] => true,
        _ => false,
    }
}

fn is_known_std_result_expr(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let mut cur = ast_utils::peel_parens(expr);
    loop {
        if let Some((recv, m, args)) = ast_utils::match_method_call(&cur) {
            match strip_raw_ident(m.text()) {
                "parse" | "try_into" if args.is_empty() => return true,
                "ok_or" | "ok_or_else" if args.len() == 1 => return true,
                "as_ref" | "as_mut" | "as_deref" | "as_deref_mut" if args.is_empty() => {
                    cur = ast_utils::peel_parens(&recv);
                    continue;
                }
                "map_err" if args.len() == 1 => {
                    cur = ast_utils::peel_parens(&recv);
                    continue;
                }
                _ => return false,
            }
        }
        break;
    }
    if let Some((callee, c_args)) = ast_utils::match_call(&cur) {
        let c = ast_utils::peel_parens(&callee);
        if c_args.len() == 1
            && (is_result_variant_path(&c, "Ok", ctx) || is_result_variant_path(&c, "Err", ctx))
        {
            return true;
        }
        if ctx.resolves_to(
            &c,
            &[
                "std::fs::metadata",
                "std::fs::symlink_metadata",
                "std::fs::read",
                "std::fs::read_to_string",
                "std::fs::read_dir",
                "std::fs::canonicalize",
                "std::fs::File::open",
                "std::env::var",
                "std::env::current_dir",
                "std::env::current_exe",
                "core::str::from_utf8",
                "std::str::from_utf8",
                "alloc::string::String::from_utf8",
                "std::string::String::from_utf8",
                "str::from_utf8",
            ],
        ) == Tri::Yes
        {
            return true;
        }
        if c_args.len() == 1
            && let Some((_, segs)) = extract_path_segments(&c)
            && segs.len() >= 2
            && segs[segs.len() - 2] == "Url"
            && segs[segs.len() - 1] == "parse"
        {
            return true;
        }
    }
    if let Some(ident) = extract_binding_ident_str(&cur)
        && local_binding_is_annotated_result(&ident, &cur, ctx)
    {
        return true;
    }
    false
}

fn type_is_result_annotation(ty: &ast::Type, ctx: &RuleCtx<'_>) -> bool {
    let ast::Type::PathType(pt) = ty else {
        return false;
    };
    let Some(p) = pt.path() else { return false };
    let Some((_lc, segs)) = extract_path_segments(p.syntax()) else {
        return false;
    };
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match seg_refs.as_slice() {
        ["Result"] => ctx.is_unshadowed_prelude("Result", p.syntax()) != Tri::No,
        [.., "Result"] => {
            ctx.resolves_to(
                p.syntax(),
                &[
                    "core::result::Result",
                    "std::result::Result",
                    "std::io::Result",
                    "core::fmt::Result",
                    "std::fmt::Result",
                ],
            ) != Tri::No
        }
        _ => false,
    }
}

fn local_binding_is_annotated_result(ident: &str, site: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let site_start = site.text_range().start();
    for anc in site.ancestors() {
        if anc.kind() == SyntaxKind::STMT_LIST {
            let mut found = None;
            for stmt in anc.children() {
                if stmt.text_range().start() >= site_start {
                    break;
                }
                if let Some(ls) = ast::LetStmt::cast(stmt)
                    && ls
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                {
                    found = Some(ls);
                }
            }
            if let Some(ls) = found {
                return ls
                    .ty()
                    .is_some_and(|ty| type_is_result_annotation(&ty, ctx));
            }
        } else if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
            if let Some(pl) = cl.param_list() {
                for param in pl.params() {
                    if param
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    {
                        return param
                            .ty()
                            .is_some_and(|ty| type_is_result_annotation(&ty, ctx));
                    }
                }
            }
        } else if let Some(fn_node) = ast::Fn::cast(anc) {
            if let Some(pl) = fn_node.param_list() {
                for param in pl.params() {
                    if param
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    {
                        return param
                            .ty()
                            .is_some_and(|ty| type_is_result_annotation(&ty, ctx));
                    }
                }
            }
            break;
        }
    }
    false
}

fn is_known_std_option_expr(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let mut cur = ast_utils::peel_parens(expr);
    loop {
        if let Some((recv, m, args)) = ast_utils::match_method_call(&cur) {
            match strip_raw_ident(m.text()) {
                "ok" | "err" | "first" | "last" | "pop" | "next" | "find" | "position"
                | "strip_suffix" | "strip_circumfix" | "split_once" | "rsplit_once" | "filter"
                | "get" | "get_mut" | "file_name" | "file_stem" | "extension" | "parent"
                | "to_str" | "as_str" => return true,
                "as_ref" | "as_mut" | "as_deref" | "as_deref_mut" | "cloned" | "copied"
                    if args.is_empty() =>
                {
                    cur = ast_utils::peel_parens(&recv);
                    continue;
                }
                _ => break,
            }
        }
        break;
    }
    if is_option_variant_expr(&cur, ctx) {
        return true;
    }
    if let Some(ident) = extract_binding_ident_str(&cur) {
        let site_start = cur.text_range().start();
        for anc in cur.ancestors() {
            if anc.kind() == SyntaxKind::STMT_LIST {
                let mut found = None;
                for stmt in anc.children() {
                    if stmt.text_range().start() >= site_start {
                        break;
                    }
                    if let Some(ls) = ast::LetStmt::cast(stmt)
                        && ls
                            .pat()
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), &ident))
                    {
                        found = Some(ls);
                    }
                }
                if let Some(ls) = found {
                    return ls
                        .ty()
                        .is_some_and(|ty| type_is_option_annotation(&ty, ctx));
                }
            } else if let Some(fn_node) = ast::Fn::cast(anc) {
                if let Some(pl) = fn_node.param_list() {
                    for param in pl.params() {
                        if param
                            .pat()
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), &ident))
                        {
                            return param
                                .ty()
                                .is_some_and(|ty| type_is_option_annotation(&ty, ctx));
                        }
                    }
                }
                break;
            }
        }
    }
    false
}

fn type_is_option_annotation(ty: &ast::Type, ctx: &RuleCtx<'_>) -> bool {
    let ast::Type::PathType(pt) = ty else {
        return false;
    };
    let Some(p) = pt.path() else { return false };
    let Some((_lc, segs)) = extract_path_segments(p.syntax()) else {
        return false;
    };
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match seg_refs.as_slice() {
        ["Option"] => ctx.is_unshadowed_prelude("Option", p.syntax()) != Tri::No,
        ["core" | "std", "option", "Option"] => true,
        _ => false,
    }
}

// ============================================================================
// 16. `map-or-default` (1.98::lib::result_option_map_or_default, C3)
// ============================================================================

pub(crate) const MAP_OR_DEFAULT: RuleSpec = RuleSpec {
    id: "map-or-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&[
        "unwrap_or_default",
        "unwrap_or_else",
        "map_or_else",
        "map_or",
    ]),
    dispatch: DispatchHints {
        method_names: &[
            "unwrap_or_default",
            "unwrap_or_else",
            "map_or_else",
            "map_or",
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_map_or_default,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum DefaultSupplierKind {
    /// Exact `Default::default` / `core::default::Default::default` / `std::default::Default::default`.
    TraitDefault,
    /// Type-qualified `<T>::default` (e.g. `SizeHint::default`, `B::default`).
    TypeQualifiedDefault,
    /// Unshadowed std empty constructor equivalent to `Default::default` (`String::new`, `Vec::new`, etc.).
    StdEmptyNew,
}

const STD_EMPTY_NEW_TARGETS: &[(&str, &[&str])] = &[
    ("String", &["alloc::string::String", "std::string::String"]),
    ("Vec", &["alloc::vec::Vec", "std::vec::Vec"]),
    ("OsString", &["std::ffi::OsString"]),
    ("PathBuf", &["std::path::PathBuf"]),
    (
        "BTreeMap",
        &["alloc::collections::BTreeMap", "std::collections::BTreeMap"],
    ),
    (
        "BTreeSet",
        &["alloc::collections::BTreeSet", "std::collections::BTreeSet"],
    ),
    ("HashMap", &["std::collections::HashMap"]),
    ("HashSet", &["std::collections::HashSet"]),
    (
        "VecDeque",
        &["alloc::collections::VecDeque", "std::collections::VecDeque"],
    ),
    (
        "BinaryHeap",
        &[
            "alloc::collections::BinaryHeap",
            "std::collections::BinaryHeap",
        ],
    ),
];

fn classify_default_path(p: &SyntaxNode, ctx: &RuleCtx<'_>) -> Option<DefaultSupplierKind> {
    if ast_utils::path_eq_segments(p, &["Default", "default"])
        || ast_utils::path_eq_segments(p, &["core", "default", "Default", "default"])
        || ast_utils::path_eq_segments(p, &["std", "default", "Default", "default"])
    {
        return Some(DefaultSupplierKind::TraitDefault);
    }
    let pe = ast::PathExpr::cast(ast_utils::peel_parens(p))?;
    let path = pe.path()?;
    let leaf = path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())?;
    let leaf_name = strip_raw_ident(leaf.text());
    let qual = path.qualifier()?;
    if leaf_name == "default" {
        return Some(DefaultSupplierKind::TypeQualifiedDefault);
    }
    if leaf_name == "new"
        && let Some((_, qsegs)) = extract_path_segments(qual.syntax())
        && let Some(ty_leaf) = qsegs.last().map(String::as_str)
        && let Some(&(_, targets)) = STD_EMPTY_NEW_TARGETS
            .iter()
            .find(|&&(name, _)| name == ty_leaf)
        && ctx.resolves_to(qual.syntax(), targets) != Tri::No
    {
        return Some(DefaultSupplierKind::StdEmptyNew);
    }
    None
}

fn classify_default_supplier(
    arg: &SyntaxNode,
    ctx: &RuleCtx<'_>,
    allow_one_wildcard: bool,
) -> Option<DefaultSupplierKind> {
    let a = ast_utils::peel_parens(arg);
    if let Some(kind) = classify_default_path(&a, ctx) {
        return Some(kind);
    }
    if let Some(cl) = ast::ClosureExpr::cast(a)
        && cl.async_token().is_none()
        && cl.const_token().is_none()
        && cl.ret_type().is_none()
        && let Some(pl) = cl.param_list()
        && let Some(body) = cl.body()
    {
        let params: Vec<ast::Param> = pl.params().collect();
        let params_ok = match params.as_slice() {
            [] => true,
            [only] if allow_one_wildcard => only
                .pat()
                .is_some_and(|p| p.syntax().kind() == SyntaxKind::WILDCARD_PAT),
            _ => false,
        };
        if params_ok
            && let Some((callee, c_args)) =
                ast_utils::match_call(&ast_utils::peel_blocks_and_parens(body.syntax()))
            && c_args.is_empty()
        {
            return classify_default_path(&callee, ctx);
        }
    }
    None
}

fn is_unambiguous_empty_str_or_slice(arg: &SyntaxNode) -> bool {
    let a = ast_utils::peel_parens(arg);
    // Check string literals via their unescaped value so `" "` (single space) is NEVER treated as `""`!
    if let Some(s) = crate::syntax_adapter::parse_string_literal_value(&a) {
        return s.is_empty();
    }
    // Check `&[]` and `&[][..]` structurally without stripping whitespace inside literals.
    if a.kind() == SyntaxKind::REF_EXPR
        && !a
            .children_with_tokens()
            .any(|e| matches!(e.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW))
        && let Some(inner) = a.last_child()
    {
        let inner = ast_utils::peel_parens(&inner);
        if is_empty_array_expr(&inner) {
            return true;
        }
        if inner.kind() == SyntaxKind::INDEX_EXPR {
            let mut exprs = inner.children().filter(|c| ast::Expr::can_cast(c.kind()));
            if let (Some(base), Some(idx)) = (exprs.next(), exprs.next())
                && is_empty_array_expr(&ast_utils::peel_parens(&base))
                && ast_utils::peel_parens(&idx).kind() == SyntaxKind::RANGE_EXPR
                && ast_utils::peel_parens(&idx)
                    .children()
                    .all(|c| !ast::Expr::can_cast(c.kind()))
            {
                return true;
            }
        }
    }
    false
}

fn is_empty_array_expr(node: &SyntaxNode) -> bool {
    node.kind() == SyntaxKind::ARRAY_EXPR && node.children().all(|c| !ast::Expr::can_cast(c.kind()))
}

fn check_map_or_default(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if m_name == "unwrap_or_default" && args.is_empty() {
        let Some((inner_recv, map_args, via_ufcs, _qual)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        else {
            return;
        };
        if map_args.len() != 1 {
            return;
        }
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.map_or_default({})",
            sugg::recv(&inner_recv),
            sugg::reindent_node(&map_args[0], target_indent, ctx)
        );
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
    } else if m_name == "unwrap_or_else" && args.len() == 1 {
        let Some(kind) = classify_default_supplier(&args[0], ctx, true) else {
            return;
        };
        let Some((inner_recv, map_args, via_ufcs, _qual)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        else {
            return;
        };
        if map_args.len() != 1 {
            return;
        }
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.map_or_default({})",
            sugg::recv(&inner_recv),
            sugg::reindent_node(&map_args[0], target_indent, ctx)
        );
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
        match kind {
            DefaultSupplierKind::TraitDefault => {}
            DefaultSupplierKind::TypeQualifiedDefault => {
                em = em.downgrade_to_check(
                    "verify `<T>::default` delegates to `Default::default` and return type remains inferred",
                );
            }
            DefaultSupplierKind::StdEmptyNew => {
                em = em.downgrade_to_check(
                    "verify return type inference does not rely on explicit empty constructor",
                );
            }
        }
        let _ = em;
    } else if m_name == "map_or_else" && args.len() == 2 {
        let Some(kind) = classify_default_supplier(&args[0], ctx, true) else {
            ctx.reject(
                n,
                "first argument to `map_or_else` is not a recognized `Default` supplier",
            );
            return;
        };
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.map_or_default({})",
            sugg::recv(&recv),
            sugg::reindent_node(&args[1], target_indent, ctx)
        );
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
        match kind {
            DefaultSupplierKind::TraitDefault => {}
            DefaultSupplierKind::TypeQualifiedDefault => {
                em = em.downgrade_to_check(
                    "verify `<T>::default` delegates to `Default::default` and return type remains inferred",
                );
            }
            DefaultSupplierKind::StdEmptyNew => {
                em = em.downgrade_to_check(
                    "verify return type inference does not rely on explicit empty constructor",
                );
            }
        }
        let _ = em;
    } else if m_name == "map_or" && args.len() == 2 && is_unambiguous_empty_str_or_slice(&args[0]) {
        // Avoid overlapping with `option-as-slice` (`opt.as_ref().map_or(&[][..], core::slice::from_ref)`).
        if ast_utils::peel_parens(&args[1])
            .text()
            .to_string()
            .contains("from_ref")
        {
            return;
        }
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.map_or_default({})",
            sugg::recv(&recv),
            sugg::reindent_node(&args[1], target_indent, ctx)
        );
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .downgrade_to_check(
                "verify receiver is `Option`/`Result` and return type implements `Default`",
            )
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
    }
}

// ============================================================================
// 18. `option-take-if` (1.80::lib::option_take_if, C3)
// ============================================================================

pub(crate) const OPTION_TAKE_IF: RuleSpec = RuleSpec {
    id: "option-take-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["as_ref", "is_some_and", "take"]),
    dispatch: DispatchHints {
        if_expr_mask: green_masks::IF_CONDITIONAL_POP_OR_TAKE,
        ..DispatchHints::DEFAULT
    },
    check: check_option_take_if,
};

fn check_option_take_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
    let (Some(cond), Some(then_b), Some(ast::ElseBranch::Block(else_b))) = (
        if_expr.condition(),
        if_expr.then_branch(),
        if_expr.else_branch(),
    ) else {
        return;
    };
    let Some((as_ref_call, _, c_args)) =
        ast_utils::match_method_call_if_name(cond.syntax(), &["is_some_and"])
    else {
        return;
    };
    if c_args.len() != 1 {
        return;
    }
    let Some((opt_recv, _, a_args)) =
        ast_utils::match_method_call_if_name(&as_ref_call, &["as_ref"])
    else {
        return;
    };
    if !a_args.is_empty() {
        return;
    }
    let then_inner = ast_utils::peel_blocks_and_parens(then_b.syntax());
    let Some((take_recv, _, t_args)) = ast_utils::match_method_call_if_name(&then_inner, &["take"])
    else {
        return;
    };
    if !t_args.is_empty() || !same_pure_expr(&opt_recv, &take_recv) {
        return;
    }
    if !ast_utils::path_eq_segments(
        &ast_utils::peel_blocks_and_parens(else_b.syntax()),
        &["None"],
    ) {
        return;
    }
    if ctx.is_unshadowed_prelude("None", n) == Tri::No {
        return;
    }
    if crate::rules::pred_captures_receiver_ident(&c_args[0], &opt_recv) {
        ctx.reject(
            n,
            "predicate captures the receiver, which would cause a conflicting mutable borrow (E0502) in `Option::take_if`",
        );
        return;
    }
    let Some(adapted_pred) = adapt_ref_pred_for_mut_ref(&c_args[0]) else {
        ctx.reject(
            n,
            "predicate pattern/type expects `&T` and is incompatible with `Option::take_if`'s `&mut T` parameter",
        );
        return;
    };
    if adapted_pred.may_change_ref_dispatch {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .downgrade_to_check(
                "predicate parameter changes from `&T` to `&mut T`; verify no distinct `&mut T` trait impl changes dispatch before rewriting to `Option::take_if`",
            )
            .verified_by(VerifiedBy::Reading)
            .preserved_holes(vec![opt_recv.text_range(), c_args[0].text_range()]);
        return;
    }
    let repl = format!(
        "{}.take_if({})",
        sugg::recv(&opt_recv),
        adapted_pred.rendered
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![opt_recv.text_range(), c_args[0].text_range()]);
}

// ============================================================================
// 7. `option-is-none-or` (1.82::lib::is_none_or, C3)
// ============================================================================

pub(crate) const OPTION_IS_NONE_OR: RuleSpec = RuleSpec {
    id: "option-is-none-or",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    dispatch: DispatchHints {
        method_names: &["map_or", "unwrap_or"],
        ..DispatchHints::DEFAULT
    },
    check: check_option_is_none_or,
};

fn check_option_is_none_or(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if m_name == "map_or"
        && args.len() == 2
        && ast_utils::peel_blocks_and_parens(&args[0]).text() == "true"
    {
        if is_known_std_result_expr(&recv, ctx) {
            ctx.reject(
                n,
                "receiver appears to be `Result<T, E>`, which has no `is_err_or` equivalent in std",
            );
            return;
        }
        let is_opt = is_known_std_option_expr(&recv, ctx);
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.is_none_or({})",
            sugg::recv(&recv),
            sugg::reindent_node(&args[1], target_indent, ctx)
        );
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
        if !is_opt {
            em = em.downgrade_to_check(
                "receiver type is unknown without rustc: verify it is `Option<T>` (`Result<T, E>` has no `is_none_or` equivalent in std)",
            );
        }
        let _ = em;
    } else if m_name == "unwrap_or"
        && args.len() == 1
        && ast_utils::peel_blocks_and_parens(&args[0]).text() == "true"
        && let Some((inner_recv, map_args, via_ufcs, _)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        && map_args.len() == 1
    {
        if is_known_std_result_expr(&inner_recv, ctx) {
            ctx.reject(
                n,
                "receiver appears to be `Result<T, E>`, which has no `is_err_or` equivalent in std",
            );
            return;
        }
        let is_opt = is_known_std_option_expr(&inner_recv, ctx);
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.is_none_or({})",
            sugg::recv(&inner_recv),
            sugg::reindent_node(&map_args[0], target_indent, ctx)
        );
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
        if !is_opt {
            em = em.downgrade_to_check(
                "receiver type is unknown without rustc: verify it is `Option<T>` (`Result<T, E>` has no `is_none_or` equivalent in std)",
            );
        }
        let _ = em;
    }
}

// ============================================================================
// 6. `option-is-some-and` (1.70::lib::is_some_and, C3)
// ============================================================================

pub(crate) const OPTION_IS_SOME_AND: RuleSpec = RuleSpec {
    id: "option-is-some-and",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    dispatch: DispatchHints {
        method_names: &["map_or", "unwrap_or"],
        ..DispatchHints::DEFAULT
    },
    check: check_option_is_some_and,
};

fn check_option_is_some_and(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if m_name == "map_or" && args.len() == 2 && ast_utils::peel_parens(&args[0]).text() == "false" {
        let is_res = is_known_std_result_expr(&recv, ctx);
        let is_opt = !is_res && is_known_std_option_expr(&recv, ctx);
        let method = if is_res { "is_ok_and" } else { "is_some_and" };
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.{method}({})",
            sugg::recv(&recv),
            sugg::reindent_node(&args[1], target_indent, ctx)
        );
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
        if is_res {
            em = em.downgrade_to_check("verify receiver is `Result<T, E>` for `is_ok_and`");
        } else if !is_opt {
            em = em.downgrade_to_check(
                "receiver type is unknown without rustc: verify it is `Option<T>` (use `Result::is_ok_and` for `Result<T, E>`)",
            );
        }
        let _ = em;
    } else if m_name == "unwrap_or"
        && args.len() == 1
        && ast_utils::peel_parens(&args[0]).text() == "false"
        && let Some((inner_recv, map_args, via_ufcs, _)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        && map_args.len() == 1
    {
        let is_res = is_known_std_result_expr(&inner_recv, ctx);
        let is_opt = !is_res && is_known_std_option_expr(&inner_recv, ctx);
        let method = if is_res { "is_ok_and" } else { "is_some_and" };
        let target_indent = ctx.line_indent(n);
        let repl = format!(
            "{}.{method}({})",
            sugg::recv(&inner_recv),
            sugg::reindent_node(&map_args[0], target_indent, ctx)
        );
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
        if is_res {
            em = em.downgrade_to_check("verify receiver is `Result<T, E>` for `is_ok_and`");
        } else if !is_opt {
            em = em.downgrade_to_check(
                "receiver type is unknown without rustc: verify it is `Option<T>` (use `Result::is_ok_and` for `Result<T, E>`)",
            );
        }
        let _ = em;
    }
}

// ============================================================================
// 17. `option-get-or-insert-default` (1.83::lib::option_get_or_insert_default, C3)
// ============================================================================

pub(crate) const OPTION_GET_OR_INSERT_DEFAULT: RuleSpec = RuleSpec {
    id: "option-get-or-insert-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["get_or_insert_with"]),
    dispatch: DispatchHints {
        method_names: &["get_or_insert_with"],
        ..DispatchHints::DEFAULT
    },
    check: check_option_get_or_insert_default,
};

fn check_option_get_or_insert_default(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "get_or_insert_with" || args.len() != 1 {
        return;
    }
    let Some(kind) = classify_default_supplier(&args[0], ctx, false) else {
        ctx.reject(
            n,
            "argument to `get_or_insert_with` is not a recognized `Default` supplier",
        );
        return;
    };
    let repl = format!("{}.get_or_insert_default()", sugg::recv(&recv));
    let mut em = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
    match kind {
        DefaultSupplierKind::TraitDefault => {}
        DefaultSupplierKind::TypeQualifiedDefault => {
            em = em.downgrade_to_check(
                "verify `<T>::default` delegates to `Default::default` and receiver is `Option<T>`",
            );
        }
        DefaultSupplierKind::StdEmptyNew => {
            em = em.downgrade_to_check(
                "verify receiver is `Option<T>` and type inference does not rely on explicit empty constructor",
            );
        }
    }
    let _ = em;
}

// ============================================================================
// 25. `option-as-slice` (1.75::lib::option_as_slice, C3)
// ============================================================================

pub(crate) const OPTION_AS_SLICE: RuleSpec = RuleSpec {
    id: "option-as-slice",
    root_kinds: &[SyntaxKind::MATCH_EXPR, SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["from_ref", "from_mut"]),
    dispatch: DispatchHints {
        method_names: &["map_or", "unwrap_or", "unwrap_or_default"],
        ..DispatchHints::DEFAULT
    },
    check: check_option_as_slice,
};

fn slice_from_fn_kind(node: &SyntaxNode, ctx: &RuleCtx<'_>) -> Option<bool> {
    let p = ast_utils::peel_parens(node);
    if ctx.resolves_to(&p, &["core::slice::from_ref", "std::slice::from_ref"]) == Tri::Yes {
        Some(false)
    } else if ctx.resolves_to(&p, &["core::slice::from_mut", "std::slice::from_mut"]) == Tri::Yes {
        Some(true)
    } else {
        None
    }
}

fn is_empty_slice_expr(expr: &SyntaxNode, want_mut: bool) -> bool {
    let e = ast_utils::peel_blocks_and_parens(expr);
    if e.kind() != SyntaxKind::REF_EXPR {
        return false;
    }
    let has_mut = e
        .children_with_tokens()
        .any(|el| el.kind() == SyntaxKind::MUT_KW);
    if has_mut != want_mut {
        return false;
    }
    let Some(inner) = e.last_child() else {
        return false;
    };
    let inner = ast_utils::peel_parens(&inner);
    let is_empty_array = |arr: &SyntaxNode| -> bool {
        arr.kind() == SyntaxKind::ARRAY_EXPR
            && !arr
                .children_with_tokens()
                .any(|el| el.kind() == SyntaxKind::SEMICOLON)
            && !arr.children().any(|c| ast::Expr::can_cast(c.kind()))
    };
    if is_empty_array(&inner) {
        return true;
    }
    if inner.kind() == SyntaxKind::INDEX_EXPR
        && let Some(arr) = inner.first_child()
        && let Some(idx) = inner.last_child()
        && is_empty_array(&arr)
        && idx.kind() == SyntaxKind::RANGE_EXPR
        && !idx.children().any(|c| ast::Expr::can_cast(c.kind()))
    {
        return true;
    }
    false
}

fn is_slice_from_mapper(arg: &SyntaxNode, want_mut: bool, ctx: &RuleCtx<'_>) -> bool {
    if slice_from_fn_kind(arg, ctx) == Some(want_mut) {
        return true;
    }
    let Some((param, body)) = ast_utils::match_closure_1(arg) else {
        return false;
    };
    let body = ast_utils::peel_blocks_and_parens(&body);
    let Some((callee, c_args)) = ast_utils::match_call(&body) else {
        return false;
    };
    c_args.len() == 1
        && slice_from_fn_kind(&callee, ctx) == Some(want_mut)
        && ast_utils::path_eq_segments(&ast_utils::peel_parens(&c_args[0]), &[&param])
}

fn peel_borrow_recv(expr: &SyntaxNode, want_mut: bool) -> SyntaxNode {
    let peeled = ast_utils::peel_parens(expr);
    if peeled.kind() == SyntaxKind::REF_EXPR {
        let has_mut = peeled
            .children_with_tokens()
            .any(|el| el.kind() == SyntaxKind::MUT_KW);
        if (!want_mut || has_mut)
            && let Some(inner) = peeled.last_child()
        {
            return inner;
        }
    }
    expr.clone()
}

fn check_option_as_slice(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    // Form A: `match opt { Some(ref [mut] x) => slice::from_ref/mut(x), None => &[] / &mut [] }`
    if n.kind() == SyntaxKind::MATCH_EXPR {
        let Some(m) = ast::MatchExpr::cast(n.clone()) else {
            return;
        };
        let Some(scrut) = m.expr() else { return };
        let Some(arms) = ast_utils::unguarded_match_arms(n) else {
            return;
        };
        if arms.len() != 2
            || ctx.is_unshadowed_prelude("Some", n) == Tri::No
            || ctx.is_unshadowed_prelude("None", n) == Tri::No
        {
            return;
        }
        let match_some_arm = |(pat, val): &(SyntaxNode, SyntaxNode)| -> Option<(bool, bool)> {
            let inner_p = ast_utils::extract_tuple_pat_1(pat, "Some")?;
            let ip = ast::IdentPat::cast(ast_utils::peel_parens(&inner_p))?;
            if ip.pat().is_some() {
                return None;
            }
            let is_ref = ip.ref_token().is_some();
            let is_mut = ip.mut_token().is_some();
            if is_mut && !is_ref {
                return None;
            }
            let ident_tok = ip.name()?.ident_token()?;
            let ident = strip_raw_ident(ident_tok.text());
            if ident == "_" {
                return None;
            }
            let body = ast_utils::peel_blocks_and_parens(val);
            let (callee, args) = ast_utils::match_call(&body)?;
            if args.len() != 1
                || !ast_utils::path_eq_segments(&ast_utils::peel_parens(&args[0]), &[ident])
            {
                return None;
            }
            let want_mut = slice_from_fn_kind(&callee, ctx)?;
            if is_ref && is_mut != want_mut {
                return None;
            }
            Some((want_mut, is_ref))
        };
        let match_none_arm = |(pat, val): &(SyntaxNode, SyntaxNode), want_mut: bool| -> bool {
            ast_utils::path_eq_segments(&ast_utils::peel_parens(pat), &["None"])
                && is_empty_slice_expr(val, want_mut)
        };

        let matched = if let Some((want_mut, is_ref)) = match_some_arm(&arms[0])
            && match_none_arm(&arms[1], want_mut)
        {
            Some((want_mut, is_ref))
        } else if let Some((want_mut, is_ref)) = match_some_arm(&arms[1])
            && match_none_arm(&arms[0], want_mut)
        {
            Some((want_mut, is_ref))
        } else {
            None
        };

        if let Some((want_mut, _is_ref)) = matched {
            // Peel leading `&` (or `&mut` for `as_slice`) so `&mut opt` -> `opt.as_slice()` and `&opt` -> `opt.as_slice()`.
            // Also accepts Edition 2024 match-ergonomics `match opt { Some(x) => slice::from_ref(x), None => &[] }`
            // where `opt: &Option<T>` cannot write `Some(ref x)`.
            let base = peel_borrow_recv(scrut.syntax(), want_mut);
            let method = if want_mut { "as_mut_slice" } else { "as_slice" };
            let repl = format!("{}.{method}()", sugg::recv(&base));
            ctx.emit(ast_utils::non_attr_range(n), Some(repl))
                .specificity(30)
                .verified_by(VerifiedBy::Build)
                .preserved_holes(vec![base.text_range()]);
        }
        return;
    }

    // Form B: `opt.as_ref().map_or(&[], slice::from_ref)` / `.as_ref().map(slice::from_ref).unwrap_or(&[])`
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    let unwrap_kind = match m_name {
        "map_or" if args.len() == 2 => {
            let Some((opt_recv, am, a_args)) = ast_utils::match_method_call(&recv) else {
                return;
            };
            if !a_args.is_empty() {
                return;
            }
            let want_mut = match strip_raw_ident(am.text()) {
                "as_ref" => false,
                "as_mut" => true,
                _ => return,
            };
            if is_empty_slice_expr(&args[0], want_mut)
                && is_slice_from_mapper(&args[1], want_mut, ctx)
            {
                Some((opt_recv, want_mut))
            } else {
                None
            }
        }
        "unwrap_or" | "unwrap_or_default" => {
            let is_default = m_name == "unwrap_or_default";
            if (is_default && !args.is_empty()) || (!is_default && args.len() != 1) {
                return;
            }
            let Some((map_recv, map_args, via_ufcs, _)) =
                ast_utils::match_method_or_ufcs(&recv, "map")
            else {
                return;
            };
            if via_ufcs || map_args.len() != 1 {
                return;
            }
            let Some((opt_recv, am, a_args)) = ast_utils::match_method_call(&map_recv) else {
                return;
            };
            if !a_args.is_empty() {
                return;
            }
            let want_mut = match strip_raw_ident(am.text()) {
                "as_ref" => false,
                "as_mut" => true,
                _ => return,
            };
            let empty_ok = is_default || is_empty_slice_expr(&args[0], want_mut);
            if empty_ok && is_slice_from_mapper(&map_args[0], want_mut, ctx) {
                Some((opt_recv, want_mut))
            } else {
                None
            }
        }
        _ => None,
    };

    if let Some((opt_recv, want_mut)) = unwrap_kind {
        let method = if want_mut { "as_mut_slice" } else { "as_slice" };
        let repl = format!("{}.{method}()", sugg::recv(&opt_recv));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .specificity(30)
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![opt_recv.text_range()]);
    }
}

// ============================================================================
// 26. `result-option-inspect` (1.76::lib::result_option_inspect, C3)
// ============================================================================

pub(crate) const RESULT_OPTION_INSPECT: RuleSpec = RuleSpec {
    id: "result-option-inspect",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map", "map_err"]),
    dispatch: DispatchHints {
        method_names: &["map", "map_err"],
        kind_gate: KindGreenGate::Inspect,
        ..DispatchHints::DEFAULT
    },
    check: check_result_option_inspect,
};

const UNAMBIGUOUS_ITER_PRODUCERS: &[&str] = &[
    "iter",
    "iter_mut",
    "into_iter",
    "chars",
    "char_indices",
    "bytes",
    "lines",
    "split",
    "rsplit",
    "split_whitespace",
    "split_ascii_whitespace",
    "flat_map",
    "enumerate",
    "zip",
    "chain",
    "take_while",
    "skip",
    "skip_while",
    "rev",
    "chunks",
    "chunks_exact",
    "rchunks",
    "windows",
    "drain",
    "peekable",
    "cycle",
    "step_by",
    "map_while",
];

const KNOWN_MUTATING_METHODS: &[&str] = &[
    "push",
    "push_str",
    "push_front",
    "push_back",
    "pop",
    "pop_front",
    "pop_back",
    "clear",
    "insert",
    "remove",
    "swap_remove",
    "extend",
    "extend_from_slice",
    "extend_from_within",
    "append",
    "retain",
    "truncate",
    "resize",
    "resize_with",
    "shrink_to_fit",
    "shrink_to",
    "reserve",
    "reserve_exact",
    "sort",
    "sort_by",
    "sort_by_key",
    "sort_unstable",
    "sort_unstable_by",
    "sort_unstable_by_key",
    "reverse",
    "rotate_left",
    "rotate_right",
    "dedup",
    "dedup_by",
    "dedup_by_key",
    "drain",
    "splice",
    "fill",
    "fill_with",
    "copy_from_slice",
    "clone_from_slice",
    "swap",
    "take",
    "replace",
    "set",
    "update",
    "toggle",
    "write",
    "write_all",
    "write_fmt",
    "flush",
    "read",
    "read_exact",
    "read_to_end",
    "read_to_string",
    "seek",
    "make_ascii_lowercase",
    "make_ascii_uppercase",
];

fn stmt_mutates_consumes_or_shadows_ident(stmt: &SyntaxNode, ident: &str) -> bool {
    for sub in stmt.descendants() {
        match sub.kind() {
            SyntaxKind::IDENT_PAT => {
                if let Some(id) = extract_binding_ident_str(&sub)
                    && id == ident
                {
                    return true;
                }
            }
            SyntaxKind::REF_EXPR => {
                if sub
                    .children_with_tokens()
                    .any(|el| el.kind() == SyntaxKind::MUT_KW)
                    && ast_utils::mentions_ident(&sub, ident)
                {
                    return true;
                }
            }
            SyntaxKind::METHOD_CALL_EXPR => {
                if let Some((recv, m, args)) = ast_utils::match_method_call(&sub) {
                    let m_name = strip_raw_ident(m.text());
                    if (m_name.ends_with("_mut") || KNOWN_MUTATING_METHODS.contains(&m_name))
                        && ast_utils::mentions_ident(&recv, ident)
                    {
                        return true;
                    }
                    // Passing bare `ident` by value (e.g. `sink.record(v)` on Copy `v`) changes `T` -> `&T` (E0308).
                    if args
                        .iter()
                        .any(|a| ast_utils::path_eq_segments(&ast_utils::peel_parens(a), &[ident]))
                    {
                        return true;
                    }
                }
            }
            SyntaxKind::CALL_EXPR => {
                if let Some((_, args)) = ast_utils::match_call(&sub)
                    && args
                        .iter()
                        .any(|a| ast_utils::path_eq_segments(&ast_utils::peel_parens(a), &[ident]))
                {
                    return true;
                }
            }
            SyntaxKind::BIN_EXPR => {
                let is_assign = sub.children_with_tokens().any(|el| {
                    matches!(
                        el.kind(),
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
                    && let Some(lhs) = sub.children().find(|c| ast::Expr::can_cast(c.kind()))
                    && ast_utils::mentions_ident(&lhs, ident)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn is_non_result_combinator_receiver(recv: &SyntaxNode) -> bool {
    let peeled = ast_utils::peel_parens(recv);
    if let Some((callee, _)) = ast_utils::match_call(&peeled)
        && let Some((_, segs)) = extract_path_segments(&ast_utils::peel_parens(&callee))
        && segs.len() >= 2
        && matches!(
            segs[segs.len() - 2].as_str(),
            "Limited"
                | "Full"
                | "Empty"
                | "StreamBody"
                | "BoxBody"
                | "UnsyncBoxBody"
                | "MapErr"
                | "MapFrame"
                | "BodyStream"
                | "ServiceBuilder"
        )
    {
        return true;
    }
    if let Some((_, rm, _)) = ast_utils::match_method_call(&peeled)
        && matches!(
            strip_raw_ident(rm.text()),
            "into_future"
                | "into_stream"
                | "into_body"
                | "boxed"
                | "boxed_local"
                | "boxed_unsync"
                | "map_frame"
                | "layer"
        )
    {
        return true;
    }
    false
}

fn check_result_option_inspect(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    let inspect_method = match m_name {
        "map" => "inspect",
        "map_err" => "inspect_err",
        _ => return,
    };
    if args.len() != 1 {
        return;
    }
    if m_name == "map"
        && let Some((_, rm, _)) = ast_utils::match_method_call(&recv)
        && UNAMBIGUOUS_ITER_PRODUCERS.contains(&strip_raw_ident(rm.text()))
    {
        ctx.reject(
            n,
            "receiver appears to be an `Iterator`, not `Option`/`Result`",
        );
        return;
    }
    if m_name == "map_err" && is_non_result_combinator_receiver(&recv) {
        ctx.reject(
            n,
            "receiver appears to be an HTTP body, stream, future, or service combinator rather than `Result`",
        );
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

    let Some(body) = closure.body() else { return };
    let peeled_body = ast_utils::peel_parens(body.syntax());
    let Some(block) = ast::BlockExpr::cast(peeled_body) else {
        return;
    };
    if block.syntax().children_with_tokens().any(|el| match el {
        crate::syntax_adapter::NodeOrToken::Token(t) => !t.kind().is_trivia(),
        crate::syntax_adapter::NodeOrToken::Node(sub) => sub.kind() != SyntaxKind::STMT_LIST,
    }) {
        return;
    }
    let Some(stmt_list) = block.stmt_list() else {
        return;
    };
    if stmt_list
        .syntax()
        .children()
        .any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return;
    }
    let Some(tail) = stmt_list.tail_expr() else {
        return;
    };
    if !ast_utils::path_eq_segments(&ast_utils::peel_parens(tail.syntax()), &[param]) {
        return;
    }
    let stmts: Vec<_> = stmt_list.statements().collect();
    if stmts.is_empty() {
        return;
    }
    if !stmts
        .iter()
        .any(|s| ast_utils::mentions_ident(s.syntax(), param))
    {
        ctx.reject(
            n,
            "closure statements do not inspect the bound value (likely an adapter such as `FutureExt::map`)",
        );
        return;
    }
    if stmts.iter().any(|s| {
        subtree_has_escaping_control_flow(s.syntax())
            || stmt_mutates_consumes_or_shadows_ident(s.syntax(), param)
    }) {
        ctx.reject(
            n,
            "closure mutates, passes by value, shadows, or escapes with control flow around the inspected binding",
        );
        return;
    }

    let last_stmt = stmts.last().unwrap().syntax();
    let block_range = block.syntax().text_range();
    let b_start = usize::from(block_range.start());
    let last_end = usize::from(last_stmt.text_range().end()) - b_start;
    let tail_start = usize::from(tail.syntax().text_range().start()) - b_start;
    let tail_end = usize::from(tail.syntax().text_range().end()) - b_start;
    let block_text = block.syntax().text().to_string();
    let Some(between) = block_text.get(last_end..tail_start) else {
        return;
    };
    if between.contains("//") || between.contains("/*") {
        ctx.reject(
            n,
            "comments between statement and trailing binding would be dropped",
        );
        return;
    }
    let (Some(before_tail), Some(after_tail)) =
        (block_text.get(..last_end), block_text.get(tail_end..))
    else {
        return;
    };
    let new_block = format!("{before_tail}{after_tail}");
    let move_prefix = if closure.move_token().is_some() {
        "move "
    } else {
        ""
    };
    let mut holes = vec![recv.text_range()];
    holes.extend(stmts.iter().map(|s| s.syntax().text_range()));
    let repl = format!(
        "{}.{inspect_method}({move_prefix}|{param_raw}| {new_block})",
        sugg::recv(&recv)
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
}

// ============================================================================
// `option-unzip` (1.66::lib::unzip_option, C3)
// ============================================================================

pub(crate) const OPTION_UNZIP: RuleSpec = RuleSpec {
    id: "option-unzip",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Some", "None"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_option_unzip,
};

fn is_option_none_expr_or_pat(node: &SyntaxNode) -> bool {
    let p = ast_utils::peel_parens(node);
    ast_utils::path_eq_segments(&p, &["None"])
        || ast_utils::path_eq_segments(&p, &["Option", "None"])
        || ast_utils::path_eq_segments(&p, &["core", "option", "Option", "None"])
        || ast_utils::path_eq_segments(&p, &["std", "option", "Option", "None"])
}

fn extract_option_some_call_1(node: &SyntaxNode) -> Option<SyntaxNode> {
    let e = ast_utils::peel_blocks_and_parens(node);
    ast_utils::extract_call_1(&e, &["Some"])
        .or_else(|| ast_utils::extract_call_1(&e, &["Option", "Some"]))
        .or_else(|| ast_utils::extract_call_1(&e, &["core", "option", "Option", "Some"]))
        .or_else(|| ast_utils::extract_call_1(&e, &["std", "option", "Option", "Some"]))
}

fn is_none_to_none_pair_arm(pat: &SyntaxNode, val: &SyntaxNode) -> bool {
    let p = ast_utils::peel_parens(pat);
    if p.kind() != SyntaxKind::WILDCARD_PAT && !is_option_none_expr_or_pat(&p) {
        return false;
    }
    let v = ast_utils::peel_blocks_and_parens(val);
    let Some(tup) = ast::TupleExpr::cast(v) else {
        return false;
    };
    let fields: Vec<ast::Expr> = tup.fields().collect();
    fields.len() == 2
        && is_option_none_expr_or_pat(fields[0].syntax())
        && is_option_none_expr_or_pat(fields[1].syntax())
}

fn is_some_pair_to_some_pair_arm(pat: &SyntaxNode, val: &SyntaxNode) -> bool {
    let Some(inner) = ast_utils::extract_tuple_pat_1(pat, "Some") else {
        return false;
    };
    let Some(tp) = ast::TuplePat::cast(ast_utils::peel_parens(&inner)) else {
        return false;
    };
    let pfields: Vec<ast::Pat> = tp.fields().collect();
    if pfields.len() != 2 {
        return false;
    }
    let (ast::Pat::IdentPat(pa), ast::Pat::IdentPat(pb)) = (&pfields[0], &pfields[1]) else {
        return false;
    };
    if pa.ref_token().is_some()
        || pa.mut_token().is_some()
        || pa.pat().is_some()
        || pb.ref_token().is_some()
        || pb.mut_token().is_some()
        || pb.pat().is_some()
    {
        return false;
    }
    let (Some(a_tok), Some(b_tok)) = (
        pa.name().and_then(|nm| nm.ident_token()),
        pb.name().and_then(|nm| nm.ident_token()),
    ) else {
        return false;
    };
    let a_name = strip_raw_ident(a_tok.text());
    let b_name = strip_raw_ident(b_tok.text());
    if a_name == "_" || b_name == "_" || a_name == b_name {
        return false;
    }
    let v = ast_utils::peel_blocks_and_parens(val);
    let Some(tup) = ast::TupleExpr::cast(v) else {
        return false;
    };
    let vfields: Vec<ast::Expr> = tup.fields().collect();
    if vfields.len() != 2 {
        return false;
    }
    let (Some(va), Some(vb)) = (
        extract_option_some_call_1(vfields[0].syntax()),
        extract_option_some_call_1(vfields[1].syntax()),
    ) else {
        return false;
    };
    ast_utils::path_eq_segments(&ast_utils::peel_parens(&va), &[a_name])
        && ast_utils::path_eq_segments(&ast_utils::peel_parens(&vb), &[b_name])
}

fn check_option_unzip(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.in_const(n) == Some(true) {
        ctx.reject(n, "`Option::unzip` is not `const fn`");
        return;
    }
    let Some(me) = ast::MatchExpr::cast(n.clone()) else {
        return;
    };
    let Some(scrut) = me.expr() else { return };
    let Some(arms) = ast_utils::unguarded_match_arms(n) else {
        return;
    };
    if arms.len() != 2 {
        return;
    }
    let matches_unzip = (is_some_pair_to_some_pair_arm(&arms[0].0, &arms[0].1)
        && is_none_to_none_pair_arm(&arms[1].0, &arms[1].1))
        || (is_some_pair_to_some_pair_arm(&arms[1].0, &arms[1].1)
            && is_none_to_none_pair_arm(&arms[0].0, &arms[0].1));
    if !matches_unzip {
        return;
    }
    if ast::RefExpr::cast(ast_utils::peel_parens(scrut.syntax())).is_some() {
        ctx.reject(
            n,
            "`Option::unzip` requires owned `Option<(T, U)>`, not `&Option<(T, U)>`",
        );
        return;
    }
    if ctx.is_unshadowed_prelude("Some", n) == Tri::No
        || ctx.is_unshadowed_prelude("None", n) == Tri::No
    {
        ctx.reject(n, "`Some` or `None` is shadowed in scope");
        return;
    }
    let scrut_range = scrut.syntax().text_range();
    let match_start = ast_utils::non_attr_range(n).start();
    let drops_comment = n.descendants_with_tokens().any(|el| {
        matches!(
            el,
            crate::syntax_adapter::NodeOrToken::Token(ref t)
                if matches!(
                    t.kind(),
                    SyntaxKind::COMMENT
                        | SyntaxKind::DOC_COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                ) && t.text_range().start() >= match_start
                    && !(scrut_range.start() <= t.text_range().start()
                        && t.text_range().end() <= scrut_range.end())
        )
    });
    if drops_comment {
        ctx.reject(n, "comments inside `match` arms would be dropped");
        return;
    }
    let repl = format!("{}.unzip()", sugg::recv(scrut.syntax()));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![scrut_range]);
}
