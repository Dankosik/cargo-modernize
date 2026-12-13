//! `Option` and `Result` combinator modernization rules.

use super::{
    Arg0Shape, DetectorFilter, DispatchHints, KindGate, KindGreenGate, MethodDispatch, MethodShape,
    RecvShape, RuleCtx, RuleSpec, check_conditional_pop_or_take, is_option_variant_path,
    is_option_variant_path_syntactic, is_result_variant_path, pat_introduces_ident,
};
use crate::engine::subtree_has_escaping_control_flow;
use crate::preds::{Tri, extract_binding_ident_str};
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg;
use crate::syntax_adapter::ast::HasName;
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, green_masks, is_assignment_op_kind,
    strip_raw_ident,
};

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

const RESULT_FLATTEN: RuleSpec = RuleSpec {
    id: "result-flatten",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::any_ident(&["and_then", "Err"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "and_then",
            shape: MethodShape::args(1),
        }],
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

fn check_result_flatten_match(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
            && let [err_arg] = c_args.as_slice()
            && is_result_variant_path(&callee, "Err", ctx)
            && ast_utils::path_eq_segments(&ast_utils::peel_parens(err_arg), &[&err_var])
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
}

fn check_result_flatten_and_then(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg_raw] = args.as_slice() else {
        return;
    };
    if strip_raw_ident(m.text()) != "and_then" {
        return;
    }
    let arg = ast_utils::peel_parens(arg_raw);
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

fn check_result_flatten(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::MATCH_EXPR => check_result_flatten_match(n, ctx),
        SyntaxKind::METHOD_CALL_EXPR => check_result_flatten_and_then(n, ctx),
        _ => {}
    }
}

fn is_option_variant_expr(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let e = ast_utils::peel_blocks_and_parens(expr);
    if is_option_variant_path(&e, "None", &e, ctx) {
        return true;
    }
    if let Some((callee, c_args)) = ast_utils::match_call(&e)
        && c_args.len() == 1
    {
        let c = ast_utils::peel_parens(&callee);
        return is_option_variant_path(&c, "Some", &c, ctx);
    }
    false
}

fn is_syntactically_option_expr(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let mut cur = ast_utils::peel_parens(expr);
    loop {
        if is_option_variant_expr(&cur, ctx) {
            return true;
        }
        if let Some((callee, _)) = ast_utils::match_call(&cur)
            && ctx.resolves_to(&callee, &["std::env::var_os"]) == Tri::Yes
        {
            return true;
        }
        let Some((recv, m, args)) = ast_utils::match_method_call(&cur) else {
            return false;
        };
        match (strip_raw_ident(m.text()), args.as_slice()) {
            ("ok" | "err", []) => return true,
            ("or", [arg]) => {
                if is_option_variant_expr(arg, ctx) {
                    return true;
                }
                cur = ast_utils::peel_parens(&recv);
            }
            ("or_else", [arg]) => {
                let a = ast_utils::peel_parens(arg);
                if let Some(cl) = ast::ClosureExpr::cast(a)
                    && let Some(body) = cl.body()
                    && is_option_variant_expr(body.syntax(), ctx)
                {
                    return true;
                }
                cur = ast_utils::peel_parens(&recv);
            }
            (
                "cloned" | "copied" | "as_ref" | "as_mut" | "as_deref" | "as_deref_mut" | "filter"
                | "map" | "and_then",
                _,
            ) => {
                cur = ast_utils::peel_parens(&recv);
            }
            _ => return false,
        }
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
    let Some(ret_ty) = fn_node.and_then(|f| f.ret_type()).and_then(|rt| rt.ty()) else {
        return false;
    };
    type_is_option_annotation(&ret_ty, ctx)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BindingLookupScope {
    FnAndLetOnly,
    IncludeClosures,
}

fn find_nearest_binding_ty(
    ident: &str,
    site: &SyntaxNode,
    scope: BindingLookupScope,
) -> Option<ast::Type> {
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
                return ls.ty();
            }
        } else if scope == BindingLookupScope::IncludeClosures
            && let Some(cl) = ast::ClosureExpr::cast(anc.clone())
        {
            if let Some(pl) = cl.param_list() {
                for param in pl.params() {
                    if param
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    {
                        return param.ty();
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
                        return param.ty();
                    }
                }
            }
            break;
        }
    }
    None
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
            && let [.., owner, method] = segs.as_slice()
            && owner == "Url"
            && method == "parse"
        {
            return true;
        }
    }
    if let Some(ident) = extract_binding_ident_str(&cur)
        && find_nearest_binding_ty(&ident, &cur, BindingLookupScope::IncludeClosures)
            .is_some_and(|ty| type_is_result_annotation(&ty, ctx))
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
    match segs.as_slice() {
        [only] if only == "Result" => ctx.is_unshadowed_prelude("Result", p.syntax()) != Tri::No,
        [.., last] if last == "Result" => {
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
    extract_binding_ident_str(&cur).is_some_and(|ident| {
        find_nearest_binding_ty(&ident, &cur, BindingLookupScope::FnAndLetOnly)
            .is_some_and(|ty| type_is_option_annotation(&ty, ctx))
    })
}

fn type_is_option_annotation(ty: &ast::Type, ctx: &RuleCtx<'_>) -> bool {
    let ast::Type::PathType(pt) = ty else {
        return false;
    };
    let Some(p) = pt.path() else { return false };
    let Some((_lc, segs)) = extract_path_segments(p.syntax()) else {
        return false;
    };
    match segs.as_slice() {
        [only] if only == "Option" => ctx.is_unshadowed_prelude("Option", p.syntax()) != Tri::No,
        [root, module, name]
            if (root == "core" || root == "std") && module == "option" && name == "Option" =>
        {
            true
        }
        _ => false,
    }
}

const MAP_OR_DEFAULT: RuleSpec = RuleSpec {
    id: "map-or-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&[
        "unwrap_or_default",
        "unwrap_or_else",
        "map_or_else",
        "map_or",
    ]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "unwrap_or_default",
                shape: MethodShape::args(0).with_recv(RecvShape::MethodCallOrCall),
            },
            MethodDispatch {
                name: "unwrap_or_else",
                shape: MethodShape::args(1).with_recv(RecvShape::MethodCallOrCall),
            },
            MethodDispatch {
                name: "map_or_else",
                shape: MethodShape::args(2),
            },
            MethodDispatch {
                name: "map_or",
                shape: MethodShape::args(2),
            },
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_map_or_default,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum DefaultSupplierKind {
    TraitDefault,
    TypeQualifiedDefault,
    StdEmptyNew,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DefaultSupplierArity {
    ZeroArgOnly,
    AllowWildcardArg,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SliceMutability {
    Shared,
    Mutable,
}

impl SliceMutability {
    const fn expects_mut(self) -> bool {
        matches!(self, Self::Mutable)
    }

    const fn method_name(self) -> &'static str {
        match self {
            Self::Shared => "as_slice",
            Self::Mutable => "as_mut_slice",
        }
    }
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
    arity: DefaultSupplierArity,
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
            [only] if arity == DefaultSupplierArity::AllowWildcardArg => only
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

fn is_empty_array_expr(node: &SyntaxNode) -> bool {
    node.kind() == SyntaxKind::ARRAY_EXPR
        && !node
            .children_with_tokens()
            .any(|el| el.kind() == SyntaxKind::SEMICOLON)
        && node.children().all(|c| !ast::Expr::can_cast(c.kind()))
}

fn is_empty_slice_ref(e: &SyntaxNode, mutability: SliceMutability) -> bool {
    if e.kind() != SyntaxKind::REF_EXPR {
        return false;
    }
    let mut has_mut = false;
    for el in e.children_with_tokens() {
        match el.kind() {
            SyntaxKind::RAW_KW => return false,
            SyntaxKind::MUT_KW => has_mut = true,
            _ => {}
        }
    }
    if has_mut != mutability.expects_mut() {
        return false;
    }
    let Some(inner) = e.last_child() else {
        return false;
    };
    let inner = ast_utils::peel_parens(&inner);
    if is_empty_array_expr(&inner) {
        return true;
    }
    if inner.kind() == SyntaxKind::INDEX_EXPR {
        let mut exprs = inner.children().filter(|c| ast::Expr::can_cast(c.kind()));
        if let (Some(base), Some(idx)) = (exprs.next(), exprs.next())
            && is_empty_array_expr(&ast_utils::peel_parens(&base))
        {
            let idx = ast_utils::peel_parens(&idx);
            if idx.kind() == SyntaxKind::RANGE_EXPR
                && idx.children().all(|c| !ast::Expr::can_cast(c.kind()))
            {
                return true;
            }
        }
    }
    false
}

fn is_unambiguous_empty_str_or_slice(arg: &SyntaxNode) -> bool {
    let a = ast_utils::peel_parens(arg);
    if let Some(s) = crate::syntax_adapter::parse_string_literal_value(&a) {
        return s.is_empty();
    }
    is_empty_slice_ref(&a, SliceMutability::Shared)
}

fn looks_like_slice_from_ref(mapper: &SyntaxNode) -> bool {
    ast_utils::peel_parens(mapper)
        .text()
        .to_string()
        .contains("from_ref")
}

fn emit_map_or_default(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    recv: &SyntaxNode,
    mapper: &SyntaxNode,
    via_ufcs: bool,
    downgrade_note: Option<&'static str>,
) {
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}.map_or_default({})",
        sugg::recv(recv),
        sugg::reindent_node(mapper, target_indent, ctx)
    );
    let em = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .via_ufcs(via_ufcs)
        .preserved_holes(vec![recv.text_range(), mapper.text_range()]);
    if let Some(note) = downgrade_note {
        em.downgrade_to_check(note);
    }
}

impl DefaultSupplierKind {
    const fn map_or_default_note(self) -> Option<&'static str> {
        match self {
            Self::TraitDefault => None,
            Self::TypeQualifiedDefault => Some(
                "verify `<T>::default` delegates to `Default::default` and return type remains inferred",
            ),
            Self::StdEmptyNew => {
                Some("verify return type inference does not rely on explicit empty constructor")
            }
        }
    }

    const fn get_or_insert_default_note(self) -> Option<&'static str> {
        match self {
            Self::TraitDefault => None,
            Self::TypeQualifiedDefault => Some(
                "verify `<T>::default` delegates to `Default::default` and receiver is `Option<T>`",
            ),
            Self::StdEmptyNew => Some(
                "verify receiver is `Option<T>` and type inference does not rely on explicit empty constructor",
            ),
        }
    }
}

fn check_map_or_default(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    match (strip_raw_ident(m.text()), args.as_slice()) {
        ("unwrap_or_default", []) => {
            let Some((inner_recv, map_args, via_ufcs, _qual)) =
                ast_utils::match_method_or_ufcs(&recv, "map")
            else {
                return;
            };
            let [map_arg] = map_args.as_slice() else {
                return;
            };
            emit_map_or_default(n, ctx, &inner_recv, map_arg, via_ufcs, None);
        }
        ("unwrap_or_else", [supplier]) => {
            let Some(kind) =
                classify_default_supplier(supplier, ctx, DefaultSupplierArity::AllowWildcardArg)
            else {
                return;
            };
            let Some((inner_recv, map_args, via_ufcs, _qual)) =
                ast_utils::match_method_or_ufcs(&recv, "map")
            else {
                return;
            };
            let [map_arg] = map_args.as_slice() else {
                return;
            };
            emit_map_or_default(
                n,
                ctx,
                &inner_recv,
                map_arg,
                via_ufcs,
                kind.map_or_default_note(),
            );
        }
        ("map_or_else", [supplier, mapper]) => {
            let Some(kind) =
                classify_default_supplier(supplier, ctx, DefaultSupplierArity::AllowWildcardArg)
            else {
                ctx.reject(
                    n,
                    "first argument to `map_or_else` is not a recognized `Default` supplier",
                );
                return;
            };
            emit_map_or_default(n, ctx, &recv, mapper, false, kind.map_or_default_note());
        }
        ("map_or", [default_arg, mapper]) if is_unambiguous_empty_str_or_slice(default_arg) => {
            if looks_like_slice_from_ref(mapper) {
                return;
            }
            emit_map_or_default(
                n,
                ctx,
                &recv,
                mapper,
                false,
                Some("verify receiver is `Option`/`Result` and return type implements `Default`"),
            );
        }
        _ => {}
    }
}

const OPTION_TAKE_IF: RuleSpec = RuleSpec {
    id: "option-take-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["as_ref", "is_some_and", "take"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::IfExpr(green_masks::IF_CONDITIONAL_POP_OR_TAKE)],
        ..DispatchHints::DEFAULT
    },
    check: check_option_take_if,
};

fn check_option_take_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    check_conditional_pop_or_take(n, ctx, &[("as_ref", "take", "take_if")], "Option");
}

const MAP_OR_UNWRAP_OR_METHODS: &[MethodDispatch] = &[
    MethodDispatch {
        name: "map_or",
        shape: MethodShape::args(2),
    },
    MethodDispatch {
        name: "unwrap_or",
        shape: MethodShape::args(1).with_recv(RecvShape::MethodCallOrCall),
    },
];

const OPTION_IS_NONE_OR: RuleSpec = RuleSpec {
    id: "option-is-none-or",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    dispatch: DispatchHints {
        methods: MAP_OR_UNWRAP_OR_METHODS,
        ..DispatchHints::DEFAULT
    },
    check: check_option_is_none_or,
};

#[derive(Clone, Copy)]
enum BoolArgPeel {
    ParensOnly,
    BlocksAndParens,
}

struct BoolCombinatorMatch {
    target_recv: SyntaxNode,
    pred: SyntaxNode,
    via_ufcs: bool,
}

fn match_map_or_bool_combinator(
    n: &SyntaxNode,
    bool_lit: &str,
    peel: BoolArgPeel,
) -> Option<BoolCombinatorMatch> {
    let (recv, m, args) = ast_utils::match_method_call(n)?;
    let matches_bool = |arg: &SyntaxNode| {
        let peeled = match peel {
            BoolArgPeel::BlocksAndParens => ast_utils::peel_blocks_and_parens(arg),
            BoolArgPeel::ParensOnly => ast_utils::peel_parens(arg),
        };
        peeled.text() == bool_lit
    };
    match (strip_raw_ident(m.text()), args.as_slice()) {
        ("map_or", [default_arg, pred]) if matches_bool(default_arg) => Some(BoolCombinatorMatch {
            target_recv: recv,
            pred: pred.clone(),
            via_ufcs: false,
        }),
        ("unwrap_or", [default_arg]) if matches_bool(default_arg) => {
            let (inner_recv, map_args, via_ufcs, _) =
                ast_utils::match_method_or_ufcs(&recv, "map")?;
            let [pred] = map_args.as_slice() else {
                return None;
            };
            Some(BoolCombinatorMatch {
                target_recv: inner_recv,
                pred: pred.clone(),
                via_ufcs,
            })
        }
        _ => None,
    }
}

fn check_option_is_none_or(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(matched) = match_map_or_bool_combinator(n, "true", BoolArgPeel::BlocksAndParens)
    else {
        return;
    };
    if is_known_std_result_expr(&matched.target_recv, ctx) {
        ctx.reject(
            n,
            "receiver appears to be `Result<T, E>`, which has no `is_err_or` equivalent in std",
        );
        return;
    }
    let is_opt = is_known_std_option_expr(&matched.target_recv, ctx);
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}.is_none_or({})",
        sugg::recv(&matched.target_recv),
        sugg::reindent_node(&matched.pred, target_indent, ctx)
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .via_ufcs(matched.via_ufcs)
        .preserved_holes(vec![
            matched.target_recv.text_range(),
            matched.pred.text_range(),
        ])
        .downgrade_if(
            !is_opt,
            "receiver type is unknown without rustc: verify it is `Option<T>` (`Result<T, E>` has no `is_none_or` equivalent in std)",
        );
}

const OPTION_IS_SOME_AND: RuleSpec = RuleSpec {
    id: "option-is-some-and",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    dispatch: DispatchHints {
        methods: MAP_OR_UNWRAP_OR_METHODS,
        ..DispatchHints::DEFAULT
    },
    check: check_option_is_some_and,
};

fn check_option_is_some_and(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(matched) = match_map_or_bool_combinator(n, "false", BoolArgPeel::ParensOnly) else {
        return;
    };
    let is_res = is_known_std_result_expr(&matched.target_recv, ctx);
    let is_opt = !is_res && is_known_std_option_expr(&matched.target_recv, ctx);
    let method = if is_res { "is_ok_and" } else { "is_some_and" };
    let target_indent = ctx.line_indent(n);
    let repl = format!(
        "{}.{method}({})",
        sugg::recv(&matched.target_recv),
        sugg::reindent_node(&matched.pred, target_indent, ctx)
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .via_ufcs(matched.via_ufcs)
        .preserved_holes(vec![
            matched.target_recv.text_range(),
            matched.pred.text_range(),
        ])
        .downgrade_if(is_res, "verify receiver is `Result<T, E>` for `is_ok_and`")
        .downgrade_if(
            !is_res && !is_opt,
            "receiver type is unknown without rustc: verify it is `Option<T>` (use `Result::is_ok_and` for `Result<T, E>`)",
        );
}

const OPTION_GET_OR_INSERT_DEFAULT: RuleSpec = RuleSpec {
    id: "option-get-or-insert-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["get_or_insert_with"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "get_or_insert_with",
            shape: MethodShape::args(1).with_arg0(Arg0Shape::PathOrClosure),
        }],
        ..DispatchHints::DEFAULT
    },
    check: check_option_get_or_insert_default,
};

fn check_option_get_or_insert_default(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [supplier] = args.as_slice() else {
        return;
    };
    if strip_raw_ident(m.text()) != "get_or_insert_with" {
        return;
    }
    let Some(kind) = classify_default_supplier(supplier, ctx, DefaultSupplierArity::ZeroArgOnly)
    else {
        ctx.reject(
            n,
            "argument to `get_or_insert_with` is not a recognized `Default` supplier",
        );
        return;
    };
    let repl = format!("{}.get_or_insert_default()", sugg::recv(&recv));
    let em = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
    if let Some(note) = kind.get_or_insert_default_note() {
        em.downgrade_to_check(note);
    }
}

const OPTION_AS_SLICE: RuleSpec = RuleSpec {
    id: "option-as-slice",
    root_kinds: &[SyntaxKind::MATCH_EXPR, SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["from_ref", "from_mut"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "map_or",
                shape: MethodShape::args(2),
            },
            MethodDispatch {
                name: "unwrap_or",
                shape: MethodShape::args(1).with_recv(RecvShape::MethodCallOrCall),
            },
            MethodDispatch {
                name: "unwrap_or_default",
                shape: MethodShape::args(0).with_recv(RecvShape::MethodCallOrCall),
            },
        ],
        ..DispatchHints::DEFAULT
    },
    check: check_option_as_slice,
};

fn slice_from_fn_kind(node: &SyntaxNode, ctx: &RuleCtx<'_>) -> Option<SliceMutability> {
    let p = ast_utils::peel_parens(node);
    if ctx.resolves_to(&p, &["core::slice::from_ref", "std::slice::from_ref"]) == Tri::Yes {
        Some(SliceMutability::Shared)
    } else if ctx.resolves_to(&p, &["core::slice::from_mut", "std::slice::from_mut"]) == Tri::Yes {
        Some(SliceMutability::Mutable)
    } else {
        None
    }
}

fn is_empty_slice_expr(expr: &SyntaxNode, mutability: SliceMutability) -> bool {
    is_empty_slice_ref(&ast_utils::peel_blocks_and_parens(expr), mutability)
}

fn is_slice_from_mapper(arg: &SyntaxNode, mutability: SliceMutability, ctx: &RuleCtx<'_>) -> bool {
    if slice_from_fn_kind(arg, ctx) == Some(mutability) {
        return true;
    }
    let Some((param, body)) = ast_utils::match_closure_1(arg) else {
        return false;
    };
    let body = ast_utils::peel_blocks_and_parens(&body);
    let Some((callee, c_args)) = ast_utils::match_call(&body) else {
        return false;
    };
    let [arg0] = c_args.as_slice() else {
        return false;
    };
    slice_from_fn_kind(&callee, ctx) == Some(mutability)
        && ast_utils::path_eq_segments(&ast_utils::peel_parens(arg0), &[&param])
}

fn peel_borrow_recv(expr: &SyntaxNode, mutability: SliceMutability) -> SyntaxNode {
    let peeled = ast_utils::peel_parens(expr);
    if peeled.kind() == SyntaxKind::REF_EXPR {
        let has_mut = peeled
            .children_with_tokens()
            .any(|el| el.kind() == SyntaxKind::MUT_KW);
        if (mutability == SliceMutability::Shared || has_mut)
            && let Some(inner) = peeled.last_child()
        {
            return inner;
        }
    }
    expr.clone()
}

fn match_as_ref_or_mut_call(expr: &SyntaxNode) -> Option<(SyntaxNode, SliceMutability)> {
    let (opt_recv, am, a_args) = ast_utils::match_method_call(expr)?;
    if !a_args.is_empty() {
        return None;
    }
    let mutability = match strip_raw_ident(am.text()) {
        "as_ref" => SliceMutability::Shared,
        "as_mut" => SliceMutability::Mutable,
        _ => return None,
    };
    Some((opt_recv, mutability))
}

fn match_option_as_slice_some_arm(
    pat: &SyntaxNode,
    val: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<SliceMutability> {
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
    let [arg0] = args.as_slice() else {
        return None;
    };
    if !ast_utils::path_eq_segments(&ast_utils::peel_parens(arg0), &[ident]) {
        return None;
    }
    let mutability = slice_from_fn_kind(&callee, ctx)?;
    if is_ref && is_mut != mutability.expects_mut() {
        return None;
    }
    Some(mutability)
}

fn match_option_as_slice_none_arm(
    pat: &SyntaxNode,
    val: &SyntaxNode,
    mutability: SliceMutability,
) -> bool {
    ast_utils::path_eq_segments(&ast_utils::peel_parens(pat), &["None"])
        && is_empty_slice_expr(val, mutability)
}

fn emit_option_as_slice(
    n: &SyntaxNode,
    recv: &SyntaxNode,
    mutability: SliceMutability,
    ctx: &mut RuleCtx<'_>,
) {
    let repl = format!("{}.{}()", sugg::recv(recv), mutability.method_name());
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .specificity(30)
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
}

fn check_option_as_slice_match(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(m) = ast::MatchExpr::cast(n.clone()) else {
        return;
    };
    let Some(scrut) = m.expr() else { return };
    let Some(arms) = ast_utils::unguarded_match_arms(n) else {
        return;
    };
    let [arm0, arm1] = arms.as_slice() else {
        return;
    };
    if ctx.is_unshadowed_prelude("Some", n) == Tri::No
        || ctx.is_unshadowed_prelude("None", n) == Tri::No
    {
        return;
    }
    let matched = match_option_as_slice_some_arm(&arm0.0, &arm0.1, ctx)
        .filter(|&mutability| match_option_as_slice_none_arm(&arm1.0, &arm1.1, mutability))
        .or_else(|| {
            match_option_as_slice_some_arm(&arm1.0, &arm1.1, ctx)
                .filter(|&mutability| match_option_as_slice_none_arm(&arm0.0, &arm0.1, mutability))
        });
    if let Some(mutability) = matched {
        let base = peel_borrow_recv(scrut.syntax(), mutability);
        emit_option_as_slice(n, &base, mutability, ctx);
    }
}

fn match_option_as_slice_mapped_unwrap(
    recv: &SyntaxNode,
    empty_arg: Option<&SyntaxNode>,
    ctx: &RuleCtx<'_>,
) -> Option<(SyntaxNode, SliceMutability)> {
    let (map_recv, map_args, via_ufcs, _) = ast_utils::match_method_or_ufcs(recv, "map")?;
    let [map_arg] = map_args.as_slice() else {
        return None;
    };
    if via_ufcs {
        return None;
    }
    let (opt_recv, mutability) = match_as_ref_or_mut_call(&map_recv)?;
    let empty_ok = empty_arg.is_none_or(|arg| is_empty_slice_expr(arg, mutability));
    (empty_ok && is_slice_from_mapper(map_arg, mutability, ctx)).then_some((opt_recv, mutability))
}

fn check_option_as_slice_method(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let matched = match (strip_raw_ident(m.text()), args.as_slice()) {
        ("map_or", [empty_arg, mapper]) => {
            let Some((opt_recv, mutability)) = match_as_ref_or_mut_call(&recv) else {
                return;
            };
            (is_empty_slice_expr(empty_arg, mutability)
                && is_slice_from_mapper(mapper, mutability, ctx))
            .then_some((opt_recv, mutability))
        }
        ("unwrap_or", [empty_arg]) => {
            match_option_as_slice_mapped_unwrap(&recv, Some(empty_arg), ctx)
        }
        ("unwrap_or_default", []) => match_option_as_slice_mapped_unwrap(&recv, None, ctx),
        _ => None,
    };
    if let Some((opt_recv, mutability)) = matched {
        emit_option_as_slice(n, &opt_recv, mutability, ctx);
    }
}

fn check_option_as_slice(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match n.kind() {
        SyntaxKind::MATCH_EXPR => check_option_as_slice_match(n, ctx),
        SyntaxKind::METHOD_CALL_EXPR => check_option_as_slice_method(n, ctx),
        _ => {}
    }
}

const RESULT_OPTION_INSPECT: RuleSpec = RuleSpec {
    id: "result-option-inspect",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map", "map_err"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "map",
                shape: MethodShape::args(1).with_arg0(Arg0Shape::ClosureBlockBody),
            },
            MethodDispatch {
                name: "map_err",
                shape: MethodShape::args(1).with_arg0(Arg0Shape::ClosureBlockBody),
            },
        ],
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

fn any_arg_passes_ident_by_value(args: &[SyntaxNode], ident: &str) -> bool {
    args.iter()
        .any(|a| ast_utils::path_eq_segments(&ast_utils::peel_parens(a), &[ident]))
}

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
                    if any_arg_passes_ident_by_value(&args, ident) {
                        return true;
                    }
                }
            }
            SyntaxKind::CALL_EXPR => {
                if let Some((_, args)) = ast_utils::match_call(&sub)
                    && any_arg_passes_ident_by_value(&args, ident)
                {
                    return true;
                }
            }
            SyntaxKind::BIN_EXPR => {
                let is_assign = sub
                    .children_with_tokens()
                    .any(|el| is_assignment_op_kind(el.kind()));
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
        && let [.., owner, _] = segs.as_slice()
        && matches!(
            owner.as_str(),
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

#[derive(Debug, PartialEq, Eq)]
enum StripTailOutcome {
    Rewritten(String),
    CommentBetweenStmtAndTail,
    InvalidSpan,
}

fn strip_trailing_binding_from_block(
    block: &ast::BlockExpr,
    last_stmt: &SyntaxNode,
    tail: &SyntaxNode,
) -> StripTailOutcome {
    let b_start = usize::from(block.syntax().text_range().start());
    let (Some(last_end), Some(tail_start), Some(tail_end)) = (
        usize::from(last_stmt.text_range().end()).checked_sub(b_start),
        usize::from(tail.text_range().start()).checked_sub(b_start),
        usize::from(tail.text_range().end()).checked_sub(b_start),
    ) else {
        return StripTailOutcome::InvalidSpan;
    };
    let block_text = block.syntax().text().to_string();
    let Some(between) = block_text.get(last_end..tail_start) else {
        return StripTailOutcome::InvalidSpan;
    };
    if between.contains("//") || between.contains("/*") {
        return StripTailOutcome::CommentBetweenStmtAndTail;
    }
    let (Some(before_tail), Some(after_tail)) =
        (block_text.get(..last_end), block_text.get(tail_end..))
    else {
        return StripTailOutcome::InvalidSpan;
    };
    StripTailOutcome::Rewritten(format!("{before_tail}{after_tail}"))
}

struct InspectClosureBody {
    move_prefix: &'static str,
    param_raw: String,
    new_block: String,
    stmt_ranges: Vec<TextRange>,
}

fn extract_inspect_closure_body(
    n: &SyntaxNode,
    arg: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<InspectClosureBody> {
    let ast_utils::SimpleClosure1 {
        closure,
        param_tok,
        body,
    } = ast_utils::match_simple_closure_1(arg)?;
    let param_raw = param_tok.text().to_string();
    let param = strip_raw_ident(&param_raw);

    let block = ast::BlockExpr::cast(ast_utils::peel_parens(&body))?;
    let stmt_list = ast_utils::plain_block_stmt_list(&block)?;
    let tail = stmt_list.tail_expr()?;
    if !ast_utils::path_eq_segments(&ast_utils::peel_parens(tail.syntax()), &[param]) {
        return None;
    }
    let stmts: Vec<_> = stmt_list.statements().collect();
    let last_stmt = stmts.last()?;
    if !stmts
        .iter()
        .any(|s| ast_utils::mentions_ident(s.syntax(), param))
    {
        ctx.reject(
            n,
            "closure statements do not inspect the bound value (likely an adapter such as `FutureExt::map`)",
        );
        return None;
    }
    if stmts.iter().any(|s| {
        subtree_has_escaping_control_flow(s.syntax())
            || stmt_mutates_consumes_or_shadows_ident(s.syntax(), param)
    }) {
        ctx.reject(
            n,
            "closure mutates, passes by value, shadows, or escapes with control flow around the inspected binding",
        );
        return None;
    }

    let new_block =
        match strip_trailing_binding_from_block(&block, last_stmt.syntax(), tail.syntax()) {
            StripTailOutcome::Rewritten(rewritten) => rewritten,
            StripTailOutcome::CommentBetweenStmtAndTail => {
                ctx.reject(
                    n,
                    "comments between statement and trailing binding would be dropped",
                );
                return None;
            }
            StripTailOutcome::InvalidSpan => return None,
        };
    let move_prefix = if closure.move_token().is_some() {
        "move "
    } else {
        ""
    };
    let stmt_ranges = stmts.iter().map(|s| s.syntax().text_range()).collect();
    Some(InspectClosureBody {
        move_prefix,
        param_raw,
        new_block,
        stmt_ranges,
    })
}

fn check_result_option_inspect(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    let inspect_method = match m_name {
        "map" => "inspect",
        "map_err" => "inspect_err",
        _ => return,
    };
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

    let Some(closure_body) = extract_inspect_closure_body(n, arg, ctx) else {
        return;
    };
    let mut holes = Vec::with_capacity(1 + closure_body.stmt_ranges.len());
    holes.push(recv.text_range());
    holes.extend(closure_body.stmt_ranges);
    let repl = format!(
        "{}.{inspect_method}({}|{}| {})",
        sugg::recv(&recv),
        closure_body.move_prefix,
        closure_body.param_raw,
        closure_body.new_block
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
}

const OPTION_UNZIP: RuleSpec = RuleSpec {
    id: "option-unzip",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Some", "None"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_option_unzip,
};

fn is_option_none_expr_or_pat(node: &SyntaxNode) -> bool {
    is_option_variant_path_syntactic(&ast_utils::peel_parens(node), "None")
}

fn extract_option_some_call_1(node: &SyntaxNode) -> Option<SyntaxNode> {
    let e = ast_utils::peel_blocks_and_parens(node);
    let (callee, args) = ast_utils::match_call(&e)?;
    if args.len() == 1 && is_option_variant_path_syntactic(&callee, "Some") {
        args.into_iter().next()
    } else {
        None
    }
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
    let [f0, f1] = fields.as_slice() else {
        return false;
    };
    is_option_none_expr_or_pat(f0.syntax()) && is_option_none_expr_or_pat(f1.syntax())
}

fn is_some_pair_to_some_pair_arm(pat: &SyntaxNode, val: &SyntaxNode) -> bool {
    let Some(inner) = ast_utils::extract_tuple_pat_1(pat, "Some") else {
        return false;
    };
    let Some(tp) = ast::TuplePat::cast(ast_utils::peel_parens(&inner)) else {
        return false;
    };
    let pfields: Vec<ast::Pat> = tp.fields().collect();
    let [ast::Pat::IdentPat(pa), ast::Pat::IdentPat(pb)] = pfields.as_slice() else {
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
    let [v0, v1] = vfields.as_slice() else {
        return false;
    };
    let (Some(va), Some(vb)) = (
        extract_option_some_call_1(v0.syntax()),
        extract_option_some_call_1(v1.syntax()),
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
    let [arm0, arm1] = arms.as_slice() else {
        return;
    };
    let matches_unzip = (is_some_pair_to_some_pair_arm(&arm0.0, &arm0.1)
        && is_none_to_none_pair_arm(&arm1.0, &arm1.1))
        || (is_some_pair_to_some_pair_arm(&arm1.0, &arm1.1)
            && is_none_to_none_pair_arm(&arm0.0, &arm0.1));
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
    let emit_span = ast_utils::non_attr_range(n);
    if ast_utils::has_comment_outside_in_span(
        n,
        TextRange::new(emit_span.start(), n.text_range().end()),
        &[scrut_range],
    ) {
        ctx.reject(n, "comments inside `match` arms would be dropped");
        return;
    }
    let repl = format!("{}.unzip()", sugg::recv(scrut.syntax()));
    ctx.emit(emit_span, Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![scrut_range]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::FileContext;
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;
    use crate::rule::Applicability;
    use crate::rules::{MacroNames, legacy_method_shape_for_rule};
    use crate::syntax_adapter::{RustEdition, parse_source_file};

    #[test]
    fn rules_declare_wave1_dispatch_hints_matching_legacy_shims() {
        for spec in RULES {
            let d = spec.dispatch;
            assert!(
                d.method_names.is_empty(),
                "`{}` must use declarative `methods` instead of legacy `method_names`",
                spec.id
            );
            assert_eq!(
                d.macro_names,
                MacroNames::Wildcard,
                "`{}` must use declarative `macros` instead of legacy `macro_names`",
                spec.id
            );
            let expected_kind_gate = if spec.id == "result-option-inspect" {
                KindGreenGate::Inspect
            } else {
                KindGreenGate::None
            };
            assert_eq!(
                d.kind_gate, expected_kind_gate,
                "`{}` must use declarative `kind_gates` instead of legacy `kind_gate`",
                spec.id
            );
            assert!(
                d.dep_gate.is_none(),
                "`{}` must use declarative `deps` instead of legacy `dep_gate`",
                spec.id
            );
            assert_eq!(d.attr_mask, green_masks::WILDCARD);
            assert_eq!(d.bin_expr_mask, green_masks::WILDCARD);
            assert_eq!(d.stmt_list_mask, green_masks::WILDCARD);
            assert_eq!(d.if_expr_mask, green_masks::WILDCARD);
            for md in d.methods {
                assert_eq!(
                    md.shape,
                    legacy_method_shape_for_rule(spec.id, md.name),
                    "method shape drift for `{}`.`{}`",
                    spec.id,
                    md.name
                );
            }
        }

        assert_eq!(
            OPTION_TAKE_IF.dispatch.kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_CONDITIONAL_POP_OR_TAKE
        );
        assert_eq!(
            OPTION_TAKE_IF
                .dispatch
                .extra_required_node_kinds(SyntaxKind::IF_EXPR),
            &[SyntaxKind::METHOD_CALL_EXPR]
        );
        let inspect_shape = MethodShape::args(1).with_arg0(Arg0Shape::ClosureBlockBody);
        assert_eq!(
            RESULT_OPTION_INSPECT.dispatch.methods,
            &[
                MethodDispatch {
                    name: "map",
                    shape: inspect_shape,
                },
                MethodDispatch {
                    name: "map_err",
                    shape: inspect_shape,
                },
            ]
        );
    }

    #[test]
    fn strip_trailing_binding_from_block_handles_rewrites_comments_and_out_of_order_spans() {
        let parsed = parse_source_file(
            "fn f(v: i32) -> i32 { let before = 0; { let _ = v; v } }",
            RustEdition::Edition2024,
        );
        let blocks: Vec<ast::BlockExpr> = parsed
            .root
            .descendants()
            .filter_map(ast::BlockExpr::cast)
            .collect();
        let outer_stmt = blocks[0]
            .stmt_list()
            .and_then(|sl| sl.statements().next())
            .expect("outer let stmt");
        let inner_block = &blocks[1];
        let inner_sl = inner_block.stmt_list().expect("inner stmt list");
        let inner_stmt = inner_sl.statements().next().expect("inner stmt");
        let inner_tail = inner_sl.tail_expr().expect("inner tail");

        assert_eq!(
            strip_trailing_binding_from_block(
                inner_block,
                inner_stmt.syntax(),
                inner_tail.syntax()
            ),
            StripTailOutcome::Rewritten("{ let _ = v; }".to_string())
        );
        assert_eq!(
            strip_trailing_binding_from_block(
                inner_block,
                outer_stmt.syntax(),
                inner_tail.syntax()
            ),
            StripTailOutcome::InvalidSpan
        );
        assert_eq!(
            strip_trailing_binding_from_block(
                inner_block,
                inner_tail.syntax(),
                inner_stmt.syntax()
            ),
            StripTailOutcome::InvalidSpan
        );

        let commented = parse_source_file(
            "fn g(v: i32) -> i32 { let _ = v; /* keep */ v }",
            RustEdition::Edition2024,
        );
        let block = commented
            .root
            .descendants()
            .find_map(ast::BlockExpr::cast)
            .expect("block");
        let sl = block.stmt_list().expect("stmt list");
        let stmt = sl.statements().next().expect("stmt");
        let tail = sl.tail_expr().expect("tail");
        assert_eq!(
            strip_trailing_binding_from_block(&block, stmt.syntax(), tail.syntax()),
            StripTailOutcome::CommentBetweenStmtAndTail
        );
    }

    #[test]
    fn emit_builder_preserves_downgrade_notes_for_option_result_rules() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let src = r#"
pub struct Unknown;
impl Unknown {
    pub fn map_or<T>(self, default: T, _f: impl FnOnce(i32) -> T) -> T { default }
}

pub fn demo(
    opt: Option<i32>,
    res: Result<i32, ()>,
    unk: Unknown,
    slot: &mut Option<String>,
    slot2: &mut Option<String>,
    opt_s: Option<&str>,
) {
    let _ = opt.map_or(false, |v| v > 0);
    let _ = res.map_or(false, |v| v > 0);
    let _ = unk.map_or(false, |v| v > 0);
    let _ = slot.get_or_insert_with(Default::default);
    let _ = slot2.get_or_insert_with(String::new);
    let _ = opt_s.map_or_else(Default::default, str::len);
    let _ = opt_s.map_or_else(usize::default, str::len);
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let some_and: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "option-is-some-and")
            .collect();
        let some_and_base = "verify receiver is `Option<T>` (for `Result<T, E>`, use `Result::is_ok_and` / `is_err_and`)";
        assert_eq!(some_and.len(), 3, "some_and: {some_and:?}");
        assert_eq!(
            some_and[0].suggested_replacement.as_deref(),
            Some("opt.is_some_and(|v| v > 0)")
        );
        assert_eq!(
            some_and[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(some_and[0].check_condition.as_deref(), Some(some_and_base));
        assert_eq!(
            some_and[1].suggested_replacement.as_deref(),
            Some("res.is_ok_and(|v| v > 0)")
        );
        assert_eq!(
            some_and[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            some_and[1].check_condition.as_deref(),
            Some(
                format!("{some_and_base}; verify receiver is `Result<T, E>` for `is_ok_and`")
                    .as_str()
            )
        );
        assert_eq!(
            some_and[2].suggested_replacement.as_deref(),
            Some("unk.is_some_and(|v| v > 0)")
        );
        assert_eq!(
            some_and[2].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            some_and[2].check_condition.as_deref(),
            Some(
                format!(
                    "{some_and_base}; receiver type is unknown without rustc: verify it is `Option<T>` (use `Result::is_ok_and` for `Result<T, E>`)"
                )
                .as_str()
            )
        );

        let get_or_ins: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "option-get-or-insert-default")
            .collect();
        let get_or_ins_base = "verify receiver is `Option<T>`";
        assert_eq!(get_or_ins.len(), 2, "get_or_ins: {get_or_ins:?}");
        assert_eq!(
            get_or_ins[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            get_or_ins[0].check_condition.as_deref(),
            Some(get_or_ins_base)
        );
        assert_eq!(
            get_or_ins[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            get_or_ins[1].check_condition.as_deref(),
            Some(
                format!(
                    "{get_or_ins_base}; verify receiver is `Option<T>` and type inference does not rely on explicit empty constructor"
                )
                .as_str()
            )
        );

        let map_or_def: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "map-or-default")
            .collect();
        let map_or_def_base = "verify receiver is `Option<T>` or `Result<T, E>`, the return type implements `Default`, and inference/coercion does not rely on the explicit default literal/constructor";
        assert_eq!(map_or_def.len(), 2, "map_or_def: {map_or_def:?}");
        assert_eq!(
            map_or_def[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            map_or_def[0].check_condition.as_deref(),
            Some(map_or_def_base)
        );
        assert_eq!(
            map_or_def[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            map_or_def[1].check_condition.as_deref(),
            Some(
                format!(
                    "{map_or_def_base}; verify `<T>::default` delegates to `Default::default` and return type remains inferred"
                )
                .as_str()
            )
        );
    }
}
