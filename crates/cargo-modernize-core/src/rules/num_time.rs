//! Numeric (`NonZero*`, integer bit ops) and time (`Duration`) modernization rules.

use super::{
    Arg0Shape, DetectorFilter, DispatchHints, KindGate, MethodDispatch, MethodShape, RecvShape,
    RuleCtx, RuleSpec, is_else_if_branch,
};
use crate::inventory::RustMinorVersion;
use crate::preds::{ConstIntTy, ConstIntVal, Tri, eval_const_int_typed, same_pure_expr};
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg;
use crate::syntax_adapter::ast::{HasGenericArgs, HasGenericParams, HasLoopBody, HasName};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, MAX_AST_DEPTH, SyntaxKind, SyntaxNode, ast, ast_utils, is_noise_kind,
    parse_int_literal_node, parse_string_literal_value, strip_raw_ident,
};
use rustc_hash::FxHashSet;

pub(crate) const RULES: &[RuleSpec] = &[
    NONZERO_MIN_MAX,
    NONZERO_CONST_BLOCK,
    DURATION_UNITS,
    INT_LOWEST_HIGHEST_ONE,
    UINT_BIT_WIDTH,
];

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

const NONZERO_MIN_MAX: RuleSpec = RuleSpec {
    id: "nonzero-min-max",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::TRY_EXPR],
    filter: DetectorFilter::any_ident(NONZERO_IDENTS),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "unwrap",
                shape: MethodShape::ANY.with_recv(RecvShape::CallExpr),
            },
            MethodDispatch {
                name: "expect",
                shape: MethodShape::ANY.with_recv(RecvShape::CallExpr),
            },
        ],
        kind_gates: &[KindGate::NonZeroTry],
        ..DispatchHints::DEFAULT
    },
    check: check_nonzero_min_max,
};

const NONZERO_CONST_BLOCK: RuleSpec = RuleSpec {
    id: "nonzero-const-block",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::TRY_EXPR],
    filter: DetectorFilter::any_ident(NONZERO_IDENTS),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "unwrap",
                shape: MethodShape::ANY.with_recv(RecvShape::CallExpr),
            },
            MethodDispatch {
                name: "expect",
                shape: MethodShape::ANY.with_recv(RecvShape::CallExpr),
            },
        ],
        kind_gates: &[KindGate::NonZeroTry],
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

fn lookup_nonzero_spec(name: &str) -> Option<&'static NonZeroSpec> {
    NONZERO_SPECS.iter().find(|s| s.nz_name == name)
}

fn lookup_nonzero_spec_by_prim(prim: &str) -> Option<&'static NonZeroSpec> {
    NONZERO_SPECS.iter().find(|s| s.int_ty.prim_name() == prim)
}

fn nonzero_resolve_targets(
    spec: &'static NonZeroSpec,
    is_generic: bool,
) -> &'static [&'static str] {
    if is_generic {
        &["core::num::NonZero", "std::num::NonZero"]
    } else {
        &spec.targets[..]
    }
}

enum NonZeroPrimRef {
    Bare(&'static str, SyntaxNode),
    Qualified(SyntaxNode),
}

impl NonZeroPrimRef {
    fn resolve(&self, spec: &NonZeroSpec, ctx: &RuleCtx<'_>) -> Tri {
        match self {
            Self::Bare(prim, at) => ctx.is_primitive_unshadowed(prim, at),
            Self::Qualified(path_node) => ctx.resolves_to(path_node, &spec.prim_targets),
        }
    }
}

struct NonZeroNewMatch {
    qual: ast::Path,
    spec: &'static NonZeroSpec,
    arg: SyntaxNode,
    generic_prim: Option<NonZeroPrimRef>,
}

fn extract_nonzero_site(n: &SyntaxNode) -> Option<(NonZeroNewMatch, bool)> {
    if n.kind() == SyntaxKind::TRY_EXPR {
        return match_nonzero_ok_or_try(n).map(|nz| (nz, true));
    }
    let (recv, m, args) = ast_utils::match_method_call(n)?;
    if !is_unwrap_or_literal_expect(strip_raw_ident(m.text()), &args) {
        return None;
    }
    match_nonzero_new_call(&recv).map(|nz| (nz, false))
}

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

fn match_nonzero_ok_or_try(n: &SyntaxNode) -> Option<NonZeroNewMatch> {
    let try_expr = ast::TryExpr::cast(n.clone())?;
    let inner = try_expr.expr()?;
    let (recv, m, args) = ast_utils::match_method_call(&ast_utils::peel_parens(inner.syntax()))?;
    let [arg] = args.as_slice() else {
        return None;
    };
    if strip_raw_ident(m.text()) != "ok_or"
        || parse_string_literal_value(&ast_utils::peel_parens(arg)).is_none()
    {
        return None;
    }
    match_nonzero_new_call(&recv)
}

fn is_unwrap_or_literal_expect(method_name: &str, args: &[SyntaxNode]) -> bool {
    match (method_name, args) {
        ("unwrap", []) => true,
        ("expect", [arg]) => parse_string_literal_value(&ast_utils::peel_parens(arg)).is_some(),
        _ => false,
    }
}

fn nonzero_min_max_assoc(
    spec: &NonZeroSpec,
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
            let qual_node = path.qualifier()?.syntax().clone();
            let prim_ref = if is_bare {
                Some(NonZeroPrimRef::Bare(spec.int_ty.prim_name(), qual_node))
            } else {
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
    let Some((nz, is_try)) = extract_nonzero_site(n) else {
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
    if is_try {
        let note = if res == Tri::Yes {
            "removes fallible `.ok_or(...)?` error path; verify surrounding return type and error inference still compile"
        } else {
            "verify `NonZero*` resolves to the exact standard library `core::num` type and removing `.ok_or(...)?` still compiles"
        };
        ctx.emit(emit_range, Some(repl))
            .const_ok(true)
            .downgrade_to_check(note)
            .verified_by(VerifiedBy::Build);
        return;
    }
    let removed_prim_path = (!is_generic)
        .then_some(arg_prim.as_ref())
        .flatten()
        .and_then(|prim_ref| match prim_ref {
            NonZeroPrimRef::Bare(_, prim_path) => Some(prim_path),
            NonZeroPrimRef::Qualified(_) => None,
        });
    let eb = ctx.emit(emit_range, Some(repl)).const_ok(true);
    let eb = if let Some(prim_path) = removed_prim_path {
        eb.track_removed_import(prim_path)
    } else {
        eb
    };
    if res != Tri::Yes || gen_prim_res != Tri::Yes || arg_prim_res != Tri::Yes {
        eb.downgrade_to_check(
            "verify `NonZero*` and primitive integer type resolve to exact standard library items",
        )
        .verified_by(VerifiedBy::Build);
    }
}

fn is_screaming_const_ident(s: &str) -> bool {
    let [first, _, ..] = s.as_bytes() else {
        return false;
    };
    first.is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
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

fn collect_cond_let_pat_names(cond: &SyntaxNode, disallowed: &mut FxHashSet<String>) {
    for le in cond.descendants().filter_map(ast::LetExpr::cast) {
        if let Some(pat) = le.pat() {
            collect_pat_name_tokens(pat.syntax(), disallowed);
        }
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
                collect_cond_let_pat_names(cond.syntax(), disallowed);
            }
        } else if let Some(we) = ast::WhileExpr::cast(anc.clone()) {
            if let Some(cond) = we.condition() {
                collect_cond_let_pat_names(cond.syntax(), disallowed);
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

fn is_valid_const_path_ident(e: SyntaxNode, disallowed: &FxHashSet<String>) -> bool {
    if e.descendants()
        .any(|d| d.kind() == SyntaxKind::GENERIC_ARG_LIST)
    {
        return false;
    }
    let Some(pe) = ast::PathExpr::cast(e) else {
        return false;
    };
    let Some(path) = pe.path() else {
        return false;
    };
    let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
        return false;
    };
    let Some(first) = segs.first().map(String::as_str) else {
        return false;
    };
    let Some(last) = segs.last().map(String::as_str) else {
        return false;
    };
    if first == "Self" || (segs.len() == 1 && first == "self") {
        return false;
    }
    if segs.iter().any(|s| disallowed.contains(s)) {
        return false;
    }
    if let [.., prev, last_seg] = segs.as_slice()
        && last_seg == "MIN"
        && UNSIGNED_INT_TYS.contains(&prev.as_str())
    {
        return false;
    }
    is_screaming_const_ident(last)
}

fn inspect_const_path_expr(node: &SyntaxNode, disallowed: &FxHashSet<String>) -> (bool, bool) {
    let mut stack = vec![(node.clone(), 0usize)];
    let mut has_const_path = false;
    while let Some((cur, depth)) = stack.pop() {
        if depth >= MAX_AST_DEPTH {
            return (false, false);
        }
        let e = ast_utils::peel_parens(&cur);
        if parse_int_literal_node(&e).is_some() {
            continue;
        }
        match e.kind() {
            SyntaxKind::PATH_EXPR => {
                if !is_valid_const_path_ident(e, disallowed) {
                    return (false, false);
                }
                has_const_path = true;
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
                stack.push((inner, depth + 1));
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
                stack.push((rhs, depth + 1));
                stack.push((lhs, depth + 1));
            }
            _ => return (false, false),
        }
    }
    (true, has_const_path)
}

fn check_nonzero_const_block(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let in_const = ctx.in_const(n);
    if in_const != Some(false) {
        if in_const == Some(true) {
            ctx.reject(n, "expression is already inside a `const` context");
        }
        return;
    }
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
    let Some((nz, is_try)) = extract_nonzero_site(n) else {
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
    if nonzero_min_max_assoc(nz.spec, &nz.arg).is_some() {
        ctx.reject(
            n,
            "constant boundary is handled by `nonzero-min-max` (Rust 1.70)",
        );
        return;
    }

    if is_try {
        emit_nonzero_const_block_try(n, &nz, needs_parens, ctx);
    } else {
        emit_nonzero_const_block_unwrap(n, &nz, gen_prim_res, needs_parens, ctx);
    }
}

fn emit_nonzero_const_block_try(
    n: &SyntaxNode,
    nz: &NonZeroNewMatch,
    needs_parens: bool,
    ctx: &mut RuleCtx<'_>,
) {
    let Some(eval) = eval_const_int_typed(&nz.arg, nz.spec.int_ty) else {
        return;
    };
    if eval.value.is_zero() {
        return;
    }
    let res = ctx.resolves_to(
        nz.qual.syntax(),
        nonzero_resolve_targets(nz.spec, nz.generic_prim.is_some()),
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
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .downgrade_to_check(note)
        .verified_by(VerifiedBy::Build);
}

fn emit_nonzero_const_block_unwrap(
    n: &SyntaxNode,
    nz: &NonZeroNewMatch,
    gen_prim_res: Tri,
    needs_parens: bool,
    ctx: &mut RuleCtx<'_>,
) {
    let res = ctx.resolves_to(
        nz.qual.syntax(),
        nonzero_resolve_targets(nz.spec, nz.generic_prim.is_some()),
    );
    if res == Tri::No {
        return;
    }
    let range = ast_utils::non_attr_range(n);
    let Some(expr_text) = ctx
        .tree_text
        .get(usize::from(range.start())..usize::from(range.end()))
    else {
        return;
    };

    if let Some(eval) = eval_const_int_typed(&nz.arg, nz.spec.int_ty) {
        if eval.value.is_zero() {
            return;
        }
        let repl = format_const_block(expr_text, needs_parens);
        let needs_resolve_verify = res != Tri::Yes || gen_prim_res != Tri::Yes;
        let needs_ptr_width_verify = !needs_resolve_verify && !eval.portable_ptr_width;
        let eb = ctx
            .emit(range, Some(repl))
            .downgrade_if(
                needs_resolve_verify,
                "verify `NonZero*` resolves to `core::num::NonZero*`",
            )
            .downgrade_if(
                needs_ptr_width_verify,
                "verify constant fits target pointer width",
            );
        if needs_resolve_verify || needs_ptr_width_verify {
            eb.verified_by(VerifiedBy::Build);
        }
        return;
    }

    let disallowed = collect_non_const_path_idents(n, ctx);
    let (all_valid, has_const_path) = inspect_const_path_expr(&nz.arg, &disallowed);
    if all_valid && has_const_path {
        let repl = format_const_block(expr_text, needs_parens);
        let note = if res == Tri::Yes {
            "verify constant expression is non-zero and valid in a `const` block"
        } else {
            "verify `NonZero*` resolves to `core::num::NonZero*` and constant expression is non-zero in a `const` block"
        };
        ctx.emit(range, Some(repl))
            .downgrade_to_check(note)
            .verified_by(VerifiedBy::Build);
    }
}

const DURATION_UNITS: RuleSpec = RuleSpec {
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
    let [raw_arg] = args.as_slice() else {
        return;
    };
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
    let arg = ast_utils::peel_parens(raw_arg);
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
    let eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .specificity(30)
        .downgrade_if(
            res == Tri::Unknown,
            "verify `Duration` resolves to `core::time::Duration`",
        );
    if res == Tri::Unknown {
        eb.verified_by(VerifiedBy::Build);
    }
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

const INT_LOWEST_HIGHEST_ONE: RuleSpec = RuleSpec {
    id: "int-lowest-highest-one",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::IF_EXPR],
    filter: DetectorFilter::any_ident(&["trailing_zeros", "leading_zeros"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "then",
            shape: MethodShape::args(1)
                .with_recv(RecvShape::BinExpr)
                .with_arg0(Arg0Shape::ClosureExpr),
        }],
        kind_gates: &[KindGate::IfExpr(green_masks::IF_INT_LOWEST_HIGHEST_ONE)],
        ..DispatchHints::DEFAULT
    },
    check: check_int_lowest_highest_one,
};

const UINT_BIT_WIDTH: RuleSpec = RuleSpec {
    id: "uint-bit-width",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::all_idents(&["BITS", "leading_zeros"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::BinExpr(green_masks::BIN_UINT_BIT_WIDTH)],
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
        if let Some(recv) = match_leading_zeros_0(&rhs)
            && let Some((bits_expr, one_expr)) = ast_utils::match_bin_op(&lhs, SyntaxKind::MINUS)
            && parse_int_bits_path(&bits_expr, false)
            && match_int_lit_val(&one_expr, 1)
        {
            return Some(("highest_one", recv));
        }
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
        check_int_lowest_highest_one_then(n, ctx);
    } else {
        check_int_lowest_highest_one_if(n, ctx);
    }
}

fn check_int_lowest_highest_one_then(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else {
        return;
    };
    if strip_raw_ident(m.text()) != "then" {
        return;
    }
    let Some(target_x) = match_nonzero_cond(&recv, false) else {
        return;
    };
    let Some(closure) = ast::ClosureExpr::cast(ast_utils::peel_parens(arg)) else {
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
}

fn check_int_lowest_highest_one_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(if_expr) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    if is_else_if_branch(n) {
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
    let [some_arg] = some_args.as_slice() else {
        return;
    };
    if ctx.resolves_to(
        &ast_utils::peel_parens(&callee),
        &["core::option::Option::Some", "std::option::Option::Some"],
    ) == Tri::No
    {
        return;
    }
    let Some((method, bit_recv)) = match_one_pos_expr(some_arg) else {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::FileContext;
    use crate::engine::scan_file_default;
    use crate::rule::{Applicability, Confidence};
    use crate::rules::{KindGreenGate, MacroNames, legacy_method_shape_for_rule};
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
            assert_eq!(d.macro_names, MacroNames::Wildcard);
            assert_eq!(d.kind_gate, KindGreenGate::None);
            assert!(d.dep_gate.is_none());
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

        for spec in [&NONZERO_MIN_MAX, &NONZERO_CONST_BLOCK] {
            assert_eq!(spec.dispatch.kind_mask_for(SyntaxKind::TRY_EXPR), 1);
            assert_eq!(
                spec.dispatch
                    .extra_required_node_kinds(SyntaxKind::TRY_EXPR),
                &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::CALL_EXPR]
            );
        }
        assert_eq!(
            INT_LOWEST_HIGHEST_ONE
                .dispatch
                .kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_INT_LOWEST_HIGHEST_ONE
        );
        assert_eq!(
            INT_LOWEST_HIGHEST_ONE
                .dispatch
                .extra_required_node_kinds(SyntaxKind::IF_EXPR),
            &[SyntaxKind::BIN_EXPR]
        );
        assert_eq!(
            UINT_BIT_WIDTH.dispatch.kind_mask_for(SyntaxKind::BIN_EXPR),
            green_masks::BIN_UINT_BIT_WIDTH
        );
        assert_eq!(
            UINT_BIT_WIDTH
                .dispatch
                .extra_required_node_kinds(SyntaxKind::BIN_EXPR),
            &[SyntaxKind::PATH_EXPR, SyntaxKind::METHOD_CALL_EXPR]
        );
    }

    #[test]
    fn nonzero_min_max_tracks_collective_unused_prim_imports_and_preserves_type_uses() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);

        let collective_src = r#"
use core::num::NonZeroU32;
use core::primitive::u32;

pub fn both() -> (NonZeroU32, NonZeroU32) {
    (
        NonZeroU32::new(u32::MAX).unwrap(),
        NonZeroU32::new(u32::MAX).expect("nz"),
    )
}
"#;
        let collective_out = scan_file_default(collective_src, &fc, &cat.ast_rules);
        let hits: Vec<_> = collective_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "nonzero-min-max")
            .collect();
        assert_eq!(hits.len(), 2, "expected 2 nonzero-min-max hits: {hits:?}");
        for hit in &hits {
            assert_eq!(hit.applicability, Some(Applicability::MaybeIncorrect));
            assert_eq!(hit.confidence, Confidence::Check);
            assert_eq!(hit.verified_by, Some(VerifiedBy::Build));
            assert!(
                hit.check_condition
                    .as_deref()
                    .is_some_and(|c| c.contains("imported `u32` unused")),
                "expected collective unused-import note: {hit:?}"
            );
        }

        let retained_type_src = r#"
use core::num::NonZeroU32;
use core::primitive::u32;

pub fn keep_type(_x: u32) -> NonZeroU32 {
    NonZeroU32::new(u32::MAX).unwrap()
}
"#;
        let retained_out = scan_file_default(retained_type_src, &fc, &cat.ast_rules);
        let retained_hit = retained_out
            .findings
            .iter()
            .find(|f| f.rule_id == "nonzero-min-max")
            .expect("expected nonzero-min-max hit");
        assert_eq!(
            retained_hit.applicability,
            Some(Applicability::MachineApplicable),
            "remaining type-position `u32` use must keep MachineApplicable: {retained_hit:?}"
        );
    }

    #[test]
    fn inspect_const_path_expr_fails_closed_on_deep_nesting() {
        let shallow =
            parse_source_file("fn f() -> i32 { CONST_VAL + 1 }", RustEdition::Edition2024);
        let shallow_expr = shallow
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::BIN_EXPR)
            .expect("shallow bin expr");
        assert_eq!(
            inspect_const_path_expr(&shallow_expr, &FxHashSet::default()),
            (true, true)
        );

        let depth = MAX_AST_DEPTH + 16;
        let nested = format!("fn f() -> i32 {{ CONST_VAL{} }}", " + 1".repeat(depth));
        let parsed = parse_source_file(&nested, RustEdition::Edition2024);
        let expr = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::BIN_EXPR)
            .expect("deep bin expr");
        assert_eq!(
            inspect_const_path_expr(&expr, &FxHashSet::default()),
            (false, false)
        );
    }
}
