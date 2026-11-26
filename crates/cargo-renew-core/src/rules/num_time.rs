//! Numeric (`NonZero*`) and time (`Duration`) modernization rules.

use crate::preds::{Tri, eval_const_int_ast};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::syntax_adapter::ast::{HasGenericParams, HasName};
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, ast, ast_utils, is_noise_kind, parse_int_literal_node,
    parse_string_literal_value, strip_raw_ident,
};
use rustc_hash::FxHashSet;

pub(crate) const RULES: &[RuleSpec] = &[NONZERO_MIN_MAX, NONZERO_CONST_BLOCK, DURATION_UNITS];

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
];

pub(crate) const NONZERO_MIN_MAX: RuleSpec = RuleSpec {
    id: "nonzero-min-max",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(NONZERO_IDENTS),
    check: check_nonzero_min_max,
};

pub(crate) const NONZERO_CONST_BLOCK: RuleSpec = RuleSpec {
    id: "nonzero-const-block",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::TRY_EXPR],
    filter: DetectorFilter::any_ident(NONZERO_IDENTS),
    check: check_nonzero_const_block,
};

#[derive(Debug, Clone, Copy)]
struct NonZeroSpec {
    nz_name: &'static str,
    prim_name: &'static str,
    is_unsigned: bool,
    min_val: i128,
    max_val: i128,
    portable_min: i128,
    portable_max: i128,
}

const NONZERO_SPECS: &[NonZeroSpec] = &[
    NonZeroSpec {
        nz_name: "NonZeroU8",
        prim_name: "u8",
        is_unsigned: true,
        min_val: 1,
        max_val: u8::MAX as i128,
        portable_min: 1,
        portable_max: u8::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroU16",
        prim_name: "u16",
        is_unsigned: true,
        min_val: 1,
        max_val: u16::MAX as i128,
        portable_min: 1,
        portable_max: u16::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroU32",
        prim_name: "u32",
        is_unsigned: true,
        min_val: 1,
        max_val: u32::MAX as i128,
        portable_min: 1,
        portable_max: u32::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroU64",
        prim_name: "u64",
        is_unsigned: true,
        min_val: 1,
        max_val: u64::MAX as i128,
        portable_min: 1,
        portable_max: u64::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroU128",
        prim_name: "u128",
        is_unsigned: true,
        min_val: 1,
        max_val: i128::MAX,
        portable_min: 1,
        portable_max: i128::MAX,
    },
    NonZeroSpec {
        nz_name: "NonZeroUsize",
        prim_name: "usize",
        is_unsigned: true,
        min_val: 1,
        max_val: u64::MAX as i128,
        portable_min: 1,
        portable_max: u32::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroI8",
        prim_name: "i8",
        is_unsigned: false,
        min_val: i8::MIN as i128,
        max_val: i8::MAX as i128,
        portable_min: i8::MIN as i128,
        portable_max: i8::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroI16",
        prim_name: "i16",
        is_unsigned: false,
        min_val: i16::MIN as i128,
        max_val: i16::MAX as i128,
        portable_min: i16::MIN as i128,
        portable_max: i16::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroI32",
        prim_name: "i32",
        is_unsigned: false,
        min_val: i32::MIN as i128,
        max_val: i32::MAX as i128,
        portable_min: i32::MIN as i128,
        portable_max: i32::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroI64",
        prim_name: "i64",
        is_unsigned: false,
        min_val: i64::MIN as i128,
        max_val: i64::MAX as i128,
        portable_min: i64::MIN as i128,
        portable_max: i64::MAX as i128,
    },
    NonZeroSpec {
        nz_name: "NonZeroI128",
        prim_name: "i128",
        is_unsigned: false,
        min_val: i128::MIN,
        max_val: i128::MAX,
        portable_min: i128::MIN,
        portable_max: i128::MAX,
    },
    NonZeroSpec {
        nz_name: "NonZeroIsize",
        prim_name: "isize",
        is_unsigned: false,
        min_val: i64::MIN as i128,
        max_val: i64::MAX as i128,
        portable_min: i32::MIN as i128,
        portable_max: i32::MAX as i128,
    },
];

fn lookup_nonzero_spec(name: &str) -> Option<NonZeroSpec> {
    NONZERO_SPECS.iter().copied().find(|s| s.nz_name == name)
}

/// Extracts `(qualifier_path, spec, new_arg)` from `NonZero*::new(arg)`.
fn match_nonzero_new_call(expr: &SyntaxNode) -> Option<(ast::Path, NonZeroSpec, SyntaxNode)> {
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
    let spec = lookup_nonzero_spec(last)?;
    Some((qual, spec, c_args.into_iter().next()?))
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

/// Returns `"MIN"` or `"MAX"` when `arg` is a constant boundary matching `spec`
/// (`1` for unsigned `::MIN`, `<prim>::MAX` for `::MAX`, `<signed_prim>::MIN` for signed `::MIN`).
fn nonzero_min_max_assoc(spec: NonZeroSpec, arg: &SyntaxNode) -> Option<&'static str> {
    let peeled = ast_utils::peel_parens(arg);
    if spec.is_unsigned
        && let Some((1, suffix)) = eval_const_int_ast(&peeled)
        && suffix.as_deref().is_none_or(|s| s == spec.prim_name)
    {
        return Some("MIN");
    }
    if let Some(pe) = ast::PathExpr::cast(peeled)
        && let Some(path) = pe.path()
        && let Some((_lc, segs)) = extract_path_segments(path.syntax())
    {
        let prim_and_assoc = match segs.as_slice() {
            [prim, assoc] => Some((prim.as_str(), assoc.as_str())),
            [root, prim_mod, prim, assoc]
                if matches!(root.as_str(), "core" | "std") && prim_mod == "primitive" =>
            {
                Some((prim.as_str(), assoc.as_str()))
            }
            _ => None,
        };
        if let Some((prim, assoc)) = prim_and_assoc
            && prim == spec.prim_name
        {
            if assoc == "MAX" {
                return Some("MAX");
            }
            if !spec.is_unsigned && assoc == "MIN" {
                return Some("MIN");
            }
        }
    }
    None
}

fn check_nonzero_min_max(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if !is_unwrap_or_literal_expect(m_name, &args) {
        return;
    }
    let Some((qual, spec, arg)) = match_nonzero_new_call(&recv) else {
        return;
    };
    let Some(assoc) = nonzero_min_max_assoc(spec, &arg) else {
        return;
    };
    let res = ctx.resolves_to(
        qual.syntax(),
        &["core::num::NonZero*", "std::num::NonZero*"],
    );
    if res == Tri::No {
        return;
    }
    let repl = format!("{}::{assoc}", qual.syntax().text());
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .const_ok(true);
    if res != Tri::Yes {
        eb = eb
            .downgrade_to_check("verify `NonZero*` resolves to `core::num::NonZero*`")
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

fn collect_non_const_path_idents(anchor: &SyntaxNode) -> FxHashSet<String> {
    let mut disallowed = FxHashSet::default();

    let mut root = anchor.clone();
    for anc in anchor.ancestors() {
        root = anc.clone();
        if let Some(f) = ast::Fn::cast(anc.clone()) {
            collect_generic_param_names(f.generic_param_list(), &mut disallowed);
            if let Some(pl) = f.param_list() {
                for name in pl
                    .syntax()
                    .descendants()
                    .filter(|d| d.kind() == SyntaxKind::NAME)
                {
                    disallowed.insert(strip_raw_ident(&name.text().to_string()).to_string());
                }
            }
        } else if let Some(im) = ast::Impl::cast(anc.clone()) {
            collect_generic_param_names(im.generic_param_list(), &mut disallowed);
        } else if let Some(tr) = ast::Trait::cast(anc.clone()) {
            collect_generic_param_names(tr.generic_param_list(), &mut disallowed);
        } else if let Some(st) = ast::Struct::cast(anc.clone()) {
            collect_generic_param_names(st.generic_param_list(), &mut disallowed);
        } else if let Some(en) = ast::Enum::cast(anc.clone()) {
            collect_generic_param_names(en.generic_param_list(), &mut disallowed);
        } else if let Some(un) = ast::Union::cast(anc.clone()) {
            collect_generic_param_names(un.generic_param_list(), &mut disallowed);
        } else if let Some(ta) = ast::TypeAlias::cast(anc.clone()) {
            collect_generic_param_names(ta.generic_param_list(), &mut disallowed);
        } else if let Some(cl) = ast::ClosureExpr::cast(anc.clone()) {
            if let Some(pl) = cl.param_list() {
                for name in pl
                    .syntax()
                    .descendants()
                    .filter(|d| d.kind() == SyntaxKind::NAME)
                {
                    disallowed.insert(strip_raw_ident(&name.text().to_string()).to_string());
                }
            }
        } else if anc.kind() == SyntaxKind::STMT_LIST {
            for stmt in anc.children() {
                if let Some(ls) = ast::LetStmt::cast(stmt)
                    && let Some(pat) = ls.pat()
                {
                    for name in pat
                        .syntax()
                        .descendants()
                        .filter(|d| d.kind() == SyntaxKind::NAME)
                    {
                        disallowed.insert(strip_raw_ident(&name.text().to_string()).to_string());
                    }
                }
            }
        }
    }

    // Reject any `static` item declared in the same file/fragment (`static` cannot be read in `const`).
    for st in root.descendants().filter_map(ast::Static::cast) {
        if let Some(name) = st.name() {
            disallowed.insert(strip_raw_ident(name.text()).to_string());
        }
    }

    disallowed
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
    if ctx.in_const(n) != Some(false) {
        return;
    }
    // Defense in depth: avoid double-wrapping if already inside an inline `const { ... }`.
    let inside_const_block = n.ancestors().any(|a| {
        a.kind() == SyntaxKind::BLOCK_EXPR
            && a.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::CONST_KW)
    });
    if inside_const_block {
        return;
    }

    // Form C: `NonZero*::new(<proven_nonzero_lit>).ok_or("<lit>")?` -> `const { NonZero*::new(<arg>).unwrap() }`
    if n.kind() == SyntaxKind::TRY_EXPR {
        let Some(try_expr) = ast::TryExpr::cast(n.clone()) else {
            return;
        };
        let Some(inner) = try_expr.expr() else {
            return;
        };
        let Some((recv, m, args)) =
            ast_utils::match_method_call(&ast_utils::peel_parens(inner.syntax()))
        else {
            return;
        };
        if strip_raw_ident(m.text()) != "ok_or"
            || args.len() != 1
            || parse_string_literal_value(&ast_utils::peel_parens(&args[0])).is_none()
        {
            return;
        }
        let Some((qual, spec, arg)) = match_nonzero_new_call(&recv) else {
            return;
        };
        let Some((val, suffix)) = eval_const_int_ast(&arg) else {
            return;
        };
        if val == 0
            || val < spec.min_val
            || val > spec.max_val
            || suffix.as_deref().is_some_and(|s| s != spec.prim_name)
        {
            return;
        }
        let res = ctx.resolves_to(
            qual.syntax(),
            &["core::num::NonZero*", "std::num::NonZero*"],
        );
        if res == Tri::No {
            return;
        }
        let repl = if let Some(assoc) = nonzero_min_max_assoc(spec, &arg) {
            format!("{}::{assoc}", qual.syntax().text())
        } else {
            format!(
                "const {{ {}::new({}).unwrap() }}",
                qual.syntax().text(),
                arg.text()
            )
        };
        let note = if res == Tri::Yes {
            "removes fallible `.ok_or(...)?` error path; verify surrounding return type and error inference still compile"
        } else {
            "verify `NonZero*` resolves to `core::num::NonZero*` and removing `.ok_or(...)?` still compiles"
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
    let Some((qual, spec, arg)) = match_nonzero_new_call(&recv) else {
        return;
    };
    // Defer boundary forms (`1` -> `::MIN`, `<prim>::MAX` -> `::MAX`, `<signed>::MIN` -> `::MIN`)
    // to `nonzero-min-max` (Rust 1.70), even when `nonzero-const-block` is queried on its own.
    if nonzero_min_max_assoc(spec, &arg).is_some() {
        return;
    }
    let res = ctx.resolves_to(
        qual.syntax(),
        &["core::num::NonZero*", "std::num::NonZero*"],
    );
    if res == Tri::No {
        return;
    }

    let range = ast_utils::non_attr_range(n);
    let expr_text = &ctx.tree_text[usize::from(range.start())..usize::from(range.end())];

    // Form A: proven non-zero integer literal / pure literal arithmetic -> MachineApplicable.
    if let Some((val, suffix)) = eval_const_int_ast(&arg) {
        if val == 0
            || val < spec.min_val
            || val > spec.max_val
            || suffix.as_deref().is_some_and(|s| s != spec.prim_name)
        {
            return;
        }
        let repl = format!("const {{ {expr_text} }}");
        let mut eb = ctx.emit(range, Some(repl));
        if res != Tri::Yes {
            eb = eb
                .downgrade_to_check("verify `NonZero*` resolves to `core::num::NonZero*`")
                .verified_by(VerifiedBy::Build);
        } else if val < spec.portable_min || val > spec.portable_max {
            eb = eb
                .downgrade_to_check("verify constant fits target pointer width")
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
        return;
    }

    // Form B: pure const-path expression (e.g. `Semaphore::MAX_PERMITS + 1`) -> MaybeIncorrect (build-verified).
    let disallowed = collect_non_const_path_idents(n);
    let (all_valid, has_const_path) = inspect_const_path_expr(&arg, &disallowed);
    if all_valid && has_const_path {
        let repl = format!("const {{ {expr_text} }}");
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
    let Some((secs, suffix)) = eval_const_int_ast(&arg) else {
        ctx.reject(
            n,
            "argument to `Duration::from_secs` is not a constant integer expression",
        );
        return;
    };
    if secs < 60 {
        ctx.reject(n, "duration is smaller than 60 seconds");
        return;
    }
    let suf = suffix.as_deref().unwrap_or("");
    let (method, rendered_arg) = if secs % 3600 == 0 {
        ("from_hours", format!("{}{suf}", secs / 3600))
    } else if secs % 60 == 0 {
        ("from_mins", format!("{}{suf}", secs / 60))
    } else {
        ctx.reject(n, "second count is not an exact multiple of 60 or 3600");
        return;
    };
    let repl = format!("{}::{method}({rendered_arg})", qual.syntax().text());
    let mut eb = ctx.emit(n.text_range(), Some(repl)).specificity(30);
    if res == Tri::Unknown {
        eb = eb
            .downgrade_to_check("verify `Duration` resolves to `core::time::Duration`")
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}
