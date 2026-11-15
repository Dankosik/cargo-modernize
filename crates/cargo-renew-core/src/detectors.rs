//! Built-in AST detectors for idioms beyond single-template forms (`design.md §4.3`, `T02`):
//! `cast_sign`, `let_else`, `impl_trait_capture`, `if_let_guard`, `result_map`, and
//! `cargo_directives` (`build.rs` `cargo::` syntax, Rust 1.77+).

use crate::context::{FileContext, TargetKind, compact_attr_tokens};
use crate::matcher::{
    RawMatch, SkeletonFlags, is_syntactically_safe_pat_for_expr, scan_skeleton_flags,
};
use crate::preds::{Binds, Bound};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, SyntaxToken,
    TextRange, ast, is_noise_kind, parse_int_literal_node, parse_snippet, parse_string_token_value,
    strip_plain_parens, strip_raw_ident,
};
use crate::template::non_noise_tokens;

pub const BUILTIN_DETECTORS: &[&str] = &[
    "cast_sign",
    "let_else",
    "impl_trait_capture",
    "if_let_guard",
    "result_map",
    "cargo_directives",
];

/// Internal test-only detector name used by `T03` integration tests to verify `catch_unwind` isolation.
pub const TEST_PANIC_DETECTOR: &str = "__test_panic_detector";

pub fn is_known_detector(name: &str) -> bool {
    BUILTIN_DETECTORS.contains(&name) || name == TEST_PANIC_DETECTOR
}

/// Dispatch `SyntaxKind` for a built-in detector (`O(1)` dispatch in `engine.rs`).
pub fn detector_root_kind(name: &str) -> Option<SyntaxKind> {
    match name {
        "cast_sign" => Some(SyntaxKind::CAST_EXPR),
        "let_else" => Some(SyntaxKind::LET_STMT),
        "impl_trait_capture" => Some(SyntaxKind::FN),
        "if_let_guard" => Some(SyntaxKind::MATCH_ARM),
        "result_map" => Some(SyntaxKind::MATCH_EXPR),
        "cargo_directives" => Some(SyntaxKind::MACRO_CALL),
        TEST_PANIC_DETECTOR => Some(SyntaxKind::FN),
        _ => None,
    }
}

/// Runs built-in detector `name` on `candidate`, returning `Some(RawMatch)` with full `Binds` when matched.
pub fn run_detector(
    name: &str,
    candidate: &SyntaxNode,
    file_ctx: &FileContext,
    edition: RustEdition,
) -> Option<RawMatch> {
    match name {
        "cast_sign" => detect_cast_sign(candidate),
        "let_else" => detect_let_else(candidate),
        "impl_trait_capture" => detect_impl_trait_capture(candidate),
        "if_let_guard" => detect_if_let_guard(candidate),
        "result_map" => detect_result_map(candidate),
        "cargo_directives" => detect_cargo_directives(candidate, file_ctx, edition),
        TEST_PANIC_DETECTOR => {
            if candidate
                .children()
                .find(|c| c.kind() == SyntaxKind::NAME)
                .and_then(|n| n.first_token())
                .is_some_and(|t| t.text() == "trigger_renew_test_panic")
            {
                panic!("intentional test detector panic on trigger_renew_test_panic");
            }
            None
        }
        _ => None,
    }
}

fn non_attr_range(node: &SyntaxNode) -> TextRange {
    let mut start = node.text_range().start();
    for el in node.children_with_tokens() {
        match el {
            NodeOrToken::Node(ref n)
                if matches!(n.kind(), SyntaxKind::ATTR | SyntaxKind::DOC_COMMENT) =>
            {
                continue;
            }
            NodeOrToken::Token(ref t) if is_noise_kind(t.kind()) => continue,
            other => {
                start = other.text_range().start();
                break;
            }
        }
    }
    TextRange::new(start.min(node.text_range().end()), node.text_range().end())
}

// ============================================================================
// 1. `cast_sign` (`as iN` / `as uN` -> `.cast_signed()` / `.cast_unsigned()`)
// ============================================================================

const INT_TYPES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
];

fn opposite_sign_int_type(ty: &str) -> Option<&'static str> {
    match ty {
        "i8" => Some("u8"),
        "i16" => Some("u16"),
        "i32" => Some("u32"),
        "i64" => Some("u64"),
        "i128" => Some("u128"),
        "isize" => Some("usize"),
        "u8" => Some("i8"),
        "u16" => Some("i16"),
        "u32" => Some("i32"),
        "u64" => Some("i64"),
        "u128" => Some("i128"),
        "usize" => Some("isize"),
        _ => None,
    }
}

fn detect_cast_sign(n: &SyntaxNode) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::CAST_EXPR {
        return None;
    }
    let expr_node = n.children().find(|c| ast::Expr::can_cast(c.kind()))?;
    let ty_node = n.children().find(|c| ast::Type::can_cast(c.kind()))?;

    let mut ty_toks = non_noise_tokens(&ty_node);
    let ty_tok = ty_toks.next()?;
    if ty_toks.next().is_some() || ty_tok.kind() != SyntaxKind::IDENT {
        return None;
    }
    let to_ty = strip_raw_ident(ty_tok.text());
    let counterpart_ty = opposite_sign_int_type(to_ty)?;

    // Reject literals that explicitly carry a non-counterpart type (`1u8 as i32`, `1.0 as i32`, `true as u8`, `'a' as u32`).
    let stripped_expr = strip_plain_parens(&expr_node);
    if let Some(int_lit) = parse_int_literal_node(&stripped_expr) {
        if let Some(ref suf) = int_lit.suffix
            && suf != counterpart_ty
        {
            return None;
        }
    } else if stripped_expr.kind() == SyntaxKind::LITERAL {
        return None;
    }

    // Walk up to the innermost `FN` / `CONST` / `STATIC` item looking for `cast_possible_wrap` or `cast_sign_loss`.
    let mut permitted = false;
    let mut has_expect_risk_lint = false;
    for anc in n.ancestors() {
        let relevant = matches!(
            anc.kind(),
            SyntaxKind::LET_STMT
                | SyntaxKind::CONST
                | SyntaxKind::STATIC
                | SyntaxKind::FN
                | SyntaxKind::EXPR_STMT
        ) || ast::Expr::can_cast(anc.kind());
        if relevant {
            for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                let compact = compact_attr_tokens(&attr);
                if compact.contains("cast_possible_wrap") || compact.contains("cast_sign_loss") {
                    permitted = true;
                    if compact.starts_with("#[expect(") || compact.starts_with("#![expect(") {
                        has_expect_risk_lint = true;
                    }
                }
            }
        }
        if matches!(
            anc.kind(),
            SyntaxKind::FN | SyntaxKind::CONST | SyntaxKind::STATIC
        ) {
            break;
        }
    }

    // Check `<counterpart_ty>::MIN` or `<counterpart_ty>::MAX` twin cast.
    let expr_compact: String = non_noise_tokens(&stripped_expr)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect();
    let twin = expr_compact
        .split_once("::")
        .is_some_and(|(from_ty, assoc_const)| {
            INT_TYPES.contains(&from_ty)
                && from_ty == counterpart_ty
                && matches!(assoc_const, "MAX" | "MIN")
                && &to_ty[1..] != "128"
                && (from_ty.starts_with('i') || (assoc_const == "MAX" && to_ty != "isize"))
        });

    if !permitted && !twin {
        return None;
    }

    let method_name = if to_ty.starts_with('i') {
        "cast_signed"
    } else {
        "cast_unsigned"
    };

    let binds: Binds = vec![
        ("expr".to_string(), Bound::from_node(expr_node, None, false)),
        ("to_ty".to_string(), Bound::from_node(ty_node, None, false)),
        (
            "from_ty".to_string(),
            Bound::from_computed(counterpart_ty.to_string(), None),
        ),
        (
            "method".to_string(),
            Bound::from_computed(method_name.to_string(), None),
        ),
    ];

    let tree_range = non_attr_range(n);
    let mut flags = scan_skeleton_flags(n, tree_range, &binds);
    flags.has_expect_risk_lint = has_expect_risk_lint;
    flags.under_ref_expr = n.parent().is_some_and(|p| p.kind() == SyntaxKind::REF_EXPR);

    Some(RawMatch {
        tree_range,
        tail_node: n.clone(),
        binds,
        via_ufcs: false,
        ufcs_qualifier: None,
        ufcs_receiver_hole: None,
        via_return_pair: false,
        skeleton_flags: flags,
    })
}

// ============================================================================
// 2. `let_else` (`let x = match e { Some(x) => x, None => return };`)
// ============================================================================

fn detect_let_else(n: &SyntaxNode) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::LET_STMT {
        return None;
    }
    // Skip `LET_STMT` that ALREADY has a `LET_ELSE` clause!
    if n.children().any(|c| c.kind() == SyntaxKind::LET_ELSE) {
        return None;
    }
    let lhs_pat = n.children().find(|c| ast::Pat::can_cast(c.kind()))?;
    let match_expr = n.children().find(|c| c.kind() == SyntaxKind::MATCH_EXPR)?;
    let scrut = match_expr
        .children()
        .find(|c| ast::Expr::can_cast(c.kind()))?;
    let arms = unguarded_arms(&match_expr)?;
    if arms.len() != 2 {
        return None;
    }

    let is_bare_var_expr = |v: &SyntaxNode| -> bool {
        let s = strip_plain_parens(v);
        if s.kind() != SyntaxKind::PATH_EXPR {
            return false;
        }
        let mut toks = non_noise_tokens(&s);
        let Some(first) = toks.next() else {
            return false;
        };
        toks.next().is_none()
            && first.kind() == SyntaxKind::IDENT
            && !strip_raw_ident(first.text()).starts_with(|c: char| c.is_ascii_uppercase())
    };

    let (ok_idx, else_idx) = if empty_or_discard_pat(&arms[1].0)
        && expr_diverges(&arms[1].1)
        && is_bare_var_expr(&arms[0].1)
    {
        (0, 1)
    } else if empty_or_discard_pat(&arms[0].0)
        && expr_diverges(&arms[0].1)
        && is_bare_var_expr(&arms[1].1)
    {
        (1, 0)
    } else {
        return None;
    };

    let (ok_pat, ok_val) = &arms[ok_idx];
    let (_else_pat, diverge_expr) = &arms[else_idx];

    let binds: Binds = vec![
        ("lhs".to_string(), Bound::from_node(lhs_pat, None, true)),
        ("scrut".to_string(), Bound::from_node(scrut, None, false)),
        (
            "ok_pat".to_string(),
            Bound::from_node(ok_pat.clone(), None, true),
        ),
        (
            "ok_val".to_string(),
            Bound::from_node(ok_val.clone(), None, false),
        ),
        (
            "diverge".to_string(),
            Bound::from_node(diverge_expr.clone(), None, false),
        ),
    ];

    let tree_range = non_attr_range(n);
    let flags = scan_skeleton_flags(n, tree_range, &binds);
    Some(RawMatch {
        tree_range,
        tail_node: n.clone(),
        binds,
        via_ufcs: false,
        ufcs_qualifier: None,
        ufcs_receiver_hole: None,
        via_return_pair: false,
        skeleton_flags: flags,
    })
}

fn unguarded_arms(match_expr: &SyntaxNode) -> Option<Vec<(SyntaxNode, SyntaxNode)>> {
    let arm_list = match_expr
        .children()
        .find(|c| c.kind() == SyntaxKind::MATCH_ARM_LIST)?;
    let mut out = Vec::new();
    for arm in arm_list
        .children()
        .filter(|c| c.kind() == SyntaxKind::MATCH_ARM)
    {
        // Reject arms with `#[cfg]` or `MATCH_GUARD`.
        if arm
            .children()
            .any(|c| matches!(c.kind(), SyntaxKind::ATTR | SyntaxKind::MATCH_GUARD))
        {
            return None;
        }
        let pat = arm.children().find(|c| ast::Pat::can_cast(c.kind()))?;
        let val = arm.children().find(|c| ast::Expr::can_cast(c.kind()))?;
        out.push((pat, val));
    }
    Some(out)
}

fn empty_or_discard_pat(pat: &SyntaxNode) -> bool {
    let compact: String = non_noise_tokens(pat)
        .map(|t| {
            if t.kind() == SyntaxKind::IDENT {
                strip_raw_ident(t.text()).to_string()
            } else {
                t.text().to_string()
            }
        })
        .collect();
    let head = compact
        .strip_suffix("(())")
        .or_else(|| compact.strip_suffix("(_)"))
        .or_else(|| compact.strip_suffix("(..)"))
        .unwrap_or(&compact);
    let first_ok = head.starts_with(|c: char| c.is_ascii_uppercase() || c == '_');
    first_ok
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn expr_diverges(expr: &SyntaxNode) -> bool {
    let jump = |k: SyntaxKind| {
        matches!(
            k,
            SyntaxKind::RETURN_EXPR | SyntaxKind::CONTINUE_EXPR | SyntaxKind::BREAK_EXPR
        )
    };
    if jump(expr.kind()) {
        return true;
    }
    if expr.kind() == SyntaxKind::BLOCK_EXPR {
        // Walk descendants WITHOUT crossing into nested `CLOSURE_EXPR`, `FN`, or loops!
        return block_contains_unscoped_jump(expr);
    }
    false
}

fn block_contains_unscoped_jump(node: &SyntaxNode) -> bool {
    for child in node.children() {
        match child.kind() {
            SyntaxKind::RETURN_EXPR | SyntaxKind::CONTINUE_EXPR | SyntaxKind::BREAK_EXPR => {
                return true;
            }
            SyntaxKind::CLOSURE_EXPR
            | SyntaxKind::FN
            | SyntaxKind::LOOP_EXPR
            | SyntaxKind::WHILE_EXPR
            | SyntaxKind::FOR_EXPR => continue,
            _ => {
                if block_contains_unscoped_jump(&child) {
                    return true;
                }
            }
        }
    }
    false
}

// ============================================================================
// 3. `impl_trait_capture` (`fn f<'a>(...) -> impl Trait` without `+ use<...>`)
// ============================================================================

fn detect_impl_trait_capture(n: &SyntaxNode) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::FN {
        return None;
    }
    let has_lifetime_param = n
        .children()
        .find(|c| c.kind() == SyntaxKind::GENERIC_PARAM_LIST)
        .is_some_and(|gpl| {
            gpl.descendants()
                .any(|d| d.kind() == SyntaxKind::LIFETIME_PARAM)
        });
    if !has_lifetime_param {
        return None;
    }

    let ret_type = n.children().find(|c| c.kind() == SyntaxKind::RET_TYPE)?;
    let impl_traits: Vec<SyntaxNode> = ret_type
        .descendants()
        .filter(|d| d.kind() == SyntaxKind::IMPL_TRAIT_TYPE)
        .collect();
    if impl_traits.is_empty() {
        return None;
    }
    // Skip functions that already use `+ use<...>` precise capturing!
    let already_uses_precise_capturing = impl_traits.iter().any(|it| {
        it.descendants()
            .any(|d| d.kind() == SyntaxKind::USE_BOUND_GENERIC_ARGS)
            || it
                .descendants_with_tokens()
                .any(|e| e.kind() == SyntaxKind::USE_KW)
    });
    if already_uses_precise_capturing {
        return None;
    }

    let ret_ty_inner = ret_type
        .children()
        .find(|c| ast::Type::can_cast(c.kind()))?;
    let fn_name_node = n.children().find(|c| c.kind() == SyntaxKind::NAME)?;

    // Highlight the function signature ONLY (ending right before `BLOCK_EXPR`, never absorbing the function body!).
    let sig_start = non_attr_range(n).start();
    let sig_end = n
        .children()
        .find(|c| c.kind() == SyntaxKind::WHERE_CLAUSE)
        .map(|w| w.text_range().end())
        .unwrap_or_else(|| ret_type.text_range().end());
    let tree_range = TextRange::new(sig_start.min(sig_end), sig_end);

    let binds: Binds = vec![
        (
            "fn_name".to_string(),
            Bound::from_node(fn_name_node, None, false),
        ),
        (
            "ret_ty".to_string(),
            Bound::from_node(ret_ty_inner, None, false),
        ),
        (
            "impl_trait".to_string(),
            Bound::from_node(impl_traits[0].clone(), None, false),
        ),
    ];

    Some(RawMatch {
        tree_range,
        tail_node: ret_type,
        binds,
        via_ufcs: false,
        ufcs_qualifier: None,
        ufcs_receiver_hole: None,
        via_return_pair: false,
        skeleton_flags: SkeletonFlags::default(),
    })
}

// ============================================================================
// 4. `if_let_guard` (`Pat if cond => if let ...` / `Pat if cond => match ...`)
// ============================================================================

fn detect_if_let_guard(n: &SyntaxNode) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::MATCH_ARM {
        return None;
    }
    let guard = n.children().find(|c| c.kind() == SyntaxKind::MATCH_GUARD)?;
    let guard_cond = guard.children().find(|c| ast::Expr::can_cast(c.kind()))?;
    let arm_pat = n.children().find(|c| ast::Pat::can_cast(c.kind()))?;
    let body = n
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .last()?;
    if body == guard_cond {
        return None;
    }

    let matches_nested = body.kind() == SyntaxKind::MATCH_EXPR
        || (body.kind() == SyntaxKind::IF_EXPR
            && body
                .first_child()
                .is_some_and(|c| c.kind() == SyntaxKind::LET_EXPR));
    if !matches_nested {
        return None;
    }

    let binds: Binds = vec![
        ("arm_pat".to_string(), Bound::from_node(arm_pat, None, true)),
        (
            "guard".to_string(),
            Bound::from_node(guard_cond, None, false),
        ),
        ("body".to_string(), Bound::from_node(body, None, false)),
    ];

    let tree_range = non_attr_range(n);
    let flags = scan_skeleton_flags(n, tree_range, &binds);
    Some(RawMatch {
        tree_range,
        tail_node: n.clone(),
        binds,
        via_ufcs: false,
        ufcs_qualifier: None,
        ufcs_receiver_hole: None,
        via_return_pair: false,
        skeleton_flags: flags,
    })
}

// ============================================================================
// 5. `result_map` (`match r { Ok(x) => Ok(body), Err(e) => Err(e) }`)
// ============================================================================

fn detect_result_map(n: &SyntaxNode) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::MATCH_EXPR {
        return None;
    }
    let scrut = n.children().find(|c| ast::Expr::can_cast(c.kind()))?;
    let arms = unguarded_arms(n)?;
    if arms.len() != 2 {
        return None;
    }

    let (ok_arm, err_arm) = if let Some(err_info) = extract_identity_err_arm(&arms[1].0, &arms[1].1)
        && let Some(ok_info) = extract_ok_arm(&arms[0].0, &arms[0].1)
    {
        (ok_info, err_info)
    } else if let Some(err_info) = extract_identity_err_arm(&arms[0].0, &arms[0].1)
        && let Some(ok_info) = extract_ok_arm(&arms[1].0, &arms[1].1)
    {
        (ok_info, err_info)
    } else {
        return None;
    };

    let has_stmts_val = i128::from(!ok_arm.stmts.is_empty());
    let stmts_bound = build_stmt_seq_bound(&ok_arm.stmt_container, &ok_arm.stmts);
    let binds: Binds = vec![
        ("scrut".to_string(), Bound::from_node(scrut, None, false)),
        (
            "ok_pat".to_string(),
            Bound::from_node(ok_arm.ok_pat, None, true),
        ),
        (
            "ok_body".to_string(),
            Bound::from_node(ok_arm.ok_arg, None, false),
        ),
        ("ok_stmts".to_string(), stmts_bound),
        (
            "has_stmts".to_string(),
            Bound::from_computed(has_stmts_val.to_string(), Some(has_stmts_val)),
        ),
        ("err_var".to_string(), Bound::from_node(err_arm, None, true)),
    ];

    let tree_range = non_attr_range(n);
    let flags = scan_skeleton_flags(n, tree_range, &binds);
    Some(RawMatch {
        tree_range,
        tail_node: n.clone(),
        binds,
        via_ufcs: false,
        ufcs_qualifier: None,
        ufcs_receiver_hole: None,
        via_return_pair: false,
        skeleton_flags: flags,
    })
}

fn extract_identity_err_arm(pat: &SyntaxNode, val: &SyntaxNode) -> Option<SyntaxNode> {
    if pat.kind() != SyntaxKind::TUPLE_STRUCT_PAT {
        return None;
    }
    let ctor_path = pat.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    let ctor_str: String = non_noise_tokens(&ctor_path)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect();
    if ctor_str != "Err" {
        return None;
    }
    let mut subpats = pat.children().filter(|c| ast::Pat::can_cast(c.kind()));
    let err_pat = subpats.next()?;
    if subpats.next().is_some() || !is_syntactically_safe_pat_for_expr(&err_pat) {
        return None;
    }
    let err_pat_ident = strip_raw_ident(
        err_pat
            .children()
            .find(|c| c.kind() == SyntaxKind::NAME)?
            .first_token()?
            .text(),
    )
    .to_string();

    let val_stripped = strip_plain_parens(val);
    let arg_node = extract_single_call_arg(&val_stripped, "Err")?;
    let arg_stripped = strip_plain_parens(&arg_node);
    if arg_stripped.kind() != SyntaxKind::PATH_EXPR {
        return None;
    }
    let mut arg_toks = non_noise_tokens(&arg_stripped);
    let arg_tok = arg_toks.next()?;
    if arg_toks.next().is_some() || strip_raw_ident(arg_tok.text()) != err_pat_ident {
        return None;
    }

    Some(err_pat)
}

struct ExtractedOkArm {
    ok_pat: SyntaxNode,
    stmt_container: Option<SyntaxNode>,
    stmts: Vec<SyntaxNode>,
    ok_arg: SyntaxNode,
}

fn build_stmt_seq_bound(container: &Option<SyntaxNode>, stmts: &[SyntaxNode]) -> Bound {
    let (Some(c_node), Some(first), Some(last)) = (container.as_ref(), stmts.first(), stmts.last())
    else {
        return Bound::from_seq(Vec::new(), None, String::new(), String::new());
    };
    let start = first.text_range().start();
    let end = last.text_range().end();
    let combined = TextRange::new(start, end);
    let c_start = c_node.text_range().start();
    let c_str = c_node.text().to_string();
    let raw = c_str
        .get(usize::from(start - c_start)..usize::from(end - c_start))
        .unwrap_or_default()
        .to_string();
    let norm: String = stmts
        .iter()
        .flat_map(non_noise_tokens)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let elements = stmts.iter().cloned().map(NodeOrToken::Node).collect();
    Bound::from_seq(elements, Some(combined), raw, norm)
}

fn extract_ok_arm(pat: &SyntaxNode, val: &SyntaxNode) -> Option<ExtractedOkArm> {
    if pat.kind() != SyntaxKind::TUPLE_STRUCT_PAT {
        return None;
    }
    let ctor_path = pat.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    let ctor_str: String = non_noise_tokens(&ctor_path)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect();
    if ctor_str != "Err" && ctor_str != "Ok" {
        return None;
    }
    if ctor_str != "Ok" {
        return None;
    }
    let mut subpats = pat.children().filter(|c| ast::Pat::can_cast(c.kind()));
    let ok_inner_pat = subpats.next()?;
    if subpats.next().is_some() {
        return None;
    }

    let val_stripped = strip_plain_parens(val);
    if let Some(ok_arg) = extract_single_call_arg(&val_stripped, "Ok") {
        return Some(ExtractedOkArm {
            ok_pat: ok_inner_pat,
            stmt_container: None,
            stmts: Vec::new(),
            ok_arg,
        });
    }
    if val_stripped.kind() == SyntaxKind::BLOCK_EXPR {
        let has_block_modifier = val_stripped.children_with_tokens().any(|el| {
            matches!(
                el.kind(),
                SyntaxKind::ASYNC_KW
                    | SyntaxKind::UNSAFE_KW
                    | SyntaxKind::CONST_KW
                    | SyntaxKind::TRY_KW
                    | SyntaxKind::GEN_KW
                    | SyntaxKind::LABEL
                    | SyntaxKind::ATTR
            )
        });
        if has_block_modifier {
            return None;
        }
        if let Some(stmt_list) = val_stripped
            .children()
            .find(|c| c.kind() == SyntaxKind::STMT_LIST)
        {
            let children: Vec<SyntaxNode> = stmt_list
                .children()
                .filter(|c| c.kind() != SyntaxKind::ATTR)
                .collect();
            if let Some((tail, prefix)) = children.split_last()
                && ast::Expr::can_cast(tail.kind())
                && let Some(ok_arg) = extract_single_call_arg(&strip_plain_parens(tail), "Ok")
            {
                return Some(ExtractedOkArm {
                    ok_pat: ok_inner_pat,
                    stmt_container: Some(stmt_list),
                    stmts: prefix.to_vec(),
                    ok_arg,
                });
            }
        }
    }
    None
}

fn extract_single_call_arg(node: &SyntaxNode, expected_callee: &str) -> Option<SyntaxNode> {
    if node.kind() != SyntaxKind::CALL_EXPR {
        return None;
    }
    let callee = node.first_child()?;
    let callee_str: String = non_noise_tokens(&callee)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect();
    if callee_str != expected_callee {
        return None;
    }
    let arg_list = node.children().find(|c| c.kind() == SyntaxKind::ARG_LIST)?;
    let mut args = arg_list
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()));
    let only = args.next()?;
    if args.next().is_some() {
        return None;
    }
    Some(only)
}

// ============================================================================
// 6. `cargo_directives` (Cargo 1.77+ `cargo::` syntax in `build.rs`)
// ============================================================================

/// Exact closed allowlist of 16 Cargo 1.77+ `build.rs` instructions (`design.md §4.6`, `Р2-4`).
pub const CARGO_177_BUILD_INSTRUCTIONS: &[&str] = &[
    "rerun-if-changed",
    "rerun-if-env-changed",
    "rustc-link-arg",
    "rustc-link-arg-bin",
    "rustc-link-arg-bins",
    "rustc-link-arg-tests",
    "rustc-link-arg-benches",
    "rustc-link-arg-examples",
    "rustc-cdylib-link-arg",
    "rustc-link-lib",
    "rustc-link-search",
    "rustc-flags",
    "rustc-cfg",
    "rustc-check-cfg",
    "rustc-env",
    "warning",
];

fn detect_cargo_directives(
    n: &SyntaxNode,
    file_ctx: &FileContext,
    edition: RustEdition,
) -> Option<RawMatch> {
    if file_ctx.target_kind != TargetKind::CustomBuild || n.kind() != SyntaxKind::MACRO_CALL {
        return None;
    }
    let path = n.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    let macro_path: String = non_noise_tokens(&path)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect();

    let is_println = matches!(macro_path.as_str(), "println" | "std::println");
    let is_writeln = matches!(macro_path.as_str(), "writeln" | "std::writeln");
    if !is_println && !is_writeln {
        return None;
    }

    let tt = n.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let fmt_tok = find_format_string_token_in_tt(&tt, is_writeln)?;
    let unescaped = parse_string_token_value(&fmt_tok)?;

    // Must start with single-colon `"cargo:"` and NOT already `"cargo::"`.
    let rest = unescaped.strip_prefix("cargo:")?;
    if rest.starts_with(':') {
        return None;
    }
    let (key, _val) = rest.split_once('=')?;

    let is_standard_instruction = CARGO_177_BUILD_INSTRUCTIONS.contains(&key);
    let is_links_metadata = !is_standard_instruction
        && file_ctx.has_links
        && !key.is_empty()
        && !key.contains(':')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');

    if !is_standard_instruction && !is_links_metadata {
        return None;
    }

    let raw_lit_src = fmt_tok.text();
    let rewritten_lit_src = rewrite_cargo_literal_token_text(raw_lit_src, is_links_metadata)?;
    let parsed_lit_node = parse_snippet(raw_lit_src, FragmentEntryPoint::Expr, edition).ok()?;
    let lit_range = fmt_tok.text_range();

    let binds: Binds = vec![
        (
            "lit".to_string(),
            Bound::from_node_with_tree_range(parsed_lit_node, lit_range, false),
        ),
        (
            "rewritten_lit".to_string(),
            Bound::from_computed(rewritten_lit_src, None),
        ),
    ];

    Some(RawMatch {
        tree_range: lit_range,
        tail_node: n.clone(),
        binds,
        via_ufcs: false,
        ufcs_qualifier: None,
        ufcs_receiver_hole: None,
        via_return_pair: false,
        skeleton_flags: SkeletonFlags::default(),
    })
}

fn find_format_string_token_in_tt(tt: &SyntaxNode, is_writeln: bool) -> Option<SyntaxToken> {
    let all: Vec<_> = tt.children_with_tokens().collect();
    if all.len() < 2 {
        return None;
    }
    let interior: Vec<_> = all[1..all.len() - 1]
        .iter()
        .filter(|e| !is_noise_kind(e.kind()))
        .collect();
    if interior.is_empty() {
        return None;
    }

    if !is_writeln {
        return match interior.first()? {
            NodeOrToken::Token(t) if t.kind() == SyntaxKind::STRING => Some(t.clone()),
            _ => None,
        };
    }

    // For `writeln!(writer, "cargo:...", ...)`: confirm the writer mentions `stdout`, then pick the
    // token immediately after the first top-level `,`!
    let comma_pos = interior
        .iter()
        .position(|e| e.kind() == SyntaxKind::COMMA)?;
    let writer_mentions_stdout = interior[..comma_pos].iter().any(|el| match el {
        NodeOrToken::Token(t) => strip_raw_ident(t.text()) == "stdout",
        NodeOrToken::Node(sub) => {
            non_noise_tokens(sub).any(|t| strip_raw_ident(t.text()) == "stdout")
        }
    });
    if !writer_mentions_stdout {
        return None;
    }
    match interior.get(comma_pos + 1)? {
        NodeOrToken::Token(t) if t.kind() == SyntaxKind::STRING => Some(t.clone()),
        _ => None,
    }
}

fn rewrite_cargo_literal_token_text(raw_lit: &str, is_links_metadata: bool) -> Option<String> {
    // Find opening quote `"` (works identically for `"cargo:..."` and raw `r#"cargo:..."#`)!
    let open_quote = raw_lit.find('"')?;
    let after_quote = &raw_lit[open_quote + 1..];
    let after_cargo_colon = after_quote.strip_prefix("cargo:")?;
    let replacement_prefix = if is_links_metadata {
        "cargo::metadata="
    } else {
        "cargo::"
    };
    let mut out = String::with_capacity(raw_lit.len() + 10);
    out.push_str(&raw_lit[..=open_quote]);
    out.push_str(replacement_prefix);
    out.push_str(after_cargo_colon);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::RustMinorVersion;
    use crate::preds::lookup_bind;
    use crate::syntax_adapter::{MAX_AST_DEPTH, parse_source_file, walk_bounded_preorder};

    #[test]
    fn cargo_directives_respects_16_allowlist_and_has_links() {
        let build_rs = r#"
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=already_new.rs");
    println!("cargo:include=/usr/include");
    writeln!(std::io::stdout(), "cargo:rustc-cfg=foo").unwrap();
}
"#;
        let ed = RustEdition::Edition2021;
        let parsed = parse_source_file(build_rs, ed);

        // 1. `has_links = false`: `rerun-if-changed` + `writeln! rustc-cfg` match (2 hits); `cargo:include=...` is skipped!
        let mut ctx_no_links = FileContext::default_for_tests(RustMinorVersion::new(1, 80), ed);
        ctx_no_links.target_kind = TargetKind::CustomBuild;
        ctx_no_links.has_links = false;

        let mut hits_no_links = Vec::new();
        walk_bounded_preorder(&parsed.root, MAX_AST_DEPTH, |n, _| {
            if let Some(m) = run_detector("cargo_directives", n, &ctx_no_links, ed) {
                hits_no_links.push(m);
            }
        });
        assert_eq!(hits_no_links.len(), 2);
        assert_eq!(
            lookup_bind(&hits_no_links[0].binds, "rewritten_lit")
                .unwrap()
                .norm_text(),
            r#""cargo::rerun-if-changed=build.rs""#
        );

        // 2. `has_links = true`: `cargo:include=/usr/include` ALSO matches as `cargo::metadata=include=/usr/include`!
        let mut ctx_links = ctx_no_links.clone();
        ctx_links.has_links = true;
        let mut hits_links = Vec::new();
        walk_bounded_preorder(&parsed.root, MAX_AST_DEPTH, |n, _| {
            if let Some(m) = run_detector("cargo_directives", n, &ctx_links, ed) {
                hits_links.push(m);
            }
        });
        assert_eq!(hits_links.len(), 3);
        assert_eq!(
            lookup_bind(&hits_links[1].binds, "rewritten_lit")
                .unwrap()
                .norm_text(),
            r#""cargo::metadata=include=/usr/include""#
        );
    }

    #[test]
    fn impl_trait_capture_skips_functions_already_using_use_bound() {
        let src = r#"
fn legacy<'a>(x: &'a str) -> impl Iterator<Item = char> + 'a {
    x.chars()
}
fn modern<'a>(x: &'a str) -> impl Iterator<Item = char> + use<'a> {
    x.chars()
}
"#;
        let ed = RustEdition::Edition2024;
        let parsed = parse_source_file(src, ed);
        let fctx = FileContext::default_for_tests(RustMinorVersion::new(1, 85), ed);
        let mut hits = Vec::new();
        walk_bounded_preorder(&parsed.root, MAX_AST_DEPTH, |n, _| {
            if let Some(m) = run_detector("impl_trait_capture", n, &fctx, ed) {
                hits.push(m);
            }
        });
        assert_eq!(hits.len(), 1);
        let r = hits[0].tree_range;
        let matched_sig = &src[usize::from(r.start())..usize::from(r.end())];
        assert!(matched_sig.starts_with("fn legacy<'a>"));
        assert!(!matched_sig.contains("x.chars()"));
    }
}
