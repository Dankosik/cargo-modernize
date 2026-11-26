//! Executable Rust CST rules for releases `1.64..=1.87` and Edition 2024 (`C1` and safe `C3`).

use crate::context::TargetKind;
use crate::engine::subtree_has_escaping_control_flow;
use crate::inventory::RustMinorVersion;
use crate::preds::{
    Tri, eval_const_int_ast, extract_binding_ident_str, is_mutated_after_stmt_slice,
    is_unused_after_stmt_slice, same_pure_expr,
};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{
    HasGenericArgs, HasGenericParams, HasLoopBody, HasName, HasVisibility, RangeItem,
};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, NodeOrToken, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast,
    ast_utils, is_float_literal_node, is_noise_kind, non_noise_tokens, parse_int_literal_node,
    parse_snippet, parse_string_literal_value, parse_string_token_value, strip_raw_ident,
};
use rustc_hash::FxHashSet;

pub(crate) const RULES: &[RuleSpec] = &[
    LET_ELSE,
    BUILD_SCRIPT_CARGO_DIRECTIVES,
    CORE_FFI_C_TYPES,
    CONST_OPTION_UNWRAP,
    UNSAFE_EXTERN,
    OPTION_IS_SOME_AND,
    OPTION_IS_NONE_OR,
    STD_LAZY_LOCK,
    STD_IS_TERMINAL,
    ARC_UNWRAP_OR_CLONE,
    IO_READ_TO_STRING,
    BYTE_SLICE_TRIM_ASCII,
    VEC_POP_IF,
    NONZERO_CONST_MIN,
    TASK_READY,
    ITER_REPEAT_N,
    OPTION_GET_OR_INSERT_DEFAULT,
    OPTION_TAKE_IF,
    C_STR_LITERALS,
    PIN_MACRO,
    FS_EXISTS,
    PTR_ADDR_EQ,
    STRING_LEAK,
    SIZE_OF_PRELUDE,
];

// ============================================================================
// 1. `let-else` (1.65::lang::let_else, C1)
// ============================================================================

pub(crate) const LET_ELSE: RuleSpec = RuleSpec {
    id: "let-else",
    root_kinds: &[SyntaxKind::LET_STMT],
    filter: DetectorFilter::tokens(&[SyntaxKind::LET_KW, SyntaxKind::MATCH_KW]),
    scans_macro_defs: false,
    check: check_let_else,
};

fn check_let_else(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(let_s) = ast::LetStmt::cast(n.clone()) else {
        return;
    };
    if let_s.let_else().is_some() || let_s.ty().is_some() {
        return;
    }
    let (Some(lhs), Some(ast::Expr::MatchExpr(m))) = (let_s.pat(), let_s.initializer()) else {
        return;
    };
    let Some(scrut) = m.expr() else { return };
    let Some(arms) = ast_utils::unguarded_match_arms(m.syntax()) else {
        return;
    };
    if arms.len() != 2 {
        return;
    }

    let is_var = |e: &SyntaxNode| extract_binding_ident_str(e).is_some();
    let (ok, div) = if empty_or_discard_pat(&arms[1].0)
        && ast_utils::expr_diverges(&arms[1].1)
        && is_var(&arms[0].1)
    {
        (&arms[0], &arms[1].1)
    } else if empty_or_discard_pat(&arms[0].0)
        && ast_utils::expr_diverges(&arms[0].1)
        && is_var(&arms[1].1)
    {
        (&arms[1], &arms[0].1)
    } else {
        return;
    };

    let peeled_ok_pat = ast_utils::peel_parens(&ok.0);
    if peeled_ok_pat.kind() == SyntaxKind::WILDCARD_PAT
        || ast::IdentPat::cast(peeled_ok_pat).is_some_and(|ip| ip.pat().is_none())
    {
        ctx.reject(
            n,
            "non-diverging match arm pattern is irrefutable and cannot become `let ... else`",
        );
        return;
    }
    let Some(ok_val_id) = extract_binding_ident_str(&ok.1) else {
        return;
    };
    // Ensure `ok.1` is actually bound by `ok.0` (avoid rewriting `match flag { Flag::Yes => outer, ... }`).
    if !pat_introduces_ident(&ok.0, &ok_val_id) {
        ctx.reject(
            n,
            "ok arm expression is not a binding introduced by the arm pattern",
        );
        return;
    }

    let lhs_has_mut = matches!(&lhs, ast::Pat::IdentPat(ip) if ip.mut_token().is_some());
    let same =
        !lhs_has_mut && extract_binding_ident_str(lhs.syntax()).is_some_and(|a| a == ok_val_id);

    let repl = if same {
        sugg::format_let_else(&ok.0, scrut.syntax(), div, ctx.line_indent(n))
    } else if let Some(renamed_pat) = try_rename_single_binding_in_pat(&ok.0, &ok_val_id, &lhs) {
        let parsed_pat =
            parse_snippet(&renamed_pat, FragmentEntryPoint::Pattern, ctx.edition()).ok();
        if let Some(new_pat_node) = parsed_pat {
            sugg::format_let_else(&new_pat_node, scrut.syntax(), div, ctx.line_indent(n))
        } else {
            return;
        }
    } else {
        // Fallback `let <pat> = <scrut> else { ... }; let <lhs> = <ok_val>;` leaks `<ok_val>` into the
        // enclosing scope, so ONLY allow it when `<ok_val>` is never referenced after this statement!
        if !is_unused_after_stmt_slice(&ok_val_id, n) {
            ctx.reject(
                n,
                format!(
                    "arm binding `{ok_val_id}` would shadow a binding used later in this block"
                ),
            );
            return;
        }
        let mut r = sugg::format_let_else(&ok.0, scrut.syntax(), div, ctx.line_indent(n));
        r.push_str(&format!(" let {} = {};", lhs.syntax().text(), ok.1.text()));
        r
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(ReplacementKind::Stmts)
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![
            ok.0.text_range(),
            scrut.syntax().text_range(),
            div.text_range(),
        ]);
}

fn pat_introduces_ident(pat: &SyntaxNode, ident: &str) -> bool {
    pat.descendants()
        .filter(|n| n.kind() == SyntaxKind::IDENT_PAT)
        .any(|ip| {
            ast::IdentPat::cast(ip)
                .and_then(|p| p.name())
                .and_then(|nm| nm.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == ident)
        })
}

/// Returns `true` when `pat` is a simple irrefutable destructuring pattern (`x`, `mut x`, `_`,
/// `(a, b)`, `(mut a, _)`) that can be substituted directly into an outer pattern without altering
/// match refutability or introducing `ref`/`@` conflicts.
fn is_substitutable_lhs_pat(pat: &ast::Pat) -> bool {
    match pat {
        ast::Pat::IdentPat(ip) => ip.ref_token().is_none() && ip.pat().is_none(),
        ast::Pat::WildcardPat(_) => true,
        ast::Pat::TuplePat(tp) => tp.fields().all(|f| is_substitutable_lhs_pat(&f)),
        _ => false,
    }
}

/// If `lhs` is a simple irrefutable pattern (`x`, `mut x`, `_`, `(a, b)`) and `pat` contains
/// exactly one simple `IdentPat` binding `old_ident` (without `ref`/`mut`/`@`), returns `pat`'s
/// source text with that binding replaced by `lhs`.
///
/// Preserves struct-pattern field names when `old_ident` is a shorthand `RecordPatField`
/// (`Pair { x, .. }` + `let y` -> `Pair { x: y, .. }`, never `Pair { y, .. }`).
fn try_rename_single_binding_in_pat(
    pat: &SyntaxNode,
    old_ident: &str,
    lhs: &ast::Pat,
) -> Option<String> {
    if !is_substitutable_lhs_pat(lhs) {
        return None;
    }
    let matches: Vec<ast::IdentPat> = pat
        .descendants()
        .filter_map(ast::IdentPat::cast)
        .filter(|ip| {
            ip.name()
                .and_then(|nm| nm.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == old_ident)
        })
        .collect();
    if matches.len() != 1 {
        return None;
    }
    let target = &matches[0];
    if target.ref_token().is_some() || target.pat().is_some() || target.mut_token().is_some() {
        return None;
    }
    let is_record_shorthand = target
        .syntax()
        .parent()
        .and_then(ast::RecordPatField::cast)
        .is_some_and(|rpf| rpf.name_ref().is_none());
    let replacement = if is_record_shorthand {
        let same_field_ident = match lhs {
            ast::Pat::IdentPat(ip) => ip
                .name()
                .and_then(|nm| nm.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == old_ident),
            _ => false,
        };
        if same_field_ident {
            lhs.syntax().text().to_string()
        } else {
            let field_tok = target.name()?.ident_token()?;
            format!("{}: {}", field_tok.text(), lhs.syntax().text())
        }
    } else {
        lhs.syntax().text().to_string()
    };
    let pat_start: usize = pat.text_range().start().into();
    let rel_start: usize = usize::from(target.syntax().text_range().start()) - pat_start;
    let rel_end: usize = usize::from(target.syntax().text_range().end()) - pat_start;
    let raw = pat.text().to_string();
    let mut out = String::with_capacity(raw.len() + replacement.len());
    out.push_str(raw.get(..rel_start)?);
    out.push_str(&replacement);
    out.push_str(raw.get(rel_end..)?);
    Some(out)
}

fn empty_or_discard_pat(pat: &SyntaxNode) -> bool {
    let mut compact = String::new();
    for t in non_noise_tokens(pat) {
        if t.kind() == SyntaxKind::IDENT {
            compact.push_str(strip_raw_ident(t.text()));
        } else {
            compact.push_str(t.text());
        }
    }
    if compact == "_" {
        return true;
    }
    let head = compact
        .strip_suffix("(())")
        .or_else(|| compact.strip_suffix("(_)"))
        .or_else(|| compact.strip_suffix("(..)"))
        .unwrap_or(&compact);
    head.starts_with(|c: char| c.is_ascii_uppercase())
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

// ============================================================================
// 2. `build-script-cargo-directives` (1.77::note::cargo::pr12201, C1)
// ============================================================================

pub(crate) const CARGO_177_BUILD_INSTRUCTIONS: &[&str] = &[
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

pub(crate) const BUILD_SCRIPT_CARGO_DIRECTIVES: RuleSpec = RuleSpec {
    id: "build-script-cargo-directives",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::custom_build(&["println", "writeln"]),
    scans_macro_defs: false,
    check: check_cargo_directives,
};

fn check_cargo_directives(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.file_ctx.target_kind != TargetKind::CustomBuild {
        return;
    }
    let Some(path) = n.children().find(|c| c.kind() == SyntaxKind::PATH) else {
        return;
    };
    let is_println = ast_utils::path_eq_segments(&path, &["println"])
        || ast_utils::path_eq_segments(&path, &["std", "println"]);
    let is_writeln = ast_utils::path_eq_segments(&path, &["writeln"])
        || ast_utils::path_eq_segments(&path, &["std", "writeln"]);
    if !is_println && !is_writeln {
        return;
    }

    let Some(tt) = n.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE) else {
        return;
    };
    let Some(fmt_tok) = find_format_string_token_in_tt(&tt, is_writeln) else {
        return;
    };
    let Some(unescaped) = parse_string_token_value(&fmt_tok) else {
        return;
    };
    let Some(rest) = unescaped.strip_prefix("cargo:") else {
        return;
    };
    if rest.starts_with(':') {
        return;
    }
    let Some((key, _val)) = rest.split_once('=') else {
        return;
    };

    let is_standard_instruction = CARGO_177_BUILD_INSTRUCTIONS.contains(&key);
    let is_links_metadata = !is_standard_instruction
        && ctx.file_ctx.has_links
        && !key.is_empty()
        && !key.contains(':')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');

    if !is_standard_instruction && !is_links_metadata {
        return;
    }
    if let Some(rewritten) = rewrite_cargo_literal_token_text(fmt_tok.text(), is_links_metadata) {
        ctx.emit(fmt_tok.text_range(), Some(rewritten))
            .replacement_kind(ReplacementKind::Expr);
    }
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

// ============================================================================
// 3. `core-ffi-c-types` (1.64::lib::core_ffi_c, C1)
// ============================================================================

pub(crate) const CORE_FFI_C_TYPES: RuleSpec = RuleSpec {
    id: "core-ffi-c-types",
    root_kinds: &[SyntaxKind::USE_TREE, SyntaxKind::PATH],
    filter: DetectorFilter::all_idents(&["std", "os", "raw"]),
    scans_macro_defs: false,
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
// 4. `const-option-unwrap` (1.83::const::const_option, C1)
// ============================================================================

pub(crate) const CONST_OPTION_UNWRAP: RuleSpec = RuleSpec {
    id: "const-option-unwrap",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Some", "None", "panic"]),
    scans_macro_defs: false,
    check: check_const_option_unwrap,
};

fn check_const_option_unwrap(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.in_const(n) != Some(true)
        || ctx.is_unshadowed_prelude("Some", n) == Tri::No
        || ctx.is_unshadowed_prelude("None", n) == Tri::No
    {
        return;
    }
    let Some(scrut) = ast::MatchExpr::cast(n.clone()).and_then(|m| m.expr()) else {
        return;
    };
    if ast::RefExpr::cast(ast_utils::peel_parens(scrut.syntax())).is_some() {
        return;
    }
    let Some(arms) = ast_utils::unguarded_match_arms(n) else {
        return;
    };
    if arms.len() != 2 {
        return;
    }

    let is_some_id = |(pat, val): &(SyntaxNode, SyntaxNode)| -> bool {
        let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat, "Some") else {
            return false;
        };
        let Some(p_id) = extract_binding_ident_str(&inner_p) else {
            return false;
        };
        ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(val), &[&p_id])
    };
    let extract_none_panic = |(pat, val): &(SyntaxNode, SyntaxNode)| -> Option<Option<String>> {
        if !ast_utils::path_eq_segments(pat, &["None"]) {
            return None;
        }
        let body = ast_utils::peel_blocks_and_parens(val);
        let mac = ast::MacroExpr::cast(body).and_then(|me| me.macro_call())?;
        let mp = mac.path()?;
        if !(ast_utils::path_eq_segments(mp.syntax(), &["panic"])
            || ast_utils::path_eq_segments(mp.syntax(), &["core", "panic"])
            || ast_utils::path_eq_segments(mp.syntax(), &["std", "panic"]))
        {
            return None;
        }
        let raw_tt = mac.token_tree()?.syntax().text().to_string();
        let inner = raw_tt
            .get(1..raw_tt.len().saturating_sub(1))?
            .trim()
            .trim_end_matches(',')
            .trim_end();
        if inner.is_empty() {
            return Some(None);
        }
        let lit = parse_snippet(inner, FragmentEntryPoint::Expr, ctx.edition()).ok()?;
        let unescaped = parse_string_literal_value(&lit)?;
        // Reject both `{var}` and escaped `{{`/`}}` (`expect` prints braces literally, `panic!` formats them!).
        (!unescaped.contains(['{', '}'])).then(|| Some(inner.to_string()))
    };

    let msg_opt = if is_some_id(&arms[0]) {
        extract_none_panic(&arms[1])
    } else if is_some_id(&arms[1]) {
        extract_none_panic(&arms[0])
    } else {
        None
    };
    let Some(msg) = msg_opt else { return };
    let recv = sugg::recv(scrut.syntax());
    let repl = match msg {
        None => format!("{recv}.unwrap()"),
        Some(m) => format!("{recv}.expect({m})"),
    };
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![scrut.syntax().text_range()]);
}

// ============================================================================
// 5. `unsafe-extern` (1.82::lang::unsafe_extern_blocks, C1)
// ============================================================================

pub(crate) const UNSAFE_EXTERN: RuleSpec = RuleSpec {
    id: "unsafe-extern",
    root_kinds: &[SyntaxKind::EXTERN_BLOCK],
    filter: DetectorFilter::tokens(&[SyntaxKind::EXTERN_KW]),
    scans_macro_defs: false,
    check: check_unsafe_extern,
};

fn check_unsafe_extern(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(eb) = ast::ExternBlock::cast(n.clone()) else {
        return;
    };
    if eb.unsafe_token().is_some() {
        return;
    }
    let Some(extern_tok) = eb.abi().and_then(|a| a.extern_token()) else {
        return;
    };
    ctx.emit(extern_tok.text_range(), Some("unsafe extern".to_string()))
        .replacement_kind(ReplacementKind::RawTokens);
}

// ============================================================================
// 6. `option-is-some-and` (1.70::lib::is_some_and, C3)
// ============================================================================

pub(crate) const OPTION_IS_SOME_AND: RuleSpec = RuleSpec {
    id: "option-is-some-and",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    scans_macro_defs: false,
    check: check_option_is_some_and,
};

fn check_option_is_some_and(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    if m_name == "map_or" && args.len() == 2 && ast_utils::peel_parens(&args[0]).text() == "false" {
        let repl = format!("{}.is_some_and({})", sugg::recv(&recv), args[1].text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
    } else if m_name == "unwrap_or"
        && args.len() == 1
        && ast_utils::peel_parens(&args[0]).text() == "false"
        && let Some((inner_recv, map_args, via_ufcs, _)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        && map_args.len() == 1
    {
        let repl = format!(
            "{}.is_some_and({})",
            sugg::recv(&inner_recv),
            map_args[0].text()
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
    }
}

// ============================================================================
// 7. `option-is-none-or` (1.82::lib::is_none_or, C3)
// ============================================================================

pub(crate) const OPTION_IS_NONE_OR: RuleSpec = RuleSpec {
    id: "option-is-none-or",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["map_or", "unwrap_or"]),
    scans_macro_defs: false,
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
        let repl = format!("{}.is_none_or({})", sugg::recv(&recv), args[1].text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![recv.text_range(), args[1].text_range()]);
    } else if m_name == "unwrap_or"
        && args.len() == 1
        && ast_utils::peel_blocks_and_parens(&args[0]).text() == "true"
        && let Some((inner_recv, map_args, via_ufcs, _)) =
            ast_utils::match_method_or_ufcs(&recv, "map")
        && map_args.len() == 1
    {
        let repl = format!(
            "{}.is_none_or({})",
            sugg::recv(&inner_recv),
            map_args[0].text()
        );
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .via_ufcs(via_ufcs)
            .preserved_holes(vec![inner_recv.text_range(), map_args[0].text_range()]);
    }
}

// ============================================================================
// 8. `std-lazy-lock` (1.80::lib::lazy_cell, C1, `std`)
// ============================================================================

pub(crate) const STD_LAZY_LOCK: RuleSpec = RuleSpec {
    id: "std-lazy-lock",
    root_kinds: &[SyntaxKind::STATIC],
    filter: DetectorFilter::any_ident(&["Lazy", "OnceLock"]),
    scans_macro_defs: false,
    check: check_std_lazy_lock,
};

fn check_std_lazy_lock(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(st) = ast::Static::cast(n.clone()) else {
        return;
    };
    let Some(ty) = st.ty() else {
        return;
    };
    let Some(path_ty) = ast::PathType::cast(ty.syntax().clone()) else {
        return;
    };
    let Some(path) = path_ty.path() else { return };

    // Form 1: `static X: once_cell::sync::Lazy<T> = Lazy::new(|| ...);` -> `std::sync::LazyLock<T>`
    if ctx.resolves_to(path.syntax(), &["once_cell::sync::Lazy"]) == Tri::Yes {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Build);
        return;
    }

    // Form 2: Private `static X: std::sync::OnceLock<T> = OnceLock::new();` with a single
    // non-capturing `X.get_or_init(|| ...)` / `X.get_or_init(init_fn)` in its lexical owner scope.
    if st.visibility().is_some() || st.mut_token().is_some() {
        return;
    }
    if static_has_external_linkage_attr(n) {
        ctx.reject(
            n,
            "static carries external linkage attribute (`no_mangle` / `export_name`)",
        );
        return;
    }
    if ctx.resolves_to(path.syntax(), &["std::sync::OnceLock"]) != Tri::Yes {
        return;
    }
    let Some(init) = st.body() else { return };
    let Some((init_callee, init_args)) = ast_utils::match_call(init.syntax()) else {
        return;
    };
    if !init_args.is_empty() {
        return;
    }
    let init_is_oncelock_new = ast::PathExpr::cast(ast_utils::peel_parens(&init_callee))
        .and_then(|pe| pe.path())
        .is_some_and(|p| {
            p.segment()
                .and_then(|s| s.name_ref())
                .and_then(|nr| nr.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == "new")
                && p.qualifier().is_some_and(|q| {
                    ctx.resolves_to(q.syntax(), &["std::sync::OnceLock"]) == Tri::Yes
                })
        });
    if !init_is_oncelock_new {
        return;
    }
    let Some(static_name) = st
        .name()
        .and_then(|nm| nm.ident_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
    else {
        return;
    };
    let Some(owner_scope) = n.ancestors().skip(1).find(|a| {
        matches!(
            a.kind(),
            SyntaxKind::BLOCK_EXPR | SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE
        )
    }) else {
        return;
    };

    // Out-of-line child modules (`mod sub;`) can access private parent-module statics via `super::X`.
    let is_mod_scope = matches!(
        owner_scope.kind(),
        SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE
    );
    if is_mod_scope
        && owner_scope
            .descendants()
            .filter_map(ast::Module::cast)
            .any(|m| m.syntax() != &owner_scope && m.item_list().is_none())
    {
        ctx.reject(
            n,
            format!(
                "`{static_name}` sits in a module with an out-of-line child `mod ...;`; cannot prove single `get_or_init` usage across files"
            ),
        );
        return;
    }

    let mut ref_nodes = Vec::new();
    if let Err(reason) = collect_oncelock_refs(
        &owner_scope,
        &owner_scope,
        n.text_range(),
        &static_name,
        is_mod_scope,
        false,
        &mut ref_nodes,
    ) {
        ctx.reject(n, format!("`{static_name}` {reason}"));
        return;
    }
    if ref_nodes.len() != 1 {
        ctx.reject(
            n,
            format!(
                "`OnceLock` static `{static_name}` has {} reference(s) in scope (requires single `get_or_init` site)",
                ref_nodes.len()
            ),
        );
        return;
    }
    let single_ref = &ref_nodes[0];
    // Climb plain parens to find direct `STATIC.get_or_init(arg)` receiver position.
    let mut cur = single_ref.clone();
    while let Some(p) = cur.parent() {
        if p.kind() == SyntaxKind::PAREN_EXPR {
            cur = p;
        } else {
            break;
        }
    }
    let Some(parent_call) = cur.parent() else {
        return;
    };
    let Some((recv, method_tok, call_args)) = ast_utils::match_method_call(&parent_call) else {
        ctx.reject(
            n,
            format!("`{static_name}` is not called directly with `.get_or_init(...)`"),
        );
        return;
    };
    if recv != cur || strip_raw_ident(method_tok.text()) != "get_or_init" || call_args.len() != 1 {
        ctx.reject(
            n,
            format!("`{static_name}` uses a method other than `.get_or_init(...)`"),
        );
        return;
    }

    let outer = collect_enclosing_outer_bindings(&parent_call);
    let init_fn = ast_utils::peel_parens(&call_args[0]);
    let can_lift_to_static = if init_fn.kind() == SyntaxKind::PATH_EXPR {
        !expr_captures_outer(&init_fn, &outer, &FxHashSet::default())
    } else if let Some(cl) = ast::ClosureExpr::cast(init_fn) {
        let zero_params = cl
            .param_list()
            .is_some_and(|pl| pl.params().next().is_none());
        let not_async = !cl
            .syntax()
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::ASYNC_KW);
        if zero_params
            && not_async
            && let Some(body) = cl.body()
        {
            !expr_captures_outer(body.syntax(), &outer, &FxHashSet::default())
        } else {
            false
        }
    } else {
        false
    };

    if !can_lift_to_static {
        ctx.reject(
            n,
            "`get_or_init` initializer captures local variables, parameters, outer generics, or `self` and cannot become `static LazyLock::new`",
        );
        return;
    }
    ctx.emit(ast_utils::non_attr_range(n), None)
        .message("replace single-initializer `static OnceLock` with `std::sync::LazyLock` (stabilized in Rust 1.80)")
        .verified_by(VerifiedBy::Build);
}

fn static_has_external_linkage_attr(static_node: &SyntaxNode) -> bool {
    static_node
        .children()
        .filter(|c| c.kind() == SyntaxKind::ATTR)
        .any(|attr| {
            non_noise_tokens(&attr).any(|t| {
                t.kind() == SyntaxKind::IDENT
                    && matches!(strip_raw_ident(t.text()), "no_mangle" | "export_name")
            })
        })
}

fn block_has_shadowing_item(block: &SyntaxNode, name: &str) -> bool {
    let Some(sl) = ast::BlockExpr::cast(block.clone()).and_then(|b| b.stmt_list()) else {
        return false;
    };
    sl.syntax().children().any(|c| {
        matches!(
            c.kind(),
            SyntaxKind::STATIC | SyntaxKind::CONST | SyntaxKind::FN
        ) && c
            .children()
            .find(|ch| ch.kind() == SyntaxKind::NAME)
            .and_then(|nm| nm.first_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == name)
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_oncelock_refs(
    node: &SyntaxNode,
    owner_scope: &SyntaxNode,
    static_range: TextRange,
    static_name: &str,
    is_mod_scope: bool,
    bare_shadowed: bool,
    out: &mut Vec<SyntaxNode>,
) -> Result<(), &'static str> {
    if node.text_range() == static_range {
        return Ok(());
    }
    match node.kind() {
        SyntaxKind::MACRO_CALL => {
            if ast_utils::mentions_ident(node, static_name) {
                return Err(
                    "is referenced inside a macro call; cannot prove single `get_or_init` usage",
                );
            }
            return Ok(());
        }
        SyntaxKind::USE => {
            if ast_utils::mentions_ident(node, static_name) {
                return Err(
                    "is referenced by a `use` import; cannot prove single `get_or_init` usage",
                );
            }
            return Ok(());
        }
        SyntaxKind::PATH_EXPR => {
            if let Some((leading_cc, segs)) = extract_path_segments(node)
                && segs.last().map(String::as_str) == Some(static_name)
            {
                let is_bare = !leading_cc && segs.len() == 1 && !bare_shadowed;
                let is_qualified_mod_ref = is_mod_scope
                    && segs.len() >= 2
                    && !leading_cc
                    && matches!(segs[0].as_str(), "self" | "super" | "crate");
                if is_bare || is_qualified_mod_ref {
                    out.push(node.clone());
                }
            }
            // Still recurse into any generic args / child expressions if present.
        }
        SyntaxKind::MODULE if node != owner_scope => {
            // Bare `X` inside a nested inline `mod` cannot resolve to parent's `static X` without `use`
            // (which is caught above); qualified `super::X` / `crate::...::X` is still tracked!
            for child in node.children() {
                collect_oncelock_refs(
                    &child,
                    owner_scope,
                    static_range,
                    static_name,
                    is_mod_scope,
                    true,
                    out,
                )?;
            }
            return Ok(());
        }
        SyntaxKind::BLOCK_EXPR if node != owner_scope => {
            let mut shadowed = bare_shadowed || block_has_shadowing_item(node, static_name);
            if let Some(sl) = ast::BlockExpr::cast(node.clone()).and_then(|b| b.stmt_list()) {
                for stmt in sl.syntax().children() {
                    if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                        if let Some(init) = ls.initializer() {
                            collect_oncelock_refs(
                                init.syntax(),
                                owner_scope,
                                static_range,
                                static_name,
                                is_mod_scope,
                                shadowed,
                                out,
                            )?;
                        }
                        if let Some(le) = ls.let_else() {
                            collect_oncelock_refs(
                                le.syntax(),
                                owner_scope,
                                static_range,
                                static_name,
                                is_mod_scope,
                                shadowed,
                                out,
                            )?;
                        }
                        if let Some(pat) = ls.pat() {
                            let mut bound = FxHashSet::default();
                            collect_pat_bindings(pat.syntax(), &mut bound);
                            if bound.contains(static_name) {
                                shadowed = true;
                            }
                        }
                    } else {
                        collect_oncelock_refs(
                            &stmt,
                            owner_scope,
                            static_range,
                            static_name,
                            is_mod_scope,
                            shadowed,
                            out,
                        )?;
                    }
                }
            }
            return Ok(());
        }
        _ => {}
    }
    for child in node.children() {
        collect_oncelock_refs(
            &child,
            owner_scope,
            static_range,
            static_name,
            is_mod_scope,
            bare_shadowed,
            out,
        )?;
    }
    Ok(())
}

struct EnclosingOuterBindings {
    locals: FxHashSet<String>,
    generics: FxHashSet<String>,
    in_generic_impl: bool,
}

fn collect_pat_bindings(pat: &SyntaxNode, out: &mut FxHashSet<String>) {
    for ip in pat.descendants().filter_map(ast::IdentPat::cast) {
        if let Some(tok) = ip.name().and_then(|nm| nm.ident_token()) {
            let s = strip_raw_ident(tok.text());
            if s != "_" {
                out.insert(s.to_string());
            }
        }
    }
}

fn collect_type_and_const_generic_params(
    gpl: &ast::GenericParamList,
    out: &mut FxHashSet<String>,
) -> bool {
    let mut saw_any = false;
    for gp in gpl.generic_params() {
        if matches!(
            gp,
            ast::GenericParam::TypeParam(_) | ast::GenericParam::ConstParam(_)
        ) && let Some(tok) = gp
            .syntax()
            .children()
            .find(|c| c.kind() == SyntaxKind::NAME)
            .and_then(|nm| nm.first_token())
        {
            out.insert(strip_raw_ident(tok.text()).to_string());
            saw_any = true;
        }
    }
    saw_any
}

fn collect_enclosing_outer_bindings(at: &SyntaxNode) -> EnclosingOuterBindings {
    let mut locals = FxHashSet::default();
    let mut generics = FxHashSet::default();
    let mut in_generic_impl = false;
    let at_start = at.text_range().start();
    for anc in at.ancestors() {
        match anc.kind() {
            SyntaxKind::BLOCK_EXPR => {
                if let Some(blk) = ast::BlockExpr::cast(anc)
                    && let Some(sl) = blk.stmt_list()
                {
                    for stmt in sl.syntax().children() {
                        if stmt.text_range().end() <= at_start
                            && let Some(ls) = ast::LetStmt::cast(stmt)
                            && let Some(pat) = ls.pat()
                        {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(anc)
                    && let Some(cond) = ie.condition()
                {
                    for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                        if let Some(pat) = le.pat() {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(anc)
                    && let Some(cond) = we.condition()
                {
                    for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                        if let Some(pat) = le.pat() {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(anc)
                    && let Some(pat) = fe.pat()
                {
                    collect_pat_bindings(pat.syntax(), &mut locals);
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(anc)
                    && let Some(pat) = ma.pat()
                {
                    collect_pat_bindings(pat.syntax(), &mut locals);
                }
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(anc)
                    && let Some(pl) = cl.param_list()
                {
                    for p in pl.params() {
                        if let Some(pat) = p.pat() {
                            collect_pat_bindings(pat.syntax(), &mut locals);
                        }
                    }
                }
            }
            SyntaxKind::FN => {
                if let Some(f) = ast::Fn::cast(anc) {
                    if let Some(pl) = f.param_list() {
                        for p in pl.params() {
                            if let Some(pat) = p.pat() {
                                collect_pat_bindings(pat.syntax(), &mut locals);
                            }
                        }
                    }
                    if let Some(gpl) = f.generic_param_list() {
                        collect_type_and_const_generic_params(&gpl, &mut generics);
                    }
                }
            }
            SyntaxKind::IMPL => {
                if let Some(im) = ast::Impl::cast(anc)
                    && let Some(gpl) = im.generic_param_list()
                    && collect_type_and_const_generic_params(&gpl, &mut generics)
                {
                    in_generic_impl = true;
                }
            }
            SyntaxKind::TRAIT => {
                if let Some(tr) = ast::Trait::cast(anc) {
                    in_generic_impl = true;
                    if let Some(gpl) = tr.generic_param_list() {
                        collect_type_and_const_generic_params(&gpl, &mut generics);
                    }
                }
            }
            _ => {}
        }
    }
    EnclosingOuterBindings {
        locals,
        generics,
        in_generic_impl,
    }
}

fn token_is_self_mod_path(tok: &SyntaxToken) -> bool {
    tok.parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .is_some_and(|p| {
            p.kind() == SyntaxKind::PATH
                && p.parent().is_some_and(|pp| pp.kind() == SyntaxKind::PATH)
        })
}

fn path_uses_outer_self_or_generic(path_node: &SyntaxNode, outer: &EnclosingOuterBindings) -> bool {
    for tok in non_noise_tokens(path_node) {
        if tok.kind() == SyntaxKind::SELF_KW && !token_is_self_mod_path(&tok) {
            return true;
        }
        if outer.in_generic_impl && tok.kind() == SyntaxKind::SELF_TYPE_KW {
            return true;
        }
    }
    if let Some((leading_cc, segs)) = extract_path_segments(path_node)
        && !leading_cc
        && let Some(first) = segs.first()
        && outer.generics.contains(first.as_str())
    {
        return true;
    }
    false
}

fn expr_captures_outer(
    node: &SyntaxNode,
    outer: &EnclosingOuterBindings,
    inner_shadowed: &FxHashSet<String>,
) -> bool {
    match node.kind() {
        SyntaxKind::BLOCK_EXPR => {
            let mut scope = inner_shadowed.clone();
            if let Some(sl) = ast::BlockExpr::cast(node.clone()).and_then(|b| b.stmt_list()) {
                for stmt in sl.syntax().children() {
                    if let Some(ls) = ast::LetStmt::cast(stmt.clone()) {
                        if let Some(ty) = ls.ty()
                            && expr_captures_outer(ty.syntax(), outer, &scope)
                        {
                            return true;
                        }
                        if let Some(init) = ls.initializer()
                            && expr_captures_outer(init.syntax(), outer, &scope)
                        {
                            return true;
                        }
                        if let Some(le) = ls.let_else()
                            && expr_captures_outer(le.syntax(), outer, &scope)
                        {
                            return true;
                        }
                        if let Some(pat) = ls.pat() {
                            collect_pat_bindings(pat.syntax(), &mut scope);
                        }
                    } else if expr_captures_outer(&stmt, outer, &scope) {
                        return true;
                    }
                }
            }
            false
        }
        SyntaxKind::IF_EXPR => {
            let Some(ie) = ast::IfExpr::cast(node.clone()) else {
                return false;
            };
            let mut then_scope = inner_shadowed.clone();
            if let Some(cond) = ie.condition() {
                if expr_captures_outer(cond.syntax(), outer, inner_shadowed) {
                    return true;
                }
                for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                    if let Some(pat) = le.pat() {
                        collect_pat_bindings(pat.syntax(), &mut then_scope);
                    }
                }
            }
            if let Some(tb) = ie.then_branch()
                && expr_captures_outer(tb.syntax(), outer, &then_scope)
            {
                return true;
            }
            if let Some(eb) = ie.else_branch()
                && expr_captures_outer(eb.syntax(), outer, inner_shadowed)
            {
                return true;
            }
            false
        }
        SyntaxKind::WHILE_EXPR => {
            let Some(we) = ast::WhileExpr::cast(node.clone()) else {
                return false;
            };
            let mut body_scope = inner_shadowed.clone();
            if let Some(cond) = we.condition() {
                if expr_captures_outer(cond.syntax(), outer, inner_shadowed) {
                    return true;
                }
                for le in cond.syntax().descendants().filter_map(ast::LetExpr::cast) {
                    if let Some(pat) = le.pat() {
                        collect_pat_bindings(pat.syntax(), &mut body_scope);
                    }
                }
            }
            we.loop_body()
                .is_some_and(|b| expr_captures_outer(b.syntax(), outer, &body_scope))
        }
        SyntaxKind::FOR_EXPR => {
            let Some(fe) = ast::ForExpr::cast(node.clone()) else {
                return false;
            };
            if let Some(iter) = fe.iterable()
                && expr_captures_outer(iter.syntax(), outer, inner_shadowed)
            {
                return true;
            }
            let mut body_scope = inner_shadowed.clone();
            if let Some(pat) = fe.pat() {
                collect_pat_bindings(pat.syntax(), &mut body_scope);
            }
            fe.loop_body()
                .is_some_and(|b| expr_captures_outer(b.syntax(), outer, &body_scope))
        }
        SyntaxKind::MATCH_EXPR => {
            let Some(me) = ast::MatchExpr::cast(node.clone()) else {
                return false;
            };
            if let Some(scrut) = me.expr()
                && expr_captures_outer(scrut.syntax(), outer, inner_shadowed)
            {
                return true;
            }
            if let Some(arms) = me.match_arm_list() {
                for arm in arms.arms() {
                    let mut arm_scope = inner_shadowed.clone();
                    if let Some(pat) = arm.pat() {
                        collect_pat_bindings(pat.syntax(), &mut arm_scope);
                    }
                    if let Some(g) = arm.guard()
                        && expr_captures_outer(g.syntax(), outer, &arm_scope)
                    {
                        return true;
                    }
                    if let Some(e) = arm.expr()
                        && expr_captures_outer(e.syntax(), outer, &arm_scope)
                    {
                        return true;
                    }
                }
            }
            false
        }
        SyntaxKind::CLOSURE_EXPR => {
            let Some(cl) = ast::ClosureExpr::cast(node.clone()) else {
                return false;
            };
            let mut cl_scope = inner_shadowed.clone();
            if let Some(pl) = cl.param_list() {
                for p in pl.params() {
                    if let Some(ty) = p.ty()
                        && expr_captures_outer(ty.syntax(), outer, inner_shadowed)
                    {
                        return true;
                    }
                    if let Some(pat) = p.pat() {
                        collect_pat_bindings(pat.syntax(), &mut cl_scope);
                    }
                }
            }
            if let Some(rt) = cl.ret_type()
                && expr_captures_outer(rt.syntax(), outer, inner_shadowed)
            {
                return true;
            }
            cl.body()
                .is_some_and(|b| expr_captures_outer(b.syntax(), outer, &cl_scope))
        }
        SyntaxKind::PATH_EXPR => {
            if path_uses_outer_self_or_generic(node, outer) {
                return true;
            }
            if let Some((leading_cc, segs)) = extract_path_segments(node)
                && !leading_cc
                && segs.len() == 1
            {
                let name = segs[0].as_str();
                if outer.locals.contains(name) && !inner_shadowed.contains(name) {
                    return true;
                }
            }
            // Recurse into generic argument lists (e.g., `size_of::<T>()` or `foo::<N>()`).
            node.children()
                .any(|c| expr_captures_outer(&c, outer, inner_shadowed))
        }
        SyntaxKind::PATH_TYPE => {
            if path_uses_outer_self_or_generic(node, outer) {
                return true;
            }
            node.children()
                .any(|c| expr_captures_outer(&c, outer, inner_shadowed))
        }
        SyntaxKind::MACRO_CALL => {
            if let Some(tt) = node.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE) {
                for tok in non_noise_tokens(&tt) {
                    if tok.kind() == SyntaxKind::SELF_KW {
                        return true;
                    }
                    if outer.in_generic_impl && tok.kind() == SyntaxKind::SELF_TYPE_KW {
                        return true;
                    }
                    if tok.kind() == SyntaxKind::IDENT {
                        let name = strip_raw_ident(tok.text());
                        if outer.generics.contains(name)
                            || (outer.locals.contains(name) && !inner_shadowed.contains(name))
                        {
                            return true;
                        }
                    } else if tok.kind() == SyntaxKind::STRING
                        && let Some(s) = parse_string_token_value(&tok)
                        && outer.locals.iter().any(|loc| {
                            !inner_shadowed.contains(loc)
                                && (s.contains(&format!("{{{loc}}}"))
                                    || s.contains(&format!("{{{loc}:")))
                        })
                    {
                        return true;
                    }
                }
            }
            false
        }
        _ => node
            .children()
            .any(|c| expr_captures_outer(&c, outer, inner_shadowed)),
    }
}

// ============================================================================
// 9. `std-is-terminal` (1.70::lib::is_terminal, C1, `std`)
// ============================================================================

pub(crate) const STD_IS_TERMINAL: RuleSpec = RuleSpec {
    id: "std-is-terminal",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["atty"]),
    scans_macro_defs: false,
    check: check_std_is_terminal,
};

fn check_std_is_terminal(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if args.len() != 1 || !ast_utils::path_eq_segments(&callee, &["atty", "is"]) {
        return;
    }
    let arg_txt: String = non_noise_tokens(&args[0])
        .map(|t| t.text().to_string())
        .collect();
    let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io") else {
        return;
    };
    let std_stream = if arg_txt.ends_with("Stream::Stdout") {
        format!("{std_io}::stdout()")
    } else if arg_txt.ends_with("Stream::Stderr") {
        format!("{std_io}::stderr()")
    } else if arg_txt.ends_with("Stream::Stdin") {
        format!("{std_io}::stdin()")
    } else {
        return;
    };
    let repl = format!("{std_io}::IsTerminal::is_terminal(&{std_stream})");
    ctx.emit(n.text_range(), Some(repl));
}

// ============================================================================
// 10. `arc-unwrap-or-clone` (1.76::lib::arc_unwrap_or_clone, C1)
// ============================================================================

pub(crate) const ARC_UNWRAP_OR_CLONE: RuleSpec = RuleSpec {
    id: "arc-unwrap-or-clone",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["try_unwrap", "unwrap_or_else", "clone"]),
    scans_macro_defs: false,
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
// 11. `io-read-to-string` (1.65::lib::io_read_to_string, C3, `std`)
// ============================================================================

pub(crate) const IO_READ_TO_STRING: RuleSpec = RuleSpec {
    id: "io-read-to-string",
    root_kinds: &[SyntaxKind::STMT_LIST],
    filter: DetectorFilter::all_idents(&["String", "new", "read_to_string"]),
    scans_macro_defs: false,
    check: check_io_read_to_string,
};

fn check_io_read_to_string(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let stmts: Vec<SyntaxNode> = n
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if stmts.len() < 2 {
        return;
    }
    for win in stmts.windows(2) {
        let Some(let_s) = ast::LetStmt::cast(win[0].clone()) else {
            continue;
        };
        if let_s.let_else().is_some() || let_s.ty().is_some() {
            continue;
        }
        let Some(ast::Pat::IdentPat(ip)) = let_s.pat() else {
            continue;
        };
        if ip.mut_token().is_none() || ip.ref_token().is_some() || ip.pat().is_some() {
            continue;
        }
        let Some(var_name) = ip
            .name()
            .and_then(|nm| nm.ident_token())
            .map(|t| strip_raw_ident(t.text()).to_string())
        else {
            continue;
        };
        let Some(init) = let_s.initializer() else {
            continue;
        };
        let Some((callee, c_args)) = ast_utils::match_call(init.syntax()) else {
            continue;
        };
        if !c_args.is_empty()
            || !(ast_utils::path_eq_segments(&callee, &["String", "new"])
                || ast_utils::path_eq_segments(&callee, &["std", "string", "String", "new"])
                || ast_utils::path_eq_segments(&callee, &["alloc", "string", "String", "new"]))
        {
            continue;
        }

        // Second statement: `r.read_to_string(&mut s)?;`
        let expr_node = if win[1].kind() == SyntaxKind::EXPR_STMT {
            let Some(e) = win[1].first_child() else {
                continue;
            };
            e
        } else {
            continue;
        };
        let Some(try_expr) = ast::TryExpr::cast(expr_node) else {
            continue;
        };
        let Some(inner_call) = try_expr.expr() else {
            continue;
        };
        let Some((reader, rm, r_args)) = ast_utils::match_method_call(inner_call.syntax()) else {
            continue;
        };
        if strip_raw_ident(rm.text()) != "read_to_string" || r_args.len() != 1 {
            continue;
        }
        let arg = ast_utils::peel_parens(&r_args[0]);
        let passes_mut_var = arg.kind() == SyntaxKind::REF_EXPR
            && arg
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::MUT_KW)
            && arg.last_child().is_some_and(|x| {
                ast_utils::path_eq_segments(&ast_utils::peel_parens(&x), &[&var_name])
            });
        if !passes_mut_var {
            continue;
        }
        // Guard against E0507 (`self.reader` / `arr[i]` cannot be moved out) and E0382 (moving a
        // reader variable that is used later in this block or declared outside an enclosing loop!).
        let peeled_reader = ast_utils::peel_parens(&reader);
        if matches!(
            peeled_reader.kind(),
            SyntaxKind::FIELD_EXPR | SyntaxKind::INDEX_EXPR
        ) {
            ctx.reject(
                &win[1],
                "field/index reader cannot be moved by value into `std::io::read_to_string`",
            );
            continue;
        }
        if let Some(r_ident) = extract_binding_ident_str(&peeled_reader) {
            if !is_unused_after_stmt_slice(&r_ident, &win[1]) {
                ctx.reject(
                    &win[1],
                    format!("reader `{r_ident}` is still used after `read_to_string`"),
                );
                continue;
            }
            let inside_loop = n.ancestors().any(|a| {
                matches!(
                    a.kind(),
                    SyntaxKind::LOOP_EXPR | SyntaxKind::WHILE_EXPR | SyntaxKind::FOR_EXPR
                )
            });
            if inside_loop {
                let declared_here_before = stmts
                    .iter()
                    .take_while(|s| s.text_range().start() < win[0].text_range().start())
                    .filter_map(|s| ast::LetStmt::cast(s.clone()))
                    .filter_map(|ls| ls.pat())
                    .any(|p| pat_introduces_ident(p.syntax(), &r_ident));
                if !declared_here_before {
                    ctx.reject(
                        &win[1],
                        format!("reader `{r_ident}` may be reused across loop iterations"),
                    );
                    continue;
                }
            }
        }
        let mut_kw = if is_mutated_after_stmt_slice(&var_name, &win[1]) {
            "mut "
        } else {
            ""
        };
        let span = TextRange::new(
            ast_utils::non_attr_range(&win[0]).start(),
            win[1].text_range().end(),
        );
        let repl = format!(
            "let {mut_kw}{var_name} = std::io::read_to_string({})?;",
            reader.text()
        );
        ctx.emit(span, Some(repl))
            .replacement_kind(ReplacementKind::Stmts)
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![reader.text_range()]);
    }
}

// ============================================================================
// 12. `byte-slice-trim-ascii` (1.80::lib::byte_slice_trim_ascii, C3)
// ============================================================================

pub(crate) const BYTE_SLICE_TRIM_ASCII: RuleSpec = RuleSpec {
    id: "byte-slice-trim-ascii",
    root_kinds: &[SyntaxKind::WHILE_EXPR],
    filter: DetectorFilter::all_idents(&["is_ascii_whitespace"]),
    scans_macro_defs: false,
    check: check_byte_slice_trim_ascii,
};

fn check_byte_slice_trim_ascii(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(we) = ast::WhileExpr::cast(n.clone()) else {
        return;
    };
    let (Some(cond), Some(body)) = (we.condition(), we.loop_body()) else {
        return;
    };
    let Some(let_expr) = ast::LetExpr::cast(cond.syntax().clone()) else {
        return;
    };
    let (Some(pat), Some(scrut)) = (let_expr.pat(), let_expr.expr()) else {
        return;
    };
    let Some((slice_recv, sm, s_args)) = ast_utils::match_method_call(scrut.syntax()) else {
        return;
    };
    if !s_args.is_empty() {
        return;
    }
    let replacement_method = match strip_raw_ident(sm.text()) {
        "split_first" => "trim_ascii_start",
        "split_last" => "trim_ascii_end",
        _ => return,
    };
    // Pattern `Some((elem, rest))`
    let Some(inner_some) = ast_utils::extract_tuple_pat_1(pat.syntax(), "Some") else {
        return;
    };
    let Some(tuple_pat) = ast::TuplePat::cast(inner_some) else {
        return;
    };
    let fields: Vec<ast::Pat> = tuple_pat.fields().collect();
    if fields.len() != 2 {
        return;
    }
    let (Some(elem_id), Some(rest_id)) = (
        extract_binding_ident_str(fields[0].syntax()),
        extract_binding_ident_str(fields[1].syntax()),
    ) else {
        return;
    };

    // Body: single `if elem.is_ascii_whitespace() { slice = rest; } else { break; }`
    let body_stmts: Vec<SyntaxNode> = body
        .stmt_list()
        .map(|sl| {
            sl.syntax()
                .children()
                .filter(|c| c.kind() != SyntaxKind::ATTR)
                .collect()
        })
        .unwrap_or_default();
    if body_stmts.len() != 1 {
        return;
    }
    let if_node = if body_stmts[0].kind() == SyntaxKind::EXPR_STMT {
        let Some(first) = body_stmts[0].first_child() else {
            return;
        };
        first
    } else {
        body_stmts[0].clone()
    };
    let Some(if_expr) = ast::IfExpr::cast(if_node) else {
        return;
    };
    let (Some(if_cond), Some(then_b), Some(ast::ElseBranch::Block(else_b))) = (
        if_expr.condition(),
        if_expr.then_branch(),
        if_expr.else_branch(),
    ) else {
        return;
    };
    let Some((ws_recv, ws_m, ws_args)) = ast_utils::match_method_call(if_cond.syntax()) else {
        return;
    };
    if strip_raw_ident(ws_m.text()) != "is_ascii_whitespace"
        || !ws_args.is_empty()
        || !ast_utils::path_eq_segments(&ast_utils::peel_parens(&ws_recv), &[&elem_id])
    {
        return;
    }
    let extract_single_block_expr = |blk: &ast::BlockExpr| -> Option<SyntaxNode> {
        let stmts: Vec<SyntaxNode> = blk
            .stmt_list()?
            .syntax()
            .children()
            .filter(|c| c.kind() != SyntaxKind::ATTR)
            .collect();
        if stmts.len() != 1 {
            return None;
        }
        if stmts[0].kind() == SyntaxKind::EXPR_STMT {
            stmts[0].first_child()
        } else {
            Some(stmts[0].clone())
        }
    };
    let Some(then_inner) = extract_single_block_expr(&then_b) else {
        return;
    };
    let Some((assign_lhs, assign_rhs)) = ast_utils::match_bin_op(&then_inner, SyntaxKind::EQ)
    else {
        return;
    };
    if !same_pure_expr(&assign_lhs, &slice_recv)
        || !ast_utils::path_eq_segments(&ast_utils::peel_parens(&assign_rhs), &[&rest_id])
    {
        return;
    }
    let Some(else_inner) = extract_single_block_expr(&else_b) else {
        return;
    };
    // Must be an unlabeled `break` without value (NEVER delete `break 'outer;`!).
    let Some(brk) = ast::BreakExpr::cast(else_inner) else {
        return;
    };
    if brk.lifetime().is_some() || brk.expr().is_some() {
        ctx.reject(n, "`else` branch uses labeled or value `break`");
        return;
    }
    let parent_is_semi_stmt = n.parent().is_some_and(|p| {
        p.kind() == SyntaxKind::EXPR_STMT
            && p.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::SEMICOLON)
    });
    let needs_semi = n
        .parent()
        .is_some_and(|p| p.kind() == SyntaxKind::EXPR_STMT && !parent_is_semi_stmt);
    let semi = if needs_semi { ";" } else { "" };
    let repl = format!(
        "{} = {}.{replacement_method}(){semi}",
        slice_recv.text(),
        sugg::recv(&slice_recv),
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(if needs_semi {
            ReplacementKind::Stmts
        } else {
            ReplacementKind::Expr
        })
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![slice_recv.text_range()]);
}

// ============================================================================
// 13. `vec-pop-if` (1.86::lib::vec_pop_if, C3)
// ============================================================================

pub(crate) const VEC_POP_IF: RuleSpec = RuleSpec {
    id: "vec-pop-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["last", "pop"]),
    scans_macro_defs: false,
    check: check_vec_pop_if,
};

/// Adapts a predicate passed to `Option::<&T>::is_some_and(pred)` so it compiles with
/// `Vec::pop_if` / `Option::take_if` (which pass `&mut T` rather than `&T`):
/// - Rejects `|&x|` (ref-pattern cannot match `&mut T`) and explicit `|x: &T|` annotations.
/// - Wraps bare function paths (`String::is_empty`) in `|x| f(x)` so `&mut T` auto-derefs to `&T`.
fn adapt_ref_pred_for_mut_ref(pred: &SyntaxNode) -> Option<String> {
    let p = ast_utils::peel_parens(pred);
    if let Some(cl) = ast::ClosureExpr::cast(p.clone()) {
        let param_list = cl.param_list()?;
        let mut params = param_list.params();
        let only = params.next()?;
        if params.next().is_some() {
            return None;
        }
        let pat = only.pat()?;
        if matches!(pat, ast::Pat::RefPat(_)) {
            return None;
        }
        if let Some(ty) = only.ty() {
            let ty_txt: String = ty
                .syntax()
                .text()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if !ty_txt.starts_with("&mut") {
                return None;
            }
        }
        return Some(pred.text().to_string());
    }
    if p.kind() == SyntaxKind::PATH_EXPR {
        let param = ["x", "v", "item"]
            .into_iter()
            .find(|&cand| !ast_utils::mentions_ident(&p, cand))?;
        return Some(format!("|{param}| {}({param})", p.text()));
    }
    None
}

fn check_vec_pop_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.is_unshadowed_prelude("None", n) == Tri::No {
        return;
    }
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
    // Match `if v.last().is_some_and(p) { v.pop() } else { None }`
    let Some((last_call, cm, c_args)) = ast_utils::match_method_call(cond.syntax()) else {
        return;
    };
    if strip_raw_ident(cm.text()) != "is_some_and" || c_args.len() != 1 {
        return;
    }
    let Some((v_recv, lm, l_args)) = ast_utils::match_method_call(&last_call) else {
        return;
    };
    if strip_raw_ident(lm.text()) != "last" || !l_args.is_empty() {
        return;
    }
    let then_inner = ast_utils::peel_blocks_and_parens(then_b.syntax());
    let Some((pop_recv, pm, p_args)) = ast_utils::match_method_call(&then_inner) else {
        return;
    };
    if strip_raw_ident(pm.text()) != "pop"
        || !p_args.is_empty()
        || !same_pure_expr(&v_recv, &pop_recv)
    {
        return;
    }
    if let Some(ast::ElseBranch::Block(else_b)) = if_expr.else_branch() {
        let else_inner = ast_utils::peel_blocks_and_parens(else_b.syntax());
        if !ast_utils::path_eq_segments(&else_inner, &["None"]) {
            return;
        }
        let Some(adapted_pred) = adapt_ref_pred_for_mut_ref(&c_args[0]) else {
            ctx.reject(
                n,
                "predicate pattern/type expects `&T` and is incompatible with `Vec::pop_if`'s `&mut T` parameter",
            );
            return;
        };
        let repl = format!("{}.pop_if({adapted_pred})", sugg::recv(&v_recv));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![v_recv.text_range(), c_args[0].text_range()]);
    }
}

// ============================================================================
// 14. `nonzero-const-min` (1.70::lib::nonzero_min_max, C1)
// ============================================================================

pub(crate) const NONZERO_CONST_MIN: RuleSpec = RuleSpec {
    id: "nonzero-const-min",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&[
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
    ]),
    scans_macro_defs: false,
    check: check_nonzero_const_min,
};

const NONZERO_UNSIGNED_TYPES: &[&str] = &[
    "NonZeroU8",
    "NonZeroU16",
    "NonZeroU32",
    "NonZeroU64",
    "NonZeroU128",
    "NonZeroUsize",
];

fn check_nonzero_const_min(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    let valid_unwrap_or_expect = match m_name {
        "unwrap" => args.is_empty(),
        "expect" => {
            args.len() == 1
                && parse_string_literal_value(&ast_utils::peel_parens(&args[0])).is_some()
        }
        _ => false,
    };
    if !valid_unwrap_or_expect {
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
        .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let Some((_lc, segs)) = extract_path_segments(qual.syntax()) else {
        return;
    };
    let Some(last) = segs.last().map(String::as_str) else {
        return;
    };
    let is_unsigned_nz = NONZERO_UNSIGNED_TYPES.contains(&last);
    let is_signed_nz = matches!(
        last,
        "NonZeroI8" | "NonZeroI16" | "NonZeroI32" | "NonZeroI64" | "NonZeroI128" | "NonZeroIsize"
    );
    if !is_unsigned_nz && !is_signed_nz {
        return;
    }
    let res = ctx.resolves_to(
        qual.syntax(),
        &["core::num::NonZero*", "std::num::NonZero*"],
    );
    if res == Tri::No {
        return;
    }
    let Some((val, _)) = eval_const_int_ast(&c_args[0]) else {
        return;
    };
    if val == 0 {
        return;
    }
    if is_unsigned_nz && val == 1 {
        let repl = format!("{}::MIN", qual.syntax().text());
        let mut eb = ctx.emit(n.text_range(), Some(repl)).const_ok(true);
        if res != Tri::Yes {
            eb = eb
                .downgrade_to_check("verify `NonZero*` resolves to `core::num::NonZero*`")
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
    } else if ctx.msrv_at(n) >= RustMinorVersion::new(1, 83) && ctx.in_const(n) == Some(false) {
        // Avoid double-wrapping if already inside `const { ... }`
        let inside_const_block = n.ancestors().any(|a| {
            a.kind() == SyntaxKind::BLOCK_EXPR
                && a.children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::CONST_KW)
        });
        if !inside_const_block {
            let repl = format!("const {{ {} }}", n.text());
            let mut eb = ctx
                .emit(n.text_range(), Some(repl))
                .message(
                    "wrap constant `NonZero*::new(...).unwrap()` / `.expect(...)` in `const { ... }` to verify non-zero at compile time",
                )
                .verified_by(VerifiedBy::Build);
            if res != Tri::Yes {
                eb = eb.downgrade_to_check("verify `NonZero*` resolves to `core::num::NonZero*`");
            }
            let _ = eb;
        }
    }
}

// ============================================================================
// 15. `task-ready` (1.64::lib::ready_macro, C1)
// ============================================================================

pub(crate) const TASK_READY: RuleSpec = RuleSpec {
    id: "task-ready",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Ready", "Pending"]),
    scans_macro_defs: false,
    check: check_task_ready,
};

fn is_pending_return_arm(pat: &SyntaxNode, val: &SyntaxNode) -> bool {
    let pat_ok = ast_utils::path_eq_segments(pat, &["Poll", "Pending"])
        || ast_utils::path_eq_segments(pat, &["Pending"])
        || ast_utils::path_eq_segments(pat, &["core", "task", "Poll", "Pending"])
        || ast_utils::path_eq_segments(pat, &["std", "task", "Poll", "Pending"]);
    if !pat_ok {
        return false;
    }
    let v = ast_utils::peel_blocks_and_parens(val);
    let Some(ret) = ast::ReturnExpr::cast(v) else {
        return false;
    };
    let Some(re) = ret.expr() else { return false };
    let rs = re.syntax();
    ast_utils::path_eq_segments(rs, &["Poll", "Pending"])
        || ast_utils::path_eq_segments(rs, &["Pending"])
        || ast_utils::path_eq_segments(rs, &["core", "task", "Poll", "Pending"])
        || ast_utils::path_eq_segments(rs, &["std", "task", "Poll", "Pending"])
}

fn check_task_ready(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(me) = ast::MatchExpr::cast(n.clone()) else {
        return;
    };
    let Some(scrut) = me.expr() else { return };
    if ast::RefExpr::cast(ast_utils::peel_parens(scrut.syntax())).is_some() {
        ctx.reject(n, "`ready!` requires owned `Poll<T>`, not `&Poll<T>`");
        return;
    }

    // Form 1: 2-arm unwrap `match expr { Poll::Ready(t) => t, Poll::Pending => return Poll::Pending }`
    if let Some(arms) = ast_utils::unguarded_match_arms(n)
        && arms.len() == 2
    {
        let is_ready_id = |(pat, val): &(SyntaxNode, SyntaxNode)| -> bool {
            let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat, "Ready") else {
                return false;
            };
            let Some(p_id) = extract_binding_ident_str(&inner_p) else {
                return false;
            };
            ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(val), &[&p_id])
        };
        let pending_arm = if is_ready_id(&arms[0]) && is_pending_return_arm(&arms[1].0, &arms[1].1)
        {
            Some(&arms[1].0)
        } else if is_ready_id(&arms[1]) && is_pending_return_arm(&arms[0].0, &arms[0].1) {
            Some(&arms[0].0)
        } else {
            None
        };
        if let Some(pending_pat) = pending_arm {
            let res = ctx.resolves_to(
                pending_pat,
                &["core::task::Poll::Pending", "std::task::Poll::Pending"],
            );
            if res == Tri::No {
                ctx.reject(
                    n,
                    "`Poll::Pending` does not resolve to `core::task::Poll::Pending`",
                );
                return;
            }
            let Some(qual) =
                sugg::qualify_root_mod(ctx, n, "core::task::ready", "std::task::ready")
            else {
                return;
            };
            let repl = format!("{qual}!({})", scrut.syntax().text());
            let mut eb = ctx
                .emit(ast_utils::non_attr_range(n), Some(repl))
                .preserved_holes(vec![scrut.syntax().text_range()]);
            if res != Tri::Yes {
                eb = eb
                    .downgrade_to_check("verify `Poll` resolves to `core::task::Poll`")
                    .verified_by(VerifiedBy::Build);
            }
            let _ = eb;
            return;
        }
    }

    // Form 2: Multi-arm `match expr { Poll::Ready(p1) => e1, ..., Poll::Pending => return Poll::Pending }`
    // -> `match core::task::ready!(expr) { p1 => e1, ... }`
    let Some(arm_list) = me.match_arm_list() else {
        return;
    };
    let raw_arms: Vec<ast::MatchArm> = arm_list.arms().collect();
    if raw_arms.len() < 3 {
        return;
    }
    let mut pending_pat: Option<SyntaxNode> = None;
    let mut ready_arms: Vec<(SyntaxNode, Option<SyntaxNode>, SyntaxNode)> = Vec::new();
    for arm in &raw_arms {
        if arm
            .syntax()
            .children()
            .any(|c| c.kind() == SyntaxKind::ATTR)
        {
            return;
        }
        let (Some(pat), Some(expr)) = (arm.pat(), arm.expr()) else {
            return;
        };
        if arm.guard().is_none() && is_pending_return_arm(pat.syntax(), expr.syntax()) {
            if pending_pat.is_some() {
                return;
            }
            pending_pat = Some(pat.syntax().clone());
        } else if let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat.syntax(), "Ready") {
            let guard = arm.guard().map(|g| g.syntax().clone());
            ready_arms.push((inner_p, guard, expr.syntax().clone()));
        } else {
            return;
        }
    }
    let Some(pending_pat) = pending_pat else {
        return;
    };
    if ready_arms.len() < 2 {
        return;
    }
    let res = ctx.resolves_to(
        &pending_pat,
        &["core::task::Poll::Pending", "std::task::Poll::Pending"],
    );
    if res == Tri::No {
        ctx.reject(
            n,
            "`Poll::Pending` does not resolve to `core::task::Poll::Pending`",
        );
        return;
    }
    let Some(qual) = sugg::qualify_root_mod(ctx, n, "core::task::ready", "std::task::ready") else {
        return;
    };
    let indent = ctx.line_indent(n);
    let mut repl = format!("match {qual}!({}) {{\n", scrut.syntax().text());
    let mut holes = vec![scrut.syntax().text_range()];
    for (inner_p, guard, body) in &ready_arms {
        holes.push(inner_p.text_range());
        if let Some(g_node) = guard {
            holes.push(g_node.text_range());
        }
        holes.push(body.text_range());
        let g = guard
            .as_ref()
            .map_or_else(String::new, |gn| format!(" {}", gn.text()));
        let body_txt = body.text().to_string();
        let comma = if body.kind() == SyntaxKind::BLOCK_EXPR {
            ""
        } else {
            ","
        };
        repl.push_str(&format!(
            "{indent}    {}{g} => {body_txt}{comma}\n",
            inner_p.text()
        ));
    }
    repl.push_str(&format!("{indent}}}"));
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
    if res != Tri::Yes {
        eb = eb.downgrade_to_check("verify `Poll` resolves to `core::task::Poll`");
    }
    let _ = eb;
}

// ============================================================================
// 16. `iter-repeat-n` (1.82::lib::iter_repeat_n, C1)
// ============================================================================

pub(crate) const ITER_REPEAT_N: RuleSpec = RuleSpec {
    id: "iter-repeat-n",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::any_ident(&["take", "map"]),
    scans_macro_defs: false,
    check: check_iter_repeat_n,
};

/// Pure deterministic stdlib empty constructors (excludes third-party crate types and
/// `HashMap`/`HashSet`, whose `::new()` seeds a fresh `RandomState` per call whereas
/// `repeat_n` clones one `RandomState` seed into all `n` copies).
const KNOWN_PURE_EMPTY_CTOR_TYPES: &[&str] = &[
    "String",
    "Vec",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    "BinaryHeap",
    "LinkedList",
    "OsString",
    "PathBuf",
];

const KNOWN_PURE_WRAPPER_CTORS: &[&str] = &["Some", "Ok", "Err", "Borrowed"];

/// Strict purity check for `(0..n).map(|_| expr)` -> `iter::repeat_n(expr, n)`:
/// guarantees `expr` has zero side effects, cannot panic on `n == 0` (e.g. unary `-x`),
/// and does NOT construct distinct shared-identity/randomly-seeded objects
/// (like `HashMap::new()`, `Mutex::new()`, `TempDir::new()`, `span()`, `rng.gen()`).
fn is_strictly_repeatable_pure_expr(node: &SyntaxNode) -> bool {
    let n = ast_utils::peel_blocks_and_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL | SyntaxKind::PATH_EXPR | SyntaxKind::PATH => true,
        SyntaxKind::REF_EXPR => {
            !n.children_with_tokens()
                .any(|e| matches!(e.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW))
                && n.children()
                    .filter(|c| ast::Expr::can_cast(c.kind()))
                    .all(|c| is_strictly_repeatable_pure_expr(&c))
        }
        SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_strictly_repeatable_pure_expr(&c)),
        SyntaxKind::PREFIX_EXPR => {
            parse_int_literal_node(&n).is_some()
                || is_float_literal_node(&n)
                || (n
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::BANG)
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| is_strictly_repeatable_pure_expr(&c)))
        }
        SyntaxKind::CALL_EXPR => {
            let Some((callee, args)) = ast_utils::match_call(&n) else {
                return false;
            };
            let Some((_lc, segs)) = extract_path_segments(&callee) else {
                return false;
            };
            let Some(last) = segs.last().map(String::as_str) else {
                return false;
            };
            if KNOWN_PURE_WRAPPER_CTORS.contains(&last) {
                return args.iter().all(is_strictly_repeatable_pure_expr);
            }
            if args.is_empty()
                && matches!(last, "new" | "default")
                && segs.len() >= 2
                && let Some(ty_seg) = segs.get(segs.len() - 2).map(String::as_str)
            {
                return KNOWN_PURE_EMPTY_CTOR_TYPES.contains(&ty_seg);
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
                            | "count"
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
        let repl = format!("{qual}({}, {})", c_args[0].text(), args[0].text());
        let mut eb = ctx
            .emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![c_args[0].text_range(), args[0].text_range()]);
        if res != Tri::Yes {
            eb = eb.downgrade_to_check("verify `repeat` resolves to `core::iter::repeat`");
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
            || !is_strictly_repeatable_pure_expr(&peeled_body)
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
        let sep = if sugg::ends_with_line_comment(&body_txt) {
            "\n, "
        } else {
            ", "
        };
        let close = if sugg::ends_with_line_comment(&end_txt) {
            "\n)"
        } else {
            ")"
        };
        let repl = format!("{qual}({body_txt}{sep}{end_txt}{close}");
        ctx.emit(n.text_range(), Some(repl))
            .downgrade_to_check(
                "verify upper bound is `usize` and repeated value implements `Clone`",
            )
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![peeled_body.text_range(), end.syntax().text_range()]);
    }
}

// ============================================================================
// 17. `option-get-or-insert-default` (1.83::lib::option_get_or_insert_default, C3)
// ============================================================================

pub(crate) const OPTION_GET_OR_INSERT_DEFAULT: RuleSpec = RuleSpec {
    id: "option-get-or-insert-default",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["get_or_insert_with", "default"]),
    scans_macro_defs: false,
    check: check_option_get_or_insert_default,
};

fn check_option_get_or_insert_default(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "get_or_insert_with" || args.len() != 1 {
        return;
    }
    let arg = ast_utils::peel_parens(&args[0]);
    let is_default_fn = ast_utils::path_eq_segments(&arg, &["Default", "default"])
        || ast_utils::path_eq_segments(&arg, &["core", "default", "Default", "default"])
        || ast_utils::path_eq_segments(&arg, &["std", "default", "Default", "default"]);
    if !is_default_fn {
        return;
    }
    let repl = format!("{}.get_or_insert_default()", sugg::recv(&recv));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![recv.text_range()]);
}

// ============================================================================
// 18. `option-take-if` (1.80::lib::option_take_if, C3)
// ============================================================================

pub(crate) const OPTION_TAKE_IF: RuleSpec = RuleSpec {
    id: "option-take-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["as_ref", "is_some_and", "take"]),
    scans_macro_defs: false,
    check: check_option_take_if,
};

fn check_option_take_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if ctx.is_unshadowed_prelude("None", n) == Tri::No {
        return;
    }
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
    let Some((as_ref_call, cm, c_args)) = ast_utils::match_method_call(cond.syntax()) else {
        return;
    };
    if strip_raw_ident(cm.text()) != "is_some_and" || c_args.len() != 1 {
        return;
    }
    let Some((opt_recv, am, a_args)) = ast_utils::match_method_call(&as_ref_call) else {
        return;
    };
    if strip_raw_ident(am.text()) != "as_ref" || !a_args.is_empty() {
        return;
    }
    let then_inner = ast_utils::peel_blocks_and_parens(then_b.syntax());
    let Some((take_recv, tm, t_args)) = ast_utils::match_method_call(&then_inner) else {
        return;
    };
    if strip_raw_ident(tm.text()) != "take"
        || !t_args.is_empty()
        || !same_pure_expr(&opt_recv, &take_recv)
    {
        return;
    }
    if !ast_utils::path_eq_segments(
        &ast_utils::peel_blocks_and_parens(else_b.syntax()),
        &["None"],
    ) {
        return;
    }
    let Some(adapted_pred) = adapt_ref_pred_for_mut_ref(&c_args[0]) else {
        ctx.reject(
            n,
            "predicate pattern/type expects `&T` and is incompatible with `Option::take_if`'s `&mut T` parameter",
        );
        return;
    };
    let repl = format!("{}.take_if({adapted_pred})", sugg::recv(&opt_recv));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![opt_recv.text_range(), c_args[0].text_range()]);
}

// ============================================================================
// 19. `c-str-literals` (1.77::lang::c_str_literals, C1)
// ============================================================================

pub(crate) const C_STR_LITERALS: RuleSpec = RuleSpec {
    id: "c-str-literals",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["from_bytes_with_nul"]),
    scans_macro_defs: false,
    check: check_c_str_literals,
};

fn check_c_str_literals(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());
    let valid_unwrap =
        (m_name == "unwrap" && args.is_empty()) || (m_name == "expect" && args.len() == 1);
    if !valid_unwrap {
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
        .is_some_and(|t| strip_raw_ident(t.text()) == "from_bytes_with_nul")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(qual.syntax(), &["core::ffi::CStr", "std::ffi::CStr"]);
    if res == Tri::No {
        return;
    }
    let lit_text = ast_utils::peel_parens(&c_args[0]).text().to_string();
    let Some(body) = extract_c_str_literal_body(&lit_text) else {
        ctx.reject(
            n,
            "byte string literal does not end with a single unescaped NUL terminator (`\\0` / `\\x00`) without interior NULs",
        );
        return;
    };
    let repl = format!("c\"{body}\"");
    let mut eb = ctx.emit(n.text_range(), Some(repl)).const_ok(true);
    if res != Tri::Yes {
        eb = eb
            .downgrade_to_check("verify `CStr` resolves to `core::ffi::CStr`")
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

/// Validates a non-raw byte string literal `b"..."` for conversion to `c"..."`:
/// - Must end with an unescaped `\0` or `\x00` (even number of preceding backslashes).
/// - Must contain NO interior unescaped `\0` or `\x00` (nor literal NUL byte `0x00`).
fn extract_c_str_literal_body(lit_text: &str) -> Option<&str> {
    let inner = lit_text.strip_circumfix("b\"", '"')?;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    let mut last_nul_start: Option<(usize, usize)> = None;
    let mut nul_count = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0 {
            return None;
        }
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            match bytes[i + 1] {
                b'0' => {
                    nul_count += 1;
                    last_nul_start = Some((i, i + 2));
                    i += 2;
                }
                b'x' => {
                    if i + 3 >= bytes.len() {
                        return None;
                    }
                    if bytes[i + 2] == b'0' && bytes[i + 3] == b'0' {
                        nul_count += 1;
                        last_nul_start = Some((i, i + 4));
                    }
                    i += 4;
                }
                _ => {
                    i += 2;
                }
            }
        } else {
            i += 1;
        }
    }

    if nul_count == 1
        && let Some((nul_start, nul_end)) = last_nul_start
        && nul_end == bytes.len()
    {
        return inner.get(..nul_start);
    }
    None
}

// ============================================================================
// 20. `pin-macro` (1.68::lib::pin_macro, C1)
// ============================================================================

pub(crate) const PIN_MACRO: RuleSpec = RuleSpec {
    id: "pin-macro",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["pin_mut", "pin"]),
    scans_macro_defs: false,
    check: check_pin_macro,
};

fn check_pin_macro(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    if ast_utils::path_eq_segments(path.syntax(), &["futures", "pin_mut"])
        || ast_utils::path_eq_segments(path.syntax(), &["futures_util", "pin_mut"])
        || ast_utils::path_eq_segments(path.syntax(), &["pin_utils", "pin_mut"])
        || ast_utils::path_eq_segments(path.syntax(), &["tokio", "pin"])
    {
        ctx.emit(n.text_range(), None)
            .verified_by(VerifiedBy::Reading);
    }
}

// ============================================================================
// 21. `fs-exists` (1.81::lib::fs_try_exists, C1, `std`)
// ============================================================================

pub(crate) const FS_EXISTS: RuleSpec = RuleSpec {
    id: "fs-exists",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["Path", "new", "try_exists"]),
    scans_macro_defs: false,
    check: check_fs_exists,
};

fn check_fs_exists(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "try_exists" || !args.is_empty() {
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
        .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(qual.syntax(), &["std::path::Path"]);
    if res == Tri::No {
        return;
    }
    let Some(std_fs) = sugg::qualify_root_mod(ctx, n, "std::fs", "std::fs") else {
        return;
    };
    let repl = format!("{std_fs}::exists({})", c_args[0].text());
    let mut eb = ctx
        .emit(n.text_range(), Some(repl))
        .preserved_holes(vec![c_args[0].text_range()]);
    if res != Tri::Yes {
        eb = eb
            .downgrade_to_check("verify `Path` resolves to `std::path::Path`")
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
    scans_macro_defs: false,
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
// 23. `string-leak` (1.72::lib::string_leak, C3)
// ============================================================================

pub(crate) const STRING_LEAK: RuleSpec = RuleSpec {
    id: "string-leak",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["Box", "leak", "into_boxed_str"]),
    scans_macro_defs: false,
    check: check_string_leak,
};

fn check_string_leak(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
        .is_some_and(|t| strip_raw_ident(t.text()) == "leak")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    if ctx.resolves_to(qual.syntax(), &["alloc::boxed::Box", "std::boxed::Box"]) == Tri::No {
        return;
    }
    let Some((s_recv, m, m_args)) = ast_utils::match_method_call(&args[0]) else {
        return;
    };
    if strip_raw_ident(m.text()) != "into_boxed_str" || !m_args.is_empty() {
        return;
    }
    let repl = format!("{}.leak()", sugg::recv(&s_recv));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![s_recv.text_range()]);
}

// ============================================================================
// 24. `size-of-prelude` (1.80::lib::size_of_prelude, C1, `default = "off"`)
// ============================================================================

pub(crate) const SIZE_OF_PRELUDE: RuleSpec = RuleSpec {
    id: "size-of-prelude",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&["size_of", "size_of_val", "align_of", "align_of_val"]),
    scans_macro_defs: false,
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
