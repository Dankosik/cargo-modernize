//! Executable Rust CST rules for releases `1.64..=1.87` and Edition 2024 (`C1` and safe `C3`).

use crate::context::TargetKind;
use crate::inventory::RustMinorVersion;
use crate::preds::{
    Tri, eval_const_int_ast, extract_binding_ident_str, is_mutated_after_stmt_slice,
    is_unused_after_stmt_slice, same_pure_expr,
};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasLoopBody, HasName};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, NodeOrToken, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast,
    ast_utils, is_noise_kind, non_noise_tokens, parse_snippet, parse_string_literal_value,
    parse_string_token_value, strip_raw_ident,
};

pub const RULES: &[RuleSpec] = &[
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

pub const LET_ELSE: RuleSpec = RuleSpec {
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

    if ok.0.kind() == SyntaxKind::WILDCARD_PAT {
        return;
    }
    // Preserve `mut` on `let mut x = match ... { Some(x) => x, ... }`: only collapse when `lhs` has no `mut`.
    let lhs_has_mut = matches!(&lhs, ast::Pat::IdentPat(ip) if ip.mut_token().is_some());
    let same = !lhs_has_mut
        && extract_binding_ident_str(lhs.syntax())
            .zip(extract_binding_ident_str(&ok.1))
            .is_some_and(|(a, b)| a == b);

    let mut repl = sugg::format_let_else(&ok.0, scrut.syntax(), div, ctx.line_indent(n));
    if !same {
        repl.push_str(&format!(" let {} = {};", lhs.syntax().text(), ok.1.text()));
    }
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .replacement_kind(ReplacementKind::Stmts)
        .verified_by(VerifiedBy::Reading)
        .preserved_holes(vec![
            ok.0.text_range(),
            scrut.syntax().text_range(),
            div.text_range(),
        ]);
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
    let head = compact
        .strip_suffix("(())")
        .or_else(|| compact.strip_suffix("(_)"))
        .or_else(|| compact.strip_suffix("(..)"))
        .unwrap_or(&compact);
    head.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

// ============================================================================
// 2. `build-script-cargo-directives` (1.77::note::cargo::pr12201, C1)
// ============================================================================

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

pub const BUILD_SCRIPT_CARGO_DIRECTIVES: RuleSpec = RuleSpec {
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

pub const CORE_FFI_C_TYPES: RuleSpec = RuleSpec {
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
    let Some(ffi_prefix) = sugg::qualify_root_mod(ctx, n, "core::ffi", "core::ffi") else {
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

pub const CONST_OPTION_UNWRAP: RuleSpec = RuleSpec {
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

pub const UNSAFE_EXTERN: RuleSpec = RuleSpec {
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

pub const OPTION_IS_SOME_AND: RuleSpec = RuleSpec {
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

pub const OPTION_IS_NONE_OR: RuleSpec = RuleSpec {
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

pub const STD_LAZY_LOCK: RuleSpec = RuleSpec {
    id: "std-lazy-lock",
    root_kinds: &[SyntaxKind::STATIC],
    filter: DetectorFilter::all_idents(&["Lazy"]),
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

    // `static X: once_cell::sync::Lazy<T> = Lazy::new(|| ...);` -> `std::sync::LazyLock<T>`
    if ctx.resolves_to(path.syntax(), &["once_cell::sync::Lazy"]) == Tri::Yes {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Build);
    }
}

// ============================================================================
// 9. `std-is-terminal` (1.70::lib::is_terminal, C1, `std`)
// ============================================================================

pub const STD_IS_TERMINAL: RuleSpec = RuleSpec {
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
    let std_stream = if arg_txt.ends_with("Stream::Stdout") {
        "std::io::stdout()"
    } else if arg_txt.ends_with("Stream::Stderr") {
        "std::io::stderr()"
    } else if arg_txt.ends_with("Stream::Stdin") {
        "std::io::stdin()"
    } else {
        return;
    };
    let repl = format!("std::io::IsTerminal::is_terminal(&{std_stream})");
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build);
}

// ============================================================================
// 10. `arc-unwrap-or-clone` (1.76::lib::arc_unwrap_or_clone, C1)
// ============================================================================

pub const ARC_UNWRAP_OR_CLONE: RuleSpec = RuleSpec {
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
    if ctx.resolves_to(
        qual.syntax(),
        &[
            "alloc::sync::Arc",
            "std::sync::Arc",
            "alloc::rc::Rc",
            "std::rc::Rc",
        ],
    ) == Tri::No
    {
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
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![c_args[0].text_range()]);
}

// ============================================================================
// 11. `io-read-to-string` (1.65::lib::io_read_to_string, C3, `std`)
// ============================================================================

pub const IO_READ_TO_STRING: RuleSpec = RuleSpec {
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
        // Only drop `mut` when `var_name` is NOT mutated later; keep `mut` otherwise!
        // Also ensure `reader` is unused afterwards if it's a bare variable (moving into `io::read_to_string(r)`).
        if let Some(r_ident) = extract_binding_ident_str(&reader)
            && !is_unused_after_stmt_slice(&r_ident, &win[1])
        {
            ctx.reject(
                &win[1],
                format!("reader `{r_ident}` is still used after `read_to_string`"),
            );
            continue;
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

pub const BYTE_SLICE_TRIM_ASCII: RuleSpec = RuleSpec {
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
    if else_inner.kind() != SyntaxKind::BREAK_EXPR {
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

pub const VEC_POP_IF: RuleSpec = RuleSpec {
    id: "vec-pop-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["last", "pop"]),
    scans_macro_defs: false,
    check: check_vec_pop_if,
};

fn check_vec_pop_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(if_expr) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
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
        let repl = format!("{}.pop_if({})", sugg::recv(&v_recv), c_args[0].text());
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![v_recv.text_range(), c_args[0].text_range()]);
    }
}

// ============================================================================
// 14. `nonzero-const-min` (1.70::lib::nonzero_min_max, C1)
// ============================================================================

pub const NONZERO_CONST_MIN: RuleSpec = RuleSpec {
    id: "nonzero-const-min",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["new", "unwrap"]),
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
    if strip_raw_ident(m.text()) != "unwrap" || !args.is_empty() {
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
    if ctx.resolves_to(
        qual.syntax(),
        &["core::num::NonZero*", "std::num::NonZero*"],
    ) == Tri::No
    {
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
        ctx.emit(n.text_range(), Some(repl)).const_ok(true);
    } else if ctx.msrv_at(n) >= RustMinorVersion::new(1, 83) && ctx.in_const(n) == Some(false) {
        // Avoid double-wrapping if already inside `const { ... }`
        let inside_const_block = n.ancestors().any(|a| {
            a.kind() == SyntaxKind::BLOCK_EXPR
                && a.children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::CONST_KW)
        });
        if !inside_const_block {
            let repl = format!("const {{ {} }}", n.text());
            ctx.emit(n.text_range(), Some(repl))
                .verified_by(VerifiedBy::Build);
        }
    }
}

// ============================================================================
// 15. `task-ready` (1.64::lib::ready_macro, C1)
// ============================================================================

pub const TASK_READY: RuleSpec = RuleSpec {
    id: "task-ready",
    root_kinds: &[SyntaxKind::MATCH_EXPR],
    filter: DetectorFilter::all_idents(&["Ready", "Pending"]),
    scans_macro_defs: false,
    check: check_task_ready,
};

fn check_task_ready(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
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
    let is_ready_id = |(pat, val): &(SyntaxNode, SyntaxNode)| -> bool {
        let Some(inner_p) = ast_utils::extract_tuple_pat_1(pat, "Ready") else {
            return false;
        };
        let Some(p_id) = extract_binding_ident_str(&inner_p) else {
            return false;
        };
        ast_utils::path_eq_segments(&ast_utils::peel_blocks_and_parens(val), &[&p_id])
    };
    let is_pending_return = |(pat, val): &(SyntaxNode, SyntaxNode)| -> bool {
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
    };

    if (is_ready_id(&arms[0]) && is_pending_return(&arms[1]))
        || (is_ready_id(&arms[1]) && is_pending_return(&arms[0]))
    {
        let qual = sugg::qualify(ctx, n, "core::task::ready", "std::task::ready");
        let repl = format!("{qual}!({})", scrut.syntax().text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![scrut.syntax().text_range()]);
    }
}

// ============================================================================
// 16. `iter-repeat-n` (1.82::lib::iter_repeat_n, C1)
// ============================================================================

pub const ITER_REPEAT_N: RuleSpec = RuleSpec {
    id: "iter-repeat-n",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["repeat", "take"]),
    scans_macro_defs: false,
    check: check_iter_repeat_n,
};

fn check_iter_repeat_n(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "take" || args.len() != 1 {
        return;
    }
    let Some((callee, c_args)) = ast_utils::match_call(&recv) else {
        return;
    };
    if c_args.len() != 1 {
        return;
    }
    if ctx.resolves_to(&callee, &["core::iter::repeat", "std::iter::repeat"]) == Tri::No {
        return;
    }
    let qual = sugg::qualify(ctx, n, "core::iter::repeat_n", "std::iter::repeat_n");
    let repl = format!("{qual}({}, {})", c_args[0].text(), args[0].text());
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![c_args[0].text_range(), args[0].text_range()]);
}

// ============================================================================
// 17. `option-get-or-insert-default` (1.83::lib::option_get_or_insert_default, C3)
// ============================================================================

pub const OPTION_GET_OR_INSERT_DEFAULT: RuleSpec = RuleSpec {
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

pub const OPTION_TAKE_IF: RuleSpec = RuleSpec {
    id: "option-take-if",
    root_kinds: &[SyntaxKind::IF_EXPR],
    filter: DetectorFilter::all_idents(&["as_ref", "is_some_and", "take"]),
    scans_macro_defs: false,
    check: check_option_take_if,
};

fn check_option_take_if(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(if_expr) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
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
    let repl = format!("{}.take_if({})", sugg::recv(&opt_recv), c_args[0].text());
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![opt_recv.text_range(), c_args[0].text_range()]);
}

// ============================================================================
// 19. `c-str-literals` (1.77::lang::c_str_literals, C1)
// ============================================================================

pub const C_STR_LITERALS: RuleSpec = RuleSpec {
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
    if !matches!(strip_raw_ident(m.text()), "unwrap" | "expect")
        || (strip_raw_ident(m.text()) == "unwrap" && !args.is_empty())
    {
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
    if ctx.resolves_to(qual.syntax(), &["core::ffi::CStr", "std::ffi::CStr"]) == Tri::No {
        return;
    }
    let lit_text = ast_utils::peel_parens(&c_args[0]).text().to_string();
    let Some(body) = lit_text
        .strip_prefix("b\"")
        .and_then(|s| s.strip_suffix("\\0\""))
    else {
        return;
    };
    if body.contains("\\0") {
        return;
    }
    let repl = format!("c\"{body}\"");
    ctx.emit(n.text_range(), Some(repl)).const_ok(true);
}

// ============================================================================
// 20. `pin-macro` (1.68::lib::pin_macro, C1)
// ============================================================================

pub const PIN_MACRO: RuleSpec = RuleSpec {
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

pub const FS_EXISTS: RuleSpec = RuleSpec {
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
    if ctx.resolves_to(qual.syntax(), &["std::path::Path"]) == Tri::No {
        return;
    }
    let repl = format!("std::fs::exists({})", c_args[0].text());
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![c_args[0].text_range()]);
}

// ============================================================================
// 22. `ptr-addr-eq` (1.76::lib::ptr_addr_eq, C1)
// ============================================================================

pub const PTR_ADDR_EQ: RuleSpec = RuleSpec {
    id: "ptr-addr-eq",
    root_kinds: &[SyntaxKind::BIN_EXPR],
    filter: DetectorFilter::tokens_and_any_ident(&[SyntaxKind::AS_KW, SyntaxKind::EQ2], &["usize"]),
    scans_macro_defs: false,
    check: check_ptr_addr_eq,
};

fn check_ptr_addr_eq(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((lhs, rhs)) = ast_utils::match_bin_op(n, SyntaxKind::EQ2) else {
        return;
    };
    let unwrap_ptr_as_usize = |e: &SyntaxNode| -> Option<SyntaxNode> {
        let cast = ast::CastExpr::cast(ast_utils::peel_parens(e))?;
        if cast.ty()?.syntax().text() != "usize" {
            return None;
        }
        let inner = ast_utils::peel_parens(cast.expr()?.syntax());
        let ptr_cast = ast::CastExpr::cast(inner)?;
        let ptr_ty = ptr_cast.ty()?.syntax().text().to_string();
        if ptr_ty.starts_with("*const") || ptr_ty.starts_with("*mut") {
            Some(ptr_cast.expr()?.syntax().clone())
        } else {
            None
        }
    };
    if let (Some(a), Some(b)) = (unwrap_ptr_as_usize(&lhs), unwrap_ptr_as_usize(&rhs)) {
        let qual = sugg::qualify(ctx, n, "core::ptr::addr_eq", "std::ptr::addr_eq");
        let repl = format!("{qual}({}, {})", a.text(), b.text());
        ctx.emit(n.text_range(), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![a.text_range(), b.text_range()]);
    }
}

// ============================================================================
// 23. `string-leak` (1.72::lib::string_leak, C3)
// ============================================================================

pub const STRING_LEAK: RuleSpec = RuleSpec {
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

pub const SIZE_OF_PRELUDE: RuleSpec = RuleSpec {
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
