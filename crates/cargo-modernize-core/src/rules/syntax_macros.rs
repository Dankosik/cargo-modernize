//! Macro, `#[cfg]`, `unsafe extern`, and `build.rs` directive modernization rules.

use super::{DispatchHints, MacroNames};
use crate::context::TargetKind;
use crate::preds::Tri;
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasName, HasVisibility};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode,
    SyntaxToken, TextRange, ast, ast_utils, is_noise_kind, non_noise_tokens, parse_snippet,
    parse_string_token_value, strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] = &[
    ASSERT_MATCHES,
    BUILD_SCRIPT_CARGO_DIRECTIVES,
    CFG_BOOLEAN_LITERALS,
    PIN_MACRO,
    UNSAFE_EXTERN,
    UNSAFE_ATTRIBUTES,
    CFG_SELECT,
];

// ============================================================================
// 4. `assert-matches` (1.96::lib::assert_matches, C3)
// ============================================================================

pub(crate) const ASSERT_MATCHES: RuleSpec = RuleSpec {
    id: "assert-matches",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&[
        "assert",
        "debug_assert",
        "assert_matches",
        "debug_assert_matches",
    ]),
    dispatch: DispatchHints {
        macro_names: MacroNames::AssertMatches,
        dep_gate: Some(|rk, fc, has_matches| {
            rk != SyntaxKind::MACRO_CALL
                || fc.has_dependency_anywhere("assert_matches")
                || has_matches
        }),
        ..DispatchHints::DEFAULT
    },
    check: check_assert_matches,
};

fn check_assert_matches(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    if ctx.has_dependency("assert_matches", n) {
        let res = ctx.resolves_to_external_dep(
            path.syntax(),
            &[
                "assert_matches::assert_matches",
                "assert_matches::debug_assert_matches",
            ],
        );
        if res != Tri::No {
            let mut em = ctx
                .emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Reading);
            if res == Tri::Unknown {
                em = em.downgrade_to_check(
                    "opaque glob import in scope; verify `assert_matches!` resolves to external crate",
                );
            }
            let _ = em;
            return;
        }
    }
    if ctx.in_const(n) == Some(true) {
        ctx.reject(n, "`assert_matches!` is not usable in `const` context");
        return;
    }
    let (core_m, std_m) = if ast_utils::path_eq_segments(path.syntax(), &["assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["core", "assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["std", "assert"])
    {
        ("core::assert_matches", "std::assert_matches")
    } else if ast_utils::path_eq_segments(path.syntax(), &["debug_assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["core", "debug_assert"])
        || ast_utils::path_eq_segments(path.syntax(), &["std", "debug_assert"])
    {
        ("core::debug_assert_matches", "std::debug_assert_matches")
    } else {
        return;
    };

    let Some(tt) = mc.token_tree() else { return };
    let tt_text = tt.syntax().text().to_string();
    let Some(inner) = tt_text.get(1..tt_text.len().saturating_sub(1)) else {
        return;
    };
    let (cond_src, rest_msg) = ast_utils::split_first_top_comma(inner, ctx.edition());
    let Ok(cond_expr) = parse_snippet(cond_src, FragmentEntryPoint::Expr, ctx.edition()) else {
        return;
    };
    let cond_expr = ast_utils::peel_parens(&cond_expr);

    let edition = ctx.edition();
    let extract_matches_args = |e: &SyntaxNode| -> Option<String> {
        let mac = ast::MacroExpr::cast(e.clone()).and_then(|me| me.macro_call())?;
        let mp = mac.path()?;
        let is_m = ast_utils::path_eq_segments(mp.syntax(), &["matches"])
            || ast_utils::path_eq_segments(mp.syntax(), &["core", "matches"])
            || ast_utils::path_eq_segments(mp.syntax(), &["std", "matches"]);
        if !is_m {
            return None;
        }
        let mtt = mac.token_tree()?.syntax().text().to_string();
        let inner_raw = mtt.get(1..mtt.len().saturating_sub(1))?;
        Some(strip_trailing_comma_before_comments(inner_raw, edition))
    };

    if let Some(m_args_raw) = extract_matches_args(&cond_expr) {
        if let Some(enum_name) = extract_matches_enum_name(&m_args_raw, edition)
            && same_file_private_enum_lacks_debug(n, &enum_name)
        {
            ctx.reject(
                n,
                format!(
                    "private enum `{enum_name}` does not implement `Debug`, which `assert_matches!` requires"
                ),
            );
            return;
        }
        let leaf_name = core_m.rsplit("::").next().unwrap_or(core_m);
        let qual = if ctx.is_imported_item(leaf_name, n, &[core_m, std_m]) {
            leaf_name.to_string()
        } else {
            let Some(q) = sugg::qualify_root_mod(ctx, n, core_m, std_m) else {
                return;
            };
            q
        };
        let indent = ctx.line_indent(n);
        let step = sugg::indent_step(indent);
        let msg_raw = rest_msg.filter(|m| !m.trim().is_empty());
        let single_line_len = indent.len()
            + qual.len()
            + 3
            + m_args_raw.trim().len()
            + msg_raw.map_or(0, |m| 2 + m.trim().len());
        let is_multiline = m_args_raw.contains('\n')
            || msg_raw.is_some_and(|m| m.contains('\n'))
            || (single_line_len > 100
                && (m_args_raw.contains(" if ")
                    || matches!(ctx.coord, crate::engine::CoordMapper::Fragment { .. })));
        let repl = if is_multiline {
            let arg_indent = format!("{indent}{step}");
            let args_block = sugg::reindent_multiline_block(&m_args_raw, &arg_indent, edition);
            match msg_raw {
                Some(m) => {
                    let msg_block = sugg::reindent_multiline_block(m, &arg_indent, edition);
                    if sugg::ends_with_line_comment(&args_block) {
                        format!(
                            "{qual}!(\n{args_block}\n{arg_indent}, {}\n{indent})",
                            msg_block.trim_start()
                        )
                    } else {
                        format!("{qual}!(\n{args_block},\n{msg_block}\n{indent})")
                    }
                }
                None => format!("{qual}!(\n{args_block}\n{indent})"),
            }
        } else {
            let m_args = m_args_raw.trim();
            match msg_raw.map(str::trim) {
                Some(m) => {
                    let tail = if sugg::ends_with_line_comment(m) {
                        format!("\n{indent})")
                    } else {
                        ")".to_string()
                    };
                    if sugg::ends_with_line_comment(m_args) {
                        format!("{qual}!({m_args}\n{indent}{step}, {m}{tail}")
                    } else {
                        format!("{qual}!({m_args}, {m}{tail}")
                    }
                }
                None => {
                    if sugg::ends_with_line_comment(m_args) {
                        format!("{qual}!({m_args}\n{indent})")
                    } else {
                        format!("{qual}!({m_args})")
                    }
                }
            }
        };
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build);
    } else if count_all_matches_tree(&cond_expr, &extract_matches_args).is_some_and(|c| c >= 2) {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
    }
}

/// Removes a trailing comma before any trailing whitespace/comments inside macro arguments,
/// preventing double commas when appending a format message to `assert_matches!`.
fn strip_trailing_comma_before_comments(raw: &str, edition: RustEdition) -> String {
    let lexed = LexedBuffer::new(raw, edition);
    for idx in (0..lexed.len()).rev() {
        let kind = lexed.kind(idx);
        if is_noise_kind(kind) {
            continue;
        }
        if kind == SyntaxKind::COMMA {
            let range = lexed.text_range(idx);
            let mut out = String::with_capacity(raw.len().saturating_sub(range.len()));
            out.push_str(&raw[..range.start]);
            out.push_str(&raw[range.end..]);
            return out;
        }
        break;
    }
    raw.to_string()
}

fn count_all_matches_tree(
    expr: &SyntaxNode,
    extract_matches_args: &impl Fn(&SyntaxNode) -> Option<String>,
) -> Option<usize> {
    let e = ast_utils::peel_parens(expr);
    if extract_matches_args(&e).is_some() {
        return Some(1);
    }
    if let Some((lhs, rhs)) = ast_utils::match_bin_op(&e, SyntaxKind::AMP2)
        .or_else(|| ast_utils::match_bin_op(&e, SyntaxKind::PIPE2))
    {
        let a = count_all_matches_tree(&lhs, extract_matches_args)?;
        let b = count_all_matches_tree(&rhs, extract_matches_args)?;
        return Some(a + b);
    }
    None
}

fn extract_matches_enum_name(m_args_raw: &str, edition: RustEdition) -> Option<String> {
    let (_scrut, pat_and_guard) = ast_utils::split_first_top_comma(m_args_raw, edition);
    let pat_src = pat_and_guard?.trim();
    // Strip trailing `if <guard>` at top level before parsing pattern.
    let pat_only = strip_top_level_if_guard(pat_src, edition);
    let pat_node = parse_snippet(pat_only.trim(), FragmentEntryPoint::Pattern, edition).ok()?;
    extract_uniform_enum_from_pat(&pat_node)
}

fn strip_top_level_if_guard(src: &str, edition: RustEdition) -> &str {
    let lexed = LexedBuffer::new(src, edition);
    let mut depth = 0i32;
    for idx in 0..lexed.len() {
        match lexed.kind(idx) {
            SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY => depth += 1,
            SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY => depth -= 1,
            SyntaxKind::IF_KW if depth == 0 => {
                return &src[..lexed.text_range(idx).start];
            }
            _ => {}
        }
    }
    src
}

fn extract_uniform_enum_from_pat(pat: &SyntaxNode) -> Option<String> {
    let p = ast_utils::peel_parens(pat);
    if let Some(or_pat) = ast::OrPat::cast(p.clone()) {
        let mut common: Option<String> = None;
        for sub in or_pat.pats() {
            let name = extract_uniform_enum_from_pat(sub.syntax())?;
            if let Some(ref prev) = common {
                if prev != &name {
                    return None;
                }
            } else {
                common = Some(name);
            }
        }
        return common;
    }
    let path = ast::TupleStructPat::cast(p.clone())
        .and_then(|tp| tp.path())
        .or_else(|| ast::RecordPat::cast(p.clone()).and_then(|rp| rp.path()))
        .or_else(|| ast::PathPat::cast(p).and_then(|pp| pp.path()))?;
    let (lc, segs) = extract_path_segments(path.syntax())?;
    if !lc && segs.len() == 2 {
        Some(segs[0].clone())
    } else {
        None
    }
}

fn same_file_private_enum_lacks_debug(site: &SyntaxNode, enum_name: &str) -> bool {
    let Some(root) = site.ancestors().last() else {
        return false;
    };
    if root.kind() != SyntaxKind::SOURCE_FILE {
        return false;
    }
    // Reject if the file declares any out-of-line `mod foo;` which could `impl Debug`.
    if root
        .descendants()
        .filter_map(ast::Module::cast)
        .any(|m| m.item_list().is_none())
    {
        return false;
    }
    let matching_enums: Vec<ast::Enum> = root
        .descendants()
        .filter_map(ast::Enum::cast)
        .filter(|e| {
            e.name()
                .and_then(|n| n.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == enum_name)
        })
        .collect();
    if matching_enums.len() != 1 {
        return false;
    }
    let en = &matching_enums[0];
    // Only suppress for strictly private enums (no `pub`, `pub(crate)`, or `pub(super)`).
    if en.visibility().is_some() {
        return false;
    }
    const SAFE_NON_DEBUG_DERIVES: &[&str] = &[
        "Clone",
        "Copy",
        "PartialEq",
        "Eq",
        "PartialOrd",
        "Ord",
        "Hash",
        "Default",
    ];
    const SAFE_BUILTIN_ATTRS: &[&str] = &[
        "doc",
        "allow",
        "warn",
        "deny",
        "expect",
        "cfg",
        "cfg_attr",
        "derive",
        "repr",
        "non_exhaustive",
        "must_use",
        "deprecated",
    ];
    for attr in en.syntax().children().filter_map(ast::Attr::cast) {
        let Some(meta) = attr.meta() else {
            return false;
        };
        let Some(ap) = meta.path() else {
            return false;
        };
        let Some((_, segs)) = extract_path_segments(ap.syntax()) else {
            return false;
        };
        let attr_leaf = segs.last().map(String::as_str).unwrap_or("");
        if !SAFE_BUILTIN_ATTRS.contains(&attr_leaf) {
            return false;
        }
        if attr_leaf == "derive" {
            let Some(tt) = meta
                .syntax()
                .descendants()
                .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
            else {
                return false;
            };
            for el in tt.descendants_with_tokens() {
                let Some(tok) = el.into_token() else {
                    continue;
                };
                if tok.kind() == SyntaxKind::IDENT {
                    let id = strip_raw_ident(tok.text());
                    if id == "Debug" || !SAFE_NON_DEBUG_DERIVES.contains(&id) {
                        return false;
                    }
                }
            }
        } else if attr_leaf == "cfg_attr" && meta.syntax().text().to_string().contains("Debug") {
            return false;
        }
    }
    // Check no `impl ... Debug for EnumName` exists in the file.
    for imp in root.descendants().filter_map(ast::Impl::cast) {
        if let Some(tr) = imp.trait_()
            && tr.syntax().text().to_string().contains("Debug")
            && imp
                .self_ty()
                .is_some_and(|st| ast_utils::mentions_ident(st.syntax(), enum_name))
        {
            return false;
        }
    }
    // Check no item-level macro call mentions `enum_name` (could generate `impl Debug`).
    for mc in root.descendants().filter_map(ast::MacroCall::cast) {
        if mc.syntax().ancestors().any(|a| a.kind() == SyntaxKind::FN) {
            continue;
        }
        if ast_utils::mentions_ident(mc.syntax(), enum_name) {
            return false;
        }
    }
    true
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
    "rustc-link-arg-cdylib",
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
    dispatch: DispatchHints {
        macro_names: MacroNames::Static(&["println", "writeln"]),
        ..DispatchHints::DEFAULT
    },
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
    // Reject locally shadowed `macro_rules! println` / `macro_rules! writeln` or `mod std {}`,
    // and downgrade to `MaybeIncorrect` when `#[macro_use]`, globs, or opaque macros prevent
    // proving the macro resolves to stdlib `println!` / `writeln!`.
    let mut downgrade_reason: Option<&'static str> = None;
    if ast_utils::path_eq_segments(&path, &["std", "println"])
        || ast_utils::path_eq_segments(&path, &["std", "writeln"])
    {
        match ctx.resolves_to(&path, &["std::println", "std::writeln"]) {
            Tri::No => return,
            Tri::Yes => {}
            Tri::Unknown => {
                downgrade_reason = Some(
                    "glob import or opaque macro in scope; verify `std::println!` / `std::writeln!` is not shadowed",
                );
            }
        }
    } else {
        let leaf = if is_println { "println" } else { "writeln" };
        match bare_std_macro_shadow_state(n, leaf, ctx) {
            BareMacroState::Shadowed => return,
            BareMacroState::Ambiguous(reason) => downgrade_reason = Some(reason),
            BareMacroState::Unshadowed => {}
        }
    }

    let Some(tt) = n.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE) else {
        return;
    };
    let Some(fmt_tok) = find_format_string_token_in_tt(&tt, is_writeln, n, ctx) else {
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
        let mut eb = ctx
            .emit(fmt_tok.text_range(), Some(rewritten))
            .replacement_kind(ReplacementKind::Expr);
        if let Some(reason) = downgrade_reason {
            eb = eb.downgrade_to_check(reason).verified_by(VerifiedBy::Build);
        }
        let _ = eb;
    }
}

fn find_format_string_token_in_tt(
    tt: &SyntaxNode,
    is_writeln: bool,
    site: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<SyntaxToken> {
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
    let writer_src: String = interior[..comma_pos]
        .iter()
        .map(|el| match el {
            NodeOrToken::Token(t) => t.text().to_string(),
            NodeOrToken::Node(sub) => sub.text().to_string(),
        })
        .collect();
    let writer_expr =
        parse_snippet(writer_src.trim(), FragmentEntryPoint::Expr, ctx.edition()).ok()?;
    if !writer_expr_is_std_io_stdout(&writer_expr, site, ctx) {
        return None;
    }
    match interior.get(comma_pos + 1)? {
        NodeOrToken::Token(t) if t.kind() == SyntaxKind::STRING => Some(t.clone()),
        _ => None,
    }
}

fn scope_binding_shadows_std_macro(binding: &crate::scope::ScopeBinding, ident: &str) -> bool {
    !matches!(
        binding,
        crate::scope::ScopeBinding::Use(p)
            if p == &format!("std::{ident}") || p == &format!("core::{ident}")
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BareMacroState {
    Unshadowed,
    Shadowed,
    Ambiguous(&'static str),
}

fn attr_is_macro_use(attr: &SyntaxNode) -> bool {
    let compact = crate::context::compact_attr_tokens(attr);
    if matches!(compact.as_str(), "#[macro_use]" | "#![macro_use]")
        || compact.starts_with("#[macro_use(")
        || compact.starts_with("#![macro_use(")
    {
        return true;
    }
    if let Some(inner) = compact
        .strip_prefix("#[cfg_attr(")
        .or_else(|| compact.strip_prefix("#![cfg_attr("))
        .and_then(|s| s.strip_suffix(")]"))
        && let Some((pred, rest)) = inner.split_once(',')
        && !matches!(pred.trim(), "false" | "any()")
    {
        return rest.split(',').any(|it| {
            let t = it.trim();
            t == "macro_use" || t.starts_with("macro_use(")
        });
    }
    false
}

fn inline_macro_use_mod_defines(module: &SyntaxNode, ident: &str) -> bool {
    let Some(item_list) = module
        .children()
        .find(|c| c.kind() == SyntaxKind::ITEM_LIST)
    else {
        return false;
    };
    let scope = crate::scope::summarize_source_file_scopes(&item_list, "__macro_use_mod", None);
    if scope
        .bindings
        .get(ident)
        .is_some_and(|b| scope_binding_shadows_std_macro(b, ident))
    {
        return true;
    }
    // Recurse into nested `#[macro_use] mod` inside this inline module.
    for child in item_list.children() {
        if child.kind() == SyntaxKind::MODULE
            && child
                .children()
                .filter(|c| c.kind() == SyntaxKind::ATTR)
                .any(|a| attr_is_macro_use(&a))
            && inline_macro_use_mod_defines(&child, ident)
        {
            return true;
        }
    }
    false
}

fn bare_std_macro_shadow_state(
    site: &SyntaxNode,
    ident: &str,
    ctx: &RuleCtx<'_>,
) -> BareMacroState {
    let file_scope = ctx.file_scope();
    let mut explicitly_imported_std = matches!(
        file_scope.bindings.get(ident),
        Some(crate::scope::ScopeBinding::Use(p))
            if p == &format!("std::{ident}") || p == &format!("core::{ident}")
    ) && !file_scope.cfg_guarded_bindings.contains(ident);

    if file_scope
        .bindings
        .get(ident)
        .is_some_and(|b| scope_binding_shadows_std_macro(b, ident))
    {
        return BareMacroState::Shadowed;
    }

    let anchor = ctx.scope_anchor_for(site);
    let nodes = ctx
        .coord
        .fragment_node_for(site)
        .into_iter()
        .chain(ctx.coord.intermediate_hosts().iter().rev())
        .chain(std::iter::once(anchor));
    let mut ambiguous: Option<&'static str> = None;

    for start in nodes {
        let self_range = start.text_range();
        for anc in start.ancestors() {
            if matches!(anc.kind(), SyntaxKind::STMT_LIST | SyntaxKind::ITEM_LIST) {
                let has_shadow_decls = anc.children().any(|c| {
                    matches!(
                        c.kind(),
                        SyntaxKind::USE
                            | SyntaxKind::EXTERN_CRATE
                            | SyntaxKind::MACRO_RULES
                            | SyntaxKind::MACRO_DEF
                            | SyntaxKind::MACRO_CALL
                            | SyntaxKind::EXPR_STMT
                    )
                });
                if has_shadow_decls {
                    let scope =
                        crate::scope::summarize_source_file_scopes(&anc, "__macro_blk", None);
                    if let Some(b) = scope.bindings.get(ident) {
                        if scope_binding_shadows_std_macro(b, ident) {
                            return BareMacroState::Shadowed;
                        }
                        if !scope.cfg_guarded_bindings.contains(ident) {
                            explicitly_imported_std = true;
                        }
                    }
                    if scope.has_glob_other
                        || scope.has_glob_super
                        || !scope.local_globs.is_empty()
                        || !scope.bare_local_globs.is_empty()
                        || (anc.kind() == SyntaxKind::STMT_LIST
                            && crate::scope::stmt_list_has_opaque_sibling_macro(
                                &anc, self_range, &scope, file_scope,
                            ))
                        || (anc.kind() == SyntaxKind::ITEM_LIST && scope.has_opaque_item_macro)
                    {
                        ambiguous.get_or_insert(
                            "glob import or opaque macro in scope; verify `println!` / `writeln!` is not shadowed",
                        );
                    }
                }
            }
        }
    }

    // Inspect the enclosing source file for `#[macro_use]` on any `mod` or `extern crate`.
    if let Some(source_root) = anchor.ancestors().last() {
        for item in source_root.descendants() {
            if matches!(item.kind(), SyntaxKind::MODULE | SyntaxKind::EXTERN_CRATE)
                && item
                    .children()
                    .filter(|c| c.kind() == SyntaxKind::ATTR)
                    .any(|a| attr_is_macro_use(&a))
            {
                if item.kind() == SyntaxKind::MODULE && inline_macro_use_mod_defines(&item, ident) {
                    return BareMacroState::Shadowed;
                }
                ambiguous.get_or_insert(
                    "`#[macro_use]` in build script may shadow `println!` / `writeln!`",
                );
            }
        }
    }

    if let Some(reason) = ambiguous {
        return BareMacroState::Ambiguous(reason);
    }
    let is_out_of_line_submodule = !ctx.file_ctx.crate_root_keys.is_empty()
        && !ctx
            .file_ctx
            .crate_root_keys
            .iter()
            .any(|k| k == &ctx.file_ctx.display_path);
    if is_out_of_line_submodule {
        return BareMacroState::Ambiguous(
            "out-of-line build-script submodule may inherit shadowed `println!` / `writeln!` macros",
        );
    }
    if file_scope.has_glob_other
        || file_scope.has_glob_super
        || !file_scope.local_globs.is_empty()
        || !file_scope.bare_local_globs.is_empty()
        || file_scope.has_opaque_item_macro
    {
        return BareMacroState::Ambiguous(
            "glob import or opaque macro in build script; verify `println!` / `writeln!` is not shadowed",
        );
    }
    if ctx.node_ctx(site).no_implicit_prelude && !explicitly_imported_std {
        return BareMacroState::Ambiguous(
            "`#[no_implicit_prelude]` in scope; verify `println!` / `writeln!` resolves to std",
        );
    }
    BareMacroState::Unshadowed
}

/// Returns `true` only when `writer` refers to `std::io::stdout()` (optionally `&mut`, `.lock()`,
/// or a local variable initialized directly from `std::io::stdout()`/`.lock()`), rejecting arbitrary
/// local buffers named `stdout` like `let mut stdout = Vec::new(); writeln!(stdout, ...)`.
fn writer_expr_is_std_io_stdout(writer: &SyntaxNode, site: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let mut cur = ast_utils::peel_parens(writer);
    if cur.kind() == SyntaxKind::REF_EXPR
        && let Some(inner) = cur.last_child()
    {
        cur = ast_utils::peel_parens(&inner);
    }
    if let Some((recv, m, args)) = ast_utils::match_method_call(&cur)
        && strip_raw_ident(m.text()) == "lock"
        && args.is_empty()
    {
        cur = ast_utils::peel_parens(&recv);
    }
    if let Some((callee, args)) = ast_utils::match_call(&cur)
        && args.is_empty()
    {
        return ctx.resolves_to(&ast_utils::peel_parens(&callee), &["std::io::stdout"]) == Tri::Yes;
    }
    // Allow a local variable (`stdout` / `out`) ONLY if its preceding `let` initializer is `std::io::stdout()` / `.lock()`.
    if let Some(ident) = crate::preds::extract_binding_ident_str(&cur) {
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
                            .is_some_and(|p| crate::rules::pat_introduces_ident(p.syntax(), &ident))
                    {
                        found = Some(ls);
                    }
                }
                if let Some(ls) = found {
                    return ls.initializer().is_some_and(|init| {
                        let mut ic = ast_utils::peel_parens(init.syntax());
                        if let Some((recv, m, args)) = ast_utils::match_method_call(&ic)
                            && strip_raw_ident(m.text()) == "lock"
                            && args.is_empty()
                        {
                            ic = ast_utils::peel_parens(&recv);
                        }
                        if let Some((callee, args)) = ast_utils::match_call(&ic)
                            && args.is_empty()
                        {
                            return ctx.resolves_to(
                                &ast_utils::peel_parens(&callee),
                                &["std::io::stdout"],
                            ) == Tri::Yes;
                        }
                        false
                    });
                }
            }
        }
    }
    false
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
// 13. `cfg-boolean-literals` (1.88::lang::cfg_boolean_literals, C1)
// ============================================================================

pub(crate) const CFG_BOOLEAN_LITERALS: RuleSpec = RuleSpec {
    id: "cfg-boolean-literals",
    root_kinds: &[SyntaxKind::ATTR],
    filter: DetectorFilter::any_ident(&["cfg", "cfg_attr"]),
    dispatch: DispatchHints {
        attr_mask: green_masks::ATTR_CFG_BOOLEAN_LITERALS,
        ..DispatchHints::DEFAULT
    },
    check: check_cfg_boolean_literals,
};

fn check_cfg_boolean_literals(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let mut toks = non_noise_tokens(n);
    let Some(t0) = toks.next() else { return };
    if t0.kind() != SyntaxKind::POUND
        || toks.next().is_none_or(|t| t.kind() != SyntaxKind::L_BRACK)
        || toks.next().is_none_or(|t| t.text() != "cfg")
        || toks.next().is_none_or(|t| t.kind() != SyntaxKind::L_PAREN)
    {
        return;
    }
    let Some(t4) = toks.next() else { return };
    let repl = match t4.text() {
        "all" => "#[cfg(true)]",
        "any" => "#[cfg(false)]",
        _ => return,
    };
    if toks.next().is_none_or(|t| t.kind() != SyntaxKind::L_PAREN)
        || toks.next().is_none_or(|t| t.kind() != SyntaxKind::R_PAREN)
        || toks.next().is_none_or(|t| t.kind() != SyntaxKind::R_PAREN)
    {
        return;
    }
    let Some(last) = toks.next() else { return };
    if last.kind() != SyntaxKind::R_BRACK || toks.next().is_some() {
        return;
    }
    let span = TextRange::new(t0.text_range().start(), last.text_range().end());
    ctx.emit(span, Some(repl.to_string()))
        .replacement_kind(ReplacementKind::Attr);
}

// ============================================================================
// 20. `pin-macro` (1.68::lib::pin_macro, C1)
// ============================================================================

pub(crate) const PIN_MACRO: RuleSpec = RuleSpec {
    id: "pin-macro",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["pin_mut", "pin"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_pin_macro,
};

fn parse_pin_macro_bindings(
    inner: &str,
    edition: crate::syntax_adapter::RustEdition,
) -> Option<Vec<(String, String)>> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Form A: `tokio::pin!(a)` / `tokio::pin!(a, b)` / `pin_mut!(x)` — comma-separated identifiers.
    let mut ident_bindings = Vec::new();
    let mut all_idents = true;
    let mut rest = trimmed;
    while !rest.is_empty() {
        let (part, next) = ast_utils::split_first_top_comma(rest, edition);
        let part = part.trim();
        if part.is_empty() {
            if next.is_none() {
                break;
            }
            all_idents = false;
            break;
        }
        if is_valid_rust_ident(part) {
            ident_bindings.push((part.to_string(), part.to_string()));
        } else {
            all_idents = false;
            break;
        }
        match next {
            Some(tail) => rest = tail.trim(),
            None => break,
        }
    }
    if all_idents && !ident_bindings.is_empty() {
        return Some(ident_bindings);
    }

    // Form B: `tokio::pin! { let x = expr; let y = expr2; }` / `tokio::pin!(let x = expr;)`
    let stmts_src = if trimmed.ends_with(';') {
        trimmed.to_string()
    } else {
        format!("{trimmed};")
    };
    let parsed_stmts = parse_snippet(&stmts_src, FragmentEntryPoint::MacroStmts, edition).ok()?;
    let mut let_bindings = Vec::new();
    for child in parsed_stmts.children() {
        let ls = ast::LetStmt::cast(child)?;
        if ls.let_else().is_some() || ls.ty().is_some() {
            return None;
        }
        let Some(ast::Pat::IdentPat(ip)) = ls.pat() else {
            return None;
        };
        if ip.ref_token().is_some() || ip.pat().is_some() {
            return None;
        }
        let name = ip.name()?.syntax().text().to_string();
        let init = ls.initializer()?.syntax().text().to_string();
        let_bindings.push((name, init));
    }
    (!let_bindings.is_empty()).then_some(let_bindings)
}

fn is_valid_rust_ident(s: &str) -> bool {
    let raw = s.strip_prefix("r#").unwrap_or(s);
    if raw.is_empty() || raw == "_" {
        return false;
    }
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Returns `true` when `ident` may be used mutably in subsequent statements of the enclosing block
/// (e.g., `&mut ident`, `ident.as_mut()`, method calls on `Pin<&mut T>`, or inside macro invocations
/// such as `tokio::select!`). Only provably move/drop-only uses (`ident.await`, `let _ = ident;`,
/// or bare value arguments) omit `mut` so we avoid `unused_mut` warnings under `-D warnings`.
fn pin_binding_needs_mut(ident: &str, expr_stmt: &SyntaxNode) -> bool {
    let Some(stmt_list) = expr_stmt
        .parent()
        .filter(|p| p.kind() == SyntaxKind::STMT_LIST)
    else {
        return true;
    };
    let bare = strip_raw_ident(ident);
    let after_end = expr_stmt.text_range().end();
    for sibling in stmt_list.children() {
        if sibling.text_range().start() < after_end {
            continue;
        }
        if !ast_utils::mentions_ident(&sibling, bare) {
            continue;
        }
        // Any macro call mentioning `ident` (e.g. `tokio::select!`) may take `&mut ident`.
        for desc in sibling.descendants() {
            match desc.kind() {
                SyntaxKind::MACRO_CALL => {
                    if ast_utils::mentions_ident(&desc, bare) {
                        return true;
                    }
                }
                SyntaxKind::REF_EXPR => {
                    if desc
                        .children_with_tokens()
                        .any(|e| e.kind() == SyntaxKind::MUT_KW)
                        && desc
                            .last_child()
                            .is_some_and(|inner| ast_utils::mentions_ident(&inner, bare))
                    {
                        return true;
                    }
                }
                SyntaxKind::METHOD_CALL_EXPR => {
                    if let Some((recv, _, _)) = ast_utils::match_method_call(&desc)
                        && ast_utils::path_eq_segments(&ast_utils::peel_parens(&recv), &[bare])
                    {
                        return true;
                    }
                }
                SyntaxKind::BIN_EXPR => {
                    let is_assign = desc
                        .children_with_tokens()
                        .any(|e| matches!(e.kind(), SyntaxKind::EQ));
                    if is_assign
                        && desc
                            .first_child()
                            .is_some_and(|lhs| ast_utils::mentions_ident(&lhs, bare))
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

fn check_pin_macro(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    let res = ctx.resolves_to_external_dep(
        path.syntax(),
        &[
            "futures::pin_mut",
            "futures_util::pin_mut",
            "pin_utils::pin_mut",
            "tokio::pin",
        ],
    );
    if res == Tri::No {
        return;
    }

    // Emit an autofix when invoked directly as a statement (`EXPR_STMT { MACRO_EXPR { MACRO_CALL }, [;] }`),
    // replacing the entire `EXPR_STMT` so neither `;`-terminated calls nor brace-delimited calls emit `;;`.
    let stmt_replacement = (|| -> Option<(TextRange, String)> {
        let macro_expr = n.parent().filter(|p| p.kind() == SyntaxKind::MACRO_EXPR)?;
        let expr_stmt = macro_expr
            .parent()
            .filter(|p| p.kind() == SyntaxKind::EXPR_STMT)?;
        if macro_expr.children().any(|c| c.kind() == SyntaxKind::ATTR)
            || expr_stmt.children().any(|c| c.kind() == SyntaxKind::ATTR)
        {
            return None;
        }
        let interior = super::mem_sync_ffi::macro_tt_interior(&mc)?;
        let bindings = parse_pin_macro_bindings(&interior, ctx.edition())?;
        let pin_macro = if ctx.is_imported_item("pin", n, &["core::pin::pin", "std::pin::pin"]) {
            "pin".to_string()
        } else {
            let pin_mod = sugg::qualify_root_mod(ctx, n, "core::pin", "std::pin")?;
            format!("{pin_mod}::pin")
        };
        let indent = ctx.line_indent(&expr_stmt);
        let mut lines = Vec::with_capacity(bindings.len());
        for (idx, (ident, init)) in bindings.iter().enumerate() {
            let mut_kw = if pin_binding_needs_mut(ident, &expr_stmt) {
                "mut "
            } else {
                ""
            };
            let prefix = if idx == 0 { "" } else { indent };
            lines.push(format!(
                "{prefix}let {mut_kw}{ident} = {pin_macro}!({init});"
            ));
        }
        Some((ast_utils::non_attr_range(&expr_stmt), lines.join("\n")))
    })();

    let mut em = match stmt_replacement {
        Some((span, repl)) => ctx
            .emit(span, Some(repl))
            .replacement_kind(ReplacementKind::Stmts)
            .verified_by(VerifiedBy::Build),
        None => ctx
            .emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading),
    };
    if res == Tri::Unknown {
        em = em.downgrade_to_check(
            "opaque glob import in scope; verify pin macro resolves to external crate",
        );
    }
    let _ = em;
}

// ============================================================================
// 5. `unsafe-extern` (1.82::lang::unsafe_extern_blocks, C1)
// ============================================================================

pub(crate) const UNSAFE_EXTERN: RuleSpec = RuleSpec {
    id: "unsafe-extern",
    root_kinds: &[SyntaxKind::EXTERN_BLOCK],
    filter: DetectorFilter::tokens(&[SyntaxKind::EXTERN_KW]),
    dispatch: DispatchHints::DEFAULT,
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
    let nctx = ctx.node_ctx(n);
    let forbids_unsafe =
        ctx.edition() < RustEdition::Edition2024 && nctx.forbids_or_denies_unsafe_code;
    let expect_extern = nctx.enclosing_unsafe_extern_expect;
    let mut eb = ctx
        .emit(extern_tok.text_range(), Some("unsafe extern".to_string()))
        .replacement_kind(ReplacementKind::RawTokens);
    if forbids_unsafe || expect_extern {
        let mut notes = Vec::new();
        if forbids_unsafe {
            notes.push(
                "adding `unsafe` to `extern` block triggers `unsafe_code` lint (forbidden/denied in this crate)",
            );
        }
        if expect_extern {
            notes.push(
                "under enclosing `#[expect(missing_unsafe_on_extern)]` / `#[expect(rust_2024_compatibility)]`: verify rewriting does not leave an unfulfilled lint expectation",
            );
        }
        eb = eb
            .downgrade_to_check(notes.join("; "))
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

// ============================================================================
// 21. `cfg-select` (1.95::lang::cfg_select, C1)
// ============================================================================

pub(crate) const CFG_SELECT: RuleSpec = RuleSpec {
    id: "cfg-select",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["cfg_if"]),
    dispatch: DispatchHints {
        macro_names: MacroNames::Static(&["cfg_if"]),
        dep_gate: Some(|_, fc, _| fc.has_dependency_anywhere("cfg-if")),
        ..DispatchHints::DEFAULT
    },
    check: check_cfg_select,
};

fn check_cfg_select(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("cfg-if", n) {
        return;
    }
    let Some(mc) = ast::MacroCall::cast(n.clone()) else {
        return;
    };
    let Some(path) = mc.path() else { return };
    if ast_utils::path_eq_segments(path.syntax(), &["cfg_if"])
        || ast_utils::path_eq_segments(path.syntax(), &["cfg_if", "cfg_if"])
    {
        let resolved = ctx.resolves_to_external_dep(path.syntax(), &["cfg_if::cfg_if"]);
        if resolved != Tri::No
            || (ast_utils::path_eq_segments(path.syntax(), &["cfg_if"])
                && ctx.resolves_to(path.syntax(), &["cfg_if::cfg_if"]) == Tri::Unknown)
        {
            ctx.emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Reading);
        }
    }
}

// ============================================================================
// 23. `unsafe-attributes` (1.82::lang::unsafe_attributes, C1)
// ============================================================================

pub(crate) const UNSAFE_ATTRIBUTES: RuleSpec = RuleSpec {
    id: "unsafe-attributes",
    root_kinds: &[SyntaxKind::ATTR],
    filter: DetectorFilter::any_ident(&["no_mangle", "export_name", "link_section"]),
    dispatch: DispatchHints {
        attr_mask: green_masks::ATTR_UNSAFE_ATTRIBUTES,
        ..DispatchHints::DEFAULT
    },
    check: check_unsafe_attributes,
};

fn rewrite_unsafe_attr_item(raw: &str, edition: RustEdition) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lexed = LexedBuffer::new(trimmed, edition);
    let non_noise: Vec<usize> = (0..lexed.len())
        .filter(|&i| !is_noise_kind(lexed.kind(i)))
        .collect();
    if non_noise.is_empty() {
        return None;
    }

    let first_kind = lexed.kind(non_noise[0]);
    let first_text = lexed.text(non_noise[0]);
    if first_kind == SyntaxKind::IDENT && first_text == "no_mangle" && non_noise.len() == 1 {
        return Some("unsafe(no_mangle)".to_string());
    }
    if first_kind == SyntaxKind::IDENT
        && matches!(first_text, "export_name" | "link_section")
        && non_noise
            .get(1)
            .is_some_and(|&i| lexed.kind(i) == SyntaxKind::EQ)
        && non_noise.len() >= 3
    {
        let ends_with_line_comment = !lexed.is_empty()
            && lexed.kind(lexed.len() - 1) == SyntaxKind::COMMENT
            && lexed.text(lexed.len() - 1).starts_with("//")
            && !lexed.text(lexed.len() - 1).ends_with('\n');
        return Some(if ends_with_line_comment {
            format!("unsafe({trimmed}\n)")
        } else {
            format!("unsafe({trimmed})")
        });
    }

    if first_kind == SyntaxKind::IDENT
        && first_text == "cfg_attr"
        && non_noise
            .get(1)
            .is_some_and(|&i| lexed.kind(i) == SyntaxKind::L_PAREN)
        && non_noise
            .last()
            .is_some_and(|&i| lexed.kind(i) == SyntaxKind::R_PAREN)
        && non_noise.len() >= 5
    {
        // Verify the opening `(` at `non_noise[1]` closes at the final `)`.
        let mut depth: i32 = 0;
        for (pos, &tok_idx) in non_noise.iter().enumerate().skip(1) {
            match lexed.kind(tok_idx) {
                SyntaxKind::L_PAREN => depth += 1,
                SyntaxKind::R_PAREN => {
                    depth -= 1;
                    if depth == 0 && pos + 1 != non_noise.len() {
                        return None;
                    }
                }
                _ => {}
            }
        }
        if depth != 0 {
            return None;
        }

        let open_end = lexed.text_range(non_noise[1]).end;
        let close_start = lexed.text_range(*non_noise.last()?).start;
        let inside = &trimmed[open_end..close_start];

        // First segment is the cfg predicate; only subsequent sub-attribute items are rewritten.
        let (_, Some(mut rest)) = ast_utils::split_first_top_comma(inside, edition) else {
            return None;
        };
        let mut edits: Vec<(usize, usize, String)> = Vec::new();
        loop {
            let seg_offset = inside.len() - rest.len();
            let (seg, next_rest) = ast_utils::split_first_top_comma(rest, edition);
            let ws_lead = seg.len() - seg.trim_start().len();
            let core = seg.trim();
            if let Some(rewritten_core) = rewrite_unsafe_attr_item(core, edition) {
                let start = seg_offset + ws_lead;
                edits.push((start, start + core.len(), rewritten_core));
            }
            match next_rest {
                Some(nr) => rest = nr,
                None => break,
            }
        }
        if edits.is_empty() {
            return None;
        }
        let mut new_inside = String::with_capacity(inside.len() + edits.len() * 8);
        let mut cursor = 0;
        for (start, end, repl) in edits {
            new_inside.push_str(&inside[cursor..start]);
            new_inside.push_str(&repl);
            cursor = end;
        }
        new_inside.push_str(&inside[cursor..]);
        return Some(format!(
            "{}{}{}",
            &trimmed[..open_end],
            new_inside,
            &trimmed[close_start..]
        ));
    }

    None
}

fn check_unsafe_attributes(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(attr) = ast::Attr::cast(n.clone()) else {
        return;
    };
    if attr.excl_token().is_some() {
        return;
    }
    let mut toks = non_noise_tokens(n);
    let Some(t0) = toks.next() else { return };
    let Some(t1) = toks.next() else { return };
    let Some(t2) = toks.next() else { return };
    if t0.kind() != SyntaxKind::POUND
        || t1.kind() != SyntaxKind::L_BRACK
        || !matches!(
            t2.text(),
            "no_mangle" | "export_name" | "link_section" | "cfg_attr"
        )
    {
        return;
    }
    let Some(last) = toks.last() else { return };
    if last.kind() != SyntaxKind::R_BRACK {
        return;
    }
    let span_start = t0.text_range().start();
    let span_end = last.text_range().end();
    let n_start = usize::from(n.text_range().start());
    let inner_start = usize::from(t1.text_range().end()) - n_start;
    let inner_end = usize::from(last.text_range().start()) - n_start;
    let full = n.text().to_string();
    let Some(inner) = full.get(inner_start..inner_end) else {
        return;
    };
    if let Some(rewritten) = rewrite_unsafe_attr_item(inner, ctx.edition()) {
        let expect_attr = ctx.node_ctx(n).enclosing_unsafe_attr_expect;
        let mut eb = ctx
            .emit(
                TextRange::new(span_start, span_end),
                Some(format!("#[{rewritten}]")),
            )
            .replacement_kind(ReplacementKind::Attr);
        if expect_attr {
            eb = eb
                .downgrade_to_check(
                    "under enclosing `#[expect(unsafe_attr_outside_unsafe)]` / `#[expect(rust_2024_compatibility)]`: verify rewriting does not leave an unfulfilled lint expectation",
                )
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
    }
}
