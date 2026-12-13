//! Macro, `#[cfg]`, `unsafe extern`, and `build.rs` directive modernization rules.

use super::{
    DepGate, DetectorFilter, DispatchHints, KindGate, MacroDispatch, RuleCtx, RuleSpec,
    pat_introduces_ident,
};
use crate::context::TargetKind;
use crate::preds::Tri;
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasName, HasVisibility};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, MAX_AST_DEPTH, NodeOrToken, RustEdition, SyntaxKind,
    SyntaxNode, SyntaxToken, TextRange, ast, ast_utils, is_noise_kind, non_noise_tokens,
    parse_snippet, parse_string_token_value, strip_raw_ident,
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

const ASSERT_MATCHES: RuleSpec = RuleSpec {
    id: "assert-matches",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&[
        "assert",
        "debug_assert",
        "assert_matches",
        "debug_assert_matches",
    ]),
    dispatch: DispatchHints {
        macros: &[
            MacroDispatch {
                name: "assert",
                required_tt_ident: Some("matches"),
            },
            MacroDispatch {
                name: "debug_assert",
                required_tt_ident: Some("matches"),
            },
        ],
        deps: DepGate::MacroDepOrIdent {
            dep: "assert_matches",
            fallback_ident: "matches",
        },
        ..DispatchHints::DEFAULT
    },
    check: check_assert_matches,
};

fn classify_assert_macro_target(path: &ast::Path) -> Option<(&'static str, &'static str)> {
    let syntax = path.syntax();
    if ast_utils::path_eq_segments(syntax, &["assert"])
        || ast_utils::path_eq_segments(syntax, &["core", "assert"])
        || ast_utils::path_eq_segments(syntax, &["std", "assert"])
    {
        Some(("core::assert_matches", "std::assert_matches"))
    } else if ast_utils::path_eq_segments(syntax, &["debug_assert"])
        || ast_utils::path_eq_segments(syntax, &["core", "debug_assert"])
        || ast_utils::path_eq_segments(syntax, &["std", "debug_assert"])
    {
        Some(("core::debug_assert_matches", "std::debug_assert_matches"))
    } else {
        None
    }
}

fn extract_matches_args(expr: &SyntaxNode, edition: RustEdition) -> Option<String> {
    let mac = ast::MacroExpr::cast(expr.clone()).and_then(|me| me.macro_call())?;
    let mp = mac.path()?;
    let is_m = ast_utils::path_eq_segments(mp.syntax(), &["matches"])
        || ast_utils::path_eq_segments(mp.syntax(), &["core", "matches"])
        || ast_utils::path_eq_segments(mp.syntax(), &["std", "matches"]);
    if !is_m {
        return None;
    }
    let inner_raw = ast_utils::macro_tt_interior(&mac)?;
    Some(strip_trailing_comma_before_comments(&inner_raw, edition))
}

fn format_assert_matches_multiline(
    qual: &str,
    m_args_raw: &str,
    msg_raw: Option<&str>,
    indent: &str,
    step: &str,
    edition: RustEdition,
) -> String {
    let arg_indent = format!("{indent}{step}");
    let args_block = sugg::reindent_multiline_block(m_args_raw, &arg_indent, edition);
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
}

fn format_assert_matches_single_line(
    qual: &str,
    m_args_raw: &str,
    msg_raw: Option<&str>,
    indent: &str,
    step: &str,
) -> String {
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
}

fn emit_assert_matches_rewrite(
    n: &SyntaxNode,
    core_m: &str,
    std_m: &str,
    m_args_raw: &str,
    rest_msg: Option<&str>,
    ctx: &mut RuleCtx<'_>,
) {
    let edition = ctx.edition();
    if let Some(enum_name) = extract_matches_enum_name(m_args_raw, edition)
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
        format_assert_matches_multiline(&qual, m_args_raw, msg_raw, indent, step, edition)
    } else {
        format_assert_matches_single_line(&qual, m_args_raw, msg_raw, indent, step)
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build);
}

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
            ctx.emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Reading)
                .downgrade_on_unknown(res, "assert_matches!");
            return;
        }
    }
    if ctx.in_const(n) == Some(true) {
        ctx.reject(n, "`assert_matches!` is not usable in `const` context");
        return;
    }
    let Some((core_m, std_m)) = classify_assert_macro_target(&path) else {
        return;
    };
    let Some(inner) = ast_utils::macro_tt_interior(&mc) else {
        return;
    };
    let edition = ctx.edition();
    let (cond_src, rest_msg) = ast_utils::split_first_top_comma(&inner, edition);
    let Ok(cond_expr) = parse_snippet(cond_src, FragmentEntryPoint::Expr, edition) else {
        return;
    };
    let cond_expr = ast_utils::peel_parens(&cond_expr);

    if let Some(m_args_raw) = extract_matches_args(&cond_expr, edition) {
        emit_assert_matches_rewrite(n, core_m, std_m, &m_args_raw, rest_msg, ctx);
    } else if count_all_matches_tree(&cond_expr, edition).is_some_and(|c| c >= 2) {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
    }
}

fn strip_trailing_comma_before_comments(raw: &str, edition: RustEdition) -> String {
    let lexed = LexedBuffer::new(raw, edition);
    for idx in (0..lexed.len()).rev() {
        let kind = lexed.kind(idx);
        if is_noise_kind(kind) {
            continue;
        }
        if kind == SyntaxKind::COMMA {
            let range = lexed.text_range(idx);
            if let (Some(prefix), Some(suffix)) = (raw.get(..range.start), raw.get(range.end..)) {
                let mut out = String::with_capacity(prefix.len() + suffix.len());
                out.push_str(prefix);
                out.push_str(suffix);
                return out;
            }
        }
        break;
    }
    raw.to_string()
}

fn count_all_matches_tree(expr: &SyntaxNode, edition: RustEdition) -> Option<usize> {
    let mut stack = vec![(expr.clone(), 0usize)];
    let mut total = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if depth >= MAX_AST_DEPTH {
            return None;
        }
        let e = ast_utils::peel_parens(&cur);
        if extract_matches_args(&e, edition).is_some() {
            total = total.checked_add(1)?;
            continue;
        }
        let (lhs, rhs) = ast_utils::match_bin_op(&e, SyntaxKind::AMP2)
            .or_else(|| ast_utils::match_bin_op(&e, SyntaxKind::PIPE2))?;
        stack.push((rhs, depth + 1));
        stack.push((lhs, depth + 1));
    }
    Some(total)
}

fn extract_matches_enum_name(m_args_raw: &str, edition: RustEdition) -> Option<String> {
    let (_scrut, pat_and_guard) = ast_utils::split_first_top_comma(m_args_raw, edition);
    let pat_src = pat_and_guard?.trim();
    let pat_only = strip_top_level_if_guard(pat_src, edition);
    let pat_node = parse_snippet(pat_only.trim(), FragmentEntryPoint::Pattern, edition).ok()?;
    extract_uniform_enum_from_pat(&pat_node)
}

fn strip_top_level_if_guard(src: &str, edition: RustEdition) -> &str {
    let lexed = LexedBuffer::new(src, edition);
    let mut depth = 0i32;
    for idx in 0..lexed.len() {
        match lexed.kind(idx) {
            SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY => {
                depth = depth.saturating_add(1);
            }
            SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY => {
                depth = depth.saturating_sub(1);
            }
            SyntaxKind::IF_KW if depth == 0 => {
                return src.get(..lexed.text_range(idx).start).unwrap_or(src);
            }
            _ => {}
        }
    }
    src
}

fn extract_uniform_enum_from_pat(pat: &SyntaxNode) -> Option<String> {
    let mut stack = vec![(pat.clone(), 0usize)];
    let mut common: Option<String> = None;
    while let Some((cur, depth)) = stack.pop() {
        if depth >= MAX_AST_DEPTH {
            return None;
        }
        let p = ast_utils::peel_parens(&cur);
        if let Some(or_pat) = ast::OrPat::cast(p.clone()) {
            let mut saw_sub = false;
            for sub in or_pat.pats() {
                saw_sub = true;
                stack.push((sub.syntax().clone(), depth + 1));
            }
            if !saw_sub {
                return None;
            }
            continue;
        }
        let path = ast::TupleStructPat::cast(p.clone())
            .and_then(|tp| tp.path())
            .or_else(|| ast::RecordPat::cast(p.clone()).and_then(|rp| rp.path()))
            .or_else(|| ast::PathPat::cast(p).and_then(|pp| pp.path()))?;
        let (lc, segs) = extract_path_segments(path.syntax())?;
        let [enum_name, _variant] = segs.as_slice() else {
            return None;
        };
        if lc {
            return None;
        }
        if let Some(ref prev) = common {
            if prev != enum_name {
                return None;
            }
        } else {
            common = Some(enum_name.clone());
        }
    }
    common
}

fn find_unique_local_enum_without_debug_impl(
    root: &SyntaxNode,
    enum_name: &str,
) -> Option<ast::Enum> {
    let mut matched_enum: Option<ast::Enum> = None;
    for desc in root.descendants() {
        match desc.kind() {
            SyntaxKind::MODULE => {
                if ast::Module::cast(desc).is_some_and(|m| m.item_list().is_none()) {
                    return None;
                }
            }
            SyntaxKind::ENUM => {
                if let Some(en) = ast::Enum::cast(desc)
                    && en
                        .name()
                        .and_then(|n| n.ident_token())
                        .is_some_and(|t| strip_raw_ident(t.text()) == enum_name)
                {
                    if matched_enum.is_some() {
                        return None;
                    }
                    matched_enum = Some(en);
                }
            }
            SyntaxKind::IMPL => {
                if let Some(imp) = ast::Impl::cast(desc)
                    && let Some(tr) = imp.trait_()
                    && tr.syntax().text().to_string().contains("Debug")
                    && imp
                        .self_ty()
                        .is_some_and(|st| ast_utils::mentions_ident(st.syntax(), enum_name))
                {
                    return None;
                }
            }
            SyntaxKind::MACRO_CALL
                if !desc.ancestors().any(|a| a.kind() == SyntaxKind::FN)
                    && ast_utils::mentions_ident(&desc, enum_name) =>
            {
                return None;
            }
            _ => {}
        }
    }
    matched_enum
}

fn enum_attrs_exclude_debug(en: &ast::Enum) -> bool {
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
    true
}

fn same_file_private_enum_lacks_debug(site: &SyntaxNode, enum_name: &str) -> bool {
    let Some(root) = site.ancestors().last() else {
        return false;
    };
    if root.kind() != SyntaxKind::SOURCE_FILE {
        return false;
    }
    let Some(en) = find_unique_local_enum_without_debug_impl(&root, enum_name) else {
        return false;
    };
    if en.visibility().is_some() {
        return false;
    }
    enum_attrs_exclude_debug(&en)
}

const CARGO_177_BUILD_INSTRUCTIONS: &[&str] = &[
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

const BUILD_SCRIPT_CARGO_DIRECTIVES: RuleSpec = RuleSpec {
    id: "build-script-cargo-directives",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::custom_build(&["println", "writeln"]),
    dispatch: DispatchHints {
        macros: &[MacroDispatch::any("println"), MacroDispatch::any("writeln")],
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
        let eb = ctx
            .emit(fmt_tok.text_range(), Some(rewritten))
            .replacement_kind(ReplacementKind::Expr);
        if let Some(reason) = downgrade_reason {
            eb.downgrade_to_check(reason).verified_by(VerifiedBy::Build);
        }
    }
}

fn find_format_string_token_in_tt(
    tt: &SyntaxNode,
    is_writeln: bool,
    site: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<SyntaxToken> {
    let all: Vec<_> = tt.children_with_tokens().collect();
    let [_open, middle @ .., _close] = all.as_slice() else {
        return None;
    };
    let interior: Vec<_> = middle.iter().filter(|e| !is_noise_kind(e.kind())).collect();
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
    let writer_tokens = interior.get(..comma_pos)?;
    let writer_src: String = writer_tokens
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
    match interior.get(comma_pos.checked_add(1)?)? {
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
        && let Some((pred, rest)) = crate::context::split_top_level_comma_once(inner)
        && !matches!(pred.trim(), "false" | "any()")
    {
        return crate::context::split_top_level_commas(rest)
            .into_iter()
            .any(|it| {
                let t = it.trim();
                t == "macro_use" || t.starts_with("macro_use(")
            });
    }
    false
}

const MAX_MACRO_USE_MOD_DEPTH: usize = 64;

fn inline_macro_use_mod_defines(module: &SyntaxNode, ident: &str, depth: usize) -> bool {
    if depth >= MAX_MACRO_USE_MOD_DEPTH {
        return false;
    }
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
    for child in item_list.children() {
        if child.kind() == SyntaxKind::MODULE
            && child
                .children()
                .filter(|c| c.kind() == SyntaxKind::ATTR)
                .any(|a| attr_is_macro_use(&a))
            && inline_macro_use_mod_defines(&child, ident, depth + 1)
        {
            return true;
        }
    }
    false
}

enum EnclosingScopeScan {
    Shadowed,
    Clear {
        explicitly_imported_std: bool,
        ambiguous: Option<&'static str>,
    },
}

fn scan_enclosing_macro_scopes(
    site: &SyntaxNode,
    anchor: &SyntaxNode,
    ident: &str,
    ctx: &RuleCtx<'_>,
) -> EnclosingScopeScan {
    let file_scope = ctx.file_scope();
    let mut explicitly_imported_std = false;
    let mut ambiguous: Option<&'static str> = None;
    let nodes = ctx
        .coord
        .fragment_node_for(site)
        .into_iter()
        .chain(ctx.coord.intermediate_hosts().iter().rev())
        .chain(std::iter::once(anchor));

    for start in nodes {
        let self_range = start.text_range();
        for anc in start.ancestors() {
            if !matches!(anc.kind(), SyntaxKind::STMT_LIST | SyntaxKind::ITEM_LIST) {
                continue;
            }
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
            if !has_shadow_decls {
                continue;
            }
            let scope = crate::scope::summarize_source_file_scopes(&anc, "__macro_blk", None);
            if let Some(b) = scope.bindings.get(ident) {
                if scope_binding_shadows_std_macro(b, ident) {
                    return EnclosingScopeScan::Shadowed;
                }
                if !scope.cfg_guarded_bindings.contains(ident) {
                    explicitly_imported_std = true;
                }
            }
            if scope.has_any_glob()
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

    EnclosingScopeScan::Clear {
        explicitly_imported_std,
        ambiguous,
    }
}

fn scan_file_macro_use_items(
    anchor: &SyntaxNode,
    ident: &str,
    ambiguous: &mut Option<&'static str>,
) -> bool {
    let Some(source_root) = anchor.ancestors().last() else {
        return false;
    };
    for item in source_root.descendants() {
        if matches!(item.kind(), SyntaxKind::MODULE | SyntaxKind::EXTERN_CRATE)
            && item
                .children()
                .filter(|c| c.kind() == SyntaxKind::ATTR)
                .any(|a| attr_is_macro_use(&a))
        {
            if item.kind() == SyntaxKind::MODULE && inline_macro_use_mod_defines(&item, ident, 0) {
                return true;
            }
            ambiguous
                .get_or_insert("`#[macro_use]` in build script may shadow `println!` / `writeln!`");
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
    let mut ambiguous = match scan_enclosing_macro_scopes(site, anchor, ident, ctx) {
        EnclosingScopeScan::Shadowed => return BareMacroState::Shadowed,
        EnclosingScopeScan::Clear {
            explicitly_imported_std: local_std,
            ambiguous,
        } => {
            explicitly_imported_std |= local_std;
            ambiguous
        }
    };

    if scan_file_macro_use_items(anchor, ident, &mut ambiguous) {
        return BareMacroState::Shadowed;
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
    if file_scope.has_any_glob() || file_scope.has_opaque_item_macro {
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

fn expr_is_std_io_stdout_call(expr: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let mut cur = ast_utils::peel_parens(expr);
    if let Some((recv, m, args)) = ast_utils::match_method_call(&cur)
        && strip_raw_ident(m.text()) == "lock"
        && args.is_empty()
    {
        cur = ast_utils::peel_parens(&recv);
    }
    ast_utils::match_call(&cur).is_some_and(|(callee, args)| {
        args.is_empty()
            && ctx.resolves_to(&ast_utils::peel_parens(&callee), &["std::io::stdout"]) == Tri::Yes
    })
}

fn writer_expr_is_std_io_stdout(writer: &SyntaxNode, site: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let mut cur = ast_utils::peel_parens(writer);
    if cur.kind() == SyntaxKind::REF_EXPR
        && let Some(inner) = cur.last_child()
    {
        cur = ast_utils::peel_parens(&inner);
    }
    if expr_is_std_io_stdout_call(&cur, ctx) {
        return true;
    }
    if let Some((recv, m, args)) = ast_utils::match_method_call(&cur)
        && strip_raw_ident(m.text()) == "lock"
        && args.is_empty()
    {
        cur = ast_utils::peel_parens(&recv);
    }
    let Some(ident) = crate::preds::extract_binding_ident_str(&cur) else {
        return false;
    };
    let site_start = site.text_range().start();
    for anc in site.ancestors() {
        if anc.kind() != SyntaxKind::STMT_LIST {
            continue;
        }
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
                .initializer()
                .is_some_and(|init| expr_is_std_io_stdout_call(init.syntax(), ctx));
        }
    }
    false
}

fn rewrite_cargo_literal_token_text(raw_lit: &str, is_links_metadata: bool) -> Option<String> {
    let (prefix, after_quote) = raw_lit.split_once('"')?;
    let after_cargo_colon = after_quote.strip_prefix("cargo:")?;
    let replacement_prefix = if is_links_metadata {
        "cargo::metadata="
    } else {
        "cargo::"
    };
    let mut out = String::with_capacity(
        prefix.len() + 1 + replacement_prefix.len() + after_cargo_colon.len(),
    );
    out.push_str(prefix);
    out.push('"');
    out.push_str(replacement_prefix);
    out.push_str(after_cargo_colon);
    Some(out)
}

const CFG_BOOLEAN_LITERALS: RuleSpec = RuleSpec {
    id: "cfg-boolean-literals",
    root_kinds: &[SyntaxKind::ATTR],
    filter: DetectorFilter::any_ident(&["cfg", "cfg_attr"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::Attr(green_masks::ATTR_CFG_BOOLEAN_LITERALS)],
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

const PIN_MACRO: RuleSpec = RuleSpec {
    id: "pin-macro",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::any_ident(&["pin_mut", "pin"]),
    dispatch: DispatchHints::DEFAULT,
    check: check_pin_macro,
};

fn parse_pin_macro_bindings(inner: &str, edition: RustEdition) -> Option<Vec<(String, String)>> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return None;
    }

    let spans = ast_utils::split_top_level_comma_spans(trimmed, edition);
    let mut ident_bindings = Vec::with_capacity(spans.len());
    let mut all_idents = true;
    for (s, e) in spans {
        let Some(raw_part) = trimmed.get(s..e) else {
            all_idents = false;
            break;
        };
        let part = raw_part.trim();
        if part.is_empty() || !is_valid_rust_ident(part) {
            all_idents = false;
            break;
        }
        ident_bindings.push((part.to_string(), part.to_string()));
    }
    if all_idents && !ident_bindings.is_empty() {
        return Some(ident_bindings);
    }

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

fn build_pin_stmt_replacement(
    n: &SyntaxNode,
    mc: &ast::MacroCall,
    ctx: &RuleCtx<'_>,
) -> Option<(TextRange, String)> {
    let macro_expr = n.parent().filter(|p| p.kind() == SyntaxKind::MACRO_EXPR)?;
    let expr_stmt = macro_expr
        .parent()
        .filter(|p| p.kind() == SyntaxKind::EXPR_STMT)?;
    if macro_expr.children().any(|c| c.kind() == SyntaxKind::ATTR)
        || expr_stmt.children().any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return None;
    }
    let interior = ast_utils::macro_tt_interior(mc)?;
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

    match build_pin_stmt_replacement(n, &mc, ctx) {
        Some((span, repl)) => {
            ctx.emit(span, Some(repl))
                .replacement_kind(ReplacementKind::Stmts)
                .verified_by(VerifiedBy::Build)
                .downgrade_on_unknown(res, "pin_mut! / tokio::pin!");
        }
        None => {
            ctx.emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Reading)
                .downgrade_on_unknown(res, "pin_mut! / tokio::pin!");
        }
    }
}

const UNSAFE_EXTERN: RuleSpec = RuleSpec {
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
    let em = ctx
        .emit(extern_tok.text_range(), Some("unsafe extern".to_string()))
        .replacement_kind(ReplacementKind::RawTokens)
        .downgrade_if(
            forbids_unsafe,
            "adding `unsafe` to `extern` block triggers `unsafe_code` lint (forbidden/denied in this crate)",
        )
        .downgrade_if(
            expect_extern,
            "under enclosing `#[expect(missing_unsafe_on_extern)]` / `#[expect(rust_2024_compatibility)]`: verify rewriting does not leave an unfulfilled lint expectation",
        );
    if forbids_unsafe || expect_extern {
        em.verified_by(VerifiedBy::Build);
    }
}

const CFG_SELECT: RuleSpec = RuleSpec {
    id: "cfg-select",
    root_kinds: &[SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["cfg_if"]),
    dispatch: DispatchHints {
        macros: &[MacroDispatch::any("cfg_if")],
        deps: DepGate::Any(&["cfg-if"]),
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

const UNSAFE_ATTRIBUTES: RuleSpec = RuleSpec {
    id: "unsafe-attributes",
    root_kinds: &[SyntaxKind::ATTR],
    filter: DetectorFilter::any_ident(&["no_mangle", "export_name", "link_section"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::Attr(green_masks::ATTR_UNSAFE_ATTRIBUTES)],
        ..DispatchHints::DEFAULT
    },
    check: check_unsafe_attributes,
};

const MAX_CFG_ATTR_DEPTH: usize = 32;

fn rewrite_unsafe_attr_item(raw: &str, edition: RustEdition) -> Option<String> {
    rewrite_unsafe_attr_item_depth(raw, edition, 0)
}

fn rewrite_unsafe_attr_item_depth(raw: &str, edition: RustEdition, depth: usize) -> Option<String> {
    if depth >= MAX_CFG_ATTR_DEPTH {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lexed = LexedBuffer::new(trimmed, edition);
    let non_noise: Vec<usize> = (0..lexed.len())
        .filter(|&i| !is_noise_kind(lexed.kind(i)))
        .collect();
    let &first_idx = non_noise.first()?;
    let first_kind = lexed.kind(first_idx);
    let first_text = lexed.text(first_idx);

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
        return Some(if sugg::ends_with_line_comment(trimmed) {
            format!("unsafe({trimmed}\n)")
        } else {
            format!("unsafe({trimmed})")
        });
    }
    if first_kind == SyntaxKind::IDENT && first_text == "cfg_attr" {
        return rewrite_cfg_attr_item(trimmed, &lexed, &non_noise, edition, depth);
    }
    None
}

fn rewrite_cfg_attr_item(
    trimmed: &str,
    lexed: &LexedBuffer<'_>,
    non_noise: &[usize],
    edition: RustEdition,
    depth: usize,
) -> Option<String> {
    let &open_idx = non_noise.get(1)?;
    let &close_idx = non_noise.last()?;
    if lexed.kind(open_idx) != SyntaxKind::L_PAREN
        || lexed.kind(close_idx) != SyntaxKind::R_PAREN
        || non_noise.len() < 5
    {
        return None;
    }
    let mut paren_depth: usize = 0;
    for (pos, &tok_idx) in non_noise.iter().enumerate().skip(1) {
        match lexed.kind(tok_idx) {
            SyntaxKind::L_PAREN => paren_depth = paren_depth.checked_add(1)?,
            SyntaxKind::R_PAREN => {
                paren_depth = paren_depth.checked_sub(1)?;
                if paren_depth == 0 && pos + 1 != non_noise.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if paren_depth != 0 {
        return None;
    }

    let open_end = lexed.text_range(open_idx).end;
    let close_start = lexed.text_range(close_idx).start;
    let inside = trimmed.get(open_end..close_start)?;

    let seg_spans = ast_utils::split_top_level_comma_spans(inside, edition);
    let (_, attr_spans) = seg_spans.split_first()?;
    if attr_spans.is_empty() {
        return None;
    }
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for &(seg_start, seg_end) in attr_spans {
        let seg = inside.get(seg_start..seg_end)?;
        let ws_lead = seg.len().saturating_sub(seg.trim_start().len());
        let core = seg.trim();
        if let Some(rewritten_core) = rewrite_unsafe_attr_item_depth(core, edition, depth + 1) {
            let start = seg_start.checked_add(ws_lead)?;
            let end = start.checked_add(core.len())?;
            edits.push((start, end, rewritten_core));
        }
    }
    if edits.is_empty() {
        return None;
    }
    let mut new_inside = String::with_capacity(inside.len() + edits.len() * 8);
    let mut cursor = 0;
    for (start, end, repl) in edits {
        new_inside.push_str(inside.get(cursor..start)?);
        new_inside.push_str(&repl);
        cursor = end;
    }
    new_inside.push_str(inside.get(cursor..)?);
    Some(format!(
        "{}{}{}",
        trimmed.get(..open_end)?,
        new_inside,
        trimmed.get(close_start..)?
    ))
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
    let (Some(inner_start), Some(inner_end)) = (
        usize::from(t1.text_range().end()).checked_sub(n_start),
        usize::from(last.text_range().start()).checked_sub(n_start),
    ) else {
        return;
    };
    let full = n.text().to_string();
    let Some(inner) = full.get(inner_start..inner_end) else {
        return;
    };
    if let Some(rewritten) = rewrite_unsafe_attr_item(inner, ctx.edition()) {
        let expect_attr = ctx.node_ctx(n).enclosing_unsafe_attr_expect;
        let eb = ctx
            .emit(
                TextRange::new(span_start, span_end),
                Some(format!("#[{rewritten}]")),
            )
            .replacement_kind(ReplacementKind::Attr)
            .downgrade_if(
                expect_attr,
                "under enclosing `#[expect(unsafe_attr_outside_unsafe)]` / `#[expect(rust_2024_compatibility)]`: verify rewriting does not leave an unfulfilled lint expectation",
            );
        if expect_attr {
            eb.verified_by(VerifiedBy::Build);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::FileContext;
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;
    use crate::rule::{Applicability, Confidence};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    #[test]
    fn rules_declare_declarative_dispatch_hints() {
        for spec in RULES {
            assert!(spec.dispatch.methods.is_empty());
        }
        assert_eq!(
            ASSERT_MATCHES.dispatch.macros,
            &[
                MacroDispatch {
                    name: "assert",
                    required_tt_ident: Some("matches"),
                },
                MacroDispatch {
                    name: "debug_assert",
                    required_tt_ident: Some("matches"),
                },
            ]
        );
        assert_eq!(
            ASSERT_MATCHES.dispatch.deps,
            DepGate::MacroDepOrIdent {
                dep: "assert_matches",
                fallback_ident: "matches",
            }
        );

        let no_deps = FileContext::builder(
            "src/lib.rs",
            RustMinorVersion::new(1, 100),
            RustEdition::Edition2024,
        )
        .known_deps(Some(Arc::new(BTreeSet::new())), None)
        .build();
        assert!(
            !ASSERT_MATCHES
                .dispatch
                .deps
                .widens_macro_dispatch_for_file(&no_deps)
        );
        let with_dep = FileContext::builder(
            "src/lib.rs",
            RustMinorVersion::new(1, 100),
            RustEdition::Edition2024,
        )
        .known_deps(
            Some(Arc::new(BTreeSet::from(["assert_matches".to_string()]))),
            None,
        )
        .build();
        assert!(
            ASSERT_MATCHES
                .dispatch
                .deps
                .widens_macro_dispatch_for_file(&with_dep)
        );

        assert_eq!(
            CFG_BOOLEAN_LITERALS
                .dispatch
                .kind_mask_for(SyntaxKind::ATTR),
            green_masks::ATTR_CFG_BOOLEAN_LITERALS
        );
        assert_eq!(
            UNSAFE_ATTRIBUTES.dispatch.kind_mask_for(SyntaxKind::ATTR),
            green_masks::ATTR_UNSAFE_ATTRIBUTES
        );
        assert_eq!(CFG_SELECT.dispatch.deps, DepGate::Any(&["cfg-if"]));
    }

    #[test]
    fn malformed_multibyte_utf8_and_deep_nesting_fail_closed_without_panicking() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        for src in [
            "fn f() { assert!(\"€",
            "fn f() { assert!(matches!(x, \"€",
            "#[cfg_attr(unix, no_mangle\nfn f() {}",
        ] {
            let out = scan_file_default(src, &fc, &cat.ast_rules);
            assert!(
                !out.findings
                    .iter()
                    .any(|f| matches!(f.rule_id.as_str(), "assert-matches" | "unsafe-attributes")),
                "malformed UTF-8 input must fail closed: {:?}",
                out.findings
            );
        }
        let pin_out = scan_file_default("fn f() { tokio::pin!(\"€", &fc, &cat.ast_rules);
        assert!(
            pin_out
                .findings
                .iter()
                .all(|f| f.suggested_replacement.is_none()),
            "malformed UTF-8 tokio::pin! must never emit a replacement: {:?}",
            pin_out.findings
        );

        assert_eq!(
            strip_trailing_comma_before_comments("€ , // keep €", RustEdition::Edition2024),
            "€  // keep €"
        );
        assert_eq!(
            strip_top_level_if_guard("Some(\"€\") if € > 0", RustEdition::Edition2024),
            "Some(\"€\") "
        );
        assert_eq!(
            rewrite_cargo_literal_token_text("r#\"cargo:warning=€\"#", false).as_deref(),
            Some("r#\"cargo::warning=€\"#")
        );

        assert_eq!(
            rewrite_unsafe_attr_item("cfg_attr(unix, no_mangle)", RustEdition::Edition2024)
                .as_deref(),
            Some("cfg_attr(unix, unsafe(no_mangle))")
        );

        let depth = MAX_CFG_ATTR_DEPTH + 8;
        let deep_cfg_attr = format!(
            "{}no_mangle{}",
            "cfg_attr(unix, ".repeat(depth),
            ")".repeat(depth)
        );
        assert_eq!(
            rewrite_unsafe_attr_item(&deep_cfg_attr, RustEdition::Edition2024),
            None
        );
    }

    #[test]
    fn assert_matches_and_pin_macro_handle_glob_downgrades_and_aliases() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc.known_deps = Some(Arc::new(BTreeSet::from([
            "assert_matches".to_string(),
            "tokio".to_string(),
        ])));

        let src = r#"
use ext::*;
use assert_matches::assert_matches as am;

pub fn demo(res: Result<u8, u8>, x: u8) {
    assert_matches::assert_matches!(res, Ok(_));
    am!(res, Ok(_));
    tokio::pin!(x);
    let _ = x;
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let am_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "assert-matches")
            .collect();
        assert_eq!(
            am_hits.len(),
            2,
            "expected qualified + aliased hits: {am_hits:?}"
        );
        assert_eq!(am_hits[0].confidence, Confidence::Check);
        assert!(
            am_hits[0]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("opaque glob import in scope")),
            "expected downgrade_on_unknown note: {:?}",
            am_hits[0]
        );

        let pin_hit = out
            .findings
            .iter()
            .find(|f| f.rule_id == "pin-macro")
            .expect("expected pin-macro hit");
        assert_eq!(pin_hit.applicability, Some(Applicability::MaybeIncorrect));
        assert!(
            pin_hit
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("opaque glob import in scope")),
            "expected downgrade_on_unknown note: {pin_hit:?}"
        );
    }
}
