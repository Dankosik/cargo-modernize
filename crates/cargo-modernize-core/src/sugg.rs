//! Compact, lossless replacement formatting and safety-validation SDK (`sugg`) for Rust rules.
//!
//! Explicit, composable helpers for generating and validating syntax-safe replacements:
//! - Precedence-aware receiver parenthesization (`recv`, including float literals ending in `.`).
//! - `NaN`-safe boolean negation (`negate`, `negate_recv` — never flips `<`/`>`/`<=`/`>=`).
//! - Environment- and scope-aware `core::`/`std::` path qualification (`qualify`, `qualify_root_mod`).
//! - RFC 3137-safe `let ... else` formatting (`format_let_else`).
//! - 2-step post-validation (`validate_replacement`, reparsing both the snippet and any enclosing `MACRO_CALL`).
//! - Nested span disambiguation (`disambiguate_nested_spans` for `rustfix`-compatible Cargo JSON).

use crate::context::EnvTier;
use crate::rule::Applicability;
use crate::rules::RuleCtx;
use crate::scope::ScopeBinding;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, RustEdition, SyntaxKind, SyntaxNode, ast, ast_utils,
    is_comment_token_kind, is_noise_kind, parse_snippet, strip_plain_parens,
};
use std::ops::Range;

/// Kind of syntactic fragment expected when post-validating a rendered replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplacementKind {
    Expr,
    Stmts,
    Path,
    Attr,
    RawTokens,
}

/// Formats `expr` so it can safely stand as the receiver of `.method(...)`.
///
/// Peels redundant outer parentheses, then wraps in `(...)` if operator precedence or
/// lexical tokenization (`1.` float literal) would alter parsing.
pub(crate) fn recv(expr: &SyntaxNode) -> String {
    let inner = strip_plain_parens(expr);
    let text = inner.text().to_string();
    recv_text(&inner, &text)
}

/// Like `recv`, but uses caller-supplied `text` (e.g. sliced via `range_within_outer` to omit
/// an outer attribute already preserved outside the replacement span).
pub(crate) fn recv_text(expr: &SyntaxNode, text: &str) -> String {
    let inner = strip_plain_parens(expr);
    let trimmed = text.trim();
    if needs_receiver_parens(&inner, trimmed) {
        wrap_parens_safely(trimmed)
    } else {
        trimmed.to_string()
    }
}

/// Lexer-safe reindentation for a multi-line Rust expression moved from a line indented by
/// `source_indent` onto a line indented by `target_indent`.
///
/// Rewrites **only** `SyntaxKind::WHITESPACE` tokens immediately following `\n`, preserving
/// multi-line string literals (`"..."`, `r#"..."#`, `b"..."`, `c"..."`), block comments, and
/// `\r\n` line endings byte-for-byte.
pub(crate) fn reindent_multiline_expr(
    expr_text: &str,
    source_indent: &str,
    target_indent: &str,
    edition: RustEdition,
) -> String {
    if !expr_text.contains('\n') || source_indent == target_indent {
        return expr_text.to_string();
    }
    let lexed = LexedBuffer::new(expr_text, edition);
    let mut out = String::with_capacity(expr_text.len() + 32);
    for idx in 0..lexed.len() {
        let text = lexed.text(idx);
        if lexed.kind(idx) != SyntaxKind::WHITESPACE || !text.contains('\n') {
            out.push_str(text);
            continue;
        }
        let mut segs = text.split('\n');
        if let Some(first) = segs.next() {
            out.push_str(first);
        }
        let rest: Vec<&str> = segs.collect();
        let last_pos = rest.len().saturating_sub(1);
        for (seg_i, seg) in rest.into_iter().enumerate() {
            out.push('\n');
            if seg_i < last_pos {
                // Blank line between consecutive newlines: keep `\r` if CRLF, avoid trailing spaces.
                if seg.ends_with('\r') {
                    out.push('\r');
                }
            } else if idx + 1 < lexed.len() {
                // Leading indentation immediately before the next Rust token on this line.
                let stripped = strip_indent_prefix(seg, source_indent);
                out.push_str(target_indent);
                out.push_str(stripped);
            } else if seg.ends_with('\r') {
                out.push('\r');
            }
        }
    }
    out
}

/// Reindents a `SyntaxNode`'s source text from its original host line indentation to `target_indent`.
pub(crate) fn reindent_node(node: &SyntaxNode, target_indent: &str, ctx: &RuleCtx<'_>) -> String {
    let raw = node.text().to_string();
    let source_indent = ctx.line_indent(node);
    reindent_multiline_expr(&raw, source_indent, target_indent, ctx.edition())
}

/// One indentation level matching the host line's indentation style (tab vs 4 spaces).
pub(crate) fn indent_step(base_indent: &str) -> &'static str {
    if base_indent.starts_with('\t') {
        "\t"
    } else {
        "    "
    }
}

/// Lexer-safe reindentation for a multi-line macro token-tree block (e.g. `assert_matches!` args),
/// shifting all non-empty lines to `target_indent` while preserving relative indentation (spaces or
/// tabs) and never modifying contents of multi-line string/raw-string literals.
pub(crate) fn reindent_multiline_block(
    raw: &str,
    target_indent: &str,
    edition: RustEdition,
) -> String {
    // Trim leading/trailing blank lines at exact line boundaries so `LexedBuffer` sees valid Rust tokens.
    let mut start_byte = 0usize;
    for chunk in raw.split_inclusive('\n') {
        if chunk.trim().is_empty() {
            start_byte += chunk.len();
        } else {
            break;
        }
    }
    let mut end_byte = raw.len();
    while end_byte > start_byte {
        let slice = &raw[start_byte..end_byte];
        let last_nl = slice.rfind('\n');
        let tail = match last_nl {
            Some(pos) => &slice[pos + 1..],
            None => slice,
        };
        if tail.trim().is_empty() {
            end_byte = match last_nl {
                Some(pos) => start_byte + pos,
                None => start_byte,
            };
        } else {
            break;
        }
    }
    let kept = &raw[start_byte..end_byte];
    if kept.is_empty() {
        return String::new();
    }

    let first_line_ws = leading_indent(kept);
    let first_has_no_indent = first_line_ws.is_empty()
        && start_byte == 0
        && !raw.starts_with(['\n', '\r'])
        && kept.contains('\n');

    let lexed = LexedBuffer::new(kept, edition);
    let mut common_indent: Option<&str> = if first_has_no_indent {
        None
    } else {
        Some(first_line_ws)
    };

    for idx in 0..lexed.len() {
        if lexed.kind(idx) != SyntaxKind::WHITESPACE {
            continue;
        }
        let text = lexed.text(idx);
        if !text.contains('\n') || idx + 1 >= lexed.len() {
            continue;
        }
        if let Some(after_last_nl) = text.rsplit('\n').next() {
            let ind = leading_indent(after_last_nl);
            common_indent = Some(common_indent.map_or(ind, |cur| common_ws_prefix(cur, ind)));
        }
    }

    let strip_prefix = common_indent.unwrap_or("");
    let mut out = String::with_capacity(kept.len() + target_indent.len() * 4);

    // Emit line 0's reindented prefix.
    let mut start_idx = 0usize;
    if !lexed.is_empty() && lexed.kind(0) == SyntaxKind::WHITESPACE && !lexed.text(0).contains('\n')
    {
        let ws0 = lexed.text(0);
        let stripped = strip_indent_prefix(ws0, strip_prefix);
        out.push_str(target_indent);
        out.push_str(stripped);
        start_idx = 1;
    } else {
        out.push_str(target_indent);
    }

    for idx in start_idx..lexed.len() {
        let text = lexed.text(idx);
        if lexed.kind(idx) != SyntaxKind::WHITESPACE || !text.contains('\n') {
            out.push_str(text);
            continue;
        }
        let mut segs = text.split('\n');
        if let Some(before_nl) = segs.next() {
            // Trim trailing horizontal spaces before newline, preserving `\r` if CRLF.
            if before_nl.ends_with('\r') {
                out.push('\r');
            }
        }
        let rest: Vec<&str> = segs.collect();
        let last_pos = rest.len().saturating_sub(1);
        for (seg_i, seg) in rest.into_iter().enumerate() {
            out.push('\n');
            if seg_i < last_pos {
                if seg.ends_with('\r') {
                    out.push('\r');
                }
            } else if idx + 1 < lexed.len() {
                let stripped = strip_indent_prefix(seg, strip_prefix);
                out.push_str(target_indent);
                out.push_str(stripped);
            }
        }
    }
    out.trim_end_matches([' ', '\t']).to_string()
}

fn leading_indent(s: &str) -> &str {
    let n = s.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
    &s[..n]
}

fn common_ws_prefix<'a>(a: &'a str, b: &str) -> &'a str {
    let n = a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
    &a[..n]
}

fn strip_indent_prefix<'a>(line_ws: &'a str, source_indent: &str) -> &'a str {
    if let Some(rest) = line_ws.strip_prefix(source_indent) {
        return rest;
    }
    // Strip the longest matching prefix of `source_indent` if `line_ws` is less indented.
    let matched = line_ws
        .bytes()
        .zip(source_indent.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    &line_ws[matched..]
}

fn wrap_parens_safely(trimmed: &str) -> String {
    if ends_with_line_comment(trimmed) {
        format!("({trimmed}\n)")
    } else {
        format!("({trimmed})")
    }
}

pub(crate) fn ends_with_line_comment(s: &str) -> bool {
    let lexed = LexedBuffer::new(s, RustEdition::Edition2024);
    for idx in (0..lexed.len()).rev() {
        let kind = lexed.kind(idx);
        if kind == SyntaxKind::WHITESPACE {
            if lexed.text(idx).contains('\n') {
                return false;
            }
            continue;
        }
        return is_comment_token_kind(kind) && lexed.text(idx).starts_with("//");
    }
    false
}

fn needs_receiver_parens(node: &SyntaxNode, text: &str) -> bool {
    if node.kind() == SyntaxKind::LITERAL && text.ends_with('.') {
        // `1..foo()` parses as range `1..`, not `(1.).foo()`.
        return true;
    }
    matches!(
        node.kind(),
        SyntaxKind::BIN_EXPR
            | SyntaxKind::PREFIX_EXPR
            | SyntaxKind::REF_EXPR
            | SyntaxKind::CAST_EXPR
            | SyntaxKind::RANGE_EXPR
            | SyntaxKind::CLOSURE_EXPR
            | SyntaxKind::RETURN_EXPR
            | SyntaxKind::BREAK_EXPR
            | SyntaxKind::YIELD_EXPR
            | SyntaxKind::BECOME_EXPR
            | SyntaxKind::LET_EXPR
            | SyntaxKind::RECORD_EXPR
            | SyntaxKind::IF_EXPR
            | SyntaxKind::MATCH_EXPR
            | SyntaxKind::WHILE_EXPR
            | SyntaxKind::FOR_EXPR
            | SyntaxKind::LOOP_EXPR
    )
}

/// Produces clean, `NaN`-safe negated Rust expression text:
/// - `true` <-> `false`
/// - `!c` -> `c`
/// - `a == b` <-> `a != b`
/// - Does NOT flip `<`/`>`/`<=`/`>=` because `!(NaN < x) != (NaN >= x)` on `f32`/`f64`!
pub(crate) fn negate(expr: &SyntaxNode) -> String {
    let stripped = strip_plain_parens(expr);
    if stripped.kind() == SyntaxKind::LITERAL {
        if stripped.text() == "true" {
            return "false".to_string();
        }
        if stripped.text() == "false" {
            return "true".to_string();
        }
    }
    if stripped.kind() == SyntaxKind::PREFIX_EXPR
        && stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
        && let Some(inner) = stripped.last_child()
    {
        return strip_plain_parens(&inner).text().to_string();
    }
    if stripped.kind() == SyntaxKind::BIN_EXPR {
        let mut kids = stripped
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()));
        if let (Some(lhs), Some(rhs)) = (kids.next(), kids.next())
            && let Some(op) = stripped
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))
        {
            let flipped = match op.kind() {
                SyntaxKind::EQ2 => Some("!="),
                SyntaxKind::NEQ => Some("=="),
                _ => None,
            };
            if let Some(inv_op) = flipped {
                return format!("{} {inv_op} {}", lhs.text(), rhs.text());
            }
        }
    }
    if matches!(
        stripped.kind(),
        SyntaxKind::PATH_EXPR
            | SyntaxKind::CALL_EXPR
            | SyntaxKind::METHOD_CALL_EXPR
            | SyntaxKind::FIELD_EXPR
            | SyntaxKind::INDEX_EXPR
            | SyntaxKind::MACRO_EXPR
            | SyntaxKind::LITERAL
    ) {
        format!("!{}", stripped.text())
    } else {
        format!(
            "!{}",
            wrap_parens_safely(stripped.text().to_string().trim())
        )
    }
}

/// Negates `expr` (`NaN`-safe) and parenthesizes it so it can act as a `.method(...)` receiver.
pub(crate) fn negate_recv(expr: &SyntaxNode) -> String {
    let neg = negate(expr);
    let stripped = strip_plain_parens(expr);
    // Only `!x` / `a != b` / `!(...)` need wrapping before `.method()`, whereas an unwrapped
    // `c` from `!c` may still need parens if `c` itself is a binary/prefix expression!
    if stripped.kind() == SyntaxKind::PREFIX_EXPR
        && stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
        && let Some(inner) = stripped.last_child()
    {
        return recv(&inner);
    }
    if neg == "true" || neg == "false" {
        return neg;
    }
    wrap_parens_safely(neg.trim())
}

/// Renders a `BLOCK_EXPR` with its leading `first_stmt` removed while preserving the indentation
/// and formatting of all remaining statements inside `{ ... }`.
pub(crate) fn block_without_first_stmt(block: &SyntaxNode, first_stmt: &SyntaxNode) -> String {
    let body_text = block.text().to_string();
    let body_start = usize::from(block.text_range().start());
    let first_end = usize::from(first_stmt.text_range().end()) - body_start;
    let rest_raw = body_text.get(first_end..).unwrap_or("");
    let rest_trimmed = rest_raw
        .strip_prefix("\r\n")
        .or_else(|| rest_raw.strip_prefix('\n'))
        .unwrap_or(rest_raw);
    if rest_trimmed.starts_with('}') || rest_trimmed.starts_with('\n') {
        format!("{{{rest_trimmed}")
    } else {
        format!("{{\n{rest_trimmed}")
    }
}

/// Selects `std_path` when `std` is unconditionally active at `at`, or `core_path` in `#![no_std]` /
/// conditional-std environments (respecting `#[cfg(feature = "std")]` blocks).
pub(crate) fn qualify(
    ctx: &RuleCtx<'_>,
    at: &SyntaxNode,
    core_path: &str,
    std_path: &str,
) -> String {
    if ctx.supports_std(at) {
        std_path.to_string()
    } else {
        core_path.to_string()
    }
}

/// Like `qualify_root_mod`, preferring `core_mod` on Edition 2018+ (where `core` is always in the
/// extern prelude) and falling back to `std_mod` on Edition 2015 in `std` crates.
pub(crate) fn qualify_core_prefer(
    ctx: &RuleCtx<'_>,
    at: &SyntaxNode,
    core_mod: &str,
    std_mod: &str,
) -> Option<String> {
    let std_fallback = if ctx.edition() == RustEdition::Edition2015 {
        std_mod
    } else {
        core_mod
    };
    qualify_root_mod(ctx, at, core_mod, std_fallback)
}

/// Safely qualifies a root crate module path (`core::ffi` vs `std::ffi`), guarding against local
/// shadowing (`mod core {}`, glob imports, opaque macros -> `::core::ffi`), `#[no_implicit_prelude]`,
/// and Edition 2015 without `extern crate core;` or with crate-root shadowing.
pub(crate) fn qualify_root_mod(
    ctx: &RuleCtx<'_>,
    at: &SyntaxNode,
    core_mod: &str,
    std_mod: &str,
) -> Option<String> {
    let nctx = ctx.node_ctx(at);
    let anchor = ctx.scope_anchor_for(at);
    let frag_node = ctx.coord.fragment_node_for(at);
    let inter_hosts = ctx.coord.intermediate_hosts();
    let preferred = match nctx.effective_env_tier {
        EnvTier::Std => std_mod,
        EnvTier::NoStd { .. } | EnvTier::ConditionalNoStd { .. } => core_mod,
    };
    let root_crate = preferred.split("::").next().unwrap_or("core");
    let file_scope = ctx.file_scope();

    let is_crate_root_file = ctx.file_ctx.crate_root_keys.is_empty()
        || ctx
            .file_ctx
            .crate_root_keys
            .iter()
            .any(|k| k == &ctx.file_ctx.display_path);
    if ctx.edition() == RustEdition::Edition2015 {
        let crate_root_shadows = |crate_name: &str| {
            if is_crate_root_file {
                scope_may_shadow_root_crate(file_scope, crate_name)
            } else {
                ctx.file_ctx.crate_root_keys.iter().any(|k| {
                    ctx.parent_loader
                        .load_crate_root_scope(k)
                        .is_none_or(|root| scope_may_shadow_root_crate(&root, crate_name))
                })
            }
        };
        if root_crate == "core" {
            // In Edition 2015, `#![no_std]` crates (`EnvTier::NoStd`) inject `core` implicitly (and
            // `extern crate core;` is actually rejected as a duplicate `E0259`), whereas `Std` /
            // `ConditionalNoStd` crates require an explicit `extern crate core;`.
            let core_available = matches!(nctx.effective_env_tier, EnvTier::NoStd { .. })
                || scope_explicitly_imports_root_crate(file_scope, "core");
            if core_available && !crate_root_shadows("core") {
                let needs_cc = root_crate_needs_leading_coloncolon(
                    anchor,
                    frag_node,
                    inter_hosts,
                    file_scope,
                    nctx.no_implicit_prelude,
                    "core",
                );
                return Some(if needs_cc {
                    format!("::{preferred}")
                } else {
                    preferred.to_string()
                });
            }
            if nctx.effective_env_tier == EnvTier::Std
                && std_mod.starts_with("std")
                && !crate_root_shadows("std")
            {
                let needs_cc = root_crate_needs_leading_coloncolon(
                    anchor,
                    frag_node,
                    inter_hosts,
                    file_scope,
                    nctx.no_implicit_prelude,
                    "std",
                );
                return Some(if needs_cc {
                    format!("::{std_mod}")
                } else {
                    std_mod.to_string()
                });
            }
            return None;
        }
        if crate_root_shadows(root_crate) {
            return None;
        }
        let needs_cc = root_crate_needs_leading_coloncolon(
            anchor,
            frag_node,
            inter_hosts,
            file_scope,
            nctx.no_implicit_prelude,
            root_crate,
        );
        return Some(if needs_cc {
            format!("::{preferred}")
        } else {
            preferred.to_string()
        });
    }

    let needs_cc = root_crate_needs_leading_coloncolon(
        anchor,
        frag_node,
        inter_hosts,
        file_scope,
        nctx.no_implicit_prelude,
        root_crate,
    );
    if needs_cc {
        Some(format!("::{preferred}"))
    } else {
        Some(preferred.to_string())
    }
}

fn binding_shadows_root_crate(binding: &ScopeBinding, root_crate: &str) -> bool {
    !matches!(binding, ScopeBinding::Use(p) if p == root_crate)
}

fn scope_explicitly_imports_root_crate(
    scope: &crate::scope::ModuleScopeSummary,
    root_crate: &str,
) -> bool {
    matches!(
        scope.bindings.get(root_crate),
        Some(ScopeBinding::Use(p)) if p == root_crate
    ) && !scope.cfg_guarded_bindings.contains(root_crate)
}

fn scope_has_any_glob(scope: &crate::scope::ModuleScopeSummary) -> bool {
    scope.has_glob_other
        || scope.has_glob_super
        || !scope.local_globs.is_empty()
        || !scope.bare_local_globs.is_empty()
}

fn scope_may_shadow_root_crate(scope: &crate::scope::ModuleScopeSummary, root_crate: &str) -> bool {
    if let Some(binding) = scope.bindings.get(root_crate) {
        return binding_shadows_root_crate(binding, root_crate)
            || scope.cfg_guarded_bindings.contains(root_crate);
    }
    scope_has_any_glob(scope) || scope.has_opaque_item_macro
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootCrateState {
    /// Definitely shadowed or potentially shadowed by globs/opaque macros/unindexed inline `mod`.
    MayBeShadowed,
    /// Explicitly and unconditionally bound (`extern crate core;` / `use ::core;`) with no shadowing.
    ExplicitlyImported,
    /// Not shadowed and not explicitly imported; relies on implicit extern prelude.
    ImplicitPrelude,
}

fn classify_root_crate_with_prefix(
    anchor: &SyntaxNode,
    fragment_node: Option<&SyntaxNode>,
    intermediate_hosts: &[SyntaxNode],
    file_scope: &std::sync::Arc<crate::scope::ModuleScopeSummary>,
    root_crate: &str,
) -> RootCrateState {
    let mod_info = resolve_enclosing_module_for_root(anchor, file_scope, root_crate);
    let current_mod = match mod_info {
        Ok(m) => m,
        Err(()) => return RootCrateState::MayBeShadowed,
    };

    let mut explicitly_imported = false;

    // Inspect fragment-local and intermediate-host blocks (innermost to outermost).
    let prefix_nodes = fragment_node
        .into_iter()
        .chain(intermediate_hosts.iter().rev());
    for frag_start in prefix_nodes {
        let self_range = frag_start.text_range();
        for anc in frag_start.ancestors() {
            match anc.kind() {
                SyntaxKind::STMT_LIST => {
                    if crate::scope::stmt_list_has_scope_items(&anc, self_range) {
                        let block_scope =
                            crate::scope::summarize_source_file_scopes(&anc, "__frag_block", None);
                        if let Some(b) = block_scope.bindings.get(root_crate) {
                            if binding_shadows_root_crate(b, root_crate)
                                || block_scope.cfg_guarded_bindings.contains(root_crate)
                            {
                                return RootCrateState::MayBeShadowed;
                            }
                            explicitly_imported = true;
                        } else if scope_has_any_glob(&block_scope)
                            || crate::scope::stmt_list_has_opaque_sibling_macro(
                                &anc,
                                self_range,
                                &block_scope,
                                &current_mod,
                            )
                        {
                            return RootCrateState::MayBeShadowed;
                        }
                    }
                }
                SyntaxKind::MODULE => return RootCrateState::MayBeShadowed,
                _ => {}
            }
        }
    }

    // Inspect enclosing blocks inside `current_mod` in the host file.
    let anchor_range = anchor.text_range();
    for anc in anchor.ancestors() {
        match anc.kind() {
            SyntaxKind::STMT_LIST => {
                if crate::scope::stmt_list_has_scope_items(&anc, anchor_range) {
                    let block_scope =
                        crate::scope::summarize_source_file_scopes(&anc, "__block", None);
                    if let Some(b) = block_scope.bindings.get(root_crate) {
                        if binding_shadows_root_crate(b, root_crate)
                            || block_scope.cfg_guarded_bindings.contains(root_crate)
                        {
                            return RootCrateState::MayBeShadowed;
                        }
                        explicitly_imported = true;
                    } else if scope_has_any_glob(&block_scope)
                        || crate::scope::stmt_list_has_opaque_sibling_macro(
                            &anc,
                            anchor_range,
                            &block_scope,
                            &current_mod,
                        )
                    {
                        return RootCrateState::MayBeShadowed;
                    }
                }
            }
            SyntaxKind::MODULE => break,
            _ => {}
        }
    }

    if explicitly_imported {
        return RootCrateState::ExplicitlyImported;
    }
    if scope_explicitly_imports_root_crate(&current_mod, root_crate) {
        return RootCrateState::ExplicitlyImported;
    }
    if scope_may_shadow_root_crate(&current_mod, root_crate) {
        return RootCrateState::MayBeShadowed;
    }
    RootCrateState::ImplicitPrelude
}

fn resolve_enclosing_module_for_root(
    anchor: &SyntaxNode,
    file_scope: &std::sync::Arc<crate::scope::ModuleScopeSummary>,
    root_crate: &str,
) -> Result<std::sync::Arc<crate::scope::ModuleScopeSummary>, ()> {
    use crate::syntax_adapter::ast::HasName;
    let mut chain = Vec::new();
    for anc in anchor.ancestors() {
        if anc.kind() == SyntaxKind::MODULE
            && let Some(m) = ast::Module::cast(anc)
            && let Some(nm) = m.name().and_then(|n| n.ident_token())
        {
            chain.push(crate::syntax_adapter::strip_raw_ident(nm.text()).to_string());
        }
    }
    chain.reverse();
    let mut cur = std::sync::Arc::clone(file_scope);
    if !chain.is_empty()
        && cur
            .bindings
            .get(root_crate)
            .is_some_and(|b| binding_shadows_root_crate(b, root_crate))
    {
        return Err(());
    }
    for (idx, seg) in chain.iter().enumerate() {
        if let Some(child) = cur.inline_children.get(seg) {
            cur = std::sync::Arc::clone(child);
            if idx + 1 < chain.len()
                && cur
                    .bindings
                    .get(root_crate)
                    .is_some_and(|b| binding_shadows_root_crate(b, root_crate))
            {
                return Err(());
            }
        } else {
            // Inline `mod` inside a function body is not indexed in `inline_children`:
            // conservatively treat the root crate as potentially shadowed so callers use `::root`.
            return Err(());
        }
    }
    Ok(cur)
}

fn root_crate_needs_leading_coloncolon(
    anchor: &SyntaxNode,
    fragment_node: Option<&SyntaxNode>,
    intermediate_hosts: &[SyntaxNode],
    file_scope: &std::sync::Arc<crate::scope::ModuleScopeSummary>,
    no_implicit_prelude: bool,
    root_crate: &str,
) -> bool {
    match classify_root_crate_with_prefix(
        anchor,
        fragment_node,
        intermediate_hosts,
        file_scope,
        root_crate,
    ) {
        RootCrateState::MayBeShadowed => true,
        RootCrateState::ExplicitlyImported => false,
        RootCrateState::ImplicitPrelude => no_implicit_prelude,
    }
}

/// Returns `true` when a qualified stdlib macro path (`std::vec`, `::core::assert_eq`, `alloc::vec`)
/// cannot have its root crate shadowed at `anchor`.
pub(crate) fn is_macro_root_unshadowed(
    macro_path: &str,
    anchor: &SyntaxNode,
    file_scope: &std::sync::Arc<crate::scope::ModuleScopeSummary>,
    edition: RustEdition,
    no_implicit_prelude: bool,
    is_crate_root_file: bool,
) -> bool {
    is_macro_root_unshadowed_with_prefix(
        macro_path,
        anchor,
        None,
        &[],
        file_scope,
        edition,
        no_implicit_prelude,
        is_crate_root_file,
    )
}

/// Like [`is_macro_root_unshadowed`], also checking fragment-local and intermediate-host scopes
/// for nested macro invocations (e.g. `core::assert_eq!({ use shadow as std; std::vec![...] })`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_macro_root_unshadowed_with_prefix(
    macro_path: &str,
    anchor: &SyntaxNode,
    fragment_node: Option<&SyntaxNode>,
    intermediate_hosts: &[SyntaxNode],
    file_scope: &std::sync::Arc<crate::scope::ModuleScopeSummary>,
    edition: RustEdition,
    no_implicit_prelude: bool,
    is_crate_root_file: bool,
) -> bool {
    let trimmed = macro_path.trim();
    if let Some(after_cc) = trimmed.strip_prefix("::") {
        let Some(root) = after_cc.split("::").next().map(str::trim) else {
            return false;
        };
        let root = crate::syntax_adapter::strip_raw_ident(root);
        if !matches!(root, "std" | "core" | "alloc") {
            return false;
        }
        if edition >= RustEdition::Edition2018 {
            return true;
        }
        return is_crate_root_file && !scope_may_shadow_root_crate(file_scope, root);
    }
    let Some(root) = trimmed.split("::").next().map(str::trim) else {
        return false;
    };
    let root = crate::syntax_adapter::strip_raw_ident(root);
    if !matches!(root, "std" | "core" | "alloc") {
        return false;
    }
    !root_crate_needs_leading_coloncolon(
        anchor,
        fragment_node,
        intermediate_hosts,
        file_scope,
        no_implicit_prelude,
        root,
    )
}

/// Formats `let <pat> = <scrut> else { <diverge> };` following RFC 3137:
/// - Wraps `<scrut>` in `(...)` when it ends with `}` (`if`, `match`, struct literal, block)
///   and is not already parenthesized.
/// - Reuses a plain `{ ... }` block as `else { ... };`, while wrapping `unsafe { ... }` / labeled
///   blocks and non-block diverging expressions in `else { ... };`.
/// - Lexer-safely reindents multi-line `<scrut>` and `<diverge>` blocks to match `indent`.
pub(crate) fn format_let_else(
    pat: &SyntaxNode,
    scrut: &SyntaxNode,
    diverge: &SyntaxNode,
    indent: &str,
    scrut_indent: &str,
    diverge_indent: &str,
    edition: RustEdition,
) -> String {
    let pat_raw = pat.text().to_string();
    let pat_txt = if pat.kind() == SyntaxKind::OR_PAT {
        format!("({pat_raw})")
    } else {
        pat_raw
    };
    let scrut_raw = scrut.text().to_string();
    let scrut_reindented = reindent_multiline_expr(scrut_raw.trim(), scrut_indent, indent, edition);
    let already_parens = scrut.kind() == SyntaxKind::PAREN_EXPR;
    let scrut_txt = if !already_parens && scrut_ends_with_brace(scrut, &scrut_reindented) {
        wrap_parens_safely(&scrut_reindented)
    } else {
        scrut_reindented
    };

    let div_raw = diverge.text().to_string();
    let div_trimmed = div_raw.trim();
    if is_plain_block_expr(diverge) {
        let div_reindented = reindent_multiline_expr(div_trimmed, diverge_indent, indent, edition);
        format!("let {pat_txt} = {scrut_txt} else {div_reindented};")
    } else {
        let body_indent = format!("{indent}{}", indent_step(indent));
        let div_reindented =
            reindent_multiline_expr(div_trimmed, diverge_indent, &body_indent, edition);
        format!("let {pat_txt} = {scrut_txt} else {{\n{body_indent}{div_reindented};\n{indent}}};")
    }
}

fn is_plain_block_expr(node: &SyntaxNode) -> bool {
    if node.kind() != SyntaxKind::BLOCK_EXPR {
        return false;
    }
    // Reject `unsafe { ... }`, `const { ... }`, `async { ... }`, `try { ... }`, `gen { ... }`,
    // and labeled `'a: { ... }` blocks because `let ... else` syntax requires a plain `{ ... }` block!
    !node.children_with_tokens().any(|el| {
        matches!(
            el.kind(),
            SyntaxKind::UNSAFE_KW
                | SyntaxKind::ASYNC_KW
                | SyntaxKind::TRY_KW
                | SyntaxKind::CONST_KW
                | SyntaxKind::GEN_KW
                | SyntaxKind::LABEL
                | SyntaxKind::ATTR
        )
    })
}

fn scrut_ends_with_brace(scrut: &SyntaxNode, trimmed: &str) -> bool {
    let inner = ast_utils::peel_parens(scrut);
    trimmed.ends_with('}')
        || matches!(
            inner.kind(),
            SyntaxKind::IF_EXPR
                | SyntaxKind::MATCH_EXPR
                | SyntaxKind::BLOCK_EXPR
                | SyntaxKind::RECORD_EXPR
                | SyntaxKind::LOOP_EXPR
                | SyntaxKind::WHILE_EXPR
                | SyntaxKind::FOR_EXPR
        )
}

/// 2-step syntax post-validation for rendered replacements:
/// 1. Parses `replacement` as `kind` under `edition` (must produce zero syntax errors).
/// 2. If the edit sits inside an enclosing `MACRO_CALL`, splices the edit into the enclosing
///    `MACRO_CALL` source slice and verifies the whole `MACRO_CALL` still parses cleanly!
pub(crate) fn validate_replacement(
    raw_file: &str,
    disk_range: Range<usize>,
    replacement: &str,
    edition: RustEdition,
    kind: ReplacementKind,
    enclosing_macro_range: Option<Range<usize>>,
) -> bool {
    if replacement.trim().is_empty() && kind != ReplacementKind::RawTokens {
        return false;
    }
    let step1_ok = match kind {
        ReplacementKind::Expr => {
            parse_snippet(replacement, FragmentEntryPoint::Expr, edition).is_ok()
        }
        ReplacementKind::Stmts => {
            parse_snippet(replacement, FragmentEntryPoint::MacroStmts, edition).is_ok()
        }
        ReplacementKind::Path => {
            let wrapped = format!("use {replacement};");
            parse_snippet(&wrapped, FragmentEntryPoint::MacroItems, edition).is_ok()
        }
        ReplacementKind::Attr => {
            let wrapped = format!("{replacement}\nfn __modernize_attr_check() {{}}");
            parse_snippet(&wrapped, FragmentEntryPoint::MacroItems, edition).is_ok()
        }
        ReplacementKind::RawTokens => true,
    };
    if !step1_ok {
        return false;
    }
    if let Some(mac_range) = enclosing_macro_range
        && mac_range.start <= disk_range.start
        && disk_range.end <= mac_range.end
        && let Some(mac_src) = raw_file.get(mac_range.clone())
    {
        let rel_start = disk_range.start - mac_range.start;
        let rel_end = disk_range.end - mac_range.start;
        let (Some(prefix), Some(suffix)) = (mac_src.get(..rel_start), mac_src.get(rel_end..))
        else {
            return false;
        };
        let mut spliced = String::with_capacity(mac_src.len() + replacement.len());
        spliced.push_str(prefix);
        spliced.push_str(replacement);
        spliced.push_str(suffix);
        if parse_snippet(&spliced, FragmentEntryPoint::Expr, edition).is_err()
            && parse_snippet(&spliced, FragmentEntryPoint::MacroItems, edition).is_err()
        {
            return false;
        }
    }
    true
}

/// Candidate replacement span used by JSON report rendering to prevent overlapping `rustfix`
/// `AlreadyReplaced` errors when one finding lies inside a preserved hole of another.
#[derive(Debug, Clone)]
pub struct SpanSuggestionSlot {
    pub index: usize,
    pub rel_path: String,
    pub byte_range: Range<usize>,
    pub applicability: Applicability,
}

/// Computes the set of finding indices whose JSON replacement should be marked
/// `"rustfix_deferred": true` so non-overlapping `rustfix` application succeeds in one pass.
///
/// Priority when two replacement spans in the same file overlap:
/// 1. Higher applicability (`MachineApplicable > MaybeIncorrect > HasPlaceholders > Unspecified`).
/// 2. Leaf-first (shorter span wins when applicability ties so inner edits apply cleanly first).
/// 3. Earlier start byte, then original index for determinism.
pub fn compute_rustfix_deferred_indices(slots: &[SpanSuggestionSlot]) -> Vec<bool> {
    let mut deferred = vec![false; slots.len()];
    if slots.len() <= 1 {
        return deferred;
    }

    let mut order: Vec<usize> = (0..slots.len()).collect();
    order.sort_by(|&a, &b| {
        let sa = &slots[a];
        let sb = &slots[b];
        sa.rel_path
            .cmp(&sb.rel_path)
            .then_with(|| sa.applicability.cmp(&sb.applicability))
            .then_with(|| sa.byte_range.len().cmp(&sb.byte_range.len()))
            .then_with(|| sa.byte_range.start.cmp(&sb.byte_range.start))
            .then_with(|| sa.index.cmp(&sb.index))
    });

    let mut accepted: Vec<&SpanSuggestionSlot> = Vec::new();
    let mut current_rel_path: Option<&str> = None;
    for pos in order {
        let cand = &slots[pos];
        if current_rel_path != Some(cand.rel_path.as_str()) {
            accepted.clear();
            current_rel_path = Some(cand.rel_path.as_str());
        }
        let overlaps = accepted.iter().any(|prev| {
            prev.byte_range.start < cand.byte_range.end
                && cand.byte_range.start < prev.byte_range.end
        });
        if overlaps {
            deferred[pos] = true;
        } else {
            accepted.push(cand);
        }
    }
    deferred
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_parenthesizes_precedence_and_trailing_dot_float() {
        let ed = RustEdition::Edition2024;
        let simple = parse_snippet("foo.bar()", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(recv(&simple), "foo.bar()");

        let parens = parse_snippet("(foo)", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(recv(&parens), "foo");

        let bin = parse_snippet("a + b", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(recv(&bin), "(a + b)");

        let cast = parse_snippet("x as u64", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(recv(&cast), "(x as u64)");

        let float_dot = parse_snippet("1.", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(recv(&float_dot), "(1.)");

        let rec = parse_snippet("(MyStruct { a: 1 })", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(recv(&rec), "(MyStruct { a: 1 })");
    }

    #[test]
    fn format_let_else_handles_unsafe_block_existing_parens_and_utf8_splice() {
        let ed = RustEdition::Edition2024;
        let pat = parse_snippet("Some(x)", FragmentEntryPoint::Pattern, ed).unwrap();
        let scrut_paren =
            parse_snippet("(if flag { a } else { b })", FragmentEntryPoint::Expr, ed).unwrap();
        let div_unsafe = parse_snippet(
            "unsafe { core::hint::unreachable_unchecked() }",
            FragmentEntryPoint::Expr,
            ed,
        )
        .unwrap();
        let rendered = format_let_else(
            &pat,
            &scrut_paren,
            &div_unsafe,
            "    ",
            "    ",
            "        ",
            ed,
        );
        assert!(
            rendered.starts_with("let Some(x) = (if flag { a } else { b }) else {"),
            "must not double-wrap scrutinee or emit `else unsafe {{ ... }}`: {rendered}"
        );
        assert!(
            parse_snippet(&rendered, FragmentEntryPoint::MacroStmts, ed).is_ok(),
            "rendered let-else must parse cleanly: {rendered}"
        );

        // Non-UTF-8 char boundary inside macro slice must return `false`, never panic.
        let utf8_src = "assert!(matches!(\"🦀\", _))";
        let crab_pos = utf8_src.find('🦀').unwrap();
        assert!(!validate_replacement(
            utf8_src,
            (crab_pos + 1)..(crab_pos + 2),
            "x",
            ed,
            ReplacementKind::Expr,
            Some(0..utf8_src.len()),
        ));
    }

    #[test]
    fn negate_fixes_nan_comparison_bug() {
        let ed = RustEdition::Edition2024;
        let bang = parse_snippet("!flag", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(negate(&bang), "flag");
        assert_eq!(negate_recv(&bang), "flag");

        let eq = parse_snippet("a == b", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(negate(&eq), "a != b");
        assert_eq!(negate_recv(&eq), "(a != b)");

        // Must NOT flip `<` into `>=` because `!(f64::NAN < 1.0) == true`, whereas `f64::NAN >= 1.0 == false`!
        let lt = parse_snippet("x < 1.0", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(negate(&lt), "!(x < 1.0)");
        let gte = parse_snippet("x >= y", FragmentEntryPoint::Expr, ed).unwrap();
        assert_eq!(negate(&gte), "!(x >= y)");
    }

    #[test]
    fn negate_recv_and_wrap_parens_safely_handle_trailing_line_comments() {
        // Real trailing line comments — including tricky Rust literals & block comments containing `"`.
        assert_eq!(
            wrap_parens_safely("a != b // keep comment"),
            "(a != b // keep comment\n)"
        );
        assert_eq!(
            wrap_parens_safely("!flag // keep comment"),
            "(!flag // keep comment\n)"
        );
        assert_eq!(
            wrap_parens_safely("c != '\"' // quote char literal"),
            "(c != '\"' // quote char literal\n)"
        );
        assert_eq!(
            wrap_parens_safely("b != b'\"' // quote byte literal"),
            "(b != b'\"' // quote byte literal\n)"
        );
        assert_eq!(
            wrap_parens_safely(r#"s != r"foo\" // raw string ending in backslash"#),
            "(s != r\"foo\\\" // raw string ending in backslash\n)"
        );
        assert_eq!(
            wrap_parens_safely("x != /* \" */ y // block comment with quote"),
            "(x != /* \" */ y // block comment with quote\n)"
        );

        // Non-line-comment `//` occurrences must NOT insert a bogus newline before `)`.
        assert_eq!(
            wrap_parens_safely("url != \"https://example.com\""),
            "(url != \"https://example.com\")"
        );
        assert_eq!(
            wrap_parens_safely(r##"s != r#"a" // not a comment"#"##),
            r##"(s != r#"a" // not a comment"#)"##
        );
        assert_eq!(
            wrap_parens_safely("x != y /* // block comment */"),
            "(x != y /* // block comment */)"
        );
        assert!(!ends_with_line_comment("a != b // already terminated\n"));

        let ed = RustEdition::Edition2024;
        for src in [
            "a == b",
            "flag",
            "x < 1.0",
            "url == \"https://example.com\"",
            "c == '\"'",
            "b == b'\"'",
            r#"s == r"foo\""#,
            r##"s == r#"a" // not a comment"#"##,
            "a == (b // comment inside rhs\n)",
        ] {
            let expr = parse_snippet(src, FragmentEntryPoint::Expr, ed).unwrap();
            let rendered = negate_recv(&expr);
            let call = format!("{rendered}.ok_or(err)");
            assert!(
                parse_snippet(&call, FragmentEntryPoint::Expr, ed).is_ok(),
                "negate_recv({src:?}) produced unparseable receiver: {call:?}"
            );
        }

        // Verify a real `SyntaxNode` containing a trailing `//` comment stays parseable through `negate_recv`.
        let parsed_comment_expr =
            crate::syntax_adapter::parse_source_file("c == '\"' // trailing", ed);
        let rendered_comment = negate_recv(&parsed_comment_expr.root);
        assert!(
            parse_snippet(
                &format!("{rendered_comment}.ok_or(err)"),
                FragmentEntryPoint::Expr,
                ed
            )
            .is_ok(),
            "negate_recv on trailing-comment node must stay parseable: {rendered_comment:?}"
        );
    }

    #[test]
    fn validate_replacement_reparse_catches_broken_macro_splice() {
        let src = "assert!(matches!(x, Some(_)))";
        let ed = RustEdition::Edition2024;
        assert!(validate_replacement(
            src,
            0..src.len(),
            "std::assert_matches!(x, Some(_))",
            ed,
            ReplacementKind::Expr,
            Some(0..src.len()),
        ));
        assert!(!validate_replacement(
            src,
            0..src.len(),
            "std::assert_matches!(x, Some(_",
            ed,
            ReplacementKind::Expr,
            Some(0..src.len()),
        ));
    }

    #[test]
    fn disambiguate_nested_spans_prefers_machine_applicable_then_leaf_first() {
        let slots = vec![
            SpanSuggestionSlot {
                index: 0,
                rel_path: "src/lib.rs".to_string(),
                byte_range: 10..50,
                applicability: Applicability::MaybeIncorrect,
            },
            SpanSuggestionSlot {
                index: 1,
                rel_path: "src/lib.rs".to_string(),
                byte_range: 20..30,
                applicability: Applicability::MaybeIncorrect,
            },
            SpanSuggestionSlot {
                index: 2,
                rel_path: "src/lib.rs".to_string(),
                byte_range: 60..90,
                applicability: Applicability::MachineApplicable,
            },
            SpanSuggestionSlot {
                index: 3,
                rel_path: "src/lib.rs".to_string(),
                byte_range: 70..80,
                applicability: Applicability::MaybeIncorrect,
            },
        ];
        let deferred = compute_rustfix_deferred_indices(&slots);
        // Same applicability -> leaf (20..30) wins, outer (10..50) deferred.
        assert!(deferred[0]);
        assert!(!deferred[1]);
        // MachineApplicable outer (60..90) beats MaybeIncorrect inner (70..80).
        assert!(!deferred[2]);
        assert!(deferred[3]);
    }

    #[test]
    fn reindent_multiline_expr_dedents_code_without_touching_multiline_strings() {
        let ed = RustEdition::Edition2024;
        // Classic `bool-ok-or` extracted multi-line call (moved from 8-space indent to 4-space indent).
        let expr = "out_of_range(\n            key,\n            display(*range.start()),\n            display(value),\n        )";
        let got = reindent_multiline_expr(expr, "        ", "    ", ed);
        assert_eq!(
            got,
            "out_of_range(\n        key,\n        display(*range.start()),\n        display(value),\n    )"
        );

        // Multi-line regular string and raw string literals MUST remain untouched byte-for-byte!
        let with_raw = "make_err(\n            key,\n            r#\"\n        keep raw indent\n            nested raw line\n    \"#,\n            \"regular\n        multiline string\",\n        )";
        let got_raw = reindent_multiline_expr(with_raw, "        ", "    ", ed);
        assert_eq!(
            got_raw,
            "make_err(\n        key,\n        r#\"\n        keep raw indent\n            nested raw line\n    \"#,\n        \"regular\n        multiline string\",\n    )"
        );
        assert!(
            parse_snippet(&got_raw, FragmentEntryPoint::Expr, ed).is_ok(),
            "reindented expr must parse cleanly: {got_raw}"
        );

        // Blank lines stay blank (no trailing spaces) and CRLF endings are preserved.
        let crlf_blank = "foo(\r\n            a,\r\n\r\n            // keep comment\r\n            b,\r\n        )";
        let got_crlf = reindent_multiline_expr(crlf_blank, "        ", "    ", ed);
        assert_eq!(
            got_crlf,
            "foo(\r\n        a,\r\n\r\n        // keep comment\r\n        b,\r\n    )"
        );
    }

    #[test]
    fn reindent_multiline_block_preserves_raw_string_indentation() {
        let ed = RustEdition::Edition2024;
        let raw = "\n        val,\n        Err(msg) if msg == r#\"\n    raw_line_1\n        raw_line_2\n\"#,\n    ";
        let got = reindent_multiline_block(raw, "        ", ed);
        assert_eq!(
            got,
            "        val,\n        Err(msg) if msg == r#\"\n    raw_line_1\n        raw_line_2\n\"#,"
        );

        // Tab-indented multi-line macro block MUST strip shared tab prefix instead of doubling tabs/spaces,
        // while preserving relative nested tab indentation and raw-string contents byte-for-byte.
        let tab_raw =
            "\n\t\tval,\n\t\tErr(Inner {\n\t\t\tmsg: r#\"\n\tkeep_raw_tab\n\"#,\n\t\t}),\n\t";
        let got_tab = reindent_multiline_block(tab_raw, "\t\t", ed);
        assert_eq!(
            got_tab,
            "\t\tval,\n\t\tErr(Inner {\n\t\t\tmsg: r#\"\n\tkeep_raw_tab\n\"#,\n\t\t}),"
        );
    }

    #[test]
    fn format_let_else_reindents_multiline_diverge_block() {
        let ed = RustEdition::Edition2024;
        let pat = parse_snippet("Some(val)", FragmentEntryPoint::Pattern, ed).unwrap();
        let scrut = parse_snippet("opt", FragmentEntryPoint::Expr, ed).unwrap();
        let div_blk = parse_snippet(
            "{\n            log_missing();\n            return None;\n        }",
            FragmentEntryPoint::Expr,
            ed,
        )
        .unwrap();
        let rendered = format_let_else(&pat, &scrut, &div_blk, "    ", "    ", "        ", ed);
        assert_eq!(
            rendered,
            "let Some(val) = opt else {\n        log_missing();\n        return None;\n    };"
        );
    }
}
