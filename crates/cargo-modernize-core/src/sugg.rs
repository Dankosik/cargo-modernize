//! Compact, lossless replacement formatting and safety-validation SDK (`sugg`) for Rust rules.
//!
//! Explicit, composable helpers for generating and validating syntax-safe replacements:
//! - Precedence-aware receiver parenthesization (`recv`, including float literals ending in `.`).
//! - `NaN`-safe boolean negation (`negate_recv` — never flips `<`/`>`/`<=`/`>=`).
//! - Environment- and scope-aware `core::`/`std::` path qualification delegates (`qualify`, `qualify_root_mod`).
//! - RFC 3137-safe `let ... else` formatting (`format_let_else`).
//! - Bounded 2-step post-validation (`parse_and_validate_replacement_step1` and `validate_macro_splice`).
//! - `O(N log N)` nested span disambiguation (`compute_rustfix_deferred_indices` for `rustfix`-compatible Cargo JSON).

use crate::rule::Applicability;
use crate::rules::RuleCtx;
use crate::scope::{PreludeMode, RootCrateQualifyCtx};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, RustEdition, SyntaxKind, SyntaxNode, ast, ast_utils,
    is_comment_token_kind, is_noise_kind, parse_snippet, strip_plain_parens,
};
use std::collections::BTreeMap;
use std::ops::Range;

const MAX_MACRO_SPLICE_BYTES: usize = 64 * 1024;

/// Kind of syntactic fragment expected when post-validating a rendered replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplacementKind {
    Expr,
    Stmts,
    Path,
    Attr,
    RawTokens,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReindentMode {
    Expr,
    MacroBlock,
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
    push_reindented_ws_tokens(
        &lexed,
        0,
        source_indent,
        target_indent,
        ReindentMode::Expr,
        &mut out,
    );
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

    push_reindented_ws_tokens(
        &lexed,
        start_idx,
        strip_prefix,
        target_indent,
        ReindentMode::MacroBlock,
        &mut out,
    );
    out.trim_end_matches([' ', '\t']).to_string()
}

fn push_reindented_ws_tokens(
    lexed: &LexedBuffer<'_>,
    start_idx: usize,
    source_indent: &str,
    target_indent: &str,
    mode: ReindentMode,
    out: &mut String,
) {
    for idx in start_idx..lexed.len() {
        let text = lexed.text(idx);
        if lexed.kind(idx) != SyntaxKind::WHITESPACE || !text.contains('\n') {
            out.push_str(text);
            continue;
        }
        let mut segs = text.split('\n');
        if let Some(first) = segs.next() {
            match mode {
                ReindentMode::MacroBlock => {
                    if first.ends_with('\r') {
                        out.push('\r');
                    }
                }
                ReindentMode::Expr => out.push_str(first),
            }
        }
        let mut rest = segs.peekable();
        while let Some(seg) = rest.next() {
            out.push('\n');
            if rest.peek().is_some() {
                if seg.ends_with('\r') {
                    out.push('\r');
                }
            } else if idx + 1 < lexed.len() {
                let stripped = strip_indent_prefix(seg, source_indent);
                out.push_str(target_indent);
                out.push_str(stripped);
            } else if mode == ReindentMode::Expr && seg.ends_with('\r') {
                out.push('\r');
            }
        }
    }
}

fn leading_indent(s: &str) -> &str {
    let n = s.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
    &s[..n]
}

fn common_ws_prefix<'a>(a: &'a str, b: &str) -> &'a str {
    let matched: usize = a
        .chars()
        .zip(b.chars())
        .take_while(|(x, y)| x == y)
        .map(|(ch, _)| ch.len_utf8())
        .sum();
    a.get(..matched).unwrap_or("")
}

fn strip_indent_prefix<'a>(line_ws: &'a str, source_indent: &str) -> &'a str {
    if let Some(rest) = line_ws.strip_prefix(source_indent) {
        return rest;
    }
    let matched: usize = line_ws
        .chars()
        .zip(source_indent.chars())
        .take_while(|(a, b)| a == b)
        .map(|(ch, _)| ch.len_utf8())
        .sum();
    line_ws.get(matched..).unwrap_or("")
}

fn wrap_parens_safely(trimmed: &str) -> String {
    wrap_parens_safely_in_edition(trimmed, RustEdition::Edition2024)
}

fn wrap_parens_safely_in_edition(trimmed: &str, edition: RustEdition) -> String {
    if ends_with_line_comment_in_edition(trimmed, edition) {
        format!("({trimmed}\n)")
    } else {
        format!("({trimmed})")
    }
}

/// Returns `true` when `s` ends with an unterminated Rust `//` line comment (ignoring `//` inside
/// string literals or block comments).
pub(crate) fn ends_with_line_comment(s: &str) -> bool {
    ends_with_line_comment_in_edition(s, RustEdition::Edition2024)
}

fn ends_with_line_comment_in_edition(s: &str, edition: RustEdition) -> bool {
    if !s.contains("//") {
        return false;
    }
    let lexed = LexedBuffer::new(s, edition);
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

fn negate_stripped(stripped: &SyntaxNode) -> String {
    if stripped.kind() == SyntaxKind::LITERAL {
        if stripped.text() == "true" {
            return "false".to_string();
        }
        if stripped.text() == "false" {
            return "true".to_string();
        }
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
    let stripped = strip_plain_parens(expr);
    if stripped.kind() == SyntaxKind::PREFIX_EXPR
        && stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
        && let Some(inner) = stripped.last_child()
    {
        return recv(&inner);
    }
    let neg = negate_stripped(&stripped);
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
    let Some(first_end) = usize::from(first_stmt.text_range().end()).checked_sub(body_start) else {
        return body_text;
    };
    let Some(rest_raw) = body_text.get(first_end..) else {
        return body_text;
    };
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

/// Like [`qualify_root_mod`], preferring `core_mod` on Edition 2018+ (where `core` is always in
/// the extern prelude) and falling back to `std_mod` on Edition 2015 in `std` crates.
pub(crate) fn qualify_core_prefer(
    ctx: &RuleCtx<'_>,
    at: &SyntaxNode,
    core_mod: &str,
    std_mod: &str,
) -> Option<String> {
    let nctx = ctx.node_ctx(at);
    let qctx = RootCrateQualifyCtx {
        anchor: ctx.scope_anchor_for(at),
        fragment_node: ctx.coord.fragment_node_for(at),
        intermediate_hosts: ctx.coord.intermediate_hosts(),
        file_scope: ctx.file_scope(),
        effective_env_tier: &nctx.effective_env_tier,
        prelude_mode: PreludeMode::from_no_implicit_prelude(nctx.no_implicit_prelude),
        file_ctx: ctx.file_ctx,
        parent_loader: ctx.parent_loader,
    };
    crate::scope::qualify_core_prefer(&qctx, core_mod, std_mod)
}

/// Safely qualifies a root crate module path (`core::ffi` vs `std::ffi`), delegating to [`crate::scope`].
pub(crate) fn qualify_root_mod(
    ctx: &RuleCtx<'_>,
    at: &SyntaxNode,
    core_mod: &str,
    std_mod: &str,
) -> Option<String> {
    let nctx = ctx.node_ctx(at);
    let qctx = RootCrateQualifyCtx {
        anchor: ctx.scope_anchor_for(at),
        fragment_node: ctx.coord.fragment_node_for(at),
        intermediate_hosts: ctx.coord.intermediate_hosts(),
        file_scope: ctx.file_scope(),
        effective_env_tier: &nctx.effective_env_tier,
        prelude_mode: PreludeMode::from_no_implicit_prelude(nctx.no_implicit_prelude),
        file_ctx: ctx.file_ctx,
        parent_loader: ctx.parent_loader,
    };
    crate::scope::qualify_root_mod(&qctx, core_mod, std_mod)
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
        wrap_parens_safely_in_edition(&scrut_reindented, edition)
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
    node.kind() == SyntaxKind::BLOCK_EXPR
        && !crate::syntax_adapter::block_expr_has_modifier_or_label(node)
        && !node.children().any(|c| c.kind() == SyntaxKind::ATTR)
}

fn is_comma_optional_block_expr(node: &SyntaxNode) -> bool {
    match node.kind() {
        SyntaxKind::IF_EXPR
        | SyntaxKind::MATCH_EXPR
        | SyntaxKind::LOOP_EXPR
        | SyntaxKind::WHILE_EXPR
        | SyntaxKind::FOR_EXPR => true,
        SyntaxKind::BLOCK_EXPR => !node
            .children_with_tokens()
            .any(|el| matches!(el.kind(), SyntaxKind::ASYNC_KW | SyntaxKind::GEN_KW)),
        _ => false,
    }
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

/// Parsed root expression metadata returned by step-1 replacement syntax validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidatedExpr {
    pub(crate) kind: SyntaxKind,
    pub(crate) is_plain_block: bool,
    pub(crate) is_comma_optional_block: bool,
}

/// Outcome of step-1 replacement syntax validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidatedReplacement {
    /// Parsed root expression metadata when `kind == ReplacementKind::Expr`.
    pub(crate) expr: Option<ValidatedExpr>,
}

/// Step-1 replacement syntax validation: parses `replacement` as `kind` under `edition` with zero
/// syntax errors, returning root expression metadata for `ReplacementKind::Expr` so callers can
/// enforce parent-slot legality before splicing into any enclosing macro.
pub(crate) fn parse_and_validate_replacement_step1(
    replacement: &str,
    edition: RustEdition,
    kind: ReplacementKind,
) -> Option<ValidatedReplacement> {
    if replacement.trim().is_empty() && kind != ReplacementKind::RawTokens {
        return None;
    }
    let expr = match kind {
        ReplacementKind::Expr => {
            let root = parse_snippet(replacement, FragmentEntryPoint::Expr, edition).ok()?;
            Some(ValidatedExpr {
                kind: root.kind(),
                is_plain_block: is_plain_block_expr(&root),
                is_comma_optional_block: is_comma_optional_block_expr(&root),
            })
        }
        ReplacementKind::Stmts => {
            parse_snippet(replacement, FragmentEntryPoint::MacroStmts, edition).ok()?;
            None
        }
        ReplacementKind::Path => {
            let wrapped = format!("use {replacement};");
            parse_snippet(&wrapped, FragmentEntryPoint::MacroItems, edition).ok()?;
            None
        }
        ReplacementKind::Attr => {
            let wrapped = format!("{replacement}\nfn __modernize_attr_check() {{}}");
            parse_snippet(&wrapped, FragmentEntryPoint::MacroItems, edition).ok()?;
            None
        }
        ReplacementKind::RawTokens => None,
    };
    Some(ValidatedReplacement { expr })
}

/// Step-2 replacement syntax validation: when the edit sits inside `enclosing_macro_range`, bounds
/// the splice size to `MAX_MACRO_SPLICE_BYTES`, splices `replacement` into the enclosing
/// `MACRO_CALL` source slice, and verifies the whole `MACRO_CALL` still parses cleanly.
pub(crate) fn validate_macro_splice(
    raw_file: &str,
    disk_range: Range<usize>,
    replacement: &str,
    edition: RustEdition,
    enclosing_macro_range: Option<Range<usize>>,
) -> bool {
    let Some(mac_range) = enclosing_macro_range else {
        return true;
    };
    if !(mac_range.start <= disk_range.start && disk_range.end <= mac_range.end) {
        return true;
    }
    let Some(mac_src) = raw_file.get(mac_range.clone()) else {
        return true;
    };
    let replaced_len = disk_range.end.saturating_sub(disk_range.start);
    let spliced_len = mac_src
        .len()
        .saturating_sub(replaced_len)
        .saturating_add(replacement.len());
    if mac_src.len() > MAX_MACRO_SPLICE_BYTES || spliced_len > MAX_MACRO_SPLICE_BYTES {
        return false;
    }
    let rel_start = disk_range.start - mac_range.start;
    let rel_end = disk_range.end - mac_range.start;
    let (Some(prefix), Some(suffix)) = (mac_src.get(..rel_start), mac_src.get(rel_end..)) else {
        return false;
    };
    let mut spliced = String::with_capacity(spliced_len);
    spliced.push_str(prefix);
    spliced.push_str(replacement);
    spliced.push_str(suffix);
    parse_snippet(&spliced, FragmentEntryPoint::Expr, edition).is_ok()
        || parse_snippet(&spliced, FragmentEntryPoint::MacroItems, edition).is_ok()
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

fn overlaps_accepted_interval(accepted: &BTreeMap<usize, usize>, range: &Range<usize>) -> bool {
    if range.start == range.end {
        return accepted
            .range(..range.start)
            .next_back()
            .is_some_and(|(_, &prev_end)| range.start < prev_end);
    }
    if range.start > range.end {
        return accepted
            .range(..range.end)
            .next_back()
            .is_some_and(|(_, &prev_end)| range.start < prev_end);
    }
    if accepted
        .range(..range.start)
        .next_back()
        .is_some_and(|(_, &prev_end)| range.start < prev_end)
    {
        return true;
    }
    for (&s, &e) in accepted.range(range.start..range.end) {
        if s > range.start || range.start < e {
            return true;
        }
    }
    false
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

    let mut accepted: BTreeMap<usize, usize> = BTreeMap::new();
    let mut current_rel_path: Option<&str> = None;
    for pos in order {
        let cand = &slots[pos];
        if current_rel_path != Some(cand.rel_path.as_str()) {
            accepted.clear();
            current_rel_path = Some(cand.rel_path.as_str());
        }
        if overlaps_accepted_interval(&accepted, &cand.byte_range) {
            deferred[pos] = true;
        } else if cand.byte_range.start <= cand.byte_range.end {
            accepted
                .entry(cand.byte_range.start)
                .and_modify(|end| {
                    if cand.byte_range.end > *end {
                        *end = cand.byte_range.end;
                    }
                })
                .or_insert(cand.byte_range.end);
        }
    }
    deferred
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn quadratic_rustfix_deferred_oracle(slots: &[SpanSuggestionSlot]) -> Vec<bool> {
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

    #[test]
    fn recv_parenthesizes_precedence_and_trailing_dot_float() {
        let ed = RustEdition::Edition2024;
        let simple = parse_snippet("foo.bar()", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(recv(&simple), "foo.bar()");

        let parens = parse_snippet("(foo)", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(recv(&parens), "foo");

        let bin = parse_snippet("a + b", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(recv(&bin), "(a + b)");

        let cast = parse_snippet("x as u64", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(recv(&cast), "(x as u64)");

        let float_dot = parse_snippet("1.", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(recv(&float_dot), "(1.)");

        let rec =
            parse_snippet("(MyStruct { a: 1 })", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(recv(&rec), "(MyStruct { a: 1 })");
    }

    #[test]
    fn format_let_else_handles_unsafe_block_existing_parens_and_utf8_splice() {
        let ed = RustEdition::Edition2024;
        let pat = parse_snippet("Some(x)", FragmentEntryPoint::Pattern, ed).expect("parse pat");
        let scrut_paren = parse_snippet("(if flag { a } else { b })", FragmentEntryPoint::Expr, ed)
            .expect("parse scrut");
        let div_unsafe = parse_snippet(
            "unsafe { core::hint::unreachable_unchecked() }",
            FragmentEntryPoint::Expr,
            ed,
        )
        .expect("parse div");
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

        let utf8_src = "assert!(matches!(\"🦀\", _))";
        let crab_pos = utf8_src.find('🦀').expect("find crab");
        assert!(!validate_macro_splice(
            utf8_src,
            (crab_pos + 1)..(crab_pos + 2),
            "x",
            ed,
            Some(0..utf8_src.len()),
        ));
    }

    #[test]
    fn negate_fixes_nan_comparison_bug() {
        let ed = RustEdition::Edition2024;
        let bang = parse_snippet("!flag", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(negate_recv(&bang), "flag");
        let bang_bin = parse_snippet("!(a + b)", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(negate_recv(&bang_bin), "(a + b)");

        let eq = parse_snippet("a == b", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(negate_stripped(&strip_plain_parens(&eq)), "a != b");
        assert_eq!(negate_recv(&eq), "(a != b)");

        let lt = parse_snippet("x < 1.0", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(negate_stripped(&strip_plain_parens(&lt)), "!(x < 1.0)");
        let gte = parse_snippet("x >= y", FragmentEntryPoint::Expr, ed).expect("parse");
        assert_eq!(negate_stripped(&strip_plain_parens(&gte)), "!(x >= y)");
    }

    #[test]
    fn block_without_first_stmt_handles_out_of_range_stmt_without_panic() {
        let parsed = crate::syntax_adapter::parse_source_file(
            "fn f() { let early = 1; { let inner = 2; inner } }",
            RustEdition::Edition2024,
        );
        let lets: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::LET_STMT)
            .collect();
        let blocks: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::BLOCK_EXPR)
            .collect();
        let early_stmt = &lets[0];
        let inner_block = &blocks[1];
        assert!(early_stmt.text_range().end() < inner_block.text_range().start());
        assert_eq!(
            block_without_first_stmt(inner_block, early_stmt),
            inner_block.text().to_string()
        );
    }

    #[test]
    fn negate_recv_and_wrap_parens_safely_handle_trailing_line_comments() {
        assert!(!ends_with_line_comment("plain_expr + 1"));
        assert!(!ends_with_line_comment_in_edition(
            r#"c"https://example.com""#,
            RustEdition::Edition2021
        ));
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
            let expr = parse_snippet(src, FragmentEntryPoint::Expr, ed).expect("parse");
            let rendered = negate_recv(&expr);
            let call = format!("{rendered}.ok_or(err)");
            assert!(
                parse_snippet(&call, FragmentEntryPoint::Expr, ed).is_ok(),
                "negate_recv({src:?}) produced unparseable receiver: {call:?}"
            );
        }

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
    fn validate_replacement_reparse_catches_broken_and_oversized_macro_splice() {
        let src = "assert!(matches!(x, Some(_)))";
        let ed = RustEdition::Edition2024;
        assert_eq!(
            parse_and_validate_replacement_step1(
                "std::assert_matches!(x, Some(_))",
                ed,
                ReplacementKind::Expr,
            ),
            Some(ValidatedReplacement {
                expr: Some(ValidatedExpr {
                    kind: SyntaxKind::MACRO_EXPR,
                    is_plain_block: false,
                    is_comma_optional_block: false,
                }),
            })
        );
        assert!(validate_macro_splice(
            src,
            0..src.len(),
            "std::assert_matches!(x, Some(_))",
            ed,
            Some(0..src.len()),
        ));
        assert!(
            parse_and_validate_replacement_step1(
                "std::assert_matches!(x, Some(_",
                ed,
                ReplacementKind::Expr,
            )
            .is_none()
        );

        assert_eq!(
            parse_and_validate_replacement_step1("{ 1 }", ed, ReplacementKind::Expr),
            Some(ValidatedReplacement {
                expr: Some(ValidatedExpr {
                    kind: SyntaxKind::BLOCK_EXPR,
                    is_plain_block: true,
                    is_comma_optional_block: true,
                }),
            })
        );
        for (modified_block, comma_optional) in [
            ("unsafe { 1 }", true),
            ("const { 1 }", true),
            ("async { 1 }", false),
            ("gen { yield 1 }", false),
            ("'lbl: { 1 }", true),
            ("#[allow(unused)] { 1 }", true),
        ] {
            assert_eq!(
                parse_and_validate_replacement_step1(modified_block, ed, ReplacementKind::Expr),
                Some(ValidatedReplacement {
                    expr: Some(ValidatedExpr {
                        kind: SyntaxKind::BLOCK_EXPR,
                        is_plain_block: false,
                        is_comma_optional_block: comma_optional,
                    }),
                }),
                "modified block `{modified_block}` validation mismatch"
            );
        }

        let mut huge_macro = String::from("vec![");
        huge_macro.push_str(&"0, ".repeat((MAX_MACRO_SPLICE_BYTES / 3) + 64));
        huge_macro.push_str("1]");
        assert!(huge_macro.len() > MAX_MACRO_SPLICE_BYTES);
        let target_start = huge_macro.len() - 2;
        assert!(!validate_macro_splice(
            &huge_macro,
            target_start..(target_start + 1),
            "2",
            ed,
            Some(0..huge_macro.len()),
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
        assert_eq!(deferred, quadratic_rustfix_deferred_oracle(&slots));
        assert!(deferred[0]);
        assert!(!deferred[1]);
        assert!(!deferred[2]);
        assert!(deferred[3]);
    }

    #[test]
    fn compute_rustfix_deferred_indices_matches_oracle_on_zero_len_and_boundary_cases() {
        let slots = vec![
            SpanSuggestionSlot {
                index: 0,
                rel_path: "a.rs".to_string(),
                byte_range: 10..10,
                applicability: Applicability::MachineApplicable,
            },
            SpanSuggestionSlot {
                index: 1,
                rel_path: "a.rs".to_string(),
                byte_range: 10..10,
                applicability: Applicability::MachineApplicable,
            },
            SpanSuggestionSlot {
                index: 2,
                rel_path: "a.rs".to_string(),
                byte_range: 10..20,
                applicability: Applicability::MachineApplicable,
            },
            SpanSuggestionSlot {
                index: 3,
                rel_path: "a.rs".to_string(),
                byte_range: 15..15,
                applicability: Applicability::MaybeIncorrect,
            },
            SpanSuggestionSlot {
                index: 4,
                rel_path: "a.rs".to_string(),
                byte_range: 20..20,
                applicability: Applicability::MaybeIncorrect,
            },
            SpanSuggestionSlot {
                index: 5,
                rel_path: "a.rs".to_string(),
                byte_range: 20..30,
                applicability: Applicability::MaybeIncorrect,
            },
            SpanSuggestionSlot {
                index: 6,
                rel_path: "a.rs".to_string(),
                byte_range: 5..15,
                applicability: Applicability::MaybeIncorrect,
            },
            SpanSuggestionSlot {
                index: 7,
                rel_path: "b.rs".to_string(),
                byte_range: 15..15,
                applicability: Applicability::MachineApplicable,
            },
            SpanSuggestionSlot {
                index: 8,
                rel_path: "b.rs".to_string(),
                byte_range: 10..20,
                applicability: Applicability::MachineApplicable,
            },
        ];
        assert_eq!(
            compute_rustfix_deferred_indices(&slots),
            quadratic_rustfix_deferred_oracle(&slots)
        );
    }

    proptest! {
        #[test]
        fn compute_rustfix_deferred_indices_matches_quadratic_oracle_proptest(
            raw in prop::collection::vec((0usize..3, 0usize..40, 0usize..15, 0u8..4), 0..48)
        ) {
            let slots: Vec<SpanSuggestionSlot> = raw
                .into_iter()
                .enumerate()
                .map(|(index, (file_idx, start, len, app_idx))| {
                    let applicability = match app_idx {
                        0 => Applicability::MachineApplicable,
                        1 => Applicability::MaybeIncorrect,
                        2 => Applicability::HasPlaceholders,
                        _ => Applicability::Unspecified,
                    };
                    SpanSuggestionSlot {
                        index,
                        rel_path: format!("f{file_idx}.rs"),
                        byte_range: start..(start + len),
                        applicability,
                    }
                })
                .collect();
            prop_assert_eq!(
                compute_rustfix_deferred_indices(&slots),
                quadratic_rustfix_deferred_oracle(&slots)
            );
        }
    }

    #[test]
    fn compute_rustfix_deferred_indices_scales_linearithmically() {
        let slots: Vec<SpanSuggestionSlot> = (0..20_000usize)
            .map(|i| SpanSuggestionSlot {
                index: i,
                rel_path: "src/big.rs".to_string(),
                byte_range: (i * 10)..(i * 10 + 5),
                applicability: Applicability::MachineApplicable,
            })
            .collect();
        let deferred = compute_rustfix_deferred_indices(&slots);
        assert_eq!(deferred.len(), 20_000);
        assert!(deferred.into_iter().all(|d| !d));
    }

    #[test]
    fn reindent_multiline_expr_dedents_code_without_touching_multiline_strings() {
        let ed = RustEdition::Edition2024;
        let expr = "out_of_range(\n            key,\n            display(*range.start()),\n            display(value),\n        )";
        let got = reindent_multiline_expr(expr, "        ", "    ", ed);
        assert_eq!(
            got,
            "out_of_range(\n        key,\n        display(*range.start()),\n        display(value),\n    )"
        );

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
        let pat = parse_snippet("Some(val)", FragmentEntryPoint::Pattern, ed).expect("parse pat");
        let scrut = parse_snippet("opt", FragmentEntryPoint::Expr, ed).expect("parse scrut");
        let div_blk = parse_snippet(
            "{\n            log_missing();\n            return None;\n        }",
            FragmentEntryPoint::Expr,
            ed,
        )
        .expect("parse div");
        let rendered = format_let_else(&pat, &scrut, &div_blk, "    ", "    ", "        ", ed);
        assert_eq!(
            rendered,
            "let Some(val) = opt else {\n        log_missing();\n        return None;\n    };"
        );
    }

    #[test]
    fn strip_indent_prefix_and_common_ws_prefix_respect_multibyte_utf8_boundaries() {
        assert_eq!(strip_indent_prefix("\u{200E}x", "\u{200F}"), "\u{200E}x");
        assert_eq!(
            strip_indent_prefix("\u{0085}\u{200E}x", "\u{0085}\u{200F}"),
            "\u{200E}x"
        );
        assert_eq!(common_ws_prefix("\u{200E}", "\u{200F}"), "");
        assert_eq!(
            common_ws_prefix("\u{0085}\u{200E}", "\u{0085}\u{200F}"),
            "\u{0085}"
        );

        let reindented = reindent_multiline_expr(
            "foo(\n\u{200E}a,\n\u{200F}b,\n\u{200F})",
            "\u{200F}",
            "    ",
            RustEdition::Edition2024,
        );
        assert_eq!(reindented, "foo(\n    \u{200E}a,\n    b,\n    )");
    }
}
