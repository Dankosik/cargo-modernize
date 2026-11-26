//! Linear-budget macro & attribute `TOKEN_TREE` fragment extractor.
//!
//! Invariants:
//! - Skips `MACRO_RULES` and `MACRO_DEF` completely (counting `skipped_macro_defs`).
//! - Determines `TOKEN_TREE` interior strictly from opening/closing delimiter tokens (never `start + 1 .. end - 1`).
//! - Lexes each outer `TOKEN_TREE` interior **once** via `LexedBuffer::new(inner_src, edition)`.
//! - Selects `FragmentEntryPoint` in O(1) by first non-trivia token lookahead and checks `Output`
//!   before `SyntaxTreeBuilder` (zero `catch_unwind`).
//! - Enforces `MAX_FRAGMENT_DEPTH = 16`, linear budget `8 * tokens + 256` (`budget_skipped_macros`),
//!   and `(disk_start, disk_end)` span deduplication.

use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, MAX_AST_DEPTH, RustEdition, SyntaxKind, SyntaxNode,
    WalkEvent, ast, strip_raw_ident,
};
use rustc_hash::FxHashSet;
use std::collections::BTreeSet;
use std::ops::Range;

/// Maximum bracket nesting depth explored inside macro/attribute `TOKEN_TREE`s.
pub(crate) const MAX_FRAGMENT_DEPTH: usize = 16;

/// Allowlist of standard library (`std`/`core`/`alloc`) pure-expression macros where parsed
/// expression arguments keep normal Rust expression evaluation semantics (never `dbg!` and never
/// third-party macros).
pub(crate) fn is_allowlisted_pure_macro(macro_path: &str) -> bool {
    let norm = macro_path
        .strip_prefix("::")
        .unwrap_or(macro_path)
        .split("::")
        .map(strip_raw_ident)
        .collect::<Vec<_>>();
    let Some(&leaf) = norm.last() else {
        return false;
    };
    let is_core_or_std_macro = matches!(
        leaf,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "format_args"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "panic"
            | "unreachable"
            | "todo"
            | "unimplemented"
            | "matches"
    );
    if is_core_or_std_macro {
        return matches!(
            norm.as_slice(),
            [_] | ["std" | "core", _] | ["std" | "core", "prelude", _, _]
        );
    }
    if matches!(leaf, "format" | "vec") {
        return matches!(
            norm.as_slice(),
            [_] | ["std" | "alloc", _] | ["std" | "alloc", "prelude", _, _]
        );
    }
    false
}

/// Allowlist of pure-expression and logging macros guaranteed not to hide escaping control flow
/// (`return`, `break`, `continue`, `?`, `.await`).
pub(crate) fn is_allowlisted_control_flow_macro(macro_path: &str) -> bool {
    if is_allowlisted_pure_macro(macro_path) {
        return true;
    }
    let norm = macro_path
        .strip_prefix("::")
        .unwrap_or(macro_path)
        .split("::")
        .map(strip_raw_ident)
        .collect::<Vec<_>>();
    matches!(
        norm.as_slice(),
        ["dbg"]
            | ["std", "dbg"]
            | ["std", "prelude", _, "dbg"]
            | ["trace" | "debug" | "info" | "warn" | "error"]
            | [
                "tracing" | "log",
                "trace" | "debug" | "info" | "warn" | "error"
            ]
    )
}

#[derive(Debug, Clone)]
pub(crate) enum FragmentSourceKind {
    MacroArg {
        macro_name: String,
        allowlisted_pure_macro: bool,
    },
    AttrArg {
        attr_name: String,
    },
}

/// Successfully parsed AST fragment inside a macro or attribute `TOKEN_TREE`.
#[derive(Debug, Clone)]
pub(crate) struct ExtractedFragment {
    pub root: SyntaxNode,
    /// Offset in `body` (0-based after BOM strip) of byte `0` of `root`.
    pub body_offset: usize,
    /// Enclosing AST node in the parent syntax tree (`MACRO_CALL` or `ATTR`) for scope/`cfg`/`const` queries.
    pub host_node: SyntaxNode,
    pub source_kind: FragmentSourceKind,
    /// Const-context hint inherited from intermediate parent fragments (e.g. `const fn` inside `proptest!`).
    pub inherited_in_const: Option<bool>,
    /// `#[expect(clippy::...)]` lints inherited from intermediate parent fragments.
    pub inherited_clippy_expects: BTreeSet<String>,
    /// `#[expect(rustdoc::...)]` inherited from intermediate parent fragments.
    pub inherited_rustdoc_expect: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FragmentStats {
    pub skipped_macro_defs: usize,
    pub budget_skipped_macros: usize,
    pub macro_calls_seen: usize,
    pub macro_fragments_parsed: usize,
    pub attr_fragments_parsed: usize,
    /// Count of `MACRO_CALL` invocations whose `TOKEN_TREE` interior had at least one unexplained token.
    pub macros_with_unparsed_tokens: usize,
}

/// Extracts AST fragments from all `MACRO_CALL` and `ATTR` nodes in `tree_root` (`body` is the
/// exact source string from which `tree_root` was parsed, at `tree_body_base` inside the file's `body`).
pub(crate) fn extract_fragments_from_tree(
    tree_root: &SyntaxNode,
    tree_src: &str,
    tree_body_base: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
) -> Vec<ExtractedFragment> {
    let mut out = Vec::new();
    let mut preorder = tree_root.preorder();
    let mut depth = 0usize;

    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(node) => {
                if depth > MAX_AST_DEPTH {
                    preorder.skip_subtree();
                    continue;
                }
                match node.kind() {
                    SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF => {
                        stats.skipped_macro_defs += 1;
                        preorder.skip_subtree();
                        continue;
                    }
                    SyntaxKind::MACRO_CALL => {
                        stats.macro_calls_seen += 1;
                        extract_from_macro_call(
                            &node,
                            tree_src,
                            tree_body_base,
                            edition,
                            seen_spans,
                            stats,
                            &mut out,
                        );
                        // Skip descending into raw `TOKEN_TREE` tokens of `node`; nested macros inside
                        // parsed fragments will be scanned when `engine` scans `out`!
                        preorder.skip_subtree();
                        continue;
                    }
                    SyntaxKind::ATTR => {
                        extract_from_attr(
                            &node,
                            tree_src,
                            tree_body_base,
                            edition,
                            seen_spans,
                            stats,
                            &mut out,
                        );
                        preorder.skip_subtree();
                        continue;
                    }
                    _ => {}
                }
                depth += 1;
            }
            WalkEvent::Leave(_) => {
                depth = depth.saturating_sub(1);
            }
        }
    }

    out
}

/// Real inner byte range of a `TOKEN_TREE` strictly between its opening and closing delimiter tokens.
pub(crate) fn token_tree_inner_range(tt: &SyntaxNode) -> Option<Range<usize>> {
    let first = tt.first_token()?;
    let last = tt.last_token()?;
    let matching_delim = matches!(
        (first.kind(), last.kind()),
        (SyntaxKind::L_PAREN, SyntaxKind::R_PAREN)
            | (SyntaxKind::L_BRACK, SyntaxKind::R_BRACK)
            | (SyntaxKind::L_CURLY, SyntaxKind::R_CURLY)
    );
    if !matching_delim {
        return None;
    }
    let start = usize::from(first.text_range().end());
    let end = usize::from(last.text_range().start());
    (start <= end).then_some(start..end)
}

fn extract_from_macro_call(
    macro_call: &SyntaxNode,
    tree_src: &str,
    tree_body_base: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    out: &mut Vec<ExtractedFragment>,
) {
    let Some(tt) = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
    else {
        return;
    };
    let Some(inner_range) = token_tree_inner_range(&tt) else {
        return;
    };
    let Some(inner_src) = tree_src.get(inner_range.clone()) else {
        return;
    };
    if inner_src.trim().is_empty() {
        return;
    }

    let macro_name = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)
        .map(|p| {
            p.descendants_with_tokens()
                .filter_map(|e| e.into_token())
                .filter(|t| !t.kind().is_trivia())
                .map(|t| strip_raw_ident(t.text()).to_string())
                .collect::<String>()
        })
        .unwrap_or_default();

    // Skip macros whose arguments are paths, opaque strings, or inline assembly rather than Rust expressions.
    let leaf = macro_name.rsplit("::").next().unwrap_or(&macro_name);
    if matches!(
        leaf,
        "stringify"
            | "asm"
            | "global_asm"
            | "naked_asm"
            | "include_str"
            | "include_bytes"
            | "env"
            | "option_env"
            | "llvm_asm"
    ) {
        return;
    }

    let lexed = LexedBuffer::new(inner_src, edition);
    if lexed.is_empty() {
        return;
    }

    let mut covered_tok = vec![false; lexed.len()];

    let allowlisted = is_allowlisted_pure_macro(&macro_name);
    let source_kind = FragmentSourceKind::MacroArg {
        macro_name,
        allowlisted_pure_macro: allowlisted,
    };

    let matching_close = build_matching_close_table(&lexed);
    let max_budget = 8usize.saturating_mul(lexed.len()).saturating_add(256);
    let mut budget_used = 0usize;
    let mut budget_exceeded = false;

    let mut parsed_tok = vec![false; lexed.len()];
    let inner_body_base = tree_body_base + inner_range.start;

    let mut ctx = ExtractCtx {
        lexed: &lexed,
        matching_close: &matching_close,
        inner_body_base,
        host_node: macro_call,
        source_kind: &source_kind,
        max_budget,
        budget_used: &mut budget_used,
        budget_exceeded: &mut budget_exceeded,
        seen_spans,
        parsed_tok: &mut parsed_tok,
        covered_tok: &mut covered_tok,
        is_attr_mode: false,
        out,
    };

    let before_count = ctx.out.len();
    extract_range_recursive(&mut ctx, 0..lexed.len(), 0);
    let added = ctx.out.len() - before_count;
    stats.macro_fragments_parsed += added;

    if budget_exceeded {
        stats.budget_skipped_macros += 1;
    }

    let has_unexplained_token = (0..lexed.len()).any(|i| {
        if parsed_tok[i] || covered_tok[i] {
            return false;
        }
        let kind = lexed.kind(i);
        // `LexedStr` lexes `=>` as adjacent `EQ` + `R_ANGLE`; ignore the `>` half of `=>`.
        if kind == SyntaxKind::R_ANGLE
            && i > 0
            && lexed.kind(i - 1) == SyntaxKind::EQ
            && lexed.text_range(i - 1).end == lexed.text_range(i).start
        {
            return false;
        }
        !kind.is_trivia()
            && !matches!(
                kind,
                SyntaxKind::COMMA
                    | SyntaxKind::SEMICOLON
                    | SyntaxKind::FAT_ARROW
                    | SyntaxKind::COLON
                    | SyntaxKind::EQ
                    | SyntaxKind::L_PAREN
                    | SyntaxKind::R_PAREN
                    | SyntaxKind::L_BRACK
                    | SyntaxKind::R_BRACK
                    | SyntaxKind::L_CURLY
                    | SyntaxKind::R_CURLY
                    | SyntaxKind::POUND
                    | SyntaxKind::AT
                    | SyntaxKind::DOLLAR
                    | SyntaxKind::QUESTION
                    | SyntaxKind::PERCENT
            )
    });
    if has_unexplained_token {
        stats.macros_with_unparsed_tokens += 1;
    }
}

fn extract_from_attr(
    attr_node: &SyntaxNode,
    tree_src: &str,
    tree_body_base: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    out: &mut Vec<ExtractedFragment>,
) {
    for meta in attr_node
        .descendants()
        .filter(|c| ast::Meta::can_cast(c.kind()))
    {
        extract_from_meta_node(
            attr_node,
            &meta,
            tree_src,
            tree_body_base,
            edition,
            seen_spans,
            stats,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_from_meta_node(
    attr_node: &SyntaxNode,
    meta: &SyntaxNode,
    tree_src: &str,
    tree_body_base: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    out: &mut Vec<ExtractedFragment>,
) {
    let Some(tt) = meta.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE) else {
        return;
    };
    let attr_name = meta
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)
        .map(|p| {
            p.descendants_with_tokens()
                .filter_map(|e| e.into_token())
                .filter(|t| !t.kind().is_trivia())
                .map(|t| strip_raw_ident(t.text()).to_string())
                .collect::<String>()
        })
        .unwrap_or_default();

    // Skip `#[doc = ...]` / `#[cfg(...)]` / `#[derive(...)]` where inner tokens are cfg predicates or trait names,
    // except `cfg_attr` (whose tail items ARE attributes!) and expression-carrying attributes (`#[default = ...]`, etc.).
    if matches!(
        attr_name.as_str(),
        "doc" | "cfg" | "derive" | "repr" | "allow" | "warn" | "deny" | "forbid" | "expect"
    ) {
        return;
    }

    let Some(inner_range) = token_tree_inner_range(&tt) else {
        return;
    };
    let Some(inner_src) = tree_src.get(inner_range.clone()) else {
        return;
    };
    if inner_src.trim().is_empty() {
        return;
    }

    let lexed = LexedBuffer::new(inner_src, edition);
    if lexed.is_empty() {
        return;
    }

    let matching_close = build_matching_close_table(&lexed);
    let max_budget = 8usize.saturating_mul(lexed.len()).saturating_add(256);
    let mut budget_used = 0usize;
    let mut budget_exceeded = false;
    let mut parsed_tok = vec![false; lexed.len()];
    let mut covered_tok = vec![false; lexed.len()];
    let inner_body_base = tree_body_base + inner_range.start;

    let is_cfg_attr = attr_name == "cfg_attr";
    let source_kind = FragmentSourceKind::AttrArg { attr_name };

    let mut ctx = ExtractCtx {
        lexed: &lexed,
        matching_close: &matching_close,
        inner_body_base,
        host_node: attr_node,
        source_kind: &source_kind,
        max_budget,
        budget_used: &mut budget_used,
        budget_exceeded: &mut budget_exceeded,
        seen_spans,
        parsed_tok: &mut parsed_tok,
        covered_tok: &mut covered_tok,
        is_attr_mode: is_cfg_attr,
        out,
    };

    let before_count = ctx.out.len();
    if is_cfg_attr {
        // In `#[cfg_attr(predicate, attr1, attr2)]`, skip the 0th comma-separated segment (`predicate`)
        // and parse `attr1`, `attr2`, ... as `MetaItem`!
        let segs = split_top_level(
            &lexed,
            &matching_close,
            0..lexed.len(),
            SplitMode::CommaOnly,
        );
        for seg in segs.into_iter().skip(1) {
            let _ = try_parse_and_record(&mut ctx, seg, FragmentEntryPoint::MetaItem);
        }
    } else {
        extract_range_recursive(&mut ctx, 0..lexed.len(), 0);
    }
    stats.attr_fragments_parsed += ctx.out.len() - before_count;
}

struct ExtractCtx<'a> {
    lexed: &'a LexedBuffer<'a>,
    matching_close: &'a [Option<usize>],
    inner_body_base: usize,
    host_node: &'a SyntaxNode,
    source_kind: &'a FragmentSourceKind,
    max_budget: usize,
    budget_used: &'a mut usize,
    budget_exceeded: &'a mut bool,
    seen_spans: &'a mut FxHashSet<(usize, usize)>,
    parsed_tok: &'a mut [bool],
    covered_tok: &'a mut [bool],
    is_attr_mode: bool,
    out: &'a mut Vec<ExtractedFragment>,
}

impl ExtractCtx<'_> {
    #[inline]
    fn over_budget(&mut self) -> bool {
        if *self.budget_used > self.max_budget {
            *self.budget_exceeded = true;
            true
        } else {
            false
        }
    }
}

fn extract_range_recursive(ctx: &mut ExtractCtx<'_>, range: Range<usize>, depth: usize) {
    if depth > MAX_FRAGMENT_DEPTH || ctx.over_budget() {
        return;
    }
    let Some((lo, hi)) = trim_trivia_tok_range(ctx.lexed, range) else {
        return;
    };

    // 1. Try whole range with O(1) lookahead entry point.
    if try_parse_lookahead(ctx, lo..hi, depth) {
        return;
    }
    if ctx.over_budget() {
        return;
    }

    // 2. Split on top-level `,`, `;`, and `=>`!
    let primary_segs = split_top_level(
        ctx.lexed,
        ctx.matching_close,
        lo..hi,
        SplitMode::CommaSemiFatArrow,
    );
    if primary_segs.len() > 1 {
        for seg in primary_segs {
            if ctx.over_budget() {
                return;
            }
            extract_segment(ctx, seg, depth, false);
        }
    } else {
        extract_segment(ctx, lo..hi, depth, true);
    }
}

fn extract_segment(
    ctx: &mut ExtractCtx<'_>,
    seg: Range<usize>,
    depth: usize,
    already_tried_lookahead: bool,
) {
    if depth > MAX_FRAGMENT_DEPTH || ctx.over_budget() {
        return;
    }
    let Some((lo, hi)) = trim_trivia_tok_range(ctx.lexed, seg) else {
        return;
    };

    if !already_tried_lookahead && try_parse_lookahead(ctx, lo..hi, depth) {
        return;
    }
    // Support `tracing` / `slog` Debug/Display sigils (`?expr`, `%expr`) on macro arguments!
    if !ctx.is_attr_mode
        && lo + 1 < hi
        && matches!(
            ctx.lexed.kind(lo),
            SyntaxKind::QUESTION | SyntaxKind::PERCENT
        )
        && try_parse_lookahead(ctx, (lo + 1)..hi, depth)
    {
        return;
    }
    if ctx.over_budget() {
        return;
    }

    // 3. Try splitting on top-level single `=` or single `:` (e.g. `key: expr`, `pat = expr` in `select!`,
    // `timeout = ?expr` in `tracing::info!`, `static ref X: Type = init()` in `lazy_static!`).
    let kv_segs = split_top_level(
        ctx.lexed,
        ctx.matching_close,
        lo..hi,
        SplitMode::ColonAndAssign,
    );
    if kv_segs.len() > 1 {
        for (idx, sub) in kv_segs.iter().cloned().enumerate() {
            if ctx.over_budget() {
                return;
            }
            let Some((slo, shi)) = trim_trivia_tok_range(ctx.lexed, sub) else {
                continue;
            };
            // After `:`, try both `Expr` and (only when syntactically plausible) `Type`.
            if try_parse_lookahead(ctx, slo..shi, depth) {
                continue;
            }
            if !ctx.is_attr_mode
                && idx > 0
                && slo + 1 < shi
                && matches!(
                    ctx.lexed.kind(slo),
                    SyntaxKind::QUESTION | SyntaxKind::PERCENT
                )
                && try_parse_lookahead(ctx, (slo + 1)..shi, depth)
            {
                continue;
            }
            if idx > 0
                && can_start_rust_type(ctx.lexed, ctx.matching_close, slo, shi)
                && try_parse_and_record(ctx, slo..shi, FragmentEntryPoint::Type)
            {
                continue;
            }
            descend_into_bracket_groups(ctx, slo..shi, depth + 1);
        }
        return;
    }

    // 4. Descend into any top-level bracketed groups `( ... )`, `[ ... ]`, `{ ... }` inside `lo..hi`!
    descend_into_bracket_groups(ctx, lo..hi, depth + 1);
}

fn descend_into_bracket_groups(ctx: &mut ExtractCtx<'_>, range: Range<usize>, next_depth: usize) {
    if next_depth > MAX_FRAGMENT_DEPTH {
        return;
    }
    let mut idx = range.start;
    while idx < range.end {
        if ctx.over_budget() {
            return;
        }
        if let Some(close_idx) = ctx.matching_close[idx]
            && close_idx < range.end
        {
            if idx + 1 < close_idx {
                extract_range_recursive(ctx, (idx + 1)..close_idx, next_depth);
            }
            idx = close_idx + 1;
        } else {
            idx += 1;
        }
    }
}

/// Returns `true` when `lo..hi` starts with JSON-style `"key": ...` syntax, which can never parse
/// as a Rust expression, statement, item, or type.
fn is_json_key_value_prefix(lexed: &LexedBuffer<'_>, lo: usize, hi: usize) -> bool {
    let Some((first, _)) = trim_trivia_tok_range(lexed, lo..hi) else {
        return false;
    };
    if lexed.kind(first) != SyntaxKind::STRING {
        return false;
    }
    let Some(second) = next_non_trivia_index(lexed, first + 1, hi) else {
        return false;
    };
    is_standalone_colon(lexed, second, first..hi)
}

/// Returns `true` when `lo..hi` is a JSON-style `{ "k": ... }` object or `[ { "k": ... }, ... ]`
/// array that is guaranteed to fail Rust `Expr` / `Type` parsing, avoiding quadratic parser budget
/// burn on nested `serde_json::json!(...)` literals.
fn is_likely_json_container(
    lexed: &LexedBuffer<'_>,
    matching_close: &[Option<usize>],
    lo: usize,
    hi: usize,
) -> bool {
    if lo >= hi || matching_close[lo] != Some(hi - 1) {
        return false;
    }
    match lexed.kind(lo) {
        SyntaxKind::L_CURLY => is_json_key_value_prefix(lexed, lo + 1, hi - 1),
        SyntaxKind::L_BRACK => {
            let Some(inner_first) = next_non_trivia_index(lexed, lo + 1, hi - 1) else {
                return false;
            };
            lexed.kind(inner_first) == SyntaxKind::L_CURLY
                && matching_close[inner_first].is_some_and(|c| {
                    c < hi - 1 && is_json_key_value_prefix(lexed, inner_first + 1, c)
                })
        }
        _ => false,
    }
}

/// Fast O(1) guard before attempting a fallback `FragmentEntryPoint::Type` parse after `:`.
fn can_start_rust_type(
    lexed: &LexedBuffer<'_>,
    matching_close: &[Option<usize>],
    lo: usize,
    hi: usize,
) -> bool {
    if lo >= hi || is_likely_json_container(lexed, matching_close, lo, hi) {
        return false;
    }
    matches!(
        lexed.kind(lo),
        SyntaxKind::IDENT
            | SyntaxKind::COLON
            | SyntaxKind::SELF_TYPE_KW
            | SyntaxKind::SUPER_KW
            | SyntaxKind::CRATE_KW
            | SyntaxKind::SELF_KW
            | SyntaxKind::AMP
            | SyntaxKind::STAR
            | SyntaxKind::L_PAREN
            | SyntaxKind::L_BRACK
            | SyntaxKind::BANG
            | SyntaxKind::UNDERSCORE
            | SyntaxKind::FN_KW
            | SyntaxKind::UNSAFE_KW
            | SyntaxKind::EXTERN_KW
            | SyntaxKind::FOR_KW
            | SyntaxKind::IMPL_KW
            | SyntaxKind::DYN_KW
            | SyntaxKind::L_ANGLE
            | SyntaxKind::LIFETIME_IDENT
    )
}

/// Skips leading `#![...]` inner attributes in `lo..hi`, returning `(inner_attr_bracket_ranges, rest_lo)`.
fn skip_leading_inner_attrs(
    lexed: &LexedBuffer<'_>,
    matching_close: &[Option<usize>],
    lo: usize,
    hi: usize,
) -> (Vec<Range<usize>>, usize) {
    let mut inner_bracks = Vec::new();
    let mut cur = lo;
    while let Some(p) = next_non_trivia_index(lexed, cur, hi) {
        if lexed.kind(p) != SyntaxKind::POUND {
            break;
        }
        let Some(bang) = next_non_trivia_index(lexed, p + 1, hi) else {
            break;
        };
        if lexed.kind(bang) != SyntaxKind::BANG {
            break;
        }
        let Some(lbrack) = next_non_trivia_index(lexed, bang + 1, hi) else {
            break;
        };
        if lexed.kind(lbrack) != SyntaxKind::L_BRACK {
            break;
        }
        let Some(rbrack) = matching_close[lbrack] else {
            break;
        };
        if rbrack >= hi {
            break;
        }
        inner_bracks.push((lbrack + 1)..rbrack);
        cur = rbrack + 1;
    }
    (inner_bracks, cur)
}

/// O(1) first-token / second-token / last-token lookahead entry-point selector.
fn try_parse_lookahead(ctx: &mut ExtractCtx<'_>, range: Range<usize>, depth: usize) -> bool {
    let Some((lo, hi)) = trim_trivia_tok_range(ctx.lexed, range) else {
        return false;
    };
    if ctx.is_attr_mode {
        return try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::MetaItem);
    }

    // Skip doomed full-slice Rust parses on JSON-style `"key": value`, `{ "key": ... }`, and
    // `[ { "key": ... } ]` structures in O(1).
    if is_json_key_value_prefix(ctx.lexed, lo, hi)
        || is_likely_json_container(ctx.lexed, ctx.matching_close, lo, hi)
    {
        return false;
    }

    let k0 = ctx.lexed.kind(lo);
    let k1 = next_non_trivia_kind(ctx.lexed, lo + 1, hi);
    let k_last = ctx.lexed.kind(hi - 1);

    // Item-level macros with leading `#![...]` inner attributes (e.g. `proptest! { #![proptest_config(...)] ... }`):
    // `MacroItems` rejects leading `#![...]`, so parse items after the inner attributes while still
    // extracting expressions inside each `#![...]`.
    if k0 == SyntaxKind::POUND && k1 == Some(SyntaxKind::BANG) {
        let (inner_bracks, rest_lo) =
            skip_leading_inner_attrs(ctx.lexed, ctx.matching_close, lo, hi);
        if !inner_bracks.is_empty()
            && rest_lo < hi
            && try_parse_and_record(ctx, rest_lo..hi, FragmentEntryPoint::MacroItems)
        {
            for idx in lo..rest_lo {
                ctx.covered_tok[idx] = true;
            }
            for br in inner_bracks {
                extract_range_recursive(ctx, br, depth + 1);
            }
            return true;
        }
        return false;
    }

    let looks_like_item = matches!(
        k0,
        SyntaxKind::FN_KW
            | SyntaxKind::STRUCT_KW
            | SyntaxKind::ENUM_KW
            | SyntaxKind::UNION_KW
            | SyntaxKind::IMPL_KW
            | SyntaxKind::TRAIT_KW
            | SyntaxKind::USE_KW
            | SyntaxKind::MOD_KW
            | SyntaxKind::TYPE_KW
            | SyntaxKind::STATIC_KW
            | SyntaxKind::EXTERN_KW
            | SyntaxKind::PUB_KW
            | SyntaxKind::POUND
    ) || (k0 == SyntaxKind::CONST_KW && k1 != Some(SyntaxKind::L_CURLY))
        || (matches!(k0, SyntaxKind::UNSAFE_KW | SyntaxKind::ASYNC_KW)
            && matches!(
                k1,
                Some(
                    SyntaxKind::FN_KW
                        | SyntaxKind::IMPL_KW
                        | SyntaxKind::TRAIT_KW
                        | SyntaxKind::EXTERN_KW
                )
            ));

    if looks_like_item {
        if try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::MacroItems) {
            return true;
        }
        // E.g. `#[attr] expr` or `const { ... }`
        if k_last == SyntaxKind::SEMICOLON {
            return try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::MacroStmts);
        }
        return try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::Expr);
    }

    if k0 == SyntaxKind::LET_KW || k_last == SyntaxKind::SEMICOLON {
        return try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::MacroStmts);
    }

    if try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::Expr) {
        return true;
    }

    // Multi-statement sequence ending in a tail expression (`let a = 1; a + 2`).
    if has_top_level_semicolon(ctx.lexed, ctx.matching_close, lo..hi) {
        return try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::MacroStmts);
    }

    false
}

fn try_parse_and_record(
    ctx: &mut ExtractCtx<'_>,
    range: Range<usize>,
    entry: FragmentEntryPoint,
) -> bool {
    if ctx.over_budget() {
        return false;
    }
    let Some((lo, hi)) = trim_trivia_tok_range(ctx.lexed, range) else {
        return false;
    };
    let byte_lo = ctx.inner_body_base + ctx.lexed.text_range(lo).start;
    let byte_hi = ctx.inner_body_base + ctx.lexed.text_range(hi - 1).end;

    if ctx.seen_spans.contains(&(byte_lo, byte_hi)) {
        for idx in lo..hi {
            ctx.parsed_tok[idx] = true;
            ctx.covered_tok[idx] = true;
        }
        return true;
    }

    let Some((node, rel_byte_start)) = ctx.lexed.parse_slice(lo..hi, entry, ctx.budget_used) else {
        return false;
    };

    ctx.seen_spans.insert((byte_lo, byte_hi));
    for idx in lo..hi {
        ctx.parsed_tok[idx] = true;
        ctx.covered_tok[idx] = true;
    }

    ctx.out.push(ExtractedFragment {
        root: node,
        body_offset: ctx.inner_body_base + rel_byte_start,
        host_node: ctx.host_node.clone(),
        source_kind: ctx.source_kind.clone(),
        inherited_in_const: None,
        inherited_clippy_expects: BTreeSet::new(),
        inherited_rustdoc_expect: false,
    });
    true
}

#[derive(Clone, Copy)]
enum SplitMode {
    CommaOnly,
    CommaSemiFatArrow,
    ColonAndAssign,
}

/// Returns `true` when `<` at `i` is immediately preceded (ignoring trivia) by a `::` turbofish
/// path separator (`COLON` + adjacent `COLON`). Bare `<` in `assert!(a < b, "msg")` returns `false`.
fn is_turbofish_open(lexed: &LexedBuffer<'_>, i: usize, start: usize) -> bool {
    if lexed.kind(i) != SyntaxKind::L_ANGLE {
        return false;
    }
    let Some(c2) = prev_non_trivia_index(lexed, i, start) else {
        return false;
    };
    if lexed.kind(c2) != SyntaxKind::COLON || c2 <= start {
        return false;
    }
    let c1 = c2 - 1;
    lexed.kind(c1) == SyntaxKind::COLON && lexed.text_range(c1).end == lexed.text_range(c2).start
}

fn split_top_level(
    lexed: &LexedBuffer<'_>,
    matching_close: &[Option<usize>],
    range: Range<usize>,
    mode: SplitMode,
) -> Vec<Range<usize>> {
    let mut segs = Vec::new();
    let mut seg_start = range.start;
    let mut i = range.start;
    let mut turbofish_depth = 0usize;

    while i < range.end {
        if let Some(close_idx) = matching_close[i]
            && close_idx < range.end
        {
            i = close_idx + 1;
            continue;
        }

        let k = lexed.kind(i);
        // Track only explicit turbofish `::<...>` generic arguments so `foo::<_, i64>(...)` does
        // not split on `,`, while bare comparisons like `assert!(a < b, "msg")` still split cleanly.
        if turbofish_depth > 0 {
            match k {
                SyntaxKind::L_ANGLE => {
                    turbofish_depth += 1;
                    i += 1;
                    continue;
                }
                SyntaxKind::R_ANGLE => {
                    turbofish_depth -= 1;
                    i += 1;
                    continue;
                }
                SyntaxKind::SEMICOLON => {
                    // Malformed unclosed turbofish: bail out so we do not swallow later statements.
                    turbofish_depth = 0;
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        } else if is_turbofish_open(lexed, i, range.start) {
            turbofish_depth = 1;
            i += 1;
            continue;
        }

        let is_sep = match mode {
            SplitMode::CommaOnly => k == SyntaxKind::COMMA,
            SplitMode::CommaSemiFatArrow => {
                k == SyntaxKind::COMMA
                    || k == SyntaxKind::SEMICOLON
                    || k == SyntaxKind::FAT_ARROW
                    || (k == SyntaxKind::EQ
                        && i + 1 < range.end
                        && lexed.kind(i + 1) == SyntaxKind::R_ANGLE
                        && lexed.text_range(i).end == lexed.text_range(i + 1).start)
            }
            SplitMode::ColonAndAssign => {
                is_standalone_colon(lexed, i, range.clone())
                    || is_standalone_assign_eq(lexed, i, range.clone())
            }
        };

        if is_sep {
            let sep_len = if matches!(mode, SplitMode::CommaSemiFatArrow)
                && k == SyntaxKind::EQ
                && i + 1 < range.end
                && lexed.kind(i + 1) == SyntaxKind::R_ANGLE
                && lexed.text_range(i).end == lexed.text_range(i + 1).start
            {
                2
            } else {
                1
            };
            if seg_start < i {
                segs.push(seg_start..i);
            }
            seg_start = i + sep_len;
            i += sep_len;
            continue;
        }
        i += 1;
    }

    if seg_start < range.end {
        segs.push(seg_start..range.end);
    }
    segs
}

/// Checks if token `i` is a single `:` (NOT part of `::`!).
fn is_standalone_colon(lexed: &LexedBuffer<'_>, i: usize, bounds: Range<usize>) -> bool {
    if lexed.kind(i) != SyntaxKind::COLON {
        return false;
    }
    let r = lexed.text_range(i);
    if i > bounds.start
        && lexed.kind(i - 1) == SyntaxKind::COLON
        && lexed.text_range(i - 1).end == r.start
    {
        return false;
    }
    if i + 1 < bounds.end
        && lexed.kind(i + 1) == SyntaxKind::COLON
        && r.end == lexed.text_range(i + 1).start
    {
        return false;
    }
    true
}

/// Checks if token `i` is a standalone `=` (NOT part of `==`, `!=`, `<=`, `>=`, `=>`, `+=`, `-=`, etc.!).
fn is_standalone_assign_eq(lexed: &LexedBuffer<'_>, i: usize, bounds: Range<usize>) -> bool {
    if lexed.kind(i) != SyntaxKind::EQ {
        return false;
    }
    let r = lexed.text_range(i);
    if i > bounds.start && lexed.text_range(i - 1).end == r.start {
        let prev = lexed.kind(i - 1);
        if !prev.is_trivia()
            && !matches!(
                prev,
                SyntaxKind::IDENT | SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY
            )
        {
            return false;
        }
    }
    if i + 1 < bounds.end && r.end == lexed.text_range(i + 1).start {
        let next = lexed.kind(i + 1);
        if matches!(next, SyntaxKind::EQ | SyntaxKind::R_ANGLE) {
            return false;
        }
    }
    true
}

fn has_top_level_semicolon(
    lexed: &LexedBuffer<'_>,
    matching_close: &[Option<usize>],
    range: Range<usize>,
) -> bool {
    let mut i = range.start;
    while i < range.end {
        if let Some(c) = matching_close[i]
            && c < range.end
        {
            i = c + 1;
            continue;
        }
        if lexed.kind(i) == SyntaxKind::SEMICOLON {
            return true;
        }
        i += 1;
    }
    false
}

fn trim_trivia_tok_range(lexed: &LexedBuffer<'_>, mut r: Range<usize>) -> Option<(usize, usize)> {
    while r.start < r.end && lexed.kind(r.start).is_trivia() {
        r.start += 1;
    }
    while r.start < r.end && lexed.kind(r.end - 1).is_trivia() {
        r.end -= 1;
    }
    (r.start < r.end).then_some((r.start, r.end))
}

fn next_non_trivia_index(lexed: &LexedBuffer<'_>, mut i: usize, end: usize) -> Option<usize> {
    while i < end {
        if !lexed.kind(i).is_trivia() {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn prev_non_trivia_index(lexed: &LexedBuffer<'_>, mut i: usize, start: usize) -> Option<usize> {
    while i > start {
        i -= 1;
        if !lexed.kind(i).is_trivia() {
            return Some(i);
        }
    }
    None
}

fn next_non_trivia_kind(lexed: &LexedBuffer<'_>, i: usize, end: usize) -> Option<SyntaxKind> {
    next_non_trivia_index(lexed, i, end).map(|idx| lexed.kind(idx))
}

fn build_matching_close_table(lexed: &LexedBuffer<'_>) -> Vec<Option<usize>> {
    let mut table = vec![None; lexed.len()];
    let mut stack: Vec<(usize, SyntaxKind)> = Vec::new();
    for i in 0..lexed.len() {
        match lexed.kind(i) {
            SyntaxKind::L_PAREN => stack.push((i, SyntaxKind::R_PAREN)),
            SyntaxKind::L_BRACK => stack.push((i, SyntaxKind::R_BRACK)),
            SyntaxKind::L_CURLY => stack.push((i, SyntaxKind::R_CURLY)),
            close @ (SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY) => {
                if let Some(&(open_idx, expected)) = stack.last()
                    && expected == close
                {
                    stack.pop();
                    table[open_idx] = Some(i);
                }
            }
            _ => {}
        }
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::parse_source_file;

    #[test]
    fn skips_macro_rules_and_parses_dsl_and_cfg_attr_fragments() {
        let code = r#"
macro_rules! ignored_def {
    () => { Duration::from_secs(3600) };
}

#[cfg_attr(unix, my_attr(Duration::from_secs(10)))]
fn demo() {
    println!("val = {}", Duration::from_secs(3600).as_secs());
    tokio::select! {
        res = async_op(Duration::from_secs(60)) => {
            let _ = res;
        }
    }
}
"#;
        let ed = RustEdition::Edition2021;
        let parsed = parse_source_file(code, ed);
        let mut seen = FxHashSet::default();
        let mut stats = FragmentStats::default();
        let frags = extract_fragments_from_tree(&parsed.root, code, 0, ed, &mut seen, &mut stats);

        assert_eq!(stats.skipped_macro_defs, 1);
        assert_eq!(stats.budget_skipped_macros, 0);
        assert_eq!(stats.attr_fragments_parsed, 1);
        assert!(frags.len() >= 4);

        // Verify none of the extracted fragments come from `macro_rules! ignored_def`.
        let def_end = code.find("#[cfg_attr").unwrap();
        assert!(frags.iter().all(|f| f.body_offset >= def_end));
    }

    #[test]
    fn extracts_sigil_prefixed_structured_log_expressions() {
        let code = r#"
fn log_event() {
    my_log::event!(delay = ?std::time::Duration::from_secs(120), %1_u32, "done");
}
"#;
        let ed = RustEdition::Edition2024;
        let parsed = parse_source_file(code, ed);
        let mut seen = FxHashSet::default();
        let mut stats = FragmentStats::default();
        let frags = extract_fragments_from_tree(&parsed.root, code, 0, ed, &mut seen, &mut stats);
        assert!(
            frags
                .iter()
                .any(|f| f.root.text() == "std::time::Duration::from_secs(120)")
        );
    }

    #[test]
    fn nested_json_macro_stays_within_budget_and_extracts_deep_rust_exprs() {
        let code = r#"
fn make_payload() {
    let _body = serde_json::json!({
        "service": {
            "meta": {
                "nested": [
                    {
                        "timeout": std::time::Duration::from_secs(60).as_secs(),
                        "flags": { "a": true, "b": false, "c": [1, 2, 3] },
                        "deeper": {
                            "k1": "v1",
                            "k2": {
                                "k3": {
                                    "k4": core::num::NonZeroUsize::new(1).unwrap().get()
                                }
                            }
                        }
                    }
                ]
            }
        }
    });
}
"#;
        let ed = RustEdition::Edition2024;
        let parsed = parse_source_file(code, ed);
        let mut seen = FxHashSet::default();
        let mut stats = FragmentStats::default();
        let frags = extract_fragments_from_tree(&parsed.root, code, 0, ed, &mut seen, &mut stats);
        assert_eq!(
            stats.budget_skipped_macros, 0,
            "nested json! exceeded budget"
        );
        assert_eq!(stats.macros_with_unparsed_tokens, 0);
        assert!(
            frags.iter().any(|f| f
                .root
                .text()
                .to_string()
                .contains("Duration::from_secs(60)")),
            "expected deep Duration expr in fragments"
        );
        assert!(
            frags
                .iter()
                .any(|f| f.root.text().to_string().contains("NonZeroUsize::new(1)")),
            "expected deepest NonZero expr in fragments"
        );
    }

    #[test]
    fn fat_arrow_turbofish_comparison_and_leading_inner_attr_macro_items_parse_cleanly() {
        let code = r#"
my_items! {
    #![cfg_attr(test, allow(dead_code))]
    #[test]
    fn inner_item() {
        let _d = std::time::Duration::from_secs(120);
    }
}

fn demo(a: i32, b: i32) {
    metrics::counter!("requests_total", "method" => "GET", "status" => "200");
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT 1"), 1);
    assert!(a < b, "{}", std::time::Duration::from_secs(60).as_secs());
}
"#;
        let ed = RustEdition::Edition2024;
        let parsed = parse_source_file(code, ed);
        let mut seen = FxHashSet::default();
        let mut stats = FragmentStats::default();
        let frags = extract_fragments_from_tree(&parsed.root, code, 0, ed, &mut seen, &mut stats);
        assert_eq!(stats.budget_skipped_macros, 0);
        assert_eq!(
            stats.macros_with_unparsed_tokens, 0,
            "fat-arrow / turbofish / inner-attr macro items must have 0 unparsed macros"
        );
        assert!(
            frags
                .iter()
                .any(|f| f.root.text().to_string().contains("fn inner_item()")),
            "leading `#![...]` item macro should parse item body cleanly"
        );
        assert!(
            frags
                .iter()
                .any(|f| f.root.text() == r#"sqlx::query_scalar::<_, i64>("SELECT 1")"#),
            "turbofish `::<_, i64>` must not split on inner comma"
        );
        assert!(
            frags.iter().any(|f| f.root.text() == "a < b"),
            "bare `<` comparison in `assert!(a < b, ...)` must still split on comma"
        );
    }
}
