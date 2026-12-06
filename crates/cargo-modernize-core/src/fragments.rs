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
    AstNode, FragmentEntryPoint, FragmentFilter, FragmentNodeCache, GreenDecision, GreenNodeView,
    LexedBuffer, MAX_AST_DEPTH, RustEdition, SliceParseOutcome, SyntaxKind, SyntaxNode, ast,
    strip_raw_ident, walk_green_matching_lazy,
};
use rustc_hash::FxHashSet;
use std::ops::Range;
use std::rc::Rc;

const NO_CLOSE: u32 = u32::MAX;
const TOK_PARSED: u8 = 1;
const TOK_COVERED: u8 = 2;

#[inline]
fn close_at(matching_close: &[u32], idx: usize) -> Option<usize> {
    let v = matching_close[idx];
    (v != NO_CLOSE).then_some(v as usize)
}

/// Reusable scratch buffers across all macro/attribute extractions within a syntax tree,
/// eliminating per-macro Vec/String allocations and `split_top_level` recursion Vecs.
pub(crate) struct FragmentScratch {
    node_cache: FragmentNodeCache,
    matching_close: Vec<u32>,
    brace_stack: Vec<(usize, SyntaxKind)>,
    /// Bit 0 = `TOK_PARSED`, Bit 1 = `TOK_COVERED`.
    tok_flags: Vec<u8>,
    /// Stack-disciplined segment pool shared across recursive `split_top_level_into` calls.
    seg_pool: Vec<Range<usize>>,
    path_buf: String,
    macro_out: Vec<ExtractedFragment>,
}

impl FragmentScratch {
    pub(crate) fn new() -> Self {
        Self {
            node_cache: FragmentNodeCache::new(),
            matching_close: Vec::new(),
            brace_stack: Vec::new(),
            tok_flags: Vec::new(),
            seg_pool: Vec::new(),
            path_buf: String::new(),
            macro_out: Vec::new(),
        }
    }
}

/// Source tree slice targeted by fragment extraction.
#[derive(Clone, Copy)]
pub(crate) struct FragmentTreeInput<'a> {
    pub root: &'a SyntaxNode,
    pub src: &'a str,
    pub body_base: usize,
    pub edition: RustEdition,
}

/// Extraction fast-path flags controlled by the caller's active `DispatchTable`.
#[derive(Clone, Copy, Default)]
pub(crate) struct FragmentExtractOpts<'a> {
    /// Skip constructing `SyntaxNode`s for single-token literal `Expr` fragments (`"..."`, `0`, `true`, ...)
    /// while preserving exact `macro_fragments_parsed`, `budget_used`, and `seen_spans` accounting.
    pub skip_atomic_literals: bool,
    /// Skip constructing `SyntaxNode`s for single-token plain-ident `Expr` fragments (`x`, `foo`, ...)
    /// when no active rule matches `PATH_EXPR` / `PATH` / `NAME_REF`.
    pub skip_atomic_idents: bool,
    /// Skip extracting fragments from `ATTR` nodes (used by module-tree discovery).
    pub skip_attrs: bool,
    /// Optional active-rule filter allowing `parse_slice_checked` to skip `GreenNode`/`SyntaxNode`
    /// materialization when a cleanly-parsed fragment cannot match any active rule and has no
    /// nested `MACRO_CALL`/`ATTR`.
    pub filter: Option<&'a FragmentFilter<'a>>,
}

/// Maximum bracket nesting depth explored inside macro/attribute `TOKEN_TREE`s.
pub(crate) const MAX_FRAGMENT_DEPTH: usize = 16;

/// Splits a macro path into up to 4 normalized segments on the stack (zero heap allocation).
fn split_macro_path_4(macro_path: &str) -> ([&str; 4], usize) {
    let mut buf = [""; 4];
    let mut len = 0usize;
    for seg in macro_path
        .strip_prefix("::")
        .unwrap_or(macro_path)
        .split("::")
    {
        if len >= 4 {
            return (buf, 5);
        }
        buf[len] = strip_raw_ident(seg);
        len += 1;
    }
    (buf, len)
}

fn is_allowlisted_pure_macro_segs(slice: &[&str]) -> bool {
    let Some(&leaf) = slice.last() else {
        return false;
    };
    let is_core_or_std_macro = matches!(
        leaf,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "assert_matches"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "debug_assert_matches"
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
            slice,
            [_] | ["std" | "core", _] | ["std" | "core", "prelude", _, _]
        );
    }
    if matches!(leaf, "format" | "vec") {
        return matches!(
            slice,
            [_] | ["std" | "alloc", _] | ["std" | "alloc", "prelude", _, _]
        );
    }
    // `core::pin::pin!` / `std::pin::pin!` is a pure expression macro; never allowlist bare
    // `pin!` because `use tokio::pin;` is a statement-position macro with different semantics.
    matches!(slice, ["std" | "core", "pin", "pin"])
}

/// Allowlist of standard library (`std`/`core`/`alloc`) pure-expression macros where parsed
/// expression arguments keep normal Rust expression evaluation semantics (never `dbg!` and never
/// third-party macros).
pub(crate) fn is_allowlisted_pure_macro(macro_path: &str) -> bool {
    let (norm, len) = split_macro_path_4(macro_path);
    (1..=4).contains(&len) && is_allowlisted_pure_macro_segs(&norm[..len])
}

/// Returns `true` only when `macro_path` is an **explicitly qualified** pure stdlib macro
/// (`std::vec`, `alloc::vec`, `core::assert_eq`, `::std::pin::pin`, etc.).
/// Unqualified bare macro calls (`vec!`, `assert_eq!`, `assert!`) can be shadowed by a local
/// `macro_rules!`, `use`, or cross-file `#[macro_use]` that matches literal tokens, so they
/// must never earn `MachineApplicable`.
pub(crate) fn is_qualified_machine_applicable_macro(macro_path: &str) -> bool {
    let (norm, len) = split_macro_path_4(macro_path);
    (2..=4).contains(&len) && is_allowlisted_pure_macro_segs(&norm[..len])
}

/// Allowlist of pure-expression and logging macros guaranteed not to hide escaping control flow
/// (`return`, `break`, `continue`, `?`, `.await`).
pub(crate) fn is_allowlisted_control_flow_macro(macro_path: &str) -> bool {
    let (norm, len) = split_macro_path_4(macro_path);
    if !(1..=4).contains(&len) {
        return false;
    }
    let slice = &norm[..len];
    is_allowlisted_pure_macro_segs(slice)
        || matches!(
            slice,
            ["dbg"]
                | ["std", "dbg"]
                | ["std", "prelude", _, "dbg"]
                | ["trace" | "debug" | "info" | "warn" | "error"]
                | [
                    "tracing" | "log",
                    "trace" | "debug" | "info" | "warn" | "error"
                ]
                | ["formatcp" | "concatcp"]
                | [
                    "const_format",
                    "formatcp" | "concatcp" | "str_replace" | "formatc"
                ]
        )
}

#[derive(Debug, Clone)]
pub(crate) enum FragmentSourceKind {
    MacroArg {
        macro_name: Rc<str>,
        allowlisted_pure_macro: bool,
    },
    AttrArg {
        attr_name: Rc<str>,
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
    /// Outer-to-inner intermediate `MACRO_CALL`/`ATTR` host nodes from parent fragments (empty for depth-0 fragments).
    pub intermediate_hosts: Vec<SyntaxNode>,
    pub source_kind: FragmentSourceKind,
    /// Const-context hint inherited from intermediate parent fragments (e.g. `const fn` inside `proptest!`).
    pub inherited_in_const: Option<bool>,
    /// True when `Output` observed any nested `MACRO_CALL` or `ATTR` inside `root`.
    pub has_nested_macro_or_attr: bool,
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

impl FragmentStats {
    pub(crate) fn merge(&mut self, other: &Self) {
        self.skipped_macro_defs += other.skipped_macro_defs;
        self.budget_skipped_macros += other.budget_skipped_macros;
        self.macro_calls_seen += other.macro_calls_seen;
        self.macro_fragments_parsed += other.macro_fragments_parsed;
        self.attr_fragments_parsed += other.attr_fragments_parsed;
        self.macros_with_unparsed_tokens += other.macros_with_unparsed_tokens;
    }
}

/// Extracts AST fragments from all `MACRO_CALL` and `ATTR` nodes in `tree_root` (`body` is the
/// exact source string from which `tree_root` was parsed, at `tree_body_base` inside the file's `body`).
#[cfg(test)]
pub(crate) fn extract_fragments_from_tree(
    tree_root: &SyntaxNode,
    tree_src: &str,
    tree_body_base: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
) -> Vec<ExtractedFragment> {
    let mut out = Vec::new();
    let mut scratch = FragmentScratch::new();
    for_each_fragment_in_tree_with_opts(
        FragmentTreeInput {
            root: tree_root,
            src: tree_src,
            body_base: tree_body_base,
            edition,
        },
        seen_spans,
        stats,
        FragmentExtractOpts::default(),
        &mut scratch,
        |frag, _, _| out.push(frag),
    );
    out
}

/// Streams AST fragments per `MACRO_CALL`/`ATTR` with caller-provided `FragmentExtractOpts` and
/// reusable `FragmentScratch`, allowing callers to scan, recurse, and drop each fragment before
/// moving to the next macro/attribute in the tree.
pub(crate) fn for_each_fragment_in_tree_with_opts(
    tree: FragmentTreeInput<'_>,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    opts: FragmentExtractOpts<'_>,
    scratch: &mut FragmentScratch,
    on_fragment: impl FnMut(ExtractedFragment, &mut FxHashSet<(usize, usize)>, &mut FragmentStats),
) {
    for_each_fragment_in_tree_with_filter_and_opts(
        tree,
        seen_spans,
        stats,
        opts,
        scratch,
        |_, _| true,
        on_fragment,
    );
}

/// Filtered variant of `extract_fragments_from_tree` allowing callers (such as module-tree
/// discovery) to skip attribute arguments and macro bodies that cannot match their query.
pub(crate) fn extract_fragments_from_tree_with_filter(
    tree: FragmentTreeInput<'_>,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    include_attrs: bool,
    macro_filter: impl Fn(&str, &str) -> bool,
) -> Vec<ExtractedFragment> {
    let mut out = Vec::new();
    let mut scratch = FragmentScratch::new();
    for_each_fragment_in_tree_with_filter_and_opts(
        tree,
        seen_spans,
        stats,
        FragmentExtractOpts {
            skip_attrs: !include_attrs,
            ..FragmentExtractOpts::default()
        },
        &mut scratch,
        macro_filter,
        |frag, _, _| out.push(frag),
    );
    out
}

struct TreeExtractEnv<'a> {
    tree_src: &'a str,
    tree_body_base: usize,
    edition: RustEdition,
    seen_spans: &'a mut FxHashSet<(usize, usize)>,
    stats: &'a mut FragmentStats,
    opts: FragmentExtractOpts<'a>,
    scratch: &'a mut FragmentScratch,
}

fn for_each_fragment_in_tree_with_filter_and_opts(
    tree: FragmentTreeInput<'_>,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    opts: FragmentExtractOpts<'_>,
    scratch: &mut FragmentScratch,
    macro_filter: impl Fn(&str, &str) -> bool,
    mut on_fragment: impl FnMut(ExtractedFragment, &mut FxHashSet<(usize, usize)>, &mut FragmentStats),
) {
    let mut skipped_macro_defs = 0usize;
    let mut macro_calls_seen = 0usize;
    let include_attrs = !opts.skip_attrs;

    // `fragments.rs` originally checked `depth > MAX_AST_DEPTH` before incrementing `depth` (so
    // root is checked at 0, visiting up to 1-based depth `MAX_AST_DEPTH + 1`).
    // Use lazy red-node materialization so non-emitting macro calls never pay `child_or_token_at_range`.
    walk_green_matching_lazy(
        tree.root,
        MAX_AST_DEPTH + 1,
        |view| match view.kind() {
            SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF => {
                skipped_macro_defs += 1;
                GreenDecision::Skip
            }
            SyntaxKind::MACRO_CALL => {
                macro_calls_seen += 1;
                GreenDecision::MatchAndSkip
            }
            SyntaxKind::ATTR => {
                if include_attrs && view.attr_may_have_extractable_meta() {
                    GreenDecision::MatchAndSkip
                } else {
                    GreenDecision::Skip
                }
            }
            _ => GreenDecision::Descend,
        },
        |view, node_offset, materialize_host| match view.kind() {
            SyntaxKind::MACRO_CALL => {
                scratch.macro_out.clear();
                let mut host_slot = LazyHostNode::Lazy(materialize_host);
                let mut env = TreeExtractEnv {
                    tree_src: tree.src,
                    tree_body_base: tree.body_base,
                    edition: tree.edition,
                    seen_spans,
                    stats,
                    opts,
                    scratch,
                };
                extract_from_macro_call_green(
                    view,
                    node_offset,
                    &mut host_slot,
                    &mut env,
                    &macro_filter,
                );
                for frag in scratch.macro_out.drain(..) {
                    on_fragment(frag, seen_spans, stats);
                }
            }
            SyntaxKind::ATTR => {
                scratch.macro_out.clear();
                let node = materialize_host();
                let mut env = TreeExtractEnv {
                    tree_src: tree.src,
                    tree_body_base: tree.body_base,
                    edition: tree.edition,
                    seen_spans,
                    stats,
                    opts,
                    scratch,
                };
                extract_from_attr(&node, &mut env);
                for frag in scratch.macro_out.drain(..) {
                    on_fragment(frag, seen_spans, stats);
                }
            }
            _ => {}
        },
    );

    stats.skipped_macro_defs += skipped_macro_defs;
    stats.macro_calls_seen += macro_calls_seen;
}

enum LazyHostNode<'a> {
    Ready(SyntaxNode),
    Lazy(&'a mut dyn FnMut() -> SyntaxNode),
}

impl LazyHostNode<'_> {
    #[inline]
    fn get(&mut self) -> SyntaxNode {
        match self {
            Self::Ready(n) => n.clone(),
            Self::Lazy(f) => {
                let n = f();
                *self = Self::Ready(n.clone());
                n
            }
        }
    }
}

fn collect_path_name_into(path_node: &SyntaxNode, out: &mut String) {
    out.clear();
    for el in path_node.descendants_with_tokens() {
        if let Some(tok) = el.into_token()
            && !tok.kind().is_trivia()
        {
            out.push_str(strip_raw_ident(tok.text()));
        }
    }
}

/// Real inner byte range of a `TOKEN_TREE` strictly between its opening and closing delimiter tokens.
fn token_tree_inner_range(tt: &SyntaxNode) -> Option<Range<usize>> {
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

fn extract_from_macro_call_green(
    macro_view: GreenNodeView<'_>,
    node_offset: u32,
    host_node: &mut LazyHostNode<'_>,
    env: &mut TreeExtractEnv<'_>,
    macro_filter: &impl Fn(&str, &str) -> bool,
) {
    let Some(inner_range) =
        macro_view.macro_call_tt_and_path(node_offset, &mut env.scratch.path_buf)
    else {
        return;
    };
    let Some(inner_src) = env.tree_src.get(inner_range.clone()) else {
        return;
    };
    if inner_src.trim().is_empty() {
        return;
    }

    // Skip macros whose arguments are paths, opaque strings, or inline assembly rather than Rust expressions.
    let leaf = env
        .scratch
        .path_buf
        .rsplit("::")
        .next()
        .unwrap_or(&env.scratch.path_buf);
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

    if !macro_filter(&env.scratch.path_buf, inner_src) {
        return;
    }

    let lexed = LexedBuffer::new(inner_src, env.edition);
    if lexed.is_empty() {
        return;
    }

    let mode = ExtractMode::Macro {
        allowlisted_pure_macro: is_allowlisted_pure_macro(&env.scratch.path_buf),
    };
    let mut ctx = ExtractCtx::new(
        &lexed,
        env.tree_body_base + inner_range.start,
        host_node,
        mode,
        env.seen_spans,
        env.opts,
        env.scratch,
    );
    extract_range_recursive(&mut ctx, 0..lexed.len(), 0);
    let fragments_added = ctx.fragments_added;
    let budget_exceeded = ctx.budget_exceeded;

    env.stats.macro_fragments_parsed += fragments_added;
    if budget_exceeded {
        env.stats.budget_skipped_macros += 1;
    }

    let tok_flags = &env.scratch.tok_flags;
    let has_unexplained_token = (0..lexed.len()).any(|i| {
        if tok_flags[i] != 0 {
            return false;
        }
        let kind = lexed.kind(i);
        // `LexedStr` lexes `=>` as adjacent `EQ` + `R_ANGLE`; ignore the `>` half of `=>`.
        if i > 0 && is_split_fat_arrow_at(&lexed, i - 1, lexed.len()) {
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
        env.stats.macros_with_unparsed_tokens += 1;
    }
}

fn extract_from_attr(attr_node: &SyntaxNode, env: &mut TreeExtractEnv<'_>) {
    for meta in attr_node
        .descendants()
        .filter(|c| ast::Meta::can_cast(c.kind()))
    {
        extract_from_meta_node(attr_node, &meta, env);
    }
}

/// Attributes whose inner token trees hold cfg predicates, lint names, or derive trait paths
/// rather than Rust expressions (excluded from attribute fragment extraction; `cfg_attr` is handled
/// separately because its tail items are attributes).
#[inline]
pub(crate) fn is_skipped_fragment_attr_name(name: &str) -> bool {
    matches!(
        name,
        "doc" | "cfg" | "derive" | "repr" | "allow" | "warn" | "deny" | "forbid" | "expect"
    )
}

fn extract_from_meta_node(attr_node: &SyntaxNode, meta: &SyntaxNode, env: &mut TreeExtractEnv<'_>) {
    let Some(tt) = meta.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE) else {
        return;
    };
    if let Some(p) = meta.children().find(|c| c.kind() == SyntaxKind::PATH) {
        collect_path_name_into(&p, &mut env.scratch.path_buf);
    } else {
        env.scratch.path_buf.clear();
    }

    // Skip `#[doc = ...]` / `#[cfg(...)]` / `#[derive(...)]` where inner tokens are cfg predicates or trait names,
    // except `cfg_attr` (whose tail items ARE attributes!) and expression-carrying attributes (`#[default = ...]`, etc.).
    if is_skipped_fragment_attr_name(env.scratch.path_buf.as_str()) {
        return;
    }

    let Some(inner_range) = token_tree_inner_range(&tt) else {
        return;
    };
    let Some(inner_src) = env.tree_src.get(inner_range.clone()) else {
        return;
    };
    if inner_src.trim().is_empty() {
        return;
    }

    let lexed = LexedBuffer::new(inner_src, env.edition);
    if lexed.is_empty() {
        return;
    }

    let is_cfg_attr = env.scratch.path_buf == "cfg_attr";
    let mut host_slot = LazyHostNode::Ready(attr_node.clone());
    let mut ctx = ExtractCtx::new(
        &lexed,
        env.tree_body_base + inner_range.start,
        &mut host_slot,
        ExtractMode::Attr { is_cfg_attr },
        env.seen_spans,
        env.opts,
        env.scratch,
    );

    if is_cfg_attr {
        // In `#[cfg_attr(predicate, attr1, attr2)]`, skip the 0th comma-separated segment (`predicate`)
        // and parse `attr1`, `attr2`, ... as `MetaItem`!
        let segs_start = ctx.scratch.seg_pool.len();
        split_top_level_into(
            ctx.lexed,
            &ctx.scratch.matching_close,
            0..lexed.len(),
            SplitMode::CommaOnly,
            &mut ctx.scratch.seg_pool,
        );
        let segs_end = ctx.scratch.seg_pool.len();
        for idx in (segs_start + 1)..segs_end {
            let seg = ctx.scratch.seg_pool[idx].clone();
            let _ = try_parse_and_record(&mut ctx, seg, FragmentEntryPoint::MetaItem);
        }
        ctx.scratch.seg_pool.truncate(segs_start);
    } else {
        extract_range_recursive(&mut ctx, 0..lexed.len(), 0);
    }
    env.stats.attr_fragments_parsed += ctx.fragments_added;
}

#[derive(Clone, Copy)]
enum ExtractMode {
    Macro { allowlisted_pure_macro: bool },
    Attr { is_cfg_attr: bool },
}

impl ExtractMode {
    #[inline]
    fn is_meta_item_mode(self) -> bool {
        matches!(self, Self::Attr { is_cfg_attr: true })
    }
}

struct ExtractCtx<'a, 'h> {
    lexed: &'a LexedBuffer<'a>,
    inner_body_base: usize,
    host_node: &'a mut LazyHostNode<'h>,
    mode: ExtractMode,
    lazy_source_kind: Option<FragmentSourceKind>,
    max_budget: usize,
    budget_used: usize,
    budget_exceeded: bool,
    seen_spans: &'a mut FxHashSet<(usize, usize)>,
    opts: FragmentExtractOpts<'a>,
    scratch: &'a mut FragmentScratch,
    fragments_added: usize,
}

impl<'a, 'h> ExtractCtx<'a, 'h> {
    fn new(
        lexed: &'a LexedBuffer<'a>,
        inner_body_base: usize,
        host_node: &'a mut LazyHostNode<'h>,
        mode: ExtractMode,
        seen_spans: &'a mut FxHashSet<(usize, usize)>,
        opts: FragmentExtractOpts<'a>,
        scratch: &'a mut FragmentScratch,
    ) -> Self {
        fill_matching_close_table(lexed, &mut scratch.matching_close, &mut scratch.brace_stack);
        scratch.tok_flags.clear();
        scratch.tok_flags.resize(lexed.len(), 0);
        scratch.seg_pool.clear();
        let max_budget = 8usize.saturating_mul(lexed.len()).saturating_add(256);
        Self {
            lexed,
            inner_body_base,
            host_node,
            mode,
            lazy_source_kind: None,
            max_budget,
            budget_used: 0,
            budget_exceeded: false,
            seen_spans,
            opts,
            scratch,
            fragments_added: 0,
        }
    }

    #[inline]
    fn over_budget(&mut self) -> bool {
        if self.budget_used > self.max_budget {
            self.budget_exceeded = true;
            true
        } else {
            false
        }
    }

    #[inline]
    fn mark_parsed(&mut self, lo: usize, hi: usize, byte_lo: usize, byte_hi: usize) {
        self.seen_spans.insert((byte_lo, byte_hi));
        for flag in &mut self.scratch.tok_flags[lo..hi] {
            *flag |= TOK_PARSED | TOK_COVERED;
        }
        self.fragments_added += 1;
    }

    #[inline]
    fn source_kind(&mut self) -> FragmentSourceKind {
        if let Some(ref sk) = self.lazy_source_kind {
            return sk.clone();
        }
        let sk = match self.mode {
            ExtractMode::Macro {
                allowlisted_pure_macro,
            } => FragmentSourceKind::MacroArg {
                macro_name: Rc::from(self.scratch.path_buf.as_str()),
                allowlisted_pure_macro,
            },
            ExtractMode::Attr { .. } => FragmentSourceKind::AttrArg {
                attr_name: Rc::from(self.scratch.path_buf.as_str()),
            },
        };
        self.lazy_source_kind = Some(sk.clone());
        sk
    }
}

fn extract_range_recursive(ctx: &mut ExtractCtx<'_, '_>, range: Range<usize>, depth: usize) {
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
    let segs_start = ctx.scratch.seg_pool.len();
    split_top_level_into(
        ctx.lexed,
        &ctx.scratch.matching_close,
        lo..hi,
        SplitMode::CommaSemiFatArrow,
        &mut ctx.scratch.seg_pool,
    );
    let segs_end = ctx.scratch.seg_pool.len();
    if segs_end - segs_start > 1 {
        for idx in segs_start..segs_end {
            if ctx.over_budget() {
                break;
            }
            let seg = ctx.scratch.seg_pool[idx].clone();
            extract_segment(ctx, seg, depth, false);
        }
        ctx.scratch.seg_pool.truncate(segs_start);
    } else {
        ctx.scratch.seg_pool.truncate(segs_start);
        extract_segment(ctx, lo..hi, depth, true);
    }
}

fn extract_segment(
    ctx: &mut ExtractCtx<'_, '_>,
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
    if try_parse_sigil_prefixed(ctx, lo, hi, depth) {
        return;
    }
    let is_meta = ctx.mode.is_meta_item_mode();
    // Support block-bodied macro arms without trailing comma (e.g. `tokio::select! { a = f => { ... } b = g => { ... } }`).
    if !is_meta
        && ctx.lexed.kind(lo) == SyntaxKind::L_CURLY
        && let Some(close_idx) = close_at(&ctx.scratch.matching_close, lo)
        && close_idx + 1 < hi
        && try_parse_and_record(ctx, lo..(close_idx + 1), FragmentEntryPoint::Expr)
    {
        extract_range_recursive(ctx, (close_idx + 1)..hi, depth + 1);
        return;
    }
    // Support branch guards starting with `if <guard>` (e.g. `tokio::select!` `, if cond =>`).
    if !is_meta
        && ctx.lexed.kind(lo) == SyntaxKind::IF_KW
        && lo + 1 < hi
        && (try_parse_and_record(ctx, (lo + 1)..hi, FragmentEntryPoint::Expr)
            || try_parse_lookahead(ctx, (lo + 1)..hi, depth))
    {
        ctx.scratch.tok_flags[lo] |= TOK_COVERED;
        return;
    }
    // Support pattern guards `Pat if <guard>` (e.g. `assert_matches!(x, Ok(v) if cond)` / `matches!`).
    if !is_meta
        && let Some(if_idx) =
            find_top_level_pat_guard_if(ctx.lexed, &ctx.scratch.matching_close, lo..hi)
        && if_idx + 1 < hi
        && (try_parse_and_record(ctx, (if_idx + 1)..hi, FragmentEntryPoint::Expr)
            || try_parse_lookahead(ctx, (if_idx + 1)..hi, depth))
    {
        if !try_parse_and_record(ctx, lo..if_idx, FragmentEntryPoint::Pattern) {
            descend_into_bracket_groups(ctx, lo..if_idx, depth + 1);
        }
        ctx.scratch.tok_flags[if_idx] |= TOK_COVERED;
        return;
    }
    if ctx.over_budget() {
        return;
    }

    // 3. Try splitting on top-level single `=` or single `:` (e.g. `key: expr`, `pat = expr` in `select!`,
    // `timeout = ?expr` in `tracing::info!`, `static ref X: Type = init()` in `lazy_static!`).
    let segs_start = ctx.scratch.seg_pool.len();
    split_top_level_into(
        ctx.lexed,
        &ctx.scratch.matching_close,
        lo..hi,
        SplitMode::ColonAndAssign,
        &mut ctx.scratch.seg_pool,
    );
    let segs_end = ctx.scratch.seg_pool.len();
    if segs_end - segs_start > 1 {
        for idx in segs_start..segs_end {
            if ctx.over_budget() {
                break;
            }
            let sub = ctx.scratch.seg_pool[idx].clone();
            let Some((slo, shi)) = trim_trivia_tok_range(ctx.lexed, sub) else {
                continue;
            };
            let rel_idx = idx - segs_start;
            // After `:`, try both `Expr` and (only when syntactically plausible) `Type`.
            if try_parse_lookahead(ctx, slo..shi, depth) {
                continue;
            }
            if rel_idx > 0 && try_parse_sigil_prefixed(ctx, slo, shi, depth) {
                continue;
            }
            if rel_idx > 0
                && can_start_rust_type(ctx.lexed, &ctx.scratch.matching_close, slo, shi)
                && try_parse_and_record(ctx, slo..shi, FragmentEntryPoint::Type)
            {
                continue;
            }
            descend_into_bracket_groups(ctx, slo..shi, depth + 1);
        }
        ctx.scratch.seg_pool.truncate(segs_start);
        return;
    }
    ctx.scratch.seg_pool.truncate(segs_start);

    // 4. Descend into any top-level bracketed groups `( ... )`, `[ ... ]`, `{ ... }` inside `lo..hi`!
    descend_into_bracket_groups(ctx, lo..hi, depth + 1);
}

#[inline]
fn try_parse_sigil_prefixed(
    ctx: &mut ExtractCtx<'_, '_>,
    lo: usize,
    hi: usize,
    depth: usize,
) -> bool {
    !ctx.mode.is_meta_item_mode()
        && lo + 1 < hi
        && matches!(
            ctx.lexed.kind(lo),
            SyntaxKind::QUESTION | SyntaxKind::PERCENT
        )
        && try_parse_lookahead(ctx, (lo + 1)..hi, depth)
}

fn descend_into_bracket_groups(
    ctx: &mut ExtractCtx<'_, '_>,
    range: Range<usize>,
    next_depth: usize,
) {
    if next_depth > MAX_FRAGMENT_DEPTH {
        return;
    }
    let mut idx = range.start;
    while idx < range.end {
        if ctx.over_budget() {
            return;
        }
        if let Some(close_idx) = close_at(&ctx.scratch.matching_close, idx)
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
    matching_close: &[u32],
    lo: usize,
    hi: usize,
) -> bool {
    if lo >= hi || close_at(matching_close, lo) != Some(hi - 1) {
        return false;
    }
    match lexed.kind(lo) {
        SyntaxKind::L_CURLY => is_json_key_value_prefix(lexed, lo + 1, hi - 1),
        SyntaxKind::L_BRACK => {
            let Some(inner_first) = next_non_trivia_index(lexed, lo + 1, hi - 1) else {
                return false;
            };
            lexed.kind(inner_first) == SyntaxKind::L_CURLY
                && close_at(matching_close, inner_first).is_some_and(|c| {
                    c < hi - 1 && is_json_key_value_prefix(lexed, inner_first + 1, c)
                })
        }
        _ => false,
    }
}

/// Fast O(1) guard before attempting a fallback `FragmentEntryPoint::Type` parse after `:`.
fn can_start_rust_type(
    lexed: &LexedBuffer<'_>,
    matching_close: &[u32],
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
    matching_close: &[u32],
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
        let Some(rbrack) = close_at(matching_close, lbrack) else {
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
fn try_parse_lookahead(ctx: &mut ExtractCtx<'_, '_>, range: Range<usize>, depth: usize) -> bool {
    let Some((lo, hi)) = trim_trivia_tok_range(ctx.lexed, range) else {
        return false;
    };
    if ctx.mode.is_meta_item_mode() {
        return try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::MetaItem);
    }

    // Skip doomed full-slice Rust parses on JSON-style `"key": value`, `{ "key": ... }`, and
    // `[ { "key": ... } ]` structures in O(1).
    if is_json_key_value_prefix(ctx.lexed, lo, hi)
        || is_likely_json_container(ctx.lexed, &ctx.scratch.matching_close, lo, hi)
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
            skip_leading_inner_attrs(ctx.lexed, &ctx.scratch.matching_close, lo, hi);
        if !inner_bracks.is_empty()
            && rest_lo < hi
            && try_parse_and_record(ctx, rest_lo..hi, FragmentEntryPoint::MacroItems)
        {
            for flag in &mut ctx.scratch.tok_flags[lo..rest_lo] {
                *flag |= TOK_COVERED;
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
    if has_top_level_semicolon(ctx.lexed, &ctx.scratch.matching_close, lo..hi) {
        return try_parse_and_record(ctx, lo..hi, FragmentEntryPoint::MacroStmts);
    }

    false
}

fn try_parse_and_record(
    ctx: &mut ExtractCtx<'_, '_>,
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
        for flag in &mut ctx.scratch.tok_flags[lo..hi] {
            *flag |= TOK_PARSED | TOK_COVERED;
        }
        return true;
    }

    // Fast-path: single atomic literal (`"msg"`, `0`, `true`) or plain non-contextual `IDENT` (`x`)
    // under `Expr` cannot match any rule when `opts` indicates no atomic-expr rule is active, and
    // can never host nested macros — avoid `Input` + `TopEntryPoint::Expr::parse` + `GreenNode`!
    if lo + 1 == hi
        && entry == FragmentEntryPoint::Expr
        && ((ctx.opts.skip_atomic_literals && ctx.lexed.is_atomic_literal(lo))
            || (ctx.opts.skip_atomic_idents && ctx.lexed.is_plain_ident(lo)))
    {
        ctx.budget_used = ctx.budget_used.saturating_add(1);
        ctx.mark_parsed(lo, hi, byte_lo, byte_hi);
        return true;
    }

    match ctx.lexed.parse_slice_checked(
        lo..hi,
        entry,
        &mut ctx.budget_used,
        &mut ctx.scratch.node_cache,
        ctx.opts.filter,
    ) {
        SliceParseOutcome::Failed => false,
        SliceParseOutcome::ParsedSkipped => {
            ctx.mark_parsed(lo, hi, byte_lo, byte_hi);
            true
        }
        SliceParseOutcome::ParsedNode {
            root,
            byte_start,
            has_nested_macro_or_attr,
        } => {
            ctx.mark_parsed(lo, hi, byte_lo, byte_hi);
            let source_kind = ctx.source_kind();
            let host_node = ctx.host_node.get();
            ctx.scratch.macro_out.push(ExtractedFragment {
                root,
                body_offset: ctx.inner_body_base + byte_start,
                host_node,
                intermediate_hosts: Vec::new(),
                source_kind,
                inherited_in_const: None,
                has_nested_macro_or_attr,
            });
            true
        }
    }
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

#[inline]
fn is_split_fat_arrow_at(lexed: &LexedBuffer<'_>, i: usize, end: usize) -> bool {
    lexed.kind(i) == SyntaxKind::EQ
        && i + 1 < end
        && lexed.kind(i + 1) == SyntaxKind::R_ANGLE
        && lexed.text_range(i).end == lexed.text_range(i + 1).start
}

fn split_top_level_into(
    lexed: &LexedBuffer<'_>,
    matching_close: &[u32],
    range: Range<usize>,
    mode: SplitMode,
    segs: &mut Vec<Range<usize>>,
) {
    let mut seg_start = range.start;
    let mut i = range.start;
    let mut turbofish_depth = 0usize;

    while i < range.end {
        if let Some(close_idx) = close_at(matching_close, i)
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

        let sep_len = match mode {
            SplitMode::CommaOnly => usize::from(k == SyntaxKind::COMMA),
            SplitMode::CommaSemiFatArrow => {
                if matches!(
                    k,
                    SyntaxKind::COMMA | SyntaxKind::SEMICOLON | SyntaxKind::FAT_ARROW
                ) {
                    1
                } else if is_split_fat_arrow_at(lexed, i, range.end) {
                    2
                } else {
                    0
                }
            }
            SplitMode::ColonAndAssign => usize::from(
                is_standalone_colon(lexed, i, range.clone())
                    || is_standalone_assign_eq(lexed, i, range.clone()),
            ),
        };

        if sep_len > 0 {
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
}

/// Finds the first top-level `if` keyword after a pattern prefix (`Pat if <guard>`) inside `range`,
/// aborting if a standalone `=` or `:` appears first so `key = if ...` / `pat = fut` is untouched.
fn find_top_level_pat_guard_if(
    lexed: &LexedBuffer<'_>,
    matching_close: &[u32],
    range: Range<usize>,
) -> Option<usize> {
    let mut i = range.start;
    while i < range.end {
        if let Some(close_idx) = close_at(matching_close, i)
            && close_idx < range.end
        {
            i = close_idx + 1;
            continue;
        }
        let k = lexed.kind(i);
        if k == SyntaxKind::IF_KW && i > range.start {
            return Some(i);
        }
        if is_standalone_colon(lexed, i, range.clone())
            || is_standalone_assign_eq(lexed, i, range.clone())
        {
            return None;
        }
        i += 1;
    }
    None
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
    matching_close: &[u32],
    range: Range<usize>,
) -> bool {
    let mut i = range.start;
    while i < range.end {
        if let Some(c) = close_at(matching_close, i)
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

fn fill_matching_close_table(
    lexed: &LexedBuffer<'_>,
    table: &mut Vec<u32>,
    stack: &mut Vec<(usize, SyntaxKind)>,
) {
    table.clear();
    table.resize(lexed.len(), NO_CLOSE);
    stack.clear();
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
                    if let Ok(idx_u32) = u32::try_from(i) {
                        table[open_idx] = idx_u32;
                    }
                }
            }
            _ => {}
        }
    }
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

    #[test]
    fn fragment_filter_skips_unmatched_green_trees_while_keeping_exact_stats_and_float_split() {
        let code = r#"
fn demo(t: ((i32, i32),), v: Vec<i32>) {
    assert_eq!(t.0.1, 42);
    assert_eq!(v.len() + 1, 5);
    assert_eq!(vec![v.iter().count()], vec![1]);
}
"#;
        let ed = RustEdition::Edition2024;
        let parsed = parse_source_file(code, ed);

        let mut seen_unfiltered = FxHashSet::default();
        let mut stats_unfiltered = FragmentStats::default();
        let frags_unfiltered = extract_fragments_from_tree(
            &parsed.root,
            code,
            0,
            ed,
            &mut seen_unfiltered,
            &mut stats_unfiltered,
        );
        assert!(frags_unfiltered.iter().any(|f| f.root.text() == "t.0.1"));

        // Empty filter: skips non-nested, non-FloatSplit fragments (`v.len() + 1`, `42`, `5`)
        // while keeping `macro_fragments_parsed` / `macros_with_unparsed_tokens` 100% identical
        // and still materializing `vec![...]` because `has_nested_macro_or_attr` is true.
        let empty_filter = FragmentFilter {
            active_kinds_mask: [0u64; 8],
            method_wildcard: false,
            method_names: &[],
        };
        let mut seen_filtered = FxHashSet::default();
        let mut stats_filtered = FragmentStats::default();
        let mut scratch = FragmentScratch::new();
        let mut materialized = Vec::new();
        for_each_fragment_in_tree_with_opts(
            FragmentTreeInput {
                root: &parsed.root,
                src: code,
                body_base: 0,
                edition: ed,
            },
            &mut seen_filtered,
            &mut stats_filtered,
            FragmentExtractOpts {
                skip_atomic_literals: true,
                skip_atomic_idents: true,
                skip_attrs: false,
                filter: Some(&empty_filter),
            },
            &mut scratch,
            |frag, _, _| materialized.push(frag),
        );

        assert_eq!(
            stats_filtered.macro_fragments_parsed,
            stats_unfiltered.macro_fragments_parsed
        );
        assert_eq!(
            stats_filtered.macros_with_unparsed_tokens,
            stats_unfiltered.macros_with_unparsed_tokens
        );
        assert_eq!(
            stats_filtered.budget_skipped_macros,
            stats_unfiltered.budget_skipped_macros
        );
        assert!(
            materialized.len() < frags_unfiltered.len(),
            "filtered extraction should materialize fewer fragments than unfiltered ({} vs {})",
            materialized.len(),
            frags_unfiltered.len()
        );
        assert!(
            materialized
                .iter()
                .any(|f| f.has_nested_macro_or_attr && f.root.text().to_string().contains("vec!")),
            "nested macro fragment must still be materialized"
        );
    }

    #[test]
    fn allowlists_assert_matches_and_qualified_std_pin_and_extracts_guards_and_select_arms() {
        assert!(is_allowlisted_pure_macro("assert_matches"));
        assert!(is_allowlisted_pure_macro("std::assert_matches"));
        assert!(is_allowlisted_pure_macro("core::debug_assert_matches"));
        assert!(is_allowlisted_pure_macro("std::pin::pin"));
        assert!(is_allowlisted_pure_macro("core::pin::pin"));
        assert!(!is_allowlisted_pure_macro("pin"));
        assert!(!is_allowlisted_pure_macro("tokio::pin"));

        let code = r#"
fn demo(res: Result<u64, &str>, ready: bool) {
    std::assert_matches!(res, Ok(v) if v == std::time::Duration::from_secs(60).as_secs());
    let _ = matches!(res, Err(s) if s.strip_prefix("a").unwrap_or(s) == "b");
    tokio::select! {
        a = fut1() => {
            let _ = a;
        }
        b = fut2(), if ready && std::time::Duration::from_secs(120).as_secs() > 0 => {
            let _ = b;
        }
    }
}
"#;
        let ed = RustEdition::Edition2024;
        let parsed = parse_source_file(code, ed);
        let mut seen = FxHashSet::default();
        let mut stats = FragmentStats::default();
        let frags = extract_fragments_from_tree(&parsed.root, code, 0, ed, &mut seen, &mut stats);
        assert_eq!(
            stats.macros_with_unparsed_tokens, 0,
            "assert_matches/matches guards and tokio::select! no-comma/guarded arms should parse cleanly"
        );
        assert!(
            frags
                .iter()
                .any(|f| f.root.text().to_string().contains("from_secs(60)")),
            "assert_matches! `if` guard expression must be extracted"
        );
        assert!(
            frags
                .iter()
                .any(|f| f.root.text().to_string().contains("strip_prefix(\"a\")")),
            "matches! `if` guard expression must be extracted"
        );
        assert!(
            frags
                .iter()
                .any(|f| f.root.text().to_string().contains("from_secs(120)")),
            "tokio::select! `, if <guard>` expression must be extracted"
        );
    }
}
