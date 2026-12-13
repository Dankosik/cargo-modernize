use super::green_builder::{
    FastGreenBuilder, FragmentNodeCache, THREAD_TOKEN_CACHES, ThreadTokenCaches,
    with_fast_green_builder,
};
use super::{
    AstNode, GreenTokenSummaryData, MAX_AST_DEPTH, ParsedSource, RustEdition, SyntaxKind,
    SyntaxNode, TextRange, ast, has_doc_fence_marker, is_ident_like, strip_raw_ident,
};
use crate::ident_table::CompiledIdentTable;
use ra_ap_parser::{Input, LexedStr, Output, Step, TopEntryPoint};
use std::ops::Range;

#[inline]
fn is_attachable_trivia_owner(kind: SyntaxKind) -> bool {
    matches!(
        kind,
        SyntaxKind::CONST
            | SyntaxKind::ENUM
            | SyntaxKind::FN
            | SyntaxKind::IMPL
            | SyntaxKind::MACRO_CALL
            | SyntaxKind::MACRO_DEF
            | SyntaxKind::MACRO_RULES
            | SyntaxKind::MODULE
            | SyntaxKind::RECORD_FIELD
            | SyntaxKind::STATIC
            | SyntaxKind::STRUCT
            | SyntaxKind::TRAIT
            | SyntaxKind::TUPLE_FIELD
            | SyntaxKind::TYPE_ALIAS
            | SyntaxKind::UNION
            | SyntaxKind::USE
            | SyntaxKind::VARIANT
            | SyntaxKind::EXTERN_CRATE
    )
}

#[inline]
fn is_outer_comment(text: &str) -> bool {
    if text.starts_with("////") || text.starts_with("/***") {
        return false;
    }
    text.starts_with("///") || text.starts_with("/**")
}

#[inline]
fn is_inner_comment(text: &str) -> bool {
    text.starts_with("//!") || text.starts_with("/*!")
}

#[inline]
fn count_attached_trivias(lexed: &LexedStr<'_>, start: usize, end: usize) -> usize {
    let mut res = 0usize;
    let mut i = 0usize;
    let mut cur = end;
    while cur > start {
        cur -= 1;
        let kind = lexed.kind(cur);
        let text = lexed.text(cur);
        match kind {
            SyntaxKind::WHITESPACE if text.contains("\n\n") => {
                if cur > start
                    && lexed.kind(cur - 1) == SyntaxKind::COMMENT
                    && is_outer_comment(lexed.text(cur - 1))
                {
                    i += 1;
                    continue;
                }
                break;
            }
            SyntaxKind::COMMENT => {
                if is_inner_comment(text) {
                    break;
                }
                res = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    res
}

/// Static-dispatch equivalent of `LexedStr::intersperse_trivia` directly driving `FastGreenBuilder`
/// without `dyn FnMut` indirect calls per token/node.
fn build_green_from_lexed_output(
    lexed: &LexedStr<'_>,
    parser_output: &Output,
    builder: &mut FastGreenBuilder<'_>,
) -> usize {
    #[derive(Clone, Copy)]
    enum State {
        PendingEnter,
        Normal,
        PendingExit,
    }

    let lexed_len = lexed.len();
    let mut pos = 0usize;
    let mut state = State::PendingEnter;
    let mut error_count = 0usize;

    #[inline]
    fn eat_trivias(
        lexed: &LexedStr<'_>,
        lexed_len: usize,
        pos: &mut usize,
        builder: &mut FastGreenBuilder<'_>,
    ) {
        while *pos < lexed_len {
            let kind = lexed.kind(*pos);
            if !kind.is_trivia() {
                break;
            }
            let text = lexed.text(*pos);
            *pos += 1;
            builder.token(kind, text);
        }
    }

    #[inline]
    fn eat_n_trivias(
        lexed: &LexedStr<'_>,
        pos: &mut usize,
        n: usize,
        builder: &mut FastGreenBuilder<'_>,
    ) {
        for _ in 0..n {
            let kind = lexed.kind(*pos);
            debug_assert!(kind.is_trivia());
            let text = lexed.text(*pos);
            *pos += 1;
            builder.token(kind, text);
        }
    }

    for event in parser_output.iter() {
        match event {
            Step::Token {
                kind,
                n_input_tokens,
            } => {
                match std::mem::replace(&mut state, State::Normal) {
                    State::PendingEnter => unreachable!(),
                    State::PendingExit => builder.finish_node(),
                    State::Normal => (),
                }
                eat_trivias(lexed, lexed_len, &mut pos, builder);
                let n = n_input_tokens as usize;
                let text = if n == 1 {
                    lexed.text(pos)
                } else {
                    lexed.range_text(pos..pos + n)
                };
                pos += n;
                builder.token(kind, text);
            }
            Step::FloatSplit {
                ends_in_dot: has_pseudo_dot,
            } => {
                match std::mem::replace(&mut state, State::Normal) {
                    State::PendingEnter => unreachable!(),
                    State::PendingExit => builder.finish_node(),
                    State::Normal => (),
                }
                eat_trivias(lexed, lexed_len, &mut pos, builder);
                let text = lexed.text(pos);
                match text.split_once('.') {
                    Some((left, right)) => {
                        assert!(!left.is_empty());
                        builder.start_node(SyntaxKind::NAME_REF);
                        builder.token(SyntaxKind::INT_NUMBER, left);
                        builder.finish_node();
                        // Move exit up; original exit was elided by parser.
                        builder.finish_node();
                        builder.token(SyntaxKind::DOT, ".");
                        if has_pseudo_dot {
                            assert!(right.is_empty(), "{left}.{right}");
                            state = State::Normal;
                        } else {
                            assert!(!right.is_empty(), "{left}.{right}");
                            builder.start_node(SyntaxKind::NAME_REF);
                            builder.token(SyntaxKind::INT_NUMBER, right);
                            builder.finish_node();
                            state = State::PendingExit;
                        }
                    }
                    None => {
                        error_count += 1;
                        builder.start_node(SyntaxKind::ERROR);
                        builder.token(SyntaxKind::FLOAT_NUMBER, text);
                        builder.finish_node();
                        builder.finish_node();
                        state = if has_pseudo_dot {
                            State::Normal
                        } else {
                            State::PendingExit
                        };
                    }
                }
                pos += 1;
            }
            Step::Enter { kind } => {
                match std::mem::replace(&mut state, State::Normal) {
                    State::PendingEnter => {
                        builder.start_node(kind);
                        continue;
                    }
                    State::PendingExit => builder.finish_node(),
                    State::Normal => (),
                }
                if pos < lexed_len && lexed.kind(pos).is_trivia() {
                    if is_attachable_trivia_owner(kind) {
                        let mut end = pos + 1;
                        while end < lexed_len && lexed.kind(end).is_trivia() {
                            end += 1;
                        }
                        let n_trivias = end - pos;
                        let n_attached = count_attached_trivias(lexed, pos, end);
                        eat_n_trivias(lexed, &mut pos, n_trivias - n_attached, builder);
                        builder.start_node(kind);
                        eat_n_trivias(lexed, &mut pos, n_attached, builder);
                    } else {
                        eat_trivias(lexed, lexed_len, &mut pos, builder);
                        builder.start_node(kind);
                    }
                } else {
                    builder.start_node(kind);
                }
            }
            Step::Exit => match std::mem::replace(&mut state, State::PendingExit) {
                State::PendingEnter => unreachable!(),
                State::PendingExit => builder.finish_node(),
                State::Normal => (),
            },
            Step::Error { .. } => {
                error_count += 1;
            }
        }
    }

    match state {
        State::PendingExit => {
            eat_trivias(lexed, lexed_len, &mut pos, builder);
            builder.finish_node();
        }
        State::PendingEnter | State::Normal => unreachable!(),
    }

    error_count
}

/// Parses a complete Rust source text (after stripping UTF-8 BOM if any) using `edition`.
///
/// Builds the `rowan::GreenNode` directly via `FastGreenBuilder` instead of going through
/// `ra_ap_syntax::SourceFile::parse` / `Parse<T>`, avoiding `ParseNodeDropper`'s background drop
/// thread (which drains queued green trees and sleeps 100 ms between batches), skipping
/// `Parse::errors()`'s post-parse `ra_ap_syntax::validation::validate` red-tree pass, and
/// replacing `rowan::NodeCache`'s per-file hash-table deduplication (and recursive `node_hash` on
/// rehash) with direct-mapped token/1-child caches.
pub(crate) fn parse_source_file(body: &str, edition: RustEdition) -> ParsedSource {
    let ra_ed = edition.to_ra();
    let lexed = LexedStr::new(ra_ed, body);
    let parser_input = lexed.to_input(ra_ed);
    let parser_output = TopEntryPoint::SourceFile.parse(&parser_input);
    drop(parser_input);

    let mut error_count = 0usize;
    let green = with_fast_green_builder(lexed.len(), |builder| {
        error_count = build_green_from_lexed_output(&lexed, &parser_output, builder);
        builder.finish()
    });
    error_count += lexed.errors().count();

    ParsedSource {
        root: SyntaxNode::new_root(green),
        error_count,
    }
}

/// Result of lexing and parsing a source file into `ra_ap_parser::Output` plus a precomputed
/// `GreenTokenSummaryData`, BEFORE building any `rowan::GreenNode` heap tree.
///
/// Callers can check whether any rule or doc pass actually needs the AST and drop this handle
/// directly without ever running `FastGreenBuilder` or dropping a `GreenNode` tree.
pub(crate) struct LazyParsedSource<'a> {
    lexed: LexedStr<'a>,
    parser_output: Output,
    pub(crate) error_count: usize,
}

impl LazyParsedSource<'_> {
    /// Materializes the `rowan::GreenNode` and `SyntaxNode` root using static-dispatch
    /// `build_green_from_lexed_output`.
    pub(crate) fn materialize_green(self) -> ParsedSource {
        let mut error_count = 0usize;
        let green = with_fast_green_builder(self.lexed.len(), |builder| {
            error_count = build_green_from_lexed_output(&self.lexed, &self.parser_output, builder);
            builder.finish()
        });
        error_count += self.lexed.errors().count();
        debug_assert_eq!(error_count, self.error_count);
        ParsedSource {
            root: SyntaxNode::new_root(green),
            error_count,
        }
    }
}

/// Counts exact `FloatSplit` errors when a file contains both a dotless `FLOAT_NUMBER` (e.g. `1e0`)
/// and a parser `Step::FloatSplit` event, mirroring `build_green_from_lexed_output` with zero allocations.
fn count_exact_float_split_errors(lexed: &LexedStr<'_>, parser_output: &Output) -> usize {
    let lexed_len = lexed.len();
    let mut pos = 0usize;
    let mut errs = 0usize;
    for event in parser_output.iter() {
        match event {
            Step::Token { n_input_tokens, .. } => {
                while pos < lexed_len && lexed.kind(pos).is_trivia() {
                    pos += 1;
                }
                pos += n_input_tokens as usize;
            }
            Step::FloatSplit { .. } => {
                while pos < lexed_len && lexed.kind(pos).is_trivia() {
                    pos += 1;
                }
                if pos < lexed_len && !lexed.text(pos).as_bytes().contains(&b'.') {
                    errs += 1;
                }
                pos += 1;
            }
            Step::Enter { .. } | Step::Exit | Step::Error { .. } => {}
        }
    }
    errs
}

/// Fast lex-only summary producing a mathematically sound superset of post-parse `token_kinds`
/// and exact `ident_bits` without running `ra_ap_parser` or allocating any `GreenNode`s.
/// Used to skip both `ra_ap_parser` passes on doc blocks when `!opts.eager_stats` and no rule can match.
pub(crate) fn lex_token_summary(
    body: &str,
    edition: RustEdition,
    ident_lookup: &CompiledIdentTable,
) -> GreenTokenSummaryData {
    let ra_ed = edition.to_ra();
    let lexed = LexedStr::new(ra_ed, body);
    let lexed_len = lexed.len();

    let mut summary = GreenTokenSummaryData {
        ident_bits: [0u64; 8],
        token_kinds: [0u64; 8],
        // Unknown node kinds before parsing -> set all bits so node-kind pruning stays conservative.
        node_kinds: [u64::MAX; 8],
        has_macro_or_attr_tt: false,
        has_fenced_doc_comment: false,
        has_msrv_attr_ident: false,
        string_token_ranges: Vec::new(),
        fenced_doc_spans: Vec::new(),
    };

    #[inline]
    fn set_tok(bits: &mut [u64; 8], kind: SyntaxKind) {
        let idx = kind as usize;
        if idx < 512 {
            bits[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    let mut prev_kind = SyntaxKind::TOMBSTONE;
    let mut prev_was_joint = false;

    for i in 0..lexed_len {
        let kind = lexed.kind(i);
        set_tok(&mut summary.token_kinds, kind);
        if kind.is_trivia() {
            prev_was_joint = false;
            prev_kind = SyntaxKind::TOMBSTONE;
            continue;
        }
        if kind == SyntaxKind::IDENT {
            let text = lexed.text(i);
            ident_lookup.record_ident(
                strip_raw_ident(text),
                &mut summary.ident_bits,
                &mut summary.has_msrv_attr_ident,
            );
            if let Some(kw) = SyntaxKind::from_contextual_keyword(text, ra_ed) {
                set_tok(&mut summary.token_kinds, kw);
            }
            prev_was_joint = false;
            prev_kind = kind;
            continue;
        }
        if is_ident_like(kind) {
            ident_lookup.record_ident(
                strip_raw_ident(lexed.text(i)),
                &mut summary.ident_bits,
                &mut summary.has_msrv_attr_ident,
            );
        } else if kind == SyntaxKind::FLOAT_NUMBER {
            set_tok(&mut summary.token_kinds, SyntaxKind::INT_NUMBER);
            set_tok(&mut summary.token_kinds, SyntaxKind::DOT);
        } else if matches!(kind, SyntaxKind::BANG | SyntaxKind::POUND) {
            summary.has_macro_or_attr_tt = true;
        }

        if prev_was_joint {
            let glued = match (prev_kind, kind) {
                (SyntaxKind::EQ, SyntaxKind::EQ) => Some(SyntaxKind::EQ2),
                (SyntaxKind::BANG, SyntaxKind::EQ) => Some(SyntaxKind::NEQ),
                (SyntaxKind::AMP, SyntaxKind::AMP) => Some(SyntaxKind::AMP2),
                (SyntaxKind::PIPE, SyntaxKind::PIPE) => Some(SyntaxKind::PIPE2),
                (SyntaxKind::COLON, SyntaxKind::COLON) => Some(SyntaxKind::COLON2),
                (SyntaxKind::DOT, SyntaxKind::DOT) => Some(SyntaxKind::DOT2),
                (SyntaxKind::MINUS, SyntaxKind::R_ANGLE) => Some(SyntaxKind::THIN_ARROW),
                (SyntaxKind::EQ, SyntaxKind::R_ANGLE) => Some(SyntaxKind::FAT_ARROW),
                (SyntaxKind::L_ANGLE, SyntaxKind::EQ) => Some(SyntaxKind::LTEQ),
                (SyntaxKind::R_ANGLE, SyntaxKind::EQ) => Some(SyntaxKind::GTEQ),
                (SyntaxKind::L_ANGLE, SyntaxKind::L_ANGLE) => Some(SyntaxKind::SHL),
                (SyntaxKind::R_ANGLE, SyntaxKind::R_ANGLE) => Some(SyntaxKind::SHR),
                (SyntaxKind::PLUS, SyntaxKind::EQ) => Some(SyntaxKind::PLUSEQ),
                (SyntaxKind::MINUS, SyntaxKind::EQ) => Some(SyntaxKind::MINUSEQ),
                (SyntaxKind::STAR, SyntaxKind::EQ) => Some(SyntaxKind::STAREQ),
                (SyntaxKind::SLASH, SyntaxKind::EQ) => Some(SyntaxKind::SLASHEQ),
                (SyntaxKind::PERCENT, SyntaxKind::EQ) => Some(SyntaxKind::PERCENTEQ),
                (SyntaxKind::AMP, SyntaxKind::EQ) => Some(SyntaxKind::AMPEQ),
                (SyntaxKind::PIPE, SyntaxKind::EQ) => Some(SyntaxKind::PIPEEQ),
                (SyntaxKind::CARET, SyntaxKind::EQ) => Some(SyntaxKind::CARETEQ),
                _ => None,
            };
            if let Some(g) = glued {
                set_tok(&mut summary.token_kinds, g);
            }
            if prev_kind == SyntaxKind::DOT && kind == SyntaxKind::DOT {
                set_tok(&mut summary.token_kinds, SyntaxKind::DOT2EQ);
                set_tok(&mut summary.token_kinds, SyntaxKind::DOT3);
            } else if prev_kind == SyntaxKind::L_ANGLE && kind == SyntaxKind::L_ANGLE {
                set_tok(&mut summary.token_kinds, SyntaxKind::SHLEQ);
            } else if prev_kind == SyntaxKind::R_ANGLE && kind == SyntaxKind::R_ANGLE {
                set_tok(&mut summary.token_kinds, SyntaxKind::SHREQ);
            }
        }

        prev_was_joint = true;
        prev_kind = kind;
    }

    summary
}

/// Fused lex -> `Input` + lexical summary + `TopEntryPoint::SourceFile.parse` + linear `Output`
/// summary scan, deferring `rowan::GreenNode` construction until `LazyParsedSource::materialize_green`.
pub(crate) fn parse_source_file_lazy<'a>(
    body: &'a str,
    edition: RustEdition,
    collect_string_ranges: bool,
    ident_lookup: &CompiledIdentTable,
) -> (LazyParsedSource<'a>, GreenTokenSummaryData) {
    let ra_ed = edition.to_ra();
    let lexed = LexedStr::new(ra_ed, body);
    let lexed_len = lexed.len();

    let mut summary = GreenTokenSummaryData {
        ident_bits: [0u64; 8],
        token_kinds: [0u64; 8],
        node_kinds: [0u64; 8],
        has_macro_or_attr_tt: false,
        has_fenced_doc_comment: false,
        has_msrv_attr_ident: false,
        string_token_ranges: Vec::new(),
        fenced_doc_spans: Vec::new(),
    };

    // Track contiguous fenced doc-comment groups in source order so `for_each_fenced_doc_group_green_in_spans`
    // can skip all non-overlapping AST subtrees in O(log N) instead of walking the full file tree.
    let mut doc_group_kind: Option<SyntaxKind> = None;
    let mut doc_group_start: u32 = 0;
    let mut doc_group_end: u32 = 0;
    let mut doc_group_has_fence = false;
    let mut has_dotless_float = false;

    #[inline]
    fn flush_doc_span(
        doc_group_kind: &mut Option<SyntaxKind>,
        doc_group_start: u32,
        doc_group_end: u32,
        doc_group_has_fence: &mut bool,
        summary: &mut GreenTokenSummaryData,
    ) {
        if *doc_group_has_fence {
            summary.has_fenced_doc_comment = true;
            summary
                .fenced_doc_spans
                .push((doc_group_start, doc_group_end));
        }
        *doc_group_kind = None;
        *doc_group_has_fence = false;
    }

    // Build `ra_ap_parser::Input` in the exact same loop as lexical summary collection so
    // `LexedStr` is scanned once and `ident_lookup.record_ident` hits hot L1 token slices.
    let mut input = Input::with_capacity(lexed_len);
    let mut was_joint = false;
    for i in 0..lexed_len {
        let kind = lexed.kind(i);
        if kind.is_trivia() {
            was_joint = false;
            let k_idx = kind as usize;
            if k_idx < 512 {
                summary.token_kinds[k_idx / 64] |= 1u64 << (k_idx % 64);
            }
            if doc_group_kind.is_some() {
                if kind == SyntaxKind::WHITESPACE {
                    let mut nl = 0usize;
                    for &b in lexed.text(i).as_bytes() {
                        if b == b'\n' {
                            nl += 1;
                            if nl >= 2 {
                                flush_doc_span(
                                    &mut doc_group_kind,
                                    doc_group_start,
                                    doc_group_end,
                                    &mut doc_group_has_fence,
                                    &mut summary,
                                );
                                break;
                            }
                        }
                    }
                } else {
                    flush_doc_span(
                        &mut doc_group_kind,
                        doc_group_start,
                        doc_group_end,
                        &mut doc_group_has_fence,
                        &mut summary,
                    );
                }
            }
        } else if kind == SyntaxKind::IDENT {
            if doc_group_kind.is_some() {
                flush_doc_span(
                    &mut doc_group_kind,
                    doc_group_start,
                    doc_group_end,
                    &mut doc_group_has_fence,
                    &mut summary,
                );
            }
            let token_text = lexed.text(i);
            ident_lookup.record_ident(
                strip_raw_ident(token_text),
                &mut summary.ident_bits,
                &mut summary.has_msrv_attr_ident,
            );
            input.push_ident(
                SyntaxKind::from_contextual_keyword(token_text, ra_ed).unwrap_or(SyntaxKind::IDENT),
                ra_ed,
            );
        } else {
            if matches!(
                kind,
                SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
            ) {
                if doc_group_kind.is_some_and(|prev| prev != kind) {
                    flush_doc_span(
                        &mut doc_group_kind,
                        doc_group_start,
                        doc_group_end,
                        &mut doc_group_has_fence,
                        &mut summary,
                    );
                }
                let r = lexed.text_range(i);
                if doc_group_kind.is_none() {
                    doc_group_kind = Some(kind);
                    doc_group_start = r.start as u32;
                }
                doc_group_end = r.end as u32;
                if !doc_group_has_fence && has_doc_fence_marker(lexed.text(i)) {
                    doc_group_has_fence = true;
                }
            } else {
                if doc_group_kind.is_some() {
                    flush_doc_span(
                        &mut doc_group_kind,
                        doc_group_start,
                        doc_group_end,
                        &mut doc_group_has_fence,
                        &mut summary,
                    );
                }
                if is_ident_like(kind) {
                    ident_lookup.record_ident(
                        strip_raw_ident(lexed.text(i)),
                        &mut summary.ident_bits,
                        &mut summary.has_msrv_attr_ident,
                    );
                } else if collect_string_ranges
                    && matches!(
                        kind,
                        SyntaxKind::STRING | SyntaxKind::BYTE_STRING | SyntaxKind::C_STRING
                    )
                {
                    let r = lexed.text_range(i);
                    summary.string_token_ranges.push(TextRange::new(
                        (r.start as u32).into(),
                        (r.end as u32).into(),
                    ));
                }
            }
            if was_joint {
                input.was_joint();
            }
            input.push(kind, ra_ed);
            if kind == SyntaxKind::FLOAT_NUMBER {
                let txt = lexed.text(i);
                if !txt.as_bytes().contains(&b'.') {
                    has_dotless_float = true;
                }
                if !txt.ends_with('.') {
                    input.was_joint();
                } else {
                    was_joint = false;
                }
            } else {
                was_joint = true;
            }
        }
    }
    if doc_group_kind.is_some() {
        flush_doc_span(
            &mut doc_group_kind,
            doc_group_start,
            doc_group_end,
            &mut doc_group_has_fence,
            &mut summary,
        );
    }

    let parser_output = TopEntryPoint::SourceFile.parse(&input);
    drop(input);

    // Linear scan over flat `Output` events to collect exact post-parse `token_kinds`,
    // `node_kinds`, `has_macro_or_attr_tt`, and `parser_errors` without allocating GreenNodes.
    #[derive(Clone, Copy)]
    enum ScanState {
        PendingEnter,
        Normal,
        PendingExit,
    }

    let mut stack_inline = [SyntaxKind::TOMBSTONE; 128];
    let mut stack_len = 0usize;
    let mut stack_overflow: Vec<SyntaxKind> = Vec::new();
    let mut state = ScanState::PendingEnter;
    let mut parser_errors = 0usize;
    let mut saw_float_split = false;

    #[inline]
    fn stack_push(
        inline: &mut [SyntaxKind; 128],
        len: &mut usize,
        overflow: &mut Vec<SyntaxKind>,
        k: SyntaxKind,
    ) {
        if *len < inline.len() {
            inline[*len] = k;
        } else {
            overflow.push(k);
        }
        *len += 1;
    }

    #[inline]
    fn stack_pop(len: &mut usize, overflow: &mut Vec<SyntaxKind>) {
        if *len > 0 {
            *len -= 1;
            if *len >= 128 {
                overflow.pop();
            }
        }
    }

    #[inline]
    fn stack_last(
        inline: &[SyntaxKind; 128],
        len: usize,
        overflow: &[SyntaxKind],
    ) -> Option<SyntaxKind> {
        if len == 0 {
            None
        } else if len <= inline.len() {
            Some(inline[len - 1])
        } else {
            overflow.last().copied()
        }
    }

    for event in parser_output.iter() {
        match event {
            Step::Token { kind, .. } => {
                if matches!(state, ScanState::PendingExit) {
                    stack_pop(&mut stack_len, &mut stack_overflow);
                }
                state = ScanState::Normal;
                let k_idx = kind as usize;
                if k_idx < 512 {
                    summary.token_kinds[k_idx / 64] |= 1u64 << (k_idx % 64);
                }
                if kind == SyntaxKind::EQ2 {
                    let eq_idx = SyntaxKind::EQ as usize;
                    summary.token_kinds[eq_idx / 64] |= 1u64 << (eq_idx % 64);
                }
            }
            Step::FloatSplit { ends_in_dot } => {
                saw_float_split = true;
                if matches!(state, ScanState::PendingExit) {
                    stack_pop(&mut stack_len, &mut stack_overflow);
                }
                // `do_float_split` moves the enclosing exit up by one node.
                stack_pop(&mut stack_len, &mut stack_overflow);
                state = if ends_in_dot {
                    ScanState::Normal
                } else {
                    ScanState::PendingExit
                };
                for tk in [
                    SyntaxKind::INT_NUMBER,
                    SyntaxKind::DOT,
                    SyntaxKind::FLOAT_NUMBER,
                ] {
                    let k_idx = tk as usize;
                    summary.token_kinds[k_idx / 64] |= 1u64 << (k_idx % 64);
                }
                let n_idx = SyntaxKind::NAME_REF as usize;
                summary.node_kinds[n_idx / 64] |= 1u64 << (n_idx % 64);
            }
            Step::Enter { kind } => {
                if matches!(state, ScanState::PendingExit) {
                    stack_pop(&mut stack_len, &mut stack_overflow);
                }
                state = ScanState::Normal;
                let n_idx = kind as usize;
                if n_idx < 512 {
                    summary.node_kinds[n_idx / 64] |= 1u64 << (n_idx % 64);
                }
                if kind == SyntaxKind::TOKEN_TREE
                    && let Some(parent_kind) = stack_last(&stack_inline, stack_len, &stack_overflow)
                    && (parent_kind == SyntaxKind::MACRO_CALL || ast::Meta::can_cast(parent_kind))
                {
                    summary.has_macro_or_attr_tt = true;
                }
                stack_push(&mut stack_inline, &mut stack_len, &mut stack_overflow, kind);
            }
            Step::Exit => {
                if matches!(state, ScanState::PendingExit) {
                    stack_pop(&mut stack_len, &mut stack_overflow);
                }
                state = ScanState::PendingExit;
            }
            Step::Error { .. } => {
                parser_errors += 1;
            }
        }
    }

    if saw_float_split && has_dotless_float {
        let float_errs = count_exact_float_split_errors(&lexed, &parser_output);
        if float_errs > 0 {
            let e_idx = SyntaxKind::ERROR as usize;
            summary.node_kinds[e_idx / 64] |= 1u64 << (e_idx % 64);
            parser_errors += float_errs;
        }
    }

    let error_count = parser_errors + lexed.errors().count();
    (
        LazyParsedSource {
            lexed,
            parser_output,
            error_count,
        },
        summary,
    )
}

/// Single-pass fused parse + token summary builder (eagerly materializing the `GreenNode` tree).
#[cfg(test)]
pub(crate) fn parse_source_file_with_summary(
    body: &str,
    edition: RustEdition,
    collect_string_ranges: bool,
    ident_lookup: &CompiledIdentTable,
) -> (ParsedSource, GreenTokenSummaryData) {
    let (lazy, summary) =
        parse_source_file_lazy(body, edition, collect_string_ranges, ident_lookup);
    (lazy.materialize_green(), summary)
}

/// Entry points used for fragment parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FragmentEntryPoint {
    Expr,
    MacroStmts,
    MacroItems,
    Pattern,
    Type,
    MetaItem,
}

impl FragmentEntryPoint {
    const fn to_ra(self) -> TopEntryPoint {
        match self {
            Self::Expr => TopEntryPoint::Expr,
            Self::MacroStmts => TopEntryPoint::MacroStmts,
            Self::MacroItems => TopEntryPoint::MacroItems,
            Self::Pattern => TopEntryPoint::Pattern,
            Self::Type => TopEntryPoint::Type,
            Self::MetaItem => TopEntryPoint::MetaItem,
        }
    }
}

/// Parses a standalone snippet string at `entry` with `edition` without `catch_unwind`.
/// Returns `Ok(SyntaxNode)` iff there are zero lexing and grammar errors.
pub(crate) fn parse_snippet(
    text: &str,
    entry: FragmentEntryPoint,
    edition: RustEdition,
) -> Result<SyntaxNode, String> {
    let lexed = LexedBuffer::new(text, edition);
    if lexed.is_empty() {
        return Err("empty snippet".to_string());
    }
    let mut consumed = 0usize;
    lexed
        .parse_slice(0..lexed.len(), entry, &mut consumed)
        .map(|(node, _offset)| node)
        .ok_or_else(|| format!("failed to parse snippet as {entry:?}"))
}

/// Single-lex token buffer over a `&str` (`LexedStr`), supporting O(1)-sliced fragment parsing
/// that checks `Output` errors BEFORE allocating `GreenNodeBuilder`.
pub(crate) struct LexedBuffer<'a> {
    raw: &'a str,
    lexed: LexedStr<'a>,
    edition: RustEdition,
}

impl<'a> LexedBuffer<'a> {
    pub(crate) fn new(text: &'a str, edition: RustEdition) -> Self {
        Self {
            raw: text,
            lexed: LexedStr::new(edition.to_ra(), text),
            edition,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.lexed.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.lexed.is_empty()
    }

    #[inline]
    pub(crate) fn kind(&self, idx: usize) -> SyntaxKind {
        self.lexed.kind(idx)
    }

    #[inline]
    pub(crate) fn has_error(&self, idx: usize) -> bool {
        self.lexed.error(idx).is_some()
    }

    /// Returns `true` when token `idx` is a single atomic literal guaranteed to parse cleanly as
    /// `TopEntryPoint::Expr` with zero errors (when `has_error(idx)` is false).
    #[inline]
    pub(crate) fn is_atomic_literal(&self, idx: usize) -> bool {
        !self.has_error(idx)
            && matches!(
                self.lexed.kind(idx),
                SyntaxKind::INT_NUMBER
                    | SyntaxKind::FLOAT_NUMBER
                    | SyntaxKind::STRING
                    | SyntaxKind::BYTE_STRING
                    | SyntaxKind::C_STRING
                    | SyntaxKind::CHAR
                    | SyntaxKind::BYTE
                    | SyntaxKind::TRUE_KW
                    | SyntaxKind::FALSE_KW
            )
    }

    /// Returns `true` when token `idx` is a plain non-contextual `IDENT` guaranteed to parse cleanly
    /// as a single-segment `PATH_EXPR` under `TopEntryPoint::Expr`.
    #[inline]
    pub(crate) fn is_plain_ident(&self, idx: usize) -> bool {
        !self.has_error(idx)
            && self.lexed.kind(idx) == SyntaxKind::IDENT
            && SyntaxKind::from_contextual_keyword(self.lexed.text(idx), self.edition.to_ra())
                .is_none()
    }

    #[inline]
    pub(crate) fn text(&self, idx: usize) -> &'a str {
        &self.raw[self.lexed.text_range(idx)]
    }

    #[inline]
    pub(crate) fn text_range(&self, idx: usize) -> Range<usize> {
        self.lexed.text_range(idx)
    }
}

/// Active rule filter passed into `LexedBuffer::parse_slice_checked` so fragments that parse
/// cleanly with zero errors, zero nested `MACRO_CALL`/`ATTR`, depth <= `MAX_AST_DEPTH`, and zero
/// active rule root kinds skip `GreenNode`/`SyntaxNode` allocation completely while keeping exact
/// fragment accounting.
#[derive(Clone, Copy)]
pub(crate) struct FragmentFilter<'a> {
    pub active_kinds_mask: [u64; 8],
    pub method_wildcard: bool,
    pub method_names: &'a [(&'static str, u16, u16)],
}

/// Outcome of `LexedBuffer::parse_slice_checked`.
pub(crate) enum SliceParseOutcome {
    /// Failed to lex/parse cleanly over the full slice.
    Failed,
    /// Parsed cleanly over the full slice with zero errors, depth <= `MAX_AST_DEPTH`, no nested
    /// `MACRO_CALL`/`ATTR`, and no possible active rule match; `GreenNode`/`SyntaxNode` was skipped.
    ParsedSkipped,
    /// Parsed cleanly and materialized as a `SyntaxNode`.
    ParsedNode {
        root: SyntaxNode,
        byte_start: usize,
        has_nested_macro_or_attr: bool,
    },
}

#[inline]
fn slice_has_any_method_name(
    lexed: &LexedStr<'_>,
    tok_range: Range<usize>,
    method_names: &[(&'static str, u16, u16)],
) -> bool {
    for idx in tok_range {
        if is_ident_like(lexed.kind(idx)) {
            let norm = strip_raw_ident(lexed.text(idx));
            let nlen = norm.len();
            if method_names
                .iter()
                .any(|&(m, _, _)| m.len() == nlen && m == norm)
            {
                return true;
            }
        }
    }
    false
}

impl<'a> LexedBuffer<'a> {
    /// Parses a token subrange `tok_range` (`tok_lo..tok_hi`) using `entry` with an ephemeral cache.
    pub(crate) fn parse_slice(
        &self,
        tok_range: Range<usize>,
        entry: FragmentEntryPoint,
        budget_counter: &mut usize,
    ) -> Option<(SyntaxNode, usize)> {
        let mut cache = FragmentNodeCache::new();
        match self.parse_slice_checked(tok_range, entry, budget_counter, &mut cache, None) {
            SliceParseOutcome::ParsedNode {
                root, byte_start, ..
            } => Some((root, byte_start)),
            SliceParseOutcome::Failed | SliceParseOutcome::ParsedSkipped => None,
        }
    }

    /// Parses a token subrange `tok_range` (`tok_lo..tok_hi`) using `entry`, reusing `cache`
    /// across fragments, checking `Output` errors and `filter` BEFORE building any `GreenNode`.
    pub(crate) fn parse_slice_checked(
        &self,
        mut tok_range: Range<usize>,
        entry: FragmentEntryPoint,
        budget_counter: &mut usize,
        cache: &mut FragmentNodeCache,
        filter: Option<&FragmentFilter<'_>>,
    ) -> SliceParseOutcome {
        let ra_ed = self.edition.to_ra();
        // Trim leading and trailing trivia so `root.text_range()` starts at the first real token
        // (or outer doc comment) and ends at the last real token.
        while tok_range.start < tok_range.end && self.lexed.kind(tok_range.start).is_trivia() {
            tok_range.start += 1;
        }
        while tok_range.start < tok_range.end && self.lexed.kind(tok_range.end - 1).is_trivia() {
            tok_range.end -= 1;
        }
        if tok_range.is_empty() {
            return SliceParseOutcome::Failed;
        }

        let span_tokens = tok_range.end - tok_range.start;
        *budget_counter = budget_counter.saturating_add(span_tokens);

        // Reject slices containing lexer errors immediately.
        for idx in tok_range.clone() {
            if self.lexed.error(idx).is_some() {
                return SliceParseOutcome::Failed;
            }
        }

        // Build `ra_ap_parser::Input` for `tok_range` with identical jointness semantics to `LexedStr::to_input`.
        let mut input = Input::with_capacity(span_tokens);
        let mut was_joint = false;
        for idx in tok_range.clone() {
            let kind = self.lexed.kind(idx);
            if kind.is_trivia() {
                was_joint = false;
            } else if kind == SyntaxKind::IDENT {
                let token_text = self.lexed.text(idx);
                input.push_ident(
                    SyntaxKind::from_contextual_keyword(token_text, ra_ed)
                        .unwrap_or(SyntaxKind::IDENT),
                    ra_ed,
                );
            } else {
                if was_joint {
                    input.was_joint();
                }
                input.push(kind, ra_ed);
                if kind == SyntaxKind::FLOAT_NUMBER {
                    if !self.lexed.text(idx).ends_with('.') {
                        input.was_joint();
                    } else {
                        was_joint = false;
                    }
                } else {
                    was_joint = true;
                }
            }
        }

        let input_len = input.len();
        if input_len == 0 {
            return SliceParseOutcome::Failed;
        }

        // Guard against upstream `ra_ap_parser` debug-only assertions (e.g. `depth > 0 || first`
        // when a malformed macro token tree ends with dangling `OUTER_DOC_COMMENT` tokens).
        let Ok(output) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| entry.to_ra().parse(&input)))
        else {
            return SliceParseOutcome::Failed;
        };

        // Single linear pass over `Output`: verify zero grammar errors, full token consumption,
        // balanced single-root tree, max depth, nested `MACRO_CALL`/`ATTR` presence, and active
        // rule root-kind overlap BEFORE allocating any `GreenNode` / `SyntaxNode`.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum CheckState {
            PendingEnter,
            Normal,
            PendingExit,
        }

        let mut state = CheckState::PendingEnter;
        let mut depth = 0usize;
        let mut max_depth = 0usize;
        let mut top_level_items = 0usize;
        let mut consumed_input = 0usize;
        let mut saw_float_split = false;
        let mut has_nested_macro_or_attr = false;
        let mut saw_active_non_method = false;
        let mut saw_method_call = false;
        let mut root_kind: Option<SyntaxKind> = None;

        for step in output.iter() {
            match step {
                Step::Error { .. } => return SliceParseOutcome::Failed,
                Step::Enter { kind } => {
                    if kind == SyntaxKind::ERROR {
                        return SliceParseOutcome::Failed;
                    }
                    match state {
                        CheckState::PendingEnter => {
                            root_kind = Some(kind);
                            top_level_items += 1;
                            depth = 1;
                            max_depth = 1;
                            state = CheckState::Normal;
                        }
                        CheckState::PendingExit => {
                            if depth == 0 {
                                return SliceParseOutcome::Failed;
                            }
                            depth -= 1;
                            if depth == 0 {
                                top_level_items += 1;
                            }
                            depth += 1;
                            max_depth = max_depth.max(depth);
                            state = CheckState::Normal;
                        }
                        CheckState::Normal => {
                            if depth == 0 {
                                top_level_items += 1;
                            }
                            depth += 1;
                            max_depth = max_depth.max(depth);
                        }
                    }
                    if matches!(kind, SyntaxKind::MACRO_CALL | SyntaxKind::ATTR) {
                        has_nested_macro_or_attr = true;
                    }
                    if let Some(f) = filter {
                        let k_idx = kind as usize;
                        if k_idx < 512
                            && (f.active_kinds_mask[k_idx / 64] & (1u64 << (k_idx % 64))) != 0
                        {
                            if kind == SyntaxKind::METHOD_CALL_EXPR {
                                saw_method_call = true;
                            } else {
                                saw_active_non_method = true;
                            }
                        }
                    }
                }
                Step::Token {
                    kind,
                    n_input_tokens,
                } => {
                    if kind == SyntaxKind::ERROR {
                        return SliceParseOutcome::Failed;
                    }
                    match state {
                        CheckState::PendingEnter => return SliceParseOutcome::Failed,
                        CheckState::PendingExit => {
                            if depth == 0 {
                                return SliceParseOutcome::Failed;
                            }
                            depth -= 1;
                            state = CheckState::Normal;
                        }
                        CheckState::Normal => {}
                    }
                    if depth == 0 {
                        top_level_items += 1;
                    }
                    consumed_input += n_input_tokens as usize;
                }
                Step::FloatSplit { ends_in_dot } => {
                    saw_float_split = true;
                    match state {
                        CheckState::PendingEnter => return SliceParseOutcome::Failed,
                        CheckState::PendingExit => {
                            if depth == 0 {
                                return SliceParseOutcome::Failed;
                            }
                            depth -= 1;
                        }
                        CheckState::Normal => {}
                    }
                    if depth == 0 {
                        return SliceParseOutcome::Failed;
                    }
                    // FloatSplit always closes the preceding inner field expr immediately (`depth -= 1`),
                    // and when `!ends_in_dot` sets `PendingExit` to close the outer node on the next step.
                    depth -= 1;
                    state = if ends_in_dot {
                        CheckState::Normal
                    } else {
                        CheckState::PendingExit
                    };
                    consumed_input += 1;
                }
                Step::Exit => match state {
                    CheckState::PendingEnter => return SliceParseOutcome::Failed,
                    CheckState::PendingExit => {
                        if depth == 0 {
                            return SliceParseOutcome::Failed;
                        }
                        depth -= 1;
                    }
                    CheckState::Normal => {
                        state = CheckState::PendingExit;
                    }
                },
            }
        }

        if state != CheckState::PendingExit
            || depth != 1
            || top_level_items != 1
            || root_kind.is_none_or(|k| k == SyntaxKind::ERROR)
            || (!saw_float_split && consumed_input != input_len)
        {
            return SliceParseOutcome::Failed;
        }

        if let Some(f) = filter
            && !has_nested_macro_or_attr
            && !saw_float_split
            && max_depth <= MAX_AST_DEPTH
        {
            let may_match = saw_active_non_method
                || (saw_method_call
                    && (f.method_wildcard
                        || slice_has_any_method_name(
                            &self.lexed,
                            tok_range.clone(),
                            f.method_names,
                        )));
            if !may_match {
                return SliceParseOutcome::ParsedSkipped;
            }
        }

        let byte_start = self.lexed.text_start(tok_range.start);
        let Some(root) = build_slice_syntax_node(&self.lexed, tok_range, &output, cache) else {
            return SliceParseOutcome::Failed;
        };
        if root.kind() == SyntaxKind::ERROR {
            return SliceParseOutcome::Failed;
        }
        SliceParseOutcome::ParsedNode {
            root,
            byte_start,
            has_nested_macro_or_attr,
        }
    }
}

fn build_slice_syntax_node(
    lexed: &LexedStr<'_>,
    tok_range: Range<usize>,
    output: &Output,
    builder: &mut FragmentNodeCache,
) -> Option<SyntaxNode> {
    THREAD_TOKEN_CACHES.with(|caches| {
        build_slice_syntax_node_with_caches(lexed, tok_range, output, builder, caches)
    })
}

fn build_slice_syntax_node_with_caches(
    lexed: &LexedStr<'_>,
    tok_range: Range<usize>,
    output: &Output,
    builder: &mut FragmentNodeCache,
    caches: &ThreadTokenCaches,
) -> Option<SyntaxNode> {
    #[derive(Clone, Copy)]
    enum BuildState {
        PendingEnter,
        Normal,
        PendingExit,
    }

    builder.clear();
    let mut pos = tok_range.start;
    let end = tok_range.end;
    let mut state = BuildState::PendingEnter;
    let mut had_error = false;

    let eat_trivias = |pos: &mut usize, builder: &mut FragmentNodeCache| {
        while *pos < end {
            let kind = lexed.kind(*pos);
            if !kind.is_trivia() {
                break;
            }
            let text = lexed.range_text(*pos..*pos + 1);
            *pos += 1;
            builder.token(caches, kind, text);
        }
    };

    for event in output.iter() {
        match event {
            Step::Token {
                kind,
                n_input_tokens,
            } => {
                match std::mem::replace(&mut state, BuildState::Normal) {
                    BuildState::PendingEnter => return None,
                    BuildState::PendingExit => {
                        if !builder.finish_node() {
                            return None;
                        }
                    }
                    BuildState::Normal => (),
                }
                eat_trivias(&mut pos, builder);
                let n = n_input_tokens as usize;
                if pos + n > end {
                    return None;
                }
                let text = lexed.range_text(pos..pos + n);
                pos += n;
                builder.token(caches, kind, text);
            }
            Step::FloatSplit {
                ends_in_dot: has_pseudo_dot,
            } => {
                match std::mem::replace(&mut state, BuildState::Normal) {
                    BuildState::PendingEnter => return None,
                    BuildState::PendingExit => {
                        if !builder.finish_node() {
                            return None;
                        }
                    }
                    BuildState::Normal => (),
                }
                eat_trivias(&mut pos, builder);
                if pos + 1 > end {
                    return None;
                }
                let text = lexed.range_text(pos..pos + 1);
                pos += 1;
                match text.split_once('.') {
                    Some((left, right)) if !left.is_empty() => {
                        builder.start_node(SyntaxKind::NAME_REF);
                        builder.token(caches, SyntaxKind::INT_NUMBER, left);
                        if !builder.finish_node() || !builder.finish_node() {
                            return None;
                        }
                        builder.token(caches, SyntaxKind::DOT, ".");
                        if has_pseudo_dot {
                            if !right.is_empty() {
                                return None;
                            }
                            state = BuildState::Normal;
                        } else {
                            if right.is_empty() {
                                return None;
                            }
                            builder.start_node(SyntaxKind::NAME_REF);
                            builder.token(caches, SyntaxKind::INT_NUMBER, right);
                            if !builder.finish_node() {
                                return None;
                            }
                            state = BuildState::PendingExit;
                        }
                    }
                    _ => return None,
                }
            }
            Step::Enter { kind } => {
                match std::mem::replace(&mut state, BuildState::Normal) {
                    BuildState::PendingEnter => {
                        builder.start_node(kind);
                        continue;
                    }
                    BuildState::PendingExit => {
                        if !builder.finish_node() {
                            return None;
                        }
                    }
                    BuildState::Normal => (),
                }
                eat_trivias(&mut pos, builder);
                builder.start_node(kind);
            }
            Step::Exit => match std::mem::replace(&mut state, BuildState::PendingExit) {
                BuildState::PendingEnter => return None,
                BuildState::PendingExit => {
                    if !builder.finish_node() {
                        return None;
                    }
                }
                BuildState::Normal => (),
            },
            Step::Error { .. } => {
                had_error = true;
                break;
            }
        }
    }

    if had_error {
        return None;
    }

    match state {
        BuildState::PendingExit => {
            eat_trivias(&mut pos, builder);
            if !builder.finish_node() {
                return None;
            }
        }
        BuildState::PendingEnter | BuildState::Normal => return None,
    }

    if pos != end {
        return None;
    }

    let green = builder.finish()?;
    Some(SyntaxNode::new_root(green))
}
