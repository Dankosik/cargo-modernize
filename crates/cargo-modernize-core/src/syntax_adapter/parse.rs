use super::green_builder::{
    FastGreenBuilder, FragmentNodeCache, THREAD_TOKEN_CACHES, ThreadTokenCaches,
    with_fast_green_builder,
};
use super::{
    AstNode, GreenTokenSummaryData, MAX_AST_DEPTH, ParsedSource, RustEdition, SmallStack,
    SyntaxKind, SyntaxNode, TextRange, ast, has_doc_fence_marker, is_ident_like, strip_raw_ident,
};
use crate::ident_table::CompiledIdentTable;
use ra_ap_parser::{Input, LexedStr, Output, Step, TopEntryPoint};
use std::ops::Range;

#[inline]
fn set_kind_bit(bits: &mut [u64; 8], kind: SyntaxKind) {
    let idx = kind as usize;
    if idx < 512 {
        bits[idx / 64] |= 1u64 << (idx % 64);
    }
}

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

/// Validates and splits a `FLOAT_NUMBER` token used as chained tuple field access (`t.0.1` or `t.0.`).
#[inline]
fn split_float_tuple_index(text: &str, ends_in_dot: bool) -> Option<(&str, Option<&str>)> {
    let (left, right) = text.split_once('.')?;
    if left.is_empty() {
        return None;
    }
    if ends_in_dot {
        right.is_empty().then_some((left, None))
    } else {
        (!right.is_empty()).then_some((left, Some(right)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputState {
    PendingEnter,
    Normal,
    PendingExit,
}

trait OutputSink {
    fn enter_root(&mut self, kind: SyntaxKind) -> bool;
    fn enter(&mut self, kind: SyntaxKind) -> bool;
    fn exit(&mut self) -> bool;
    fn token(&mut self, kind: SyntaxKind, n_input_tokens: u8) -> bool;
    fn float_split(&mut self, ends_in_dot: bool) -> bool;
    fn error(&mut self) -> bool;
    fn finish_root(&mut self) -> bool;
}

/// Shared static-dispatch state machine over `ra_ap_parser::Output` events (delayed `Exit`
/// protocol matching `LexedStr::intersperse_trivia` with fail-closed invalid-transition handling).
fn drive_parser_output<S: OutputSink>(output: &Output, sink: &mut S) -> bool {
    let mut state = OutputState::PendingEnter;
    for event in output.iter() {
        match event {
            Step::Token {
                kind,
                n_input_tokens,
            } => {
                match std::mem::replace(&mut state, OutputState::Normal) {
                    OutputState::PendingEnter => return false,
                    OutputState::PendingExit => {
                        if !sink.exit() {
                            return false;
                        }
                    }
                    OutputState::Normal => {}
                }
                if !sink.token(kind, n_input_tokens) {
                    return false;
                }
            }
            Step::FloatSplit { ends_in_dot } => {
                match std::mem::replace(&mut state, OutputState::Normal) {
                    OutputState::PendingEnter => return false,
                    OutputState::PendingExit => {
                        if !sink.exit() {
                            return false;
                        }
                    }
                    OutputState::Normal => {}
                }
                if !sink.float_split(ends_in_dot) {
                    return false;
                }
                state = if ends_in_dot {
                    OutputState::Normal
                } else {
                    OutputState::PendingExit
                };
            }
            Step::Enter { kind } => match std::mem::replace(&mut state, OutputState::Normal) {
                OutputState::PendingEnter => {
                    if !sink.enter_root(kind) {
                        return false;
                    }
                }
                OutputState::PendingExit => {
                    if !sink.exit() || !sink.enter(kind) {
                        return false;
                    }
                }
                OutputState::Normal => {
                    if !sink.enter(kind) {
                        return false;
                    }
                }
            },
            Step::Exit => match std::mem::replace(&mut state, OutputState::PendingExit) {
                OutputState::PendingEnter => return false,
                OutputState::PendingExit => {
                    if !sink.exit() {
                        return false;
                    }
                }
                OutputState::Normal => {}
            },
            Step::Error { .. } => {
                if !sink.error() {
                    return false;
                }
            }
        }
    }

    matches!(state, OutputState::PendingExit) && sink.finish_root()
}

/// Shared `LexedStr -> ra_ap_parser::Input` builder preserving upstream jointness semantics
/// while allowing callers to observe each token in the same linear pass.
fn build_parser_input(
    lexed: &LexedStr<'_>,
    tok_range: Range<usize>,
    ra_ed: ra_ap_syntax::Edition,
    mut on_token: impl FnMut(usize, SyntaxKind),
) -> Input {
    let mut input = Input::with_capacity(tok_range.end.saturating_sub(tok_range.start));
    let mut was_joint = false;
    for idx in tok_range {
        let kind = lexed.kind(idx);
        on_token(idx, kind);
        if kind.is_trivia() {
            was_joint = false;
        } else if kind == SyntaxKind::IDENT {
            let token_text = lexed.text(idx);
            input.push_ident(
                SyntaxKind::from_contextual_keyword(token_text, ra_ed).unwrap_or(SyntaxKind::IDENT),
                ra_ed,
            );
        } else {
            if was_joint {
                input.was_joint();
            }
            input.push(kind, ra_ed);
            if kind == SyntaxKind::FLOAT_NUMBER {
                if !lexed.text(idx).ends_with('.') {
                    input.was_joint();
                } else {
                    was_joint = false;
                }
            } else {
                was_joint = true;
            }
        }
    }
    input
}

struct FileGreenSink<'a, 'b, 'c> {
    lexed: &'a LexedStr<'a>,
    lexed_len: usize,
    pos: usize,
    builder: &'b mut FastGreenBuilder<'c>,
    error_count: usize,
}

impl FileGreenSink<'_, '_, '_> {
    #[inline]
    fn eat_trivias(&mut self) {
        while self.pos < self.lexed_len {
            let kind = self.lexed.kind(self.pos);
            if !kind.is_trivia() {
                break;
            }
            let text = self.lexed.text(self.pos);
            self.pos += 1;
            self.builder.token(kind, text);
        }
    }

    #[inline]
    fn eat_n_trivias(&mut self, n: usize) {
        for _ in 0..n {
            if self.pos >= self.lexed_len {
                break;
            }
            let kind = self.lexed.kind(self.pos);
            debug_assert!(kind.is_trivia());
            let text = self.lexed.text(self.pos);
            self.pos += 1;
            self.builder.token(kind, text);
        }
    }
}

impl OutputSink for FileGreenSink<'_, '_, '_> {
    #[inline]
    fn enter_root(&mut self, kind: SyntaxKind) -> bool {
        self.builder.start_node(kind);
        true
    }

    #[inline]
    fn enter(&mut self, kind: SyntaxKind) -> bool {
        if self.pos < self.lexed_len && self.lexed.kind(self.pos).is_trivia() {
            if is_attachable_trivia_owner(kind) {
                let mut end = self.pos + 1;
                while end < self.lexed_len && self.lexed.kind(end).is_trivia() {
                    end += 1;
                }
                let n_trivias = end - self.pos;
                let n_attached = count_attached_trivias(self.lexed, self.pos, end);
                self.eat_n_trivias(n_trivias - n_attached);
                self.builder.start_node(kind);
                self.eat_n_trivias(n_attached);
            } else {
                self.eat_trivias();
                self.builder.start_node(kind);
            }
        } else {
            self.builder.start_node(kind);
        }
        true
    }

    #[inline]
    fn exit(&mut self) -> bool {
        self.builder.finish_node();
        true
    }

    #[inline]
    fn token(&mut self, kind: SyntaxKind, n_input_tokens: u8) -> bool {
        self.eat_trivias();
        let n = n_input_tokens as usize;
        if self.pos + n > self.lexed_len {
            return false;
        }
        let text = if n == 1 {
            self.lexed.text(self.pos)
        } else {
            self.lexed.range_text(self.pos..self.pos + n)
        };
        self.pos += n;
        self.builder.token(kind, text);
        true
    }

    #[inline]
    fn float_split(&mut self, ends_in_dot: bool) -> bool {
        self.eat_trivias();
        if self.pos >= self.lexed_len {
            return false;
        }
        let text = self.lexed.text(self.pos);
        self.pos += 1;
        match split_float_tuple_index(text, ends_in_dot) {
            Some((left, maybe_right)) => {
                self.builder.start_node(SyntaxKind::NAME_REF);
                self.builder.token(SyntaxKind::INT_NUMBER, left);
                self.builder.finish_node();
                self.builder.finish_node();
                self.builder.token(SyntaxKind::DOT, ".");
                if let Some(right) = maybe_right {
                    self.builder.start_node(SyntaxKind::NAME_REF);
                    self.builder.token(SyntaxKind::INT_NUMBER, right);
                    self.builder.finish_node();
                }
            }
            None => {
                self.error_count += 1;
                self.builder.start_node(SyntaxKind::ERROR);
                self.builder.token(SyntaxKind::FLOAT_NUMBER, text);
                self.builder.finish_node();
                self.builder.finish_node();
            }
        }
        true
    }

    #[inline]
    fn error(&mut self) -> bool {
        self.error_count += 1;
        true
    }

    #[inline]
    fn finish_root(&mut self) -> bool {
        self.eat_trivias();
        self.builder.finish_node();
        true
    }
}

/// Static-dispatch equivalent of `LexedStr::intersperse_trivia` directly driving `FastGreenBuilder`
/// without `dyn FnMut` indirect calls per token/node.
fn build_green_from_lexed_output(
    lexed: &LexedStr<'_>,
    parser_output: &Output,
    builder: &mut FastGreenBuilder<'_>,
) -> usize {
    let mut sink = FileGreenSink {
        lexed,
        lexed_len: lexed.len(),
        pos: 0,
        builder,
        error_count: 0,
    };
    if !drive_parser_output(parser_output, &mut sink) {
        sink.error_count += 1;
    }
    sink.error_count
}

/// Parses a complete Rust source text (after stripping UTF-8 BOM if any) using `edition`.
///
/// Builds the `rowan::GreenNode` directly via `FastGreenBuilder` instead of going through
/// `ra_ap_syntax::SourceFile::parse` / `Parse<T>`, avoiding `ParseNodeDropper`'s background drop
/// thread, skipping post-parse red-tree validation, and using direct-mapped token/1-child caches.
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

/// Counts exact `FloatSplit` errors when a parser stream emits `Step::FloatSplit`, mirroring
/// `FileGreenSink::float_split` with zero allocations.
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
                pos = pos.saturating_add(n_input_tokens as usize);
            }
            Step::FloatSplit { ends_in_dot } => {
                while pos < lexed_len && lexed.kind(pos).is_trivia() {
                    pos += 1;
                }
                if pos >= lexed_len
                    || split_float_tuple_index(lexed.text(pos), ends_in_dot).is_none()
                {
                    errs += 1;
                }
                pos = pos.saturating_add(1);
            }
            Step::Enter { .. } | Step::Exit | Step::Error { .. } => {}
        }
    }
    errs
}

/// Pre-lexed Rust source text supporting a fast lex-only summary check, sound top-level item
/// detection for doctest wrapping, and reuse into `parse_source_file_lazy` without re-lexing.
pub(crate) struct LexedSource<'a> {
    lexed: LexedStr<'a>,
    edition: RustEdition,
}

impl<'a> LexedSource<'a> {
    pub(crate) fn new(body: &'a str, edition: RustEdition) -> Self {
        Self {
            lexed: LexedStr::new(edition.to_ra(), body),
            edition,
        }
    }

    /// Fast lex-only summary producing a mathematically sound superset of post-parse `token_kinds`
    /// and exact `ident_bits` without running `ra_ap_parser` or allocating any `GreenNode`s.
    pub(crate) fn token_summary(&self, ident_lookup: &CompiledIdentTable) -> GreenTokenSummaryData {
        let ra_ed = self.edition.to_ra();
        let lexed_len = self.lexed.len();

        let mut summary = GreenTokenSummaryData {
            ident_bits: [0u64; 8],
            token_kinds: [0u64; 8],
            node_kinds: [u64::MAX; 8],
            has_macro_or_attr_tt: false,
            has_fenced_doc_comment: false,
            has_msrv_attr_ident: false,
            has_named_use_alias: false,
            has_scope_type_alias: false,
            has_cross_module_ref: false,
            string_token_ranges: Vec::new(),
            fenced_doc_spans: Vec::new(),
        };

        let mut prev_kind = SyntaxKind::TOMBSTONE;
        let mut prev_was_joint = false;

        for i in 0..lexed_len {
            let kind = self.lexed.kind(i);
            set_kind_bit(&mut summary.token_kinds, kind);
            if kind.is_trivia() {
                prev_was_joint = false;
                prev_kind = SyntaxKind::TOMBSTONE;
                continue;
            }
            if kind == SyntaxKind::IDENT {
                let text = self.lexed.text(i);
                ident_lookup.record_ident(
                    strip_raw_ident(text),
                    &mut summary.ident_bits,
                    &mut summary.has_msrv_attr_ident,
                );
                if let Some(kw) = SyntaxKind::from_contextual_keyword(text, ra_ed) {
                    set_kind_bit(&mut summary.token_kinds, kw);
                }
                prev_was_joint = false;
                prev_kind = kind;
                continue;
            }
            if is_ident_like(kind) {
                ident_lookup.record_ident(
                    strip_raw_ident(self.lexed.text(i)),
                    &mut summary.ident_bits,
                    &mut summary.has_msrv_attr_ident,
                );
            } else if kind == SyntaxKind::FLOAT_NUMBER {
                set_kind_bit(&mut summary.token_kinds, SyntaxKind::INT_NUMBER);
                set_kind_bit(&mut summary.token_kinds, SyntaxKind::DOT);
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
                    set_kind_bit(&mut summary.token_kinds, g);
                }
                if prev_kind == SyntaxKind::DOT && kind == SyntaxKind::DOT {
                    set_kind_bit(&mut summary.token_kinds, SyntaxKind::DOT2EQ);
                    set_kind_bit(&mut summary.token_kinds, SyntaxKind::DOT3);
                } else if prev_kind == SyntaxKind::L_ANGLE && kind == SyntaxKind::L_ANGLE {
                    set_kind_bit(&mut summary.token_kinds, SyntaxKind::SHLEQ);
                } else if prev_kind == SyntaxKind::R_ANGLE && kind == SyntaxKind::R_ANGLE {
                    set_kind_bit(&mut summary.token_kinds, SyntaxKind::SHREQ);
                }
            }

            prev_was_joint = true;
            prev_kind = kind;
        }

        let has_tk = |k: SyntaxKind| {
            let idx = k as usize;
            idx >= 512 || (summary.token_kinds[idx / 64] & (1u64 << (idx % 64))) != 0
        };
        summary.has_named_use_alias = (has_tk(SyntaxKind::USE_KW) || has_tk(SyntaxKind::EXTERN_KW))
            && has_tk(SyntaxKind::AS_KW);
        summary.has_scope_type_alias = has_tk(SyntaxKind::TYPE_KW);
        summary.has_cross_module_ref = has_tk(SyntaxKind::SUPER_KW)
            || has_tk(SyntaxKind::CRATE_KW)
            || has_tk(SyntaxKind::MOD_KW);

        summary
    }

    /// Returns `true` only when the token stream is syntactically guaranteed to fail parsing as a
    /// standalone Rust `SourceFile` (for example a top-level `let`, control-flow expression,
    /// literal, block expression, or method/call/assignment expression at item start).
    pub(crate) fn must_wrap_for_source_file(&self) -> bool {
        let len = self.lexed.len();
        let mut depth = 0usize;
        let mut at_item_start = true;
        let mut i = 0usize;

        while i < len {
            let kind = self.lexed.kind(i);
            if kind.is_trivia() {
                i += 1;
                continue;
            }

            if depth == 0 && at_item_start {
                if kind == SyntaxKind::SEMICOLON {
                    i += 1;
                    continue;
                }
                if kind == SyntaxKind::POUND {
                    let mut next = i + 1;
                    while next < len && self.lexed.kind(next).is_trivia() {
                        next += 1;
                    }
                    if next < len && self.lexed.kind(next) == SyntaxKind::BANG {
                        next += 1;
                        while next < len && self.lexed.kind(next).is_trivia() {
                            next += 1;
                        }
                    }
                    if next < len && self.lexed.kind(next) == SyntaxKind::L_BRACK {
                        let mut attr_depth = 1usize;
                        let mut j = next + 1;
                        while j < len && attr_depth > 0 {
                            match self.lexed.kind(j) {
                                SyntaxKind::L_BRACK => attr_depth += 1,
                                SyntaxKind::R_BRACK => attr_depth -= 1,
                                _ => {}
                            }
                            j += 1;
                        }
                        if attr_depth == 0 {
                            i = j;
                            continue;
                        }
                    }
                    return false;
                }

                let next_non_trivia = ((i + 1)..len)
                    .find(|&j| !self.lexed.kind(j).is_trivia())
                    .map(|j| self.lexed.kind(j));

                let definitely_not_item = matches!(
                    kind,
                    SyntaxKind::LET_KW
                        | SyntaxKind::IF_KW
                        | SyntaxKind::MATCH_KW
                        | SyntaxKind::FOR_KW
                        | SyntaxKind::WHILE_KW
                        | SyntaxKind::LOOP_KW
                        | SyntaxKind::RETURN_KW
                        | SyntaxKind::BREAK_KW
                        | SyntaxKind::CONTINUE_KW
                        | SyntaxKind::L_PAREN
                        | SyntaxKind::L_BRACK
                        | SyntaxKind::L_CURLY
                        | SyntaxKind::AMP
                        | SyntaxKind::STAR
                        | SyntaxKind::MINUS
                        | SyntaxKind::BANG
                        | SyntaxKind::PIPE
                        | SyntaxKind::PIPE2
                        | SyntaxKind::MOVE_KW
                        | SyntaxKind::INT_NUMBER
                        | SyntaxKind::FLOAT_NUMBER
                        | SyntaxKind::STRING
                        | SyntaxKind::BYTE_STRING
                        | SyntaxKind::C_STRING
                        | SyntaxKind::CHAR
                        | SyntaxKind::BYTE
                        | SyntaxKind::TRUE_KW
                        | SyntaxKind::FALSE_KW
                ) || (matches!(
                    kind,
                    SyntaxKind::CONST_KW | SyntaxKind::UNSAFE_KW | SyntaxKind::ASYNC_KW
                ) && next_non_trivia == Some(SyntaxKind::L_CURLY))
                    || (kind == SyntaxKind::ASYNC_KW
                        && next_non_trivia == Some(SyntaxKind::MOVE_KW))
                    || (kind == SyntaxKind::IDENT
                        && matches!(
                            next_non_trivia,
                            Some(
                                SyntaxKind::DOT
                                    | SyntaxKind::L_PAREN
                                    | SyntaxKind::L_BRACK
                                    | SyntaxKind::EQ
                                    | SyntaxKind::PLUS
                                    | SyntaxKind::MINUS
                                    | SyntaxKind::STAR
                                    | SyntaxKind::SLASH
                                    | SyntaxKind::PERCENT
                                    | SyntaxKind::AMP
                                    | SyntaxKind::PIPE
                                    | SyntaxKind::CARET
                                    | SyntaxKind::QUESTION
                            )
                        ));

                if definitely_not_item {
                    return true;
                }
                at_item_start = false;
            }

            match kind {
                SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY => {
                    depth += 1;
                }
                SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY => {
                    depth = depth.saturating_sub(1);
                }
                SyntaxKind::SEMICOLON if depth == 0 => {
                    at_item_start = true;
                }
                _ => {}
            }
            i += 1;
        }
        false
    }

    /// Consumes this pre-lexed source to build `Input` + lexical summary + `SourceFile` parse +
    /// `Output` summary without re-lexing or building any `rowan::GreenNode`.
    pub(crate) fn parse_source_file_lazy(
        self,
        collect_string_ranges: bool,
        ident_lookup: &CompiledIdentTable,
    ) -> (LazyParsedSource<'a>, GreenTokenSummaryData) {
        let ra_ed = self.edition.to_ra();
        let lexed = self.lexed;
        let lexed_len = lexed.len();

        let mut summary = GreenTokenSummaryData {
            ident_bits: [0u64; 8],
            token_kinds: [0u64; 8],
            node_kinds: [0u64; 8],
            has_macro_or_attr_tt: false,
            has_fenced_doc_comment: false,
            has_msrv_attr_ident: false,
            has_named_use_alias: false,
            has_scope_type_alias: false,
            has_cross_module_ref: false,
            string_token_ranges: Vec::new(),
            fenced_doc_spans: Vec::new(),
        };

        let mut doc_tracker = DocSpanTracker::default();
        let input = build_parser_input(&lexed, 0..lexed_len, ra_ed, |idx, kind| {
            if kind.is_trivia() {
                set_kind_bit(&mut summary.token_kinds, kind);
                doc_tracker.on_trivia(kind, lexed.text(idx), &mut summary);
            } else if kind == SyntaxKind::IDENT {
                doc_tracker.flush(&mut summary);
                ident_lookup.record_ident(
                    strip_raw_ident(lexed.text(idx)),
                    &mut summary.ident_bits,
                    &mut summary.has_msrv_attr_ident,
                );
            } else if matches!(
                kind,
                SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
            ) {
                doc_tracker.on_doc_comment(
                    kind,
                    lexed.text_range(idx),
                    lexed.text(idx),
                    &mut summary,
                );
            } else {
                doc_tracker.flush(&mut summary);
                if is_ident_like(kind) {
                    ident_lookup.record_ident(
                        strip_raw_ident(lexed.text(idx)),
                        &mut summary.ident_bits,
                        &mut summary.has_msrv_attr_ident,
                    );
                } else if collect_string_ranges
                    && matches!(
                        kind,
                        SyntaxKind::STRING | SyntaxKind::BYTE_STRING | SyntaxKind::C_STRING
                    )
                {
                    let r = lexed.text_range(idx);
                    summary.string_token_ranges.push(TextRange::new(
                        (r.start as u32).into(),
                        (r.end as u32).into(),
                    ));
                }
            }
        });
        doc_tracker.flush(&mut summary);

        let parser_output = TopEntryPoint::SourceFile.parse(&input);
        drop(input);

        let mut sink = SummaryScanSink {
            summary: &mut summary,
            stack: SmallStack::new(),
            visibility_depth: 0,
            token_tree_depth: 0,
            parser_errors: 0,
            saw_float_split: false,
        };
        if !drive_parser_output(&parser_output, &mut sink) {
            sink.parser_errors += 1;
        }
        let mut parser_errors = sink.parser_errors;
        let saw_float_split = sink.saw_float_split;

        if saw_float_split {
            let float_errs = count_exact_float_split_errors(&lexed, &parser_output);
            if float_errs > 0 {
                set_kind_bit(&mut summary.node_kinds, SyntaxKind::ERROR);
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
}

#[derive(Default)]
struct DocSpanTracker {
    kind: Option<SyntaxKind>,
    start: u32,
    end: u32,
    has_fence: bool,
}

impl DocSpanTracker {
    #[inline]
    fn flush(&mut self, summary: &mut GreenTokenSummaryData) {
        if self.has_fence {
            summary.has_fenced_doc_comment = true;
            summary.fenced_doc_spans.push((self.start, self.end));
        }
        self.kind = None;
        self.has_fence = false;
    }

    #[inline]
    fn on_trivia(&mut self, kind: SyntaxKind, text: &str, summary: &mut GreenTokenSummaryData) {
        if self.kind.is_none() {
            return;
        }
        if kind == SyntaxKind::WHITESPACE {
            let mut nl = 0usize;
            for &b in text.as_bytes() {
                if b == b'\n' {
                    nl += 1;
                    if nl >= 2 {
                        self.flush(summary);
                        break;
                    }
                }
            }
        } else {
            self.flush(summary);
        }
    }

    #[inline]
    fn on_doc_comment(
        &mut self,
        kind: SyntaxKind,
        range: Range<usize>,
        text: &str,
        summary: &mut GreenTokenSummaryData,
    ) {
        if self.kind.is_some_and(|prev| prev != kind) {
            self.flush(summary);
        }
        if self.kind.is_none() {
            self.kind = Some(kind);
            self.start = range.start as u32;
        }
        self.end = range.end as u32;
        if !self.has_fence && has_doc_fence_marker(text) {
            self.has_fence = true;
        }
    }
}

struct SummaryScanSink<'a> {
    summary: &'a mut GreenTokenSummaryData,
    stack: SmallStack<SyntaxKind, 128>,
    visibility_depth: usize,
    token_tree_depth: usize,
    parser_errors: usize,
    saw_float_split: bool,
}

impl SummaryScanSink<'_> {
    #[inline]
    fn record_enter(&mut self, kind: SyntaxKind) -> bool {
        set_kind_bit(&mut self.summary.node_kinds, kind);
        match kind {
            SyntaxKind::VISIBILITY => {
                self.visibility_depth += 1;
            }
            SyntaxKind::TOKEN_TREE => {
                self.token_tree_depth += 1;
                if self
                    .stack
                    .last()
                    .is_some_and(|&pk| pk == SyntaxKind::MACRO_CALL || ast::Meta::can_cast(pk))
                {
                    self.summary.has_macro_or_attr_tt = true;
                }
            }
            SyntaxKind::NAME
                if self.stack.last() == Some(&SyntaxKind::RENAME)
                    && matches!(
                        self.stack.second_last(),
                        Some(SyntaxKind::USE_TREE | SyntaxKind::EXTERN_CRATE)
                    ) =>
            {
                self.summary.has_named_use_alias = true;
            }
            SyntaxKind::TYPE_ALIAS if self.stack.last() != Some(&SyntaxKind::ASSOC_ITEM_LIST) => {
                self.summary.has_scope_type_alias = true;
            }
            _ => {}
        }
        self.stack.push(kind);
        true
    }

    #[inline]
    fn pop_node(&mut self) {
        if let Some(popped) = self.stack.pop() {
            if popped == SyntaxKind::VISIBILITY {
                self.visibility_depth = self.visibility_depth.saturating_sub(1);
            } else if popped == SyntaxKind::TOKEN_TREE {
                self.token_tree_depth = self.token_tree_depth.saturating_sub(1);
            }
        }
    }
}

impl OutputSink for SummaryScanSink<'_> {
    #[inline]
    fn enter_root(&mut self, kind: SyntaxKind) -> bool {
        self.record_enter(kind)
    }

    #[inline]
    fn enter(&mut self, kind: SyntaxKind) -> bool {
        self.record_enter(kind)
    }

    #[inline]
    fn exit(&mut self) -> bool {
        self.pop_node();
        true
    }

    #[inline]
    fn token(&mut self, kind: SyntaxKind, _n_input_tokens: u8) -> bool {
        set_kind_bit(&mut self.summary.token_kinds, kind);
        if kind == SyntaxKind::EQ2 {
            set_kind_bit(&mut self.summary.token_kinds, SyntaxKind::EQ);
        }
        match kind {
            SyntaxKind::SUPER_KW | SyntaxKind::CRATE_KW
                if self.stack.last() == Some(&SyntaxKind::NAME_REF)
                    && self.visibility_depth == 0 =>
            {
                self.summary.has_cross_module_ref = true;
            }
            SyntaxKind::SEMICOLON if self.stack.last() == Some(&SyntaxKind::MODULE) => {
                self.summary.has_cross_module_ref = true;
            }
            SyntaxKind::MOD_KW if self.token_tree_depth > 0 => {
                self.summary.has_cross_module_ref = true;
            }
            _ => {}
        }
        true
    }

    #[inline]
    fn float_split(&mut self, _ends_in_dot: bool) -> bool {
        self.saw_float_split = true;
        self.pop_node();
        for tk in [
            SyntaxKind::INT_NUMBER,
            SyntaxKind::DOT,
            SyntaxKind::FLOAT_NUMBER,
        ] {
            set_kind_bit(&mut self.summary.token_kinds, tk);
        }
        set_kind_bit(&mut self.summary.node_kinds, SyntaxKind::NAME_REF);
        true
    }

    #[inline]
    fn error(&mut self) -> bool {
        self.parser_errors += 1;
        true
    }

    #[inline]
    fn finish_root(&mut self) -> bool {
        self.pop_node();
        true
    }
}

/// Fused lex -> `Input` + lexical summary + `TopEntryPoint::SourceFile.parse` + linear `Output`
/// summary scan, deferring `rowan::GreenNode` construction until `LazyParsedSource::materialize_green`.
pub(crate) fn parse_source_file_lazy<'a>(
    body: &'a str,
    edition: RustEdition,
    collect_string_ranges: bool,
    ident_lookup: &CompiledIdentTable,
) -> (LazyParsedSource<'a>, GreenTokenSummaryData) {
    LexedSource::new(body, edition).parse_source_file_lazy(collect_string_ranges, ident_lookup)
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

    /// Trims leading and trailing trivia token indices from `range`, returning `None` when empty.
    #[inline]
    pub(crate) fn trim_trivia_range(&self, mut range: Range<usize>) -> Option<Range<usize>> {
        while range.start < range.end && self.lexed.kind(range.start).is_trivia() {
            range.start += 1;
        }
        while range.start < range.end && self.lexed.kind(range.end - 1).is_trivia() {
            range.end -= 1;
        }
        (range.start < range.end).then_some(range)
    }

    #[inline]
    pub(crate) fn next_non_trivia_index(&self, mut i: usize, end: usize) -> Option<usize> {
        while i < end {
            if !self.lexed.kind(i).is_trivia() {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[inline]
    pub(crate) fn prev_non_trivia_index(&self, mut i: usize, start: usize) -> Option<usize> {
        while i > start {
            i -= 1;
            if !self.lexed.kind(i).is_trivia() {
                return Some(i);
            }
        }
        None
    }

    /// Returns `true` when `<` at `i` is immediately preceded (ignoring trivia) by a `::` turbofish
    /// path separator (`COLON` + adjacent `COLON`). Bare `<` in `assert!(a < b, "msg")` returns `false`.
    #[inline]
    pub(crate) fn is_turbofish_open(&self, i: usize, start: usize) -> bool {
        if self.lexed.kind(i) != SyntaxKind::L_ANGLE {
            return false;
        }
        let Some(c2) = self.prev_non_trivia_index(i, start) else {
            return false;
        };
        if self.lexed.kind(c2) != SyntaxKind::COLON || c2 <= start {
            return false;
        }
        let c1 = c2 - 1;
        self.lexed.kind(c1) == SyntaxKind::COLON
            && self.lexed.text_range(c1).end == self.lexed.text_range(c2).start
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

struct SliceCheckSink<'a> {
    filter: Option<&'a FragmentFilter<'a>>,
    input_len: usize,
    depth: usize,
    max_depth: usize,
    top_level_items: usize,
    consumed_input: usize,
    saw_float_split: bool,
    has_nested_macro_or_attr: bool,
    saw_active_non_method: bool,
    saw_method_call: bool,
    root_kind: Option<SyntaxKind>,
}

impl SliceCheckSink<'_> {
    #[inline]
    fn record_kind(&mut self, kind: SyntaxKind) {
        if matches!(kind, SyntaxKind::MACRO_CALL | SyntaxKind::ATTR) {
            self.has_nested_macro_or_attr = true;
        }
        if let Some(f) = self.filter {
            let k_idx = kind as usize;
            if k_idx < 512 && (f.active_kinds_mask[k_idx / 64] & (1u64 << (k_idx % 64))) != 0 {
                if kind == SyntaxKind::METHOD_CALL_EXPR {
                    self.saw_method_call = true;
                } else {
                    self.saw_active_non_method = true;
                }
            }
        }
    }
}

impl OutputSink for SliceCheckSink<'_> {
    #[inline]
    fn enter_root(&mut self, kind: SyntaxKind) -> bool {
        if kind == SyntaxKind::ERROR {
            return false;
        }
        self.root_kind = Some(kind);
        self.top_level_items += 1;
        self.depth = 1;
        self.max_depth = 1;
        self.record_kind(kind);
        true
    }

    #[inline]
    fn enter(&mut self, kind: SyntaxKind) -> bool {
        if kind == SyntaxKind::ERROR {
            return false;
        }
        if self.depth == 0 {
            self.top_level_items += 1;
        }
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        self.record_kind(kind);
        true
    }

    #[inline]
    fn exit(&mut self) -> bool {
        let Some(next) = self.depth.checked_sub(1) else {
            return false;
        };
        self.depth = next;
        true
    }

    #[inline]
    fn token(&mut self, kind: SyntaxKind, n_input_tokens: u8) -> bool {
        if kind == SyntaxKind::ERROR {
            return false;
        }
        if self.depth == 0 {
            self.top_level_items += 1;
        }
        self.consumed_input += n_input_tokens as usize;
        true
    }

    #[inline]
    fn float_split(&mut self, _ends_in_dot: bool) -> bool {
        self.saw_float_split = true;
        let Some(next) = self.depth.checked_sub(1) else {
            return false;
        };
        self.depth = next;
        self.consumed_input += 1;
        true
    }

    #[inline]
    fn error(&mut self) -> bool {
        false
    }

    #[inline]
    fn finish_root(&mut self) -> bool {
        self.depth == 1
            && self.top_level_items == 1
            && self.root_kind.is_some_and(|k| k != SyntaxKind::ERROR)
            && (self.saw_float_split || self.consumed_input == self.input_len)
    }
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
        tok_range: Range<usize>,
        entry: FragmentEntryPoint,
        budget_counter: &mut usize,
        cache: &mut FragmentNodeCache,
        filter: Option<&FragmentFilter<'_>>,
    ) -> SliceParseOutcome {
        let ra_ed = self.edition.to_ra();
        let Some(tok_range) = self.trim_trivia_range(tok_range) else {
            return SliceParseOutcome::Failed;
        };

        let span_tokens = tok_range.end - tok_range.start;
        *budget_counter = budget_counter.saturating_add(span_tokens);

        for idx in tok_range.clone() {
            if self.lexed.error(idx).is_some() {
                return SliceParseOutcome::Failed;
            }
        }

        let input = build_parser_input(&self.lexed, tok_range.clone(), ra_ed, |_, _| {});
        let input_len = input.len();
        if input_len == 0 {
            return SliceParseOutcome::Failed;
        }

        // Upstream `ra_ap_parser` debug assertion on dangling trailing doc comments in macro trees.
        let Ok(output) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| entry.to_ra().parse(&input)))
        else {
            return SliceParseOutcome::Failed;
        };

        let mut check = SliceCheckSink {
            filter,
            input_len,
            depth: 0,
            max_depth: 0,
            top_level_items: 0,
            consumed_input: 0,
            saw_float_split: false,
            has_nested_macro_or_attr: false,
            saw_active_non_method: false,
            saw_method_call: false,
            root_kind: None,
        };
        if !drive_parser_output(&output, &mut check) {
            return SliceParseOutcome::Failed;
        }

        if let Some(f) = filter
            && !check.has_nested_macro_or_attr
            && !check.saw_float_split
            && check.max_depth <= MAX_AST_DEPTH
        {
            let may_match = check.saw_active_non_method
                || (check.saw_method_call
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
            has_nested_macro_or_attr: check.has_nested_macro_or_attr,
        }
    }
}

struct SliceGreenSink<'a, 'b> {
    lexed: &'a LexedStr<'a>,
    pos: usize,
    end: usize,
    builder: &'b mut FragmentNodeCache,
    caches: &'b ThreadTokenCaches,
}

impl SliceGreenSink<'_, '_> {
    #[inline]
    fn eat_trivias(&mut self) {
        while self.pos < self.end {
            let kind = self.lexed.kind(self.pos);
            if !kind.is_trivia() {
                break;
            }
            let text = self.lexed.range_text(self.pos..self.pos + 1);
            self.pos += 1;
            self.builder.token(self.caches, kind, text);
        }
    }
}

impl OutputSink for SliceGreenSink<'_, '_> {
    #[inline]
    fn enter_root(&mut self, kind: SyntaxKind) -> bool {
        self.builder.start_node(kind);
        true
    }

    #[inline]
    fn enter(&mut self, kind: SyntaxKind) -> bool {
        self.eat_trivias();
        self.builder.start_node(kind);
        true
    }

    #[inline]
    fn exit(&mut self) -> bool {
        self.builder.finish_node()
    }

    #[inline]
    fn token(&mut self, kind: SyntaxKind, n_input_tokens: u8) -> bool {
        self.eat_trivias();
        let n = n_input_tokens as usize;
        if self.pos + n > self.end {
            return false;
        }
        let text = self.lexed.range_text(self.pos..self.pos + n);
        self.pos += n;
        self.builder.token(self.caches, kind, text);
        true
    }

    #[inline]
    fn float_split(&mut self, ends_in_dot: bool) -> bool {
        self.eat_trivias();
        if self.pos >= self.end {
            return false;
        }
        let text = self.lexed.range_text(self.pos..self.pos + 1);
        self.pos += 1;
        let Some((left, maybe_right)) = split_float_tuple_index(text, ends_in_dot) else {
            return false;
        };
        self.builder.start_node(SyntaxKind::NAME_REF);
        self.builder
            .token(self.caches, SyntaxKind::INT_NUMBER, left);
        if !self.builder.finish_node() || !self.builder.finish_node() {
            return false;
        }
        self.builder.token(self.caches, SyntaxKind::DOT, ".");
        if let Some(right) = maybe_right {
            self.builder.start_node(SyntaxKind::NAME_REF);
            self.builder
                .token(self.caches, SyntaxKind::INT_NUMBER, right);
            if !self.builder.finish_node() {
                return false;
            }
        }
        true
    }

    #[inline]
    fn error(&mut self) -> bool {
        false
    }

    #[inline]
    fn finish_root(&mut self) -> bool {
        self.eat_trivias();
        self.builder.finish_node() && self.pos == self.end
    }
}

fn build_slice_syntax_node(
    lexed: &LexedStr<'_>,
    tok_range: Range<usize>,
    output: &Output,
    builder: &mut FragmentNodeCache,
) -> Option<SyntaxNode> {
    THREAD_TOKEN_CACHES.with(|caches| {
        builder.clear();
        let mut sink = SliceGreenSink {
            lexed,
            pos: tok_range.start,
            end: tok_range.end,
            builder,
            caches,
        };
        if !drive_parser_output(output, &mut sink) {
            return None;
        }
        let green = sink.builder.finish()?;
        Some(SyntaxNode::new_root(green))
    })
}
