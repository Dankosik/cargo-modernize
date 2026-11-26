//! Exclusive thin adapter over `ra_ap_syntax` and `ra_ap_parser` (`=0.0.352`).
//!
//! Per `AGENTS.md`, no other module in `cargo-renew-core` or `cargo-renew` may import
//! `ra_ap_syntax` or `ra_ap_parser` directly. All syntax tree types, lexer slices,
//! fragment entry points, and typed AST literal extractors are exposed through this module.

use ra_ap_parser::{Input, LexedStr, Output, Step, TopEntryPoint};
pub use ra_ap_syntax::ast::AstToken;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Range;
use std::str::FromStr;

pub use ra_ap_syntax::{
    AstNode, Direction, GreenNode, NodeOrToken, SourceFile, SyntaxElement, SyntaxKind, SyntaxNode,
    SyntaxToken, TextRange, TextSize, TokenAtOffset, WalkEvent, ast,
};

/// Thread-safe (`Send + Sync`) handle to an immutable syntax subtree backed by `GreenNode`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SharedSyntaxNode {
    green: GreenNode,
}

impl SharedSyntaxNode {
    #[inline]
    pub fn from_node(node: &SyntaxNode) -> Self {
        Self {
            green: node.green().to_owned(),
        }
    }

    #[inline]
    pub fn to_node(&self) -> SyntaxNode {
        SyntaxNode::new_root(self.green.clone())
    }
}

/// Default maximum AST nesting depth before subtrees are skipped (`design.md §4.6`).
pub const MAX_AST_DEPTH: usize = 500;

/// Rust language edition supported for target analysis (`2015`..=`2024`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RustEdition {
    #[serde(rename = "2015")]
    Edition2015,
    #[serde(rename = "2018")]
    Edition2018,
    #[serde(rename = "2021")]
    Edition2021,
    #[serde(rename = "2024")]
    Edition2024,
}

impl RustEdition {
    pub const ALL: [Self; 4] = [
        Self::Edition2015,
        Self::Edition2018,
        Self::Edition2021,
        Self::Edition2024,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edition2015 => "2015",
            Self::Edition2018 => "2018",
            Self::Edition2021 => "2021",
            Self::Edition2024 => "2024",
        }
    }

    pub const fn to_ra(self) -> ra_ap_syntax::Edition {
        match self {
            Self::Edition2015 => ra_ap_syntax::Edition::Edition2015,
            Self::Edition2018 => ra_ap_syntax::Edition::Edition2018,
            Self::Edition2021 => ra_ap_syntax::Edition::Edition2021,
            Self::Edition2024 => ra_ap_syntax::Edition::Edition2024,
        }
    }
}

impl fmt::Display for RustEdition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RustEdition {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "2015" | "edition2015" => Ok(Self::Edition2015),
            "2018" | "edition2018" => Ok(Self::Edition2018),
            "2021" | "edition2021" => Ok(Self::Edition2021),
            "2024" | "edition2024" => Ok(Self::Edition2024),
            other => Err(format!("unsupported Rust edition `{other}`")),
        }
    }
}

/// Normalizes a Rust raw identifier (`r#ident` -> `ident`).
#[inline]
pub fn strip_raw_ident(text: &str) -> &str {
    text.strip_prefix("r#").unwrap_or(text)
}

#[inline]
pub fn ident_eq(a: &str, b: &str) -> bool {
    strip_raw_ident(a) == strip_raw_ident(b)
}

/// Returns true if `kind` is whitespace, a regular comment, or a doc-comment node/token.
#[inline]
pub fn is_noise_kind(kind: SyntaxKind) -> bool {
    kind.is_trivia()
        || matches!(
            kind,
            SyntaxKind::DOC_COMMENT | SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
        )
}

/// Returns true if `kind` is any comment token (`//`, `/*`, `///`, `//!`, `/**`, `/*!`).
#[inline]
pub fn is_comment_token_kind(kind: SyntaxKind) -> bool {
    matches!(
        kind,
        SyntaxKind::COMMENT | SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
    )
}

/// Returns true if `kind` is an identifier or any Rust contextual keyword (`cfg`, `raw`, `default`, `union`, `macro_rules`, etc.).
#[inline]
pub fn is_ident_like(kind: SyntaxKind) -> bool {
    kind == SyntaxKind::IDENT
        || kind.is_contextual_keyword(RustEdition::Edition2024.to_ra())
        || kind.is_contextual_keyword(RustEdition::Edition2015.to_ra())
}

/// Returns true if `kind` is a string, byte-string, C-string, char, or byte literal token.
#[inline]
pub fn is_string_or_char_token_kind(kind: SyntaxKind) -> bool {
    matches!(
        kind,
        SyntaxKind::STRING
            | SyntaxKind::BYTE_STRING
            | SyntaxKind::C_STRING
            | SyntaxKind::CHAR
            | SyntaxKind::BYTE
    )
}

/// View over raw file text that strips an optional leading 3-byte UTF-8 BOM (`\xEF\xBB\xBF`)
/// without ever normalizing `\r\n` to `\n`, preserving exact disk byte offsets via `bom_len`.
#[derive(Debug, Clone, Copy)]
pub struct Utf8BomText<'a> {
    pub raw: &'a str,
    pub body: &'a str,
    pub bom_len: usize,
}

impl<'a> Utf8BomText<'a> {
    pub fn new(raw: &'a str) -> Self {
        if let Some(stripped) = raw.strip_prefix('\u{FEFF}') {
            debug_assert_eq!(raw.len() - stripped.len(), 3);
            Self {
                raw,
                body: stripped,
                bom_len: 3,
            }
        } else {
            Self {
                raw,
                body: raw,
                bom_len: 0,
            }
        }
    }

    #[inline]
    pub const fn to_disk_offset(&self, body_offset: usize) -> usize {
        self.bom_len + body_offset
    }

    #[inline]
    pub fn to_disk_range(&self, body_range: Range<usize>) -> Range<usize> {
        (self.bom_len + body_range.start)..(self.bom_len + body_range.end)
    }
}

/// 1-based line and 1-based Unicode scalar (`char`) column (excluding trailing `\r`),
/// paired with exact 0-based disk byte offset (`design.md §4.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineCol {
    pub byte_offset: usize,
    /// 1-based line number.
    pub line: usize,
    /// 1-based Unicode scalar (`char`) column on the line (excluding trailing `\r`).
    pub column: usize,
}

/// Precomputed line index over exact disk bytes (never normalizing `\r\n` to `\n`).
#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: Vec<usize>,
    len: usize,
}

impl LineIndex {
    pub fn new(raw_disk_text: &str) -> Self {
        let mut line_starts = Vec::with_capacity(raw_disk_text.len() / 32 + 1);
        line_starts.push(0);
        for (idx, b) in raw_disk_text.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self {
            line_starts,
            len: raw_disk_text.len(),
        }
    }

    /// 1-based line number for a 0-based disk byte offset.
    pub fn line(&self, byte_offset: usize) -> usize {
        let clamped = byte_offset.min(self.len);
        self.line_starts.partition_point(|&start| start <= clamped)
    }

    /// Computes 1-based `(line, char_column)` on `raw_disk_text` without trailing `\r`.
    pub fn line_col(&self, raw_disk_text: &str, byte_offset: usize) -> LineCol {
        let clamped = byte_offset.min(raw_disk_text.len());
        let line = self.line(clamped);
        let line_idx = line.saturating_sub(1);
        let line_start = self.line_starts[line_idx];
        let next_start = self
            .line_starts
            .get(line_idx + 1)
            .copied()
            .unwrap_or(raw_disk_text.len());
        let mut line_end = if next_start > line_start
            && raw_disk_text.as_bytes().get(next_start - 1) == Some(&b'\n')
        {
            next_start - 1
        } else {
            next_start
        };
        if line_end > line_start && raw_disk_text.as_bytes().get(line_end - 1) == Some(&b'\r') {
            line_end -= 1;
        }
        let target = clamped.clamp(line_start, line_end);
        let prefix = &raw_disk_text[line_start..target];
        let column = prefix.chars().count() + 1;
        LineCol {
            byte_offset: clamped,
            line,
            column,
        }
    }

    /// Returns the raw disk byte range (excluding `\r` and `\n`) of 1-based `line`.
    pub fn line_content_range(&self, raw_disk_text: &str, line: usize) -> Option<Range<usize>> {
        if line == 0 || line > self.line_starts.len() {
            return None;
        }
        let idx = line - 1;
        let start = self.line_starts[idx];
        let mut end = self
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(raw_disk_text.len());
        if end > start && raw_disk_text.as_bytes().get(end - 1) == Some(&b'\n') {
            end -= 1;
        }
        if end > start && raw_disk_text.as_bytes().get(end - 1) == Some(&b'\r') {
            end -= 1;
        }
        Some(start..end)
    }

    pub fn num_lines(&self) -> usize {
        self.line_starts.len()
    }
}

/// Parsed source file with syntax node and error count.
#[derive(Debug, Clone)]
pub struct ParsedSource {
    pub root: SyntaxNode,
    pub error_count: usize,
}

/// Parses a complete Rust source text (after stripping UTF-8 BOM if any) using `edition`.
pub fn parse_source_file(body: &str, edition: RustEdition) -> ParsedSource {
    let parse = SourceFile::parse(body, edition.to_ra());
    let errors = parse.errors();
    ParsedSource {
        root: parse.syntax_node(),
        error_count: errors.len(),
    }
}

/// Entry points used for fragment parsing (`design.md §4.6`, `T02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentEntryPoint {
    SourceFile,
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
            Self::SourceFile => TopEntryPoint::SourceFile,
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
pub fn parse_snippet(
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

/// Single-lex token buffer over a `&str` (`LexedStr`), supporting $O(1)$-sliced fragment parsing
/// that checks `Output` errors BEFORE allocating `SyntaxTreeBuilder`.
pub struct LexedBuffer<'a> {
    raw: &'a str,
    lexed: LexedStr<'a>,
    edition: RustEdition,
}

impl<'a> LexedBuffer<'a> {
    pub fn new(text: &'a str, edition: RustEdition) -> Self {
        Self {
            raw: text,
            lexed: LexedStr::new(edition.to_ra(), text),
            edition,
        }
    }

    #[inline]
    pub fn as_str(&self) -> &'a str {
        self.raw
    }

    #[inline]
    pub fn edition(&self) -> RustEdition {
        self.edition
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.lexed.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.lexed.is_empty()
    }

    #[inline]
    pub fn kind(&self, idx: usize) -> SyntaxKind {
        self.lexed.kind(idx)
    }

    #[inline]
    pub fn text(&self, idx: usize) -> &'a str {
        &self.raw[self.lexed.text_range(idx)]
    }

    #[inline]
    pub fn text_range(&self, idx: usize) -> Range<usize> {
        self.lexed.text_range(idx)
    }

    #[inline]
    pub fn error(&self, idx: usize) -> Option<&str> {
        self.lexed.error(idx)
    }

    /// Parses a token subrange `tok_range` (`tok_lo..tok_hi`) using `entry`.
    /// Increments `budget_counter` by the number of tokens inspected (`tok_hi - tok_lo`).
    /// Returns `Some((root_node, byte_start_in_buffer))` iff zero lex errors and zero parser
    /// errors occurred, without allocating `SyntaxTreeBuilder` on failed candidates.
    pub fn parse_slice(
        &self,
        mut tok_range: Range<usize>,
        entry: FragmentEntryPoint,
        budget_counter: &mut usize,
    ) -> Option<(SyntaxNode, usize)> {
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
            return None;
        }

        let span_tokens = tok_range.end - tok_range.start;
        *budget_counter = budget_counter.saturating_add(span_tokens);

        // Reject slices containing lexer errors immediately.
        for idx in tok_range.clone() {
            if self.lexed.error(idx).is_some() {
                return None;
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

        if input.len() == 0 {
            return None;
        }

        let output = entry.to_ra().parse(&input);

        // Check `Output` for ANY grammar error BEFORE allocating `SyntaxTreeBuilder`!
        for step in output.iter() {
            if matches!(step, Step::Error { .. }) {
                return None;
            }
        }

        let byte_start = self.lexed.text_start(tok_range.start);
        let node = build_slice_syntax_node(&self.lexed, tok_range, &output)?;
        if node.kind() == SyntaxKind::ERROR {
            return None;
        }
        Some((node, byte_start))
    }
}

fn build_slice_syntax_node(
    lexed: &LexedStr<'_>,
    tok_range: Range<usize>,
    output: &Output,
) -> Option<SyntaxNode> {
    #[derive(Clone, Copy)]
    enum BuildState {
        PendingEnter,
        Normal,
        PendingExit,
    }

    let mut builder = ra_ap_syntax::SyntaxTreeBuilder::default();
    let mut pos = tok_range.start;
    let end = tok_range.end;
    let mut state = BuildState::PendingEnter;
    let mut had_error = false;

    let eat_trivias = |pos: &mut usize, builder: &mut ra_ap_syntax::SyntaxTreeBuilder| {
        while *pos < end {
            let kind = lexed.kind(*pos);
            if !kind.is_trivia() {
                break;
            }
            let text = lexed.range_text(*pos..*pos + 1);
            *pos += 1;
            builder.token(kind, text);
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
                    BuildState::PendingExit => builder.finish_node(),
                    BuildState::Normal => (),
                }
                eat_trivias(&mut pos, &mut builder);
                let n = n_input_tokens as usize;
                if pos + n > end {
                    return None;
                }
                let text = lexed.range_text(pos..pos + n);
                pos += n;
                builder.token(kind, text);
            }
            Step::FloatSplit {
                ends_in_dot: has_pseudo_dot,
            } => {
                match std::mem::replace(&mut state, BuildState::Normal) {
                    BuildState::PendingEnter => return None,
                    BuildState::PendingExit => builder.finish_node(),
                    BuildState::Normal => (),
                }
                eat_trivias(&mut pos, &mut builder);
                if pos + 1 > end {
                    return None;
                }
                let text = lexed.range_text(pos..pos + 1);
                pos += 1;
                match text.split_once('.') {
                    Some((left, right)) if !left.is_empty() => {
                        builder.start_node(SyntaxKind::NAME_REF);
                        builder.token(SyntaxKind::INT_NUMBER, left);
                        builder.finish_node();
                        builder.finish_node();
                        builder.token(SyntaxKind::DOT, ".");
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
                            builder.token(SyntaxKind::INT_NUMBER, right);
                            builder.finish_node();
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
                    BuildState::PendingExit => builder.finish_node(),
                    BuildState::Normal => (),
                }
                eat_trivias(&mut pos, &mut builder);
                builder.start_node(kind);
            }
            Step::Exit => match std::mem::replace(&mut state, BuildState::PendingExit) {
                BuildState::PendingEnter => return None,
                BuildState::PendingExit => builder.finish_node(),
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
            eat_trivias(&mut pos, &mut builder);
            builder.finish_node();
        }
        BuildState::PendingEnter | BuildState::Normal => return None,
    }

    if pos != end {
        return None;
    }

    let parsed = builder.finish();
    if !parsed.errors().is_empty() {
        return None;
    }
    let root = parsed.syntax_node();
    if root
        .descendants_with_tokens()
        .any(|el| el.kind() == SyntaxKind::ERROR)
    {
        return None;
    }
    Some(root)
}

/// Iteratively walks `root` in preorder using `rowan`'s heap-free cursor, skipping any subtree
/// whose depth exceeds `max_depth`. Returns the count of skipped subtrees.
pub fn walk_bounded_preorder(
    root: &SyntaxNode,
    max_depth: usize,
    mut on_enter: impl FnMut(&SyntaxNode, usize),
) -> usize {
    let mut preorder = root.preorder();
    let mut depth = 0usize;
    let mut skipped_subtrees = 0usize;

    while let Some(event) = preorder.next() {
        match event {
            WalkEvent::Enter(node) => {
                if depth > max_depth {
                    skipped_subtrees += 1;
                    preorder.skip_subtree();
                    continue;
                }
                on_enter(&node, depth);
                depth += 1;
            }
            WalkEvent::Leave(_) => {
                depth = depth.saturating_sub(1);
            }
        }
    }
    skipped_subtrees
}

/// Unwraps outer `PAREN_EXPR` wrappers that carry no attributes or comments.
pub fn strip_plain_parens(node: &SyntaxNode) -> SyntaxNode {
    let mut curr = node.clone();
    while curr.kind() == SyntaxKind::PAREN_EXPR {
        let has_attr_or_comment = curr
            .children_with_tokens()
            .any(|el| el.kind() == SyntaxKind::ATTR || is_comment_token_kind(el.kind()));
        if has_attr_or_comment {
            break;
        }
        if let Some(inner) = curr.first_child() {
            curr = inner;
        } else {
            break;
        }
    }
    curr
}

/// Parsed integer literal (supporting `0x`/`0b`/`0o`, underscores, type suffixes, and unary `-`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIntLiteral {
    pub signed: Option<i128>,
    pub unsigned: Option<u128>,
    pub is_negative: bool,
    pub radix_prefix: &'static str,
    pub suffix: Option<String>,
}

/// Extracts a typed integer literal from `LITERAL(INT_NUMBER)` or `PREFIX_EXPR(MINUS, LITERAL(INT_NUMBER))`
/// via `ra_ap_syntax::ast::IntNumber`.
pub fn parse_int_literal_node(node: &SyntaxNode) -> Option<ParsedIntLiteral> {
    let stripped = strip_plain_parens(node);
    let (is_neg, lit_node) = if stripped.kind() == SyntaxKind::PREFIX_EXPR {
        let has_minus = stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MINUS);
        if !has_minus {
            return None;
        }
        let inner = strip_plain_parens(&stripped.last_child()?);
        (true, inner)
    } else {
        (false, stripped)
    };

    if lit_node.kind() != SyntaxKind::LITERAL {
        return None;
    }
    let tok = lit_node.first_token()?;
    let int_tok = ast::IntNumber::cast(tok)?;
    let (prefix, _, suffix_str) = int_tok.split_into_parts();
    let radix_prefix = match prefix {
        "0b" => "0b",
        "0o" => "0o",
        "0x" => "0x",
        _ => "",
    };
    let suffix = (!suffix_str.is_empty()).then(|| suffix_str.to_string());
    // Reject unsigned suffixes under unary `-` (`-1u32` is invalid in Rust).
    if is_neg && suffix.as_deref().is_some_and(|s| s.starts_with('u')) {
        return None;
    }

    let mag = int_tok.value().ok()?;
    let (signed, unsigned) = if is_neg {
        let min_abs = (i128::MAX as u128) + 1;
        let s = if mag == min_abs {
            Some(i128::MIN)
        } else if mag <= i128::MAX as u128 {
            Some(-(mag as i128))
        } else {
            None
        };
        (s, (mag == 0).then_some(0))
    } else {
        let s = i128::try_from(mag).ok();
        (s, Some(mag))
    };

    Some(ParsedIntLiteral {
        signed,
        unsigned,
        is_negative: is_neg,
        radix_prefix,
        suffix,
    })
}

/// Checks if `node` is a floating-point literal (`LITERAL(FLOAT_NUMBER)` or `-FLOAT_NUMBER`).
pub fn is_float_literal_node(node: &SyntaxNode) -> bool {
    let stripped = strip_plain_parens(node);
    let lit_node = if stripped.kind() == SyntaxKind::PREFIX_EXPR
        && stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MINUS)
    {
        let Some(inner) = stripped.last_child() else {
            return false;
        };
        strip_plain_parens(&inner)
    } else {
        stripped
    };
    lit_node.kind() == SyntaxKind::LITERAL
        && lit_node
            .first_token()
            .and_then(ast::FloatNumber::cast)
            .is_some()
}

/// Extracts the unescaped UTF-8 string value of an `ast::String` literal token.
pub fn parse_string_token_value(tok: &SyntaxToken) -> Option<String> {
    let str_tok = ast::String::cast(tok.clone())?;
    str_tok.value().ok().map(|cow| cow.into_owned())
}

/// Extracts the unescaped UTF-8 string value of an `ast::String` literal node.
pub fn parse_string_literal_value(node: &SyntaxNode) -> Option<String> {
    let stripped = strip_plain_parens(node);
    if stripped.kind() != SyntaxKind::LITERAL {
        return None;
    }
    let tok = stripped.first_token()?;
    parse_string_token_value(&tok)
}

/// Exact Unicode scalar (`char`) count of a string or char literal after unescaping (`char_count($x)`).
pub fn literal_char_count(node: &SyntaxNode) -> Option<usize> {
    let stripped = strip_plain_parens(node);
    if stripped.kind() != SyntaxKind::LITERAL {
        return None;
    }
    let tok = stripped.first_token()?;
    if let Some(s) = ast::String::cast(tok.clone()) {
        return Some(s.value().ok()?.chars().count());
    }
    if let Some(c) = ast::Char::cast(tok) {
        let _ = c.value().ok()?;
        return Some(1);
    }
    None
}

/// Exact byte length of a string, byte-string, C-string (excluding trailing NUL), char, or byte literal
/// after unescaping (`byte_len($x)`).
pub fn literal_byte_len(node: &SyntaxNode) -> Option<usize> {
    let stripped = strip_plain_parens(node);
    if stripped.kind() != SyntaxKind::LITERAL {
        return None;
    }
    let tok = stripped.first_token()?;
    if let Some(s) = ast::String::cast(tok.clone()) {
        return Some(s.value().ok()?.len());
    }
    if let Some(bs) = ast::ByteString::cast(tok.clone()) {
        return Some(bs.value().ok()?.len());
    }
    if let Some(cs) = ast::CString::cast(tok.clone()) {
        return Some(cs.value().ok()?.len());
    }
    if let Some(c) = ast::Char::cast(tok.clone()) {
        return Some(c.value().ok()?.len_utf8());
    }
    if let Some(b) = ast::Byte::cast(tok) {
        let _ = b.value().ok()?;
        return Some(1);
    }
    None
}

/// Decodes a string, char, byte-string, or byte literal into its exact UTF-8 / raw byte sequence.
pub fn literal_pattern_bytes(node: &SyntaxNode) -> Option<Vec<u8>> {
    let stripped = strip_plain_parens(node);
    if stripped.kind() != SyntaxKind::LITERAL {
        return None;
    }
    let tok = stripped.first_token()?;
    if let Some(s) = ast::String::cast(tok.clone()) {
        return Some(s.value().ok()?.as_bytes().to_vec());
    }
    if let Some(c) = ast::Char::cast(tok.clone()) {
        let mut buf = [0u8; 4];
        return Some(c.value().ok()?.encode_utf8(&mut buf).as_bytes().to_vec());
    }
    if let Some(bs) = ast::ByteString::cast(tok.clone()) {
        return Some(bs.value().ok()?.into_owned());
    }
    if let Some(b) = ast::Byte::cast(tok) {
        return Some(vec![b.value().ok()?]);
    }
    None
}

/// Checks if `node` is a literal of a specific `SyntaxKind` (`STRING`, `BYTE_STRING`, `C_STRING`, `CHAR`, `BYTE`).
pub fn is_token_literal_kind(node: &SyntaxNode, expected: SyntaxKind) -> bool {
    let stripped = strip_plain_parens(node);
    if stripped.kind() != SyntaxKind::LITERAL {
        return false;
    }
    let Some(tok) = stripped.first_token() else {
        return false;
    };
    if tok.kind() != expected {
        return false;
    }
    match expected {
        SyntaxKind::STRING => ast::String::cast(tok).is_some_and(|s| s.value().is_ok()),
        SyntaxKind::BYTE_STRING => ast::ByteString::cast(tok).is_some_and(|s| s.value().is_ok()),
        SyntaxKind::C_STRING => ast::CString::cast(tok).is_some_and(|s| s.value().is_ok()),
        SyntaxKind::CHAR => ast::Char::cast(tok).is_some_and(|c| c.value().is_ok()),
        SyntaxKind::BYTE => ast::Byte::cast(tok).is_some_and(|b| b.value().is_ok()),
        _ => true,
    }
}

/// Checks if `node` is any Rust literal (`int`, `float`, `string`, `byte_string`, `c_string`, `char`, `byte`, `bool`).
pub fn is_any_literal_node(node: &SyntaxNode) -> bool {
    let stripped = strip_plain_parens(node);
    if stripped.kind() == SyntaxKind::LITERAL {
        return true;
    }
    parse_int_literal_node(&stripped).is_some() || is_float_literal_node(&stripped)
}

/// Non-hole attributes, comments, and syntactic context flags recorded on a match.
#[derive(Debug, Clone, Default)]
pub struct SkeletonFlags {
    /// `#[cfg(...)]` or `#[rustversion::...]` inside the rewritten span outside preserved holes.
    pub has_inner_cfg: bool,
    /// `#[expect(...)]` inside the rewritten span outside preserved holes.
    pub has_inner_expect: bool,
    /// Any other `#[...]` attribute inside the rewritten span outside preserved holes.
    pub has_inner_other_attr: bool,
    /// `//` or `/* ... */` comment inside the rewritten span outside preserved holes.
    pub has_non_hole_comments: bool,
    /// Preserved leading item `VISIBILITY` (`pub`, `pub(crate)`, etc.) excluded from `tree_range`.
    pub preserved_visibility: Option<String>,
    /// Matched node sits directly beneath `&expr` or `&mut expr` (`REF_EXPR`), risking loss of rvalue static promotion.
    pub under_ref_expr: bool,
    /// Enclosing `#[expect(...)]` on a risk lint (populated by rules/engine when applicable).
    pub has_expect_risk_lint: bool,
}

/// Iterates over all non-whitespace, non-comment tokens in `node`.
pub fn non_noise_tokens(node: &SyntaxNode) -> impl Iterator<Item = SyntaxToken> + use<> {
    node.descendants_with_tokens()
        .filter_map(|e| e.into_token())
        .filter(|t| !is_noise_kind(t.kind()))
}

/// Plain single-expression block `{ expr }` with no attributes, comments, labels, or
/// `unsafe`/`async`/`const`/`try`/`gen` modifiers.
pub fn plain_single_tail_expr(block: &SyntaxNode) -> Option<SyntaxNode> {
    if block.kind() != SyntaxKind::BLOCK_EXPR {
        return None;
    }
    for el in block.children_with_tokens() {
        match el {
            NodeOrToken::Token(ref t) => {
                if is_comment_token_kind(t.kind()) || !t.kind().is_trivia() {
                    return None;
                }
            }
            NodeOrToken::Node(ref n) => {
                if n.kind() != SyntaxKind::STMT_LIST {
                    return None;
                }
            }
        }
    }
    let stmt_list = block
        .children()
        .find(|c| c.kind() == SyntaxKind::STMT_LIST)?;
    let has_direct_comment_or_attr = stmt_list.children_with_tokens().any(|el| match el {
        NodeOrToken::Token(t) => is_comment_token_kind(t.kind()),
        NodeOrToken::Node(n) => n.kind() == SyntaxKind::ATTR,
    });
    if has_direct_comment_or_attr {
        return None;
    }
    let mut children = stmt_list.children();
    let only = children.next()?;
    if children.next().is_some() || !ast::Expr::can_cast(only.kind()) {
        return None;
    }
    if only.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    Some(only)
}

/// Returns `true` if `node` (peeling outer parentheses) sits directly beneath `&expr` or `&mut expr`.
pub fn is_directly_under_ref_expr(node: &SyntaxNode) -> bool {
    let mut curr = node.parent();
    while let Some(p) = curr {
        if p.kind() == SyntaxKind::PAREN_EXPR {
            curr = p.parent();
            continue;
        }
        return p.kind() == SyntaxKind::REF_EXPR;
    }
    false
}

/// Scans non-hole tokens and `ATTR` nodes inside `matched_range` of `container` to detect
/// inner `#[cfg]`, `#[expect]`, other attributes, and comments that rewriting the skeleton would lose.
pub fn scan_skeleton_flags(
    container: &SyntaxNode,
    matched_range: TextRange,
    hole_ranges: &[TextRange],
) -> SkeletonFlags {
    let inside_any_hole = |r: TextRange| {
        hole_ranges
            .iter()
            .any(|hr| hr.start() <= r.start() && r.end() <= hr.end())
    };

    let mut flags = SkeletonFlags {
        under_ref_expr: is_directly_under_ref_expr(container),
        ..SkeletonFlags::default()
    };
    let mut preorder = container.preorder_with_tokens();
    while let Some(ev) = preorder.next() {
        let WalkEvent::Enter(el) = ev else {
            continue;
        };
        let r = el.text_range();
        let is_root = matches!(&el, NodeOrToken::Node(n) if n == container);
        if !is_root && (r.end() <= matched_range.start() || r.start() >= matched_range.end()) {
            if matches!(el, NodeOrToken::Node(_)) {
                preorder.skip_subtree();
            }
            continue;
        }
        if !is_root && inside_any_hole(r) {
            if matches!(el, NodeOrToken::Node(_)) {
                preorder.skip_subtree();
            }
            continue;
        }
        if is_root && inside_any_hole(r) {
            break;
        }
        match el {
            NodeOrToken::Node(ref n) if n.kind() == SyntaxKind::ATTR => {
                let compact: String = non_noise_tokens(n).map(|t| t.text().to_string()).collect();
                if compact.starts_with("#[cfg(")
                    || compact.starts_with("#![cfg(")
                    || compact.starts_with("#[cfg_attr(")
                    || compact.starts_with("#![cfg_attr(")
                    || compact.starts_with("#[rustversion::")
                    || compact.starts_with("#![rustversion::")
                {
                    flags.has_inner_cfg = true;
                } else if compact.starts_with("#[expect(") || compact.starts_with("#![expect(") {
                    flags.has_inner_expect = true;
                } else {
                    flags.has_inner_other_attr = true;
                }
                preorder.skip_subtree();
            }
            NodeOrToken::Token(ref t) if t.kind() == SyntaxKind::COMMENT => {
                flags.has_non_hole_comments = true;
            }
            _ => {}
        }
    }
    flags
}

/// Zero-allocation structural AST navigation and control-flow helpers for Rust rules.
pub mod ast_utils {
    use super::{
        AstNode, LexedBuffer, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, SyntaxToken,
        TextRange, ast, is_noise_kind, non_noise_tokens, strip_plain_parens, strip_raw_ident,
    };
    use ast::HasName;

    /// Computes `node.text_range()` excluding leading outer attributes, doc comments, and trivia.
    pub fn non_attr_range(node: &SyntaxNode) -> TextRange {
        let mut start = node.text_range().start();
        for el in node.children_with_tokens() {
            match el {
                NodeOrToken::Node(ref n)
                    if matches!(n.kind(), SyntaxKind::ATTR | SyntaxKind::DOC_COMMENT) =>
                {
                    continue;
                }
                NodeOrToken::Token(ref t) if is_noise_kind(t.kind()) => continue,
                other => {
                    start = other.text_range().start();
                    break;
                }
            }
        }
        TextRange::new(start.min(node.text_range().end()), node.text_range().end())
    }

    /// Unwraps outer `PAREN_EXPR` wrappers that carry no attributes or comments.
    #[inline]
    pub fn peel_parens(node: &SyntaxNode) -> SyntaxNode {
        strip_plain_parens(node)
    }

    /// Unwraps plain `(expr)` and modifier-free, attr-free, single-tail `{ expr }` blocks.
    /// Comments inside the block are still tracked by `scan_skeleton_flags` to cap `Applicability`.
    pub fn peel_blocks_and_parens(node: &SyntaxNode) -> SyntaxNode {
        let mut curr = strip_plain_parens(node);
        while curr.kind() == SyntaxKind::BLOCK_EXPR {
            let plain_block = curr.children_with_tokens().all(|el| match el {
                NodeOrToken::Token(t) => t.kind().is_trivia(),
                NodeOrToken::Node(n) => n.kind() == SyntaxKind::STMT_LIST,
            });
            if !plain_block {
                break;
            }
            let Some(stmt_list) = curr.children().find(|c| c.kind() == SyntaxKind::STMT_LIST)
            else {
                break;
            };
            let has_inner_attr = stmt_list.children().any(|n| n.kind() == SyntaxKind::ATTR);
            if has_inner_attr {
                break;
            }
            let mut children = stmt_list.children();
            let Some(only) = children.next() else {
                break;
            };
            if children.next().is_some()
                || !ast::Expr::can_cast(only.kind())
                || only.children().any(|c| c.kind() == SyntaxKind::ATTR)
            {
                break;
            }
            curr = strip_plain_parens(&only);
        }
        curr
    }

    /// Compares a `PATH`, `PATH_EXPR`, `PATH_TYPE`, `PATH_PAT`, or `NAME_REF` against `expected`
    /// segment names (`&["std", "io", "stdout"]` or `&["Ok"]`) with zero heap allocation.
    pub fn path_eq_segments(node: &SyntaxNode, expected: &[&str]) -> bool {
        if expected.is_empty() {
            return false;
        }
        let mut seg_idx = 0usize;
        let mut expect_ident = true;
        for el in node.descendants_with_tokens() {
            let Some(tok) = el.into_token() else {
                continue;
            };
            if is_noise_kind(tok.kind()) {
                continue;
            }
            if expect_ident {
                if tok.kind() != SyntaxKind::IDENT {
                    return false;
                }
                if seg_idx >= expected.len() || strip_raw_ident(tok.text()) != expected[seg_idx] {
                    return false;
                }
                seg_idx += 1;
                expect_ident = false;
            } else if tok.kind() == SyntaxKind::COLON2 {
                expect_ident = true;
            } else {
                return false;
            }
        }
        !expect_ident && seg_idx == expected.len()
    }

    /// Extracts `(callee_expr, args)` from a `CALL_EXPR` node (peeling outer plain parens).
    pub fn match_call(node: &SyntaxNode) -> Option<(SyntaxNode, Vec<SyntaxNode>)> {
        let stripped = strip_plain_parens(node);
        if stripped.kind() != SyntaxKind::CALL_EXPR {
            return None;
        }
        let callee = stripped.first_child()?;
        let arg_list = stripped
            .children()
            .find(|c| c.kind() == SyntaxKind::ARG_LIST)?;
        let args = arg_list
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .collect();
        Some((callee, args))
    }

    /// Extracts `(receiver_expr, method_ident_token, args)` from a `METHOD_CALL_EXPR` node.
    pub fn match_method_call(
        node: &SyntaxNode,
    ) -> Option<(SyntaxNode, SyntaxToken, Vec<SyntaxNode>)> {
        use ra_ap_syntax::ast::HasArgList;
        let stripped = strip_plain_parens(node);
        let mc = ast::MethodCallExpr::cast(stripped)?;
        let recv = mc.receiver()?.syntax().clone();
        let name_tok = mc.name_ref()?.ident_token()?;
        let args = mc.arg_list()?.args().map(|a| a.syntax().clone()).collect();
        Some((recv, name_tok, args))
    }

    /// Extracts `(pat, body_expr)` pairs for every arm of a `MATCH_EXPR`, returning `None` if any
    /// arm carries an outer attribute (`#[cfg]`) or a `MATCH_GUARD` (`if cond`).
    pub fn unguarded_match_arms(match_expr: &SyntaxNode) -> Option<Vec<(SyntaxNode, SyntaxNode)>> {
        let arm_list = match_expr
            .children()
            .find(|c| c.kind() == SyntaxKind::MATCH_ARM_LIST)?;
        let mut out = Vec::new();
        for arm in arm_list
            .children()
            .filter(|c| c.kind() == SyntaxKind::MATCH_ARM)
        {
            if arm
                .children()
                .any(|c| matches!(c.kind(), SyntaxKind::ATTR | SyntaxKind::MATCH_GUARD))
            {
                return None;
            }
            let pat = arm.children().find(|c| ast::Pat::can_cast(c.kind()))?;
            let val = arm.children().find(|c| ast::Expr::can_cast(c.kind()))?;
            out.push((pat, val));
        }
        Some(out)
    }

    /// Returns `true` when evaluating `expr` unconditionally diverges from the enclosing block/function
    /// (`return`, `become`, unscoped `break`/`continue`, or standard diverging panic macro), while
    /// treating nested `CLOSURE_EXPR`, `FN`, and `async`/`try`/`const`/`gen` `BLOCK_EXPR`s as boundaries (`Р5 §2.2`).
    pub fn expr_diverges(expr: &SyntaxNode) -> bool {
        let stripped = strip_plain_parens(expr);
        if is_callable_or_isolated_block(&stripped) {
            return false;
        }
        expr_diverges_rec(&stripped, false)
    }

    fn is_callable_or_isolated_block(node: &SyntaxNode) -> bool {
        match node.kind() {
            SyntaxKind::CLOSURE_EXPR | SyntaxKind::FN => true,
            SyntaxKind::BLOCK_EXPR => node.children_with_tokens().any(|e| {
                matches!(
                    e.kind(),
                    SyntaxKind::ASYNC_KW
                        | SyntaxKind::TRY_KW
                        | SyntaxKind::CONST_KW
                        | SyntaxKind::GEN_KW
                )
            }),
            _ => false,
        }
    }

    fn is_diverging_std_macro(node: &SyntaxNode) -> bool {
        if node.kind() != SyntaxKind::MACRO_CALL {
            return false;
        }
        let Some(path) = node.children().find(|c| c.kind() == SyntaxKind::PATH) else {
            return false;
        };
        for name in ["panic", "unreachable", "todo", "unimplemented"] {
            if path_eq_segments(&path, &[name])
                || path_eq_segments(&path, &["std", name])
                || path_eq_segments(&path, &["core", name])
            {
                return true;
            }
        }
        false
    }

    fn expr_diverges_rec(node: &SyntaxNode, inside_loop: bool) -> bool {
        match node.kind() {
            SyntaxKind::RETURN_EXPR | SyntaxKind::BECOME_EXPR => return true,
            SyntaxKind::BREAK_EXPR | SyntaxKind::CONTINUE_EXPR => {
                if !inside_loop {
                    return true;
                }
            }
            SyntaxKind::MACRO_CALL if is_diverging_std_macro(node) => return true,
            _ => {}
        }

        // Only descend into statement lists / block / parens / control-flow structures where an
        // executed statement diverges; never cross into closures, items, or `async`/`try`/`const`/`gen` blocks!
        match node.kind() {
            SyntaxKind::BLOCK_EXPR => {
                if is_callable_or_isolated_block(node) {
                    return false;
                }
                node.children().any(|c| expr_diverges_rec(&c, inside_loop))
            }
            SyntaxKind::STMT_LIST
            | SyntaxKind::EXPR_STMT
            | SyntaxKind::PAREN_EXPR
            | SyntaxKind::MACRO_EXPR => node.children().any(|c| expr_diverges_rec(&c, inside_loop)),
            SyntaxKind::LET_STMT => {
                // In `let pat = init;`, `init` always executes (whereas `else { ... }` only executes on refutation).
                node.children()
                    .filter(|c| c.kind() != SyntaxKind::LET_ELSE && ast::Expr::can_cast(c.kind()))
                    .any(|c| expr_diverges_rec(&c, inside_loop))
            }
            SyntaxKind::IF_EXPR => {
                // `if cond { then } else { els }` diverges if `cond` diverges OR both branches exist and diverge.
                let exprs: Vec<SyntaxNode> = node
                    .children()
                    .filter(|c| ast::Expr::can_cast(c.kind()))
                    .collect();
                if exprs
                    .first()
                    .is_some_and(|c| expr_diverges_rec(c, inside_loop))
                {
                    return true;
                }
                exprs.len() == 3
                    && expr_diverges_rec(&exprs[1], inside_loop)
                    && expr_diverges_rec(&exprs[2], inside_loop)
            }
            SyntaxKind::LOOP_EXPR | SyntaxKind::WHILE_EXPR | SyntaxKind::FOR_EXPR => {
                // Do not treat inner loops' unlabeled `break`/`continue` as diverging the outer block.
                false
            }
            _ => false,
        }
    }

    /// Checks whether two AST nodes have identical non-noise token sequences (normalizing `r#ident`).
    pub fn same_tokens(a: &SyntaxNode, b: &SyntaxNode) -> bool {
        let pa = strip_plain_parens(a);
        let pb = strip_plain_parens(b);
        let mut ta = non_noise_tokens(&pa);
        let mut tb = non_noise_tokens(&pb);
        loop {
            match (ta.next(), tb.next()) {
                (None, None) => return true,
                (Some(x), Some(y)) => {
                    if x.kind() != y.kind() {
                        return false;
                    }
                    let tx = if x.kind() == SyntaxKind::IDENT {
                        strip_raw_ident(x.text())
                    } else {
                        x.text()
                    };
                    let ty = if y.kind() == SyntaxKind::IDENT {
                        strip_raw_ident(y.text())
                    } else {
                        y.text()
                    };
                    if tx != ty {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    /// Checks whether `node` mentions variable identifier `ident` (skipping `.field` / `.method()` names).
    pub fn mentions_ident(node: &SyntaxNode, ident: &str) -> bool {
        for el in node.descendants_with_tokens() {
            let Some(tok) = el.into_token() else {
                continue;
            };
            if tok.kind() == SyntaxKind::IDENT && strip_raw_ident(tok.text()) == ident {
                if let Some(nr) = tok.parent().filter(|p| p.kind() == SyntaxKind::NAME_REF)
                    && let Some(gp) = nr.parent()
                    && matches!(
                        gp.kind(),
                        SyntaxKind::FIELD_EXPR | SyntaxKind::METHOD_CALL_EXPR
                    )
                {
                    continue;
                }
                return true;
            }
            if tok.kind() == SyntaxKind::STRING && tok.text().contains('{') {
                let exact = format!("{{{ident}}}");
                let fmt = format!("{{{ident}:");
                if tok.text().contains(&exact) || tok.text().contains(&fmt) {
                    return true;
                }
            }
        }
        false
    }

    /// Matches binary expression `lhs <op> rhs` (peeling outer parens).
    pub fn match_bin_op(expr: &SyntaxNode, op: SyntaxKind) -> Option<(SyntaxNode, SyntaxNode)> {
        let stripped = strip_plain_parens(expr);
        if stripped.kind() != SyntaxKind::BIN_EXPR {
            return None;
        }
        let has_op = stripped
            .children_with_tokens()
            .filter_map(|e| e.into_token())
            .any(|t| t.kind() == op);
        if !has_op {
            return None;
        }
        let mut kids = stripped
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()));
        let lhs = kids.next()?;
        let rhs = kids.next()?;
        Some((lhs, rhs))
    }

    /// Flattens a left- or right-associative binary operator chain (`a && b && c`) into its operands.
    pub fn flatten_bin_op(expr: &SyntaxNode, op: SyntaxKind) -> Vec<SyntaxNode> {
        let mut out = Vec::new();
        fn rec(node: &SyntaxNode, op: SyntaxKind, out: &mut Vec<SyntaxNode>) {
            let stripped = strip_plain_parens(node);
            if let Some((lhs, rhs)) = match_bin_op(&stripped, op) {
                rec(&lhs, op, out);
                rec(&rhs, op, out);
            } else {
                out.push(stripped);
            }
        }
        rec(expr, op, &mut out);
        out
    }

    /// Matches a single-parameter non-`async`, non-`const` closure `|x| body` (without type annotations
    /// or `move` restriction mismatches), returning `(param_ident, body_expr)`.
    pub fn match_closure_1(expr: &SyntaxNode) -> Option<(String, SyntaxNode)> {
        let stripped = strip_plain_parens(expr);
        let closure = ast::ClosureExpr::cast(stripped)?;
        if closure.async_token().is_some() || closure.const_token().is_some() {
            return None;
        }
        let param_list = closure.param_list()?;
        let mut params = param_list.params();
        let only = params.next()?;
        if params.next().is_some() {
            return None;
        }
        let pat = only.pat()?;
        let ident = match pat {
            ast::Pat::IdentPat(ip) => {
                if ip.ref_token().is_some() || ip.pat().is_some() {
                    return None;
                }
                let name = ip.name()?.ident_token()?;
                let s = strip_raw_ident(name.text());
                if s == "_" {
                    return None;
                }
                s.to_string()
            }
            _ => return None,
        };
        let body = closure.body()?.syntax().clone();
        Some((ident, body))
    }

    /// Matches a 1-argument call `callee(arg)` where `callee` matches `path_segs` (peeling parens).
    pub fn extract_call_1(expr: &SyntaxNode, path_segs: &[&str]) -> Option<SyntaxNode> {
        let (callee, args) = match_call(expr)?;
        if args.len() != 1 {
            return None;
        }
        if path_eq_segments(&callee, path_segs) {
            Some(args.into_iter().next().unwrap())
        } else {
            None
        }
    }

    /// Matches a 1-element tuple-struct or tuple-variant pattern `Variant(inner_pat)`
    /// (also accepting `core::...::Variant` / `std::...::Variant` when last segment matches `variant`).
    pub fn extract_tuple_pat_1(pat: &SyntaxNode, variant: &str) -> Option<SyntaxNode> {
        let stripped = strip_plain_parens(pat);
        let tp = ast::TupleStructPat::cast(stripped)?;
        let path = tp.path()?;
        let last_seg = path.segment()?.name_ref()?.ident_token()?;
        if strip_raw_ident(last_seg.text()) != variant {
            return None;
        }
        let mut fields = tp.fields();
        let only = fields.next()?;
        if fields.next().is_some() {
            return None;
        }
        Some(only.syntax().clone())
    }

    /// Matches either a method call `recv.method(args...)` or a UFCS call `Type::method(recv, args...)`
    /// where the final path segment equals `method_name`.
    /// Returns `(receiver, remaining_args, via_ufcs, optional_qualifier_path)`.
    pub fn match_method_or_ufcs(
        node: &SyntaxNode,
        method_name: &str,
    ) -> Option<(SyntaxNode, Vec<SyntaxNode>, bool, Option<SyntaxNode>)> {
        if let Some((recv, m_tok, args)) = match_method_call(node)
            && strip_raw_ident(m_tok.text()) == method_name
        {
            return Some((recv, args, false, None));
        }
        if let Some((callee, mut args)) = match_call(node)
            && !args.is_empty()
            && let Some(pe) = ast::PathExpr::cast(strip_plain_parens(&callee))
            && let Some(path) = pe.path()
            && let Some(qual) = path.qualifier()
            && let Some(seg) = path.segment()
            && let Some(nr) = seg.name_ref()
            && let Some(tok) = nr.ident_token()
            && strip_raw_ident(tok.text()) == method_name
        {
            let qual_is_type_or_trait = qual.segment().is_some_and(|qs| {
                qs.type_anchor().is_some()
                    || qs
                        .name_ref()
                        .and_then(|qnr| qnr.ident_token())
                        .is_some_and(|qt| {
                            strip_raw_ident(qt.text()).starts_with(|c: char| c.is_ascii_uppercase())
                        })
                    || qs.self_type_token().is_some()
            });
            if !qual_is_type_or_trait {
                return None;
            }
            let recv = args.remove(0);
            return Some((recv, args, true, Some(qual.syntax().clone())));
        }
        None
    }

    /// Splits a raw macro token-tree argument slice at the first top-level comma (respecting
    /// nested `(...)`, `[...]`, `{...}`, strings, comments, and Rust edition lexing).
    pub fn split_first_top_comma(src: &str, edition: RustEdition) -> (&str, Option<&str>) {
        let lexed = LexedBuffer::new(src, edition);
        let mut depth: i32 = 0;
        for i in 0..lexed.len() {
            let kind = lexed.kind(i);
            match kind {
                SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY => depth += 1,
                SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY => {
                    depth = (depth - 1).max(0);
                }
                SyntaxKind::COMMA if depth == 0 => {
                    let range = lexed.text_range(i);
                    let head = &src[..range.start];
                    let tail = &src[range.end..];
                    return (head, Some(tail));
                }
                _ => {}
            }
        }
        (src, None)
    }

    /// Matches an early-return statement followed by a tail expression in a `STMT_LIST`:
    /// `if cond { return early_val; } tail_val` (no `else` branch).
    /// Returns `(cond, early_val, tail_val, span_range)` for the pair ending at `tail_expr`.
    pub fn match_if_return_pair(
        stmt_list: &SyntaxNode,
    ) -> Option<(SyntaxNode, SyntaxNode, SyntaxNode, TextRange)> {
        let stmts: Vec<SyntaxNode> = stmt_list
            .children()
            .filter(|c| c.kind() != SyntaxKind::ATTR)
            .collect();
        if stmts.len() < 2 {
            return None;
        }
        let tail = stmts.last()?;
        if !ast::Expr::can_cast(tail.kind()) {
            return None;
        }
        let prev = &stmts[stmts.len() - 2];
        if prev.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return None;
        }
        let if_node = if prev.kind() == SyntaxKind::EXPR_STMT {
            prev.first_child()?
        } else {
            prev.clone()
        };
        if if_node.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return None;
        }
        let if_expr = ast::IfExpr::cast(if_node)?;
        if if_expr.else_branch().is_some() {
            return None;
        }
        let cond = if_expr.condition()?.syntax().clone();
        let then_blk = if_expr.then_branch()?;
        let inner_stmts: Vec<SyntaxNode> = then_blk
            .stmt_list()?
            .syntax()
            .children()
            .filter(|c| c.kind() != SyntaxKind::ATTR)
            .collect();
        if inner_stmts.len() != 1 {
            return None;
        }
        let only = &inner_stmts[0];
        let ret_node = if only.kind() == SyntaxKind::EXPR_STMT {
            only.first_child()?
        } else {
            only.clone()
        };
        let ret_expr = ast::ReturnExpr::cast(ret_node)?;
        let ret_val = ret_expr.expr()?.syntax().clone();
        let span = TextRange::new(non_attr_range(prev).start(), tail.text_range().end());
        Some((cond, ret_val, tail.clone(), span))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bom_and_crlf_line_index_are_exact() {
        let raw = "\u{FEFF}fn a() {\r\n    let x = \"привет\";\r\n}\r\n";
        let bom = Utf8BomText::new(raw);
        assert_eq!(bom.bom_len, 3);
        assert!(bom.body.starts_with("fn a()"));

        let idx = LineIndex::new(raw);
        assert_eq!(idx.num_lines(), 4);
        // Offset of `let` on line 2: 3 (BOM) + 10 ("fn a() {\r\n") + 4 ("    ") = 17
        let lc = idx.line_col(raw, 17);
        assert_eq!(lc.line, 2);
        assert_eq!(lc.column, 5);

        // End of line 2 right at `\r`: column counts Unicode scalar chars ("привет" = 6 chars, not 12 bytes!)
        let line2_range = idx.line_content_range(raw, 2).unwrap();
        assert_eq!(&raw[line2_range.clone()], "    let x = \"привет\";");
        let lc_end = idx.line_col(raw, line2_range.end);
        assert_eq!(lc_end.line, 2);
        assert_eq!(lc_end.column, "    let x = \"привет\";".chars().count() + 1);
    }

    #[test]
    fn parses_hex_neg_and_escaped_literals() {
        let expr = parse_snippet(
            "-0x10_i64",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .unwrap();
        let p = parse_int_literal_node(&expr).unwrap();
        assert_eq!(p.signed, Some(-16));
        assert_eq!(p.unsigned, None);
        assert_eq!(p.radix_prefix, "0x");
        assert_eq!(p.suffix.as_deref(), Some("i64"));

        let s = parse_snippet(
            r#""\n\x61Я""#,
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .unwrap();
        assert_eq!(literal_char_count(&s), Some(3));
        assert_eq!(literal_byte_len(&s), Some(4));

        let raw_s = parse_snippet(
            r##"r#"a"b"#"##,
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .unwrap();
        assert_eq!(literal_char_count(&raw_s), Some(3));
        assert_eq!(literal_byte_len(&raw_s), Some(3));
    }

    #[test]
    fn edition_2021_allows_gen_ident_while_2024_reserves_it() {
        let code = "let gen = 1;";
        let ok_2021 = parse_snippet(
            code,
            FragmentEntryPoint::MacroStmts,
            RustEdition::Edition2021,
        );
        assert!(ok_2021.is_ok());
        let err_2024 = parse_snippet(
            code,
            FragmentEntryPoint::MacroStmts,
            RustEdition::Edition2024,
        );
        assert!(err_2024.is_err());
    }
}
