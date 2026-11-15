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
