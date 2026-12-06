//! Exclusive thin adapter over `ra_ap_syntax`, `ra_ap_parser` (`=0.0.352`), and `rowan` (`=0.17.0`).
//!
//! Per `AGENTS.md`, no other module in `cargo-modernize-core` or `cargo-modernize` may import
//! `ra_ap_syntax` or `ra_ap_parser` directly. All syntax tree types, lexer slices,
//! fragment entry points, and typed AST literal extractors are exposed through this module.

use crate::rules::CompiledIdentTable;
use ra_ap_parser::{Input, LexedStr, Output, Step, TopEntryPoint};
pub(crate) use ra_ap_syntax::ast::AstToken;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Range;
use std::str::FromStr;

pub(crate) use ra_ap_syntax::{
    AstNode, NodeOrToken, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, WalkEvent, ast,
};

/// Default maximum AST nesting depth before subtrees are skipped.
pub(crate) const MAX_AST_DEPTH: usize = 500;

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
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edition2015 => "2015",
            Self::Edition2018 => "2018",
            Self::Edition2021 => "2021",
            Self::Edition2024 => "2024",
        }
    }

    pub(crate) const fn to_ra(self) -> ra_ap_syntax::Edition {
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
pub(crate) fn strip_raw_ident(text: &str) -> &str {
    text.strip_prefix("r#").unwrap_or(text)
}

/// Returns true if `kind` is whitespace, a regular comment, or a doc-comment node/token.
#[inline]
pub(crate) fn is_noise_kind(kind: SyntaxKind) -> bool {
    kind.is_trivia()
        || matches!(
            kind,
            SyntaxKind::DOC_COMMENT | SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
        )
}

/// Returns true if `kind` is any comment token (`//`, `/*`, `///`, `//!`, `/**`, `/*!`).
#[inline]
pub(crate) fn is_comment_token_kind(kind: SyntaxKind) -> bool {
    matches!(
        kind,
        SyntaxKind::COMMENT | SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
    )
}

/// Compile-time lookup bitmask for `SyntaxKind::IDENT` and all Rust contextual keywords
/// across Edition 2015–2024 (pinned `ra_ap_syntax = 0.0.352`, verified by unit test).
const IDENT_LIKE_MASK: [u64; 8] = {
    const KINDS: &[SyntaxKind] = &[
        SyntaxKind::IDENT,
        SyntaxKind::ASM_KW,
        SyntaxKind::ATT_SYNTAX_KW,
        SyntaxKind::AUTO_KW,
        SyntaxKind::BIKESHED_KW,
        SyntaxKind::BUILTIN_KW,
        SyntaxKind::CFG_KW,
        SyntaxKind::CFG_ATTR_KW,
        SyntaxKind::CLOBBER_ABI_KW,
        SyntaxKind::DEFAULT_KW,
        SyntaxKind::DEREF_KW,
        SyntaxKind::DYN_KW,
        SyntaxKind::FORMAT_ARGS_KW,
        SyntaxKind::GLOBAL_ASM_KW,
        SyntaxKind::INCLUDE_BYTES_KW,
        SyntaxKind::INLATEOUT_KW,
        SyntaxKind::INOUT_KW,
        SyntaxKind::IS_KW,
        SyntaxKind::LABEL_KW,
        SyntaxKind::LATEOUT_KW,
        SyntaxKind::MACRO_RULES_KW,
        SyntaxKind::MAY_UNWIND_KW,
        SyntaxKind::NAKED_ASM_KW,
        SyntaxKind::NOMEM_KW,
        SyntaxKind::NORETURN_KW,
        SyntaxKind::NOSTACK_KW,
        SyntaxKind::NULL_KW,
        SyntaxKind::OFFSET_OF_KW,
        SyntaxKind::OPTIONS_KW,
        SyntaxKind::OUT_KW,
        SyntaxKind::PATTERN_TYPE_KW,
        SyntaxKind::PRESERVES_FLAGS_KW,
        SyntaxKind::PURE_KW,
        SyntaxKind::RAW_KW,
        SyntaxKind::READONLY_KW,
        SyntaxKind::SAFE_KW,
        SyntaxKind::SYM_KW,
        SyntaxKind::UNION_KW,
        SyntaxKind::YEET_KW,
    ];
    let mut m = [0u64; 8];
    let mut i = 0;
    while i < KINDS.len() {
        let idx = KINDS[i] as usize;
        if idx < 512 {
            m[idx / 64] |= 1u64 << (idx % 64);
        }
        i += 1;
    }
    m
};

/// Returns true if `kind` is an identifier or any Rust contextual keyword (`cfg`, `raw`, `default`, `union`, `macro_rules`, etc.).
#[inline]
pub(crate) const fn is_ident_like(kind: SyntaxKind) -> bool {
    let idx = kind as usize;
    idx < 512 && (IDENT_LIKE_MASK[idx / 64] & (1u64 << (idx % 64))) != 0
}

/// View over raw file text that strips an optional leading 3-byte UTF-8 BOM (`\xEF\xBB\xBF`)
/// without ever normalizing `\r\n` to `\n`, preserving exact disk byte offsets via `bom_len`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Utf8BomText<'a> {
    pub body: &'a str,
    pub bom_len: usize,
}

impl<'a> Utf8BomText<'a> {
    pub(crate) fn new(raw: &'a str) -> Self {
        if let Some(stripped) = raw.strip_prefix('\u{FEFF}') {
            debug_assert_eq!(raw.len() - stripped.len(), 3);
            Self {
                body: stripped,
                bom_len: 3,
            }
        } else {
            Self {
                body: raw,
                bom_len: 0,
            }
        }
    }

    #[inline]
    pub(crate) fn to_disk_range(self, body_range: Range<usize>) -> Range<usize> {
        (self.bom_len + body_range.start)..(self.bom_len + body_range.end)
    }
}

/// 1-based line and 1-based Unicode scalar (`char`) column (excluding trailing `\r`),
/// paired with exact 0-based disk byte offset.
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
        let bytes = raw_disk_text.as_bytes();
        let mut line_starts = Vec::with_capacity(bytes.len() / 32 + 1);
        line_starts.push(0);
        let mut offset = 0usize;
        while let Some(pos) = bytes[offset..].iter().position(|&b| b == b'\n') {
            offset += pos + 1;
            line_starts.push(offset);
        }
        Self {
            line_starts,
            len: bytes.len(),
        }
    }

    /// 1-based line number for a 0-based disk byte offset.
    pub fn line(&self, byte_offset: usize) -> usize {
        let clamped = byte_offset.min(self.len);
        self.line_starts.partition_point(|&start| start <= clamped)
    }

    /// Computes 1-based `(line, char_column)` on `raw_disk_text` without trailing `\r`.
    pub(crate) fn line_col(&self, raw_disk_text: &str, byte_offset: usize) -> LineCol {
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
    pub(crate) fn line_content_range(
        &self,
        raw_disk_text: &str,
        line: usize,
    ) -> Option<Range<usize>> {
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

    #[cfg(test)]
    pub(crate) fn num_lines(&self) -> usize {
        self.line_starts.len()
    }
}

/// Parsed source file with syntax node and error count.
#[derive(Debug, Clone)]
pub(crate) struct ParsedSource {
    pub root: SyntaxNode,
    pub error_count: usize,
}

/// Summary produced by a single zero-red-node walk directly over `SyntaxNode::green()` or
/// fused directly into `parse_source_file_lazy`.
pub(crate) struct GreenTokenSummaryData {
    pub ident_bits: [u64; 8],
    pub token_kinds: [u64; 8],
    pub node_kinds: [u64; 8],
    pub has_macro_or_attr_tt: bool,
    pub has_fenced_doc_comment: bool,
    pub has_msrv_attr_ident: bool,
    pub string_token_ranges: Vec<TextRange>,
    /// Sorted, non-overlapping `(start, end)` byte spans of contiguous doc-comment groups containing
    /// a fenced code block marker (` ``` ` or `~~~`). Empty when `has_fenced_doc_comment == false`
    /// or when constructed without span tracking (falling back to full green-tree doc walk).
    pub fenced_doc_spans: Vec<(u32, u32)>,
}

/// Fast zero-`StrSearcher` byte check for `"```"` or `"~~~"` inside doc comments.
#[inline]
fn has_doc_fence_marker(s: &str) -> bool {
    let b = s.as_bytes();
    let len = b.len();
    if len < 3 {
        return false;
    }
    let mut i = 0;
    while i + 2 < len {
        let c = b[i];
        if (c == b'`' || c == b'~') && b[i + 1] == c && b[i + 2] == c {
            return true;
        }
        i += 1;
    }
    false
}

/// Per-thread lock-free O(1) cache of fixed-text punctuation/keyword and frequent whitespace
/// `GreenToken`s. Keeping one cache per Rayon worker thread eliminates cross-core atomic `Arc`
/// refcount contention on every punctuation/whitespace token during parallel scans.
struct ThreadTokenCaches {
    fixed: [Option<rowan::GreenToken>; 512],
    ws: [rowan::GreenToken; 13],
}

impl ThreadTokenCaches {
    fn new() -> Self {
        let mut fixed: [Option<rowan::GreenToken>; 512] = std::array::from_fn(|_| None);
        let pairs: &[(SyntaxKind, &str)] = &[
            (SyntaxKind::SEMICOLON, ";"),
            (SyntaxKind::COMMA, ","),
            (SyntaxKind::L_PAREN, "("),
            (SyntaxKind::R_PAREN, ")"),
            (SyntaxKind::L_CURLY, "{"),
            (SyntaxKind::R_CURLY, "}"),
            (SyntaxKind::L_BRACK, "["),
            (SyntaxKind::R_BRACK, "]"),
            (SyntaxKind::L_ANGLE, "<"),
            (SyntaxKind::R_ANGLE, ">"),
            (SyntaxKind::DOT, "."),
            (SyntaxKind::DOT2, ".."),
            (SyntaxKind::DOT2EQ, "..="),
            (SyntaxKind::DOT3, "..."),
            (SyntaxKind::COLON, ":"),
            (SyntaxKind::COLON2, "::"),
            (SyntaxKind::EQ, "="),
            (SyntaxKind::EQ2, "=="),
            (SyntaxKind::NEQ, "!="),
            (SyntaxKind::FAT_ARROW, "=>"),
            (SyntaxKind::THIN_ARROW, "->"),
            (SyntaxKind::AMP, "&"),
            (SyntaxKind::AMP2, "&&"),
            (SyntaxKind::PIPE, "|"),
            (SyntaxKind::PIPE2, "||"),
            (SyntaxKind::BANG, "!"),
            (SyntaxKind::STAR, "*"),
            (SyntaxKind::PLUS, "+"),
            (SyntaxKind::MINUS, "-"),
            (SyntaxKind::SLASH, "/"),
            (SyntaxKind::PERCENT, "%"),
            (SyntaxKind::CARET, "^"),
            (SyntaxKind::POUND, "#"),
            (SyntaxKind::QUESTION, "?"),
            (SyntaxKind::AT, "@"),
            (SyntaxKind::TILDE, "~"),
            (SyntaxKind::UNDERSCORE, "_"),
            (SyntaxKind::DOLLAR, "$"),
            (SyntaxKind::LTEQ, "<="),
            (SyntaxKind::GTEQ, ">="),
            (SyntaxKind::SHL, "<<"),
            (SyntaxKind::SHR, ">>"),
            (SyntaxKind::PLUSEQ, "+="),
            (SyntaxKind::MINUSEQ, "-="),
            (SyntaxKind::STAREQ, "*="),
            (SyntaxKind::SLASHEQ, "/="),
            (SyntaxKind::PERCENTEQ, "%="),
            (SyntaxKind::AMPEQ, "&="),
            (SyntaxKind::PIPEEQ, "|="),
            (SyntaxKind::CARETEQ, "^="),
            (SyntaxKind::SHLEQ, "<<="),
            (SyntaxKind::SHREQ, ">>="),
            (SyntaxKind::AS_KW, "as"),
            (SyntaxKind::ASYNC_KW, "async"),
            (SyntaxKind::AWAIT_KW, "await"),
            (SyntaxKind::BREAK_KW, "break"),
            (SyntaxKind::CONST_KW, "const"),
            (SyntaxKind::CONTINUE_KW, "continue"),
            (SyntaxKind::CRATE_KW, "crate"),
            (SyntaxKind::DYN_KW, "dyn"),
            (SyntaxKind::ELSE_KW, "else"),
            (SyntaxKind::ENUM_KW, "enum"),
            (SyntaxKind::EXTERN_KW, "extern"),
            (SyntaxKind::FALSE_KW, "false"),
            (SyntaxKind::FN_KW, "fn"),
            (SyntaxKind::FOR_KW, "for"),
            (SyntaxKind::IF_KW, "if"),
            (SyntaxKind::IMPL_KW, "impl"),
            (SyntaxKind::IN_KW, "in"),
            (SyntaxKind::LET_KW, "let"),
            (SyntaxKind::LOOP_KW, "loop"),
            (SyntaxKind::MATCH_KW, "match"),
            (SyntaxKind::MOD_KW, "mod"),
            (SyntaxKind::MOVE_KW, "move"),
            (SyntaxKind::MUT_KW, "mut"),
            (SyntaxKind::PUB_KW, "pub"),
            (SyntaxKind::REF_KW, "ref"),
            (SyntaxKind::RETURN_KW, "return"),
            (SyntaxKind::SELF_TYPE_KW, "Self"),
            (SyntaxKind::SELF_KW, "self"),
            (SyntaxKind::STATIC_KW, "static"),
            (SyntaxKind::STRUCT_KW, "struct"),
            (SyntaxKind::SUPER_KW, "super"),
            (SyntaxKind::TRAIT_KW, "trait"),
            (SyntaxKind::TRUE_KW, "true"),
            (SyntaxKind::TYPE_KW, "type"),
            (SyntaxKind::UNSAFE_KW, "unsafe"),
            (SyntaxKind::USE_KW, "use"),
            (SyntaxKind::WHERE_KW, "where"),
            (SyntaxKind::WHILE_KW, "while"),
        ];
        for &(kind, text) in pairs {
            let idx = kind as usize;
            if idx < fixed.len() {
                fixed[idx] = Some(rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text));
            }
        }
        let rk = rowan::SyntaxKind(SyntaxKind::WHITESPACE.into());
        let ws = [
            rowan::GreenToken::new(rk, " "),
            rowan::GreenToken::new(rk, "\n"),
            rowan::GreenToken::new(rk, "\n    "),
            rowan::GreenToken::new(rk, "\n        "),
            rowan::GreenToken::new(rk, "\n            "),
            rowan::GreenToken::new(rk, "\n                "),
            rowan::GreenToken::new(rk, "\n                    "),
            rowan::GreenToken::new(rk, "    "),
            rowan::GreenToken::new(rk, "        "),
            rowan::GreenToken::new(rk, "\n\n"),
            rowan::GreenToken::new(rk, "\r\n"),
            rowan::GreenToken::new(rk, "\n\n    "),
            rowan::GreenToken::new(rk, "\n\n        "),
        ];
        Self { fixed, ws }
    }

    #[inline]
    fn lookup(&self, kind: SyntaxKind, text: &str) -> Option<rowan::GreenToken> {
        if kind == SyntaxKind::WHITESPACE {
            let bytes = text.as_bytes();
            let idx = match (bytes.len(), bytes.first().copied()) {
                (1, Some(b' ')) => 0,
                (1, Some(b'\n')) => 1,
                (2, Some(b'\n')) if bytes[1] == b'\n' => 9,
                (2, Some(b'\r')) if bytes[1] == b'\n' => 10,
                (4, Some(b' ')) if bytes == b"    " => 7,
                (5, Some(b'\n')) if bytes == b"\n    " => 2,
                (6, Some(b'\n')) if bytes == b"\n\n    " => 11,
                (8, Some(b' ')) if bytes == b"        " => 8,
                (9, Some(b'\n')) if bytes == b"\n        " => 3,
                (10, Some(b'\n')) if bytes == b"\n\n        " => 12,
                (13, Some(b'\n')) if bytes == b"\n            " => 4,
                (17, Some(b'\n')) if bytes == b"\n                " => 5,
                (21, Some(b'\n')) if bytes == b"\n                    " => 6,
                _ => return None,
            };
            return Some(self.ws[idx].clone());
        }
        let idx = kind as usize;
        if idx < 512
            && let Some(ref cached) = self.fixed[idx]
            && cached.text() == text
        {
            return Some(cached.clone());
        }
        None
    }
}

thread_local! {
    static THREAD_TOKEN_CACHES: ThreadTokenCaches = ThreadTokenCaches::new();
}

#[inline]
fn green_elem_ptr(el: &RowanGreenElement) -> usize {
    match el {
        rowan::NodeOrToken::Node(n) => {
            (std::ptr::from_ref::<rowan::GreenNodeData>(&**n) as usize) | 1
        }
        rowan::NodeOrToken::Token(t) => std::ptr::from_ref::<rowan::GreenTokenData>(&**t) as usize,
    }
}

#[inline]
fn green_elem_internable(el: &RowanGreenElement) -> bool {
    match el {
        rowan::NodeOrToken::Node(n) => u32::from(n.text_len()) <= 32,
        rowan::NodeOrToken::Token(t) => {
            u32::from(t.text_len()) <= 24
                && !matches!(
                    SyntaxKind::from(t.kind().0),
                    SyntaxKind::COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                        | SyntaxKind::STRING
                        | SyntaxKind::BYTE_STRING
                        | SyntaxKind::C_STRING
                )
        }
    }
}

const TOKEN_CACHE_SLOTS: usize = 1024;
const NODE1_CACHE_SLOTS: usize = 1024;

#[inline]
fn hash_token_slot(kind: SyntaxKind, text: &str) -> usize {
    let b = text.as_bytes();
    let len = b.len();
    let mut h: u64 = ((u16::from(kind) as u64) << 16) ^ (len as u64);
    if len >= 4 {
        let head = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as u64;
        let tail = u32::from_ne_bytes([b[len - 4], b[len - 3], b[len - 2], b[len - 1]]) as u64;
        h ^= head | (tail << 32);
        if len > 8 {
            let mid = len >> 1;
            let mid_w = u32::from_ne_bytes([b[mid - 2], b[mid - 1], b[mid], b[mid + 1]]) as u64;
            h = h.wrapping_mul(0x517cc1b727220a95) ^ mid_w;
        }
    } else {
        for &byte in b {
            h = (h << 8) | (byte as u64);
        }
    }
    h = h.wrapping_mul(0x517cc1b727220a95);
    ((h ^ (h >> 32)) as usize) & (TOKEN_CACHE_SLOTS - 1)
}

#[inline]
fn hash_node1_slot(kind: u16, child_ptr: usize) -> usize {
    let h = ((child_ptr as u64) ^ ((kind as u64) << 48)).wrapping_mul(0x517cc1b727220a95);
    ((h ^ (h >> 32)) as usize) & (NODE1_CACHE_SLOTS - 1)
}

type RowanGreenElement = rowan::NodeOrToken<rowan::GreenNode, rowan::GreenToken>;

struct GreenBuilderScratch {
    parents: Vec<(rowan::SyntaxKind, usize)>,
    children: Vec<RowanGreenElement>,
    tokens: Box<[Option<rowan::GreenToken>; TOKEN_CACHE_SLOTS]>,
    tokens_dirty: [u64; TOKEN_CACHE_SLOTS / 64],
    nodes1: Box<[Option<(usize, rowan::GreenNode)>; NODE1_CACHE_SLOTS]>,
    nodes1_dirty: [u64; NODE1_CACHE_SLOTS / 64],
}

impl Default for GreenBuilderScratch {
    fn default() -> Self {
        Self {
            parents: Vec::new(),
            children: Vec::new(),
            tokens: Box::new(std::array::from_fn(|_| None)),
            tokens_dirty: [0u64; TOKEN_CACHE_SLOTS / 64],
            nodes1: Box::new(std::array::from_fn(|_| None)),
            nodes1_dirty: [0u64; NODE1_CACHE_SLOTS / 64],
        }
    }
}

impl GreenBuilderScratch {
    fn clear_and_cap(&mut self) {
        self.parents.clear();
        self.children.clear();
        for (word_idx, word) in self.tokens_dirty.iter_mut().enumerate() {
            let mut bits = *word;
            *word = 0;
            let base = word_idx * 64;
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                self.tokens[base + b] = None;
                bits &= bits - 1;
            }
        }
        for (word_idx, word) in self.nodes1_dirty.iter_mut().enumerate() {
            let mut bits = *word;
            *word = 0;
            let base = word_idx * 64;
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                self.nodes1[base + b] = None;
                bits &= bits - 1;
            }
        }
        if self.children.capacity() > 1024 {
            self.children = Vec::new();
        }
    }
}

thread_local! {
    static GREEN_BUILDER_SCRATCH: std::cell::RefCell<GreenBuilderScratch> =
        std::cell::RefCell::new(GreenBuilderScratch::default());
}

/// Runs `f` with a reusable thread-local `FastGreenBuilder` that immediately releases all
/// interned `GreenNode`/`GreenToken` refcounts on exit (including unwinds) while reusing
/// small bounded scratch capacities across files on the same worker thread.
fn with_fast_green_builder<R>(
    estimated_tokens: usize,
    f: impl FnOnce(&mut FastGreenBuilder<'_>) -> R,
) -> R {
    struct ScratchGuard<'a>(&'a mut GreenBuilderScratch);
    impl Drop for ScratchGuard<'_> {
        fn drop(&mut self) {
            self.0.clear_and_cap();
        }
    }

    THREAD_TOKEN_CACHES.with(|caches| {
        GREEN_BUILDER_SCRATCH.with(|cell| {
            if let Ok(mut borrowed) = cell.try_borrow_mut() {
                let guard = ScratchGuard(&mut borrowed);
                guard
                    .0
                    .parents
                    .reserve(64usize.saturating_sub(guard.0.parents.len()));
                let want_children = estimated_tokens.clamp(64, 1024);
                if guard.0.children.capacity() < want_children {
                    guard.0.children.reserve(want_children);
                }
                let mut builder = FastGreenBuilder {
                    scratch: guard.0,
                    caches,
                };
                f(&mut builder)
            } else {
                let mut fallback = GreenBuilderScratch::default();
                fallback.parents.reserve(64);
                fallback.children.reserve(estimated_tokens.clamp(64, 1024));
                let mut builder = FastGreenBuilder {
                    scratch: &mut fallback,
                    caches,
                };
                f(&mut builder)
            }
        })
    })
}

/// Fast `GreenNode` builder bypassing `rowan::NodeCache`'s recursive `node_hash` rehashing while
/// interning fixed punctuation/keywords per thread (O(1), zero cross-core atomic contention),
/// short tokens via fixed-size direct-mapped slots, and 1-child short `GreenNode`s via O(1)
/// direct-mapped pointer slots.
struct FastGreenBuilder<'a> {
    scratch: &'a mut GreenBuilderScratch,
    caches: &'a ThreadTokenCaches,
}

impl FastGreenBuilder<'_> {
    #[inline]
    fn start_node(&mut self, kind: SyntaxKind) {
        let len = self.scratch.children.len();
        self.scratch
            .parents
            .push((rowan::SyntaxKind(kind.into()), len));
    }

    #[inline]
    fn token(&mut self, kind: SyntaxKind, text: &str) {
        let tok = match kind {
            SyntaxKind::IDENT => {
                if text.len() <= 24 {
                    let raw_kind = rowan::SyntaxKind(kind.into());
                    let slot_idx = hash_token_slot(kind, text);
                    if let Some(ref cached) = self.scratch.tokens[slot_idx]
                        && cached.kind() == raw_kind
                        && cached.text() == text
                    {
                        cached.clone()
                    } else {
                        let tok = rowan::GreenToken::new(raw_kind, text);
                        self.scratch.tokens[slot_idx] = Some(tok.clone());
                        self.scratch.tokens_dirty[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
                        tok
                    }
                } else {
                    rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text)
                }
            }
            SyntaxKind::COMMENT
            | SyntaxKind::INNER_DOC_COMMENT
            | SyntaxKind::OUTER_DOC_COMMENT
            | SyntaxKind::STRING
            | SyntaxKind::BYTE_STRING
            | SyntaxKind::C_STRING => rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text),
            _ => {
                if let Some(static_tok) = self.caches.lookup(kind, text) {
                    static_tok
                } else if text.len() <= 24 {
                    let raw_kind = rowan::SyntaxKind(kind.into());
                    let slot_idx = hash_token_slot(kind, text);
                    if let Some(ref cached) = self.scratch.tokens[slot_idx]
                        && cached.kind() == raw_kind
                        && cached.text() == text
                    {
                        cached.clone()
                    } else {
                        let tok = rowan::GreenToken::new(raw_kind, text);
                        self.scratch.tokens[slot_idx] = Some(tok.clone());
                        self.scratch.tokens_dirty[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
                        tok
                    }
                } else {
                    rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text)
                }
            }
        };
        self.scratch.children.push(rowan::NodeOrToken::Token(tok));
    }

    #[inline]
    fn finish_node(&mut self) {
        let Some((kind, first_child)) = self.scratch.parents.pop() else {
            return;
        };
        if self.scratch.children.len() - first_child == 1 {
            let c0 = &self.scratch.children[first_child];
            if green_elem_internable(c0) {
                let child_ptr = green_elem_ptr(c0);
                let slot_idx = hash_node1_slot(kind.0, child_ptr);
                if let Some((ptr, ref cached)) = self.scratch.nodes1[slot_idx]
                    && ptr == child_ptr
                    && cached.kind() == kind
                {
                    let cached = cached.clone();
                    self.scratch.children.truncate(first_child);
                    self.scratch.children.push(rowan::NodeOrToken::Node(cached));
                    return;
                }
                let node = rowan::GreenNode::new(kind, self.scratch.children.drain(first_child..));
                self.scratch.nodes1[slot_idx] = Some((child_ptr, node.clone()));
                self.scratch.nodes1_dirty[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
                self.scratch.children.push(rowan::NodeOrToken::Node(node));
                return;
            }
        }
        let node = rowan::GreenNode::new(kind, self.scratch.children.drain(first_child..));
        self.scratch.children.push(rowan::NodeOrToken::Node(node));
    }

    fn finish(&mut self) -> rowan::GreenNode {
        match self.scratch.children.pop() {
            Some(rowan::NodeOrToken::Node(node)) => node,
            _ => rowan::GreenNode::new(rowan::SyntaxKind(SyntaxKind::SOURCE_FILE.into()), []),
        }
    }
}

/// Walks `root.green()` iteratively with zero red-tree `SyntaxNode`/`SyntaxToken` allocations and
/// zero identifier `String` allocations, populating token-kind bits, filter-ident bits, doc/macro
/// presence flags, and optional string-literal byte ranges.
pub(crate) fn scan_green_tree_summary(
    root: &SyntaxNode,
    collect_string_ranges: bool,
    ident_lookup: &CompiledIdentTable,
) -> GreenTokenSummaryData {
    let mut out = GreenTokenSummaryData {
        ident_bits: [0u64; 8],
        token_kinds: [0u64; 8],
        node_kinds: [0u64; 8],
        has_macro_or_attr_tt: false,
        has_fenced_doc_comment: false,
        has_msrv_attr_ident: false,
        string_token_ranges: Vec::new(),
        fenced_doc_spans: Vec::new(),
    };

    let green = root.green();
    let root_kind = SyntaxKind::from(green.kind().0);
    let rk_idx = root_kind as usize;
    if rk_idx < 512 {
        out.node_kinds[rk_idx / 64] |= 1u64 << (rk_idx % 64);
    }
    let mut stack = Vec::with_capacity(64);
    stack.push((root_kind, green.children()));
    let mut offset: u32 = 0;

    while let Some((parent_kind, iter)) = stack.last_mut() {
        let Some(child) = iter.next() else {
            stack.pop();
            continue;
        };
        match child {
            rowan::NodeOrToken::Node(child_node) => {
                let kind = SyntaxKind::from(child_node.kind().0);
                let nk_idx = kind as usize;
                if nk_idx < 512 {
                    out.node_kinds[nk_idx / 64] |= 1u64 << (nk_idx % 64);
                }
                if kind == SyntaxKind::TOKEN_TREE
                    && (*parent_kind == SyntaxKind::MACRO_CALL || ast::Meta::can_cast(*parent_kind))
                {
                    out.has_macro_or_attr_tt = true;
                }
                stack.push((kind, child_node.children()));
            }
            rowan::NodeOrToken::Token(tok) => {
                let len: u32 = tok.text_len().into();
                let kind = SyntaxKind::from(tok.kind().0);
                let k_idx = kind as usize;
                if k_idx < 512 {
                    out.token_kinds[k_idx / 64] |= 1u64 << (k_idx % 64);
                }
                if kind == SyntaxKind::EQ2 {
                    let eq_idx = SyntaxKind::EQ as usize;
                    out.token_kinds[eq_idx / 64] |= 1u64 << (eq_idx % 64);
                }
                match kind {
                    k if is_ident_like(k) => {
                        ident_lookup.record_ident(
                            strip_raw_ident(tok.text()),
                            &mut out.ident_bits,
                            &mut out.has_msrv_attr_ident,
                        );
                    }
                    SyntaxKind::STRING | SyntaxKind::BYTE_STRING | SyntaxKind::C_STRING
                        if collect_string_ranges =>
                    {
                        out.string_token_ranges
                            .push(TextRange::new(offset.into(), (offset + len).into()));
                    }
                    SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
                        if !out.has_fenced_doc_comment && has_doc_fence_marker(tok.text()) =>
                    {
                        out.has_fenced_doc_comment = true;
                    }
                    _ => {}
                }
                offset += len;
            }
        }
    }

    out
}

/// Zero-allocation summary of a `METHOD_CALL_EXPR` green node for fast pre-filtering.
#[derive(Clone, Copy)]
pub(crate) struct MethodCallGreenInfo<'g> {
    pub(crate) name: &'g str,
    pub(crate) recv_peeled_kind: SyntaxKind,
    pub(crate) recv_method_name: Option<&'g str>,
    pub(crate) arg_count: u8,
    pub(crate) arg0_peeled_kind: Option<SyntaxKind>,
    pub(crate) arg0_closure_body_is_block: bool,
}

#[inline]
fn green_kind(n: &rowan::GreenNodeData) -> SyntaxKind {
    SyntaxKind::from(n.kind().0)
}

#[inline]
fn green_first_expr_child(node: &rowan::GreenNodeData) -> Option<&rowan::GreenNodeData> {
    for ch in node.children() {
        if let rowan::NodeOrToken::Node(n) = ch
            && ast::Expr::can_cast(green_kind(n))
        {
            return Some(n);
        }
    }
    None
}

#[inline]
fn peel_green_parens(mut node: &rowan::GreenNodeData) -> &rowan::GreenNodeData {
    while green_kind(node) == SyntaxKind::PAREN_EXPR {
        if let Some(inner) = green_first_expr_child(node) {
            node = inner;
        } else {
            break;
        }
    }
    node
}

#[inline]
fn peel_green_plain_parens(mut node: &rowan::GreenNodeData) -> &rowan::GreenNodeData {
    while green_kind(node) == SyntaxKind::PAREN_EXPR {
        let mut has_attr = false;
        let mut inner = None;
        for ch in node.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                let k = green_kind(n);
                if k == SyntaxKind::ATTR {
                    has_attr = true;
                    break;
                }
                if inner.is_none() && ast::Expr::can_cast(k) {
                    inner = Some(n);
                }
            }
        }
        if has_attr {
            break;
        }
        if let Some(next) = inner {
            node = next;
        } else {
            break;
        }
    }
    node
}

/// Exact zero-red-node mirror of `preds::is_let_condition` (iterative, never descends into
/// closures, blocks, or call arguments).
fn green_is_let_condition(node: &rowan::GreenNodeData) -> bool {
    let mut stack = [node; 16];
    let mut sp = 1usize;
    let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
    while sp > 0 {
        sp -= 1;
        let cur = if sp < stack.len() {
            stack[sp]
        } else {
            overflow.pop().expect("overflow node")
        };
        let n = peel_green_plain_parens(cur);
        match green_kind(n) {
            SyntaxKind::LET_EXPR => return true,
            SyntaxKind::BIN_EXPR => {
                let is_amp2 = n.children().any(|ch| {
                    matches!(
                        ch,
                        rowan::NodeOrToken::Token(t)
                            if SyntaxKind::from(t.kind().0) == SyntaxKind::AMP2
                    )
                });
                if is_amp2 {
                    for ch in n.children() {
                        if let rowan::NodeOrToken::Node(cn) = ch
                            && ast::Expr::can_cast(green_kind(cn))
                        {
                            if sp < stack.len() {
                                stack[sp] = cn;
                            } else {
                                overflow.push(cn);
                            }
                            sp += 1;
                        }
                    }
                } else if let Some(lhs) = green_first_expr_child(n) {
                    if sp < stack.len() {
                        stack[sp] = lhs;
                    } else {
                        overflow.push(lhs);
                    }
                    sp += 1;
                }
            }
            SyntaxKind::RANGE_EXPR => {
                if let Some(lhs) = green_first_expr_child(n) {
                    if sp < stack.len() {
                        stack[sp] = lhs;
                    } else {
                        overflow.push(lhs);
                    }
                    sp += 1;
                }
            }
            _ => {}
        }
    }
    false
}

fn green_block_single_tail_expr(block: &rowan::GreenNodeData) -> Option<&rowan::GreenNodeData> {
    let mut stmt_list: Option<&rowan::GreenNodeData> = None;
    for ch in block.children() {
        match ch {
            rowan::NodeOrToken::Token(t) => {
                if !is_noise_kind(SyntaxKind::from(t.kind().0)) {
                    return None;
                }
            }
            rowan::NodeOrToken::Node(n) => {
                let k = green_kind(n);
                if k == SyntaxKind::STMT_LIST && stmt_list.is_none() {
                    stmt_list = Some(n);
                } else if k != SyntaxKind::ATTR {
                    return None;
                }
            }
        }
    }
    let sl = stmt_list?;
    let mut single: Option<&rowan::GreenNodeData> = None;
    for ch in sl.children() {
        if let rowan::NodeOrToken::Node(n) = ch {
            let k = green_kind(n);
            if k == SyntaxKind::ATTR {
                return None;
            }
            if single.is_some() {
                return None;
            }
            single = Some(n);
        }
    }
    let only = single?;
    ast::Expr::can_cast(green_kind(only)).then_some(only)
}

#[inline]
fn peel_green_blocks_and_parens(mut node: &rowan::GreenNodeData) -> &rowan::GreenNodeData {
    loop {
        match green_kind(node) {
            SyntaxKind::PAREN_EXPR => {
                if let Some(inner) = green_first_expr_child(node) {
                    node = inner;
                    continue;
                }
            }
            SyntaxKind::BLOCK_EXPR => {
                if let Some(tail) = green_block_single_tail_expr(node) {
                    node = tail;
                    continue;
                }
            }
            _ => {}
        }
        return node;
    }
}

#[inline]
fn green_path_leaf_ident(path: &rowan::GreenNodeData) -> Option<&str> {
    let seg_raw = rowan::SyntaxKind(SyntaxKind::PATH_SEGMENT.into());
    let nr_raw = rowan::SyntaxKind(SyntaxKind::NAME_REF.into());
    let seg = path.children().rev().find_map(|ch| match ch {
        rowan::NodeOrToken::Node(n) if n.kind() == seg_raw => Some(n),
        _ => None,
    })?;
    let nr = seg.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Node(n) if n.kind() == nr_raw => Some(n),
        _ => None,
    })?;
    nr.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Token(t) if is_ident_like(SyntaxKind::from(t.kind().0)) => {
            Some(strip_raw_ident(t.text()))
        }
        _ => None,
    })
}

fn green_subtree_has_ident_in(node: &rowan::GreenNodeData, needles: &[&str]) -> bool {
    let mut stack = [node; 16];
    let mut sp = 1usize;
    let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
    while sp > 0 {
        sp -= 1;
        let cur = if sp < stack.len() {
            stack[sp]
        } else {
            overflow.pop().expect("overflow node")
        };
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => {
                    if sp < stack.len() {
                        stack[sp] = cn;
                    } else {
                        overflow.push(cn);
                    }
                    sp += 1;
                }
                rowan::NodeOrToken::Token(tok) if is_ident_like(SyntaxKind::from(tok.kind().0)) => {
                    let norm = strip_raw_ident(tok.text());
                    if needles.contains(&norm) {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

#[inline]
fn green_if_has_else(if_node: &rowan::GreenNodeData) -> bool {
    let else_raw = rowan::SyntaxKind(SyntaxKind::ELSE_KW.into());
    if_node
        .children()
        .any(|ch| matches!(ch, rowan::NodeOrToken::Token(t) if t.kind() == else_raw))
}

/// Read-only view of a `rowan::GreenNodeData` for zero-red-allocation pre-filtering during
/// `walk_green_matching`.
#[derive(Clone, Copy)]
pub(crate) struct GreenNodeView<'g>(&'g rowan::GreenNodeData);

impl<'g> GreenNodeView<'g> {
    #[inline]
    pub(crate) fn kind(&self) -> SyntaxKind {
        SyntaxKind::from(self.0.kind().0)
    }

    #[inline]
    pub(crate) fn has_child_kind(&self, target: SyntaxKind) -> bool {
        let raw = rowan::SyntaxKind(target.into());
        self.0.children().any(|ch| match ch {
            rowan::NodeOrToken::Node(n) => n.kind() == raw,
            rowan::NodeOrToken::Token(_) => false,
        })
    }

    /// For a `MACRO_CALL` green node, returns the normalized final segment identifier of its `PATH`
    /// (e.g. `"include"` for `std::include!(...)`) with zero red-node allocations.
    #[inline]
    pub(crate) fn macro_call_leaf_name(&self) -> Option<&'g str> {
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        let path = self.0.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
            _ => None,
        })?;
        green_path_leaf_ident(path)
    }

    /// For a `MACRO_CALL` green node, returns `true` iff its `TOKEN_TREE` contains `needle` as an
    /// identifier token (`strip_raw_ident`).
    #[inline]
    pub(crate) fn macro_call_tt_contains_ident(&self, needle: &str) -> bool {
        let tt_raw = rowan::SyntaxKind(SyntaxKind::TOKEN_TREE.into());
        let Some(tt) = self.0.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == tt_raw => Some(n),
            _ => None,
        }) else {
            return false;
        };
        green_subtree_has_ident_in(tt, &[needle])
    }

    /// For a `CALL_EXPR` green node whose peeled callee is a qualified `PATH_EXPR` (`qual::leaf`),
    /// returns the normalized final segment identifier `leaf` with zero red-node allocations.
    #[inline]
    pub(crate) fn call_expr_qualified_leaf_name(&self) -> Option<&'g str> {
        let callee = peel_green_parens(green_first_expr_child(self.0)?);
        if green_kind(callee) != SyntaxKind::PATH_EXPR {
            return None;
        }
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        let path = callee.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
            _ => None,
        })?;
        // Must have a qualifier (`PATH` child inside `PATH`).
        if !path
            .children()
            .any(|ch| matches!(ch, rowan::NodeOrToken::Node(n) if n.kind() == path_raw))
        {
            return None;
        }
        green_path_leaf_ident(path)
    }

    /// For a `METHOD_CALL_EXPR` green node, returns the normalized method name (`strip_raw_ident`)
    /// directly from its `NAME_REF -> IDENT` child with zero red-node allocations.
    #[inline]
    pub(crate) fn method_call_name(&self) -> Option<&'g str> {
        for child in self.0.children() {
            if let rowan::NodeOrToken::Node(n) = child
                && SyntaxKind::from(n.kind().0) == SyntaxKind::NAME_REF
            {
                for tok_el in n.children() {
                    if let rowan::NodeOrToken::Token(tok) = tok_el
                        && SyntaxKind::from(tok.kind().0) == SyntaxKind::IDENT
                    {
                        return Some(strip_raw_ident(tok.text()));
                    }
                }
                return None;
            }
        }
        None
    }

    /// Single-pass structural summary of a `METHOD_CALL_EXPR` green node for zero-allocation
    /// receiver/argument prefiltering.
    #[inline]
    pub(crate) fn method_call_green_info(&self) -> Option<MethodCallGreenInfo<'g>> {
        let mut recv: Option<&'g rowan::GreenNodeData> = None;
        let mut name: Option<&'g str> = None;
        let mut arg_list: Option<&'g rowan::GreenNodeData> = None;

        for ch in self.0.children() {
            let rowan::NodeOrToken::Node(n) = ch else {
                continue;
            };
            match green_kind(n) {
                SyntaxKind::NAME_REF => {
                    for tok_el in n.children() {
                        if let rowan::NodeOrToken::Token(tok) = tok_el
                            && SyntaxKind::from(tok.kind().0) == SyntaxKind::IDENT
                        {
                            name = Some(strip_raw_ident(tok.text()));
                            break;
                        }
                    }
                }
                SyntaxKind::ARG_LIST => arg_list = Some(n),
                k if recv.is_none() && ast::Expr::can_cast(k) => recv = Some(n),
                _ => {}
            }
        }

        let name = name?;
        let recv_peeled = peel_green_parens(recv?);
        let recv_peeled_kind = green_kind(recv_peeled);
        let recv_method_name = if recv_peeled_kind == SyntaxKind::METHOD_CALL_EXPR {
            GreenNodeView(recv_peeled).method_call_name()
        } else {
            None
        };

        let mut arg_count: u8 = 0;
        let mut arg0: Option<&'g rowan::GreenNodeData> = None;
        if let Some(al) = arg_list {
            for ch in al.children() {
                if let rowan::NodeOrToken::Node(n) = ch
                    && ast::Expr::can_cast(green_kind(n))
                {
                    if arg_count == 0 {
                        arg0 = Some(n);
                    }
                    arg_count = arg_count.saturating_add(1);
                }
            }
        }
        let arg0_peeled = arg0.map(peel_green_parens);
        let arg0_peeled_kind = arg0_peeled.map(green_kind);
        let arg0_closure_body_is_block = arg0_peeled.is_some_and(|a| {
            green_kind(a) == SyntaxKind::CLOSURE_EXPR
                && green_first_expr_child(a).is_some_and(|body| {
                    green_kind(peel_green_parens(body)) == SyntaxKind::BLOCK_EXPR
                })
        });

        Some(MethodCallGreenInfo {
            name,
            recv_peeled_kind,
            recv_method_name,
            arg_count,
            arg0_peeled_kind,
            arg0_closure_body_is_block,
        })
    }

    /// `LET_STMT` prefilter for `let-else`: requires direct `MATCH_EXPR` initializer, no `LET_ELSE`,
    /// and no explicit `: Type` annotation (`COLON` direct token).
    #[inline]
    pub(crate) fn let_stmt_is_match_without_else_or_ty(&self) -> bool {
        let mut has_match = false;
        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Token(t)
                    if SyntaxKind::from(t.kind().0) == SyntaxKind::COLON =>
                {
                    return false;
                }
                rowan::NodeOrToken::Node(n) => match green_kind(n) {
                    SyntaxKind::LET_ELSE => return false,
                    SyntaxKind::MATCH_EXPR => has_match = true,
                    _ => {}
                },
                _ => {}
            }
        }
        has_match
    }

    /// `CAST_EXPR` prefilter for `ptr-from-ref`: requires peeled expr to be `REF_EXPR` and target
    /// type to be `PTR_TYPE`.
    #[inline]
    pub(crate) fn cast_expr_is_ref_to_ptr(&self) -> bool {
        let mut saw_ref = false;
        let mut saw_ptr_ty = false;
        for ch in self.0.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                let k = green_kind(n);
                if !saw_ref && ast::Expr::can_cast(k) {
                    if green_kind(peel_green_parens(n)) != SyntaxKind::REF_EXPR {
                        return false;
                    }
                    saw_ref = true;
                } else if !saw_ptr_ty && ast::Type::can_cast(k) {
                    saw_ptr_ty = k == SyntaxKind::PTR_TYPE;
                    break;
                }
            }
        }
        saw_ref && saw_ptr_ty
    }

    /// `MATCH_ARM` prefilter for `if-let-guard`: unguarded arm whose peeled body is an `IF_EXPR`
    /// without `else` and whose condition contains a `LET_EXPR`.
    #[inline]
    pub(crate) fn match_arm_is_unguarded_if_let_no_else(&self) -> bool {
        let mut body: Option<&rowan::GreenNodeData> = None;
        for ch in self.0.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                let k = green_kind(n);
                if k == SyntaxKind::MATCH_GUARD {
                    return false;
                }
                if ast::Expr::can_cast(k) {
                    body = Some(n);
                }
            }
        }
        let Some(body) = body else { return false };
        let peeled = peel_green_blocks_and_parens(body);
        if green_kind(peeled) != SyntaxKind::IF_EXPR || green_if_has_else(peeled) {
            return false;
        }
        green_first_expr_child(peeled).is_some_and(green_is_let_condition)
    }

    /// `ATTR` prefilter bitmask:
    /// - bit 0 (`1`): exact `#[cfg(all())]` or `#[cfg(any())]` (`cfg-boolean-literals`)
    /// - bit 1 (`2`): outer `#[no_mangle|export_name|link_section|cfg_attr(...)]` (`unsafe-attributes`)
    #[inline]
    pub(crate) fn attr_green_mask(&self) -> u8 {
        // Iterative L->R green token scan mirroring `check_cfg_boolean_literals` & `check_unsafe_attributes`.
        #[derive(Clone, Copy)]
        enum AttrState {
            ExpectPound,
            ExpectLBrack,
            ExpectHead,
            Cfg(u8),
            CfgAttrWaitUnsafe,
            Done(u8),
            Reject,
        }

        let mut st = AttrState::ExpectPound;
        let mut inline_stack: [Option<rowan::Children<'_>>; 8] = [const { None }; 8];
        inline_stack[0] = Some(self.0.children());
        let mut sp = 1usize;
        let mut overflow: Vec<rowan::Children<'_>> = Vec::new();

        while sp > 0 && !matches!(st, AttrState::Reject | AttrState::Done(_)) {
            let next_el = if sp <= inline_stack.len() {
                inline_stack[sp - 1].as_mut().and_then(Iterator::next)
            } else {
                overflow.last_mut().and_then(Iterator::next)
            };
            let Some(ch) = next_el else {
                sp -= 1;
                if sp < inline_stack.len() {
                    inline_stack[sp] = None;
                } else {
                    overflow.pop();
                }
                continue;
            };
            match ch {
                rowan::NodeOrToken::Node(cn) => {
                    if sp < inline_stack.len() {
                        inline_stack[sp] = Some(cn.children());
                    } else {
                        overflow.push(cn.children());
                    }
                    sp += 1;
                }
                rowan::NodeOrToken::Token(t) => {
                    let k = SyntaxKind::from(t.kind().0);
                    if is_noise_kind(k) {
                        continue;
                    }
                    st = match st {
                        AttrState::ExpectPound => {
                            if k == SyntaxKind::POUND {
                                AttrState::ExpectLBrack
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::ExpectLBrack => {
                            // Reject inner attributes `#![...]`.
                            if k == SyntaxKind::L_BRACK {
                                AttrState::ExpectHead
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::ExpectHead => match t.text() {
                            "cfg" => AttrState::Cfg(0),
                            "no_mangle" | "export_name" | "link_section" => AttrState::Done(2),
                            "cfg_attr" => AttrState::CfgAttrWaitUnsafe,
                            _ => AttrState::Reject,
                        },
                        AttrState::Cfg(step) => {
                            let ok = match step {
                                0 => k == SyntaxKind::L_PAREN,
                                1 => matches!(t.text(), "all" | "any"),
                                2 => k == SyntaxKind::L_PAREN,
                                3 => k == SyntaxKind::R_PAREN,
                                4 => k == SyntaxKind::R_PAREN,
                                5 => k == SyntaxKind::R_BRACK,
                                _ => false,
                            };
                            if ok {
                                AttrState::Cfg(step + 1)
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::CfgAttrWaitUnsafe => {
                            if matches!(
                                strip_raw_ident(t.text()),
                                "no_mangle" | "export_name" | "link_section"
                            ) {
                                AttrState::Done(2)
                            } else {
                                AttrState::CfgAttrWaitUnsafe
                            }
                        }
                        other => other,
                    };
                }
            }
        }

        match st {
            AttrState::Cfg(6) => 1,
            AttrState::Done(m) => m,
            _ => 0,
        }
    }

    /// `BIN_EXPR` prefilter bitmask:
    /// - bit 0 (`1`): `bool-toggle` (`x = !...`)
    /// - bit 1 (`2`): `ptr-addr-eq` (`(... as ...) == (... as ...)`)
    /// - bit 2 (`4`): `uint-bit-width` (`PATH_EXPR - _.leading_zeros()`)
    /// - bit 3 (`8`): `strip-circumfix` (`_.starts_with(_) && _.ends_with(_)`)
    #[inline]
    pub(crate) fn bin_expr_green_mask(&self) -> u8 {
        let mut lhs: Option<&rowan::GreenNodeData> = None;
        let mut rhs: Option<&rowan::GreenNodeData> = None;
        let mut op: Option<SyntaxKind> = None;
        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Node(n) if ast::Expr::can_cast(green_kind(n)) => {
                    if lhs.is_none() {
                        lhs = Some(n);
                    } else if rhs.is_none() {
                        rhs = Some(n);
                    }
                }
                rowan::NodeOrToken::Token(t) if op.is_none() => {
                    let k = SyntaxKind::from(t.kind().0);
                    if !is_noise_kind(k) {
                        op = Some(k);
                    }
                }
                _ => {}
            }
        }
        let (Some(op), Some(lhs), Some(rhs)) = (op, lhs, rhs) else {
            return 0;
        };
        match op {
            SyntaxKind::EQ => {
                let r = peel_green_parens(rhs);
                if green_kind(r) == SyntaxKind::PREFIX_EXPR
                    && r.children().any(|c| {
                        matches!(c, rowan::NodeOrToken::Token(t) if SyntaxKind::from(t.kind().0) == SyntaxKind::BANG)
                    })
                {
                    1
                } else {
                    0
                }
            }
            SyntaxKind::EQ2 => {
                if green_kind(peel_green_parens(lhs)) == SyntaxKind::CAST_EXPR
                    && green_kind(peel_green_parens(rhs)) == SyntaxKind::CAST_EXPR
                {
                    2
                } else {
                    0
                }
            }
            SyntaxKind::MINUS => {
                let l = peel_green_parens(lhs);
                let r = peel_green_parens(rhs);
                if green_kind(l) == SyntaxKind::PATH_EXPR
                    && green_kind(r) == SyntaxKind::METHOD_CALL_EXPR
                    && GreenNodeView(r).method_call_name() == Some("leading_zeros")
                {
                    4
                } else {
                    0
                }
            }
            SyntaxKind::AMP2 => {
                let l = peel_green_parens(lhs);
                let r = peel_green_parens(rhs);
                let is_sw_ew = green_kind(l) == SyntaxKind::METHOD_CALL_EXPR
                    && green_kind(r) == SyntaxKind::METHOD_CALL_EXPR
                    && GreenNodeView(l).method_call_name() == Some("starts_with")
                    && GreenNodeView(r).method_call_name() == Some("ends_with");
                if is_sw_ew
                    || green_kind(l) == SyntaxKind::BIN_EXPR
                    || green_kind(r) == SyntaxKind::BIN_EXPR
                {
                    8
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    /// `STMT_LIST` prefilter bitmask:
    /// - bit 0 (`1`): `bool-ok-or` (last child is expr, second-to-last is un-elsed `IF_EXPR`)
    /// - bit 1 (`2`): `io-read-to-string` (`LET_STMT` immediately followed by `EXPR_STMT(TRY_EXPR)`)
    /// - bit 2 (`4`): `build-hasher-hash-one` (`>= 3` non-`ATTR` children including a `LET_STMT`)
    #[inline]
    pub(crate) fn stmt_list_green_mask(&self) -> u8 {
        let mut count = 0usize;
        let mut prev: Option<&rowan::GreenNodeData> = None;
        let mut last: Option<&rowan::GreenNodeData> = None;
        let mut has_let = false;
        let mut has_let_then_try = false;
        let mut prev_was_let = false;

        for ch in self.0.children() {
            let rowan::NodeOrToken::Node(n) = ch else {
                continue;
            };
            let k = green_kind(n);
            if k == SyntaxKind::ATTR {
                continue;
            }
            count += 1;
            if prev_was_let
                && k == SyntaxKind::EXPR_STMT
                && green_first_expr_child(n).is_some_and(|e| {
                    let ek = green_kind(e);
                    ek == SyntaxKind::TRY_EXPR
                        || (ek == SyntaxKind::METHOD_CALL_EXPR
                            && matches!(
                                GreenNodeView(e).method_call_name(),
                                Some("unwrap" | "expect")
                            ))
                })
            {
                has_let_then_try = true;
            }
            prev_was_let = k == SyntaxKind::LET_STMT;
            if prev_was_let {
                has_let = true;
            }
            prev = last;
            last = Some(n);
        }

        let mut mask = 0u8;
        if count >= 2
            && let (Some(p), Some(l)) = (prev, last)
            && ast::Expr::can_cast(green_kind(l))
        {
            let if_cand = if green_kind(p) == SyntaxKind::EXPR_STMT {
                green_first_expr_child(p)
            } else {
                Some(p)
            };
            if let Some(if_n) = if_cand
                && green_kind(if_n) == SyntaxKind::IF_EXPR
                && !green_if_has_else(if_n)
            {
                mask |= 1;
            }
        }
        if has_let_then_try {
            mask |= 2;
        }
        if count >= 3 && has_let {
            mask |= 4;
        }
        mask
    }

    /// `IF_EXPR` prefilter bitmask:
    /// - bit 0 (`1`): `let-chains` (no `else`, `then` block contains single nested `IF_EXPR` without `else`)
    /// - bit 1 (`2`): `bool-ok-or` (`else` is `BLOCK_EXPR`, condition is not `LET_EXPR`)
    /// - bit 2 (`4`): `trim-affix` (`else` is `BLOCK_EXPR`, peeled condition is `LET_EXPR`)
    /// - bit 3 (`8`): `vec-pop-if` / `vec-deque-pop-if` / `option-take-if` (`else` is `BLOCK_EXPR`, cond is `_.is_some_and(_)`)
    /// - bit 4 (`16`): `int-lowest-highest-one` (`else` is `BLOCK_EXPR`, cond is `==` / `!=` `BIN_EXPR`)
    #[inline]
    pub(crate) fn if_expr_green_mask(&self) -> u8 {
        let mut cond: Option<&rowan::GreenNodeData> = None;
        let mut then_blk: Option<&rowan::GreenNodeData> = None;
        let mut has_else_kw = false;
        let mut else_node: Option<&rowan::GreenNodeData> = None;

        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Token(t)
                    if SyntaxKind::from(t.kind().0) == SyntaxKind::ELSE_KW =>
                {
                    has_else_kw = true;
                }
                rowan::NodeOrToken::Node(n) if ast::Expr::can_cast(green_kind(n)) => {
                    if cond.is_none() {
                        cond = Some(n);
                    } else if then_blk.is_none() {
                        then_blk = Some(n);
                    } else if else_node.is_none() {
                        else_node = Some(n);
                    }
                }
                _ => {}
            }
        }
        let (Some(cond), Some(then_blk)) = (cond, then_blk) else {
            return 0;
        };

        if !has_else_kw {
            // Only `let-chains` accepts an `IF_EXPR` without `else`.
            let mut stmt_list: Option<&rowan::GreenNodeData> = None;
            for ch in then_blk.children() {
                match ch {
                    rowan::NodeOrToken::Token(t) if !SyntaxKind::from(t.kind().0).is_trivia() => {
                        return 0;
                    }
                    rowan::NodeOrToken::Node(n) => {
                        if green_kind(n) == SyntaxKind::STMT_LIST && stmt_list.is_none() {
                            stmt_list = Some(n);
                        } else {
                            return 0;
                        }
                    }
                    _ => {}
                }
            }
            let Some(sl) = stmt_list else { return 0 };
            let mut only: Option<&rowan::GreenNodeData> = None;
            for ch in sl.children() {
                if let rowan::NodeOrToken::Node(n) = ch {
                    if green_kind(n) == SyntaxKind::ATTR || only.is_some() {
                        return 0;
                    }
                    only = Some(n);
                }
            }
            let Some(only) = only else { return 0 };
            let inner = if green_kind(only) == SyntaxKind::EXPR_STMT {
                let Some(e) = green_first_expr_child(only) else {
                    return 0;
                };
                e
            } else {
                only
            };
            if green_kind(inner) == SyntaxKind::IF_EXPR && !green_if_has_else(inner) {
                return 1;
            }
            return 0;
        }

        // All remaining `IF_EXPR` rules require `else { ... }` (`BLOCK_EXPR`).
        if else_node.is_none_or(|e| green_kind(e) != SyntaxKind::BLOCK_EXPR) {
            return 0;
        }
        let peeled_cond = peel_green_parens(cond);
        let cond_kind = green_kind(peeled_cond);
        let mut mask = 0u8;
        if cond_kind == SyntaxKind::LET_EXPR {
            mask |= 4;
        } else {
            if !green_is_let_condition(cond) {
                mask |= 2;
            }
            if cond_kind == SyntaxKind::METHOD_CALL_EXPR
                && GreenNodeView(peeled_cond).method_call_name() == Some("is_some_and")
            {
                mask |= 8;
            } else if cond_kind == SyntaxKind::BIN_EXPR {
                let is_eq_or_neq = peeled_cond.children().any(|ch| {
                    matches!(
                        ch,
                        rowan::NodeOrToken::Token(t)
                            if matches!(
                                SyntaxKind::from(t.kind().0),
                                SyntaxKind::EQ2 | SyntaxKind::NEQ
                            )
                    )
                });
                if is_eq_or_neq {
                    mask |= 16;
                }
            }
        }
        mask
    }

    /// `BLOCK_EXPR` prefilter for `c-str-literals`: plain `unsafe { call(...) }` with single tail `CALL_EXPR`.
    #[inline]
    pub(crate) fn block_expr_is_plain_unsafe_single_call(&self) -> bool {
        let mut has_unsafe = false;
        let mut stmt_list: Option<&rowan::GreenNodeData> = None;
        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Token(t) => match SyntaxKind::from(t.kind().0) {
                    SyntaxKind::UNSAFE_KW => has_unsafe = true,
                    SyntaxKind::ASYNC_KW
                    | SyntaxKind::TRY_KW
                    | SyntaxKind::CONST_KW
                    | SyntaxKind::GEN_KW => return false,
                    _ => {}
                },
                rowan::NodeOrToken::Node(n) => match green_kind(n) {
                    SyntaxKind::LABEL => return false,
                    SyntaxKind::STMT_LIST => stmt_list = Some(n),
                    _ => {}
                },
            }
        }
        if !has_unsafe {
            return false;
        }
        let Some(sl) = stmt_list else { return false };
        let mut single: Option<&rowan::GreenNodeData> = None;
        for ch in sl.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                if green_kind(n) == SyntaxKind::ATTR || single.is_some() {
                    return false;
                }
                single = Some(n);
            }
        }
        single.is_some_and(|n| green_kind(peel_green_parens(n)) == SyntaxKind::CALL_EXPR)
    }

    /// `TRY_EXPR` prefilter for `nonzero-min-max` / `nonzero-const-block`: inner expr is `.ok_or(...)`.
    #[inline]
    pub(crate) fn try_expr_wraps_ok_or_method(&self) -> bool {
        green_first_expr_child(self.0).is_some_and(|inner| {
            let p = peel_green_parens(inner);
            green_kind(p) == SyntaxKind::METHOD_CALL_EXPR
                && GreenNodeView(p).method_call_name() == Some("ok_or")
        })
    }

    /// `PATH` prefilter for `core-ffi-c-types`: qualified path whose leaf segment starts with `"c_"`.
    #[inline]
    pub(crate) fn path_is_std_os_raw_c_type(&self) -> bool {
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        if !self
            .0
            .children()
            .any(|ch| matches!(ch, rowan::NodeOrToken::Node(n) if n.kind() == path_raw))
        {
            return false;
        }
        green_path_leaf_ident(self.0).is_some_and(|leaf| leaf.starts_with("c_"))
    }

    /// Returns `true` iff an `ATTR` green node contains any `META` descendant with a `TOKEN_TREE`
    /// child whose path name is not on `fragments.rs`'s non-extractable attribute skip list.
    pub(crate) fn attr_may_have_extractable_meta(&self) -> bool {
        let mut stack = [self.0; 16];
        let mut sp = 1usize;
        let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
        while sp > 0 {
            sp -= 1;
            let node = if sp < stack.len() {
                stack[sp]
            } else {
                overflow.pop().expect("overflow node")
            };
            let kind = SyntaxKind::from(node.kind().0);
            if ast::Meta::can_cast(kind) {
                let mut has_tt = false;
                let mut path_node: Option<&rowan::GreenNodeData> = None;
                for ch in node.children() {
                    if let rowan::NodeOrToken::Node(cn) = ch {
                        let ck = SyntaxKind::from(cn.kind().0);
                        if ck == SyntaxKind::TOKEN_TREE {
                            has_tt = true;
                        } else if ck == SyntaxKind::PATH && path_node.is_none() {
                            path_node = Some(cn);
                        }
                    }
                }
                if has_tt && !path_node.is_some_and(green_path_is_skipped_attr_name) {
                    return true;
                }
            }
            for ch in node.children() {
                if let rowan::NodeOrToken::Node(cn) = ch {
                    if sp < stack.len() {
                        stack[sp] = cn;
                    } else {
                        overflow.push(cn);
                    }
                    sp += 1;
                }
            }
        }
        false
    }

    /// For a `MACRO_CALL` green node rooted at `node_offset` in its tree source, extracts the
    /// inner byte range strictly between its `TOKEN_TREE` delimiters and writes the normalized
    /// non-trivia macro path (`strip_raw_ident`) into `path_buf` with zero red-node allocations.
    pub(crate) fn macro_call_tt_and_path(
        &self,
        node_offset: u32,
        path_buf: &mut String,
    ) -> Option<Range<usize>> {
        path_buf.clear();
        let mut cur_offset = node_offset;
        let mut tt_range: Option<Range<usize>> = None;
        let mut path_node: Option<&rowan::GreenNodeData> = None;

        for ch in self.0.children() {
            let len: u32 = ch.text_len().into();
            if let rowan::NodeOrToken::Node(n) = ch {
                match green_kind(n) {
                    SyntaxKind::PATH if path_node.is_none() => {
                        path_node = Some(n);
                    }
                    SyntaxKind::TOKEN_TREE if tt_range.is_none() => {
                        tt_range = green_token_tree_inner_range(n, cur_offset);
                    }
                    _ => {}
                }
            }
            cur_offset += len;
        }

        let inner_range = tt_range?;
        if let Some(p) = path_node {
            collect_green_path_name_into(p, path_buf);
        }
        Some(inner_range)
    }
}

fn green_token_tree_inner_range(tt: &rowan::GreenNodeData, tt_offset: u32) -> Option<Range<usize>> {
    let mut first_kind: Option<SyntaxKind> = None;
    let mut first_end: u32 = tt_offset;
    let mut last_kind: Option<SyntaxKind> = None;
    let mut last_start: u32 = tt_offset;

    // Walk first token (leftmost leaf) and last token (rightmost leaf) in O(depth).
    let mut cur = tt;
    let mut off = tt_offset;
    'first: loop {
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Token(t) => {
                    first_kind = Some(SyntaxKind::from(t.kind().0));
                    first_end = off + u32::from(t.text_len());
                    break 'first;
                }
                rowan::NodeOrToken::Node(n) => {
                    if u32::from(n.text_len()) > 0 {
                        cur = n;
                        continue 'first;
                    }
                }
            }
            off += u32::from(ch.text_len());
        }
        break;
    }

    let mut cur_r = tt;
    let mut end_off = tt_offset + u32::from(tt.text_len());
    'last: loop {
        for ch in cur_r.children().rev() {
            let len = u32::from(ch.text_len());
            match ch {
                rowan::NodeOrToken::Token(t) => {
                    last_kind = Some(SyntaxKind::from(t.kind().0));
                    last_start = end_off - len;
                    break 'last;
                }
                rowan::NodeOrToken::Node(n) => {
                    if len > 0 {
                        cur_r = n;
                        continue 'last;
                    }
                }
            }
            end_off -= len;
        }
        break;
    }

    let matching_delim = matches!(
        (first_kind?, last_kind?),
        (SyntaxKind::L_PAREN, SyntaxKind::R_PAREN)
            | (SyntaxKind::L_BRACK, SyntaxKind::R_BRACK)
            | (SyntaxKind::L_CURLY, SyntaxKind::R_CURLY)
    );
    if !matching_delim || first_end > last_start {
        return None;
    }
    Some((first_end as usize)..(last_start as usize))
}

fn collect_green_path_name_into(path: &rowan::GreenNodeData, out: &mut String) {
    let mut inline_stack: [Option<rowan::Children<'_>>; 8] = [const { None }; 8];
    inline_stack[0] = Some(path.children());
    let mut sp = 1usize;
    let mut overflow: Vec<rowan::Children<'_>> = Vec::new();
    while sp > 0 {
        let next_el = if sp <= inline_stack.len() {
            inline_stack[sp - 1].as_mut().and_then(Iterator::next)
        } else {
            overflow.last_mut().and_then(Iterator::next)
        };
        let Some(ch) = next_el else {
            sp -= 1;
            if sp < inline_stack.len() {
                inline_stack[sp] = None;
            } else {
                overflow.pop();
            }
            continue;
        };
        match ch {
            rowan::NodeOrToken::Node(cn) => {
                if sp < inline_stack.len() {
                    inline_stack[sp] = Some(cn.children());
                } else {
                    overflow.push(cn.children());
                }
                sp += 1;
            }
            rowan::NodeOrToken::Token(tok) => {
                if !SyntaxKind::from(tok.kind().0).is_trivia() {
                    out.push_str(strip_raw_ident(tok.text()));
                }
            }
        }
    }
}

/// Zero-red-node check whether `pat` binds `ident` as an `IDENT_PAT` anywhere within it.
pub(crate) fn pat_green_introduces_ident(pat: &SyntaxNode, ident: &str) -> bool {
    let ident_pat_raw = rowan::SyntaxKind(SyntaxKind::IDENT_PAT.into());
    let name_raw = rowan::SyntaxKind(SyntaxKind::NAME.into());
    let ident_raw = rowan::SyntaxKind(SyntaxKind::IDENT.into());
    let mut stack = [pat.green(); 16];
    let mut sp = 1usize;
    let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
    while sp > 0 {
        sp -= 1;
        let cur = if sp < stack.len() {
            stack[sp]
        } else {
            overflow.pop().expect("overflow node")
        };
        if cur.kind() == ident_pat_raw {
            for ch in cur.children() {
                if let rowan::NodeOrToken::Node(nm) = ch
                    && nm.kind() == name_raw
                {
                    for tok_el in nm.children() {
                        if let rowan::NodeOrToken::Token(t) = tok_el
                            && t.kind() == ident_raw
                            && strip_raw_ident(t.text()) == ident
                        {
                            return true;
                        }
                    }
                }
            }
        }
        for ch in cur.children() {
            if let rowan::NodeOrToken::Node(cn) = ch {
                if sp < stack.len() {
                    stack[sp] = cn;
                } else {
                    overflow.push(cn);
                }
                sp += 1;
            }
        }
    }
    false
}

/// Extracts the normalized outer qualified call leaf name (`qual::leaf(...)`) directly from green children.
#[inline]
pub(crate) fn call_expr_qualified_leaf_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).call_expr_qualified_leaf_name()
}

/// Extracts the normalized outer macro leaf name (`path::mac!(...)`) directly from green children.
#[inline]
pub(crate) fn macro_call_leaf_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).macro_call_leaf_name()
}

fn green_path_is_skipped_attr_name(path: &rowan::GreenNodeData) -> bool {
    let mut single_tok: Option<&str> = None;
    let mut stack = [path; 8];
    let mut sp = 1usize;
    while sp > 0 {
        sp -= 1;
        let cur = stack[sp];
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => {
                    if sp < stack.len() {
                        stack[sp] = cn;
                        sp += 1;
                    } else {
                        return false;
                    }
                }
                rowan::NodeOrToken::Token(tok) => {
                    let k = SyntaxKind::from(tok.kind().0);
                    if k.is_trivia() {
                        continue;
                    }
                    if single_tok.is_some() {
                        return false;
                    }
                    single_tok = Some(strip_raw_ident(tok.text()));
                }
            }
        }
    }
    matches!(
        single_tok,
        Some("doc" | "cfg" | "derive" | "repr" | "allow" | "warn" | "deny" | "forbid" | "expect")
    )
}

/// Extracts the normalized outer method name (`strip_raw_ident`) of a `METHOD_CALL_EXPR`
/// directly from its immutable green children with zero red-node allocations.
#[inline]
pub(crate) fn method_call_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).method_call_name()
}

/// Control decision returned by `walk_green_matching`'s zero-allocation green predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GreenDecision {
    Descend,
    Skip,
    MatchAndDescend,
    MatchAndSkip,
}

#[inline]
fn materialize_green_child(
    parent_red: &SyntaxNode,
    child_green: &rowan::GreenNodeData,
    child_idx: usize,
    child_offset: u32,
) -> SyntaxNode {
    let child_len = child_green.text_len();
    if child_len > 0.into()
        && let Some(rowan::NodeOrToken::Node(n)) =
            parent_red.child_or_token_at_range(TextRange::at(child_offset.into(), child_len))
        && n.index() == child_idx
    {
        return n;
    }
    parent_red
        .children_with_tokens()
        .nth(child_idx)
        .and_then(|el| el.into_node())
        .expect("green child index must refer to a SyntaxNode")
}

#[inline]
fn green_may_have_child_node(node: &rowan::GreenNodeData) -> bool {
    let mut iter = node.children();
    if iter.len() <= 2 {
        iter.any(|el| matches!(el, rowan::NodeOrToken::Node(_)))
    } else {
        true
    }
}

/// Walks `root`'s immutable green tree in exact preorder with zero red-tree allocations on
/// non-matching nodes, lazily materializing red `SyntaxNode`s ONLY along active paths to matched
/// nodes via O(log N) binary-search `child_or_token_at_range`.
/// Returns the number of subtrees skipped because their 1-based depth exceeded `max_depth`.
pub(crate) fn walk_green_matching(
    root: &SyntaxNode,
    max_depth: usize,
    mut decide: impl FnMut(GreenNodeView<'_>) -> GreenDecision,
    mut on_match: impl FnMut(SyntaxNode),
) -> usize {
    struct WalkFrame<'g> {
        green: &'g rowan::GreenNodeData,
        child_idx_in_parent: usize,
        offset: u32,
        children: rowan::Children<'g>,
        next_child_idx: usize,
        next_child_offset: u32,
        red: Option<SyntaxNode>,
    }

    fn materialize_top(stack: &mut [WalkFrame<'_>]) -> SyntaxNode {
        let mut ready = stack.len() - 1;
        while stack[ready].red.is_none() {
            ready -= 1;
        }
        for k in (ready + 1)..stack.len() {
            let parent_red = stack[k - 1]
                .red
                .as_ref()
                .expect("ancestor red node materialized");
            let child_red = materialize_green_child(
                parent_red,
                stack[k].green,
                stack[k].child_idx_in_parent,
                stack[k].offset,
            );
            stack[k].red = Some(child_red);
        }
        stack
            .last()
            .and_then(|f| f.red.as_ref())
            .expect("top red node materialized")
            .clone()
    }

    if 1 > max_depth {
        return 1;
    }
    let root_green = root.green();
    let root_offset: u32 = root.text_range().start().into();
    match decide(GreenNodeView(root_green)) {
        GreenDecision::Skip => return 0,
        GreenDecision::MatchAndSkip => {
            on_match(root.clone());
            return 0;
        }
        GreenDecision::MatchAndDescend => {
            on_match(root.clone());
        }
        GreenDecision::Descend => {}
    }

    let mut skipped_deep = 0usize;
    let mut stack: Vec<WalkFrame<'_>> = Vec::with_capacity(64);
    stack.push(WalkFrame {
        green: root_green,
        child_idx_in_parent: 0,
        offset: root_offset,
        children: root_green.children(),
        next_child_idx: 0,
        next_child_offset: root_offset,
        red: Some(root.clone()),
    });

    while let Some(top) = stack.last_mut() {
        let Some(child) = top.children.next() else {
            stack.pop();
            continue;
        };
        let child_idx = top.next_child_idx;
        let child_offset = top.next_child_offset;
        top.next_child_idx += 1;
        let child_len: u32 = child.text_len().into();
        top.next_child_offset = child_offset + child_len;

        let rowan::NodeOrToken::Node(child_green) = child else {
            continue;
        };

        let child_depth = stack.len() + 1;
        if child_depth > max_depth {
            skipped_deep += 1;
            continue;
        }

        match decide(GreenNodeView(child_green)) {
            GreenDecision::Skip => {}
            GreenDecision::Descend => {
                if green_may_have_child_node(child_green) {
                    stack.push(WalkFrame {
                        green: child_green,
                        child_idx_in_parent: child_idx,
                        offset: child_offset,
                        children: child_green.children(),
                        next_child_idx: 0,
                        next_child_offset: child_offset,
                        red: None,
                    });
                }
            }
            GreenDecision::MatchAndSkip => {
                let parent_red = materialize_top(&mut stack);
                let child_red =
                    materialize_green_child(&parent_red, child_green, child_idx, child_offset);
                on_match(child_red);
            }
            GreenDecision::MatchAndDescend => {
                if green_may_have_child_node(child_green) {
                    stack.push(WalkFrame {
                        green: child_green,
                        child_idx_in_parent: child_idx,
                        offset: child_offset,
                        children: child_green.children(),
                        next_child_idx: 0,
                        next_child_offset: child_offset,
                        red: None,
                    });
                    let node = materialize_top(&mut stack);
                    on_match(node);
                } else {
                    let parent_red = materialize_top(&mut stack);
                    let child_red =
                        materialize_green_child(&parent_red, child_green, child_idx, child_offset);
                    on_match(child_red);
                }
            }
        }
    }

    skipped_deep
}

/// Variant of `walk_green_matching` that passes a lazy `materialize` closure to `on_match`,
/// avoiding red-tree ancestor materialization (`child_or_token_at_range`) when the caller inspects
/// the matched green node and decides not to emit anything.
pub(crate) fn walk_green_matching_lazy(
    root: &SyntaxNode,
    max_depth: usize,
    mut decide: impl FnMut(GreenNodeView<'_>) -> GreenDecision,
    mut on_match: impl FnMut(GreenNodeView<'_>, u32, &mut dyn FnMut() -> SyntaxNode),
) -> usize {
    struct WalkFrame<'g> {
        green: &'g rowan::GreenNodeData,
        child_idx_in_parent: usize,
        offset: u32,
        children: rowan::Children<'g>,
        next_child_idx: usize,
        next_child_offset: u32,
        red: Option<SyntaxNode>,
    }

    fn materialize_top(stack: &mut [WalkFrame<'_>]) -> SyntaxNode {
        let mut ready = stack.len() - 1;
        while stack[ready].red.is_none() {
            ready -= 1;
        }
        for k in (ready + 1)..stack.len() {
            let parent_red = stack[k - 1]
                .red
                .as_ref()
                .expect("ancestor red node materialized");
            let child_red = materialize_green_child(
                parent_red,
                stack[k].green,
                stack[k].child_idx_in_parent,
                stack[k].offset,
            );
            stack[k].red = Some(child_red);
        }
        stack
            .last()
            .and_then(|f| f.red.as_ref())
            .expect("top red node materialized")
            .clone()
    }

    if 1 > max_depth {
        return 1;
    }
    let root_green = root.green();
    let root_offset: u32 = root.text_range().start().into();
    match decide(GreenNodeView(root_green)) {
        GreenDecision::Skip => return 0,
        GreenDecision::MatchAndSkip => {
            let mut mat = || root.clone();
            on_match(GreenNodeView(root_green), root_offset, &mut mat);
            return 0;
        }
        GreenDecision::MatchAndDescend => {
            let mut mat = || root.clone();
            on_match(GreenNodeView(root_green), root_offset, &mut mat);
        }
        GreenDecision::Descend => {}
    }

    let mut skipped_deep = 0usize;
    let mut stack: Vec<WalkFrame<'_>> = Vec::with_capacity(64);
    stack.push(WalkFrame {
        green: root_green,
        child_idx_in_parent: 0,
        offset: root_offset,
        children: root_green.children(),
        next_child_idx: 0,
        next_child_offset: root_offset,
        red: Some(root.clone()),
    });

    while let Some(top) = stack.last_mut() {
        let Some(child) = top.children.next() else {
            stack.pop();
            continue;
        };
        let child_idx = top.next_child_idx;
        let child_offset = top.next_child_offset;
        top.next_child_idx += 1;
        let child_len: u32 = child.text_len().into();
        top.next_child_offset = child_offset + child_len;

        let rowan::NodeOrToken::Node(child_green) = child else {
            continue;
        };

        let child_depth = stack.len() + 1;
        if child_depth > max_depth {
            skipped_deep += 1;
            continue;
        }

        match decide(GreenNodeView(child_green)) {
            GreenDecision::Skip => {}
            GreenDecision::Descend => {
                if green_may_have_child_node(child_green) {
                    stack.push(WalkFrame {
                        green: child_green,
                        child_idx_in_parent: child_idx,
                        offset: child_offset,
                        children: child_green.children(),
                        next_child_idx: 0,
                        next_child_offset: child_offset,
                        red: None,
                    });
                }
            }
            GreenDecision::MatchAndSkip => {
                let mut cached_red: Option<SyntaxNode> = None;
                let mut mat = || {
                    if let Some(ref existing) = cached_red {
                        return existing.clone();
                    }
                    let parent_red = materialize_top(&mut stack);
                    let node =
                        materialize_green_child(&parent_red, child_green, child_idx, child_offset);
                    cached_red = Some(node.clone());
                    node
                };
                on_match(GreenNodeView(child_green), child_offset, &mut mat);
            }
            GreenDecision::MatchAndDescend => {
                if green_may_have_child_node(child_green) {
                    stack.push(WalkFrame {
                        green: child_green,
                        child_idx_in_parent: child_idx,
                        offset: child_offset,
                        children: child_green.children(),
                        next_child_idx: 0,
                        next_child_offset: child_offset,
                        red: None,
                    });
                    let mut mat = || materialize_top(&mut stack);
                    on_match(GreenNodeView(child_green), child_offset, &mut mat);
                } else {
                    let mut cached_red: Option<SyntaxNode> = None;
                    let mut mat = || {
                        if let Some(ref existing) = cached_red {
                            return existing.clone();
                        }
                        let parent_red = materialize_top(&mut stack);
                        let node = materialize_green_child(
                            &parent_red,
                            child_green,
                            child_idx,
                            child_offset,
                        );
                        cached_red = Some(node.clone());
                        node
                    };
                    on_match(GreenNodeView(child_green), child_offset, &mut mat);
                }
            }
        }
    }

    skipped_deep
}

/// Zero-red-node green-tree collector for adjacent doc comment groups that contain at least one
/// fenced code block marker (` ``` ` or `~~~`).
///
/// When `fenced_spans` is non-empty (sorted, non-overlapping `(start, end)` byte spans of fenced
/// doc-comment groups from `parse_source_file_lazy`), skips all green subtrees outside those spans
/// and stops immediately once past the last span. Materializes `host_node` lazily only when
/// `on_group` invokes its `materialize_host` callback.
pub(crate) fn for_each_fenced_doc_group_green_in_spans<'a>(
    file_root: &'a SyntaxNode,
    fenced_spans: &[(u32, u32)],
    mut on_group: impl FnMut(&mut dyn FnMut() -> SyntaxNode, &[(usize, &'a str)]),
) {
    struct DocFrame<'g> {
        green: &'g rowan::GreenNodeData,
        child_idx: usize,
        offset: u32,
        children: rowan::Children<'g>,
        next_child_idx: usize,
        next_child_offset: u32,
    }

    let root_green = file_root.green();
    let root_offset: u32 = file_root.text_range().start().into();
    let mut stack: Vec<DocFrame<'_>> = Vec::with_capacity(64);
    stack.push(DocFrame {
        green: root_green,
        child_idx: 0,
        offset: root_offset,
        children: root_green.children(),
        next_child_idx: 0,
        next_child_offset: root_offset,
    });

    let mut current_tokens: Vec<(usize, &'a str)> = Vec::new();
    let mut current_kind: Option<SyntaxKind> = None;
    let mut has_fence = false;
    let mut owner_path: Vec<(usize, u32, &'a rowan::GreenNodeData)> = Vec::new();
    let use_spans = !fenced_spans.is_empty();
    let mut span_idx = 0usize;

    let mut flush = |tokens: &mut Vec<(usize, &'a str)>,
                     kind: &mut Option<SyntaxKind>,
                     fence: &mut bool,
                     path: &mut Vec<(usize, u32, &'a rowan::GreenNodeData)>| {
        if !tokens.is_empty() && *fence {
            let mut cached_host: Option<SyntaxNode> = None;
            let mut materialize_host = || {
                if let Some(ref existing) = cached_host {
                    return existing.clone();
                }
                let mut host = file_root.clone();
                for &(c_idx, c_off, c_green) in path.iter() {
                    host = materialize_green_child(&host, c_green, c_idx, c_off);
                }
                cached_host = Some(host.clone());
                host
            };
            on_group(&mut materialize_host, tokens.as_slice());
        }
        tokens.clear();
        *kind = None;
        *fence = false;
        path.clear();
    };

    while let Some(top) = stack.last_mut() {
        let Some(child) = top.children.next() else {
            stack.pop();
            continue;
        };
        let child_idx = top.next_child_idx;
        let child_offset = top.next_child_offset;
        top.next_child_idx += 1;
        let child_len: u32 = child.text_len().into();
        let child_end = child_offset + child_len;
        top.next_child_offset = child_end;

        if use_spans {
            while span_idx < fenced_spans.len() && fenced_spans[span_idx].1 <= child_offset {
                if !current_tokens.is_empty() {
                    flush(
                        &mut current_tokens,
                        &mut current_kind,
                        &mut has_fence,
                        &mut owner_path,
                    );
                }
                span_idx += 1;
            }
            if span_idx >= fenced_spans.len() {
                break;
            }
        }

        match child {
            rowan::NodeOrToken::Node(child_green) => {
                if use_spans && child_len > 0 && child_end <= fenced_spans[span_idx].0 {
                    if !current_tokens.is_empty() {
                        flush(
                            &mut current_tokens,
                            &mut current_kind,
                            &mut has_fence,
                            &mut owner_path,
                        );
                    }
                    continue;
                }
                stack.push(DocFrame {
                    green: child_green,
                    child_idx,
                    offset: child_offset,
                    children: child_green.children(),
                    next_child_idx: 0,
                    next_child_offset: child_offset,
                });
            }
            rowan::NodeOrToken::Token(tok) => {
                if use_spans && child_end <= fenced_spans[span_idx].0 {
                    if !current_tokens.is_empty() {
                        flush(
                            &mut current_tokens,
                            &mut current_kind,
                            &mut has_fence,
                            &mut owner_path,
                        );
                    }
                    continue;
                }
                let tk = SyntaxKind::from(tok.kind().0);
                match tk {
                    SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT => {
                        if current_kind.is_some_and(|prev| prev != tk) {
                            flush(
                                &mut current_tokens,
                                &mut current_kind,
                                &mut has_fence,
                                &mut owner_path,
                            );
                        }
                        if current_tokens.is_empty() {
                            current_kind = Some(tk);
                            let mut owner_depth = 0usize;
                            for (idx, frame) in stack.iter().enumerate().rev() {
                                if SyntaxKind::from(frame.green.kind().0) != SyntaxKind::DOC_COMMENT
                                {
                                    owner_depth = idx;
                                    break;
                                }
                            }
                            owner_path.clear();
                            for frame in &stack[1..=owner_depth] {
                                owner_path.push((frame.child_idx, frame.offset, frame.green));
                            }
                        }
                        let text = tok.text();
                        if !has_fence && has_doc_fence_marker(text) {
                            has_fence = true;
                        }
                        current_tokens.push((child_offset as usize, text));
                    }
                    SyntaxKind::WHITESPACE => {
                        if !current_tokens.is_empty() {
                            let mut nl = 0usize;
                            for &b in tok.text().as_bytes() {
                                if b == b'\n' {
                                    nl += 1;
                                    if nl >= 2 {
                                        flush(
                                            &mut current_tokens,
                                            &mut current_kind,
                                            &mut has_fence,
                                            &mut owner_path,
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        if !current_tokens.is_empty() {
                            flush(
                                &mut current_tokens,
                                &mut current_kind,
                                &mut has_fence,
                                &mut owner_path,
                            );
                        }
                    }
                }
            }
        }
    }
    flush(
        &mut current_tokens,
        &mut current_kind,
        &mut has_fence,
        &mut owner_path,
    );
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

/// Reusable scratch stacks for fragment green-tree construction within a file or macro.
/// Eliminates both per-fragment Vec allocations and `rowan::NodeCache`'s recursive `node_hash`.
pub(crate) struct FragmentNodeCache {
    parents: Vec<(rowan::SyntaxKind, usize)>,
    children: Vec<RowanGreenElement>,
}

impl FragmentNodeCache {
    pub(crate) fn new() -> Self {
        Self {
            parents: Vec::with_capacity(32),
            children: Vec::with_capacity(128),
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.parents.clear();
        self.children.clear();
    }

    #[inline]
    fn start_node(&mut self, kind: SyntaxKind) {
        let len = self.children.len();
        self.parents.push((rowan::SyntaxKind(kind.into()), len));
    }

    #[inline]
    fn token(&mut self, caches: &ThreadTokenCaches, kind: SyntaxKind, text: &str) {
        let tok = caches
            .lookup(kind, text)
            .unwrap_or_else(|| rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text));
        self.children.push(rowan::NodeOrToken::Token(tok));
    }

    #[inline]
    fn finish_node(&mut self) -> bool {
        let Some((kind, first_child)) = self.parents.pop() else {
            return false;
        };
        let node = rowan::GreenNode::new(kind, self.children.drain(first_child..));
        self.children.push(rowan::NodeOrToken::Node(node));
        true
    }

    #[inline]
    fn finish(&mut self) -> Option<rowan::GreenNode> {
        if !self.parents.is_empty() || self.children.len() != 1 {
            self.clear();
            return None;
        }
        match self.children.pop() {
            Some(rowan::NodeOrToken::Node(node)) => Some(node),
            _ => None,
        }
    }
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

/// Unwraps outer `PAREN_EXPR` wrappers that carry no attributes or comments.
pub(crate) fn strip_plain_parens(node: &SyntaxNode) -> SyntaxNode {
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
pub(crate) struct ParsedIntLiteral {
    pub signed: Option<i128>,
    pub unsigned: Option<u128>,
    pub is_negative: bool,
    pub radix_prefix: &'static str,
    pub suffix: Option<String>,
}

/// Extracts a typed integer literal from `LITERAL(INT_NUMBER)` or `PREFIX_EXPR(MINUS, LITERAL(INT_NUMBER))`
/// via `ra_ap_syntax::ast::IntNumber`.
pub(crate) fn parse_int_literal_node(node: &SyntaxNode) -> Option<ParsedIntLiteral> {
    let stripped = strip_plain_parens(node);
    let (is_neg, lit_node) = if stripped.kind() == SyntaxKind::PREFIX_EXPR {
        let has_minus = stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MINUS);
        if !has_minus {
            return None;
        }
        let inner = stripped.last_child()?;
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
pub(crate) fn is_float_literal_node(node: &SyntaxNode) -> bool {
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
pub(crate) fn parse_string_token_value(tok: &SyntaxToken) -> Option<String> {
    let str_tok = ast::String::cast(tok.clone())?;
    str_tok.value().ok().map(|cow| cow.into_owned())
}

/// Extracts the unescaped UTF-8 string value of an `ast::String` literal node.
pub(crate) fn parse_string_literal_value(node: &SyntaxNode) -> Option<String> {
    let stripped = strip_plain_parens(node);
    if stripped.kind() != SyntaxKind::LITERAL {
        return None;
    }
    let tok = stripped.first_token()?;
    parse_string_token_value(&tok)
}

/// Decodes a string, char, byte-string, or byte literal into its exact UTF-8 / raw byte sequence.
pub(crate) fn literal_pattern_bytes(node: &SyntaxNode) -> Option<Vec<u8>> {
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

/// Checks if `node` is any Rust literal (`int`, `float`, `string`, `byte_string`, `c_string`, `char`, `byte`, `bool`).
pub(crate) fn is_any_literal_node(node: &SyntaxNode) -> bool {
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
    /// Matched node sits directly beneath `&expr` or `&mut expr` (`REF_EXPR`), risking loss of rvalue static promotion.
    pub under_ref_expr: bool,
}

/// Iterates over all non-whitespace, non-comment tokens in `node`.
pub(crate) fn non_noise_tokens(node: &SyntaxNode) -> impl Iterator<Item = SyntaxToken> + use<> {
    node.descendants_with_tokens()
        .filter_map(|e| e.into_token())
        .filter(|t| !is_noise_kind(t.kind()))
}

/// Plain single-expression block `{ expr }` with no attributes, comments, labels, or
/// `unsafe`/`async`/`const`/`try`/`gen` modifiers.
pub(crate) fn plain_single_tail_expr(block: &SyntaxNode) -> Option<SyntaxNode> {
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
pub(crate) fn is_directly_under_ref_expr(node: &SyntaxNode) -> bool {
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
pub(crate) fn scan_skeleton_flags(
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
            NodeOrToken::Node(ref n) if !is_root && n.kind() == SyntaxKind::ATTR => {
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
pub(crate) mod ast_utils {
    use super::{
        AstNode, LexedBuffer, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, SyntaxToken,
        TextRange, ast, is_noise_kind, non_noise_tokens, strip_plain_parens, strip_raw_ident,
    };
    use ast::HasName;

    /// Computes `node.text_range()` excluding leading outer attributes, doc comments, and trivia.
    pub(crate) fn non_attr_range(node: &SyntaxNode) -> TextRange {
        let mut cur = node.clone();
        let end = node.text_range().end();
        let start = loop {
            let mut next_node = None;
            let mut found_start = None;
            for el in cur.children_with_tokens() {
                match el {
                    NodeOrToken::Node(ref n)
                        if matches!(n.kind(), SyntaxKind::ATTR | SyntaxKind::DOC_COMMENT) =>
                    {
                        continue;
                    }
                    NodeOrToken::Token(ref t) if is_noise_kind(t.kind()) => continue,
                    NodeOrToken::Node(n) => {
                        next_node = Some(n);
                        break;
                    }
                    NodeOrToken::Token(t) => {
                        found_start = Some(t.text_range().start());
                        break;
                    }
                }
            }
            if let Some(s) = found_start {
                break s;
            }
            match next_node {
                Some(n) => cur = n,
                None => break node.text_range().start(),
            }
        };
        TextRange::new(start.min(end), end)
    }

    /// Clips `child.text_range()` to start no earlier than `outer_span.start()` so leading outer
    /// attributes attached by `ra_ap_parser` to a leftmost operand (and already excluded from
    /// `outer_span = non_attr_range(outer)`) are not duplicated into replacements. Interior
    /// attributes whose ranges start inside `outer_span` remain untouched.
    #[inline]
    pub(crate) fn range_within_outer(outer_span: TextRange, child: &SyntaxNode) -> TextRange {
        let r = child.text_range();
        if r.start() < outer_span.start() {
            TextRange::new(outer_span.start().min(r.end()), r.end())
        } else {
            r
        }
    }

    /// Unwraps outer `PAREN_EXPR` wrappers that carry no attributes or comments.
    #[inline]
    pub(crate) fn peel_parens(node: &SyntaxNode) -> SyntaxNode {
        strip_plain_parens(node)
    }

    /// Unwraps plain `(expr)` and modifier-free, attr-free, single-tail `{ expr }` blocks.
    /// Comments inside the block are still tracked by `scan_skeleton_flags` to cap `Applicability`.
    pub(crate) fn peel_blocks_and_parens(node: &SyntaxNode) -> SyntaxNode {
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
    pub(crate) fn path_eq_segments(node: &SyntaxNode, expected: &[&str]) -> bool {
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
    pub(crate) fn match_call(node: &SyntaxNode) -> Option<(SyntaxNode, Vec<SyntaxNode>)> {
        use ra_ap_syntax::ast::HasArgList;
        let stripped = strip_plain_parens(node);
        let call = ast::CallExpr::cast(stripped)?;
        let callee = call.expr()?.syntax().clone();
        let args = call
            .arg_list()?
            .args()
            .map(|a| a.syntax().clone())
            .collect();
        Some((callee, args))
    }

    /// Extracts `(receiver_expr, method_ident_token, args)` from a `METHOD_CALL_EXPR` node.
    pub(crate) fn match_method_call(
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

    /// Fast zero-allocation pre-check variant of `match_method_call`: checks the normalized method
    /// name against `allowed` BEFORE inspecting the receiver or allocating the argument `Vec`.
    pub(crate) fn match_method_call_if_name(
        node: &SyntaxNode,
        allowed: &[&str],
    ) -> Option<(SyntaxNode, SyntaxToken, Vec<SyntaxNode>)> {
        use ra_ap_syntax::ast::HasArgList;
        let stripped = strip_plain_parens(node);
        let mc = ast::MethodCallExpr::cast(stripped)?;
        let name_tok = mc.name_ref()?.ident_token()?;
        if !allowed.contains(&strip_raw_ident(name_tok.text())) {
            return None;
        }
        let recv = mc.receiver()?.syntax().clone();
        let args = mc.arg_list()?.args().map(|a| a.syntax().clone()).collect();
        Some((recv, name_tok, args))
    }

    /// Extracts `(pat, body_expr)` pairs for every arm of a `MATCH_EXPR`, returning `None` if any
    /// arm carries an outer attribute (`#[cfg]`) or a `MATCH_GUARD` (`if cond`).
    pub(crate) fn unguarded_match_arms(
        match_expr: &SyntaxNode,
    ) -> Option<Vec<(SyntaxNode, SyntaxNode)>> {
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
    /// treating nested `CLOSURE_EXPR`, `FN`, and `async`/`try`/`const`/`gen` `BLOCK_EXPR`s as boundaries.
    pub(crate) fn expr_diverges(expr: &SyntaxNode) -> bool {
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
    pub(crate) fn same_tokens(a: &SyntaxNode, b: &SyntaxNode) -> bool {
        same_tokens_in_range(a, a.text_range(), b)
    }

    /// Like `same_tokens`, but restricts tokens considered from `a` to those starting at or after
    /// `a_range.start()` (useful when `ra_ap_parser` attached an outer `BIN_EXPR` attribute onto
    /// `a` before `outer_span.start()`).
    pub(crate) fn same_tokens_in_range(a: &SyntaxNode, a_range: TextRange, b: &SyntaxNode) -> bool {
        let pa = strip_plain_parens(a);
        let pb = strip_plain_parens(b);
        let mut ta = non_noise_tokens(&pa).filter(|t| t.text_range().start() >= a_range.start());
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
    pub(crate) fn mentions_ident(node: &SyntaxNode, ident: &str) -> bool {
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
            if tok.kind() == SyntaxKind::STRING
                && tok.text().contains('{')
                && format_string_captures_ident(tok.text(), ident)
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` when a Rust format string literal may capture `ident` inline
    /// (`{ident}`, `{ident:?}`, `{ident :?}`, `{:ident$}`, `{:.ident$}`), ignoring escaped `{{`.
    fn format_string_captures_ident(raw: &str, ident: &str) -> bool {
        let bytes = raw.as_bytes();
        let ident_bytes = ident.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'{' {
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            let inner = &bytes[start..end];
            // 1. Leading captured argument identifier (allowing whitespace before `:` / `}` as rustc accepts `{buf :?}`).
            let mut p = 0;
            while p < inner.len() && inner[p].is_ascii_whitespace() {
                p += 1;
            }
            let id_start = p;
            while p < inner.len() && (inner[p].is_ascii_alphanumeric() || inner[p] == b'_') {
                p += 1;
            }
            if p > id_start && &inner[id_start..p] == ident_bytes {
                let mut q = p;
                while q < inner.len() && inner[q].is_ascii_whitespace() {
                    q += 1;
                }
                if q == inner.len() || inner[q] == b':' {
                    return true;
                }
            }
            // 2. Width / precision parameter capture inside format spec (`{:width$}`, `{:.prec$}`).
            if let Some(colon) = inner.iter().position(|&b| b == b':') {
                let spec = &inner[colon + 1..];
                let mut k = 0;
                while k < spec.len() {
                    if spec[k].is_ascii_alphabetic() || spec[k] == b'_' {
                        let s0 = k;
                        while k < spec.len() && (spec[k].is_ascii_alphanumeric() || spec[k] == b'_')
                        {
                            k += 1;
                        }
                        if k < spec.len() && spec[k] == b'$' && &spec[s0..k] == ident_bytes {
                            return true;
                        }
                    } else {
                        k += 1;
                    }
                }
            }
            i = if end < bytes.len() { end + 1 } else { end };
        }
        false
    }

    /// Matches binary expression `lhs <op> rhs` (peeling outer parens).
    pub(crate) fn match_bin_op(
        expr: &SyntaxNode,
        op: SyntaxKind,
    ) -> Option<(SyntaxNode, SyntaxNode)> {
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
    pub(crate) fn flatten_bin_op(expr: &SyntaxNode, op: SyntaxKind) -> Vec<SyntaxNode> {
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
    pub(crate) fn match_closure_1(expr: &SyntaxNode) -> Option<(String, SyntaxNode)> {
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
    pub(crate) fn extract_call_1(expr: &SyntaxNode, path_segs: &[&str]) -> Option<SyntaxNode> {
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
    pub(crate) fn extract_tuple_pat_1(pat: &SyntaxNode, variant: &str) -> Option<SyntaxNode> {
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
    pub(crate) fn match_method_or_ufcs(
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
    pub(crate) fn split_first_top_comma(src: &str, edition: RustEdition) -> (&str, Option<&str>) {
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
    pub(crate) fn match_if_return_pair(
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
        if !ast::Expr::can_cast(tail.kind())
            || tail.children().any(|c| c.kind() == SyntaxKind::ATTR)
        {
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
        if only.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return None;
        }
        let ret_node = if only.kind() == SyntaxKind::EXPR_STMT {
            only.first_child()?
        } else {
            only.clone()
        };
        if ret_node.children().any(|c| c.kind() == SyntaxKind::ATTR) {
            return None;
        }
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
        assert_eq!(literal_pattern_bytes(&s), Some("\naЯ".as_bytes().to_vec()));

        let raw_s = parse_snippet(
            r##"r#"a"b"#"##,
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .unwrap();
        assert_eq!(literal_pattern_bytes(&raw_s), Some(b"a\"b".to_vec()));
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

    #[test]
    fn fused_parse_with_summary_matches_green_tree_summary_and_walk_matches_preorder() {
        let src = r#"
/// Doc comment with fenced code:
/// ```rust
/// let x = 1;
/// ```
#[rustversion::since(1.80)]
#[cfg(unix)]
#[my_attr(a + b)]
pub fn demo(v: Option<i32>) -> i32 {
    let s = "hello";
    let b = b"bytes";
    let c = c"cstr";
    let _ = stringify!(foo);
    let _ = std::include!("other.rs");
    if let Some(x) = v {
        x.wrapping_add(1)
    } else {
        ((((((0))))))
    }
}
"#;
        let lookup = crate::rules::filter_ident_table();
        let (parsed_fused, sum_fused) =
            parse_source_file_with_summary(src, RustEdition::Edition2024, true, lookup);
        let parsed_plain = parse_source_file(src, RustEdition::Edition2024);
        let sum_green = scan_green_tree_summary(&parsed_plain.root, true, lookup);

        assert_eq!(parsed_fused.error_count, parsed_plain.error_count);
        assert_eq!(parsed_fused.root.text().to_string(), src);
        assert_eq!(sum_fused.ident_bits, sum_green.ident_bits);
        assert_eq!(sum_fused.token_kinds, sum_green.token_kinds);
        assert_eq!(
            sum_fused.has_macro_or_attr_tt,
            sum_green.has_macro_or_attr_tt
        );
        assert_eq!(
            sum_fused.has_fenced_doc_comment,
            sum_green.has_fenced_doc_comment
        );
        assert_eq!(sum_fused.has_msrv_attr_ident, sum_green.has_msrv_attr_ident);
        assert_eq!(sum_fused.string_token_ranges, sum_green.string_token_ranges);
        assert!(sum_fused.has_msrv_attr_ident);
        assert!(sum_fused.has_fenced_doc_comment);
        assert!(sum_fused.has_macro_or_attr_tt);
        assert_eq!(sum_fused.string_token_ranges.len(), 4);

        // Verify green doc collector matches host node & token count.
        let mut doc_groups = Vec::new();
        for_each_fenced_doc_group_green_in_spans(
            &parsed_fused.root,
            &sum_fused.fenced_doc_spans,
            |materialize_host, toks| {
                doc_groups.push((materialize_host().kind(), toks.len()));
            },
        );
        assert_eq!(doc_groups, vec![(SyntaxKind::FN, 4)]);

        // Verify `walk_green_matching` matches `root.preorder()` node-for-node and depth-for-depth.
        for max_depth in [1usize, 3, 6, 32] {
            let mut expected = Vec::new();
            let mut expected_skipped = 0usize;
            let mut depth = 0usize;
            let mut pre = parsed_fused.root.preorder();
            while let Some(ev) = pre.next() {
                match ev {
                    WalkEvent::Enter(n) => {
                        depth += 1;
                        if depth > max_depth {
                            expected_skipped += 1;
                            pre.skip_subtree();
                            continue;
                        }
                        if matches!(
                            n.kind(),
                            SyntaxKind::METHOD_CALL_EXPR
                                | SyntaxKind::MACRO_CALL
                                | SyntaxKind::ATTR
                        ) {
                            expected.push((n.kind(), n.text_range(), n.index()));
                        }
                    }
                    WalkEvent::Leave(_) => {
                        depth -= 1;
                    }
                }
            }

            let mut actual = Vec::new();
            let actual_skipped = walk_green_matching(
                &parsed_fused.root,
                max_depth,
                |view| match view.kind() {
                    SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::MACRO_CALL | SyntaxKind::ATTR => {
                        GreenDecision::MatchAndDescend
                    }
                    _ => GreenDecision::Descend,
                },
                |n| actual.push((n.kind(), n.text_range(), n.index())),
            );
            assert_eq!(actual_skipped, expected_skipped, "max_depth={max_depth}");
            assert_eq!(actual, expected, "max_depth={max_depth}");
        }

        // Verify malformed/empty syntax never panics in `walk_green_matching`.
        let malformed = parse_source_file("fn broken( { let x = ;;;", RustEdition::Edition2024);
        assert!(malformed.error_count > 0);
        let mut visited = 0usize;
        let _ = walk_green_matching(
            &malformed.root,
            MAX_AST_DEPTH,
            |_| GreenDecision::MatchAndDescend,
            |_| visited += 1,
        );
        assert!(visited > 0);
    }

    #[test]
    fn static_dispatch_green_builder_matches_intersperse_trivia_across_edge_cases() {
        use ra_ap_parser::StrStep;

        let cases = [
            // Attached line/block comments, blank-line separation, inner comments, doc comments.
            (
                RustEdition::Edition2024,
                "// leading comment\nfn a() {}\n\n// outer\n\n/* block */\nstruct S { /* field */ x: i32 }\n//! inner\nfn b() {}\n",
            ),
            // Tuple field access FloatSplit (`t.0.1`) and pseudo-dot (`t.0.`).
            (
                RustEdition::Edition2024,
                "fn tuples(t: ((i32, i32),)) -> i32 { let _ = t.0.1; t.0. }\n",
            ),
            // Illegal float literal without dot (`x.1e0`) triggering FloatSplit None error.
            (
                RustEdition::Edition2024,
                "fn bad(x: i32) { let _ = x.1e0; }\n",
            ),
            // Contextual keywords across Edition 2015 vs 2024.
            (
                RustEdition::Edition2015,
                "fn f(dyn: i32, async: i32) { let raw = union; default + dyn + async; }\n",
            ),
            (
                RustEdition::Edition2024,
                "fn f(x: &dyn Send) { let p = &raw const x; }\n",
            ),
            // Broken syntax recovery.
            (
                RustEdition::Edition2021,
                "fn broken( { let x = ;;; struct Foo { a: , }\n",
            ),
        ];

        for (edition, src) in cases {
            let ra_ed = edition.to_ra();
            let lexed = LexedStr::new(ra_ed, src);
            let input = lexed.to_input(ra_ed);
            let output = TopEntryPoint::SourceFile.parse(&input);

            let mut ref_errors = lexed.errors().count();
            let ref_green = with_fast_green_builder(lexed.len(), |b| {
                let _ = lexed.intersperse_trivia(&output, &mut |step| match step {
                    StrStep::Token { kind, text } => b.token(kind, text),
                    StrStep::Enter { kind } => b.start_node(kind),
                    StrStep::Exit => b.finish_node(),
                    StrStep::Error { .. } => ref_errors += 1,
                });
                b.finish()
            });
            let ref_root = SyntaxNode::new_root(ref_green);

            let (lazy, sum_lazy) =
                parse_source_file_lazy(src, edition, true, crate::rules::filter_ident_table());
            let lazy_pre_errors = lazy.error_count;
            let actual = lazy.materialize_green();

            assert_eq!(
                actual.error_count, ref_errors,
                "errors mismatch for {src:?}"
            );
            assert_eq!(
                lazy_pre_errors, ref_errors,
                "pre-materialize errors mismatch for {src:?}"
            );
            assert_eq!(
                format!("{:#?}", actual.root),
                format!("{:#?}", ref_root),
                "tree mismatch for {src:?}"
            );

            let ref_sum =
                scan_green_tree_summary(&ref_root, true, crate::rules::filter_ident_table());
            assert_eq!(
                sum_lazy.ident_bits, ref_sum.ident_bits,
                "ident_bits for {src:?}"
            );
            assert_eq!(
                sum_lazy.has_macro_or_attr_tt, ref_sum.has_macro_or_attr_tt,
                "has_macro_or_attr_tt for {src:?}"
            );
            assert_eq!(
                sum_lazy.has_fenced_doc_comment, ref_sum.has_fenced_doc_comment,
                "has_fenced_doc_comment for {src:?}"
            );
            assert_eq!(
                sum_lazy.has_msrv_attr_ident, ref_sum.has_msrv_attr_ident,
                "has_msrv_attr_ident for {src:?}"
            );
            assert_eq!(
                sum_lazy.string_token_ranges, ref_sum.string_token_ranges,
                "string_token_ranges for {src:?}"
            );
            for (a, b) in sum_lazy.token_kinds.iter().zip(ref_sum.token_kinds.iter()) {
                assert_eq!(a & b, *b, "token_kinds must be a superset for {src:?}");
            }
            assert_eq!(
                sum_lazy.node_kinds, ref_sum.node_kinds,
                "node_kinds mismatch for {src:?}"
            );
        }
    }

    #[test]
    fn ident_like_mask_matches_contextual_keywords_across_all_editions() {
        let last = SyntaxKind::__LAST as u16;
        assert!((last as usize) < 512, "SyntaxKind exceeded 512-bit mask");
        let editions = [
            ra_ap_syntax::Edition::Edition2015,
            ra_ap_syntax::Edition::Edition2018,
            ra_ap_syntax::Edition::Edition2021,
            ra_ap_syntax::Edition::Edition2024,
        ];
        for raw in 0..last {
            let kind = SyntaxKind::from(raw);
            let expected = kind == SyntaxKind::IDENT
                || editions.iter().any(|&ed| kind.is_contextual_keyword(ed));
            assert_eq!(
                is_ident_like(kind),
                expected,
                "IDENT_LIKE_MASK mismatch for {kind:?} (raw={raw})"
            );
        }
    }

    #[test]
    fn fenced_doc_span_pruned_walk_matches_unpruned_walk() {
        let src = r#"//! Inner fenced doctest:
//! ```
//! let a = 1;
//! ```
//!
//! Plain inner doc without fence.

/// Plain doc without fence.
pub fn no_fence() {}

/// Struct doc with backticks:
/// ```no_run
/// let s = 2;
/// ```
pub struct Foo;

impl Foo {
    /// Method doc with tildes:
    /// ~~~
    /// let m = 3;
    /// ~~~
    pub fn bar(&self) {}
}

mod inner {
    /// Separated by blank line — first group has no fence, second has fence:
    /// plain line

    /// ```
    /// let inner_v = 4;
    /// ```
    pub fn baz() {}
}
"#;
        let (lazy, sum) = parse_source_file_lazy(
            src,
            RustEdition::Edition2024,
            false,
            crate::rules::filter_ident_table(),
        );
        assert!(sum.has_fenced_doc_comment);
        assert_eq!(sum.fenced_doc_spans.len(), 4);
        let parsed = lazy.materialize_green();

        type DocGroupRecord = (SyntaxKind, TextRange, Vec<(usize, String)>);
        let mut pruned: Vec<DocGroupRecord> = Vec::new();
        for_each_fenced_doc_group_green_in_spans(
            &parsed.root,
            &sum.fenced_doc_spans,
            |mat, toks| {
                let h = mat();
                pruned.push((
                    h.kind(),
                    h.text_range(),
                    toks.iter().map(|&(o, s)| (o, s.to_string())).collect(),
                ));
            },
        );

        let mut unpruned: Vec<DocGroupRecord> = Vec::new();
        for_each_fenced_doc_group_green_in_spans(&parsed.root, &[], |mat, toks| {
            let h = mat();
            unpruned.push((
                h.kind(),
                h.text_range(),
                toks.iter().map(|&(o, s)| (o, s.to_string())).collect(),
            ));
        });

        assert_eq!(pruned, unpruned);
        assert_eq!(pruned.len(), 4);
    }

    #[test]
    fn iterative_attr_green_helpers_handle_deep_nesting_without_stack_overflow() {
        for depth in [1usize, 16, 64, 128] {
            let mut src = String::from("#[cfg_attr(");
            for _ in 0..depth {
                src.push_str("all(");
            }
            src.push_str("unix");
            for _ in 0..depth {
                src.push(')');
            }
            src.push_str(", my_attr(");
            for _ in 0..depth {
                src.push('(');
            }
            src.push('1');
            for _ in 0..depth {
                src.push(')');
            }
            src.push_str("), no_mangle)]\npub fn f() {}\n");

            let parsed = parse_source_file(&src, RustEdition::Edition2024);
            assert_eq!(parsed.error_count, 0, "depth={depth} should parse cleanly");
            let mut found_attr = false;
            walk_green_matching(
                &parsed.root,
                MAX_AST_DEPTH,
                |view| {
                    if view.kind() == SyntaxKind::ATTR {
                        found_attr = true;
                        assert!(
                            view.attr_may_have_extractable_meta(),
                            "depth={depth} expected extractable meta"
                        );
                        assert_eq!(
                            view.attr_green_mask(),
                            2,
                            "depth={depth} expected unsafe-attributes bit (2)"
                        );
                        GreenDecision::Skip
                    } else {
                        GreenDecision::Descend
                    }
                },
                |_| {},
            );
            assert!(found_attr, "depth={depth}");
        }
    }
}
