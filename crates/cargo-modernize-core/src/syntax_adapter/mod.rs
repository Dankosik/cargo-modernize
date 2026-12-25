//! Exclusive thin adapter over `ra_ap_syntax`, `ra_ap_parser` (`=0.0.352`), and `rowan` (`=0.17.0`).
//!
//! Per `AGENTS.md`, no other module in `cargo-modernize-core` or `cargo-modernize` may import
//! `ra_ap_syntax` or `ra_ap_parser` directly. All syntax tree types, lexer slices,
//! fragment entry points, and typed AST literal extractors are exposed through this module.

pub(crate) use ra_ap_syntax::ast::AstToken;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Range;
use std::str::FromStr;

pub(crate) use ra_ap_syntax::{
    AstNode, NodeOrToken, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, WalkEvent, ast,
};

pub(crate) mod ast_utils;
mod green_builder;
mod green_view;
mod green_walk;
mod parse;
#[cfg(test)]
mod tests;

pub(crate) use green_builder::FragmentNodeCache;
#[cfg(test)]
pub(crate) use green_view::scan_green_tree_summary;
pub(crate) use green_view::{
    GreenNodeView, LocalEnumDebugIndex, call_expr_leaf_info_fast, collect_path_name_into,
    collect_static_names_green, macro_call_leaf_name_fast, method_call_name_fast,
    pat_green_introduces_ident,
};
pub(crate) use green_walk::{
    GreenDecision, for_each_fenced_doc_group_green_in_spans, walk_green_matching,
    walk_green_matching_lazy,
};
#[cfg(test)]
pub(crate) use parse::parse_source_file_with_summary;
pub(crate) use parse::{
    FragmentEntryPoint, FragmentFilter, LexedBuffer, LexedSource, SliceParseOutcome, parse_snippet,
    parse_source_file, parse_source_file_lazy,
};

/// Fixed-inline stack with `Vec` overflow for zero-allocation common-case green-tree walks.
pub(super) struct SmallStack<T, const N: usize> {
    inline: [Option<T>; N],
    inline_len: usize,
    overflow: Vec<T>,
}

impl<T, const N: usize> SmallStack<T, N> {
    #[inline]
    pub(super) const fn new() -> Self {
        Self {
            inline: [const { None }; N],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn push(&mut self, value: T) {
        if self.inline_len < N {
            self.inline[self.inline_len] = Some(value);
            self.inline_len += 1;
        } else {
            self.overflow.push(value);
        }
    }

    #[inline]
    pub(super) fn pop(&mut self) -> Option<T> {
        if let Some(value) = self.overflow.pop() {
            return Some(value);
        }
        let idx = self.inline_len.checked_sub(1)?;
        self.inline_len = idx;
        self.inline[idx].take()
    }

    #[inline]
    pub(super) fn last(&self) -> Option<&T> {
        if let Some(value) = self.overflow.last() {
            return Some(value);
        }
        let idx = self.inline_len.checked_sub(1)?;
        self.inline[idx].as_ref()
    }

    #[inline]
    pub(super) fn second_last(&self) -> Option<&T> {
        if self.overflow.len() >= 2 {
            return self.overflow.get(self.overflow.len() - 2);
        }
        if self.overflow.len() == 1 {
            let idx = self.inline_len.checked_sub(1)?;
            return self.inline[idx].as_ref();
        }
        let idx = self.inline_len.checked_sub(2)?;
        self.inline[idx].as_ref()
    }

    #[inline]
    pub(super) fn last_mut(&mut self) -> Option<&mut T> {
        if let Some(value) = self.overflow.last_mut() {
            return Some(value);
        }
        let idx = self.inline_len.checked_sub(1)?;
        self.inline[idx].as_mut()
    }
}

#[inline]
pub(super) const fn is_matching_delim_pair(open: SyntaxKind, close: SyntaxKind) -> bool {
    matches!(
        (open, close),
        (SyntaxKind::L_PAREN, SyntaxKind::R_PAREN)
            | (SyntaxKind::L_BRACK, SyntaxKind::R_BRACK)
            | (SyntaxKind::L_CURLY, SyntaxKind::R_CURLY)
    )
}

/// Real inner byte range of a `TOKEN_TREE` strictly between its opening and closing delimiter tokens.
pub(crate) fn token_tree_inner_range(tt: &SyntaxNode) -> Option<Range<usize>> {
    let first = tt.first_token()?;
    let last = tt.last_token()?;
    if !is_matching_delim_pair(first.kind(), last.kind()) {
        return None;
    }
    let start = usize::from(first.text_range().end());
    let end = usize::from(last.text_range().start());
    (start <= end).then_some(start..end)
}

/// Returns `true` when `block` carries a block modifier (`unsafe`, `async`, `const`, `try`, `gen`)
/// or a block `'label:`.
pub(crate) fn block_expr_has_modifier_or_label(block: &SyntaxNode) -> bool {
    block.children_with_tokens().any(|el| {
        matches!(
            el.kind(),
            SyntaxKind::UNSAFE_KW
                | SyntaxKind::ASYNC_KW
                | SyntaxKind::CONST_KW
                | SyntaxKind::TRY_KW
                | SyntaxKind::GEN_KW
                | SyntaxKind::LABEL
        )
    })
}

/// Shared bitmask constants for zero-red-node green prefilters (`GreenNodeView::*_green_mask`).
pub(crate) mod green_masks {
    pub(crate) const WILDCARD: u8 = 0x80;

    pub(crate) const ATTR_CFG_BOOLEAN_LITERALS: u8 = 1 << 0;
    pub(crate) const ATTR_UNSAFE_ATTRIBUTES: u8 = 1 << 1;
    pub(crate) const ATTR_ALLOW_DEPRECATED: u8 = 1 << 2;

    pub(crate) const BIN_BOOL_TOGGLE: u8 = 1 << 0;
    pub(crate) const BIN_PTR_ADDR_EQ: u8 = 1 << 1;
    pub(crate) const BIN_UINT_BIT_WIDTH: u8 = 1 << 2;
    pub(crate) const BIN_STRIP_CIRCUMFIX: u8 = 1 << 3;
    pub(crate) const BIN_IO_ERROR_KIND_MORE: u8 = 1 << 4;

    pub(crate) const STMT_LIST_BOOL_OK_OR: u8 = 1 << 0;
    pub(crate) const STMT_LIST_IO_READ_TO_STRING: u8 = 1 << 1;
    pub(crate) const STMT_LIST_BUILD_HASHER_HASH_ONE: u8 = 1 << 2;

    pub(crate) const IF_LET_CHAINS: u8 = 1 << 0;
    pub(crate) const IF_BOOL_OK_OR: u8 = 1 << 1;
    pub(crate) const IF_LET_WITH_ELSE_BLOCK: u8 = 1 << 2;
    pub(crate) const IF_CONDITIONAL_POP_OR_TAKE: u8 = 1 << 3;
    pub(crate) const IF_INT_LOWEST_HIGHEST_ONE: u8 = 1 << 4;
    pub(crate) const IF_SLICE_SPLIT_OFF: u8 = 1 << 5;
    pub(crate) const IF_VEC_TRY_REMOVE: u8 = 1 << 6;

    pub(crate) const PATH_CORE_FFI_C_TYPE: u8 = 1 << 0;
    pub(crate) const PATH_FUTURE_PRELUDE: u8 = 1 << 1;
    pub(crate) const PATH_STD_HASH_EXPORTS: u8 = 1 << 2;

    pub(crate) const PATH_TYPE_ONCE_CELL_LAZY: u8 = 1 << 0;
    pub(crate) const PATH_TYPE_ONCE_CELL: u8 = 1 << 1;
    pub(crate) const PATH_TYPE_SYNC_WRAPPER: u8 = 1 << 2;

    pub(crate) const PATH_EXPR_SYNC_WRAPPER_CTOR: u8 = 1 << 0;
    pub(crate) const PATH_EXPR_QUALIFIED_ONLY: u8 = PATH_EXPR_SYNC_WRAPPER_CTOR;

    /// Associated constructor/helper names recognized on `sync_wrapper::SyncWrapper` in both
    /// green `PATH_EXPR` prefiltering and `SYNC_VIEW.dispatch.call_names`.
    pub(crate) const SYNC_WRAPPER_CTOR_NAMES: &[&str] = &[
        "new",
        "from_mut",
        "from_pin_mut",
        "into_inner",
        "from",
        "default",
    ];

    pub(crate) const MATCH_RESULT_FLATTEN: u8 = 1 << 0;
    pub(crate) const MATCH_OPTION_AS_SLICE: u8 = 1 << 1;
    pub(crate) const MATCH_OPTION_UNZIP: u8 = 1 << 2;
    pub(crate) const MATCH_CONST_OPTION_UNWRAP: u8 = 1 << 3;
    pub(crate) const MATCH_TASK_READY: u8 = 1 << 4;
}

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

/// Returns true if `s` is one of Rust's 17 built-in primitive type names.
#[inline]
pub(crate) fn is_primitive_type_name(s: &str) -> bool {
    matches!(
        s,
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "bool"
            | "char"
            | "str"
    )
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
        SyntaxKind::COMMENT
            | SyntaxKind::DOC_COMMENT
            | SyntaxKind::INNER_DOC_COMMENT
            | SyntaxKind::OUTER_DOC_COMMENT
    )
}

/// Returns true if `kind` is `=` or any compound assignment operator (`+=`, `-=`, ..., `>>=`).
#[inline]
pub(crate) fn is_assignment_op_kind(kind: SyntaxKind) -> bool {
    matches!(
        kind,
        SyntaxKind::EQ
            | SyntaxKind::PLUSEQ
            | SyntaxKind::MINUSEQ
            | SyntaxKind::STAREQ
            | SyntaxKind::SLASHEQ
            | SyntaxKind::PERCENTEQ
            | SyntaxKind::AMPEQ
            | SyntaxKind::PIPEEQ
            | SyntaxKind::CARETEQ
            | SyntaxKind::SHLEQ
            | SyntaxKind::SHREQ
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
        let body = crate::fs_util::strip_utf8_bom(raw);
        let bom_len = raw.len() - body.len();
        debug_assert!(bom_len == 0 || bom_len == 3);
        Self { body, bom_len }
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
pub(crate) struct LineIndex {
    line_starts: Vec<usize>,
    len: usize,
}

impl LineIndex {
    pub(crate) fn new(raw_disk_text: &str) -> Self {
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
    pub(crate) fn line(&self, byte_offset: usize) -> usize {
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
    pub has_named_use_alias: bool,
    pub has_scope_type_alias: bool,
    pub has_cross_module_ref: bool,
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockCommentPolicy {
    RejectComments,
    AllowComments,
}

pub(super) fn plain_block_stmt_list_with(
    block: &SyntaxNode,
    comments: BlockCommentPolicy,
) -> Option<SyntaxNode> {
    if block.kind() != SyntaxKind::BLOCK_EXPR {
        return None;
    }
    let reject_comments = comments == BlockCommentPolicy::RejectComments;
    let mut stmt_list: Option<SyntaxNode> = None;
    for el in block.children_with_tokens() {
        match el {
            NodeOrToken::Token(t) => {
                if !t.kind().is_trivia() || (reject_comments && is_comment_token_kind(t.kind())) {
                    return None;
                }
            }
            NodeOrToken::Node(n) => {
                if n.kind() != SyntaxKind::STMT_LIST || stmt_list.is_some() {
                    return None;
                }
                stmt_list = Some(n);
            }
        }
    }
    let stmt_list = stmt_list?;
    let has_disallowed_child = stmt_list.children_with_tokens().any(|el| match el {
        NodeOrToken::Token(t) => reject_comments && is_comment_token_kind(t.kind()),
        NodeOrToken::Node(n) => n.kind() == SyntaxKind::ATTR,
    });
    (!has_disallowed_child).then_some(stmt_list)
}

pub(super) fn single_tail_expr_in_stmt_list(stmt_list: &SyntaxNode) -> Option<SyntaxNode> {
    let mut children = stmt_list.children();
    let only = children.next()?;
    if children.next().is_some()
        || !ast::Expr::can_cast(only.kind())
        || only.children().any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return None;
    }
    Some(only)
}

/// Plain single-expression block `{ expr }` with no attributes, comments, labels, or
/// `unsafe`/`async`/`const`/`try`/`gen` modifiers.
pub(crate) fn plain_single_tail_expr(block: &SyntaxNode) -> Option<SyntaxNode> {
    let stmt_list = plain_block_stmt_list_with(block, BlockCommentPolicy::RejectComments)?;
    single_tail_expr_in_stmt_list(&stmt_list)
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
