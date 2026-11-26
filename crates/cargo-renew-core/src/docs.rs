//! Fenced Rust doc-example extractor with `CRLF` safety, `compile_fail` exclusion,
//! `edition20XX` fence overrides, and exact hidden-line (`# `) disk byte mapping
//! (`design.md §4.4`, `§4.6`, `T02`, `Р2-6`).

use crate::syntax_adapter::{
    NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, parse_source_file,
};
use std::ops::Range;

/// One line inside an extracted doc code block with exact disk byte coordinates.
#[derive(Debug, Clone)]
pub struct DocCodeLine {
    /// Byte range inside `assembled_code` (excluding `\n`).
    pub example_range: Range<usize>,
    /// Exact byte range inside `body` (0-based after BOM strip, excluding `\r` and `\n`).
    pub body_code_range: Range<usize>,
    /// Exact prefix on disk before `body_code_range.start` on this line (e.g. `"    /// "` or `"    /// # "`).
    pub line_prefix: String,
    /// True when this line began with rustdoc's hidden `# ` / `#` prefix.
    pub is_hidden: bool,
    /// True if `##` unescaping occurred on this line (shiftsintra-line byte alignment by 1).
    pub unescaped_double_hash: bool,
}

/// Parsed Rust doctest block ready for AST & fragment scanning.
#[derive(Debug, Clone)]
pub struct ExtractedDocBlock {
    pub root: SyntaxNode,
    /// Full source passed to `parse_source_file` (either `assembled_code` directly or wrapped in `fn __renew_doctest() {\n...\n}`).
    pub parse_src: String,
    /// Byte length of synthetic wrapper prefix before `assembled_code` (`0` when unwrapped).
    pub wrapper_prefix_len: usize,
    pub assembled_code_len: usize,
    pub lines: Vec<DocCodeLine>,
    pub effective_edition: RustEdition,
    pub fence_edition: Option<RustEdition>,
    /// Enclosing AST node in the main file where this doc comment lives.
    pub host_node: SyntaxNode,
}

#[derive(Debug, Clone, Default)]
pub struct DocScanStats {
    pub doc_blocks_seen: usize,
    pub doc_blocks_parsed: usize,
    pub doc_blocks_skipped_compile_fail: usize,
}

impl ExtractedDocBlock {
    /// Maps a `TextRange` inside `self.root` (`0..self.parse_src.len()`) back to exact bytes in the
    /// outer file `body` (0-based after BOM strip), and reports whether the span crosses both visible
    /// and hidden (`# `) lines (`design.md §4.4`).
    pub fn map_range_to_body(&self, tree_range: TextRange) -> Option<(Range<usize>, bool)> {
        let raw_start = usize::from(tree_range.start());
        let raw_end = usize::from(tree_range.end());
        if raw_start < self.wrapper_prefix_len || raw_end < raw_start {
            return None;
        }
        let ex_start = raw_start - self.wrapper_prefix_len;
        let ex_end = raw_end - self.wrapper_prefix_len;
        if ex_end > self.assembled_code_len || self.lines.is_empty() {
            return None;
        }

        let start_line_idx = self.find_line_for_offset(ex_start, false)?;
        let end_line_idx = self.find_line_for_offset(ex_end, true)?;
        if start_line_idx > end_line_idx {
            return None;
        }

        let mut saw_hidden = false;
        let mut saw_visible = false;
        for line in &self.lines[start_line_idx..=end_line_idx] {
            if line.unescaped_double_hash {
                // `##` unescaping alters intra-line byte alignment by 1 byte; skip safely.
                return None;
            }
            if line.is_hidden {
                saw_hidden = true;
            } else {
                saw_visible = true;
            }
        }
        let crosses_hidden_line = saw_hidden && saw_visible;

        let s_line = &self.lines[start_line_idx];
        let e_line = &self.lines[end_line_idx];
        let start_col_bytes = ex_start.checked_sub(s_line.example_range.start)?;
        let end_col_bytes = ex_end.checked_sub(e_line.example_range.start)?;
        let body_start = s_line.body_code_range.start + start_col_bytes;
        let body_end = e_line.body_code_range.start + end_col_bytes;

        if body_start > s_line.body_code_range.end
            || body_end > e_line.body_code_range.end
            || body_start >= body_end
        {
            return None;
        }

        Some((body_start..body_end, crosses_hidden_line))
    }

    fn find_line_for_offset(&self, ex_offset: usize, is_end: bool) -> Option<usize> {
        let idx = self
            .lines
            .partition_point(|l| l.example_range.start <= ex_offset)
            .saturating_sub(1);
        let line = self.lines.get(idx)?;
        if ex_offset <= line.example_range.end {
            return Some(idx);
        }
        // If `is_end` lands right after a newline boundary, clamp to the end of `line`.
        if is_end && ex_offset == line.example_range.end + 1 {
            return Some(idx);
        }
        None
    }
}

/// Extracts and parses all fenced Rust doc-example blocks from `file_root`.
pub fn extract_doc_blocks(
    file_root: &SyntaxNode,
    body: &str,
    target_edition: RustEdition,
    stats: &mut DocScanStats,
) -> Vec<ExtractedDocBlock> {
    let groups = collect_adjacent_doc_groups(file_root, body);
    let mut out = Vec::new();

    for group in groups {
        extract_fenced_blocks_from_group(&group, body, target_edition, stats, &mut out);
    }

    out
}

struct RawDocLine {
    /// Content after stripping `///` / `//!` (and at most 1 leading space) AND `.strip_suffix('\r')`!
    stripped_text: String,
    /// Offset in `body` where `stripped_text` begins.
    body_content_start: usize,
    /// Offset in `body` where this physical line begins (for recording `line_prefix`).
    body_line_start: usize,
}

struct DocGroup {
    host_node: SyntaxNode,
    lines: Vec<RawDocLine>,
}

fn collect_adjacent_doc_groups(file_root: &SyntaxNode, body: &str) -> Vec<DocGroup> {
    let mut groups: Vec<DocGroup> = Vec::new();
    let mut current_tokens: Vec<SyntaxToken> = Vec::new();
    let mut current_host: Option<SyntaxNode> = None;

    let flush =
        |tokens: &mut Vec<SyntaxToken>, host: &mut Option<SyntaxNode>, out: &mut Vec<DocGroup>| {
            if tokens.is_empty() {
                return;
            }
            // Fast pre-check (`Р3-5`): skip allocating `RawDocLine`s for doc groups without any fence delimiter!
            let has_fence_chars = tokens
                .iter()
                .any(|t| t.text().contains("```") || t.text().contains("~~~"));
            if !has_fence_chars {
                tokens.clear();
                *host = None;
                return;
            }
            let mut raw_lines = Vec::new();
            for tok in tokens.iter() {
                append_token_doc_lines(tok, body, &mut raw_lines);
            }
            if !raw_lines.is_empty()
                && let Some(h) = host.take()
            {
                out.push(DocGroup {
                    host_node: h,
                    lines: raw_lines,
                });
            }
            tokens.clear();
        };

    for el in file_root.descendants_with_tokens() {
        let NodeOrToken::Token(tok) = el else {
            continue;
        };
        match tok.kind() {
            SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT => {
                let tok_kind = tok.kind();
                let same_kind = current_tokens
                    .last()
                    .is_none_or(|prev| prev.kind() == tok_kind);
                if !same_kind {
                    flush(&mut current_tokens, &mut current_host, &mut groups);
                }
                if current_host.is_none() {
                    current_host = Some(enclosing_non_doc_owner(&tok, file_root));
                }
                current_tokens.push(tok);
            }
            SyntaxKind::WHITESPACE => {
                // Single line break (`\n` or `\r\n`) + indentation keeps adjacent `///` lines grouped;
                // a blank line (`\n\n` or `\r\n\r\n`, >= 2 `\n`s) separates distinct doc paragraphs/items.
                let newlines = tok.text().bytes().filter(|&b| b == b'\n').count();
                if newlines >= 2 {
                    flush(&mut current_tokens, &mut current_host, &mut groups);
                }
            }
            SyntaxKind::COMMENT => {
                flush(&mut current_tokens, &mut current_host, &mut groups);
            }
            _ => {
                flush(&mut current_tokens, &mut current_host, &mut groups);
            }
        }
    }
    flush(&mut current_tokens, &mut current_host, &mut groups);

    groups
}

fn enclosing_non_doc_owner(tok: &SyntaxToken, file_root: &SyntaxNode) -> SyntaxNode {
    for anc in tok.parent_ancestors() {
        if anc.kind() != SyntaxKind::DOC_COMMENT {
            return anc;
        }
    }
    file_root.clone()
}

fn append_token_doc_lines(tok: &SyntaxToken, body: &str, out: &mut Vec<RawDocLine>) {
    let tok_start = usize::from(tok.text_range().start());
    let raw = tok.text();

    // Line doc comments: `///...` or `//!...`
    if let Some(marker_len) = line_doc_marker_len(raw) {
        let after_marker = &raw[marker_len..];
        let no_cr = after_marker.strip_suffix('\r').unwrap_or(after_marker);
        let space_skip = usize::from(no_cr.starts_with(' '));
        let stripped = &no_cr[space_skip..];
        let content_start = tok_start + marker_len + space_skip;
        let line_start = find_physical_line_start(body, tok_start);
        out.push(RawDocLine {
            stripped_text: stripped.to_string(),
            body_content_start: content_start,
            body_line_start: line_start,
        });
        return;
    }

    // Block doc comments: `/** ... */` or `/*! ... */`
    if (raw.starts_with("/**") && !raw.starts_with("/***")) || raw.starts_with("/*!") {
        if raw.len() < 5 || !raw.ends_with("*/") {
            return;
        }
        let inner = &raw[3..raw.len() - 2];
        let inner_base = tok_start + 3;
        let mut cursor = 0usize;
        for seg in inner.split('\n') {
            let seg_len = seg.len();
            let no_cr = seg.strip_suffix('\r').unwrap_or(seg);
            let line_body_pos = inner_base + cursor;
            let phys_start = find_physical_line_start(body, line_body_pos);
            // Strip optional leading ` * ` convention on block doc lines if present.
            let trimmed_ws = no_cr.trim_start_matches(' ');
            let ws_len = no_cr.len() - trimmed_ws.len();
            let (stripped, delta) = if let Some(after_star) = trimmed_ws.strip_prefix("* ") {
                (after_star, ws_len + 2)
            } else if trimmed_ws == "*" {
                ("", ws_len + 1)
            } else if cursor == 0 && no_cr.starts_with(' ') {
                (&no_cr[1..], 1)
            } else {
                (no_cr, 0)
            };
            out.push(RawDocLine {
                stripped_text: stripped.to_string(),
                body_content_start: line_body_pos + delta,
                body_line_start: phys_start,
            });
            cursor += seg_len + 1;
        }
    }
}

fn line_doc_marker_len(raw: &str) -> Option<usize> {
    if raw.starts_with("//!") {
        return Some(3);
    }
    // Note: `////` (4+ slashes) in Rust is a regular `COMMENT`, NOT an `OUTER_DOC_COMMENT`,
    // which the lexer already enforces, so `///` here has length 3.
    if raw.starts_with("///") && !raw.starts_with("////") {
        return Some(3);
    }
    None
}

fn find_physical_line_start(body: &str, pos: usize) -> usize {
    body[..pos].rfind('\n').map_or(0, |idx| idx + 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FenceDisposition {
    Rust { fence_edition: Option<RustEdition> },
    CompileFail,
    NonRust,
}

fn classify_fence_info(info_raw: &str) -> FenceDisposition {
    let info = info_raw.strip_suffix('\r').unwrap_or(info_raw).trim();
    if info.is_empty() {
        return FenceDisposition::Rust {
            fence_edition: None,
        };
    }

    let mut fence_edition = None;
    for token in info.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let tag = token.trim();
        if tag.is_empty() {
            continue;
        }
        match tag {
            "compile_fail" => return FenceDisposition::CompileFail,
            tag if tag.starts_with("compile_fail") => return FenceDisposition::CompileFail,
            "rust" | "no_run" | "ignore" | "should_panic" | "allow_fail" | "test_harness"
            | "standalone_crate" => {}
            tag if tag.starts_with("ignore-") || tag.starts_with("should_panic(") => {}
            "edition2015" => fence_edition = Some(RustEdition::Edition2015),
            "edition2018" => fence_edition = Some(RustEdition::Edition2018),
            "edition2021" => fence_edition = Some(RustEdition::Edition2021),
            "edition2024" => fence_edition = Some(RustEdition::Edition2024),
            _ => return FenceDisposition::NonRust,
        }
    }

    FenceDisposition::Rust { fence_edition }
}

fn parse_fence_delimiter(line: &str) -> Option<(char, usize, &str)> {
    let trimmed = line.trim_start_matches(' ');
    let indent = line.len() - trimmed.len();
    if indent > 3 {
        return None;
    }
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let rest = &trimmed[count..];
    // Per CommonMark, info strings on backtick fences cannot contain backticks.
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((first, count, rest))
}

fn is_closing_fence(line: &str, fence_char: char, min_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn extract_fenced_blocks_from_group(
    group: &DocGroup,
    body: &str,
    target_edition: RustEdition,
    stats: &mut DocScanStats,
    out: &mut Vec<ExtractedDocBlock>,
) {
    let mut i = 0usize;
    while i < group.lines.len() {
        let line_str = &group.lines[i].stripped_text;
        let Some((fence_ch, fence_len, info_str)) = parse_fence_delimiter(line_str) else {
            i += 1;
            continue;
        };

        // Find matching closing fence.
        let content_start_idx = i + 1;
        let mut close_idx = None;
        for j in content_start_idx..group.lines.len() {
            if is_closing_fence(&group.lines[j].stripped_text, fence_ch, fence_len) {
                close_idx = Some(j);
                break;
            }
        }
        let Some(end_idx) = close_idx else {
            break;
        };
        i = end_idx + 1;

        match classify_fence_info(info_str) {
            FenceDisposition::NonRust => continue,
            FenceDisposition::CompileFail => {
                stats.doc_blocks_seen += 1;
                stats.doc_blocks_skipped_compile_fail += 1;
                continue;
            }
            FenceDisposition::Rust { fence_edition } => {
                stats.doc_blocks_seen += 1;
                if let Some(block) = build_doc_block(
                    &group.host_node,
                    &group.lines[content_start_idx..end_idx],
                    body,
                    fence_edition.unwrap_or(target_edition),
                    fence_edition,
                ) {
                    stats.doc_blocks_parsed += 1;
                    out.push(block);
                }
            }
        }
    }
}

fn build_doc_block(
    host_node: &SyntaxNode,
    raw_lines: &[RawDocLine],
    body: &str,
    effective_edition: RustEdition,
    fence_edition: Option<RustEdition>,
) -> Option<ExtractedDocBlock> {
    if raw_lines.is_empty() {
        return None;
    }

    let mut assembled = String::new();
    let mut doc_lines = Vec::with_capacity(raw_lines.len());

    for (idx, rl) in raw_lines.iter().enumerate() {
        if idx > 0 {
            assembled.push('\n');
        }
        let (code_slice, delta_in_stripped, is_hidden, unescaped_double_hash) =
            strip_rustdoc_hidden_prefix(&rl.stripped_text);

        let ex_start = assembled.len();
        assembled.push_str(&code_slice);
        let ex_end = assembled.len();

        let body_code_start = rl.body_content_start + delta_in_stripped;
        let body_code_end = body_code_start
            + (if unescaped_double_hash {
                code_slice.len() + 1
            } else {
                code_slice.len()
            });
        let line_prefix = body
            .get(rl.body_line_start..body_code_start)
            .unwrap_or_default()
            .to_string();

        doc_lines.push(DocCodeLine {
            example_range: ex_start..ex_end,
            body_code_range: body_code_start..body_code_end,
            line_prefix,
            is_hidden,
            unescaped_double_hash,
        });
    }

    if assembled.trim().is_empty() {
        return None;
    }

    // 1. Try parsing directly as a standalone Rust `SourceFile` (e.g. examples with `fn main()` or items).
    let direct = parse_source_file(&assembled, effective_edition);
    if direct.error_count == 0 {
        let len = assembled.len();
        return Some(ExtractedDocBlock {
            root: direct.root,
            parse_src: assembled,
            wrapper_prefix_len: 0,
            assembled_code_len: len,
            lines: doc_lines,
            effective_edition,
            fence_edition,
            host_node: host_node.clone(),
        });
    }

    // 2. Wrap inside `fn __renew_doctest() {\n...\n}` (matching `rustdoc` implicit `main` wrapping!)
    // so mixed `use ...;` + `let ...;` + expressions parse cleanly with zero syntax errors.
    const WRAP_PREFIX: &str = "fn __renew_doctest() {\n";
    const WRAP_SUFFIX: &str = "\n}";
    let mut wrapped =
        String::with_capacity(WRAP_PREFIX.len() + assembled.len() + WRAP_SUFFIX.len());
    wrapped.push_str(WRAP_PREFIX);
    wrapped.push_str(&assembled);
    wrapped.push_str(WRAP_SUFFIX);

    let wrapped_parsed = parse_source_file(&wrapped, effective_edition);
    if wrapped_parsed.error_count == 0 {
        return Some(ExtractedDocBlock {
            root: wrapped_parsed.root,
            parse_src: wrapped,
            wrapper_prefix_len: WRAP_PREFIX.len(),
            assembled_code_len: assembled.len(),
            lines: doc_lines,
            effective_edition,
            fence_edition,
            host_node: host_node.clone(),
        });
    }

    None
}

/// Applies `rustdoc`'s exact `#` hidden-line rule:
/// - Leading spaces + `#` at EOL -> hidden empty line (`is_hidden = true`).
/// - Leading spaces + `# ` + rest -> hidden code line (`is_hidden = true`, stripped `# `).
/// - Leading spaces + `##` + rest -> visible `#` + rest (`unescaped_double_hash = true`).
/// - Everything else (including `#[attr]` and `#![attr]`) -> visible untouched line!
fn strip_rustdoc_hidden_prefix(s: &str) -> (String, usize, bool, bool) {
    let trimmed = s.trim_start_matches(' ');
    let lead_spaces = s.len() - trimmed.len();
    if trimmed == "#" {
        return (String::new(), s.len(), true, false);
    }
    if let Some(after_hash_space) = trimmed.strip_prefix("# ") {
        return (after_hash_space.to_string(), lead_spaces + 2, true, false);
    }
    if let Some(after_two_hashes) = trimmed.strip_prefix("##") {
        let mut unescaped = String::with_capacity(lead_spaces + 1 + after_two_hashes.len());
        unescaped.push_str(&s[..lead_spaces]);
        unescaped.push('#');
        unescaped.push_str(after_two_hashes);
        return (unescaped, 0, false, true);
    }
    (s.to_string(), 0, false, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crlf_compile_fail_edition_override_and_exact_disk_mapping() {
        let crlf_src = concat!(
            "/// Example:\r\n",
            "/// ```rust,edition2021\r\n",
            "/// # use std::time::Duration;\r\n",
            "/// let gen = Duration::from_secs(3600);\r\n",
            "/// ```\r\n",
            "/// ```compile_fail\r\n",
            "/// let bad = Duration::from_secs(3600);\r\n",
            "/// ```\r\n",
            "pub fn demo() {}\r\n",
        );

        let parsed = parse_source_file(crlf_src, RustEdition::Edition2024);
        let mut stats = DocScanStats::default();
        let blocks =
            extract_doc_blocks(&parsed.root, crlf_src, RustEdition::Edition2024, &mut stats);

        assert_eq!(stats.doc_blocks_seen, 2);
        assert_eq!(stats.doc_blocks_skipped_compile_fail, 1);
        assert_eq!(stats.doc_blocks_parsed, 1);
        assert_eq!(blocks.len(), 1);
        // Even though the crate is Edition 2024 (`gen` reserved), `edition2021` fence parsed `let gen = ...`!
        assert_eq!(blocks[0].effective_edition, RustEdition::Edition2021);
        assert_eq!(blocks[0].fence_edition, Some(RustEdition::Edition2021));

        // Locate `Duration::from_secs(3600)` inside `blocks[0].root` and verify exact CRLF disk slice!
        let call = blocks[0]
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .unwrap();
        let (body_range, crosses_hidden) = blocks[0].map_range_to_body(call.text_range()).unwrap();
        assert!(!crosses_hidden);
        assert_eq!(&crlf_src[body_range], "Duration::from_secs(3600)");
    }
}
