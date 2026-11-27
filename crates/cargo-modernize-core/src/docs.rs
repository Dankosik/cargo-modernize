//! Fenced Rust doc-example extractor with `CRLF` safety, `compile_fail` exclusion,
//! `edition20XX` fence overrides, and exact hidden-line (`# `) disk byte mapping.

use crate::rules::CompiledIdentTable;
use crate::syntax_adapter::{
    GreenTokenSummaryData, RustEdition, SyntaxNode, TextRange, for_each_fenced_doc_group_green,
    parse_source_file_lazy,
};
use std::ops::Range;

/// One line inside an extracted doc code block with exact disk byte coordinates.
#[derive(Debug, Clone)]
pub(crate) struct DocCodeLine {
    /// Byte range inside `assembled_code` (excluding `\n`).
    pub example_range: Range<usize>,
    /// Exact byte range inside `body` (0-based after BOM strip, excluding `\r` and `\n`).
    pub body_code_range: Range<usize>,
    /// True when this line began with rustdoc's hidden `# ` / `#` prefix.
    pub is_hidden: bool,
    /// True if `##` unescaping occurred on this line (shifts intra-line byte alignment by 1).
    pub unescaped_double_hash: bool,
}

/// Parsed Rust doctest block ready for AST & fragment scanning.
#[derive(Debug, Clone)]
pub(crate) struct ExtractedDocBlock {
    pub root: SyntaxNode,
    /// Full source passed to `parse_source_file` (either `assembled_code` directly or wrapped in `fn __modernize_doctest() {\n...\n}`).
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
pub(crate) struct DocScanStats {
    pub doc_blocks_seen: usize,
    pub doc_blocks_parsed: usize,
    pub doc_blocks_skipped_compile_fail: usize,
}

impl ExtractedDocBlock {
    /// Maps a `TextRange` inside `self.root` (`0..self.parse_src.len()`) back to exact bytes in the
    /// outer file `body` (0-based after BOM strip), and reports whether the span crosses both visible
    /// and hidden (`# `) lines.
    pub(crate) fn map_range_to_body(&self, tree_range: TextRange) -> Option<(Range<usize>, bool)> {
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
#[cfg(test)]
pub(crate) fn extract_doc_blocks(
    file_root: &SyntaxNode,
    target_edition: RustEdition,
    stats: &mut DocScanStats,
) -> Vec<ExtractedDocBlock> {
    let mut out = Vec::new();
    for_each_doc_block_lazy(
        file_root,
        target_edition,
        crate::rules::filter_ident_table(),
        stats,
        |_, _| Some(()),
        |block, ()| out.push(block),
    );
    out
}

/// Streams fenced Rust doc-example blocks from `file_root` using `parse_source_file_lazy`,
/// avoiding `GreenNode` allocation for failed unwrapped parses and for blocks where `decide`
/// returns `None` (no active/off rules match), while preserving exact `DocScanStats`.
pub(crate) fn for_each_doc_block_lazy<S>(
    file_root: &SyntaxNode,
    target_edition: RustEdition,
    ident_table: &CompiledIdentTable,
    stats: &mut DocScanStats,
    mut decide: impl FnMut(RustEdition, GreenTokenSummaryData) -> Option<S>,
    mut on_block: impl FnMut(ExtractedDocBlock, S),
) {
    for_each_fenced_doc_group_green(file_root, |host_node, tokens| {
        let mut raw_lines = Vec::with_capacity(tokens.len());
        for &(tok_start, raw) in tokens {
            append_token_doc_lines(tok_start, raw, &mut raw_lines);
        }
        if !raw_lines.is_empty() {
            extract_fenced_blocks_from_lines(
                &host_node,
                &raw_lines,
                target_edition,
                ident_table,
                stats,
                &mut decide,
                &mut on_block,
            );
        }
    });
}

struct RawDocLine<'a> {
    /// Content after stripping `///` / `//!` (and at most 1 leading space) and `.strip_suffix('\r')`.
    stripped_text: &'a str,
    /// Offset in `body` where `stripped_text` begins.
    body_content_start: usize,
}

fn append_token_doc_lines<'a>(tok_start: usize, raw: &'a str, out: &mut Vec<RawDocLine<'a>>) {
    // Line doc comments: `///...` or `//!...`
    if let Some(marker_len) = line_doc_marker_len(raw) {
        let after_marker = &raw[marker_len..];
        let no_cr = after_marker.strip_suffix('\r').unwrap_or(after_marker);
        let space_skip = usize::from(no_cr.starts_with(' '));
        let stripped = &no_cr[space_skip..];
        let content_start = tok_start + marker_len + space_skip;
        out.push(RawDocLine {
            stripped_text: stripped,
            body_content_start: content_start,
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
                stripped_text: stripped,
                body_content_start: line_body_pos + delta,
            });
            cursor += seg_len + 1;
        }
    }
}

fn line_doc_marker_len(raw: &str) -> Option<usize> {
    if raw.starts_with("//!") {
        return Some(3);
    }
    if raw.starts_with("///") && !raw.starts_with("////") {
        return Some(3);
    }
    None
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

fn extract_fenced_blocks_from_lines<S>(
    host_node: &SyntaxNode,
    lines: &[RawDocLine<'_>],
    target_edition: RustEdition,
    ident_table: &CompiledIdentTable,
    stats: &mut DocScanStats,
    decide: &mut impl FnMut(RustEdition, GreenTokenSummaryData) -> Option<S>,
    on_block: &mut impl FnMut(ExtractedDocBlock, S),
) {
    let mut i = 0usize;
    while i < lines.len() {
        let line_str = lines[i].stripped_text;
        let Some((fence_ch, fence_len, info_str)) = parse_fence_delimiter(line_str) else {
            i += 1;
            continue;
        };

        // Find matching closing fence.
        let content_start_idx = i + 1;
        let close_idx = lines
            .iter()
            .enumerate()
            .skip(content_start_idx)
            .find_map(|(j, line)| {
                is_closing_fence(line.stripped_text, fence_ch, fence_len).then_some(j)
            });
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
                let effective_edition = fence_edition.unwrap_or(target_edition);
                process_doc_block_lazy(
                    host_node,
                    &lines[content_start_idx..end_idx],
                    effective_edition,
                    fence_edition,
                    ident_table,
                    stats,
                    decide,
                    on_block,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_doc_block_lazy<S>(
    host_node: &SyntaxNode,
    raw_lines: &[RawDocLine<'_>],
    effective_edition: RustEdition,
    fence_edition: Option<RustEdition>,
    ident_table: &CompiledIdentTable,
    stats: &mut DocScanStats,
    decide: &mut impl FnMut(RustEdition, GreenTokenSummaryData) -> Option<S>,
    on_block: &mut impl FnMut(ExtractedDocBlock, S),
) {
    if raw_lines.is_empty() {
        return;
    }

    let mut assembled = String::new();
    let mut doc_lines = Vec::with_capacity(raw_lines.len());

    for (idx, rl) in raw_lines.iter().enumerate() {
        if idx > 0 {
            assembled.push('\n');
        }
        let (code_slice, delta_in_stripped, is_hidden, unescaped_double_hash) =
            strip_rustdoc_hidden_prefix(rl.stripped_text);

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

        doc_lines.push(DocCodeLine {
            example_range: ex_start..ex_end,
            body_code_range: body_code_start..body_code_end,
            is_hidden,
            unescaped_double_hash,
        });
    }

    if assembled.trim().is_empty() {
        return;
    }

    // 1. Try parsing directly as a standalone Rust `SourceFile` lazily (skips `GreenNode` allocation
    //    both when direct parse has syntax errors AND when no rules match its token summary).
    let (direct_lazy, direct_summary) =
        parse_source_file_lazy(&assembled, effective_edition, false, ident_table);
    if direct_lazy.error_count == 0 {
        if !direct_lazy.saw_float_split {
            stats.doc_blocks_parsed += 1;
            if let Some(state) = decide(effective_edition, direct_summary) {
                let direct = direct_lazy.materialize_green();
                let len = assembled.len();
                on_block(
                    ExtractedDocBlock {
                        root: direct.root,
                        parse_src: assembled,
                        wrapper_prefix_len: 0,
                        assembled_code_len: len,
                        lines: doc_lines,
                        effective_edition,
                        fence_edition,
                        host_node: host_node.clone(),
                    },
                    state,
                );
            }
            return;
        }
        let direct = direct_lazy.materialize_green();
        if direct.error_count == 0 {
            stats.doc_blocks_parsed += 1;
            if let Some(state) = decide(effective_edition, direct_summary) {
                let len = assembled.len();
                on_block(
                    ExtractedDocBlock {
                        root: direct.root,
                        parse_src: assembled,
                        wrapper_prefix_len: 0,
                        assembled_code_len: len,
                        lines: doc_lines,
                        effective_edition,
                        fence_edition,
                        host_node: host_node.clone(),
                    },
                    state,
                );
            }
            return;
        }
    } else {
        drop(direct_lazy);
    }

    // 2. Wrap inside `fn __modernize_doctest() {\n...\n}` (matching `rustdoc` implicit `main` wrapping!)
    //    so mixed `use ...;` + `let ...;` + expressions parse cleanly with zero syntax errors.
    const WRAP_PREFIX: &str = "fn __modernize_doctest() {\n";
    const WRAP_SUFFIX: &str = "\n}";
    let mut wrapped =
        String::with_capacity(WRAP_PREFIX.len() + assembled.len() + WRAP_SUFFIX.len());
    wrapped.push_str(WRAP_PREFIX);
    wrapped.push_str(&assembled);
    wrapped.push_str(WRAP_SUFFIX);

    let (wrapped_lazy, wrapped_summary) =
        parse_source_file_lazy(&wrapped, effective_edition, false, ident_table);
    if wrapped_lazy.error_count == 0 {
        if !wrapped_lazy.saw_float_split {
            stats.doc_blocks_parsed += 1;
            if let Some(state) = decide(effective_edition, wrapped_summary) {
                let wrapped_parsed = wrapped_lazy.materialize_green();
                on_block(
                    ExtractedDocBlock {
                        root: wrapped_parsed.root,
                        parse_src: wrapped,
                        wrapper_prefix_len: WRAP_PREFIX.len(),
                        assembled_code_len: assembled.len(),
                        lines: doc_lines,
                        effective_edition,
                        fence_edition,
                        host_node: host_node.clone(),
                    },
                    state,
                );
            }
            return;
        }
        let wrapped_parsed = wrapped_lazy.materialize_green();
        if wrapped_parsed.error_count == 0 {
            stats.doc_blocks_parsed += 1;
            if let Some(state) = decide(effective_edition, wrapped_summary) {
                on_block(
                    ExtractedDocBlock {
                        root: wrapped_parsed.root,
                        parse_src: wrapped,
                        wrapper_prefix_len: WRAP_PREFIX.len(),
                        assembled_code_len: assembled.len(),
                        lines: doc_lines,
                        effective_edition,
                        fence_edition,
                        host_node: host_node.clone(),
                    },
                    state,
                );
            }
        }
    }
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
    use crate::syntax_adapter::SyntaxKind;
    use crate::syntax_adapter::parse_source_file;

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
        let blocks = extract_doc_blocks(&parsed.root, RustEdition::Edition2024, &mut stats);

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
