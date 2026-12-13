//! Fenced Rust doc-example extractor with `CRLF` safety, `compile_fail` exclusion,
//! `edition20XX` fence overrides, and exact hidden-line (`# `) disk byte mapping.

use crate::ident_table::CompiledIdentTable;
use crate::syntax_adapter::{
    GreenTokenSummaryData, LexedSource, MAX_AST_DEPTH, RustEdition, SyntaxNode, TextRange,
    for_each_fenced_doc_group_green_in_spans, parse_source_file_lazy,
};
use std::borrow::Cow;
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

#[derive(Clone, Copy)]
struct MappedDocOffset {
    example_offset: usize,
    line_idx: usize,
}

impl ExtractedDocBlock {
    /// Maps a `TextRange` inside `self.root` (`0..self.parse_src.len()`) back to exact bytes in the
    /// outer file `body` (0-based after BOM strip), and reports whether the span crosses both visible
    /// and hidden (`# `) lines.
    pub(crate) fn map_range_to_body(&self, tree_range: TextRange) -> Option<(Range<usize>, bool)> {
        let raw_start = usize::from(tree_range.start());
        let raw_end = usize::from(tree_range.end());
        if raw_end < raw_start {
            return None;
        }
        let start = self.line_idx_for_tree_offset(raw_start, false)?;
        let end = self.line_idx_for_tree_offset(raw_end, true)?;
        if end.example_offset > self.assembled_code_len || start.line_idx > end.line_idx {
            return None;
        }

        let mut saw_hidden = false;
        let mut saw_visible = false;
        for line in &self.lines[start.line_idx..=end.line_idx] {
            if line.unescaped_double_hash {
                return None;
            }
            if line.is_hidden {
                saw_hidden = true;
            } else {
                saw_visible = true;
            }
        }
        let crosses_hidden_line = saw_hidden && saw_visible;

        let s_line = &self.lines[start.line_idx];
        let e_line = &self.lines[end.line_idx];
        let start_col_bytes = start
            .example_offset
            .checked_sub(s_line.example_range.start)?;
        let end_col_bytes = end.example_offset.checked_sub(e_line.example_range.start)?;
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

    /// Returns the exact doc-comment line prefix (e.g. `"    /// "`, `"//! "`, `" * "`) on the
    /// starting line of `tree_range` in `body`, used to keep multiline replacements inside
    /// rustdoc comments valid. Returns `None` on block-comment opener lines (`/**` / `/*!`).
    pub(crate) fn continuation_prefix<'a>(
        &self,
        body: &'a str,
        tree_range: TextRange,
    ) -> Option<&'a str> {
        let start = self.line_idx_for_tree_offset(usize::from(tree_range.start()), false)?;
        let s_line = &self.lines[start.line_idx];
        let code_start = s_line.body_code_range.start;
        let before = body.get(..code_start)?;
        let line_start = before.rfind('\n').map_or(0, |idx| idx + 1);
        let prefix = body.get(line_start..code_start)?;
        if prefix.contains("/*") {
            return None;
        }
        Some(prefix)
    }

    fn line_idx_for_tree_offset(
        &self,
        tree_offset: usize,
        is_end: bool,
    ) -> Option<MappedDocOffset> {
        if tree_offset < self.wrapper_prefix_len || self.lines.is_empty() {
            return None;
        }
        let example_offset = tree_offset - self.wrapper_prefix_len;
        let line_idx = self.find_line_for_offset(example_offset, is_end)?;
        Some(MappedDocOffset {
            example_offset,
            line_idx,
        })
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
        if is_end && ex_offset == line.example_range.end + 1 {
            return Some(idx);
        }
        None
    }
}

/// Read-only inputs for streaming fenced Rust doc-example blocks from a parsed file.
#[derive(Clone, Copy)]
pub(crate) struct DocScanInput<'a> {
    pub(crate) file_root: &'a SyntaxNode,
    pub(crate) fenced_spans: &'a [(u32, u32)],
    pub(crate) target_edition: RustEdition,
    pub(crate) ident_table: &'a CompiledIdentTable,
    pub(crate) eager_stats: bool,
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
        DocScanInput {
            file_root,
            fenced_spans: &[],
            target_edition,
            ident_table: crate::rules::filter_ident_table(),
            eager_stats: true,
        },
        stats,
        |_, _| true,
        |_, _| Some(()),
        |block, ()| out.push(block),
    );
    out
}

/// Streams fenced Rust doc-example blocks from `input.file_root` using `LexedSource` and
/// `parse_source_file_lazy`, avoiding `GreenNode` allocation for failed unwrapped parses and for
/// blocks where `decide` returns `None`, and (when `!input.eager_stats`) using `lex_precheck` to
/// skip `ra_ap_parser` completely for blocks whose tokens cannot match any rule.
pub(crate) fn for_each_doc_block_lazy<S>(
    input: DocScanInput<'_>,
    stats: &mut DocScanStats,
    lex_precheck: impl FnMut(RustEdition, &GreenTokenSummaryData) -> bool,
    decide: impl FnMut(RustEdition, GreenTokenSummaryData) -> Option<S>,
    on_block: impl FnMut(ExtractedDocBlock, S),
) {
    let mut emitter = DocBlockEmitter {
        target_edition: input.target_edition,
        ident_table: input.ident_table,
        eager_stats: input.eager_stats,
        stats,
        lex_precheck,
        decide,
        on_block,
        _marker: std::marker::PhantomData,
    };
    let mut raw_lines: Vec<RawDocLine<'_>> = Vec::new();
    for_each_fenced_doc_group_green_in_spans(
        input.file_root,
        input.fenced_spans,
        MAX_AST_DEPTH,
        |materialize_host, tokens| {
            raw_lines.clear();
            raw_lines.reserve(tokens.len());
            for &(tok_start, raw) in tokens {
                append_token_doc_lines(tok_start, raw, &mut raw_lines);
            }
            if !raw_lines.is_empty() {
                emitter.extract_fenced_blocks(materialize_host, &raw_lines);
            }
        },
    );
}

struct RawDocLine<'a> {
    /// Content after stripping `///` / `//!` (and at most 1 leading space) and `.strip_suffix('\r')`.
    stripped_text: &'a str,
    /// Offset in `body` where `stripped_text` begins.
    body_content_start: usize,
}

fn append_token_doc_lines<'a>(tok_start: usize, raw: &'a str, out: &mut Vec<RawDocLine<'a>>) {
    if is_line_doc_comment(raw) {
        const LINE_DOC_MARKER_LEN: usize = 3;
        let after_marker = &raw[LINE_DOC_MARKER_LEN..];
        let no_cr = after_marker.strip_suffix('\r').unwrap_or(after_marker);
        let space_skip = usize::from(no_cr.starts_with(' '));
        let stripped = &no_cr[space_skip..];
        let content_start = tok_start + LINE_DOC_MARKER_LEN + space_skip;
        out.push(RawDocLine {
            stripped_text: stripped,
            body_content_start: content_start,
        });
        return;
    }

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

fn is_line_doc_comment(raw: &str) -> bool {
    raw.starts_with("//!") || (raw.starts_with("///") && !raw.starts_with("////"))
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

#[derive(Clone, Copy)]
struct FenceDelimiter<'a> {
    ch: char,
    len: usize,
    info: &'a str,
}

fn parse_fence_delimiter(line: &str) -> Option<FenceDelimiter<'_>> {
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
    // CommonMark 0.31.2 §4.5: backtick fence info strings cannot contain backticks.
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some(FenceDelimiter {
        ch: first,
        len: count,
        info: rest,
    })
}

fn is_closing_fence(line: &str, fence_char: char, min_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

struct DocBlockEmitter<'a, S, FPre, FDec, FOn> {
    target_edition: RustEdition,
    ident_table: &'a CompiledIdentTable,
    eager_stats: bool,
    stats: &'a mut DocScanStats,
    lex_precheck: FPre,
    decide: FDec,
    on_block: FOn,
    _marker: std::marker::PhantomData<S>,
}

impl<S, FPre, FDec, FOn> DocBlockEmitter<'_, S, FPre, FDec, FOn>
where
    FPre: FnMut(RustEdition, &GreenTokenSummaryData) -> bool,
    FDec: FnMut(RustEdition, GreenTokenSummaryData) -> Option<S>,
    FOn: FnMut(ExtractedDocBlock, S),
{
    fn extract_fenced_blocks(
        &mut self,
        materialize_host: &mut dyn FnMut() -> Option<SyntaxNode>,
        lines: &[RawDocLine<'_>],
    ) {
        let mut i = 0usize;
        while i < lines.len() {
            let line_str = lines[i].stripped_text;
            let Some(fence) = parse_fence_delimiter(line_str) else {
                i += 1;
                continue;
            };

            let content_start_idx = i + 1;
            let close_idx =
                lines
                    .iter()
                    .enumerate()
                    .skip(content_start_idx)
                    .find_map(|(j, line)| {
                        is_closing_fence(line.stripped_text, fence.ch, fence.len).then_some(j)
                    });
            let Some(end_idx) = close_idx else {
                break;
            };
            i = end_idx + 1;

            match classify_fence_info(fence.info) {
                FenceDisposition::NonRust => continue,
                FenceDisposition::CompileFail => {
                    self.stats.doc_blocks_seen += 1;
                    self.stats.doc_blocks_skipped_compile_fail += 1;
                    continue;
                }
                FenceDisposition::Rust { fence_edition } => {
                    self.stats.doc_blocks_seen += 1;
                    let effective_edition = fence_edition.unwrap_or(self.target_edition);
                    self.process_block(
                        materialize_host,
                        &lines[content_start_idx..end_idx],
                        effective_edition,
                        fence_edition,
                    );
                }
            }
        }
    }

    fn process_block(
        &mut self,
        materialize_host: &mut dyn FnMut() -> Option<SyntaxNode>,
        raw_lines: &[RawDocLine<'_>],
        effective_edition: RustEdition,
        fence_edition: Option<RustEdition>,
    ) {
        if raw_lines.is_empty() {
            return;
        }

        let est_bytes: usize = raw_lines.iter().map(|l| l.stripped_text.len() + 1).sum();
        let mut assembled = String::with_capacity(est_bytes);
        let mut doc_lines = Vec::with_capacity(raw_lines.len());

        for (idx, rl) in raw_lines.iter().enumerate() {
            if idx > 0 {
                assembled.push('\n');
            }
            let stripped = strip_rustdoc_hidden_prefix(rl.stripped_text);

            let ex_start = assembled.len();
            assembled.push_str(stripped.code.as_ref());
            let ex_end = assembled.len();

            let body_code_start = rl.body_content_start + stripped.delta_in_stripped;
            let body_code_end =
                body_code_start + stripped.code.len() + usize::from(stripped.unescaped_double_hash);

            doc_lines.push(DocCodeLine {
                example_range: ex_start..ex_end,
                body_code_range: body_code_start..body_code_end,
                is_hidden: stripped.is_hidden,
                unescaped_double_hash: stripped.unescaped_double_hash,
            });
        }

        if assembled.trim().is_empty() {
            return;
        }

        let assembled_code_len = assembled.len();
        let unwrapped_outcome = {
            let lexed = LexedSource::new(&assembled, effective_edition);
            if !self.eager_stats {
                let lex_summary = lexed.token_summary(self.ident_table);
                if !(self.lex_precheck)(effective_edition, &lex_summary) {
                    return;
                }
            }
            if lexed.must_wrap_for_source_file() {
                None
            } else {
                let (lazy, summary) = lexed.parse_source_file_lazy(false, self.ident_table);
                if lazy.error_count == 0 {
                    self.stats.doc_blocks_parsed += 1;
                    let materialized = (self.decide)(effective_edition, summary)
                        .map(|state| (lazy.materialize_green().root, state));
                    Some(materialized)
                } else {
                    None
                }
            }
        };

        if let Some(materialized) = unwrapped_outcome {
            if let Some((root, state)) = materialized
                && let Some(host_node) = materialize_host()
            {
                (self.on_block)(
                    ExtractedDocBlock {
                        root,
                        parse_src: assembled,
                        wrapper_prefix_len: 0,
                        assembled_code_len,
                        lines: doc_lines,
                        effective_edition,
                        fence_edition,
                        host_node,
                    },
                    state,
                );
            }
            return;
        }

        const WRAP_PREFIX: &str = "fn __modernize_doctest() {\n";
        const WRAP_SUFFIX: &str = "\n}";
        let mut wrapped =
            String::with_capacity(WRAP_PREFIX.len() + assembled.len() + WRAP_SUFFIX.len());
        wrapped.push_str(WRAP_PREFIX);
        wrapped.push_str(&assembled);
        wrapped.push_str(WRAP_SUFFIX);

        let wrapped_materialized = {
            let (lazy, summary) =
                parse_source_file_lazy(&wrapped, effective_edition, false, self.ident_table);
            if lazy.error_count != 0 {
                return;
            }
            self.stats.doc_blocks_parsed += 1;
            (self.decide)(effective_edition, summary)
                .map(|state| (lazy.materialize_green().root, state))
        };

        if let Some((root, state)) = wrapped_materialized
            && let Some(host_node) = materialize_host()
        {
            (self.on_block)(
                ExtractedDocBlock {
                    root,
                    parse_src: wrapped,
                    wrapper_prefix_len: WRAP_PREFIX.len(),
                    assembled_code_len,
                    lines: doc_lines,
                    effective_edition,
                    fence_edition,
                    host_node,
                },
                state,
            );
        }
    }
}

struct StrippedDocLine<'a> {
    code: Cow<'a, str>,
    delta_in_stripped: usize,
    is_hidden: bool,
    unescaped_double_hash: bool,
}

/// Applies `rustdoc`'s exact `#` hidden-line rule:
/// - Leading spaces + `#` at EOL -> hidden empty line (`is_hidden = true`).
/// - Leading spaces + `# ` + rest -> hidden code line (`is_hidden = true`, stripped `# `).
/// - Leading spaces + `##` + rest -> visible `#` + rest (`unescaped_double_hash = true`).
/// - Everything else (including `#[attr]` and `#![attr]`) -> visible untouched line!
fn strip_rustdoc_hidden_prefix(s: &str) -> StrippedDocLine<'_> {
    let trimmed = s.trim_start_matches(' ');
    let lead_spaces = s.len() - trimmed.len();
    if trimmed == "#" {
        return StrippedDocLine {
            code: Cow::Borrowed(""),
            delta_in_stripped: s.len(),
            is_hidden: true,
            unescaped_double_hash: false,
        };
    }
    if let Some(after_hash_space) = trimmed.strip_prefix("# ") {
        return StrippedDocLine {
            code: Cow::Borrowed(after_hash_space),
            delta_in_stripped: lead_spaces + 2,
            is_hidden: true,
            unescaped_double_hash: false,
        };
    }
    if let Some(after_two_hashes) = trimmed.strip_prefix("##") {
        let mut unescaped = String::with_capacity(lead_spaces + 1 + after_two_hashes.len());
        unescaped.push_str(&s[..lead_spaces]);
        unescaped.push('#');
        unescaped.push_str(after_two_hashes);
        return StrippedDocLine {
            code: Cow::Owned(unescaped),
            delta_in_stripped: 0,
            is_hidden: false,
            unescaped_double_hash: true,
        };
    }
    StrippedDocLine {
        code: Cow::Borrowed(s),
        delta_in_stripped: 0,
        is_hidden: false,
        unescaped_double_hash: false,
    }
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
        assert_eq!(blocks[0].effective_edition, RustEdition::Edition2021);
        assert_eq!(blocks[0].fence_edition, Some(RustEdition::Edition2021));

        let call = blocks[0]
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .unwrap();
        let (body_range, crosses_hidden) = blocks[0].map_range_to_body(call.text_range()).unwrap();
        assert!(!crosses_hidden);
        assert_eq!(&crlf_src[body_range], "Duration::from_secs(3600)");
    }

    #[test]
    fn statement_and_item_doctests_preserve_wrapping_and_offsets_across_eager_and_lazy_paths() {
        let src = concat!(
            "/// ```\n",
            "/// fn standalone() -> u32 { 1 }\n",
            "/// ```\n",
            "/// ```\n",
            "/// const FLAG: bool = if let Some(x) = Some(1) { x == 1 } else { false };\n",
            "/// ```\n",
            "/// ```\n",
            "/// # use std::time::Duration;\n",
            "/// let d = Duration::from_secs(120);\n",
            "/// ```\n",
            "/// ```\n",
            "/// const { 1 + 2 }\n",
            "/// ```\n",
            "/// ```\n",
            "/// let broken = ;\n",
            "/// ```\n",
            "pub fn item() {}\n",
        );
        let parsed = parse_source_file(src, RustEdition::Edition2024);

        let mut eager_stats = DocScanStats::default();
        let eager_blocks =
            extract_doc_blocks(&parsed.root, RustEdition::Edition2024, &mut eager_stats);

        let mut lazy_stats = DocScanStats::default();
        let mut lazy_blocks = Vec::new();
        for_each_doc_block_lazy(
            DocScanInput {
                file_root: &parsed.root,
                fenced_spans: &[],
                target_edition: RustEdition::Edition2024,
                ident_table: crate::rules::filter_ident_table(),
                eager_stats: false,
            },
            &mut lazy_stats,
            |_, _| true,
            |_, _| Some(()),
            |block, ()| lazy_blocks.push(block),
        );

        assert_eq!(eager_stats.doc_blocks_seen, 5);
        assert_eq!(eager_stats.doc_blocks_parsed, 4);
        assert_eq!(lazy_stats.doc_blocks_seen, 5);
        assert_eq!(lazy_stats.doc_blocks_parsed, 4);

        let proj = |blocks: &[ExtractedDocBlock]| -> Vec<(usize, String)> {
            blocks
                .iter()
                .map(|b| (b.wrapper_prefix_len, b.parse_src.clone()))
                .collect()
        };
        assert_eq!(proj(&eager_blocks), proj(&lazy_blocks));
        assert_eq!(eager_blocks[0].wrapper_prefix_len, 0);
        assert_eq!(eager_blocks[1].wrapper_prefix_len, 0);
        assert!(eager_blocks[2].wrapper_prefix_len > 0);
        assert!(eager_blocks[3].wrapper_prefix_len > 0);

        let call = eager_blocks[2]
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .expect("Duration::from_secs call");
        let (range, crosses_hidden) = eager_blocks[2]
            .map_range_to_body(call.text_range())
            .expect("mapped range");
        assert!(!crosses_hidden);
        assert_eq!(&src[range], "Duration::from_secs(120)");
    }
}
