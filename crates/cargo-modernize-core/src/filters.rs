//! Post-scan finding filters: `--clippy-messages` deduplication, suppressed `same-fix`
//! Clippy lints, `[keep."<path>"]` / `[[keep-entry]]` / inline `// cargo-modernize: keep`
//! suppressions, `stale-fingerprint` diagnostics, unused-`keep` audit, and final `--diff`
//! line slicing.

use crate::catalog::CatalogBundle;
use crate::config::{EffectiveConfig, ResolvedKeepRule};
use crate::context::normalize_clippy_lint_name;
use crate::error::ModernizeError;
use crate::fingerprint::scope_chain_matches_selector;
use crate::fs_util::{BoundedReadError, strip_utf8_bom};
use crate::inventory::RustMinorVersion;
use crate::path_util::{CanonicalRoot, PathContainmentError, normalize_rel_path_unix};
use crate::rule::{Applicability, ClippyRelation};
use crate::scan_scope::{
    RuleTrack, ScanScope, ScannedFileRules, StaleFingerprintNotice, WorkspaceFinding,
    WorkspaceScanReport, WorkspaceScanStats,
};
use crate::vcs::ResolvedDiff;
use crate::workspace::WorkspaceModel;
use cargo_metadata::Message;
use cargo_metadata::diagnostic::{Diagnostic, DiagnosticLevel, DiagnosticSpan};
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};

const INLINE_DIRECTIVE_MARKER: &str = "cargo-modernize:";
const MAX_CLIPPY_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLIPPY_STREAM_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineTriviaKind {
    Blank,
    CommentOrAttr,
    Code,
}

#[derive(Debug, Clone)]
struct InlineKeepEntry {
    line_no: usize,
    rule_selectors: Vec<String>,
    #[cfg(test)]
    reason: String,
}

impl InlineKeepEntry {
    fn matches_site(
        &self,
        fk: &FileInlineKeeps,
        rule_id: &str,
        rule_aliases: &[String],
        start_line: usize,
        end_line: usize,
        enclosing_anchor_lines: &[usize],
    ) -> bool {
        let rule_ok = self
            .rule_selectors
            .iter()
            .any(|sel| rule_name_matches(sel, rule_id, rule_aliases));
        if !rule_ok {
            return false;
        }
        if self.line_no >= start_line && self.line_no <= end_line {
            return true;
        }
        fk.has_only_comments_or_attrs_between(self.line_no, start_line)
            || enclosing_anchor_lines.iter().any(|&anchor_line| {
                fk.has_only_comments_or_attrs_between(self.line_no, anchor_line)
            })
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FileInlineKeeps {
    entries: Vec<InlineKeepEntry>,
    /// 1-based line classification (`line_kinds[line_no - 1]`) for checking contiguous comment/attr adjacency.
    line_kinds: Vec<LineTriviaKind>,
    /// Diagnostics for malformed `cargo-modernize: keep` comments (e.g. missing `<reason>`).
    pub warnings: Vec<String>,
}

impl FileInlineKeeps {
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.warnings.is_empty()
    }

    pub(crate) fn find_matching_inline_keep_line(
        &self,
        rule_id: &str,
        rule_aliases: &[String],
        start_line: usize,
        end_line: usize,
        enclosing_anchor_lines: &[usize],
    ) -> Option<usize> {
        self.entries
            .iter()
            .find(|entry| {
                entry.matches_site(
                    self,
                    rule_id,
                    rule_aliases,
                    start_line,
                    end_line,
                    enclosing_anchor_lines,
                )
            })
            .map(|entry| entry.line_no)
    }

    fn has_only_comments_or_attrs_between(&self, comment_line: usize, anchor_line: usize) -> bool {
        if comment_line == 0 || anchor_line <= comment_line {
            return false;
        }
        for line_no in (comment_line + 1)..anchor_line {
            let Some(&kind) = self.line_kinds.get(line_no - 1) else {
                return false;
            };
            if kind != LineTriviaKind::CommentOrAttr {
                return false;
            }
        }
        true
    }
}

/// Scans `raw_text` for `cargo-modernize: keep <rule> — <reason>` inline directives.
pub(crate) fn extract_file_inline_keeps(
    raw_text: &str,
    rel_path: &str,
    track: RuleTrack,
) -> FileInlineKeeps {
    extract_file_inline_keeps_excluding(raw_text, rel_path, track, &[])
}

/// Scans `raw_text` for inline `cargo-modernize: keep` directives, ignoring any occurrence whose byte
/// offset lies inside `excluded_ranges` (e.g., Rust string literals in source/test files).
pub(crate) fn extract_file_inline_keeps_excluding(
    raw_text: &str,
    rel_path: &str,
    track: RuleTrack,
    excluded_ranges: &[Range<usize>],
) -> FileInlineKeeps {
    if !raw_text.contains(INLINE_DIRECTIVE_MARKER) {
        return FileInlineKeeps::default();
    }

    let body = strip_utf8_bom(raw_text);
    let bom_len = raw_text.len() - body.len();

    let mut entries = Vec::new();
    let mut line_kinds = Vec::new();
    let mut warnings = Vec::new();
    let mut line_byte_start = bom_len;

    for (idx, raw_line) in body.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        let cur_line_start = line_byte_start;
        line_byte_start += raw_line.len() + 1;

        let kind = classify_line_trivia(trimmed, track);
        line_kinds.push(kind);

        let Some(pos) = line.find(INLINE_DIRECTIVE_MARKER) else {
            continue;
        };
        let abs_pos = cur_line_start + pos;
        if excluded_ranges
            .iter()
            .any(|r| r.start <= abs_pos && abs_pos < r.end)
        {
            continue;
        }
        let Some(comment_body) = extract_inline_directive_tail_at(line, pos, track) else {
            continue;
        };
        let after_colon = comment_body.trim();
        let Some(after_keep) = after_colon.strip_prefix("keep") else {
            continue;
        };
        if !after_keep.starts_with(char::is_whitespace) {
            continue;
        }
        let directive_body = strip_closing_comment_delims(after_keep.trim());

        match split_inline_keep_rule_and_reason(directive_body) {
            Some((rules_raw, reason_raw)) => {
                let selectors: Vec<String> = rules_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                let reason = reason_raw.trim();
                if selectors.is_empty() || reason.is_empty() {
                    warnings.push(format!(
                        "inline `cargo-modernize: keep` at {rel_path}:{line_no} is missing a rule id or reason (expected `// cargo-modernize: keep <rule> — <reason>`)"
                    ));
                } else {
                    entries.push(InlineKeepEntry {
                        line_no,
                        rule_selectors: selectors,
                        #[cfg(test)]
                        reason: reason.to_string(),
                    });
                }
            }
            None => {
                warnings.push(format!(
                    "inline `cargo-modernize: keep` at {rel_path}:{line_no} must include a separator and non-empty reason (e.g. `// cargo-modernize: keep <rule> — <reason>`)"
                ));
            }
        }
    }

    FileInlineKeeps {
        entries,
        line_kinds,
        warnings,
    }
}

fn classify_line_trivia(trimmed: &str, track: RuleTrack) -> LineTriviaKind {
    if trimmed.is_empty() {
        return LineTriviaKind::Blank;
    }
    match track {
        RuleTrack::Ast => {
            if trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("#[")
                || trimmed.starts_with("#![")
            {
                LineTriviaKind::CommentOrAttr
            } else {
                LineTriviaKind::Code
            }
        }
        RuleTrack::Manifest | RuleTrack::Text => {
            if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with("<!--")
            {
                LineTriviaKind::CommentOrAttr
            } else {
                LineTriviaKind::Code
            }
        }
    }
}

fn extract_inline_directive_tail_at(line: &str, pos: usize, track: RuleTrack) -> Option<&str> {
    let before = &line[..pos];
    let in_comment = match track {
        RuleTrack::Ast => before.contains("//") || before.contains("/*"),
        RuleTrack::Manifest | RuleTrack::Text => {
            before.contains('#') || before.contains("//") || before.contains("<!--")
        }
    };
    in_comment.then(|| &line[pos + INLINE_DIRECTIVE_MARKER.len()..])
}

fn strip_closing_comment_delims(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_suffix("*/").unwrap_or(s);
    let s = s.strip_suffix("-->").unwrap_or(s);
    s.trim()
}

fn split_inline_keep_rule_and_reason(body: &str) -> Option<(&str, &str)> {
    let mut best: Option<(usize, usize)> = None;
    for sep in ["—", "–", " -- ", " - ", ":"] {
        if let Some(idx) = body.find(sep)
            && best.is_none_or(|(b_idx, _)| idx < b_idx)
        {
            best = Some((idx, sep.len()));
        }
    }
    if best.is_none()
        && let Some(idx) = body.find("--")
    {
        best = Some((idx, 2));
    }
    let (idx, sep_len) = best?;
    Some((body[..idx].trim(), body[idx + sep_len..].trim()))
}

#[derive(Debug, Clone)]
struct ClippySpanEntry {
    byte_range: Range<usize>,
    line_start: usize,
    line_end: usize,
}

#[derive(Debug, Clone)]
struct ParsedClippyDiag {
    lint_code: String,
    spans_by_rel_path: BTreeMap<String, Vec<ClippySpanEntry>>,
}

/// Indexed `cargo clippy --message-format=json` stream for deterministic `same-fix` deduplication.
#[derive(Debug, Clone, Default)]
pub struct ClippyMessagesIndex {
    diags_by_rel_path: BTreeMap<String, Vec<usize>>,
    diags: Vec<ParsedClippyDiag>,
}

enum BoundedLineRead {
    Eof,
    Line(String),
    LineTooLong { max_bytes: usize },
    StreamTooLarge { max_bytes: usize },
    NonUtf8,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_line_bytes: usize,
    total_read: &mut usize,
    max_stream_bytes: usize,
) -> std::io::Result<BoundedLineRead> {
    buf.clear();
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            break;
        }
        let (take, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        let next_total = total_read.saturating_add(take);
        if next_total > max_stream_bytes {
            return Ok(BoundedLineRead::StreamTooLarge {
                max_bytes: max_stream_bytes,
            });
        }
        let next_line = buf.len().saturating_add(take);
        if next_line > max_line_bytes {
            return Ok(BoundedLineRead::LineTooLong {
                max_bytes: max_line_bytes,
            });
        }
        buf.extend_from_slice(&available[..take]);
        *total_read = next_total;
        reader.consume(take);
        if found_newline {
            break;
        }
    }

    if buf.is_empty() {
        return Ok(BoundedLineRead::Eof);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    match String::from_utf8(std::mem::take(buf)) {
        Ok(line) => Ok(BoundedLineRead::Line(line)),
        Err(_) => Ok(BoundedLineRead::NonUtf8),
    }
}

impl ClippyMessagesIndex {
    pub fn from_path(path: &Path, ws_root: &Path, cwd: &Path) -> Result<Self, ModernizeError> {
        let pre_meta = fs::metadata(path).map_err(|e| {
            ModernizeError::io(
                format!(
                    "failed to open `--clippy-messages` file `{}`",
                    path.display()
                ),
                e,
            )
        })?;
        if !pre_meta.file_type().is_file() {
            return Err(ModernizeError::bounded_read(
                path,
                BoundedReadError::NotRegularFile,
            ));
        }
        if pre_meta.len() > MAX_CLIPPY_STREAM_BYTES as u64 {
            return Err(ModernizeError::bounded_read(
                path,
                BoundedReadError::TooLarge {
                    max_bytes: MAX_CLIPPY_STREAM_BYTES,
                },
            ));
        }

        let file = File::open(path).map_err(|e| {
            ModernizeError::io(
                format!(
                    "failed to open `--clippy-messages` file `{}`",
                    path.display()
                ),
                e,
            )
        })?;
        let open_meta = file.metadata().map_err(|e| {
            ModernizeError::io(
                format!(
                    "failed to inspect opened `--clippy-messages` file `{}`",
                    path.display()
                ),
                e,
            )
        })?;
        if !open_meta.file_type().is_file() {
            return Err(ModernizeError::bounded_read(
                path,
                BoundedReadError::NotRegularFile,
            ));
        }
        if open_meta.len() > MAX_CLIPPY_STREAM_BYTES as u64 {
            return Err(ModernizeError::bounded_read(
                path,
                BoundedReadError::TooLarge {
                    max_bytes: MAX_CLIPPY_STREAM_BYTES,
                },
            ));
        }

        Self::from_reader(
            BufReader::new(file),
            ws_root,
            cwd,
            &path.display().to_string(),
        )
    }

    #[cfg(test)]
    pub(crate) fn from_json_str(
        raw: &str,
        ws_root: &Path,
        cwd: &Path,
    ) -> Result<Self, ModernizeError> {
        Self::from_reader(BufReader::new(raw.as_bytes()), ws_root, cwd, "<memory>")
    }

    pub fn from_reader<R: BufRead>(
        reader: R,
        ws_root: &Path,
        cwd: &Path,
        source_name: &str,
    ) -> Result<Self, ModernizeError> {
        Self::from_reader_with_limits(
            reader,
            ws_root,
            cwd,
            source_name,
            MAX_CLIPPY_LINE_BYTES,
            MAX_CLIPPY_STREAM_BYTES,
        )
    }

    fn from_reader_with_limits<R: BufRead>(
        mut reader: R,
        ws_root: &Path,
        cwd: &Path,
        source_name: &str,
        max_line_bytes: usize,
        max_stream_bytes: usize,
    ) -> Result<Self, ModernizeError> {
        let canon_root = CanonicalRoot::try_new(ws_root).ok();
        let mut index = Self::default();
        let mut line_buf = Vec::new();
        let mut total_read = 0usize;
        let mut line_idx = 0usize;

        loop {
            let line = match read_bounded_line(
                &mut reader,
                &mut line_buf,
                max_line_bytes,
                &mut total_read,
                max_stream_bytes,
            )
            .map_err(|e| {
                ModernizeError::io(format!("failed reading Clippy JSON from {source_name}"), e)
            })? {
                BoundedLineRead::Eof => break,
                BoundedLineRead::Line(l) => l,
                BoundedLineRead::LineTooLong { max_bytes } => {
                    return Err(ModernizeError::Usage(format!(
                        "`--clippy-messages` ({source_name} line {}) exceeds the {max_bytes}-byte line limit",
                        line_idx + 1
                    )));
                }
                BoundedLineRead::StreamTooLarge { max_bytes } => {
                    return Err(ModernizeError::Usage(format!(
                        "`--clippy-messages` ({source_name}) exceeds the {max_bytes}-byte stream limit"
                    )));
                }
                BoundedLineRead::NonUtf8 => {
                    return Err(ModernizeError::Usage(format!(
                        "`--clippy-messages` ({source_name} line {}) is not valid UTF-8",
                        line_idx + 1
                    )));
                }
            };

            let raw_str = if line_idx == 0 {
                strip_utf8_bom(&line)
            } else {
                line.as_str()
            };
            let trimmed = raw_str.trim();
            line_idx += 1;
            if trimmed.is_empty() {
                continue;
            }

            let maybe_diag: Option<Diagnostic> = match serde_json::from_str::<Message>(trimmed) {
                Ok(Message::CompilerMessage(cm)) => Some(cm.message),
                Ok(_) => None,
                Err(_) => match serde_json::from_str::<Diagnostic>(trimmed) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        return Err(ModernizeError::Usage(format!(
                            "invalid JSON in `--clippy-messages` ({source_name} line {line_idx}): {e}",
                        )));
                    }
                },
            };

            if let Some(diag) = maybe_diag {
                index.ingest_diagnostic(&diag, canon_root.as_ref(), ws_root, cwd);
            }
        }

        Ok(index)
    }

    fn ingest_diagnostic(
        &mut self,
        diag: &Diagnostic,
        canon_root: Option<&CanonicalRoot>,
        ws_root: &Path,
        cwd: &Path,
    ) {
        if matches!(
            diag.level,
            DiagnosticLevel::Ice | DiagnosticLevel::FailureNote
        ) {
            return;
        }
        let Some(lint_code) = diag.code.as_ref().and_then(|c| {
            let raw = c.code.trim();
            raw.starts_with("clippy::")
                .then(|| normalize_clippy_lint_name(raw))
        }) else {
            return;
        };

        let mut spans_by_rel_path: BTreeMap<String, Vec<ClippySpanEntry>> = BTreeMap::new();
        let has_primary = diag.spans.iter().any(|sp| sp.is_primary);
        for sp in &diag.spans {
            if !has_primary || sp.is_primary {
                collect_diag_span(sp, canon_root, ws_root, cwd, &mut spans_by_rel_path);
            }
        }
        for child in &diag.children {
            if child.level != DiagnosticLevel::Help {
                continue;
            }
            for sp in &child.spans {
                if sp.suggested_replacement.is_some() || sp.suggestion_applicability.is_some() {
                    collect_diag_span(sp, canon_root, ws_root, cwd, &mut spans_by_rel_path);
                }
            }
        }

        if spans_by_rel_path.is_empty() {
            return;
        }

        let diag_idx = self.diags.len();
        for rel in spans_by_rel_path.keys() {
            self.diags_by_rel_path
                .entry(rel.clone())
                .or_default()
                .push(diag_idx);
        }
        self.diags.push(ParsedClippyDiag {
            lint_code,
            spans_by_rel_path,
        });
    }

    fn overlaps_with_same_fix(&self, finding: &WorkspaceFinding) -> bool {
        let Some(diag_indices) = self.diags_by_rel_path.get(&finding.rel_path) else {
            return false;
        };
        if !finding
            .clippy_lints
            .iter()
            .any(|cl| cl.relation == ClippyRelation::SameFix)
        {
            return false;
        }

        let same_fix_lints: Vec<String> = finding
            .clippy_lints
            .iter()
            .filter(|cl| cl.relation == ClippyRelation::SameFix)
            .map(|cl| normalize_clippy_lint_name(&cl.name))
            .collect();

        for &d_idx in diag_indices {
            let diag = &self.diags[d_idx];
            if !same_fix_lints.iter().any(|l| l == &diag.lint_code) {
                continue;
            }
            let Some(spans) = diag.spans_by_rel_path.get(&finding.rel_path) else {
                continue;
            };
            let span_overlaps = spans.iter().any(|sp| {
                if sp.byte_range.start < sp.byte_range.end {
                    sp.byte_range.start < finding.byte_range.end
                        && finding.byte_range.start < sp.byte_range.end
                } else {
                    sp.line_start <= finding.end.line && finding.start.line <= sp.line_end
                }
            });
            if span_overlaps {
                return true;
            }
        }

        false
    }
}

fn collect_diag_span(
    sp: &DiagnosticSpan,
    canon_root: Option<&CanonicalRoot>,
    ws_root: &Path,
    cwd: &Path,
    spans_by_rel_path: &mut BTreeMap<String, Vec<ClippySpanEntry>>,
) {
    let Some(rel) = normalize_clippy_span_file_name(&sp.file_name, canon_root, ws_root, cwd) else {
        return;
    };
    spans_by_rel_path
        .entry(rel)
        .or_default()
        .push(ClippySpanEntry {
            byte_range: (sp.byte_start as usize)..(sp.byte_end as usize),
            line_start: sp.line_start,
            line_end: sp.line_end,
        });
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn normalize_clippy_span_file_name(
    raw_file: &str,
    canon_root: Option<&CanonicalRoot>,
    ws_root: &Path,
    cwd: &Path,
) -> Option<String> {
    let p = Path::new(raw_file);
    let Some(root) = canon_root else {
        if p.is_absolute() {
            let rel = p.strip_prefix(ws_root).ok()?;
            return Some(normalize_rel_path_unix(&rel.to_string_lossy()));
        }
        return (!has_parent_dir_component(p)).then(|| normalize_rel_path_unix(raw_file));
    };

    if p.is_absolute() {
        let contained = root.contain(p).ok()?;
        let rel = contained.relative_to(root)?;
        return Some(normalize_rel_path_unix(&rel.to_string_lossy()));
    }

    match root.contain(p) {
        Ok(contained) => {
            let rel = contained.relative_to(root)?;
            return Some(normalize_rel_path_unix(&rel.to_string_lossy()));
        }
        Err(PathContainmentError::EscapesRoot { .. }) => return None,
        Err(_) => {}
    }

    let from_cwd = cwd.join(p);
    match root.contain(&from_cwd) {
        Ok(contained) => {
            let rel = contained.relative_to(root)?;
            return Some(normalize_rel_path_unix(&rel.to_string_lossy()));
        }
        Err(PathContainmentError::EscapesRoot { .. }) => return None,
        Err(_) => {}
    }

    (!has_parent_dir_component(p)).then(|| normalize_rel_path_unix(raw_file))
}

/// Options controlling optional post-scan deduplication and slicing.
#[derive(Debug, Clone, Copy, Default)]
pub struct PostScanFilterOptions<'a> {
    pub clippy_index: Option<&'a ClippyMessagesIndex>,
    pub resolved_diff: Option<&'a ResolvedDiff>,
    /// Inclusive lower bound (`--since <1.NN>`) applied strictly after intra-file conflict resolution.
    pub since_filter: Option<RustMinorVersion>,
}

/// Applies post-scan filtering stages in strict order:
/// 1. Clippy deduplication (`--clippy-messages` `same-fix` lint + span overlap, plus suppressed `same-fix` lints),
/// 2. Owner `keep` suppressions (`[keep."<path>"]`, `[[keep-entry]]`, and inline `// cargo-modernize: keep`) on all
///    scanned-file findings **before** `--since` and `--diff` slicing,
/// 3. `stale-fingerprint` detection & unused-`keep` audit scoped strictly to scanned `(file, rule)` pairs
///    (excluding rules filtered out by `--since`),
/// 4. Final `--since` (`f.since >= min_since`) and `--diff` line-range filters.
pub fn apply_post_scan_filters(
    report: &mut WorkspaceScanReport,
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    scope: &ScanScope,
    opts: PostScanFilterOptions<'_>,
) {
    for fk in report.inline_keeps_by_file.values() {
        for w in &fk.warnings {
            report.warnings.push(w.clone());
        }
    }

    let rule_since_bounds = opts
        .since_filter
        .map(|_| build_rule_since_bounds_lookup(catalog));
    let pipeline = PostScanPipeline {
        ws,
        catalog,
        scope,
        opts,
        rule_since_bounds: rule_since_bounds.as_ref(),
    };

    let raw_findings = std::mem::take(&mut report.findings);
    let after_clippy = pipeline.dedup_clippy(raw_findings, &mut report.stats);

    let all_keep_rules = config.all_keep_rules();
    let keep_outcome = pipeline.apply_keeps(
        after_clippy,
        &all_keep_rules,
        &report.inline_keeps_by_file,
        &mut report.stats,
    );

    pipeline.audit_stale_and_unused_keeps(
        &keep_outcome,
        &report.inline_keeps_by_file,
        &report.scanned_file_rules,
        &mut report.warnings,
        &mut report.stats,
    );

    report.findings = pipeline.slice_since_and_diff(keep_outcome.after_keep, &mut report.stats);
}

struct PostScanPipeline<'a> {
    ws: &'a WorkspaceModel,
    catalog: &'a CatalogBundle,
    scope: &'a ScanScope,
    opts: PostScanFilterOptions<'a>,
    rule_since_bounds: Option<&'a FxHashMap<&'a str, (RustMinorVersion, RustMinorVersion)>>,
}

struct KeepSuppressionOutcome<'a> {
    after_keep: Vec<WorkspaceFinding>,
    all_keep_rules: &'a [&'a ResolvedKeepRule],
    config_keep_hit_counts: Vec<usize>,
    inline_keep_hit_flags: FxHashMap<&'a str, Vec<bool>>,
}

impl<'a> PostScanPipeline<'a> {
    #[inline]
    fn in_slice_or_full(&self, f: &WorkspaceFinding) -> bool {
        self.opts.since_filter.is_none_or(|min_s| f.since >= min_s)
            && self
                .opts
                .resolved_diff
                .is_none_or(|d| d.matches_finding(&f.rel_path, f.start.line, f.end.line))
    }

    fn rule_included_in_since_audit(&self, canonical_id: &str) -> bool {
        let Some(min_s) = self.opts.since_filter else {
            return true;
        };
        self.rule_since_bounds
            .and_then(|m| m.get(canonical_id))
            .is_some_and(|&(base_s, _)| base_s >= min_s)
    }

    fn dedup_clippy(
        &self,
        findings: Vec<WorkspaceFinding>,
        stats: &mut WorkspaceScanStats,
    ) -> Vec<WorkspaceFinding> {
        let mut after_clippy = Vec::with_capacity(findings.len());
        for f in findings {
            let hidden_by_allow = f.clippy_lints.iter().any(|cl| {
                cl.relation == ClippyRelation::SameFix
                    && f.allowed_clippy_lints
                        .contains(&normalize_clippy_lint_name(&cl.name))
            });
            if hidden_by_allow {
                if self.in_slice_or_full(&f) {
                    stats.suppressed_by_clippy_allow += 1;
                    stats.suppressed_by_clippy += 1;
                }
                continue;
            }

            if let Some(cidx) = self.opts.clippy_index
                && cidx.overlaps_with_same_fix(&f)
            {
                if self.in_slice_or_full(&f) {
                    stats.suppressed_by_clippy_messages += 1;
                    stats.suppressed_by_clippy += 1;
                }
                continue;
            }

            after_clippy.push(f);
        }
        after_clippy
    }

    fn apply_keeps<'k>(
        &self,
        after_clippy: Vec<WorkspaceFinding>,
        all_keep_rules: &'k [&'k ResolvedKeepRule],
        inline_keeps_by_file: &'k BTreeMap<String, FileInlineKeeps>,
        stats: &mut WorkspaceScanStats,
    ) -> KeepSuppressionOutcome<'k> {
        let mut config_keep_hit_counts = vec![0usize; all_keep_rules.len()];
        let mut inline_keep_hit_flags: FxHashMap<&'k str, Vec<bool>> =
            FxHashMap::with_capacity_and_hasher(inline_keeps_by_file.len(), Default::default());
        for (rel_path, fk) in inline_keeps_by_file {
            inline_keep_hit_flags.insert(rel_path.as_str(), vec![false; fk.entries.len()]);
        }

        let keep_index =
            (!all_keep_rules.is_empty()).then(|| build_keep_rule_index(all_keep_rules));

        let mut after_keep = Vec::with_capacity(after_clippy.len());
        for f in after_clippy {
            let mut suppressed = false;

            if let Some(ref index) = keep_index {
                if let Some(bucket) = index.get(f.rule_id.as_str()) {
                    match_keep_bucket(
                        bucket,
                        all_keep_rules,
                        &f,
                        &mut config_keep_hit_counts,
                        &mut suppressed,
                    );
                }
                for (alias_pos, alias) in f.rule_aliases.iter().enumerate() {
                    if alias == &f.rule_id
                        || f.rule_aliases[..alias_pos].iter().any(|prev| prev == alias)
                    {
                        continue;
                    }
                    if let Some(bucket) = index.get(alias.as_str()) {
                        match_keep_bucket(
                            bucket,
                            all_keep_rules,
                            &f,
                            &mut config_keep_hit_counts,
                            &mut suppressed,
                        );
                    }
                }
            }

            if let Some(fk) = inline_keeps_by_file.get(&f.rel_path) {
                for (e_idx, entry) in fk.entries.iter().enumerate() {
                    if entry.matches_site(
                        fk,
                        &f.rule_id,
                        &f.rule_aliases,
                        f.start.line,
                        f.end.line,
                        &f.enclosing_anchor_lines,
                    ) {
                        if let Some(flags) = inline_keep_hit_flags.get_mut(f.rel_path.as_str()) {
                            flags[e_idx] = true;
                        }
                        suppressed = true;
                    }
                }
            }

            if suppressed {
                if self.in_slice_or_full(&f) {
                    stats.suppressed_by_keep += 1;
                }
            } else {
                after_keep.push(f);
            }
        }

        KeepSuppressionOutcome {
            after_keep,
            all_keep_rules,
            config_keep_hit_counts,
            inline_keep_hit_flags,
        }
    }

    fn audit_stale_and_unused_keeps(
        &self,
        outcome: &KeepSuppressionOutcome<'_>,
        inline_keeps_by_file: &BTreeMap<String, FileInlineKeeps>,
        scanned_file_rules: &ScannedFileRules,
        warnings: &mut Vec<String>,
        stats: &mut WorkspaceScanStats,
    ) {
        let has_inline_entries = inline_keeps_by_file
            .values()
            .any(|fk| !fk.entries.is_empty());
        if outcome.all_keep_rules.is_empty() && !has_inline_entries {
            return;
        }

        let canonical_rule_map = build_canonical_rule_lookup(self.catalog);
        let canon_ws = CanonicalRoot::try_new(&self.ws.workspace_root).ok();
        let ws_base = canon_ws
            .as_ref()
            .map_or(self.ws.workspace_root.as_path(), CanonicalRoot::as_path);
        let keep_scan_env = KeepScanCheckEnv {
            canon_ws: canon_ws.as_ref(),
            ws_base,
            scope: self.scope,
            has_since_filter: self.opts.since_filter.is_some(),
            scanned_file_rules,
        };
        let mut exact_rel_cache: FxHashMap<(&Path, &str), Option<String>> = FxHashMap::default();
        let mut cfg_rel_cache: FxHashMap<&Path, String> = FxHashMap::default();
        let mut after_keep_by_rule: Option<FxHashMap<&str, Vec<usize>>> = None;

        for (k_idx, k) in outcome.all_keep_rules.iter().enumerate() {
            if outcome.config_keep_hit_counts[k_idx] > 0 {
                continue;
            }
            let Some(&canonical_rule_id) = canonical_rule_map.get(k.rule_id.as_str()) else {
                continue;
            };

            if !was_keep_target_scanned(k, canonical_rule_id, &keep_scan_env, &mut exact_rel_cache)
            {
                continue;
            }

            let cfg_rel = cfg_rel_cache
                .entry(k.config_file.as_path())
                .or_insert_with(|| to_ws_rel_display(canon_ws.as_ref(), ws_base, &k.config_file))
                .clone();

            if let Some(ref old_fp) = k.fingerprint {
                let by_rule = after_keep_by_rule
                    .get_or_insert_with(|| build_after_keep_rule_index(&outcome.after_keep));
                let candidates: Vec<&WorkspaceFinding> = by_rule
                    .get(k.rule_id.trim())
                    .map(|indices| {
                        indices
                            .iter()
                            .filter_map(|&f_idx| outcome.after_keep.get(f_idx))
                            .filter(|f| {
                                self.opts.since_filter.is_none_or(|min_s| f.since >= min_s)
                                    && config_keep_matches_finding_after_rule(k, f, false)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if candidates.len() == 1 {
                    let target = candidates[0];
                    let scope_suffix = k
                        .scope_selector
                        .as_deref()
                        .map(|s| format!("@{s}"))
                        .unwrap_or_default();
                    let notice = StaleFingerprintNotice {
                        config_file: cfg_rel.clone(),
                        rel_path: target.rel_path.clone(),
                        rule_id: target.rule_id.clone(),
                        scope_selector: k.scope_selector.clone(),
                        old_fingerprint: old_fp.clone(),
                        new_fingerprint_short: target.fingerprint.short_hex().to_string(),
                        new_fingerprint_full: target.fingerprint.as_str().to_string(),
                        line: target.start.line,
                    };
                    warnings.push(format!(
                        "stale-fingerprint in {cfg_rel}: `{}{scope_suffix}` at {}:{} now has fingerprint `{}` (short `{}`), configured `{old_fp}`",
                        target.rule_id,
                        target.rel_path,
                        target.start.line,
                        notice.new_fingerprint_full,
                        notice.new_fingerprint_short
                    ));
                    stats.stale_fingerprints.push(notice);
                    stats.stale_fingerprint_count += 1;
                    continue;
                }
            }

            if !self.rule_included_in_since_audit(canonical_rule_id) {
                continue;
            }

            let scope_suffix = k
                .scope_selector
                .as_deref()
                .map(|s| format!("@{s}"))
                .unwrap_or_default();
            let desc = format!(
                "{cfg_rel}: {} {}{scope_suffix}",
                k.rel_path_pattern, k.rule_id
            );
            stats.unused_keeps.push(desc);
            stats.unused_keep_count += 1;
        }

        for (rel_path, fk) in inline_keeps_by_file {
            let hit_flags = outcome.inline_keep_hit_flags.get(rel_path.as_str());
            for (e_idx, entry) in fk.entries.iter().enumerate() {
                if hit_flags
                    .and_then(|v| v.get(e_idx))
                    .copied()
                    .unwrap_or(false)
                {
                    continue;
                }
                let line_relevant = self.opts.resolved_diff.is_none_or(|d| {
                    d.matches_finding(rel_path, entry.line_no, entry.line_no.saturating_add(2))
                });
                if !line_relevant {
                    continue;
                }
                let any_scanned = entry.rule_selectors.iter().any(|sel| {
                    canonical_rule_map.get(sel.as_str()).is_some_and(|&cid| {
                        self.rule_included_in_since_audit(cid)
                            && scanned_file_rules.contains_file_rule(rel_path, cid)
                    })
                });
                if any_scanned {
                    let desc = format!(
                        "{rel_path}:{} {}",
                        entry.line_no,
                        entry.rule_selectors.join(",")
                    );
                    stats.unused_keeps.push(desc);
                    stats.unused_keep_count += 1;
                }
            }
        }
    }

    fn slice_since_and_diff(
        &self,
        mut after_keep: Vec<WorkspaceFinding>,
        stats: &mut WorkspaceScanStats,
    ) -> Vec<WorkspaceFinding> {
        if let Some(min_since) = self.opts.since_filter {
            after_keep.retain(|f| f.since >= min_since);
            stats.off_by_default_rule_sites.retain(|rule_id, _| {
                self.rule_since_bounds
                    .and_then(|m| m.get(rule_id.as_str()))
                    .is_none_or(|&(_, max_s)| max_s >= min_since)
            });
        }
        if let Some(diff) = self.opts.resolved_diff {
            after_keep.retain(|f| diff.matches_finding(&f.rel_path, f.start.line, f.end.line));
        }

        stats.has_placeholders_count = after_keep
            .iter()
            .filter(|f| f.applicability == Some(Applicability::HasPlaceholders))
            .count();
        after_keep
    }
}

#[derive(Default)]
struct RuleKeepBucket {
    exact_by_disk_path: FxHashMap<PathBuf, Vec<usize>>,
    fallback: Vec<usize>,
}

fn build_keep_rule_index<'k>(
    all_keep_rules: &[&'k ResolvedKeepRule],
) -> FxHashMap<&'k str, RuleKeepBucket> {
    let mut index: FxHashMap<&'k str, RuleKeepBucket> = FxHashMap::default();
    for (k_idx, k) in all_keep_rules.iter().enumerate() {
        let bucket = index.entry(k.rule_id.trim()).or_default();
        if let Some(exact_path) = k.exact_disk_path_key() {
            bucket
                .exact_by_disk_path
                .entry(exact_path)
                .or_default()
                .push(k_idx);
        } else {
            bucket.fallback.push(k_idx);
        }
    }
    index
}

fn match_keep_bucket(
    bucket: &RuleKeepBucket,
    all_keep_rules: &[&ResolvedKeepRule],
    f: &WorkspaceFinding,
    config_keep_hit_counts: &mut [usize],
    suppressed: &mut bool,
) {
    let can_use_exact_index = f
        .disk_path
        .to_str()
        .is_some_and(|s| cfg!(windows) || !s.contains('\\'));
    if can_use_exact_index {
        if let Some(exact_indices) = bucket.exact_by_disk_path.get(&f.disk_path) {
            for &k_idx in exact_indices {
                if config_keep_matches_finding_after_rule(all_keep_rules[k_idx], f, true) {
                    config_keep_hit_counts[k_idx] += 1;
                    *suppressed = true;
                }
            }
        }
    } else {
        for exact_indices in bucket.exact_by_disk_path.values() {
            for &k_idx in exact_indices {
                if config_keep_matches_finding_after_rule(all_keep_rules[k_idx], f, true) {
                    config_keep_hit_counts[k_idx] += 1;
                    *suppressed = true;
                }
            }
        }
    }
    for &k_idx in &bucket.fallback {
        if config_keep_matches_finding_after_rule(all_keep_rules[k_idx], f, true) {
            config_keep_hit_counts[k_idx] += 1;
            *suppressed = true;
        }
    }
}

fn build_after_keep_rule_index(after_keep: &[WorkspaceFinding]) -> FxHashMap<&str, Vec<usize>> {
    let mut index: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
    for (f_idx, f) in after_keep.iter().enumerate() {
        index.entry(f.rule_id.as_str()).or_default().push(f_idx);
        for (alias_pos, alias) in f.rule_aliases.iter().enumerate() {
            if alias == &f.rule_id || f.rule_aliases[..alias_pos].iter().any(|prev| prev == alias) {
                continue;
            }
            index.entry(alias.as_str()).or_default().push(f_idx);
        }
    }
    index
}

fn config_keep_matches_finding_after_rule(
    k: &ResolvedKeepRule,
    f: &WorkspaceFinding,
    require_fingerprint: bool,
) -> bool {
    if !k.matches_disk_path(&f.disk_path) {
        return false;
    }
    if let Some(ref sel) = k.scope_selector
        && !scope_chain_matches_selector(&f.scope_chain, sel)
    {
        return false;
    }
    if let Some(ref sub) = k.contains {
        let matched = f.matched_text.contains(sub.as_str())
            || f.context_lines
                .iter()
                .any(|(_, l)| l.contains(sub.as_str()));
        if !matched {
            return false;
        }
    }
    if require_fingerprint && let Some(ref fp) = k.fingerprint {
        return f.fingerprint.matches_prefix(fp);
    }
    true
}

#[cfg(test)]
fn config_keep_matches_finding(
    k: &ResolvedKeepRule,
    f: &WorkspaceFinding,
    require_fingerprint: bool,
) -> bool {
    rule_name_matches(&k.rule_id, &f.rule_id, &f.rule_aliases)
        && config_keep_matches_finding_after_rule(k, f, require_fingerprint)
}

fn rule_name_matches(selector: &str, rule_id: &str, aliases: &[String]) -> bool {
    let s = selector.trim();
    s == rule_id || aliases.iter().any(|a| a == s)
}

fn build_canonical_rule_lookup(catalog: &CatalogBundle) -> FxHashMap<&str, &str> {
    let mut map = FxHashMap::default();
    for r in &catalog.ast_rules {
        let id = r.meta.id.as_str();
        map.insert(id, id);
        for a in &r.meta.aliases {
            map.insert(a.as_str(), id);
        }
    }
    for mr in &catalog.manifest_rules {
        let id = mr.id.as_str();
        map.insert(id, id);
        for a in &mr.aliases {
            map.insert(a.as_str(), id);
        }
    }
    for tr in &catalog.text_rules {
        let id = tr.spec.id.as_str();
        map.insert(id, id);
        for a in &tr.spec.aliases {
            map.insert(a.as_str(), id);
        }
    }
    map
}

fn build_rule_since_bounds_lookup(
    catalog: &CatalogBundle,
) -> FxHashMap<&str, (RustMinorVersion, RustMinorVersion)> {
    let mut map = FxHashMap::default();
    for r in &catalog.ast_rules {
        let mut max_s = r.meta.since;
        if let Some(cs) = r.meta.const_since {
            max_s = max_s.max(cs);
        }
        map.insert(r.meta.id.as_str(), (r.meta.since, max_s));
    }
    for mr in &catalog.manifest_rules {
        map.insert(mr.id.as_str(), (mr.since, mr.since));
    }
    for tr in &catalog.text_rules {
        map.insert(tr.spec.id.as_str(), (tr.spec.since, tr.spec.since));
    }
    map
}

struct KeepScanCheckEnv<'a> {
    canon_ws: Option<&'a CanonicalRoot>,
    ws_base: &'a Path,
    scope: &'a ScanScope,
    has_since_filter: bool,
    scanned_file_rules: &'a ScannedFileRules,
}

fn was_keep_target_scanned<'k>(
    k: &'k ResolvedKeepRule,
    canonical_rule_id: &str,
    env: &KeepScanCheckEnv<'_>,
    exact_rel_cache: &mut FxHashMap<(&'k Path, &'k str), Option<String>>,
) -> bool {
    if !k.is_glob() {
        let exact_ws_rel = exact_rel_cache
            .entry((k.base_dir.as_path(), k.norm_rel_path_pattern()))
            .or_insert_with(|| {
                env.canon_ws
                    .and_then(|root| k.exact_workspace_rel_path_in(root))
            });
        let Some(exact_ws_rel) = exact_ws_rel.as_deref() else {
            return false;
        };
        return env
            .scanned_file_rules
            .contains_file_rule(exact_ws_rel, canonical_rule_id);
    }

    if env.scope.is_narrowed() || env.has_since_filter {
        return false;
    }
    env.scanned_file_rules
        .any_file_with_rule(canonical_rule_id, |rel| {
            k.matches_disk_path(&env.ws_base.join(rel))
        })
}

fn to_ws_rel_display(canon_root: Option<&CanonicalRoot>, ws_base: &Path, path: &Path) -> String {
    if let Some(root) = canon_root
        && let Ok(contained) = root.contain(path)
        && let Some(rel) = contained.relative_to(root)
    {
        return normalize_rel_path_unix(&rel.to_string_lossy());
    }
    if let Ok(rel) = path.strip_prefix(ws_base) {
        normalize_rel_path_unix(&rel.to_string_lossy())
    } else {
        path.to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_keep_comments_preserving_kebab_case_rule_ids_and_bom() {
        let src =
            "\u{FEFF}// cargo-modernize: keep duration-coarser-unit — retry ladder stays in seconds
#[cfg(unix)]
assert_eq!(
    compute_delay(),
    Duration::from_secs(300),
);
let bad = 1; // cargo-modernize: keep missing-reason-rule
";
        let fk = extract_file_inline_keeps(src, "src/lib.rs", RuleTrack::Ast);
        assert_eq!(fk.entries.len(), 1);
        assert_eq!(fk.entries[0].line_no, 1);
        assert_eq!(fk.entries[0].rule_selectors, vec!["duration-coarser-unit"]);
        assert_eq!(fk.entries[0].reason, "retry ladder stays in seconds");
        assert_eq!(fk.line_kinds[0], LineTriviaKind::CommentOrAttr);
        assert!(fk.has_only_comments_or_attrs_between(1, 3));
        assert_eq!(fk.warnings.len(), 1);
    }

    #[test]
    fn clippy_messages_ingests_error_level_clippy_lints_with_bom_and_enforces_limits() {
        let clippy_line = r#"{"message":"use of is_some_and","code":{"code":"clippy::manual_is_variant_and","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","byte_start":10,"byte_end":30,"line_start":2,"line_end":2,"column_start":5,"column_end":25,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"rendered":null}"#;
        let rustc_line = r#"{"message":"mismatched types","code":{"code":"E0308","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","byte_start":40,"byte_end":50,"line_start":4,"line_end":4,"column_start":5,"column_end":15,"is_primary":true,"text":[],"label":null,"suggested_replacement":"is_some_and","suggestion_applicability":null,"expansion":null}],"children":[],"rendered":null}"#;
        let raw_json = format!("\u{FEFF}{clippy_line}\n{rustc_line}\n");
        let ws_root = Path::new("/tmp/ws-nonexistent-synthetic");
        let idx = ClippyMessagesIndex::from_json_str(&raw_json, ws_root, ws_root)
            .expect("valid BOM-prefixed diagnostic lines");
        assert_eq!(idx.diags.len(), 1);
        assert_eq!(idx.diags[0].lint_code, "clippy::manual_is_variant_and");

        let line_err = ClippyMessagesIndex::from_reader_with_limits(
            BufReader::new(raw_json.as_bytes()),
            ws_root,
            ws_root,
            "<mem>",
            64,
            4096,
        )
        .expect_err("line exceeding per-line limit must fail closed");
        assert!(line_err.to_string().contains("line limit"), "{line_err}");

        let stream_err = ClippyMessagesIndex::from_reader_with_limits(
            BufReader::new(raw_json.as_bytes()),
            ws_root,
            ws_root,
            "<mem>",
            1024,
            clippy_line.len() + 10,
        )
        .expect_err("stream exceeding total byte limit must fail closed");
        assert!(
            stream_err.to_string().contains("stream limit"),
            "{stream_err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn clippy_messages_rejects_fifo_and_escaping_symlink_span_paths() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside_dir = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let secret = outside_dir.join("secret.rs");
        fs::write(&secret, "pub fn x() {}\n").expect("write secret");
        let escape_link = ws_dir.join("src/escape.rs");
        symlink(&secret, &escape_link).expect("symlink escape");

        let fifo = ws_dir.join("clippy.pipe");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success());
        let fifo_err = ClippyMessagesIndex::from_path(&fifo, &ws_dir, &ws_dir)
            .expect_err("FIFO must be rejected without blocking");
        assert!(matches!(
            fifo_err,
            ModernizeError::BoundedRead {
                source: BoundedReadError::NotRegularFile,
                ..
            }
        ));

        let escape_json = r#"{"message":"use of is_some_and","code":{"code":"clippy::manual_is_variant_and","explanation":null},"level":"warning","spans":[{"file_name":"src/escape.rs","byte_start":1,"byte_end":10,"line_start":1,"line_end":1,"column_start":1,"column_end":10,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"rendered":null}"#;
        let idx = ClippyMessagesIndex::from_json_str(escape_json, &ws_dir, &ws_dir)
            .expect("valid JSON with escaping span");
        assert!(
            idx.diags.is_empty(),
            "escaping symlink span must not be indexed under workspace root"
        );
    }

    #[test]
    fn indexed_apply_keeps_matches_linear_scan_on_overlapping_exact_glob_alias_and_fingerprint_keeps()
     {
        use crate::config::{CONFIG_FILE_NAME, ConfigLayer};
        use crate::context::{SemverPosition, TargetKind};
        use crate::engine::FindingOrigin;
        use crate::fingerprint::FingerprintV1;
        use crate::rule::{BehaviorSpec, Confidence, RuleDefault, RuleStatus, SemverImpact};
        use crate::scan_scope::{RuleSlotTable, ScannedFileRules};
        use crate::syntax_adapter::{LineCol, RustEdition};
        use crate::workspace::{DiscoveryOptions, WorkspaceModel};
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let tmp = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = tmp.path().join("ws");
        let app_dir = ws_dir.join("crates/app");
        fs::create_dir_all(app_dir.join("src")).expect("mkdir app/src");
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
        )
        .expect("write ws Cargo.toml");
        fs::write(
            app_dir.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.91\"\n",
        )
        .expect("write app Cargo.toml");
        fs::write(app_dir.join("src/lib.rs"), "pub fn placeholder() {}\n").expect("write lib.rs");
        fs::write(app_dir.join("src/other.rs"), "pub fn other() {}\n").expect("write other.rs");

        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover ws");
        let ws_root = ws.workspace_root.clone();
        let pkg_dir = ws.packages[0].pkg_dir.clone();
        let lib_disk = pkg_dir.join("src/lib.rs");
        let other_disk = pkg_dir.join("src/other.rs");

        let mk_finding = |disk_path: PathBuf,
                          rel_path: &str,
                          pkg_rel_path: &str,
                          rule_id: &str,
                          rule_aliases: Vec<String>,
                          scope_chain: &str,
                          matched_text: &str,
                          ordinal: u32,
                          line: usize| {
            let fp = FingerprintV1::compute(
                rule_id,
                "app",
                pkg_rel_path,
                scope_chain,
                matched_text,
                ordinal,
            );
            WorkspaceFinding {
                track: RuleTrack::Ast,
                fingerprint: fp,
                rule_id: rule_id.to_string(),
                rule_aliases,
                since: RustMinorVersion::new(1, 80),
                confidence: Confidence::Exact,
                status: RuleStatus::Stable,
                default: RuleDefault::On,
                message: "msg".to_string(),
                keep_when: None,
                check_condition: None,
                verified_by: None,
                behavior: BehaviorSpec::None,
                semver: SemverImpact::None,
                semver_position: SemverPosition::InternalItem,
                cfg_guarded: false,
                origin: FindingOrigin::Ast,
                applicability: Some(Applicability::MachineApplicable),
                suggested_replacement: None,
                package_id: Some("app".to_string()),
                package_name: "app".to_string(),
                manifest_path: pkg_dir.join("Cargo.toml"),
                target_name: Some("app".to_string()),
                target_kind: Some(TargetKind::Lib),
                target_src_path: Some(lib_disk.clone()),
                target_edition: Some(RustEdition::Edition2024),
                disk_path,
                rel_path: rel_path.to_string(),
                pkg_rel_path: pkg_rel_path.to_string(),
                byte_range: 0..matched_text.len(),
                start: LineCol {
                    byte_offset: 0,
                    line,
                    column: 1,
                },
                end: LineCol {
                    byte_offset: matched_text.len(),
                    line,
                    column: matched_text.len() + 1,
                },
                matched_text: matched_text.to_string(),
                context_lines: vec![(line, matched_text.to_string())],
                scope_chain: scope_chain.to_string(),
                structural_sketch: matched_text.to_string(),
                clippy_lints: Vec::new(),
                allowed_clippy_lints: BTreeSet::new(),
                enclosing_anchor_lines: vec![line],
                msrv_reliable: true,
            }
        };

        let f_dur_overlap = mk_finding(
            lib_disk.clone(),
            "crates/app/src/lib.rs",
            "src/lib.rs",
            "duration-units",
            vec![
                "duration-coarser-unit".to_string(),
                "duration-coarser-unit".to_string(),
            ],
            "fn_a",
            "Duration::from_secs(120)",
            0,
            10,
        );
        let f_bool_fp = mk_finding(
            lib_disk.clone(),
            "crates/app/src/lib.rs",
            "src/lib.rs",
            "bool-ok-or",
            Vec::new(),
            "Window::scan",
            "if b { Ok(()) } else { Err(1) }",
            0,
            20,
        );
        let f_bool_visible = mk_finding(
            lib_disk.clone(),
            "crates/app/src/lib.rs",
            "src/lib.rs",
            "bool-ok-or",
            Vec::new(),
            "Window::other",
            "if c { Ok(()) } else { Err(2) }",
            1,
            30,
        );
        let f_opt_contains = mk_finding(
            other_disk.clone(),
            "crates/app/src/other.rs",
            "src/other.rs",
            "option-is-some-and",
            Vec::new(),
            "check",
            "opt.map_or(false, |KEEP_ME| KEEP_ME > 1)",
            0,
            40,
        );
        let f_stale_alias = mk_finding(
            other_disk.clone(),
            "crates/app/src/other.rs",
            "src/other.rs",
            "duration-units",
            vec!["duration-coarser-unit".to_string()],
            "stale_fn",
            "Duration::from_secs(600)",
            0,
            50,
        );
        #[cfg(unix)]
        let f_backslash_name = mk_finding(
            pkg_dir.join(r"src/weird\file.rs"),
            "crates/app/src/weird/file.rs",
            "src/weird/file.rs",
            "option-is-none-or",
            Vec::new(),
            "weird_fn",
            "opt.map_or(true, |x| x > 1)",
            0,
            60,
        );

        let mut findings = vec![
            f_dur_overlap,
            f_bool_fp.clone(),
            f_bool_visible,
            f_opt_contains,
            f_stale_alias,
        ];
        #[cfg(unix)]
        findings.push(f_backslash_name);

        let ws_cfg_toml = format!(
            r#"[keep."crates/app/src/lib.rs"]
duration-units = "ws exact overlap"
[keep."crates/app/src/lib*.rs"]
duration-units = "glob overlap"
[[keep-entry]]
rule = "bool-ok-or"
path = "crates/app/src/lib.rs"
fingerprint = "{fp}"
reason = "exact fingerprint match"
[[keep-entry]]
rule = "bool-ok-or"
path = "crates/app/src/lib.rs"
scope = "Window::scan"
reason = "overlapping scope match"
[[keep-entry]]
rule = "option-is-some-and"
path = "crates/app/src/other.rs"
contains = "KEEP_ME"
reason = "contains match"
[[keep-entry]]
rule = "duration-coarser-unit"
path = "crates/app/src/other.rs"
scope = "stale_fn"
fingerprint = "deadbeef0123"
reason = "stale alias fingerprint"
[[keep-entry]]
rule = "option-is-none-or"
path = "crates/app/src/weird/file.rs"
reason = "unix backslash filename fallback"
[[keep-entry]]
rule = "bool-ok-or"
path = "crates/app/src/other.rs"
reason = "unused keep"
"#,
            fp = f_bool_fp.fingerprint.short_hex(),
        );
        let pkg_cfg_toml = r#"[keep."src/lib.rs"]
duration-coarser-unit = "pkg alias overlap"
"#;

        let ws_layer = ConfigLayer::from_toml_str(
            &ws_cfg_toml,
            &ws_root.join(CONFIG_FILE_NAME),
            &ws_root,
            "0.3.6",
        )
        .expect("parse ws layer");
        let pkg_layer = ConfigLayer::from_toml_str(
            pkg_cfg_toml,
            &pkg_dir.join(CONFIG_FILE_NAME),
            &pkg_dir,
            "0.3.6",
        )
        .expect("parse pkg layer");
        let mut package_layers = BTreeMap::new();
        package_layers.insert(pkg_dir.clone(), pkg_layer);
        let config = EffectiveConfig {
            workspace_layer: Some(ws_layer),
            package_layers,
            cli_enable: BTreeSet::new(),
            cli_disable: BTreeSet::new(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: false,
        };

        let all_keep_rules = config.all_keep_rules();
        let mut expected_hit_counts = vec![0usize; all_keep_rules.len()];
        let mut expected_after = Vec::new();
        let mut expected_suppressed = 0usize;
        for f in &findings {
            let mut matched = false;
            for (k_idx, k) in all_keep_rules.iter().enumerate() {
                if config_keep_matches_finding(k, f, true) {
                    expected_hit_counts[k_idx] += 1;
                    matched = true;
                }
            }
            if matched {
                expected_suppressed += 1;
            } else {
                expected_after.push(f.fingerprint.as_str().to_string());
            }
        }

        let catalog = CatalogBundle::builtin().expect("builtin catalog");
        let scope = ScanScope::all();
        let pipeline = PostScanPipeline {
            ws: &ws,
            catalog,
            scope: &scope,
            opts: PostScanFilterOptions::default(),
            rule_since_bounds: None,
        };
        let inline_keeps = BTreeMap::new();
        let mut stats = WorkspaceScanStats::default();
        let outcome = pipeline.apply_keeps(findings, &all_keep_rules, &inline_keeps, &mut stats);

        let actual_after: Vec<String> = outcome
            .after_keep
            .iter()
            .map(|f| f.fingerprint.as_str().to_string())
            .collect();
        assert_eq!(actual_after, expected_after);
        assert_eq!(outcome.config_keep_hit_counts, expected_hit_counts);
        assert_eq!(stats.suppressed_by_keep, expected_suppressed);

        let slots = Arc::new(RuleSlotTable::from_catalog(catalog));
        let mut scanned = ScannedFileRules::with_slots(slots);
        scanned.insert("crates/app/src/lib.rs", "duration-units");
        scanned.insert("crates/app/src/lib.rs", "bool-ok-or");
        scanned.insert("crates/app/src/other.rs", "duration-units");
        scanned.insert("crates/app/src/other.rs", "bool-ok-or");

        let mut warnings = Vec::new();
        pipeline.audit_stale_and_unused_keeps(
            &outcome,
            &inline_keeps,
            &scanned,
            &mut warnings,
            &mut stats,
        );
        assert_eq!(
            stats.stale_fingerprint_count, 1,
            "alias-addressed stale fingerprint must still be detected: {warnings:?}"
        );
        assert_eq!(stats.stale_fingerprints[0].rule_id, "duration-units");
        assert_eq!(stats.stale_fingerprints[0].old_fingerprint, "deadbeef0123");
        assert_eq!(
            stats.unused_keep_count, 1,
            "expected exactly 1 unused keep, got: {:?}",
            stats.unused_keeps
        );
        assert!(stats.unused_keeps[0].contains("crates/app/src/other.rs bool-ok-or"));
    }

    #[cfg(unix)]
    #[test]
    fn audit_stale_and_unused_keeps_hoisted_canonical_root_rejects_escaping_symlink() {
        use crate::config::CONFIG_FILE_NAME;
        use crate::scan_scope::scan_workspace;
        use crate::workspace::{DiscoveryOptions, WorkspaceModel};
        use std::collections::BTreeSet;
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside).expect("mkdir outside");

        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"escape-keep\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(ws_dir.join("src/lib.rs"), "pub fn clean() {}\n").expect("write lib.rs");

        let secret = outside.join("secret.rs");
        fs::write(&secret, "pub fn secret() {}\n").expect("write secret");
        symlink(&secret, ws_dir.join("src/escape.rs")).expect("symlink escape");

        fs::write(
            ws_dir.join(CONFIG_FILE_NAME),
            r#"[keep."src/escape.rs"]
bool-ok-or = "escaping symlink must fail closed"
[keep."src/lib.rs"]
bool-ok-or = "first unused keep on lib.rs"
option-is-some-and = "second unused keep on lib.rs"
"#,
        )
        .expect("write config");

        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover ws");
        let catalog = CatalogBundle::builtin().expect("builtin catalog");
        let config = EffectiveConfig::load(
            &ws.workspace_root,
            &[],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("load config");

        let mut report = scan_workspace(&ws, catalog, &config, &ScanScope::all()).expect("scan");
        apply_post_scan_filters(
            &mut report,
            &ws,
            catalog,
            &config,
            &ScanScope::all(),
            PostScanFilterOptions::default(),
        );

        assert_eq!(
            report.stats.unused_keep_count, 2,
            "only the two valid inside keeps on src/lib.rs should be audited as unused: {:?}",
            report.stats.unused_keeps
        );
        assert!(
            report
                .stats
                .unused_keeps
                .iter()
                .all(|entry| !entry.contains("escape.rs") && !entry.contains("outside")),
            "escaping symlink target must never be reported as scanned/unused: {:?}",
            report.stats.unused_keeps
        );
        assert!(
            report
                .stats
                .unused_keeps
                .iter()
                .any(|entry| entry.contains("src/lib.rs bool-ok-or"))
        );
        assert!(
            report
                .stats
                .unused_keeps
                .iter()
                .any(|entry| entry.contains("src/lib.rs option-is-some-and"))
        );
    }
}
