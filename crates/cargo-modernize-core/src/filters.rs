//! Post-scan finding filters: `--clippy-messages` deduplication, suppressed `same-fix`
//! Clippy lints, `[keep."<path>"]` / `[[keep-entry]]` / inline `// cargo-modernize: keep`
//! suppressions, `stale-fingerprint` diagnostics, unused-`keep` audit, and final `--diff`
//! line slicing.

use crate::catalog::CatalogBundle;
use crate::config::{EffectiveConfig, ResolvedKeepRule};
use crate::context::normalize_clippy_lint_name;
use crate::fingerprint::{normalize_pkg_rel_path_unix, scope_chain_matches_selector};
use crate::inventory::RustMinorVersion;
use crate::rule::{Applicability, ClippyRelation};
use crate::scan_scope::{
    RuleTrack, ScanScope, StaleFingerprintNotice, WorkspaceFinding, WorkspaceScanReport,
    WorkspaceScanStats,
};
use crate::vcs::ResolvedDiff;
use crate::workspace::WorkspaceModel;
use cargo_metadata::Message;
use cargo_metadata::diagnostic::{Diagnostic, DiagnosticLevel, DiagnosticSpan};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::ops::Range;
use std::path::Path;

const INLINE_DIRECTIVE_MARKER: &str = "cargo-modernize:";

// ============================================================================
// Inline `// cargo-modernize: keep <id> — <reason>` Extraction
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineTriviaKind {
    Blank,
    CommentOrAttr,
    Code,
}

#[derive(Debug, Clone)]
pub(crate) struct InlineKeepEntry {
    pub line_no: usize,
    pub rule_selectors: Vec<String>,
    #[cfg(test)]
    pub reason: String,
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
        // 1. Same-line comment on `start_line..=end_line`.
        if self.line_no >= start_line && self.line_no <= end_line {
            return true;
        }
        // 2. Immediately preceding comment (allowing contiguous comments/attributes, no blank/code lines)
        //    before `start_line` or any enclosing statement / `MACRO_CALL` / `ATTR` anchor line.
        fk.has_only_comments_or_attrs_between(self.line_no, start_line)
            || enclosing_anchor_lines.iter().any(|&anchor_line| {
                fk.has_only_comments_or_attrs_between(self.line_no, anchor_line)
            })
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct FileInlineKeeps {
    pub entries: Vec<InlineKeepEntry>,
    /// 1-based line classification (`line_kinds[line_no - 1]`) for checking contiguous comment/attr adjacency.
    pub line_kinds: Vec<LineTriviaKind>,
    /// Diagnostics for malformed `cargo-modernize: keep` comments (e.g. missing `<reason>`).
    pub warnings: Vec<String>,
}

impl FileInlineKeeps {
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.warnings.is_empty()
    }

    pub(crate) fn suppresses_finding(
        &self,
        rule_id: &str,
        rule_aliases: &[String],
        start_line: usize,
        end_line: usize,
        enclosing_anchor_lines: &[usize],
    ) -> bool {
        self.entries.iter().any(|entry| {
            entry.matches_site(
                self,
                rule_id,
                rule_aliases,
                start_line,
                end_line,
                enclosing_anchor_lines,
            )
        })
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
/// Uses an O(N) substring prefilter so files without `"cargo-modernize:"` allocate nothing.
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
    if !raw_text.contains("cargo-modernize:") {
        return FileInlineKeeps::default();
    }

    let mut entries = Vec::new();
    let mut line_kinds = Vec::new();
    let mut warnings = Vec::new();
    let mut line_byte_start = 0usize;

    for (idx, raw_line) in raw_text.split('\n').enumerate() {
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
        let body = strip_closing_comment_delims(after_keep.trim());

        match split_inline_keep_rule_and_reason(body) {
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

/// Verifies that `"cargo-modernize:"` at `pos` appears inside a comment on `line` and returns the slice immediately after it.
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

/// Splits `<rule_id[, rule_id2]> <sep> <reason>` where `<sep>` is `—`, `–`, ` -- `, ` - `, or `:`.
/// Preserves single hyphens inside kebab-case rule IDs (`duration-coarser-unit`).
fn split_inline_keep_rule_and_reason(body: &str) -> Option<(&str, &str)> {
    let mut best: Option<(usize, usize)> = None;
    for sep in ["—", "–", " -- ", " - ", ":"] {
        if let Some(idx) = body.find(sep)
            && best.is_none_or(|(b_idx, _)| idx < b_idx)
        {
            best = Some((idx, sep.len()));
        }
    }
    // Also support `<rule>--<reason>` without leading space if `--` is used directly after whitespace.
    if best.is_none()
        && let Some(idx) = body.find("--")
    {
        best = Some((idx, 2));
    }
    let (idx, sep_len) = best?;
    Some((body[..idx].trim(), body[idx + sep_len..].trim()))
}

// ============================================================================
// Clippy JSON Diagnostics Loader & Deduplication (`--clippy-messages`)
// ============================================================================

#[derive(Debug, Clone)]
struct ClippySpanEntry {
    byte_range: Range<usize>,
    line_start: usize,
    line_end: usize,
}

#[derive(Debug, Clone)]
struct ParsedClippyDiag {
    /// Canonical `"clippy::<snake_case>"` lint code.
    lint_code: String,
    spans_by_rel_path: BTreeMap<String, Vec<ClippySpanEntry>>,
}

/// Indexed `cargo clippy --message-format=json` stream for deterministic `same-fix` deduplication.
#[derive(Debug, Clone, Default)]
pub struct ClippyMessagesIndex {
    diags_by_rel_path: BTreeMap<String, Vec<usize>>,
    diags: Vec<ParsedClippyDiag>,
}

impl ClippyMessagesIndex {
    pub fn from_path(
        path: &Path,
        ws_root: &Path,
        cwd: &Path,
    ) -> Result<Self, crate::error::ModernizeError> {
        let file = File::open(path).map_err(|e| {
            crate::error::ModernizeError::io(
                format!(
                    "failed to open `--clippy-messages` file `{}`",
                    path.display()
                ),
                e,
            )
        })?;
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
    ) -> Result<Self, crate::error::ModernizeError> {
        Self::from_reader(BufReader::new(raw.as_bytes()), ws_root, cwd, "<memory>")
    }

    pub fn from_reader<R: BufRead>(
        reader: R,
        ws_root: &Path,
        cwd: &Path,
        source_name: &str,
    ) -> Result<Self, crate::error::ModernizeError> {
        let ws_canon = ws_root
            .canonicalize()
            .unwrap_or_else(|_| ws_root.to_path_buf());
        let mut index = Self::default();

        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| {
                crate::error::ModernizeError::io(
                    format!("failed reading Clippy JSON from {source_name}"),
                    e,
                )
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let maybe_diag: Option<Diagnostic> = match serde_json::from_str::<Message>(trimmed) {
                Ok(Message::CompilerMessage(cm)) => Some(cm.message),
                Ok(_) => None,
                Err(_) => match serde_json::from_str::<Diagnostic>(trimmed) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        return Err(crate::error::ModernizeError::Usage(format!(
                            "invalid JSON in `--clippy-messages` ({source_name} line {}): {e}",
                            line_idx + 1
                        )));
                    }
                },
            };

            let Some(diag) = maybe_diag else {
                continue;
            };
            index.ingest_diagnostic(&diag, &ws_canon, cwd);
        }

        Ok(index)
    }

    fn ingest_diagnostic(&mut self, diag: &Diagnostic, ws_canon: &Path, cwd: &Path) {
        // Drop compiler ICEs, failure notes, and non-Clippy diagnostics (`E0xxx`, syntax errors),
        // while keeping `DiagnosticLevel::Error` with `clippy::*` codes so `-D warnings` and
        // `[lints.clippy] ... = "deny"` still deduplicate Clippy findings.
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
                collect_diag_span(sp, ws_canon, cwd, &mut spans_by_rel_path);
            }
        }
        // Only ingest actionable suggestion spans from `Help` children — skip auxiliary `Note`
        // spans (such as `note: the lint level is defined here`) so non-primary notes never
        // falsely suppress an unrelated finding elsewhere in the file.
        for child in &diag.children {
            if child.level != DiagnosticLevel::Help {
                continue;
            }
            for sp in &child.spans {
                if sp.suggested_replacement.is_some() || sp.suggestion_applicability.is_some() {
                    collect_diag_span(sp, ws_canon, cwd, &mut spans_by_rel_path);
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
    ws_canon: &Path,
    cwd: &Path,
    spans_by_rel_path: &mut BTreeMap<String, Vec<ClippySpanEntry>>,
) {
    let rel = normalize_clippy_span_file_name(&sp.file_name, ws_canon, cwd);
    spans_by_rel_path
        .entry(rel)
        .or_default()
        .push(ClippySpanEntry {
            byte_range: (sp.byte_start as usize)..(sp.byte_end as usize),
            line_start: sp.line_start,
            line_end: sp.line_end,
        });
}

fn normalize_clippy_span_file_name(raw_file: &str, ws_canon: &Path, cwd: &Path) -> String {
    let p = Path::new(raw_file);
    if p.is_absolute() {
        let can = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        if let Ok(rel) = can.strip_prefix(ws_canon) {
            return normalize_pkg_rel_path_unix(&rel.to_string_lossy());
        }
    } else {
        let from_ws = ws_canon.join(p);
        if from_ws.exists()
            && let Ok(can) = from_ws.canonicalize()
            && let Ok(rel) = can.strip_prefix(ws_canon)
        {
            return normalize_pkg_rel_path_unix(&rel.to_string_lossy());
        }
        let from_cwd = cwd.join(p);
        if from_cwd.exists()
            && let Ok(can) = from_cwd.canonicalize()
            && let Ok(rel) = can.strip_prefix(ws_canon)
        {
            return normalize_pkg_rel_path_unix(&rel.to_string_lossy());
        }
    }
    normalize_pkg_rel_path_unix(raw_file)
}

// ============================================================================
// Master Post-Scan Filter Pipeline (`apply_post_scan_filters`)
// ============================================================================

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
    // Emit any malformed inline `cargo-modernize: keep` warnings from scanned files.
    for fk in report.inline_keeps_by_file.values() {
        for w in &fk.warnings {
            report.warnings.push(w.clone());
        }
    }

    let raw_findings = std::mem::take(&mut report.findings);
    let after_clippy = stage_clippy_dedup(raw_findings, &mut report.stats, opts);

    let all_keep_rules = config.all_keep_rules();
    let (after_keep, config_keep_hit_counts, inline_keep_hit_flags) = stage_keep_suppressions(
        after_clippy,
        &all_keep_rules,
        &report.inline_keeps_by_file,
        &mut report.stats,
        opts,
    );

    let rule_since_bounds = opts
        .since_filter
        .map(|_| build_rule_since_bounds_lookup(catalog));

    stage_audit_stale_and_unused_keeps(
        &after_keep,
        &all_keep_rules,
        &config_keep_hit_counts,
        &inline_keep_hit_flags,
        &report.inline_keeps_by_file,
        &report.scanned_file_rules,
        ws,
        catalog,
        scope,
        opts,
        rule_since_bounds.as_ref(),
        &mut report.warnings,
        &mut report.stats,
    );

    report.findings = stage_since_and_diff_slice(
        after_keep,
        &mut report.stats,
        opts,
        rule_since_bounds.as_ref(),
    );
}

#[inline]
fn in_slice_or_full(f: &WorkspaceFinding, opts: PostScanFilterOptions<'_>) -> bool {
    opts.since_filter.is_none_or(|min_s| f.since >= min_s)
        && opts
            .resolved_diff
            .is_none_or(|d| d.matches_finding(&f.rel_path, f.start.line, f.end.line))
}

/// Stage 1: Clippy deduplication (`--clippy-messages` + `same-fix` `allow`/`expect`).
fn stage_clippy_dedup(
    findings: Vec<WorkspaceFinding>,
    stats: &mut WorkspaceScanStats,
    opts: PostScanFilterOptions<'_>,
) -> Vec<WorkspaceFinding> {
    let mut after_clippy = Vec::with_capacity(findings.len());
    for f in findings {
        // 1a. Suppressed `same-fix` Clippy lint (`#[allow]`, `#[expect]`, `#![allow]`, `#![expect]`, `[lints.clippy]`).
        // `ClippyRelation::Risk` is intentionally not hidden.
        let hidden_by_allow = f.clippy_lints.iter().any(|cl| {
            cl.relation == ClippyRelation::SameFix
                && f.allowed_clippy_lints
                    .contains(&normalize_clippy_lint_name(&cl.name))
        });
        if hidden_by_allow {
            if in_slice_or_full(&f, opts) {
                stats.suppressed_by_clippy_allow += 1;
                stats.suppressed_by_clippy += 1;
            }
            continue;
        }

        // 1b. Active Clippy diagnostic overlap in `--clippy-messages`.
        if let Some(cidx) = opts.clippy_index
            && cidx.overlaps_with_same_fix(&f)
        {
            if in_slice_or_full(&f, opts) {
                stats.suppressed_by_clippy_messages += 1;
                stats.suppressed_by_clippy += 1;
            }
            continue;
        }

        after_clippy.push(f);
    }
    after_clippy
}

/// Stage 2: Owner `keep` suppressions across ALL scanned-file findings (BEFORE `--since`/`--diff` slice).
fn stage_keep_suppressions<'a>(
    after_clippy: Vec<WorkspaceFinding>,
    all_keep_rules: &[&ResolvedKeepRule],
    inline_keeps_by_file: &'a BTreeMap<String, FileInlineKeeps>,
    stats: &mut WorkspaceScanStats,
    opts: PostScanFilterOptions<'_>,
) -> (
    Vec<WorkspaceFinding>,
    Vec<usize>,
    FxHashMap<&'a str, Vec<bool>>,
) {
    let mut config_keep_hit_counts = vec![0usize; all_keep_rules.len()];
    let mut inline_keep_hit_flags: FxHashMap<&'a str, Vec<bool>> =
        FxHashMap::with_capacity_and_hasher(inline_keeps_by_file.len(), Default::default());
    for (rel_path, fk) in inline_keeps_by_file {
        inline_keep_hit_flags.insert(rel_path.as_str(), vec![false; fk.entries.len()]);
    }

    let mut after_keep = Vec::with_capacity(after_clippy.len());
    for f in after_clippy {
        let mut suppressed = false;

        // 2a. Check `.cargo-modernize.toml` `[keep."<path>"]` and `[[keep-entry]]` entries.
        for (k_idx, k) in all_keep_rules.iter().enumerate() {
            if config_keep_matches_finding(k, &f, true) {
                config_keep_hit_counts[k_idx] += 1;
                suppressed = true;
            }
        }

        // 2b. Check inline `// cargo-modernize: keep <id> — <reason>` comments in the scanned file.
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
            if in_slice_or_full(&f, opts) {
                stats.suppressed_by_keep += 1;
            }
        } else {
            after_keep.push(f);
        }
    }

    (after_keep, config_keep_hit_counts, inline_keep_hit_flags)
}

/// Stage 3: `stale-fingerprint` detection & unused-`keep` audit (scoped strictly to scanned `(file, rule)`).
#[allow(clippy::too_many_arguments)]
fn stage_audit_stale_and_unused_keeps(
    after_keep: &[WorkspaceFinding],
    all_keep_rules: &[&ResolvedKeepRule],
    config_keep_hit_counts: &[usize],
    inline_keep_hit_flags: &FxHashMap<&str, Vec<bool>>,
    inline_keeps_by_file: &BTreeMap<String, FileInlineKeeps>,
    scanned_file_rules: &BTreeSet<(String, String)>,
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    scope: &ScanScope,
    opts: PostScanFilterOptions<'_>,
    rule_since_bounds: Option<&FxHashMap<&str, (RustMinorVersion, RustMinorVersion)>>,
    warnings: &mut Vec<String>,
    stats: &mut WorkspaceScanStats,
) {
    let has_inline_entries = inline_keeps_by_file
        .values()
        .any(|fk| !fk.entries.is_empty());
    if all_keep_rules.is_empty() && !has_inline_entries {
        return;
    }

    let canonical_rule_map = build_canonical_rule_lookup(catalog);
    let ws_canon = ws
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| ws.workspace_root.clone());

    let rule_included_in_since_audit = |canonical_id: &str| -> bool {
        let Some(min_s) = opts.since_filter else {
            return true;
        };
        rule_since_bounds
            .and_then(|m| m.get(canonical_id))
            .is_some_and(|&(base_s, _)| base_s >= min_s)
    };

    for (k_idx, k) in all_keep_rules.iter().enumerate() {
        if config_keep_hit_counts[k_idx] > 0 {
            continue;
        }
        let Some(&canonical_rule_id) = canonical_rule_map.get(k.rule_id.as_str()) else {
            // Unknown rule ID in current catalog; cannot audit as scanned.
            continue;
        };

        if !was_keep_target_scanned(
            k,
            canonical_rule_id,
            &ws_canon,
            scope,
            opts.since_filter.is_some(),
            scanned_file_rules,
        ) {
            continue;
        }

        let cfg_rel = to_ws_rel_display(&ws_canon, &k.config_file);

        // If `fingerprint` was specified, check whether there is a UNIQUE unsuppressed candidate
        // matching `(path, rule, scope, contains)` ignoring `fingerprint` -> `stale-fingerprint`!
        if let Some(ref old_fp) = k.fingerprint {
            let candidates: Vec<&WorkspaceFinding> = after_keep
                .iter()
                .filter(|f| {
                    opts.since_filter.is_none_or(|min_s| f.since >= min_s)
                        && config_keep_matches_finding(k, f, false)
                })
                .collect();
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

        if !rule_included_in_since_audit(canonical_rule_id) {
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

    // Audit unused inline `keep` comments ONLY on scanned `(rel_path, canonical_rule_id)` pairs!
    for (rel_path, fk) in inline_keeps_by_file {
        let hit_flags = inline_keep_hit_flags.get(rel_path.as_str());
        for (e_idx, entry) in fk.entries.iter().enumerate() {
            if hit_flags
                .and_then(|v| v.get(e_idx))
                .copied()
                .unwrap_or(false)
            {
                continue;
            }
            // Under `--diff`, do not flag inline `keep` comments on untouched lines.
            let line_relevant = opts.resolved_diff.is_none_or(|d| {
                d.matches_finding(rel_path, entry.line_no, entry.line_no.saturating_add(2))
            });
            if !line_relevant {
                continue;
            }
            // Only flag if at least one selector in the comment corresponds to a `(rel_path, rule)` pair
            // scanned in this run and not excluded by `--since`.
            let any_scanned = entry.rule_selectors.iter().any(|sel| {
                canonical_rule_map.get(sel.as_str()).is_some_and(|&cid| {
                    rule_included_in_since_audit(cid)
                        && scanned_file_rules.contains(&(rel_path.clone(), cid.to_string()))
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

/// Stage 4: Final `--since` and `--diff` slices (strictly after conflict resolution & `keep`).
fn stage_since_and_diff_slice(
    mut after_keep: Vec<WorkspaceFinding>,
    stats: &mut WorkspaceScanStats,
    opts: PostScanFilterOptions<'_>,
    rule_since_bounds: Option<&FxHashMap<&str, (RustMinorVersion, RustMinorVersion)>>,
) -> Vec<WorkspaceFinding> {
    if let Some(min_since) = opts.since_filter {
        after_keep.retain(|f| f.since >= min_since);
        stats.off_by_default_rule_sites.retain(|rule_id, _| {
            rule_since_bounds
                .and_then(|m| m.get(rule_id.as_str()))
                .is_none_or(|&(_, max_s)| max_s >= min_since)
        });
    }
    if let Some(diff) = opts.resolved_diff {
        after_keep.retain(|f| diff.matches_finding(&f.rel_path, f.start.line, f.end.line));
    }

    stats.has_placeholders_count = after_keep
        .iter()
        .filter(|f| f.applicability == Some(Applicability::HasPlaceholders))
        .count();
    after_keep
}

fn config_keep_matches_finding(
    k: &ResolvedKeepRule,
    f: &WorkspaceFinding,
    require_fingerprint: bool,
) -> bool {
    if !rule_name_matches(&k.rule_id, &f.rule_id, &f.rule_aliases) {
        return false;
    }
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

fn was_keep_target_scanned(
    k: &ResolvedKeepRule,
    canonical_rule_id: &str,
    ws_canon: &Path,
    scope: &ScanScope,
    has_since_filter: bool,
    scanned_file_rules: &BTreeSet<(String, String)>,
) -> bool {
    if !k.is_glob() {
        let Some(exact_ws_rel) = k.exact_workspace_rel_path(ws_canon) else {
            return false;
        };
        return scanned_file_rules.contains(&(exact_ws_rel, canonical_rule_id.to_string()));
    }

    // Glob `keep` entries can only be declared completely unused when the workspace was NOT narrowed by `--diff`/`-p`/`<paths>`/`--since`.
    if scope.is_narrowed() || has_since_filter {
        return false;
    }
    scanned_file_rules
        .iter()
        .any(|(rel, cid)| cid == canonical_rule_id && k.matches_disk_path(&ws_canon.join(rel)))
}

fn to_ws_rel_display(ws_canon: &Path, path: &Path) -> String {
    let can = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Ok(rel) = can.strip_prefix(ws_canon) {
        normalize_pkg_rel_path_unix(&rel.to_string_lossy())
    } else {
        path.to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_keep_comments_preserving_kebab_case_rule_ids() {
        let src = "\
// cargo-modernize: keep duration-coarser-unit — retry ladder stays in seconds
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
        // Line 2 is `#[cfg(unix)]` (`CommentOrAttr`), so line 1 connects directly to line 3 (`assert_eq!`)!
        assert!(fk.has_only_comments_or_attrs_between(1, 3));
        // Missing reason produces a clear warning and does NOT add a blind suppression!
        assert_eq!(fk.warnings.len(), 1);
    }

    #[test]
    fn clippy_messages_ingests_error_level_clippy_lints_under_deny_warnings_while_dropping_rustc_errors()
     {
        let raw_json = concat!(
            r#"{"message":"use of is_some_and","code":{"code":"clippy::manual_is_variant_and","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","byte_start":10,"byte_end":30,"line_start":2,"line_end":2,"column_start":5,"column_end":25,"is_primary":true,"text":[],"label":null,"suggested_replacement":null,"suggestion_applicability":null,"expansion":null}],"children":[],"rendered":null}"#,
            "\n",
            r#"{"message":"mismatched types","code":{"code":"E0308","explanation":null},"level":"error","spans":[{"file_name":"src/lib.rs","byte_start":40,"byte_end":50,"line_start":4,"line_end":4,"column_start":5,"column_end":15,"is_primary":true,"text":[],"label":null,"suggested_replacement":"is_some_and","suggestion_applicability":null,"expansion":null}],"children":[],"rendered":null}"#,
            "\n"
        );
        let ws_root = Path::new("/tmp/ws");
        let idx = ClippyMessagesIndex::from_json_str(raw_json, ws_root, ws_root)
            .expect("valid diagnostic lines");
        assert_eq!(
            idx.diags.len(),
            1,
            "`level: error` with `clippy::*` must be retained while `E0308` error is dropped"
        );
        assert_eq!(idx.diags[0].lint_code, "clippy::manual_is_variant_and");
    }
}
