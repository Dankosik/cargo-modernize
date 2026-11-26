//! Post-scan finding filters: `--clippy-messages` deduplication, suppressed `same-fix`
//! Clippy lints, conflict-free `[keep."<path>"]` / `[[keep]]` / inline `// cargo-renew: keep`
//! suppressions, `stale-fingerprint` diagnostics, unused-`keep` audit, and final `--diff`
//! line slicing (`design.md §4.6`, `T05`, `Р2-6`).

use crate::catalog::CatalogBundle;
use crate::config::{EffectiveConfig, ResolvedKeepRule};
use crate::context::normalize_clippy_lint_name;
use crate::fingerprint::{normalize_pkg_rel_path_unix, scope_chain_matches_selector};
use crate::inventory::{InventoryEntry, RustMinorVersion};
use crate::rule::{Applicability, ClippyRelation, InventoryIndex};
use crate::scan_scope::{
    RuleTrack, ScanScope, StaleFingerprintNotice, WorkspaceFinding, WorkspaceScanReport,
};
use crate::vcs::ResolvedDiff;
use crate::workspace::WorkspaceModel;
use cargo_metadata::Message;
use cargo_metadata::diagnostic::{Diagnostic, DiagnosticLevel, DiagnosticSpan};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::ops::Range;
use std::path::Path;

// ============================================================================
// Inline `// cargo-renew: keep <id> — <reason>` Extraction (`T05`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineTriviaKind {
    Blank,
    CommentOrAttr,
    Code,
}

#[derive(Debug, Clone)]
pub struct InlineKeepEntry {
    pub line_no: usize,
    pub rule_selectors: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct FileInlineKeeps {
    pub entries: Vec<InlineKeepEntry>,
    /// 1-based line classification (`line_kinds[line_no - 1]`) for checking contiguous comment/attr adjacency.
    pub line_kinds: Vec<LineTriviaKind>,
    /// Diagnostics for malformed `cargo-renew: keep` comments (e.g. missing `<reason>`).
    pub warnings: Vec<String>,
}

impl FileInlineKeeps {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.warnings.is_empty()
    }

    pub fn suppresses_finding(
        &self,
        rule_id: &str,
        rule_aliases: &[String],
        start_line: usize,
        end_line: usize,
        enclosing_anchor_lines: &[usize],
    ) -> bool {
        self.entries.iter().any(|entry| {
            let rule_ok = entry
                .rule_selectors
                .iter()
                .any(|sel| rule_name_matches(sel, rule_id, rule_aliases));
            if !rule_ok {
                return false;
            }
            if entry.line_no >= start_line && entry.line_no <= end_line {
                return true;
            }
            if self.has_only_comments_or_attrs_between(entry.line_no, start_line) {
                return true;
            }
            enclosing_anchor_lines.iter().any(|&anchor_line| {
                self.has_only_comments_or_attrs_between(entry.line_no, anchor_line)
            })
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

/// Scans `raw_text` for `cargo-renew: keep <rule> — <reason>` inline directives.
/// Uses an $O(N)$ substring prefilter so files without `"cargo-renew:"` allocate nothing.
pub fn extract_file_inline_keeps(
    raw_text: &str,
    rel_path: &str,
    track: RuleTrack,
) -> FileInlineKeeps {
    extract_file_inline_keeps_excluding(raw_text, rel_path, track, &[])
}

/// Scans `raw_text` for inline `cargo-renew: keep` directives, ignoring any occurrence whose byte
/// offset lies inside `excluded_ranges` (e.g., Rust string literals in source/test files).
pub fn extract_file_inline_keeps_excluding(
    raw_text: &str,
    rel_path: &str,
    track: RuleTrack,
    excluded_ranges: &[Range<usize>],
) -> FileInlineKeeps {
    if !raw_text.contains("cargo-renew:") {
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

        if let Some(pos) = line.find("cargo-renew:") {
            let abs_pos = cur_line_start + pos;
            if excluded_ranges
                .iter()
                .any(|r| r.start <= abs_pos && abs_pos < r.end)
            {
                continue;
            }
        }

        let Some(comment_body) = extract_inline_directive_tail(line, track) else {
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
                        "inline `cargo-renew: keep` at {rel_path}:{line_no} is missing a rule id or reason (expected `// cargo-renew: keep <rule> — <reason>`)"
                    ));
                } else {
                    entries.push(InlineKeepEntry {
                        line_no,
                        rule_selectors: selectors,
                        reason: reason.to_string(),
                    });
                }
            }
            None => {
                warnings.push(format!(
                    "inline `cargo-renew: keep` at {rel_path}:{line_no} must include a separator and non-empty reason (e.g. `// cargo-renew: keep <rule> — <reason>`)"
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

/// Finds `"cargo-renew:"` inside a comment on `line` and returns the slice immediately after `"cargo-renew:"`.
fn extract_inline_directive_tail(line: &str, track: RuleTrack) -> Option<&str> {
    let marker = "cargo-renew:";
    let pos = line.find(marker)?;
    let before = &line[..pos];
    let in_comment = match track {
        RuleTrack::Ast => before.contains("//") || before.contains("/*"),
        RuleTrack::Manifest | RuleTrack::Text => {
            before.contains('#') || before.contains("//") || before.contains("<!--")
        }
    };
    if !in_comment {
        return None;
    }
    Some(&line[pos + marker.len()..])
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
    /// Canonical `"clippy::<snake_case>"` if this diagnostic is a Clippy lint.
    lint_code: Option<String>,
    spans_by_rel_path: BTreeMap<String, Vec<ClippySpanEntry>>,
    /// Replacement snippets and help messages emitted by Clippy on this diagnostic.
    suggestion_texts: Vec<String>,
}

/// Indexed `cargo clippy --message-format=json` stream for $O(\text{overlaps})$ deduplication (`T05`).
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
    ) -> Result<Self, crate::error::RenewError> {
        let file = File::open(path).map_err(|e| {
            crate::error::RenewError::io(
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

    pub fn from_json_str(
        raw: &str,
        ws_root: &Path,
        cwd: &Path,
    ) -> Result<Self, crate::error::RenewError> {
        Self::from_reader(BufReader::new(raw.as_bytes()), ws_root, cwd, "<memory>")
    }

    pub fn from_reader<R: BufRead>(
        reader: R,
        ws_root: &Path,
        cwd: &Path,
        source_name: &str,
    ) -> Result<Self, crate::error::RenewError> {
        let ws_canon = ws_root
            .canonicalize()
            .unwrap_or_else(|_| ws_root.to_path_buf());
        let mut index = Self::default();

        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| {
                crate::error::RenewError::io(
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
                        return Err(crate::error::RenewError::Usage(format!(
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
        let lint_code = diag.code.as_ref().and_then(|c| {
            let raw = c.code.trim();
            if raw.starts_with("clippy::") {
                Some(normalize_clippy_lint_name(raw))
            } else {
                None
            }
        });

        // Drop compiler ICEs, failure notes, and non-Clippy `rustc` errors (`E0xxx`, syntax errors),
        // while keeping `DiagnosticLevel::Error` with `clippy::*` codes so `-D warnings` and
        // `[lints.clippy] ... = "deny"` still deduplicate Clippy findings (`Р3-6`).
        if matches!(
            diag.level,
            DiagnosticLevel::Ice | DiagnosticLevel::FailureNote
        ) {
            return;
        }
        if diag.level == DiagnosticLevel::Error && lint_code.is_none() {
            return;
        }

        let mut spans_by_rel_path: BTreeMap<String, Vec<ClippySpanEntry>> = BTreeMap::new();
        let mut suggestion_texts: Vec<String> = Vec::new();

        for sp in &diag.spans {
            collect_diag_span(
                sp,
                ws_canon,
                cwd,
                &mut spans_by_rel_path,
                &mut suggestion_texts,
            );
        }
        for child in &diag.children {
            if child.level == DiagnosticLevel::Help && !child.message.trim().is_empty() {
                suggestion_texts.push(child.message.clone());
            }
            for sp in &child.spans {
                collect_diag_span(
                    sp,
                    ws_canon,
                    cwd,
                    &mut spans_by_rel_path,
                    &mut suggestion_texts,
                );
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
            suggestion_texts,
        });
    }

    fn overlaps_with_same_fix(
        &self,
        finding: &WorkspaceFinding,
        required_api_tokens: &BTreeSet<String>,
    ) -> bool {
        let Some(diag_indices) = self.diags_by_rel_path.get(&finding.rel_path) else {
            return false;
        };

        let same_fix_lints: BTreeSet<String> = finding
            .clippy_lints
            .iter()
            .filter(|cl| cl.relation == ClippyRelation::SameFix)
            .map(|cl| normalize_clippy_lint_name(&cl.name))
            .collect();

        for &d_idx in diag_indices {
            let diag = &self.diags[d_idx];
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
            if !span_overlaps {
                continue;
            }

            // Condition 1: Clippy diagnostic's lint code is declared as `same-fix` on the rule.
            if let Some(ref code) = diag.lint_code
                && same_fix_lints.contains(code)
            {
                return true;
            }

            // Condition 2: Clippy's suggestion/help names an API item from the rule's `requires` entries.
            if !required_api_tokens.is_empty()
                && diag.suggestion_texts.iter().any(|txt| {
                    required_api_tokens
                        .iter()
                        .any(|api_tok| contains_token_at_ident_boundary(txt, api_tok))
                })
            {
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
    suggestion_texts: &mut Vec<String>,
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
    if let Some(ref repl) = sp.suggested_replacement
        && !repl.trim().is_empty()
    {
        suggestion_texts.push(repl.clone());
    }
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

fn contains_token_at_ident_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let h_bytes = haystack.as_bytes();
    let n_bytes = needle.as_bytes();
    let mut start = 0usize;
    while let Some(rel_idx) = haystack[start..].find(needle) {
        let idx = start + rel_idx;
        let end = idx + n_bytes.len();
        let prev_ok = idx == 0 || !is_ident(h_bytes[idx - 1]);
        let next_ok = end == h_bytes.len() || !is_ident(h_bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Builds a map `rule_id -> BTreeSet<api_item_token>` from `catalog` rules and `catalog.inventory`.
fn build_rule_api_tokens_map(catalog: &CatalogBundle) -> BTreeMap<String, BTreeSet<String>> {
    let inv = catalog.inventory.as_ref();
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for r in &catalog.ast_rules {
        let mut toks = BTreeSet::new();
        for req in &r.meta.requires {
            collect_req_tokens(inv, req, &mut toks);
        }
        out.insert(r.meta.id.clone(), toks);
    }

    for mr in &catalog.manifest_rules {
        let mut toks = BTreeSet::new();
        for req in &mr.requires {
            collect_req_tokens(inv, req, &mut toks);
        }
        out.insert(mr.id.clone(), toks);
    }

    out
}

fn collect_req_tokens(inv: &InventoryIndex, req: &str, toks: &mut BTreeSet<String>) {
    if let Some(entry) = inv.by_id.get(req) {
        collect_entry_tokens(entry, toks);
    } else if let Some(entries) = inv.by_feature.get(req) {
        for entry in entries {
            collect_entry_tokens(entry, toks);
        }
    }
}

fn collect_entry_tokens(entry: &InventoryEntry, toks: &mut BTreeSet<String>) {
    for item in &entry.items {
        for m in &item.methods {
            let clean = m.trim();
            if clean.len() >= 3 && !is_overly_generic_api_leaf(clean) {
                toks.insert(clean.to_string());
            }
        }
        for p in &item.paths {
            let segs: Vec<&str> = p.split("::").filter(|s| !s.is_empty()).collect();
            let Some(&leaf) = segs.last() else {
                continue;
            };
            if is_overly_generic_api_leaf(leaf) {
                if segs.len() >= 2 {
                    let parent = segs[segs.len() - 2];
                    toks.insert(format!("{parent}::{leaf}"));
                }
            } else if leaf.len() >= 3 {
                toks.insert(leaf.to_string());
            }
        }
    }
}

fn is_overly_generic_api_leaf(leaf: &str) -> bool {
    matches!(
        leaf,
        "from"
            | "try_from"
            | "into"
            | "try_into"
            | "new"
            | "default"
            | "fmt"
            | "clone"
            | "deref"
            | "deref_mut"
            | "as_ref"
            | "as_mut"
            | "index"
            | "index_mut"
            | "add"
            | "sub"
            | "mul"
            | "div"
            | "rem"
            | "eq"
            | "cmp"
            | "partial_cmp"
            | "hash"
            | "drop"
            | "next"
            | "len"
            | "is_empty"
            | "get"
            | "set"
    )
}

// ============================================================================
// Master Post-Scan Filter Pipeline (`apply_post_scan_filters`)
// ============================================================================

/// Options controlling optional post-scan deduplication and slicing (`T05`, `Р3-6`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PostScanFilterOptions<'a> {
    pub clippy_index: Option<&'a ClippyMessagesIndex>,
    pub resolved_diff: Option<&'a ResolvedDiff>,
    /// Inclusive lower bound (`--since <1.NN>`) applied strictly after intra-file conflict resolution (`Р3-6`).
    pub since_filter: Option<RustMinorVersion>,
}

/// Applies all `T05`/`Р3-6` stages in the mandated architectural order (`design.md §4.6`, `Р2-6`, `Р3-6`):
/// 1. Clippy deduplication (`--clippy-messages` overlap + `same-fix` `allow`/`expect` in code/manifest),
/// 2. Owner `keep` suppressions (`[keep."<path>"]`, `[[keep]]`, and inline `// cargo-renew: keep`) on ALL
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
    let clippy_index = opts.clippy_index;
    let resolved_diff = opts.resolved_diff;
    let since_filter = opts.since_filter;

    // Merge MSRV delta notices & warnings from `--diff` if present.
    if let Some(diff) = resolved_diff {
        for w in &diff.warnings {
            if !report.warnings.contains(w) {
                report.warnings.push(w.clone());
            }
        }
        report.stats.msrv_deltas = diff.msrv_deltas.clone();
    }

    // Emit any malformed inline `cargo-renew: keep` warnings from scanned files.
    for fk in report.inline_keeps_by_file.values() {
        for w in &fk.warnings {
            report.warnings.push(w.clone());
        }
    }

    let in_slice_or_full = |f: &WorkspaceFinding| -> bool {
        since_filter.is_none_or(|min_s| f.since >= min_s)
            && resolved_diff
                .is_none_or(|d| d.matches_finding(&f.rel_path, f.start.line, f.end.line))
    };

    // ------------------------------------------------------------------------
    // Stage 1: Clippy deduplication (`--clippy-messages` + `same-fix` `allow`/`expect`)
    // ------------------------------------------------------------------------
    let api_tokens_map = if clippy_index.is_some() {
        build_rule_api_tokens_map(catalog)
    } else {
        BTreeMap::new()
    };
    let empty_set = BTreeSet::new();

    let mut after_clippy: Vec<WorkspaceFinding> = Vec::with_capacity(report.findings.len());
    for f in report.findings.drain(..) {
        // 1a. Suppressed `same-fix` Clippy lint (`#[allow]`, `#[expect]`, `#![allow]`, `#![expect]`, `[lints.clippy]`).
        // Note: `ClippyRelation::Risk` is intentionally NOT hidden (`design.md §4.6` line 804)!
        let hidden_by_allow = f.clippy_lints.iter().any(|cl| {
            cl.relation == ClippyRelation::SameFix
                && f.allowed_clippy_lints
                    .contains(&normalize_clippy_lint_name(&cl.name))
        });
        if hidden_by_allow {
            if in_slice_or_full(&f) {
                report.stats.suppressed_by_clippy_allow += 1;
                report.stats.suppressed_by_clippy += 1;
            }
            continue;
        }

        // 1b. Active Clippy diagnostic overlap in `--clippy-messages`.
        if let Some(cidx) = clippy_index {
            let req_toks = api_tokens_map.get(&f.rule_id).unwrap_or(&empty_set);
            if cidx.overlaps_with_same_fix(&f, req_toks) {
                if in_slice_or_full(&f) {
                    report.stats.suppressed_by_clippy_messages += 1;
                    report.stats.suppressed_by_clippy += 1;
                }
                continue;
            }
        }

        after_clippy.push(f);
    }

    // ------------------------------------------------------------------------
    // Stage 2: Owner `keep` suppressions across ALL scanned-file findings (BEFORE `--since`/`--diff` slice!)
    // ------------------------------------------------------------------------
    let all_keep_rules: Vec<&ResolvedKeepRule> = config.all_keep_rules();
    let mut config_keep_hit_counts: Vec<usize> = vec![0; all_keep_rules.len()];

    let mut inline_keep_hit_flags: BTreeMap<(String, usize), bool> = BTreeMap::new();
    for (rel_path, fk) in &report.inline_keeps_by_file {
        for (e_idx, _) in fk.entries.iter().enumerate() {
            inline_keep_hit_flags.insert((rel_path.clone(), e_idx), false);
        }
    }

    let mut after_keep: Vec<WorkspaceFinding> = Vec::with_capacity(after_clippy.len());
    for f in after_clippy {
        let mut suppressed = false;

        // 2a. Check `.cargo-renew.toml` `[keep."<path>"]` and `[[keep]]` entries.
        for (k_idx, k) in all_keep_rules.iter().enumerate() {
            if config_keep_matches_finding(k, &f, true) {
                config_keep_hit_counts[k_idx] += 1;
                suppressed = true;
            }
        }

        // 2b. Check inline `// cargo-renew: keep <id> — <reason>` comments in the scanned file.
        if let Some(fk) = report.inline_keeps_by_file.get(&f.rel_path) {
            for (e_idx, entry) in fk.entries.iter().enumerate() {
                if inline_keep_matches_finding(fk, entry, &f) {
                    inline_keep_hit_flags.insert((f.rel_path.clone(), e_idx), true);
                    suppressed = true;
                }
            }
        }

        if suppressed {
            if in_slice_or_full(&f) {
                report.stats.suppressed_by_keep += 1;
            }
        } else {
            after_keep.push(f);
        }
    }

    // ------------------------------------------------------------------------
    // Stage 3: `stale-fingerprint` detection & Unused `keep` audit (scoped to scanned `(file, rule)`!)
    // ------------------------------------------------------------------------
    let canonical_rule_map = build_canonical_rule_lookup(catalog);
    let rule_since_bounds = build_rule_since_bounds_lookup(catalog);
    let ws_canon = ws
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| ws.workspace_root.clone());

    let rule_included_in_since_audit = |canonical_id: &str| -> bool {
        let Some(min_s) = since_filter else {
            return true;
        };
        rule_since_bounds
            .get(canonical_id)
            .is_some_and(|&(base_s, _)| base_s >= min_s)
    };

    for (k_idx, k) in all_keep_rules.iter().enumerate() {
        if config_keep_hit_counts[k_idx] > 0 {
            continue;
        }
        let Some(canonical_rule_id) = canonical_rule_map.get(k.rule_id.as_str()) else {
            // Unknown rule ID in current catalog (e.g. narrowed custom `--rules` dir); cannot audit as scanned.
            continue;
        };

        if !was_keep_target_scanned(
            k,
            canonical_rule_id,
            &ws_canon,
            scope,
            since_filter.is_some(),
            report,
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
                    since_filter.is_none_or(|min_s| f.since >= min_s)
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
                report.warnings.push(format!(
                    "stale-fingerprint in {cfg_rel}: `{}{scope_suffix}` at {}:{} now has fingerprint `{}` (short `{}`), configured `{old_fp}`",
                    target.rule_id,
                    target.rel_path,
                    target.start.line,
                    notice.new_fingerprint_full,
                    notice.new_fingerprint_short
                ));
                report.stats.stale_fingerprints.push(notice);
                report.stats.stale_fingerprint_count += 1;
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
        report.stats.unused_keeps.push(desc);
        report.stats.unused_keep_count += 1;
    }

    // Audit unused inline `keep` comments ONLY on scanned `(rel_path, canonical_rule_id)` pairs!
    for (rel_path, fk) in &report.inline_keeps_by_file {
        for (e_idx, entry) in fk.entries.iter().enumerate() {
            if inline_keep_hit_flags
                .get(&(rel_path.clone(), e_idx))
                .copied()
                .unwrap_or(false)
            {
                continue;
            }
            // Under `--diff`, do not flag inline `keep` comments on untouched lines (`T05`).
            let line_relevant = resolved_diff.is_none_or(|d| {
                d.matches_finding(rel_path, entry.line_no, entry.line_no.saturating_add(2))
            });
            if !line_relevant {
                continue;
            }
            // Only flag if at least one selector in the comment corresponds to a `(rel_path, rule)` pair
            // scanned in this run and not excluded by `--since`.
            let any_scanned = entry.rule_selectors.iter().any(|sel| {
                canonical_rule_map.get(sel.as_str()).is_some_and(|cid| {
                    rule_included_in_since_audit(cid)
                        && report
                            .scanned_file_rules
                            .contains(&(rel_path.clone(), cid.clone()))
                })
            });
            if any_scanned {
                let desc = format!(
                    "{rel_path}:{} {}",
                    entry.line_no,
                    entry.rule_selectors.join(",")
                );
                report.stats.unused_keeps.push(desc);
                report.stats.unused_keep_count += 1;
            }
        }
    }

    // ------------------------------------------------------------------------
    // Stage 4: Final `--since` and `--diff` slices (`T05`/`Р3-6`: strictly AFTER conflict resolution & `keep`!)
    // ------------------------------------------------------------------------
    if let Some(min_since) = since_filter {
        after_keep.retain(|f| f.since >= min_since);
        report.stats.off_by_default_rule_sites.retain(|rule_id, _| {
            rule_since_bounds
                .get(rule_id.as_str())
                .is_none_or(|&(_, max_s)| max_s >= min_since)
        });
    }
    if let Some(diff) = resolved_diff {
        after_keep.retain(|f| diff.matches_finding(&f.rel_path, f.start.line, f.end.line));
    }

    report.stats.has_placeholders_count = after_keep
        .iter()
        .filter(|f| f.applicability == Some(Applicability::HasPlaceholders))
        .count();
    report.findings = after_keep;
}

fn config_keep_matches_finding(
    k: &ResolvedKeepRule,
    f: &WorkspaceFinding,
    require_fingerprint: bool,
) -> bool {
    if !k.matches_disk_path(&f.disk_path) {
        return false;
    }
    if !rule_name_matches(&k.rule_id, &f.rule_id, &f.rule_aliases) {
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

fn inline_keep_matches_finding(
    fk: &FileInlineKeeps,
    entry: &InlineKeepEntry,
    f: &WorkspaceFinding,
) -> bool {
    let rule_ok = entry
        .rule_selectors
        .iter()
        .any(|sel| rule_name_matches(sel, &f.rule_id, &f.rule_aliases));
    if !rule_ok {
        return false;
    }

    // 1. Same-line comment on `start.line..=end.line`.
    if entry.line_no >= f.start.line && entry.line_no <= f.end.line {
        return true;
    }

    // 2. Immediately preceding comment (allowing contiguous comments/attributes in between, NO blank or code lines!)
    //    before `f.start.line` OR before any enclosing statement / `MACRO_CALL` / `ATTR` anchor line!
    if fk.has_only_comments_or_attrs_between(entry.line_no, f.start.line) {
        return true;
    }
    for &anchor_line in &f.enclosing_anchor_lines {
        if fk.has_only_comments_or_attrs_between(entry.line_no, anchor_line) {
            return true;
        }
    }

    false
}

fn rule_name_matches(selector: &str, rule_id: &str, aliases: &[String]) -> bool {
    let s = selector.trim();
    s == rule_id || aliases.iter().any(|a| a == s)
}

fn build_canonical_rule_lookup(catalog: &CatalogBundle) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for r in &catalog.ast_rules {
        map.insert(r.meta.id.clone(), r.meta.id.clone());
        for a in &r.meta.aliases {
            map.insert(a.clone(), r.meta.id.clone());
        }
    }
    for mr in &catalog.manifest_rules {
        map.insert(mr.id.clone(), mr.id.clone());
        for a in &mr.aliases {
            map.insert(a.clone(), mr.id.clone());
        }
    }
    for tr in &catalog.text_rules {
        map.insert(tr.spec.id.clone(), tr.spec.id.clone());
        for a in &tr.spec.aliases {
            map.insert(a.clone(), tr.spec.id.clone());
        }
    }
    map
}

fn build_rule_since_bounds_lookup(
    catalog: &CatalogBundle,
) -> BTreeMap<String, (RustMinorVersion, RustMinorVersion)> {
    let mut map = BTreeMap::new();
    for r in &catalog.ast_rules {
        let mut max_s = r.meta.since;
        if let Some(cs) = r.meta.const_since {
            max_s = max_s.max(cs);
        }
        map.insert(r.meta.id.clone(), (r.meta.since, max_s));
    }
    for mr in &catalog.manifest_rules {
        map.insert(mr.id.clone(), (mr.since, mr.since));
    }
    for tr in &catalog.text_rules {
        map.insert(tr.spec.id.clone(), (tr.spec.since, tr.spec.since));
    }
    map
}

fn was_keep_target_scanned(
    k: &ResolvedKeepRule,
    canonical_rule_id: &str,
    ws_canon: &Path,
    scope: &ScanScope,
    has_since_filter: bool,
    report: &WorkspaceScanReport,
) -> bool {
    if !k.is_glob() {
        let Some(exact_ws_rel) = k.exact_workspace_rel_path(ws_canon) else {
            return false;
        };
        return report
            .scanned_file_rules
            .contains(&(exact_ws_rel, canonical_rule_id.to_string()));
    }

    // Glob `keep` entries can only be declared completely unused when the workspace was NOT narrowed by `--diff`/`-p`/`<paths>`/`--since`.
    if scope.is_narrowed() || has_since_filter {
        return false;
    }
    report
        .scanned_file_rules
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
// cargo-renew: keep duration-coarser-unit — retry ladder stays in seconds
#[cfg(unix)]
assert_eq!(
    compute_delay(),
    Duration::from_secs(300),
);
let bad = 1; // cargo-renew: keep missing-reason-rule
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
        assert_eq!(
            idx.diags[0].lint_code.as_deref(),
            Some("clippy::manual_is_variant_and")
        );
    }
}
