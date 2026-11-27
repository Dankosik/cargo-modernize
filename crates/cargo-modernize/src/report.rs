//! Human-readable `format 1` text report, compact/GitHub Actions formatters,
//! and Cargo `compiler-message` JSON stream.

use cargo_modernize_core::inventory::CrateTier;
use cargo_modernize_core::{
    Applicability, BasisGroup, CatalogBundle, RuleTrack, SpanSuggestionSlot, TargetKind,
    VerifiedBy, WorkspaceFinding, WorkspaceScanReport, WorkspaceScanStats,
    compute_rustfix_deferred_indices,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const TEXT_REPORT_FORMAT_VERSION: u32 = 1;
pub(crate) const TABLE_COLLAPSE_THRESHOLD: usize = 50;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ReportRenderOptions {
    pub summary_only: bool,
    pub is_narrowed: bool,
    pub is_check_mode: bool,
    pub clippy_messages_supplied: bool,
}

// ============================================================================
// Text Formatter (`format 1`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ApplicabilityBucket {
    MachineApplicable,
    MaybeIncorrect,
    HasPlaceholders,
    Unspecified,
    DiagnosticOnly,
}

impl ApplicabilityBucket {
    fn from_opt(app: Option<Applicability>) -> Self {
        match app {
            Some(Applicability::MachineApplicable) => Self::MachineApplicable,
            Some(Applicability::MaybeIncorrect) => Self::MaybeIncorrect,
            Some(Applicability::HasPlaceholders) => Self::HasPlaceholders,
            Some(Applicability::Unspecified) => Self::Unspecified,
            None => Self::DiagnosticOnly,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::MachineApplicable => "MachineApplicable",
            Self::MaybeIncorrect => "MaybeIncorrect",
            Self::HasPlaceholders => "HasPlaceholders",
            Self::Unspecified => "Unspecified",
            Self::DiagnosticOnly => "DiagnosticOnly",
        }
    }
}

pub(crate) fn render_text_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: ReportRenderOptions,
) -> String {
    let mut out = String::new();

    // 1. Strict header order:
    //    Line 1: `format 1`
    //    Lines 2..: `basis:` (one per package group)
    //    Next lines: `warning:`
    out.push_str(&format!("format {TEXT_REPORT_FORMAT_VERSION}\n"));

    let min_cov = report.covers[0];
    let max_cov = report.covers[1];
    let multi_group = report.basis_groups.len() > 1;
    for bg in &report.basis_groups {
        out.push_str(&format_basis_line(bg, multi_group, min_cov, max_cov));
        out.push('\n');
    }

    for warn in &report.warnings {
        out.push_str("warning: ");
        out.push_str(warn);
        out.push('\n');
    }

    // Group displayed findings by `rule_id`.
    let mut by_rule: BTreeMap<&str, Vec<&WorkspaceFinding>> = BTreeMap::new();
    for f in displayed_findings {
        by_rule.entry(f.rule_id.as_str()).or_default().push(f);
    }
    let mut ordered_groups: Vec<(&str, Vec<&WorkspaceFinding>)> = by_rule.into_iter().collect();
    // Order rules by descending site count, tie-breaking deterministically by `rule_id`.
    ordered_groups.sort_by(|(id_a, sites_a), (id_b, sites_b)| {
        sites_b
            .len()
            .cmp(&sites_a.len())
            .then_with(|| id_a.cmp(id_b))
    });

    let collapse_to_table = opts.summary_only
        || (displayed_findings.len() > TABLE_COLLAPSE_THRESHOLD
            && !opts.is_narrowed
            && !opts.is_check_mode);

    if !ordered_groups.is_empty() {
        out.push('\n');
        if collapse_to_table {
            render_rule_table(&ordered_groups, &mut out);
            if !opts.summary_only && displayed_findings.len() > TABLE_COLLAPSE_THRESHOLD {
                out.push_str(
                    "\nhint: >50 sites matched; narrow with --rule <id>, --since <1.NN>, <path>, -p <pkg>, or --limit <n>, or baseline with --write-keep --reason \"...\"\n",
                );
            }
        } else {
            for (idx, (_, sites)) in ordered_groups.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                render_detailed_rule_block(sites, &mut out);
            }
        }
    }

    out.push('\n');
    out.push_str(&format_summary_line(
        displayed_findings.len(),
        ordered_groups.len(),
        &report.stats,
        opts.clippy_messages_supplied,
    ));
    out.push('\n');

    out
}

/// Renders one non-collapsing line per site (`path:line:col: rule-id [since 1.NN, Applicability, fp8] old -> new`)
/// plus `warning:` lines and the `summary:` footer (`--format compact`).
pub(crate) fn render_compact_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: ReportRenderOptions,
) -> String {
    let mut out = String::new();

    for warn in &report.warnings {
        out.push_str("warning: ");
        out.push_str(warn);
        out.push('\n');
    }

    let mut distinct_rules = BTreeSet::new();
    for f in displayed_findings {
        distinct_rules.insert(f.rule_id.as_str());
    }

    if !opts.summary_only {
        for f in displayed_findings {
            let app_label = ApplicabilityBucket::from_opt(f.applicability).label();
            let fp8 = f.fingerprint.short_hex();
            let old_one = collapse_inline_snippet(&f.matched_text, 120);
            out.push_str(&format!(
                "{}:{}:{}: {} [since {}, {}, {}] ",
                f.rel_path, f.start.line, f.start.column, f.rule_id, f.since, app_label, fp8
            ));
            match &f.suggested_replacement {
                Some(repl) if !repl.trim().is_empty() => {
                    let new_one = collapse_inline_snippet(repl, 120);
                    out.push_str(&old_one);
                    out.push_str(" -> ");
                    out.push_str(&new_one);
                }
                _ => {
                    if !old_one.is_empty() {
                        out.push_str(&old_one);
                    } else {
                        out.push_str(first_line_trimmed(&f.message));
                    }
                }
            }
            out.push('\n');
        }
    }

    out.push_str(&format_summary_line(
        displayed_findings.len(),
        distinct_rules.len(),
        &report.stats,
        opts.clippy_messages_supplied,
    ));
    out.push('\n');

    out
}

/// Renders non-collapsing native GitHub Actions workflow commands (`--format github`).
pub(crate) fn render_github_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: ReportRenderOptions,
) -> String {
    let mut out = String::new();

    for warn in &report.warnings {
        out.push_str("::warning title=cargo-modernize::");
        out.push_str(&escape_github_data(warn));
        out.push('\n');
    }

    if !opts.summary_only {
        for f in displayed_findings {
            let app_label = ApplicabilityBucket::from_opt(f.applicability).label();
            let fp8 = f.fingerprint.short_hex();
            let base_msg = first_line_trimmed(&f.message);
            let mut full_msg = format!("{base_msg} [since {}, {app_label}, {fp8}]", f.since);
            if let Some(ref repl) = f.suggested_replacement
                && !repl.trim().is_empty()
            {
                let old_one = collapse_inline_snippet(&f.matched_text, 80);
                let new_one = collapse_inline_snippet(repl, 80);
                if !old_one.is_empty() {
                    full_msg.push_str(&format!(" (`{old_one}` -> `{new_one}`)"));
                } else {
                    full_msg.push_str(&format!(" (-> `{new_one}`)"));
                }
            }
            out.push_str(&format!(
                "::warning file={},line={},col={},endLine={},endColumn={},title={}::{}\n",
                escape_github_property(&f.rel_path),
                f.start.line,
                f.start.column,
                f.end.line,
                f.end.column,
                escape_github_property(&f.rule_id),
                escape_github_data(&full_msg),
            ));
        }
    }

    out
}

fn escape_github_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_github_property(s: &str) -> String {
    escape_github_data(s)
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn collapse_inline_snippet(raw: &str, max_chars: usize) -> String {
    let mut joined = String::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !joined.is_empty() {
            let no_space_after = joined.ends_with(['(', '[', '.']) || joined.ends_with("::");
            let no_space_before = line.starts_with([')', ']', ',', ';', '.']);
            if !no_space_after && !no_space_before {
                joined.push(' ');
            }
        }
        joined.push_str(line);
    }
    if joined.chars().count() <= max_chars {
        joined
    } else {
        let truncated: String = joined.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{truncated}...")
    }
}

/// Computes the common leading ASCII space count to strip from continuation lines (`lines[1..]`)
/// when rendering multi-line `-`/`+`/`|` blocks in human-readable `text` reports (display-only;
/// never alters JSON or replacement bytes).
fn dedent_continuation_lines<'a>(snippet: &'a str, base_line_indent: usize) -> Vec<&'a str> {
    let lines: Vec<&'a str> = snippet.lines().collect();
    if lines.len() <= 1 || base_line_indent == 0 {
        return lines;
    }
    let min_cont_spaces = lines[1..]
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.bytes().take_while(|&b| b == b' ').count())
        .min()
        .unwrap_or(0);
    let strip = min_cont_spaces.min(base_line_indent);
    if strip == 0 {
        return lines;
    }
    let mut out = Vec::with_capacity(lines.len());
    out.push(lines[0]);
    for &l in &lines[1..] {
        if l.trim().is_empty() {
            out.push("");
        } else {
            out.push(&l[strip..]);
        }
    }
    out
}

fn format_basis_line(
    bg: &BasisGroup,
    multi_group: bool,
    min_cov: cargo_modernize_core::inventory::RustMinorVersion,
    max_cov: cargo_modernize_core::inventory::RustMinorVersion,
) -> String {
    let mut prov = bg.basis.source_label.clone();
    if bg.static_manifest && !prov.contains("static-manifest") {
        prov.push_str(", static-manifest");
    }
    if multi_group {
        let pkgs = bg.packages.join(", ");
        format!(
            "basis: [{pkgs}] Rust {} ({prov}), edition {}; catalog covers Rust {min_cov}-{max_cov}",
            bg.basis.version, bg.edition
        )
    } else {
        format!(
            "basis: Rust {} ({prov}), edition {}; catalog covers Rust {min_cov}-{max_cov}",
            bg.basis.version, bg.edition
        )
    }
}

fn render_rule_table(groups: &[(&str, Vec<&WorkspaceFinding>)], out: &mut String) {
    let id_width = groups
        .iter()
        .map(|(id, _)| id.len())
        .max()
        .unwrap_or(10)
        .min(40);
    for (rule_id, sites) in groups {
        let first = sites[0];
        let count_str = pluralize(sites.len(), "site", "sites");
        let fixable_count = sites
            .iter()
            .filter(|s| s.applicability == Some(Applicability::MachineApplicable))
            .count();
        let fixable_str = format!("{fixable_count} fixable");
        let summary = first_line_trimmed(&first.message);
        let since_str = first.since.to_string();
        out.push_str(&format!(
            "{rule_id:<id_width$}  since {since_str:<5}  {count_str:>10}  {fixable_str:>11}  {summary}\n"
        ));
    }
}

fn render_detailed_rule_block(sites: &[&WorkspaceFinding], out: &mut String) {
    let first = sites[0];
    let count_str = pluralize(sites.len(), "site", "sites");
    out.push_str(&format!(
        "{}  since {}  {count_str}\n",
        first.rule_id, first.since
    ));
    out.push_str("  ");
    out.push_str(first_line_trimmed(&first.message));
    out.push('\n');

    if let Some(ref kw) = first.keep_when {
        out.push_str("  keep when: ");
        out.push_str(first_line_trimmed(kw));
        out.push('\n');
    }

    // Show rule-level `check by ...:` in the header only for clauses shared across ALL displayed
    // sites (never above `MachineApplicable` sites, which are already resolved and verified).
    let header_checks = compute_shared_header_check_clauses(sites);
    if !header_checks.is_empty() {
        let needs_build = sites
            .iter()
            .any(|s| s.verified_by == Some(VerifiedBy::Build));
        let check_prefix = if needs_build {
            "  check by build: "
        } else {
            "  check by reading: "
        };
        out.push_str(check_prefix);
        out.push_str(&header_checks.join("; "));
        out.push('\n');
    }

    let mut buckets: BTreeMap<ApplicabilityBucket, Vec<&WorkspaceFinding>> = BTreeMap::new();
    for &site in sites {
        buckets
            .entry(ApplicabilityBucket::from_opt(site.applicability))
            .or_default()
            .push(site);
    }

    for (bucket, b_sites) in buckets {
        out.push_str("  ");
        out.push_str(bucket.label());
        out.push('\n');

        let loc_width = b_sites
            .iter()
            .map(|s| format!("{}:{}", s.rel_path, s.start.line).len())
            .max()
            .unwrap_or(12)
            .min(48);

        for s in b_sites {
            let fp8 = s.fingerprint.short_hex();
            let loc = format!("{}:{}", s.rel_path, s.start.line);
            let old_trimmed = s.matched_text.trim_end_matches(['\r', '\n']);

            let base_indent = s
                .context_lines
                .first()
                .map(|(_, line)| line.bytes().take_while(|&b| b == b' ').count())
                .unwrap_or(0);

            match &s.suggested_replacement {
                Some(repl) => {
                    let repl_trimmed = repl.trim_end_matches(['\r', '\n']);
                    let single_line = !old_trimmed.contains('\n')
                        && !repl_trimmed.contains('\n')
                        && !repl_trimmed.is_empty()
                        && old_trimmed.len() + repl_trimmed.len() <= 120;
                    if single_line {
                        out.push_str(&format!(
                            "  {fp8}  {loc:<loc_width$}  {}  ->  {}\n",
                            old_trimmed.trim(),
                            repl_trimmed.trim()
                        ));
                    } else {
                        out.push_str(&format!("  {fp8}  {loc}\n"));
                        for l in dedent_continuation_lines(old_trimmed, base_indent) {
                            out.push_str("    - ");
                            out.push_str(l);
                            out.push('\n');
                        }
                        if !repl_trimmed.is_empty() {
                            for l in dedent_continuation_lines(repl_trimmed, base_indent) {
                                out.push_str("    + ");
                                out.push_str(l);
                                out.push('\n');
                            }
                        }
                    }
                }
                None => {
                    if !old_trimmed.contains('\n') && old_trimmed.len() <= 120 {
                        out.push_str(&format!(
                            "  {fp8}  {loc:<loc_width$}  {}\n",
                            old_trimmed.trim()
                        ));
                    } else {
                        out.push_str(&format!("  {fp8}  {loc}\n"));
                        for l in dedent_continuation_lines(old_trimmed, base_indent) {
                            out.push_str("    | ");
                            out.push_str(l);
                            out.push('\n');
                        }
                    }
                }
            }

            if bucket != ApplicabilityBucket::MachineApplicable {
                let site_notes: Vec<&str> =
                    collect_distinct_check_clauses(s.check_condition.as_deref())
                        .into_iter()
                        .filter(|c| !header_checks.contains(c))
                        .collect();
                if !site_notes.is_empty() {
                    out.push_str("    note: ");
                    out.push_str(&site_notes.join("; "));
                    out.push('\n');
                }
            }
        }
    }
}

fn format_summary_line(
    total_sites: usize,
    distinct_rules: usize,
    stats: &WorkspaceScanStats,
    clippy_messages_supplied: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!(
        "{} in {}",
        pluralize(total_sites, "site", "sites"),
        pluralize(distinct_rules, "rule", "rules")
    ));

    if stats.suppressed_by_keep > 0 {
        parts.push(format!(
            "suppressed by keep: {}",
            pluralize(stats.suppressed_by_keep, "site", "sites")
        ));
    }

    if stats.suppressed_by_clippy > 0 {
        parts.push(format!(
            "suppressed by Clippy: {}",
            pluralize(stats.suppressed_by_clippy, "site", "sites")
        ));
    }

    if !stats.off_by_default_rule_sites.is_empty() {
        let off_rules_count = stats.off_by_default_rule_sites.len();
        let off_sites_total: usize = stats.off_by_default_rule_sites.values().sum();
        parts.push(format!(
            "{} off by default ({})",
            pluralize(off_rules_count, "rule", "rules"),
            pluralize(off_sites_total, "site", "sites")
        ));
    }

    if !clippy_messages_supplied {
        parts.push("Clippy messages not supplied".to_string());
    }

    if stats.stale_fingerprint_count > 0 {
        let stale_desc: Vec<String> = stats
            .stale_fingerprints
            .iter()
            .take(5)
            .map(|sf| format!("{}:{} {}", sf.rel_path, sf.line, sf.rule_id))
            .collect();
        let suffix = if stats.stale_fingerprints.len() > 5 {
            ", ..."
        } else {
            ""
        };
        parts.push(format!(
            "stale-fingerprint: {} ({}{suffix})",
            stats.stale_fingerprint_count,
            stale_desc.join(", ")
        ));
    }

    if stats.unused_keep_count > 0 {
        let unused_desc: Vec<String> = stats.unused_keeps.iter().take(5).cloned().collect();
        let suffix = if stats.unused_keeps.len() > 5 {
            ", ..."
        } else {
            ""
        };
        parts.push(format!(
            "unused keep: {} ({}{suffix})",
            stats.unused_keep_count,
            unused_desc.join(", ")
        ));
    }

    if stats.outside_module_tree_files > 0 {
        let dirs_desc: Vec<String> = stats
            .outside_module_tree_dirs
            .iter()
            .take(5)
            .map(|(d, c)| format!("{d}: {c}"))
            .collect();
        let suffix = if stats.outside_module_tree_dirs.len() > 5 {
            ", ..."
        } else {
            ""
        };
        parts.push(format!(
            "outside module tree: {} ({}{suffix})",
            pluralize(stats.outside_module_tree_files, "file", "files"),
            dirs_desc.join(", ")
        ));
    }
    if stats.included_via_include_files > 0 {
        parts.push(format!(
            "included via include!: {}",
            pluralize(stats.included_via_include_files, "file", "files")
        ));
    }
    if stats.hidden_by_env_tier > 0 {
        parts.push(format!(
            "hidden by no_std/env_tier: {}",
            pluralize(stats.hidden_by_env_tier, "site", "sites")
        ));
    }
    if stats.skipped_generated_files > 0 {
        parts.push(format!(
            "skipped generated: {}",
            pluralize(stats.skipped_generated_files, "file", "files")
        ));
    }
    if stats.skipped_non_utf8_files > 0 {
        parts.push(format!(
            "skipped non-UTF-8: {}",
            pluralize(stats.skipped_non_utf8_files, "file", "files")
        ));
    }
    if !stats.skipped_large_files.is_empty() {
        parts.push(format!(
            "skipped >2 MiB: {} ({})",
            pluralize(stats.skipped_large_files.len(), "file", "files"),
            stats.skipped_large_files.join(", ")
        ));
    }
    if stats.skipped_deep_subtrees > 0 {
        parts.push(format!(
            "skipped deep subtrees (>500): {}",
            stats.skipped_deep_subtrees
        ));
    }
    if stats.budget_skipped_macros > 0 {
        parts.push(format!(
            "budget_skipped_macros: {}",
            stats.budget_skipped_macros
        ));
    }
    if stats.files_with_parse_errors > 0 {
        parts.push(format!(
            "parsed with errors: {}",
            pluralize(stats.files_with_parse_errors, "file", "files")
        ));
    }
    if stats.unparsed_macro_fragments > 0 {
        parts.push(format!(
            "unparsed macro fragments: {}",
            stats.unparsed_macro_fragments
        ));
    }
    if stats.has_placeholders_count > 0 {
        parts.push(format!("HasPlaceholders: {}", stats.has_placeholders_count));
    }
    if !stats.panicked_locations.is_empty() {
        parts.push(format!(
            "panics caught (please report): {} [{}]",
            stats.panicked_locations.len(),
            stats.panicked_locations.join(", ")
        ));
    }

    format!("summary: {}", parts.join("; "))
}

fn first_line_trimmed(s: &str) -> &str {
    s.lines().next().unwrap_or_default().trim()
}

fn pluralize(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("1 {singular}")
    } else {
        format!("{n} {plural}")
    }
}

// ============================================================================
// Cargo `compiler-message` JSON Stream (`--format json`)
// ============================================================================

#[derive(Serialize)]
struct CargoCompilerMessageEnvelope<'a> {
    reason: &'static str,
    package_id: String,
    manifest_path: String,
    target: CargoJsonTarget,
    message: RustcDiagnostic,
    modernize: ModernizeRuleMetadata<'a>,
}

#[derive(Serialize)]
struct CargoJsonTarget {
    kind: Vec<&'static str>,
    crate_types: Vec<&'static str>,
    name: String,
    src_path: String,
    edition: String,
    doc: bool,
    doctest: bool,
    test: bool,
}

#[derive(Serialize)]
struct RustcDiagnostic {
    message: String,
    code: Option<RustcDiagnosticCode>,
    level: &'static str,
    spans: Vec<RustcDiagnosticSpan>,
    children: Vec<RustcDiagnostic>,
    rendered: Option<String>,
}

#[derive(Serialize)]
struct RustcDiagnosticCode {
    code: String,
    explanation: Option<String>,
}

#[derive(Clone, Serialize)]
struct RustcDiagnosticSpan {
    file_name: String,
    byte_start: usize,
    byte_end: usize,
    line_start: usize,
    line_end: usize,
    column_start: usize,
    column_end: usize,
    is_primary: bool,
    text: Vec<RustcDiagnosticSpanLine>,
    label: Option<String>,
    suggested_replacement: Option<String>,
    suggestion_applicability: Option<&'static str>,
    expansion: Option<serde_json::Value>,
}

#[derive(Clone, Serialize)]
struct RustcDiagnosticSpanLine {
    text: String,
    highlight_start: usize,
    highlight_end: usize,
}

#[derive(Serialize)]
struct ModernizeRuleMetadata<'a> {
    rule_id: &'a str,
    aliases: &'a [String],
    track: RuleTrack,
    since: String,
    requires: Vec<String>,
    crate_tier: Option<CrateTier>,
    confidence: cargo_modernize_core::Confidence,
    applicability: Option<&'static str>,
    verified_by: Option<VerifiedBy>,
    check_condition: &'a Option<String>,
    keep_when: &'a Option<String>,
    behavior: &'a cargo_modernize_core::BehaviorSpec,
    semver: cargo_modernize_core::SemverImpact,
    semver_position: cargo_modernize_core::SemverPosition,
    cfg_guarded: bool,
    origin: &'a cargo_modernize_core::FindingOrigin,
    msrv_reliable: bool,
    scope_chain: &'a str,
    fingerprint: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    rustfix_deferred: bool,
}

#[derive(Serialize)]
struct ModernizeSummaryEnvelope<'a> {
    reason: &'static str,
    format_version: u32,
    covers: [String; 2],
    basis: Vec<JsonBasisEntry<'a>>,
    warnings: &'a [String],
    sites_reported: usize,
    rules_matched: usize,
    clippy_messages_supplied: bool,
    stats: &'a WorkspaceScanStats,
}

#[derive(Serialize)]
struct JsonBasisEntry<'a> {
    packages: &'a [String],
    rust_version: String,
    reliable: bool,
    source: &'a str,
    edition: String,
    static_manifest: bool,
}

pub(crate) fn render_json_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    catalog: &CatalogBundle,
    opts: ReportRenderOptions,
) -> String {
    let mut out = String::new();

    // Build quick lookup map for `(requires, crate_tier)` by `rule_id`.
    let mut rule_req_tier: BTreeMap<&str, (Vec<String>, Option<CrateTier>)> = BTreeMap::new();
    for r in &catalog.ast_rules {
        rule_req_tier.insert(
            r.meta.id.as_str(),
            (r.meta.requires.clone(), Some(r.meta.crate_tier)),
        );
    }
    for mr in &catalog.manifest_rules {
        rule_req_tier.insert(mr.id.as_str(), (mr.requires.clone(), None));
    }
    for tr in &catalog.text_rules {
        rule_req_tier.insert(tr.spec.id.as_str(), (Vec::new(), None));
    }

    let mut distinct_rules = BTreeSet::new();
    for f in displayed_findings {
        distinct_rules.insert(f.rule_id.as_str());
    }

    // Disambiguate overlapping replacement spans so `rustfix::collect_suggestions` never fails with `AlreadyReplaced`.
    let mut slot_to_finding: Vec<usize> = Vec::new();
    let mut slots: Vec<SpanSuggestionSlot> = Vec::new();
    for (idx, f) in displayed_findings.iter().enumerate() {
        if f.suggested_replacement.is_some()
            && let Some(app) = f.applicability
        {
            slot_to_finding.push(idx);
            slots.push(SpanSuggestionSlot {
                index: idx,
                rel_path: f.rel_path.clone(),
                byte_range: f.byte_range.clone(),
                applicability: app,
            });
        }
    }
    let deferred_slots = compute_rustfix_deferred_indices(&slots);
    let mut finding_deferred = vec![false; displayed_findings.len()];
    for (slot_i, &is_def) in deferred_slots.iter().enumerate() {
        if is_def {
            finding_deferred[slot_to_finding[slot_i]] = true;
        }
    }

    if !opts.summary_only {
        for (idx, f) in displayed_findings.iter().enumerate() {
            let (requires, crate_tier) = rule_req_tier
                .get(f.rule_id.as_str())
                .cloned()
                .unwrap_or_else(|| (Vec::new(), None));
            let env =
                build_compiler_message_envelope(f, requires, crate_tier, finding_deferred[idx]);
            if let Ok(line) = serde_json::to_string(&env) {
                out.push_str(&line);
                out.push('\n');
            }
        }
    }

    let basis_entries: Vec<JsonBasisEntry<'_>> = report
        .basis_groups
        .iter()
        .map(|bg| JsonBasisEntry {
            packages: &bg.packages,
            rust_version: bg.basis.version.to_string(),
            reliable: bg.basis.reliable,
            source: &bg.basis.source_label,
            edition: bg.edition.to_string(),
            static_manifest: bg.static_manifest,
        })
        .collect();

    let summary_env = ModernizeSummaryEnvelope {
        reason: "modernize-summary",
        format_version: TEXT_REPORT_FORMAT_VERSION,
        covers: [report.covers[0].to_string(), report.covers[1].to_string()],
        basis: basis_entries,
        warnings: &report.warnings,
        sites_reported: displayed_findings.len(),
        rules_matched: distinct_rules.len(),
        clippy_messages_supplied: opts.clippy_messages_supplied,
        stats: &report.stats,
    };
    if let Ok(line) = serde_json::to_string(&summary_env) {
        out.push_str(&line);
        out.push('\n');
    }

    out
}

fn build_compiler_message_envelope<'a>(
    f: &'a WorkspaceFinding,
    requires: Vec<String>,
    crate_tier: Option<CrateTier>,
    rustfix_deferred: bool,
) -> CargoCompilerMessageEnvelope<'a> {
    let package_id = f.package_id.clone().unwrap_or_else(|| {
        format!(
            "path+file://{}#{}@0.0.0",
            f.manifest_path
                .parent()
                .unwrap_or(f.manifest_path.as_path())
                .display(),
            f.package_name
        )
    });

    let (kind_str, crate_type_str) = match f.target_kind.unwrap_or(TargetKind::Lib) {
        TargetKind::Lib => ("lib", "lib"),
        TargetKind::ProcMacro => ("proc-macro", "proc-macro"),
        TargetKind::Bin => ("bin", "bin"),
        TargetKind::Test => ("test", "bin"),
        TargetKind::Example => ("example", "bin"),
        TargetKind::Bench => ("bench", "bin"),
        TargetKind::CustomBuild => ("custom-build", "bin"),
    };

    let target = CargoJsonTarget {
        kind: vec![kind_str],
        crate_types: vec![crate_type_str],
        name: f
            .target_name
            .clone()
            .unwrap_or_else(|| f.package_name.clone()),
        src_path: f
            .target_src_path
            .as_ref()
            .unwrap_or(&f.disk_path)
            .to_string_lossy()
            .into_owned(),
        edition: f
            .target_edition
            .map(|e| e.to_string())
            .unwrap_or_else(|| "2021".to_string()),
        doc: matches!(f.target_kind, Some(TargetKind::Lib | TargetKind::Bin)),
        doctest: f.target_kind == Some(TargetKind::Lib),
        test: true,
    };

    let span_lines: Vec<RustcDiagnosticSpanLine> = f
        .context_lines
        .iter()
        .map(|(line_no, raw_line)| {
            let clean_line = raw_line.trim_end_matches('\r').to_string();
            let char_len = clean_line.chars().count();
            let hl_start = if *line_no == f.start.line {
                f.start.column.min(char_len + 1).max(1)
            } else {
                1
            };
            let hl_end = if *line_no == f.end.line {
                f.end.column.min(char_len + 1).max(hl_start)
            } else {
                (char_len + 1).max(hl_start)
            };
            RustcDiagnosticSpanLine {
                text: clean_line,
                highlight_start: hl_start,
                highlight_end: hl_end,
            }
        })
        .collect();

    let primary_span = RustcDiagnosticSpan {
        file_name: f.rel_path.clone(),
        byte_start: f.byte_range.start,
        byte_end: f.byte_range.end,
        line_start: f.start.line,
        line_end: f.end.line,
        column_start: f.start.column,
        column_end: f.end.column,
        is_primary: true,
        text: span_lines,
        label: None,
        // Critical invariant: keep `suggested_replacement = None` on top-level `message.spans` and place
        // the replacement inside `message.children` (`level: "help"`), matching `rustc` and `rustfix::collect_suggestions`.
        suggested_replacement: None,
        suggestion_applicability: None,
        expansion: None,
    };

    let mut children = Vec::new();
    let app_str = f.applicability.map(applicability_rustc_str);
    if !rustfix_deferred && let Some(ref repl) = f.suggested_replacement {
        let mut help_span = primary_span.clone();
        help_span.suggested_replacement = Some(repl.clone());
        help_span.suggestion_applicability = Some(app_str.unwrap_or("MaybeIncorrect"));
        children.push(RustcDiagnostic {
            message: "replace with the modernized form".to_string(),
            code: None,
            level: "help",
            spans: vec![help_span],
            children: Vec::new(),
            rendered: None,
        });
    }
    if let Some(ref kw) = f.keep_when {
        children.push(RustcDiagnostic {
            message: format!("keep when: {kw}"),
            code: None,
            level: "note",
            spans: Vec::new(),
            children: Vec::new(),
            rendered: None,
        });
    }
    if let Some(ref cc) = f.check_condition {
        children.push(RustcDiagnostic {
            message: format!("check: {cc}"),
            code: None,
            level: "note",
            spans: Vec::new(),
            children: Vec::new(),
            rendered: None,
        });
    }

    let rendered = format!(
        "{}:{}:{}: warning[cargo_modernize::{}]: {}",
        f.rel_path,
        f.start.line,
        f.start.column,
        f.rule_id,
        first_line_trimmed(&f.message)
    );

    let message = RustcDiagnostic {
        message: f.message.clone(),
        code: Some(RustcDiagnosticCode {
            code: format!("cargo_modernize::{}", f.rule_id),
            explanation: None,
        }),
        level: "warning",
        spans: vec![primary_span],
        children,
        rendered: Some(rendered),
    };

    CargoCompilerMessageEnvelope {
        reason: "compiler-message",
        package_id,
        manifest_path: f.manifest_path.to_string_lossy().into_owned(),
        target,
        message,
        modernize: ModernizeRuleMetadata {
            rule_id: &f.rule_id,
            aliases: &f.rule_aliases,
            track: f.track,
            since: f.since.to_string(),
            requires,
            crate_tier,
            confidence: f.confidence,
            applicability: app_str,
            verified_by: f.verified_by,
            check_condition: &f.check_condition,
            keep_when: &f.keep_when,
            behavior: &f.behavior,
            semver: f.semver,
            semver_position: f.semver_position,
            cfg_guarded: f.cfg_guarded,
            origin: &f.origin,
            msrv_reliable: f.msrv_reliable,
            scope_chain: &f.scope_chain,
            fingerprint: f.fingerprint.as_str(),
            rustfix_deferred,
        },
    }
}

fn applicability_rustc_str(app: Applicability) -> &'static str {
    match app {
        Applicability::MachineApplicable => "MachineApplicable",
        Applicability::MaybeIncorrect => "MaybeIncorrect",
        Applicability::HasPlaceholders => "HasPlaceholders",
        Applicability::Unspecified => "Unspecified",
    }
}

fn compute_shared_header_check_clauses<'a>(sites: &[&'a WorkspaceFinding]) -> Vec<&'a str> {
    let items: Vec<(Option<Applicability>, Option<&'a str>)> = sites
        .iter()
        .map(|s| (s.applicability, s.check_condition.as_deref()))
        .collect();
    shared_header_check_clauses(&items)
}

fn shared_header_check_clauses<'a>(
    sites: &[(Option<Applicability>, Option<&'a str>)],
) -> Vec<&'a str> {
    if sites.is_empty()
        || sites
            .iter()
            .any(|(app, _)| *app == Some(Applicability::MachineApplicable))
    {
        return Vec::new();
    }
    let per_site: Vec<Vec<&'a str>> = sites
        .iter()
        .map(|(_, cc)| collect_distinct_check_clauses(*cc))
        .collect();
    per_site[0]
        .iter()
        .copied()
        .filter(|clause| per_site[1..].iter().all(|cs| cs.contains(clause)))
        .collect()
}

fn collect_distinct_check_clauses<'a>(iter: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut checks = Vec::new();
    for cc in iter {
        for clause in cc.split("; ").map(str::trim).filter(|c| !c.is_empty()) {
            if !checks.contains(&clause) {
                checks.push(clause);
            }
        }
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_distinct_check_clauses_deduplicates_semicolon_parts() {
        let out = collect_distinct_check_clauses([
            "verify `Duration` resolves to `core::time::Duration`",
            "verify `Duration` resolves to `core::time::Duration`; under enclosing #[expect(clippy::...)]",
            "under enclosing #[expect(clippy::...)]",
        ]);
        assert_eq!(
            out,
            vec![
                "verify `Duration` resolves to `core::time::Duration`",
                "under enclosing #[expect(clippy::...)]",
            ]
        );
    }

    #[test]
    fn collapse_inline_snippet_avoids_spurious_spaces_around_punctuation() {
        let raw = "ValidationError::new(\n            key,\n            \"bad\",\n        )";
        assert_eq!(
            collapse_inline_snippet(raw, 120),
            "ValidationError::new(key, \"bad\",)"
        );
        let chain =
            "body\n            .strip_prefix('{')\n            .and_then(|s| s.strip_suffix('}'))";
        assert_eq!(
            collapse_inline_snippet(chain, 120),
            "body.strip_prefix('{').and_then(|s| s.strip_suffix('}'))"
        );
    }

    #[test]
    fn dedent_continuation_lines_strips_base_indent_preserving_relative_indent() {
        let snippet =
            "body\n            .strip_prefix('{')\n            .and_then(|s| s.strip_suffix('}'))";
        assert_eq!(
            dedent_continuation_lines(snippet, 8),
            vec![
                "body",
                "    .strip_prefix('{')",
                "    .and_then(|s| s.strip_suffix('}'))",
            ]
        );
        let block =
            "if flag {\n            Err(\"bad\")\n        } else {\n            Ok(())\n        }";
        assert_eq!(
            dedent_continuation_lines(block, 8),
            vec![
                "if flag {",
                "    Err(\"bad\")",
                "} else {",
                "    Ok(())",
                "}"
            ]
        );
    }

    #[test]
    fn shared_header_check_clauses_omits_checks_when_machine_applicable_and_keeps_common_c3_checks()
    {
        // All `MachineApplicable` -> empty header.
        assert!(
            shared_header_check_clauses(&[(Some(Applicability::MachineApplicable), None)])
                .is_empty()
        );
        // Mixed `MachineApplicable` + `MaybeIncorrect` -> empty header (site shows its own `note:`).
        assert!(
            shared_header_check_clauses(&[
                (Some(Applicability::MachineApplicable), None),
                (
                    Some(Applicability::MaybeIncorrect),
                    Some("inside `dbg!(...)`: rewriting changes printed expression text"),
                ),
            ])
            .is_empty()
        );
        // All `MaybeIncorrect` sharing a rule check + one extra downgrade clause -> only shared clause in header.
        assert_eq!(
            shared_header_check_clauses(&[
                (
                    Some(Applicability::MaybeIncorrect),
                    Some("verify receiver is `Option<T>`"),
                ),
                (
                    Some(Applicability::MaybeIncorrect),
                    Some("verify receiver is `Option<T>`; under enclosing #[expect(clippy::all)]"),
                ),
            ]),
            vec!["verify receiver is `Option<T>`"]
        );
    }
}
