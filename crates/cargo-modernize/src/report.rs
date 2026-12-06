//! Human-readable `format 1` text report, compact/GitHub Actions formatters,
//! and Cargo `compiler-message` JSON stream.

use cargo_modernize_core::inventory::CrateTier;
use cargo_modernize_core::{
    Applicability, BasisGroup, CatalogBundle, RuleTrack, SpanSuggestionSlot, TargetKind,
    VerifiedBy, WorkspaceFinding, WorkspaceScanReport, WorkspaceScanStats,
    compute_rustfix_deferred_indices,
};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::io::{self, Write};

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

#[inline]
fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

#[inline]
fn char_width(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().count()
    }
}

fn write_spaces(w: &mut impl Write, count: usize) -> io::Result<()> {
    const SPACES: &[u8; 64] = b"                                                                ";
    let mut rem = count;
    while rem > 0 {
        let chunk = rem.min(SPACES.len());
        w.write_all(&SPACES[..chunk])?;
        rem -= chunk;
    }
    Ok(())
}

pub(crate) fn write_text_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: ReportRenderOptions,
    w: &mut impl Write,
) -> io::Result<()> {
    // 1. Strict header order:
    //    Line 1: `format 1`
    //    Lines 2..: `basis:` (one per package group)
    //    Next lines: `warning:`
    writeln!(w, "format {TEXT_REPORT_FORMAT_VERSION}")?;

    let min_cov = report.covers[0];
    let max_cov = report.covers[1];
    let multi_group = report.basis_groups.len() > 1;
    for bg in &report.basis_groups {
        write_basis_line(w, bg, multi_group, min_cov, max_cov)?;
        w.write_all(b"\n")?;
    }

    for warn in &report.warnings {
        w.write_all(b"warning: ")?;
        w.write_all(warn.as_bytes())?;
        w.write_all(b"\n")?;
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
        w.write_all(b"\n")?;
        if collapse_to_table {
            write_rule_table(&ordered_groups, w)?;
            if !opts.summary_only && displayed_findings.len() > TABLE_COLLAPSE_THRESHOLD {
                w.write_all(
                    b"\nhint: >50 sites matched; narrow with --rule <id>, --since <1.NN>, <path>, -p <pkg>, or --limit <n>, or baseline with --write-keep --reason \"...\"\n",
                )?;
            }
        } else {
            for (idx, (_, sites)) in ordered_groups.iter().enumerate() {
                if idx > 0 {
                    w.write_all(b"\n")?;
                }
                write_detailed_rule_block(sites, w)?;
            }
        }
    }

    w.write_all(b"\n")?;
    write_summary_line(
        w,
        displayed_findings.len(),
        report.findings.len(),
        ordered_groups.len(),
        &report.stats,
        opts.clippy_messages_supplied,
    )?;
    w.write_all(b"\n")
}

/// Renders one non-collapsing line per site (`path:line:col: rule-id [since 1.NN, Applicability, fp8] old -> new`)
/// plus `warning:` lines and the `summary:` footer (`--format compact`).
pub(crate) fn write_compact_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: ReportRenderOptions,
    w: &mut impl Write,
) -> io::Result<()> {
    for warn in &report.warnings {
        w.write_all(b"warning: ")?;
        w.write_all(warn.as_bytes())?;
        w.write_all(b"\n")?;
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
            write!(
                w,
                "{}:{}:{}: {} [since {}, {}, {}] ",
                f.rel_path, f.start.line, f.start.column, f.rule_id, f.since, app_label, fp8
            )?;
            match &f.suggested_replacement {
                Some(repl) if !repl.trim().is_empty() => {
                    let new_one = collapse_inline_snippet(repl, 120);
                    w.write_all(old_one.as_bytes())?;
                    w.write_all(b" -> ")?;
                    w.write_all(new_one.as_bytes())?;
                }
                _ => {
                    if !old_one.is_empty() {
                        w.write_all(old_one.as_bytes())?;
                    } else {
                        w.write_all(first_line_trimmed(&f.message).as_bytes())?;
                    }
                }
            }
            w.write_all(b"\n")?;
        }
    }

    write_summary_line(
        w,
        displayed_findings.len(),
        report.findings.len(),
        distinct_rules.len(),
        &report.stats,
        opts.clippy_messages_supplied,
    )?;
    w.write_all(b"\n")
}

/// Renders non-collapsing native GitHub Actions workflow commands (`--format github`).
pub(crate) fn write_github_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: ReportRenderOptions,
    w: &mut impl Write,
) -> io::Result<()> {
    for warn in &report.warnings {
        w.write_all(b"::warning title=cargo-modernize::")?;
        write_escaped_github_data(w, warn)?;
        w.write_all(b"\n")?;
    }

    for loc in &report.stats.panicked_locations {
        w.write_all(b"::error title=cargo-modernize::internal panic while scanning ")?;
        write_escaped_github_data(w, loc)?;
        w.write_all(b" (please file a bug report)\n")?;
    }

    if !opts.summary_only {
        for f in displayed_findings {
            let app_label = ApplicabilityBucket::from_opt(f.applicability).label();
            let fp8 = f.fingerprint.short_hex();
            let base_msg = first_line_trimmed(&f.message);

            w.write_all(b"::warning file=")?;
            write_escaped_github_property(w, &f.rel_path)?;
            write!(
                w,
                ",line={},col={},endLine={},endColumn={},title=",
                f.start.line, f.start.column, f.end.line, f.end.column
            )?;
            write_escaped_github_property(w, &f.rule_id)?;
            w.write_all(b"::")?;
            write_escaped_github_data(w, base_msg)?;
            write!(w, " [since {}, {app_label}, {fp8}]", f.since)?;
            if let Some(ref repl) = f.suggested_replacement
                && !repl.trim().is_empty()
            {
                let old_one = collapse_inline_snippet(&f.matched_text, 80);
                let new_one = collapse_inline_snippet(repl, 80);
                if !old_one.is_empty() {
                    w.write_all(b" (`")?;
                    write_escaped_github_data(w, &old_one)?;
                    w.write_all(b"` -> `")?;
                    write_escaped_github_data(w, &new_one)?;
                    w.write_all(b"`)")?;
                } else {
                    w.write_all(b" (-> `")?;
                    write_escaped_github_data(w, &new_one)?;
                    w.write_all(b"`)")?;
                }
            }
            w.write_all(b"\n")?;
        }
    }

    Ok(())
}

fn write_escaped_github_data(w: &mut impl Write, s: &str) -> io::Result<()> {
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'%' => Some(b"%25"),
            b'\r' => Some(b"%0D"),
            b'\n' => Some(b"%0A"),
            _ => None,
        };
        if let Some(rep) = esc {
            if i > last {
                w.write_all(&bytes[last..i])?;
            }
            w.write_all(rep)?;
            last = i + 1;
        }
    }
    if last < bytes.len() {
        w.write_all(&bytes[last..])?;
    }
    Ok(())
}

fn write_escaped_github_property(w: &mut impl Write, s: &str) -> io::Result<()> {
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'%' => Some(b"%25"),
            b'\r' => Some(b"%0D"),
            b'\n' => Some(b"%0A"),
            b':' => Some(b"%3A"),
            b',' => Some(b"%2C"),
            _ => None,
        };
        if let Some(rep) = esc {
            if i > last {
                w.write_all(&bytes[last..i])?;
            }
            w.write_all(rep)?;
            last = i + 1;
        }
    }
    if last < bytes.len() {
        w.write_all(&bytes[last..])?;
    }
    Ok(())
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

fn write_basis_line(
    w: &mut impl Write,
    bg: &BasisGroup,
    multi_group: bool,
    min_cov: cargo_modernize_core::inventory::RustMinorVersion,
    max_cov: cargo_modernize_core::inventory::RustMinorVersion,
) -> io::Result<()> {
    let prov = &bg.basis.source_label;
    let extra_static = if bg.static_manifest && !prov.contains("static-manifest") {
        ", static-manifest"
    } else {
        ""
    };
    if multi_group {
        w.write_all(b"basis: [")?;
        for (idx, p) in bg.packages.iter().enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            w.write_all(p.as_bytes())?;
        }
        write!(
            w,
            "] Rust {} ({prov}{extra_static}), edition {}; catalog covers Rust {min_cov}-{max_cov}",
            bg.basis.version, bg.edition
        )
    } else {
        write!(
            w,
            "basis: Rust {} ({prov}{extra_static}), edition {}; catalog covers Rust {min_cov}-{max_cov}",
            bg.basis.version, bg.edition
        )
    }
}

fn write_rule_table(
    groups: &[(&str, Vec<&WorkspaceFinding>)],
    w: &mut impl Write,
) -> io::Result<()> {
    let id_width = groups
        .iter()
        .map(|(id, _)| id.len())
        .max()
        .unwrap_or(10)
        .min(40);
    for (rule_id, sites) in groups {
        let first = sites[0];
        let fixable_count = sites
            .iter()
            .filter(|s| s.applicability == Some(Applicability::MachineApplicable))
            .count();
        let summary = first_line_trimmed(&first.message);

        w.write_all(rule_id.as_bytes())?;
        write_spaces(w, id_width.saturating_sub(rule_id.len()))?;
        w.write_all(b"  since ")?;
        let since_len = decimal_digits(first.since.major as usize)
            + 1
            + decimal_digits(first.since.minor as usize);
        write!(w, "{}", first.since)?;
        write_spaces(w, 5usize.saturating_sub(since_len))?;
        w.write_all(b"  ")?;

        let count_unit = if sites.len() == 1 { "site" } else { "sites" };
        let count_len = decimal_digits(sites.len()) + 1 + count_unit.len();
        write_spaces(w, 10usize.saturating_sub(count_len))?;
        write!(w, "{} {count_unit}  ", sites.len())?;

        let fixable_len = decimal_digits(fixable_count) + " fixable".len();
        write_spaces(w, 11usize.saturating_sub(fixable_len))?;
        writeln!(w, "{fixable_count} fixable  {summary}")?;
    }
    Ok(())
}

fn write_detailed_rule_block(sites: &[&WorkspaceFinding], w: &mut impl Write) -> io::Result<()> {
    let first = sites[0];
    let count_unit = if sites.len() == 1 { "site" } else { "sites" };
    writeln!(
        w,
        "{}  since {}  {} {count_unit}",
        first.rule_id,
        first.since,
        sites.len()
    )?;
    w.write_all(b"  ")?;
    w.write_all(first_line_trimmed(&first.message).as_bytes())?;
    w.write_all(b"\n")?;

    if let Some(ref kw) = first.keep_when {
        w.write_all(b"  keep when: ")?;
        w.write_all(first_line_trimmed(kw).as_bytes())?;
        w.write_all(b"\n")?;
    }

    // Show rule-level `check by ...:` in the header only for clauses shared across ALL displayed
    // sites (never above `MachineApplicable` sites, which are already resolved and verified).
    let header_checks = compute_shared_header_check_clauses(sites);
    if !header_checks.is_empty() {
        let needs_build = sites
            .iter()
            .any(|s| s.verified_by == Some(VerifiedBy::Build));
        let check_prefix: &[u8] = if needs_build {
            b"  check by build: "
        } else {
            b"  check by reading: "
        };
        w.write_all(check_prefix)?;
        for (idx, hc) in header_checks.iter().enumerate() {
            if idx > 0 {
                w.write_all(b"; ")?;
            }
            w.write_all(hc.as_bytes())?;
        }
        w.write_all(b"\n")?;
    }

    let mut buckets: BTreeMap<ApplicabilityBucket, Vec<&WorkspaceFinding>> = BTreeMap::new();
    for &site in sites {
        buckets
            .entry(ApplicabilityBucket::from_opt(site.applicability))
            .or_default()
            .push(site);
    }

    for (bucket, b_sites) in buckets {
        w.write_all(b"  ")?;
        w.write_all(bucket.label().as_bytes())?;
        w.write_all(b"\n")?;

        let loc_width = b_sites
            .iter()
            .map(|s| char_width(&s.rel_path) + 1 + decimal_digits(s.start.line))
            .max()
            .unwrap_or(12)
            .min(48);

        for s in b_sites {
            let fp8 = s.fingerprint.short_hex();
            let loc_len = char_width(&s.rel_path) + 1 + decimal_digits(s.start.line);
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
                        write!(w, "  {fp8}  {}:{}", s.rel_path, s.start.line)?;
                        write_spaces(w, loc_width.saturating_sub(loc_len))?;
                        writeln!(w, "  {}  ->  {}", old_trimmed.trim(), repl_trimmed.trim())?;
                    } else {
                        writeln!(w, "  {fp8}  {}:{}", s.rel_path, s.start.line)?;
                        for l in dedent_continuation_lines(old_trimmed, base_indent) {
                            w.write_all(b"    - ")?;
                            w.write_all(l.as_bytes())?;
                            w.write_all(b"\n")?;
                        }
                        if !repl_trimmed.is_empty() {
                            for l in dedent_continuation_lines(repl_trimmed, base_indent) {
                                w.write_all(b"    + ")?;
                                w.write_all(l.as_bytes())?;
                                w.write_all(b"\n")?;
                            }
                        }
                    }
                }
                None => {
                    if !old_trimmed.contains('\n') && old_trimmed.len() <= 120 {
                        write!(w, "  {fp8}  {}:{}", s.rel_path, s.start.line)?;
                        write_spaces(w, loc_width.saturating_sub(loc_len))?;
                        writeln!(w, "  {}", old_trimmed.trim())?;
                    } else {
                        writeln!(w, "  {fp8}  {}:{}", s.rel_path, s.start.line)?;
                        for l in dedent_continuation_lines(old_trimmed, base_indent) {
                            w.write_all(b"    | ")?;
                            w.write_all(l.as_bytes())?;
                            w.write_all(b"\n")?;
                        }
                    }
                }
            }

            if bucket != ApplicabilityBucket::MachineApplicable {
                let mut wrote_note = false;
                for c in collect_distinct_check_clauses(s.check_condition.as_deref()) {
                    if !header_checks.contains(&c) {
                        if !wrote_note {
                            w.write_all(b"    note: ")?;
                            wrote_note = true;
                        } else {
                            w.write_all(b"; ")?;
                        }
                        w.write_all(c.as_bytes())?;
                    }
                }
                if wrote_note {
                    w.write_all(b"\n")?;
                }
            }
        }
    }
    Ok(())
}

fn write_plural(w: &mut impl Write, n: usize, singular: &str, plural: &str) -> io::Result<()> {
    if n == 1 {
        write!(w, "1 {singular}")
    } else {
        write!(w, "{n} {plural}")
    }
}

fn write_summary_line(
    w: &mut impl Write,
    reported_sites: usize,
    total_found_sites: usize,
    distinct_rules: usize,
    stats: &WorkspaceScanStats,
    clippy_messages_supplied: bool,
) -> io::Result<()> {
    w.write_all(b"summary: ")?;
    if reported_sites < total_found_sites {
        write_plural(w, reported_sites, "site", "sites")?;
        write!(w, " shown of {total_found_sites} found in ")?;
    } else {
        write_plural(w, reported_sites, "site", "sites")?;
        w.write_all(b" in ")?;
    }
    write_plural(w, distinct_rules, "rule", "rules")?;

    if stats.suppressed_by_keep > 0 {
        w.write_all(b"; suppressed by keep: ")?;
        write_plural(w, stats.suppressed_by_keep, "site", "sites")?;
    }

    if stats.suppressed_by_clippy > 0 {
        w.write_all(b"; suppressed by Clippy: ")?;
        write_plural(w, stats.suppressed_by_clippy, "site", "sites")?;
    }

    if !stats.off_by_default_rule_sites.is_empty() {
        let off_rules_count = stats.off_by_default_rule_sites.len();
        let off_sites_total: usize = stats.off_by_default_rule_sites.values().sum();
        w.write_all(b"; ")?;
        write_plural(w, off_rules_count, "rule", "rules")?;
        w.write_all(b" off by default (")?;
        write_plural(w, off_sites_total, "site", "sites")?;
        w.write_all(b") [")?;
        let mut sorted_off: Vec<(&str, usize)> = stats
            .off_by_default_rule_sites
            .iter()
            .map(|(id, &count)| (id.as_str(), count))
            .collect();
        sorted_off.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        for (idx, (id, count)) in sorted_off.iter().take(5).enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            write!(w, "{id}: {count}")?;
        }
        if sorted_off.len() > 5 {
            w.write_all(b", ...")?;
        }
        w.write_all(b"; pass --enable <id>]")?;
    }

    if !stats.excluded_subworkspaces.is_empty() {
        w.write_all(b"; excluded sub-workspaces: ")?;
        write!(w, "{} (", stats.excluded_subworkspaces.len())?;
        for (idx, dir) in stats.excluded_subworkspaces.iter().take(5).enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            w.write_all(dir.as_bytes())?;
        }
        if stats.excluded_subworkspaces.len() > 5 {
            w.write_all(b", ...")?;
        }
        w.write_all(b")")?;
    }

    if !clippy_messages_supplied {
        w.write_all(b"; Clippy messages not supplied")?;
    }

    if stats.stale_fingerprint_count > 0 {
        write!(
            w,
            "; stale-fingerprint: {} (",
            stats.stale_fingerprint_count
        )?;
        for (idx, sf) in stats.stale_fingerprints.iter().take(5).enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            write!(w, "{}:{} {}", sf.rel_path, sf.line, sf.rule_id)?;
        }
        if stats.stale_fingerprints.len() > 5 {
            w.write_all(b", ...")?;
        }
        w.write_all(b")")?;
    }

    if stats.unused_keep_count > 0 {
        write!(w, "; unused keep: {} (", stats.unused_keep_count)?;
        for (idx, uk) in stats.unused_keeps.iter().take(5).enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            w.write_all(uk.as_bytes())?;
        }
        if stats.unused_keeps.len() > 5 {
            w.write_all(b", ...")?;
        }
        w.write_all(b")")?;
    }

    if stats.outside_module_tree_files > 0 {
        w.write_all(b"; outside module tree: ")?;
        write_plural(w, stats.outside_module_tree_files, "file", "files")?;
        w.write_all(b" (")?;
        for (idx, (d, c)) in stats.outside_module_tree_dirs.iter().take(5).enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            write!(w, "{d}: {c}")?;
        }
        if stats.outside_module_tree_dirs.len() > 5 {
            w.write_all(b", ...")?;
        }
        w.write_all(b")")?;
    }
    if stats.included_via_include_files > 0 {
        w.write_all(b"; included via include!: ")?;
        write_plural(w, stats.included_via_include_files, "file", "files")?;
    }
    if stats.hidden_by_env_tier > 0 {
        w.write_all(b"; hidden by no_std/env_tier: ")?;
        write_plural(w, stats.hidden_by_env_tier, "site", "sites")?;
    }
    if stats.skipped_generated_files > 0 {
        w.write_all(b"; skipped generated: ")?;
        write_plural(w, stats.skipped_generated_files, "file", "files")?;
    }
    if stats.skipped_non_utf8_files > 0 {
        w.write_all(b"; skipped non-UTF-8: ")?;
        write_plural(w, stats.skipped_non_utf8_files, "file", "files")?;
    }
    if !stats.skipped_large_files.is_empty() {
        w.write_all(b"; skipped >2 MiB: ")?;
        write_plural(w, stats.skipped_large_files.len(), "file", "files")?;
        w.write_all(b" (")?;
        for (idx, f) in stats.skipped_large_files.iter().enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            w.write_all(f.as_bytes())?;
        }
        w.write_all(b")")?;
    }
    if stats.skipped_deep_subtrees > 0 {
        write!(
            w,
            "; skipped deep subtrees (>500): {}",
            stats.skipped_deep_subtrees
        )?;
    }
    if stats.budget_skipped_macros > 0 {
        write!(
            w,
            "; budget_skipped_macros: {}",
            stats.budget_skipped_macros
        )?;
    }
    if stats.files_with_parse_errors > 0 {
        w.write_all(b"; parsed with errors: ")?;
        write_plural(w, stats.files_with_parse_errors, "file", "files")?;
    }
    if stats.unparsed_macro_fragments > 0 {
        write!(
            w,
            "; unparsed macro fragments: {}",
            stats.unparsed_macro_fragments
        )?;
    }
    if stats.has_placeholders_count > 0 {
        write!(w, "; HasPlaceholders: {}", stats.has_placeholders_count)?;
    }
    if !stats.panicked_locations.is_empty() {
        write!(
            w,
            "; panics caught (please report): {} [",
            stats.panicked_locations.len()
        )?;
        for (idx, loc) in stats.panicked_locations.iter().enumerate() {
            if idx > 0 {
                w.write_all(b", ")?;
            }
            w.write_all(loc.as_bytes())?;
        }
        w.write_all(b"]")?;
    }
    Ok(())
}

fn first_line_trimmed(s: &str) -> &str {
    s.lines().next().unwrap_or_default().trim()
}

// ============================================================================
// Cargo `compiler-message` JSON Stream (`--format json`)
// ============================================================================

fn serialize_display<T: Display, S: serde::Serializer>(val: &T, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(val)
}

#[derive(Serialize)]
struct CargoCompilerMessageEnvelope<'a> {
    reason: &'static str,
    package_id: Cow<'a, str>,
    manifest_path: Cow<'a, str>,
    target: CargoJsonTarget<'a>,
    message: RustcDiagnostic<'a>,
    modernize: ModernizeRuleMetadata<'a>,
}

#[derive(Serialize)]
struct CargoJsonTarget<'a> {
    kind: [&'static str; 1],
    crate_types: [&'static str; 1],
    name: &'a str,
    src_path: Cow<'a, str>,
    edition: &'static str,
    doc: bool,
    doctest: bool,
    test: bool,
}

#[derive(Serialize)]
struct RustcDiagnostic<'a> {
    message: Cow<'a, str>,
    code: Option<RustcDiagnosticCode>,
    level: &'static str,
    spans: Vec<RustcDiagnosticSpan<'a>>,
    children: Vec<RustcDiagnostic<'a>>,
    rendered: Option<String>,
}

#[derive(Serialize)]
struct RustcDiagnosticCode {
    code: String,
    explanation: Option<&'static str>,
}

#[derive(Serialize)]
struct RustcDiagnosticSpan<'a> {
    file_name: &'a str,
    byte_start: usize,
    byte_end: usize,
    line_start: usize,
    line_end: usize,
    column_start: usize,
    column_end: usize,
    is_primary: bool,
    text: &'a [RustcDiagnosticSpanLine<'a>],
    label: Option<&'static str>,
    suggested_replacement: Option<&'a str>,
    suggestion_applicability: Option<&'static str>,
    expansion: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct RustcDiagnosticSpanLine<'a> {
    text: &'a str,
    highlight_start: usize,
    highlight_end: usize,
}

#[derive(Serialize)]
struct ModernizeRuleMetadata<'a> {
    rule_id: &'a str,
    aliases: &'a [String],
    track: RuleTrack,
    #[serde(serialize_with = "serialize_display")]
    since: cargo_modernize_core::inventory::RustMinorVersion,
    requires: &'a [String],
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
    sites_found: usize,
    sites_reported: usize,
    rules_matched: usize,
    clippy_messages_supplied: bool,
    stats: &'a WorkspaceScanStats,
}

#[derive(Serialize)]
struct JsonBasisEntry<'a> {
    packages: &'a [String],
    #[serde(serialize_with = "serialize_display")]
    rust_version: cargo_modernize_core::inventory::RustMinorVersion,
    reliable: bool,
    source: &'a str,
    edition: &'static str,
    static_manifest: bool,
}

pub(crate) fn write_json_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    catalog: &CatalogBundle,
    opts: ReportRenderOptions,
    w: &mut impl Write,
) -> io::Result<()> {
    // Build zero-clone lookup map for `(&[String], Option<CrateTier>)` by `rule_id`.
    let mut rule_req_tier: HashMap<&str, (&[String], Option<CrateTier>)> = HashMap::with_capacity(
        catalog.ast_rules.len() + catalog.manifest_rules.len() + catalog.text_rules.len(),
    );
    for r in &catalog.ast_rules {
        rule_req_tier.insert(
            r.meta.id.as_str(),
            (r.meta.requires.as_slice(), Some(r.meta.crate_tier)),
        );
    }
    for mr in &catalog.manifest_rules {
        rule_req_tier.insert(mr.id.as_str(), (mr.requires.as_slice(), None));
    }
    for tr in &catalog.text_rules {
        rule_req_tier.insert(tr.spec.id.as_str(), (tr.spec.requires.as_slice(), None));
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
                .copied()
                .unwrap_or((&[], None));
            write_compiler_message_envelope(w, f, requires, crate_tier, finding_deferred[idx])?;
        }
    }

    let basis_entries: Vec<JsonBasisEntry<'_>> = report
        .basis_groups
        .iter()
        .map(|bg| JsonBasisEntry {
            packages: &bg.packages,
            rust_version: bg.basis.version,
            reliable: bg.basis.reliable,
            source: &bg.basis.source_label,
            edition: bg.edition.as_str(),
            static_manifest: bg.static_manifest,
        })
        .collect();

    let summary_env = ModernizeSummaryEnvelope {
        reason: "modernize-summary",
        format_version: TEXT_REPORT_FORMAT_VERSION,
        covers: [report.covers[0].to_string(), report.covers[1].to_string()],
        basis: basis_entries,
        warnings: &report.warnings,
        sites_found: report.findings.len(),
        sites_reported: displayed_findings.len(),
        rules_matched: distinct_rules.len(),
        clippy_messages_supplied: opts.clippy_messages_supplied,
        stats: &report.stats,
    };
    serde_json::to_writer(&mut *w, &summary_env).map_err(io::Error::other)?;
    w.write_all(b"\n")
}

fn write_compiler_message_envelope(
    w: &mut impl Write,
    f: &WorkspaceFinding,
    requires: &[String],
    crate_tier: Option<CrateTier>,
    rustfix_deferred: bool,
) -> io::Result<()> {
    let package_id: Cow<'_, str> = match f.package_id.as_deref() {
        Some(id) => Cow::Borrowed(id),
        None => Cow::Owned(format!(
            "path+file://{}#{}@0.0.0",
            f.manifest_path
                .parent()
                .unwrap_or(f.manifest_path.as_path())
                .display(),
            f.package_name
        )),
    };

    let (kind_str, crate_type_str) = match f.target_kind {
        Some(TargetKind::Lib) => ("lib", "lib"),
        Some(TargetKind::ProcMacro) => ("proc-macro", "proc-macro"),
        Some(TargetKind::Bin) => ("bin", "bin"),
        Some(TargetKind::Test) => ("test", "bin"),
        Some(TargetKind::Example) => ("example", "bin"),
        Some(TargetKind::Bench) => ("bench", "bin"),
        Some(TargetKind::CustomBuild) => ("custom-build", "bin"),
        None => match f.track {
            RuleTrack::Manifest => ("manifest", "manifest"),
            RuleTrack::Text => ("text", "text"),
            RuleTrack::Ast => ("lib", "lib"),
        },
    };

    let target = CargoJsonTarget {
        kind: [kind_str],
        crate_types: [crate_type_str],
        name: f.target_name.as_deref().unwrap_or(&f.package_name),
        src_path: f
            .target_src_path
            .as_ref()
            .unwrap_or(&f.disk_path)
            .to_string_lossy(),
        edition: f.target_edition.map_or("2021", |e| e.as_str()),
        doc: matches!(f.target_kind, Some(TargetKind::Lib | TargetKind::Bin)),
        doctest: f.target_kind == Some(TargetKind::Lib),
        test: f.target_kind.is_some(),
    };

    let span_lines: Vec<RustcDiagnosticSpanLine<'_>> = f
        .context_lines
        .iter()
        .map(|(line_no, raw_line)| {
            let clean_line = raw_line.trim_end_matches('\r');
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
        file_name: &f.rel_path,
        byte_start: f.byte_range.start,
        byte_end: f.byte_range.end,
        line_start: f.start.line,
        line_end: f.end.line,
        column_start: f.start.column,
        column_end: f.end.column,
        is_primary: true,
        text: &span_lines,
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
        let help_span = RustcDiagnosticSpan {
            file_name: &f.rel_path,
            byte_start: f.byte_range.start,
            byte_end: f.byte_range.end,
            line_start: f.start.line,
            line_end: f.end.line,
            column_start: f.start.column,
            column_end: f.end.column,
            is_primary: true,
            text: &span_lines,
            label: None,
            suggested_replacement: Some(repl.as_str()),
            suggestion_applicability: Some(app_str.unwrap_or("MaybeIncorrect")),
            expansion: None,
        };
        children.push(RustcDiagnostic {
            message: Cow::Borrowed("replace with the modernized form"),
            code: None,
            level: "help",
            spans: vec![help_span],
            children: Vec::new(),
            rendered: None,
        });
    }
    if let Some(ref kw) = f.keep_when {
        children.push(RustcDiagnostic {
            message: Cow::Owned(format!("keep when: {kw}")),
            code: None,
            level: "note",
            spans: Vec::new(),
            children: Vec::new(),
            rendered: None,
        });
    }
    if let Some(ref cc) = f.check_condition {
        children.push(RustcDiagnostic {
            message: Cow::Owned(format!("check: {cc}")),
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
        message: Cow::Borrowed(&f.message),
        code: Some(RustcDiagnosticCode {
            code: format!("cargo_modernize::{}", f.rule_id),
            explanation: None,
        }),
        level: "warning",
        spans: vec![primary_span],
        children,
        rendered: Some(rendered),
    };

    let env = CargoCompilerMessageEnvelope {
        reason: "compiler-message",
        package_id,
        manifest_path: f.manifest_path.to_string_lossy(),
        target,
        message,
        modernize: ModernizeRuleMetadata {
            rule_id: &f.rule_id,
            aliases: &f.rule_aliases,
            track: f.track,
            since: f.since,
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
    };
    serde_json::to_writer(&mut *w, &env).map_err(io::Error::other)?;
    w.write_all(b"\n")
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

    #[test]
    fn char_width_counts_unicode_scalars_not_utf8_bytes() {
        assert_eq!(char_width("src/a.rs"), 8);
        assert_eq!(char_width("src/модуль.rs"), 13);
        assert_eq!("src/модуль.rs".len(), 19);
    }

    #[test]
    fn github_report_emits_error_annotation_for_caught_panics() {
        use cargo_modernize_core::{
            CatalogBundle, DiscoveryOptions, EffectiveConfig, ScanScope, TEST_PANIC_RULE_ID,
            WorkspaceModel, scan_workspace,
        };
        let td = tempfile::TempDir::new().unwrap();
        std::fs::write(
            td.path().join("Cargo.toml"),
            "[package]\nname = \"panic_gh\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(td.path().join("src")).unwrap();
        std::fs::write(
            td.path().join("src/lib.rs"),
            "pub fn trigger_modernize_test_panic() {}\n",
        )
        .unwrap();
        let panic_cat = CatalogBundle::builtin()
            .unwrap()
            .clone_with_test_panic_rule();
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(td.path().to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .unwrap();
        let mut enabled = std::collections::BTreeSet::new();
        enabled.insert(TEST_PANIC_RULE_ID.to_string());
        let cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            enabled,
            std::collections::BTreeSet::new(),
            std::collections::BTreeSet::new(),
            false,
        )
        .unwrap();
        let report = scan_workspace(&ws, &panic_cat, &cfg, &ScanScope::default()).unwrap();
        assert_eq!(report.stats.panicked_locations.len(), 1);
        let mut buf = Vec::new();
        write_github_report(
            &report,
            &[],
            ReportRenderOptions {
                summary_only: false,
                is_narrowed: false,
                is_check_mode: true,
                clippy_messages_supplied: false,
            },
            &mut buf,
        )
        .unwrap();
        let rendered = String::from_utf8(buf).unwrap();
        assert!(
            rendered.contains("::error title=cargo-modernize::internal panic while scanning ")
                && rendered.contains("src/lib.rs"),
            "expected GitHub ::error annotation for caught panic:\n{rendered}"
        );
    }
}
