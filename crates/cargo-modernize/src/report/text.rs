//! Human-readable `format 1` text report formatter.

use super::summary::write_summary_line;
use super::{
    ApplicabilityBucket, TABLE_COLLAPSE_THRESHOLD, TEXT_REPORT_FORMAT_VERSION, first_line_trimmed,
    write_joined_list,
};
use cargo_modernize_core::{
    Applicability, BasisGroup, RustMinorVersion, VerifiedBy, WorkspaceFinding, WorkspaceScanReport,
};
use std::collections::BTreeMap;
use std::io::{self, Write};

/// Detail layout mode for `format 1` text reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextDetailMode {
    SummaryOnly,
    Detailed,
    AutoCollapse,
}

/// Options governing `format 1` text report output.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TextRenderOptions {
    pub detail: TextDetailMode,
    pub clippy_messages_supplied: bool,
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

/// Renders the `format 1` human-readable report (`format 1`, `basis:`, `warning:`, rule blocks or
/// summary table, and `summary:` footer).
pub(crate) fn write_text_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: TextRenderOptions,
    w: &mut impl Write,
) -> io::Result<()> {
    writeln!(w, "format {TEXT_REPORT_FORMAT_VERSION}")?;

    let [min_cov, max_cov] = report.covers;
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

    let mut by_rule: BTreeMap<&str, Vec<&WorkspaceFinding>> = BTreeMap::new();
    for f in displayed_findings {
        by_rule.entry(f.rule_id.as_str()).or_default().push(f);
    }
    let mut ordered_groups: Vec<(&str, Vec<&WorkspaceFinding>)> = by_rule.into_iter().collect();
    ordered_groups.sort_by(|(id_a, sites_a), (id_b, sites_b)| {
        sites_b
            .len()
            .cmp(&sites_a.len())
            .then_with(|| id_a.cmp(id_b))
    });

    let auto_collapsed = opts.detail == TextDetailMode::AutoCollapse
        && displayed_findings.len() > TABLE_COLLAPSE_THRESHOLD;
    let collapse_to_table = opts.detail == TextDetailMode::SummaryOnly || auto_collapsed;

    if !ordered_groups.is_empty() {
        w.write_all(b"\n")?;
        if collapse_to_table {
            write_rule_table(&ordered_groups, w)?;
            if auto_collapsed {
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

/// Computes the common leading ASCII space count to strip from continuation lines when rendering
/// multi-line `-`/`+`/`|` blocks in human-readable `text` reports (display-only; never alters
/// JSON or replacement bytes).
fn dedent_continuation_lines<'a>(snippet: &'a str, base_line_indent: usize) -> Vec<&'a str> {
    let lines: Vec<&'a str> = snippet.lines().collect();
    let Some((&first, rest)) = lines.split_first() else {
        return lines;
    };
    if rest.is_empty() || base_line_indent == 0 {
        return lines;
    }
    let min_cont_spaces = rest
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
    out.push(first);
    for &l in rest {
        if l.trim().is_empty() {
            out.push("");
        } else {
            out.push(l.get(strip..).unwrap_or(l));
        }
    }
    out
}

fn write_basis_line(
    w: &mut impl Write,
    bg: &BasisGroup,
    multi_group: bool,
    min_cov: RustMinorVersion,
    max_cov: RustMinorVersion,
) -> io::Result<()> {
    let prov = &bg.basis.source_label;
    let extra_static = if bg.static_manifest && !prov.contains("static-manifest") {
        ", static-manifest"
    } else {
        ""
    };
    if multi_group {
        w.write_all(b"basis: [")?;
        write_joined_list(w, &bg.packages, b", ", None, |w, p| {
            w.write_all(p.as_bytes())
        })?;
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
        let Some(&first) = sites.first() else {
            continue;
        };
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
    let Some(&first) = sites.first() else {
        return Ok(());
    };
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
        write_joined_list(w, &header_checks, b"; ", None, |w, hc| {
            w.write_all(hc.as_bytes())
        })?;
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

            if bucket != ApplicabilityBucket::With(Applicability::MachineApplicable) {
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
    let Some((first, rest)) = per_site.split_first() else {
        return Vec::new();
    };
    first
        .iter()
        .copied()
        .filter(|clause| rest.iter().all(|cs| cs.contains(clause)))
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
        assert!(dedent_continuation_lines("", 8).is_empty());
    }

    #[test]
    fn shared_header_check_clauses_omits_checks_when_machine_applicable_and_keeps_common_c3_checks()
    {
        assert!(shared_header_check_clauses(&[]).is_empty());
        assert!(
            shared_header_check_clauses(&[(Some(Applicability::MachineApplicable), None)])
                .is_empty()
        );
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
}
