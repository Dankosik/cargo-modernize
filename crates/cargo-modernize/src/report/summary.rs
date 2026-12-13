//! Shared `summary:` footer rendering for `text` and `compact` reports.

use super::write_joined_list;
use cargo_modernize_core::WorkspaceScanStats;
use std::io::{self, Write};

fn write_plural(w: &mut impl Write, n: usize, singular: &str, plural: &str) -> io::Result<()> {
    if n == 1 {
        write!(w, "1 {singular}")
    } else {
        write!(w, "{n} {plural}")
    }
}

pub(super) fn write_summary_line(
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
        write_joined_list(w, sorted_off, b", ", Some(5), |w, (id, count)| {
            write!(w, "{id}: {count}")
        })?;
        w.write_all(b"; pass --enable <id>]")?;
    }

    if !stats.excluded_subworkspaces.is_empty() {
        w.write_all(b"; excluded sub-workspaces: ")?;
        write!(w, "{} (", stats.excluded_subworkspaces.len())?;
        write_joined_list(
            w,
            &stats.excluded_subworkspaces,
            b", ",
            Some(5),
            |w, dir| w.write_all(dir.as_bytes()),
        )?;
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
        write_joined_list(w, &stats.stale_fingerprints, b", ", Some(5), |w, sf| {
            write!(w, "{}:{} {}", sf.rel_path, sf.line, sf.rule_id)
        })?;
        w.write_all(b")")?;
    }

    if stats.unused_keep_count > 0 {
        write!(w, "; unused keep: {} (", stats.unused_keep_count)?;
        write_joined_list(w, &stats.unused_keeps, b", ", Some(5), |w, uk| {
            w.write_all(uk.as_bytes())
        })?;
        w.write_all(b")")?;
    }

    if stats.outside_module_tree_files > 0 {
        w.write_all(b"; outside module tree: ")?;
        write_plural(w, stats.outside_module_tree_files, "file", "files")?;
        w.write_all(b" (")?;
        write_joined_list(
            w,
            &stats.outside_module_tree_dirs,
            b", ",
            Some(5),
            |w, (d, c)| write!(w, "{d}: {c}"),
        )?;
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
        write_joined_list(w, &stats.skipped_large_files, b", ", None, |w, f| {
            w.write_all(f.as_bytes())
        })?;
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
        write_joined_list(w, &stats.panicked_locations, b", ", None, |w, loc| {
            w.write_all(loc.as_bytes())
        })?;
        w.write_all(b"]")?;
    }
    Ok(())
}
