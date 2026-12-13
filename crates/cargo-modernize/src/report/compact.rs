//! One-line-per-site compact report formatter (`--format compact`).

use super::summary::write_summary_line;
use super::{ApplicabilityBucket, first_line_trimmed, inline_snippet};
use cargo_modernize_core::{WorkspaceFinding, WorkspaceScanReport};
use std::collections::BTreeSet;
use std::io::{self, Write};

/// Options governing `--format compact` output.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompactRenderOptions {
    pub summary_only: bool,
    pub clippy_messages_supplied: bool,
}

/// Renders one non-collapsing line per site (`path:line:col: rule-id [since 1.NN, Applicability, fp8] old -> new`)
/// plus `warning:` lines and the `summary:` footer (`--format compact`).
pub(crate) fn write_compact_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: CompactRenderOptions,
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
            write!(
                w,
                "{}:{}:{}: {} [since {}, {}, {}] ",
                f.rel_path, f.start.line, f.start.column, f.rule_id, f.since, app_label, fp8
            )?;
            match &f.suggested_replacement {
                Some(repl) if !repl.trim().is_empty() => {
                    write!(
                        w,
                        "{} -> {}",
                        inline_snippet(&f.matched_text, 120),
                        inline_snippet(repl, 120)
                    )?;
                }
                _ => {
                    if !f.matched_text.trim().is_empty() {
                        write!(w, "{}", inline_snippet(&f.matched_text, 120))?;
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
