//! Local exporter for `C4` (`needs-types`) modernization entries targeting upstream `rust-clippy`
//! (`cargo xtask export-clippy-candidates [--out <PATH>]`).

use crate::check_catalog::load_disk_rule_metas;
use crate::cli_args::ArgCursor;
use cargo_modernize_core::{
    ClippyRelation, InventoryIndex, RuleClass, RuleMeta, TriageFile, TriageOutcome,
};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn cmd_export_clippy_candidates(
    raw_args: &[String],
    workspace_root: &Path,
) -> Result<(), String> {
    let mut out_path: Option<PathBuf> = None;
    let mut args = ArgCursor::new(raw_args);
    while let Some(arg) = args.next_arg() {
        match arg {
            "-h" | "--help" => {
                println!(
                    "\
cargo xtask export-clippy-candidates — export C4 (needs-types) catalog entries as Markdown for rust-clippy

USAGE:
    cargo xtask export-clippy-candidates [--out <PATH>]

OPTIONS:
    --out <PATH>    Write Markdown report to <PATH> (default: stdout)"
                );
                return Ok(());
            }
            "--out" => {
                out_path = Some(args.next_path("--out")?);
            }
            other => {
                return Err(format!(
                    "unknown `export-clippy-candidates` option `{other}`"
                ));
            }
        }
    }

    let catalog_dir = workspace_root.join("catalog");
    let inventory =
        InventoryIndex::from_dir(&catalog_dir.join("inventory")).map_err(|e| e.to_string())?;
    let triage =
        TriageFile::load_from_path(&catalog_dir.join("triage.toml")).map_err(|e| e.to_string())?;

    let mut c4_entries: Vec<RuleMeta> =
        load_disk_rule_metas(&catalog_dir.join("entries"), &inventory)?
            .into_iter()
            .filter(|m| m.class == RuleClass::C4)
            .collect();
    c4_entries.sort_by(|a, b| b.since.cmp(&a.since).then_with(|| a.id.cmp(&b.id)));

    let is_covered = |e: &&RuleMeta| {
        e.clippy_lints
            .iter()
            .any(|cl| cl.relation == ClippyRelation::SameFix)
    };
    let open_candidates: Vec<&RuleMeta> = c4_entries.iter().filter(|e| !is_covered(e)).collect();
    let covered_by_clippy: Vec<&RuleMeta> = c4_entries.iter().filter(is_covered).collect();

    let needs_types_triage_count = triage
        .entries()
        .iter()
        .filter(|t| t.outcome == TriageOutcome::NeedsTypes)
        .count();

    let mut md = String::new();
    let _ = writeln!(
        md,
        "# `cargo-modernize` C4 (`needs-types`) Candidates for `rust-clippy`\n"
    );
    let _ = writeln!(
        md,
        "- **Catalog coverage:** Rust `{}`–`{}`",
        triage.min_covered(),
        triage.max_covered()
    );
    let _ = writeln!(
        md,
        "- **Total `C4` knowledge passports:** {} ({} open upstream candidates without a Clippy lint, {} already covered by `clippy`)",
        c4_entries.len(),
        open_candidates.len(),
        covered_by_clippy.len()
    );
    let _ = writeln!(
        md,
        "- **Total `needs-types` triage records:** {needs_types_triage_count}\n"
    );

    let _ = writeln!(md, "## 1. Open Upstream Candidates (No Clippy Lint Yet)\n");
    if open_candidates.is_empty() {
        let _ = writeln!(md, "_None._\n");
    } else {
        for e in &open_candidates {
            write_candidate_section(&mut md, e, &inventory);
        }
    }

    let _ = writeln!(
        md,
        "## 2. Already Covered by `rust-clippy` (Tracked for Reference & AI Guidelines)\n"
    );
    for e in &covered_by_clippy {
        write_candidate_section(&mut md, e, &inventory);
    }

    if let Some(path) = out_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(&path, &md).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        eprintln!(
            "Exported {} C4 entries ({} open, {} Clippy-covered) to {}",
            c4_entries.len(),
            open_candidates.len(),
            covered_by_clippy.len(),
            path.display()
        );
    } else {
        print!("{md}");
    }
    Ok(())
}

fn write_candidate_section(md: &mut String, e: &RuleMeta, inv: &InventoryIndex) {
    let lints: Vec<String> = e
        .clippy_lints
        .iter()
        .map(|c| match c.relation {
            ClippyRelation::SameFix => c.name.clone(),
            ClippyRelation::Risk => format!("{} (risk)", c.name),
        })
        .collect();
    let lint_tag = if lints.is_empty() {
        "none".to_string()
    } else {
        lints.join(", ")
    };
    let _ = writeln!(
        md,
        "### `{}` (Rust {}, impact: {})\n",
        e.id, e.since, e.impact
    );
    let _ = writeln!(md, "- **Summary:** {}", e.summary);
    let _ = writeln!(md, "- **Inventory keys:** `{}`", e.requires.join("`, `"));
    let _ = writeln!(md, "- **Existing Clippy lint:** `{lint_tag}`");
    if let Some(ref note) = e.clippy_candidate_note {
        let _ = writeln!(md, "- **Why `TyCtxt`/HIR is required:** {note}");
    }
    if let Some(ref kw) = e.keep_when {
        let _ = writeln!(md, "- **When to keep old form:** {kw}");
    }
    for req in &e.requires {
        if let Some(entry) = inv.by_id.get(req) {
            for it in entry.items.iter().take(2) {
                if let Some(ref url) = it.docs_url {
                    let _ = writeln!(md, "- **Docs:** {url}");
                }
            }
        }
    }
    if let (Some(b), Some(a)) = (&e.before_example, &e.after_example) {
        let _ = writeln!(
            md,
            "\n```rust\n// Before:\n{}\n\n// After:\n{}\n```\n",
            b.trim(),
            a.trim()
        );
    } else {
        md.push('\n');
    }
}
