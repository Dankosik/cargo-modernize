//! Local exporter for `C4` (`needs-types`) modernization entries targeting upstream `rust-clippy`
//! (`cargo xtask export-clippy-candidates [--out <PATH>]`).

use cargo_modernize_core::rule::{
    ClippyRelation, InventoryIndex, RawRuleEntryFile, RuleClass, RuleMeta,
};
use cargo_modernize_core::triage::{TriageFile, TriageOutcome};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn cmd_export_clippy_candidates(
    raw_args: &[String],
    workspace_root: &Path,
) -> Result<(), String> {
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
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
                i += 1;
                let p = raw_args
                    .get(i)
                    .ok_or_else(|| "--out requires a <PATH>".to_string())?;
                out_path = Some(PathBuf::from(p));
            }
            other => {
                return Err(format!(
                    "unknown `export-clippy-candidates` option `{other}`"
                ));
            }
        }
        i += 1;
    }

    let catalog_dir = workspace_root.join("catalog");
    let inventory = InventoryIndex::from_dir(&catalog_dir.join("inventory"))?;
    let triage = TriageFile::load_from_path(&catalog_dir.join("triage.toml"))?;

    let mut entry_paths = Vec::new();
    collect_toml_files(&catalog_dir.join("entries"), &mut entry_paths);
    let mut c4_entries: Vec<RuleMeta> = Vec::new();
    for p in &entry_paths {
        let raw =
            fs::read_to_string(p).map_err(|e| format!("failed to read {}: {e}", p.display()))?;
        let file: RawRuleEntryFile =
            toml::from_str(&raw).map_err(|e| format!("failed to parse {}: {e}", p.display()))?;
        for raw_entry in file.entries {
            let meta = RuleMeta::from_raw(raw_entry, &inventory)?;
            if meta.class == RuleClass::C4 {
                c4_entries.push(meta);
            }
        }
    }
    c4_entries.sort_by(|a, b| b.since.cmp(&a.since).then_with(|| a.id.cmp(&b.id)));

    let is_covered = |e: &&RuleMeta| {
        e.clippy_lints
            .iter()
            .any(|cl| cl.relation == ClippyRelation::SameFix)
    };
    let open_candidates: Vec<&RuleMeta> = c4_entries.iter().filter(|e| !is_covered(e)).collect();
    let covered_by_clippy: Vec<&RuleMeta> = c4_entries.iter().filter(is_covered).collect();

    let needs_types_triage_count = triage
        .entries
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
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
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

fn collect_toml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_toml_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("toml") {
            out.push(p);
        }
    }
}
