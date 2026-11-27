//! Rule documentation (`cargo modernize explain <id1> [<id2> ...]`) and context/rejection tracer
//! (`cargo modernize why <id> <file:line[:col]>`) across Rust AST, guideline-only (`C4`),
//! `Cargo.toml` manifest, and non-Rust text tracks.

mod why;

pub use why::{WhyOptions, explain_why_not_matched};

use crate::catalog::{CatalogBundle, CatalogRuleRef};
use crate::context::TargetKind;
use crate::inventory::{EntryKind, InventoryEntry};
use crate::manifest_rules::{ManifestDetector, ManifestRuleSpec};
use crate::rule::{
    BehaviorSpec, ClippyRelation, Confidence, InventoryIndex, RuleDefault, RuleMeta, RuleStatus,
    SemverImpact, VerifiedBy,
};
use crate::text_rules::CompiledTextRule;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Formats comprehensive documentation for a single rule ID or legacy alias.
pub(crate) fn explain_rule(
    catalog: &CatalogBundle,
    query: &str,
) -> Result<String, crate::error::ModernizeError> {
    let trimmed = query.trim();
    let Some(resolved) = catalog.find_rule(trimmed) else {
        return Err(crate::error::ModernizeError::Usage(format!(
            "unknown rule `{trimmed}` in active catalog"
        )));
    };

    let mut out = String::new();
    if let Some(alias) = resolved.matched_via_alias {
        let _ = writeln!(
            out,
            "note: `{alias}` is an alias for `{}`\n",
            resolved.canonical_id
        );
    }

    match resolved.rule {
        CatalogRuleRef::Ast(rule) => render_rule_meta_explain(&mut out, catalog, &rule.meta),
        CatalogRuleRef::Guideline(meta) => render_rule_meta_explain(&mut out, catalog, meta),
        CatalogRuleRef::Manifest(rule) => render_manifest_rule_explain(&mut out, catalog, rule),
        CatalogRuleRef::Text(rule) => render_text_rule_explain(&mut out, catalog, rule),
    }

    Ok(out)
}

/// Formats documentation for one or more rule IDs (`cargo modernize explain <id1> [<id2> ...]`)
/// supporting the two-step AI agent workflow (`guidelines list` -> `explain <ids>`).
pub fn explain_rules(
    catalog: &CatalogBundle,
    queries: &[String],
) -> Result<String, crate::error::ModernizeError> {
    if queries.is_empty() {
        return Err(crate::error::ModernizeError::Usage(
            "`explain` requires at least one rule ID".to_string(),
        ));
    }
    let mut sections = Vec::with_capacity(queries.len());
    for q in queries {
        sections.push(explain_rule(catalog, q)?);
    }
    Ok(sections.join("\n---\n\n"))
}

fn render_rule_meta_explain(out: &mut String, catalog: &CatalogBundle, meta: &RuleMeta) {
    let _ = writeln!(
        out,
        "Rule: {} (track: {}, class: {}, impact: {})",
        meta.id,
        meta.track.as_str(),
        meta.class.label(),
        meta.impact.as_str()
    );
    if !meta.aliases.is_empty() {
        let _ = writeln!(out, "Aliases: {}", meta.aliases.join(", "));
    }
    let _ = writeln!(
        out,
        "Status: {}, default = {}, confidence = {}{}",
        status_str(meta.status),
        default_str(meta.default),
        confidence_str(meta.confidence),
        meta.earned
            .map_or_else(String::new, |ap| format!(", earned = {}", ap.as_str()))
    );
    let _ = writeln!(out, "Summary: {}", meta.message);

    // Availability & gates
    let _ = writeln!(out, "\nAvailability:");
    let _ = writeln!(out, "  Minimum Rust version: {}", meta.since);
    let const_desc = if meta.const_allowed {
        match meta.const_since {
            Some(cs) if cs > meta.since => format!("allowed since Rust {cs}"),
            Some(cs) => format!("allowed (since Rust {cs})"),
            None => format!("allowed (since Rust {})", meta.since),
        }
    } else {
        "not allowed in const context".to_string()
    };
    let _ = writeln!(out, "  Const context: {const_desc}");
    let _ = writeln!(out, "  Crate tier: {}", meta.crate_tier);
    if let Some(ed) = meta.edition {
        let _ = writeln!(out, "  Minimum edition: {}", ed.as_str());
    }
    if !meta.targets.is_empty() {
        let ts: Vec<&str> = meta
            .targets
            .iter()
            .copied()
            .map(TargetKind::as_str)
            .collect();
        let _ = writeln!(out, "  Cargo targets: {}", ts.join(", "));
    }
    if let Some(ref dep) = meta.requires_dependency {
        let _ = writeln!(out, "  Requires dependency: {dep}");
    }
    if !meta.supersedes.is_empty() {
        let _ = writeln!(out, "  Supersedes: {}", meta.supersedes.join(", "));
    }

    // Before / After examples from paired fixtures or declarative passport
    render_examples_section(out, catalog, &meta.id, Some(meta), None, None);

    // Behavioral differences
    render_behavior_section(out, &meta.behavior);

    // SemVer impact
    let _ = writeln!(out, "\nSemVer impact: {}", semver_str(meta.semver));

    // Keep-when & Check
    let _ = writeln!(
        out,
        "When to keep old form: {}",
        meta.keep_when.as_deref().unwrap_or("none")
    );
    render_check_section(out, meta.check_message.as_deref(), meta.verified_by);

    if let Some(ref note) = meta.clippy_candidate_note {
        let _ = writeln!(out, "Type-wall / Clippy note: {note}");
    }

    if !meta.clippy_lints.is_empty() {
        let specs: Vec<String> = meta
            .clippy_lints
            .iter()
            .map(|cl| {
                let rel = match cl.relation {
                    ClippyRelation::SameFix => "same-fix",
                    ClippyRelation::Risk => "risk",
                };
                format!("{} ({rel})", cl.name)
            })
            .collect();
        let _ = writeln!(out, "Clippy lints: {}", specs.join(", "));
    }

    render_inventory_api_section(out, &catalog.inventory, &meta.requires);
}

fn render_manifest_rule_explain(
    out: &mut String,
    catalog: &CatalogBundle,
    rule: &ManifestRuleSpec,
) {
    let _ = writeln!(out, "Rule: {} (track: cargo-toml)", rule.id);
    if !rule.aliases.is_empty() {
        let _ = writeln!(out, "Aliases: {}", rule.aliases.join(", "));
    }
    let _ = writeln!(
        out,
        "Status: {}, default = {}, confidence = {}{}",
        status_str(rule.status),
        default_str(rule.default),
        confidence_str(rule.confidence),
        rule.earned
            .map_or_else(String::new, |ap| format!(", earned = {}", ap.as_str()))
    );
    let _ = writeln!(out, "Summary: {}", rule.summary);
    if let Some(ref expl) = rule.explanation {
        let _ = writeln!(out, "Explanation: {}", expl.trim());
    }

    let _ = writeln!(out, "\nAvailability:");
    let _ = writeln!(out, "  Minimum Rust version: {}", rule.since);
    let _ = writeln!(
        out,
        "  Const context: not applicable (Cargo.toml manifest rule)"
    );
    if let Some(ed) = rule.edition {
        let _ = writeln!(out, "  Edition requirement: {}", ed.as_str());
    }
    let _ = writeln!(out, "  Target files: Cargo.toml");

    render_examples_section(out, catalog, &rule.id, None, Some(rule), None);
    render_behavior_section(out, &rule.behavior);
    let _ = writeln!(out, "\nSemVer impact: {}", semver_str(rule.semver));
    let _ = writeln!(
        out,
        "When to keep old form: {}",
        rule.keep_when.as_deref().unwrap_or("none")
    );
    render_check_section(out, rule.check_message.as_deref(), rule.verified_by);
    render_inventory_api_section(out, &catalog.inventory, &rule.requires);
}

fn render_text_rule_explain(out: &mut String, catalog: &CatalogBundle, rule: &CompiledTextRule) {
    let spec = &rule.spec;
    let _ = writeln!(out, "Rule: {} (track: text)", spec.id);
    if !spec.aliases.is_empty() {
        let _ = writeln!(out, "Aliases: {}", spec.aliases.join(", "));
    }
    let _ = writeln!(
        out,
        "Status: {}, default = {}, confidence = {}",
        status_str(spec.status),
        default_str(spec.default),
        confidence_str(spec.confidence)
    );
    let _ = writeln!(out, "Summary: {}", spec.summary);
    if let Some(ref expl) = spec.explanation {
        let _ = writeln!(out, "Explanation: {}", expl.trim());
    }

    let _ = writeln!(out, "\nAvailability:");
    let _ = writeln!(out, "  Minimum Rust version: {}", spec.since);
    let _ = writeln!(out, "  Const context: not applicable (non-Rust text rule)");
    if let Some(ed) = spec.edition {
        let _ = writeln!(out, "  Minimum edition: {}", ed.as_str());
    }
    let _ = writeln!(out, "  File globs: {}", spec.files.join(", "));
    if !spec.exclude_files.is_empty() {
        let _ = writeln!(out, "  Excluded globs: {}", spec.exclude_files.join(", "));
    }

    render_examples_section(out, catalog, &spec.id, None, None, Some(rule));
    render_behavior_section(out, &spec.behavior);
    let _ = writeln!(out, "\nSemVer impact: none (non-Rust project text file)");
    let _ = writeln!(
        out,
        "When to keep old form: {}",
        spec.keep_when.as_deref().unwrap_or("none")
    );
    render_check_section(out, spec.check_message.as_deref(), spec.verified_by);
    if !spec.requires.is_empty() {
        render_inventory_api_section(out, &catalog.inventory, &spec.requires);
    } else {
        let _ = writeln!(
            out,
            "\nStabilized API & documentation:\n  (non-Rust text rule; see summary above)"
        );
    }
}

fn render_examples_section(
    out: &mut String,
    catalog: &CatalogBundle,
    rule_id: &str,
    meta: Option<&RuleMeta>,
    manifest_rule: Option<&ManifestRuleSpec>,
    text_rule: Option<&CompiledTextRule>,
) {
    let _ = writeln!(out, "\nBefore / After:");

    // 1. Prefer declarative `before_example` / `after_example` from `RuleMeta` when present.
    if let Some(m) = meta
        && (m.before_example.is_some() || m.after_example.is_some())
    {
        if let Some(ref b) = m.before_example {
            let _ = writeln!(out, "  Before:");
            for line in b.trim().lines() {
                let _ = writeln!(out, "    {line}");
            }
        }
        if let Some(ref a) = m.after_example {
            let _ = writeln!(out, "  After:");
            for line in a.trim().lines() {
                let _ = writeln!(out, "    {line}");
            }
        }
        return;
    }

    // 2. Fall back to paired fixtures `<id>.<ext>` and `<id>.fixed.<ext>` in `catalog`.
    let prefix = format!("{rule_id}.");
    let mut found_fixture = false;
    for (key, before_content) in catalog.iter_fixtures() {
        let file_name = key.rsplit('/').next().unwrap_or(key);
        if !file_name.starts_with(&prefix)
            || file_name.contains(".fixed.")
            || file_name.contains(".const.")
        {
            continue;
        }
        let ext = &file_name[prefix.len()..];
        let fixed_suffix = format!("{rule_id}.fixed.{ext}");
        let fixed_content = catalog
            .iter_fixtures()
            .find(|(k, _)| k.rsplit('/').next().unwrap_or(*k) == fixed_suffix)
            .map(|(_, v)| v);

        let (before_snip, after_snip) =
            extract_fixture_example_pair(before_content, fixed_content, rule_id);
        let _ = writeln!(out, "  Fixture example ({file_name}):");
        let _ = writeln!(out, "    Before:");
        for line in before_snip.lines() {
            let _ = writeln!(out, "      {line}");
        }
        if let Some(after_s) = after_snip {
            let _ = writeln!(out, "    After:");
            for line in after_s.lines() {
                let _ = writeln!(out, "      {line}");
            }
        }
        found_fixture = true;
        break;
    }

    if found_fixture {
        return;
    }

    if let Some(mrule) = manifest_rule {
        match &mrule.detector {
            ManifestDetector::RedundantResolverV2 => {
                let _ = writeln!(
                    out,
                    "  Before: `resolver = \"2\"` (in Edition 2021 `[package]`)"
                );
                let _ = writeln!(
                    out,
                    "  After:  (removed; Resolver v2 is the default in Edition 2021)"
                );
            }
            ManifestDetector::RedundantResolverV3 => {
                let _ = writeln!(
                    out,
                    "  Before: `resolver = \"3\"` (in Edition 2024 `[package]`)"
                );
                let _ = writeln!(
                    out,
                    "  After:  (removed; Resolver v3 is the default in Edition 2024)"
                );
            }
            ManifestDetector::WorkspaceDependencyInheritance => {
                let _ = writeln!(
                    out,
                    "  Before: `serde = \"1.0\"` (matching `[workspace.dependencies.serde]`)"
                );
                let _ = writeln!(out, "  After:  `serde = {{ workspace = true }}`");
            }
            ManifestDetector::WorkspacePackageInheritance => {
                let _ = writeln!(
                    out,
                    "  Before: `edition = \"2021\"` (matching `[workspace.package]`)"
                );
                let _ = writeln!(out, "  After:  `edition.workspace = true`");
            }
            ManifestDetector::CrateLintsTable => {
                let _ = writeln!(
                    out,
                    "  Before: `#![warn(...)]` in `src/lib.rs` / `src/main.rs`"
                );
                let _ = writeln!(out, "  After:  `[lints]` table in `Cargo.toml`");
            }
            ManifestDetector::DeprecatedUnderscoreKeys => {
                let _ = writeln!(
                    out,
                    "  Before: `[project]`, `dev_dependencies`, `default_features`, `crate_type`, `proc_macro`"
                );
                let _ = writeln!(
                    out,
                    "  After:  `[package]`, `dev-dependencies`, `default-features`, `crate-type`, `proc-macro`"
                );
            }
        }
    } else if let Some(trule) = text_rule {
        let _ = writeln!(out, "  Pattern:     `{}`", trule.spec.pattern);
        let _ = writeln!(
            out,
            "  Replacement: {}",
            trule
                .spec
                .replacement
                .as_deref()
                .map_or_else(|| "(diagnostic-only)".to_string(), |r| format!("`{r}`"))
        );
    } else {
        let _ = writeln!(out, "  (see API documentation below)");
    }
}

fn extract_fixture_example_pair(
    before_raw: &str,
    fixed_raw: Option<&str>,
    rule_id: &str,
) -> (String, Option<String>) {
    let before_lines: Vec<&str> = before_raw.lines().collect();
    let fixed_lines: Option<Vec<&str>> = fixed_raw.map(|f| f.lines().collect());

    let marker_rs = format!("//~ {rule_id}");
    let marker_sh = format!("#~ {rule_id}");
    let marked_indices: Vec<usize> = before_lines
        .iter()
        .enumerate()
        .filter_map(|(idx, l)| {
            (l.contains(&marker_rs) || l.contains(&marker_sh) || l.contains("//~")).then_some(idx)
        })
        .collect();

    if !marked_indices.is_empty()
        && let Some(ref f_lines) = fixed_lines
        && f_lines.len() == before_lines.len()
    {
        let mut b_out = Vec::new();
        let mut f_out = Vec::new();
        for &idx in marked_indices.iter().take(3) {
            b_out.push(
                strip_inline_fixture_marker(before_lines[idx])
                    .trim()
                    .to_string(),
            );
            f_out.push(strip_inline_fixture_marker(f_lines[idx]).trim().to_string());
        }
        return (b_out.join("\n"), Some(f_out.join("\n")));
    }

    let trim_lines = |s: &str| -> String {
        s.lines()
            .filter(|l| !l.trim().is_empty())
            .take(12)
            .map(strip_inline_fixture_marker)
            .collect::<Vec<_>>()
            .join("\n")
    };

    (trim_lines(before_raw), fixed_raw.map(trim_lines))
}

fn strip_inline_fixture_marker(line: &str) -> &str {
    if let Some((code, _)) = line.split_once("//~") {
        code.trim_end()
    } else if let Some((code, _)) = line.split_once("#~") {
        code.trim_end()
    } else {
        line
    }
}

fn render_behavior_section(out: &mut String, behavior: &BehaviorSpec) {
    let _ = writeln!(out, "\nBehavioral differences:");
    match behavior {
        BehaviorSpec::Keyword(s) if s.trim() == "none" => {
            let _ = writeln!(
                out,
                "  none (identical across evaluation, drop-order, panic-overflow, evaluation-count, type-inference, and const-eval)"
            );
        }
        BehaviorSpec::Keyword(other) => {
            let _ = writeln!(out, "  {other}");
        }
        BehaviorSpec::Classes(c) => {
            let _ = writeln!(out, "  evaluation:       {}", c.evaluation);
            let _ = writeln!(out, "  drop-order:       {}", c.drop_order);
            let _ = writeln!(out, "  panic-overflow:   {}", c.panic_overflow);
            let _ = writeln!(out, "  evaluation-count: {}", c.evaluation_count);
            let _ = writeln!(out, "  type-inference:   {}", c.type_inference);
            let _ = writeln!(out, "  const-eval:       {}", c.const_eval);
        }
    }
}

fn render_check_section(
    out: &mut String,
    check_msg: Option<&str>,
    verified_by: Option<VerifiedBy>,
) {
    match (check_msg, verified_by) {
        (Some(msg), Some(vb)) => {
            let _ = writeln!(
                out,
                "What to check: {msg} (verified-by = {})",
                verified_by_str(vb)
            );
        }
        (Some(msg), None) => {
            let _ = writeln!(out, "What to check: {msg}");
        }
        (None, Some(vb)) => {
            let _ = writeln!(out, "What to check: verified-by = {}", verified_by_str(vb));
        }
        (None, None) => {
            let _ = writeln!(out, "What to check: none");
        }
    }
}

fn render_inventory_api_section(out: &mut String, inventory: &InventoryIndex, requires: &[String]) {
    let _ = writeln!(out, "\nStabilized API & documentation:");
    if requires.is_empty() {
        let _ = writeln!(out, "  (no inventory `requires` entries referenced)");
        return;
    }

    let mut seen_entry_ids = BTreeSet::new();
    for req in requires {
        if let Some(entry) = inventory.by_id.get(req) {
            if seen_entry_ids.insert(entry.id.clone()) {
                render_single_inventory_entry(out, entry);
            }
            continue;
        }
        if let Some(entries) = inventory.by_feature.get(req) {
            for entry in entries {
                if seen_entry_ids.insert(entry.id.clone()) {
                    render_single_inventory_entry(out, entry);
                }
            }
            continue;
        }
        if let Some((ed, ver, ed_entry)) = inventory.edition_by_id.get(req) {
            let _ = writeln!(
                out,
                "  - {} (Edition {}, Rust {ver}): {}",
                ed_entry.id,
                ed.as_str(),
                ed_entry.title
            );
            let _ = writeln!(out, "    summary: {}", ed_entry.summary);
            let _ = writeln!(out, "    docs:    {}", ed_entry.docs_url);
            continue;
        }
        let _ = writeln!(out, "  - `{req}`");
    }
}

fn render_single_inventory_entry(out: &mut String, entry: &InventoryEntry) {
    let const_note = entry
        .const_since
        .map_or_else(String::new, |cs| format!(", const since Rust {cs}"));
    let _ = writeln!(out, "  - {} (Rust {}{const_note})", entry.id, entry.since);
    if let Some(ref sum) = entry.summary {
        let _ = writeln!(out, "    summary: {sum}");
    }
    for item in &entry.items {
        if !item.paths.is_empty() {
            let _ = writeln!(out, "    api:       {}", item.paths.join(", "));
        }
        if entry.kind == EntryKind::BoundRelaxation {
            if let Some(ref bsig) = item.before_signature {
                let _ = writeln!(out, "    before:    {bsig}");
            }
            if let Some(ref asig) = item.after_signature {
                let _ = writeln!(out, "    signature: {asig}");
            } else if let Some(ref sig) = item.signature {
                let _ = writeln!(out, "    signature: {sig}");
            }
        } else if let Some(ref sig) = item.signature {
            let _ = writeln!(out, "    signature: {sig}");
        }
        if let Some(ref url) = item.docs_url {
            let _ = writeln!(out, "    docs:      {url}");
        }
    }
    if entry.items.is_empty()
        && let Some(ref pr) = entry.pr_url
    {
        let _ = writeln!(out, "    reference: {pr}");
    }
}

fn status_str(s: RuleStatus) -> &'static str {
    match s {
        RuleStatus::Preview => "preview",
        RuleStatus::Stable => "stable",
    }
}

fn default_str(d: RuleDefault) -> &'static str {
    match d {
        RuleDefault::On => "on",
        RuleDefault::Off => "off",
    }
}

fn confidence_str(c: Confidence) -> &'static str {
    match c {
        Confidence::Exact => "exact",
        Confidence::Check => "check",
    }
}

fn semver_str(s: SemverImpact) -> &'static str {
    match s {
        SemverImpact::None => "none",
        SemverImpact::Breaking => "breaking",
        SemverImpact::Commitment => "commitment",
    }
}

fn verified_by_str(v: VerifiedBy) -> &'static str {
    match v {
        VerifiedBy::Build => "build",
        VerifiedBy::Reading => "reading",
    }
}
