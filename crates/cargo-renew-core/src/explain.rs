//! Rule documentation (`cargo renew explain <id1> [<id2> ...]`) and context/rejection tracer
//! (`cargo renew why <id> <file:line[:col]>`) across Rust AST, guideline-only (`C4`),
//! `Cargo.toml` manifest, and non-Rust text tracks.

use crate::catalog::{CatalogBundle, CatalogRuleRef};
use crate::config::EffectiveConfig;
use crate::context::{EnvTier, FileContext, TargetKind, detect_crate_root_env_tier};
use crate::engine::{
    CoordMapper, FileTokenSummary, WhyEvalCtx, run_rule_on_node_for_why, scan_file,
};
use crate::filters::extract_file_inline_keeps_excluding;
use crate::inventory::{EntryKind, InventoryEntry, RustMinorVersion};
use crate::manifest_rules::{
    ManifestDetector, ManifestRuleSpec, TargetManifestInput, scan_manifest_toml,
};
use crate::rule::{
    BehaviorSpec, ClippyRelation, CompiledRule, Confidence, InventoryIndex, RuleDefault, RuleMeta,
    RuleStatus, SemverImpact, VerifiedBy,
};
use crate::scan_scope::{SingleFileAttachment, attach_single_file_in_workspace};
use crate::scope::{ParentScopeLoader, summarize_source_file_scopes};
use crate::syntax_adapter::{
    LineIndex, MAX_AST_DEPTH, RustEdition, SyntaxNode, Utf8BomText, WalkEvent, parse_source_file,
};
use crate::text_rules::{CompiledTextRule, is_hard_excluded_from_text_rules, scan_text_file};
use crate::workspace::{DiscoveryOptions, WorkspaceModel};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

// ============================================================================
// Part 1: `cargo renew explain <id1> [<id2> ...]`
// ============================================================================

/// Formats comprehensive documentation for a single rule ID or legacy alias.
pub fn explain_rule(
    catalog: &CatalogBundle,
    query: &str,
) -> Result<String, crate::error::RenewError> {
    let trimmed = query.trim();
    let Some(resolved) = catalog.find_rule(trimmed) else {
        return Err(crate::error::RenewError::Usage(format!(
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

/// Formats documentation for one or more rule IDs (`cargo renew explain <id1> [<id2> ...]`)
/// supporting the two-step AI agent workflow (`guidelines list` -> `explain <ids>`).
pub fn explain_rules(
    catalog: &CatalogBundle,
    queries: &[String],
) -> Result<String, crate::error::RenewError> {
    if queries.is_empty() {
        return Err(crate::error::RenewError::Usage(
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
    let _ = writeln!(
        out,
        "\nStabilized API & documentation:\n  (non-Rust text rule; see summary above)"
    );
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
            ManifestDetector::RedundantEditionDefaultResolver { edition, resolver } => {
                let _ = writeln!(
                    out,
                    "  Before: `resolver = \"{resolver}\"` (in Edition {} `[package]`)",
                    edition.as_str()
                );
                let _ = writeln!(
                    out,
                    "  After:  (removed; Resolver v{resolver} is the default in Edition {})",
                    edition.as_str()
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
            ManifestDetector::RenamedManifestKey {
                legacy_key,
                modern_key,
            } => {
                let _ = writeln!(out, "  Before: `{legacy_key}`");
                let _ = writeln!(out, "  After:  `{modern_key}`");
            }
            ManifestDetector::RedundantCargoFeature { feature } => {
                let _ = writeln!(out, "  Before: `cargo-features = [\"{feature}\"]`");
                let _ = writeln!(out, "  After:  (removed; stabilized at target MSRV)");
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

// ============================================================================
// Part 2: `cargo renew why <id> <file:line[:col]>`
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct WhyOptions {
    pub manifest_path: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub assume_rust_version: Option<RustMinorVersion>,
    pub packages: Vec<String>,
    pub enable: Vec<String>,
    pub disable: Vec<String>,
    pub preview: bool,
    pub ignore_clippy_conf_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhyLocation {
    pub file: PathBuf,
    pub line: usize,
    pub col: Option<usize>,
}

pub fn parse_why_location(raw: &str) -> Result<WhyLocation, String> {
    let trimmed = raw.trim();
    let Some((left, last_num_str)) = trimmed.rsplit_once(':') else {
        return Err(format!(
            "invalid location `{trimmed}`: expected `<file>:<line>` or `<file>:<line>:<col>`"
        ));
    };
    let last_num: usize = last_num_str.parse().map_err(|_| {
        format!("invalid line number `{last_num_str}` in `{trimmed}`: expected `<file>:<line>`")
    })?;
    if last_num == 0 {
        return Err(format!(
            "line/column numbers in `{trimmed}` are 1-based and must be >= 1"
        ));
    }

    if let Some((file_part, mid_num_str)) = left.rsplit_once(':')
        && !file_part.is_empty()
        && !(file_part.len() == 1 && file_part.as_bytes()[0].is_ascii_alphabetic())
        && let Ok(line_num) = mid_num_str.parse::<usize>()
    {
        if line_num == 0 {
            return Err(format!(
                "line number in `{trimmed}` is 1-based and must be >= 1"
            ));
        }
        return Ok(WhyLocation {
            file: PathBuf::from(file_part),
            line: line_num,
            col: Some(last_num),
        });
    }

    if left.is_empty() {
        return Err(format!(
            "missing file path in `{trimmed}`: expected `<file>:<line>`"
        ));
    }

    Ok(WhyLocation {
        file: PathBuf::from(left),
        line: last_num,
        col: None,
    })
}

pub fn explain_why_not_matched(
    catalog: &CatalogBundle,
    query: &str,
    raw_location: &str,
    opts: &WhyOptions,
) -> Result<String, crate::error::RenewError> {
    let trimmed_query = query.trim();
    let Some(resolved) = catalog.find_rule(trimmed_query) else {
        return Err(crate::error::RenewError::Usage(format!(
            "unknown rule `{trimmed_query}` in active catalog"
        )));
    };
    let loc = parse_why_location(raw_location).map_err(crate::error::RenewError::Usage)?;

    let cwd = match &opts.cwd {
        Some(c) => c.clone(),
        None => std::env::current_dir().map_err(|e| {
            crate::error::RenewError::io("failed to determine current directory", e)
        })?,
    };
    let candidate_path = if loc.file.is_absolute() {
        loc.file.clone()
    } else {
        cwd.join(&loc.file)
    };
    if !candidate_path.is_file() {
        return Err(crate::error::RenewError::Usage(format!(
            "file `{}` does not exist",
            loc.file.display()
        )));
    }
    let canon_file = candidate_path
        .canonicalize()
        .unwrap_or_else(|_| candidate_path.clone());
    let raw_bytes = fs::read(&canon_file).map_err(|e| {
        crate::error::RenewError::io(format!("failed to read `{}`", canon_file.display()), e)
    })?;
    let raw_text = std::str::from_utf8(&raw_bytes).map_err(|_| {
        crate::error::RenewError::Usage(format!(
            "file `{}` is not valid UTF-8",
            canon_file.display()
        ))
    })?;

    let all_lines: Vec<&str> = raw_text.lines().collect();
    let max_line = all_lines.len().max(1);
    if loc.line > max_line {
        return Err(crate::error::RenewError::Usage(format!(
            "line {} is out of range for `{}` (file has {} line(s))",
            loc.line,
            loc.file.display(),
            all_lines.len()
        )));
    }
    let source_line_text = all_lines.get(loc.line - 1).copied().unwrap_or_default();

    let mut out = String::new();
    if let Some(alias) = resolved.matched_via_alias {
        let _ = writeln!(
            out,
            "note: `{alias}` is an alias for `{}`",
            resolved.canonical_id
        );
    }
    let loc_label = match loc.col {
        Some(c) => format!("{}:{}:{}", loc.file.display(), loc.line, c),
        None => format!("{}:{}", loc.file.display(), loc.line),
    };
    let _ = writeln!(
        out,
        "Tracing rule `{}` at {}",
        resolved.canonical_id, loc_label
    );
    let _ = writeln!(out, "  line {}: {}", loc.line, source_line_text.trim());

    let file_parent = canon_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| cwd.clone());
    let disc_opts = DiscoveryOptions {
        manifest_path: opts.manifest_path.clone(),
        cwd: Some(file_parent),
        explicit_target_paths: vec![canon_file.clone()],
        assume_rust_version: opts.assume_rust_version,
        ignore_clippy_conf_dir: opts.ignore_clippy_conf_dir,
        cargo_bin: None,
        rustc_bin: None,
    };

    let ws_opt = WorkspaceModel::discover(&disc_opts).ok();
    let pkg_filter: BTreeSet<String> = opts.packages.iter().cloned().collect();

    let config = if let Some(ref ws) = ws_opt {
        let pkg_dirs: Vec<PathBuf> = ws.packages.iter().map(|p| p.pkg_dir.clone()).collect();
        EffectiveConfig::load(
            &ws.workspace_root,
            &pkg_dirs,
            env!("CARGO_PKG_VERSION"),
            opts.enable.iter().cloned().collect(),
            opts.disable.iter().cloned().collect(),
            BTreeSet::new(),
            opts.preview,
        )?
    } else {
        EffectiveConfig {
            workspace_layer: None,
            package_layers: BTreeMap::new(),
            cli_enable: opts.enable.iter().cloned().collect(),
            cli_disable: opts.disable.iter().cloned().collect(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: opts.preview,
        }
    };

    let attachment_opt = ws_opt
        .as_ref()
        .map(|ws| attach_single_file_in_workspace(ws, &config, &pkg_filter, &canon_file));

    match resolved.rule {
        CatalogRuleRef::Guideline(meta) => {
            let _ = writeln!(
                out,
                "Result: `{}` is a guideline-only (`{}`) knowledge rule (requires type information / `rust-clippy`; no CST scanner detector runs for it).",
                meta.id,
                meta.class.label()
            );
        }
        CatalogRuleRef::Manifest(mrule) => {
            trace_manifest_rule_why(
                &mut out,
                mrule,
                &canon_file,
                raw_text,
                loc.line,
                ws_opt.as_ref(),
                attachment_opt.as_ref(),
                opts,
            );
        }
        CatalogRuleRef::Text(trule) => {
            trace_text_rule_why(
                &mut out,
                trule,
                &canon_file,
                raw_text,
                source_line_text,
                loc.line,
                attachment_opt.as_ref(),
                catalog,
                opts,
            );
        }
        CatalogRuleRef::Ast(arule) => {
            trace_ast_rule_why(
                &mut out,
                arule,
                catalog,
                &canon_file,
                raw_text,
                &loc,
                ws_opt.as_ref(),
                Some(&config),
                attachment_opt,
                opts,
            );
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn trace_manifest_rule_why(
    out: &mut String,
    rule: &ManifestRuleSpec,
    canon_file: &Path,
    raw_text: &str,
    line: usize,
    ws_opt: Option<&WorkspaceModel>,
    attachment_opt: Option<&SingleFileAttachment>,
    opts: &WhyOptions,
) {
    let fname = canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if fname != "Cargo.toml" {
        let _ = writeln!(
            out,
            "Result: rejected by track gate — manifest rule `{}` only applies to `Cargo.toml` files (found `{fname}`).",
            rule.id
        );
        return;
    }

    let (
        Some(ws),
        Some(SingleFileAttachment::Manifest {
            is_workspace_root,
            is_workspace_member,
            package_name,
            effective_msrv,
            msrv_reliable,
            effective_edition,
            unconditional_root_lints,
            ..
        }),
    ) = (ws_opt, attachment_opt)
    else {
        let fallback_msrv = opts
            .assume_rust_version
            .unwrap_or_else(|| RustMinorVersion::new(1, 56));
        if fallback_msrv < rule.since {
            let _ = writeln!(
                out,
                "Result: rejected by version gate — rule `{}` requires Rust >= {}, but assumed MSRV is Rust {fallback_msrv}.",
                rule.id, rule.since
            );
        } else {
            let _ = writeln!(
                out,
                "Result: could not discover workspace context for `{}`.",
                canon_file.display()
            );
        }
        return;
    };

    let merged_msrv = if *is_workspace_root {
        (*effective_msrv).min(ws.manifest_ctx.min_workspace_msrv)
    } else {
        *effective_msrv
    };

    let _ = writeln!(
        out,
        "  context: Cargo.toml for `{package_name}`, effective MSRV = Rust {merged_msrv}, edition = {}",
        effective_edition.map_or("none (virtual workspace)", RustEdition::as_str)
    );

    if merged_msrv < rule.since {
        let _ = writeln!(
            out,
            "Result: rejected by version gate — rule `{}` requires Rust >= {}, but effective MSRV is Rust {merged_msrv}.",
            rule.id, rule.since
        );
        return;
    }

    if let Some(req_ed) = rule.edition
        && effective_edition.is_none_or(|ed| ed < req_ed)
    {
        let _ = writeln!(
            out,
            "Result: rejected by edition gate — rule `{}` requires edition >= {}, found {}.",
            rule.id,
            req_ed.as_str(),
            effective_edition.map_or("none (virtual workspace)", RustEdition::as_str)
        );
        return;
    }

    let target_input = TargetManifestInput {
        is_workspace_root: *is_workspace_root,
        is_workspace_member: *is_workspace_member,
        package_name,
        effective_msrv: *effective_msrv,
        msrv_reliable: *msrv_reliable,
        effective_edition: *effective_edition,
        unconditional_crate_root_lints: unconditional_root_lints,
    };
    let hits = scan_manifest_toml(
        raw_text,
        &target_input,
        &ws.manifest_ctx,
        std::slice::from_ref(rule),
    );
    if let Some(hit) = hits
        .iter()
        .find(|h| h.start.line <= line && line <= h.end.line)
    {
        let _ = writeln!(
            out,
            "Result: rule `{}` MATCHED on line {} (`{}`).",
            rule.id, hit.start.line, hit.structural_sketch
        );
        return;
    }

    let reason = match &rule.detector {
        ManifestDetector::RedundantResolverV2 => {
            if effective_edition.is_none() {
                "virtual workspace has no `[package]` table (removing `resolver = \"2\"` would silently downgrade Cargo to Resolver v1)"
            } else if *effective_edition != Some(RustEdition::Edition2021) {
                "package edition is not `2021` (in Edition 2024, removing `resolver = \"2\"` changes Cargo's resolver from v2 to v3)"
            } else {
                "line does not declare `resolver = \"2\"` under `[package]` or `[workspace]`"
            }
        }
        ManifestDetector::RedundantEditionDefaultResolver { .. } => {
            if effective_edition.is_none() {
                "virtual workspace has no `[package]` table (removing `resolver` would silently downgrade Cargo to Resolver v1)"
            } else {
                "package edition does not match this resolver's default edition or line does not declare that `resolver`"
            }
        }
        ManifestDetector::WorkspaceDependencyInheritance => {
            if !ws.manifest_ctx.has_workspace_table || *is_workspace_root || !*is_workspace_member {
                "only workspace member `Cargo.toml` files inside a workspace with `[workspace.dependencies]` can inherit workspace dependencies"
            } else {
                "line does not declare a dependency matching `[workspace.dependencies]` with identical version and compatible `default-features`"
            }
        }
        ManifestDetector::WorkspacePackageInheritance => {
            if !ws.manifest_ctx.has_workspace_table || *is_workspace_root || !*is_workspace_member {
                "only workspace member `Cargo.toml` files inside a workspace with `[workspace.package]` can inherit package fields"
            } else {
                "line does not declare a `[package]` key matching `[workspace.package]` with an identical value"
            }
        }
        ManifestDetector::CrateLintsTable => {
            if unconditional_root_lints.is_empty() {
                "crate root (`src/lib.rs` / `src/main.rs`) has no unconditional `#![warn/deny/forbid/allow(...)]` attributes to migrate"
            } else {
                "`Cargo.toml` already defines `[lints]` or line is not `[package].name`"
            }
        }
        ManifestDetector::DeprecatedUnderscoreKeys
        | ManifestDetector::RenamedManifestKey { .. } => {
            "line does not use a deprecated Cargo table/key spelling (or modern spelling already exists in the same table)"
        }
        ManifestDetector::RedundantCargoFeature { .. } => {
            "line does not declare the targeted `cargo-features` entry"
        }
    };
    let _ = writeln!(
        out,
        "Result: rejected by manifest detector `{:?}` — {reason}.",
        rule.detector
    );
}

#[allow(clippy::too_many_arguments)]
fn trace_text_rule_why(
    out: &mut String,
    rule: &CompiledTextRule,
    canon_file: &Path,
    raw_text: &str,
    source_line_text: &str,
    line: usize,
    attachment_opt: Option<&SingleFileAttachment>,
    catalog: &CatalogBundle,
    opts: &WhyOptions,
) {
    let fname = canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let (rel_path, effective_msrv, effective_edition, msrv_reliable) = match attachment_opt {
        Some(SingleFileAttachment::RustModule {
            rel_path,
            basis,
            file_ctx,
            ..
        }) => (
            rel_path.clone(),
            basis.version,
            Some(file_ctx.edition),
            basis.reliable,
        ),
        Some(SingleFileAttachment::RustOutsideModuleTree { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by module-tree gate — `{rel_path}` is a `.rs` file outside any Cargo target module tree.",
            );
            return;
        }
        Some(SingleFileAttachment::RustIncludedViaInclude { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by `include!(...)` gate — `{rel_path}` is included via `include!` and excluded from standalone scans.",
            );
            return;
        }
        Some(SingleFileAttachment::Text {
            rel_path,
            effective_msrv,
            msrv_reliable,
            effective_edition,
            ..
        }) => (
            rel_path.clone(),
            *effective_msrv,
            *effective_edition,
            *msrv_reliable,
        ),
        Some(SingleFileAttachment::Manifest { rel_path, .. }) => (
            rel_path.clone(),
            opts.assume_rust_version
                .unwrap_or_else(|| catalog.triage.max_covered()),
            None,
            true,
        ),
        _ => (
            fname.to_string(),
            opts.assume_rust_version
                .unwrap_or_else(|| catalog.triage.max_covered()),
            Some(RustEdition::Edition2021),
            true,
        ),
    };

    if is_hard_excluded_from_text_rules(&rel_path, fname) {
        let _ = writeln!(
            out,
            "Result: rejected by file safety gate — `{rel_path}` is hard-excluded from text rules (`Cargo.toml`, `Cargo.lock`, and `.stderr`/`.snap` snapshots are never rewritten by regex).",
        );
        return;
    }
    if rule.is_excluded_by_rule_globs(&rel_path) {
        let _ = writeln!(
            out,
            "Result: rejected by `exclude-files` glob gate — `{rel_path}` matches excluded globs [{}].",
            rule.spec.exclude_files.join(", ")
        );
        return;
    }
    if !rule.matches_rel_path(&rel_path) {
        let _ = writeln!(
            out,
            "Result: rejected by `files` glob gate — `{rel_path}` does not match rule file globs [{}].",
            rule.spec.files.join(", ")
        );
        return;
    }
    if effective_msrv < rule.spec.since {
        let _ = writeln!(
            out,
            "Result: rejected by version gate — rule `{}` requires Rust >= {}, but effective MSRV is Rust {effective_msrv}.",
            rule.spec.id, rule.spec.since
        );
        return;
    }
    if let Some(req_ed) = rule.spec.edition
        && effective_edition.is_none_or(|ed| ed < req_ed)
    {
        let _ = writeln!(
            out,
            "Result: rejected by edition gate — rule `{}` requires edition >= {}, found {}.",
            rule.spec.id,
            req_ed.as_str(),
            effective_edition.map_or("unknown", RustEdition::as_str)
        );
        return;
    }

    let hits = scan_text_file(
        raw_text,
        &rel_path,
        effective_msrv,
        effective_edition,
        msrv_reliable,
        std::slice::from_ref(rule),
    );
    let line_hits: Vec<_> = hits
        .iter()
        .filter(|h| h.start.line <= line && line <= h.end.line)
        .collect();
    if rel_path.ends_with(".rs") && !line_hits.is_empty() {
        let bom = Utf8BomText::new(raw_text);
        let parsed = parse_source_file(
            bom.body,
            effective_edition.unwrap_or(RustEdition::Edition2024),
        );
        let summary = FileTokenSummary::from_root(&parsed.root);
        let lit_ranges: Vec<_> = summary
            .string_token_ranges
            .iter()
            .map(|tr| bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end())))
            .collect();
        if let Some(hit) = line_hits.iter().copied().find(|h| {
            let idx = lit_ranges.partition_point(|lit| lit.start <= h.byte_range.start);
            idx > 0 && h.byte_range.end <= lit_ranges[idx - 1].end
        }) {
            let _ = writeln!(
                out,
                "Result: text rule `{}` MATCHED on line {} (`{}`).",
                rule.spec.id, hit.start.line, hit.structural_sketch
            );
        } else {
            let _ = writeln!(
                out,
                "Result: rejected by Rust string-literal gate — text rule `{}` matched pattern `{}` on line {}, but outside a Rust string literal token.",
                rule.spec.id, rule.spec.pattern, line
            );
        }
    } else if let Some(hit) = line_hits.first().copied() {
        let _ = writeln!(
            out,
            "Result: text rule `{}` MATCHED on line {} (`{}`).",
            rule.spec.id, hit.start.line, hit.structural_sketch
        );
    } else {
        let _ = writeln!(
            out,
            "Result: rejected by regex pattern — line {} (`{}`) did not match pattern `{}`.",
            line,
            source_line_text.trim(),
            rule.spec.pattern
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn trace_ast_rule_why(
    out: &mut String,
    rule: &CompiledRule,
    catalog: &CatalogBundle,
    canon_file: &Path,
    raw_text: &str,
    loc: &WhyLocation,
    ws_opt: Option<&WorkspaceModel>,
    config_opt: Option<&EffectiveConfig>,
    attachment_opt: Option<SingleFileAttachment>,
    opts: &WhyOptions,
) {
    let meta = &rule.meta;
    if canon_file.extension().and_then(|s| s.to_str()) != Some("rs") {
        let _ = writeln!(
            out,
            "Result: rejected by track gate — Rust AST rule `{}` only applies to `.rs` files.",
            meta.id
        );
        return;
    }

    let (file_ctx, rel_path, pkg_dir_opt, scope_cache_holder): (
        FileContext,
        String,
        Option<PathBuf>,
        Option<std::sync::Arc<crate::scope_cache::WorkspaceScopeCache>>,
    ) = match attachment_opt {
        Some(SingleFileAttachment::RustModule {
            rel_path,
            pkg_dir,
            file_ctx,
            scope_cache,
            ..
        }) => (*file_ctx, rel_path, Some(pkg_dir), Some(scope_cache)),
        Some(SingleFileAttachment::RustOutsideModuleTree { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by module-tree gate — `{rel_path}` is not reachable from any Cargo target module tree."
            );
            return;
        }
        Some(SingleFileAttachment::RustIncludedViaInclude { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by `include!(...)` gate — `{rel_path}` is included via `include!` and skipped."
            );
            return;
        }
        _ => {
            // Standalone `.rs` file outside any Cargo workspace (`T09` fixture compatibility!).
            let msrv = opts
                .assume_rust_version
                .unwrap_or_else(|| catalog.triage.max_covered());
            let edition = RustEdition::Edition2024;
            let bom = Utf8BomText::new(raw_text);
            let parsed = parse_source_file(bom.body, edition);
            let (env_tier, _) = detect_crate_root_env_tier(&parsed.root, TargetKind::Lib);
            let mut fc = FileContext::default_for_tests(msrv, edition);
            fc.display_path = canon_file.to_string_lossy().to_string();
            fc.env_tier = env_tier;
            (fc, loc.file.to_string_lossy().to_string(), None, None)
        }
    };
    let parent_loader: &dyn ParentScopeLoader = match &scope_cache_holder {
        Some(sc) => sc.as_ref(),
        None => &(),
    };

    let _ = writeln!(
        out,
        "  context: file = `{}`, MSRV = Rust {}, edition = {}, env_tier = {:?}, target = {}",
        rel_path,
        file_ctx.msrv,
        file_ctx.edition.as_str(),
        file_ctx.env_tier,
        file_ctx.target_kind.as_str()
    );

    // Gate 1: Config enable/disable/preview gate
    if let Some(cfg) = config_opt {
        let (enabled, only_off) = cfg.is_rule_enabled(
            &meta.id,
            &meta.aliases,
            meta.status,
            meta.default,
            pkg_dir_opt.as_deref(),
        );
        if !enabled {
            let why_disabled = if meta.status == RuleStatus::Preview && !opts.preview {
                "rule has `status = \"preview\"` (pass `--preview` to enable)"
            } else if only_off {
                "rule has `default = \"off\"` (pass `--enable <id>` to enable)"
            } else {
                "rule is disabled by `.cargo-renew.toml` or `--disable`"
            };
            let _ = writeln!(out, "Result: rejected by config gate — {why_disabled}.");
            return;
        }
    }

    // Gate 2: Target kind gate
    if !meta.targets.is_empty() && !meta.targets.contains(&file_ctx.target_kind) {
        let allowed: Vec<&str> = meta.targets.iter().map(|t| t.as_str()).collect();
        let _ = writeln!(
            out,
            "Result: rejected by targets gate — rule `{}` requires target in [{}], found `{}`.",
            meta.id,
            allowed.join(", "),
            file_ctx.target_kind.as_str()
        );
        return;
    }

    // Gate 3: Edition gate
    if let Some(min_ed) = meta.edition
        && file_ctx.edition < min_ed
    {
        let _ = writeln!(
            out,
            "Result: rejected by edition gate — rule `{}` requires edition >= {}, found {}.",
            meta.id,
            min_ed.as_str(),
            file_ctx.edition.as_str()
        );
        return;
    }

    // Gate 4: File-level MSRV gate
    let bom = Utf8BomText::new(raw_text);
    let parsed = parse_source_file(bom.body, file_ctx.edition);
    let max_tree_msrv = file_ctx.max_possible_msrv_in_tree(&parsed.root);
    if max_tree_msrv < meta.since {
        let _ = writeln!(
            out,
            "Result: rejected by version gate — rule `{}` requires Rust >= {}, but effective MSRV is Rust {}.",
            meta.id, meta.since, file_ctx.msrv
        );
        return;
    }

    // Gate 5: Crate-level `env_tier` (`#![no_std]`) gate
    if !file_ctx
        .env_tier
        .supports(meta.crate_tier, file_ctx.target_kind)
        && !matches!(file_ctx.env_tier, EnvTier::ConditionalNoStd { .. })
    {
        let _ = writeln!(
            out,
            "Result: rejected by env_tier gate — rule `{}` requires `{}` tier, but file uses `{:?}` (`#![no_std]`).",
            meta.id, meta.crate_tier, file_ctx.env_tier
        );
        return;
    }

    // Gate 6: Run real scan on file and check if rule actually matched at `loc.line` (or was inline-kept).
    let summary = FileTokenSummary::from_root(&parsed.root);
    let string_literal_disk_ranges: Vec<std::ops::Range<usize>> = summary
        .string_token_ranges
        .iter()
        .map(|tr| bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end())))
        .collect();
    let scan = scan_file(
        raw_text,
        &file_ctx,
        std::slice::from_ref(rule),
        parent_loader,
    );
    let inline_keeps = extract_file_inline_keeps_excluding(
        raw_text,
        &rel_path,
        crate::scan_scope::RuleTrack::Ast,
        &string_literal_disk_ranges,
    );
    if let Some(hit) = scan
        .findings
        .iter()
        .find(|f| f.start.line <= loc.line && loc.line <= f.end.line)
    {
        if inline_keeps.suppresses_finding(
            &meta.id,
            &meta.aliases,
            hit.start.line,
            hit.end.line,
            &hit.enclosing_anchor_lines,
        ) {
            let _ = writeln!(
                out,
                "Result: rule `{}` matched on line {}, but is suppressed by an inline `// cargo-renew: keep` comment.",
                meta.id, hit.start.line
            );
        } else {
            let repl_desc = hit
                .suggested_replacement
                .as_deref()
                .map_or_else(|| "(diagnostic-only)".to_string(), |r| format!("-> `{r}`"));
            let _ = writeln!(
                out,
                "Result: rule `{}` MATCHED on line {}:{} {repl_desc}",
                meta.id, hit.start.line, hit.start.column
            );
        }
        return;
    }

    // Gate 7: Token prefilter check
    if !summary.passes_filter(&rule.spec.filter, file_ctx.target_kind) {
        let mut missing = Vec::new();
        for &id in rule.spec.filter.required_all_idents {
            if !summary.idents.contains(id) {
                missing.push(format!("ident `{id}`"));
            }
        }
        if !rule.spec.filter.required_any_ident.is_empty()
            && !rule
                .spec
                .filter
                .required_any_ident
                .iter()
                .any(|&id| summary.idents.contains(id))
        {
            missing.push(format!(
                "any of [{}]",
                rule.spec.filter.required_any_ident.join(", ")
            ));
        }
        for &tk in rule.spec.filter.required_tokens {
            if !summary.has_token_kind(tk) {
                missing.push(format!("token `{tk:?}`"));
            }
        }
        let _ = writeln!(
            out,
            "Result: rejected by prefilter gate (Rust rule `{}`) — file is missing required {}.",
            rule.spec.id,
            missing.join(", ")
        );
        return;
    }

    // Gate 8: Inspect AST nodes intersecting `loc.line` and run `run_rule_on_node_for_why` to capture explicit `ctx.reject(...)` reasons!
    let line_index = LineIndex::new(raw_text);
    let line_range = line_index.line_content_range(raw_text, loc.line);
    let ext_parent_key = parent_loader
        .has_external_parent(&file_ctx.display_path)
        .then(|| file_ctx.display_path.clone());
    let file_scope =
        summarize_source_file_scopes(&parsed.root, &file_ctx.display_path, ext_parent_key);
    let coord = CoordMapper::Main { bom };

    let mut candidate_nodes: Vec<SyntaxNode> = Vec::new();
    let mut depth = 0usize;
    let mut preorder = parsed.root.preorder();
    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(node) => {
                depth += 1;
                if depth > MAX_AST_DEPTH {
                    preorder.skip_subtree();
                    depth -= 1;
                    continue;
                }
                if rule.spec.root_kinds.contains(&node.kind())
                    && let Some((dr, _)) = coord.map_tree_range_to_disk(node.text_range(), raw_text)
                    && let Some(ref lr) = line_range
                    && dr.start < lr.end
                    && lr.start < dr.end
                {
                    candidate_nodes.push(node);
                }
            }
            WalkEvent::Leave(_) => depth = depth.saturating_sub(1),
        }
    }

    if candidate_nodes.is_empty() {
        let expected_kinds: Vec<String> = rule
            .spec
            .root_kinds
            .iter()
            .map(|k| format!("{k:?}"))
            .collect();
        let _ = writeln!(
            out,
            "Result: rejected by AST root-kind gate (Rust rule `{}`) — line {} contains no node of kind [{}].",
            rule.spec.id,
            loc.line,
            expected_kinds.join(", ")
        );
        return;
    }

    let wctx = WhyEvalCtx {
        raw_text,
        tree_text: bom.body,
        line_index: &line_index,
        file_ctx: &file_ctx,
        edition: file_ctx.edition,
        file_scope: &file_scope,
        parent_loader,
        coord: &coord,
    };
    let mut all_rejects = Vec::new();
    for cand in &candidate_nodes {
        let (_hits, rejects) = run_rule_on_node_for_why(rule, cand, &wctx);
        all_rejects.extend(rejects);
    }

    if let Some(first_rej) = all_rejects.first() {
        let _ = writeln!(
            out,
            "Result: rejected by Rust rule `{}` — {}.",
            rule.spec.id, first_rej.reason
        );
    } else {
        let _ = writeln!(
            out,
            "Result: Rust rule `{}` inspected {} candidate node(s) on line {} and found no matching idiom.",
            rule.spec.id,
            candidate_nodes.len(),
            loc.line
        );
    }
    let _ = ws_opt;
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
