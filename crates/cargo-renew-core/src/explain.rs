//! Rule documentation (`cargo renew explain <id>`) and miss tracer (`cargo renew why <id> <file:line>`)
//! across AST, `Cargo.toml` manifest, and non-Rust text tracks (`design.md §4.6`, `§4.7`, `T06`).

use crate::catalog::{CatalogBundle, CatalogRuleRef};
use crate::config::EffectiveConfig;
use crate::context::{
    EnvTier, FileContext, TargetKind, check_in_const, compute_node_effective_context,
    detect_crate_root_env_tier,
};
use crate::detectors::{find_detector, run_detector_with_ctx};
use crate::docs::{DocScanStats, ExtractedDocBlock, extract_doc_blocks};
use crate::engine::{
    CoordMapper, FileTokenSummary, FindingOrigin, collect_normalized_idents,
    evaluate_raw_match_for_why, extract_all_nested_fragments, scan_file,
};
use crate::filters::extract_file_inline_keeps;
use crate::fragments::{ExtractedFragment, FragmentSourceKind, FragmentStats};
use crate::inventory::{EntryKind, InventoryEntry, RustMinorVersion};
use crate::manifest_rules::{
    ManifestDetector, ManifestRuleSpec, TargetManifestInput, scan_manifest_toml,
};
use crate::matcher::{
    PatternMismatchTrace, RawMatch, match_edition_pattern, trace_edition_pattern_mismatch,
};
use crate::preds::{TypeOracle, UnknownTypeOracle};
use crate::rule::{
    BehaviorSpec, ClippyRelation, CompiledAfter, CompiledForm, CompiledRule, Confidence,
    InventoryIndex, RuleDefault, RuleStatus, SemverImpact, VerifiedBy,
};
use crate::scan_scope::{SingleFileAttachment, attach_single_file_in_workspace};
use crate::scope::{ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes};
use crate::syntax_adapter::{
    LineIndex, MAX_AST_DEPTH, RustEdition, SyntaxKind, SyntaxNode, TextRange, Utf8BomText,
    WalkEvent, parse_source_file,
};
use crate::text_rules::{CompiledTextRule, is_hard_excluded_from_text_rules, scan_text_file};
use crate::workspace::{DiscoveryOptions, WorkspaceModel};
use rustc_hash::FxHashSet;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ============================================================================
// Part 1: `cargo renew explain <id>` (`design.md §4.7`, `T06`)
// ============================================================================

/// Formats comprehensive documentation for `query` (canonical rule ID or legacy alias) across
/// AST, `Cargo.toml` manifest, and text rule tracks (`design.md §4.7`, `T06`).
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
        CatalogRuleRef::Ast(rule) => render_ast_rule_explain(&mut out, catalog, rule),
        CatalogRuleRef::Manifest(rule) => render_manifest_rule_explain(&mut out, catalog, rule),
        CatalogRuleRef::Text(rule) => render_text_rule_explain(&mut out, catalog, rule),
    }

    Ok(out)
}

fn render_ast_rule_explain(out: &mut String, catalog: &CatalogBundle, rule: &CompiledRule) {
    let _ = writeln!(out, "Rule: {} (track: rust-ast)", rule.id);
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
    let _ = writeln!(out, "Summary: {}", rule.message);

    // Availability & gates
    let _ = writeln!(out, "\nAvailability:");
    let _ = writeln!(out, "  Minimum Rust version: {}", rule.since);
    let const_desc = if rule.const_allowed {
        match rule.const_since {
            Some(cs) if cs > rule.since => format!("allowed since Rust {cs}"),
            Some(cs) => format!("allowed (since Rust {cs})"),
            None => format!("allowed (since Rust {})", rule.since),
        }
    } else {
        let variant_consts: Vec<String> = rule
            .forms
            .iter()
            .flat_map(|f| &f.after)
            .chain(&rule.detector_after)
            .filter(|a| a.const_allowed)
            .map(|a| {
                let cs = a.const_since.unwrap_or(a.since);
                format!("`{}` since Rust {cs}", compact_one_line(&a.raw_src))
            })
            .collect();
        if variant_consts.is_empty() {
            "not allowed in const context".to_string()
        } else {
            format!(
                "not allowed for all variants (const-ready variants: {})",
                variant_consts.join(", ")
            )
        }
    };
    let _ = writeln!(out, "  Const context: {const_desc}");
    let _ = writeln!(out, "  Crate tier: {}", rule.crate_tier);
    if let Some(ed) = rule.edition {
        let _ = writeln!(out, "  Minimum edition: {}", ed.as_str());
    }
    if !rule.targets.is_empty() {
        let ts: Vec<&str> = rule
            .targets
            .iter()
            .copied()
            .map(TargetKind::as_str)
            .collect();
        let _ = writeln!(out, "  Cargo targets: {}", ts.join(", "));
    }
    if let Some(ref dep) = rule.requires_dependency {
        let _ = writeln!(out, "  Requires dependency: {dep}");
    }
    if !rule.supersedes.is_empty() {
        let _ = writeln!(out, "  Supersedes: {}", rule.supersedes.join(", "));
    }

    // Before / After examples from paired fixtures + rule templates
    render_examples_section(out, catalog, &rule.id, Some(rule), None, None);

    // Behavioral differences
    render_behavior_section(out, &rule.behavior);

    // SemVer impact
    let _ = writeln!(out, "\nSemVer impact: {}", semver_str(rule.semver));

    // Keep-when & Check
    let _ = writeln!(
        out,
        "When to keep old form: {}",
        rule.keep_when.as_deref().unwrap_or("none")
    );
    render_check_section(out, rule.check_message.as_deref(), rule.verified_by);

    if !rule.clippy_lints.is_empty() {
        let specs: Vec<String> = rule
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

    // Stabilized API signatures & documentation URLs from inventory
    let mut all_reqs: Vec<String> = rule.requires.clone();
    for f in &rule.forms {
        for a in &f.after {
            for r in &a.requires {
                if !all_reqs.contains(r) {
                    all_reqs.push(r.clone());
                }
            }
        }
    }
    for a in &rule.detector_after {
        for r in &a.requires {
            if !all_reqs.contains(r) {
                all_reqs.push(r.clone());
            }
        }
    }
    render_inventory_api_section(out, &catalog.inventory, &all_reqs);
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
    ast_rule: Option<&CompiledRule>,
    manifest_rule: Option<&ManifestRuleSpec>,
    text_rule: Option<&CompiledTextRule>,
) {
    let _ = writeln!(out, "\nBefore / After:");

    // 1. Check paired fixtures `<id>.<ext>` and `<id>.fixed.<ext>` in `catalog`.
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

    // 2. Render pattern forms / built-in detector / regex replacement summary.
    if let Some(rule) = ast_rule {
        if let Some(ref det) = rule.detector {
            let _ = writeln!(out, "  Detector: `{det}`");
            for a in &rule.detector_after {
                let _ = writeln!(
                    out,
                    "    -> after.{}: `{}`",
                    a.kind,
                    compact_one_line(&a.raw_src)
                );
            }
        }
        for form in &rule.forms {
            let _ = writeln!(
                out,
                "  Form #{} (`before.{}`): `{}`",
                form.index,
                form.pattern.kind,
                compact_one_line(&form.pattern.raw_src)
            );
            if !form.where_preds.is_empty() {
                let wp: Vec<String> = form
                    .where_preds
                    .iter()
                    .map(|(h, p)| format!("${h}: {p}"))
                    .collect();
                let _ = writeln!(out, "    where: {}", wp.join("; "));
            }
            if form.after.is_empty() {
                let _ = writeln!(
                    out,
                    "    after: (diagnostic-only; no automatic replacement)"
                );
            } else {
                for a in &form.after {
                    let when_note = a
                        .when
                        .as_ref()
                        .map_or_else(String::new, |w| format!(" (when `{}`)", w.raw_src));
                    let _ = writeln!(
                        out,
                        "    after.{}: `{}`{when_note}",
                        a.kind,
                        compact_one_line(&a.raw_src)
                    );
                }
            }
        }
    } else if let Some(mrule) = manifest_rule
        && !found_fixture
    {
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
    } else if let Some(trule) = text_rule
        && !found_fixture
    {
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
            let b_clean = strip_inline_fixture_marker(before_lines[idx]).trim();
            let f_clean = strip_inline_fixture_marker(f_lines[idx]).trim();
            b_out.push(b_clean.to_string());
            f_out.push(f_clean.to_string());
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
// Part 2: `cargo renew why <id> <file:line[:col]>` (`design.md §4.6`, `T06`)
// ============================================================================

/// Options passed to `explain_why_not_matched`.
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

/// Parsed `<file>:<line>[:<col>]` location (`1`-based line and optional `1`-based column).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhyLocation {
    pub file: PathBuf,
    pub line: usize,
    pub col: Option<usize>,
}

/// Parses `<file>:<line>` or `<file>:<line>:<col>`, preserving Windows `C:\...` drive prefixes.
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

    // Check if `left` ends with `:<line>` (making `last_num` the column), without splitting `C:` on Windows!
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

/// Explains the exact reason why rule `query` did not fire (or did fire / was suppressed) at `raw_location` (`T06`).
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

    // Discover Cargo workspace starting from `canon_file.parent()` (or explicit `opts.manifest_path`).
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
    _ws_opt: Option<&WorkspaceModel>,
    config_opt: Option<&EffectiveConfig>,
    attachment_opt: Option<SingleFileAttachment>,
    opts: &WhyOptions,
) {
    if canon_file.extension().and_then(|s| s.to_str()) != Some("rs") {
        let fname = canon_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "Result: rejected by track gate — AST rule `{}` only applies to Rust `.rs` source files (found `{fname}`).",
            rule.id
        );
        return;
    }

    let bom = Utf8BomText::new(raw_text);
    let line_index = LineIndex::new(raw_text);

    struct ResolvedAstWhyContext {
        file_ctx: FileContext,
        basis_note: String,
        attachment_note: Option<String>,
        pkg_dir_opt: Option<PathBuf>,
        scope_loader_arc: Option<Arc<dyn ParentScopeLoader>>,
    }

    // Resolve `FileContext` and optional `ParentScopeLoader` (attached Cargo target vs standalone fallback).
    let ResolvedAstWhyContext {
        file_ctx,
        basis_note,
        attachment_note,
        pkg_dir_opt,
        scope_loader_arc,
    } = match attachment_opt {
        Some(SingleFileAttachment::RustModule {
            package_name,
            pkg_dir,
            basis,
            target_name,
            target_kind,
            file_ctx,
            scope_cache,
            ..
        }) => {
            let loader: Arc<dyn ParentScopeLoader> = scope_cache;
            ResolvedAstWhyContext {
                file_ctx: *file_ctx,
                basis_note: format!(
                    "package `{package_name}`, target `{target_name}` ({target_kind}), MSRV = Rust {} ({})",
                    basis.version, basis.source_label
                ),
                attachment_note: None,
                pkg_dir_opt: Some(pkg_dir),
                scope_loader_arc: Some(loader),
            }
        }
        Some(SingleFileAttachment::RustIncludedViaInclude {
            package_name,
            pkg_dir,
            basis,
            edition,
            rel_path,
        }) => {
            let parsed_tmp = parse_source_file(bom.body, edition);
            let (env_tier, has_test_std) =
                detect_crate_root_env_tier(&parsed_tmp.root, TargetKind::Lib);
            let msrv = opts
                .assume_rust_version
                .or_else(|| basis.as_ref().map(|b| b.version))
                .unwrap_or_else(|| catalog.triage.max_covered());
            let mut fctx = FileContext::default_for_tests(msrv, edition);
            fctx.package_name = package_name.unwrap_or_else(|| "standalone".to_string());
            fctx.display_path = rel_path;
            fctx.env_tier = env_tier;
            fctx.has_cfg_test_extern_std = has_test_std;
            ResolvedAstWhyContext {
                file_ctx: fctx,
                basis_note: format!("MSRV = Rust {msrv}, edition = {}", edition.as_str()),
                attachment_note: Some(
                    "note: file is included via `include!(...)` and is skipped during normal workspace scans to prevent unhygienic edits"
                        .to_string(),
                ),
                pkg_dir_opt: pkg_dir,
                scope_loader_arc: None,
            }
        }
        Some(SingleFileAttachment::RustOutsideModuleTree {
            package_name,
            pkg_dir,
            basis,
            edition,
            rel_path,
        }) => {
            let parsed_tmp = parse_source_file(bom.body, edition);
            let (env_tier, has_test_std) =
                detect_crate_root_env_tier(&parsed_tmp.root, TargetKind::Lib);
            let msrv = opts
                .assume_rust_version
                .or_else(|| basis.as_ref().map(|b| b.version))
                .unwrap_or_else(|| catalog.triage.max_covered());
            let mut fctx = FileContext::default_for_tests(msrv, edition);
            fctx.package_name = package_name.unwrap_or_else(|| "standalone".to_string());
            fctx.display_path = rel_path;
            fctx.env_tier = env_tier;
            fctx.has_cfg_test_extern_std = has_test_std;
            ResolvedAstWhyContext {
                file_ctx: fctx,
                basis_note: format!("MSRV = Rust {msrv}, edition = {}", edition.as_str()),
                attachment_note: Some(
                    "note: file is outside the Cargo module tree (orphan/fixture `.rs` file); analyzing with standalone context"
                        .to_string(),
                ),
                pkg_dir_opt: pkg_dir,
                scope_loader_arc: None,
            }
        }
        _ => {
            let edition = RustEdition::Edition2021;
            let parsed_tmp = parse_source_file(bom.body, edition);
            let (env_tier, has_test_std) =
                detect_crate_root_env_tier(&parsed_tmp.root, TargetKind::Lib);
            let msrv = opts
                .assume_rust_version
                .unwrap_or_else(|| catalog.triage.max_covered());
            let mut fctx = FileContext::default_for_tests(msrv, edition);
            fctx.package_name = "standalone".to_string();
            fctx.display_path = canon_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file.rs")
                .to_string();
            fctx.env_tier = env_tier;
            fctx.has_cfg_test_extern_std = has_test_std;
            ResolvedAstWhyContext {
                file_ctx: fctx,
                basis_note: format!(
                    "standalone file (outside Cargo workspace), MSRV = Rust {msrv}, edition = {}",
                    edition.as_str()
                ),
                attachment_note: None,
                pkg_dir_opt: None,
                scope_loader_arc: None,
            }
        }
    };

    let _ = writeln!(
        out,
        "  context: {basis_note}, edition = {}, env_tier = {}",
        file_ctx.edition.as_str(),
        format_env_tier(&file_ctx.env_tier)
    );
    if let Some(ref note) = attachment_note {
        let _ = writeln!(out, "  {note}");
    }
    if let Some(cfg) = config_opt
        && cfg.is_path_excluded(canon_file, pkg_dir_opt.as_deref())
    {
        let _ = writeln!(
            out,
            "  note: file matches `exclude` in `.cargo-renew.toml` and is skipped during normal scans"
        );
    }

    // Parse source file up front so Gate 1 accounts for local `#[rustversion::since(...)]` and `#[clippy::msrv]` (`Р5 §1.1`).
    let parsed = parse_source_file(bom.body, file_ctx.edition);
    let max_tree_msrv = file_ctx.max_possible_msrv_in_tree(&parsed.root);

    // Gate 1: Maximum possible MSRV anywhere in the file (`max_possible_msrv_in_tree < rule.since`).
    if max_tree_msrv < rule.since {
        let _ = writeln!(
            out,
            "Result: rejected by version gate — rule `{}` requires Rust >= {}, but target MSRV is Rust {}.",
            rule.id, rule.since, file_ctx.msrv
        );
        return;
    }

    // Gate 2: Cargo `targets` gate (`targets = ["custom-build"]`, etc.).
    if !rule.targets.is_empty() && !rule.targets.contains(&file_ctx.target_kind) {
        let expected: Vec<&str> = rule
            .targets
            .iter()
            .copied()
            .map(TargetKind::as_str)
            .collect();
        let _ = writeln!(
            out,
            "Result: rejected by target gate — rule `{}` only applies to Cargo targets [{}], but file is attached as `{}`.",
            rule.id,
            expected.join(", "),
            file_ctx.target_kind
        );
        return;
    }

    // Gate 3: `requires-dependency` gate.
    if let (Some(dep), Some(deps)) = (&rule.requires_dependency, &file_ctx.known_deps) {
        let norm = dep.replace('-', "_");
        if !deps.contains(&norm) && !deps.contains(dep) {
            let _ = writeln!(
                out,
                "Result: rejected by dependency gate — rule `{}` requires dependency `{dep}`, which is not declared for this target.",
                rule.id
            );
            return;
        }
    }

    let file_scope = summarize_source_file_scopes(
        &parsed.root,
        &file_ctx.display_path,
        Some(file_ctx.display_path.clone()),
    );
    let dummy_loader = ();
    let parent_loader: &dyn ParentScopeLoader = match scope_loader_arc {
        Some(ref arc) => arc.as_ref(),
        None => &dummy_loader,
    };
    let type_oracle = UnknownTypeOracle;

    let mut seen_frag_spans = FxHashSet::default();
    let mut frag_stats = FragmentStats::default();
    let top_fragments = extract_all_nested_fragments(
        &parsed.root,
        bom.body,
        0,
        file_ctx.edition,
        &mut seen_frag_spans,
        &mut frag_stats,
    );
    let mut doc_stats = DocScanStats::default();
    let doc_blocks = extract_doc_blocks(&parsed.root, bom.body, file_ctx.edition, &mut doc_stats);

    let allows_macro_defs = rule
        .detector
        .as_deref()
        .and_then(find_detector)
        .is_some_and(|spec| spec.scans_macro_defs);

    // Check if target line sits inside a `macro_rules!` or `macro` definition in the main AST (`Р5 §1.1`)!
    if !allows_macro_defs
        && is_line_inside_macro_def(&parsed.root, bom, raw_text, &line_index, loc.line)
    {
        let _ = writeln!(
            out,
            "Result: rejected by hygiene gate — line {} is inside a `macro_rules!` / `macro` definition (macro definitions are never rewritten).",
            loc.line
        );
        return;
    }

    // Determine effective node context (`#[rustversion]`, `#[clippy::msrv]`, `#![no_std]`, `in_const`) at `loc.line`.
    let probe_node =
        deepest_node_on_line(&parsed.root, bom, raw_text, &line_index, loc.line, loc.col)
            .unwrap_or_else(|| parsed.root.clone());
    let line_node_ctx = compute_node_effective_context(&probe_node, &file_ctx);
    let line_in_const = check_in_const(&probe_node);

    // Gate 4: Effective MSRV at `loc.line` is below `rule.since`.
    if line_node_ctx.effective_msrv < rule.since {
        if line_node_ctx.effective_msrv < file_ctx.msrv {
            let _ = writeln!(
                out,
                "Result: rejected by node version gate — enclosing `#[rustversion]` attribute lowers effective MSRV at line {} to Rust {}, below required Rust {}.",
                loc.line, line_node_ctx.effective_msrv, rule.since
            );
        } else {
            let _ = writeln!(
                out,
                "Result: rejected by version gate — rule `{}` requires Rust >= {}, but effective MSRV at line {} is Rust {}.",
                rule.id, rule.since, loc.line, line_node_ctx.effective_msrv
            );
        }
        return;
    }

    // Gate 5: Edition gate (unless `loc.line` is inside a doctest with a newer fence edition!).
    let active_doc_block = doc_blocks.iter().find(|db| {
        let full_r = TextRange::new(0.into(), db.root.text_range().end());
        if let Some((body_r, _)) = db.map_range_to_body(full_r) {
            let disk_r = bom.to_disk_range(body_r);
            let s = line_index.line_col(raw_text, disk_r.start).line;
            let e = line_index.line_col(raw_text, disk_r.end).line;
            s <= loc.line && loc.line <= e
        } else {
            false
        }
    });
    let effective_edition = active_doc_block.map_or(file_ctx.edition, |db| db.effective_edition);
    let effective_env_tier = if let Some(db) = active_doc_block {
        detect_crate_root_env_tier(&db.root, TargetKind::Lib).0
    } else {
        line_node_ctx.effective_env_tier.clone()
    };

    if let Some(req_ed) = rule.edition
        && effective_edition < req_ed
    {
        let _ = writeln!(
            out,
            "Result: rejected by edition gate — rule `{}` requires edition >= {}, but code at line {} uses edition {}.",
            rule.id,
            req_ed.as_str(),
            loc.line,
            effective_edition.as_str()
        );
        return;
    }

    // Gate 6: `env_tier` gate (`#![no_std]` `core`/`alloc` vs `std`).
    let any_variant_tier_supported = {
        let all_afters: Vec<&CompiledAfter> = rule
            .forms
            .iter()
            .flat_map(|f| &f.after)
            .chain(&rule.detector_after)
            .collect();
        if all_afters.is_empty() {
            effective_env_tier.supports(rule.crate_tier, file_ctx.target_kind)
        } else {
            all_afters
                .iter()
                .any(|a| effective_env_tier.supports(a.crate_tier, file_ctx.target_kind))
        }
    };
    if !any_variant_tier_supported {
        let _ = writeln!(
            out,
            "Result: rejected by `env_tier` gate — rule `{}` requires `{}` crate tier, which is unavailable in `{}` at line {}.",
            rule.id,
            rule.crate_tier,
            format_env_tier(&effective_env_tier),
            loc.line
        );
        return;
    }

    // Gate 7: `const` context gate when `loc.line` is inside `const` and no variant is const-ready at `effective_msrv`.
    if line_in_const == Some(true) {
        let all_afters: Vec<&CompiledAfter> = rule
            .forms
            .iter()
            .flat_map(|f| &f.after)
            .chain(&rule.detector_after)
            .collect();
        let const_supported = if all_afters.is_empty() {
            rule.const_allowed
                && rule
                    .const_since
                    .is_none_or(|cs| line_node_ctx.effective_msrv >= cs)
        } else {
            all_afters.iter().any(|a| {
                a.const_allowed
                    && a.const_since
                        .is_none_or(|cs| line_node_ctx.effective_msrv >= cs)
            })
        };
        if !const_supported {
            let reason = if !rule.const_allowed {
                format!("rule `{}` is not allowed in `const` contexts", rule.id)
            } else if let Some(cs) = rule.const_since {
                format!(
                    "rule `{}` requires Rust >= {cs} in `const` contexts (effective MSRV is Rust {})",
                    rule.id, line_node_ctx.effective_msrv
                )
            } else {
                format!(
                    "no replacement variant of `{}` is const-stable at Rust {}",
                    rule.id, line_node_ctx.effective_msrv
                )
            };
            let _ = writeln!(out, "Result: rejected by `const` gate — {reason}.");
            return;
        }
    }

    // Collect candidate trees & AST nodes intersecting `loc.line` (Main AST, Macro/Attr fragments, Doctests).
    let candidate_sites = collect_candidate_sites_on_line(
        &parsed.root,
        &file_scope,
        &top_fragments,
        &doc_blocks,
        bom,
        raw_text,
        &line_index,
        &file_ctx,
        loc.line,
        loc.col,
        allows_macro_defs,
    );

    // Gate 8: Detector-backed AST rule (`T06-rule-help.md` Boundary, `Р5 §1.1`).
    if let Some(ref det_name) = rule.detector {
        let Some(spec) = find_detector(det_name) else {
            let _ = writeln!(
                out,
                "Result: rule `{}` references unknown detector `{det_name}`.",
                rule.id
            );
            return;
        };
        let kinds_desc: Vec<String> = spec.root_kinds.iter().map(|k| format!("{k:?}")).collect();
        let _ = writeln!(
            out,
            "  detector: rule `{}` passed version/edition/targets/env_tier gates and is implemented by detector `{det_name}` (dispatching on [{}])",
            rule.id,
            kinds_desc.join(", ")
        );

        let effective_tk = if active_doc_block.is_some() {
            TargetKind::Test
        } else {
            file_ctx.target_kind
        };
        let token_summary = if let Some(db) = active_doc_block {
            FileTokenSummary::from_root(&db.root)
        } else {
            FileTokenSummary::from_root(&parsed.root)
        };
        if let Some(req_tk) = spec.filter.required_target_kind
            && req_tk != effective_tk
        {
            let _ = writeln!(
                out,
                "Result: rejected by detector filter — detector `{det_name}` requires target kind `{}`, found `{effective_tk}`.",
                req_tk.as_str()
            );
            return;
        }
        let missing_toks: Vec<String> = spec
            .filter
            .required_tokens
            .iter()
            .copied()
            .filter(|&tk| !token_summary.has_token_kind(tk))
            .map(|tk| format!("{tk:?}"))
            .collect();
        if !missing_toks.is_empty() {
            let _ = writeln!(
                out,
                "Result: rejected by detector prefilter — file is missing required token(s) [{}].",
                missing_toks.join(", ")
            );
            return;
        }
        let missing_ids: Vec<&str> = spec
            .filter
            .required_all_idents
            .iter()
            .copied()
            .filter(|&id| !token_summary.idents.contains(id))
            .collect();
        if !missing_ids.is_empty() {
            let _ = writeln!(
                out,
                "Result: rejected by detector prefilter — file is missing required identifier(s) [{}].",
                missing_ids.join(", ")
            );
            return;
        }
        if !spec.filter.required_any_ident.is_empty()
            && !spec
                .filter
                .required_any_ident
                .iter()
                .any(|&id| token_summary.idents.contains(id))
        {
            let _ = writeln!(
                out,
                "Result: rejected by detector prefilter — file contains none of [{}].",
                spec.filter.required_any_ident.join(", ")
            );
            return;
        }

        let mut det_matched_any = false;
        let mut det_rejection_notes = Vec::new();
        for site in &candidate_sites {
            if !spec.root_kinds.contains(&site.node.kind()) {
                continue;
            }
            let det_ctx = site.coord.make_detector_ctx(
                &file_ctx,
                &site.file_scope,
                parent_loader,
                &type_oracle,
                site.edition,
                &site.node,
            );
            if let Some(rm) = run_detector_with_ctx(det_name, &site.node, &det_ctx) {
                if !raw_match_touches_line(&rm, site, raw_text, &line_index, loc.line) {
                    continue;
                }
                det_matched_any = true;
                match evaluate_raw_match_for_why(
                    &site.node,
                    rule,
                    None,
                    None,
                    &rule.detector_where,
                    &rule.detector_after,
                    16,
                    rm,
                    raw_text,
                    &line_index,
                    &file_ctx,
                    site.edition,
                    &site.file_scope,
                    parent_loader,
                    &type_oracle,
                    &site.coord,
                ) {
                    Ok(_) => {
                        report_post_match_outcome(
                            out,
                            rule,
                            catalog,
                            canon_file,
                            pkg_dir_opt.as_deref(),
                            raw_text,
                            &file_ctx,
                            parent_loader,
                            &type_oracle,
                            config_opt,
                            loc.line,
                        );
                        return;
                    }
                    Err(reason) => det_rejection_notes.push(reason),
                }
            }
        }

        if det_matched_any {
            let _ = writeln!(
                out,
                "Result: detector `{det_name}` matched structurally, but failed post-match checks: {}",
                det_rejection_notes.join("; ")
            );
        } else {
            let found_kinds: Vec<String> = candidate_sites
                .iter()
                .filter(|s| s.starts_on_line)
                .take(4)
                .map(|s| format!("{:?}", s.node.kind()))
                .collect();
            let _ = writeln!(
                out,
                "Result: rule `{}` is defined by built-in detector `{det_name}`, which did not match on line {} (nodes on line: [{}]).",
                rule.id,
                loc.line,
                found_kinds.join(", ")
            );
        }
        return;
    }

    // Gate 9: Identifier prefilter (`required_idents`) across forms!
    let mut all_present_idents = collect_normalized_idents(&parsed.root);
    if let Some(db) = active_doc_block {
        all_present_idents.extend(collect_normalized_idents(&db.root));
    }

    let mut any_form_passed_prefilter = false;
    let mut prefilter_misses: Vec<String> = Vec::new();
    for form in &rule.forms {
        let Some(ed_pat) = form.pattern.for_edition(effective_edition) else {
            prefilter_misses.push(format!(
                "form #{} does not compile under edition {}",
                form.index,
                effective_edition.as_str()
            ));
            continue;
        };
        let missing: Vec<&str> = ed_pat
            .required_idents
            .iter()
            .filter(|req| !all_present_idents.contains(req.as_str()))
            .map(String::as_str)
            .collect();
        if missing.is_empty() {
            any_form_passed_prefilter = true;
        } else {
            prefilter_misses.push(format!(
                "form #{} (`{}`): missing identifier(s) [{}]",
                form.index,
                compact_one_line(&form.pattern.raw_src),
                missing.join(", ")
            ));
        }
    }

    if !any_form_passed_prefilter {
        let _ = writeln!(
            out,
            "Result: rejected by identifier prefilter — none of rule `{}`'s forms found their mandatory identifiers in this file ({}).",
            rule.id,
            prefilter_misses.join("; ")
        );
        return;
    }

    // Gate 10: Per-form structural & predicate trace on `candidate_sites`!
    let mut form_reports: Vec<String> = Vec::new();
    for form in &rule.forms {
        let Some(ed_pat) = form.pattern.for_edition(effective_edition) else {
            form_reports.push(format!(
                "  - form #{}: unavailable in edition {}",
                form.index,
                effective_edition.as_str()
            ));
            continue;
        };
        let missing: Vec<&str> = ed_pat
            .required_idents
            .iter()
            .filter(|req| !all_present_idents.contains(req.as_str()))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            form_reports.push(format!(
                "  - form #{} (`before.{} = \"{}\"`): skipped by identifier prefilter (missing `{}`)",
                form.index,
                form.pattern.kind,
                compact_one_line(&form.pattern.raw_src),
                missing.join("`, `")
            ));
            continue;
        }

        // Try matching on every candidate site on `loc.line`.
        let mut structural_hits: Vec<(&CandidateSite<'_>, RawMatch)> = Vec::new();
        for site in &candidate_sites {
            let Some(site_ed_pat) = form.pattern.for_edition(site.edition) else {
                continue;
            };
            let rms = match_edition_pattern(
                site_ed_pat,
                form.pattern.kind,
                &form.pattern.raw_src,
                site.edition,
                &form.pattern.hole_counts,
                &site.node,
            );
            for rm in rms {
                if raw_match_touches_line(&rm, site, raw_text, &line_index, loc.line) {
                    structural_hits.push((site, rm));
                }
            }
        }

        if !structural_hits.is_empty() {
            let mut post_errors = Vec::new();
            for (site, rm) in structural_hits {
                let site_ed_pat = form.pattern.for_edition(site.edition);
                let spec_score = site_ed_pat.map_or(0, |ep| ep.specificity);
                match evaluate_raw_match_for_why(
                    &site.node,
                    rule,
                    Some(form),
                    site_ed_pat,
                    &form.where_preds,
                    &form.after,
                    spec_score,
                    rm,
                    raw_text,
                    &line_index,
                    &file_ctx,
                    site.edition,
                    &site.file_scope,
                    parent_loader,
                    &type_oracle,
                    &site.coord,
                ) {
                    Ok(_) => {
                        report_post_match_outcome(
                            out,
                            rule,
                            catalog,
                            canon_file,
                            pkg_dir_opt.as_deref(),
                            raw_text,
                            &file_ctx,
                            parent_loader,
                            &type_oracle,
                            config_opt,
                            loc.line,
                        );
                        return;
                    }
                    Err(err_msg) => post_errors.push(err_msg),
                }
            }
            form_reports.push(format!(
                "  - form #{} (`before.{} = \"{}\"`): pattern matched structurally, but rejected — {}",
                form.index,
                form.pattern.kind,
                compact_one_line(&form.pattern.raw_src),
                post_errors.join("; ")
            ));
        } else {
            // Pick the most informative `PatternMismatchTrace` across candidate nodes on `loc.line`.
            if let Some((best_site, best_trace)) =
                pick_best_structural_mismatch(form, &candidate_sites)
            {
                form_reports.push(format!(
                    "  - form #{} (`before.{} = \"{}\"`): structural mismatch on `{}` (`{:?}`) — {} (pattern `{}` vs code `{}`)",
                    form.index,
                    form.pattern.kind,
                    compact_one_line(&form.pattern.raw_src),
                    compact_one_line(&best_site.node.text().to_string()),
                    best_site.node.kind(),
                    best_trace.reason,
                    best_trace.pattern_fragment,
                    best_trace.candidate_fragment
                ));
            } else {
                form_reports.push(format!(
                    "  - form #{} (`before.{} = \"{}\"`): no AST expressions or statements found on line {}",
                    form.index,
                    form.pattern.kind,
                    compact_one_line(&form.pattern.raw_src),
                    loc.line
                ));
            }
        }
    }

    let _ = writeln!(
        out,
        "Result: rule `{}` did not match at line {}:",
        rule.id, loc.line
    );
    for r in form_reports {
        let _ = writeln!(out, "{r}");
    }
}

// ============================================================================
// Internal AST candidate collection & post-structural predicate tracing
// ============================================================================

struct CandidateSite<'a> {
    node: SyntaxNode,
    edition: RustEdition,
    file_scope: Arc<ModuleScopeSummary>,
    coord: CoordMapper<'a>,
    starts_on_line: bool,
    matches_col: bool,
}

#[allow(clippy::too_many_arguments)]
fn collect_candidate_sites_on_line<'a>(
    main_root: &SyntaxNode,
    main_scope: &Arc<ModuleScopeSummary>,
    top_fragments: &[ExtractedFragment],
    doc_blocks: &'a [ExtractedDocBlock],
    bom: Utf8BomText<'a>,
    raw_text: &str,
    line_index: &LineIndex,
    file_ctx: &FileContext,
    target_line: usize,
    target_col: Option<usize>,
    allows_macro_defs: bool,
) -> Vec<CandidateSite<'a>> {
    let mut out = Vec::new();

    // 1. Main AST
    collect_sites_from_tree(
        main_root,
        file_ctx.edition,
        main_scope,
        || CoordMapper::Main { bom },
        raw_text,
        line_index,
        target_line,
        target_col,
        allows_macro_defs,
        &mut out,
    );

    // 2. Macro & attribute fragments
    for frag in top_fragments {
        let origin = match &frag.source_kind {
            FragmentSourceKind::MacroArg {
                macro_name,
                allowlisted_pure_macro,
            } => FindingOrigin::MacroArg {
                macro_name: macro_name.clone(),
                allowlisted_pure_macro: *allowlisted_pure_macro,
            },
            FragmentSourceKind::AttrArg { attr_name } => FindingOrigin::AttrArg {
                attr_name: attr_name.clone(),
            },
        };
        collect_sites_from_tree(
            &frag.root,
            file_ctx.edition,
            main_scope,
            || CoordMapper::Fragment {
                bom,
                body_offset: frag.body_offset,
                host_main_node: frag.host_node.clone(),
                origin: origin.clone(),
            },
            raw_text,
            line_index,
            target_line,
            target_col,
            allows_macro_defs,
            &mut out,
        );
    }

    // 3. Doctests (including macro calls inside doctests)
    for doc_block in doc_blocks {
        let doc_scope = summarize_source_file_scopes(
            &doc_block.root,
            &format!("{}#doctest", file_ctx.display_path),
            None,
        );
        collect_sites_from_tree(
            &doc_block.root,
            doc_block.effective_edition,
            &doc_scope,
            || CoordMapper::Doc {
                bom,
                doc_block,
                extra_tree_offset: 0,
                frag_host_in_doc: None,
            },
            raw_text,
            line_index,
            target_line,
            target_col,
            allows_macro_defs,
            &mut out,
        );

        let mut doc_seen = FxHashSet::default();
        let mut dummy_stats = FragmentStats::default();
        let dfrags = extract_all_nested_fragments(
            &doc_block.root,
            &doc_block.parse_src,
            0,
            doc_block.effective_edition,
            &mut doc_seen,
            &mut dummy_stats,
        );
        for df in &dfrags {
            let off = df.body_offset;
            collect_sites_from_tree(
                &df.root,
                doc_block.effective_edition,
                &doc_scope,
                || CoordMapper::Doc {
                    bom,
                    doc_block,
                    extra_tree_offset: off,
                    frag_host_in_doc: Some(df.host_node.clone()),
                },
                raw_text,
                line_index,
                target_line,
                target_col,
                allows_macro_defs,
                &mut out,
            );
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn collect_sites_from_tree<'a, F>(
    root: &SyntaxNode,
    edition: RustEdition,
    file_scope: &Arc<ModuleScopeSummary>,
    make_coord: F,
    raw_text: &str,
    line_index: &LineIndex,
    target_line: usize,
    target_col: Option<usize>,
    allows_macro_defs: bool,
    out: &mut Vec<CandidateSite<'a>>,
) where
    F: Fn() -> CoordMapper<'a>,
{
    let probe_coord = make_coord();
    let mut preorder = root.preorder();
    let mut depth = 0usize;
    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(node) => {
                if depth > MAX_AST_DEPTH {
                    preorder.skip_subtree();
                    continue;
                }
                let is_mac_def =
                    matches!(node.kind(), SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF);
                if is_mac_def && !allows_macro_defs {
                    preorder.skip_subtree();
                    continue;
                }
                if node.kind() != SyntaxKind::SOURCE_FILE
                    && let Some((disk_r, _)) =
                        probe_coord.map_tree_range_to_disk(node.text_range(), raw_text)
                {
                    let s_lc = line_index.line_col(raw_text, disk_r.start);
                    let e_lc = line_index.line_col(raw_text, disk_r.end);
                    if s_lc.line <= target_line && target_line <= e_lc.line {
                        let starts_on_line = s_lc.line == target_line;
                        let matches_col = target_col.is_none_or(|col| {
                            (s_lc.line < target_line || s_lc.column <= col)
                                && (target_line < e_lc.line || col <= e_lc.column)
                        });
                        out.push(CandidateSite {
                            node: node.clone(),
                            edition,
                            file_scope: Arc::clone(file_scope),
                            coord: make_coord(),
                            starts_on_line,
                            matches_col,
                        });
                    }
                }
                if is_mac_def {
                    preorder.skip_subtree();
                    continue;
                }
                depth += 1;
            }
            WalkEvent::Leave(_) => {
                depth = depth.saturating_sub(1);
            }
        }
    }
}

fn raw_match_touches_line(
    rm: &RawMatch,
    site: &CandidateSite<'_>,
    raw_text: &str,
    line_index: &LineIndex,
    target_line: usize,
) -> bool {
    let Some((disk_r, _)) = site.coord.map_tree_range_to_disk(rm.tree_range, raw_text) else {
        return false;
    };
    let s = line_index.line_col(raw_text, disk_r.start).line;
    let e = line_index.line_col(raw_text, disk_r.end).line;
    s <= target_line && target_line <= e
}

fn pick_best_structural_mismatch<'a, 'b>(
    form: &CompiledForm,
    sites: &'b [CandidateSite<'a>],
) -> Option<(&'b CandidateSite<'a>, PatternMismatchTrace)> {
    let mut best: Option<(&'b CandidateSite<'a>, PatternMismatchTrace, (u8, usize, u8))> = None;

    for site in sites {
        if matches!(
            site.node.kind(),
            SyntaxKind::FN
                | SyntaxKind::IMPL
                | SyntaxKind::MODULE
                | SyntaxKind::ITEM_LIST
                | SyntaxKind::ASSOC_ITEM_LIST
                | SyntaxKind::PARAM_LIST
                | SyntaxKind::NAME
                | SyntaxKind::NAME_REF
                | SyntaxKind::PATH_SEGMENT
                | SyntaxKind::ARG_LIST
        ) && form
            .pattern
            .for_edition(site.edition)
            .is_none_or(|ep| ep.root_kind != site.node.kind())
        {
            continue;
        }
        let Some(ed_pat) = form.pattern.for_edition(site.edition) else {
            continue;
        };
        let Some(trace) = trace_edition_pattern_mismatch(
            ed_pat,
            form.pattern.kind,
            &form.pattern.raw_src,
            site.edition,
            &form.pattern.hole_counts,
            &site.node,
        ) else {
            continue;
        };

        let same_kind = u8::from(
            site.node.kind() == ed_pat.root_kind
                || (ed_pat.root_kind == SyntaxKind::METHOD_CALL_EXPR
                    && site.node.kind() == SyntaxKind::CALL_EXPR),
        );
        let line_priority =
            (u8::from(site.matches_col) * 4) + (u8::from(site.starts_on_line) * 2) + same_kind;
        let rank = (
            if trace.matched_depth > 0 { 2 } else { 0 } + line_priority,
            trace.matched_depth,
            trace.detail_rank,
        );

        let replace = match &best {
            None => true,
            Some((_, _, prev_rank)) => rank > *prev_rank,
        };
        if replace {
            best = Some((site, trace, rank));
        }
    }

    best.map(|(s, t, _)| (s, t))
}

#[allow(clippy::too_many_arguments)]
fn report_post_match_outcome(
    out: &mut String,
    rule: &CompiledRule,
    catalog: &CatalogBundle,
    canon_file: &Path,
    pkg_dir: Option<&Path>,
    raw_text: &str,
    file_ctx: &FileContext,
    parent_loader: &dyn ParentScopeLoader,
    type_oracle: &dyn TypeOracle,
    config_opt: Option<&EffectiveConfig>,
    target_line: usize,
) {
    // Run `scan_file` with all active catalog AST rules to check if another rule superseded `rule.id`!
    let all_out = scan_file(
        raw_text,
        file_ctx,
        &catalog.ast_rules,
        parent_loader,
        type_oracle,
    );
    let single_out = scan_file(
        raw_text,
        file_ctx,
        std::slice::from_ref(rule),
        parent_loader,
        type_oracle,
    );

    let on_line_single = single_out
        .findings
        .iter()
        .find(|f| f.start.line <= target_line && target_line <= f.end.line);
    let on_line_all = all_out
        .findings
        .iter()
        .find(|f| f.rule_id == rule.id && f.start.line <= target_line && target_line <= f.end.line);

    if on_line_single.is_some() && on_line_all.is_none() {
        let winner = all_out
            .findings
            .iter()
            .find(|f| f.start.line <= target_line && target_line <= f.end.line)
            .map(|f| f.rule_id.as_str())
            .unwrap_or("higher-priority overlapping rule");
        let _ = writeln!(
            out,
            "Result: rule `{}` matched structurally and passed all predicates, but was superseded during conflict resolution by `{winner}`.",
            rule.id
        );
        return;
    }

    if let Some(cfg) = config_opt {
        let (enabled, off_by_default) =
            cfg.is_rule_enabled(&rule.id, &rule.aliases, rule.status, rule.default, pkg_dir);
        if !enabled {
            if off_by_default {
                let _ = writeln!(
                    out,
                    "Result: rule `{}` matched at line {target_line}, but has `default = \"off\"` (pass `--enable {}` to run it).",
                    rule.id, rule.id
                );
            } else if rule.status == RuleStatus::Preview {
                let _ = writeln!(
                    out,
                    "Result: rule `{}` matched at line {target_line}, but has `status = \"preview\"` (pass `--preview` to include preview rules).",
                    rule.id
                );
            } else {
                let _ = writeln!(
                    out,
                    "Result: rule `{}` matched at line {target_line}, but is disabled in `.cargo-renew.toml` or CLI flags.",
                    rule.id
                );
            }
            return;
        }
    } else if rule.status == RuleStatus::Preview {
        let _ = writeln!(
            out,
            "Result: rule `{}` matched at line {target_line}, but has `status = \"preview\"` (pass `--preview` to include preview rules).",
            rule.id
        );
        return;
    }

    if let Some(f) = on_line_single {
        // Check `same-fix` `#[allow(clippy::...)]` suppression (`T05`).
        for cl in &f.clippy_lints {
            if cl.relation == ClippyRelation::SameFix {
                let norm = crate::context::normalize_clippy_lint_name(&cl.name);
                if f.allowed_clippy_lints.contains(&norm) {
                    let _ = writeln!(
                        out,
                        "Result: rule `{}` matched at line {target_line}, but is hidden because same-fix Clippy lint `{norm}` is explicitly allowed/expected in scope.",
                        rule.id
                    );
                    return;
                }
            }
        }
        // Check inline `// cargo-renew: keep` directive (`T05`).
        let inline_keeps = extract_file_inline_keeps(
            raw_text,
            &file_ctx.display_path,
            crate::scan_scope::RuleTrack::Ast,
        );
        if inline_keeps.entries.iter().any(|e| {
            e.rule_selectors
                .iter()
                .any(|sel| sel == &rule.id || rule.aliases.iter().any(|a| a == sel))
                && f.enclosing_anchor_lines
                    .iter()
                    .any(|&al| e.line_no == al || e.line_no + 1 == al)
        }) {
            let _ = writeln!(
                out,
                "Result: rule `{}` matched at line {target_line}, but is suppressed by an inline `// cargo-renew: keep` comment.",
                rule.id
            );
            return;
        }
        if let Some(cfg) = config_opt {
            for kr in &cfg.all_keep_rules() {
                if (kr.rule_id == rule.id || rule.aliases.iter().any(|a| a == &kr.rule_id))
                    && kr.matches_disk_path(canon_file)
                {
                    let _ = writeln!(
                        out,
                        "Result: rule `{}` matched at line {target_line}, but may be suppressed by a `keep` entry in `{}` (`reason = {:?}`).",
                        rule.id,
                        kr.config_file.display(),
                        kr.reason
                    );
                    return;
                }
            }
        }

        let _ = writeln!(
            out,
            "Result: rule `{}` MATCHED at line {}:{} (`{}`).",
            rule.id, f.start.line, f.start.column, f.message
        );
    } else {
        let _ = writeln!(
            out,
            "Result: rule `{}` matched at line {target_line}.",
            rule.id
        );
    }
}

fn is_line_inside_macro_def(
    root: &SyntaxNode,
    bom: Utf8BomText<'_>,
    raw_text: &str,
    line_index: &LineIndex,
    target_line: usize,
) -> bool {
    let mut preorder = root.preorder();
    while let Some(ev) = preorder.next() {
        if let WalkEvent::Enter(n) = ev
            && matches!(n.kind(), SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF)
        {
            let r = bom.to_disk_range(
                usize::from(n.text_range().start())..usize::from(n.text_range().end()),
            );
            if r.end <= raw_text.len() {
                let s = line_index.line_col(raw_text, r.start).line;
                let e = line_index.line_col(raw_text, r.end).line;
                if s <= target_line && target_line <= e {
                    return true;
                }
            }
            preorder.skip_subtree();
        }
    }
    false
}

fn deepest_node_on_line(
    root: &SyntaxNode,
    bom: Utf8BomText<'_>,
    raw_text: &str,
    line_index: &LineIndex,
    target_line: usize,
    target_col: Option<usize>,
) -> Option<SyntaxNode> {
    let mut best: Option<SyntaxNode> = None;
    let mut preorder = root.preorder();
    let mut depth = 0usize;
    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(n) => {
                if depth > MAX_AST_DEPTH {
                    preorder.skip_subtree();
                    continue;
                }
                let r = bom.to_disk_range(
                    usize::from(n.text_range().start())..usize::from(n.text_range().end()),
                );
                if r.end <= raw_text.len() {
                    let s = line_index.line_col(raw_text, r.start);
                    let e = line_index.line_col(raw_text, r.end);
                    let col_ok = target_col.is_none_or(|c| {
                        (s.line < target_line || s.column <= c)
                            && (target_line < e.line || c <= e.column)
                    });
                    if s.line <= target_line && target_line <= e.line && col_ok {
                        best = Some(n);
                    }
                }
                depth += 1;
            }
            WalkEvent::Leave(_) => {
                depth = depth.saturating_sub(1);
            }
        }
    }
    best
}

fn format_env_tier(tier: &EnvTier) -> String {
    match tier {
        EnvTier::Std => "std".to_string(),
        EnvTier::NoStd { alloc: true } => "no_std + alloc".to_string(),
        EnvTier::NoStd { alloc: false } => "no_std (core only)".to_string(),
        EnvTier::ConditionalNoStd { alloc: true, .. } => "conditional no_std + alloc".to_string(),
        EnvTier::ConditionalNoStd { alloc: false, .. } => {
            "conditional no_std (core only)".to_string()
        }
    }
}

fn compact_one_line(s: &str) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= 96 {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(93).collect();
        format!("{prefix}...")
    }
}

const fn status_str(s: RuleStatus) -> &'static str {
    match s {
        RuleStatus::Preview => "preview",
        RuleStatus::Stable => "stable",
    }
}

const fn default_str(d: RuleDefault) -> &'static str {
    match d {
        RuleDefault::On => "on",
        RuleDefault::Off => "off",
    }
}

const fn confidence_str(c: Confidence) -> &'static str {
    match c {
        Confidence::Exact => "exact",
        Confidence::Check => "check",
    }
}

const fn semver_str(s: SemverImpact) -> &'static str {
    match s {
        SemverImpact::None => "none",
        SemverImpact::Breaking => "breaking",
        SemverImpact::Commitment => "commitment",
    }
}

const fn verified_by_str(v: VerifiedBy) -> &'static str {
    match v {
        VerifiedBy::Build => "build",
        VerifiedBy::Reading => "reading",
    }
}
