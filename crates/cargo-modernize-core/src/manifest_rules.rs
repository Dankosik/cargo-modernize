//! Structural `Cargo.toml` modernization rules (`catalog/manifest-rules.toml`) evaluated over
//! lossless `toml_edit::Document` spans and `WorkspaceManifestContext`.

use crate::inventory::RustMinorVersion;
use crate::rule::{
    Applicability, BehaviorSpec, Confidence, RuleDefault, RuleStatus, SemverImpact, VerifiedBy,
};
use crate::syntax_adapter::{LineCol, LineIndex, RustEdition, Utf8BomText};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::path::Path;
use toml_edit::{Document, InlineTable, Item, Table, TableLike, Value};

/// Built-in structural `Cargo.toml` detectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ManifestDetector {
    /// Removes redundant `resolver = "2"` only when `[package]` exists and `edition == 2021`
    /// (never in virtual workspaces without `[package]`, where Cargo falls back to `resolver = "1"`,
    /// and never on `edition == 2024`, where Cargo defaults to `resolver = "3"`).
    RedundantResolverV2,
    /// Removes redundant `resolver = "3"` only when `[package]` exists and `edition == 2024`
    /// (never in virtual workspaces without `[package]`).
    RedundantResolverV3,
    /// Suggests `<dep>.workspace = true` in a workspace member when `[workspace.dependencies.<dep>]`
    /// already declares the exact same version and compatible settings (`1.64+`, plus `1.99 + Edition 2024`
    /// `default-features = false` overrides).
    WorkspaceDependencyInheritance,
    /// Suggests `<field>.workspace = true` in a workspace member `[package]` when `[workspace.package]`
    /// already declares the exact same scalar/array value (`1.64+`).
    WorkspacePackageInheritance,
    /// Suggests migrating unconditional crate-root `#![warn/deny/forbid/allow(...)]` attributes
    /// to `[lints]` in `Cargo.toml` (`1.74+`), skipping `#![cfg_attr(...)]` and existing `[lints]`.
    CrateLintsTable,
    /// Rewrites deprecated Cargo underscore/alias table and key names removed in Edition 2024
    /// (`[project]` -> `[package]`, `dev_dependencies`, `build_dependencies`, `default_features`,
    /// `crate_type`, `proc_macro`).
    DeprecatedUnderscoreKeys,
}

impl ManifestDetector {
    pub(crate) fn parse_str(s: &str) -> Result<Self, String> {
        match s {
            "redundant_resolver_v2" => Ok(Self::RedundantResolverV2),
            "redundant_resolver_v3" => Ok(Self::RedundantResolverV3),
            "workspace_dependency_inheritance" => Ok(Self::WorkspaceDependencyInheritance),
            "workspace_package_inheritance" => Ok(Self::WorkspacePackageInheritance),
            "crate_lints_table" => Ok(Self::CrateLintsTable),
            "deprecated_underscore_keys" => Ok(Self::DeprecatedUnderscoreKeys),
            other => Err(format!("unknown manifest detector `{other}`")),
        }
    }
}

/// Rule definition in `catalog/manifest-rules.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ManifestRuleSpec {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub since: RustMinorVersion,
    #[serde(default)]
    pub edition: Option<RustEdition>,
    pub confidence: Confidence,
    pub status: RuleStatus,
    #[serde(default)]
    pub default: RuleDefault,
    #[serde(default)]
    pub earned: Option<Applicability>,
    pub behavior: BehaviorSpec,
    #[serde(default)]
    pub semver: SemverImpact,
    pub(crate) detector: ManifestDetector,
    pub summary: String,
    #[serde(default)]
    pub explanation: Option<String>,
    #[serde(default)]
    pub keep_when: Option<String>,
    #[serde(default)]
    pub check_message: Option<String>,
    #[serde(default)]
    pub verified_by: Option<VerifiedBy>,
    #[serde(default)]
    pub requires: Vec<String>,
}

impl ManifestRuleSpec {
    pub(crate) fn from_precomputed(
        pm: &cargo_modernize_catalog::PrecomputedManifestRule,
    ) -> Result<Self, String> {
        Ok(Self {
            id: pm.id.to_string(),
            aliases: pm.aliases.iter().map(|s| (*s).to_string()).collect(),
            since: RustMinorVersion::new(pm.since.0, pm.since.1),
            edition: pm.edition.map(str::parse).transpose()?,
            confidence: pm.confidence.parse()?,
            status: pm.status.parse()?,
            default: pm.default.parse()?,
            earned: pm.earned.map(str::parse).transpose()?,
            behavior: BehaviorSpec::from_precomputed(pm.behavior),
            semver: pm.semver.parse()?,
            detector: ManifestDetector::parse_str(pm.detector)?,
            summary: pm.summary.to_string(),
            explanation: pm.explanation.map(str::to_string),
            keep_when: pm.keep_when.map(str::to_string),
            check_message: pm.check_message.map(str::to_string),
            verified_by: pm.verified_by.map(str::parse).transpose()?,
            requires: pm.requires.iter().map(|s| (*s).to_string()).collect(),
        })
    }
}

/// Top-level `catalog/manifest-rules.toml` file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ManifestRulesFile {
    #[serde(default, rename = "rule")]
    pub rules: Vec<ManifestRuleSpec>,
}

impl ManifestRulesFile {
    pub(crate) fn parse_toml(raw: &str) -> Result<Self, String> {
        let parsed: Self =
            toml::from_str(raw).map_err(|e| format!("failed to parse manifest-rules.toml: {e}"))?;
        for r in &parsed.rules {
            if r.confidence == Confidence::Exact && !r.behavior.is_none() {
                return Err(format!(
                    "manifest rule `{}` has `confidence = \"exact\"` with non-none behavior",
                    r.id
                ));
            }
        }
        Ok(parsed)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::parse_toml(&raw)
    }
}

/// Summary of `[workspace.dependencies.<name>]` in the workspace root `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceDepEntry {
    pub version: Option<String>,
    pub package_rename: Option<String>,
    pub default_features: bool,
    pub features: BTreeSet<String>,
    /// True when `[workspace.dependencies.<name>]` specifies `path`, `git`, or a custom `registry`
    /// (so inheriting it from a registry-only member dependency would silently switch sources).
    pub has_custom_source: bool,
}

/// Workspace-wide context passed to structural `Cargo.toml` detectors.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceManifestContext {
    pub has_workspace_table: bool,
    pub min_workspace_msrv: RustMinorVersion,
    pub all_msrv_reliable: bool,
    /// Normalized string representation of `[workspace.package]` keys (`edition`, `license`, `rust-version`, ...).
    pub workspace_package_values: BTreeMap<String, String>,
    /// Raw string path values for workspace-relative `[workspace.package]` keys (`license-file`, `readme`).
    pub workspace_package_path_values: BTreeMap<String, String>,
    /// `[workspace.dependencies]` entries keyed by dependency table key.
    pub workspace_dependencies: BTreeMap<String, WorkspaceDepEntry>,
}

/// Context for a single `Cargo.toml` being scanned (`root`, `member`, or standalone nested crate).
#[derive(Debug, Clone)]
pub(crate) struct TargetManifestInput<'a> {
    pub is_workspace_root: bool,
    /// False for standalone nested crates/sub-workspaces (`fuzz/`, excluded `examples/<app>/`)
    /// where `.workspace = true` inheritance is rejected by Cargo.
    pub is_workspace_member: bool,
    /// Member manifest directory relative to the workspace root (used to compare `license-file` / `readme` paths).
    pub member_rel_dir: Option<&'a std::path::Path>,
    pub effective_msrv: RustMinorVersion,
    pub msrv_reliable: bool,
    pub effective_edition: Option<RustEdition>,
    /// Unconditional crate-root lint attributes (`#![warn(...)]`, etc.) discovered on `src/lib.rs` / `src/main.rs`
    /// when `[lints]` is not yet used.
    pub unconditional_crate_root_lints: &'a [String],
    /// Workspace-relative crate-root file paths that contributed `unconditional_crate_root_lints`.
    pub crate_root_lint_files: &'a [String],
}

/// Structural finding produced on a `Cargo.toml` file.
#[derive(Debug, Clone)]
pub(crate) struct ManifestFinding {
    pub rule_id: String,
    pub rule_aliases: Vec<String>,
    pub since: RustMinorVersion,
    pub confidence: Confidence,
    pub status: RuleStatus,
    pub default: RuleDefault,
    pub message: String,
    pub keep_when: Option<String>,
    pub check_condition: Option<String>,
    pub verified_by: Option<VerifiedBy>,
    pub behavior: BehaviorSpec,
    pub applicability: Option<Applicability>,
    pub byte_range: Range<usize>,
    pub start: LineCol,
    pub end: LineCol,
    pub suggested_replacement: Option<String>,
    pub scope_chain: String,
    pub structural_sketch: String,
}

struct EmitCtx<'a> {
    raw_manifest: &'a str,
    bom: &'a Utf8BomText<'a>,
    line_index: &'a LineIndex,
    msrv_reliable: bool,
    rule: &'a ManifestRuleSpec,
    out: &'a mut Vec<ManifestFinding>,
}

impl EmitCtx<'_> {
    fn push(
        &mut self,
        disk_range: Range<usize>,
        suggested_replacement: Option<String>,
        scope_chain: String,
        structural_sketch: String,
    ) {
        self.push_with_note(
            disk_range,
            suggested_replacement,
            scope_chain,
            structural_sketch,
            None,
        );
    }

    fn push_with_note(
        &mut self,
        disk_range: Range<usize>,
        suggested_replacement: Option<String>,
        scope_chain: String,
        structural_sketch: String,
        extra_note: Option<String>,
    ) {
        self.push_inner(
            disk_range,
            suggested_replacement,
            scope_chain,
            structural_sketch,
            extra_note,
            false,
        );
    }

    fn push_downgraded_with_note(
        &mut self,
        disk_range: Range<usize>,
        suggested_replacement: Option<String>,
        scope_chain: String,
        structural_sketch: String,
        extra_note: String,
    ) {
        self.push_inner(
            disk_range,
            suggested_replacement,
            scope_chain,
            structural_sketch,
            Some(extra_note),
            true,
        );
    }

    fn push_inner(
        &mut self,
        disk_range: Range<usize>,
        suggested_replacement: Option<String>,
        scope_chain: String,
        structural_sketch: String,
        extra_note: Option<String>,
        force_maybe_incorrect: bool,
    ) {
        if disk_range.start >= disk_range.end
            || disk_range.end > self.raw_manifest.len()
            || !self.raw_manifest.is_char_boundary(disk_range.start)
            || !self.raw_manifest.is_char_boundary(disk_range.end)
        {
            return;
        }
        // Post-validate every manifest replacement by reparsing the patched TOML document so no
        // rule can ever emit a syntactically invalid `Cargo.toml` edit (e.g. partial dotted keys).
        let mut suggested_replacement = suggested_replacement;
        if let Some(ref repl) = suggested_replacement {
            let mut patched = String::with_capacity(
                self.raw_manifest.len() - (disk_range.end - disk_range.start) + repl.len(),
            );
            patched.push_str(&self.raw_manifest[..disk_range.start]);
            patched.push_str(repl);
            patched.push_str(&self.raw_manifest[disk_range.end..]);
            let patched_bom = Utf8BomText::new(&patched);
            if Document::parse(patched_bom.body).is_err() {
                suggested_replacement = None;
            }
        }
        let mut check_notes = Vec::new();
        if let Some(ref cm) = self.rule.check_message {
            check_notes.push(cm.clone());
        }
        if let Some(note) = extra_note {
            check_notes.push(note);
        }
        if !self.msrv_reliable {
            check_notes.push(crate::rule::UNPINNED_MSRV_NOTE.to_string());
        }

        let applicability = suggested_replacement.as_ref().map(|_| {
            if !force_maybe_incorrect
                && self.rule.confidence == Confidence::Exact
                && self.rule.behavior.is_none()
                && self.msrv_reliable
                && self.rule.earned == Some(Applicability::MachineApplicable)
            {
                Applicability::MachineApplicable
            } else {
                Applicability::MaybeIncorrect
            }
        });

        let start = self
            .line_index
            .line_col(self.raw_manifest, disk_range.start);
        let end = self.line_index.line_col(self.raw_manifest, disk_range.end);

        self.out.push(ManifestFinding {
            rule_id: self.rule.id.clone(),
            rule_aliases: self.rule.aliases.clone(),
            since: self.rule.since,
            confidence: self.rule.confidence,
            status: self.rule.status,
            default: self.rule.default,
            message: self.rule.summary.clone(),
            keep_when: self.rule.keep_when.clone(),
            check_condition: (!check_notes.is_empty()).then(|| check_notes.join("; ")),
            verified_by: self.rule.verified_by,
            behavior: self.rule.behavior.clone(),
            applicability,
            byte_range: disk_range,
            start,
            end,
            suggested_replacement,
            scope_chain,
            structural_sketch,
        });
    }

    fn emit_section_key_rename(
        &mut self,
        tbl: &dyn TableLike,
        legacy: &str,
        modern: &str,
        scope_chain: String,
    ) {
        if tbl.contains_key(modern) {
            return;
        }
        let Some((key, item)) = tbl.get_key_value(legacy) else {
            return;
        };
        if table_has_split_headers(item) {
            let span = key.span().or_else(|| first_descendant_table_span(item));
            if let Some(k_span) = span {
                let disk_range = self.bom.to_disk_range(k_span);
                self.push_with_note(
                    disk_range,
                    None,
                    scope_chain,
                    format!("{legacy} -> {modern} (split headers)"),
                    Some(format!(
                        "`[{legacy}]` also has subtables or dotted headers (e.g. `[{legacy}.<name>]`); rename all matching headers together so Cargo does not ignore remaining underscore entries"
                    )),
                );
            }
            return;
        }
        let Some(k_span) = key.span() else {
            return;
        };
        let disk_range = self.bom.to_disk_range(k_span);
        self.push(
            disk_range,
            Some(modern.to_string()),
            scope_chain,
            format!("{legacy} -> {modern}"),
        );
    }

    fn emit_key_rename(
        &mut self,
        tbl: &dyn TableLike,
        legacy: &str,
        modern: &str,
        scope_chain: String,
    ) {
        if tbl.contains_key(modern) {
            return;
        }
        let Some((key, _item)) = tbl.get_key_value(legacy) else {
            return;
        };
        let Some(k_span) = key.span() else {
            return;
        };
        let disk_range = self.bom.to_disk_range(k_span);
        self.push(
            disk_range,
            Some(modern.to_string()),
            scope_chain,
            format!("{legacy} -> {modern}"),
        );
    }

    fn scan_deps_for_key_rename(
        &mut self,
        dep_tbl: &dyn TableLike,
        scope_prefix: &str,
        legacy_key: &str,
        modern_key: &str,
    ) {
        for (dep_name, dep_item) in dep_tbl.iter() {
            if let Some(sub) = dep_item.as_table_like() {
                self.emit_key_rename(
                    sub,
                    legacy_key,
                    modern_key,
                    format!("{scope_prefix}.{dep_name}.{legacy_key}"),
                );
            }
        }
    }
}

/// Evaluates active `ManifestRuleSpec`s against `raw_manifest` (`Cargo.toml`).
pub(crate) fn scan_manifest_toml(
    raw_manifest: &str,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    rules: &[&ManifestRuleSpec],
) -> Vec<ManifestFinding> {
    scan_manifest_toml_dual(raw_manifest, target, ws_ctx, rules, &[]).0
}

/// Parses `raw_manifest` (`Cargo.toml`) once, builds one `LineIndex`, and evaluates both
/// `active_rules` and `off_rules` in a single pass.
pub(crate) fn scan_manifest_toml_dual(
    raw_manifest: &str,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    active_rules: &[&ManifestRuleSpec],
    off_rules: &[&ManifestRuleSpec],
) -> (Vec<ManifestFinding>, Vec<ManifestFinding>, LineIndex) {
    if active_rules.is_empty() && off_rules.is_empty() {
        return (Vec::new(), Vec::new(), LineIndex::new(raw_manifest));
    }
    let bom = Utf8BomText::new(raw_manifest);
    let Ok(doc) = Document::parse(bom.body) else {
        return (Vec::new(), Vec::new(), LineIndex::new(raw_manifest));
    };
    let line_index = LineIndex::new(raw_manifest);

    // For workspace-root edits outside `[package]`, effective MSRV is `min_workspace_msrv`.
    let effective_msrv = if target.is_workspace_root {
        target.effective_msrv.min(ws_ctx.min_workspace_msrv)
    } else {
        target.effective_msrv
    };
    let msrv_reliable = if target.is_workspace_root {
        target.msrv_reliable && ws_ctx.all_msrv_reliable
    } else {
        target.msrv_reliable
    };

    let run_slice = |slice: &[&ManifestRuleSpec]| {
        let mut out = Vec::new();
        for &rule in slice {
            if effective_msrv < rule.since {
                continue;
            }
            if let Some(req_ed) = rule.edition
                && target.effective_edition.is_none_or(|ed| ed < req_ed)
            {
                continue;
            }
            let mut ctx = EmitCtx {
                raw_manifest,
                bom: &bom,
                line_index: &line_index,
                msrv_reliable,
                rule,
                out: &mut out,
            };
            match rule.detector {
                ManifestDetector::RedundantResolverV2 => {
                    detect_redundant_edition_resolver(
                        &mut ctx,
                        &doc,
                        target,
                        RustEdition::Edition2021,
                        "2",
                    );
                }
                ManifestDetector::RedundantResolverV3 => {
                    detect_redundant_edition_resolver(
                        &mut ctx,
                        &doc,
                        target,
                        RustEdition::Edition2024,
                        "3",
                    );
                }
                ManifestDetector::WorkspaceDependencyInheritance => {
                    detect_workspace_dep_inheritance(&mut ctx, &doc, target, ws_ctx);
                }
                ManifestDetector::WorkspacePackageInheritance => {
                    detect_workspace_pkg_inheritance(&mut ctx, &doc, target, ws_ctx);
                }
                ManifestDetector::CrateLintsTable => {
                    detect_crate_lints_table(&mut ctx, &doc, target);
                }
                ManifestDetector::DeprecatedUnderscoreKeys => {
                    detect_deprecated_underscore_keys(&mut ctx, &doc);
                }
            }
        }
        out.sort_by_key(|f| (f.byte_range.start, f.byte_range.end, f.rule_id.clone()));
        out
    };

    let active_hits = run_slice(active_rules);
    let off_hits = run_slice(off_rules);
    (active_hits, off_hits, line_index)
}

fn detect_redundant_edition_resolver(
    ctx: &mut EmitCtx<'_>,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
    expected_edition: RustEdition,
    expected_resolver: &str,
) {
    // Never remove `resolver` in a virtual workspace (no `[package]` table) because Cargo falls
    // back to resolver v1, and only remove when `[package]`'s edition exactly equals the edition
    // whose default matches `expected_resolver`.
    if doc.get("package").and_then(Item::as_table_like).is_none()
        || target.effective_edition != Some(expected_edition)
    {
        return;
    }

    for (section_name, scope_chain) in [
        ("workspace", "workspace.resolver"),
        ("package", "package.resolver"),
    ] {
        let Some(tbl) = doc.get(section_name).and_then(Item::as_table) else {
            continue;
        };
        let Some((key, item)) = tbl.get_key_value("resolver") else {
            continue;
        };
        if item.as_str() != Some(expected_resolver) {
            continue;
        }
        let Some(disk_range) = full_line_entry_disk_range(
            ctx.raw_manifest,
            ctx.bom,
            key.span(),
            item.span(),
            Some(section_name),
        ) else {
            continue;
        };
        // Deleting a dotted `workspace.resolver = "..."` when it is the sole `workspace.*` key
        // would drop the `[workspace]` table altogether, causing a nested standalone crate to
        // attach to an enclosing workspace. Preserve an empty `[workspace]` table instead (and
        // skip if inserting `[workspace]` would change top-level table scoping for later dotted keys).
        let replacement = if section_name == "workspace"
            && tbl.len() == 1
            && (tbl.is_dotted() || tbl.is_implicit())
        {
            let orig = &ctx.raw_manifest[disk_range.clone()];
            let eol = if orig.ends_with("\r\n") {
                "\r\n"
            } else if orig.ends_with('\n') {
                "\n"
            } else {
                ""
            };
            let candidate = format!("[workspace]{eol}");
            let mut patched = String::with_capacity(
                ctx.raw_manifest.len() - (disk_range.end - disk_range.start) + candidate.len(),
            );
            patched.push_str(&ctx.raw_manifest[..disk_range.start]);
            patched.push_str(&candidate);
            patched.push_str(&ctx.raw_manifest[disk_range.end..]);
            let patched_bom = Utf8BomText::new(&patched);
            let preserves_top_level = Document::parse(patched_bom.body).is_ok_and(|pdoc| {
                pdoc.as_table().len() == doc.as_table().len()
                    && doc
                        .as_table()
                        .iter()
                        .all(|(k, _)| pdoc.as_table().contains_key(k))
                    && pdoc
                        .get("workspace")
                        .and_then(Item::as_table)
                        .is_some_and(Table::is_empty)
            });
            if !preserves_top_level {
                continue;
            }
            candidate
        } else {
            String::new()
        };
        ctx.push(
            disk_range,
            Some(replacement),
            scope_chain.to_string(),
            format!("resolver = \"{expected_resolver}\""),
        );
    }
}

fn detect_workspace_dep_inheritance(
    ctx: &mut EmitCtx<'_>,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
) {
    if !ws_ctx.has_workspace_table || target.is_workspace_root || !target.is_workspace_member {
        return;
    }
    for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(tbl) = doc.get(sec).and_then(Item::as_table) else {
            continue;
        };
        scan_dep_table_for_ws_inheritance(ctx, sec, tbl, target, ws_ctx);
    }
}

fn scan_dep_table_for_ws_inheritance(
    ctx: &mut EmitCtx<'_>,
    section: &str,
    tbl: &Table,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
) {
    for (dep_name, item) in tbl.iter() {
        let Some(ws_dep) = ws_ctx.workspace_dependencies.get(dep_name) else {
            continue;
        };
        if ws_dep.has_custom_source {
            continue;
        }
        let Some(ref ws_ver) = ws_dep.version else {
            continue;
        };

        // Case A: `serde = "1.0"` shorthand string matching `ws_ver` (only safe when `[workspace.dependencies]`
        // adds no extra `features`).
        if let Some(ver_str) = item.as_str() {
            if ver_str == ws_ver
                && ws_dep.default_features
                && ws_dep.package_rename.is_none()
                && ws_dep.features.is_empty()
                && let Some(val_span) = item.span()
            {
                let disk_range = ctx.bom.to_disk_range(val_span);
                ctx.push(
                    disk_range,
                    Some("{ workspace = true }".to_string()),
                    format!("{section}.{dep_name}"),
                    format!("{dep_name} = \"{ver_str}\""),
                );
            }
            continue;
        }

        // Case B: `serde = { version = "1.0", features = ["derive"] }` inline table.
        let Some(inline) = item.as_value().and_then(Value::as_inline_table) else {
            continue;
        };
        if inline.contains_key("workspace")
            || inline.contains_key("path")
            || inline.contains_key("git")
            || inline.contains_key("registry")
            || inline.contains_key("registry-index")
        {
            continue;
        }
        let Some(ver_str) = inline.get("version").and_then(Value::as_str) else {
            continue;
        };
        if ver_str != ws_ver {
            continue;
        }
        let mem_pkg = inline.get("package").and_then(Value::as_str);
        if mem_pkg != ws_dep.package_rename.as_deref() {
            continue;
        }
        // Verify `ws_dep.features ⊆ mem_features` so inheriting `.workspace = true` never silently
        // activates unwanted workspace features (such as `std` in a `no_std` member crate).
        let mut mem_features = BTreeSet::new();
        let mut features_well_formed = true;
        if let Some(feat_val) = inline.get("features") {
            if let Some(arr) = feat_val.as_array() {
                for el in arr.iter() {
                    if let Some(s) = el.as_str() {
                        mem_features.insert(s.to_string());
                    } else {
                        features_well_formed = false;
                    }
                }
            } else {
                features_well_formed = false;
            }
        }
        if !features_well_formed || !ws_dep.features.is_subset(&mem_features) {
            continue;
        }

        let mem_df = inline
            .get("default-features")
            .or_else(|| inline.get("default_features"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        // Overriding `default-features = true` when `[workspace.dependencies]` set `default-features = false`
        // requires Rust 1.85 / Edition 2024.
        if !ws_dep.default_features
            && mem_df
            && (target.effective_msrv < RustMinorVersion::new(1, 85)
                || target
                    .effective_edition
                    .is_none_or(|ed| ed < RustEdition::Edition2024))
        {
            continue;
        }
        // Overriding `default-features = false` when `[workspace.dependencies]` enabled `default-features`
        // was stabilized in Rust 1.99 for Edition 2024 packages.
        if ws_dep.default_features
            && !mem_df
            && (target.effective_msrv < RustMinorVersion::new(1, 99)
                || target
                    .effective_edition
                    .is_none_or(|ed| ed < RustEdition::Edition2024))
        {
            continue;
        }

        let Some(val_span) = item.span() else {
            continue;
        };
        let mut rebuilt = InlineTable::new();
        rebuilt.insert("workspace", Value::from(true));
        let mut emitted_default_features = false;
        for (k, v) in inline.iter() {
            if matches!(
                k,
                "version" | "package" | "default-features" | "default_features"
            ) {
                if matches!(k, "default-features" | "default_features")
                    && ws_dep.default_features != mem_df
                {
                    rebuilt.insert("default-features", Value::from(mem_df));
                    emitted_default_features = true;
                }
                continue;
            }
            if k == "features" && !ws_dep.features.is_empty() {
                let extra: Vec<&String> = mem_features.difference(&ws_dep.features).collect();
                if extra.is_empty() {
                    continue;
                }
                let mut arr = toml_edit::Array::new();
                for ef in extra {
                    arr.push(ef.as_str());
                }
                rebuilt.insert("features", Value::Array(arr));
                continue;
            }
            rebuilt.insert(k, v.clone());
        }
        if !emitted_default_features && ws_dep.default_features != mem_df {
            rebuilt.insert("default-features", Value::from(mem_df));
        }
        rebuilt.fmt();
        let disk_range = ctx.bom.to_disk_range(val_span);
        let original_has_comments = ctx
            .raw_manifest
            .get(disk_range.clone())
            .is_some_and(toml_slice_has_comment);
        if original_has_comments {
            ctx.push_downgraded_with_note(
                disk_range,
                Some(rebuilt.to_string()),
                format!("{section}.{dep_name}"),
                format!("{dep_name} = {{ version = \"{ver_str}\" }}"),
                "dependency specification contains inline comments that would be stripped; review diff before applying".to_string(),
            );
        } else {
            ctx.push(
                disk_range,
                Some(rebuilt.to_string()),
                format!("{section}.{dep_name}"),
                format!("{dep_name} = {{ version = \"{ver_str}\" }}"),
            );
        }
    }
}

/// Returns `true` if a raw TOML slice contains a `#` comment outside string literals.
fn toml_slice_has_comment(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    let mut i = 0;
    let mut in_basic = false;
    let mut in_literal = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_basic {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_basic = false;
            }
        } else if in_literal {
            if b == b'\'' {
                in_literal = false;
            }
        } else {
            match b {
                b'#' => return true,
                b'"' => in_basic = true,
                b'\'' => in_literal = true,
                _ => {}
            }
        }
        i += 1;
    }
    false
}

fn detect_workspace_pkg_inheritance(
    ctx: &mut EmitCtx<'_>,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
) {
    if !ws_ctx.has_workspace_table || target.is_workspace_root || !target.is_workspace_member {
        return;
    }
    let Some(pkg_tbl) = doc.get("package").and_then(Item::as_table) else {
        return;
    };
    const INHERITABLE_KEYS: &[&str] = &[
        "edition",
        "rust-version",
        "license",
        "license-file",
        "repository",
        "homepage",
        "documentation",
        "categories",
        "keywords",
        "readme",
    ];
    for &field in INHERITABLE_KEYS {
        let Some(ws_norm) = ws_ctx.workspace_package_values.get(field) else {
            continue;
        };
        let Some((key_mut, item)) = pkg_tbl.get_key_value(field) else {
            continue;
        };
        if item.is_table_like() {
            continue;
        }
        let Some(val) = item.as_value() else {
            continue;
        };
        // `license-file` and `readme` string values resolve relative to the declaring manifest in Cargo:
        // inheriting them via `.workspace = true` switches resolution to the workspace root!
        // Only allow inheritance when resolved lexical paths coincide.
        // Note: Cargo normalizes `[workspace.package] readme = false` to `None`, rejecting
        // `readme.workspace = true` with `` `workspace.package.readme` was not defined ``.
        if matches!(field, "license-file" | "readme") {
            let paths_match = if let Some(mem_path) = val.as_str() {
                ws_ctx
                    .workspace_package_path_values
                    .get(field)
                    .zip(target.member_rel_dir)
                    .is_some_and(|(ws_path, mem_dir)| {
                        normalize_lexical_rel_path(&mem_dir.join(mem_path))
                            .zip(normalize_lexical_rel_path(std::path::Path::new(ws_path)))
                            .is_some_and(|(a, b)| a == b)
                    })
            } else {
                false
            };
            if !paths_match {
                continue;
            }
        } else if normalize_toml_value(val) != *ws_norm {
            continue;
        }
        let (Some(k_span), Some(v_span)) = (key_mut.span(), item.span()) else {
            continue;
        };
        let disk_range = ctx.bom.to_disk_range(k_span.start..v_span.end);
        ctx.push(
            disk_range,
            Some(format!("{field}.workspace = true")),
            format!("package.{field}"),
            format!("{field} = {}", normalize_toml_value(val)),
        );
    }
}

fn normalize_lexical_rel_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::path::Component;
    let mut stack = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let mut out = std::path::PathBuf::new();
    for seg in stack {
        out.push(seg);
    }
    Some(out)
}

fn detect_crate_lints_table(
    ctx: &mut EmitCtx<'_>,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
) {
    // Skip when `[lints]` already exists (especially `[lints] workspace = true`) so we never
    // suggest adding conflicting local `[lints.*]` tables.
    if target.unconditional_crate_root_lints.is_empty() || doc.get("lints").is_some() {
        return;
    }
    let Some(pkg_tbl) = doc.get("package").and_then(Item::as_table) else {
        return;
    };
    let Some((name_k, name_v)) = pkg_tbl.get_key_value("name") else {
        return;
    };
    let (Some(ks), Some(vs)) = (name_k.span(), name_v.span()) else {
        return;
    };
    let disk_range = ctx.bom.to_disk_range(ks.start..vs.end);
    // Diagnostic-only (`suggested_replacement = None`) because migration spans both `src/lib.rs` and `Cargo.toml`.
    // Keep `structural_sketch` unchanged for fingerprint stability, while surfacing the detected lint
    // attributes and crate-root file path(s) in a per-site note.
    let mut sorted_lints: Vec<&str> = target
        .unconditional_crate_root_lints
        .iter()
        .map(String::as_str)
        .collect();
    sorted_lints.sort_unstable();
    sorted_lints.dedup();
    let preview: Vec<&str> = sorted_lints.iter().take(4).copied().collect();
    let extra_count = sorted_lints.len().saturating_sub(preview.len());
    let lint_list = if extra_count > 0 {
        format!("`{}` (+{extra_count} more)", preview.join("`, `"))
    } else {
        format!("`{}`", preview.join("`, `"))
    };
    let mut sorted_files: Vec<&str> = target
        .crate_root_lint_files
        .iter()
        .map(String::as_str)
        .collect();
    sorted_files.sort_unstable();
    sorted_files.dedup();
    let provenance_note = if sorted_files.is_empty() {
        format!("found crate-root lints: {lint_list}")
    } else {
        format!(
            "found crate-root lints in `{}`: {lint_list}",
            sorted_files.join("`, `")
        )
    };
    ctx.push_with_note(
        disk_range,
        None,
        "package.lints".to_string(),
        target.unconditional_crate_root_lints.join(";"),
        Some(provenance_note),
    );
}

fn detect_deprecated_underscore_keys(ctx: &mut EmitCtx<'_>, doc: &Document<&str>) {
    const DEP_SECTIONS: &[&str] = &[
        "dependencies",
        "dev-dependencies",
        "dev_dependencies",
        "build-dependencies",
        "build_dependencies",
    ];

    // 1. Top-level `[project]` -> `[package]`, `[dev_dependencies]` -> `[dev-dependencies]`,
    //    `[build_dependencies]` -> `[build-dependencies]`.
    for (legacy, modern) in [
        ("project", "package"),
        ("dev_dependencies", "dev-dependencies"),
        ("build_dependencies", "build-dependencies"),
    ] {
        ctx.emit_section_key_rename(doc.as_table(), legacy, modern, legacy.to_string());
    }

    // 2. `[target.'cfg(...)'.dev_dependencies]` / `build_dependencies` + `default_features` inside target deps.
    if let Some(target_tbl) = doc.get("target").and_then(Item::as_table) {
        for (cfg_key, cfg_item) in target_tbl.iter() {
            if let Some(cfg_sub) = cfg_item.as_table_like() {
                for (legacy, modern) in [
                    ("dev_dependencies", "dev-dependencies"),
                    ("build_dependencies", "build-dependencies"),
                ] {
                    ctx.emit_section_key_rename(
                        cfg_sub,
                        legacy,
                        modern,
                        format!("target.{cfg_key}.{legacy}"),
                    );
                }
                for dep_sec in DEP_SECTIONS {
                    if let Some(dep_tbl) = cfg_sub.get(dep_sec).and_then(Item::as_table_like) {
                        ctx.scan_deps_for_key_rename(
                            dep_tbl,
                            &format!("target.{cfg_key}.{dep_sec}"),
                            "default_features",
                            "default-features",
                        );
                    }
                }
            }
        }
    }

    // 3. `default_features` -> `default-features` in top-level & `[workspace.dependencies]`.
    for dep_sec in DEP_SECTIONS {
        if let Some(dep_tbl) = doc.get(dep_sec).and_then(Item::as_table_like) {
            ctx.scan_deps_for_key_rename(dep_tbl, dep_sec, "default_features", "default-features");
        }
    }
    if let Some(ws_deps) = doc
        .get("workspace")
        .and_then(Item::as_table_like)
        .and_then(|w| w.get("dependencies"))
        .and_then(Item::as_table_like)
    {
        ctx.scan_deps_for_key_rename(
            ws_deps,
            "workspace.dependencies",
            "default_features",
            "default-features",
        );
    }

    // 4. `[lib]` `crate_type` -> `crate-type` and `proc_macro` -> `proc-macro`.
    if let Some(lib_tbl) = doc.get("lib").and_then(Item::as_table_like) {
        for (legacy, modern) in [("crate_type", "crate-type"), ("proc_macro", "proc-macro")] {
            ctx.emit_key_rename(lib_tbl, legacy, modern, format!("lib.{legacy}"));
        }
    }

    // 5. `[[bin]]`, `[[example]]`, `[[test]]`, `[[bench]]` `crate_type` -> `crate-type`.
    for arr_name in ["bin", "example", "test", "bench"] {
        if let Some(aot) = doc.get(arr_name).and_then(Item::as_array_of_tables) {
            for (idx, tbl) in aot.iter().enumerate() {
                ctx.emit_key_rename(
                    tbl,
                    "crate_type",
                    "crate-type",
                    format!("{arr_name}[{idx}].crate_type"),
                );
            }
        }
    }
}

/// Returns `true` when renaming only the primary table key span would split a TOML section across
/// multiple headers or dotted keys (e.g. `[dev_dependencies]` + `[dev_dependencies.bar]`, or
/// implicit/dotted `dev_dependencies.bar = ...`), causing Cargo to ignore the un-renamed entries.
fn table_has_split_headers(item: &Item) -> bool {
    fn contains_nested_table_or_aot(tbl: &Table) -> bool {
        tbl.iter().any(|(_, child)| match child {
            Item::Table(sub) => !sub.is_dotted() || contains_nested_table_or_aot(sub),
            Item::ArrayOfTables(_) => true,
            _ => false,
        })
    }
    match item {
        Item::Table(tbl) => {
            tbl.is_implicit() || tbl.is_dotted() || contains_nested_table_or_aot(tbl)
        }
        _ => false,
    }
}

fn first_descendant_table_span(item: &Item) -> Option<Range<usize>> {
    if let Some(sp) = item.span() {
        return Some(sp);
    }
    if let Item::Table(tbl) = item {
        for (k, v) in tbl.iter() {
            if let Some(sp) = tbl
                .key(k)
                .and_then(|key| key.span())
                .or_else(|| first_descendant_table_span(v))
            {
                return Some(sp);
            }
        }
    }
    None
}

fn full_line_entry_disk_range(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    key_span: Option<Range<usize>>,
    val_span: Option<Range<usize>>,
    dotted_section_prefix: Option<&str>,
) -> Option<Range<usize>> {
    let ks = key_span?;
    let vs = val_span?;
    let mut disk = bom.to_disk_range(ks.start..vs.end);
    let bytes = raw_manifest.as_bytes();

    // Find start of the physical line containing `disk.start`.
    let mut line_start = disk.start;
    while line_start > 0 && bytes[line_start - 1] != b'\n' {
        line_start -= 1;
    }

    let before_key = raw_manifest[line_start..disk.start].trim();
    if !before_key.is_empty() {
        // Handle dotted top-level keys such as `workspace.resolver = "2"` or `package.resolver = "2"`:
        // include `<section>.` in the deleted span instead of leaving a broken `workspace.` line.
        let matches_dotted = dotted_section_prefix.is_some_and(|sec| {
            before_key
                .strip_suffix('.')
                .is_some_and(|head| head.trim() == sec)
        });
        if matches_dotted {
            disk.start = line_start;
        } else {
            // Do not emit a corrupt partial deletion inside inline tables or compound lines.
            return None;
        }
    }

    // Include trailing newline if the remainder of the line is pure whitespace (clean line deletion).
    let mut line_end = disk.end;
    while line_end < bytes.len() && matches!(bytes[line_end], b' ' | b'\t') {
        line_end += 1;
    }
    if line_end < bytes.len() && bytes[line_end] == b'\r' {
        line_end += 1;
    }
    if line_end < bytes.len() && bytes[line_end] == b'\n' {
        line_end += 1;
        disk = line_start..line_end;
    } else if line_end == bytes.len() {
        disk = line_start..line_end;
    }
    Some(disk)
}

pub(crate) fn normalize_toml_value(val: &Value) -> String {
    let mut cloned = val.clone();
    cloned.decor_mut().clear();
    cloned.to_string().trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver_rule() -> ManifestRuleSpec {
        ManifestRuleSpec {
            id: "cargo-redundant-resolver-v2".to_string(),
            aliases: vec![],
            since: RustMinorVersion::new(1, 64),
            edition: Some(RustEdition::Edition2021),
            confidence: Confidence::Exact,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            earned: None,
            behavior: BehaviorSpec::Keyword("none".to_string()),
            semver: SemverImpact::None,
            detector: ManifestDetector::RedundantResolverV2,
            summary: "`resolver = \"2\"` is the default in Edition 2021 packages.".to_string(),
            explanation: None,
            keep_when: None,
            check_message: None,
            verified_by: Some(VerifiedBy::Build),
            requires: vec![],
        }
    }

    #[test]
    fn never_flags_virtual_workspace_resolver_v2_or_edition_2024() {
        let virtual_ws = r#"[workspace]
members = ["crates/a"]
resolver = "2"
"#;
        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: true,
            min_workspace_msrv: RustMinorVersion::new(1, 85),
            all_msrv_reliable: true,
            workspace_package_values: BTreeMap::new(),
            workspace_package_path_values: BTreeMap::new(),
            workspace_dependencies: BTreeMap::new(),
        };
        let target_virtual = TargetManifestInput {
            is_workspace_root: true,
            is_workspace_member: true,
            member_rel_dir: None,
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2021),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };
        let rule = resolver_rule();
        let hits = scan_manifest_toml(virtual_ws, &target_virtual, &ws_ctx, &[&rule]);
        assert!(
            hits.is_empty(),
            "virtual workspace must keep resolver = \"2\""
        );

        let pkg_2021 = r#"[package]
name = "demo"
version = "0.1.0"
edition = "2021"
resolver = "2"
"#;
        let target_2021 = TargetManifestInput {
            is_workspace_root: true,
            is_workspace_member: true,
            member_rel_dir: None,
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2021),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };
        let hits_2021 = scan_manifest_toml(pkg_2021, &target_2021, &ws_ctx, &[&rule]);
        assert_eq!(hits_2021.len(), 1);

        // Edition 2024 must not remove `resolver = "2"` (it would switch to resolver v3).
        let mut target_2024 = target_2021.clone();
        target_2024.effective_edition = Some(RustEdition::Edition2024);
        let hits_2024 = scan_manifest_toml(pkg_2021, &target_2024, &ws_ctx, &[&rule]);
        assert!(hits_2024.is_empty());
    }

    #[test]
    fn supports_199_default_features_false_override_member_guard_and_underscore_keys() {
        let mut ws_deps = BTreeMap::new();
        ws_deps.insert(
            "serde".to_string(),
            WorkspaceDepEntry {
                version: Some("1.0".to_string()),
                package_rename: None,
                default_features: true,
                features: BTreeSet::new(),
                has_custom_source: false,
            },
        );
        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: true,
            min_workspace_msrv: RustMinorVersion::new(1, 99),
            all_msrv_reliable: true,
            workspace_package_values: BTreeMap::new(),
            workspace_package_path_values: BTreeMap::new(),
            workspace_dependencies: ws_deps,
        };
        let dep_rule = ManifestRuleSpec {
            id: "cargo-ws-dep".to_string(),
            aliases: vec![],
            since: RustMinorVersion::new(1, 64),
            edition: None,
            confidence: Confidence::Exact,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            earned: Some(Applicability::MachineApplicable),
            behavior: BehaviorSpec::Keyword("none".to_string()),
            semver: SemverImpact::None,
            detector: ManifestDetector::WorkspaceDependencyInheritance,
            summary: "Inherit from workspace.dependencies.".to_string(),
            explanation: None,
            keep_when: None,
            check_message: None,
            verified_by: Some(VerifiedBy::Build),
            requires: vec![],
        };
        let underscore_rule = ManifestRuleSpec {
            id: "cargo-table-key-names".to_string(),
            aliases: vec![],
            since: RustMinorVersion::new(1, 85),
            edition: Some(RustEdition::Edition2024),
            confidence: Confidence::Exact,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            earned: Some(Applicability::MachineApplicable),
            behavior: BehaviorSpec::Keyword("none".to_string()),
            semver: SemverImpact::None,
            detector: ManifestDetector::DeprecatedUnderscoreKeys,
            summary: "Replace deprecated underscore Cargo keys.".to_string(),
            explanation: None,
            keep_when: None,
            check_message: None,
            verified_by: Some(VerifiedBy::Build),
            requires: vec![],
        };

        let member_toml = r#"[project]
name = "sub"
version = "0.1.0"
edition = "2024"

[lib]
proc_macro = true

[dependencies]
serde = { version = "1.0", default_features = false }
"#;
        // Standalone non-member (`is_workspace_member = false`) skips `cargo-ws-dep`.
        let non_member = TargetManifestInput {
            is_workspace_root: false,
            is_workspace_member: false,
            member_rel_dir: Some(std::path::Path::new("crates/sub")),
            effective_msrv: RustMinorVersion::new(1, 99),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2024),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };
        let non_mem_hits = scan_manifest_toml(
            member_toml,
            &non_member,
            &ws_ctx,
            &[&dep_rule, &underscore_rule],
        );
        assert!(non_mem_hits.iter().all(|h| h.rule_id != "cargo-ws-dep"));
        assert_eq!(non_mem_hits.len(), 3); // `[project]`, `proc_macro`, `default_features`

        // Workspace member at 1.98 cannot override workspace `default-features = true` with `false`.
        let mut mem_198 = non_member.clone();
        mem_198.is_workspace_member = true;
        mem_198.effective_msrv = RustMinorVersion::new(1, 98);
        let hits_198 = scan_manifest_toml(member_toml, &mem_198, &ws_ctx, &[&dep_rule]);
        assert!(hits_198.is_empty());

        // Workspace member at 1.99 + Edition 2024 can inherit `{ workspace = true, default-features = false }`.
        let mut mem_199 = mem_198;
        mem_199.effective_msrv = RustMinorVersion::new(1, 99);
        let hits_199 = scan_manifest_toml(member_toml, &mem_199, &ws_ctx, &[&dep_rule]);
        assert_eq!(hits_199.len(), 1);
        assert_eq!(
            hits_199[0].suggested_replacement.as_deref(),
            Some("{ workspace = true, default-features = false }")
        );

        // When `[workspace.dependencies.serde]` enables `features = ["std"]` that the member does
        // not enable, `.workspace = true` must not be suggested (Cargo feature unification is additive).
        let mut ws_ctx_with_std = ws_ctx;
        ws_ctx_with_std
            .workspace_dependencies
            .get_mut("serde")
            .unwrap()
            .features
            .insert("std".to_string());
        let hits_extra_ws_feat =
            scan_manifest_toml(member_toml, &mem_199, &ws_ctx_with_std, &[&dep_rule]);
        assert!(
            hits_extra_ws_feat.is_empty(),
            "must NOT suggest `.workspace = true` when workspace dependency enables extra `std` feature"
        );
    }

    #[test]
    fn workspace_pkg_inherit_skips_deprecated_authors_and_lints_table_shows_provenance() {
        let mf =
            ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
                .expect("embedded manifest rules");
        let pkg_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-workspace-pkg-inherit")
            .expect("cargo-workspace-pkg-inherit");
        let lints_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-lints-table")
            .expect("cargo-lints-table");

        let mut ws_pkg_vals = BTreeMap::new();
        ws_pkg_vals.insert(
            "authors".to_string(),
            "[\"Example <dev@example.com>\"]".to_string(),
        );
        ws_pkg_vals.insert("license".to_string(), "\"MIT\"".to_string());
        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: true,
            min_workspace_msrv: RustMinorVersion::new(1, 85),
            all_msrv_reliable: true,
            workspace_package_values: ws_pkg_vals,
            workspace_package_path_values: BTreeMap::new(),
            workspace_dependencies: BTreeMap::new(),
        };
        let member_toml = r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"
authors = ["Example <dev@example.com>"]
license = "MIT"
"#;
        let lints = vec!["#![deny(missing_docs)]".to_string()];
        let lint_files = vec!["src/lib.rs".to_string()];
        let target = TargetManifestInput {
            is_workspace_root: false,
            is_workspace_member: true,
            member_rel_dir: Some(std::path::Path::new("crates/member-a")),
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2024),
            unconditional_crate_root_lints: &lints,
            crate_root_lint_files: &lint_files,
        };
        let hits = scan_manifest_toml(member_toml, &target, &ws_ctx, &[pkg_rule, lints_rule]);
        let pkg_hits: Vec<_> = hits
            .iter()
            .filter(|h| h.rule_id == "cargo-workspace-pkg-inherit")
            .collect();
        assert_eq!(pkg_hits.len(), 1, "deprecated `authors` must be skipped");
        assert_eq!(
            pkg_hits[0].suggested_replacement.as_deref(),
            Some("license.workspace = true")
        );

        let lint_hits: Vec<_> = hits
            .iter()
            .filter(|h| h.rule_id == "cargo-lints-table")
            .collect();
        assert_eq!(lint_hits.len(), 1);
        let note = lint_hits[0]
            .check_condition
            .as_deref()
            .expect("lints provenance note");
        assert!(
            note.contains("src/lib.rs") && note.contains("#![deny(missing_docs)]"),
            "expected crate-root file & lint attribute in note, got: {note}"
        );
    }

    #[test]
    fn workspace_dep_inherit_skips_custom_source_and_pkg_inherit_checks_resolved_paths() {
        let mf =
            ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
                .expect("embedded manifest rules");
        let dep_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-workspace-dep-inherit")
            .expect("cargo-workspace-dep-inherit");
        let pkg_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-workspace-pkg-inherit")
            .expect("cargo-workspace-pkg-inherit");

        let mut ws_deps = BTreeMap::new();
        ws_deps.insert(
            "local-helper".to_string(),
            WorkspaceDepEntry {
                version: Some("1.0".to_string()),
                package_rename: None,
                default_features: true,
                features: BTreeSet::new(),
                has_custom_source: true,
            },
        );
        let mut ws_pkg_vals = BTreeMap::new();
        ws_pkg_vals.insert("license-file".to_string(), "\"LICENSE\"".to_string());
        ws_pkg_vals.insert("readme".to_string(), "\"README.md\"".to_string());
        let mut ws_pkg_paths = BTreeMap::new();
        ws_pkg_paths.insert("license-file".to_string(), "LICENSE".to_string());
        ws_pkg_paths.insert("readme".to_string(), "README.md".to_string());

        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: true,
            min_workspace_msrv: RustMinorVersion::new(1, 85),
            all_msrv_reliable: true,
            workspace_package_values: ws_pkg_vals,
            workspace_package_path_values: ws_pkg_paths,
            workspace_dependencies: ws_deps,
        };
        let target = TargetManifestInput {
            is_workspace_root: false,
            is_workspace_member: true,
            member_rel_dir: Some(std::path::Path::new("crates/member-a")),
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2024),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };

        // Member-local `LICENSE` and `README.md` resolve to `crates/member-a/LICENSE`, NOT root `LICENSE`,
        // and `local-helper` in `[workspace.dependencies]` has a custom `path`/`git`/`registry` source.
        let distinct_paths_toml = r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"
license-file = "LICENSE"
readme = "README.md"

[dependencies]
local-helper = "1.0"
"#;
        let hits = scan_manifest_toml(distinct_paths_toml, &target, &ws_ctx, &[dep_rule, pkg_rule]);
        assert!(
            hits.is_empty(),
            "must reject custom-source workspace dep and distinct member-relative license-file/readme, got: {hits:#?}"
        );

        // Member path explicitly pointing back to workspace root `../../LICENSE` DOES resolve to `LICENSE`.
        let same_root_path_toml = r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"
license-file = "../../LICENSE"
"#;
        let same_hits = scan_manifest_toml(same_root_path_toml, &target, &ws_ctx, &[pkg_rule]);
        assert_eq!(same_hits.len(), 1);
        assert_eq!(
            same_hits[0].suggested_replacement.as_deref(),
            Some("license-file.workspace = true")
        );
    }

    #[test]
    fn workspace_dep_inherit_preserves_implicit_default_features_and_rejects_escaped_readme_none_eq_none()
     {
        let mf =
            ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
                .expect("embedded manifest rules");
        let dep_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-workspace-dep-inherit")
            .expect("cargo-workspace-dep-inherit");
        let pkg_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-workspace-pkg-inherit")
            .expect("cargo-workspace-pkg-inherit");

        let mut ws_deps = BTreeMap::new();
        ws_deps.insert(
            "serde".to_string(),
            WorkspaceDepEntry {
                version: Some("1.0".to_string()),
                package_rename: None,
                default_features: false,
                features: BTreeSet::new(),
                has_custom_source: false,
            },
        );
        let mut ws_pkg_vals = BTreeMap::new();
        ws_pkg_vals.insert("readme".to_string(), "\"../ROOT.md\"".to_string());
        let mut ws_pkg_paths = BTreeMap::new();
        ws_pkg_paths.insert("readme".to_string(), "../ROOT.md".to_string());

        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: true,
            min_workspace_msrv: RustMinorVersion::new(1, 85),
            all_msrv_reliable: true,
            workspace_package_values: ws_pkg_vals,
            workspace_package_path_values: ws_pkg_paths,
            workspace_dependencies: ws_deps,
        };
        let target = TargetManifestInput {
            is_workspace_root: false,
            is_workspace_member: true,
            member_rel_dir: Some(std::path::Path::new("crates/a")),
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2024),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };

        // 1. Member inline table omits `default-features` (implicitly `true`) while workspace sets
        //    `default-features = false` -> replacement MUST emit `default-features = true`.
        // 2. Both `../../../MEMBER.md` and `../ROOT.md` escape above workspace root (`None`);
        //    `None == None` must NOT match!
        let member_toml = r#"[package]
name = "a"
version = "0.1.0"
edition = "2024"
readme = "../../../MEMBER.md"

[dependencies]
serde = { version = "1.0", features = ["derive"] }
"#;
        let hits = scan_manifest_toml(member_toml, &target, &ws_ctx, &[dep_rule, pkg_rule]);
        assert_eq!(
            hits.len(),
            1,
            "escaped `readme` must not match, and `serde` must emit override: {hits:#?}"
        );
        assert_eq!(hits[0].rule_id, "cargo-workspace-dep-inherit");
        let repl = hits[0]
            .suggested_replacement
            .as_deref()
            .expect("replacement");
        assert!(
            repl.contains("workspace = true")
                && repl.contains("default-features = true")
                && repl.contains("features = [\"derive\"]"),
            "replacement must preserve implicit `default-features = true`, got: {repl}"
        );
    }

    #[test]
    fn dotted_resolver_deletes_full_line_and_split_underscore_sections_stay_diagnostic_only() {
        let mf =
            ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
                .expect("embedded manifest rules");
        let res_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-redundant-resolver-v2")
            .unwrap();
        let und_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-deprecated-underscore-keys")
            .unwrap();
        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: false,
            min_workspace_msrv: RustMinorVersion::new(1, 98),
            all_msrv_reliable: true,
            workspace_package_values: BTreeMap::new(),
            workspace_package_path_values: BTreeMap::new(),
            workspace_dependencies: BTreeMap::new(),
        };
        let target = TargetManifestInput {
            is_workspace_root: true,
            is_workspace_member: true,
            member_rel_dir: None,
            effective_msrv: RustMinorVersion::new(1, 98),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2021),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };

        // 1. `workspace.resolver = "2"` preserves an empty `[workspace]` table when it was the sole
        //    workspace declaration (keeping nested standalone crate isolation intact), while
        //    `package.resolver = "2"` deletes the full dotted line.
        for (dotted_toml, expect_workspace_table) in [
            (
                "workspace.resolver = \"2\"\n\n[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                true,
            ),
            (
                "package.name = \"demo\"\npackage.version = \"0.1.0\"\npackage.edition = \"2021\"\npackage.resolver = \"2\"\n",
                false,
            ),
        ] {
            let hits = scan_manifest_toml(dotted_toml, &target, &ws_ctx, &[res_rule]);
            assert_eq!(hits.len(), 1, "expected 1 resolver hit for:\n{dotted_toml}");
            assert_eq!(
                hits[0].applicability,
                Some(Applicability::MachineApplicable)
            );
            let mut patched = dotted_toml.to_string();
            patched.replace_range(
                hits[0].byte_range.clone(),
                hits[0].suggested_replacement.as_deref().unwrap(),
            );
            let parsed = Document::parse(patched.as_str())
                .expect("patched dotted resolver manifest must be valid TOML");
            assert!(
                !patched.contains("resolver"),
                "patched manifest must drop dotted resolver entry:\n{patched}"
            );
            if expect_workspace_table {
                assert!(
                    parsed.get("workspace").and_then(Item::as_table).is_some(),
                    "patched manifest must preserve `[workspace]` boundary:\n{patched}"
                );
            }
        }

        // 2. `[dev_dependencies]` + `[dev_dependencies.bar]` must NOT emit a partial single-span
        //    rename that causes Cargo to silently drop `bar`.
        let split_toml = r#"[package]
name = "split"
version = "0.1.0"
edition = "2021"

[dev_dependencies]
foo = "1"

[dev_dependencies.bar]
version = "1"
"#;
        let split_hits = scan_manifest_toml(split_toml, &target, &ws_ctx, &[und_rule]);
        assert_eq!(split_hits.len(), 1, "hits: {split_hits:#?}");
        assert!(
            split_hits[0].suggested_replacement.is_none() && split_hits[0].applicability.is_none(),
            "split `[dev_dependencies]` + `[dev_dependencies.bar]` must stay diagnostic-only: {:?}",
            split_hits[0]
        );
    }

    #[test]
    fn v035_manifest_audit_registry_index_readme_false_and_dotted_workspace_scope() {
        let mf =
            ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
                .expect("embedded manifest rules");
        let dep_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-workspace-dep-inherit")
            .unwrap();
        let pkg_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-workspace-pkg-inherit")
            .unwrap();
        let res_rule = mf
            .rules
            .iter()
            .find(|r| r.id == "cargo-redundant-resolver-v2")
            .unwrap();

        // 1. B3: `registry-index` on `[workspace.dependencies]` or member inline dep must NOT inherit.
        let root_doc = "[workspace.dependencies]\nfoo = { version = \"1.0\", registry-index = \"https://example.invalid/index\" }\nbar = \"1.0\"\n"
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        let ws_deps = crate::workspace::parse_ws_deps_for_test(
            root_doc
                .get("workspace")
                .and_then(Item::as_table_like)
                .and_then(|w| w.get("dependencies"))
                .and_then(Item::as_table_like),
        );
        assert!(
            ws_deps["foo"].has_custom_source,
            "registry-index in workspace.dependencies must set has_custom_source"
        );
        let mut ws_pkg_vals = BTreeMap::new();
        ws_pkg_vals.insert("readme".to_string(), "false".to_string());
        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: true,
            min_workspace_msrv: RustMinorVersion::new(1, 85),
            all_msrv_reliable: true,
            workspace_package_values: ws_pkg_vals,
            workspace_package_path_values: BTreeMap::new(),
            workspace_dependencies: ws_deps,
        };
        let member_target = TargetManifestInput {
            is_workspace_root: false,
            is_workspace_member: true,
            member_rel_dir: Some(std::path::Path::new("crates/a")),
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2024),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };
        // 2. B5: `readme = false` must NOT suggest `readme.workspace = true`.
        let member_toml = r#"[package]
name = "a"
version = "0.1.0"
edition = "2024"
readme = false

[dependencies]
foo = "1.0"
bar = { version = "1.0", registry-index = "https://example.invalid/index" }
"#;
        let hits = scan_manifest_toml(member_toml, &member_target, &ws_ctx, &[dep_rule, pkg_rule]);
        assert!(
            hits.is_empty(),
            "registry-index deps and readme = false must not emit inheritance fixes: {hits:#?}"
        );

        // 3. B6: `workspace.resolver = "2"` followed by top-level dotted `package.*` keys must be skipped
        //    so inserting `[workspace]` cannot swallow `package.*` into `[workspace.package]`.
        let dotted_pkg_after_ws = "workspace.resolver = \"2\"\npackage.name = \"demo\"\npackage.version = \"0.1.0\"\npackage.edition = \"2021\"\n";
        let root_target = TargetManifestInput {
            is_workspace_root: true,
            is_workspace_member: true,
            member_rel_dir: None,
            effective_msrv: RustMinorVersion::new(1, 98),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2021),
            unconditional_crate_root_lints: &[],
            crate_root_lint_files: &[],
        };
        let ws_hits = scan_manifest_toml(dotted_pkg_after_ws, &root_target, &ws_ctx, &[res_rule]);
        assert!(
            ws_hits.is_empty(),
            "must skip rewriting sole dotted workspace.resolver when top-level dotted keys follow: {ws_hits:#?}"
        );
    }
}
