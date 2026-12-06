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

fn table_has_custom_dep_source(tbl: &dyn TableLike) -> bool {
    tbl.contains_key("path")
        || tbl.contains_key("git")
        || tbl.contains_key("registry")
        || tbl.contains_key("registry-index")
}

fn dep_default_features(tbl: &dyn TableLike) -> bool {
    tbl.get("default-features")
        .or_else(|| tbl.get("default_features"))
        .and_then(Item::as_bool)
        .unwrap_or(true)
}

pub(crate) fn parse_workspace_dependencies_table(
    ws_deps: Option<&dyn TableLike>,
) -> BTreeMap<String, WorkspaceDepEntry> {
    let mut out = BTreeMap::new();
    let Some(tbl) = ws_deps else {
        return out;
    };
    for (dep_key, item) in tbl.iter() {
        if let Some(ver) = item.as_str() {
            out.insert(
                dep_key.to_string(),
                WorkspaceDepEntry {
                    version: Some(ver.to_string()),
                    package_rename: None,
                    default_features: true,
                    features: BTreeSet::new(),
                    has_custom_source: false,
                },
            );
        } else if let Some(tl) = item.as_table_like() {
            let version = tl.get("version").and_then(Item::as_str).map(str::to_string);
            let package_rename = tl.get("package").and_then(Item::as_str).map(str::to_string);
            let default_features = dep_default_features(tl);
            let features = tl
                .get("features")
                .and_then(Item::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let has_custom_source = table_has_custom_dep_source(tl);
            out.insert(
                dep_key.to_string(),
                WorkspaceDepEntry {
                    version,
                    package_rename,
                    default_features,
                    features,
                    has_custom_source,
                },
            );
        }
    }
    out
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

enum SuggestedEdit {
    None,
    Validate(String),
    AlreadyValidated(String),
}

enum EmitNote {
    None,
    Note(String),
    DowngradeWithNote(String),
}

fn validate_patched_toml<F>(
    raw_manifest: &str,
    disk_range: &Range<usize>,
    replacement: &str,
    check: F,
) -> bool
where
    F: FnOnce(&Document<&str>) -> bool,
{
    let mut patched = String::with_capacity(
        raw_manifest.len() - (disk_range.end - disk_range.start) + replacement.len(),
    );
    patched.push_str(&raw_manifest[..disk_range.start]);
    patched.push_str(replacement);
    patched.push_str(&raw_manifest[disk_range.end..]);
    let patched_bom = Utf8BomText::new(&patched);
    Document::parse(patched_bom.body).is_ok_and(|pdoc| check(&pdoc))
}

impl EmitCtx<'_> {
    fn emit(
        &mut self,
        disk_range: Range<usize>,
        edit: SuggestedEdit,
        scope_chain: String,
        structural_sketch: String,
        note: EmitNote,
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
        let suggested_replacement = match edit {
            SuggestedEdit::None => None,
            SuggestedEdit::AlreadyValidated(repl) => Some(repl),
            SuggestedEdit::Validate(repl) => {
                validate_patched_toml(self.raw_manifest, &disk_range, &repl, |_| true)
                    .then_some(repl)
            }
        };
        let (extra_note, force_maybe_incorrect) = match note {
            EmitNote::None => (None, false),
            EmitNote::Note(n) => (Some(n), false),
            EmitNote::DowngradeWithNote(n) => (Some(n), true),
        };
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
            if let Some(k_span) = key.span().or_else(|| first_descendant_table_span(item)) {
                let disk_range = self.bom.to_disk_range(k_span);
                self.emit(
                    disk_range,
                    SuggestedEdit::None,
                    scope_chain,
                    format!("{legacy} -> {modern} (split headers)"),
                    EmitNote::Note(format!(
                        "`[{legacy}]` also has subtables or dotted headers (e.g. `[{legacy}.<name>]`); rename all matching headers together so Cargo does not ignore remaining underscore entries"
                    )),
                );
            }
            return;
        }
        self.emit_key_rename(tbl, legacy, modern, scope_chain);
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
        self.emit(
            disk_range,
            SuggestedEdit::Validate(modern.to_string()),
            scope_chain,
            format!("{legacy} -> {modern}"),
            EmitNote::None,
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
        let edit = if section_name == "workspace"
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
            let preserves_top_level =
                validate_patched_toml(ctx.raw_manifest, &disk_range, &candidate, |pdoc| {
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
            SuggestedEdit::AlreadyValidated(candidate)
        } else {
            SuggestedEdit::Validate(String::new())
        };
        ctx.emit(
            disk_range,
            edit,
            scope_chain.to_string(),
            format!("resolver = \"{expected_resolver}\""),
            EmitNote::None,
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
                ctx.emit(
                    disk_range,
                    SuggestedEdit::Validate("{ workspace = true }".to_string()),
                    format!("{section}.{dep_name}"),
                    format!("{dep_name} = \"{ver_str}\""),
                    EmitNote::None,
                );
            }
            continue;
        }

        // Case B: `serde = { version = "1.0", features = ["derive"] }` inline table.
        let Some(inline) = item.as_value().and_then(Value::as_inline_table) else {
            continue;
        };
        if inline.contains_key("workspace") || table_has_custom_dep_source(inline) {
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

        let mem_df = dep_default_features(inline);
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
        let note = if original_has_comments {
            EmitNote::DowngradeWithNote(
                "dependency specification contains inline comments that would be stripped; review diff before applying".to_string(),
            )
        } else {
            EmitNote::None
        };
        ctx.emit(
            disk_range,
            SuggestedEdit::Validate(rebuilt.to_string()),
            format!("{section}.{dep_name}"),
            format!("{dep_name} = {{ version = \"{ver_str}\" }}"),
            note,
        );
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
        ctx.emit(
            disk_range,
            SuggestedEdit::Validate(format!("{field}.workspace = true")),
            format!("package.{field}"),
            format!("{field} = {}", normalize_toml_value(val)),
            EmitNote::None,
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
    ctx.emit(
        disk_range,
        SuggestedEdit::None,
        "package.lints".to_string(),
        target.unconditional_crate_root_lints.join(";"),
        EmitNote::Note(provenance_note),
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
mod tests;
