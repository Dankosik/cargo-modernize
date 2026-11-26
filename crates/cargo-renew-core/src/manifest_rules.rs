//! Structural `Cargo.toml` modernization rules (`catalog/manifest-rules.toml`) evaluated over
//! lossless `toml_edit::Document` spans + `WorkspaceManifestContext`
//! (`design.md §4.2`, `§4.6`, `T03`, `Р2-4`, `Р3-3`, `Р3-5`).

use crate::inventory::RustMinorVersion;
use crate::rule::{
    Applicability, BehaviorSpec, Confidence, RuleDefault, RuleStatus, SemverImpact, VerifiedBy,
};
use crate::syntax_adapter::{LineCol, LineIndex, RustEdition, Utf8BomText};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fs;
use std::ops::Range;
use std::path::Path;
use toml_edit::{Document, InlineTable, Item, Key, Table, TableLike, Value};

/// Built-in structural `Cargo.toml` detectors (`04-workspaces-nostd-manifests-semver.md §3`, `Р3-5`).
///
/// Supports both string shorthand (`detector = "redundant_resolver_v2"`) and parameterized table
/// form (`detector = { kind = "redundant_edition_default_resolver", edition = "2024", resolver = "3" }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestDetector {
    /// Removes redundant `resolver = "2"` ONLY when `[package]` exists and `edition == 2021`
    /// (NEVER in virtual workspaces without `[package]`, where Cargo falls back to `resolver = "1"`,
    /// and NEVER on `edition == 2024`, where Cargo defaults to `resolver = "3"`!).
    RedundantResolverV2,
    /// Removes `resolver = "<resolver>"` ONLY when `[package]` exists and `effective_edition == edition`
    /// (e.g. `resolver = "3"` in Edition 2024 `[package]`, `edition-2024::cargo-resolver`).
    RedundantEditionDefaultResolver {
        edition: RustEdition,
        resolver: String,
    },
    /// Suggests `<dep>.workspace = true` in a workspace member when `[workspace.dependencies.<dep>]`
    /// already declares the exact same version and compatible settings (`1.64+`, plus `1.99 + Edition 2024`
    /// `default-features = false` overrides).
    WorkspaceDependencyInheritance,
    /// Suggests `<field>.workspace = true` in a workspace member `[package]` when `[workspace.package]`
    /// already declares the exact same scalar/array value (`1.64+`).
    WorkspacePackageInheritance,
    /// Suggests migrating unconditional crate-root `#![warn/deny/forbid/allow(...)]` attributes
    /// to `[lints]` in `Cargo.toml` (`1.74+`), skipping `#![cfg_attr(...)]` and `[lints] workspace = true`.
    CrateLintsTable,
    /// Rewrites all 6 Cargo deprecated underscore/alias table & key names removed in Edition 2024
    /// (`[project]` -> `[package]`, `dev_dependencies`, `build_dependencies`, `default_features`,
    /// `crate_type`, `proc_macro`, `edition-2024::cargo-table-key-names`).
    DeprecatedUnderscoreKeys,
    /// Parameterized single-key rename (`legacy_key` -> `modern_key`) across manifest tables.
    RenamedManifestKey {
        legacy_key: String,
        modern_key: String,
    },
    /// Detects stabilized `cargo-features = ["<feature>"]` entries at the top of `Cargo.toml`.
    RedundantCargoFeature { feature: String },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SimpleManifestDetector {
    RedundantResolverV2,
    WorkspaceDependencyInheritance,
    WorkspacePackageInheritance,
    CrateLintsTable,
    DeprecatedUnderscoreKeys,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TaggedManifestDetector {
    RedundantResolverV2,
    RedundantEditionDefaultResolver {
        edition: RustEdition,
        resolver: String,
    },
    WorkspaceDependencyInheritance,
    WorkspacePackageInheritance,
    CrateLintsTable,
    DeprecatedUnderscoreKeys,
    RenamedManifestKey {
        #[serde(alias = "legacy")]
        legacy_key: String,
        #[serde(alias = "modern")]
        modern_key: String,
    },
    RedundantCargoFeature {
        feature: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum RawManifestDetector {
    Simple(SimpleManifestDetector),
    Tagged(TaggedManifestDetector),
}

impl Serialize for ManifestDetector {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::RedundantResolverV2 => {
                SimpleManifestDetector::RedundantResolverV2.serialize(serializer)
            }
            Self::WorkspaceDependencyInheritance => {
                SimpleManifestDetector::WorkspaceDependencyInheritance.serialize(serializer)
            }
            Self::WorkspacePackageInheritance => {
                SimpleManifestDetector::WorkspacePackageInheritance.serialize(serializer)
            }
            Self::CrateLintsTable => SimpleManifestDetector::CrateLintsTable.serialize(serializer),
            Self::DeprecatedUnderscoreKeys => {
                SimpleManifestDetector::DeprecatedUnderscoreKeys.serialize(serializer)
            }
            Self::RedundantEditionDefaultResolver { edition, resolver } => {
                TaggedManifestDetector::RedundantEditionDefaultResolver {
                    edition: *edition,
                    resolver: resolver.clone(),
                }
                .serialize(serializer)
            }
            Self::RenamedManifestKey {
                legacy_key,
                modern_key,
            } => TaggedManifestDetector::RenamedManifestKey {
                legacy_key: legacy_key.clone(),
                modern_key: modern_key.clone(),
            }
            .serialize(serializer),
            Self::RedundantCargoFeature { feature } => {
                TaggedManifestDetector::RedundantCargoFeature {
                    feature: feature.clone(),
                }
                .serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for ManifestDetector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawManifestDetector::deserialize(deserializer)?;
        Ok(match raw {
            RawManifestDetector::Simple(s) => match s {
                SimpleManifestDetector::RedundantResolverV2 => Self::RedundantResolverV2,
                SimpleManifestDetector::WorkspaceDependencyInheritance => {
                    Self::WorkspaceDependencyInheritance
                }
                SimpleManifestDetector::WorkspacePackageInheritance => {
                    Self::WorkspacePackageInheritance
                }
                SimpleManifestDetector::CrateLintsTable => Self::CrateLintsTable,
                SimpleManifestDetector::DeprecatedUnderscoreKeys => Self::DeprecatedUnderscoreKeys,
            },
            RawManifestDetector::Tagged(t) => match t {
                TaggedManifestDetector::RedundantResolverV2 => Self::RedundantResolverV2,
                TaggedManifestDetector::RedundantEditionDefaultResolver { edition, resolver } => {
                    Self::RedundantEditionDefaultResolver { edition, resolver }
                }
                TaggedManifestDetector::WorkspaceDependencyInheritance => {
                    Self::WorkspaceDependencyInheritance
                }
                TaggedManifestDetector::WorkspacePackageInheritance => {
                    Self::WorkspacePackageInheritance
                }
                TaggedManifestDetector::CrateLintsTable => Self::CrateLintsTable,
                TaggedManifestDetector::DeprecatedUnderscoreKeys => Self::DeprecatedUnderscoreKeys,
                TaggedManifestDetector::RenamedManifestKey {
                    legacy_key,
                    modern_key,
                } => Self::RenamedManifestKey {
                    legacy_key,
                    modern_key,
                },
                TaggedManifestDetector::RedundantCargoFeature { feature } => {
                    Self::RedundantCargoFeature { feature }
                }
            },
        })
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
    pub detector: ManifestDetector,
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

/// Top-level `catalog/manifest-rules.toml` file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ManifestRulesFile {
    #[serde(default, rename = "rule")]
    pub rules: Vec<ManifestRuleSpec>,
}

impl ManifestRulesFile {
    pub fn parse_toml(raw: &str) -> Result<Self, String> {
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
pub struct WorkspaceDepEntry {
    pub version: Option<String>,
    pub package_rename: Option<String>,
    pub default_features: bool,
    pub features: std::collections::BTreeSet<String>,
}

/// Workspace-wide context passed to structural `Cargo.toml` detectors.
#[derive(Debug, Clone)]
pub struct WorkspaceManifestContext {
    pub has_workspace_table: bool,
    pub is_virtual_workspace: bool,
    pub min_workspace_msrv: RustMinorVersion,
    pub all_msrv_reliable: bool,
    /// Normalized string representation of `[workspace.package]` keys (`edition`, `license`, `rust-version`, ...).
    pub workspace_package_values: BTreeMap<String, String>,
    /// `[workspace.dependencies]` entries keyed by dependency table key.
    pub workspace_dependencies: BTreeMap<String, WorkspaceDepEntry>,
    pub has_workspace_lints: bool,
}

/// Context for a single `Cargo.toml` being scanned (`root`, `member`, or standalone nested crate).
#[derive(Debug, Clone)]
pub struct TargetManifestInput<'a> {
    pub is_workspace_root: bool,
    /// False for standalone nested crates/sub-workspaces (`fuzz/`, excluded `examples/<app>/`)
    /// where `.workspace = true` inheritance is rejected by Cargo (`Р3-3`).
    pub is_workspace_member: bool,
    pub package_name: &'a str,
    pub effective_msrv: RustMinorVersion,
    pub msrv_reliable: bool,
    pub effective_edition: Option<RustEdition>,
    /// Unconditional crate-root lint attributes (`#![warn(...)]`, etc.) discovered on `src/lib.rs` / `src/main.rs`
    /// when `[lints]` is not yet used.
    pub unconditional_crate_root_lints: &'a [String],
}

/// Structural finding produced on a `Cargo.toml` file.
#[derive(Debug, Clone)]
pub struct ManifestFinding {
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

/// Evaluates active `ManifestRuleSpec`s against `raw_manifest` (`Cargo.toml`).
pub fn scan_manifest_toml(
    raw_manifest: &str,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    rules: &[ManifestRuleSpec],
) -> Vec<ManifestFinding> {
    if rules.is_empty() {
        return Vec::new();
    }
    let bom = Utf8BomText::new(raw_manifest);
    let Ok(doc) = Document::parse(bom.body) else {
        return Vec::new();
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

    let mut out = Vec::new();
    for rule in rules {
        if effective_msrv < rule.since {
            continue;
        }
        if let Some(req_ed) = rule.edition
            && target.effective_edition.is_none_or(|ed| ed < req_ed)
        {
            continue;
        }
        match &rule.detector {
            ManifestDetector::RedundantResolverV2 => {
                detect_redundant_edition_resolver(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    target,
                    RustEdition::Edition2021,
                    "2",
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
            ManifestDetector::RedundantEditionDefaultResolver { edition, resolver } => {
                detect_redundant_edition_resolver(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    target,
                    *edition,
                    resolver,
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
            ManifestDetector::WorkspaceDependencyInheritance => {
                detect_workspace_dep_inheritance(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    target,
                    ws_ctx,
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
            ManifestDetector::WorkspacePackageInheritance => {
                detect_workspace_pkg_inheritance(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    target,
                    ws_ctx,
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
            ManifestDetector::CrateLintsTable => {
                detect_crate_lints_table(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    target,
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
            ManifestDetector::DeprecatedUnderscoreKeys => {
                detect_deprecated_underscore_keys(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
            ManifestDetector::RenamedManifestKey {
                legacy_key,
                modern_key,
            } => {
                detect_renamed_manifest_key(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    legacy_key,
                    modern_key,
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
            ManifestDetector::RedundantCargoFeature { feature } => {
                detect_redundant_cargo_feature(
                    raw_manifest,
                    &bom,
                    &line_index,
                    &doc,
                    feature,
                    msrv_reliable,
                    rule,
                    &mut out,
                );
            }
        }
    }

    out.sort_by_key(|f| (f.byte_range.start, f.byte_range.end, f.rule_id.clone()));
    out
}

#[allow(clippy::too_many_arguments)]
fn detect_redundant_edition_resolver(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
    expected_edition: RustEdition,
    expected_resolver: &str,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    // CRITICAL SAFETY (`04-workspaces-nostd-manifests-semver.md §3.1`):
    // 1. NEVER remove `resolver = "..."` in a virtual workspace (no `[package]` table) — Cargo falls back to `resolver = "1"`!
    // 2. ONLY remove when `[package]`'s effective edition EXACTLY equals `expected_edition`!
    let has_package_table = doc.get("package").and_then(Item::as_table_like).is_some();
    if !has_package_table {
        return;
    }
    if target.effective_edition != Some(expected_edition) {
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
        let Some(disk_range) =
            full_line_entry_disk_range(raw_manifest, bom, key.span(), item.span())
        else {
            continue;
        };
        push_manifest_finding(
            raw_manifest,
            line_index,
            rule,
            msrv_reliable,
            disk_range,
            Some(String::new()),
            scope_chain.to_string(),
            format!("resolver = \"{expected_resolver}\""),
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_workspace_dep_inheritance(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    if !ws_ctx.has_workspace_table || target.is_workspace_root || !target.is_workspace_member {
        return;
    }
    for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(tbl) = doc.get(sec).and_then(Item::as_table) else {
            continue;
        };
        scan_dep_table_for_ws_inheritance(
            raw_manifest,
            bom,
            line_index,
            sec,
            tbl,
            target,
            ws_ctx,
            msrv_reliable,
            rule,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_dep_table_for_ws_inheritance(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    section: &str,
    tbl: &Table,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    for (dep_name, item) in tbl.iter() {
        let Some(ws_dep) = ws_ctx.workspace_dependencies.get(dep_name) else {
            continue;
        };
        let Some(ref ws_ver) = ws_dep.version else {
            continue;
        };

        // Case A: `serde = "1.0"` shorthand string matching `ws_ver` (only safe when `[workspace.dependencies]`
        // adds no extra `features`, `Р5 §1.4.3`).
        if let Some(ver_str) = item.as_str() {
            if ver_str == ws_ver
                && ws_dep.default_features
                && ws_dep.package_rename.is_none()
                && ws_dep.features.is_empty()
                && let Some(val_span) = item.span()
            {
                let disk_range = bom.to_disk_range(val_span);
                push_manifest_finding(
                    raw_manifest,
                    line_index,
                    rule,
                    msrv_reliable,
                    disk_range,
                    Some("{ workspace = true }".to_string()),
                    format!("{section}.{dep_name}"),
                    format!("{dep_name} = \"{ver_str}\""),
                    out,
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
        // Verify `ws_dep.features ⊆ mem_features` so inheriting `.workspace = true` never silently activates
        // unwanted workspace features (such as `std` in a `no_std` member crate, `Р5 §1.4.3`)!
        let mut mem_features = std::collections::BTreeSet::new();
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
        // requires Rust 1.85 / Edition 2024 (`04-workspaces-nostd-manifests-semver.md §3.3`)!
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
        // was stabilized in Rust 1.99 for Edition 2024 packages (`edition-2024::cargo-inherited-default-features`)!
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
        for (k, v) in inline.iter() {
            if matches!(
                k,
                "version" | "package" | "default-features" | "default_features"
            ) {
                if matches!(k, "default-features" | "default_features")
                    && ws_dep.default_features != mem_df
                {
                    rebuilt.insert("default-features", Value::from(mem_df));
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
        rebuilt.fmt();
        let disk_range = bom.to_disk_range(val_span);
        push_manifest_finding(
            raw_manifest,
            line_index,
            rule,
            msrv_reliable,
            disk_range,
            Some(rebuilt.to_string()),
            format!("{section}.{dep_name}"),
            format!("{dep_name} = {{ version = \"{ver_str}\" }}"),
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_workspace_pkg_inheritance(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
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
        "authors",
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
        if normalize_toml_value(val) != *ws_norm {
            continue;
        }
        let (Some(k_span), Some(v_span)) = (key_mut.span(), item.span()) else {
            continue;
        };
        let disk_range = bom.to_disk_range(k_span.start..v_span.end);
        push_manifest_finding(
            raw_manifest,
            line_index,
            rule,
            msrv_reliable,
            disk_range,
            Some(format!("{field}.workspace = true")),
            format!("package.{field}"),
            format!("{field} = {ws_norm}"),
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_crate_lints_table(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &Document<&str>,
    target: &TargetManifestInput<'_>,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    if target.unconditional_crate_root_lints.is_empty() {
        return;
    }
    // SAFETY (`04-workspaces-nostd-manifests-semver.md §3.2`):
    // If `[lints]` already exists (especially `[lints] workspace = true`), NEVER suggest adding
    // conflicting local `[lints.*]` tables!
    if doc.get("lints").is_some() {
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
    let disk_range = bom.to_disk_range(ks.start..vs.end);
    // Diagnostic-only (`suggested_replacement = None`) because migration spans both `src/lib.rs` and `Cargo.toml`.
    push_manifest_finding(
        raw_manifest,
        line_index,
        rule,
        msrv_reliable,
        disk_range,
        None,
        "package.lints".to_string(),
        target.unconditional_crate_root_lints.join(";"),
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn detect_deprecated_underscore_keys(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &Document<&str>,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    // 1. Top-level `[project]` -> `[package]`, `[dev_dependencies]` -> `[dev-dependencies]`,
    //    `[build_dependencies]` -> `[build-dependencies]`.
    for (legacy, modern) in [
        ("project", "package"),
        ("dev_dependencies", "dev-dependencies"),
        ("build_dependencies", "build-dependencies"),
    ] {
        emit_table_key_rename(
            raw_manifest,
            bom,
            line_index,
            doc.as_table(),
            legacy,
            modern,
            legacy,
            msrv_reliable,
            rule,
            out,
        );
    }

    // 2. `[target.'cfg(...)'.dev_dependencies]` / `build_dependencies` + `default_features` inside target deps.
    if let Some(target_tbl) = doc.get("target").and_then(Item::as_table) {
        for (cfg_key, cfg_item) in target_tbl.iter() {
            if let Some(cfg_sub) = cfg_item.as_table_like() {
                for (legacy, modern) in [
                    ("dev_dependencies", "dev-dependencies"),
                    ("build_dependencies", "build-dependencies"),
                ] {
                    emit_table_like_key_rename(
                        raw_manifest,
                        bom,
                        line_index,
                        cfg_sub,
                        legacy,
                        modern,
                        &format!("target.{cfg_key}.{legacy}"),
                        msrv_reliable,
                        rule,
                        out,
                    );
                }
                for dep_sec in [
                    "dependencies",
                    "dev-dependencies",
                    "dev_dependencies",
                    "build-dependencies",
                    "build_dependencies",
                ] {
                    if let Some(dep_tbl) = cfg_sub.get(dep_sec).and_then(Item::as_table_like) {
                        scan_deps_for_key_rename(
                            raw_manifest,
                            bom,
                            line_index,
                            dep_tbl,
                            &format!("target.{cfg_key}.{dep_sec}"),
                            "default_features",
                            "default-features",
                            msrv_reliable,
                            rule,
                            out,
                        );
                    }
                }
            }
        }
    }

    // 3. `default_features` -> `default-features` in top-level & `[workspace.dependencies]`.
    for dep_sec in [
        "dependencies",
        "dev-dependencies",
        "dev_dependencies",
        "build-dependencies",
        "build_dependencies",
    ] {
        if let Some(dep_tbl) = doc.get(dep_sec).and_then(Item::as_table_like) {
            scan_deps_for_key_rename(
                raw_manifest,
                bom,
                line_index,
                dep_tbl,
                dep_sec,
                "default_features",
                "default-features",
                msrv_reliable,
                rule,
                out,
            );
        }
    }
    if let Some(ws_deps) = doc
        .get("workspace")
        .and_then(Item::as_table_like)
        .and_then(|w| w.get("dependencies"))
        .and_then(Item::as_table_like)
    {
        scan_deps_for_key_rename(
            raw_manifest,
            bom,
            line_index,
            ws_deps,
            "workspace.dependencies",
            "default_features",
            "default-features",
            msrv_reliable,
            rule,
            out,
        );
    }

    // 4. `[lib]` `crate_type` -> `crate-type` and `proc_macro` -> `proc-macro`.
    if let Some(lib_tbl) = doc.get("lib").and_then(Item::as_table_like) {
        for (legacy, modern) in [("crate_type", "crate-type"), ("proc_macro", "proc-macro")] {
            emit_table_like_key_rename(
                raw_manifest,
                bom,
                line_index,
                lib_tbl,
                legacy,
                modern,
                &format!("lib.{legacy}"),
                msrv_reliable,
                rule,
                out,
            );
        }
    }

    // 5. `[[bin]]`, `[[example]]`, `[[test]]`, `[[bench]]` `crate_type` -> `crate-type`.
    for arr_name in ["bin", "example", "test", "bench"] {
        if let Some(aot) = doc.get(arr_name).and_then(Item::as_array_of_tables) {
            for (idx, tbl) in aot.iter().enumerate() {
                emit_table_key_rename(
                    raw_manifest,
                    bom,
                    line_index,
                    tbl,
                    "crate_type",
                    "crate-type",
                    &format!("{arr_name}[{idx}].crate_type"),
                    msrv_reliable,
                    rule,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_renamed_manifest_key(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &Document<&str>,
    legacy_key: &str,
    modern_key: &str,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    emit_table_key_rename(
        raw_manifest,
        bom,
        line_index,
        doc.as_table(),
        legacy_key,
        modern_key,
        legacy_key,
        msrv_reliable,
        rule,
        out,
    );
    for (sec, item) in doc.iter() {
        if let Some(tbl) = item.as_table_like() {
            emit_table_like_key_rename(
                raw_manifest,
                bom,
                line_index,
                tbl,
                legacy_key,
                modern_key,
                &format!("{sec}.{legacy_key}"),
                msrv_reliable,
                rule,
                out,
            );
            scan_deps_for_key_rename(
                raw_manifest,
                bom,
                line_index,
                tbl,
                sec,
                legacy_key,
                modern_key,
                msrv_reliable,
                rule,
                out,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_deps_for_key_rename(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    dep_tbl: &dyn TableLike,
    scope_prefix: &str,
    legacy_key: &str,
    modern_key: &str,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    for (dep_name, dep_item) in dep_tbl.iter() {
        if let Some(sub) = dep_item.as_table_like() {
            emit_table_like_key_rename(
                raw_manifest,
                bom,
                line_index,
                sub,
                legacy_key,
                modern_key,
                &format!("{scope_prefix}.{dep_name}.{legacy_key}"),
                msrv_reliable,
                rule,
                out,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_table_key_rename(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    tbl: &Table,
    legacy: &str,
    modern: &str,
    scope_chain: &str,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    emit_table_like_key_rename(
        raw_manifest,
        bom,
        line_index,
        tbl,
        legacy,
        modern,
        scope_chain,
        msrv_reliable,
        rule,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_table_like_key_rename(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    tbl: &dyn TableLike,
    legacy: &str,
    modern: &str,
    scope_chain: &str,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    if tbl.contains_key(modern) {
        return;
    }
    let Some((key, _item)) = tbl.get_key_value(legacy) else {
        return;
    };
    push_key_only_rename(
        raw_manifest,
        bom,
        line_index,
        key,
        legacy,
        modern,
        scope_chain,
        msrv_reliable,
        rule,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn push_key_only_rename(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    key: &Key,
    legacy: &str,
    modern: &str,
    scope_chain: &str,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    let Some(k_span) = key.span() else {
        return;
    };
    let disk_range = bom.to_disk_range(k_span);
    push_manifest_finding(
        raw_manifest,
        line_index,
        rule,
        msrv_reliable,
        disk_range,
        Some(modern.to_string()),
        scope_chain.to_string(),
        format!("{legacy} -> {modern}"),
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn detect_redundant_cargo_feature(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &Document<&str>,
    feature: &str,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    let Some((cf_key, cf_item)) = doc.as_table().get_key_value("cargo-features") else {
        return;
    };
    let Some(arr) = cf_item.as_array() else {
        return;
    };
    let matches_feature = arr.iter().any(|v| v.as_str() == Some(feature));
    if !matches_feature {
        return;
    }
    if arr.len() == 1 {
        if let Some(disk_range) =
            full_line_entry_disk_range(raw_manifest, bom, cf_key.span(), cf_item.span())
        {
            push_manifest_finding(
                raw_manifest,
                line_index,
                rule,
                msrv_reliable,
                disk_range,
                Some(String::new()),
                "cargo-features".to_string(),
                format!("cargo-features = [\"{feature}\"]"),
                out,
            );
        }
    } else if let Some(val_span) = cf_item.span() {
        let mut rebuilt = arr.clone();
        rebuilt.retain(|v| v.as_str() != Some(feature));
        let disk_range = bom.to_disk_range(val_span);
        push_manifest_finding(
            raw_manifest,
            line_index,
            rule,
            msrv_reliable,
            disk_range,
            Some(rebuilt.to_string()),
            "cargo-features".to_string(),
            format!("cargo-features ({feature})"),
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn push_manifest_finding(
    raw_manifest: &str,
    line_index: &LineIndex,
    rule: &ManifestRuleSpec,
    msrv_reliable: bool,
    disk_range: Range<usize>,
    suggested_replacement: Option<String>,
    scope_chain: String,
    structural_sketch: String,
    out: &mut Vec<ManifestFinding>,
) {
    if disk_range.start >= disk_range.end
        || disk_range.end > raw_manifest.len()
        || !raw_manifest.is_char_boundary(disk_range.start)
        || !raw_manifest.is_char_boundary(disk_range.end)
    {
        return;
    }
    let mut check_notes = Vec::new();
    if let Some(ref cm) = rule.check_message {
        check_notes.push(cm.clone());
    }
    if !msrv_reliable {
        check_notes.push("raises minimum supported Rust version (unpinned MSRV)".to_string());
    }

    let applicability = suggested_replacement.as_ref().map(|_| {
        if rule.confidence == Confidence::Exact
            && rule.behavior.is_none()
            && msrv_reliable
            && rule.earned == Some(Applicability::MachineApplicable)
        {
            Applicability::MachineApplicable
        } else {
            Applicability::MaybeIncorrect
        }
    });

    let start = line_index.line_col(raw_manifest, disk_range.start);
    let end = line_index.line_col(raw_manifest, disk_range.end);

    out.push(ManifestFinding {
        rule_id: rule.id.clone(),
        rule_aliases: rule.aliases.clone(),
        since: rule.since,
        confidence: rule.confidence,
        status: rule.status,
        default: rule.default,
        message: rule.summary.clone(),
        keep_when: rule.keep_when.clone(),
        check_condition: (!check_notes.is_empty()).then(|| check_notes.join("; ")),
        verified_by: rule.verified_by,
        behavior: rule.behavior.clone(),
        applicability,
        byte_range: disk_range,
        start,
        end,
        suggested_replacement,
        scope_chain,
        structural_sketch,
    });
}

fn full_line_entry_disk_range(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    key_span: Option<Range<usize>>,
    val_span: Option<Range<usize>>,
) -> Option<Range<usize>> {
    let ks = key_span?;
    let vs = val_span?;
    let mut disk = bom.to_disk_range(ks.start..vs.end);
    // Include trailing newline if the remainder of the line is pure whitespace (clean line deletion).
    let bytes = raw_manifest.as_bytes();
    let mut line_start = disk.start;
    while line_start > 0 && matches!(bytes[line_start - 1], b' ' | b'\t') {
        line_start -= 1;
    }
    if line_start == 0 || bytes[line_start - 1] == b'\n' {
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
        }
    }
    Some(disk)
}

pub fn normalize_toml_value(val: &Value) -> String {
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
            is_virtual_workspace: true,
            min_workspace_msrv: RustMinorVersion::new(1, 85),
            all_msrv_reliable: true,
            workspace_package_values: BTreeMap::new(),
            workspace_dependencies: BTreeMap::new(),
            has_workspace_lints: false,
        };
        let target_virtual = TargetManifestInput {
            is_workspace_root: true,
            is_workspace_member: true,
            package_name: "workspace",
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2021),
            unconditional_crate_root_lints: &[],
        };
        let hits = scan_manifest_toml(virtual_ws, &target_virtual, &ws_ctx, &[resolver_rule()]);
        assert!(
            hits.is_empty(),
            "virtual workspace must keep resolver = \"2\""
        );

        // Package with edition 2021 DOES fire:
        let pkg_2021 = r#"[package]
name = "demo"
version = "0.1.0"
edition = "2021"
resolver = "2"
"#;
        let target_2021 = TargetManifestInput {
            is_workspace_root: true,
            is_workspace_member: true,
            package_name: "demo",
            effective_msrv: RustMinorVersion::new(1, 85),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2021),
            unconditional_crate_root_lints: &[],
        };
        let hits_2021 = scan_manifest_toml(pkg_2021, &target_2021, &ws_ctx, &[resolver_rule()]);
        assert_eq!(hits_2021.len(), 1);

        // Package with edition 2024 does NOT fire (removing `resolver = "2"` would switch to v3!):
        let mut target_2024 = target_2021.clone();
        target_2024.effective_edition = Some(RustEdition::Edition2024);
        let hits_2024 = scan_manifest_toml(pkg_2021, &target_2024, &ws_ctx, &[resolver_rule()]);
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
                features: std::collections::BTreeSet::new(),
            },
        );
        let ws_ctx = WorkspaceManifestContext {
            has_workspace_table: true,
            is_virtual_workspace: true,
            min_workspace_msrv: RustMinorVersion::new(1, 99),
            all_msrv_reliable: true,
            workspace_package_values: BTreeMap::new(),
            workspace_dependencies: ws_deps,
            has_workspace_lints: false,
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
        // 1. Standalone non-member (`is_workspace_member = false`) skips `cargo-ws-dep`!
        let non_member = TargetManifestInput {
            is_workspace_root: false,
            is_workspace_member: false,
            package_name: "sub",
            effective_msrv: RustMinorVersion::new(1, 99),
            msrv_reliable: true,
            effective_edition: Some(RustEdition::Edition2024),
            unconditional_crate_root_lints: &[],
        };
        let non_mem_hits = scan_manifest_toml(
            member_toml,
            &non_member,
            &ws_ctx,
            &[dep_rule.clone(), underscore_rule.clone()],
        );
        assert!(non_mem_hits.iter().all(|h| h.rule_id != "cargo-ws-dep"));
        assert_eq!(non_mem_hits.len(), 3); // `[project]`, `proc_macro`, `default_features`

        // 2. Workspace member at 1.98 cannot override workspace `default-features = true` with `false`:
        let mut mem_198 = non_member.clone();
        mem_198.is_workspace_member = true;
        mem_198.effective_msrv = RustMinorVersion::new(1, 98);
        let hits_198 = scan_manifest_toml(
            member_toml,
            &mem_198,
            &ws_ctx,
            std::slice::from_ref(&dep_rule),
        );
        assert!(hits_198.is_empty());

        // 3. Workspace member at 1.99 + Edition 2024 CAN inherit `{ workspace = true, default-features = false }`!
        let mut mem_199 = mem_198;
        mem_199.effective_msrv = RustMinorVersion::new(1, 99);
        let hits_199 = scan_manifest_toml(
            member_toml,
            &mem_199,
            &ws_ctx,
            std::slice::from_ref(&dep_rule),
        );
        assert_eq!(hits_199.len(), 1);
        assert_eq!(
            hits_199[0].suggested_replacement.as_deref(),
            Some("{ workspace = true, default-features = false }")
        );

        // 4. `WorkspaceDependencyInheritance` (`Р5 §1.4`): when `[workspace.dependencies.serde]` enables
        //    `features = ["std"]` that the `no_std` member does NOT enable, `.workspace = true` MUST NOT
        //    be suggested (Cargo feature unification is additive and cannot subtract workspace features)!
        let mut ws_ctx_with_std = ws_ctx;
        ws_ctx_with_std
            .workspace_dependencies
            .get_mut("serde")
            .unwrap()
            .features
            .insert("std".to_string());
        let hits_extra_ws_feat =
            scan_manifest_toml(member_toml, &mem_199, &ws_ctx_with_std, &[dep_rule]);
        assert!(
            hits_extra_ws_feat.is_empty(),
            "must NOT suggest `.workspace = true` when workspace dependency enables extra `std` feature"
        );
    }
}
