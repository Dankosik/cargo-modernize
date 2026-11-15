//! Structural `Cargo.toml` modernization rules (`catalog/manifest-rules.toml`) evaluated over
//! lossless `toml_edit::DocumentMut` spans + `WorkspaceManifestContext` (`design.md §4.2`, `§4.6`, `T03`, `Р2-4`).

use crate::inventory::RustMinorVersion;
use crate::rule::{
    Applicability, BehaviorSpec, Confidence, RuleDefault, RuleStatus, SemverImpact, VerifiedBy,
};
use crate::syntax_adapter::{LineCol, LineIndex, RustEdition, Utf8BomText};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::ops::Range;
use std::path::Path;
use toml_edit::{ImDocument, Item, Table, Value};

/// Built-in structural `Cargo.toml` detectors (`04-workspaces-nostd-manifests-semver.md §3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestDetector {
    /// Removes redundant `resolver = "2"` ONLY when `[package]` exists and `edition == 2021`
    /// (NEVER in virtual workspaces without `[package]`, where Cargo falls back to `resolver = "1"`,
    /// and NEVER on `edition == 2024`, where Cargo defaults to `resolver = "3"`!).
    RedundantResolverV2,
    /// Suggests `<dep>.workspace = true` in a workspace member when `[workspace.dependencies.<dep>]`
    /// already declares the exact same version and compatible settings (`1.64+`).
    WorkspaceDependencyInheritance,
    /// Suggests `<field>.workspace = true` in a workspace member `[package]` when `[workspace.package]`
    /// already declares the exact same scalar/array value (`1.64+`).
    WorkspacePackageInheritance,
    /// Suggests migrating unconditional crate-root `#![warn/deny/forbid/allow(...)]` attributes
    /// to `[lints]` in `Cargo.toml` (`1.74+`), skipping `#![cfg_attr(...)]` and `[lints] workspace = true`.
    CrateLintsTable,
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

/// Context for a single `Cargo.toml` being scanned (`root` or `member`).
#[derive(Debug, Clone)]
pub struct TargetManifestInput<'a> {
    pub is_workspace_root: bool,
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
    let Ok(doc) = ImDocument::parse(bom.body) else {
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
        match rule.detector {
            ManifestDetector::RedundantResolverV2 => {
                detect_redundant_resolver_v2(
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
        }
    }

    out.sort_by_key(|f| (f.byte_range.start, f.byte_range.end, f.rule_id.clone()));
    out
}

#[allow(clippy::too_many_arguments)]
fn detect_redundant_resolver_v2(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &ImDocument<&str>,
    target: &TargetManifestInput<'_>,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    // CRITICAL SAFETY (`04-workspaces-nostd-manifests-semver.md §3.1`):
    // 1. NEVER remove `resolver = "2"` in a virtual workspace (no `[package]` table) — Cargo falls back to `resolver = "1"`!
    // 2. ONLY remove `resolver = "2"` when `[package]` has `edition == 2021` (in Edition 2024, removing `resolver = "2"`
    //    changes Cargo's resolver from v2 to v3!).
    let has_package_table = doc.get("package").and_then(Item::as_table_like).is_some();
    if !has_package_table {
        return;
    }
    if target.effective_edition != Some(RustEdition::Edition2021) {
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
        if item.as_str() != Some("2") {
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
            r#"resolver = "2""#.to_string(),
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_workspace_dep_inheritance(
    raw_manifest: &str,
    bom: &Utf8BomText<'_>,
    line_index: &LineIndex,
    doc: &ImDocument<&str>,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    if !ws_ctx.has_workspace_table || target.is_workspace_root {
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

        // Case A: `serde = "1.0"` shorthand string matching `ws_ver`.
        if let Some(ver_str) = item.as_str() {
            if ver_str == ws_ver
                && ws_dep.default_features
                && ws_dep.package_rename.is_none()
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
        let mem_df = inline
            .get("default-features")
            .or_else(|| inline.get("default_features"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        // Overriding `default-features = true` when `[workspace.dependencies]` set `default-features = false`
        // requires Rust 1.85 / Edition 2024 (`04-workspaces-nostd-manifests-semver.md §3.3`)!
        if !ws_dep.default_features
            && mem_df
            && target.effective_msrv < RustMinorVersion::new(1, 85)
        {
            continue;
        }
        if ws_dep.default_features && !mem_df {
            // Member disables default-features while workspace enables them -> cannot inherit in Cargo!
            continue;
        }

        let Some(val_span) = item.span() else {
            continue;
        };
        let mut rebuilt = toml_edit::InlineTable::new();
        rebuilt.insert("workspace", Value::from(true));
        for (k, v) in inline.iter() {
            if matches!(
                k,
                "version" | "package" | "default-features" | "default_features"
            ) {
                if matches!(k, "default-features" | "default_features")
                    && !ws_dep.default_features
                    && mem_df
                {
                    rebuilt.insert("default-features", Value::from(true));
                }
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
    doc: &ImDocument<&str>,
    target: &TargetManifestInput<'_>,
    ws_ctx: &WorkspaceManifestContext,
    msrv_reliable: bool,
    rule: &ManifestRuleSpec,
    out: &mut Vec<ManifestFinding>,
) {
    if !ws_ctx.has_workspace_table || target.is_workspace_root {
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
    doc: &ImDocument<&str>,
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
}
