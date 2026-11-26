//! Hierarchical `.cargo-renew.toml` loader (`design.md §4.6`, `T03`, `T05`, `Р2-6`).
//!
//! Supports `.cargo-renew.toml` at the workspace root and locally in each package directory
//! (`crates/<pkg>/.cargo-renew.toml`), resolving paths and `exclude` globs relative to the
//! directory containing the config file.

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE_NAME: &str = ".cargo-renew.toml";

/// Verdict on a `keep` suppression entry (`design.md §4.6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum KeepVerdict {
    #[default]
    Keep,
    NotApplicable,
}

/// Structured table value inside `[keep."<path>"]` (`design.md §4.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct KeepMapDetailed {
    #[serde(default)]
    pub verdict: KeepVerdict,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub contains: Option<String>,
    pub reason: String,
}

/// Value inside `[keep."<path>"]`: shorthand reason string, structured table, or list of structured tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KeepMapValue {
    Reason(String),
    Detailed(KeepMapDetailed),
    Many(Vec<KeepMapDetailed>),
}

/// Explicit `[[keep]]` table entry (`design.md §4.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct KeepTableEntry {
    pub rule: String,
    pub path: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub contains: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub verdict: KeepVerdict,
    pub reason: String,
}

/// Allows `keep` in `.cargo-renew.toml` to be written EITHER as `[keep."<path>"]` OR `[[keep]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KeepSection {
    ByPath(BTreeMap<String, BTreeMap<String, KeepMapValue>>),
    TableList(Vec<KeepTableEntry>),
}

impl Default for KeepSection {
    fn default() -> Self {
        Self::ByPath(BTreeMap::new())
    }
}

/// Normalized suppression rule resolved relative to a config root (`workspace_root` or `pkg_dir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedKeepRule {
    pub config_file: PathBuf,
    pub base_dir: PathBuf,
    pub rel_path_pattern: String,
    pub rule_id: String,
    pub scope_selector: Option<String>,
    pub contains: Option<String>,
    pub fingerprint: Option<String>,
    pub verdict: KeepVerdict,
    pub reason: String,
}

impl ResolvedKeepRule {
    /// True if `rel_path_pattern` contains glob metacharacters (`*`, `?`, `[`, `{`).
    pub fn is_glob(&self) -> bool {
        self.rel_path_pattern.contains(['*', '?', '[', '{'])
    }

    /// Checks whether `disk_path` matches `self.base_dir` + `self.rel_path_pattern`.
    pub fn matches_disk_path(&self, disk_path: &Path) -> bool {
        let Ok(rel) = disk_path.strip_prefix(&self.base_dir) else {
            return false;
        };
        let rel_unix = crate::fingerprint::normalize_pkg_rel_path_unix(&rel.to_string_lossy());
        let pat_unix = crate::fingerprint::normalize_pkg_rel_path_unix(&self.rel_path_pattern);
        if !self.is_glob() {
            return rel_unix == pat_unix;
        }
        Glob::new(&pat_unix)
            .ok()
            .is_some_and(|g| g.compile_matcher().is_match(&rel_unix))
    }

    /// When `!self.is_glob()`, resolves the exact workspace-relative `/` path for this `keep` entry.
    pub fn exact_workspace_rel_path(&self, workspace_root: &Path) -> Option<String> {
        if self.is_glob() {
            return None;
        }
        let pat_unix = crate::fingerprint::normalize_pkg_rel_path_unix(&self.rel_path_pattern);
        let full = self.base_dir.join(&pat_unix);
        let full_canon = full.canonicalize().unwrap_or(full);
        let ws_canon = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf());
        let rel = full_canon.strip_prefix(&ws_canon).ok()?;
        Some(crate::fingerprint::normalize_pkg_rel_path_unix(
            &rel.to_string_lossy(),
        ))
    }
}

/// Raw `.cargo-renew.toml` file schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RawRenewConfig {
    #[serde(default)]
    pub required_version: Option<String>,
    #[serde(default)]
    pub enable: Vec<String>,
    #[serde(default)]
    pub disable: Vec<String>,
    #[serde(default)]
    pub preview: Option<bool>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub keep: KeepSection,
    /// Array-of-tables `[[keep-entry]]` entries that coexist cleanly alongside `[keep."<path>"]` (`Р5 §1.4.1`).
    #[serde(default, rename = "keep-entry")]
    pub keep_entries: Vec<KeepTableEntry>,
}

/// Loaded and validated config layer for a single directory (`workspace_root` or `pkg_dir`).
#[derive(Debug, Clone)]
pub struct ConfigLayer {
    pub file_path: PathBuf,
    pub base_dir: PathBuf,
    pub required_version: Option<String>,
    pub enable: BTreeSet<String>,
    pub disable: BTreeSet<String>,
    pub preview: Option<bool>,
    pub exclude_patterns: Vec<String>,
    exclude_set: GlobSet,
    pub keep_rules: Vec<ResolvedKeepRule>,
}

impl ConfigLayer {
    pub fn load_if_exists(dir: &Path, current_tool_version: &str) -> Result<Option<Self>, String> {
        let cfg_path = dir.join(CONFIG_FILE_NAME);
        if !cfg_path.is_file() {
            return Ok(None);
        }
        let raw_str = fs::read_to_string(&cfg_path)
            .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?;
        Self::from_toml_str(&raw_str, &cfg_path, dir, current_tool_version).map(Some)
    }

    pub fn from_toml_str(
        raw_str: &str,
        cfg_path: &Path,
        base_dir: &Path,
        current_tool_version: &str,
    ) -> Result<Self, String> {
        let raw: RawRenewConfig =
            toml::from_str(raw_str).map_err(|e| format!("invalid {}: {e}", cfg_path.display()))?;

        if let Some(ref req_ver) = raw.required_version
            && !version_matches_requirement(current_tool_version, req_ver)
        {
            return Err(format!(
                "{} requires cargo-renew version `{req_ver}`, but running version is `{current_tool_version}`",
                cfg_path.display()
            ));
        }

        let mut builder = GlobSetBuilder::new();
        for pat in &raw.exclude {
            let norm = pat.trim().trim_start_matches("./");
            let glob = Glob::new(norm).map_err(|e| {
                format!(
                    "invalid exclude glob `{pat}` in {}: {e}",
                    cfg_path.display()
                )
            })?;
            builder.add(glob);
            // If pattern looks like a directory prefix (`vendor` or `gen/`), also match its contents (`vendor/**`).
            if !norm.contains('*') && !norm.contains('?') {
                let trimmed = norm.trim_end_matches('/');
                if let Ok(sub) = Glob::new(&format!("{trimmed}/**")) {
                    builder.add(sub);
                }
            }
        }
        let exclude_set = builder.build().map_err(|e| {
            format!(
                "failed to compile exclude globs in {}: {e}",
                cfg_path.display()
            )
        })?;

        let mut keep_rules = Vec::new();
        match raw.keep {
            KeepSection::ByPath(by_path) => {
                for (path_key, selectors) in by_path {
                    if path_key.trim().is_empty() {
                        return Err(format!(
                            "{}: `keep` table key `<path>` must not be empty",
                            cfg_path.display()
                        ));
                    }
                    for (selector, val) in selectors {
                        let (rule_id, scope_selector) = match selector.split_once('@') {
                            Some((r, s)) => {
                                let sc = s.trim();
                                if sc.is_empty() {
                                    return Err(format!(
                                        "{}: empty `@scope` in `[keep.\"{path_key}\"]` selector `{selector}`",
                                        cfg_path.display()
                                    ));
                                }
                                (r.trim().to_string(), Some(sc.to_string()))
                            }
                            None => (selector.trim().to_string(), None),
                        };
                        if rule_id.is_empty() {
                            return Err(format!(
                                "{}: empty rule id in `[keep.\"{path_key}\"]` selector `{selector}`",
                                cfg_path.display()
                            ));
                        }
                        if looks_like_bare_hex_hash(&rule_id) {
                            return Err(format!(
                                "{}: bare fingerprint hash `{rule_id}` is not allowed as a rule id in `[keep.\"{path_key}\"]`; specify `<rule>[@<scope>]`",
                                cfg_path.display()
                            ));
                        }
                        let items: Vec<(KeepVerdict, Option<String>, Option<String>, String)> =
                            match val {
                                KeepMapValue::Reason(r) => {
                                    vec![(KeepVerdict::Keep, None, None, r)]
                                }
                                KeepMapValue::Detailed(d) => {
                                    vec![(d.verdict, d.fingerprint, d.contains, d.reason)]
                                }
                                KeepMapValue::Many(list) => {
                                    if list.is_empty() {
                                        return Err(format!(
                                            "{}: `keep` entry `{selector}` for `{path_key}` must not be an empty list",
                                            cfg_path.display()
                                        ));
                                    }
                                    list.into_iter()
                                        .map(|d| (d.verdict, d.fingerprint, d.contains, d.reason))
                                        .collect()
                                }
                            };
                        for (verdict, fingerprint, contains, reason) in items {
                            if reason.trim().is_empty() {
                                return Err(format!(
                                    "{}: `keep` entry `{selector}` for `{path_key}` must provide a non-empty reason",
                                    cfg_path.display()
                                ));
                            }
                            if let Some(ref fp) = fingerprint {
                                validate_fingerprint_prefix(fp, cfg_path)?;
                            }
                            keep_rules.push(ResolvedKeepRule {
                                config_file: cfg_path.to_path_buf(),
                                base_dir: base_dir.to_path_buf(),
                                rel_path_pattern: path_key.replace('\\', "/"),
                                rule_id: rule_id.clone(),
                                scope_selector: scope_selector.clone(),
                                contains,
                                fingerprint,
                                verdict,
                                reason,
                            });
                        }
                    }
                }
            }
            KeepSection::TableList(entries) => {
                for entry in entries {
                    push_keep_table_entry(entry, "[[keep]]", cfg_path, base_dir, &mut keep_rules)?;
                }
            }
        }
        for entry in raw.keep_entries {
            push_keep_table_entry(entry, "[[keep-entry]]", cfg_path, base_dir, &mut keep_rules)?;
        }

        Ok(Self {
            file_path: cfg_path.to_path_buf(),
            base_dir: base_dir.to_path_buf(),
            required_version: raw.required_version,
            enable: raw.enable.into_iter().collect(),
            disable: raw.disable.into_iter().collect(),
            preview: raw.preview,
            exclude_patterns: raw.exclude,
            exclude_set,
            keep_rules,
        })
    }

    /// Checks whether an absolute (or workspace-resolved) `path` is excluded by this layer's `exclude` globs.
    pub fn is_excluded(&self, path: &Path) -> bool {
        let Ok(rel) = path.strip_prefix(&self.base_dir) else {
            return false;
        };
        let rel_unix = rel.to_string_lossy().replace('\\', "/");
        self.exclude_set.is_match(rel_unix.as_str())
    }
}

fn push_keep_table_entry(
    entry: KeepTableEntry,
    label: &str,
    cfg_path: &Path,
    base_dir: &Path,
    keep_rules: &mut Vec<ResolvedKeepRule>,
) -> Result<(), String> {
    let rule_trimmed = entry.rule.trim();
    if rule_trimmed.is_empty() {
        return Err(format!(
            "{}: `{label}` has empty `rule`",
            cfg_path.display()
        ));
    }
    if looks_like_bare_hex_hash(rule_trimmed) {
        return Err(format!(
            "{}: bare fingerprint hash `{rule_trimmed}` is not allowed as `rule` in `{label}`",
            cfg_path.display()
        ));
    }
    if entry.path.trim().is_empty() {
        return Err(format!(
            "{}: `{label}` for `{rule_trimmed}` must provide a non-empty `path`",
            cfg_path.display()
        ));
    }
    if entry.reason.trim().is_empty() {
        return Err(format!(
            "{}: `{label}` for `{}` must have a non-empty `reason`",
            cfg_path.display(),
            entry.rule
        ));
    }
    if let Some(ref fp) = entry.fingerprint {
        validate_fingerprint_prefix(fp, cfg_path)?;
    }
    keep_rules.push(ResolvedKeepRule {
        config_file: cfg_path.to_path_buf(),
        base_dir: base_dir.to_path_buf(),
        rel_path_pattern: entry.path.replace('\\', "/"),
        rule_id: rule_trimmed.to_string(),
        scope_selector: entry
            .scope
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        contains: entry.contains,
        fingerprint: entry.fingerprint,
        verdict: entry.verdict,
        reason: entry.reason,
    });
    Ok(())
}

fn looks_like_bare_hex_hash(s: &str) -> bool {
    let t = s.trim();
    (8..=16).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_fingerprint_prefix(fp: &str, cfg_path: &Path) -> Result<(), String> {
    let t = fp.trim();
    if !(8..=16).contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{}: fingerprint `{fp}` must be 8 to 16 hexadecimal characters",
            cfg_path.display()
        ));
    }
    Ok(())
}

fn version_matches_requirement(actual: &str, req: &str) -> bool {
    let r = req.trim().trim_start_matches('=');
    let a = actual.trim();
    if a == r {
        return true;
    }
    // Allow `0.1` to match `0.1.0`.
    a.strip_prefix(r).is_some_and(|rest| rest.starts_with('.'))
}

/// Effective rule-selection & exclusion policy for a specific package (or workspace root),
/// combining workspace `.cargo-renew.toml`, package `.cargo-renew.toml`, and CLI flags (`--enable`, `--disable`, `--preview`, `--rule`).
#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub workspace_layer: Option<ConfigLayer>,
    pub package_layers: BTreeMap<PathBuf, ConfigLayer>,
    pub cli_enable: BTreeSet<String>,
    pub cli_disable: BTreeSet<String>,
    pub cli_only_rules: BTreeSet<String>,
    pub cli_preview: bool,
}

impl EffectiveConfig {
    pub fn load(
        workspace_root: &Path,
        package_dirs: &[PathBuf],
        current_tool_version: &str,
        cli_enable: BTreeSet<String>,
        cli_disable: BTreeSet<String>,
        cli_only_rules: BTreeSet<String>,
        cli_preview: bool,
    ) -> Result<Self, crate::error::RenewError> {
        let workspace_layer = ConfigLayer::load_if_exists(workspace_root, current_tool_version)
            .map_err(crate::error::RenewError::Config)?;
        let mut package_layers = BTreeMap::new();
        for pkg_dir in package_dirs {
            if pkg_dir == workspace_root {
                continue;
            }
            if let Some(layer) = ConfigLayer::load_if_exists(pkg_dir, current_tool_version)
                .map_err(crate::error::RenewError::Config)?
            {
                package_layers.insert(pkg_dir.clone(), layer);
            }
        }
        Ok(Self {
            workspace_layer,
            package_layers,
            cli_enable,
            cli_disable,
            cli_only_rules,
            cli_preview,
        })
    }

    pub fn is_path_excluded(&self, path: &Path, pkg_dir: Option<&Path>) -> bool {
        if let Some(ref ws) = self.workspace_layer
            && ws.is_excluded(path)
        {
            return true;
        }
        if let Some(pdir) = pkg_dir
            && let Some(pl) = self.package_layers.get(pdir)
            && pl.is_excluded(path)
        {
            return true;
        }
        false
    }

    /// Evaluates whether a rule (`id`, `aliases`, `status`, `default`) is active for `pkg_dir`.
    /// Also returns `Some(true)` in the second tuple element when the rule was skipped ONLY because `default == Off`
    /// (used for `summary: N rules off by default (M sites)` accounting).
    pub fn is_rule_enabled(
        &self,
        rule_id: &str,
        aliases: &[String],
        status: crate::rule::RuleStatus,
        default: crate::rule::RuleDefault,
        pkg_dir: Option<&Path>,
    ) -> (bool, bool) {
        let matches_name = |set: &BTreeSet<String>| {
            set.contains(rule_id) || aliases.iter().any(|a| set.contains(a))
        };

        // Explicit `--rule <id>` narrows solely to the named rule(s) (allowing both `off` and `preview`).
        if !self.cli_only_rules.is_empty() {
            return (matches_name(&self.cli_only_rules), false);
        }

        let pkg_layer = pkg_dir.and_then(|d| self.package_layers.get(d));

        // Explicit disable (CLI > package > workspace).
        if matches_name(&self.cli_disable) {
            return (false, false);
        }
        if pkg_layer.is_some_and(|l| matches_name(&l.disable)) && !matches_name(&self.cli_enable) {
            return (false, false);
        }
        if self
            .workspace_layer
            .as_ref()
            .is_some_and(|l| matches_name(&l.disable))
            && !pkg_layer.is_some_and(|l| matches_name(&l.enable))
            && !matches_name(&self.cli_enable)
        {
            return (false, false);
        }

        let explicitly_enabled = matches_name(&self.cli_enable)
            || pkg_layer.is_some_and(|l| matches_name(&l.enable))
            || self
                .workspace_layer
                .as_ref()
                .is_some_and(|l| matches_name(&l.enable));

        let preview_enabled = self.cli_preview
            || pkg_layer.and_then(|l| l.preview).unwrap_or(false)
            || self
                .workspace_layer
                .as_ref()
                .and_then(|l| l.preview)
                .unwrap_or(false);

        if status == crate::rule::RuleStatus::Preview && !preview_enabled && !explicitly_enabled {
            return (false, false);
        }

        if default == crate::rule::RuleDefault::Off && !explicitly_enabled {
            return (false, true);
        }

        (true, false)
    }

    pub fn all_keep_rules(&self) -> Vec<&ResolvedKeepRule> {
        let mut out = Vec::new();
        if let Some(ref ws) = self.workspace_layer {
            out.extend(ws.keep_rules.iter());
        }
        for pl in self.package_layers.values() {
            out.extend(pl.keep_rules.iter());
        }
        out
    }
}

/// Finding record to persist via `cargo renew --write-keep --reason <TEXT>` (`Р5 §5.4`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaselineKeepEntry {
    pub path: String,
    pub rule_id: String,
    pub fingerprint: String,
}

/// Idempotently appends `[[keep-entry]]` baseline suppressions to `.cargo-renew.toml` while
/// preserving existing comments, `[keep."..."]` tables, and prior entries (`Р5 §5.4`).
/// Returns the count of newly inserted entries.
pub fn write_keep_entries_to_config(
    config_path: &Path,
    entries: &[BaselineKeepEntry],
    reason: &str,
) -> Result<usize, crate::error::RenewError> {
    let clean_reason = reason.trim();
    if clean_reason.is_empty() {
        return Err(crate::error::RenewError::Config(
            "`--write-keep` requires a non-empty `--reason <TEXT>`".to_string(),
        ));
    }

    let existing_raw = if config_path.is_file() {
        fs::read_to_string(config_path).map_err(|e| {
            crate::error::RenewError::Config(format!(
                "failed to read {}: {e}",
                config_path.display()
            ))
        })?
    } else {
        String::new()
    };

    let mut doc: toml_edit::DocumentMut = existing_raw.parse().map_err(|e| {
        crate::error::RenewError::Config(format!("invalid {}: {e}", config_path.display()))
    })?;

    // Collect already-present `(path, rule_id, fingerprint)` triples across `[[keep-entry]]` and `[[keep]]`
    // so repeated `--write-keep` invocations remain strictly idempotent!
    let mut existing_triples: BTreeSet<(String, String, String)> = BTreeSet::new();
    for arr_key in ["keep-entry", "keep"] {
        if let Some(aot) = doc
            .get(arr_key)
            .and_then(toml_edit::Item::as_array_of_tables)
        {
            for tbl in aot.iter() {
                if let (Some(p), Some(r), Some(fp)) = (
                    tbl.get("path").and_then(toml_edit::Item::as_str),
                    tbl.get("rule").and_then(toml_edit::Item::as_str),
                    tbl.get("fingerprint").and_then(toml_edit::Item::as_str),
                ) {
                    existing_triples.insert((
                        p.replace('\\', "/"),
                        r.trim().to_string(),
                        fp.trim().to_string(),
                    ));
                }
            }
        }
    }

    let mut sorted_unique: BTreeSet<BaselineKeepEntry> = BTreeSet::new();
    for e in entries {
        let norm_path = e.path.replace('\\', "/");
        if !existing_triples.contains(&(
            norm_path.clone(),
            e.rule_id.clone(),
            e.fingerprint.clone(),
        )) {
            sorted_unique.insert(BaselineKeepEntry {
                path: norm_path,
                rule_id: e.rule_id.clone(),
                fingerprint: e.fingerprint.clone(),
            });
        }
    }

    if sorted_unique.is_empty() {
        return Ok(0);
    }

    if !doc.contains_key("keep-entry") {
        doc.insert(
            "keep-entry",
            toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new()),
        );
    }
    let aot = doc["keep-entry"].as_array_of_tables_mut().ok_or_else(|| {
        crate::error::RenewError::Config(format!(
            "{}: `keep-entry` exists as a non-array-of-tables key",
            config_path.display()
        ))
    })?;

    let added = sorted_unique.len();
    for item in sorted_unique {
        let mut tbl = toml_edit::Table::new();
        tbl.insert("rule", toml_edit::value(item.rule_id));
        tbl.insert("path", toml_edit::value(item.path));
        tbl.insert("fingerprint", toml_edit::value(item.fingerprint));
        tbl.insert("reason", toml_edit::value(clean_reason));
        aot.push(tbl);
    }

    let rendered = doc.to_string();
    fs::write(config_path, rendered).map_err(|e| {
        crate::error::RenewError::Config(format!("failed to write {}: {e}", config_path.display()))
    })?;
    Ok(added)
}
