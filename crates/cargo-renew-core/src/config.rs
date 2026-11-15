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

/// Value inside `[keep."<path>"]`: either a shorthand reason string or a structured table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KeepMapValue {
    Reason(String),
    Detailed {
        #[serde(default)]
        verdict: KeepVerdict,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        contains: Option<String>,
        reason: String,
    },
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
                    for (selector, val) in selectors {
                        let (rule_id, scope_selector) = match selector.split_once('@') {
                            Some((r, s)) => (r.trim().to_string(), Some(s.trim().to_string())),
                            None => (selector.trim().to_string(), None),
                        };
                        if rule_id.is_empty() {
                            return Err(format!(
                                "{}: empty rule id in `[keep.\"{path_key}\"]` selector `{selector}`",
                                cfg_path.display()
                            ));
                        }
                        let (verdict, fingerprint, contains, reason) = match val {
                            KeepMapValue::Reason(r) => (KeepVerdict::Keep, None, None, r),
                            KeepMapValue::Detailed {
                                verdict,
                                fingerprint,
                                contains,
                                reason,
                            } => (verdict, fingerprint, contains, reason),
                        };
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
                            rule_id,
                            scope_selector,
                            contains,
                            fingerprint,
                            verdict,
                            reason,
                        });
                    }
                }
            }
            KeepSection::TableList(entries) => {
                for entry in entries {
                    if entry.rule.trim().is_empty() {
                        return Err(format!(
                            "{}: `[[keep]]` has empty `rule`",
                            cfg_path.display()
                        ));
                    }
                    if entry.reason.trim().is_empty() {
                        return Err(format!(
                            "{}: `[[keep]]` for `{}` must have a non-empty `reason`",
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
                        rule_id: entry.rule.trim().to_string(),
                        scope_selector: entry.scope.map(|s| s.trim().to_string()),
                        contains: entry.contains,
                        fingerprint: entry.fingerprint,
                        verdict: entry.verdict,
                        reason: entry.reason,
                    });
                }
            }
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
    ) -> Result<Self, String> {
        let workspace_layer = ConfigLayer::load_if_exists(workspace_root, current_tool_version)?;
        let mut package_layers = BTreeMap::new();
        for pkg_dir in package_dirs {
            if pkg_dir == workspace_root {
                continue;
            }
            if let Some(layer) = ConfigLayer::load_if_exists(pkg_dir, current_tool_version)? {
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
