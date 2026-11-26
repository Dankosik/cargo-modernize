//! Non-Rust text modernization rules (`catalog/text-rules.toml`) with hard safety exclusions for
//! `Cargo.toml`, `.rs` outside module trees, and snapshot/reference outputs.

use crate::inventory::RustMinorVersion;
use crate::rule::{Applicability, BehaviorSpec, Confidence, RuleDefault, RuleStatus, VerifiedBy};
use crate::syntax_adapter::{LineCol, LineIndex, RustEdition};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::ops::Range;
use std::path::Path;

/// Raw text rule definition in `catalog/text-rules.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TextRuleSpec {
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
    pub behavior: BehaviorSpec,
    pub summary: String,
    #[serde(default)]
    pub explanation: Option<String>,
    #[serde(default)]
    pub keep_when: Option<String>,
    #[serde(default)]
    pub check_message: Option<String>,
    #[serde(default)]
    pub verified_by: Option<VerifiedBy>,
    pub files: Vec<String>,
    #[serde(default)]
    pub exclude_files: Vec<String>,
    pub pattern: String,
    #[serde(default)]
    pub replacement: Option<String>,
}

/// Top-level `catalog/text-rules.toml` document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TextRulesFile {
    #[serde(default, rename = "rule")]
    pub rules: Vec<TextRuleSpec>,
}

impl TextRulesFile {
    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        toml::from_str(raw).map_err(|e| format!("failed to parse text-rules.toml: {e}"))
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::parse_toml(&raw)
    }

    pub fn compile_all(&self) -> Result<Vec<CompiledTextRule>, String> {
        self.rules.iter().map(CompiledTextRule::compile).collect()
    }
}

#[derive(Debug, Clone)]
pub struct CompiledTextRule {
    pub spec: TextRuleSpec,
    include_globs: GlobSet,
    exclude_globs: GlobSet,
    regex: Regex,
}

impl CompiledTextRule {
    pub fn compile(spec: &TextRuleSpec) -> Result<Self, String> {
        if spec.files.is_empty() {
            return Err(format!(
                "text rule `{}` must specify non-empty `files`",
                spec.id
            ));
        }
        // `Cargo.toml` must be handled by structured `manifest-rules.toml` rules, never regex text rules.
        if spec
            .files
            .iter()
            .any(|f| f == "Cargo.toml" || f.ends_with("/Cargo.toml"))
        {
            return Err(format!(
                "text rule `{}` targets `Cargo.toml`; use `manifest-rules.toml` instead",
                spec.id
            ));
        }

        let include_globs = build_file_globset(&spec.files, &spec.id)?;
        let exclude_globs = build_file_globset(&spec.exclude_files, &spec.id)?;
        let regex = Regex::new(&spec.pattern)
            .map_err(|e| format!("invalid regex in text rule `{}`: {e}", spec.id))?;

        Ok(Self {
            spec: spec.clone(),
            include_globs,
            exclude_globs,
            regex,
        })
    }

    pub fn matches_rel_path(&self, rel_path_unix: &str) -> bool {
        let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
        if is_hard_excluded_from_text_rules(rel_path_unix, file_name) {
            return false;
        }
        if self.exclude_globs.is_match(rel_path_unix) || self.exclude_globs.is_match(file_name) {
            return false;
        }
        self.include_globs.is_match(rel_path_unix) || self.include_globs.is_match(file_name)
    }

    pub fn is_excluded_by_rule_globs(&self, rel_path_unix: &str) -> bool {
        let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
        self.exclude_globs.is_match(rel_path_unix) || self.exclude_globs.is_match(file_name)
    }

    pub fn regex(&self) -> &Regex {
        &self.regex
    }
}

fn build_file_globset(patterns: &[String], rule_id: &str) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let g = Glob::new(p)
            .map_err(|e| format!("invalid file glob `{p}` in text rule `{rule_id}`: {e}"))?;
        b.add(g);
    }
    b.build()
        .map_err(|e| format!("failed to build globset in text rule `{rule_id}`: {e}"))
}

/// Hard safety exclusions that text rules can never match or suggest edits in:
/// - `Cargo.toml` / `Cargo.lock`
/// - `trybuild` / `ui_test` / `insta` snapshot & reference outputs:
///   `*.stderr`, `*.stdout`, `*.snap`, `*.snap.new`, `*.expect`
pub(crate) fn is_hard_excluded_from_text_rules(_rel_path_unix: &str, file_name: &str) -> bool {
    if matches!(file_name, "Cargo.toml" | "Cargo.lock") {
        return true;
    }
    file_name.ends_with(".stderr")
        || file_name.ends_with(".stdout")
        || file_name.ends_with(".snap")
        || file_name.ends_with(".snap.new")
        || file_name.ends_with(".expect")
}

/// Finding emitted by a `text-rules.toml` rule.
#[derive(Debug, Clone)]
pub(crate) struct TextFinding {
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
    /// Text rule replacements are always capped at `MaybeIncorrect` because regex matches lack full syntax context.
    pub applicability: Option<Applicability>,
    pub byte_range: Range<usize>,
    pub start: LineCol,
    pub end: LineCol,
    pub suggested_replacement: Option<String>,
    pub structural_sketch: String,
}

pub(crate) fn scan_text_file(
    raw_text: &str,
    rel_path_unix: &str,
    effective_msrv: RustMinorVersion,
    effective_edition: Option<RustEdition>,
    msrv_reliable: bool,
    rules: &[CompiledTextRule],
) -> Vec<TextFinding> {
    let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
    if is_hard_excluded_from_text_rules(rel_path_unix, file_name) {
        return Vec::new();
    }

    let eligible: Vec<&CompiledTextRule> = rules
        .iter()
        .filter(|r| {
            effective_msrv >= r.spec.since
                && r.spec
                    .edition
                    .is_none_or(|req| effective_edition.is_some_and(|ed| ed >= req))
                && r.matches_rel_path(rel_path_unix)
        })
        .collect();
    if eligible.is_empty() {
        return Vec::new();
    }

    let line_index = LineIndex::new(raw_text);
    let mut out = Vec::new();

    for rule in eligible {
        for caps in rule.regex.captures_iter(raw_text) {
            let Some(m) = caps.get(0) else {
                continue;
            };
            let disk_range = m.start()..m.end();
            if disk_range.is_empty() {
                continue;
            }
            let suggested_replacement = rule.spec.replacement.as_ref().map(|rep_tpl| {
                let mut dst = String::new();
                caps.expand(rep_tpl, &mut dst);
                dst
            });
            let mut notes = Vec::new();
            if let Some(ref cm) = rule.spec.check_message {
                notes.push(cm.clone());
            }
            if !msrv_reliable {
                notes.push("raises minimum supported Rust version (unpinned MSRV)".to_string());
            }

            let start = line_index.line_col(raw_text, disk_range.start);
            let end = line_index.line_col(raw_text, disk_range.end);

            out.push(TextFinding {
                rule_id: rule.spec.id.clone(),
                rule_aliases: rule.spec.aliases.clone(),
                since: rule.spec.since,
                confidence: rule.spec.confidence,
                status: rule.spec.status,
                default: rule.spec.default,
                message: rule.spec.summary.clone(),
                keep_when: rule.spec.keep_when.clone(),
                check_condition: (!notes.is_empty()).then(|| notes.join("; ")),
                verified_by: rule.spec.verified_by,
                behavior: rule.spec.behavior.clone(),
                applicability: suggested_replacement
                    .as_ref()
                    .map(|_| Applicability::MaybeIncorrect),
                byte_range: disk_range,
                start,
                end,
                suggested_replacement,
                structural_sketch: m.as_str().to_string(),
            });
        }
    }

    out.sort_by_key(|f| (f.byte_range.start, f.byte_range.end, f.rule_id.clone()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_snapshots_stderr_and_cargo_toml() {
        assert!(is_hard_excluded_from_text_rules(
            "tests/ui/foo.stderr",
            "foo.stderr"
        ));
        assert!(is_hard_excluded_from_text_rules(
            "src/snapshots/a.snap",
            "a.snap"
        ));
        assert!(is_hard_excluded_from_text_rules(
            "src/snapshots/a.snap.new",
            "a.snap.new"
        ));
        assert!(is_hard_excluded_from_text_rules(
            "tests/a.expect",
            "a.expect"
        ));
        assert!(is_hard_excluded_from_text_rules("Cargo.toml", "Cargo.toml"));
        assert!(!is_hard_excluded_from_text_rules("Makefile", "Makefile"));
    }
}
