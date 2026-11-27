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
use std::sync::{Arc, OnceLock};

/// Raw text rule definition in `catalog/text-rules.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TextRuleSpec {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub requires: Vec<String>,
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

impl TextRuleSpec {
    pub(crate) fn from_precomputed(
        pt: &cargo_modernize_catalog::PrecomputedTextRule,
    ) -> Result<Self, String> {
        Ok(Self {
            id: pt.id.to_string(),
            aliases: pt.aliases.iter().map(|s| (*s).to_string()).collect(),
            requires: pt.requires.iter().map(|s| (*s).to_string()).collect(),
            since: RustMinorVersion::new(pt.since.0, pt.since.1),
            edition: pt.edition.map(str::parse).transpose()?,
            confidence: pt.confidence.parse()?,
            status: pt.status.parse()?,
            default: pt.default.parse()?,
            behavior: BehaviorSpec::from_precomputed(pt.behavior),
            summary: pt.summary.to_string(),
            explanation: pt.explanation.map(str::to_string),
            keep_when: pt.keep_when.map(str::to_string),
            check_message: pt.check_message.map(str::to_string),
            verified_by: pt.verified_by.map(str::parse).transpose()?,
            files: pt.files.iter().map(|s| (*s).to_string()).collect(),
            exclude_files: pt.exclude_files.iter().map(|s| (*s).to_string()).collect(),
            pattern: pt.pattern.to_string(),
            replacement: pt.replacement.map(str::to_string),
        })
    }
}

/// Top-level `catalog/text-rules.toml` document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TextRulesFile {
    #[serde(default, rename = "rule")]
    pub rules: Vec<TextRuleSpec>,
}

impl TextRulesFile {
    pub(crate) fn parse_toml(raw: &str) -> Result<Self, String> {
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

#[derive(Debug)]
struct CompiledTextGlobs {
    include_globs: GlobSet,
    exclude_globs: GlobSet,
}

#[derive(Debug, Clone)]
pub struct CompiledTextRule {
    pub spec: TextRuleSpec,
    globs: Arc<OnceLock<CompiledTextGlobs>>,
    regex: Arc<OnceLock<Regex>>,
    can_match_rs: bool,
    matches_all_rs: bool,
}

fn glob_pattern_can_match_rs(pattern: &str) -> bool {
    let file_part = pattern.rsplit('/').next().unwrap_or(pattern);
    if file_part.ends_with(".rs") {
        return true;
    }
    if let Some((_, ext)) = file_part.rsplit_once('.') {
        if !ext.is_empty() && !ext.contains(['*', '?', '[', ']', '{', '}']) {
            return false;
        }
    } else if !file_part.contains(['*', '?', '[', ']', '{', '}']) {
        return false;
    }
    true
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
        let can_match_rs = spec.files.iter().any(|f| glob_pattern_can_match_rs(f));
        let matches_all_rs =
            spec.exclude_files.is_empty() && spec.files.iter().any(|f| f == "*.rs" || f == "*");

        let globs_cell = OnceLock::new();
        let _ = globs_cell.set(CompiledTextGlobs {
            include_globs,
            exclude_globs,
        });
        let regex_cell = OnceLock::new();
        let _ = regex_cell.set(regex);

        Ok(Self {
            spec: spec.clone(),
            globs: Arc::new(globs_cell),
            regex: Arc::new(regex_cell),
            can_match_rs,
            matches_all_rs,
        })
    }

    /// Fast startup loader for built-in precompiled text rules; compiles `GlobSet` and `Regex` lazily
    /// on first use so scans with no matching non-Rust files avoid regex/glob compilation overhead.
    pub(crate) fn from_precomputed_lazy(
        pt: &cargo_modernize_catalog::PrecomputedTextRule,
    ) -> Result<Self, String> {
        let spec = TextRuleSpec::from_precomputed(pt)?;
        let can_match_rs = spec.files.iter().any(|f| glob_pattern_can_match_rs(f));
        let matches_all_rs =
            spec.exclude_files.is_empty() && spec.files.iter().any(|f| f == "*.rs" || f == "*");
        Ok(Self {
            spec,
            globs: Arc::new(OnceLock::new()),
            regex: Arc::new(OnceLock::new()),
            can_match_rs,
            matches_all_rs,
        })
    }

    #[inline]
    pub(crate) fn can_match_rs_path(&self) -> bool {
        self.can_match_rs
    }

    fn globs(&self) -> &CompiledTextGlobs {
        self.globs.get_or_init(|| CompiledTextGlobs {
            include_globs: build_file_globset(&self.spec.files, &self.spec.id)
                .expect("built-in text rule include_globs validated by catalog"),
            exclude_globs: build_file_globset(&self.spec.exclude_files, &self.spec.id)
                .expect("built-in text rule exclude_globs validated by catalog"),
        })
    }

    fn regex(&self) -> &Regex {
        self.regex.get_or_init(|| {
            Regex::new(&self.spec.pattern).expect("built-in text rule regex validated by catalog")
        })
    }

    pub(crate) fn matches_rel_path(&self, rel_path_unix: &str) -> bool {
        let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
        if is_hard_excluded_from_text_rules(file_name) {
            return false;
        }
        if file_name.ends_with(".rs") {
            if self.matches_all_rs {
                return true;
            }
            if !self.can_match_rs {
                return false;
            }
        }
        let globs = self.globs();
        if !self.spec.exclude_files.is_empty()
            && (globs.exclude_globs.is_match(rel_path_unix)
                || globs.exclude_globs.is_match(file_name))
        {
            return false;
        }
        globs.include_globs.is_match(rel_path_unix) || globs.include_globs.is_match(file_name)
    }

    pub(crate) fn is_excluded_by_rule_globs(&self, rel_path_unix: &str) -> bool {
        if self.spec.exclude_files.is_empty() {
            return false;
        }
        let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
        let globs = self.globs();
        globs.exclude_globs.is_match(rel_path_unix) || globs.exclude_globs.is_match(file_name)
    }

    #[inline]
    pub(crate) fn is_match(&self, raw_text: &str) -> bool {
        self.regex().is_match(raw_text)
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
pub(crate) fn is_hard_excluded_from_text_rules(file_name: &str) -> bool {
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

fn uses_hash_line_comments(rel_path_unix: &str) -> bool {
    let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
    matches!(
        file_name,
        "Makefile" | "GNUmakefile" | "justfile" | "Justfile" | ".justfile"
    ) || file_name.ends_with(".yml")
        || file_name.ends_with(".yaml")
        || file_name.ends_with(".mk")
        || file_name.ends_with(".just")
        || file_name.ends_with(".sh")
        || file_name.ends_with(".bash")
        || file_name.ends_with(".zsh")
}

fn is_in_hash_comment(raw_text: &str, byte_pos: usize) -> bool {
    let prefix = &raw_text[..byte_pos.min(raw_text.len())];
    let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
    let bytes = &prefix.as_bytes()[line_start..];
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'\\' if i + 1 < bytes.len() => {
                i += 2;
                continue;
            }
            b'#' => {
                let prev = i.checked_sub(1).map(|p| bytes[p]);
                if prev.is_none() || matches!(prev, Some(b' ' | b'\t' | b';')) {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

pub(crate) fn scan_text_file(
    raw_text: &str,
    rel_path_unix: &str,
    effective_msrv: RustMinorVersion,
    effective_edition: Option<RustEdition>,
    msrv_reliable: bool,
    rules: &[&CompiledTextRule],
) -> Vec<TextFinding> {
    let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
    if is_hard_excluded_from_text_rules(file_name) {
        return Vec::new();
    }

    let eligible: Vec<&CompiledTextRule> = rules
        .iter()
        .copied()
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

    let check_hash_comments = uses_hash_line_comments(rel_path_unix);
    let mut line_index: Option<LineIndex> = None;
    let mut out = Vec::new();

    for rule in eligible {
        for caps in rule.regex().captures_iter(raw_text) {
            let Some(m) = caps.get(0) else {
                continue;
            };
            let disk_range = m.start()..m.end();
            if disk_range.is_empty() {
                continue;
            }
            if check_hash_comments
                && (is_in_hash_comment(raw_text, disk_range.start)
                    || is_in_hash_comment(raw_text, disk_range.end.saturating_sub(1)))
            {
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

            let li = line_index.get_or_insert_with(|| LineIndex::new(raw_text));
            let start = li.line_col(raw_text, disk_range.start);
            let end = li.line_col(raw_text, disk_range.end);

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
        assert!(is_hard_excluded_from_text_rules("foo.stderr"));
        assert!(is_hard_excluded_from_text_rules("a.snap"));
        assert!(is_hard_excluded_from_text_rules("a.snap.new"));
        assert!(is_hard_excluded_from_text_rules("a.expect"));
        assert!(is_hard_excluded_from_text_rules("Cargo.toml"));
        assert!(!is_hard_excluded_from_text_rules("Makefile"));
    }

    #[test]
    fn cargo_build_warnings_ignores_comments_and_other_vars_and_matches_deny() {
        let tf = TextRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_TEXT_RULES_TOML)
            .expect("parse embedded text-rules.toml");
        let compiled = tf.compile_all().expect("compile text rules");
        let refs: Vec<&CompiledTextRule> = compiled
            .iter()
            .filter(|r| r.spec.id == "cargo-build-warnings")
            .collect();
        assert_eq!(refs.len(), 1);

        let yml = "\
env:
  # Previously we used RUSTFLAGS=\"-Dwarnings\"
  # RUSTFLAGS: \"-D warnings\"
  MY_RUSTFLAGS: \"-Dwarnings\"
  RUSTDOCFLAGS: \"-Dwarnings\"
  RUSTFLAGS: -W clippy::all # previously -Dwarnings
  RUSTFLAGS: \"-Dwarnings\" # inline comment
  RUSTFLAGS: \"--deny warnings\"
  RUSTFLAGS: \"--deny=warnings\"
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS: \"-D warnings\"
  CARGO_BUILD_RUSTFLAGS: \"-Dwarnings\"
";
        let findings = scan_text_file(
            yml,
            ".github/workflows/ci.yml",
            RustMinorVersion::new(1, 100),
            Some(RustEdition::Edition2024),
            true,
            &refs,
        );
        let lines: Vec<usize> = findings.iter().map(|f| f.start.line).collect();
        assert_eq!(lines, vec![7, 8, 9, 10, 11]);

        let makefile = "\
RUSTFLAGS := -W clippy::all # no -Dwarnings here
RUSTFLAGS := \"-Dwarnings\"
RUSTFLAGS ?= \"--deny=warnings\"
RUSTFLAGS += \"-D warnings\"
";
        let mk_findings = scan_text_file(
            makefile,
            "Makefile",
            RustMinorVersion::new(1, 100),
            Some(RustEdition::Edition2024),
            true,
            &refs,
        );
        let mk_lines: Vec<usize> = mk_findings.iter().map(|f| f.start.line).collect();
        assert_eq!(mk_lines, vec![2, 3, 4]);
    }

    #[test]
    fn precomputed_builtin_text_rules_compile_globs_and_regex_cleanly() {
        let tf = TextRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_TEXT_RULES_TOML)
            .expect("parse embedded text-rules.toml");
        assert_eq!(
            cargo_modernize_catalog::PRECOMPUTED_TEXT_RULES.len(),
            tf.rules.len()
        );
        for (pt, raw_spec) in cargo_modernize_catalog::PRECOMPUTED_TEXT_RULES
            .iter()
            .zip(&tf.rules)
        {
            let lazy =
                CompiledTextRule::from_precomputed_lazy(pt).expect("load precomputed text rule");
            assert_eq!(lazy.spec.id, raw_spec.id);
            assert_eq!(lazy.spec.pattern, raw_spec.pattern);
            // Force lazy compilation of both `GlobSet`s and `Regex`.
            let _ = lazy.globs();
            let _ = lazy.regex();
            let eager = CompiledTextRule::compile(raw_spec).expect("eager compile");
            assert_eq!(lazy.can_match_rs, eager.can_match_rs);
            assert_eq!(lazy.matches_all_rs, eager.matches_all_rs);
            for sample in [
                "src/lib.rs",
                "Makefile",
                ".github/workflows/ci.yml",
                "README.md",
                "foo.json",
            ] {
                assert_eq!(
                    lazy.matches_rel_path(sample),
                    eager.matches_rel_path(sample),
                    "path match mismatch on `{sample}` for rule `{}`",
                    lazy.spec.id
                );
            }
        }
    }
}
