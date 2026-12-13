//! Non-Rust text modernization rules (`catalog/text-rules.toml`) with hard safety exclusions for
//! `Cargo.toml`, `.rs` outside module trees, and snapshot/reference outputs.

use crate::fs_util::{MAX_FILE_BYTES, read_bounded_utf8, strip_utf8_bom};
use crate::inventory::RustMinorVersion;
use crate::rule::{
    Applicability, BehaviorSpec, Confidence, RuleDefault, RuleStatus, UNPINNED_MSRV_NOTE,
    VerifiedBy,
};
use crate::syntax_adapter::{LineCol, LineIndex, RustEdition};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, OnceLock};

const MAX_TEXT_RULE_GLOBS: usize = 64;
const REGEX_SIZE_LIMIT_BYTES: usize = 2 * 1024 * 1024;
const REGEX_DFA_SIZE_LIMIT_BYTES: usize = 2 * 1024 * 1024;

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
    #[must_use]
    pub(crate) fn from_precomputed(pt: &cargo_modernize_catalog::PrecomputedTextRule) -> Self {
        Self {
            id: pt.id.to_string(),
            aliases: pt.aliases.iter().map(|s| (*s).to_string()).collect(),
            requires: pt.requires.iter().map(|s| (*s).to_string()).collect(),
            since: RustMinorVersion::new(pt.since.0, pt.since.1),
            edition: pt.edition.map(RustEdition::from),
            confidence: pt.confidence.into(),
            status: pt.status.into(),
            default: pt.default.into(),
            behavior: BehaviorSpec::from_precomputed(pt.behavior),
            summary: pt.summary.to_string(),
            explanation: pt.explanation.map(str::to_string),
            keep_when: pt.keep_when.map(str::to_string),
            check_message: pt.check_message.map(str::to_string),
            verified_by: pt.verified_by.map(VerifiedBy::from),
            files: pt.files.iter().map(|s| (*s).to_string()).collect(),
            exclude_files: pt.exclude_files.iter().map(|s| (*s).to_string()).collect(),
            pattern: pt.pattern.to_string(),
            replacement: pt.replacement.map(str::to_string),
        }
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
        toml::from_str(strip_utf8_bom(raw))
            .map_err(|e| format!("failed to parse text-rules.toml: {e}"))
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = read_bounded_utf8(path, MAX_FILE_BYTES)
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

/// Zero-regex/zero-GlobSet fast path for simple file globs (exact file names, `*.ext`, and
/// single-`*` `prefix*suffix` patterns), matching `globset::Glob::new` (`literal_separator = false`)
/// identically against `rel_path_unix` or `file_name`.
#[derive(Debug, Clone)]
enum FastGlobPattern {
    ExactName(String),
    WildcardSuffix(String),
    PrefixWildcardSuffix { prefix: String, suffix: String },
}

impl FastGlobPattern {
    fn try_parse(pattern: &str) -> Option<Self> {
        const META: [char; 6] = ['?', '[', ']', '{', '}', '\\'];
        if pattern.contains(META) {
            return None;
        }
        let mut star_indices = pattern.match_indices('*').map(|(i, _)| i);
        let Some(star_pos) = star_indices.next() else {
            if pattern.contains('/') {
                return None;
            }
            return Some(Self::ExactName(pattern.to_string()));
        };
        if star_indices.next().is_some() {
            return None;
        }
        let prefix = &pattern[..star_pos];
        let suffix = &pattern[star_pos + 1..];
        if prefix.is_empty() && !suffix.contains('/') {
            return Some(Self::WildcardSuffix(suffix.to_string()));
        }
        Some(Self::PrefixWildcardSuffix {
            prefix: prefix.to_string(),
            suffix: suffix.to_string(),
        })
    }

    #[inline]
    fn matches(&self, rel_path_unix: &str, file_name: &str) -> bool {
        match self {
            Self::ExactName(name) => file_name == name,
            Self::WildcardSuffix(suffix) => file_name.ends_with(suffix.as_str()),
            Self::PrefixWildcardSuffix { prefix, suffix } => {
                let min_len = prefix.len() + suffix.len();
                let check = |s: &str| {
                    s.len() >= min_len
                        && s.starts_with(prefix.as_str())
                        && s.ends_with(suffix.as_str())
                };
                check(rel_path_unix) || check(file_name)
            }
        }
    }
}

fn compile_fast_patterns(patterns: &[String]) -> Option<Vec<FastGlobPattern>> {
    patterns
        .iter()
        .map(|p| FastGlobPattern::try_parse(p))
        .collect()
}

/// Conservatively extracts required ASCII literal substrings (`len >= 3`) guaranteed to appear in
/// every match of `pattern`, allowing fast `str::contains` rejection before compiling `Regex`.
/// Returns an empty `Vec` on any flag group (other than `(?:`), top-level `|`, nested char class,
/// unicode/hex escape, or non-ASCII byte so false negatives are impossible.
fn extract_required_literals(pattern: &str) -> Vec<String> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut in_class = false;
    let mut class_first = false;
    let mut cur = String::new();
    let mut out: Vec<String> = Vec::new();

    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if cur.len() >= 3 {
            out.push(std::mem::take(cur));
        } else {
            cur.clear();
        }
    };

    while i < len {
        let b = bytes[i];
        if !b.is_ascii() {
            return Vec::new();
        }
        if in_class {
            if b == b'\\' {
                i += 2;
                class_first = false;
                continue;
            }
            if b == b'[' {
                return Vec::new();
            }
            if b == b']' && !class_first {
                in_class = false;
            } else {
                class_first = false;
            }
            i += 1;
            continue;
        }

        match b {
            b'\\' => {
                if paren_depth == 0 {
                    flush(&mut cur, &mut out);
                }
                let Some(&next) = bytes.get(i + 1) else {
                    return Vec::new();
                };
                if !next.is_ascii() || matches!(next, b'p' | b'P' | b'x' | b'u' | b'U') {
                    return Vec::new();
                }
                i += 2;
            }
            b'[' => {
                if paren_depth == 0 {
                    flush(&mut cur, &mut out);
                }
                in_class = true;
                class_first = true;
                i += 1;
                if bytes.get(i) == Some(&b'^') {
                    i += 1;
                }
            }
            b'(' => {
                if paren_depth == 0 {
                    flush(&mut cur, &mut out);
                }
                if bytes.get(i + 1) == Some(&b'?') {
                    if bytes.get(i + 2) != Some(&b':') {
                        return Vec::new();
                    }
                    i += 3;
                } else {
                    i += 1;
                }
                paren_depth += 1;
            }
            b')' => {
                if paren_depth == 0 {
                    return Vec::new();
                }
                paren_depth -= 1;
                i += 1;
            }
            b'|' => {
                if paren_depth == 0 {
                    return Vec::new();
                }
                i += 1;
            }
            b'?' | b'*' => {
                if paren_depth == 0 {
                    cur.pop();
                    flush(&mut cur, &mut out);
                }
                i += 1;
            }
            b'{' => {
                if paren_depth == 0 {
                    cur.pop();
                    flush(&mut cur, &mut out);
                }
                let Some(close) = bytes[i + 1..].iter().position(|&c| c == b'}') else {
                    return Vec::new();
                };
                i += close + 2;
            }
            b'+' | b'.' | b'^' | b'$' => {
                if paren_depth == 0 {
                    flush(&mut cur, &mut out);
                }
                i += 1;
            }
            _ => {
                if paren_depth == 0 {
                    cur.push(b as char);
                }
                i += 1;
            }
        }
    }
    if paren_depth != 0 || in_class {
        return Vec::new();
    }
    flush(&mut cur, &mut out);
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

#[derive(Debug, Clone)]
pub struct CompiledTextRule {
    pub spec: TextRuleSpec,
    globs: Arc<OnceLock<Result<CompiledTextGlobs, String>>>,
    regex: Arc<OnceLock<Result<Regex, String>>>,
    include_fast: Option<Vec<FastGlobPattern>>,
    exclude_fast: Option<Vec<FastGlobPattern>>,
    required_literals: Vec<String>,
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

fn validate_text_rule_spec(spec: &TextRuleSpec) -> Result<(), String> {
    if spec.files.is_empty() {
        return Err(format!(
            "text rule `{}` must specify non-empty `files`",
            spec.id
        ));
    }
    if spec.files.len() > MAX_TEXT_RULE_GLOBS {
        return Err(format!(
            "text rule `{}` exceeds the {MAX_TEXT_RULE_GLOBS}-glob limit in `files`",
            spec.id
        ));
    }
    if spec.exclude_files.len() > MAX_TEXT_RULE_GLOBS {
        return Err(format!(
            "text rule `{}` exceeds the {MAX_TEXT_RULE_GLOBS}-glob limit in `exclude-files`",
            spec.id
        ));
    }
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
    Ok(())
}

fn compile_bounded_regex(pattern: &str, rule_id: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT_BYTES)
        .build()
        .map_err(|e| format!("invalid regex in text rule `{rule_id}`: {e}"))
}

impl CompiledTextRule {
    fn from_spec_parts(
        spec: TextRuleSpec,
        globs: OnceLock<Result<CompiledTextGlobs, String>>,
        regex: OnceLock<Result<Regex, String>>,
    ) -> Self {
        let include_fast = compile_fast_patterns(&spec.files);
        let exclude_fast = compile_fast_patterns(&spec.exclude_files);
        let required_literals = extract_required_literals(&spec.pattern);
        let can_match_rs = spec.files.iter().any(|f| glob_pattern_can_match_rs(f));
        let matches_all_rs =
            spec.exclude_files.is_empty() && spec.files.iter().any(|f| f == "*.rs" || f == "*");
        Self {
            spec,
            globs: Arc::new(globs),
            regex: Arc::new(regex),
            include_fast,
            exclude_fast,
            required_literals,
            can_match_rs,
            matches_all_rs,
        }
    }

    pub fn compile(spec: &TextRuleSpec) -> Result<Self, String> {
        validate_text_rule_spec(spec)?;

        let include_globs = build_file_globset(&spec.files, &spec.id)?;
        let exclude_globs = build_file_globset(&spec.exclude_files, &spec.id)?;
        let regex = compile_bounded_regex(&spec.pattern, &spec.id)?;
        let globs_cell = OnceLock::new();
        let _ = globs_cell.set(Ok(CompiledTextGlobs {
            include_globs,
            exclude_globs,
        }));
        let regex_cell = OnceLock::new();
        let _ = regex_cell.set(Ok(regex));

        Ok(Self::from_spec_parts(spec.clone(), globs_cell, regex_cell))
    }

    /// Fast startup loader for built-in precompiled text rules; compiles `GlobSet` and `Regex` lazily
    /// on first use so scans with no matching non-Rust files avoid regex/glob compilation overhead.
    pub(crate) fn from_precomputed_lazy(
        pt: &cargo_modernize_catalog::PrecomputedTextRule,
    ) -> Result<Self, String> {
        let spec = TextRuleSpec::from_precomputed(pt);
        validate_text_rule_spec(&spec)?;
        Ok(Self::from_spec_parts(
            spec,
            OnceLock::new(),
            OnceLock::new(),
        ))
    }

    #[inline]
    pub(crate) fn can_match_rs_path(&self) -> bool {
        self.can_match_rs
    }

    fn try_globs(&self) -> Result<&CompiledTextGlobs, &str> {
        self.globs
            .get_or_init(|| {
                Ok(CompiledTextGlobs {
                    include_globs: build_file_globset(&self.spec.files, &self.spec.id)?,
                    exclude_globs: build_file_globset(&self.spec.exclude_files, &self.spec.id)?,
                })
            })
            .as_ref()
            .map_err(String::as_str)
    }

    fn try_regex(&self) -> Result<&Regex, &str> {
        self.regex
            .get_or_init(|| compile_bounded_regex(&self.spec.pattern, &self.spec.id))
            .as_ref()
            .map_err(String::as_str)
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
        if self.is_excluded_by_rule_globs_with_name(rel_path_unix, file_name) {
            return false;
        }
        match self.include_fast.as_deref() {
            Some(pats) => pats.iter().any(|p| p.matches(rel_path_unix, file_name)),
            None => self.try_globs().is_ok_and(|globs| {
                globs.include_globs.is_match(rel_path_unix)
                    || globs.include_globs.is_match(file_name)
            }),
        }
    }

    fn is_excluded_by_rule_globs_with_name(&self, rel_path_unix: &str, file_name: &str) -> bool {
        if self.spec.exclude_files.is_empty() {
            return false;
        }
        match self.exclude_fast.as_deref() {
            Some(pats) => pats.iter().any(|p| p.matches(rel_path_unix, file_name)),
            None => match self.try_globs() {
                Ok(globs) => {
                    globs.exclude_globs.is_match(rel_path_unix)
                        || globs.exclude_globs.is_match(file_name)
                }
                Err(_) => true,
            },
        }
    }

    pub(crate) fn is_excluded_by_rule_globs(&self, rel_path_unix: &str) -> bool {
        if self.spec.exclude_files.is_empty() {
            return false;
        }
        let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
        self.is_excluded_by_rule_globs_with_name(rel_path_unix, file_name)
    }

    #[inline]
    pub(crate) fn passes_literal_prefilter(&self, raw_text: &str) -> bool {
        self.required_literals
            .iter()
            .all(|lit| raw_text.contains(lit.as_str()))
    }

    #[inline]
    pub(crate) fn is_match(&self, raw_text: &str) -> bool {
        let body = strip_utf8_bom(raw_text);
        self.passes_literal_prefilter(body) && self.try_regex().is_ok_and(|re| re.is_match(body))
    }
}

fn build_file_globset(patterns: &[String], rule_id: &str) -> Result<GlobSet, String> {
    if patterns.len() > MAX_TEXT_RULE_GLOBS {
        return Err(format!(
            "text rule `{rule_id}` exceeds the {MAX_TEXT_RULE_GLOBS}-glob limit"
        ));
    }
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
/// - Historical release notes (`CHANGELOG*`, `RELEASES*`)
/// - `trybuild` / `ui_test` / `insta` snapshot & reference outputs:
///   `*.stderr`, `*.stdout`, `*.snap`, `*.snap.new`, `*.expect`
pub(crate) fn is_hard_excluded_from_text_rules(file_name: &str) -> bool {
    if matches!(file_name, "Cargo.toml" | "Cargo.lock") {
        return true;
    }
    if is_changelog_or_releases_doc(file_name) {
        return true;
    }
    file_name.ends_with(".stderr")
        || file_name.ends_with(".stdout")
        || file_name.ends_with(".snap")
        || file_name.ends_with(".snap.new")
        || file_name.ends_with(".expect")
}

fn is_changelog_or_releases_doc(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".md")
        .or_else(|| lower.strip_suffix(".markdown"))
        .or_else(|| lower.strip_suffix(".txt"))
        .or_else(|| lower.strip_suffix(".rst"))
        .unwrap_or(&lower);
    matches!(
        stem,
        "changelog" | "releases" | "release-notes" | "release_notes"
    ) || stem.starts_with("changelog-")
        || stem.starts_with("changelog_")
        || stem.starts_with("releases-")
        || stem.starts_with("releases_")
}

fn line_already_contains_replacement(
    raw_text: &str,
    disk_range: &Range<usize>,
    replacement: &str,
) -> bool {
    if replacement.is_empty() || raw_text.get(disk_range.clone()) == Some(replacement) {
        return false;
    }
    let start = disk_range.start.min(raw_text.len());
    let end = disk_range.end.min(raw_text.len());
    let line_start = raw_text[..start].rfind('\n').map_or(0, |i| i + 1);
    let line_end = raw_text[end..]
        .find('\n')
        .map_or(raw_text.len(), |i| end + i);
    raw_text[line_start..line_end].contains(replacement)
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
    let prefix = &raw_text.as_bytes()[..byte_pos.min(raw_text.len())];
    let line_start = prefix
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let bytes = &prefix[line_start..];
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
    let mut line_index = None;
    scan_text_file_with_index(
        raw_text,
        rel_path_unix,
        effective_msrv,
        effective_edition,
        msrv_reliable,
        rules,
        &mut line_index,
    )
}

pub(crate) fn scan_text_file_with_index(
    raw_text: &str,
    rel_path_unix: &str,
    effective_msrv: RustMinorVersion,
    effective_edition: Option<RustEdition>,
    msrv_reliable: bool,
    rules: &[&CompiledTextRule],
    line_index: &mut Option<LineIndex>,
) -> Vec<TextFinding> {
    let file_name = rel_path_unix.rsplit('/').next().unwrap_or(rel_path_unix);
    if is_hard_excluded_from_text_rules(file_name) {
        return Vec::new();
    }

    let body = strip_utf8_bom(raw_text);
    let bom_len = raw_text.len() - body.len();
    let check_hash_comments = uses_hash_line_comments(rel_path_unix);
    let mut out = Vec::new();

    for &rule in rules {
        if effective_msrv < rule.spec.since
            || !rule
                .spec
                .edition
                .is_none_or(|req| effective_edition.is_some_and(|ed| ed >= req))
            || !rule.matches_rel_path(rel_path_unix)
            || !rule.passes_literal_prefilter(body)
        {
            continue;
        }
        let Ok(re) = rule.try_regex() else {
            continue;
        };
        for caps in re.captures_iter(body) {
            let Some(m) = caps.get(0) else {
                continue;
            };
            if m.start() == m.end() {
                continue;
            }
            if check_hash_comments
                && (is_in_hash_comment(body, m.start())
                    || is_in_hash_comment(body, m.end().saturating_sub(1)))
            {
                continue;
            }
            let disk_range = (m.start() + bom_len)..(m.end() + bom_len);
            let suggested_replacement = rule.spec.replacement.as_ref().map(|rep_tpl| {
                let mut dst = String::new();
                caps.expand(rep_tpl, &mut dst);
                dst
            });
            if let Some(ref rep) = suggested_replacement
                && line_already_contains_replacement(raw_text, &disk_range, rep)
            {
                continue;
            }
            let mut notes = Vec::new();
            if let Some(ref cm) = rule.spec.check_message {
                notes.push(cm.clone());
            }
            if !msrv_reliable {
                notes.push(UNPINNED_MSRV_NOTE.to_string());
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
        let tf = TextRulesFile {
            rules: cargo_modernize_catalog::PRECOMPUTED_TEXT_RULES
                .iter()
                .map(TextRuleSpec::from_precomputed)
                .collect(),
        };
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
        assert_eq!(lines, vec![5, 7, 8, 9, 10, 11]);

        let makefile = "\
RUSTFLAGS := -W clippy::all # no -Dwarnings here
RUSTFLAGS := \"-Dwarnings\"
RUSTFLAGS ?= \"--deny=warnings\"
RUSTFLAGS += \"-D warnings\"
\tcargo clippy --workspace --all-targets -- -D warnings
\t# cargo clippy --workspace -- -D warnings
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
        assert_eq!(mk_lines, vec![2, 3, 4, 5]);
    }

    #[test]
    fn precomputed_builtin_text_rules_compile_globs_and_regex_cleanly() {
        let disk_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/text-rules.toml");
        let tf = TextRulesFile::load_from_path(&disk_path).expect("parse disk text-rules.toml");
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
            let _ = lazy.try_globs().expect("compile built-in globs");
            let _ = lazy.try_regex().expect("compile built-in regex");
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

    #[test]
    fn fast_path_matcher_and_literal_prefilter_match_globset_and_regex_semantics() {
        let tf = TextRulesFile {
            rules: cargo_modernize_catalog::PRECOMPUTED_TEXT_RULES
                .iter()
                .map(TextRuleSpec::from_precomputed)
                .collect(),
        };
        let samples = [
            "src/lib.rs",
            "Makefile",
            "sub/Makefile",
            "GNUmakefile",
            "ci/build.mk",
            "justfile",
            ".justfile",
            "tasks.just",
            ".github/workflows/ci.yml",
            ".github/workflows/ci.yaml",
            ".github/workflows/nested/ci.yml",
            ".github/workflows/.yml",
            "scripts/run.sh",
            "a/.sh",
            "a/h",
            "README.md",
            "foo.json",
            "tests/out.stderr",
            "Cargo.toml",
        ];

        for raw_spec in &tf.rules {
            let compiled = CompiledTextRule::compile(raw_spec).expect("compile");
            assert!(
                compiled.include_fast.is_some() && compiled.exclude_fast.is_some(),
                "built-in rule `{}` should use fast path matcher",
                compiled.spec.id
            );
            assert!(
                !compiled.required_literals.is_empty(),
                "built-in rule `{}` should have required literal prefilter",
                compiled.spec.id
            );
            let globs = compiled.try_globs().expect("compiled globs");
            for sample in samples {
                let file_name = sample.rsplit('/').next().unwrap_or(sample);
                let expected = !is_hard_excluded_from_text_rules(file_name)
                    && !(!raw_spec.exclude_files.is_empty()
                        && (globs.exclude_globs.is_match(sample)
                            || globs.exclude_globs.is_match(file_name)))
                    && (globs.include_globs.is_match(sample)
                        || globs.include_globs.is_match(file_name));
                assert_eq!(
                    compiled.matches_rel_path(sample),
                    expected,
                    "FastPathMatcher mismatch on `{sample}` for `{}`",
                    compiled.spec.id
                );
            }
        }

        let p = FastGlobPattern::try_parse("a*a").expect("parse a*a");
        assert!(!p.matches("a", "a"));
        assert!(p.matches("aa", "aa"));
        assert!(p.matches("aba", "aba"));

        assert_eq!(
            extract_required_literals("--nocapture\\b"),
            vec!["--nocapture"]
        );
        assert!(extract_required_literals("(?i)RUSTFLAGS").is_empty());
        assert!(extract_required_literals("(?x)RUSTFLAGS").is_empty());
        assert!(extract_required_literals("foo|bar").is_empty());
        assert!(extract_required_literals("\\p{Greek}abc").is_empty());
        assert_eq!(extract_required_literals("[^^]abc"), vec!["abc"]);
        assert_eq!(extract_required_literals("[^]]abc"), vec!["abc"]);
        assert_eq!(extract_required_literals("ab?cde"), vec!["cde"]);
    }

    #[test]
    fn libtest_no_capture_skips_changelogs_and_cooccurring_replacement_lines() {
        let tf = TextRulesFile {
            rules: cargo_modernize_catalog::PRECOMPUTED_TEXT_RULES
                .iter()
                .map(TextRuleSpec::from_precomputed)
                .collect(),
        };
        let raw = tf
            .rules
            .iter()
            .find(|r| r.id == "libtest-no-capture")
            .expect("libtest-no-capture present");
        assert_eq!(raw.confidence, Confidence::Check);
        let compiled = CompiledTextRule::compile(raw).expect("compile");
        assert!(!compiled.matches_rel_path("CHANGELOG.md"));
        assert!(!compiled.matches_rel_path("docs/RELEASES.md"));
        assert!(!compiled.matches_rel_path("RELEASE-NOTES.md"));
        assert!(compiled.matches_rel_path("README.md"));

        let rs_src = r#"pub fn parse(arg: &str) -> bool {
    let dual = arg == "--nocapture" || arg == "--no-capture";
    let old = "--nocapture";
    dual || !old.is_empty()
}
"#;
        let hits = scan_text_file(
            rs_src,
            "src/lib.rs",
            RustMinorVersion::new(1, 88),
            Some(RustEdition::Edition2024),
            true,
            &[&compiled],
        );
        assert_eq!(
            hits.len(),
            1,
            "co-occurring --no-capture line must be skipped"
        );
        assert_eq!(hits[0].start.line, 3);
        assert_eq!(hits[0].applicability, Some(Applicability::MaybeIncorrect));
    }

    #[test]
    fn enforces_glob_count_and_regex_size_limits_and_handles_utf8_bom() {
        let base_spec = TextRuleSpec {
            id: "test-bounds".to_string(),
            aliases: Vec::new(),
            requires: Vec::new(),
            since: RustMinorVersion::new(1, 80),
            edition: None,
            confidence: Confidence::Check,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            behavior: BehaviorSpec::None,
            summary: "summary".to_string(),
            explanation: None,
            keep_when: None,
            check_message: None,
            verified_by: None,
            files: vec!["*.yml".to_string()],
            exclude_files: Vec::new(),
            pattern: r"^RUSTFLAGS=-Dwarnings".to_string(),
            replacement: None,
        };

        let mut too_many_globs = base_spec.clone();
        too_many_globs.files = (0..=MAX_TEXT_RULE_GLOBS)
            .map(|i| format!("file_{i}.txt"))
            .collect();
        let glob_err = CompiledTextRule::compile(&too_many_globs)
            .expect_err("excessive file glob count must be rejected");
        assert!(glob_err.contains("glob limit"), "got: {glob_err}");

        let mut oversized_regex = base_spec.clone();
        oversized_regex.pattern = "a{1000000}".to_string();
        let re_err = CompiledTextRule::compile(&oversized_regex)
            .expect_err("regex exceeding size_limit must be rejected");
        assert!(re_err.contains("invalid regex"), "got: {re_err}");

        let compiled = CompiledTextRule::compile(&base_spec).expect("valid bounded rule");
        let bom_hit = "\u{FEFF}RUSTFLAGS=-Dwarnings\n";
        assert!(compiled.is_match(bom_hit));
        let findings = scan_text_file(
            bom_hit,
            ".github/workflows/ci.yml",
            RustMinorVersion::new(1, 85),
            Some(RustEdition::Edition2024),
            true,
            &[&compiled],
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].byte_range, 3..bom_hit.len() - 1);
        assert_eq!(
            &bom_hit[findings[0].byte_range.clone()],
            "RUSTFLAGS=-Dwarnings"
        );

        let comment_rule = CompiledTextRule::compile(&TextRuleSpec {
            pattern: r"RUSTFLAGS=-Dwarnings".to_string(),
            ..base_spec
        })
        .expect("compile comment rule");
        let bom_comment = "\u{FEFF}# RUSTFLAGS=-Dwarnings\n";
        let comment_hits = scan_text_file(
            bom_comment,
            ".github/workflows/ci.yml",
            RustMinorVersion::new(1, 85),
            Some(RustEdition::Edition2024),
            true,
            &[&comment_rule],
        );
        assert!(
            comment_hits.is_empty(),
            "leading UTF-8 BOM must not defeat line-1 hash comment filtering"
        );

        let td = tempfile::TempDir::new().expect("temp dir");
        let bom_toml = td.path().join("text-rules.toml");
        std::fs::write(&bom_toml, "\u{FEFF}").expect("write empty BOM toml");
        let parsed = TextRulesFile::load_from_path(&bom_toml).expect("BOM toml should parse");
        assert!(parsed.rules.is_empty());

        let huge_toml = td.path().join("huge.toml");
        std::fs::write(&huge_toml, vec![b' '; MAX_FILE_BYTES + 1]).expect("write oversized file");
        let load_err = TextRulesFile::load_from_path(&huge_toml)
            .expect_err("oversized text-rules.toml must fail closed");
        assert!(load_err.contains("limit"), "got: {load_err}");

        let multibyte_rule = CompiledTextRule::compile(&TextRuleSpec {
            id: "test-multibyte-tail".to_string(),
            aliases: vec![],
            requires: vec![],
            since: RustMinorVersion::new(1, 56),
            edition: None,
            confidence: Confidence::Exact,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            behavior: BehaviorSpec::None,
            summary: "multibyte tail".to_string(),
            explanation: None,
            keep_when: None,
            check_message: None,
            verified_by: None,
            files: vec!["*.yml".to_string()],
            exclude_files: vec![],
            pattern: r"foo.*".to_string(),
            replacement: None,
        })
        .expect("compile multibyte rule");
        let yml = "foo🦀\n# foo🦀\n";
        let mb_hits = scan_text_file(
            yml,
            ".github/workflows/ci.yml",
            RustMinorVersion::new(1, 85),
            Some(RustEdition::Edition2024),
            true,
            &[&multibyte_rule],
        );
        assert_eq!(mb_hits.len(), 1);
        assert_eq!(&yml[mb_hits[0].byte_range.clone()], "foo🦀");
    }
}
