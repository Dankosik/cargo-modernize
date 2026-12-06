//! Declarative rule passport schema (`RuleMeta`), executable `CompiledRule`, load-time validation,
//! and `InventoryIndex` metadata derivation.

use crate::context::TargetKind;
use crate::inventory::{
    CrateTier, EditionChangeEntry, EditionInventoryFile, EntryKind, InventoryEntry, InventoryFile,
    InventoryItem, ItemKind, RustMinorVersion, TriageHint,
};
use crate::rules::RuleSpec;
use crate::syntax_adapter::{RustEdition, strip_raw_ident};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

/// Standard check note attached to findings whenever a crate's MSRV is unpinned/inferred.
pub(crate) const UNPINNED_MSRV_NOTE: &str = "raises minimum supported Rust version (unpinned MSRV)";

/// Rustc/rustfix suggestion applicability vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Applicability {
    MachineApplicable,
    MaybeIncorrect,
    HasPlaceholders,
    Unspecified,
}

impl Applicability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineApplicable => "MachineApplicable",
            Self::MaybeIncorrect => "MaybeIncorrect",
            Self::HasPlaceholders => "HasPlaceholders",
            Self::Unspecified => "Unspecified",
        }
    }
}

impl FromStr for Applicability {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "MachineApplicable" => Ok(Self::MachineApplicable),
            "MaybeIncorrect" => Ok(Self::MaybeIncorrect),
            "HasPlaceholders" => Ok(Self::HasPlaceholders),
            "Unspecified" => Ok(Self::Unspecified),
            other => Err(format!("invalid applicability `{other}`")),
        }
    }
}

/// Detection class distinguishing syntax-decidable rules from type-dependent guidelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleClass {
    /// Pure syntax/scope/manifest/text rule decidable without compiler type information.
    C1,
    /// Type-dependent idiom with safe, high-signal CST advisory or compiler-checked hint.
    C3,
    /// Requires full compiler `TyCtxt`/HIR (knowledge & AI guideline only; upstream candidate for `rust-clippy`).
    C4,
}

impl RuleClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C1 => "c1",
            Self::C3 => "c3",
            Self::C4 => "c4",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::C1 => "C1",
            Self::C3 => "C3",
            Self::C4 => "C4",
        }
    }
}

impl fmt::Display for RuleClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for RuleClass {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "c1" => Ok(Self::C1),
            "c3" => Ok(Self::C3),
            "c4" => Ok(Self::C4),
            other => Err(format!("invalid rule class `{other}` (expected c1|c3|c4)")),
        }
    }
}

/// Relative modernization impact for prioritizing `cargo modernize guidelines list`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum RuleImpact {
    Low,
    #[default]
    Medium,
    High,
}

impl RuleImpact {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

impl fmt::Display for RuleImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuleImpact {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "high" => Ok(Self::High),
            "medium" | "med" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            other => Err(format!(
                "invalid rule impact `{other}` (expected high|medium|low)"
            )),
        }
    }
}

/// Execution track for a declarative catalog passport.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum RuleTrackKind {
    #[default]
    RustAst,
    Manifest,
    Text,
    GuidelineOnly,
}

impl RuleTrackKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustAst => "rust-ast",
            Self::Manifest => "manifest",
            Self::Text => "text",
            Self::GuidelineOnly => "guideline-only",
        }
    }
}

impl FromStr for RuleTrackKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "rust-ast" => Ok(Self::RustAst),
            "manifest" => Ok(Self::Manifest),
            "text" => Ok(Self::Text),
            "guideline-only" => Ok(Self::GuidelineOnly),
            other => Err(format!("invalid rule track `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Exact,
    Check,
}

impl FromStr for Confidence {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "exact" => Ok(Self::Exact),
            "check" => Ok(Self::Check),
            other => Err(format!("invalid confidence `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    Preview,
    Stable,
}

impl FromStr for RuleStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "preview" => Ok(Self::Preview),
            "stable" => Ok(Self::Stable),
            other => Err(format!("invalid status `{other}`")),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum RuleDefault {
    #[default]
    On,
    Off,
}

impl FromStr for RuleDefault {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            other => Err(format!("invalid default `{other}`")),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum SemverImpact {
    #[default]
    None,
    Breaking,
    Commitment,
}

impl FromStr for SemverImpact {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "none" => Ok(Self::None),
            "breaking" => Ok(Self::Breaking),
            "commitment" => Ok(Self::Commitment),
            other => Err(format!("invalid semver impact `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedBy {
    Build,
    Reading,
}

impl FromStr for VerifiedBy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "build" => Ok(Self::Build),
            "reading" => Ok(Self::Reading),
            other => Err(format!("invalid verified-by `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClippyRelation {
    SameFix,
    Risk,
}

impl FromStr for ClippyRelation {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "same-fix" => Ok(Self::SameFix),
            "risk" => Ok(Self::Risk),
            other => Err(format!("invalid clippy relation `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClippyLintSpec {
    pub name: String,
    pub relation: ClippyRelation,
}

/// Six-axis behavioral edge-case specification.
/// `"none"` is permitted iff all six classes preserve identical behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BehaviorClasses {
    pub evaluation: String,
    pub drop_order: String,
    pub panic_overflow: String,
    pub evaluation_count: String,
    pub type_inference: String,
    pub const_eval: String,
}

impl BehaviorClasses {
    pub(crate) fn all_same(&self) -> bool {
        [
            &self.evaluation,
            &self.drop_order,
            &self.panic_overflow,
            &self.evaluation_count,
            &self.type_inference,
            &self.const_eval,
        ]
        .iter()
        .all(|s| s.trim().eq_ignore_ascii_case("same"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BehaviorSpec {
    Keyword(String),
    Classes(BehaviorClasses),
}

impl BehaviorSpec {
    pub(crate) fn from_precomputed(pb: cargo_modernize_catalog::PrecomputedBehavior) -> Self {
        match pb {
            cargo_modernize_catalog::PrecomputedBehavior::None => Self::Keyword("none".to_string()),
            cargo_modernize_catalog::PrecomputedBehavior::Classes(c) => {
                Self::Classes(BehaviorClasses {
                    evaluation: c.evaluation.to_string(),
                    drop_order: c.drop_order.to_string(),
                    panic_overflow: c.panic_overflow.to_string(),
                    evaluation_count: c.evaluation_count.to_string(),
                    type_inference: c.type_inference.to_string(),
                    const_eval: c.const_eval.to_string(),
                })
            }
        }
    }

    pub fn is_none(&self) -> bool {
        match self {
            Self::Keyword(s) => s.trim() == "none",
            Self::Classes(c) => c.all_same(),
        }
    }

    pub(crate) fn validate(&self, rule_id: &str) -> Result<(), String> {
        match self {
            Self::Keyword(s) => {
                if s.trim() != "none" {
                    return Err(format!(
                        "rule `{rule_id}`: `behavior` string must be `\"none\"`; otherwise provide all 6 structured `[behavior]` fields"
                    ));
                }
                Ok(())
            }
            Self::Classes(c) => {
                for (field, val) in [
                    ("evaluation", &c.evaluation),
                    ("drop-order", &c.drop_order),
                    ("panic-overflow", &c.panic_overflow),
                    ("evaluation-count", &c.evaluation_count),
                    ("type-inference", &c.type_inference),
                    ("const-eval", &c.const_eval),
                ] {
                    if val.trim().is_empty() {
                        return Err(format!(
                            "rule `{rule_id}`: `[behavior].{field}` must not be empty"
                        ));
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(x) => vec![x],
            Self::Many(v) => v,
        }
    }
}

/// Raw TOML record in `catalog/entries/**/*.toml` (used by `xtask check-catalog` disk validation).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RawRuleEntryFile {
    #[serde(default, rename = "entry")]
    pub entries: Vec<RawRuleEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RawRuleEntry {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub class: RuleClass,
    #[serde(default)]
    pub impact: RuleImpact,
    #[serde(default)]
    pub track: RuleTrackKind,
    pub summary: String,
    pub message: String,
    pub requires: Vec<String>,
    #[serde(default)]
    pub requires_dependency: Option<String>,
    #[serde(default)]
    pub crate_tier: Option<CrateTier>,
    #[serde(default, rename = "const")]
    pub const_override: Option<bool>,
    #[serde(default)]
    pub edition: Option<RustEdition>,
    #[serde(default)]
    pub targets: Vec<TargetKind>,
    #[serde(default)]
    pub supersedes: Vec<String>,
    #[serde(default)]
    pub semver: SemverImpact,
    pub confidence: Confidence,
    pub status: RuleStatus,
    #[serde(default)]
    pub default: RuleDefault,
    #[serde(default)]
    pub earned: Option<Applicability>,
    #[serde(default)]
    pub check: Option<String>,
    #[serde(default)]
    pub verified_by: Option<VerifiedBy>,
    pub behavior: BehaviorSpec,
    #[serde(default)]
    pub keep_when: Option<String>,
    #[serde(default)]
    pub clippy_lint: Option<OneOrMany<ClippyLintSpec>>,
    #[serde(default)]
    pub before_example: Option<String>,
    #[serde(default)]
    pub after_example: Option<String>,
    #[serde(default)]
    pub clippy_candidate_note: Option<String>,
}

/// Validated, inventory-enriched declarative passport for a modernization rule (`C1`, `C3`, or `C4`).
#[derive(Debug, Clone)]
pub struct RuleMeta {
    pub id: String,
    pub aliases: Vec<String>,
    pub class: RuleClass,
    pub impact: RuleImpact,
    pub track: RuleTrackKind,
    pub summary: String,
    pub message: String,
    pub requires: Vec<String>,
    pub requires_dependency: Option<String>,
    pub since: RustMinorVersion,
    pub const_since: Option<RustMinorVersion>,
    pub const_allowed: bool,
    pub crate_tier: CrateTier,
    pub edition: Option<RustEdition>,
    pub targets: Vec<TargetKind>,
    pub supersedes: Vec<String>,
    pub semver: SemverImpact,
    pub confidence: Confidence,
    pub status: RuleStatus,
    pub default: RuleDefault,
    pub earned: Option<Applicability>,
    pub check_message: Option<String>,
    pub verified_by: Option<VerifiedBy>,
    pub behavior: BehaviorSpec,
    pub keep_when: Option<String>,
    pub clippy_lints: Vec<ClippyLintSpec>,
    pub introduces_new_syntax: bool,
    pub before_example: Option<String>,
    pub after_example: Option<String>,
    pub clippy_candidate_note: Option<String>,
}

impl RuleMeta {
    pub fn from_raw(raw: RawRuleEntry, inventory: &InventoryIndex) -> Result<Self, String> {
        validate_kebab_id(&raw.id, "rule id")?;
        for al in &raw.aliases {
            validate_kebab_id(al, "rule alias")?;
            if al == &raw.id {
                return Err(format!("rule `{}` lists itself in `aliases`", raw.id));
            }
        }
        if raw.summary.trim().is_empty() {
            return Err(format!("rule `{}`: `summary` must not be empty", raw.id));
        }
        if raw.message.trim().is_empty() {
            return Err(format!("rule `{}`: `message` must not be empty", raw.id));
        }
        raw.behavior.validate(&raw.id)?;

        if raw.confidence == Confidence::Check
            && raw.check.as_deref().is_none_or(|s| s.trim().is_empty())
        {
            return Err(format!(
                "rule `{}`: `confidence = \"check\"` requires a non-empty `check` explanation",
                raw.id
            ));
        }
        if raw.class == RuleClass::C4 && raw.track == RuleTrackKind::RustAst {
            return Err(format!(
                "rule `{}`: class `c4` cannot use `track = \"rust-ast\"`; use `track = \"guideline-only\"`",
                raw.id
            ));
        }

        let derived = derive_metadata_from_requires(
            &raw.id,
            &raw.requires,
            raw.crate_tier,
            raw.const_override,
            raw.after_example.as_deref(),
            inventory,
        )?;

        let edition = match (raw.edition, derived.min_edition) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let clippy_lints = raw.clippy_lint.map(OneOrMany::into_vec).unwrap_or_default();

        Ok(Self {
            id: raw.id,
            aliases: raw.aliases,
            class: raw.class,
            impact: raw.impact,
            track: raw.track,
            summary: raw.summary,
            message: raw.message,
            requires: raw.requires,
            requires_dependency: raw.requires_dependency,
            since: derived.since,
            const_since: derived.const_since,
            const_allowed: derived.const_allowed,
            crate_tier: derived.crate_tier,
            edition,
            targets: raw.targets,
            supersedes: raw.supersedes,
            semver: raw.semver,
            confidence: raw.confidence,
            status: raw.status,
            default: raw.default,
            earned: raw.earned,
            check_message: raw.check,
            verified_by: raw.verified_by,
            behavior: raw.behavior,
            keep_when: raw.keep_when,
            clippy_lints,
            introduces_new_syntax: derived.introduces_new_syntax,
            before_example: raw.before_example,
            after_example: raw.after_example,
            clippy_candidate_note: raw.clippy_candidate_note,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_precomputed(
        pe: &cargo_modernize_catalog::PrecomputedRuleEntry,
        inventory: &InventoryIndex,
    ) -> Result<Self, String> {
        let behavior = match pe.behavior {
            cargo_modernize_catalog::PrecomputedBehavior::None => {
                BehaviorSpec::Keyword("none".to_string())
            }
            cargo_modernize_catalog::PrecomputedBehavior::Classes(c) => {
                BehaviorSpec::Classes(BehaviorClasses {
                    evaluation: c.evaluation.to_string(),
                    drop_order: c.drop_order.to_string(),
                    panic_overflow: c.panic_overflow.to_string(),
                    evaluation_count: c.evaluation_count.to_string(),
                    type_inference: c.type_inference.to_string(),
                    const_eval: c.const_eval.to_string(),
                })
            }
        };
        let mut clippy_lints = Vec::with_capacity(pe.clippy_lints.len());
        for cl in pe.clippy_lints {
            clippy_lints.push(ClippyLintSpec {
                name: cl.name.to_string(),
                relation: cl.relation.parse()?,
            });
        }
        let mut targets = Vec::with_capacity(pe.targets.len());
        for t in pe.targets {
            targets.push(parse_target_kind_str(t)?);
        }
        let raw = RawRuleEntry {
            id: pe.id.to_string(),
            aliases: pe.aliases.iter().map(|s| (*s).to_string()).collect(),
            class: pe.class.parse()?,
            impact: pe.impact.parse()?,
            track: pe.track.parse()?,
            summary: pe.summary.to_string(),
            message: pe.message.to_string(),
            requires: pe.requires.iter().map(|s| (*s).to_string()).collect(),
            requires_dependency: pe.requires_dependency.map(str::to_string),
            crate_tier: pe.crate_tier.and_then(parse_crate_tier_str),
            const_override: pe.const_override,
            edition: pe.edition.map(str::parse).transpose()?,
            targets,
            supersedes: pe.supersedes.iter().map(|s| (*s).to_string()).collect(),
            semver: pe.semver.parse()?,
            confidence: pe.confidence.parse()?,
            status: pe.status.parse()?,
            default: pe.default.parse()?,
            earned: pe.earned.map(str::parse).transpose()?,
            check: pe.check.map(str::to_string),
            verified_by: pe.verified_by.map(str::parse).transpose()?,
            behavior,
            keep_when: pe.keep_when.map(str::to_string),
            clippy_lint: (!clippy_lints.is_empty()).then_some(OneOrMany::Many(clippy_lints)),
            before_example: pe.before_example.map(str::to_string),
            after_example: pe.after_example.map(str::to_string),
            clippy_candidate_note: pe.clippy_candidate_note.map(str::to_string),
        };
        Self::from_raw(raw, inventory)
    }

    /// Fast startup loader using build-time derived metadata from `PrecomputedRuleEntry`
    /// without materializing `InventoryIndex::builtin()` in heap memory.
    pub(crate) fn from_precomputed_direct(
        pe: &cargo_modernize_catalog::PrecomputedRuleEntry,
    ) -> Result<Self, String> {
        let behavior = BehaviorSpec::from_precomputed(pe.behavior);
        let mut clippy_lints = Vec::with_capacity(pe.clippy_lints.len());
        for cl in pe.clippy_lints {
            clippy_lints.push(ClippyLintSpec {
                name: cl.name.to_string(),
                relation: cl.relation.parse()?,
            });
        }
        let mut targets = Vec::with_capacity(pe.targets.len());
        for t in pe.targets {
            targets.push(parse_target_kind_str(t)?);
        }
        let crate_tier = parse_crate_tier_str(pe.derived_crate_tier).ok_or_else(|| {
            format!(
                "invalid derived crate tier `{}` for rule `{}`",
                pe.derived_crate_tier, pe.id
            )
        })?;
        Ok(Self {
            id: pe.id.to_string(),
            aliases: pe.aliases.iter().map(|s| (*s).to_string()).collect(),
            class: pe.class.parse()?,
            impact: pe.impact.parse()?,
            track: pe.track.parse()?,
            summary: pe.summary.to_string(),
            message: pe.message.to_string(),
            requires: pe.requires.iter().map(|s| (*s).to_string()).collect(),
            requires_dependency: pe.requires_dependency.map(str::to_string),
            since: RustMinorVersion::new(pe.derived_since.0, pe.derived_since.1),
            const_since: pe
                .derived_const_since
                .map(|(ma, mi)| RustMinorVersion::new(ma, mi)),
            const_allowed: pe.derived_const_allowed,
            crate_tier,
            edition: pe.derived_edition.map(str::parse).transpose()?,
            targets,
            supersedes: pe.supersedes.iter().map(|s| (*s).to_string()).collect(),
            semver: pe.semver.parse()?,
            confidence: pe.confidence.parse()?,
            status: pe.status.parse()?,
            default: pe.default.parse()?,
            earned: pe.earned.map(str::parse).transpose()?,
            check_message: pe.check.map(str::to_string),
            verified_by: pe.verified_by.map(str::parse).transpose()?,
            behavior,
            keep_when: pe.keep_when.map(str::to_string),
            clippy_lints,
            introduces_new_syntax: pe.derived_introduces_new_syntax,
            before_example: pe.before_example.map(str::to_string),
            after_example: pe.after_example.map(str::to_string),
            clippy_candidate_note: pe.clippy_candidate_note.map(str::to_string),
        })
    }
}

/// Executable Rust CST rule pairing its declarative `RuleMeta` passport with a static `RuleSpec`.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub meta: Arc<RuleMeta>,
    pub spec: &'static RuleSpec,
}

impl CompiledRule {
    #[inline]
    pub fn id(&self) -> &str {
        &self.meta.id
    }
}

/// Validates kebab-case rule IDs / aliases (`[a-z][a-z0-9-]*`, no `--` or trailing `-`).
pub(crate) fn validate_kebab_id(id: &str, label: &str) -> Result<(), String> {
    if id.is_empty()
        || !id.starts_with(|c: char| c.is_ascii_lowercase())
        || id.ends_with('-')
        || id.contains("--")
        || !id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!("invalid {label} `{id}`: expected kebab-case"));
    }
    Ok(())
}

/// Validates ID/alias uniqueness and ensures the `supersedes` graph is acyclic (DAG).
pub fn validate_rule_metas(metas: &[RuleMeta]) -> Result<(), String> {
    let mut seen_ids = BTreeSet::new();
    let mut alias_to_id: BTreeMap<&str, &str> = BTreeMap::new();
    for m in metas {
        if !seen_ids.insert(m.id.as_str()) {
            return Err(format!("duplicate rule id `{}`", m.id));
        }
        alias_to_id.insert(m.id.as_str(), m.id.as_str());
    }
    for m in metas {
        for al in &m.aliases {
            if let Some(prev) = alias_to_id.insert(al.as_str(), m.id.as_str()) {
                return Err(format!(
                    "duplicate rule alias `{al}` (claimed by `{prev}` and `{}`)",
                    m.id
                ));
            }
        }
    }

    for m in metas {
        if m.earned == Some(Applicability::MachineApplicable) {
            if m.track != RuleTrackKind::RustAst {
                return Err(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"`, which is only valid for executable `rust-ast` rules",
                    m.id
                ));
            }
            if m.confidence != Confidence::Exact {
                return Err(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"`, which requires `confidence = \"exact\"`",
                    m.id
                ));
            }
            if !m.behavior.is_none() {
                return Err(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"`, which requires `behavior = \"none\"`",
                    m.id
                ));
            }
            if m.verified_by.is_some() {
                return Err(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"` alongside `verified-by`; omit `verified-by` for rules that do not require manual/build verification or drop `earned`",
                    m.id
                ));
            }
        }
    }

    // Verify `supersedes` contains no cycles.
    let by_id: BTreeMap<&str, &RuleMeta> = metas.iter().map(|m| (m.id.as_str(), m)).collect();
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();

    fn dfs<'a>(
        id: &'a str,
        by_id: &BTreeMap<&'a str, &'a RuleMeta>,
        alias_to_id: &BTreeMap<&'a str, &'a str>,
        visiting: &mut BTreeSet<&'a str>,
        visited: &mut BTreeSet<&'a str>,
    ) -> Result<(), String> {
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id) {
            return Err(format!("cycle detected in `supersedes` involving `{id}`"));
        }
        if let Some(meta) = by_id.get(id) {
            for sup in &meta.supersedes {
                let target = alias_to_id
                    .get(sup.as_str())
                    .copied()
                    .unwrap_or(sup.as_str());
                if target == id {
                    return Err(format!("rule `{id}` cannot supersede itself"));
                }
                if by_id.contains_key(target) {
                    dfs(target, by_id, alias_to_id, visiting, visited)?;
                }
            }
        }
        visiting.remove(id);
        visited.insert(id);
        Ok(())
    }

    for m in metas {
        dfs(
            m.id.as_str(),
            &by_id,
            &alias_to_id,
            &mut visiting,
            &mut visited,
        )?;
    }
    Ok(())
}

// ============================================================================
// `InventoryIndex` (embedded `cargo-modernize-catalog` + disk loader)
// ============================================================================

#[derive(Debug, Clone)]
pub struct InventoryIndex {
    pub by_id: BTreeMap<String, InventoryEntry>,
    pub by_feature: BTreeMap<String, Vec<InventoryEntry>>,
    pub path_const_since: BTreeMap<String, RustMinorVersion>,
    pub edition_by_id: BTreeMap<String, (RustEdition, RustMinorVersion, EditionChangeEntry)>,
    pub max_rust_version: RustMinorVersion,
}

impl InventoryIndex {
    pub(crate) fn builtin() -> &'static Self {
        static INSTANCE: OnceLock<InventoryIndex> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            let mut idx = Self::empty();
            let (maj, min) = cargo_modernize_catalog::PRECOMPUTED_MAX_RUST_VERSION;
            idx.max_rust_version = RustMinorVersion::new(maj, min);

            for pe in cargo_modernize_catalog::PRECOMPUTED_RELEASE_ENTRIES {
                idx.ingest_entry(convert_precomputed_entry(pe));
            }
            for ed_pe in cargo_modernize_catalog::PRECOMPUTED_EDITION_ENTRIES {
                if let Ok(ed) = ed_pe.edition.parse::<RustEdition>() {
                    let ver = RustMinorVersion::new(ed_pe.rust_version.0, ed_pe.rust_version.1);
                    let entry = EditionChangeEntry {
                        id: ed_pe.id.to_string(),
                        category: ed_pe.category.to_string(),
                        title: ed_pe.title.to_string(),
                        chapter_path: ed_pe.chapter_path.to_string(),
                        lang_features: ed_pe
                            .lang_features
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect(),
                        summary: ed_pe.summary.to_string(),
                        docs_url: ed_pe.docs_url.to_string(),
                        triage_hint: ed_pe.triage_hint.and_then(parse_triage_hint_str),
                    };
                    idx.edition_by_id.insert(entry.id.clone(), (ed, ver, entry));
                }
            }
            idx
        })
    }

    pub(crate) fn empty() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_feature: BTreeMap::new(),
            path_const_since: BTreeMap::new(),
            edition_by_id: BTreeMap::new(),
            max_rust_version: RustMinorVersion::new(1, 56),
        }
    }

    pub fn from_dir(dir: &Path) -> Result<Self, String> {
        let mut idx = Self::empty();
        let rd = fs::read_dir(dir)
            .map_err(|e| format!("failed to read inventory dir {}: {e}", dir.display()))?;
        let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            let src = fs::read_to_string(&p)
                .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
            if fname.starts_with("edition-") {
                let ef: EditionInventoryFile =
                    toml::from_str(&src).map_err(|e| format!("invalid {}: {e}", p.display()))?;
                idx.ingest_edition_file(ef);
            } else if fname.starts_with("1.") {
                let rf: InventoryFile =
                    toml::from_str(&src).map_err(|e| format!("invalid {}: {e}", p.display()))?;
                idx.ingest_release_file(rf);
            }
        }
        Ok(idx)
    }

    pub(crate) fn ingest_release_file(&mut self, file: InventoryFile) {
        if file.rust_version > self.max_rust_version {
            self.max_rust_version = file.rust_version;
        }
        for entry in file.entries {
            self.ingest_entry(entry);
        }
    }

    pub(crate) fn ingest_entry(&mut self, entry: InventoryEntry) {
        if entry.since > self.max_rust_version {
            self.max_rust_version = entry.since;
        }
        if let Some(cs) = entry.const_since {
            for item in &entry.items {
                for p in &item.paths {
                    self.path_const_since
                        .entry(p.clone())
                        .and_modify(|prev| {
                            if cs < *prev {
                                *prev = cs;
                            }
                        })
                        .or_insert(cs);
                }
            }
        }
        if let Some(ref feat) = entry.feature {
            self.by_feature
                .entry(feat.clone())
                .or_default()
                .push(entry.clone());
        }
        self.by_id.insert(entry.id.clone(), entry);
    }

    pub(crate) fn ingest_edition_file(&mut self, file: EditionInventoryFile) {
        let Ok(ed) = file.edition.parse::<RustEdition>() else {
            return;
        };
        for entry in file.entries {
            self.edition_by_id
                .insert(entry.id.clone(), (ed, file.rust_version, entry));
        }
    }

    pub(crate) fn resolve_requirement(&self, key: &str) -> Result<ResolvedReq, String> {
        if let Some((ed, ver, _)) = self.edition_by_id.get(key) {
            return Ok(ResolvedReq::Edition {
                edition: *ed,
                since: *ver,
            });
        }
        if let Some(entry) = self.by_id.get(key) {
            return Ok(ResolvedReq::Entries(vec![entry.clone()]));
        }
        if let Some(entries) = self.by_feature.get(key) {
            let non_depr: Vec<InventoryEntry> = entries
                .iter()
                .filter(|e| e.kind != EntryKind::Deprecated)
                .cloned()
                .collect();
            let active = if non_depr.is_empty() {
                entries.clone()
            } else {
                non_depr
            };
            let distinct_versions: BTreeSet<RustMinorVersion> =
                active.iter().map(|e| e.since).collect();
            if distinct_versions.len() > 1 {
                let ids: Vec<&str> = active.iter().map(|e| e.id.as_str()).collect();
                return Err(format!(
                    "ambiguous bare feature `{key}` stabilized across multiple releases ({}); specify an explicit inventory id",
                    ids.join(", ")
                ));
            }
            return Ok(ResolvedReq::Entries(active));
        }
        Err(format!(
            "unknown `requires` key `{key}` (not in catalog/inventory)"
        ))
    }
}

fn convert_precomputed_entry(
    pe: &cargo_modernize_catalog::PrecomputedInventoryEntry,
) -> InventoryEntry {
    let kind = match pe.kind {
        "lang" => EntryKind::Lang,
        "lib" => EntryKind::Lib,
        "const" => EntryKind::Const,
        "bound_relaxation" => EntryKind::BoundRelaxation,
        "note" => EntryKind::Note,
        "deprecated" => EntryKind::Deprecated,
        _ => EntryKind::Lib,
    };
    let items = pe
        .items
        .iter()
        .map(|it| InventoryItem {
            item_kind: parse_item_kind_str(it.item_kind),
            family: it.family.map(str::to_string),
            paths: it.paths.iter().map(|s| (*s).to_string()).collect(),
            trait_ref: it.trait_ref.map(str::to_string),
            self_types: it.self_types.iter().map(|s| (*s).to_string()).collect(),
            where_bounds: it.where_bounds.map(str::to_string),
            previously_in: it.previously_in.and_then(parse_crate_tier_str),
            previous_since: it
                .previous_since
                .map(|(ma, mi)| RustMinorVersion::new(ma, mi)),
            reexport_of: it.reexport_of.map(str::to_string),
            is_prelude: it.is_prelude,
            signature: it.signature.map(str::to_string),
            before_signature: it.before_signature.map(str::to_string),
            after_signature: it.after_signature.map(str::to_string),
            body: it.body.map(str::to_string),
            methods: it.methods.iter().map(|s| (*s).to_string()).collect(),
            docs_url: it.docs_url.map(str::to_string),
        })
        .collect();

    InventoryEntry {
        id: pe.id.to_string(),
        kind,
        feature: pe.feature.map(str::to_string),
        since: RustMinorVersion::new(pe.since.0, pe.since.1),
        const_since: pe.const_since.map(|(ma, mi)| RustMinorVersion::new(ma, mi)),
        available_in: pe.available_in.and_then(parse_crate_tier_str),
        triage_hint: pe.triage_hint.and_then(parse_triage_hint_str),
        clippy_msrvs: pe.clippy_msrvs.iter().map(|s| (*s).to_string()).collect(),
        section: pe.section.map(str::to_string),
        summary: pe.summary.map(str::to_string),
        pr_url: pe.pr_url.map(str::to_string),
        items,
    }
}

fn parse_crate_tier_str(s: &str) -> Option<CrateTier> {
    match s {
        "core" => Some(CrateTier::Core),
        "alloc" => Some(CrateTier::Alloc),
        "std" => Some(CrateTier::Std),
        "proc_macro" => Some(CrateTier::ProcMacro),
        _ => None,
    }
}

fn parse_target_kind_str(s: &str) -> Result<TargetKind, String> {
    match s.trim() {
        "lib" => Ok(TargetKind::Lib),
        "bin" => Ok(TargetKind::Bin),
        "test" => Ok(TargetKind::Test),
        "bench" => Ok(TargetKind::Bench),
        "example" => Ok(TargetKind::Example),
        "custom-build" => Ok(TargetKind::CustomBuild),
        other => Err(format!("invalid Cargo target kind `{other}`")),
    }
}

fn parse_triage_hint_str(s: &str) -> Option<TriageHint> {
    match s {
        "has_trivial_body" => Some(TriageHint::HasTrivialBody),
        "trait_conversion" => Some(TriageHint::TraitConversion),
        "const_lifting" => Some(TriageHint::ConstLifting),
        "prelude_or_promotion" => Some(TriageHint::PreludeOrPromotion),
        "non_deprecated_alias_companion" => Some(TriageHint::NonDeprecatedAliasCompanion),
        _ => None,
    }
}

fn parse_item_kind_str(s: &str) -> ItemKind {
    match s {
        "fn" => ItemKind::Fn,
        "assoc_fn" => ItemKind::AssocFn,
        "assoc_const" => ItemKind::AssocConst,
        "const" => ItemKind::Const,
        "static" => ItemKind::Static,
        "struct" => ItemKind::Struct,
        "enum" => ItemKind::Enum,
        "union" => ItemKind::Union,
        "trait" => ItemKind::Trait,
        "type_alias" => ItemKind::TypeAlias,
        "macro" => ItemKind::Macro,
        "trait_impl" => ItemKind::TraitImpl,
        "crate_promotion" => ItemKind::CratePromotion,
        "reexport" => ItemKind::Reexport,
        "type_param_default" => ItemKind::TypeParamDefault,
        _ => ItemKind::Fn,
    }
}

#[derive(Debug, Clone)]
pub(crate) enum ResolvedReq {
    Entries(Vec<InventoryEntry>),
    Edition {
        edition: RustEdition,
        since: RustMinorVersion,
    },
}

#[derive(Debug, Clone)]
struct DerivedMetadata {
    since: RustMinorVersion,
    crate_tier: CrateTier,
    const_allowed: bool,
    const_since: Option<RustMinorVersion>,
    min_edition: Option<RustEdition>,
    introduces_new_syntax: bool,
}

fn derive_metadata_from_requires(
    rule_id: &str,
    requires: &[String],
    explicit_tier: Option<CrateTier>,
    explicit_const: Option<bool>,
    after_src_hint: Option<&str>,
    inventory: &InventoryIndex,
) -> Result<DerivedMetadata, String> {
    if requires.is_empty() {
        return Err(format!(
            "rule `{rule_id}`: `requires` must reference at least one inventory entry"
        ));
    }

    let mut since = RustMinorVersion::new(1, 0);
    let mut inferred_tier = CrateTier::Core;
    let mut matched_specific_item_tier: Option<CrateTier> = None;
    let mut has_lib_req = false;
    let mut all_lib_reqs_const = true;
    let mut all_lib_reqs_allow_explicit_const = true;
    let mut max_const_since: Option<RustMinorVersion> = None;
    let mut min_edition: Option<RustEdition> = None;
    let mut introduces_new_syntax = false;

    let hint_idents: BTreeSet<String> = after_src_hint.map(extract_ident_set).unwrap_or_default();

    for req in requires {
        match inventory.resolve_requirement(req)? {
            ResolvedReq::Edition {
                edition,
                since: ed_since,
            } => {
                since = since.max(ed_since);
                min_edition = Some(min_edition.map_or(edition, |prev| prev.max(edition)));
                introduces_new_syntax = true;
            }
            ResolvedReq::Entries(entries) => {
                for entry in &entries {
                    since = since.max(entry.since);
                    if entry.kind == EntryKind::Lang {
                        introduces_new_syntax = true;
                    }
                    if let Some(tier) = entry.available_in {
                        inferred_tier = inferred_tier.max(tier);
                    }
                    for item in &entry.items {
                        for p in &item.paths {
                            let item_tier = infer_path_tier(p, entry.available_in);
                            let leaf = p.rsplit("::").next().unwrap_or(p);
                            if hint_idents.contains(leaf) {
                                matched_specific_item_tier = Some(
                                    matched_specific_item_tier
                                        .map_or(item_tier, |prev| prev.max(item_tier)),
                                );
                            }
                        }
                    }

                    if matches!(entry.kind, EntryKind::Lib | EntryKind::Const) {
                        has_lib_req = true;
                        let all_pure_const_or_type = !entry.items.is_empty()
                            && entry.items.iter().all(|it| {
                                matches!(
                                    it.item_kind,
                                    ItemKind::AssocConst | ItemKind::Const | ItemKind::TypeAlias
                                )
                            });
                        let all_non_fn_items = !entry.items.is_empty()
                            && entry.items.iter().all(|it| {
                                matches!(
                                    it.item_kind,
                                    ItemKind::AssocConst
                                        | ItemKind::Const
                                        | ItemKind::TypeAlias
                                        | ItemKind::Struct
                                        | ItemKind::Enum
                                        | ItemKind::Union
                                        | ItemKind::Macro
                                        | ItemKind::TraitImpl
                                        | ItemKind::Reexport
                                        | ItemKind::CratePromotion
                                )
                            });
                        let effective_cs = entry.const_since.or_else(|| {
                            if all_pure_const_or_type {
                                return Some(entry.since);
                            }
                            let mut item_cs: Option<RustMinorVersion> = None;
                            for item in &entry.items {
                                for p in &item.paths {
                                    let leaf = p.rsplit("::").next().unwrap_or(p);
                                    if (hint_idents.is_empty() || hint_idents.contains(leaf))
                                        && let Some(&cs) = inventory.path_const_since.get(p)
                                    {
                                        item_cs = Some(item_cs.map_or(cs, |prev| prev.max(cs)));
                                    }
                                }
                            }
                            item_cs
                        });
                        if let Some(cs) = effective_cs {
                            max_const_since = Some(max_const_since.map_or(cs, |prev| prev.max(cs)));
                        } else {
                            all_lib_reqs_const = false;
                            if !all_non_fn_items {
                                all_lib_reqs_allow_explicit_const = false;
                            }
                        }
                    }
                }
            }
        }
    }

    let auto_tier = matched_specific_item_tier.unwrap_or(inferred_tier);
    let crate_tier = explicit_tier.unwrap_or(auto_tier);

    let (const_allowed, const_since) = match explicit_const {
        Some(false) => (false, None),
        Some(true) => {
            if has_lib_req && !all_lib_reqs_const && !all_lib_reqs_allow_explicit_const {
                return Err(format!(
                    "rule `{rule_id}` sets `const = true`, but required library API in `{requires:?}` has no `#[rustc_const_stable]` in inventory"
                ));
            }
            let cs = max_const_since.map_or(since, |c| c.max(since));
            (true, Some(cs))
        }
        None => {
            if has_lib_req && all_lib_reqs_const {
                let cs = max_const_since.map_or(since, |c| c.max(since));
                (true, Some(cs))
            } else {
                (false, None)
            }
        }
    };

    Ok(DerivedMetadata {
        since,
        crate_tier,
        const_allowed,
        const_since,
        min_edition,
        introduces_new_syntax,
    })
}

fn infer_path_tier(path: &str, fallback: Option<CrateTier>) -> CrateTier {
    match path.split("::").next().unwrap_or_default() {
        "core" => CrateTier::Core,
        "alloc" => CrateTier::Alloc,
        "std" => CrateTier::Std,
        "proc_macro" => CrateTier::ProcMacro,
        _ => fallback.unwrap_or(CrateTier::Core),
    }
}

fn extract_ident_set(src: &str) -> BTreeSet<String> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .map(|s| strip_raw_ident(s).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_kebab_ids_and_detects_supersedes_cycles() {
        assert!(validate_kebab_id("duration-units", "id").is_ok());
        assert!(validate_kebab_id("BadId", "id").is_err());
        assert!(validate_kebab_id("a--b", "id").is_err());

        let inv = InventoryIndex::builtin();
        let make = |id: &str, sup: Vec<&str>| {
            RuleMeta::from_raw(
                RawRuleEntry {
                    id: id.to_string(),
                    aliases: vec![],
                    class: RuleClass::C1,
                    impact: RuleImpact::Medium,
                    track: RuleTrackKind::RustAst,
                    summary: "summary".to_string(),
                    message: "msg".to_string(),
                    requires: vec!["1.91::lib::duration_constructors_lite".to_string()],
                    requires_dependency: None,
                    crate_tier: None,
                    const_override: None,
                    edition: None,
                    targets: vec![],
                    supersedes: sup.into_iter().map(str::to_string).collect(),
                    semver: SemverImpact::None,
                    confidence: Confidence::Exact,
                    status: RuleStatus::Stable,
                    default: RuleDefault::On,
                    earned: None,
                    check: None,
                    verified_by: None,
                    behavior: BehaviorSpec::Keyword("none".to_string()),
                    keep_when: None,
                    clippy_lint: None,
                    before_example: None,
                    after_example: None,
                    clippy_candidate_note: None,
                },
                inv,
            )
            .unwrap()
        };

        let a = make("rule-a", vec!["rule-b"]);
        let b = make("rule-b", vec!["rule-a"]);
        assert!(validate_rule_metas(&[a, b]).is_err());
    }

    #[test]
    fn precomputed_direct_rule_meta_matches_runtime_inventory_derivation() {
        let inv = InventoryIndex::builtin();
        for pe in cargo_modernize_catalog::PRECOMPUTED_RULE_ENTRIES {
            let direct = RuleMeta::from_precomputed_direct(pe)
                .unwrap_or_else(|e| panic!("direct load failed for `{}`: {e}", pe.id));
            let runtime = RuleMeta::from_precomputed(pe, inv)
                .unwrap_or_else(|e| panic!("runtime load failed for `{}`: {e}", pe.id));
            assert_eq!(direct.since, runtime.since, "since mismatch for {}", pe.id);
            assert_eq!(
                direct.const_since, runtime.const_since,
                "const_since mismatch for {}",
                pe.id
            );
            assert_eq!(
                direct.const_allowed, runtime.const_allowed,
                "const_allowed mismatch for {}",
                pe.id
            );
            assert_eq!(
                direct.crate_tier, runtime.crate_tier,
                "crate_tier mismatch for {}",
                pe.id
            );
            assert_eq!(
                direct.edition, runtime.edition,
                "edition mismatch for {}",
                pe.id
            );
            assert_eq!(
                direct.introduces_new_syntax, runtime.introduces_new_syntax,
                "introduces_new_syntax mismatch for {}",
                pe.id
            );
        }
        let triage =
            crate::triage::TriageFile::parse_toml(cargo_modernize_catalog::EMBEDDED_TRIAGE_TOML)
                .expect("parse embedded triage.toml");
        let ((min_ma, min_mi), (max_ma, max_mi)) =
            cargo_modernize_catalog::PRECOMPUTED_TRIAGE_COVERS;
        assert_eq!(
            triage.covers,
            [
                RustMinorVersion::new(min_ma, min_mi),
                RustMinorVersion::new(max_ma, max_mi)
            ]
        );
    }
}
