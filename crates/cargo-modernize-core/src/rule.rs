//! Declarative rule passport schema (`RuleMeta`), executable `CompiledRule`, load-time validation,
//! and `InventoryIndex` metadata derivation.

use crate::context::TargetKind;
use crate::error::ModernizeError;
use crate::fs_util::{MAX_FILE_BYTES, read_bounded_utf8, strip_utf8_bom};
use crate::inventory::{
    CrateTier, EditionChangeEntry, EditionInventoryFile, EntryKind, InventoryEntry, InventoryFile,
    ItemKind, RustMinorVersion,
};
#[cfg(test)]
use crate::inventory::{InventoryItem, TriageHint};
use crate::rules::RuleSpec;
use crate::syntax_adapter::{RustEdition, strip_raw_ident};
use cargo_modernize_catalog::{
    PrecomputedApplicability, PrecomputedBehavior, PrecomputedClippyRelation,
    PrecomputedConfidence, PrecomputedEdition, PrecomputedRuleClass, PrecomputedRuleDefault,
    PrecomputedRuleEntry, PrecomputedRuleImpact, PrecomputedRuleStatus, PrecomputedRuleTrackKind,
    PrecomputedSemverImpact, PrecomputedTargetKind, PrecomputedVerifiedBy,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
#[cfg(test)]
use std::sync::OnceLock;

/// Standard check note attached to findings whenever a crate's MSRV is unpinned/inferred.
pub(crate) const UNPINNED_MSRV_NOTE: &str = "raises minimum supported Rust version (unpinned MSRV)";

impl From<PrecomputedEdition> for RustEdition {
    fn from(value: PrecomputedEdition) -> Self {
        match value {
            PrecomputedEdition::Edition2015 => Self::Edition2015,
            PrecomputedEdition::Edition2018 => Self::Edition2018,
            PrecomputedEdition::Edition2021 => Self::Edition2021,
            PrecomputedEdition::Edition2024 => Self::Edition2024,
        }
    }
}

impl From<PrecomputedTargetKind> for TargetKind {
    fn from(value: PrecomputedTargetKind) -> Self {
        match value {
            PrecomputedTargetKind::Lib => Self::Lib,
            PrecomputedTargetKind::ProcMacro => Self::ProcMacro,
            PrecomputedTargetKind::Bin => Self::Bin,
            PrecomputedTargetKind::Test => Self::Test,
            PrecomputedTargetKind::Example => Self::Example,
            PrecomputedTargetKind::Bench => Self::Bench,
            PrecomputedTargetKind::CustomBuild => Self::CustomBuild,
        }
    }
}

/// Rustc/rustfix suggestion applicability vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Applicability {
    MachineApplicable,
    MaybeIncorrect,
    HasPlaceholders,
    Unspecified,
}

impl Applicability {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineApplicable => "MachineApplicable",
            Self::MaybeIncorrect => "MaybeIncorrect",
            Self::HasPlaceholders => "HasPlaceholders",
            Self::Unspecified => "Unspecified",
        }
    }
}

impl From<PrecomputedApplicability> for Applicability {
    fn from(value: PrecomputedApplicability) -> Self {
        match value {
            PrecomputedApplicability::MachineApplicable => Self::MachineApplicable,
            PrecomputedApplicability::MaybeIncorrect => Self::MaybeIncorrect,
            PrecomputedApplicability::HasPlaceholders => Self::HasPlaceholders,
            PrecomputedApplicability::Unspecified => Self::Unspecified,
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
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C1 => "c1",
            Self::C3 => "c3",
            Self::C4 => "c4",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::C1 => "C1",
            Self::C3 => "C3",
            Self::C4 => "C4",
        }
    }
}

impl From<PrecomputedRuleClass> for RuleClass {
    fn from(value: PrecomputedRuleClass) -> Self {
        match value {
            PrecomputedRuleClass::C1 => Self::C1,
            PrecomputedRuleClass::C3 => Self::C3,
            PrecomputedRuleClass::C4 => Self::C4,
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
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

impl From<PrecomputedRuleImpact> for RuleImpact {
    fn from(value: PrecomputedRuleImpact) -> Self {
        match value {
            PrecomputedRuleImpact::Low => Self::Low,
            PrecomputedRuleImpact::Medium => Self::Medium,
            PrecomputedRuleImpact::High => Self::High,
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
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustAst => "rust-ast",
            Self::Manifest => "manifest",
            Self::Text => "text",
            Self::GuidelineOnly => "guideline-only",
        }
    }
}

impl From<PrecomputedRuleTrackKind> for RuleTrackKind {
    fn from(value: PrecomputedRuleTrackKind) -> Self {
        match value {
            PrecomputedRuleTrackKind::RustAst => Self::RustAst,
            PrecomputedRuleTrackKind::Manifest => Self::Manifest,
            PrecomputedRuleTrackKind::Text => Self::Text,
            PrecomputedRuleTrackKind::GuidelineOnly => Self::GuidelineOnly,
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

impl Confidence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Check => "check",
        }
    }
}

impl From<PrecomputedConfidence> for Confidence {
    fn from(value: PrecomputedConfidence) -> Self {
        match value {
            PrecomputedConfidence::Exact => Self::Exact,
            PrecomputedConfidence::Check => Self::Check,
        }
    }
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

impl RuleStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Stable => "stable",
        }
    }
}

impl From<PrecomputedRuleStatus> for RuleStatus {
    fn from(value: PrecomputedRuleStatus) -> Self {
        match value {
            PrecomputedRuleStatus::Preview => Self::Preview,
            PrecomputedRuleStatus::Stable => Self::Stable,
        }
    }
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

impl RuleDefault {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl From<PrecomputedRuleDefault> for RuleDefault {
    fn from(value: PrecomputedRuleDefault) -> Self {
        match value {
            PrecomputedRuleDefault::On => Self::On,
            PrecomputedRuleDefault::Off => Self::Off,
        }
    }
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

impl SemverImpact {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Breaking => "breaking",
            Self::Commitment => "commitment",
        }
    }
}

impl From<PrecomputedSemverImpact> for SemverImpact {
    fn from(value: PrecomputedSemverImpact) -> Self {
        match value {
            PrecomputedSemverImpact::None => Self::None,
            PrecomputedSemverImpact::Breaking => Self::Breaking,
            PrecomputedSemverImpact::Commitment => Self::Commitment,
        }
    }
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

impl VerifiedBy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Reading => "reading",
        }
    }
}

impl From<PrecomputedVerifiedBy> for VerifiedBy {
    fn from(value: PrecomputedVerifiedBy) -> Self {
        match value {
            PrecomputedVerifiedBy::Build => Self::Build,
            PrecomputedVerifiedBy::Reading => Self::Reading,
        }
    }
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

impl ClippyRelation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameFix => "same-fix",
            Self::Risk => "risk",
        }
    }
}

impl From<PrecomputedClippyRelation> for ClippyRelation {
    fn from(value: PrecomputedClippyRelation) -> Self {
        match value {
            PrecomputedClippyRelation::SameFix => Self::SameFix,
            PrecomputedClippyRelation::Risk => Self::Risk,
        }
    }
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
#[serde(deny_unknown_fields)]
pub struct ClippyLintSpec {
    pub name: String,
    pub relation: ClippyRelation,
}

/// Six-axis behavioral edge-case specification.
/// `"none"` is permitted iff all six classes preserve identical behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BehaviorClasses {
    pub evaluation: String,
    pub drop_order: String,
    pub panic_overflow: String,
    pub evaluation_count: String,
    pub type_inference: String,
    pub const_eval: String,
}

impl BehaviorClasses {
    #[must_use]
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

/// Behavioral difference declaration (`"none"` or a structured six-axis `[behavior]` table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BehaviorSpec {
    None,
    Classes(BehaviorClasses),
}

impl Serialize for BehaviorSpec {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::None => serializer.serialize_str("none"),
            Self::Classes(classes) => classes.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for BehaviorSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BehaviorSpecVisitor;

        impl<'de> serde::de::Visitor<'de> for BehaviorSpecVisitor {
            type Value = BehaviorSpec;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("\"none\" or a table with all 6 behavioral classes")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.trim() == "none" {
                    Ok(BehaviorSpec::None)
                } else {
                    Err(E::invalid_value(
                        serde::de::Unexpected::Str(value),
                        &"\"none\"",
                    ))
                }
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                let classes = BehaviorClasses::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(BehaviorSpec::Classes(classes))
            }
        }

        deserializer.deserialize_any(BehaviorSpecVisitor)
    }
}

impl BehaviorSpec {
    #[must_use]
    pub(crate) fn from_precomputed(pb: PrecomputedBehavior) -> Self {
        match pb {
            PrecomputedBehavior::None => Self::None,
            PrecomputedBehavior::Classes(c) => Self::Classes(BehaviorClasses {
                evaluation: c.evaluation.to_string(),
                drop_order: c.drop_order.to_string(),
                panic_overflow: c.panic_overflow.to_string(),
                evaluation_count: c.evaluation_count.to_string(),
                type_inference: c.type_inference.to_string(),
                const_eval: c.const_eval.to_string(),
            }),
        }
    }

    #[must_use]
    pub fn is_none(&self) -> bool {
        match self {
            Self::None => true,
            Self::Classes(c) => c.all_same(),
        }
    }

    pub(crate) fn validate(&self, rule_id: &str) -> Result<(), ModernizeError> {
        if let Self::Classes(c) = self {
            for (field, val) in [
                ("evaluation", &c.evaluation),
                ("drop-order", &c.drop_order),
                ("panic-overflow", &c.panic_overflow),
                ("evaluation-count", &c.evaluation_count),
                ("type-inference", &c.type_inference),
                ("const-eval", &c.const_eval),
            ] {
                if val.trim().is_empty() {
                    return Err(ModernizeError::Catalog(format!(
                        "rule `{rule_id}`: `[behavior].{field}` must not be empty"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub(crate) fn into_vec(self) -> Vec<T> {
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
    pub(crate) clippy_lint: Option<OneOrMany<ClippyLintSpec>>,
    #[serde(default)]
    pub before_example: Option<String>,
    #[serde(default)]
    pub after_example: Option<String>,
    #[serde(default)]
    pub clippy_candidate_note: Option<String>,
}

/// Validated, inventory-enriched declarative passport for a modernization rule (`C1`, `C3`, or `C4`).
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub fn from_raw(raw: RawRuleEntry, inventory: &InventoryIndex) -> Result<Self, ModernizeError> {
        validate_kebab_id(&raw.id, "rule id")?;
        for al in &raw.aliases {
            validate_kebab_id(al, "rule alias")?;
            if al == &raw.id {
                return Err(ModernizeError::Catalog(format!(
                    "rule `{}` lists itself in `aliases`",
                    raw.id
                )));
            }
        }
        if raw.summary.trim().is_empty() {
            return Err(ModernizeError::Catalog(format!(
                "rule `{}`: `summary` must not be empty",
                raw.id
            )));
        }
        if raw.message.trim().is_empty() {
            return Err(ModernizeError::Catalog(format!(
                "rule `{}`: `message` must not be empty",
                raw.id
            )));
        }
        raw.behavior.validate(&raw.id)?;

        if raw.confidence == Confidence::Check
            && raw.check.as_deref().is_none_or(|s| s.trim().is_empty())
        {
            return Err(ModernizeError::Catalog(format!(
                "rule `{}`: `confidence = \"check\"` requires a non-empty `check` explanation",
                raw.id
            )));
        }
        if raw.class == RuleClass::C4 && raw.track == RuleTrackKind::RustAst {
            return Err(ModernizeError::Catalog(format!(
                "rule `{}`: class `c4` cannot use `track = \"rust-ast\"`; use `track = \"guideline-only\"`",
                raw.id
            )));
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
        pe: &PrecomputedRuleEntry,
        inventory: &InventoryIndex,
    ) -> Result<Self, ModernizeError> {
        let behavior = BehaviorSpec::from_precomputed(pe.behavior);
        let (clippy_lints, targets) = convert_precomputed_clippy_and_targets(pe);
        let raw = RawRuleEntry {
            id: pe.id.to_string(),
            aliases: pe.aliases.iter().map(|s| (*s).to_string()).collect(),
            class: pe.class.into(),
            impact: pe.impact.into(),
            track: pe.track.into(),
            summary: pe.summary.to_string(),
            message: pe.message.to_string(),
            requires: pe.requires.iter().map(|s| (*s).to_string()).collect(),
            requires_dependency: pe.requires_dependency.map(str::to_string),
            crate_tier: pe.crate_tier.map(CrateTier::from),
            const_override: pe.const_override,
            edition: pe.edition.map(RustEdition::from),
            targets,
            supersedes: pe.supersedes.iter().map(|s| (*s).to_string()).collect(),
            semver: pe.semver.into(),
            confidence: pe.confidence.into(),
            status: pe.status.into(),
            default: pe.default.into(),
            earned: pe.earned.map(Applicability::from),
            check: pe.check.map(str::to_string),
            verified_by: pe.verified_by.map(VerifiedBy::from),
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
    #[must_use]
    pub(crate) fn from_precomputed_direct(pe: &PrecomputedRuleEntry) -> Self {
        let behavior = BehaviorSpec::from_precomputed(pe.behavior);
        let (clippy_lints, targets) = convert_precomputed_clippy_and_targets(pe);
        Self {
            id: pe.id.to_string(),
            aliases: pe.aliases.iter().map(|s| (*s).to_string()).collect(),
            class: pe.class.into(),
            impact: pe.impact.into(),
            track: pe.track.into(),
            summary: pe.summary.to_string(),
            message: pe.message.to_string(),
            requires: pe.requires.iter().map(|s| (*s).to_string()).collect(),
            requires_dependency: pe.requires_dependency.map(str::to_string),
            since: RustMinorVersion::new(pe.derived_since.0, pe.derived_since.1),
            const_since: pe
                .derived_const_since
                .map(|(ma, mi)| RustMinorVersion::new(ma, mi)),
            const_allowed: pe.derived_const_allowed,
            crate_tier: pe.derived_crate_tier.into(),
            edition: pe.derived_edition.map(RustEdition::from),
            targets,
            supersedes: pe.supersedes.iter().map(|s| (*s).to_string()).collect(),
            semver: pe.semver.into(),
            confidence: pe.confidence.into(),
            status: pe.status.into(),
            default: pe.default.into(),
            earned: pe.earned.map(Applicability::from),
            check_message: pe.check.map(str::to_string),
            verified_by: pe.verified_by.map(VerifiedBy::from),
            behavior,
            keep_when: pe.keep_when.map(str::to_string),
            clippy_lints,
            introduces_new_syntax: pe.derived_introduces_new_syntax,
            before_example: pe.before_example.map(str::to_string),
            after_example: pe.after_example.map(str::to_string),
            clippy_candidate_note: pe.clippy_candidate_note.map(str::to_string),
        }
    }
}

/// Executable Rust CST rule pairing its declarative `RuleMeta` passport with a static `RuleSpec`.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub meta: Arc<RuleMeta>,
    pub spec: &'static RuleSpec,
}

impl CompiledRule {
    #[must_use]
    #[inline]
    pub fn id(&self) -> &str {
        &self.meta.id
    }
}

/// Validates kebab-case rule IDs / aliases (`[a-z][a-z0-9-]*`, no `--` or trailing `-`).
pub(crate) fn validate_kebab_id(id: &str, label: &str) -> Result<(), ModernizeError> {
    if id.is_empty()
        || !id.starts_with(|c: char| c.is_ascii_lowercase())
        || id.ends_with('-')
        || id.contains("--")
        || !id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(ModernizeError::Catalog(format!(
            "invalid {label} `{id}`: expected kebab-case"
        )));
    }
    Ok(())
}

/// Validates ID/alias uniqueness and ensures the `supersedes` graph is acyclic (DAG).
pub fn validate_rule_metas(metas: &[RuleMeta]) -> Result<(), ModernizeError> {
    let mut seen_ids = BTreeSet::new();
    let mut alias_to_id: BTreeMap<&str, &str> = BTreeMap::new();
    for m in metas {
        if !seen_ids.insert(m.id.as_str()) {
            return Err(ModernizeError::Catalog(format!(
                "duplicate rule id `{}`",
                m.id
            )));
        }
        alias_to_id.insert(m.id.as_str(), m.id.as_str());
    }
    for m in metas {
        for al in &m.aliases {
            if let Some(prev) = alias_to_id.insert(al.as_str(), m.id.as_str()) {
                return Err(ModernizeError::Catalog(format!(
                    "duplicate rule alias `{al}` (claimed by `{prev}` and `{}`)",
                    m.id
                )));
            }
        }
    }

    for m in metas {
        if m.earned == Some(Applicability::MachineApplicable) {
            if m.track != RuleTrackKind::RustAst {
                return Err(ModernizeError::Catalog(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"`, which is only valid for executable `rust-ast` rules",
                    m.id
                )));
            }
            if m.confidence != Confidence::Exact {
                return Err(ModernizeError::Catalog(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"`, which requires `confidence = \"exact\"`",
                    m.id
                )));
            }
            if !m.behavior.is_none() {
                return Err(ModernizeError::Catalog(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"`, which requires `behavior = \"none\"`",
                    m.id
                )));
            }
            if m.verified_by.is_some() {
                return Err(ModernizeError::Catalog(format!(
                    "rule `{}` sets `earned = \"MachineApplicable\"` alongside `verified-by`; omit `verified-by` for rules that do not require manual/build verification or drop `earned`",
                    m.id
                )));
            }
        }
    }

    let by_id: BTreeMap<&str, &RuleMeta> = metas.iter().map(|m| (m.id.as_str(), m)).collect();
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();

    fn dfs<'a>(
        id: &'a str,
        by_id: &BTreeMap<&'a str, &'a RuleMeta>,
        alias_to_id: &BTreeMap<&'a str, &'a str>,
        visiting: &mut BTreeSet<&'a str>,
        visited: &mut BTreeSet<&'a str>,
    ) -> Result<(), ModernizeError> {
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id) {
            return Err(ModernizeError::Catalog(format!(
                "cycle detected in `supersedes` involving `{id}`"
            )));
        }
        if let Some(meta) = by_id.get(id) {
            for sup in &meta.supersedes {
                let target = alias_to_id
                    .get(sup.as_str())
                    .copied()
                    .unwrap_or(sup.as_str());
                if target == id {
                    return Err(ModernizeError::Catalog(format!(
                        "rule `{id}` cannot supersede itself"
                    )));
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

/// Indexed view over release and edition inventories (`catalog/inventory/*.toml`).
#[derive(Debug, Clone)]
pub struct InventoryIndex {
    pub by_id: BTreeMap<String, InventoryEntry>,
    pub by_feature: BTreeMap<String, Vec<InventoryEntry>>,
    pub path_const_since: BTreeMap<String, RustMinorVersion>,
    pub edition_by_id: BTreeMap<String, (RustEdition, RustMinorVersion, EditionChangeEntry)>,
    pub max_rust_version: RustMinorVersion,
}

impl InventoryIndex {
    #[cfg(test)]
    #[must_use]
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
                let ed = RustEdition::from(ed_pe.edition);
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
                    triage_hint: ed_pe.triage_hint.map(TriageHint::from),
                };
                idx.edition_by_id.insert(entry.id.clone(), (ed, ver, entry));
            }
            idx
        })
    }

    #[must_use]
    pub(crate) fn empty() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_feature: BTreeMap::new(),
            path_const_since: BTreeMap::new(),
            edition_by_id: BTreeMap::new(),
            max_rust_version: RustMinorVersion::new(1, 56),
        }
    }

    pub fn from_dir(dir: &Path) -> Result<Self, ModernizeError> {
        let mut idx = Self::empty();
        let rd = fs::read_dir(dir).map_err(|e| {
            ModernizeError::io(
                format!("failed to read inventory dir `{}`", dir.display()),
                e,
            )
        })?;
        let mut paths = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| {
                ModernizeError::io(
                    format!("failed to read directory entry in `{}`", dir.display()),
                    e,
                )
            })?;
            paths.push(entry.path());
        }
        paths.sort();
        for p in paths {
            if p.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            let src = read_bounded_utf8(&p, MAX_FILE_BYTES)
                .map_err(|source| ModernizeError::bounded_read(&p, source))?;
            let src = strip_utf8_bom(&src);
            if fname.starts_with("edition-") {
                let ef: EditionInventoryFile = toml::from_str(src).map_err(|e| {
                    ModernizeError::Catalog(format!("invalid {}: {e}", p.display()))
                })?;
                if ef.schema_version != 1 {
                    return Err(ModernizeError::Catalog(format!(
                        "unsupported schema_version {} in {} (expected 1)",
                        ef.schema_version,
                        p.display()
                    )));
                }
                idx.ingest_edition_file(ef);
            } else if fname.starts_with("1.") {
                let rf: InventoryFile = toml::from_str(src).map_err(|e| {
                    ModernizeError::Catalog(format!("invalid {}: {e}", p.display()))
                })?;
                if rf.schema_version != 1 {
                    return Err(ModernizeError::Catalog(format!(
                        "unsupported schema_version {} in {} (expected 1)",
                        rf.schema_version,
                        p.display()
                    )));
                }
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
        let ed = file.edition;
        for entry in file.entries {
            self.edition_by_id
                .insert(entry.id.clone(), (ed, file.rust_version, entry));
        }
    }

    pub(crate) fn resolve_requirement(&self, key: &str) -> Result<ResolvedReq, ModernizeError> {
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
                return Err(ModernizeError::Catalog(format!(
                    "ambiguous bare feature `{key}` stabilized across multiple releases ({}); specify an explicit inventory id",
                    ids.join(", ")
                )));
            }
            return Ok(ResolvedReq::Entries(active));
        }
        Err(ModernizeError::Catalog(format!(
            "unknown `requires` key `{key}` (not in catalog/inventory)"
        )))
    }
}

#[cfg(test)]
fn convert_precomputed_entry(
    pe: &cargo_modernize_catalog::PrecomputedInventoryEntry,
) -> InventoryEntry {
    let items = pe
        .items
        .iter()
        .map(|it| InventoryItem {
            item_kind: it.item_kind.into(),
            family: it.family.map(str::to_string),
            paths: it.paths.iter().map(|s| (*s).to_string()).collect(),
            trait_ref: it.trait_ref.map(str::to_string),
            self_types: it.self_types.iter().map(|s| (*s).to_string()).collect(),
            where_bounds: it.where_bounds.map(str::to_string),
            previously_in: it.previously_in.map(CrateTier::from),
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
        kind: pe.kind.into(),
        feature: pe.feature.map(str::to_string),
        since: RustMinorVersion::new(pe.since.0, pe.since.1),
        const_since: pe.const_since.map(|(ma, mi)| RustMinorVersion::new(ma, mi)),
        available_in: pe.available_in.map(CrateTier::from),
        triage_hint: pe.triage_hint.map(TriageHint::from),
        clippy_msrvs: pe.clippy_msrvs.iter().map(|s| (*s).to_string()).collect(),
        section: pe.section.map(str::to_string),
        summary: pe.summary.map(str::to_string),
        pr_url: pe.pr_url.map(str::to_string),
        items,
    }
}

fn convert_precomputed_clippy_and_targets(
    pe: &PrecomputedRuleEntry,
) -> (Vec<ClippyLintSpec>, Vec<TargetKind>) {
    let clippy_lints = pe
        .clippy_lints
        .iter()
        .map(|cl| ClippyLintSpec {
            name: cl.name.to_string(),
            relation: cl.relation.into(),
        })
        .collect();
    let targets = pe.targets.iter().copied().map(TargetKind::from).collect();
    (clippy_lints, targets)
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
) -> Result<DerivedMetadata, ModernizeError> {
    if requires.is_empty() {
        return Err(ModernizeError::Catalog(format!(
            "rule `{rule_id}`: `requires` must reference at least one inventory entry"
        )));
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
                return Err(ModernizeError::Catalog(format!(
                    "rule `{rule_id}` sets `const = true`, but required library API in `{requires:?}` has no `#[rustc_const_stable]` in inventory"
                )));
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
    path.split("::")
        .next()
        .and_then(|head| head.parse::<CrateTier>().ok())
        .or(fallback)
        .unwrap_or(CrateTier::Core)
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

    fn sample_raw_rule(id: &str, aliases: Vec<&str>, sup: Vec<&str>) -> RawRuleEntry {
        RawRuleEntry {
            id: id.to_string(),
            aliases: aliases.into_iter().map(str::to_string).collect(),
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
            behavior: BehaviorSpec::None,
            keep_when: None,
            clippy_lint: None,
            before_example: None,
            after_example: None,
            clippy_candidate_note: None,
        }
    }

    #[test]
    fn validates_kebab_ids_and_detects_supersedes_cycles_including_aliases() {
        assert!(validate_kebab_id("duration-units", "id").is_ok());
        assert!(validate_kebab_id("BadId", "id").is_err());
        assert!(validate_kebab_id("a--b", "id").is_err());

        let inv = InventoryIndex::builtin();
        let a = RuleMeta::from_raw(sample_raw_rule("rule-a", vec![], vec!["rule-b"]), inv)
            .expect("rule-a");
        let b = RuleMeta::from_raw(sample_raw_rule("rule-b", vec![], vec!["rule-a"]), inv)
            .expect("rule-b");
        assert!(validate_rule_metas(&[a, b]).is_err());

        let self_via_alias = RuleMeta::from_raw(
            sample_raw_rule("rule-self", vec!["legacy-self"], vec!["legacy-self"]),
            inv,
        )
        .expect("rule-self");
        assert!(
            validate_rule_metas(&[self_via_alias]).is_err(),
            "self-supersedes via alias must be rejected"
        );

        let a2 = RuleMeta::from_raw(
            sample_raw_rule("rule-c", vec!["alias-c"], vec!["alias-d"]),
            inv,
        )
        .expect("rule-c");
        let b2 = RuleMeta::from_raw(
            sample_raw_rule("rule-d", vec!["alias-d"], vec!["alias-c"]),
            inv,
        )
        .expect("rule-d");
        assert!(
            validate_rule_metas(&[a2, b2]).is_err(),
            "cycle through aliases must be rejected"
        );
    }

    #[test]
    fn behavior_spec_and_clippy_lint_reject_invalid_keywords_and_unknown_fields() {
        #[derive(Deserialize)]
        struct Wrapper {
            behavior: BehaviorSpec,
        }

        let none_parsed: Wrapper = toml::from_str("behavior = \"none\"\n").expect("behavior none");
        assert_eq!(none_parsed.behavior, BehaviorSpec::None);
        assert_eq!(
            serde_json::to_string(&none_parsed.behavior).expect("json none"),
            "\"none\""
        );

        assert!(
            toml::from_str::<Wrapper>("behavior = \"other\"\n").is_err(),
            "non-none string behavior must fail deserialization"
        );
        assert!(
            toml::from_str::<Wrapper>(
                "[behavior]\nevaluation = \"same\"\ndrop-order = \"same\"\npanic-overflow = \"same\"\nevaluation-count = \"same\"\ntype-inference = \"same\"\nconst-eval = \"same\"\nextra = \"bad\"\n"
            )
            .is_err(),
            "unknown field in BehaviorClasses must fail deserialization"
        );
        assert!(
            toml::from_str::<ClippyLintSpec>(
                "name = \"clippy::foo\"\nrelation = \"same-fix\"\nextra = true\n"
            )
            .is_err(),
            "unknown field in ClippyLintSpec must fail deserialization"
        );
    }

    #[test]
    fn inventory_from_dir_rejects_unsupported_schema_version() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        fs::write(
            dir.path().join("1.98.toml"),
            "schema_version = 2\nrust_version = \"1.98\"\nsource_ref = \"1.98.0\"\nprev_ref = \"1.97.0\"\nreleases_md_status = \"complete\"\n",
        )
        .expect("write bad release inventory");
        let err = InventoryIndex::from_dir(dir.path())
            .expect_err("schema_version = 2 release inventory must fail");
        assert!(err.to_string().contains("schema_version"), "{err}");

        let ed_dir = tempfile::TempDir::new().expect("temp ed dir");
        fs::write(
            ed_dir.path().join("edition-2024.toml"),
            "schema_version = 2\nedition = \"2024\"\nrust_version = \"1.85\"\nsource_ref = \"ref\"\n",
        )
        .expect("write bad edition inventory");
        let ed_err = InventoryIndex::from_dir(ed_dir.path())
            .expect_err("schema_version = 2 edition inventory must fail");
        assert!(ed_err.to_string().contains("schema_version"), "{ed_err}");
    }

    #[test]
    fn precomputed_direct_rule_meta_matches_runtime_inventory_derivation() {
        let inv = InventoryIndex::builtin();
        for pe in cargo_modernize_catalog::PRECOMPUTED_RULE_ENTRIES {
            let direct = RuleMeta::from_precomputed_direct(pe);
            let runtime = RuleMeta::from_precomputed(pe, inv)
                .unwrap_or_else(|e| panic!("runtime load failed for `{}`: {e}", pe.id));
            assert_eq!(direct, runtime, "RuleMeta mismatch for {}", pe.id);
        }
        let triage =
            crate::triage::TriageFile::parse_toml(cargo_modernize_catalog::EMBEDDED_TRIAGE_TOML)
                .expect("parse embedded triage.toml");
        let ((min_ma, min_mi), (max_ma, max_mi)) =
            cargo_modernize_catalog::PRECOMPUTED_TRIAGE_COVERS;
        assert_eq!(
            triage.covers(),
            [
                RustMinorVersion::new(min_ma, min_mi),
                RustMinorVersion::new(max_ma, max_mi)
            ]
        );
    }
}
