//! Self-contained embedded release inventories, precomputed static inventory & rule passport tables,
//! re-export mappings, triage records, manifest/text rules, and fixtures for `cargo-modernize`.
#![no_std]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
    )
)]

use core::fmt;

/// Minimum standard library crate tier where an item is available (`core` < `alloc` < `std` < `proc_macro`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedCrateTier {
    Core,
    Alloc,
    Std,
    ProcMacro,
}

impl PrecomputedCrateTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Alloc => "alloc",
            Self::Std => "std",
            Self::ProcMacro => "proc_macro",
        }
    }
}

impl fmt::Display for PrecomputedCrateTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of a release inventory entry in `catalog/inventory/1.NN.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedEntryKind {
    Lang,
    Lib,
    Const,
    BoundRelaxation,
    Note,
    Deprecated,
}

impl PrecomputedEntryKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lang => "lang",
            Self::Lib => "lib",
            Self::Const => "const",
            Self::BoundRelaxation => "bound_relaxation",
            Self::Note => "note",
            Self::Deprecated => "deprecated",
        }
    }
}

impl fmt::Display for PrecomputedEntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional triage classification hint attached to a release or edition inventory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedTriageHint {
    HasTrivialBody,
    TraitConversion,
    ConstLifting,
    PreludeOrPromotion,
    NonDeprecatedAliasCompanion,
}

impl PrecomputedTriageHint {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HasTrivialBody => "has_trivial_body",
            Self::TraitConversion => "trait_conversion",
            Self::ConstLifting => "const_lifting",
            Self::PreludeOrPromotion => "prelude_or_promotion",
            Self::NonDeprecatedAliasCompanion => "non_deprecated_alias_companion",
        }
    }
}

impl fmt::Display for PrecomputedTriageHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of standard-library item recorded inside an inventory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedItemKind {
    Fn,
    AssocFn,
    AssocConst,
    Const,
    Static,
    Struct,
    Enum,
    Union,
    Trait,
    TypeAlias,
    Macro,
    TraitImpl,
    CratePromotion,
    Reexport,
    TypeParamDefault,
}

impl PrecomputedItemKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fn => "fn",
            Self::AssocFn => "assoc_fn",
            Self::AssocConst => "assoc_const",
            Self::Const => "const",
            Self::Static => "static",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Union => "union",
            Self::Trait => "trait",
            Self::TypeAlias => "type_alias",
            Self::Macro => "macro",
            Self::TraitImpl => "trait_impl",
            Self::CratePromotion => "crate_promotion",
            Self::Reexport => "reexport",
            Self::TypeParamDefault => "type_param_default",
        }
    }
}

impl fmt::Display for PrecomputedItemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Rust language edition (`2015`..=`2024`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedEdition {
    Edition2015,
    Edition2018,
    Edition2021,
    Edition2024,
}

impl PrecomputedEdition {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edition2015 => "2015",
            Self::Edition2018 => "2018",
            Self::Edition2021 => "2021",
            Self::Edition2024 => "2024",
        }
    }
}

impl fmt::Display for PrecomputedEdition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detection class distinguishing syntax-decidable rules from type-dependent guidelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedRuleClass {
    C1,
    C3,
    C4,
}

impl PrecomputedRuleClass {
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

impl fmt::Display for PrecomputedRuleClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Relative modernization impact for prioritizing guidelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedRuleImpact {
    Low,
    Medium,
    High,
}

impl PrecomputedRuleImpact {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for PrecomputedRuleImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Execution track for a declarative catalog passport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedRuleTrackKind {
    RustAst,
    Manifest,
    Text,
    GuidelineOnly,
}

impl PrecomputedRuleTrackKind {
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

impl fmt::Display for PrecomputedRuleTrackKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cargo target kind filter for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedTargetKind {
    Lib,
    ProcMacro,
    Bin,
    Test,
    Example,
    Bench,
    CustomBuild,
}

impl PrecomputedTargetKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::ProcMacro => "proc-macro",
            Self::Bin => "bin",
            Self::Test => "test",
            Self::Example => "example",
            Self::Bench => "bench",
            Self::CustomBuild => "custom-build",
        }
    }
}

impl fmt::Display for PrecomputedTargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SemVer impact of applying a modernization rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedSemverImpact {
    None,
    Breaking,
    Commitment,
}

impl PrecomputedSemverImpact {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Breaking => "breaking",
            Self::Commitment => "commitment",
        }
    }
}

impl fmt::Display for PrecomputedSemverImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Confidence level of a modernization rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedConfidence {
    Exact,
    Check,
}

impl PrecomputedConfidence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Check => "check",
        }
    }
}

impl fmt::Display for PrecomputedConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle maturity status of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedRuleStatus {
    Preview,
    Stable,
}

impl PrecomputedRuleStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Stable => "stable",
        }
    }
}

impl fmt::Display for PrecomputedRuleStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Default enablement state of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedRuleDefault {
    On,
    Off,
}

impl PrecomputedRuleDefault {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for PrecomputedRuleDefault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Rustc/rustfix suggestion applicability level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedApplicability {
    MachineApplicable,
    MaybeIncorrect,
    HasPlaceholders,
    Unspecified,
}

impl PrecomputedApplicability {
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

impl fmt::Display for PrecomputedApplicability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verification method required before accepting a `confidence = "check"` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedVerifiedBy {
    Build,
    Reading,
}

impl PrecomputedVerifiedBy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Reading => "reading",
        }
    }
}

impl fmt::Display for PrecomputedVerifiedBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Relationship between a catalog rule and a `rust-clippy` lint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedClippyRelation {
    SameFix,
    Risk,
}

impl PrecomputedClippyRelation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameFix => "same-fix",
            Self::Risk => "risk",
        }
    }
}

impl fmt::Display for PrecomputedClippyRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structural `Cargo.toml` detector identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrecomputedManifestDetector {
    RedundantResolverV2,
    RedundantResolverV3,
    WorkspaceDependencyInheritance,
    WorkspacePackageInheritance,
    CrateLintsTable,
    DeprecatedUnderscoreKeys,
}

impl PrecomputedManifestDetector {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RedundantResolverV2 => "redundant_resolver_v2",
            Self::RedundantResolverV3 => "redundant_resolver_v3",
            Self::WorkspaceDependencyInheritance => "workspace_dependency_inheritance",
            Self::WorkspacePackageInheritance => "workspace_package_inheritance",
            Self::CrateLintsTable => "crate_lints_table",
            Self::DeprecatedUnderscoreKeys => "deprecated_underscore_keys",
        }
    }
}

impl fmt::Display for PrecomputedManifestDetector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedInventoryItem {
    pub item_kind: PrecomputedItemKind,
    pub family: Option<&'static str>,
    pub paths: &'static [&'static str],
    pub trait_ref: Option<&'static str>,
    pub self_types: &'static [&'static str],
    pub where_bounds: Option<&'static str>,
    pub previously_in: Option<PrecomputedCrateTier>,
    pub previous_since: Option<(u32, u32)>,
    pub reexport_of: Option<&'static str>,
    pub is_prelude: Option<bool>,
    pub signature: Option<&'static str>,
    pub before_signature: Option<&'static str>,
    pub after_signature: Option<&'static str>,
    pub body: Option<&'static str>,
    pub methods: &'static [&'static str],
    pub docs_url: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedInventoryEntry {
    pub id: &'static str,
    pub kind: PrecomputedEntryKind,
    pub feature: Option<&'static str>,
    pub since: (u32, u32),
    pub const_since: Option<(u32, u32)>,
    pub available_in: Option<PrecomputedCrateTier>,
    pub triage_hint: Option<PrecomputedTriageHint>,
    pub clippy_msrvs: &'static [&'static str],
    pub section: Option<&'static str>,
    pub summary: Option<&'static str>,
    pub pr_url: Option<&'static str>,
    pub items: &'static [PrecomputedInventoryItem],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedEditionEntry {
    pub edition: PrecomputedEdition,
    pub rust_version: (u32, u32),
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub chapter_path: &'static str,
    pub lang_features: &'static [&'static str],
    pub summary: &'static str,
    pub docs_url: &'static str,
    pub triage_hint: Option<PrecomputedTriageHint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedBehaviorClasses {
    pub evaluation: &'static str,
    pub drop_order: &'static str,
    pub panic_overflow: &'static str,
    pub evaluation_count: &'static str,
    pub type_inference: &'static str,
    pub const_eval: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrecomputedBehavior {
    None,
    Classes(PrecomputedBehaviorClasses),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedClippyLint {
    pub name: &'static str,
    pub relation: PrecomputedClippyRelation,
}

/// Declarative rule passport precompiled from `catalog/entries/**/*.toml`.
/// Covers 100% of `C1`, `C3`, and `C4` knowledge entries for `guidelines list`, `explain`,
/// `export-clippy-candidates`, and CST rule binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedRuleEntry {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub class: PrecomputedRuleClass,
    pub impact: PrecomputedRuleImpact,
    pub track: PrecomputedRuleTrackKind,
    pub summary: &'static str,
    pub message: &'static str,
    pub requires: &'static [&'static str],
    pub requires_dependency: Option<&'static str>,
    pub crate_tier: Option<PrecomputedCrateTier>,
    pub const_override: Option<bool>,
    pub edition: Option<PrecomputedEdition>,
    pub targets: &'static [PrecomputedTargetKind],
    pub supersedes: &'static [&'static str],
    pub semver: PrecomputedSemverImpact,
    pub confidence: PrecomputedConfidence,
    pub status: PrecomputedRuleStatus,
    pub default: PrecomputedRuleDefault,
    pub earned: Option<PrecomputedApplicability>,
    pub check: Option<&'static str>,
    pub verified_by: Option<PrecomputedVerifiedBy>,
    pub behavior: PrecomputedBehavior,
    pub keep_when: Option<&'static str>,
    pub clippy_lints: &'static [PrecomputedClippyLint],
    pub before_example: Option<&'static str>,
    pub after_example: Option<&'static str>,
    pub clippy_candidate_note: Option<&'static str>,
    pub derived_since: (u32, u32),
    pub derived_const_since: Option<(u32, u32)>,
    pub derived_const_allowed: bool,
    pub derived_crate_tier: PrecomputedCrateTier,
    pub derived_edition: Option<PrecomputedEdition>,
    pub derived_introduces_new_syntax: bool,
}

/// Structural `Cargo.toml` rule precompiled from `catalog/manifest-rules.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedManifestRule {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub since: (u32, u32),
    pub edition: Option<PrecomputedEdition>,
    pub confidence: PrecomputedConfidence,
    pub status: PrecomputedRuleStatus,
    pub default: PrecomputedRuleDefault,
    pub earned: Option<PrecomputedApplicability>,
    pub behavior: PrecomputedBehavior,
    pub semver: PrecomputedSemverImpact,
    pub detector: PrecomputedManifestDetector,
    pub summary: &'static str,
    pub explanation: Option<&'static str>,
    pub keep_when: Option<&'static str>,
    pub check_message: Option<&'static str>,
    pub verified_by: Option<PrecomputedVerifiedBy>,
    pub requires: &'static [&'static str],
}

/// Non-Rust / string-literal text rule precompiled from `catalog/text-rules.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedTextRule {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub requires: &'static [&'static str],
    pub since: (u32, u32),
    pub edition: Option<PrecomputedEdition>,
    pub confidence: PrecomputedConfidence,
    pub status: PrecomputedRuleStatus,
    pub default: PrecomputedRuleDefault,
    pub behavior: PrecomputedBehavior,
    pub summary: &'static str,
    pub explanation: Option<&'static str>,
    pub keep_when: Option<&'static str>,
    pub check_message: Option<&'static str>,
    pub verified_by: Option<PrecomputedVerifiedBy>,
    pub files: &'static [&'static str],
    pub exclude_files: &'static [&'static str],
    pub pattern: &'static str,
    pub replacement: Option<&'static str>,
}

/// One-way path rewrite mapping precompiled from `catalog/reexports.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedPathRewrite {
    pub from: &'static str,
    pub to: &'static str,
}

/// One-way canonical path & re-export table precompiled from `catalog/reexports.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedReexports {
    pub schema_version: u32,
    pub exceptions: &'static [&'static str],
    pub std_to_core_modules: &'static [&'static str],
    pub alloc_to_core_modules: &'static [&'static str],
    pub std_to_alloc_modules: &'static [&'static str],
    pub prefix_map: &'static [PrecomputedPathRewrite],
    pub ecosystem_reexport: &'static [PrecomputedPathRewrite],
}

include!(concat!(env!("OUT_DIR"), "/embedded_catalog.rs"));
