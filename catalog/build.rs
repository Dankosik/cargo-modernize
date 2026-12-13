//! Pre-digests `catalog/inventory/*.toml`, `catalog/entries/**/*.toml`, `catalog/reexports.toml`,
//! `catalog/triage.toml`, `catalog/manifest-rules.toml`, and `catalog/text-rules.toml` into
//! typed `#![no_std]` `&'static` tables at build time with recursive `cargo::rerun-if-changed`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawCrateTier {
    Core,
    Alloc,
    Std,
    ProcMacro,
}

impl RawCrateTier {
    fn parse_path_head(head: &str) -> Option<Self> {
        match head {
            "core" => Some(Self::Core),
            "alloc" => Some(Self::Alloc),
            "std" => Some(Self::Std),
            "proc_macro" => Some(Self::ProcMacro),
            _ => None,
        }
    }

    const fn code(self) -> &'static str {
        match self {
            Self::Core => "PrecomputedCrateTier::Core",
            Self::Alloc => "PrecomputedCrateTier::Alloc",
            Self::Std => "PrecomputedCrateTier::Std",
            Self::ProcMacro => "PrecomputedCrateTier::ProcMacro",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawReleasesMdStatus {
    Complete,
    Pending,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawEntryKind {
    Lang,
    Lib,
    Const,
    BoundRelaxation,
    Note,
    Deprecated,
}

impl RawEntryKind {
    const fn code(self) -> &'static str {
        match self {
            Self::Lang => "PrecomputedEntryKind::Lang",
            Self::Lib => "PrecomputedEntryKind::Lib",
            Self::Const => "PrecomputedEntryKind::Const",
            Self::BoundRelaxation => "PrecomputedEntryKind::BoundRelaxation",
            Self::Note => "PrecomputedEntryKind::Note",
            Self::Deprecated => "PrecomputedEntryKind::Deprecated",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawTriageHint {
    HasTrivialBody,
    TraitConversion,
    ConstLifting,
    PreludeOrPromotion,
    NonDeprecatedAliasCompanion,
}

impl RawTriageHint {
    const fn code(self) -> &'static str {
        match self {
            Self::HasTrivialBody => "PrecomputedTriageHint::HasTrivialBody",
            Self::TraitConversion => "PrecomputedTriageHint::TraitConversion",
            Self::ConstLifting => "PrecomputedTriageHint::ConstLifting",
            Self::PreludeOrPromotion => "PrecomputedTriageHint::PreludeOrPromotion",
            Self::NonDeprecatedAliasCompanion => {
                "PrecomputedTriageHint::NonDeprecatedAliasCompanion"
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawItemKind {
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

impl RawItemKind {
    const fn code(self) -> &'static str {
        match self {
            Self::Fn => "PrecomputedItemKind::Fn",
            Self::AssocFn => "PrecomputedItemKind::AssocFn",
            Self::AssocConst => "PrecomputedItemKind::AssocConst",
            Self::Const => "PrecomputedItemKind::Const",
            Self::Static => "PrecomputedItemKind::Static",
            Self::Struct => "PrecomputedItemKind::Struct",
            Self::Enum => "PrecomputedItemKind::Enum",
            Self::Union => "PrecomputedItemKind::Union",
            Self::Trait => "PrecomputedItemKind::Trait",
            Self::TypeAlias => "PrecomputedItemKind::TypeAlias",
            Self::Macro => "PrecomputedItemKind::Macro",
            Self::TraitImpl => "PrecomputedItemKind::TraitImpl",
            Self::CratePromotion => "PrecomputedItemKind::CratePromotion",
            Self::Reexport => "PrecomputedItemKind::Reexport",
            Self::TypeParamDefault => "PrecomputedItemKind::TypeParamDefault",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
enum RawEdition {
    #[serde(rename = "2015")]
    Edition2015,
    #[serde(rename = "2018")]
    Edition2018,
    #[serde(rename = "2021")]
    Edition2021,
    #[serde(rename = "2024")]
    Edition2024,
}

impl RawEdition {
    const fn code(self) -> &'static str {
        match self {
            Self::Edition2015 => "PrecomputedEdition::Edition2015",
            Self::Edition2018 => "PrecomputedEdition::Edition2018",
            Self::Edition2021 => "PrecomputedEdition::Edition2021",
            Self::Edition2024 => "PrecomputedEdition::Edition2024",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawRuleClass {
    C1,
    C3,
    C4,
}

impl RawRuleClass {
    const fn code(self) -> &'static str {
        match self {
            Self::C1 => "PrecomputedRuleClass::C1",
            Self::C3 => "PrecomputedRuleClass::C3",
            Self::C4 => "PrecomputedRuleClass::C4",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawRuleImpact {
    Low,
    #[default]
    Medium,
    High,
}

impl RawRuleImpact {
    const fn code(self) -> &'static str {
        match self {
            Self::Low => "PrecomputedRuleImpact::Low",
            Self::Medium => "PrecomputedRuleImpact::Medium",
            Self::High => "PrecomputedRuleImpact::High",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RawRuleTrackKind {
    #[default]
    RustAst,
    Manifest,
    Text,
    GuidelineOnly,
}

impl RawRuleTrackKind {
    const fn code(self) -> &'static str {
        match self {
            Self::RustAst => "PrecomputedRuleTrackKind::RustAst",
            Self::Manifest => "PrecomputedRuleTrackKind::Manifest",
            Self::Text => "PrecomputedRuleTrackKind::Text",
            Self::GuidelineOnly => "PrecomputedRuleTrackKind::GuidelineOnly",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
enum RawTargetKind {
    #[serde(rename = "lib")]
    Lib,
    #[serde(rename = "proc-macro")]
    ProcMacro,
    #[serde(rename = "bin")]
    Bin,
    #[serde(rename = "test")]
    Test,
    #[serde(rename = "example")]
    Example,
    #[serde(rename = "bench")]
    Bench,
    #[serde(rename = "custom-build")]
    CustomBuild,
}

impl RawTargetKind {
    const fn code(self) -> &'static str {
        match self {
            Self::Lib => "PrecomputedTargetKind::Lib",
            Self::ProcMacro => "PrecomputedTargetKind::ProcMacro",
            Self::Bin => "PrecomputedTargetKind::Bin",
            Self::Test => "PrecomputedTargetKind::Test",
            Self::Example => "PrecomputedTargetKind::Example",
            Self::Bench => "PrecomputedTargetKind::Bench",
            Self::CustomBuild => "PrecomputedTargetKind::CustomBuild",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawSemverImpact {
    #[default]
    None,
    Breaking,
    Commitment,
}

impl RawSemverImpact {
    const fn code(self) -> &'static str {
        match self {
            Self::None => "PrecomputedSemverImpact::None",
            Self::Breaking => "PrecomputedSemverImpact::Breaking",
            Self::Commitment => "PrecomputedSemverImpact::Commitment",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawConfidence {
    Exact,
    Check,
}

impl RawConfidence {
    const fn code(self) -> &'static str {
        match self {
            Self::Exact => "PrecomputedConfidence::Exact",
            Self::Check => "PrecomputedConfidence::Check",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawRuleStatus {
    Preview,
    Stable,
}

impl RawRuleStatus {
    const fn code(self) -> &'static str {
        match self {
            Self::Preview => "PrecomputedRuleStatus::Preview",
            Self::Stable => "PrecomputedRuleStatus::Stable",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawRuleDefault {
    #[default]
    On,
    Off,
}

impl RawRuleDefault {
    const fn code(self) -> &'static str {
        match self {
            Self::On => "PrecomputedRuleDefault::On",
            Self::Off => "PrecomputedRuleDefault::Off",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
enum RawApplicability {
    MachineApplicable,
    MaybeIncorrect,
    HasPlaceholders,
    Unspecified,
}

impl RawApplicability {
    const fn code(self) -> &'static str {
        match self {
            Self::MachineApplicable => "PrecomputedApplicability::MachineApplicable",
            Self::MaybeIncorrect => "PrecomputedApplicability::MaybeIncorrect",
            Self::HasPlaceholders => "PrecomputedApplicability::HasPlaceholders",
            Self::Unspecified => "PrecomputedApplicability::Unspecified",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawVerifiedBy {
    Build,
    Reading,
}

impl RawVerifiedBy {
    const fn code(self) -> &'static str {
        match self {
            Self::Build => "PrecomputedVerifiedBy::Build",
            Self::Reading => "PrecomputedVerifiedBy::Reading",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RawClippyRelation {
    SameFix,
    Risk,
}

impl RawClippyRelation {
    const fn code(self) -> &'static str {
        match self {
            Self::SameFix => "PrecomputedClippyRelation::SameFix",
            Self::Risk => "PrecomputedClippyRelation::Risk",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawManifestDetector {
    RedundantResolverV2,
    RedundantResolverV3,
    WorkspaceDependencyInheritance,
    WorkspacePackageInheritance,
    CrateLintsTable,
    DeprecatedUnderscoreKeys,
}

impl RawManifestDetector {
    const fn code(self) -> &'static str {
        match self {
            Self::RedundantResolverV2 => "PrecomputedManifestDetector::RedundantResolverV2",
            Self::RedundantResolverV3 => "PrecomputedManifestDetector::RedundantResolverV3",
            Self::WorkspaceDependencyInheritance => {
                "PrecomputedManifestDetector::WorkspaceDependencyInheritance"
            }
            Self::WorkspacePackageInheritance => {
                "PrecomputedManifestDetector::WorkspacePackageInheritance"
            }
            Self::CrateLintsTable => "PrecomputedManifestDetector::CrateLintsTable",
            Self::DeprecatedUnderscoreKeys => {
                "PrecomputedManifestDetector::DeprecatedUnderscoreKeys"
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RawTriageOutcome {
    Rule,
    NoOldForm,
    EcosystemCrate,
    NeedsTypes,
    Unmatched,
    OutOfScope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawTriageEntry {
    key: String,
    since: String,
    outcome: RawTriageOutcome,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    checked_sources: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawTriageFile {
    covers: [String; 2],
    #[serde(default, rename = "entry")]
    entries: Vec<RawTriageEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvFile {
    schema_version: u32,
    rust_version: String,
    source_ref: String,
    prev_ref: String,
    releases_md_status: RawReleasesMdStatus,
    #[serde(rename = "entry", default)]
    entries: Vec<RawInvEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvEntry {
    id: String,
    kind: RawEntryKind,
    feature: Option<String>,
    since: String,
    const_since: Option<String>,
    available_in: Option<RawCrateTier>,
    triage_hint: Option<RawTriageHint>,
    #[serde(default)]
    clippy_msrvs: Vec<String>,
    section: Option<String>,
    summary: Option<String>,
    pr_url: Option<String>,
    #[serde(default)]
    items: Vec<RawInvItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvItem {
    item_kind: RawItemKind,
    family: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    trait_ref: Option<String>,
    #[serde(default)]
    self_types: Vec<String>,
    where_bounds: Option<String>,
    previously_in: Option<RawCrateTier>,
    previous_since: Option<String>,
    reexport_of: Option<String>,
    is_prelude: Option<bool>,
    signature: Option<String>,
    before_signature: Option<String>,
    after_signature: Option<String>,
    body: Option<String>,
    #[serde(default)]
    methods: Vec<String>,
    docs_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEditionFile {
    schema_version: u32,
    edition: RawEdition,
    rust_version: String,
    source_ref: String,
    #[serde(rename = "entry", default)]
    entries: Vec<RawEditionEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEditionEntry {
    id: String,
    category: String,
    title: String,
    chapter_path: String,
    #[serde(default)]
    lang_features: Vec<String>,
    summary: String,
    docs_url: String,
    triage_hint: Option<RawTriageHint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleEntriesFile {
    #[serde(rename = "entry", default)]
    entries: Vec<RawRuleEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawOneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> RawOneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(x) => vec![x],
            Self::Many(v) => v,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawBehaviorClasses {
    evaluation: String,
    drop_order: String,
    panic_overflow: String,
    evaluation_count: String,
    type_inference: String,
    const_eval: String,
}

impl RawBehaviorClasses {
    fn all_same(&self) -> bool {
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

enum RawBehavior {
    None,
    Classes(RawBehaviorClasses),
}

impl RawBehavior {
    fn is_none(&self) -> bool {
        match self {
            Self::None => true,
            Self::Classes(c) => c.all_same(),
        }
    }

    fn validate(&self, rule_id: &str) {
        if let Self::Classes(c) = self {
            for (field, val) in [
                ("evaluation", &c.evaluation),
                ("drop-order", &c.drop_order),
                ("panic-overflow", &c.panic_overflow),
                ("evaluation-count", &c.evaluation_count),
                ("type-inference", &c.type_inference),
                ("const-eval", &c.const_eval),
            ] {
                assert!(
                    !val.trim().is_empty(),
                    "rule `{rule_id}`: `[behavior].{field}` must not be empty"
                );
            }
        }
    }
}

impl<'de> Deserialize<'de> for RawBehavior {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RawBehavior;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("\"none\" or a table with all 6 behavioral classes")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.trim() == "none" {
                    Ok(RawBehavior::None)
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
                let classes = RawBehaviorClasses::deserialize(
                    serde::de::value::MapAccessDeserializer::new(map),
                )?;
                Ok(RawBehavior::Classes(classes))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClippyLint {
    name: String,
    relation: RawClippyRelation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawRuleEntry {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    class: RawRuleClass,
    #[serde(default)]
    impact: RawRuleImpact,
    #[serde(default)]
    track: RawRuleTrackKind,
    summary: String,
    message: String,
    requires: Vec<String>,
    #[serde(default)]
    requires_dependency: Option<String>,
    #[serde(default)]
    crate_tier: Option<RawCrateTier>,
    #[serde(default, rename = "const")]
    const_override: Option<bool>,
    #[serde(default)]
    edition: Option<RawEdition>,
    #[serde(default)]
    targets: Vec<RawTargetKind>,
    #[serde(default)]
    supersedes: Vec<String>,
    #[serde(default)]
    semver: RawSemverImpact,
    confidence: RawConfidence,
    status: RawRuleStatus,
    #[serde(default)]
    default: RawRuleDefault,
    #[serde(default)]
    earned: Option<RawApplicability>,
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    verified_by: Option<RawVerifiedBy>,
    behavior: RawBehavior,
    #[serde(default)]
    keep_when: Option<String>,
    #[serde(default)]
    clippy_lint: Option<RawOneOrMany<RawClippyLint>>,
    #[serde(default)]
    before_example: Option<String>,
    #[serde(default)]
    after_example: Option<String>,
    #[serde(default)]
    clippy_candidate_note: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawManifestRulesFile {
    #[serde(default, rename = "rule")]
    rules: Vec<RawManifestRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawManifestRule {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    since: String,
    #[serde(default)]
    edition: Option<RawEdition>,
    confidence: RawConfidence,
    status: RawRuleStatus,
    #[serde(default)]
    default: RawRuleDefault,
    #[serde(default)]
    earned: Option<RawApplicability>,
    behavior: RawBehavior,
    #[serde(default)]
    semver: RawSemverImpact,
    detector: RawManifestDetector,
    summary: String,
    #[serde(default)]
    explanation: Option<String>,
    #[serde(default)]
    keep_when: Option<String>,
    #[serde(default)]
    check_message: Option<String>,
    #[serde(default)]
    verified_by: Option<RawVerifiedBy>,
    #[serde(default)]
    requires: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawTextRulesFile {
    #[serde(default, rename = "rule")]
    rules: Vec<RawTextRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawTextRule {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    requires: Vec<String>,
    since: String,
    #[serde(default)]
    edition: Option<RawEdition>,
    confidence: RawConfidence,
    status: RawRuleStatus,
    #[serde(default)]
    default: RawRuleDefault,
    behavior: RawBehavior,
    summary: String,
    #[serde(default)]
    explanation: Option<String>,
    #[serde(default)]
    keep_when: Option<String>,
    #[serde(default)]
    check_message: Option<String>,
    #[serde(default)]
    verified_by: Option<RawVerifiedBy>,
    files: Vec<String>,
    #[serde(default)]
    exclude_files: Vec<String>,
    pattern: String,
    #[serde(default)]
    replacement: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPathRewriteEntry {
    from: String,
    to: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReexportsFile {
    schema_version: u32,
    #[serde(default)]
    exceptions: Vec<String>,
    #[serde(default)]
    std_to_core_modules: Vec<String>,
    #[serde(default)]
    alloc_to_core_modules: Vec<String>,
    #[serde(default)]
    std_to_alloc_modules: Vec<String>,
    #[serde(default)]
    prefix_map: Vec<RawPathRewriteEntry>,
    #[serde(default)]
    ecosystem_reexport: Vec<RawPathRewriteEntry>,
}

fn parse_ver_pair(raw: &str) -> Result<(u32, u32), String> {
    let trimmed = raw.trim();
    let core = trimmed
        .split(['-', '+'])
        .next()
        .ok_or_else(|| format!("invalid Rust version string: `{raw}`"))?;
    let mut parts = core.split('.');
    let maj: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid major version in `{raw}`"))?;
    let min: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid minor version in `{raw}`"))?;
    if let Some(patch_str) = parts.next() {
        let _: u32 = patch_str
            .parse()
            .map_err(|_| format!("invalid patch version `{patch_str}` in `{raw}`"))?;
    }
    assert!(
        parts.next().is_none(),
        "invalid Rust version string with extra components: `{raw}`"
    );
    Ok((maj, min))
}

fn validate_kebab_id(id: &str, label: &str) {
    assert!(
        !id.is_empty()
            && id.starts_with(|c: char| c.is_ascii_lowercase())
            && !id.ends_with('-')
            && !id.contains("--")
            && id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
        "invalid {label} `{id}`: expected kebab-case"
    );
}

fn collect_toml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    println!("cargo::rerun-if-changed={}", dir.display());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_toml_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("toml") {
            println!("cargo::rerun-if-changed={}", p.display());
            out.push(p);
        }
    }
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    println!("cargo::rerun-if-changed={}", dir.display());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_all_files(&p, out);
        } else if p.is_file() {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if fname.starts_with('.') {
                continue;
            }
            println!("cargo::rerun-if-changed={}", p.display());
            out.push(p);
        }
    }
}

fn to_manifest_rel_unix(manifest_dir: &Path, p: &Path) -> Result<String, String> {
    let rel = p.strip_prefix(manifest_dir).map_err(|_| {
        format!(
            "path `{}` must reside inside `{}`",
            p.display(),
            manifest_dir.display()
        )
    })?;
    Ok(rel.to_string_lossy().replace('\\', "/"))
}

fn fmt_opt_str(opt: &Option<String>) -> String {
    match opt {
        Some(s) => format!("Some({s:?})"),
        None => "None".to_string(),
    }
}

fn fmt_opt_bool(opt: Option<bool>) -> String {
    match opt {
        Some(b) => format!("Some({b})"),
        None => "None".to_string(),
    }
}

fn fmt_opt_ver(opt: &Option<String>) -> Result<String, String> {
    match opt {
        Some(s) => {
            let (ma, mi) = parse_ver_pair(s)?;
            Ok(format!("Some(({ma}, {mi}))"))
        }
        None => Ok("None".to_string()),
    }
}

fn fmt_opt_code<T>(opt: Option<T>, code_fn: fn(T) -> &'static str) -> String {
    match opt {
        Some(v) => format!("Some({})", code_fn(v)),
        None => "None".to_string(),
    }
}

fn fmt_str_slice(list: &[String]) -> String {
    if list.is_empty() {
        return "&[]".to_string();
    }
    let items: Vec<String> = list.iter().map(|s| format!("{s:?}")).collect();
    format!("&[{}]", items.join(", "))
}

fn fmt_target_slice(list: &[RawTargetKind]) -> String {
    if list.is_empty() {
        return "&[]".to_string();
    }
    let items: Vec<&'static str> = list.iter().copied().map(RawTargetKind::code).collect();
    format!("&[{}]", items.join(", "))
}

fn fmt_behavior(beh: &RawBehavior, id: &str) -> String {
    beh.validate(id);
    match beh {
        RawBehavior::None => "PrecomputedBehavior::None".to_string(),
        RawBehavior::Classes(c) => format!(
            "PrecomputedBehavior::Classes(PrecomputedBehaviorClasses {{ evaluation: {:?}, drop_order: {:?}, panic_overflow: {:?}, evaluation_count: {:?}, type_inference: {:?}, const_eval: {:?} }})",
            c.evaluation,
            c.drop_order,
            c.panic_overflow,
            c.evaluation_count,
            c.type_inference,
            c.const_eval,
        ),
    }
}

fn fmt_clippy_lints(opt: Option<RawOneOrMany<RawClippyLint>>) -> String {
    let list = opt.map(RawOneOrMany::into_vec).unwrap_or_default();
    if list.is_empty() {
        return "&[]".to_string();
    }
    let items: Vec<String> = list
        .into_iter()
        .map(|cl| {
            format!(
                "PrecomputedClippyLint {{ name: {:?}, relation: {} }}",
                cl.name,
                cl.relation.code()
            )
        })
        .collect();
    format!("&[{}]", items.join(", "))
}

fn fmt_path_rewrites(list: &[RawPathRewriteEntry]) -> String {
    if list.is_empty() {
        return "&[]".to_string();
    }
    let items: Vec<String> = list
        .iter()
        .map(|e| {
            format!(
                "PrecomputedPathRewrite {{ from: {:?}, to: {:?} }}",
                e.from, e.to
            )
        })
        .collect();
    format!("&[{}]", items.join(", "))
}

fn infer_path_tier(path: &str, fallback: Option<RawCrateTier>) -> RawCrateTier {
    path.split("::")
        .next()
        .and_then(RawCrateTier::parse_path_head)
        .or(fallback)
        .unwrap_or(RawCrateTier::Core)
}

fn strip_raw_ident(s: &str) -> &str {
    s.strip_prefix("r#").unwrap_or(s)
}

fn extract_ident_set(src: &str) -> BTreeSet<String> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .map(|s| strip_raw_ident(s).to_string())
        .collect()
}

struct BuildInvItem {
    item_kind: RawItemKind,
    paths: Vec<String>,
}

struct BuildInvEntry {
    kind: RawEntryKind,
    since: (u32, u32),
    const_since: Option<(u32, u32)>,
    available_in: Option<RawCrateTier>,
    items: Vec<BuildInvItem>,
}

struct BuildInvIndex {
    entries: Vec<BuildInvEntry>,
    by_id: BTreeMap<String, usize>,
    by_feature: BTreeMap<String, Vec<usize>>,
    path_const_since: BTreeMap<String, (u32, u32)>,
    edition_by_id: BTreeMap<String, (RawEdition, (u32, u32))>,
}

struct BuildDerivedMeta {
    since: (u32, u32),
    const_since: Option<(u32, u32)>,
    const_allowed: bool,
    crate_tier: RawCrateTier,
    edition: Option<RawEdition>,
    introduces_new_syntax: bool,
}

impl BuildInvIndex {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            by_id: BTreeMap::new(),
            by_feature: BTreeMap::new(),
            path_const_since: BTreeMap::new(),
            edition_by_id: BTreeMap::new(),
        }
    }

    fn ingest_release_entry(&mut self, e: &RawInvEntry, since: (u32, u32)) -> Result<(), String> {
        let const_since = match e.const_since.as_deref() {
            Some(raw) => Some(parse_ver_pair(raw)?),
            None => None,
        };
        if let Some(cs) = const_since {
            for item in &e.items {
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
        let idx = self.entries.len();
        let items = e
            .items
            .iter()
            .map(|it| BuildInvItem {
                item_kind: it.item_kind,
                paths: it.paths.clone(),
            })
            .collect();
        self.entries.push(BuildInvEntry {
            kind: e.kind,
            since,
            const_since,
            available_in: e.available_in,
            items,
        });
        if let Some(ref feat) = e.feature {
            self.by_feature.entry(feat.clone()).or_default().push(idx);
        }
        self.by_id.insert(e.id.clone(), idx);
        Ok(())
    }

    fn derive_rule_meta(&self, rule: &RawRuleEntry) -> Result<BuildDerivedMeta, String> {
        assert!(
            !rule.requires.is_empty(),
            "rule `{}`: `requires` must reference at least one inventory entry",
            rule.id
        );
        let mut since = (1u32, 0u32);
        let mut inferred_tier = RawCrateTier::Core;
        let mut matched_specific_item_tier: Option<RawCrateTier> = None;
        let mut has_lib_req = false;
        let mut all_lib_reqs_const = true;
        let mut all_lib_reqs_allow_explicit_const = true;
        let mut max_const_since: Option<(u32, u32)> = None;
        let mut min_edition: Option<RawEdition> = None;
        let mut introduces_new_syntax = false;

        let hint_idents = rule
            .after_example
            .as_deref()
            .map(extract_ident_set)
            .unwrap_or_default();

        for req in &rule.requires {
            if let Some(&(ed, ed_since)) = self.edition_by_id.get(req) {
                since = since.max(ed_since);
                min_edition = Some(min_edition.map_or(ed, |prev| prev.max(ed)));
                introduces_new_syntax = true;
                continue;
            }
            let entry_indices: Vec<usize> = if let Some(&idx) = self.by_id.get(req) {
                vec![idx]
            } else if let Some(list) = self.by_feature.get(req) {
                let non_depr: Vec<usize> = list
                    .iter()
                    .copied()
                    .filter(|&i| self.entries[i].kind != RawEntryKind::Deprecated)
                    .collect();
                let active = if non_depr.is_empty() {
                    list.clone()
                } else {
                    non_depr
                };
                let distinct_versions: BTreeSet<(u32, u32)> =
                    active.iter().map(|&i| self.entries[i].since).collect();
                assert!(
                    distinct_versions.len() <= 1,
                    "rule `{}`: ambiguous bare feature `{req}` stabilized across multiple releases",
                    rule.id
                );
                active
            } else {
                return Err(format!(
                    "rule `{}`: unknown `requires` key `{req}` (not in catalog/inventory)",
                    rule.id
                ));
            };

            for idx in entry_indices {
                let entry = &self.entries[idx];
                since = since.max(entry.since);
                if entry.kind == RawEntryKind::Lang {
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
                if matches!(entry.kind, RawEntryKind::Lib | RawEntryKind::Const) {
                    has_lib_req = true;
                    let all_pure_const_or_type = !entry.items.is_empty()
                        && entry.items.iter().all(|it| {
                            matches!(
                                it.item_kind,
                                RawItemKind::AssocConst
                                    | RawItemKind::Const
                                    | RawItemKind::TypeAlias
                            )
                        });
                    let all_non_fn_items = !entry.items.is_empty()
                        && entry.items.iter().all(|it| {
                            matches!(
                                it.item_kind,
                                RawItemKind::AssocConst
                                    | RawItemKind::Const
                                    | RawItemKind::TypeAlias
                                    | RawItemKind::Struct
                                    | RawItemKind::Enum
                                    | RawItemKind::Union
                                    | RawItemKind::Macro
                                    | RawItemKind::TraitImpl
                                    | RawItemKind::Reexport
                                    | RawItemKind::CratePromotion
                            )
                        });
                    let effective_cs = entry.const_since.or_else(|| {
                        if all_pure_const_or_type {
                            return Some(entry.since);
                        }
                        let mut item_cs: Option<(u32, u32)> = None;
                        for item in &entry.items {
                            for p in &item.paths {
                                let leaf = p.rsplit("::").next().unwrap_or(p);
                                if hint_idents.is_empty() || hint_idents.contains(leaf) {
                                    if let Some(&cs) = self.path_const_since.get(p) {
                                        item_cs = Some(item_cs.map_or(cs, |prev| prev.max(cs)));
                                    }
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

        let auto_tier = matched_specific_item_tier.unwrap_or(inferred_tier);
        let crate_tier = rule.crate_tier.unwrap_or(auto_tier);

        let (const_allowed, const_since) = match rule.const_override {
            Some(false) => (false, None),
            Some(true) => {
                assert!(
                    !(has_lib_req && !all_lib_reqs_const && !all_lib_reqs_allow_explicit_const),
                    "rule `{}` sets `const = true`, but required library API has no `#[rustc_const_stable]` in inventory",
                    rule.id
                );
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

        let edition = match (rule.edition, min_edition) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        Ok(BuildDerivedMeta {
            since,
            const_since,
            const_allowed,
            crate_tier,
            edition,
            introduces_new_syntax,
        })
    }
}

fn fmt_opt_ver_pair(opt: Option<(u32, u32)>) -> String {
    match opt {
        Some((ma, mi)) => format!("Some(({ma}, {mi}))"),
        None => "None".to_string(),
    }
}

fn validate_unique_non_empty(list: &[String], section: &str) {
    let mut seen = BTreeSet::new();
    for item in list {
        let trimmed = item.trim();
        assert!(
            !trimmed.is_empty(),
            "catalog/reexports.toml `{section}` contains an empty entry"
        );
        assert!(
            seen.insert(trimmed),
            "catalog/reexports.toml `{section}` contains duplicate entry `{trimmed}`"
        );
    }
}

fn validate_reexports(parsed: &RawReexportsFile) {
    assert_eq!(
        parsed.schema_version, 1,
        "unsupported catalog/reexports.toml schema_version {} (expected 1)",
        parsed.schema_version
    );
    validate_unique_non_empty(&parsed.exceptions, "exceptions");
    validate_unique_non_empty(&parsed.std_to_core_modules, "std_to_core_modules");
    validate_unique_non_empty(&parsed.alloc_to_core_modules, "alloc_to_core_modules");
    validate_unique_non_empty(&parsed.std_to_alloc_modules, "std_to_alloc_modules");
    assert!(
        parsed
            .exceptions
            .iter()
            .any(|e| e == "std::panic::PanicInfo"),
        "catalog/reexports.toml `exceptions` must protect `std::panic::PanicInfo`"
    );

    let mut seen_from = BTreeSet::new();
    for (section, entries) in [
        ("prefix_map", &parsed.prefix_map),
        ("ecosystem_reexport", &parsed.ecosystem_reexport),
    ] {
        assert!(
            !entries.is_empty(),
            "catalog/reexports.toml `{section}` must not be empty"
        );
        for entry in entries {
            let from = entry.from.trim();
            let to = entry.to.trim();
            assert!(
                !from.is_empty() && !to.is_empty(),
                "catalog/reexports.toml `{section}` contains empty `from` or `to`"
            );
            assert!(
                from != to,
                "catalog/reexports.toml `{section}` has no-op rewrite `{from}` -> `{to}`"
            );
            assert!(
                seen_from.insert(from),
                "catalog/reexports.toml contains duplicate rewrite source `{from}`"
            );
            assert!(
                to.starts_with("core::") || to.starts_with("alloc::") || to.starts_with("std::"),
                "catalog/reexports.toml `{section}` target `{to}` must start with `core::`, `alloc::`, or `std::`"
            );
            assert!(
                !(from.starts_with("core::")
                    || (from.starts_with("alloc::") && !to.starts_with("core::"))
                    || (from.starts_with("std::") && to.starts_with("std::"))),
                "catalog/reexports.toml `{section}` violates one-way tier rewrite: `{from}` -> `{to}`"
            );
        }
    }
}

fn validate_rule_entry(e: &RawRuleEntry) {
    validate_kebab_id(&e.id, "rule id");
    for al in &e.aliases {
        validate_kebab_id(al, "rule alias");
        assert!(al != &e.id, "rule `{}` lists itself in `aliases`", e.id);
    }
    assert!(
        !e.summary.trim().is_empty(),
        "rule `{}`: `summary` must not be empty",
        e.id
    );
    assert!(
        !e.message.trim().is_empty(),
        "rule `{}`: `message` must not be empty",
        e.id
    );
    e.behavior.validate(&e.id);
    if e.confidence == RawConfidence::Check {
        let has_check = e
            .check
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        assert!(
            has_check,
            "rule `{}`: `confidence = \"check\"` requires a non-empty `check` explanation",
            e.id
        );
    }
    if e.class == RawRuleClass::C4 {
        assert!(
            e.track != RawRuleTrackKind::RustAst,
            "rule `{}`: class `c4` cannot use `track = \"rust-ast\"`; use `track = \"guideline-only\"`",
            e.id
        );
    }
    if e.earned == Some(RawApplicability::MachineApplicable) {
        assert!(
            e.track == RawRuleTrackKind::RustAst,
            "rule `{}` sets `earned = \"MachineApplicable\"`, which is only valid for executable `rust-ast` rules",
            e.id
        );
        assert!(
            e.confidence == RawConfidence::Exact,
            "rule `{}` sets `earned = \"MachineApplicable\"`, which requires `confidence = \"exact\"`",
            e.id
        );
        assert!(
            e.behavior.is_none(),
            "rule `{}` sets `earned = \"MachineApplicable\"`, which requires `behavior = \"none\"`",
            e.id
        );
        assert!(
            e.verified_by.is_none(),
            "rule `{}` sets `earned = \"MachineApplicable\"` alongside `verified-by`",
            e.id
        );
    }
}

fn check_dag<'a>(
    id: &'a str,
    graph: &'a BTreeMap<String, Vec<String>>,
    alias_to_id: &'a BTreeMap<String, String>,
    visiting: &mut BTreeSet<&'a str>,
    visited: &mut BTreeSet<&'a str>,
) {
    if visited.contains(id) {
        return;
    }
    assert!(
        visiting.insert(id),
        "cycle detected in `supersedes` graph involving `{id}`"
    );
    if let Some(deps) = graph.get(id) {
        for dep in deps {
            let target = alias_to_id
                .get(dep.as_str())
                .map(String::as_str)
                .unwrap_or(dep.as_str());
            assert!(target != id, "rule `{id}` cannot supersede itself");
            if graph.contains_key(target) {
                check_dag(target, graph, alias_to_id, visiting, visited);
            }
        }
    }
    visiting.remove(id);
    visited.insert(id);
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("cargo-modernize-catalog build error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR")
            .map_err(|e| format!("missing CARGO_MANIFEST_DIR environment variable: {e}"))?,
    );

    for rel_file in [
        "reexports.toml",
        "triage.toml",
        "manifest-rules.toml",
        "text-rules.toml",
    ] {
        println!(
            "cargo::rerun-if-changed={}",
            manifest_dir.join(rel_file).display()
        );
    }

    let mut inv_files = Vec::new();
    collect_toml_files(&manifest_dir.join("inventory"), &mut inv_files);

    let mut entry_files = Vec::new();
    collect_toml_files(&manifest_dir.join("entries"), &mut entry_files);

    let mut fixture_files = Vec::new();
    let fixtures_dir = manifest_dir.join("fixtures");
    collect_all_files(&fixtures_dir, &mut fixture_files);

    let mut code = String::with_capacity(512 * 1024);
    code.push_str("// @generated by catalog/build.rs\n");

    let mut max_ver = (1u32, 56u32);
    let mut release_entries_code = String::with_capacity(384 * 1024);
    let mut edition_entries_code = String::with_capacity(16 * 1024);
    let mut build_inv = BuildInvIndex::new();

    for p in &inv_files {
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid inventory filename: {}", p.display()))?;
        let raw = fs::read_to_string(p)
            .map_err(|e| format!("failed to read inventory file {}: {e}", p.display()))?;
        if fname.starts_with("edition-") {
            let ef: RawEditionFile = toml::from_str(&raw)
                .map_err(|e| format!("invalid edition inventory {}: {e}", p.display()))?;
            assert_eq!(
                ef.schema_version,
                1,
                "unsupported schema_version {} in {}",
                ef.schema_version,
                p.display()
            );
            assert!(
                !ef.source_ref.trim().is_empty(),
                "empty source_ref in {}",
                p.display()
            );
            let rv = parse_ver_pair(&ef.rust_version)?;
            for e in &ef.entries {
                build_inv
                    .edition_by_id
                    .insert(e.id.clone(), (ef.edition, rv));
                let _ = writeln!(
                    edition_entries_code,
                    "    PrecomputedEditionEntry {{ edition: {}, rust_version: ({}, {}), id: {:?}, category: {:?}, title: {:?}, chapter_path: {:?}, lang_features: {}, summary: {:?}, docs_url: {:?}, triage_hint: {} }},",
                    ef.edition.code(),
                    rv.0,
                    rv.1,
                    e.id,
                    e.category,
                    e.title,
                    e.chapter_path,
                    fmt_str_slice(&e.lang_features),
                    e.summary,
                    e.docs_url,
                    fmt_opt_code(e.triage_hint, RawTriageHint::code),
                );
            }
        } else if fname.starts_with("1.") {
            let rf: RawInvFile = toml::from_str(&raw)
                .map_err(|e| format!("invalid release inventory {}: {e}", p.display()))?;
            assert_eq!(
                rf.schema_version,
                1,
                "unsupported schema_version {} in {}",
                rf.schema_version,
                p.display()
            );
            assert!(
                !rf.source_ref.trim().is_empty() && !rf.prev_ref.trim().is_empty(),
                "empty source_ref or prev_ref in {}",
                p.display()
            );
            let _ = rf.releases_md_status;
            let rv = parse_ver_pair(&rf.rust_version)?;
            if rv > max_ver {
                max_ver = rv;
            }
            for e in &rf.entries {
                let since = parse_ver_pair(&e.since)?;
                build_inv.ingest_release_entry(e, since)?;
                let mut items_buf = String::from("&[");
                for it in &e.items {
                    let prev_since = fmt_opt_ver(&it.previous_since)?;
                    let _ = write!(
                        items_buf,
                        "PrecomputedInventoryItem {{ item_kind: {}, family: {}, paths: {}, trait_ref: {}, self_types: {}, where_bounds: {}, previously_in: {}, previous_since: {}, reexport_of: {}, is_prelude: {}, signature: {}, before_signature: {}, after_signature: {}, body: {}, methods: {}, docs_url: {} }}, ",
                        it.item_kind.code(),
                        fmt_opt_str(&it.family),
                        fmt_str_slice(&it.paths),
                        fmt_opt_str(&it.trait_ref),
                        fmt_str_slice(&it.self_types),
                        fmt_opt_str(&it.where_bounds),
                        fmt_opt_code(it.previously_in, RawCrateTier::code),
                        prev_since,
                        fmt_opt_str(&it.reexport_of),
                        fmt_opt_bool(it.is_prelude),
                        fmt_opt_str(&it.signature),
                        fmt_opt_str(&it.before_signature),
                        fmt_opt_str(&it.after_signature),
                        fmt_opt_str(&it.body),
                        fmt_str_slice(&it.methods),
                        fmt_opt_str(&it.docs_url),
                    );
                }
                items_buf.push(']');
                let const_since_code = fmt_opt_ver(&e.const_since)?;
                let _ = writeln!(
                    release_entries_code,
                    "    PrecomputedInventoryEntry {{ id: {:?}, kind: {}, feature: {}, since: ({}, {}), const_since: {}, available_in: {}, triage_hint: {}, clippy_msrvs: {}, section: {}, summary: {}, pr_url: {}, items: {} }},",
                    e.id,
                    e.kind.code(),
                    fmt_opt_str(&e.feature),
                    since.0,
                    since.1,
                    const_since_code,
                    fmt_opt_code(e.available_in, RawCrateTier::code),
                    fmt_opt_code(e.triage_hint, RawTriageHint::code),
                    fmt_str_slice(&e.clippy_msrvs),
                    fmt_opt_str(&e.section),
                    fmt_opt_str(&e.summary),
                    fmt_opt_str(&e.pr_url),
                    items_buf,
                );
            }
        }
    }

    let triage_raw = fs::read_to_string(manifest_dir.join("triage.toml"))
        .map_err(|e| format!("failed to read catalog/triage.toml: {e}"))?;
    let triage_file: RawTriageFile =
        toml::from_str(&triage_raw).map_err(|e| format!("invalid catalog/triage.toml: {e}"))?;
    let cov_min = parse_ver_pair(&triage_file.covers[0])?;
    let cov_max = parse_ver_pair(&triage_file.covers[1])?;
    assert!(
        cov_min <= cov_max,
        "invalid `covers` range in catalog/triage.toml: {cov_min:?} > {cov_max:?}"
    );
    for te in &triage_file.entries {
        assert!(
            !te.key.trim().is_empty(),
            "empty `key` in catalog/triage.toml entry"
        );
        let _ = parse_ver_pair(&te.since)?;
        if te.outcome == RawTriageOutcome::Rule {
            assert!(
                !te.rules.is_empty(),
                "triage entry `{}` has outcome = \"rule\" with empty `rules`",
                te.key
            );
        }
        if let Some(ref reason) = te.reason {
            assert!(
                !reason.trim().is_empty(),
                "triage entry `{}` has empty `reason`",
                te.key
            );
        }
        for src in &te.checked_sources {
            assert!(
                !src.trim().is_empty(),
                "triage entry `{}` has empty `checked-sources` item",
                te.key
            );
        }
    }
    let _ = writeln!(
        code,
        "pub const PRECOMPUTED_TRIAGE_COVERS: ((u32, u32), (u32, u32)) = (({}, {}), ({}, {}));",
        cov_min.0, cov_min.1, cov_max.0, cov_max.1
    );

    let _ = writeln!(
        code,
        "pub const PRECOMPUTED_MAX_RUST_VERSION: (u32, u32) = ({}, {});\n",
        max_ver.0, max_ver.1
    );
    code.push_str("pub const PRECOMPUTED_RELEASE_ENTRIES: &[PrecomputedInventoryEntry] = &[\n");
    code.push_str(&release_entries_code);
    code.push_str("];\n\n");

    code.push_str("pub const PRECOMPUTED_EDITION_ENTRIES: &[PrecomputedEditionEntry] = &[\n");
    code.push_str(&edition_entries_code);
    code.push_str("];\n\n");

    let mut seen_rule_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_all_names: BTreeMap<String, String> = BTreeMap::new();
    let mut entry_alias_to_id: BTreeMap<String, String> = BTreeMap::new();
    let mut supersedes_graph: BTreeMap<String, Vec<String>> = BTreeMap::new();

    code.push_str("pub const PRECOMPUTED_RULE_ENTRIES: &[PrecomputedRuleEntry] = &[\n");
    for p in &entry_files {
        let raw = fs::read_to_string(p)
            .map_err(|e| format!("failed to read catalog entries file {}: {e}", p.display()))?;
        let parsed: RawRuleEntriesFile = toml::from_str(&raw)
            .map_err(|e| format!("invalid rule entries file {}: {e}", p.display()))?;
        for e in parsed.entries {
            validate_rule_entry(&e);
            assert!(
                seen_rule_ids.insert(e.id.clone()),
                "duplicate rule id `{}`",
                e.id
            );
            if let Some(prev) = seen_all_names.insert(e.id.clone(), e.id.clone()) {
                return Err(format!(
                    "duplicate rule id/alias `{}` (also `{prev}`)",
                    e.id
                ));
            }
            entry_alias_to_id.insert(e.id.clone(), e.id.clone());
            for al in &e.aliases {
                if let Some(prev) = seen_all_names.insert(al.clone(), e.id.clone()) {
                    return Err(format!(
                        "duplicate rule alias `{al}` (claimed by `{prev}` and `{}`)",
                        e.id
                    ));
                }
                entry_alias_to_id.insert(al.clone(), e.id.clone());
            }
            supersedes_graph.insert(e.id.clone(), e.supersedes.clone());

            let derived = build_inv.derive_rule_meta(&e)?;
            let beh_code = fmt_behavior(&e.behavior, &e.id);
            let cl_code = fmt_clippy_lints(e.clippy_lint);
            let _ = writeln!(
                code,
                "    PrecomputedRuleEntry {{ id: {:?}, aliases: {}, class: {}, impact: {}, track: {}, summary: {:?}, message: {:?}, requires: {}, requires_dependency: {}, crate_tier: {}, const_override: {}, edition: {}, targets: {}, supersedes: {}, semver: {}, confidence: {}, status: {}, default: {}, earned: {}, check: {}, verified_by: {}, behavior: {}, keep_when: {}, clippy_lints: {}, before_example: {}, after_example: {}, clippy_candidate_note: {}, derived_since: ({}, {}), derived_const_since: {}, derived_const_allowed: {}, derived_crate_tier: {}, derived_edition: {}, derived_introduces_new_syntax: {} }},",
                e.id,
                fmt_str_slice(&e.aliases),
                e.class.code(),
                e.impact.code(),
                e.track.code(),
                e.summary,
                e.message,
                fmt_str_slice(&e.requires),
                fmt_opt_str(&e.requires_dependency),
                fmt_opt_code(e.crate_tier, RawCrateTier::code),
                fmt_opt_bool(e.const_override),
                fmt_opt_code(e.edition, RawEdition::code),
                fmt_target_slice(&e.targets),
                fmt_str_slice(&e.supersedes),
                e.semver.code(),
                e.confidence.code(),
                e.status.code(),
                e.default.code(),
                fmt_opt_code(e.earned, RawApplicability::code),
                fmt_opt_str(&e.check),
                fmt_opt_code(e.verified_by, RawVerifiedBy::code),
                beh_code,
                fmt_opt_str(&e.keep_when),
                cl_code,
                fmt_opt_str(&e.before_example),
                fmt_opt_str(&e.after_example),
                fmt_opt_str(&e.clippy_candidate_note),
                derived.since.0,
                derived.since.1,
                fmt_opt_ver_pair(derived.const_since),
                derived.const_allowed,
                derived.crate_tier.code(),
                fmt_opt_code(derived.edition, RawEdition::code),
                derived.introduces_new_syntax,
            );
        }
    }
    code.push_str("];\n\n");

    let mut visiting: BTreeSet<&str> = BTreeSet::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    for id in supersedes_graph.keys() {
        check_dag(
            id.as_str(),
            &supersedes_graph,
            &entry_alias_to_id,
            &mut visiting,
            &mut visited,
        );
    }

    let manifest_rules_raw = fs::read_to_string(manifest_dir.join("manifest-rules.toml"))
        .map_err(|e| format!("failed to read catalog/manifest-rules.toml: {e}"))?;
    let manifest_rules_file: RawManifestRulesFile = toml::from_str(&manifest_rules_raw)
        .map_err(|e| format!("invalid catalog/manifest-rules.toml: {e}"))?;
    code.push_str("pub const PRECOMPUTED_MANIFEST_RULES: &[PrecomputedManifestRule] = &[\n");
    for r in &manifest_rules_file.rules {
        validate_kebab_id(&r.id, "manifest rule id");
        assert!(
            !r.summary.trim().is_empty(),
            "manifest rule `{}`: `summary` must not be empty",
            r.id
        );
        if let Some(prev) = seen_all_names.insert(r.id.clone(), r.id.clone()) {
            return Err(format!(
                "duplicate manifest rule id `{}` (also `{prev}`)",
                r.id
            ));
        }
        for al in &r.aliases {
            validate_kebab_id(al, "manifest rule alias");
            assert!(
                al != &r.id,
                "manifest rule `{}` lists itself in `aliases`",
                r.id
            );
            if let Some(prev) = seen_all_names.insert(al.clone(), r.id.clone()) {
                return Err(format!(
                    "duplicate manifest rule alias `{al}` (claimed by `{prev}` and `{}`)",
                    r.id
                ));
            }
        }
        let since = parse_ver_pair(&r.since)?;
        let beh_code = fmt_behavior(&r.behavior, &r.id);
        if r.confidence == RawConfidence::Exact {
            assert!(
                r.behavior.is_none(),
                "manifest rule `{}` has confidence = \"exact\" with non-none behavior",
                r.id
            );
        } else {
            let has_check = r
                .check_message
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            assert!(
                has_check,
                "manifest rule `{}` has confidence = \"check\" without non-empty `check-message`",
                r.id
            );
        }
        for req in &r.requires {
            assert!(
                build_inv.by_id.contains_key(req) || build_inv.edition_by_id.contains_key(req),
                "manifest rule `{}` references unknown inventory key `{req}`",
                r.id
            );
        }
        let _ = writeln!(
            code,
            "    PrecomputedManifestRule {{ id: {:?}, aliases: {}, since: ({}, {}), edition: {}, confidence: {}, status: {}, default: {}, earned: {}, behavior: {}, semver: {}, detector: {}, summary: {:?}, explanation: {}, keep_when: {}, check_message: {}, verified_by: {}, requires: {} }},",
            r.id,
            fmt_str_slice(&r.aliases),
            since.0,
            since.1,
            fmt_opt_code(r.edition, RawEdition::code),
            r.confidence.code(),
            r.status.code(),
            r.default.code(),
            fmt_opt_code(r.earned, RawApplicability::code),
            beh_code,
            r.semver.code(),
            r.detector.code(),
            r.summary,
            fmt_opt_str(&r.explanation),
            fmt_opt_str(&r.keep_when),
            fmt_opt_str(&r.check_message),
            fmt_opt_code(r.verified_by, RawVerifiedBy::code),
            fmt_str_slice(&r.requires),
        );
    }
    code.push_str("];\n\n");

    let text_rules_raw = fs::read_to_string(manifest_dir.join("text-rules.toml"))
        .map_err(|e| format!("failed to read catalog/text-rules.toml: {e}"))?;
    let text_rules_file: RawTextRulesFile = toml::from_str(&text_rules_raw)
        .map_err(|e| format!("invalid catalog/text-rules.toml: {e}"))?;
    code.push_str("pub const PRECOMPUTED_TEXT_RULES: &[PrecomputedTextRule] = &[\n");
    for r in &text_rules_file.rules {
        validate_kebab_id(&r.id, "text rule id");
        assert!(
            !r.summary.trim().is_empty(),
            "text rule `{}`: `summary` must not be empty",
            r.id
        );
        if let Some(prev) = seen_all_names.insert(r.id.clone(), r.id.clone()) {
            return Err(format!("duplicate text rule id `{}` (also `{prev}`)", r.id));
        }
        for al in &r.aliases {
            validate_kebab_id(al, "text rule alias");
            assert!(
                al != &r.id,
                "text rule `{}` lists itself in `aliases`",
                r.id
            );
            if let Some(prev) = seen_all_names.insert(al.clone(), r.id.clone()) {
                return Err(format!(
                    "duplicate text rule alias `{al}` (claimed by `{prev}` and `{}`)",
                    r.id
                ));
            }
        }
        assert!(
            !r.files.is_empty(),
            "text rule `{}` must specify non-empty `files`",
            r.id
        );
        assert!(
            !r.files
                .iter()
                .any(|f| f == "Cargo.toml" || f.ends_with("/Cargo.toml")),
            "text rule `{}` targets `Cargo.toml`; use `manifest-rules.toml` instead",
            r.id
        );
        let since = parse_ver_pair(&r.since)?;
        let beh_code = fmt_behavior(&r.behavior, &r.id);
        if r.confidence == RawConfidence::Check {
            let has_check = r
                .check_message
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            assert!(
                has_check,
                "text rule `{}` has confidence = \"check\" without non-empty `check-message`",
                r.id
            );
        }
        for req in &r.requires {
            assert!(
                build_inv.by_id.contains_key(req) || build_inv.edition_by_id.contains_key(req),
                "text rule `{}` references unknown inventory key `{req}`",
                r.id
            );
        }
        let _ = writeln!(
            code,
            "    PrecomputedTextRule {{ id: {:?}, aliases: {}, requires: {}, since: ({}, {}), edition: {}, confidence: {}, status: {}, default: {}, behavior: {}, summary: {:?}, explanation: {}, keep_when: {}, check_message: {}, verified_by: {}, files: {}, exclude_files: {}, pattern: {:?}, replacement: {} }},",
            r.id,
            fmt_str_slice(&r.aliases),
            fmt_str_slice(&r.requires),
            since.0,
            since.1,
            fmt_opt_code(r.edition, RawEdition::code),
            r.confidence.code(),
            r.status.code(),
            r.default.code(),
            beh_code,
            r.summary,
            fmt_opt_str(&r.explanation),
            fmt_opt_str(&r.keep_when),
            fmt_opt_str(&r.check_message),
            fmt_opt_code(r.verified_by, RawVerifiedBy::code),
            fmt_str_slice(&r.files),
            fmt_str_slice(&r.exclude_files),
            r.pattern,
            fmt_opt_str(&r.replacement),
        );
    }
    code.push_str("];\n\n");

    let reexports_raw = fs::read_to_string(manifest_dir.join("reexports.toml"))
        .map_err(|e| format!("failed to read catalog/reexports.toml: {e}"))?;
    let reexports_file: RawReexportsFile = toml::from_str(&reexports_raw)
        .map_err(|e| format!("invalid catalog/reexports.toml: {e}"))?;
    validate_reexports(&reexports_file);
    let _ = writeln!(
        code,
        "pub const PRECOMPUTED_REEXPORTS: PrecomputedReexports = PrecomputedReexports {{ schema_version: {}, exceptions: {}, std_to_core_modules: {}, alloc_to_core_modules: {}, std_to_alloc_modules: {}, prefix_map: {}, ecosystem_reexport: {} }};\n",
        reexports_file.schema_version,
        fmt_str_slice(&reexports_file.exceptions),
        fmt_str_slice(&reexports_file.std_to_core_modules),
        fmt_str_slice(&reexports_file.alloc_to_core_modules),
        fmt_str_slice(&reexports_file.std_to_alloc_modules),
        fmt_path_rewrites(&reexports_file.prefix_map),
        fmt_path_rewrites(&reexports_file.ecosystem_reexport),
    );

    code.push_str("pub const EMBEDDED_FIXTURES: &[(&str, &str)] = &[\n");
    for p in &fixture_files {
        if fs::read_to_string(p).is_err() {
            continue;
        }
        let fix_rel = p
            .strip_prefix(&fixtures_dir)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let manifest_rel = to_manifest_rel_unix(&manifest_dir, p)?;
        let _ = writeln!(
            code,
            "    ({fix_rel:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/\", {manifest_rel:?}))),",
        );
    }
    code.push_str("];\n\n");

    code.push_str(
        "pub const EMBEDDED_TRIAGE_TOML: &str = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/triage.toml\"));\n",
    );

    let out_dir = PathBuf::from(
        env::var("OUT_DIR").map_err(|e| format!("missing OUT_DIR environment variable: {e}"))?,
    );
    fs::write(out_dir.join("embedded_catalog.rs"), code)
        .map_err(|e| format!("failed to write embedded_catalog.rs: {e}"))?;
    Ok(())
}
