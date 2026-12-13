use crate::syntax_adapter::RustEdition;
use cargo_modernize_catalog::{
    PrecomputedCrateTier, PrecomputedEntryKind, PrecomputedItemKind, PrecomputedTriageHint,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A `major.minor` Rust release version (e.g. `1.98`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RustMinorVersion {
    pub major: u32,
    pub minor: u32,
}

impl RustMinorVersion {
    #[must_use]
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// Parses `"1.98"` or `"1.98.1"` (ignoring patch and optional `-beta` / `-nightly` suffixes).
    #[must_use]
    pub fn parse_relaxed(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let core_part = trimmed.split(['-', '+']).next()?;
        let mut parts = core_part.split('.');
        let major: u32 = parts.next()?.parse().ok()?;
        let minor: u32 = parts.next()?.parse().ok()?;
        if let Some(patch_str) = parts.next() {
            let _: u32 = patch_str.parse().ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(Self { major, minor })
    }

    #[must_use]
    pub fn full_tag(self) -> String {
        format!("{}.{}.0", self.major, self.minor)
    }

    #[must_use]
    pub const fn prev_minor(self) -> Option<Self> {
        if self.minor > 0 {
            Some(Self {
                major: self.major,
                minor: self.minor - 1,
            })
        } else {
            None
        }
    }
}

impl fmt::Display for RustMinorVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for RustMinorVersion {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_relaxed(s).ok_or_else(|| format!("invalid Rust version `{s}`"))
    }
}

impl Serialize for RustMinorVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RustMinorVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Minimum standard library crate tier where an item is available (`core` < `alloc` < `std` < `proc_macro`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrateTier {
    Core,
    Alloc,
    Std,
    ProcMacro,
}

impl CrateTier {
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

impl fmt::Display for CrateTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CrateTier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "core" => Ok(Self::Core),
            "alloc" => Ok(Self::Alloc),
            "std" => Ok(Self::Std),
            "proc_macro" => Ok(Self::ProcMacro),
            other => Err(format!("invalid crate tier `{other}`")),
        }
    }
}

impl From<PrecomputedCrateTier> for CrateTier {
    fn from(value: PrecomputedCrateTier) -> Self {
        match value {
            PrecomputedCrateTier::Core => Self::Core,
            PrecomputedCrateTier::Alloc => Self::Alloc,
            PrecomputedCrateTier::Std => Self::Std,
            PrecomputedCrateTier::ProcMacro => Self::ProcMacro,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleasesMdStatus {
    Complete,
    Pending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Lang,
    Lib,
    Const,
    BoundRelaxation,
    Note,
    Deprecated,
}

impl From<PrecomputedEntryKind> for EntryKind {
    fn from(value: PrecomputedEntryKind) -> Self {
        match value {
            PrecomputedEntryKind::Lang => Self::Lang,
            PrecomputedEntryKind::Lib => Self::Lib,
            PrecomputedEntryKind::Const => Self::Const,
            PrecomputedEntryKind::BoundRelaxation => Self::BoundRelaxation,
            PrecomputedEntryKind::Note => Self::Note,
            PrecomputedEntryKind::Deprecated => Self::Deprecated,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageHint {
    HasTrivialBody,
    TraitConversion,
    ConstLifting,
    PreludeOrPromotion,
    NonDeprecatedAliasCompanion,
}

impl From<PrecomputedTriageHint> for TriageHint {
    fn from(value: PrecomputedTriageHint) -> Self {
        match value {
            PrecomputedTriageHint::HasTrivialBody => Self::HasTrivialBody,
            PrecomputedTriageHint::TraitConversion => Self::TraitConversion,
            PrecomputedTriageHint::ConstLifting => Self::ConstLifting,
            PrecomputedTriageHint::PreludeOrPromotion => Self::PreludeOrPromotion,
            PrecomputedTriageHint::NonDeprecatedAliasCompanion => Self::NonDeprecatedAliasCompanion,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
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

impl From<PrecomputedItemKind> for ItemKind {
    fn from(value: PrecomputedItemKind) -> Self {
        match value {
            PrecomputedItemKind::Fn => Self::Fn,
            PrecomputedItemKind::AssocFn => Self::AssocFn,
            PrecomputedItemKind::AssocConst => Self::AssocConst,
            PrecomputedItemKind::Const => Self::Const,
            PrecomputedItemKind::Static => Self::Static,
            PrecomputedItemKind::Struct => Self::Struct,
            PrecomputedItemKind::Enum => Self::Enum,
            PrecomputedItemKind::Union => Self::Union,
            PrecomputedItemKind::Trait => Self::Trait,
            PrecomputedItemKind::TypeAlias => Self::TypeAlias,
            PrecomputedItemKind::Macro => Self::Macro,
            PrecomputedItemKind::TraitImpl => Self::TraitImpl,
            PrecomputedItemKind::CratePromotion => Self::CratePromotion,
            PrecomputedItemKind::Reexport => Self::Reexport,
            PrecomputedItemKind::TypeParamDefault => Self::TypeParamDefault,
        }
    }
}

/// Top-level `catalog/inventory/1.NN.toml` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryFile {
    pub schema_version: u32,
    pub rust_version: RustMinorVersion,
    pub source_ref: String,
    pub prev_ref: String,
    pub releases_md_status: ReleasesMdStatus,
    #[serde(rename = "entry", default)]
    pub entries: Vec<InventoryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryEntry {
    pub id: String,
    pub kind: EntryKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feature: Option<String>,
    pub since: RustMinorVersion,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub const_since: Option<RustMinorVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_in: Option<CrateTier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triage_hint: Option<TriageHint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clippy_msrvs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<InventoryItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryItem {
    pub item_kind: ItemKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trait_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub self_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub where_bounds: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previously_in: Option<CrateTier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_since: Option<RustMinorVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reexport_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_prelude: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
}

/// Top-level `catalog/inventory/edition-2021.toml` / `edition-2024.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditionInventoryFile {
    pub schema_version: u32,
    pub edition: RustEdition,
    pub rust_version: RustMinorVersion,
    pub source_ref: String,
    #[serde(rename = "entry", default)]
    pub entries: Vec<EditionChangeEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditionChangeEntry {
    pub id: String,
    pub category: String,
    pub title: String,
    pub chapter_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lang_features: Vec<String>,
    pub summary: String,
    pub docs_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triage_hint: Option<TriageHint>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_orders_versions() {
        let v64: RustMinorVersion = "1.64.0".parse().expect("valid 1.64.0");
        let v100: RustMinorVersion = "1.100".parse().expect("valid 1.100");
        assert!(v64 < v100);
        assert_eq!(v100.to_string(), "1.100");
        assert_eq!(v100.prev_minor(), Some(RustMinorVersion::new(1, 99)));
        assert_eq!(RustMinorVersion::parse_relaxed("1.80.foo"), None);
        assert_eq!(RustMinorVersion::parse_relaxed("1.80.1.2"), None);
        assert_eq!(RustMinorVersion::parse_relaxed("1.80."), None);
    }

    #[test]
    fn crate_tier_from_str_parses_known_tiers_and_rejects_typos() {
        assert_eq!("core".parse::<CrateTier>().expect("core"), CrateTier::Core);
        assert_eq!(
            "alloc".parse::<CrateTier>().expect("alloc"),
            CrateTier::Alloc
        );
        assert_eq!("std".parse::<CrateTier>().expect("std"), CrateTier::Std);
        assert_eq!(
            "proc_macro".parse::<CrateTier>().expect("proc_macro"),
            CrateTier::ProcMacro
        );
        assert!("cor".parse::<CrateTier>().is_err());
        assert!("proc-macro".parse::<CrateTier>().is_err());
    }

    #[test]
    fn round_trips_inventory_toml_and_rejects_unknown_fields_and_bad_edition() {
        let inv = InventoryFile {
            schema_version: 1,
            rust_version: RustMinorVersion::new(1, 98),
            source_ref: "1.98.0".to_string(),
            prev_ref: "1.97.0".to_string(),
            releases_md_status: ReleasesMdStatus::Complete,
            entries: vec![InventoryEntry {
                id: "1.98::lib::bool_to_result".to_string(),
                kind: EntryKind::Lib,
                feature: Some("bool_to_result".to_string()),
                since: RustMinorVersion::new(1, 98),
                const_since: None,
                available_in: Some(CrateTier::Core),
                triage_hint: Some(TriageHint::HasTrivialBody),
                clippy_msrvs: vec![],
                section: None,
                summary: None,
                pr_url: None,
                items: vec![InventoryItem {
                    item_kind: ItemKind::AssocFn,
                    family: None,
                    paths: vec!["bool::ok_or".to_string()],
                    trait_ref: None,
                    self_types: vec![],
                    where_bounds: None,
                    previously_in: None,
                    previous_since: None,
                    reexport_of: None,
                    is_prelude: None,
                    signature: Some("pub fn ok_or<E>(self, err: E) -> Result<(), E>".to_string()),
                    before_signature: None,
                    after_signature: None,
                    body: Some("if self { Ok(()) } else { Err(err) }".to_string()),
                    methods: vec![],
                    docs_url: Some(
                        "https://doc.rust-lang.org/1.98.0/std/primitive.bool.html#method.ok_or"
                            .to_string(),
                    ),
                }],
            }],
        };
        let encoded = toml::to_string_pretty(&inv).expect("encode inventory");
        let decoded: InventoryFile = toml::from_str(&encoded).expect("decode inventory");
        assert_eq!(inv, decoded);

        let with_unknown = format!("{encoded}\nunexpected_field = 1\n");
        assert!(
            toml::from_str::<InventoryFile>(&with_unknown).is_err(),
            "unknown top-level field in InventoryFile must be rejected"
        );

        let bad_edition = r#"
schema_version = 1
edition = "2099"
rust_version = "1.98"
source_ref = "ref"
"#;
        assert!(
            toml::from_str::<EditionInventoryFile>(bad_edition).is_err(),
            "unknown RustEdition in EditionInventoryFile must be rejected"
        );

        let unknown_edition_field = r#"
schema_version = 1
edition = "2024"
rust_version = "1.85"
source_ref = "ref"
extra_typo = true
"#;
        assert!(
            toml::from_str::<EditionInventoryFile>(unknown_edition_field).is_err(),
            "unknown field in EditionInventoryFile must be rejected"
        );
    }
}
