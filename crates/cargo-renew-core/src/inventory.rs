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
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// Parses `"1.98"` or `"1.98.1"` (ignoring patch and optional `-beta` / `-nightly` suffixes).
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

    pub fn full_tag(self) -> String {
        format!("{}.{}.0", self.major, self.minor)
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageHint {
    HasTrivialBody,
    TraitConversion,
    ConstLifting,
    PreludeOrPromotion,
    NonDeprecatedAliasCompanion,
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

/// Top-level `catalog/inventory/1.NN.toml` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct EditionInventoryFile {
    pub schema_version: u32,
    pub edition: String,
    pub rust_version: RustMinorVersion,
    pub source_ref: String,
    #[serde(rename = "entry", default)]
    pub entries: Vec<EditionChangeEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Type family returned by an unambiguous `std`/`core` method for lightweight intra-function type resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnTypeFamily {
    Bool,
    Usize,
    U32,
    U64,
    U128,
    Isize,
    Char,
    StrRef,
    ByteSliceRef,
    StringOwned,
    PathRef,
    PathBufOwned,
    OsStrRef,
    Duration,
    SameIntAsReceiver,
    UnsignedCounterpart,
    SignedCounterpart,
    SameFloatAsReceiver,
    RawConstPtr,
    RawMutPtr,
}

/// Top-level `catalog/inventory/std-return-types.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdReturnTypesFile {
    pub schema_version: u32,
    pub source_ref: String,
    #[serde(rename = "method", default)]
    pub methods: Vec<StdMethodReturnEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdMethodReturnEntry {
    pub name: String,
    pub arity: usize,
    pub return_family: ReturnTypeFamily,
    pub canonical_return_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receiver_families: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_paths: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_orders_versions() {
        let v64: RustMinorVersion = "1.64.0".parse().unwrap();
        let v100: RustMinorVersion = "1.100".parse().unwrap();
        assert!(v64 < v100);
        assert_eq!(v100.to_string(), "1.100");
        assert_eq!(v100.prev_minor(), Some(RustMinorVersion::new(1, 99)));
    }

    #[test]
    fn round_trips_inventory_toml() {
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
        let encoded = toml::to_string_pretty(&inv).unwrap();
        let decoded: InventoryFile = toml::from_str(&encoded).unwrap();
        assert_eq!(inv, decoded);
    }
}
