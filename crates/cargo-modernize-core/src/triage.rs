//! Schema and loader for `catalog/triage.toml`.

use crate::error::ModernizeError;
use crate::fs_util::{MAX_FILE_BYTES, read_bounded_utf8, strip_utf8_bom};
use crate::inventory::RustMinorVersion;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Disposition assigned to each release inventory entry or edition change within `covers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TriageOutcome {
    Rule,
    NoOldForm,
    EcosystemCrate,
    NeedsTypes,
    Unmatched,
    OutOfScope,
}

/// Single entry in `catalog/triage.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TriageEntry {
    pub key: String,
    pub since: RustMinorVersion,
    pub outcome: TriageOutcome,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub checked_sources: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawTriageFile {
    covers: [RustMinorVersion; 2],
    #[serde(default, rename = "entry")]
    entries: Vec<TriageEntry>,
}

/// Top-level `catalog/triage.toml` document (`covers = ["1.64", "1.101"]`), enforcing
/// `covers[0] <= covers[1]` on construction and deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTriageFile", rename_all = "kebab-case")]
pub struct TriageFile {
    covers: [RustMinorVersion; 2],
    #[serde(default, rename = "entry")]
    entries: Vec<TriageEntry>,
}

impl TryFrom<RawTriageFile> for TriageFile {
    type Error = ModernizeError;

    fn try_from(raw: RawTriageFile) -> Result<Self, Self::Error> {
        Self::try_new(raw.covers, raw.entries)
    }
}

impl TriageFile {
    /// Constructs a validated `TriageFile`, rejecting inverted `covers` ranges (`min > max`).
    pub fn try_new(
        covers: [RustMinorVersion; 2],
        entries: Vec<TriageEntry>,
    ) -> Result<Self, ModernizeError> {
        if covers[0] > covers[1] {
            return Err(ModernizeError::Catalog(format!(
                "invalid `covers` range in triage.toml: {} > {}",
                covers[0], covers[1]
            )));
        }
        Ok(Self { covers, entries })
    }

    pub(crate) fn parse_toml(raw: &str) -> Result<Self, ModernizeError> {
        toml::from_str(strip_utf8_bom(raw))
            .map_err(|e| ModernizeError::Catalog(format!("failed to parse triage.toml: {e}")))
    }

    pub fn load_from_path(path: &Path) -> Result<Self, ModernizeError> {
        let raw = read_bounded_utf8(path, MAX_FILE_BYTES)
            .map_err(|source| ModernizeError::bounded_read(path, source))?;
        Self::parse_toml(&raw)
    }

    #[must_use]
    #[inline]
    pub const fn covers(&self) -> [RustMinorVersion; 2] {
        self.covers
    }

    #[must_use]
    #[inline]
    pub fn entries(&self) -> &[TriageEntry] {
        &self.entries
    }

    #[must_use]
    #[inline]
    pub const fn min_covered(&self) -> RustMinorVersion {
        self.covers[0]
    }

    #[must_use]
    #[inline]
    pub const fn max_covered(&self) -> RustMinorVersion {
        self.covers[1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialization_enforces_ordered_covers_and_rejects_unknown_fields() {
        let inverted = "covers = [\"1.100\", \"1.64\"]\n";
        assert!(
            toml::from_str::<TriageFile>(inverted).is_err(),
            "inverted covers range must fail deserialization"
        );

        let unknown = "covers = [\"1.64\", \"1.100\"]\nextra = true\n";
        assert!(
            toml::from_str::<TriageFile>(unknown).is_err(),
            "unknown field in triage.toml must fail deserialization"
        );

        let valid = "covers = [\"1.64\", \"1.100\"]\n";
        let parsed: TriageFile = toml::from_str(valid).expect("valid triage file");
        assert_eq!(parsed.min_covered(), RustMinorVersion::new(1, 64));
        assert_eq!(parsed.max_covered(), RustMinorVersion::new(1, 100));
        assert!(parsed.entries().is_empty());
    }
}
