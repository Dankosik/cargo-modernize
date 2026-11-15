//! Schema and loader for `catalog/triage.toml` (`design.md §4.2`, `T03`, `T09`, `T11`).

use crate::inventory::RustMinorVersion;
use serde::{Deserialize, Serialize};
use std::fs;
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

/// Top-level `catalog/triage.toml` document (`covers = ["1.64", "1.100"]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TriageFile {
    pub covers: [RustMinorVersion; 2],
    #[serde(default, rename = "entry")]
    pub entries: Vec<TriageEntry>,
}

impl TriageFile {
    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        let parsed: Self =
            toml::from_str(raw).map_err(|e| format!("failed to parse triage.toml: {e}"))?;
        if parsed.covers[0] > parsed.covers[1] {
            return Err(format!(
                "invalid `covers` range in triage.toml: {} > {}",
                parsed.covers[0], parsed.covers[1]
            ));
        }
        Ok(parsed)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::parse_toml(&raw)
    }

    #[inline]
    pub const fn min_covered(&self) -> RustMinorVersion {
        self.covers[0]
    }

    #[inline]
    pub const fn max_covered(&self) -> RustMinorVersion {
        self.covers[1]
    }
}
