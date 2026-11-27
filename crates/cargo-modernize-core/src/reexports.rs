//! One-way canonical path & ecosystem re-export table (`catalog/reexports.toml`).

use crate::syntax_adapter::strip_raw_ident;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ReexportsFile {
    pub schema_version: u32,
    #[serde(default)]
    pub exceptions: Vec<String>,
    #[serde(default)]
    pub std_to_core_modules: Vec<String>,
    #[serde(default)]
    pub alloc_to_core_modules: Vec<String>,
    #[serde(default)]
    pub std_to_alloc_modules: Vec<String>,
    #[serde(default)]
    pub prefix_map: Vec<PathRewriteEntry>,
    #[serde(default)]
    pub ecosystem_reexport: Vec<PathRewriteEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PathRewriteEntry {
    pub from: String,
    pub to: String,
}

/// Compiled lookup structure for canonicalizing paths and evaluating `resolves_to(...)`.
#[derive(Debug, Clone)]
pub(crate) struct ReexportsTable {
    exceptions: BTreeSet<String>,
    std_to_core_modules: BTreeSet<String>,
    alloc_to_core_modules: BTreeSet<String>,
    std_to_alloc_modules: BTreeSet<String>,
    /// Sorted longest-prefix-first or looked up by segment prefixes.
    prefix_rewrites: BTreeMap<String, String>,
}

impl ReexportsTable {
    pub(crate) fn builtin() -> &'static Self {
        static INSTANCE: OnceLock<ReexportsTable> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            Self::from_toml_str(cargo_modernize_catalog::EMBEDDED_REEXPORTS_TOML)
                .expect("built-in catalog/reexports.toml must be valid")
        })
    }

    pub(crate) fn from_toml_str(src: &str) -> Result<Self, String> {
        let parsed: ReexportsFile =
            toml::from_str(src).map_err(|e| format!("invalid reexports.toml: {e}"))?;
        if parsed.schema_version != 1 {
            return Err(format!(
                "unsupported reexports.toml schema_version {} (expected 1)",
                parsed.schema_version
            ));
        }

        let mut prefix_rewrites = BTreeMap::new();
        for entry in parsed
            .prefix_map
            .into_iter()
            .chain(parsed.ecosystem_reexport)
        {
            prefix_rewrites.insert(
                normalize_path_segments(&entry.from),
                normalize_path_segments(&entry.to),
            );
        }

        Ok(Self {
            exceptions: parsed
                .exceptions
                .into_iter()
                .map(|s| normalize_path_segments(&s))
                .collect(),
            std_to_core_modules: parsed.std_to_core_modules.into_iter().collect(),
            alloc_to_core_modules: parsed.alloc_to_core_modules.into_iter().collect(),
            std_to_alloc_modules: parsed.std_to_alloc_modules.into_iter().collect(),
            prefix_rewrites,
        })
    }

    /// Maps a concrete item path (`std::time::Duration`, `tokio::time::Duration`, etc.)
    /// one-way to its canonical definition path (`core::time::Duration`).
    /// Never maps `core::` upward to `std::`, and respects `exceptions` (`std::panic::PanicInfo`).
    pub(crate) fn canonicalize_path(&self, raw_path: &str) -> String {
        let norm = normalize_path_segments(raw_path);
        let segs: Vec<&str> = norm.split("::").filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            return String::new();
        }

        // 1. Explicit ecosystem or item-level prefix rewrites (longest prefix first).
        for prefix_len in (2..=segs.len()).rev() {
            let candidate = segs[..prefix_len].join("::");
            if let Some(mapped) = self.prefix_rewrites.get(&candidate) {
                let mut out = mapped.clone();
                for tail in &segs[prefix_len..] {
                    out.push_str("::");
                    out.push_str(tail);
                }
                // Run one more pass in case an ecosystem re-export mapped into `std::` which maps to `core::`.
                if mapped.starts_with("std::") || mapped.starts_with("alloc::") {
                    return self.canonicalize_std_or_alloc(&out);
                }
                return out;
            }
        }

        self.canonicalize_std_or_alloc(&norm)
    }

    fn canonicalize_std_or_alloc(&self, norm: &str) -> String {
        let segs: Vec<&str> = norm.split("::").filter(|s| !s.is_empty()).collect();
        if segs.len() < 2 {
            return norm.to_string();
        }

        // Check exceptions on any prefix (`std::panic::PanicInfo`, `std::panic::PanicInfo::payload`, etc.).
        for prefix_len in 2..=segs.len() {
            let candidate = segs[..prefix_len].join("::");
            if self.exceptions.contains(&candidate) {
                // Still check explicit `prefix_rewrites` if an exception from module-level `core`
                // instead maps `std` -> `alloc` (e.g. `std::fmt::format` -> `alloc::fmt::format`).
                if let Some(mapped) = self.prefix_rewrites.get(&candidate) {
                    let mut out = mapped.clone();
                    for tail in &segs[prefix_len..] {
                        out.push_str("::");
                        out.push_str(tail);
                    }
                    return out;
                }
                return norm.to_string();
            }
        }

        let krate = segs[0];
        let mod_name = segs[1];
        let new_krate = match krate {
            "std" if self.std_to_core_modules.contains(mod_name) => Some("core"),
            "std" if self.std_to_alloc_modules.contains(mod_name) => Some("alloc"),
            "alloc" if self.alloc_to_core_modules.contains(mod_name) => Some("core"),
            _ => None,
        };

        if let Some(target_krate) = new_krate {
            let mut out = String::from(target_krate);
            for s in &segs[1..] {
                out.push_str("::");
                out.push_str(s);
            }
            out
        } else {
            norm.to_string()
        }
    }

    /// Evaluates whether resolved path `found` matches `target_pattern` (which may end with `*`
    /// on its final segment, e.g. `core::num::NonZero*` or `std::num::NonZero*`).
    pub(crate) fn matches_target(&self, found: &str, target_pattern: &str) -> bool {
        let canon_found = self.canonicalize_path(found);
        if let Some(raw_prefix) = target_pattern.trim().strip_suffix('*') {
            let canon_prefix = self.canonicalize_path(raw_prefix);
            let Some(rest) = canon_found.strip_prefix(&canon_prefix) else {
                return false;
            };
            // Wildcard `*` only matches within the same module segment, never crossing `::`.
            !rest.contains("::")
        } else {
            let canon_target = self.canonicalize_path(target_pattern);
            canon_found == canon_target
        }
    }
}

/// Normalizes leading `::` and raw identifiers (`r#ident` -> `ident`) across `::`-separated segments.
pub(crate) fn normalize_path_segments(path: &str) -> String {
    let trimmed = path.trim().trim_start_matches("::");
    trimmed
        .split("::")
        .filter(|s| !s.is_empty())
        .map(|seg| strip_raw_ident(seg.trim()))
        .collect::<Vec<_>>()
        .join("::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_one_way_and_protects_panic_info() {
        let table = ReexportsTable::builtin();
        assert_eq!(
            table.canonicalize_path("std::time::Duration"),
            "core::time::Duration"
        );
        assert_eq!(
            table.canonicalize_path("tokio::time::Duration"),
            "core::time::Duration"
        );
        assert_eq!(table.canonicalize_path("std::vec::Vec"), "alloc::vec::Vec");
        // Critical invariant: `core::panic::PanicInfo` is distinct from `std::panic::PanicInfo`
        // and `std::panic::PanicHookInfo` and must never be aliased across crate boundaries.
        assert!(!table.matches_target("core::panic::PanicInfo", "std::panic::PanicInfo"));
        assert!(!table.matches_target("std::panic::PanicInfo", "core::panic::PanicInfo"));
        assert!(table.matches_target("std::panic::Location", "core::panic::Location"));
        assert!(!table.matches_target("core::sync::OnceLock", "std::sync::OnceLock"));
        assert!(table.matches_target("std::num::NonZeroU32", "core::num::NonZero*"));
        assert!(!table.matches_target("core::num::NonZero::new", "core::num::NonZero*"));
    }
}
