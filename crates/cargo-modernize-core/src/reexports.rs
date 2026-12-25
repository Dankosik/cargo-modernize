//! One-way canonical path & ecosystem re-export table (`catalog/reexports.toml`).

use crate::syntax_adapter::strip_raw_ident;
use cargo_modernize_catalog::{PRECOMPUTED_REEXPORTS, PrecomputedReexports};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::OnceLock;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReexportsFile {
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
    prefix_map: Vec<PathRewriteEntry>,
    #[serde(default)]
    ecosystem_reexport: Vec<PathRewriteEntry>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PathRewriteEntry {
    from: String,
    to: String,
}

/// Compiled lookup structure for canonicalizing paths and evaluating `resolves_to(...)`.
#[derive(Debug, PartialEq, Eq)]
pub struct ReexportsTable {
    exceptions: FxHashSet<String>,
    std_to_core_modules: FxHashSet<String>,
    alloc_to_core_modules: FxHashSet<String>,
    std_to_alloc_modules: FxHashSet<String>,
    prefix_rewrites: FxHashMap<String, String>,
}

#[inline]
fn concat_prefix_tail(prefix: &str, tail: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + tail.len());
    out.push_str(prefix);
    out.push_str(tail);
    out
}

fn normalize_path_cow(path: &str) -> Cow<'_, str> {
    let trimmed = path.trim();
    let needs_alloc = trimmed.starts_with("::")
        || trimmed.ends_with("::")
        || trimmed.contains("r#")
        || trimmed.contains(":::")
        || trimmed.contains(char::is_whitespace);
    if !needs_alloc {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(normalize_path_segments(trimmed))
    }
}

impl ReexportsTable {
    /// Returns the built-in canonical re-export table compiled from `catalog/reexports.toml`.
    #[must_use]
    pub fn builtin() -> &'static Self {
        static INSTANCE: OnceLock<ReexportsTable> = OnceLock::new();
        INSTANCE.get_or_init(|| Self::from_precomputed(&PRECOMPUTED_REEXPORTS))
    }

    #[must_use]
    fn from_precomputed(pre: &PrecomputedReexports) -> Self {
        let mut prefix_rewrites = FxHashMap::with_capacity_and_hasher(
            pre.prefix_map.len() + pre.ecosystem_reexport.len(),
            Default::default(),
        );
        for entry in pre.prefix_map.iter().chain(pre.ecosystem_reexport.iter()) {
            prefix_rewrites.insert(
                normalize_path_segments(entry.from),
                normalize_path_segments(entry.to),
            );
        }

        Self {
            exceptions: pre
                .exceptions
                .iter()
                .map(|s| normalize_path_segments(s))
                .collect(),
            std_to_core_modules: pre
                .std_to_core_modules
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            alloc_to_core_modules: pre
                .alloc_to_core_modules
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            std_to_alloc_modules: pre
                .std_to_alloc_modules
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            prefix_rewrites,
        }
    }

    /// Parses and validates a `catalog/reexports.toml` document for disk-vs-builtin parity checks.
    pub fn from_toml_str(src: &str) -> Result<Self, String> {
        let parsed: ReexportsFile =
            toml::from_str(src).map_err(|e| format!("invalid reexports.toml: {e}"))?;
        if parsed.schema_version != 1 {
            return Err(format!(
                "unsupported reexports.toml schema_version {} (expected 1)",
                parsed.schema_version
            ));
        }

        let check_unique_non_empty = |list: &[String], field: &str| -> Result<(), String> {
            if list.is_empty() {
                return Err(format!("reexports.toml `{field}` must not be empty"));
            }
            let mut seen = BTreeSet::new();
            for item in list {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    return Err(format!("reexports.toml `{field}` contains an empty entry"));
                }
                if !seen.insert(trimmed) {
                    return Err(format!(
                        "reexports.toml `{field}` contains duplicate entry `{trimmed}`"
                    ));
                }
            }
            Ok(())
        };

        check_unique_non_empty(&parsed.exceptions, "exceptions")?;
        check_unique_non_empty(&parsed.std_to_core_modules, "std_to_core_modules")?;
        check_unique_non_empty(&parsed.alloc_to_core_modules, "alloc_to_core_modules")?;
        check_unique_non_empty(&parsed.std_to_alloc_modules, "std_to_alloc_modules")?;

        if !parsed
            .exceptions
            .iter()
            .any(|e| e == "std::panic::PanicInfo")
        {
            return Err(
                "reexports.toml `exceptions` must protect `std::panic::PanicInfo`".to_string(),
            );
        }

        let mut seen_from = BTreeSet::new();
        for (section, entries) in [
            ("prefix_map", &parsed.prefix_map),
            ("ecosystem_reexport", &parsed.ecosystem_reexport),
        ] {
            if entries.is_empty() {
                return Err(format!("reexports.toml `{section}` must not be empty"));
            }
            for entry in entries {
                let from = entry.from.trim();
                let to = entry.to.trim();
                if from.is_empty() || to.is_empty() {
                    return Err(format!(
                        "reexports.toml `{section}` contains empty `from` or `to`"
                    ));
                }
                if from == to {
                    return Err(format!(
                        "reexports.toml `{section}` has no-op rewrite `{from}` -> `{to}`"
                    ));
                }
                if !seen_from.insert(from) {
                    return Err(format!(
                        "reexports.toml contains duplicate rewrite source `{from}`"
                    ));
                }
                if !(to.starts_with("core::")
                    || to.starts_with("alloc::")
                    || to.starts_with("std::"))
                {
                    return Err(format!(
                        "reexports.toml `{section}` target `{to}` must start with `core::`, `alloc::`, or `std::`"
                    ));
                }
                if from.starts_with("core::")
                    || (from.starts_with("alloc::") && !to.starts_with("core::"))
                    || (from.starts_with("std::") && to.starts_with("std::"))
                {
                    return Err(format!(
                        "reexports.toml `{section}` violates one-way tier rewrite: `{from}` -> `{to}`"
                    ));
                }
            }
        }

        let mut prefix_rewrites = FxHashMap::with_capacity_and_hasher(
            parsed.prefix_map.len() + parsed.ecosystem_reexport.len(),
            Default::default(),
        );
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
    #[must_use]
    pub(crate) fn canonicalize_path(&self, raw_path: &str) -> String {
        self.canonicalize_path_cow(raw_path).into_owned()
    }

    #[must_use]
    pub(crate) fn canonicalize_path_cow<'a>(&self, raw_path: &'a str) -> Cow<'a, str> {
        let norm = normalize_path_cow(raw_path);
        if norm.is_empty() {
            return Cow::Borrowed("");
        }
        let Some(first_cc) = norm.find("::") else {
            return norm;
        };

        let candidate_ends = std::iter::once(norm.len()).chain(
            norm.rmatch_indices("::")
                .map(|(i, _)| i)
                .take_while(|&i| i > first_cc),
        );
        for prefix_end in candidate_ends {
            let candidate = &norm[..prefix_end];
            if let Some(mapped) = self.prefix_rewrites.get(candidate) {
                let out = concat_prefix_tail(mapped, &norm[prefix_end..]);
                if mapped.starts_with("std::") || mapped.starts_with("alloc::") {
                    return Cow::Owned(
                        self.canonicalize_std_or_alloc_cow(Cow::Owned(out))
                            .into_owned(),
                    );
                }
                return Cow::Owned(out);
            }
        }

        self.canonicalize_std_or_alloc_cow(norm)
    }

    fn canonicalize_std_or_alloc_cow<'a>(&self, norm: Cow<'a, str>) -> Cow<'a, str> {
        let Some(first_cc) = norm.find("::") else {
            return norm;
        };
        let krate = &norm[..first_cc];
        if krate != "std" && krate != "alloc" {
            return norm;
        }

        let after_krate = &norm[first_cc + 2..];
        let prefix_ends = after_krate
            .match_indices("::")
            .map(|(rel, _)| first_cc + 2 + rel)
            .chain(std::iter::once(norm.len()));
        for prefix_end in prefix_ends {
            let candidate = &norm[..prefix_end];
            if self.exceptions.contains(candidate) {
                if let Some(mapped) = self.prefix_rewrites.get(candidate) {
                    return Cow::Owned(concat_prefix_tail(mapped, &norm[prefix_end..]));
                }
                return norm;
            }
        }

        let mod_name = after_krate.split("::").next().unwrap_or(after_krate);
        let new_krate = match krate {
            "std" if self.std_to_core_modules.contains(mod_name) => Some("core"),
            "std" if self.std_to_alloc_modules.contains(mod_name) => Some("alloc"),
            "alloc" if self.alloc_to_core_modules.contains(mod_name) => Some("core"),
            _ => None,
        };

        if let Some(target_krate) = new_krate {
            Cow::Owned(concat_prefix_tail(target_krate, &norm[first_cc..]))
        } else {
            norm
        }
    }

    /// Evaluates whether resolved path `found` matches `target_pattern` (which may end with `*`
    /// on its final segment, e.g. `core::num::NonZero*` or `std::num::NonZero*`).
    #[must_use]
    pub(crate) fn matches_target(&self, found: &str, target_pattern: &str) -> bool {
        let canon_found = self.canonicalize_path_cow(found);
        if let Some(raw_prefix) = target_pattern.trim().strip_suffix('*') {
            let canon_prefix = self.canonicalize_path_cow(raw_prefix);
            let Some(rest) = canon_found.strip_prefix(canon_prefix.as_ref()) else {
                return false;
            };
            !rest.contains("::")
        } else {
            let canon_target = self.canonicalize_path_cow(target_pattern);
            canon_found.as_ref() == canon_target.as_ref()
        }
    }
}

/// Normalizes leading `::` and raw identifiers (`r#ident` -> `ident`) across `::`-separated segments.
fn normalize_path_segments(path: &str) -> String {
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
    use std::path::PathBuf;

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
        assert!(!table.matches_target("core::panic::PanicInfo", "std::panic::PanicInfo"));
        assert!(!table.matches_target("std::panic::PanicInfo", "core::panic::PanicInfo"));
        assert!(table.matches_target("std::panic::Location", "core::panic::Location"));
        assert!(!table.matches_target("core::sync::OnceLock", "std::sync::OnceLock"));
        assert!(table.matches_target("std::num::NonZeroU32", "core::num::NonZero*"));
        assert!(!table.matches_target("core::num::NonZero::new", "core::num::NonZero*"));
    }

    #[test]
    fn canonicalize_path_cow_handles_long_paths_and_normalization() {
        let table = ReexportsTable::builtin();
        let deep = "std::iter::a::b::c::d::e::f::g::h::i::j::k::l::m::n::o::p::q::Once";
        assert_eq!(
            table.canonicalize_path_cow(deep).as_ref(),
            "core::iter::a::b::c::d::e::f::g::h::i::j::k::l::m::n::o::p::q::Once"
        );
        let deep_no_rewrite = "my_crate::m1::m2::m3::m4::m5::m6::m7::m8::m9::m10::m11::m12::m13::m14::m15::m16::m17::Item";
        assert!(matches!(
            table.canonicalize_path_cow(deep_no_rewrite),
            Cow::Borrowed(_)
        ));
        assert_eq!(
            table.canonicalize_path_cow(deep_no_rewrite).as_ref(),
            deep_no_rewrite
        );
        assert_eq!(
            table
                .canonicalize_path_cow(" ::std::r#time::Duration ")
                .as_ref(),
            "core::time::Duration"
        );
        assert_eq!(
            table.canonicalize_path_cow("std::fmt::format").as_ref(),
            "alloc::fmt::format"
        );
    }

    #[test]
    fn canonicalizes_1_101_core_reexports() {
        let table = ReexportsTable::builtin();
        assert_eq!(
            table.canonicalize_path("std::sync::SyncView"),
            "core::sync::SyncView"
        );
        assert_eq!(
            table.canonicalize_path("std::ffi::c_str::Display"),
            "core::ffi::c_str::Display"
        );
    }

    #[test]
    fn precomputed_reexports_matches_disk_toml_and_rejects_unknown_fields() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../catalog/reexports.toml");
        let raw = std::fs::read_to_string(&path).expect("read catalog/reexports.toml");
        let parsed = ReexportsTable::from_toml_str(&raw).expect("parse disk reexports.toml");
        assert_eq!(ReexportsTable::builtin(), &parsed);

        assert!(
            ReexportsTable::from_toml_str("schema_version = 1\nunknown_field = []\n").is_err(),
            "unknown top-level field in reexports.toml must be rejected"
        );
        assert!(
            ReexportsTable::from_toml_str(
                "schema_version = 1\n[[prefix_map]]\nfrom = \"std::a\"\nto = \"core::a\"\nextra = 1\n"
            )
            .is_err(),
            "unknown field in PathRewriteEntry must be rejected"
        );
    }
}
