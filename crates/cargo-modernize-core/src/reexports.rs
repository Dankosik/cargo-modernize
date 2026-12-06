//! One-way canonical path & ecosystem re-export table (`catalog/reexports.toml`).

use crate::syntax_adapter::strip_raw_ident;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Deserialize;
use std::borrow::Cow;
use std::sync::OnceLock;

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize)]
struct PathRewriteEntry {
    from: String,
    to: String,
}

/// Compiled lookup structure for canonicalizing paths and evaluating `resolves_to(...)`.
#[derive(Debug)]
pub(crate) struct ReexportsTable {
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
    pub(crate) fn builtin() -> &'static Self {
        static INSTANCE: OnceLock<ReexportsTable> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            Self::from_toml_str(cargo_modernize_catalog::EMBEDDED_REEXPORTS_TOML)
                .expect("built-in catalog/reexports.toml must be valid")
        })
    }

    fn from_toml_str(src: &str) -> Result<Self, String> {
        let parsed: ReexportsFile =
            toml::from_str(src).map_err(|e| format!("invalid reexports.toml: {e}"))?;
        if parsed.schema_version != 1 {
            return Err(format!(
                "unsupported reexports.toml schema_version {} (expected 1)",
                parsed.schema_version
            ));
        }

        let mut prefix_rewrites = FxHashMap::default();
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
        self.canonicalize_path_cow(raw_path).into_owned()
    }

    pub(crate) fn canonicalize_path_cow<'a>(&self, raw_path: &'a str) -> Cow<'a, str> {
        let norm = normalize_path_cow(raw_path);
        if norm.is_empty() {
            return Cow::Borrowed("");
        }
        let Some(first_cc) = norm.find("::") else {
            return norm;
        };

        // 1. Explicit ecosystem or item-level prefix rewrites (longest prefix first, zero-alloc slice probes).
        let candidate_ends = std::iter::once(norm.len()).chain(
            norm.rmatch_indices("::")
                .map(|(i, _)| i)
                .take_while(|&i| i > first_cc),
        );
        for prefix_end in candidate_ends {
            let candidate = &norm[..prefix_end];
            if let Some(mapped) = self.prefix_rewrites.get(candidate) {
                let out = concat_prefix_tail(mapped, &norm[prefix_end..]);
                // Run one more pass in case an ecosystem re-export mapped into `std::` which maps to `core::`.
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
        // Check exceptions on any prefix (`std::panic::PanicInfo`, `std::panic::PanicInfo::payload`, etc.).
        let prefix_ends = after_krate
            .match_indices("::")
            .map(|(rel, _)| first_cc + 2 + rel)
            .chain(std::iter::once(norm.len()));
        for prefix_end in prefix_ends {
            let candidate = &norm[..prefix_end];
            if self.exceptions.contains(candidate) {
                // Still check explicit `prefix_rewrites` if an exception from module-level `core`
                // instead maps `std` -> `alloc` (e.g. `std::fmt::format` -> `alloc::fmt::format`).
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
    pub(crate) fn matches_target(&self, found: &str, target_pattern: &str) -> bool {
        let canon_found = self.canonicalize_path_cow(found);
        if let Some(raw_prefix) = target_pattern.trim().strip_suffix('*') {
            let canon_prefix = self.canonicalize_path_cow(raw_prefix);
            let Some(rest) = canon_found.strip_prefix(canon_prefix.as_ref()) else {
                return false;
            };
            // Wildcard `*` only matches within the same module segment, never crossing `::`.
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

    #[test]
    fn canonicalize_path_cow_handles_long_paths_and_normalization() {
        let table = ReexportsTable::builtin();
        // More than 16 segments must spill cleanly without truncating trailing segments.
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
        // Leading/trailing `::`, raw identifiers, and whitespace still normalize identically.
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
}
