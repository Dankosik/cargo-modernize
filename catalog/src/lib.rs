//! Self-contained embedded release inventories, precomputed static inventory & rule passport tables,
//! re-export mappings, triage records, manifest/text rules, and fixtures for `cargo-modernize`.
#![no_std]

#[derive(Debug, Clone, Copy)]
pub struct PrecomputedInventoryItem {
    pub item_kind: &'static str,
    pub family: Option<&'static str>,
    pub paths: &'static [&'static str],
    pub trait_ref: Option<&'static str>,
    pub self_types: &'static [&'static str],
    pub where_bounds: Option<&'static str>,
    pub previously_in: Option<&'static str>,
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

#[derive(Debug, Clone, Copy)]
pub struct PrecomputedInventoryEntry {
    pub id: &'static str,
    pub kind: &'static str,
    pub feature: Option<&'static str>,
    pub since: (u32, u32),
    pub const_since: Option<(u32, u32)>,
    pub available_in: Option<&'static str>,
    pub triage_hint: Option<&'static str>,
    pub clippy_msrvs: &'static [&'static str],
    pub section: Option<&'static str>,
    pub summary: Option<&'static str>,
    pub pr_url: Option<&'static str>,
    pub items: &'static [PrecomputedInventoryItem],
}

#[derive(Debug, Clone, Copy)]
pub struct PrecomputedEditionEntry {
    pub edition: &'static str,
    pub rust_version: (u32, u32),
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub chapter_path: &'static str,
    pub lang_features: &'static [&'static str],
    pub summary: &'static str,
    pub docs_url: &'static str,
    pub triage_hint: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub struct PrecomputedBehaviorClasses {
    pub evaluation: &'static str,
    pub drop_order: &'static str,
    pub panic_overflow: &'static str,
    pub evaluation_count: &'static str,
    pub type_inference: &'static str,
    pub const_eval: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub enum PrecomputedBehavior {
    None,
    Classes(PrecomputedBehaviorClasses),
}

#[derive(Debug, Clone, Copy)]
pub struct PrecomputedClippyLint {
    pub name: &'static str,
    pub relation: &'static str,
}

/// Declarative rule passport precompiled from `catalog/entries/**/*.toml`.
/// Covers 100% of `C1`, `C3`, and `C4` knowledge entries for `guidelines list`, `explain`,
/// `export-clippy-candidates`, and CST rule binding.
#[derive(Debug, Clone, Copy)]
pub struct PrecomputedRuleEntry {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub class: &'static str,
    pub impact: &'static str,
    pub track: &'static str,
    pub summary: &'static str,
    pub message: &'static str,
    pub requires: &'static [&'static str],
    pub requires_dependency: Option<&'static str>,
    pub crate_tier: Option<&'static str>,
    pub const_override: Option<bool>,
    pub edition: Option<&'static str>,
    pub targets: &'static [&'static str],
    pub supersedes: &'static [&'static str],
    pub semver: &'static str,
    pub confidence: &'static str,
    pub status: &'static str,
    pub default: &'static str,
    pub earned: Option<&'static str>,
    pub check: Option<&'static str>,
    pub verified_by: Option<&'static str>,
    pub behavior: PrecomputedBehavior,
    pub keep_when: Option<&'static str>,
    pub clippy_lints: &'static [PrecomputedClippyLint],
    pub before_example: Option<&'static str>,
    pub after_example: Option<&'static str>,
    pub clippy_candidate_note: Option<&'static str>,
    pub derived_since: (u32, u32),
    pub derived_const_since: Option<(u32, u32)>,
    pub derived_const_allowed: bool,
    pub derived_crate_tier: &'static str,
    pub derived_edition: Option<&'static str>,
    pub derived_introduces_new_syntax: bool,
}

/// Structural `Cargo.toml` rule precompiled from `catalog/manifest-rules.toml`.
#[derive(Debug, Clone, Copy)]
pub struct PrecomputedManifestRule {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub since: (u32, u32),
    pub edition: Option<&'static str>,
    pub confidence: &'static str,
    pub status: &'static str,
    pub default: &'static str,
    pub earned: Option<&'static str>,
    pub behavior: PrecomputedBehavior,
    pub semver: &'static str,
    pub detector: &'static str,
    pub summary: &'static str,
    pub explanation: Option<&'static str>,
    pub keep_when: Option<&'static str>,
    pub check_message: Option<&'static str>,
    pub verified_by: Option<&'static str>,
    pub requires: &'static [&'static str],
}

/// Non-Rust / string-literal text rule precompiled from `catalog/text-rules.toml`.
#[derive(Debug, Clone, Copy)]
pub struct PrecomputedTextRule {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub requires: &'static [&'static str],
    pub since: (u32, u32),
    pub edition: Option<&'static str>,
    pub confidence: &'static str,
    pub status: &'static str,
    pub default: &'static str,
    pub behavior: PrecomputedBehavior,
    pub summary: &'static str,
    pub explanation: Option<&'static str>,
    pub keep_when: Option<&'static str>,
    pub check_message: Option<&'static str>,
    pub verified_by: Option<&'static str>,
    pub files: &'static [&'static str],
    pub exclude_files: &'static [&'static str],
    pub pattern: &'static str,
    pub replacement: Option<&'static str>,
}

include!(concat!(env!("OUT_DIR"), "/embedded_catalog.rs"));
