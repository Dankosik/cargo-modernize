//! Self-contained embedded release inventories, precomputed static inventory tables, re-export
//! mappings, triage records, rules, and fixtures for `cargo-renew` (`Р4`, `Р5`).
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

include!(concat!(env!("OUT_DIR"), "/embedded_catalog.rs"));
