use super::LibraryScanSnapshot;
use crate::normalize::{normalize_type_or_bounds, strip_outer_attrs_from_node};
use cargo_modernize_core::{
    CrateTier, EntryKind, InventoryEntry, InventoryItem, ItemKind, RustMinorVersion,
};
use ra_ap_syntax::{
    AstNode,
    ast::{self, HasTypeBounds},
};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParamBoundProfile {
    pub has_unsized: bool,
    pub has_default: bool,
    pub bounds: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SignatureRecord {
    pub crate_tier: CrateTier,
    pub item_kind: ItemKind,
    pub canonical_path: String,
    pub since: RustMinorVersion,
    pub signature: String,
    pub param_profiles: Vec<ParamBoundProfile>,
    pub where_predicates: BTreeSet<String>,
    pub docs_url: Option<String>,
}

pub(super) struct SignatureInput {
    pub(super) crate_tier: CrateTier,
    pub(super) item_kind: ItemKind,
    pub(super) canonical_path: String,
    pub(super) since: RustMinorVersion,
    pub(super) signature: String,
    pub(super) gp_list: Option<ast::GenericParamList>,
    pub(super) wc: Option<ast::WhereClause>,
    pub(super) docs_url: Option<String>,
}

pub(super) fn record_signature_for_diff(snapshot: &mut LibraryScanSnapshot, input: SignatureInput) {
    let key = (input.item_kind, input.canonical_path.clone());
    if snapshot.signatures.contains_key(&key) {
        return;
    }
    let param_profiles = extract_param_bound_profiles(input.gp_list, input.crate_tier);
    let where_predicates = extract_where_predicate_set(input.wc, input.crate_tier);
    snapshot.signatures.insert(
        key,
        SignatureRecord {
            crate_tier: input.crate_tier,
            item_kind: input.item_kind,
            canonical_path: input.canonical_path,
            since: input.since,
            signature: input.signature,
            param_profiles,
            where_predicates,
            docs_url: input.docs_url,
        },
    );
}

fn extract_param_bound_profiles(
    gp_list: Option<ast::GenericParamList>,
    tier: CrateTier,
) -> Vec<ParamBoundProfile> {
    let Some(gp_list) = gp_list else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for param in gp_list.generic_params() {
        let raw_txt = param.syntax().text().to_string();
        if raw_txt.contains("#[unstable(") {
            continue;
        }
        match param {
            ast::GenericParam::TypeParam(tp) => {
                let has_default = tp.default_type().is_some();
                let mut has_unsized = false;
                let mut bounds = BTreeSet::new();
                if let Some(tbl) = tp.type_bound_list() {
                    for b in tbl.bounds() {
                        let nb = normalize_type_or_bounds(&b.syntax().text().to_string(), tier);
                        let nb = nb.trim();
                        if nb.is_empty() || nb == "Destruct" {
                            continue;
                        }
                        if nb == "?Sized" {
                            has_unsized = true;
                        } else if nb != "Sized" {
                            bounds.insert(nb.to_string());
                        }
                    }
                }
                out.push(ParamBoundProfile {
                    has_unsized,
                    has_default,
                    bounds,
                });
            }
            ast::GenericParam::ConstParam(cp) => {
                out.push(ParamBoundProfile {
                    has_unsized: false,
                    has_default: cp.default_val().is_some(),
                    bounds: BTreeSet::new(),
                });
            }
            ast::GenericParam::LifetimeParam(_) => {}
        }
    }
    out
}

fn extract_where_predicate_set(wc: Option<ast::WhereClause>, tier: CrateTier) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(wc) = wc else {
        return out;
    };
    for pred in wc.predicates() {
        let stripped = strip_outer_attrs_from_node(pred.syntax());
        let cleaned = normalize_type_or_bounds(&stripped, tier);
        let cleaned = cleaned.trim().trim_end_matches(',').trim();
        if !cleaned.is_empty() && cleaned.contains(':') {
            out.insert(cleaned.to_string());
        }
    }
    out
}

/// Computes `kind = "bound_relaxation"` entries between `prev` (`1.(NN-1).0`) and `curr` (`1.NN.0`).
pub(crate) fn diff_bound_relaxations(
    ver: RustMinorVersion,
    prev: &LibraryScanSnapshot,
    curr: &LibraryScanSnapshot,
    already_emitted_type_param_defaults: &BTreeSet<String>,
) -> Vec<InventoryEntry> {
    let mut entries = Vec::new();

    for (key, cur_rec) in &curr.signatures {
        if cur_rec.since >= ver {
            continue;
        }
        let Some(prev_rec) = prev.signatures.get(key) else {
            continue;
        };
        if prev_rec.signature == cur_rec.signature {
            continue;
        }
        if !is_genuine_bound_relaxation(prev_rec, cur_rec, already_emitted_type_param_defaults) {
            continue;
        }

        let slug = slugify_target(&cur_rec.canonical_path);
        entries.push(InventoryEntry {
            id: format!("{ver}::relax::{slug}"),
            kind: EntryKind::BoundRelaxation,
            feature: None,
            since: ver,
            const_since: None,
            available_in: Some(cur_rec.crate_tier),
            triage_hint: None,
            clippy_msrvs: Vec::new(),
            section: None,
            summary: None,
            pr_url: None,
            items: vec![InventoryItem {
                item_kind: cur_rec.item_kind,
                family: None,
                paths: vec![cur_rec.canonical_path.clone()],
                trait_ref: None,
                self_types: Vec::new(),
                where_bounds: None,
                previously_in: None,
                previous_since: None,
                reexport_of: None,
                is_prelude: None,
                signature: None,
                before_signature: Some(prev_rec.signature.clone()),
                after_signature: Some(cur_rec.signature.clone()),
                body: None,
                methods: Vec::new(),
                docs_url: cur_rec.docs_url.clone(),
            }],
        });
    }

    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

fn is_genuine_bound_relaxation(
    prev: &SignatureRecord,
    curr: &SignatureRecord,
    already_emitted_defaults: &BTreeSet<String>,
) -> bool {
    let mut gained_unsized = false;
    let mut dropped_param_bound = false;
    let mut gained_default = false;

    let common_len = prev.param_profiles.len().min(curr.param_profiles.len());
    for i in 0..common_len {
        let p = &prev.param_profiles[i];
        let c = &curr.param_profiles[i];
        if !c.bounds.is_subset(&p.bounds) {
            return false;
        }
        if !p.has_unsized && c.has_unsized {
            gained_unsized = true;
        }
        if c.bounds.len() < p.bounds.len() {
            dropped_param_bound = true;
        }
        if !p.has_default
            && c.has_default
            && !already_emitted_defaults.contains(&curr.canonical_path)
        {
            gained_default = true;
        }
    }

    let mut where_relaxed = false;
    if curr.where_predicates != prev.where_predicates {
        if curr.where_predicates.is_subset(&prev.where_predicates)
            && curr.where_predicates.len() < prev.where_predicates.len()
        {
            where_relaxed = true;
        } else {
            let norm_prev: BTreeSet<String> = prev
                .where_predicates
                .iter()
                .map(|s| s.replace(" + ?Sized", "").replace("?Sized + ", ""))
                .collect();
            let norm_curr: BTreeSet<String> = curr
                .where_predicates
                .iter()
                .map(|s| s.replace(" + ?Sized", "").replace("?Sized + ", ""))
                .collect();
            if norm_curr.is_subset(&norm_prev)
                && curr
                    .where_predicates
                    .iter()
                    .filter(|s| s.contains("?Sized"))
                    .count()
                    > prev
                        .where_predicates
                        .iter()
                        .filter(|s| s.contains("?Sized"))
                        .count()
            {
                where_relaxed = true;
            } else if !curr.where_predicates.is_subset(&prev.where_predicates) {
                return false;
            }
        }
    }

    gained_unsized || dropped_param_bound || gained_default || where_relaxed
}

pub(super) fn slugify_target(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_under = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_under = false;
        } else if !prev_under && !out.is_empty() {
            out.push('_');
            prev_under = true;
        }
    }
    out.trim_matches('_').to_string()
}
