use super::relaxation::slugify_target;
use super::{ExtractedAttrItem, LibraryScanSnapshot};
use crate::normalize::{FLOAT_PRIMS, INT_PRIMS, STABLE_FLOAT_PRIMS, UINT_PRIMS, build_docs_url};
use cargo_modernize_core::{
    CrateTier, EntryKind, InventoryEntry, InventoryItem, ItemKind, RustMinorVersion, TriageHint,
};
use std::collections::{BTreeMap, BTreeSet};

const NONZERO_UINT_PRIMS: [&str; 6] = [
    "core::num::NonZero<u8>",
    "core::num::NonZero<u16>",
    "core::num::NonZero<u32>",
    "core::num::NonZero<u64>",
    "core::num::NonZero<u128>",
    "core::num::NonZero<usize>",
];

const NONZERO_INT_PRIMS: [&str; 6] = [
    "core::num::NonZero<i8>",
    "core::num::NonZero<i16>",
    "core::num::NonZero<i32>",
    "core::num::NonZero<i64>",
    "core::num::NonZero<i128>",
    "core::num::NonZero<isize>",
];

/// Builds `lib`, `const`, and `deprecated` `InventoryEntry` records for `target_ver` from a snapshot,
/// enforcing the Zero-Loss Gate against raw `TOKEN_TREE` stability attributes.
pub(crate) fn assemble_library_entries_for_release(
    target_ver: RustMinorVersion,
    snapshot: &LibraryScanSnapshot,
    clippy_gates: &[String],
) -> Result<(Vec<InventoryEntry>, BTreeSet<String>), String> {
    let mut lib_groups: BTreeMap<String, Vec<&ExtractedAttrItem>> = BTreeMap::new();
    let mut const_groups: BTreeMap<String, Vec<&ExtractedAttrItem>> = BTreeMap::new();
    let mut promo_groups: BTreeMap<String, Vec<&ExtractedAttrItem>> = BTreeMap::new();
    let mut depr_items: Vec<&ExtractedAttrItem> = Vec::new();
    let mut type_param_default_paths: BTreeSet<String> = BTreeSet::new();

    for item in &snapshot.items {
        if let Some((ref feat, ver)) = item.stable_feat
            && ver == target_ver
        {
            if item.item_kind == ItemKind::TypeParamDefault {
                type_param_default_paths.insert(item.canonical_path.clone());
            }
            lib_groups.entry(feat.clone()).or_default().push(item);
        } else if let Some((ref mod_feat, mod_ver)) = item.module_stability
            && mod_ver == target_ver
            && item
                .stable_feat
                .as_ref()
                .is_some_and(|(_, item_ver)| *item_ver < target_ver)
        {
            promo_groups.entry(mod_feat.clone()).or_default().push(item);
        }

        if let Some((ref cfeat, cver)) = item.const_feat
            && cver == target_ver
        {
            const_groups.entry(cfeat.clone()).or_default().push(item);
        }

        if let Some((dver, _)) = item.deprecated
            && dver == target_ver
        {
            depr_items.push(item);
        }
    }

    for (mod_feat, p_items) in promo_groups {
        lib_groups.entry(mod_feat).or_default().extend(p_items);
    }

    let mut missing_raw = Vec::new();
    for ((ver, feat), locs) in &snapshot.raw_tt_stable {
        if *ver == target_ver && !lib_groups.contains_key(feat) {
            missing_raw.push(format!("#[stable(feature = \"{feat}\")] in {locs:?}"));
        }
    }
    for ((ver, feat), locs) in &snapshot.raw_tt_const {
        if *ver == target_ver && !const_groups.contains_key(feat) && !lib_groups.contains_key(feat)
        {
            missing_raw.push(format!(
                "#[rustc_const_stable(feature = \"{feat}\")] in {locs:?}"
            ));
        }
    }
    if !missing_raw.is_empty() {
        return Err(format!(
            "Zero-Loss Gate failed for Rust {target_ver}: unexpanded macro attributes: {}",
            missing_raw.join("; ")
        ));
    }

    let mut out_entries = Vec::new();
    let mut const_folded_into_lib: BTreeSet<String> = BTreeSet::new();

    for (feat, raw_list) in &lib_groups {
        let deduped = deduplicate_extracted_items(raw_list, target_ver);
        if deduped.is_empty() {
            continue;
        }
        let min_tier = deduped.iter().map(|i| i.crate_tier).min();

        let matching_const = const_groups.contains_key(feat)
            || deduped.iter().any(|i| {
                i.const_feat
                    .as_ref()
                    .is_some_and(|(_, cv)| *cv == target_ver)
            });
        if const_groups.contains_key(feat) {
            const_folded_into_lib.insert(feat.clone());
        }

        let inv_items = build_grouped_inventory_items(&deduped, target_ver, false);
        let all_paths: Vec<String> = inv_items
            .iter()
            .flat_map(|it| it.paths.iter().cloned())
            .collect();
        let triage_hint = compute_lib_triage_hint(feat, &deduped, &inv_items);
        let clippy_msrvs =
            crate::msrvs::match_msrvs_for_entry(clippy_gates, Some(feat), &all_paths);

        out_entries.push(InventoryEntry {
            id: format!("{target_ver}::lib::{feat}"),
            kind: EntryKind::Lib,
            feature: Some(feat.clone()),
            since: target_ver,
            const_since: matching_const.then_some(target_ver),
            available_in: min_tier,
            triage_hint,
            clippy_msrvs,
            section: None,
            summary: None,
            pr_url: None,
            items: inv_items,
        });
    }

    for (cfeat, raw_list) in &const_groups {
        if const_folded_into_lib.contains(cfeat) {
            continue;
        }
        let standalone: Vec<&ExtractedAttrItem> = raw_list
            .iter()
            .copied()
            .filter(|i| {
                i.stable_feat
                    .as_ref()
                    .is_none_or(|(_, sv)| *sv < target_ver)
            })
            .collect();
        let deduped = deduplicate_extracted_items(&standalone, target_ver);
        if deduped.is_empty() {
            continue;
        }
        let min_tier = deduped.iter().map(|i| i.crate_tier).min();
        let inv_items = build_grouped_inventory_items(&deduped, target_ver, true);
        let all_paths: Vec<String> = inv_items
            .iter()
            .flat_map(|it| it.paths.iter().cloned())
            .collect();
        let has_lifting = all_paths.iter().any(|p| {
            let tail = p.rsplit("::").next().unwrap_or("");
            matches!(tail, "new" | "unwrap" | "expect" | "default") || tail.starts_with("from_")
        });
        let clippy_msrvs =
            crate::msrvs::match_msrvs_for_entry(clippy_gates, Some(cfeat), &all_paths);

        out_entries.push(InventoryEntry {
            id: format!("{target_ver}::const::{cfeat}"),
            kind: EntryKind::Const,
            feature: Some(cfeat.clone()),
            since: target_ver,
            const_since: Some(target_ver),
            available_in: min_tier,
            triage_hint: has_lifting.then_some(TriageHint::ConstLifting),
            clippy_msrvs,
            section: None,
            summary: None,
            pr_url: None,
            items: inv_items,
        });
    }

    let dedup_depr = deduplicate_extracted_items(&depr_items, target_ver);
    for d in dedup_depr {
        let note = d.deprecated.as_ref().and_then(|(_, n)| n.clone());
        let slug = slugify_target(&d.canonical_path);
        let docs_url = build_docs_url(
            target_ver,
            d.crate_tier,
            d.item_kind,
            &d.canonical_path,
            d.trait_ref.as_deref(),
            d.self_ty.as_deref(),
            d.has_default_body,
        );
        out_entries.push(InventoryEntry {
            id: format!("{target_ver}::deprecated::{slug}"),
            kind: EntryKind::Deprecated,
            feature: None,
            since: target_ver,
            const_since: None,
            available_in: Some(d.crate_tier),
            triage_hint: None,
            clippy_msrvs: Vec::new(),
            section: None,
            summary: note,
            pr_url: None,
            items: vec![InventoryItem {
                item_kind: d.item_kind,
                family: None,
                paths: vec![d.canonical_path.clone()],
                trait_ref: d.trait_ref.clone(),
                self_types: d.self_ty.iter().cloned().collect(),
                where_bounds: d.where_bounds.clone(),
                previously_in: None,
                previous_since: None,
                reexport_of: d.reexport_of.clone(),
                is_prelude: d.is_prelude.then_some(true),
                signature: Some(d.signature_at_item_stab.clone()),
                before_signature: None,
                after_signature: None,
                body: None,
                methods: Vec::new(),
                docs_url,
            }],
        });
    }

    Ok((out_entries, type_param_default_paths))
}

fn deduplicate_extracted_items<'a>(
    items: &[&'a ExtractedAttrItem],
    target_ver: RustMinorVersion,
) -> Vec<&'a ExtractedAttrItem> {
    let mut sorted: Vec<&ExtractedAttrItem> = items.to_vec();
    sorted.sort_by(|a, b| {
        let a_reexp = a.item_kind == ItemKind::Reexport && !a.is_prelude;
        let b_reexp = b.item_kind == ItemKind::Reexport && !b.is_prelude;
        a_reexp
            .cmp(&b_reexp)
            .then_with(|| a.crate_tier.cmp(&b.crate_tier))
            .then_with(|| a.canonical_path.cmp(&b.canonical_path))
    });

    let mut defined_targets = BTreeSet::new();
    for it in &sorted {
        if it.item_kind != ItemKind::Reexport {
            defined_targets.insert(it.canonical_path.clone());
            if let Some((_, tail)) = it.canonical_path.split_once("::") {
                defined_targets.insert(tail.to_string());
            }
        }
    }

    let mut seen_keys = BTreeSet::new();
    let mut out = Vec::new();
    for it in sorted {
        if it.item_kind == ItemKind::Reexport
            && !it.is_prelude
            && let Some(ref target) = it.reexport_of
        {
            let tail = target.split_once("::").map(|(_, t)| t).unwrap_or(target);
            if defined_targets.contains(target) || defined_targets.contains(tail) {
                continue;
            }
        }
        let tier_agnostic = if it.item_kind != ItemKind::Reexport
            && it
                .stable_feat
                .as_ref()
                .is_some_and(|(_, sv)| *sv == target_ver)
        {
            it.canonical_path
                .strip_prefix("core::")
                .or_else(|| it.canonical_path.strip_prefix("alloc::"))
                .or_else(|| it.canonical_path.strip_prefix("std::"))
                .unwrap_or(&it.canonical_path)
                .to_string()
        } else {
            it.canonical_path.clone()
        };

        let key = (
            it.item_kind,
            tier_agnostic,
            it.trait_ref.clone(),
            it.self_ty.clone(),
        );
        if seen_keys.insert(key) {
            out.push(it);
        }
    }
    out
}

fn build_grouped_inventory_items(
    items: &[&ExtractedAttrItem],
    ver: RustMinorVersion,
    use_const_sig: bool,
) -> Vec<InventoryItem> {
    let raw_inv: Vec<InventoryItem> = items
        .iter()
        .map(|it| {
            let is_promo = it.stable_feat.as_ref().is_some_and(|(_, sv)| *sv < ver)
                && it
                    .module_stability
                    .as_ref()
                    .is_some_and(|(_, mv)| *mv == ver);
            let item_kind = if is_promo {
                ItemKind::CratePromotion
            } else {
                it.item_kind
            };
            let sig = if use_const_sig {
                it.signature_const_enabled
                    .clone()
                    .unwrap_or_else(|| it.signature_at_item_stab.clone())
            } else {
                it.signature_at_item_stab.clone()
            };
            let docs_url = build_docs_url(
                ver,
                it.crate_tier,
                item_kind,
                &it.canonical_path,
                it.trait_ref.as_deref(),
                it.self_ty.as_deref(),
                it.has_default_body,
            );
            InventoryItem {
                item_kind,
                family: None,
                paths: if item_kind == ItemKind::TraitImpl {
                    Vec::new()
                } else {
                    vec![it.canonical_path.clone()]
                },
                trait_ref: it.trait_ref.clone(),
                self_types: if item_kind == ItemKind::TraitImpl {
                    it.self_ty.iter().cloned().collect()
                } else {
                    Vec::new()
                },
                where_bounds: it.where_bounds.clone(),
                previously_in: is_promo.then_some(CrateTier::Std),
                previous_since: is_promo
                    .then(|| it.stable_feat.as_ref().map(|(_, s)| *s))
                    .flatten(),
                reexport_of: it.reexport_of.clone(),
                is_prelude: it.is_prelude.then_some(true),
                signature: Some(sig),
                before_signature: None,
                after_signature: None,
                body: it.body.clone(),
                methods: it.methods.clone(),
                docs_url,
            }
        })
        .collect();

    collapse_primitive_families(&raw_inv)
}

fn collapse_primitive_families(items: &[InventoryItem]) -> Vec<InventoryItem> {
    let families: [(&str, &[&str], &str); 6] = [
        ("uint_primitives", &UINT_PRIMS, "u32"),
        ("int_primitives", &INT_PRIMS, "i32"),
        ("float_primitives", &FLOAT_PRIMS, "f64"),
        ("float_primitives", &STABLE_FLOAT_PRIMS, "f64"),
        (
            "nonzero_uint",
            &NONZERO_UINT_PRIMS,
            "core::num::NonZero<u32>",
        ),
        ("nonzero_int", &NONZERO_INT_PRIMS, "core::num::NonZero<i32>"),
    ];

    let mut consumed = vec![false; items.len()];
    let mut out = Vec::new();

    for (fam_name, members, rep_owner) in families {
        let mut suffixes = BTreeSet::new();
        for (idx, it) in items.iter().enumerate() {
            if consumed[idx] || !matches!(it.item_kind, ItemKind::AssocFn | ItemKind::AssocConst) {
                continue;
            }
            if let Some(p) = it.paths.first()
                && let Some((owner, member)) = p.rsplit_once("::")
                && members.contains(&owner)
            {
                suffixes.insert((it.item_kind, member.to_string()));
            }
        }

        for (ik, member_name) in suffixes {
            let mut matched_indices = Vec::new();
            let mut rep_idx = None;
            for &m_owner in members {
                let target_path = format!("{m_owner}::{member_name}");
                if let Some(pos) = items.iter().enumerate().position(|(idx, it)| {
                    !consumed[idx]
                        && it.item_kind == ik
                        && it.paths.len() == 1
                        && it.paths[0] == target_path
                }) {
                    if m_owner == rep_owner {
                        rep_idx = Some(pos);
                    }
                    matched_indices.push(pos);
                }
            }
            if matched_indices.len() == members.len()
                && let Some(r_idx) = rep_idx
            {
                let mut grouped = items[r_idx].clone();
                grouped.family = Some(fam_name.to_string());
                grouped.paths = matched_indices
                    .iter()
                    .map(|&i| items[i].paths[0].clone())
                    .collect();
                for &i in &matched_indices {
                    consumed[i] = true;
                }
                out.push(grouped);
            }
        }

        let mut trait_refs = BTreeSet::new();
        for (idx, it) in items.iter().enumerate() {
            if consumed[idx] || it.item_kind != ItemKind::TraitImpl {
                continue;
            }
            if it.self_types.len() == 1
                && members.contains(&it.self_types[0].as_str())
                && let Some(ref tr) = it.trait_ref
            {
                trait_refs.insert(tr.clone());
            }
        }
        for tr in trait_refs {
            let mut matched_indices = Vec::new();
            let mut rep_idx = None;
            for &m_owner in members {
                if let Some(pos) = items.iter().enumerate().position(|(idx, it)| {
                    !consumed[idx]
                        && it.item_kind == ItemKind::TraitImpl
                        && it.trait_ref.as_deref() == Some(tr.as_str())
                        && it.self_types.len() == 1
                        && it.self_types[0] == m_owner
                }) {
                    if m_owner == rep_owner {
                        rep_idx = Some(pos);
                    }
                    matched_indices.push(pos);
                }
            }
            if matched_indices.len() == members.len()
                && let Some(r_idx) = rep_idx
            {
                let mut grouped = items[r_idx].clone();
                grouped.family = Some(fam_name.to_string());
                grouped.self_types = members.iter().map(|s| (*s).to_string()).collect();
                for &i in &matched_indices {
                    consumed[i] = true;
                }
                out.push(grouped);
            }
        }
    }

    for (idx, it) in items.iter().enumerate() {
        if !consumed[idx] {
            out.push(it.clone());
        }
    }
    out
}

fn compute_lib_triage_hint(
    feature: &str,
    raw_items: &[&ExtractedAttrItem],
    grouped: &[InventoryItem],
) -> Option<TriageHint> {
    if matches!(
        feature,
        "generic_nonzero" | "c_size_t" | "io_safety" | "non_zero"
    ) {
        return Some(TriageHint::NonDeprecatedAliasCompanion);
    }
    if !grouped.is_empty()
        && grouped
            .iter()
            .all(|i| matches!(i.item_kind, ItemKind::CratePromotion | ItemKind::Reexport))
    {
        return Some(TriageHint::PreludeOrPromotion);
    }
    if raw_items.iter().any(|i| i.has_trivial_body) {
        return Some(TriageHint::HasTrivialBody);
    }
    if grouped.iter().any(|i| {
        i.item_kind == ItemKind::TraitImpl
            && i.trait_ref.as_deref().is_some_and(|tr| {
                let head = tr.split('<').next().unwrap_or(tr);
                let tail = head.rsplit("::").next().unwrap_or(head);
                matches!(
                    tail,
                    "From"
                        | "TryFrom"
                        | "PartialEq"
                        | "AsRef"
                        | "AsMut"
                        | "IntoIterator"
                        | "Default"
                )
            })
    }) {
        return Some(TriageHint::TraitConversion);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_item(kind: ItemKind) -> InventoryItem {
        InventoryItem {
            item_kind: kind,
            family: None,
            paths: Vec::new(),
            trait_ref: None,
            self_types: Vec::new(),
            where_bounds: None,
            previously_in: None,
            previous_since: None,
            reexport_of: None,
            is_prelude: None,
            signature: None,
            before_signature: None,
            after_signature: None,
            body: None,
            methods: Vec::new(),
            docs_url: None,
        }
    }

    #[test]
    fn mixed_items_with_reexport_do_not_yield_prelude_or_promotion() {
        let mixed = vec![
            dummy_item(ItemKind::Struct),
            dummy_item(ItemKind::AssocFn),
            dummy_item(ItemKind::Reexport),
        ];
        assert_eq!(compute_lib_triage_hint("new_range_api", &[], &mixed), None);

        let pure_promos = vec![
            dummy_item(ItemKind::CratePromotion),
            dummy_item(ItemKind::Reexport),
        ];
        assert_eq!(
            compute_lib_triage_hint("error_in_core", &[], &pure_promos),
            Some(TriageHint::PreludeOrPromotion)
        );
        assert_eq!(
            compute_lib_triage_hint("io_safety", &[], &[]),
            Some(TriageHint::NonDeprecatedAliasCompanion)
        );
    }
}
