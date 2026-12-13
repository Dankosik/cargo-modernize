use crate::normalize::{NumericPrimitiveFamily, numeric_primitive_family};
use crate::releases_md::ReleaseNoteBullet;
use cargo_modernize_core::{InventoryEntry, ItemKind};
use std::collections::BTreeSet;

fn strip_trailing_turbofish(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some((head, tail)) = trimmed.rsplit_once("::<")
        && tail.ends_with('>')
    {
        return head.trim();
    }
    trimmed
}

fn insert_normalized_symbol_variants(path: &str, tokens: &mut BTreeSet<String>) {
    tokens.insert(path.to_string());
    let path_no_turbo = strip_trailing_turbofish(path);
    if path_no_turbo != path {
        tokens.insert(path_no_turbo.to_string());
    }
    let segs: Vec<&str> = path_no_turbo.split("::").collect();
    if segs.len() < 2 {
        return;
    }
    let raw_recv = segs[segs.len() - 2].trim();
    let method = segs[segs.len() - 1]
        .trim()
        .trim_end_matches("()")
        .trim_end_matches('!');
    if method.is_empty() {
        return;
    }
    tokens.insert(format!("{raw_recv}::{method}"));
    let recv_no_gen = raw_recv
        .trim_start_matches('<')
        .trim_end_matches('>')
        .split('<')
        .next()
        .unwrap_or(raw_recv)
        .trim();
    if !recv_no_gen.is_empty() {
        tokens.insert(format!("{recv_no_gen}::{method}"));
    }

    match numeric_primitive_family(recv_no_gen) {
        Some(NumericPrimitiveFamily::UnsignedInt) => {
            tokens.insert(format!("{{integer}}::{method}"));
            tokens.insert(format!("{{unsigned}}::{method}"));
        }
        Some(NumericPrimitiveFamily::SignedInt) => {
            tokens.insert(format!("{{integer}}::{method}"));
            tokens.insert(format!("{{signed}}::{method}"));
        }
        Some(NumericPrimitiveFamily::Float) => {
            tokens.insert(format!("{{float}}::{method}"));
        }
        None => {}
    }
    if recv_no_gen.starts_with("NonZero") {
        tokens.insert(format!("NonZero::{method}"));
        tokens.insert(format!("NonZero*::{method}"));
    }
    let recv_unwrapped = raw_recv.trim_start_matches('<').trim_end_matches('>');
    if recv_unwrapped.starts_with("*const") {
        tokens.insert(format!("*const::{method}"));
        tokens.insert(format!("<*const T>::{method}"));
    } else if recv_unwrapped.starts_with("*mut") {
        tokens.insert(format!("*mut::{method}"));
        tokens.insert(format!("<*mut T>::{method}"));
    } else if recv_unwrapped.starts_with('[') && recv_unwrapped.ends_with(']') {
        if recv_unwrapped.contains(';') {
            tokens.insert(format!("array::{method}"));
            tokens.insert(format!("<[T; N]>::{method}"));
        } else {
            tokens.insert(format!("slice::{method}"));
            tokens.insert(format!("<[T]>::{method}"));
        }
        tokens.insert(format!("{recv_unwrapped}::{method}"));
    }
}

pub(crate) fn collect_covered_symbol_tokens(entries: &[InventoryEntry]) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for entry in entries {
        if let Some(ref f) = entry.feature {
            tokens.insert(f.clone());
        }
        for item in &entry.items {
            for p in &item.paths {
                if item.item_kind == ItemKind::Macro
                    && let Some((_, tail)) = p.rsplit_once("::")
                {
                    tokens.insert(tail.to_string());
                }
                insert_normalized_symbol_variants(p, &mut tokens);
            }
            if let Some(ref tr) = item.trait_ref {
                let tr_head = tr.split('<').next().unwrap_or(tr);
                let tr_tail = tr_head.rsplit("::").next().unwrap_or(tr_head);
                tokens.insert(tr_tail.to_string());
            }
            for st in &item.self_types {
                let st_head = st.split('<').next().unwrap_or(st);
                let st_tail = st_head.rsplit("::").next().unwrap_or(st_head);
                tokens.insert(st_tail.to_string());
            }
        }
    }
    tokens
}

fn strip_item_kw_prefix(s: &str) -> &str {
    for kw in [
        "mod ", "trait ", "struct ", "enum ", "fn ", "type ", "const ", "macro ",
    ] {
        if let Some(rest) = s.strip_prefix(kw) {
            return rest.trim();
        }
    }
    s
}

pub(crate) fn is_stabilized_bullet_covered(
    bullet: &ReleaseNoteBullet,
    covered: &BTreeSet<String>,
) -> bool {
    if bullet.code_spans.is_empty() {
        return false;
    }
    bullet.code_spans.iter().any(|span| {
        let clean = strip_item_kw_prefix(span.trim())
            .trim_end_matches("()")
            .trim_end_matches('!');
        if covered.contains(clean) {
            return true;
        }
        let mut candidate_tokens = BTreeSet::new();
        let clean_no_turbo = strip_trailing_turbofish(clean);
        insert_normalized_symbol_variants(clean_no_turbo, &mut candidate_tokens);
        if let Some((raw_recv, raw_method)) = clean_no_turbo.rsplit_once("::") {
            let method = raw_method.trim();
            let recv_inner = raw_recv
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .trim();
            let recv_no_ref = recv_inner
                .strip_prefix("&mut ")
                .or_else(|| recv_inner.strip_prefix('&'))
                .unwrap_or(recv_inner)
                .trim();
            if recv_no_ref.starts_with("*const") {
                candidate_tokens.insert(format!("*const::{method}"));
            } else if recv_no_ref.starts_with("*mut") {
                candidate_tokens.insert(format!("*mut::{method}"));
            } else if recv_no_ref.starts_with('[') && recv_no_ref.ends_with(']') {
                if recv_no_ref.contains(';') {
                    candidate_tokens.insert(format!("array::{method}"));
                    candidate_tokens.insert(format!("<[T; N]>::{method}"));
                } else {
                    candidate_tokens.insert(format!("slice::{method}"));
                    candidate_tokens.insert(format!("<[T]>::{method}"));
                }
            }
            let recv_tail = recv_no_ref
                .split('<')
                .next()
                .unwrap_or(recv_no_ref)
                .rsplit("::")
                .next()
                .unwrap_or(recv_no_ref)
                .trim();
            if recv_tail.starts_with("NonZero") {
                candidate_tokens.insert(format!("NonZero::{method}"));
            }
            if !recv_tail.is_empty() {
                candidate_tokens.insert(format!("{recv_tail}::{method}"));
            }
        }
        if candidate_tokens.iter().any(|tok| covered.contains(tok)) {
            return true;
        }

        let rest = clean.strip_prefix("impl").unwrap_or(clean);
        if let Some((tr_part, ty_part)) = rest.split_once(" for ") {
            let tr_clean = tr_part
                .rsplit('>')
                .next()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(tr_part)
                .trim();
            let tr_head = tr_clean.split('<').next().unwrap_or(tr_clean).trim();
            let tr_tail = tr_head.rsplit("::").next().unwrap_or(tr_head);
            let ty_head = ty_part.trim().split('<').next().unwrap_or(ty_part).trim();
            let ty_tail = ty_head.rsplit("::").next().unwrap_or(ty_head);
            if covered.contains(tr_tail) && covered.contains(ty_tail) {
                return true;
            }
        } else if let Some((ty_part, tr_part)) = clean.split_once(": ") {
            let ty_head = ty_part.trim().split('<').next().unwrap_or(ty_part).trim();
            let ty_tail = ty_head.rsplit("::").next().unwrap_or(ty_head);
            let tr_head = tr_part.trim().split('<').next().unwrap_or(tr_part).trim();
            let tr_tail = tr_head.rsplit("::").next().unwrap_or(tr_head);
            if covered.contains(tr_tail) && covered.contains(ty_tail) {
                return true;
            }
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_modernize_core::{EntryKind, InventoryItem, ItemKind, RustMinorVersion};

    #[test]
    fn stabilized_bullet_matching_avoids_bare_method_names_and_handles_macros() {
        let entries = vec![
            InventoryEntry {
                id: "1.96::lib::assert_matches".to_string(),
                kind: EntryKind::Lib,
                feature: Some("assert_matches".to_string()),
                since: RustMinorVersion::new(1, 96),
                const_since: None,
                available_in: None,
                triage_hint: None,
                clippy_msrvs: Vec::new(),
                section: None,
                summary: None,
                pr_url: None,
                items: vec![InventoryItem {
                    item_kind: ItemKind::Macro,
                    family: None,
                    paths: vec!["core::assert_matches".to_string()],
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
                }],
            },
            InventoryEntry {
                id: "1.96::lib::bar_new".to_string(),
                kind: EntryKind::Lib,
                feature: Some("bar_new".to_string()),
                since: RustMinorVersion::new(1, 96),
                const_since: None,
                available_in: None,
                triage_hint: None,
                clippy_msrvs: Vec::new(),
                section: None,
                summary: None,
                pr_url: None,
                items: vec![InventoryItem {
                    item_kind: ItemKind::AssocFn,
                    family: None,
                    paths: vec!["core::bar::Bar::new".to_string()],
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
                }],
            },
        ];

        let covered = collect_covered_symbol_tokens(&entries);
        let macro_bullet = ReleaseNoteBullet {
            section: "Stabilized APIs".to_string(),
            section_slug: "stabilized_apis".to_string(),
            text: "`assert_matches!`".to_string(),
            pr_url: None,
            pr_number: None,
            code_spans: vec!["assert_matches!".to_string()],
        };
        assert!(is_stabilized_bullet_covered(&macro_bullet, &covered));

        let foo_new_bullet = ReleaseNoteBullet {
            section: "Stabilized APIs".to_string(),
            section_slug: "stabilized_apis".to_string(),
            text: "`std::foo::Foo::new`".to_string(),
            pr_url: None,
            pr_number: None,
            code_spans: vec!["std::foo::Foo::new".to_string()],
        };
        assert!(!is_stabilized_bullet_covered(&foo_new_bullet, &covered));
    }

    #[test]
    fn stabilized_bullet_normalizes_nonzero_pointers_integers_and_slices() {
        let make_entry = |id: &str, paths: Vec<&str>| InventoryEntry {
            id: id.to_string(),
            kind: EntryKind::Lib,
            feature: None,
            since: RustMinorVersion::new(1, 97),
            const_since: None,
            available_in: None,
            triage_hint: None,
            clippy_msrvs: Vec::new(),
            section: None,
            summary: None,
            pr_url: None,
            items: vec![InventoryItem {
                item_kind: ItemKind::AssocFn,
                family: None,
                paths: paths.into_iter().map(str::to_string).collect(),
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
            }],
        };
        let entries = vec![
            make_entry("1.97::lib::a", vec!["core::num::NonZero::is_multiple_of"]),
            make_entry("1.97::lib::b", vec!["*const T::as_ref_unchecked"]),
            make_entry("1.97::lib::c", vec!["u32::bit_width"]),
            make_entry("1.97::lib::d", vec!["[T]::as_chunks"]),
            make_entry("1.97::lib::e", vec!["[T; N]::each_ref"]),
            make_entry("1.97::lib::f", vec!["f16::midpoint"]),
        ];
        let covered = collect_covered_symbol_tokens(&entries);
        for span in [
            "NonZero*::is_multiple_of",
            "<*const T>::as_ref_unchecked",
            "{integer}::bit_width",
            "<[T]>::as_chunks",
            "<[T]>::as_chunks::<N>",
            "<[T; N]>::each_ref",
            "{float}::midpoint",
        ] {
            let b = ReleaseNoteBullet {
                section: "Stabilized APIs".to_string(),
                section_slug: "stabilized_apis".to_string(),
                text: format!("`{span}`"),
                pr_url: None,
                pr_number: None,
                code_spans: vec![span.to_string()],
            };
            assert!(
                is_stabilized_bullet_covered(&b, &covered),
                "expected `{span}` to be recognized as covered"
            );
        }
        let array_only_mismatch = ReleaseNoteBullet {
            section: "Stabilized APIs".to_string(),
            section_slug: "stabilized_apis".to_string(),
            text: "`<[T; N]>::as_chunks`".to_string(),
            pr_url: None,
            pr_number: None,
            code_spans: vec!["<[T; N]>::as_chunks".to_string()],
        };
        assert!(!is_stabilized_bullet_covered(
            &array_only_mismatch,
            &covered
        ));
    }
}
