use cargo_modernize_core::{
    CatalogBundle, CrateTier, EditionInventoryFile, EntryKind, InventoryFile, ItemKind,
    ReleasesMdStatus, RuleDefault, RustEdition, RustMinorVersion, TriageHint, VerifiedBy,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn inventory_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("catalog/inventory")
}

#[test]
fn all_release_inventories_deserialize_and_satisfy_invariants() {
    let dir = inventory_dir();
    let mut seen_kinds = BTreeSet::new();
    let mut global_ids = BTreeSet::new();

    for minor in 56..=100 {
        let ver = RustMinorVersion::new(1, minor);
        let path = dir.join(format!("{ver}.toml"));
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing inventory {}: {e}", path.display()));
        let inv: InventoryFile = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));

        assert_eq!(inv.schema_version, 1);
        assert_eq!(inv.rust_version, ver);
        assert_eq!(inv.releases_md_status, ReleasesMdStatus::Complete);
        assert!(!inv.entries.is_empty(), "{ver}.toml must not be empty");

        let mut local_ids = BTreeSet::new();
        for entry in &inv.entries {
            assert_eq!(entry.since, ver, "entry {} has mismatched since", entry.id);
            assert!(
                local_ids.insert(entry.id.clone()),
                "duplicate id {} in {ver}.toml",
                entry.id
            );
            assert!(
                global_ids.insert(entry.id.clone()),
                "globally duplicate id {}",
                entry.id
            );
            seen_kinds.insert(entry.kind);

            for item in &entry.items {
                if let Some(ref url) = item.docs_url {
                    let before_hash = url.split('#').next().unwrap_or(url);
                    assert!(
                        !before_hash.contains('<') && !before_hash.contains('>'),
                        "malformed docs_url path `{url}` in {}",
                        entry.id
                    );
                }
            }
        }
    }

    // All six `EntryKind` variants must be represented across 1.56..=1.100.
    for expected in [
        EntryKind::Lang,
        EntryKind::Lib,
        EntryKind::Const,
        EntryKind::BoundRelaxation,
        EntryKind::Note,
        EntryKind::Deprecated,
    ] {
        assert!(
            seen_kinds.contains(&expected),
            "missing EntryKind::{expected:?} across 1.56..=1.100"
        );
    }
}

#[test]
fn representative_entries_match_primary_sources() {
    let dir = inventory_dir();
    let load = |name: &str| -> InventoryFile {
        let raw = fs::read_to_string(dir.join(name)).unwrap();
        toml::from_str(&raw).unwrap()
    };

    // 1. `bool_to_result` (1.98): trivial body, `core`, NO false `const_since` from `#[rustc_const_unstable]`.
    let inv_98 = load("1.98.toml");
    let bool_res = inv_98
        .entries
        .iter()
        .find(|e| e.id == "1.98::lib::bool_to_result")
        .expect("missing 1.98::lib::bool_to_result");
    assert_eq!(bool_res.const_since, None);
    assert_eq!(bool_res.available_in, Some(CrateTier::Core));
    assert_eq!(bool_res.triage_hint, Some(TriageHint::HasTrivialBody));
    let ok_or = bool_res
        .items
        .iter()
        .find(|i| i.paths == vec!["bool::ok_or"])
        .expect("missing bool::ok_or");
    assert_eq!(
        ok_or.signature.as_deref(),
        Some("pub fn ok_or<E>(self, err: E) -> Result<(), E>")
    );
    assert_eq!(
        ok_or.body.as_deref(),
        Some("if self { Ok(()) } else { Err(err) }")
    );

    // 2. `duration_constructors_lite` (1.91): `core`, `const_since = 1.91`, `from_mins` + `from_hours`.
    let inv_91 = load("1.91.toml");
    let dur = inv_91
        .entries
        .iter()
        .find(|e| e.id == "1.91::lib::duration_constructors_lite")
        .expect("missing 1.91::lib::duration_constructors_lite");
    assert_eq!(dur.const_since, Some(RustMinorVersion::new(1, 91)));
    assert_eq!(dur.available_in, Some(CrateTier::Core));
    assert!(
        dur.items
            .iter()
            .any(|i| i.paths.iter().any(|p| p.ends_with("Duration::from_mins")))
    );
    assert!(
        dur.items
            .iter()
            .any(|i| i.paths.iter().any(|p| p.ends_with("Duration::from_hours")))
    );

    // 3. `integer_sign_cast` (1.87): 24 macro-expanded paths (12 primitive + 12 NonZero) with spaced body `self as i32`.
    let inv_87 = load("1.87.toml");
    let sign_cast = inv_87
        .entries
        .iter()
        .find(|e| e.id == "1.87::lib::integer_sign_cast")
        .expect("missing 1.87::lib::integer_sign_cast");
    let total_paths: usize = sign_cast.items.iter().map(|i| i.paths.len()).sum();
    assert_eq!(total_paths, 24, "expected all 24 integer_sign_cast paths");
    let uint_group = sign_cast
        .items
        .iter()
        .find(|i| i.family.as_deref() == Some("uint_primitives"))
        .expect("missing uint_primitives family");
    assert_eq!(uint_group.body.as_deref(), Some("self as i32"));

    // 4. `float_from_bool` (1.68): macro-expanded `TraitImpl` (`From<bool>` for `f32`/`f64`).
    let inv_68 = load("1.68.toml");
    let ffb = inv_68
        .entries
        .iter()
        .find(|e| e.id == "1.68::lib::float_from_bool")
        .expect("missing 1.68::lib::float_from_bool");
    assert_eq!(ffb.triage_hint, Some(TriageHint::TraitConversion));
    assert_eq!(ffb.items[0].item_kind, ItemKind::TraitImpl);
    assert_eq!(ffb.items[0].self_types, vec!["f32", "f64"]);

    // 5. `error_in_core` (1.81): module `#![stable]` propagation -> `crate_promotion` of `core::error::Error`.
    let inv_81 = load("1.81.toml");
    let err_core = inv_81
        .entries
        .iter()
        .find(|e| e.id == "1.81::lib::error_in_core")
        .expect("missing 1.81::lib::error_in_core");
    assert_eq!(err_core.triage_hint, Some(TriageHint::PreludeOrPromotion));
    assert!(err_core.items.iter().any(|i| {
        i.item_kind == ItemKind::CratePromotion && i.paths == vec!["core::error::Error"]
    }));

    // 6. `size_of_prelude` (1.80): `#[stable] pub use` -> `reexport` with `is_prelude = true`.
    let inv_80 = load("1.80.toml");
    let sop = inv_80
        .entries
        .iter()
        .find(|e| e.id == "1.80::lib::size_of_prelude")
        .expect("missing 1.80::lib::size_of_prelude");
    assert!(sop.items.iter().any(|i| {
        i.item_kind == ItemKind::Reexport
            && i.is_prelude == Some(true)
            && i.reexport_of.as_deref() == Some("core::mem::size_of")
    }));

    // 7. `transmute_copy` (1.99): AST signature diff `bound_relaxation` (`Src` -> `Src: ?Sized`).
    let inv_99 = load("1.99.toml");
    let tc = inv_99
        .entries
        .iter()
        .find(|e| e.id == "1.99::relax::core_mem_transmute_copy")
        .expect("missing 1.99::relax::core_mem_transmute_copy");
    assert_eq!(tc.kind, EntryKind::BoundRelaxation);
    assert_eq!(
        tc.items[0].before_signature.as_deref(),
        Some("pub const unsafe fn transmute_copy<Src, Dst>(src: &Src) -> Dst")
    );
    assert_eq!(
        tc.items[0].after_signature.as_deref(),
        Some("pub const unsafe fn transmute_copy<Src: ?Sized, Dst>(src: &Src) -> Dst")
    );
}

#[test]
fn edition_inventory_files_deserialize() {
    let dir = inventory_dir();
    let ed21: EditionInventoryFile =
        toml::from_str(&fs::read_to_string(dir.join("edition-2021.toml")).unwrap()).unwrap();
    let ed24: EditionInventoryFile =
        toml::from_str(&fs::read_to_string(dir.join("edition-2024.toml")).unwrap()).unwrap();
    assert_eq!(ed21.edition, RustEdition::Edition2021);
    assert!(!ed21.entries.is_empty());
    assert_eq!(ed24.edition, RustEdition::Edition2024);
    assert!(!ed24.entries.is_empty());
}

#[test]
fn builtin_catalog_const_allowed_metadata_invariants() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let meta = |id: &str| {
        cat.entries
            .iter()
            .find(|m| m.id == id)
            .unwrap_or_else(|| panic!("missing passport `{id}`"))
    };

    for id in [
        "async-fn-in-trait",
        "async-closure",
        "newly-unsafe-env-functions",
        "intoiterator-box-slice",
        "build-script-cargo-directives",
        "build-script-cargo-error",
        "cargo-check-cfg",
        "cargo-lints-unused-deps",
        "cargo-min-publish-age",
        "split-at-checked",
        "strict-provenance",
        "int-format-into",
        "slice-first-last-chunk",
    ] {
        assert!(
            !meta(id).const_allowed,
            "`{id}` must have `const_allowed == false`"
        );
    }

    for id in [
        "never-type",
        "offset-of-macro",
        "let-chains",
        "let-else",
        "c-str-literals",
        "ptr-from-ref",
        "waker-noop",
        "exclusive-range-pattern",
        "trait-upcasting",
        "const-mut-refs-and-stdlib",
        "associated-type-bounds",
        "unsafe-attributes",
        "unsafe-extern",
        "precise-capturing",
        "expect-lint-attr",
        "if-let-guard",
        "cfg-boolean-literals",
        "generic-arg-infer",
        "static-mut-references",
        "gen-keyword-reservation",
    ] {
        assert!(
            meta(id).const_allowed,
            "`{id}` must have `const_allowed == true`"
        );
    }
}

#[test]
fn builtin_catalog_crate_tier_default_and_verified_by_invariants() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let meta = |id: &str| {
        cat.entries
            .iter()
            .find(|m| m.id == id)
            .unwrap_or_else(|| panic!("missing passport `{id}`"))
    };

    for id in [
        "cfg-select",
        "trim-affix",
        "size-of-prelude",
        "core-range-copy",
        "allocator-api",
        "ptr-from-ref",
        "waker-noop",
        "slice-first-last-chunk",
        "exclusive-range-pattern",
    ] {
        assert_eq!(meta(id).crate_tier, CrateTier::Core, "`{id}` tier");
    }
    for id in [
        "intoiterator-box-slice",
        "arc-into-inner",
        "new-zeroed-uninit-alloc",
        "vec-push-mut",
    ] {
        assert_eq!(meta(id).crate_tier, CrateTier::Alloc, "`{id}` tier");
    }
    for id in [
        "newly-unsafe-env-functions",
        "std-fs-set-times",
        "rwlock-downgrade",
    ] {
        assert_eq!(meta(id).crate_tier, CrateTier::Std, "`{id}` tier");
    }
    assert_eq!(meta("result-option-inspect").default, RuleDefault::Off);
    assert_eq!(meta("pin-macro").verified_by, Some(VerifiedBy::Build));
    assert_eq!(
        meta("uint-bit-width").verified_by,
        Some(VerifiedBy::Reading)
    );
    assert_eq!(
        meta("int-lowest-highest-one").verified_by,
        Some(VerifiedBy::Reading)
    );
}
