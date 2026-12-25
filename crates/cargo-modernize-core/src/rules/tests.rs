use super::*;
use crate::catalog::CatalogBundle;
use crate::engine::scan_file_default;
use crate::inventory::RustMinorVersion;

fn method_call_names_for_rule(id: &str) -> Vec<&'static str> {
    let Some(spec) = find_rule_spec(id) else {
        return Vec::new();
    };
    spec.dispatch.methods.iter().map(|m| m.name).collect()
}

#[test]
fn filter_ident_table_fits_in_bitset_and_method_call_dispatch_covers_specs() {
    let tbl = filter_ident_table();
    assert!(
        tbl.len() <= 512,
        "filter_ident_table grew to {} entries, exceeding 512-bit ident_bits capacity",
        tbl.len()
    );
    for spec in all_rule_specs() {
        let cf = compiled_detector_filter(spec);
        assert_eq!(
            cf,
            CompiledDetectorFilter::compile(&spec.filter),
            "compiled_detector_filter mismatch for `{}`",
            spec.id
        );
        if spec.root_kinds.contains(&SyntaxKind::METHOD_CALL_EXPR) {
            assert!(
                !spec.dispatch.methods.is_empty(),
                "METHOD_CALL_EXPR rule `{}` must declare `dispatch.methods`",
                spec.id
            );
        }
        if spec.root_kinds.contains(&SyntaxKind::CALL_EXPR) {
            assert!(
                !spec.dispatch.call_names.is_empty() || !spec.dispatch.bare_call_names.is_empty(),
                "CALL_EXPR rule `{}` must declare `dispatch.call_names` or `dispatch.bare_call_names`",
                spec.id
            );
        }
        if spec.root_kinds.contains(&SyntaxKind::MACRO_CALL) {
            assert!(
                !spec.dispatch.macros.is_empty(),
                "MACRO_CALL rule `{}` must declare `dispatch.macros`",
                spec.id
            );
        }
        for &gated_kind in &[
            SyntaxKind::PATH,
            SyntaxKind::PATH_EXPR,
            SyntaxKind::PATH_TYPE,
            SyntaxKind::ATTR,
            SyntaxKind::BIN_EXPR,
            SyntaxKind::IF_EXPR,
            SyntaxKind::MATCH_EXPR,
            SyntaxKind::STMT_LIST,
        ] {
            if spec.root_kinds.contains(&gated_kind) {
                assert_ne!(
                    spec.dispatch.kind_mask_for(gated_kind),
                    crate::syntax_adapter::green_masks::WILDCARD,
                    "{gated_kind:?} rule `{}` must declare an explicit `KindGate`",
                    spec.id
                );
            }
        }
        if spec.dispatch.widen_on_use_alias
            || matches!(spec.dispatch.deps, DepGate::MacroDepOrIdent { .. })
        {
            for &name in spec.dispatch.bare_call_names {
                assert!(
                    tbl.get(name).is_some(),
                    "alias-widenable bare_call_name `{name}` on `{}` must be in filter_ident_table",
                    spec.id
                );
            }
            for md in spec.dispatch.macros {
                assert!(
                    tbl.get(md.name).is_some(),
                    "alias-widenable macro `{}` on `{}` must be in filter_ident_table",
                    md.name,
                    spec.id
                );
            }
            if spec.root_kinds.contains(&SyntaxKind::PATH_TYPE) {
                assert!(
                    spec.dispatch
                        .path_type_matches_alias(|id| tbl.get(id).is_some(), false),
                    "alias-widenable PATH_TYPE rule `{}` must map to mapped target idents",
                    spec.id
                );
            }
        }
    }
    assert!(method_call_names_for_rule("unknown-future-rule").is_empty());
    assert_eq!(method_call_names_for_rule("vec-from-fn"), vec!["collect"]);
    assert_eq!(method_call_names_for_rule("arc-into-inner"), vec!["ok"]);
}

#[test]
fn compiled_detector_filter_enforces_custom_build_target_kind() {
    let spec =
        find_rule_spec("build-script-cargo-directives").expect("build-script-cargo-directives");
    let filter = compiled_detector_filter(spec);
    let all_bits = [u64::MAX; 8];
    assert!(
        !filter.passes_bits(&all_bits, &all_bits, TargetKind::Lib),
        "custom-build detector filter must reject non-build targets"
    );
    assert!(
        filter.passes_bits(&all_bits, &all_bits, TargetKind::CustomBuild),
        "custom-build detector filter must admit CustomBuild targets"
    );
}

#[test]
fn cfg_select_dispatch_gate_requires_cfg_if_dependency() {
    let spec = find_rule_spec("cfg-select").expect("cfg-select spec");
    let mut fc =
        FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2024);
    fc.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::new()));
    assert!(
        !spec
            .dispatch
            .eligible_for_file(SyntaxKind::MACRO_CALL, &fc, false)
    );
    let mut deps = std::collections::BTreeSet::new();
    deps.insert("cfg_if".to_string());
    fc.known_deps = Some(std::sync::Arc::new(deps));
    assert!(
        spec.dispatch
            .eligible_for_file(SyntaxKind::MACRO_CALL, &fc, false)
    );
}

#[test]
fn iter_repeat_n_records_removed_import_uses() {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let fc = FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
    let repeat_src = r#"
use std::iter::{self, repeat};
pub fn both(x: u32, n: usize) -> (Vec<u32>, Vec<u32>) {
    (repeat(x).take(n).collect(), iter::repeat(x).take(n).collect())
}
"#;
    let rep_out = scan_file_default(repeat_src, &fc, &cat.ast_rules);
    let rep_hits: Vec<_> = rep_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "iter-repeat-n")
        .collect();
    assert_eq!(rep_hits.len(), 2, "expected 2 iter-repeat-n findings");
    assert_eq!(
        rep_hits[0].removed_import_uses.len(),
        1,
        "bare repeat(x).take(n) must record removed import use: {rep_hits:#?}"
    );
    assert_eq!(rep_hits[0].removed_import_uses[0].ident, "repeat");
    assert!(!rep_hits[0].removed_import_uses[0].require_path_qualifier);
    assert_eq!(
        rep_hits[1].removed_import_uses.len(),
        1,
        "iter::repeat(x).take(n) must record removed module import use: {rep_hits:#?}"
    );
    assert_eq!(rep_hits[1].removed_import_uses[0].ident, "iter");
    assert!(rep_hits[1].removed_import_uses[0].require_path_qualifier);
}
