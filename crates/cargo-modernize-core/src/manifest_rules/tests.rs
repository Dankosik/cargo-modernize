use super::*;

fn resolver_rule() -> ManifestRuleSpec {
    ManifestRuleSpec {
        id: "cargo-redundant-resolver-v2".to_string(),
        aliases: vec![],
        since: RustMinorVersion::new(1, 64),
        edition: Some(RustEdition::Edition2021),
        confidence: Confidence::Exact,
        status: RuleStatus::Stable,
        default: RuleDefault::On,
        earned: None,
        behavior: BehaviorSpec::Keyword("none".to_string()),
        semver: SemverImpact::None,
        detector: ManifestDetector::RedundantResolverV2,
        summary: "`resolver = \"2\"` is the default in Edition 2021 packages.".to_string(),
        explanation: None,
        keep_when: None,
        check_message: None,
        verified_by: Some(VerifiedBy::Build),
        requires: vec![],
    }
}

#[test]
fn never_flags_virtual_workspace_resolver_v2_or_edition_2024() {
    let virtual_ws = r#"[workspace]
members = ["crates/a"]
resolver = "2"
"#;
    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: true,
        min_workspace_msrv: RustMinorVersion::new(1, 85),
        all_msrv_reliable: true,
        workspace_package_values: BTreeMap::new(),
        workspace_package_path_values: BTreeMap::new(),
        workspace_dependencies: BTreeMap::new(),
    };
    let target_virtual = TargetManifestInput {
        is_workspace_root: true,
        is_workspace_member: true,
        member_rel_dir: None,
        effective_msrv: RustMinorVersion::new(1, 85),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2021),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };
    let rule = resolver_rule();
    let hits = scan_manifest_toml(virtual_ws, &target_virtual, &ws_ctx, &[&rule]);
    assert!(
        hits.is_empty(),
        "virtual workspace must keep resolver = \"2\""
    );

    let pkg_2021 = r#"[package]
name = "demo"
version = "0.1.0"
edition = "2021"
resolver = "2"
"#;
    let target_2021 = TargetManifestInput {
        is_workspace_root: true,
        is_workspace_member: true,
        member_rel_dir: None,
        effective_msrv: RustMinorVersion::new(1, 85),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2021),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };
    let hits_2021 = scan_manifest_toml(pkg_2021, &target_2021, &ws_ctx, &[&rule]);
    assert_eq!(hits_2021.len(), 1);

    let mut target_2024 = target_2021.clone();
    target_2024.effective_edition = Some(RustEdition::Edition2024);
    let hits_2024 = scan_manifest_toml(pkg_2021, &target_2024, &ws_ctx, &[&rule]);
    assert!(
        hits_2024.is_empty(),
        "Edition 2024 must not remove `resolver = \"2\"` (it would switch to resolver v3)"
    );
}

#[test]
fn supports_199_default_features_false_override_member_guard_and_underscore_keys() {
    let mut ws_deps = BTreeMap::new();
    ws_deps.insert(
        "serde".to_string(),
        WorkspaceDepEntry {
            version: Some("1.0".to_string()),
            package_rename: None,
            default_features: true,
            features: BTreeSet::new(),
            has_custom_source: false,
        },
    );
    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: true,
        min_workspace_msrv: RustMinorVersion::new(1, 99),
        all_msrv_reliable: true,
        workspace_package_values: BTreeMap::new(),
        workspace_package_path_values: BTreeMap::new(),
        workspace_dependencies: ws_deps,
    };
    let dep_rule = ManifestRuleSpec {
        id: "cargo-ws-dep".to_string(),
        aliases: vec![],
        since: RustMinorVersion::new(1, 64),
        edition: None,
        confidence: Confidence::Exact,
        status: RuleStatus::Stable,
        default: RuleDefault::On,
        earned: Some(Applicability::MachineApplicable),
        behavior: BehaviorSpec::Keyword("none".to_string()),
        semver: SemverImpact::None,
        detector: ManifestDetector::WorkspaceDependencyInheritance,
        summary: "Inherit from workspace.dependencies.".to_string(),
        explanation: None,
        keep_when: None,
        check_message: None,
        verified_by: Some(VerifiedBy::Build),
        requires: vec![],
    };
    let underscore_rule = ManifestRuleSpec {
        id: "cargo-table-key-names".to_string(),
        aliases: vec![],
        since: RustMinorVersion::new(1, 85),
        edition: Some(RustEdition::Edition2024),
        confidence: Confidence::Exact,
        status: RuleStatus::Stable,
        default: RuleDefault::On,
        earned: Some(Applicability::MachineApplicable),
        behavior: BehaviorSpec::Keyword("none".to_string()),
        semver: SemverImpact::None,
        detector: ManifestDetector::DeprecatedUnderscoreKeys,
        summary: "Replace deprecated underscore Cargo keys.".to_string(),
        explanation: None,
        keep_when: None,
        check_message: None,
        verified_by: Some(VerifiedBy::Build),
        requires: vec![],
    };

    let member_toml = r#"[project]
name = "sub"
version = "0.1.0"
edition = "2024"

[lib]
proc_macro = true

[dependencies]
serde = { version = "1.0", default_features = false }
"#;
    let non_member = TargetManifestInput {
        is_workspace_root: false,
        is_workspace_member: false,
        member_rel_dir: Some(std::path::Path::new("crates/sub")),
        effective_msrv: RustMinorVersion::new(1, 99),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2024),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };
    let non_mem_hits = scan_manifest_toml(
        member_toml,
        &non_member,
        &ws_ctx,
        &[&dep_rule, &underscore_rule],
    );
    assert!(
        non_mem_hits.iter().all(|h| h.rule_id != "cargo-ws-dep"),
        "standalone non-member must skip `cargo-ws-dep`"
    );
    assert_eq!(
        non_mem_hits.len(),
        3,
        "expected `[project]`, `proc_macro`, and `default_features` hits"
    );

    let mut mem_198 = non_member.clone();
    mem_198.is_workspace_member = true;
    mem_198.effective_msrv = RustMinorVersion::new(1, 98);
    let hits_198 = scan_manifest_toml(member_toml, &mem_198, &ws_ctx, &[&dep_rule]);
    assert!(
        hits_198.is_empty(),
        "workspace member at 1.98 cannot override workspace `default-features = true` with `false`"
    );

    let mut mem_199 = mem_198;
    mem_199.effective_msrv = RustMinorVersion::new(1, 99);
    let hits_199 = scan_manifest_toml(member_toml, &mem_199, &ws_ctx, &[&dep_rule]);
    assert_eq!(hits_199.len(), 1);
    assert_eq!(
        hits_199[0].suggested_replacement.as_deref(),
        Some("{ workspace = true, default-features = false }")
    );

    let mut ws_ctx_with_std = ws_ctx;
    ws_ctx_with_std
        .workspace_dependencies
        .get_mut("serde")
        .unwrap()
        .features
        .insert("std".to_string());
    let hits_extra_ws_feat =
        scan_manifest_toml(member_toml, &mem_199, &ws_ctx_with_std, &[&dep_rule]);
    assert!(
        hits_extra_ws_feat.is_empty(),
        "must NOT suggest `.workspace = true` when workspace dependency enables extra `std` feature"
    );
}

#[test]
fn workspace_pkg_inherit_skips_deprecated_authors_and_lints_table_shows_provenance() {
    let mf = ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
        .expect("embedded manifest rules");
    let pkg_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-workspace-pkg-inherit")
        .expect("cargo-workspace-pkg-inherit");
    let lints_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-lints-table")
        .expect("cargo-lints-table");

    let mut ws_pkg_vals = BTreeMap::new();
    ws_pkg_vals.insert(
        "authors".to_string(),
        "[\"Example <dev@example.com>\"]".to_string(),
    );
    ws_pkg_vals.insert("license".to_string(), "\"MIT\"".to_string());
    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: true,
        min_workspace_msrv: RustMinorVersion::new(1, 85),
        all_msrv_reliable: true,
        workspace_package_values: ws_pkg_vals,
        workspace_package_path_values: BTreeMap::new(),
        workspace_dependencies: BTreeMap::new(),
    };
    let member_toml = r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"
authors = ["Example <dev@example.com>"]
license = "MIT"
"#;
    let lints = vec!["#![deny(missing_docs)]".to_string()];
    let lint_files = vec!["src/lib.rs".to_string()];
    let target = TargetManifestInput {
        is_workspace_root: false,
        is_workspace_member: true,
        member_rel_dir: Some(std::path::Path::new("crates/member-a")),
        effective_msrv: RustMinorVersion::new(1, 85),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2024),
        unconditional_crate_root_lints: &lints,
        crate_root_lint_files: &lint_files,
    };
    let hits = scan_manifest_toml(member_toml, &target, &ws_ctx, &[pkg_rule, lints_rule]);
    let pkg_hits: Vec<_> = hits
        .iter()
        .filter(|h| h.rule_id == "cargo-workspace-pkg-inherit")
        .collect();
    assert_eq!(pkg_hits.len(), 1, "deprecated `authors` must be skipped");
    assert_eq!(
        pkg_hits[0].suggested_replacement.as_deref(),
        Some("license.workspace = true")
    );

    let lint_hits: Vec<_> = hits
        .iter()
        .filter(|h| h.rule_id == "cargo-lints-table")
        .collect();
    assert_eq!(lint_hits.len(), 1);
    let note = lint_hits[0]
        .check_condition
        .as_deref()
        .expect("lints provenance note");
    assert!(
        note.contains("src/lib.rs") && note.contains("#![deny(missing_docs)]"),
        "expected crate-root file & lint attribute in note, got: {note}"
    );
}

#[test]
fn workspace_dep_inherit_skips_custom_source_and_pkg_inherit_checks_resolved_paths() {
    let mf = ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
        .expect("embedded manifest rules");
    let dep_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-workspace-dep-inherit")
        .expect("cargo-workspace-dep-inherit");
    let pkg_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-workspace-pkg-inherit")
        .expect("cargo-workspace-pkg-inherit");

    let mut ws_deps = BTreeMap::new();
    ws_deps.insert(
        "local-helper".to_string(),
        WorkspaceDepEntry {
            version: Some("1.0".to_string()),
            package_rename: None,
            default_features: true,
            features: BTreeSet::new(),
            has_custom_source: true,
        },
    );
    let mut ws_pkg_vals = BTreeMap::new();
    ws_pkg_vals.insert("license-file".to_string(), "\"LICENSE\"".to_string());
    ws_pkg_vals.insert("readme".to_string(), "\"README.md\"".to_string());
    let mut ws_pkg_paths = BTreeMap::new();
    ws_pkg_paths.insert("license-file".to_string(), "LICENSE".to_string());
    ws_pkg_paths.insert("readme".to_string(), "README.md".to_string());

    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: true,
        min_workspace_msrv: RustMinorVersion::new(1, 85),
        all_msrv_reliable: true,
        workspace_package_values: ws_pkg_vals,
        workspace_package_path_values: ws_pkg_paths,
        workspace_dependencies: ws_deps,
    };
    let target = TargetManifestInput {
        is_workspace_root: false,
        is_workspace_member: true,
        member_rel_dir: Some(std::path::Path::new("crates/member-a")),
        effective_msrv: RustMinorVersion::new(1, 85),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2024),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };

    let distinct_paths_toml = r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"
license-file = "LICENSE"
readme = "README.md"

[dependencies]
local-helper = "1.0"
"#;
    let hits = scan_manifest_toml(distinct_paths_toml, &target, &ws_ctx, &[dep_rule, pkg_rule]);
    assert!(
        hits.is_empty(),
        "must reject custom-source workspace dep and distinct member-relative license-file/readme, got: {hits:#?}"
    );

    let same_root_path_toml = r#"[package]
name = "member-a"
version = "0.1.0"
edition = "2024"
license-file = "../../LICENSE"
"#;
    let same_hits = scan_manifest_toml(same_root_path_toml, &target, &ws_ctx, &[pkg_rule]);
    assert_eq!(same_hits.len(), 1);
    assert_eq!(
        same_hits[0].suggested_replacement.as_deref(),
        Some("license-file.workspace = true")
    );
}

#[test]
fn workspace_dep_inherit_preserves_implicit_default_features_and_rejects_escaped_readme_none_eq_none()
 {
    let mf = ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
        .expect("embedded manifest rules");
    let dep_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-workspace-dep-inherit")
        .expect("cargo-workspace-dep-inherit");
    let pkg_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-workspace-pkg-inherit")
        .expect("cargo-workspace-pkg-inherit");

    let mut ws_deps = BTreeMap::new();
    ws_deps.insert(
        "serde".to_string(),
        WorkspaceDepEntry {
            version: Some("1.0".to_string()),
            package_rename: None,
            default_features: false,
            features: BTreeSet::new(),
            has_custom_source: false,
        },
    );
    let mut ws_pkg_vals = BTreeMap::new();
    ws_pkg_vals.insert("readme".to_string(), "\"../ROOT.md\"".to_string());
    let mut ws_pkg_paths = BTreeMap::new();
    ws_pkg_paths.insert("readme".to_string(), "../ROOT.md".to_string());

    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: true,
        min_workspace_msrv: RustMinorVersion::new(1, 85),
        all_msrv_reliable: true,
        workspace_package_values: ws_pkg_vals,
        workspace_package_path_values: ws_pkg_paths,
        workspace_dependencies: ws_deps,
    };
    let target = TargetManifestInput {
        is_workspace_root: false,
        is_workspace_member: true,
        member_rel_dir: Some(std::path::Path::new("crates/a")),
        effective_msrv: RustMinorVersion::new(1, 85),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2024),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };

    let member_toml = r#"[package]
name = "a"
version = "0.1.0"
edition = "2024"
readme = "../../../MEMBER.md"

[dependencies]
serde = { version = "1.0", features = ["derive"] }
"#;
    let hits = scan_manifest_toml(member_toml, &target, &ws_ctx, &[dep_rule, pkg_rule]);
    assert_eq!(
        hits.len(),
        1,
        "escaped `readme` must not match, and `serde` must emit override: {hits:#?}"
    );
    assert_eq!(hits[0].rule_id, "cargo-workspace-dep-inherit");
    let repl = hits[0]
        .suggested_replacement
        .as_deref()
        .expect("replacement");
    assert!(
        repl.contains("workspace = true")
            && repl.contains("default-features = true")
            && repl.contains("features = [\"derive\"]"),
        "replacement must preserve implicit `default-features = true`, got: {repl}"
    );
}

#[test]
fn dotted_resolver_deletes_full_line_and_split_underscore_sections_stay_diagnostic_only() {
    let mf = ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
        .expect("embedded manifest rules");
    let res_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-redundant-resolver-v2")
        .unwrap();
    let und_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-deprecated-underscore-keys")
        .unwrap();
    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: false,
        min_workspace_msrv: RustMinorVersion::new(1, 98),
        all_msrv_reliable: true,
        workspace_package_values: BTreeMap::new(),
        workspace_package_path_values: BTreeMap::new(),
        workspace_dependencies: BTreeMap::new(),
    };
    let target = TargetManifestInput {
        is_workspace_root: true,
        is_workspace_member: true,
        member_rel_dir: None,
        effective_msrv: RustMinorVersion::new(1, 98),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2021),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };

    for (dotted_toml, expect_workspace_table) in [
        (
            "workspace.resolver = \"2\"\n\n[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            true,
        ),
        (
            "package.name = \"demo\"\npackage.version = \"0.1.0\"\npackage.edition = \"2021\"\npackage.resolver = \"2\"\n",
            false,
        ),
    ] {
        let hits = scan_manifest_toml(dotted_toml, &target, &ws_ctx, &[res_rule]);
        assert_eq!(hits.len(), 1, "expected 1 resolver hit for:\n{dotted_toml}");
        assert_eq!(
            hits[0].applicability,
            Some(Applicability::MachineApplicable)
        );
        let mut patched = dotted_toml.to_string();
        patched.replace_range(
            hits[0].byte_range.clone(),
            hits[0].suggested_replacement.as_deref().unwrap(),
        );
        let parsed = Document::parse(patched.as_str())
            .expect("patched dotted resolver manifest must be valid TOML");
        assert!(
            !patched.contains("resolver"),
            "patched manifest must drop dotted resolver entry:\n{patched}"
        );
        if expect_workspace_table {
            assert!(
                parsed.get("workspace").and_then(Item::as_table).is_some(),
                "patched manifest must preserve `[workspace]` boundary:\n{patched}"
            );
        }
    }

    let split_toml = r#"[package]
name = "split"
version = "0.1.0"
edition = "2021"

[dev_dependencies]
foo = "1"

[dev_dependencies.bar]
version = "1"
"#;
    let split_hits = scan_manifest_toml(split_toml, &target, &ws_ctx, &[und_rule]);
    assert_eq!(split_hits.len(), 1, "hits: {split_hits:#?}");
    assert!(
        split_hits[0].suggested_replacement.is_none() && split_hits[0].applicability.is_none(),
        "split `[dev_dependencies]` + `[dev_dependencies.bar]` must stay diagnostic-only: {:?}",
        split_hits[0]
    );
}

#[test]
fn v035_manifest_audit_registry_index_readme_false_and_dotted_workspace_scope() {
    let mf = ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
        .expect("embedded manifest rules");
    let dep_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-workspace-dep-inherit")
        .unwrap();
    let pkg_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-workspace-pkg-inherit")
        .unwrap();
    let res_rule = mf
        .rules
        .iter()
        .find(|r| r.id == "cargo-redundant-resolver-v2")
        .unwrap();

    let root_doc = "[workspace.dependencies]\nfoo = { version = \"1.0\", registry-index = \"https://example.invalid/index\" }\nbar = \"1.0\"\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    let ws_deps = parse_workspace_dependencies_table(
        root_doc
            .get("workspace")
            .and_then(Item::as_table_like)
            .and_then(|w| w.get("dependencies"))
            .and_then(Item::as_table_like),
    );
    assert!(
        ws_deps["foo"].has_custom_source,
        "registry-index in workspace.dependencies must set has_custom_source"
    );
    let mut ws_pkg_vals = BTreeMap::new();
    ws_pkg_vals.insert("readme".to_string(), "false".to_string());
    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: true,
        min_workspace_msrv: RustMinorVersion::new(1, 85),
        all_msrv_reliable: true,
        workspace_package_values: ws_pkg_vals,
        workspace_package_path_values: BTreeMap::new(),
        workspace_dependencies: ws_deps,
    };
    let member_target = TargetManifestInput {
        is_workspace_root: false,
        is_workspace_member: true,
        member_rel_dir: Some(std::path::Path::new("crates/a")),
        effective_msrv: RustMinorVersion::new(1, 85),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2024),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };
    let member_toml = r#"[package]
name = "a"
version = "0.1.0"
edition = "2024"
readme = false

[dependencies]
foo = "1.0"
bar = { version = "1.0", registry-index = "https://example.invalid/index" }
"#;
    let hits = scan_manifest_toml(member_toml, &member_target, &ws_ctx, &[dep_rule, pkg_rule]);
    assert!(
        hits.is_empty(),
        "registry-index deps and readme = false must not emit inheritance fixes: {hits:#?}"
    );

    let dotted_pkg_after_ws = "workspace.resolver = \"2\"\npackage.name = \"demo\"\npackage.version = \"0.1.0\"\npackage.edition = \"2021\"\n";
    let root_target = TargetManifestInput {
        is_workspace_root: true,
        is_workspace_member: true,
        member_rel_dir: None,
        effective_msrv: RustMinorVersion::new(1, 98),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2021),
        unconditional_crate_root_lints: &[],
        crate_root_lint_files: &[],
    };
    let ws_hits = scan_manifest_toml(dotted_pkg_after_ws, &root_target, &ws_ctx, &[res_rule]);
    assert!(
        ws_hits.is_empty(),
        "must skip rewriting sole dotted workspace.resolver when top-level dotted keys follow: {ws_hits:#?}"
    );
}

#[test]
fn crate_lints_structural_sketch_is_order_independent_and_load_is_bounded() {
    let mf = ManifestRulesFile::parse_toml(cargo_modernize_catalog::EMBEDDED_MANIFEST_RULES_TOML)
        .expect("parse embedded manifest rules");
    let lints_rule = mf
        .rules
        .iter()
        .find(|r| r.detector == ManifestDetector::CrateLintsTable)
        .expect("crate-lints rule present");

    let ws_ctx = WorkspaceManifestContext {
        has_workspace_table: false,
        min_workspace_msrv: RustMinorVersion::new(1, 85),
        all_msrv_reliable: true,
        workspace_package_values: BTreeMap::new(),
        workspace_package_path_values: BTreeMap::new(),
        workspace_dependencies: BTreeMap::new(),
    };
    let manifest = "[package]\nname = \"multi-root\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";

    let order_a = vec![
        "#![warn(missing_docs)]".to_string(),
        "#![deny(unsafe_code)]".to_string(),
        "#![warn(missing_docs)]".to_string(),
    ];
    let order_b = vec![
        "#![deny(unsafe_code)]".to_string(),
        "#![warn(missing_docs)]".to_string(),
    ];
    let files_a = vec!["src/main.rs".to_string(), "src/lib.rs".to_string()];
    let files_b = vec!["src/lib.rs".to_string(), "src/main.rs".to_string()];

    let target_a = TargetManifestInput {
        is_workspace_root: true,
        is_workspace_member: true,
        member_rel_dir: None,
        effective_msrv: RustMinorVersion::new(1, 85),
        msrv_reliable: true,
        effective_edition: Some(RustEdition::Edition2024),
        unconditional_crate_root_lints: &order_a,
        crate_root_lint_files: &files_a,
    };
    let target_b = TargetManifestInput {
        unconditional_crate_root_lints: &order_b,
        crate_root_lint_files: &files_b,
        ..target_a.clone()
    };

    let hits_a = scan_manifest_toml(manifest, &target_a, &ws_ctx, &[lints_rule]);
    let hits_b = scan_manifest_toml(manifest, &target_b, &ws_ctx, &[lints_rule]);
    assert_eq!(hits_a.len(), 1);
    assert_eq!(hits_b.len(), 1);
    assert_eq!(hits_a[0].structural_sketch, hits_b[0].structural_sketch);
    assert_eq!(
        hits_a[0].structural_sketch,
        "#![deny(unsafe_code)];#![warn(missing_docs)]"
    );
    assert_eq!(hits_a[0].check_condition, hits_b[0].check_condition);

    let td = tempfile::TempDir::new().expect("temp dir");
    let bom_path = td.path().join("manifest-rules.toml");
    std::fs::write(&bom_path, "\u{FEFF}").expect("write empty BOM toml");
    assert!(
        ManifestRulesFile::load_from_path(&bom_path)
            .expect("BOM manifest-rules.toml parses")
            .rules
            .is_empty()
    );

    let huge_path = td.path().join("huge.toml");
    std::fs::write(&huge_path, vec![b' '; MAX_FILE_BYTES + 1]).expect("write oversized toml");
    let err = ManifestRulesFile::load_from_path(&huge_path)
        .expect_err("oversized manifest-rules.toml must fail closed");
    assert!(err.contains("limit"), "got: {err}");
}
