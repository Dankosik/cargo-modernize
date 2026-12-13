//! Target crate-root environment inspection and conservative multi-target constraint intersection.

use super::WorkspaceScanStats;
use super::discovery::PlannedRustFile;
use super::fs_walk::to_ws_rel_unix;
use super::mod_tree::{ParsedDiscoveryFile, get_or_parse_discovery_file};
use crate::context::{
    EnvTier, FileContext, InheritedModContext, TargetKind, apply_compact_attr_to_mod_ctx,
    apply_lint_attr_to_allowed_clippy, compute_std_implying_features, normalize_clippy_lint_name,
};
use crate::path_util::CanonicalRoot;
use crate::workspace::{PackageModel, TargetModel, WorkspaceModel};
use rustc_hash::FxHashSet;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(super) struct TargetEnvInfo {
    pub(super) pkg_idx: usize,
    pub(super) target_idx: usize,
    pub(super) env_tier: EnvTier,
    pub(super) has_cfg_test_extern_std: bool,
    pub(super) prefer_core_prefix: bool,
    pub(super) unconditional_root_lints: Vec<String>,
    pub(super) root_inner_attrs: Vec<String>,
    pub(super) root_disp: String,
    pub(super) crate_root_keys: Arc<Vec<String>>,
    pub(super) target_allowed_clippy_lints: Arc<BTreeSet<String>>,
    pub(super) std_implying_features: Arc<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub(super) struct FileAttachmentInstance {
    pub(super) target_info_idx: usize,
    pub(super) inherited: InheritedModContext,
}

pub(super) fn build_inherited_mod_context(
    target: &TargetModel,
    env_tier: &EnvTier,
    std_implying_features: &BTreeSet<String>,
    root_inner_attrs: &[String],
    edge_attrs_top_down: &[String],
) -> InheritedModContext {
    let mut ctx = InheritedModContext::default();
    let expected_std_cfg = match env_tier {
        EnvTier::ConditionalNoStd { std_cfg, .. } => std_cfg.as_deref(),
        _ => None,
    };
    if !target.required_features.is_empty() {
        ctx.cfg_guarded = true;
        if let Some(scfg) = expected_std_cfg
            && target.required_features.iter().any(|f| {
                scfg == format!("feature=\"{f}\"") || std_implying_features.contains(f.as_str())
            })
        {
            ctx.matched_std_cfg = true;
        }
    }
    for ra in root_inner_attrs {
        apply_compact_attr_to_mod_ctx(ra, expected_std_cfg, std_implying_features, &mut ctx);
    }
    for ea in edge_attrs_top_down {
        apply_compact_attr_to_mod_ctx(ea, expected_std_cfg, std_implying_features, &mut ctx);
    }
    ctx
}

pub(super) fn build_attachment_instance(
    target: &TargetModel,
    ti_idx: usize,
    ti: &TargetEnvInfo,
    is_target_root: bool,
    edge_attrs_top_down: &[String],
) -> FileAttachmentInstance {
    let (root_attrs, edge_attrs): (&[String], &[String]) = if is_target_root {
        (&[], &[])
    } else {
        (&ti.root_inner_attrs, edge_attrs_top_down)
    };
    FileAttachmentInstance {
        target_info_idx: ti_idx,
        inherited: build_inherited_mod_context(
            target,
            &ti.env_tier,
            &ti.std_implying_features,
            root_attrs,
            edge_attrs,
        ),
    }
}

pub(super) struct TargetRootRef<'a> {
    pub(super) pkg_idx: usize,
    pub(super) target_idx: usize,
    pub(super) pkg: &'a PackageModel,
    pub(super) target: &'a TargetModel,
}

pub(super) fn inspect_target_root(
    ws: &WorkspaceModel,
    canon_ws_root: &CanonicalRoot,
    target_ref: TargetRootRef<'_>,
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> TargetEnvInfo {
    let TargetRootRef {
        pkg_idx,
        target_idx,
        pkg,
        target,
    } = target_ref;
    let root_disp = to_ws_rel_unix(&ws.workspace_root, &target.src_path);
    let crate_root_keys = Arc::new(vec![root_disp.clone()]);
    let mut target_allowed: BTreeSet<String> = pkg
        .manifest_allowed_clippy_lints
        .iter()
        .map(|s| normalize_clippy_lint_name(s))
        .collect();
    if let Some(disc) = get_or_parse_discovery_file(
        &target.src_path,
        &root_disp,
        target.edition,
        true,
        canon_ws_root,
        parse_cache,
        stats,
    ) {
        let (env_tier, has_cfg_test_extern_std) = disc.env_for_target_kind(target.kind);
        let std_implying_features =
            Arc::new(compute_std_implying_features(&pkg.features, &env_tier));
        for root_attr in &disc.unconditional_root_lints {
            apply_lint_attr_to_allowed_clippy(root_attr, &mut target_allowed);
        }
        let mut root_inner_attrs = disc.root_inner_attrs.clone();
        if pkg.manifest_forbids_unsafe_code {
            root_inner_attrs.push("#![forbid(unsafe_code)]".to_string());
        }
        TargetEnvInfo {
            pkg_idx,
            target_idx,
            env_tier,
            has_cfg_test_extern_std,
            prefer_core_prefix: pkg.prefer_core_prefix || disc.prefer_core_from_attrs,
            unconditional_root_lints: disc.unconditional_root_lints.clone(),
            root_inner_attrs,
            root_disp,
            crate_root_keys,
            target_allowed_clippy_lints: Arc::new(target_allowed),
            std_implying_features,
        }
    } else {
        let mut root_inner_attrs = Vec::new();
        if pkg.manifest_forbids_unsafe_code {
            root_inner_attrs.push("#![forbid(unsafe_code)]".to_string());
        }
        TargetEnvInfo {
            pkg_idx,
            target_idx,
            env_tier: EnvTier::Std,
            has_cfg_test_extern_std: true,
            prefer_core_prefix: pkg.prefer_core_prefix,
            unconditional_root_lints: Vec::new(),
            root_inner_attrs,
            root_disp,
            crate_root_keys,
            target_allowed_clippy_lints: Arc::new(target_allowed),
            std_implying_features: Arc::default(),
        }
    }
}

pub(super) fn intersect_target_envs_for_file(
    ws: &WorkspaceModel,
    all_packages: &[&PackageModel],
    active_pkg_indices: &FxHashSet<usize>,
    target_infos: &[TargetEnvInfo],
    disk_path: PathBuf,
    t_infos: &[FileAttachmentInstance],
) -> Option<PlannedRustFile> {
    if t_infos.is_empty() {
        return None;
    }

    if t_infos.len() == 1 {
        let inst = &t_infos[0];
        let ti = &target_infos[inst.target_info_idx];
        let pkg = all_packages[ti.pkg_idx];
        let target = &pkg.targets[ti.target_idx];
        let is_crate_root = target.src_path == disk_path;
        let mut unconditional_root_lints = if is_crate_root {
            ti.unconditional_root_lints.clone()
        } else {
            Vec::new()
        };
        if unconditional_root_lints.len() > 1 {
            unconditional_root_lints.sort();
            unconditional_root_lints.dedup();
        }
        let crate_allowed_clippy_lints = if inst.inherited.allowed_clippy_lints.is_empty() {
            Arc::clone(&ti.target_allowed_clippy_lints)
        } else {
            let mut merged = (*ti.target_allowed_clippy_lints).clone();
            merged.extend(inst.inherited.allowed_clippy_lints.iter().cloned());
            Arc::new(merged)
        };
        let rel_path = to_ws_rel_unix(&ws.workspace_root, &disk_path);
        let pkg_rel_path = to_ws_rel_unix(&pkg.pkg_dir, &disk_path);
        let file_ctx = FileContext {
            package_name: pkg.name.clone(),
            display_path: rel_path.clone(),
            edition: target.edition,
            msrv: pkg.basis.version,
            is_msrv_reliable: pkg.basis.reliable,
            env_tier: ti.env_tier.clone(),
            has_cfg_test_extern_std: ti.has_cfg_test_extern_std,
            target_kind: target.kind,
            is_published_api_target: !pkg.publish_is_false && target.kind.is_library_like(),
            has_links: pkg.has_links && target.kind == TargetKind::CustomBuild,
            prefer_core_prefix: pkg.prefer_core_prefix || ti.prefer_core_prefix,
            dep_renames: Arc::clone(
                pkg.dep_renames_for(target.kind, inst.inherited.under_cfg_test),
            ),
            dev_dep_renames: Arc::clone(pkg.dev_dep_renames_for(target.kind)),
            known_deps: Some(Arc::clone(
                pkg.known_deps_for(target.kind, inst.inherited.under_cfg_test),
            )),
            dev_known_deps: Some(Arc::clone(pkg.dev_known_deps_for(target.kind))),
            crate_allowed_clippy_lints,
            std_implying_features: Arc::clone(&ti.std_implying_features),
            inherited: inst.inherited.clone(),
            crate_root_keys: Arc::clone(&ti.crate_root_keys),
        };
        return Some(PlannedRustFile {
            disk_path,
            rel_path,
            pkg_rel_path,
            pkg_dir: pkg.pkg_dir.clone(),
            package_id: pkg.id.clone(),
            package_name: pkg.name.clone(),
            manifest_path: pkg.manifest_path.clone(),
            primary_target_name: target.name.clone(),
            primary_target_kind: target.kind,
            primary_target_src_path: target.src_path.clone(),
            is_crate_root,
            known_generated: false,
            file_ctx,
            unconditional_root_lints,
        });
    }

    let mut ordered: Vec<&FileAttachmentInstance> = t_infos.iter().collect();
    ordered.sort_by_key(|inst| {
        let ti = &target_infos[inst.target_info_idx];
        (
            !active_pkg_indices.contains(&ti.pkg_idx),
            ti.pkg_idx,
            ti.target_idx,
        )
    });

    let first = ordered[0];
    let first_ti = &target_infos[first.target_info_idx];
    let pkg = all_packages[first_ti.pkg_idx];

    let primary_inst = ordered
        .iter()
        .copied()
        .min_by_key(|inst| {
            let ti = &target_infos[inst.target_info_idx];
            let tk = all_packages[ti.pkg_idx].targets[ti.target_idx].kind;
            let kind_rank = match tk {
                TargetKind::Lib => 0,
                TargetKind::ProcMacro => 1,
                TargetKind::Bin => 2,
                TargetKind::CustomBuild => 3,
                TargetKind::Test => 4,
                TargetKind::Example => 5,
                TargetKind::Bench => 6,
            };
            (!active_pkg_indices.contains(&ti.pkg_idx), kind_rank)
        })
        .unwrap_or(first);
    let primary_info = &target_infos[primary_inst.target_info_idx];
    let primary_target = &all_packages[primary_info.pkg_idx].targets[primary_info.target_idx];

    let mut min_edition = primary_target.edition;
    let mut min_msrv = pkg.basis.version;
    let mut all_reliable = pkg.basis.reliable;
    let mut env_tier = first_ti.env_tier.clone();
    let mut has_cfg_test_extern_std = first_ti.has_cfg_test_extern_std;
    let mut inherited = first.inherited.clone();
    let mut is_published_api_target = false;
    let mut has_links = false;
    let mut prefer_core_prefix = false;
    let mut is_crate_root = false;
    let mut unconditional_root_lints = Vec::new();
    let mut crate_root_keys: Vec<String> = Vec::new();

    let first_target_kind = all_packages[first_ti.pkg_idx].targets[first_ti.target_idx].kind;
    let mut dep_renames =
        (**pkg.dep_renames_for(first_target_kind, first.inherited.under_cfg_test)).clone();
    let mut dev_dep_renames = (**pkg.dev_dep_renames_for(first_target_kind)).clone();
    let mut known_deps = BTreeSet::new();
    let mut dev_known_deps = BTreeSet::new();
    let mut crate_allowed_clippy_lints: Option<BTreeSet<String>> = None;
    let mut std_implying_features: Option<BTreeSet<String>> = None;

    for inst in ordered {
        let ti = &target_infos[inst.target_info_idx];
        let p = all_packages[ti.pkg_idx];
        let t = &p.targets[ti.target_idx];
        min_edition = min_edition.min(t.edition);
        min_msrv = min_msrv.min(p.basis.version);
        all_reliable &= p.basis.reliable;
        env_tier = env_tier.intersect(&ti.env_tier);
        has_cfg_test_extern_std &= ti.has_cfg_test_extern_std;
        inherited = inherited.intersect(&inst.inherited);
        if !p.publish_is_false && t.kind.is_library_like() {
            is_published_api_target = true;
        }
        has_links |= p.has_links && t.kind == TargetKind::CustomBuild;
        prefer_core_prefix |= p.prefer_core_prefix || ti.prefer_core_prefix;
        if !crate_root_keys.contains(&ti.root_disp) {
            crate_root_keys.push(ti.root_disp.clone());
        }
        if t.src_path == disk_path {
            is_crate_root = true;
            unconditional_root_lints.extend(ti.unconditional_root_lints.iter().cloned());
        }

        let mut target_allowed = (*ti.target_allowed_clippy_lints).clone();
        for edge_allowed in &inst.inherited.allowed_clippy_lints {
            target_allowed.insert(edge_allowed.clone());
        }
        match &mut crate_allowed_clippy_lints {
            None => crate_allowed_clippy_lints = Some(target_allowed),
            Some(acc) => acc.retain(|lint| target_allowed.contains(lint)),
        }
        match &mut std_implying_features {
            None => std_implying_features = Some((*ti.std_implying_features).clone()),
            Some(acc) => acc.retain(|f| ti.std_implying_features.contains(f)),
        }

        let t_renames = p.dep_renames_for(t.kind, inst.inherited.under_cfg_test);
        dep_renames.retain(|alias, real| t_renames.get(alias) == Some(real));
        let t_dev_renames = p.dev_dep_renames_for(t.kind);
        dev_dep_renames.retain(|alias, real| t_dev_renames.get(alias) == Some(real));
        known_deps.extend(
            p.known_deps_for(t.kind, inst.inherited.under_cfg_test)
                .iter()
                .cloned(),
        );
        dev_known_deps.extend(p.dev_known_deps_for(t.kind).iter().cloned());
    }
    unconditional_root_lints.sort();
    unconditional_root_lints.dedup();

    let rel_path = to_ws_rel_unix(&ws.workspace_root, &disk_path);
    let pkg_rel_path = to_ws_rel_unix(&pkg.pkg_dir, &disk_path);

    let file_ctx = FileContext {
        package_name: pkg.name.clone(),
        display_path: rel_path.clone(),
        edition: min_edition,
        msrv: min_msrv,
        is_msrv_reliable: all_reliable,
        env_tier,
        has_cfg_test_extern_std,
        target_kind: primary_target.kind,
        is_published_api_target,
        has_links,
        prefer_core_prefix,
        dep_renames: Arc::new(dep_renames),
        dev_dep_renames: Arc::new(dev_dep_renames),
        known_deps: Some(Arc::new(known_deps)),
        dev_known_deps: Some(Arc::new(dev_known_deps)),
        crate_allowed_clippy_lints: Arc::new(crate_allowed_clippy_lints.unwrap_or_default()),
        std_implying_features: Arc::new(std_implying_features.unwrap_or_default()),
        inherited,
        crate_root_keys: Arc::new(crate_root_keys),
    };

    Some(PlannedRustFile {
        disk_path,
        rel_path,
        pkg_rel_path,
        pkg_dir: pkg.pkg_dir.clone(),
        package_id: pkg.id.clone(),
        package_name: pkg.name.clone(),
        manifest_path: pkg.manifest_path.clone(),
        primary_target_name: primary_target.name.clone(),
        primary_target_kind: primary_target.kind,
        primary_target_src_path: primary_target.src_path.clone(),
        is_crate_root,
        known_generated: false,
        file_ctx,
        unconditional_root_lints,
    })
}
