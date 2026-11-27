//! `ScanScope` planner, top-down and upward O(depth) module-tree discovery,
//! shared-file target constraint intersection, and workspace filesystem helpers.

use super::mod_tree::{ParsedDiscoveryFile, disc_claiming_edges, get_or_parse_discovery_file};
use super::{MAX_FILE_BYTES, WorkspaceScanStats};
use crate::config::EffectiveConfig;
use crate::context::{
    EnvTier, FileContext, InheritedModContext, TargetKind, apply_compact_attr_to_mod_ctx,
    apply_lint_attr_to_allowed_clippy, normalize_clippy_lint_name,
};
use crate::fingerprint::normalize_pkg_rel_path_unix;
use crate::inventory::RustMinorVersion;
use crate::scope_cache::ParentAttachment;
use crate::syntax_adapter::RustEdition;
use crate::text_rules::is_hard_excluded_from_text_rules;
use crate::workspace::{PackageModel, TargetModel, WorkspaceModel};
use ignore::WalkBuilder;
use rustc_hash::FxHashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone)]
struct TargetEnvInfo {
    pkg_idx: usize,
    target_idx: usize,
    env_tier: EnvTier,
    has_cfg_test_extern_std: bool,
    prefer_core_prefix: bool,
    unconditional_root_lints: Vec<String>,
    root_inner_attrs: Vec<String>,
}

#[derive(Debug, Clone)]
struct FileAttachmentInstance {
    target_info: TargetEnvInfo,
    inherited: InheritedModContext,
}

#[derive(Debug, Clone)]
pub(super) struct PlannedRustFile {
    pub(super) disk_path: PathBuf,
    pub(super) rel_path: String,
    pub(super) pkg_rel_path: String,
    pub(super) pkg_dir: PathBuf,
    pub(super) package_id: String,
    pub(super) package_name: String,
    pub(super) manifest_path: PathBuf,
    pub(super) primary_target_name: String,
    pub(super) primary_target_kind: TargetKind,
    pub(super) primary_target_src_path: PathBuf,
    pub(super) is_crate_root: bool,
    pub(super) file_ctx: FileContext,
    pub(super) unconditional_root_lints: Vec<String>,
    pub(super) preloaded_text: Option<Arc<str>>,
}

#[derive(Debug, Clone)]
pub(super) struct PlannedManifestFile {
    pub(super) disk_path: PathBuf,
    pub(super) rel_path: String,
    pub(super) pkg_rel_path: String,
    pub(super) pkg_dir: PathBuf,
    pub(super) is_workspace_root: bool,
    pub(super) is_workspace_member: bool,
    pub(super) package_id: Option<String>,
    pub(super) package_name: String,
    pub(super) effective_msrv: RustMinorVersion,
    pub(super) msrv_reliable: bool,
    pub(super) effective_edition: Option<RustEdition>,
}

#[derive(Debug, Clone)]
pub(super) struct PlannedTextFile {
    pub(super) disk_path: PathBuf,
    pub(super) rel_path: String,
    pub(super) pkg_rel_path: String,
    pub(super) pkg_dir: Option<PathBuf>,
    pub(super) package_id: Option<String>,
    pub(super) package_name: String,
    pub(super) manifest_path: PathBuf,
    pub(super) effective_msrv: RustMinorVersion,
    pub(super) msrv_reliable: bool,
    pub(super) effective_edition: Option<RustEdition>,
}

pub(super) struct ScanPlan {
    pub(super) rust_files: Vec<PlannedRustFile>,
    pub(super) manifest_files: Vec<PlannedManifestFile>,
    pub(super) text_files: Vec<PlannedTextFile>,
    pub(super) all_known_mod_files: HashMap<String, (PathBuf, RustEdition)>,
    pub(super) parent_attachments: HashMap<String, Vec<ParentAttachment>>,
    pub(super) preloaded_buffers: HashMap<PathBuf, Arc<str>>,
}

fn push_parent_attachment(
    map: &mut HashMap<String, Vec<ParentAttachment>>,
    child_disp: String,
    att: ParentAttachment,
) {
    let list = map.entry(child_disp).or_default();
    if !list.contains(&att) {
        list.push(att);
    }
}

fn build_inherited_mod_context(
    target: &TargetModel,
    env_tier: &EnvTier,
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
            && target
                .required_features
                .iter()
                .any(|f| scfg == format!("feature=\"{f}\""))
        {
            ctx.matched_std_cfg = true;
        }
    }
    for ra in root_inner_attrs {
        apply_compact_attr_to_mod_ctx(ra, expected_std_cfg, &mut ctx);
    }
    for ea in edge_attrs_top_down {
        apply_compact_attr_to_mod_ctx(ea, expected_std_cfg, &mut ctx);
    }
    ctx
}

pub(super) fn plan_workspace_files(
    ws: &WorkspaceModel,
    active_packages: &[&PackageModel],
    config: &EffectiveConfig,
    explicit_paths: &[PathBuf],
    paths_are_exhaustive: bool,
    stats: &mut WorkspaceScanStats,
) -> ScanPlan {
    let mut parse_cache: HashMap<PathBuf, ParsedDiscoveryFile> = HashMap::new();
    let mut parent_attachments: HashMap<String, Vec<ParentAttachment>> = HashMap::new();
    let mut all_known_mod_files: HashMap<String, (PathBuf, RustEdition)> = HashMap::new();
    let mut file_targets: BTreeMap<PathBuf, Vec<FileAttachmentInstance>> = BTreeMap::new();
    let mut included_files: BTreeSet<PathBuf> = BTreeSet::new();

    // Always register target crate roots in `all_known_mod_files` so `crate::...` resolution
    // works even in restricted (`--diff` / single-file) mode.
    for pkg in active_packages {
        for t in &pkg.targets {
            if t.src_path.is_file() {
                let disp = to_ws_rel_unix(&ws.workspace_root, &t.src_path);
                all_known_mod_files
                    .entry(disp)
                    .or_insert_with(|| (t.src_path.clone(), t.edition));
            }
        }
    }

    let restricted_mode = paths_are_exhaustive || !explicit_paths.is_empty();
    let explicit_candidates = if restricted_mode {
        collect_explicit_candidate_files(ws, explicit_paths, config)
    } else {
        Vec::new()
    };

    if !restricted_mode {
        // Full mode: top-down module tree discovery from every `Target.src_path` in active packages.
        for (pkg_idx, pkg) in active_packages.iter().enumerate() {
            for (target_idx, target) in pkg.targets.iter().enumerate() {
                if !target.src_path.is_file() {
                    continue;
                }
                let root_info =
                    inspect_target_root(pkg_idx, target_idx, pkg, target, &mut parse_cache, stats);
                let mut queue: VecDeque<(PathBuf, Vec<String>)> = VecDeque::new();
                let mut visited_in_target: FxHashSet<(PathBuf, Vec<String>)> = FxHashSet::default();

                let root_can = target.src_path.clone();
                visited_in_target.insert((root_can.clone(), Vec::new()));
                queue.push_back((root_can.clone(), Vec::new()));

                while let Some((curr_path, edge_attrs)) = queue.pop_front() {
                    let is_root = curr_path == root_can;
                    let curr_disp = to_ws_rel_unix(&ws.workspace_root, &curr_path);
                    all_known_mod_files
                        .entry(curr_disp.clone())
                        .or_insert_with(|| (curr_path.clone(), target.edition));

                    if !config.is_path_excluded(&curr_path, Some(&pkg.pkg_dir)) {
                        let inherited = if is_root {
                            // On the crate root itself, `compute_node_effective_context` walks its own `#![...]`
                            // inner attributes directly; only target-level `required-features` come from `inherited`.
                            build_inherited_mod_context(target, &root_info.env_tier, &[], &[])
                        } else {
                            build_inherited_mod_context(
                                target,
                                &root_info.env_tier,
                                &root_info.root_inner_attrs,
                                &edge_attrs,
                            )
                        };
                        file_targets.entry(curr_path.clone()).or_default().push(
                            FileAttachmentInstance {
                                target_info: root_info.clone(),
                                inherited,
                            },
                        );
                    }

                    let Some(disc) = get_or_parse_discovery_file(
                        &curr_path,
                        target.edition,
                        is_root,
                        &mut parse_cache,
                        stats,
                    ) else {
                        continue;
                    };

                    for inc in &disc.included_paths {
                        included_files.insert(inc.clone());
                    }
                    for edge in &disc.mod_edges {
                        for cand in &edge.child_candidates {
                            if cand.is_file() {
                                let child_can =
                                    cand.canonicalize().unwrap_or_else(|_| cand.clone());
                                let child_disp = to_ws_rel_unix(&ws.workspace_root, &child_can);
                                push_parent_attachment(
                                    &mut parent_attachments,
                                    child_disp,
                                    ParentAttachment {
                                        parent_display_path: curr_disp.clone(),
                                        inline_module_chain: edge.inline_chain.clone(),
                                        child_mod_name: edge.mod_name.clone(),
                                    },
                                );
                                let mut next_attrs = edge_attrs.clone();
                                next_attrs.extend(edge.attr_compacts.iter().cloned());
                                if visited_in_target.insert((child_can.clone(), next_attrs.clone()))
                                {
                                    queue.push_back((child_can, next_attrs));
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
    } else {
        // Restricted mode (`--diff` or positional `<paths>`):
        // Attach candidate `.rs` files bottom-up in O(depth).
        let mut pkg_rs_index_cache: HashMap<usize, Vec<PathBuf>> = HashMap::new();

        for cand_file in &explicit_candidates {
            if cand_file.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            if is_vendored_or_ws_excluded_file(ws, active_packages, cand_file) {
                continue;
            }
            let Some((pkg_idx, pkg)) = find_owning_active_package(active_packages, cand_file)
            else {
                if !config.is_path_excluded(cand_file, None) {
                    record_outside_module_tree(&ws.workspace_root, cand_file, stats);
                }
                continue;
            };
            if config.is_path_excluded(cand_file, Some(&pkg.pkg_dir)) {
                continue;
            }

            let attached = attach_file_bottom_up(
                ws,
                pkg_idx,
                pkg,
                cand_file,
                &mut parse_cache,
                &mut pkg_rs_index_cache,
                &mut parent_attachments,
                &mut all_known_mod_files,
                &mut included_files,
                stats,
            );
            if included_files.contains(cand_file) {
                continue;
            }
            if attached.is_empty() {
                record_outside_module_tree(&ws.workspace_root, cand_file, stats);
            } else {
                file_targets.insert(cand_file.clone(), attached);
            }
        }
    }

    // Remove any `include!("...")` file from standalone `file_targets` (unless it is literally a target root)
    // and count it in `stats.included_via_include_files`.
    for inc_path in &included_files {
        let is_any_target_root = active_packages
            .iter()
            .any(|p| p.targets.iter().any(|t| &t.src_path == inc_path));
        if !is_any_target_root {
            file_targets.remove(inc_path);
            if !restricted_mode
                || explicit_paths
                    .iter()
                    .any(|ep| inc_path.starts_with(ep) || ep == inc_path)
            {
                stats.included_via_include_files += 1;
            }
        }
    }

    // Walk workspace / explicit paths to:
    // - classify orphan `.rs` files in full mode (`outside_module_tree`),
    // - collect `Cargo.toml` files (`manifest_files`),
    // - collect non-Rust text files (`text_files`), strictly excluding `.rs` and snapshot outputs!
    let mut manifest_files = Vec::new();
    let mut text_files = Vec::new();
    let mut seen_manifests = BTreeSet::new();

    if !restricted_mode {
        // Root `Cargo.toml` (may be a virtual workspace manifest).
        if ws.root_manifest_path.is_file()
            && scope_allows_root_manifest(ws, active_packages)
            && !config.is_path_excluded(&ws.root_manifest_path, None)
            && seen_manifests.insert(ws.root_manifest_path.clone())
        {
            manifest_files.push(make_manifest_task(ws, &ws.root_manifest_path));
        }
        for pkg in active_packages {
            if pkg.manifest_path.is_file()
                && !config.is_path_excluded(&pkg.manifest_path, Some(&pkg.pkg_dir))
                && seen_manifests.insert(pkg.manifest_path.clone())
            {
                manifest_files.push(make_manifest_task(ws, &pkg.manifest_path));
            }
        }

        let walk_roots: Vec<PathBuf> = if active_packages.len() == ws.packages.len() {
            let mut roots = vec![ws.workspace_root.clone()];
            for pkg in active_packages {
                if !pkg.pkg_dir.starts_with(&ws.workspace_root) && !roots.contains(&pkg.pkg_dir) {
                    roots.push(pkg.pkg_dir.clone());
                }
            }
            roots
        } else {
            active_packages.iter().map(|p| p.pkg_dir.clone()).collect()
        };
        let active_pkg_dirs: Vec<PathBuf> =
            active_packages.iter().map(|p| p.pkg_dir.clone()).collect();
        let active_nested_dirs: Vec<PathBuf> = active_packages
            .iter()
            .filter(|p| p.pkg_dir != ws.workspace_root)
            .map(|p| p.pkg_dir.clone())
            .collect();
        let all_pkg_dirs: Vec<PathBuf> = ws.packages.iter().map(|p| p.pkg_dir.clone()).collect();
        let mut visited_disk = FxHashSet::default();
        for wroot in walk_roots {
            let ws_root_c = ws.workspace_root.clone();
            let exclude_matcher_c = ws.exclude_matcher.clone();
            let config_c = config.clone();
            let active_pkg_dirs_c = active_pkg_dirs.clone();
            let active_nested_dirs_c = active_nested_dirs.clone();
            let all_pkg_dirs_c = all_pkg_dirs.clone();
            let walked = walk_non_ignored_files_with_dir_filter(&wroot, move |dir, name| {
                let has_active_inside = active_pkg_dirs_c.iter().any(|ap| ap.starts_with(dir));
                if name == "vendor" && !has_active_inside && is_cargo_vendor_dir(dir, &ws_root_c) {
                    return false;
                }
                let is_ws_excluded = dir.strip_prefix(&ws_root_c).ok().is_some_and(|rel| {
                    let rel_unix = rel.to_string_lossy().replace('\\', "/");
                    exclude_matcher_c.is_excluded_rel_unix(&rel_unix)
                });
                if is_ws_excluded {
                    let owned_or_contains_nested = active_nested_dirs_c
                        .iter()
                        .any(|np| dir.starts_with(np) || np.starts_with(dir));
                    if !owned_or_contains_nested {
                        return false;
                    }
                }
                if !has_active_inside {
                    let owning_dir = all_pkg_dirs_c
                        .iter()
                        .filter(|pd| dir.starts_with(pd.as_path()))
                        .max_by_key(|pd| pd.components().count())
                        .map(PathBuf::as_path);
                    if config_c.is_path_excluded(dir, owning_dir) {
                        return false;
                    }
                }
                true
            });
            for file_path in walked {
                if !visited_disk.insert(file_path.clone()) {
                    continue;
                }
                let owning = find_owning_any_package(&ws.packages, &file_path);
                // Respect `[workspace].exclude` globs (`examples/*`, `fuzz`), unless an active standalone
                // nested package (`pkg_dir != ws.workspace_root`) explicitly owns `file_path`.
                let owned_by_nested_active = owning.is_some_and(|op| {
                    op.pkg_dir != ws.workspace_root
                        && active_packages
                            .iter()
                            .any(|ap| ap.manifest_path == op.manifest_path)
                });
                if ws.is_excluded_path(&file_path) && !owned_by_nested_active {
                    continue;
                }
                let pkg_dir = owning.map(|p| p.pkg_dir.as_path());
                if config.is_path_excluded(&file_path, pkg_dir) {
                    continue;
                }
                // If `-p <pkg>` was passed, skip files belonging to non-active packages.
                if let Some(op) = owning
                    && !active_packages
                        .iter()
                        .any(|ap| ap.manifest_path == op.manifest_path)
                {
                    continue;
                }

                let ext = file_path.extension().and_then(|s| s.to_str());
                if ext == Some("rs") {
                    if !file_targets.contains_key(&file_path)
                        && !included_files.contains(&file_path)
                    {
                        record_outside_module_tree(&ws.workspace_root, &file_path, stats);
                    }
                    // NEVER pass `.rs` files to `text_rules`!
                    continue;
                }
                let fname = file_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if is_hard_excluded_from_text_rules(fname) {
                    continue;
                }
                text_files.push(make_text_task(ws, &file_path, owning));
            }
        }
    } else {
        for cand_file in &explicit_candidates {
            if is_vendored_or_ws_excluded_file(ws, active_packages, cand_file) {
                continue;
            }
            let owning = find_owning_any_package(&ws.packages, cand_file);
            let pkg_dir = owning.map(|p| p.pkg_dir.as_path());
            if config.is_path_excluded(cand_file, pkg_dir) {
                continue;
            }
            let fname = cand_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fname == "Cargo.toml" {
                if seen_manifests.insert(cand_file.clone()) {
                    manifest_files.push(make_manifest_task(ws, cand_file));
                }
                continue;
            }
            if cand_file.extension().and_then(|s| s.to_str()) == Some("rs") {
                continue;
            }
            if is_hard_excluded_from_text_rules(fname) {
                continue;
            }
            text_files.push(make_text_task(ws, cand_file, owning));
        }
    }

    let preloaded_buffers: HashMap<PathBuf, Arc<str>> = parse_cache
        .into_iter()
        .map(|(p, d)| (p, d.raw_text))
        .collect();

    // Intersect target constraints for every discovered Rust module file shared across targets.
    let mut rust_files = Vec::with_capacity(file_targets.len());
    for (disk_path, t_infos) in file_targets {
        if let Some(mut planned) =
            intersect_target_envs_for_file(ws, active_packages, disk_path, &t_infos)
        {
            planned.preloaded_text = preloaded_buffers.get(&planned.disk_path).cloned();
            rust_files.push(planned);
        }
    }

    ScanPlan {
        rust_files,
        manifest_files,
        text_files,
        all_known_mod_files,
        parent_attachments,
        preloaded_buffers,
    }
}

fn scope_allows_root_manifest(ws: &WorkspaceModel, active_packages: &[&PackageModel]) -> bool {
    active_packages.len() == ws.packages.len()
        || active_packages
            .iter()
            .any(|p| p.manifest_path == ws.root_manifest_path)
}

pub(super) fn make_manifest_task(ws: &WorkspaceModel, manifest_path: &Path) -> PlannedManifestFile {
    let is_workspace_root = manifest_path == ws.root_manifest_path;
    let rel_path = to_ws_rel_unix(&ws.workspace_root, manifest_path);
    if let Some(pkg) = ws
        .packages
        .iter()
        .find(|p| p.manifest_path == manifest_path)
    {
        let pkg_rel = to_ws_rel_unix(&pkg.pkg_dir, manifest_path);
        PlannedManifestFile {
            disk_path: manifest_path.to_path_buf(),
            rel_path,
            pkg_rel_path: pkg_rel,
            pkg_dir: pkg.pkg_dir.clone(),
            is_workspace_root,
            is_workspace_member: pkg.is_workspace_member,
            package_id: Some(pkg.id.clone()),
            package_name: pkg.name.clone(),
            effective_msrv: pkg.basis.version,
            msrv_reliable: pkg.basis.reliable,
            effective_edition: Some(pkg.edition),
        }
    } else {
        PlannedManifestFile {
            disk_path: manifest_path.to_path_buf(),
            rel_path,
            pkg_rel_path: "Cargo.toml".to_string(),
            pkg_dir: ws.workspace_root.clone(),
            is_workspace_root,
            is_workspace_member: is_workspace_root,
            package_id: None,
            package_name: "workspace".to_string(),
            effective_msrv: ws.manifest_ctx.min_workspace_msrv,
            msrv_reliable: ws.manifest_ctx.all_msrv_reliable,
            effective_edition: None,
        }
    }
}

pub(super) fn make_text_task(
    ws: &WorkspaceModel,
    file_path: &Path,
    owning_pkg: Option<&PackageModel>,
) -> PlannedTextFile {
    let rel_path = to_ws_rel_unix(&ws.workspace_root, file_path);
    if let Some(pkg) = owning_pkg {
        PlannedTextFile {
            disk_path: file_path.to_path_buf(),
            rel_path,
            pkg_rel_path: to_ws_rel_unix(&pkg.pkg_dir, file_path),
            pkg_dir: Some(pkg.pkg_dir.clone()),
            package_id: Some(pkg.id.clone()),
            package_name: pkg.name.clone(),
            manifest_path: pkg.manifest_path.clone(),
            effective_msrv: pkg.basis.version,
            msrv_reliable: pkg.basis.reliable,
            effective_edition: Some(pkg.edition),
        }
    } else {
        PlannedTextFile {
            disk_path: file_path.to_path_buf(),
            rel_path: rel_path.clone(),
            pkg_rel_path: rel_path,
            pkg_dir: None,
            package_id: None,
            package_name: ws
                .packages
                .first()
                .map_or_else(|| "workspace".to_string(), |p| p.name.clone()),
            manifest_path: ws.root_manifest_path.clone(),
            effective_msrv: ws.manifest_ctx.min_workspace_msrv,
            msrv_reliable: ws.manifest_ctx.all_msrv_reliable,
            effective_edition: ws.packages.iter().map(|p| p.edition).min(),
        }
    }
}

fn intersect_target_envs_for_file(
    ws: &WorkspaceModel,
    active_packages: &[&PackageModel],
    disk_path: PathBuf,
    t_infos: &[FileAttachmentInstance],
) -> Option<PlannedRustFile> {
    let first = t_infos.first()?;
    let pkg = active_packages[first.target_info.pkg_idx];

    // Prefer `Lib` / `ProcMacro` / `Bin` as the primary reporting target when shared with `Test`.
    let primary_inst = t_infos
        .iter()
        .min_by_key(|inst| {
            let ti = &inst.target_info;
            let tk = active_packages[ti.pkg_idx].targets[ti.target_idx].kind;
            match tk {
                TargetKind::Lib => 0,
                TargetKind::ProcMacro => 1,
                TargetKind::Bin => 2,
                TargetKind::CustomBuild => 3,
                TargetKind::Test => 4,
                TargetKind::Example => 5,
                TargetKind::Bench => 6,
            }
        })
        .unwrap_or(first);
    let primary_info = &primary_inst.target_info;
    let primary_target = &active_packages[primary_info.pkg_idx].targets[primary_info.target_idx];

    let mut min_edition = primary_target.edition;
    let mut min_msrv = pkg.basis.version;
    let mut all_reliable = pkg.basis.reliable;
    let mut env_tier = first.target_info.env_tier.clone();
    let mut has_cfg_test_extern_std = first.target_info.has_cfg_test_extern_std;
    let mut inherited = first.inherited.clone();
    let mut is_published_api_target = false;
    let mut has_links = false;
    let mut prefer_core_prefix = false;
    let mut is_crate_root = false;
    let mut unconditional_root_lints = Vec::new();
    let mut crate_root_keys: Vec<String> = Vec::new();

    // Intersect `dep_renames` (keep renames consistent across all including targets) and union `known_deps`.
    let mut dep_renames = pkg
        .dep_renames_for(
            active_packages[first.target_info.pkg_idx].targets[first.target_info.target_idx].kind,
        )
        .clone();
    let mut known_deps = BTreeSet::new();
    let mut crate_allowed_clippy_lints: Option<BTreeSet<String>> = None;

    for inst in t_infos {
        let ti = &inst.target_info;
        let p = active_packages[ti.pkg_idx];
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
        let root_disp = to_ws_rel_unix(&ws.workspace_root, &t.src_path);
        if !crate_root_keys.contains(&root_disp) {
            crate_root_keys.push(root_disp);
        }
        if t.src_path == disk_path {
            is_crate_root = true;
            unconditional_root_lints.extend(ti.unconditional_root_lints.iter().cloned());
        }

        let mut target_allowed: BTreeSet<String> = p
            .manifest_allowed_clippy_lints
            .iter()
            .map(|s| normalize_clippy_lint_name(s))
            .collect();
        for root_attr in &ti.unconditional_root_lints {
            apply_lint_attr_to_allowed_clippy(root_attr, &mut target_allowed);
        }
        for edge_allowed in &inst.inherited.allowed_clippy_lints {
            target_allowed.insert(edge_allowed.clone());
        }
        match &mut crate_allowed_clippy_lints {
            None => crate_allowed_clippy_lints = Some(target_allowed),
            Some(acc) => acc.retain(|lint| target_allowed.contains(lint)),
        }

        let t_renames = p.dep_renames_for(t.kind);
        dep_renames.retain(|alias, real| t_renames.get(alias) == Some(real));
        known_deps.extend(p.known_deps_for(t.kind).iter().cloned());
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
        dep_renames,
        known_deps: Some(known_deps),
        crate_allowed_clippy_lints: crate_allowed_clippy_lints.unwrap_or_default(),
        inherited,
        crate_root_keys,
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
        file_ctx,
        unconditional_root_lints,
        preloaded_text: None,
    })
}

fn inspect_target_root(
    pkg_idx: usize,
    target_idx: usize,
    pkg: &PackageModel,
    target: &TargetModel,
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> TargetEnvInfo {
    if let Some(disc) =
        get_or_parse_discovery_file(&target.src_path, target.edition, true, parse_cache, stats)
    {
        let (env_tier, has_cfg_test_extern_std) = disc
            .root_env_by_kind
            .get(&target.kind)
            .cloned()
            .unwrap_or((EnvTier::Std, true));
        TargetEnvInfo {
            pkg_idx,
            target_idx,
            env_tier,
            has_cfg_test_extern_std,
            prefer_core_prefix: pkg.prefer_core_prefix || disc.prefer_core_from_attrs,
            unconditional_root_lints: disc.unconditional_root_lints.clone(),
            root_inner_attrs: disc.root_inner_attrs.clone(),
        }
    } else {
        TargetEnvInfo {
            pkg_idx,
            target_idx,
            env_tier: EnvTier::Std,
            has_cfg_test_extern_std: true,
            prefer_core_prefix: pkg.prefer_core_prefix,
            unconditional_root_lints: Vec::new(),
            root_inner_attrs: Vec::new(),
        }
    }
}

/// Upward O(depth) attachment of a single `.rs` file `cand_file` to all matching `Target`s of `pkg`
/// without parsing unrelated sibling modules.
#[allow(clippy::too_many_arguments)]
fn attach_file_bottom_up(
    ws: &WorkspaceModel,
    pkg_idx: usize,
    pkg: &PackageModel,
    cand_file: &Path,
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    pkg_rs_index_cache: &mut HashMap<usize, Vec<PathBuf>>,
    parent_attachments: &mut HashMap<String, Vec<ParentAttachment>>,
    all_known_mod_files: &mut HashMap<String, (PathBuf, RustEdition)>,
    included_files: &mut BTreeSet<PathBuf>,
    stats: &mut WorkspaceScanStats,
) -> Vec<FileAttachmentInstance> {
    let mut matched_targets: Vec<FileAttachmentInstance> = Vec::new();
    let mut visited_upward: FxHashSet<(PathBuf, Vec<String>)> = FxHashSet::default();
    // Queue carries `(curr_path, suffix_edge_attrs_top_down_from_curr_to_cand)`.
    let mut queue: VecDeque<(PathBuf, Vec<String>)> = VecDeque::new();
    queue.push_back((cand_file.to_path_buf(), Vec::new()));
    visited_upward.insert((cand_file.to_path_buf(), Vec::new()));

    while let Some((curr, suffix_attrs)) = queue.pop_front() {
        let curr_disp = to_ws_rel_unix(&ws.workspace_root, &curr);
        all_known_mod_files
            .entry(curr_disp.clone())
            .or_insert_with(|| (curr.clone(), pkg.edition));

        // 1. Check if `curr` itself is one or more `Target.src_path` roots in `pkg`!
        let mut is_any_root = false;
        for (t_idx, t) in pkg.targets.iter().enumerate() {
            if t.src_path == curr {
                is_any_root = true;
                let root_info = inspect_target_root(pkg_idx, t_idx, pkg, t, parse_cache, stats);
                let inherited = if curr == cand_file {
                    build_inherited_mod_context(t, &root_info.env_tier, &[], &[])
                } else {
                    build_inherited_mod_context(
                        t,
                        &root_info.env_tier,
                        &root_info.root_inner_attrs,
                        &suffix_attrs,
                    )
                };
                matched_targets.push(FileAttachmentInstance {
                    target_info: root_info,
                    inherited,
                });
            }
        }
        if is_any_root && curr == cand_file {
            continue;
        }

        let mut attach_from_parent = |par_can: &Path| -> bool {
            let par_is_root = pkg.targets.iter().any(|t| t.src_path == par_can);
            let Some(disc) =
                get_or_parse_discovery_file(par_can, pkg.edition, par_is_root, parse_cache, stats)
            else {
                return false;
            };
            for inc in &disc.included_paths {
                included_files.insert(inc.clone());
            }
            if included_files.contains(&curr) {
                return true;
            }
            let mut attached = false;
            for matched_edge in disc_claiming_edges(disc, &curr) {
                attached = true;
                let par_disp = to_ws_rel_unix(&ws.workspace_root, par_can);
                push_parent_attachment(
                    parent_attachments,
                    curr_disp.clone(),
                    ParentAttachment {
                        parent_display_path: par_disp,
                        inline_module_chain: matched_edge.inline_chain.clone(),
                        child_mod_name: matched_edge.mod_name.clone(),
                    },
                );
                let mut combined = matched_edge.attr_compacts.clone();
                combined.extend(suffix_attrs.iter().cloned());
                if visited_upward.insert((par_can.to_path_buf(), combined.clone())) {
                    queue.push_back((par_can.to_path_buf(), combined));
                }
            }
            attached
        };

        // 2. Enumerate standard O(1) parent module file candidates along the directory chain.
        let mut std_parents = standard_parent_candidates(&curr, pkg);
        std_parents.retain(|p| p.is_file() && p != &curr);

        let mut attached_curr = false;
        for par_cand in &std_parents {
            let par_can = par_cand.canonicalize().unwrap_or_else(|_| par_cand.clone());
            attached_curr |= attach_from_parent(&par_can);
        }

        // 3. Fast byte-prefilter fallback for non-standard `#[path = "../other/foo.rs"]` or `include!("...")`:
        // only executed when `curr` is not a target root and standard parent candidates did not attach it.
        if !attached_curr && !is_any_root {
            let needle_fname = curr
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .as_bytes()
                .to_vec();
            if !needle_fname.is_empty() {
                let all_pkg_rs = pkg_rs_index_cache
                    .entry(pkg_idx)
                    .or_insert_with(|| walk_package_rs_files(&pkg.pkg_dir))
                    .clone();
                for other_rs in all_pkg_rs {
                    if other_rs == curr {
                        continue;
                    }
                    let Ok(raw_bytes) = fs::read(&other_rs) else {
                        continue;
                    };
                    if raw_bytes.len() > MAX_FILE_BYTES {
                        continue;
                    }
                    let has_path_or_inc = contains_subslice(&raw_bytes, b"path")
                        || contains_subslice(&raw_bytes, b"include");
                    if !has_path_or_inc || !contains_subslice(&raw_bytes, &needle_fname) {
                        continue;
                    }
                    let _ = attach_from_parent(&other_rs);
                }
            }
        }
    }

    // Merge duplicate `(pkg_idx, target_idx)` paths by intersecting their `InheritedModContext`.
    let mut merged: BTreeMap<(usize, usize), FileAttachmentInstance> = BTreeMap::new();
    for inst in matched_targets {
        let key = (inst.target_info.pkg_idx, inst.target_info.target_idx);
        merged
            .entry(key)
            .and_modify(|prev| prev.inherited = prev.inherited.intersect(&inst.inherited))
            .or_insert(inst);
    }
    merged.into_values().collect()
}

fn standard_parent_candidates(curr: &Path, pkg: &PackageModel) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(dir) = curr.parent() else {
        return out;
    };
    let fname = curr
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    let start_dir = if fname == "mod.rs" {
        let Some(parent_dir) = dir.parent() else {
            return out;
        };
        parent_dir
    } else {
        dir
    };

    // Walk `start_dir` and its ancestors inside `pkg.pkg_dir` for `<dir>/mod.rs`, `<dir>.rs`,
    // and any Cargo target root (`src/lib.rs`, `tests/*.rs`, etc.) that may declare `mod ...`.
    let mut cur = Some(start_dir);
    while let Some(a) = cur {
        if !a.starts_with(&pkg.pkg_dir) {
            break;
        }
        out.push(a.join("mod.rs"));
        if let Some(aname) = a.file_name().and_then(|s| s.to_str())
            && let Some(ap) = a.parent()
        {
            out.push(ap.join(format!("{aname}.rs")));
        }
        for t in &pkg.targets {
            if t.src_path.parent() == Some(a) {
                out.push(t.src_path.clone());
            }
        }
        cur = a.parent();
    }

    out
}

pub(super) fn to_ws_rel_unix(base: &Path, full: &Path) -> String {
    let rel = full.strip_prefix(base).unwrap_or(full);
    normalize_pkg_rel_path_unix(&rel.to_string_lossy())
}

fn find_owning_active_package<'a>(
    active_packages: &[&'a PackageModel],
    file: &Path,
) -> Option<(usize, &'a PackageModel)> {
    // Deepest matching `pkg_dir` wins (handles nested crates inside workspace root!).
    active_packages
        .iter()
        .enumerate()
        .filter(|(_, p)| file.starts_with(&p.pkg_dir))
        .max_by_key(|(_, p)| p.pkg_dir.components().count())
        .map(|(i, p)| (i, *p))
}

pub(super) fn find_owning_any_package<'a>(
    packages: &'a [PackageModel],
    file: &Path,
) -> Option<&'a PackageModel> {
    packages
        .iter()
        .filter(|p| file.starts_with(&p.pkg_dir))
        .max_by_key(|p| p.pkg_dir.components().count())
}

fn record_outside_module_tree(ws_root: &Path, file: &Path, stats: &mut WorkspaceScanStats) {
    stats.outside_module_tree_files += 1;
    let rel = to_ws_rel_unix(ws_root, file);
    let dir = rel
        .rsplit_once('/')
        .map_or_else(|| ".".to_string(), |(d, _)| d.to_string());
    *stats.outside_module_tree_dirs.entry(dir).or_insert(0) += 1;
}

fn collect_explicit_candidate_files(
    ws: &WorkspaceModel,
    explicit_paths: &[PathBuf],
    config: &EffectiveConfig,
) -> Vec<PathBuf> {
    let mut out = BTreeSet::new();
    for ep in explicit_paths {
        if ep.is_file() {
            out.insert(ep.clone());
        } else if ep.is_dir() {
            for f in walk_non_ignored_files(ep, &ws.workspace_root) {
                let owning = find_owning_any_package(&ws.packages, &f);
                if !config.is_path_excluded(&f, owning.map(|p| p.pkg_dir.as_path())) {
                    out.insert(f);
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Returns `true` when `path` lies inside a Cargo vendored-dependency directory (`vendor/`)
/// or a `[workspace].exclude` directory without belonging to any active workspace package inside it.
fn is_vendored_or_ws_excluded_file(
    ws: &WorkspaceModel,
    active_packages: &[&PackageModel],
    path: &Path,
) -> bool {
    let Ok(rel) = path.strip_prefix(&ws.workspace_root) else {
        return false;
    };
    let is_nested_active_pkg = |p: &Path| {
        active_packages
            .iter()
            .any(|ap| ap.pkg_dir != ws.workspace_root && p.starts_with(&ap.pkg_dir))
    };
    let rel_unix = rel.to_string_lossy().replace('\\', "/");
    if ws.exclude_matcher.is_excluded_rel_unix(&rel_unix) && !is_nested_active_pkg(path) {
        return true;
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(&ws.workspace_root) || dir == ws.workspace_root {
            break;
        }
        if dir.file_name().and_then(|n| n.to_str()) == Some("vendor")
            && !active_packages.iter().any(|ap| ap.pkg_dir.starts_with(dir))
            && is_cargo_vendor_dir(dir, &ws.workspace_root)
        {
            return true;
        }
        if let Ok(drel) = dir.strip_prefix(&ws.workspace_root) {
            let drel_unix = drel.to_string_lossy().replace('\\', "/");
            if ws.exclude_matcher.is_excluded_rel_unix(&drel_unix) && !is_nested_active_pkg(path) {
                return true;
            }
        }
        cur = dir.parent();
    }
    false
}

/// Returns `true` when a directory named `vendor` contains Cargo vendored dependency crates
/// (`<child>/Cargo.toml` or `<child>/.cargo-checksum.json`), never pruning crate code subtrees
/// (`src/`, `tests/`, `examples/`, `benches/`) relative to `root_bound`.
fn is_cargo_vendor_dir(dir: &Path, root_bound: &Path) -> bool {
    let rel = dir.strip_prefix(root_bound).unwrap_or(dir);
    let inside_crate_code_dir = rel.parent().is_some_and(|p| {
        p.components().any(|c| {
            c.as_os_str()
                .to_str()
                .is_some_and(|n| matches!(n, "src" | "tests" | "examples" | "benches"))
        })
    });
    if inside_crate_code_dir {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut subdirs_checked = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if p.join("Cargo.toml").is_file() || p.join(".cargo-checksum.json").is_file() {
                return true;
            }
            subdirs_checked += 1;
            if subdirs_checked >= 64 {
                break;
            }
        }
    }
    false
}

fn walk_non_ignored_files(root: &Path, root_bound: &Path) -> Vec<PathBuf> {
    let bound = root_bound
        .canonicalize()
        .unwrap_or_else(|_| root_bound.to_path_buf());
    walk_non_ignored_files_with_dir_filter(root, move |dir, name| {
        name != "vendor" || !is_cargo_vendor_dir(dir, &bound)
    })
}

fn walk_non_ignored_files_with_dir_filter<F>(root: &Path, allow_dir: F) -> Vec<PathBuf>
where
    F: Fn(&Path, &str) -> bool + Send + Sync + 'static,
{
    let root_canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let root_for_filter = root_canon.clone();
    let mut out = Vec::new();
    let mut builder = WalkBuilder::new(&root_canon);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false)
        .filter_entry(move |entry| {
            let p = entry.path();
            if p == root_for_filter {
                return true;
            }
            let name = entry.file_name().to_str().unwrap_or_default();
            if matches!(name, ".git" | ".jj" | "target" | "node_modules") {
                return false;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return allow_dir(p, name);
            }
            true
        });
    for entry in builder.build().flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            let is_sym = entry.path_is_symlink();
            let p = entry.into_path();
            // `root_canon` is already canonical and `follow_links(false)` is set, so
            // non-symlink files do not need a per-file `canonicalize()` syscall.
            out.push(if is_sym {
                p.canonicalize().unwrap_or(p)
            } else {
                p
            });
        }
    }
    out.sort();
    out
}

fn walk_package_rs_files(pkg_dir: &Path) -> Vec<PathBuf> {
    walk_non_ignored_files(pkg_dir, pkg_dir)
        .into_iter()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rs"))
        .collect()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
