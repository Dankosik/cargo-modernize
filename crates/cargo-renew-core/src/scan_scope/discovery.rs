//! `ScanScope` planner, top-down and upward O(depth) module-tree discovery,
//! shared-file target constraint intersection, and workspace filesystem helpers.

use super::{MAX_FILE_BYTES, WorkspaceScanStats};
use crate::config::EffectiveConfig;
use crate::context::{
    EnvTier, FileContext, InheritedModContext, TargetKind, apply_compact_attr_to_mod_ctx,
    apply_lint_attr_to_allowed_clippy, compact_attr_tokens, detect_crate_root_env_tier,
    normalize_clippy_lint_name,
};
use crate::fingerprint::normalize_pkg_rel_path_unix;
use crate::fragments::{FragmentStats, extract_fragments_from_tree};
use crate::inventory::RustMinorVersion;
use crate::scope_cache::ParentAttachment;
use crate::syntax_adapter::{
    NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, Utf8BomText, WalkEvent, parse_source_file,
    parse_string_token_value, strip_raw_ident,
};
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

#[derive(Debug, Clone)]
struct ModEdge {
    mod_name: String,
    child_candidates: Vec<PathBuf>,
    inline_chain: Vec<String>,
    attr_compacts: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedDiscoveryFile {
    raw_text: Arc<str>,
    parsed_as_crate_root: bool,
    mod_edges: Vec<ModEdge>,
    included_paths: Vec<PathBuf>,
    root_env_by_kind: HashMap<TargetKind, (EnvTier, bool)>,
    prefer_core_from_attrs: bool,
    pub(super) unconditional_root_lints: Vec<String>,
    root_inner_attrs: Vec<String>,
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
            let Some((pkg_idx, pkg)) = find_owning_active_package(active_packages, cand_file)
            else {
                record_outside_module_tree(&ws.workspace_root, cand_file, stats);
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
                if name == "vendor"
                    && !has_active_inside
                    && is_cargo_vendor_dir(dir, Some(&ws_root_c))
                {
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
                let rel_unix = to_ws_rel_unix(&ws.workspace_root, &file_path);
                if is_hard_excluded_from_text_rules(&rel_unix, fname) {
                    continue;
                }
                text_files.push(make_text_task(ws, &file_path, owning));
            }
        }
    } else {
        for cand_file in &explicit_candidates {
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
            let rel_unix = to_ws_rel_unix(&ws.workspace_root, cand_file);
            if is_hard_excluded_from_text_rules(&rel_unix, fname) {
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
        if let Some(dir_name) = dir.file_name().and_then(|s| s.to_str()) {
            out.push(parent_dir.with_file_name(format!("{dir_name}.rs")));
            out.push(parent_dir.join(format!("{dir_name}.rs")));
        }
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

fn disc_claiming_edges<'a>(disc: &'a ParsedDiscoveryFile, child: &Path) -> Vec<&'a ModEdge> {
    let mut out = Vec::new();
    for edge in &disc.mod_edges {
        let matches_child = edge.child_candidates.iter().any(|cand| {
            cand == child || (cand.is_file() && cand.canonicalize().ok().as_deref() == Some(child))
        });
        if matches_child {
            out.push(edge);
        }
    }
    out
}

pub(super) fn get_or_parse_discovery_file<'a>(
    path: &Path,
    edition: RustEdition,
    is_crate_root: bool,
    cache: &'a mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> Option<&'a ParsedDiscoveryFile> {
    let existing_raw = cache.get(path).and_then(|d| {
        if !is_crate_root || d.parsed_as_crate_root {
            None
        } else {
            Some(Arc::clone(&d.raw_text))
        }
    });
    if !cache.contains_key(path) || existing_raw.is_some() {
        let raw_arc: Arc<str> = if let Some(r) = existing_raw {
            r
        } else {
            let bytes = fs::read(path).ok()?;
            if bytes.len() > MAX_FILE_BYTES {
                return None;
            }
            let s = String::from_utf8(bytes).ok()?;
            Arc::from(s)
        };
        let (parsed, did_ast_parse) = parse_discovery_file(path, raw_arc, edition, is_crate_root);
        if did_ast_parse {
            stats.discovery_rs_files_parsed += 1;
        }
        cache.insert(path.to_path_buf(), parsed);
    }
    cache.get(path)
}

fn parse_discovery_file(
    file_path: &Path,
    raw_arc: Arc<str>,
    edition: RustEdition,
    is_crate_root: bool,
) -> (ParsedDiscoveryFile, bool) {
    let bom = Utf8BomText::new(&raw_arc);
    // Leaf `.rs` files without `mod` or `include` cannot declare child modules or `include!` edges.
    if !is_crate_root && !bom.body.contains("mod") && !bom.body.contains("include") {
        return (
            ParsedDiscoveryFile {
                raw_text: raw_arc,
                parsed_as_crate_root: false,
                mod_edges: Vec::new(),
                included_paths: Vec::new(),
                root_env_by_kind: HashMap::new(),
                prefer_core_from_attrs: false,
                unconditional_root_lints: Vec::new(),
                root_inner_attrs: Vec::new(),
            },
            false,
        );
    }
    let parsed = parse_source_file(bom.body, edition);

    let file_dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    let fname = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let base_mod_dir = if is_crate_root || fname == "mod.rs" {
        file_dir.to_path_buf()
    } else {
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        file_dir.join(stem)
    };

    // File-level inner `#![...]` attributes on non-root module files also apply to child modules declared inside them!
    let mut file_inner_attrs = Vec::new();
    for child in parsed.root.children() {
        if child.kind() == SyntaxKind::ATTR {
            let compact = compact_attr_tokens(&child);
            if compact.starts_with("#![") {
                file_inner_attrs.push(compact);
            }
        }
    }
    let initial_tree_attrs: &[String] = if is_crate_root {
        &[]
    } else {
        &file_inner_attrs
    };

    let mut mod_edges = Vec::new();
    let mut included_paths = Vec::new();
    let local_mod_macros = collect_local_mod_declaring_macros(&parsed.root);

    // Scan main AST + macro fragments (so `cfg_if! { if #[cfg(unix)] { mod unix; } }` and local `decl_mod!(leaf)` work!).
    collect_mod_and_include_from_tree(
        &parsed.root,
        file_dir,
        &base_mod_dir,
        &[],
        initial_tree_attrs,
        &local_mod_macros,
        &mut mod_edges,
        &mut included_paths,
    );

    let mut seen_spans = FxHashSet::default();
    let mut frag_stats = FragmentStats::default();
    let frags = extract_fragments_from_tree(
        &parsed.root,
        bom.body,
        0,
        edition,
        &mut seen_spans,
        &mut frag_stats,
    );
    for frag in &frags {
        // Compute enclosing inline `mod` chain & outer attributes for `frag.host_node` in `parsed.root`!
        let (inline_chain, frag_mod_dir, mut host_attrs) =
            enclosing_inline_mod_context(&frag.host_node, &base_mod_dir, initial_tree_attrs);
        if let crate::fragments::FragmentSourceKind::MacroArg { ref macro_name, .. } =
            frag.source_kind
        {
            let leaf = macro_name.rsplit("::").next().unwrap_or(macro_name);
            if matches!(leaf, "cfg_if" | "cfg_select") {
                host_attrs.push("#[cfg(cfg_if)]".to_string());
            }
        }
        collect_mod_and_include_from_tree(
            &frag.root,
            file_dir,
            &frag_mod_dir,
            &inline_chain,
            &host_attrs,
            &local_mod_macros,
            &mut mod_edges,
            &mut included_paths,
        );
    }

    let mut root_env_by_kind = HashMap::new();
    let mut prefer_core_from_attrs = false;
    let mut unconditional_root_lints = Vec::new();
    let mut root_inner_attrs = Vec::new();

    if is_crate_root {
        for tk in [
            TargetKind::Lib,
            TargetKind::ProcMacro,
            TargetKind::Bin,
            TargetKind::Test,
            TargetKind::Example,
            TargetKind::Bench,
            TargetKind::CustomBuild,
        ] {
            root_env_by_kind.insert(tk, detect_crate_root_env_tier(&parsed.root, tk));
        }
        for compact in file_inner_attrs {
            if (compact.contains("std_instead_of_core")
                || compact.contains("alloc_instead_of_core"))
                && (compact.starts_with("#![warn(")
                    || compact.starts_with("#![deny(")
                    || compact.starts_with("#![forbid("))
            {
                prefer_core_from_attrs = true;
            }
            // Unconditional crate-root lint attributes (`#![warn(...)]`, `#![deny(...)]`, `#![forbid(...)]`, `#![allow(...)]`, `#![expect(...)]`),
            // strictly excluding `#![cfg_attr(...)]`!
            if compact.starts_with("#![warn(")
                || compact.starts_with("#![deny(")
                || compact.starts_with("#![forbid(")
                || compact.starts_with("#![allow(")
                || compact.starts_with("#![expect(")
            {
                unconditional_root_lints.push(compact.clone());
            }
            root_inner_attrs.push(compact);
        }
    }

    (
        ParsedDiscoveryFile {
            raw_text: raw_arc,
            parsed_as_crate_root: is_crate_root,
            mod_edges,
            included_paths,
            root_env_by_kind,
            prefer_core_from_attrs,
            unconditional_root_lints,
            root_inner_attrs,
        },
        true,
    )
}

fn enclosing_inline_mod_context(
    host_node: &SyntaxNode,
    root_mod_dir: &Path,
    initial_attrs: &[String],
) -> (Vec<String>, PathBuf, Vec<String>) {
    let mut chain = Vec::new();
    let mut attrs = initial_attrs.to_vec();
    let mut anc_list: Vec<SyntaxNode> = host_node.ancestors().collect();
    anc_list.reverse();

    let mut curr_dir = root_mod_dir.to_path_buf();
    for anc in anc_list {
        if anc.kind() == SyntaxKind::SOURCE_FILE {
            continue;
        }
        for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
            attrs.push(compact_attr_tokens(&attr));
        }
        if anc.kind() == SyntaxKind::MODULE {
            let Some(name) = module_item_name(&anc) else {
                continue;
            };
            chain.push(name.clone());
            let explicit = extract_path_attrs_on_module(&anc);
            if let Some((_, first_rel)) = explicit.first() {
                curr_dir = curr_dir.join(first_rel);
            } else {
                curr_dir = curr_dir.join(&name);
            }
        }
    }
    (chain, curr_dir, attrs)
}

#[allow(clippy::too_many_arguments)]
fn collect_mod_and_include_from_tree(
    tree_root: &SyntaxNode,
    file_dir: &Path,
    base_mod_dir: &Path,
    initial_chain: &[String],
    initial_attrs: &[String],
    local_mod_macros: &FxHashSet<String>,
    mod_edges: &mut Vec<ModEdge>,
    included_paths: &mut Vec<PathBuf>,
) {
    let mut stack: Vec<(String, PathBuf, Vec<String>)> = Vec::new();
    let mut preorder = tree_root.preorder();

    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(node) => match node.kind() {
                SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF => {
                    preorder.skip_subtree();
                }
                SyntaxKind::MODULE => {
                    let Some(mod_name) = module_item_name(&node) else {
                        continue;
                    };
                    let curr_dir = stack
                        .last()
                        .map_or_else(|| base_mod_dir.to_path_buf(), |(_, d, _)| d.clone());
                    let mut acc_attrs: Vec<String> = stack
                        .last()
                        .map_or_else(|| initial_attrs.to_vec(), |(_, _, a)| a.clone());
                    for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                        acc_attrs.push(compact_attr_tokens(&attr));
                    }

                    let explicit_paths = extract_path_attrs_on_module(&node);
                    let has_inline_body =
                        node.children().any(|c| c.kind() == SyntaxKind::ITEM_LIST);

                    if has_inline_body {
                        if let Some(item_list) =
                            node.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                        {
                            for inner_attr in item_list
                                .children()
                                .filter(|c| c.kind() == SyntaxKind::ATTR)
                            {
                                let c = compact_attr_tokens(&inner_attr);
                                if c.starts_with("#![") {
                                    acc_attrs.push(c);
                                }
                            }
                        }
                        let next_dir = if let Some((_, first_rel)) = explicit_paths.first() {
                            curr_dir.join(first_rel)
                        } else {
                            curr_dir.join(&mod_name)
                        };
                        stack.push((mod_name, next_dir, acc_attrs));
                    } else {
                        let mut full_chain = initial_chain.to_vec();
                        full_chain.extend(stack.iter().map(|(n, _, _)| n.clone()));

                        if !explicit_paths.is_empty() {
                            // Emit a separate `ModEdge` per `#[path]` / `#[cfg_attr(pred, path)]` so paired
                            // platform `cfg_attr` attributes attach every target file with its `cfg` guard.
                            for (opt_cfg_pred, rel) in explicit_paths {
                                let mut cands = vec![curr_dir.join(&rel)];
                                if curr_dir != file_dir {
                                    cands.push(file_dir.join(&rel));
                                }
                                let mut edge_attrs = acc_attrs.clone();
                                if let Some(pred) = opt_cfg_pred
                                    && pred != "all()"
                                {
                                    edge_attrs.push(format!("#[cfg({pred})]"));
                                }
                                mod_edges.push(ModEdge {
                                    mod_name: mod_name.clone(),
                                    child_candidates: cands,
                                    inline_chain: full_chain.clone(),
                                    attr_compacts: edge_attrs,
                                });
                            }
                        } else {
                            mod_edges.push(ModEdge {
                                mod_name: mod_name.clone(),
                                child_candidates: default_mod_child_candidates(
                                    &curr_dir,
                                    file_dir,
                                    base_mod_dir,
                                    &mod_name,
                                ),
                                inline_chain: full_chain,
                                attr_compacts: acc_attrs,
                            });
                        }
                        preorder.skip_subtree();
                    }
                }
                SyntaxKind::MACRO_CALL => {
                    if let Some(inc_rel) = extract_literal_include_path(&node) {
                        let resolved = file_dir.join(inc_rel);
                        if resolved.is_file()
                            && let Ok(can) = resolved.canonicalize()
                        {
                            included_paths.push(can);
                        }
                    } else if !local_mod_macros.is_empty()
                        && let Some((callee, idents)) = extract_local_mod_macro_call(&node)
                        && local_mod_macros.contains(&callee)
                    {
                        let curr_dir = stack
                            .last()
                            .map_or_else(|| base_mod_dir.to_path_buf(), |(_, d, _)| d.clone());
                        let mut acc_attrs: Vec<String> = stack
                            .last()
                            .map_or_else(|| initial_attrs.to_vec(), |(_, _, a)| a.clone());
                        for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                            acc_attrs.push(compact_attr_tokens(&attr));
                        }
                        let mut full_chain = initial_chain.to_vec();
                        full_chain.extend(stack.iter().map(|(n, _, _)| n.clone()));
                        for mod_name in idents {
                            mod_edges.push(ModEdge {
                                mod_name: mod_name.clone(),
                                child_candidates: default_mod_child_candidates(
                                    &curr_dir,
                                    file_dir,
                                    base_mod_dir,
                                    &mod_name,
                                ),
                                inline_chain: full_chain.clone(),
                                attr_compacts: acc_attrs.clone(),
                            });
                        }
                    }
                }
                _ => {}
            },
            WalkEvent::Leave(node) => {
                if node.kind() == SyntaxKind::MODULE
                    && node.children().any(|c| c.kind() == SyntaxKind::ITEM_LIST)
                {
                    stack.pop();
                }
            }
        }
    }
}

fn default_mod_child_candidates(
    curr_dir: &Path,
    file_dir: &Path,
    base_mod_dir: &Path,
    mod_name: &str,
) -> Vec<PathBuf> {
    let mut out = vec![
        curr_dir.join(format!("{mod_name}.rs")),
        curr_dir.join(mod_name).join("mod.rs"),
    ];
    // If `foo.rs` was itself loaded via `#[path = "dir/foo.rs"]`, `rustc` resolves its submodules
    // relative to `file_dir` (`dir/`) rather than `file_dir.join("foo")`!
    if base_mod_dir != file_dir
        && let Ok(rel_sub) = curr_dir.strip_prefix(base_mod_dir)
    {
        let alt_dir = file_dir.join(rel_sub);
        out.push(alt_dir.join(format!("{mod_name}.rs")));
        out.push(alt_dir.join(mod_name).join("mod.rs"));
    }
    out
}

/// Finds same-file `macro_rules! foo { ... mod $m; ... }` helper macros (used across `tokio`, `clap`, etc.).
fn collect_local_mod_declaring_macros(root: &SyntaxNode) -> FxHashSet<String> {
    let mut out = FxHashSet::default();
    for node in root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::MACRO_RULES)
    {
        let Some(name) = node
            .children()
            .find(|c| c.kind() == SyntaxKind::NAME)
            .and_then(|n| n.first_token())
            .map(|t| strip_raw_ident(t.text()).to_string())
        else {
            continue;
        };
        let toks: Vec<_> = node
            .descendants_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .filter(|t| !t.kind().is_trivia())
            .collect();
        // Match `mod $ <ident> ;` inside the macro body.
        let declares_mod = toks.windows(4).any(|w| {
            w[0].kind() == SyntaxKind::MOD_KW
                && w[1].kind() == SyntaxKind::DOLLAR
                && w[2].kind() == SyntaxKind::IDENT
                && w[3].kind() == SyntaxKind::SEMICOLON
        });
        if declares_mod {
            out.insert(name);
        }
    }
    out
}

fn extract_local_mod_macro_call(macro_call: &SyntaxNode) -> Option<(String, Vec<String>)> {
    let path_node = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)?;
    let leaf = path_node
        .descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| t.kind() == SyntaxKind::IDENT)
        .last()?;
    let callee = strip_raw_ident(leaf.text()).to_string();
    let tt = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let mut idents = Vec::new();
    for elem in tt.children_with_tokens() {
        if let NodeOrToken::Token(tok) = elem
            && tok.kind() == SyntaxKind::IDENT
        {
            idents.push(strip_raw_ident(tok.text()).to_string());
        }
    }
    (!idents.is_empty()).then_some((callee, idents))
}

fn module_item_name(mod_node: &SyntaxNode) -> Option<String> {
    mod_node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)
        .and_then(|n| n.first_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
}

/// Extracts `(optional_cfg_attr_predicate, path_value)` from both `#[path = "..."]` AND `#[cfg_attr(pred, path = "...")]` on a `MODULE`!
fn extract_path_attrs_on_module(mod_node: &SyntaxNode) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    for attr in mod_node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
        let compact = compact_attr_tokens(&attr);
        let opt_cfg_pred = compact
            .strip_prefix("#[cfg_attr(")
            .and_then(|s| s.strip_suffix(")]"))
            .and_then(|inner| inner.split_once(','))
            .map(|(pred, _)| pred.trim().to_string());

        let toks: Vec<_> = attr
            .descendants_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .filter(|t| !t.kind().is_trivia())
            .collect();
        for win in toks.windows(3) {
            if win[0].kind() == SyntaxKind::IDENT
                && strip_raw_ident(win[0].text()) == "path"
                && win[1].kind() == SyntaxKind::EQ
                && let Some(val) = parse_string_token_value(&win[2])
            {
                out.push((opt_cfg_pred.clone(), val));
            }
        }
    }
    out
}

/// Extracts `"path/to/file.rs"` from a literal `include!("path/to/file.rs")` call, ignoring `include!(concat!(...))`.
fn extract_literal_include_path(macro_call: &SyntaxNode) -> Option<String> {
    let path_node = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)?;
    let leaf = path_node
        .descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| t.kind() == SyntaxKind::IDENT)
        .last()?;
    if strip_raw_ident(leaf.text()) != "include" {
        return None;
    }
    let tt = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let inner_toks: Vec<_> = tt
        .children_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| !t.kind().is_trivia())
        .collect();
    // Expect `[L_PAREN, STRING, R_PAREN]` (optionally with trailing comma `[L_PAREN, STRING, COMMA, R_PAREN]`).
    if inner_toks.len() == 3 || (inner_toks.len() == 4 && inner_toks[2].kind() == SyntaxKind::COMMA)
    {
        return parse_string_token_value(&inner_toks[1]);
    }
    None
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
            for f in walk_non_ignored_files(ep) {
                let owning = find_owning_any_package(&ws.packages, &f);
                if !config.is_path_excluded(&f, owning.map(|p| p.pkg_dir.as_path())) {
                    out.insert(f);
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Returns `true` when a directory named `vendor` is a Cargo vendored-dependency directory
/// (never a crate's own `src/vendor/`, `tests/vendor/`, `examples/vendor/`, or `benches/vendor/`).
fn is_cargo_vendor_dir(dir: &Path, ws_root: Option<&Path>) -> bool {
    let parent_is_crate_code_dir = dir.parent().is_some_and(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| matches!(n, "src" | "tests" | "examples" | "benches"))
    });
    if parent_is_crate_code_dir {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut saw_dir = false;
    let mut saw_rs_file = false;
    for entry in entries.flatten().take(16) {
        let p = entry.path();
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            saw_dir = true;
            if p.join("Cargo.toml").is_file() || p.join(".cargo-checksum.json").is_file() {
                return true;
            }
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            saw_rs_file = true;
        }
    }
    ws_root.is_some_and(|r| dir.parent() == Some(r)) && saw_dir && !saw_rs_file
}

fn walk_non_ignored_files(root: &Path) -> Vec<PathBuf> {
    walk_non_ignored_files_with_dir_filter(root, |dir, name| {
        name != "vendor" || !is_cargo_vendor_dir(dir, None)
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
    walk_non_ignored_files(pkg_dir)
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
