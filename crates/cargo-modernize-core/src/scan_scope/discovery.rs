//! `ScanScope` planner, top-down and upward O(depth) module-tree discovery,
//! shared-file target constraint intersection, and workspace filesystem helpers.

use super::mod_tree::{
    ParsedDiscoveryFile, disc_claiming_edges, get_or_parse_discovery_file,
    parse_discovery_file_from_disk,
};
use super::runner::{LazyWorkerPool, read_bounded_bytes};
use super::{MAX_FILE_BYTES, WorkspaceScanStats};
use crate::config::EffectiveConfig;
use crate::context::{
    EnvTier, FileContext, InheritedModContext, TargetKind, apply_compact_attr_to_mod_ctx,
    apply_lint_attr_to_allowed_clippy, compute_std_implying_features, normalize_clippy_lint_name,
};
use crate::fingerprint::normalize_pkg_rel_path_unix;
use crate::inventory::RustMinorVersion;
use crate::scope::ModuleScopeSummary;
use crate::scope_cache::ParentAttachment;
use crate::syntax_adapter::RustEdition;
use crate::text_rules::{CompiledTextRule, is_hard_excluded_from_text_rules};
use crate::workspace::{PackageModel, TargetModel, WorkspaceModel};
use ignore::WalkBuilder;
use rayon::prelude::*;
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
    root_disp: String,
    crate_root_keys: Arc<Vec<String>>,
    target_allowed_clippy_lints: Arc<BTreeSet<String>>,
    std_implying_features: Arc<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
struct FileAttachmentInstance {
    target_info_idx: usize,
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
    pub(super) known_generated: bool,
    pub(super) file_ctx: FileContext,
    pub(super) unconditional_root_lints: Vec<String>,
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

const MAX_MOD_DISCOVERY_DEPTH: usize = 64;
const MAX_MOD_ATTR_VARIANTS_PER_FILE: usize = 16;

fn push_unique_attrs(dst: &mut Vec<String>, extra: &[String]) {
    for attr in extra {
        if !dst.iter().any(|existing| existing == attr) {
            dst.push(attr.clone());
        }
    }
}

pub(super) struct ScanPlan {
    pub(super) rust_files: Vec<PlannedRustFile>,
    pub(super) manifest_files: Vec<PlannedManifestFile>,
    pub(super) text_files: Vec<PlannedTextFile>,
    pub(super) all_known_mod_files: HashMap<String, (PathBuf, RustEdition)>,
    pub(super) parent_attachments: HashMap<String, Vec<ParentAttachment>>,
    pub(super) precomputed_scopes: HashMap<PathBuf, Arc<ModuleScopeSummary>>,
    /// Canonical disk path -> all attached package manifest paths (including multi-crate `#[path]` consumers).
    pub(super) file_manifests: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    pub(super) warnings: Vec<String>,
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

fn prefetch_discovery_batch(
    ws: &WorkspaceModel,
    requests: &[(PathBuf, RustEdition, bool)],
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
    pool: Option<&mut LazyWorkerPool>,
) {
    // Deduplicate requests in deterministic order, skipping already-cached files unless upgrading to crate root.
    let mut seen: FxHashSet<&Path> = FxHashSet::default();
    let mut to_parse: Vec<(PathBuf, String, RustEdition, bool)> = Vec::new();
    for (path, edition, is_root) in requests {
        if !seen.insert(path.as_path()) {
            continue;
        }
        let need_parse = match parse_cache.get(path) {
            None => true,
            Some(d) => *is_root && !d.parsed_as_crate_root,
        };
        if !need_parse {
            continue;
        }
        let disp = to_ws_rel_unix(&ws.workspace_root, path);
        to_parse.push((path.clone(), disp, *edition, *is_root));
    }

    if to_parse.len() < 4 || pool.is_none() {
        for (path, disp, edition, is_root) in to_parse {
            let _ = get_or_parse_discovery_file(&path, &disp, edition, is_root, parse_cache, stats);
        }
        return;
    }

    let parsed_batch: Vec<(PathBuf, Option<(ParsedDiscoveryFile, bool)>)> =
        if let Some(Ok(pool)) = pool.map(|p| p.get_or_init(usize::MAX)) {
            pool.install(|| {
                to_parse
                    .into_par_iter()
                    .map(|(path, disp, edition, is_root)| {
                        let res = parse_discovery_file_from_disk(&path, &disp, edition, is_root);
                        (path, res)
                    })
                    .collect()
            })
        } else {
            to_parse
                .into_iter()
                .map(|(path, disp, edition, is_root)| {
                    let res = parse_discovery_file_from_disk(&path, &disp, edition, is_root);
                    (path, res)
                })
                .collect()
        };

    for (path, opt) in parsed_batch {
        if let Some((parsed, did_ast_parse)) = opt {
            if did_ast_parse {
                stats.discovery_rs_files_parsed += 1;
            }
            parse_cache.insert(path, parsed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan_workspace_files(
    ws: &WorkspaceModel,
    active_packages: &[&PackageModel],
    config: &EffectiveConfig,
    text_rules: &[CompiledTextRule],
    explicit_paths: &[PathBuf],
    paths_are_exhaustive: bool,
    stats: &mut WorkspaceScanStats,
    mut pool: Option<&mut LazyWorkerPool>,
) -> ScanPlan {
    let mut parse_cache: HashMap<PathBuf, ParsedDiscoveryFile> = HashMap::new();
    let mut parent_attachments: HashMap<String, Vec<ParentAttachment>> = HashMap::new();
    let mut all_known_mod_files: HashMap<String, (PathBuf, RustEdition)> = HashMap::new();
    let mut target_infos: Vec<TargetEnvInfo> = Vec::new();
    let mut target_info_map: HashMap<(usize, usize), usize> = HashMap::new();
    let mut file_targets: BTreeMap<PathBuf, Vec<FileAttachmentInstance>> = BTreeMap::new();
    let mut included_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut plan_warnings: Vec<String> = Vec::new();
    let mut warned_external_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let canon_ws_root = ws
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| ws.workspace_root.clone());

    let all_packages: Vec<&PackageModel> = ws.packages.iter().collect();
    let active_manifests: FxHashSet<&Path> = active_packages
        .iter()
        .map(|p| p.manifest_path.as_path())
        .collect();
    let active_pkg_indices: FxHashSet<usize> = all_packages
        .iter()
        .enumerate()
        .filter(|(_, p)| active_manifests.contains(p.manifest_path.as_path()))
        .map(|(i, _)| i)
        .collect();

    // Always register target crate roots in `all_known_mod_files` so `crate::...` resolution
    // works even in restricted (`--diff` / single-file) mode.
    for pkg in &all_packages {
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
        // Helper: run unified wave-parallel BFS over a subset of `all_packages`.
        // When `restrict_to_selected` is `Some(selected)`, traverse unselected sibling packages
        // solely to intersect constraints (`MSRV`, `edition`, `env_tier`, `file_manifests`) on
        // shared source files (e.g. `[lib] path = "../shared.rs"` or cross-crate `#[path]`)
        // without adding unrelated files or warnings.
        let run_package_wave =
            |pkg_indices: &[usize],
             restrict_to_selected: Option<&FxHashSet<PathBuf>>,
             target_infos: &mut Vec<TargetEnvInfo>,
             target_info_map: &mut HashMap<(usize, usize), usize>,
             parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
             parent_attachments: &mut HashMap<String, Vec<ParentAttachment>>,
             all_known_mod_files: &mut HashMap<String, (PathBuf, RustEdition)>,
             file_targets: &mut BTreeMap<PathBuf, Vec<FileAttachmentInstance>>,
             included_files: &mut BTreeSet<PathBuf>,
             plan_warnings: &mut Vec<String>,
             warned_external_paths: &mut BTreeSet<PathBuf>,
             stats: &mut WorkspaceScanStats,
             pool: &mut Option<&mut LazyWorkerPool>| {
                let root_reqs: Vec<(PathBuf, RustEdition, bool)> = pkg_indices
                    .iter()
                    .flat_map(|&idx| all_packages[idx].targets.iter())
                    .filter(|t| t.src_path.is_file())
                    .map(|t| (t.src_path.clone(), t.edition, true))
                    .collect();
                prefetch_discovery_batch(ws, &root_reqs, parse_cache, stats, pool.as_deref_mut());

                let mut wave: Vec<(usize, PathBuf, Vec<String>, Vec<PathBuf>)> = Vec::new();
                let mut visited: FxHashSet<(usize, PathBuf, Vec<String>)> = FxHashSet::default();
                let mut variant_counts: HashMap<(usize, PathBuf), usize> = HashMap::new();
                for &pkg_idx in pkg_indices {
                    let pkg = all_packages[pkg_idx];
                    for (target_idx, target) in pkg.targets.iter().enumerate() {
                        if !target.src_path.is_file() {
                            continue;
                        }
                        let root_can = target
                            .src_path
                            .canonicalize()
                            .unwrap_or_else(|_| target.src_path.clone());
                        if !root_can.starts_with(&canon_ws_root) {
                            if restrict_to_selected.is_none()
                                && warned_external_paths.insert(root_can.clone())
                            {
                                plan_warnings.push(format!(
                                "skipped target `{}` because canonical path `{}` escapes workspace root `{}`",
                                target.src_path.display(),
                                root_can.display(),
                                canon_ws_root.display()
                            ));
                            }
                            continue;
                        }
                        let ti_idx = get_or_inspect_target_root(
                            ws,
                            pkg_idx,
                            target_idx,
                            pkg,
                            target,
                            target_infos,
                            target_info_map,
                            parse_cache,
                            stats,
                        );
                        if visited.insert((ti_idx, root_can.clone(), Vec::new())) {
                            *variant_counts
                                .entry((ti_idx, root_can.clone()))
                                .or_insert(0) += 1;
                            wave.push((ti_idx, root_can.clone(), Vec::new(), vec![root_can]));
                        }
                    }
                }

                while !wave.is_empty() {
                    let wave_reqs: Vec<(PathBuf, RustEdition, bool)> = wave
                        .iter()
                        .filter_map(|&(ti_idx, ref p, _, _)| {
                            let ti = &target_infos[ti_idx];
                            let target = &all_packages[ti.pkg_idx].targets[ti.target_idx];
                            let is_root = p == &target.src_path;
                            match parse_cache.get(p) {
                                None => Some((p.clone(), target.edition, is_root)),
                                Some(d) if is_root && !d.parsed_as_crate_root => {
                                    Some((p.clone(), target.edition, true))
                                }
                                _ => None,
                            }
                        })
                        .collect();
                    if !wave_reqs.is_empty() {
                        prefetch_discovery_batch(
                            ws,
                            &wave_reqs,
                            parse_cache,
                            stats,
                            pool.as_deref_mut(),
                        );
                    }

                    let mut next_wave: Vec<(usize, PathBuf, Vec<String>, Vec<PathBuf>)> =
                        Vec::new();
                    for (ti_idx, curr_path, edge_attrs, ancestors) in wave {
                        let (pkg_idx, target_idx) = {
                            let ti = &target_infos[ti_idx];
                            (ti.pkg_idx, ti.target_idx)
                        };
                        let pkg = all_packages[pkg_idx];
                        let target = &pkg.targets[target_idx];
                        let is_root = curr_path == target.src_path;
                        let curr_disp = to_ws_rel_unix(&ws.workspace_root, &curr_path);
                        all_known_mod_files
                            .entry(curr_disp.clone())
                            .or_insert_with(|| (curr_path.clone(), target.edition));

                        let record_attachment = match restrict_to_selected {
                            None => !config.is_path_excluded(&curr_path, Some(&pkg.pkg_dir)),
                            Some(sel) => sel.contains(&curr_path),
                        };
                        if record_attachment {
                            let ti = &target_infos[ti_idx];
                            let inherited = if is_root {
                                // On the crate root itself, `compute_node_effective_context` walks its own `#![...]`
                                // inner attributes directly; only target-level `required-features` come from `inherited`.
                                build_inherited_mod_context(
                                    target,
                                    &ti.env_tier,
                                    &ti.std_implying_features,
                                    &[],
                                    &[],
                                )
                            } else {
                                build_inherited_mod_context(
                                    target,
                                    &ti.env_tier,
                                    &ti.std_implying_features,
                                    &ti.root_inner_attrs,
                                    &edge_attrs,
                                )
                            };
                            file_targets.entry(curr_path.clone()).or_default().push(
                                FileAttachmentInstance {
                                    target_info_idx: ti_idx,
                                    inherited,
                                },
                            );
                        }

                        let Some(disc) = get_or_parse_discovery_file(
                            &curr_path,
                            &curr_disp,
                            target.edition,
                            is_root,
                            parse_cache,
                            stats,
                        ) else {
                            continue;
                        };

                        if restrict_to_selected.is_none() {
                            for inc in &disc.included_paths {
                                included_files.insert(inc.clone());
                            }
                        }
                        for edge in &disc.mod_edges {
                            for cand in &edge.child_candidates {
                                if cand.is_file() {
                                    let child_can =
                                        cand.canonicalize().unwrap_or_else(|_| cand.clone());
                                    if !child_can.starts_with(&canon_ws_root) {
                                        if restrict_to_selected.is_none()
                                            && warned_external_paths.insert(child_can.clone())
                                        {
                                            plan_warnings.push(format!(
                                            "skipped module `{}` referenced from `{curr_disp}` because canonical path `{}` escapes workspace root `{}`",
                                            cand.display(),
                                            child_can.display(),
                                            canon_ws_root.display()
                                        ));
                                        }
                                        break;
                                    }
                                    if ancestors.contains(&child_can)
                                        || ancestors.len() >= MAX_MOD_DISCOVERY_DEPTH
                                    {
                                        break;
                                    }
                                    let child_disp = to_ws_rel_unix(&ws.workspace_root, &child_can);
                                    push_parent_attachment(
                                        parent_attachments,
                                        child_disp,
                                        ParentAttachment {
                                            parent_display_path: curr_disp.clone(),
                                            inline_module_chain: edge.inline_chain.clone(),
                                            child_mod_name: edge.mod_name.clone(),
                                        },
                                    );
                                    let mut next_attrs = edge_attrs.clone();
                                    push_unique_attrs(&mut next_attrs, &edge.attr_compacts);
                                    let vcount = variant_counts
                                        .entry((ti_idx, child_can.clone()))
                                        .or_insert(0);
                                    if *vcount < MAX_MOD_ATTR_VARIANTS_PER_FILE
                                        && visited.insert((
                                            ti_idx,
                                            child_can.clone(),
                                            next_attrs.clone(),
                                        ))
                                    {
                                        *vcount += 1;
                                        let mut next_ancestors = ancestors.clone();
                                        next_ancestors.push(child_can.clone());
                                        next_wave.push((
                                            ti_idx,
                                            child_can,
                                            next_attrs,
                                            next_ancestors,
                                        ));
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    wave = next_wave;
                }
            };

        let active_idx_list: Vec<usize> = (0..all_packages.len())
            .filter(|i| active_pkg_indices.contains(i))
            .collect();
        run_package_wave(
            &active_idx_list,
            None,
            &mut target_infos,
            &mut target_info_map,
            &mut parse_cache,
            &mut parent_attachments,
            &mut all_known_mod_files,
            &mut file_targets,
            &mut included_files,
            &mut plan_warnings,
            &mut warned_external_paths,
            stats,
            &mut pool,
        );

        // When `-p <pkg>` narrowed the scan, also intersect target constraints from any unselected
        // sibling workspace packages that share a source file (e.g. `[lib] path = "../shared.rs"`
        // or cross-crate `#[path = "..."]`) so `--fix` never breaks a lower-MSRV sibling crate.
        if active_idx_list.len() < all_packages.len() && !file_targets.is_empty() {
            let selected_files: FxHashSet<PathBuf> = file_targets.keys().cloned().collect();
            let sibling_idx_list: Vec<usize> = (0..all_packages.len())
                .filter(|i| !active_pkg_indices.contains(i))
                .collect();
            run_package_wave(
                &sibling_idx_list,
                Some(&selected_files),
                &mut target_infos,
                &mut target_info_map,
                &mut parse_cache,
                &mut parent_attachments,
                &mut all_known_mod_files,
                &mut file_targets,
                &mut included_files,
                &mut plan_warnings,
                &mut warned_external_paths,
                stats,
                &mut pool,
            );
        }
    } else {
        // Restricted mode (`--diff` or positional `<paths>`):
        // Attach candidate `.rs` files bottom-up in O(depth), also intersecting sibling workspace
        // packages that share the same source file.
        let mut pkg_rs_index_cache: HashMap<usize, Vec<PathBuf>> = HashMap::new();

        for cand_file in &explicit_candidates {
            if cand_file.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            if is_vendored_or_ws_excluded_file(ws, active_packages, cand_file) {
                continue;
            }
            let cand_in_any_pkg_dir = all_packages
                .iter()
                .any(|p| cand_file.starts_with(&p.pkg_dir));

            // Determine candidate packages: deepest owning package (by `pkg_dir`) plus any package
            // directly targeting `cand_file` (e.g. `[lib] path = "../shared.rs"`), or all packages
            // when `cand_file` sits outside every package directory (e.g. workspace-root `shared.rs`).
            let mut candidate_pkg_indices: Vec<usize> = Vec::new();
            if let Some((owner_idx, _)) = find_owning_active_package(&all_packages, cand_file) {
                candidate_pkg_indices.push(owner_idx);
            }
            for (idx, pkg) in all_packages.iter().enumerate() {
                if candidate_pkg_indices.contains(&idx) {
                    continue;
                }
                let direct_target = pkg.targets.iter().any(|t| {
                    t.src_path == *cand_file
                        || t.src_path
                            .canonicalize()
                            .ok()
                            .is_some_and(|tc| tc == *cand_file)
                });
                if direct_target || !cand_in_any_pkg_dir {
                    candidate_pkg_indices.push(idx);
                }
            }

            let has_any_active_candidate = candidate_pkg_indices
                .iter()
                .any(|idx| active_pkg_indices.contains(idx));
            if !has_any_active_candidate {
                if !config.is_path_excluded(cand_file, None) {
                    record_outside_module_tree(&ws.workspace_root, cand_file, stats);
                }
                continue;
            }
            let active_excluded = candidate_pkg_indices
                .iter()
                .filter(|idx| active_pkg_indices.contains(idx))
                .all(|&idx| config.is_path_excluded(cand_file, Some(&all_packages[idx].pkg_dir)));
            if active_excluded {
                continue;
            }

            let mut attached: Vec<FileAttachmentInstance> = Vec::new();
            for pkg_idx in candidate_pkg_indices {
                let pkg = all_packages[pkg_idx];
                let part = attach_file_bottom_up(
                    ws,
                    pkg_idx,
                    pkg,
                    cand_file,
                    &mut target_infos,
                    &mut target_info_map,
                    &mut parse_cache,
                    &mut pkg_rs_index_cache,
                    &mut parent_attachments,
                    &mut all_known_mod_files,
                    &mut included_files,
                    stats,
                );
                attached.extend(part);
            }
            if included_files.contains(cand_file) {
                continue;
            }
            let attached_to_active = attached.iter().any(|inst| {
                active_pkg_indices.contains(&target_infos[inst.target_info_idx].pkg_idx)
            });
            if attached.is_empty() || !attached_to_active {
                record_outside_module_tree(&ws.workspace_root, cand_file, stats);
            } else {
                file_targets.insert(cand_file.clone(), attached);
            }
        }
    }

    // Remove any `include!("...")` file from standalone `file_targets` (unless it is literally a target root)
    // and count it in `stats.included_via_include_files`.
    for inc_path in &included_files {
        let is_any_target_root = all_packages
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
        let multi_walk_roots = walk_roots.len() > 1;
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
                if multi_walk_roots && !visited_disk.insert(file_path.clone()) {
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
                if text_rules.is_empty() {
                    continue;
                }
                let fname = file_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if is_hard_excluded_from_text_rules(fname) {
                    continue;
                }
                let rel_path = to_ws_rel_unix(&ws.workspace_root, &file_path);
                if text_rules.iter().any(|r| r.matches_rel_path(&rel_path)) {
                    text_files.push(make_text_task_with_rel(ws, &file_path, rel_path, owning));
                }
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
            if text_rules.is_empty() || is_hard_excluded_from_text_rules(fname) {
                continue;
            }
            let rel_path = to_ws_rel_unix(&ws.workspace_root, cand_file);
            if text_rules.iter().any(|r| r.matches_rel_path(&rel_path)) {
                text_files.push(make_text_task_with_rel(ws, cand_file, rel_path, owning));
            }
        }
    }

    let mut generated_paths: FxHashSet<PathBuf> = FxHashSet::default();
    let mut precomputed_scopes: HashMap<PathBuf, Arc<ModuleScopeSummary>> = HashMap::new();
    for (p, d) in parse_cache {
        if d.is_generated {
            generated_paths.insert(p.clone());
        }
        if let Some(scope) = d.precomputed_scope {
            precomputed_scopes.insert(p, scope);
        }
    }

    // Intersect target constraints for every discovered Rust module file shared across targets.
    // Skip constructing `PlannedRustFile` + `FileContext` for files already confirmed `@generated` during discovery.
    let mut file_manifests: BTreeMap<PathBuf, BTreeSet<PathBuf>> = BTreeMap::new();
    let mut rust_files =
        Vec::with_capacity(file_targets.len().saturating_sub(generated_paths.len()));
    for (disk_path, t_infos) in file_targets {
        if !restricted_mode && generated_paths.contains(&disk_path) {
            stats.skipped_generated_files += 1;
            continue;
        }
        let canon_key = disk_path
            .canonicalize()
            .unwrap_or_else(|_| disk_path.clone());
        let manifests_entry = file_manifests.entry(canon_key).or_default();
        for inst in &t_infos {
            let pkg = all_packages[target_infos[inst.target_info_idx].pkg_idx];
            manifests_entry.insert(pkg.manifest_path.clone());
        }
        if let Some(mut planned) = intersect_target_envs_for_file(
            ws,
            &all_packages,
            &active_pkg_indices,
            &target_infos,
            disk_path,
            &t_infos,
        ) {
            planned.known_generated = generated_paths.contains(&planned.disk_path);
            rust_files.push(planned);
        }
    }
    for mf in &manifest_files {
        let canon_key = mf
            .disk_path
            .canonicalize()
            .unwrap_or_else(|_| mf.disk_path.clone());
        file_manifests
            .entry(canon_key)
            .or_default()
            .insert(mf.disk_path.clone());
    }
    for tf in &text_files {
        let canon_key = tf
            .disk_path
            .canonicalize()
            .unwrap_or_else(|_| tf.disk_path.clone());
        file_manifests
            .entry(canon_key)
            .or_default()
            .insert(tf.manifest_path.clone());
    }

    ScanPlan {
        rust_files,
        manifest_files,
        text_files,
        all_known_mod_files,
        parent_attachments,
        precomputed_scopes,
        file_manifests,
        warnings: plan_warnings,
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
    make_text_task_with_rel(ws, file_path, rel_path, owning_pkg)
}

fn make_text_task_with_rel(
    ws: &WorkspaceModel,
    file_path: &Path,
    rel_path: String,
    owning_pkg: Option<&PackageModel>,
) -> PlannedTextFile {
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
    all_packages: &[&PackageModel],
    active_pkg_indices: &FxHashSet<usize>,
    target_infos: &[TargetEnvInfo],
    disk_path: PathBuf,
    t_infos: &[FileAttachmentInstance],
) -> Option<PlannedRustFile> {
    if t_infos.is_empty() {
        return None;
    }

    // Fast path for the 99%+ common case: a file belonging to a single Cargo target.
    // Shares `Arc` dependency maps/sets, allowed Clippy lints, and crate root keys with zero cloning.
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

    // Multi-target shared file: sort deterministically with active-package targets first, then
    // `(pkg_idx, target_idx)` so `-p <pkg>` keeps its reporting attribution while intersecting
    // constraints across every attached workspace package.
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

    // Prefer an active package's `Lib` / `ProcMacro` / `Bin` as the primary reporting target.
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

    // Intersect `dep_renames` (keep renames consistent across all including targets) and union `known_deps`.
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

#[allow(clippy::too_many_arguments)]
fn get_or_inspect_target_root(
    ws: &WorkspaceModel,
    pkg_idx: usize,
    target_idx: usize,
    pkg: &PackageModel,
    target: &TargetModel,
    target_infos: &mut Vec<TargetEnvInfo>,
    target_info_map: &mut HashMap<(usize, usize), usize>,
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> usize {
    if let Some(&idx) = target_info_map.get(&(pkg_idx, target_idx)) {
        return idx;
    }
    let info = inspect_target_root(ws, pkg_idx, target_idx, pkg, target, parse_cache, stats);
    let idx = target_infos.len();
    target_infos.push(info);
    target_info_map.insert((pkg_idx, target_idx), idx);
    idx
}

fn inspect_target_root(
    ws: &WorkspaceModel,
    pkg_idx: usize,
    target_idx: usize,
    pkg: &PackageModel,
    target: &TargetModel,
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> TargetEnvInfo {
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

/// Upward O(depth) attachment of a single `.rs` file `cand_file` to all matching `Target`s of `pkg`
/// without parsing unrelated sibling modules.
#[allow(clippy::too_many_arguments)]
fn attach_file_bottom_up(
    ws: &WorkspaceModel,
    pkg_idx: usize,
    pkg: &PackageModel,
    cand_file: &Path,
    target_infos: &mut Vec<TargetEnvInfo>,
    target_info_map: &mut HashMap<(usize, usize), usize>,
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    pkg_rs_index_cache: &mut HashMap<usize, Vec<PathBuf>>,
    parent_attachments: &mut HashMap<String, Vec<ParentAttachment>>,
    all_known_mod_files: &mut HashMap<String, (PathBuf, RustEdition)>,
    included_files: &mut BTreeSet<PathBuf>,
    stats: &mut WorkspaceScanStats,
) -> Vec<FileAttachmentInstance> {
    let mut matched_targets: Vec<FileAttachmentInstance> = Vec::new();
    let mut visited_upward: FxHashSet<(PathBuf, Vec<String>)> = FxHashSet::default();
    let mut variant_counts: HashMap<PathBuf, usize> = HashMap::new();
    // Queue carries `(curr_path, suffix_edge_attrs_top_down_from_curr_to_cand, upward_chain)`.
    let mut queue: VecDeque<(PathBuf, Vec<String>, Vec<PathBuf>)> = VecDeque::new();
    queue.push_back((
        cand_file.to_path_buf(),
        Vec::new(),
        vec![cand_file.to_path_buf()],
    ));
    visited_upward.insert((cand_file.to_path_buf(), Vec::new()));
    *variant_counts.entry(cand_file.to_path_buf()).or_insert(0) += 1;

    while let Some((curr, suffix_attrs, upward_chain)) = queue.pop_front() {
        let curr_disp = to_ws_rel_unix(&ws.workspace_root, &curr);
        all_known_mod_files
            .entry(curr_disp.clone())
            .or_insert_with(|| (curr.clone(), pkg.edition));

        // 1. Check if `curr` itself is one or more `Target.src_path` roots in `pkg`!
        let mut is_any_root = false;
        for (t_idx, t) in pkg.targets.iter().enumerate() {
            let is_match =
                t.src_path == curr || t.src_path.canonicalize().ok().is_some_and(|tc| tc == curr);
            if is_match {
                is_any_root = true;
                let ti_idx = get_or_inspect_target_root(
                    ws,
                    pkg_idx,
                    t_idx,
                    pkg,
                    t,
                    target_infos,
                    target_info_map,
                    parse_cache,
                    stats,
                );
                let ti = &target_infos[ti_idx];
                let inherited = if curr == cand_file {
                    build_inherited_mod_context(
                        t,
                        &ti.env_tier,
                        &ti.std_implying_features,
                        &[],
                        &[],
                    )
                } else {
                    build_inherited_mod_context(
                        t,
                        &ti.env_tier,
                        &ti.std_implying_features,
                        &ti.root_inner_attrs,
                        &suffix_attrs,
                    )
                };
                matched_targets.push(FileAttachmentInstance {
                    target_info_idx: ti_idx,
                    inherited,
                });
            }
        }
        if is_any_root && curr == cand_file {
            continue;
        }

        let mut attach_from_parent = |par_can: &Path| -> bool {
            let par_is_root = pkg.targets.iter().any(|t| t.src_path == par_can);
            let par_disp = to_ws_rel_unix(&ws.workspace_root, par_can);
            let Some(disc) = get_or_parse_discovery_file(
                par_can,
                &par_disp,
                pkg.edition,
                par_is_root,
                parse_cache,
                stats,
            ) else {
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
                push_parent_attachment(
                    parent_attachments,
                    curr_disp.clone(),
                    ParentAttachment {
                        parent_display_path: par_disp.clone(),
                        inline_module_chain: matched_edge.inline_chain.clone(),
                        child_mod_name: matched_edge.mod_name.clone(),
                    },
                );
                if upward_chain.iter().any(|p| p == par_can)
                    || upward_chain.len() >= MAX_MOD_DISCOVERY_DEPTH
                {
                    continue;
                }
                let mut combined = Vec::new();
                push_unique_attrs(&mut combined, &matched_edge.attr_compacts);
                push_unique_attrs(&mut combined, &suffix_attrs);
                let vcount = variant_counts.entry(par_can.to_path_buf()).or_insert(0);
                if *vcount < MAX_MOD_ATTR_VARIANTS_PER_FILE
                    && visited_upward.insert((par_can.to_path_buf(), combined.clone()))
                {
                    *vcount += 1;
                    let mut next_chain = upward_chain.clone();
                    next_chain.push(par_can.to_path_buf());
                    queue.push_back((par_can.to_path_buf(), combined, next_chain));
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
                    let Ok(raw_bytes) = read_bounded_bytes(&other_rs, MAX_FILE_BYTES) else {
                        continue;
                    };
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
        let ti = &target_infos[inst.target_info_idx];
        let key = (ti.pkg_idx, ti.target_idx);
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
