//! `ScanScope` planner, top-down wave-parallel and upward O(depth) module-tree discovery.

use super::WorkspaceScanStats;
use super::fs_walk::{
    collect_explicit_candidate_files, find_owning_active_package, find_owning_any_package,
    is_unowned_cargo_vendor_dir, is_vendored_or_ws_excluded_file, record_outside_module_tree,
    to_ws_rel_unix, walk_non_ignored_files_with_dir_filter, walk_package_rs_files,
};
use super::mod_tree::{
    DiscoveryParseOutcome, ParsedDiscoveryFile, disc_claiming_edges, get_or_parse_discovery_file,
    get_or_parse_discovery_file_mut, parse_discovery_file_from_disk, record_discovery_panic,
};
use super::runner::LazyWorkerPool;
use super::target_env::{
    FileAttachmentInstance, TargetEnvInfo, TargetRootRef, build_attachment_instance,
    inspect_target_root, intersect_target_envs_for_file,
};
use crate::config::EffectiveConfig;
use crate::context::{FileContext, TargetKind};
use crate::fs_util::{MAX_FILE_BYTES, read_bounded_bytes};
use crate::inventory::RustMinorVersion;
use crate::path_util::{CanonicalRoot, ContainedPath, PathContainmentError};
use crate::scope::{ExternalAliasSummary, ModuleScopeSummary};
use crate::scope_cache::ParentAttachment;
use crate::syntax_adapter::RustEdition;
use crate::text_rules::{CompiledTextRule, is_hard_excluded_from_text_rules};
use crate::workspace::{PackageModel, WorkspaceModel, find_deepest_prefix};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
    pub(super) parent_attachments: FxHashMap<String, Vec<ParentAttachment>>,
    pub(super) precomputed_scopes: HashMap<PathBuf, Arc<ModuleScopeSummary>>,
    pub(super) file_alias_summaries: HashMap<PathBuf, ExternalAliasSummary>,
    pub(super) file_manifests: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    pub(super) warnings: Vec<String>,
}

fn push_parent_attachment(
    map: &mut FxHashMap<String, Vec<ParentAttachment>>,
    child_disp: String,
    att: ParentAttachment,
) {
    let list = map.entry(child_disp).or_default();
    if !list.contains(&att) {
        list.push(att);
    }
}

fn prefetch_discovery_batch(
    ws: &WorkspaceModel,
    canon_ws_root: &CanonicalRoot,
    requests: &[(ContainedPath, RustEdition, bool)],
    parse_cache: &mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
    pool: Option<&mut LazyWorkerPool>,
) {
    let mut seen: FxHashSet<&Path> = FxHashSet::default();
    let mut to_parse: Vec<(ContainedPath, String, RustEdition, bool)> = Vec::new();
    for (contained, edition, is_root) in requests {
        let path = contained.as_path();
        if !seen.insert(path) {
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
        to_parse.push((contained.clone(), disp, *edition, *is_root));
    }

    if to_parse.len() < 4 || pool.is_none() {
        for (contained, disp, edition, is_root) in to_parse {
            let _ = get_or_parse_discovery_file(
                contained.as_path(),
                &disp,
                edition,
                is_root,
                canon_ws_root,
                parse_cache,
                stats,
            );
        }
        return;
    }

    let batch_len = to_parse.len();
    let parsed_batch: Vec<(PathBuf, DiscoveryParseOutcome)> =
        if let Some(Ok(pool)) = pool.map(|p| p.get_or_init(batch_len)) {
            pool.install(|| {
                to_parse
                    .into_par_iter()
                    .map(|(contained, disp, edition, is_root)| {
                        let outcome = parse_discovery_file_from_disk(
                            contained.as_path(),
                            &disp,
                            edition,
                            is_root,
                            canon_ws_root,
                        );
                        (contained.into_path_buf(), outcome)
                    })
                    .collect()
            })
        } else {
            to_parse
                .into_iter()
                .map(|(contained, disp, edition, is_root)| {
                    let outcome = parse_discovery_file_from_disk(
                        contained.as_path(),
                        &disp,
                        edition,
                        is_root,
                        canon_ws_root,
                    );
                    (contained.into_path_buf(), outcome)
                })
                .collect()
        };

    for (path, outcome) in parsed_batch {
        match outcome {
            DiscoveryParseOutcome::Parsed {
                file,
                did_ast_parse,
            } => {
                if did_ast_parse {
                    stats.discovery_rs_files_parsed += 1;
                }
                parse_cache.insert(path, *file);
            }
            DiscoveryParseOutcome::Panicked {
                display_path,
                reason,
            } => {
                record_discovery_panic(stats, &display_path, &reason);
            }
            DiscoveryParseOutcome::Skipped => {}
        }
    }
}

fn maybe_push_text_task(
    ws: &WorkspaceModel,
    text_rules: &[CompiledTextRule],
    file_path: &Path,
    fname: &str,
    owning: Option<&PackageModel>,
    text_files: &mut Vec<PlannedTextFile>,
) {
    if text_rules.is_empty() || is_hard_excluded_from_text_rules(fname) {
        return;
    }
    let rel_path = to_ws_rel_unix(&ws.workspace_root, file_path);
    if text_rules.iter().any(|r| r.matches_rel_path(&rel_path)) {
        text_files.push(make_text_task_with_rel(ws, file_path, rel_path, owning));
    }
}

/// Path selection mode for workspace planning.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PathFilter<'a> {
    All,
    Only(&'a [PathBuf]),
}

pub(super) struct PlanScope<'a> {
    pub(super) active_packages: &'a [&'a PackageModel],
    pub(super) path_filter: PathFilter<'a>,
}

struct DiscoveryPlanner<'a> {
    ws: &'a WorkspaceModel,
    all_packages: Vec<&'a PackageModel>,
    active_manifests: FxHashSet<&'a Path>,
    active_pkg_indices: FxHashSet<usize>,
    config: &'a EffectiveConfig,
    canon_ws_root: CanonicalRoot,
    parse_cache: HashMap<PathBuf, ParsedDiscoveryFile>,
    parent_attachments: FxHashMap<String, Vec<ParentAttachment>>,
    all_known_mod_files: HashMap<String, (PathBuf, RustEdition)>,
    target_infos: Vec<TargetEnvInfo>,
    target_info_map: HashMap<(usize, usize), usize>,
    file_targets: BTreeMap<PathBuf, Vec<FileAttachmentInstance>>,
    included_files: BTreeSet<PathBuf>,
    plan_warnings: Vec<String>,
    warned_external_paths: BTreeSet<PathBuf>,
    pkg_rs_index_cache: HashMap<usize, Vec<PathBuf>>,
    stats: &'a mut WorkspaceScanStats,
    pool: Option<&'a mut LazyWorkerPool>,
}

impl<'a> DiscoveryPlanner<'a> {
    fn new(
        ws: &'a WorkspaceModel,
        canon_ws_root: CanonicalRoot,
        active_packages: &'a [&'a PackageModel],
        config: &'a EffectiveConfig,
        stats: &'a mut WorkspaceScanStats,
        pool: Option<&'a mut LazyWorkerPool>,
    ) -> Self {
        let all_packages: Vec<&'a PackageModel> = ws.packages.iter().collect();
        let active_manifests: FxHashSet<&'a Path> = active_packages
            .iter()
            .map(|p| p.manifest_path.as_path())
            .collect();
        let active_pkg_indices: FxHashSet<usize> = all_packages
            .iter()
            .enumerate()
            .filter(|(_, p)| active_manifests.contains(p.manifest_path.as_path()))
            .map(|(i, _)| i)
            .collect();

        let mut all_known_mod_files: HashMap<String, (PathBuf, RustEdition)> = HashMap::new();
        for pkg in &all_packages {
            for t in &pkg.targets {
                if let Ok(contained) = canon_ws_root.contain(&t.src_path)
                    && contained.as_path().is_file()
                {
                    let disp = to_ws_rel_unix(&ws.workspace_root, contained.as_path());
                    all_known_mod_files
                        .entry(disp)
                        .or_insert_with(|| (contained.into_path_buf(), t.edition));
                }
            }
        }

        Self {
            ws,
            all_packages,
            active_manifests,
            active_pkg_indices,
            config,
            canon_ws_root,
            parse_cache: HashMap::new(),
            parent_attachments: FxHashMap::default(),
            all_known_mod_files,
            target_infos: Vec::new(),
            target_info_map: HashMap::new(),
            file_targets: BTreeMap::new(),
            included_files: BTreeSet::new(),
            plan_warnings: Vec::new(),
            warned_external_paths: BTreeSet::new(),
            pkg_rs_index_cache: HashMap::new(),
            stats,
            pool,
        }
    }

    fn get_or_inspect_target_root(&mut self, pkg_idx: usize, target_idx: usize) -> usize {
        if let Some(&idx) = self.target_info_map.get(&(pkg_idx, target_idx)) {
            return idx;
        }
        let pkg = self.all_packages[pkg_idx];
        let target = &pkg.targets[target_idx];
        let info = inspect_target_root(
            self.ws,
            &self.canon_ws_root,
            TargetRootRef {
                pkg_idx,
                target_idx,
                pkg,
                target,
            },
            &mut self.parse_cache,
            self.stats,
        );
        let idx = self.target_infos.len();
        self.target_infos.push(info);
        self.target_info_map.insert((pkg_idx, target_idx), idx);
        idx
    }

    fn run_package_wave(
        &mut self,
        pkg_indices: &[usize],
        restrict_to_selected: Option<&FxHashSet<PathBuf>>,
    ) {
        let mut valid_targets: Vec<(usize, usize, ContainedPath)> = Vec::new();
        let mut root_reqs: Vec<(ContainedPath, RustEdition, bool)> = Vec::new();

        for &pkg_idx in pkg_indices {
            let targets_len = self.all_packages[pkg_idx].targets.len();
            for target_idx in 0..targets_len {
                let target = &self.all_packages[pkg_idx].targets[target_idx];
                match self.canon_ws_root.contain(&target.src_path) {
                    Ok(contained) => {
                        if !contained.as_path().is_file() {
                            continue;
                        }
                        root_reqs.push((contained.clone(), target.edition, true));
                        valid_targets.push((pkg_idx, target_idx, contained));
                    }
                    Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                        if restrict_to_selected.is_none()
                            && self.warned_external_paths.insert(resolved.clone())
                        {
                            self.plan_warnings.push(format!(
                                "skipped target `{}` because canonical path `{}` escapes workspace root `{}`",
                                target.src_path.display(),
                                resolved.display(),
                                self.canon_ws_root.as_path().display()
                            ));
                        }
                    }
                    Err(_) => {}
                }
            }
        }

        prefetch_discovery_batch(
            self.ws,
            &self.canon_ws_root,
            &root_reqs,
            &mut self.parse_cache,
            self.stats,
            self.pool.as_deref_mut(),
        );

        let mut wave: Vec<(usize, ContainedPath, Vec<String>, Vec<PathBuf>)> = Vec::new();
        let mut visited: FxHashSet<(usize, PathBuf, Vec<String>)> = FxHashSet::default();
        let mut variant_counts: HashMap<(usize, PathBuf), usize> = HashMap::new();
        for (pkg_idx, target_idx, contained_root) in valid_targets {
            let ti_idx = self.get_or_inspect_target_root(pkg_idx, target_idx);
            let root_path = contained_root.as_path().to_path_buf();
            if visited.insert((ti_idx, root_path.clone(), Vec::new())) {
                *variant_counts
                    .entry((ti_idx, root_path.clone()))
                    .or_insert(0) += 1;
                wave.push((ti_idx, contained_root, Vec::new(), vec![root_path]));
            }
        }

        while !wave.is_empty() {
            let wave_reqs: Vec<(ContainedPath, RustEdition, bool)> = wave
                .iter()
                .filter_map(|&(ti_idx, ref contained, _, _)| {
                    let ti = &self.target_infos[ti_idx];
                    let target = &self.all_packages[ti.pkg_idx].targets[ti.target_idx];
                    let p = contained.as_path();
                    let is_root = p == target.src_path.as_path();
                    match self.parse_cache.get(p) {
                        None => Some((contained.clone(), target.edition, is_root)),
                        Some(d) if is_root && !d.parsed_as_crate_root => {
                            Some((contained.clone(), target.edition, true))
                        }
                        _ => None,
                    }
                })
                .collect();
            if !wave_reqs.is_empty() {
                prefetch_discovery_batch(
                    self.ws,
                    &self.canon_ws_root,
                    &wave_reqs,
                    &mut self.parse_cache,
                    self.stats,
                    self.pool.as_deref_mut(),
                );
            }

            let mut next_wave: Vec<(usize, ContainedPath, Vec<String>, Vec<PathBuf>)> = Vec::new();
            for (ti_idx, curr_contained, edge_attrs, ancestors) in wave {
                let curr_path = curr_contained.into_path_buf();
                let (pkg_idx, target_idx) = {
                    let ti = &self.target_infos[ti_idx];
                    (ti.pkg_idx, ti.target_idx)
                };
                let pkg = self.all_packages[pkg_idx];
                let target = &pkg.targets[target_idx];
                let is_root = curr_path == target.src_path;
                let curr_disp = to_ws_rel_unix(&self.ws.workspace_root, &curr_path);
                self.all_known_mod_files
                    .entry(curr_disp.clone())
                    .or_insert_with(|| (curr_path.clone(), target.edition));

                let record_attachment = match restrict_to_selected {
                    None => !self.config.is_path_excluded(&curr_path, Some(&pkg.pkg_dir)),
                    Some(sel) => sel.contains(&curr_path),
                };
                if record_attachment {
                    let ti = &self.target_infos[ti_idx];
                    self.file_targets
                        .entry(curr_path.clone())
                        .or_default()
                        .push(build_attachment_instance(
                            target,
                            ti_idx,
                            ti,
                            is_root,
                            &edge_attrs,
                        ));
                }

                let Some(disc) = get_or_parse_discovery_file(
                    &curr_path,
                    &curr_disp,
                    target.edition,
                    is_root,
                    &self.canon_ws_root,
                    &mut self.parse_cache,
                    self.stats,
                ) else {
                    continue;
                };

                if restrict_to_selected.is_none() {
                    for inc in &disc.included_paths {
                        self.included_files.insert(inc.clone());
                    }
                }
                for edge in &disc.mod_edges {
                    for cand in &edge.child_candidates {
                        match self.canon_ws_root.contain(cand) {
                            Ok(child_contained) => {
                                if !child_contained.as_path().is_file() {
                                    continue;
                                }
                                let child_can = child_contained.as_path().to_path_buf();
                                if ancestors.contains(&child_can)
                                    || ancestors.len() >= MAX_MOD_DISCOVERY_DEPTH
                                {
                                    break;
                                }
                                let child_disp =
                                    to_ws_rel_unix(&self.ws.workspace_root, &child_can);
                                push_parent_attachment(
                                    &mut self.parent_attachments,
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
                                    next_ancestors.push(child_can);
                                    next_wave.push((
                                        ti_idx,
                                        child_contained,
                                        next_attrs,
                                        next_ancestors,
                                    ));
                                }
                                break;
                            }
                            Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                                if restrict_to_selected.is_none()
                                    && self.warned_external_paths.insert(resolved.clone())
                                {
                                    self.plan_warnings.push(format!(
                                        "skipped module `{}` referenced from `{curr_disp}` because canonical path `{}` escapes workspace root `{}`",
                                        cand.display(),
                                        resolved.display(),
                                        self.canon_ws_root.as_path().display()
                                    ));
                                }
                                break;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
            wave = next_wave;
        }
    }

    fn attach_file_bottom_up(
        &mut self,
        pkg_idx: usize,
        cand_file: &Path,
    ) -> Vec<FileAttachmentInstance> {
        let Ok(contained_cand) = self.canon_ws_root.contain(cand_file) else {
            return Vec::new();
        };
        let cand_can = contained_cand.into_path_buf();

        let pkg = self.all_packages[pkg_idx];
        let mut matched_targets: Vec<FileAttachmentInstance> = Vec::new();
        let mut visited_upward: FxHashSet<(PathBuf, Vec<String>)> = FxHashSet::default();
        let mut variant_counts: HashMap<PathBuf, usize> = HashMap::new();
        let mut queue: VecDeque<(PathBuf, Vec<String>, Vec<PathBuf>)> = VecDeque::new();
        queue.push_back((cand_can.clone(), Vec::new(), vec![cand_can.clone()]));
        visited_upward.insert((cand_can.clone(), Vec::new()));
        *variant_counts.entry(cand_can.clone()).or_insert(0) += 1;

        while let Some((curr, suffix_attrs, upward_chain)) = queue.pop_front() {
            let curr_disp = to_ws_rel_unix(&self.ws.workspace_root, &curr);
            self.all_known_mod_files
                .entry(curr_disp.clone())
                .or_insert_with(|| (curr.clone(), pkg.edition));

            let mut is_any_root = false;
            for (t_idx, t) in pkg.targets.iter().enumerate() {
                if t.src_path == curr {
                    is_any_root = true;
                    let ti_idx = self.get_or_inspect_target_root(pkg_idx, t_idx);
                    let ti = &self.target_infos[ti_idx];
                    matched_targets.push(build_attachment_instance(
                        t,
                        ti_idx,
                        ti,
                        curr == cand_can,
                        &suffix_attrs,
                    ));
                }
            }
            if is_any_root && curr == cand_can {
                continue;
            }

            let std_parents = standard_parent_candidates(&curr, pkg);
            let mut attached_curr = false;
            for par_cand in &std_parents {
                let Ok(contained_par) = self.canon_ws_root.contain(par_cand) else {
                    continue;
                };
                if contained_par.as_path() == curr.as_path() || !contained_par.as_path().is_file() {
                    continue;
                }
                attached_curr |= try_attach_parent_file(
                    &mut ParentAttachCtx {
                        ws: self.ws,
                        canon_ws_root: &self.canon_ws_root,
                        pkg,
                        curr: &curr,
                        curr_disp: &curr_disp,
                        suffix_attrs: &suffix_attrs,
                        upward_chain: &upward_chain,
                        parse_cache: &mut self.parse_cache,
                        included_files: &mut self.included_files,
                        parent_attachments: &mut self.parent_attachments,
                        stats: self.stats,
                        variant_counts: &mut variant_counts,
                        visited_upward: &mut visited_upward,
                        queue: &mut queue,
                    },
                    contained_par.as_path(),
                );
            }

            if !attached_curr && !is_any_root {
                let needle_fname = curr
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .as_bytes()
                    .to_vec();
                if !needle_fname.is_empty() {
                    let all_pkg_rs = self
                        .pkg_rs_index_cache
                        .entry(pkg_idx)
                        .or_insert_with(|| walk_package_rs_files(&pkg.pkg_dir, &self.canon_ws_root))
                        .clone();
                    for other_rs in all_pkg_rs {
                        if other_rs == curr {
                            continue;
                        }
                        let Ok(contained_other) = self.canon_ws_root.contain(&other_rs) else {
                            continue;
                        };
                        let Ok(raw_bytes) =
                            read_bounded_bytes(contained_other.as_path(), MAX_FILE_BYTES)
                        else {
                            continue;
                        };
                        let has_path_or_inc = contains_subslice(&raw_bytes, b"path")
                            || contains_subslice(&raw_bytes, b"include");
                        if !has_path_or_inc || !contains_subslice(&raw_bytes, &needle_fname) {
                            continue;
                        }
                        let _ = try_attach_parent_file(
                            &mut ParentAttachCtx {
                                ws: self.ws,
                                canon_ws_root: &self.canon_ws_root,
                                pkg,
                                curr: &curr,
                                curr_disp: &curr_disp,
                                suffix_attrs: &suffix_attrs,
                                upward_chain: &upward_chain,
                                parse_cache: &mut self.parse_cache,
                                included_files: &mut self.included_files,
                                parent_attachments: &mut self.parent_attachments,
                                stats: self.stats,
                                variant_counts: &mut variant_counts,
                                visited_upward: &mut visited_upward,
                                queue: &mut queue,
                            },
                            contained_other.as_path(),
                        );
                    }
                }
            }
        }

        let mut merged: BTreeMap<(usize, usize), FileAttachmentInstance> = BTreeMap::new();
        for inst in matched_targets {
            let ti = &self.target_infos[inst.target_info_idx];
            let key = (ti.pkg_idx, ti.target_idx);
            merged
                .entry(key)
                .and_modify(|prev| prev.inherited = prev.inherited.intersect(&inst.inherited))
                .or_insert(inst);
        }
        merged.into_values().collect()
    }
}

struct ParentAttachCtx<'a> {
    ws: &'a WorkspaceModel,
    canon_ws_root: &'a CanonicalRoot,
    pkg: &'a PackageModel,
    curr: &'a Path,
    curr_disp: &'a str,
    suffix_attrs: &'a [String],
    upward_chain: &'a [PathBuf],
    parse_cache: &'a mut HashMap<PathBuf, ParsedDiscoveryFile>,
    included_files: &'a mut BTreeSet<PathBuf>,
    parent_attachments: &'a mut FxHashMap<String, Vec<ParentAttachment>>,
    stats: &'a mut WorkspaceScanStats,
    variant_counts: &'a mut HashMap<PathBuf, usize>,
    visited_upward: &'a mut FxHashSet<(PathBuf, Vec<String>)>,
    queue: &'a mut VecDeque<(PathBuf, Vec<String>, Vec<PathBuf>)>,
}

fn try_attach_parent_file(ctx: &mut ParentAttachCtx<'_>, par_can: &Path) -> bool {
    let par_is_root = ctx.pkg.targets.iter().any(|t| t.src_path == par_can);
    let par_disp = to_ws_rel_unix(&ctx.ws.workspace_root, par_can);
    let Some(disc) = get_or_parse_discovery_file_mut(
        par_can,
        &par_disp,
        ctx.pkg.edition,
        par_is_root,
        ctx.canon_ws_root,
        ctx.parse_cache,
        ctx.stats,
    ) else {
        return false;
    };
    for inc in &disc.included_paths {
        ctx.included_files.insert(inc.clone());
    }
    if ctx.included_files.contains(ctx.curr) {
        return true;
    }
    let mut attached = false;
    for matched_edge in disc_claiming_edges(disc, ctx.curr, ctx.canon_ws_root) {
        attached = true;
        push_parent_attachment(
            ctx.parent_attachments,
            ctx.curr_disp.to_string(),
            ParentAttachment {
                parent_display_path: par_disp.clone(),
                inline_module_chain: matched_edge.inline_chain.clone(),
                child_mod_name: matched_edge.mod_name.clone(),
            },
        );
        if ctx.upward_chain.iter().any(|p| p == par_can)
            || ctx.upward_chain.len() >= MAX_MOD_DISCOVERY_DEPTH
        {
            continue;
        }
        let mut combined = Vec::new();
        push_unique_attrs(&mut combined, &matched_edge.attr_compacts);
        push_unique_attrs(&mut combined, ctx.suffix_attrs);
        let vcount = ctx.variant_counts.entry(par_can.to_path_buf()).or_insert(0);
        if *vcount < MAX_MOD_ATTR_VARIANTS_PER_FILE
            && ctx
                .visited_upward
                .insert((par_can.to_path_buf(), combined.clone()))
        {
            *vcount += 1;
            let mut next_chain = ctx.upward_chain.to_vec();
            next_chain.push(par_can.to_path_buf());
            ctx.queue
                .push_back((par_can.to_path_buf(), combined, next_chain));
        }
    }
    attached
}

pub(super) fn plan_workspace_files(
    ws: &WorkspaceModel,
    canon_ws_root: &CanonicalRoot,
    scope: PlanScope<'_>,
    config: &EffectiveConfig,
    text_rules: &[CompiledTextRule],
    stats: &mut WorkspaceScanStats,
    pool: Option<&mut LazyWorkerPool>,
) -> ScanPlan {
    let PlanScope {
        active_packages,
        path_filter,
    } = scope;
    let mut planner = DiscoveryPlanner::new(
        ws,
        canon_ws_root.clone(),
        active_packages,
        config,
        stats,
        pool,
    );

    let (restricted_mode, explicit_paths): (bool, &[PathBuf]) = match path_filter {
        PathFilter::All => (false, &[]),
        PathFilter::Only(paths) => (true, paths),
    };
    let explicit_candidates = if restricted_mode {
        collect_explicit_candidate_files(ws, canon_ws_root, explicit_paths, config)
    } else {
        Vec::new()
    };

    if !restricted_mode {
        let active_idx_list: Vec<usize> = (0..planner.all_packages.len())
            .filter(|i| planner.active_pkg_indices.contains(i))
            .collect();
        planner.run_package_wave(&active_idx_list, None);

        if active_idx_list.len() < planner.all_packages.len() && !planner.file_targets.is_empty() {
            let selected_files: FxHashSet<PathBuf> = planner.file_targets.keys().cloned().collect();
            let sibling_idx_list: Vec<usize> = (0..planner.all_packages.len())
                .filter(|i| !planner.active_pkg_indices.contains(i))
                .collect();
            planner.run_package_wave(&sibling_idx_list, Some(&selected_files));
        }
    } else {
        for cand_file in &explicit_candidates {
            if cand_file.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            if is_vendored_or_ws_excluded_file(ws, active_packages, cand_file) {
                continue;
            }
            let cand_in_any_pkg_dir = planner
                .all_packages
                .iter()
                .any(|p| cand_file.starts_with(&p.pkg_dir));

            let mut candidate_pkg_indices: Vec<usize> = Vec::new();
            if let Some((owner_idx, _)) =
                find_owning_active_package(&planner.all_packages, cand_file)
            {
                candidate_pkg_indices.push(owner_idx);
            }
            for (idx, pkg) in planner.all_packages.iter().enumerate() {
                if candidate_pkg_indices.contains(&idx) {
                    continue;
                }
                let direct_target = pkg.targets.iter().any(|t| t.src_path == *cand_file);
                if direct_target || !cand_in_any_pkg_dir {
                    candidate_pkg_indices.push(idx);
                }
            }

            let has_any_active_candidate = candidate_pkg_indices
                .iter()
                .any(|idx| planner.active_pkg_indices.contains(idx));
            if !has_any_active_candidate {
                if !config.is_path_excluded(cand_file, None) {
                    record_outside_module_tree(&ws.workspace_root, cand_file, planner.stats);
                }
                continue;
            }
            let active_excluded = candidate_pkg_indices
                .iter()
                .filter(|idx| planner.active_pkg_indices.contains(idx))
                .all(|&idx| {
                    config.is_path_excluded(cand_file, Some(&planner.all_packages[idx].pkg_dir))
                });
            if active_excluded {
                continue;
            }

            let mut attached: Vec<FileAttachmentInstance> = Vec::new();
            for pkg_idx in candidate_pkg_indices {
                attached.extend(planner.attach_file_bottom_up(pkg_idx, cand_file));
            }
            if planner.included_files.contains(cand_file) {
                continue;
            }
            let attached_to_active = attached.iter().any(|inst| {
                planner
                    .active_pkg_indices
                    .contains(&planner.target_infos[inst.target_info_idx].pkg_idx)
            });
            if attached.is_empty() || !attached_to_active {
                record_outside_module_tree(&ws.workspace_root, cand_file, planner.stats);
            } else {
                planner.file_targets.insert(cand_file.clone(), attached);
            }
        }
    }

    for inc_path in &planner.included_files {
        let is_any_target_root = planner
            .all_packages
            .iter()
            .any(|p| p.targets.iter().any(|t| &t.src_path == inc_path));
        if !is_any_target_root {
            planner.file_targets.remove(inc_path);
            if !restricted_mode
                || explicit_paths
                    .iter()
                    .any(|ep| inc_path.starts_with(ep) || ep == inc_path)
            {
                planner.stats.included_via_include_files += 1;
            }
        }
    }

    let mut manifest_files = Vec::new();
    let mut text_files = Vec::new();
    let mut seen_manifests = BTreeSet::new();

    if !restricted_mode {
        if let Ok(contained_root) = canon_ws_root.contain(&ws.root_manifest_path)
            && contained_root.as_path().is_file()
            && scope_allows_root_manifest(ws, active_packages)
            && !config.is_path_excluded(contained_root.as_path(), None)
            && seen_manifests.insert(contained_root.as_path().to_path_buf())
        {
            manifest_files.push(make_manifest_task(ws, contained_root.as_path()));
        }
        for pkg in active_packages {
            if let Ok(contained_mf) = canon_ws_root.contain(&pkg.manifest_path)
                && contained_mf.as_path().is_file()
                && !config.is_path_excluded(contained_mf.as_path(), Some(&pkg.pkg_dir))
                && seen_manifests.insert(contained_mf.as_path().to_path_buf())
            {
                manifest_files.push(make_manifest_task(ws, contained_mf.as_path()));
            }
        }

        let walk_roots: Vec<PathBuf> = if active_packages.len() == ws.packages.len() {
            vec![canon_ws_root.as_path().to_path_buf()]
        } else {
            active_packages
                .iter()
                .filter_map(|p| canon_ws_root.contain(&p.pkg_dir).ok())
                .map(|c| c.into_path_buf())
                .collect()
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
            let walked =
                walk_non_ignored_files_with_dir_filter(&wroot, canon_ws_root, move |dir, name| {
                    let has_active_inside = active_pkg_dirs_c.iter().any(|ap| ap.starts_with(dir));
                    if is_unowned_cargo_vendor_dir(dir, name, &ws_root_c, has_active_inside) {
                        return false;
                    }
                    if exclude_matcher_c.is_excluded_under(&ws_root_c, dir) {
                        let owned_or_contains_nested = active_nested_dirs_c
                            .iter()
                            .any(|np| dir.starts_with(np) || np.starts_with(dir));
                        if !owned_or_contains_nested {
                            return false;
                        }
                    }
                    if !has_active_inside {
                        let owning_dir =
                            find_deepest_prefix(&all_pkg_dirs_c, dir, PathBuf::as_path)
                                .map(|(_, pd)| pd.as_path());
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
                let is_active_owning = owning.is_some_and(|op| {
                    planner
                        .active_manifests
                        .contains(op.manifest_path.as_path())
                });
                let owned_by_nested_active =
                    is_active_owning && owning.is_some_and(|op| op.pkg_dir != ws.workspace_root);
                if ws.is_excluded_path(&file_path) && !owned_by_nested_active {
                    continue;
                }
                if config.is_path_excluded(&file_path, owning.map(|p| p.pkg_dir.as_path())) {
                    continue;
                }
                if owning.is_some() && !is_active_owning {
                    continue;
                }

                let ext = file_path.extension().and_then(|s| s.to_str());
                if ext == Some("rs") {
                    if !planner.file_targets.contains_key(&file_path)
                        && !planner.included_files.contains(&file_path)
                    {
                        record_outside_module_tree(&ws.workspace_root, &file_path, planner.stats);
                    }
                    continue;
                }
                let fname = file_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                maybe_push_text_task(ws, text_rules, &file_path, fname, owning, &mut text_files);
            }
        }
    } else {
        for cand_file in &explicit_candidates {
            if is_vendored_or_ws_excluded_file(ws, active_packages, cand_file) {
                continue;
            }
            let owning = find_owning_any_package(&ws.packages, cand_file);
            if config.is_path_excluded(cand_file, owning.map(|p| p.pkg_dir.as_path())) {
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
            maybe_push_text_task(ws, text_rules, cand_file, fname, owning, &mut text_files);
        }
    }

    let mut generated_paths: FxHashSet<PathBuf> = FxHashSet::default();
    let mut precomputed_scopes: HashMap<PathBuf, Arc<ModuleScopeSummary>> = HashMap::new();
    let mut file_alias_summaries: HashMap<PathBuf, ExternalAliasSummary> = HashMap::new();
    for (p, d) in planner.parse_cache {
        if d.is_generated {
            generated_paths.insert(p.clone());
        }
        file_alias_summaries.insert(p.clone(), d.alias_summary);
        if let Some(scope) = d.precomputed_scope {
            precomputed_scopes.insert(p, scope);
        }
    }

    let mut file_manifests: BTreeMap<PathBuf, BTreeSet<PathBuf>> = BTreeMap::new();
    let mut rust_files = Vec::with_capacity(
        planner
            .file_targets
            .len()
            .saturating_sub(generated_paths.len()),
    );
    for (disk_path, t_infos) in planner.file_targets {
        if !restricted_mode && generated_paths.contains(&disk_path) {
            planner.stats.skipped_generated_files += 1;
            continue;
        }
        let manifests_entry = file_manifests.entry(disk_path.clone()).or_default();
        for inst in &t_infos {
            let pkg = planner.all_packages[planner.target_infos[inst.target_info_idx].pkg_idx];
            manifests_entry.insert(pkg.manifest_path.clone());
        }
        if let Some(mut planned) = intersect_target_envs_for_file(
            ws,
            &planner.all_packages,
            &planner.active_pkg_indices,
            &planner.target_infos,
            disk_path,
            &t_infos,
        ) {
            planned.known_generated = generated_paths.contains(&planned.disk_path);
            rust_files.push(planned);
        }
    }
    for mf in &manifest_files {
        if let Ok(contained) = canon_ws_root.contain(&mf.disk_path) {
            file_manifests
                .entry(contained.into_path_buf())
                .or_default()
                .insert(mf.disk_path.clone());
        }
    }
    for tf in &text_files {
        file_manifests
            .entry(tf.disk_path.clone())
            .or_default()
            .insert(tf.manifest_path.clone());
    }

    ScanPlan {
        rust_files,
        manifest_files,
        text_files,
        all_known_mod_files: planner.all_known_mod_files,
        parent_attachments: planner.parent_attachments,
        precomputed_scopes,
        file_alias_summaries,
        file_manifests,
        warnings: planner.plan_warnings,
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{DiscoveryOptions, TargetModel};
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn discovery_rejects_escaping_target_before_prefetch_and_parsing() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside_dir = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let secret = outside_dir.join("secret.rs");
        fs::write(&secret, "pub mod should_never_be_parsed;\n").expect("write secret");
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"escape-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(ws_dir.join("src/lib.rs"), "pub fn safe() {}\n").expect("write lib.rs");
        let escape_link = ws_dir.join("src/escaped_bin.rs");
        symlink(&secret, &escape_link).expect("symlink escape");

        let mut ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir.clone()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover ws");
        ws.packages[0].targets.push(TargetModel {
            name: "escaped_bin".to_string(),
            kind: TargetKind::Bin,
            src_path: escape_link,
            edition: RustEdition::Edition2024,
            required_features: Vec::new(),
        });

        let canon_ws = CanonicalRoot::try_new(&ws.workspace_root).expect("canon ws");
        let active: Vec<&PackageModel> = ws.packages.iter().collect();
        let config = EffectiveConfig {
            workspace_layer: None,
            package_layers: BTreeMap::new(),
            cli_enable: BTreeSet::new(),
            cli_disable: BTreeSet::new(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: false,
        };
        let mut stats = WorkspaceScanStats::default();
        let mut pool = LazyWorkerPool::new();
        let plan = plan_workspace_files(
            &ws,
            &canon_ws,
            PlanScope {
                active_packages: &active,
                path_filter: PathFilter::All,
            },
            &config,
            &[],
            &mut stats,
            Some(&mut pool),
        );

        assert_eq!(
            stats.discovery_rs_files_parsed, 1,
            "only src/lib.rs may be parsed; escaping target must be rejected BEFORE prefetch"
        );
        assert_eq!(plan.rust_files.len(), 1);
        assert_eq!(plan.rust_files[0].rel_path, "src/lib.rs");
        assert!(
            !plan.all_known_mod_files.contains_key("src/escaped_bin.rs"),
            "escaping target must never enter all_known_mod_files"
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("escapes workspace root")),
            "expected escape warning: {:?}",
            plan.warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn attach_file_bottom_up_rejects_escaping_symlink_candidate() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside).expect("mkdir outside");

        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"bu-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(ws_dir.join("src/lib.rs"), "pub mod escaped;\n").expect("write lib.rs");
        let outside_rs = outside.join("secret.rs");
        fs::write(&outside_rs, "pub fn x() {}\n").expect("write outside");
        let escape_link = ws_dir.join("src/escaped.rs");
        symlink(&outside_rs, &escape_link).expect("symlink escape");

        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover ws");
        let canon_ws = CanonicalRoot::try_new(&ws.workspace_root).expect("canon ws");
        let active: Vec<&PackageModel> = ws.packages.iter().collect();
        let config = EffectiveConfig {
            workspace_layer: None,
            package_layers: BTreeMap::new(),
            cli_enable: BTreeSet::new(),
            cli_disable: BTreeSet::new(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: false,
        };
        let mut stats = WorkspaceScanStats::default();
        let mut planner = DiscoveryPlanner::new(&ws, canon_ws, &active, &config, &mut stats, None);

        let attached = planner.attach_file_bottom_up(0, &escape_link);
        assert!(
            attached.is_empty(),
            "escaping candidate must never attach in bottom-up mode"
        );
        assert_eq!(stats.discovery_rs_files_parsed, 0);
    }

    #[test]
    fn path_filter_only_attaches_many_siblings_and_multi_edges_reusing_parent_parse() {
        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside).expect("mkdir outside");

        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"only-batch\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        )
        .expect("write Cargo.toml");

        let mut lib_src = String::from(
            "#[cfg(unix)]\n#[path = \"shared.rs\"]\npub mod unix_shared;\n#[cfg(windows)]\n#[path = \"shared.rs\"]\npub mod win_shared;\n",
        );
        let mut only_paths = Vec::new();
        for idx in 0..12 {
            lib_src.push_str(&format!("pub mod m{idx};\n"));
            let mod_file = ws_dir.join(format!("src/m{idx}.rs"));
            fs::write(&mod_file, format!("pub const V: usize = {idx};\n")).expect("write mod");
            only_paths.push(mod_file);
        }
        let shared_file = ws_dir.join("src/shared.rs");
        fs::write(&shared_file, "pub fn shared() {}\n").expect("write shared");
        only_paths.push(shared_file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            lib_src.push_str("pub mod escaped;\n");
            let secret = outside.join("secret.rs");
            fs::write(&secret, "pub fn leaked() {}\n").expect("write secret");
            let escape_link = ws_dir.join("src/escaped.rs");
            symlink(&secret, &escape_link).expect("symlink escape");
            only_paths.push(escape_link);
        }

        fs::write(ws_dir.join("src/lib.rs"), lib_src).expect("write lib.rs");

        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover ws");
        let canon_ws = CanonicalRoot::try_new(&ws.workspace_root).expect("canon ws");
        let active: Vec<&PackageModel> = ws.packages.iter().collect();
        let config = EffectiveConfig {
            workspace_layer: None,
            package_layers: BTreeMap::new(),
            cli_enable: BTreeSet::new(),
            cli_disable: BTreeSet::new(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: false,
        };
        let mut stats = WorkspaceScanStats::default();
        let plan = plan_workspace_files(
            &ws,
            &canon_ws,
            PlanScope {
                active_packages: &active,
                path_filter: PathFilter::Only(&only_paths),
            },
            &config,
            &[],
            &mut stats,
            None,
        );

        assert_eq!(stats.discovery_rs_files_parsed, 1);
        assert_eq!(plan.rust_files.len(), 13);
        assert!(
            plan.rust_files
                .iter()
                .all(|f| f.rel_path != "src/escaped.rs")
        );
        let shared_parents: Vec<&str> = plan
            .parent_attachments
            .get("src/shared.rs")
            .expect("shared parent attachments")
            .iter()
            .map(|a| a.child_mod_name.as_str())
            .collect();
        assert_eq!(shared_parents, vec!["unix_shared", "win_shared"]);
    }
}
