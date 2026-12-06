//! Pure static `toml_edit` workspace, target, dependency, and standalone nested crate discovery.

use super::{
    DepBuckets, DepSectionKind, DiscoveryCtx, DiscoveryOptions, PackageModel, TargetModel,
    WorkspaceExcludeMatcher, WorkspaceModel, extract_lints_summary, finalize_workspace_model,
    find_vcs_root, item_requests_workspace_inheritance, read_toml_doc, resolve_pkg_lints,
    search_ceiling,
};
use crate::context::TargetKind;
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::WorkspaceDepEntry;
use crate::syntax_adapter::RustEdition;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use toml_edit::{DocumentMut, Item, TableLike, Value};

struct StaticWorkspaceInherit<'a> {
    pkg_tbl: Option<&'a dyn TableLike>,
    deps: BTreeMap<String, WorkspaceDepEntry>,
    prefer_core: bool,
    allowed_clippy: BTreeSet<String>,
    forbids_unsafe: bool,
}

impl<'a> StaticWorkspaceInherit<'a> {
    fn from_doc(doc: &'a DocumentMut) -> Self {
        let ws = doc.get("workspace").and_then(Item::as_table_like);
        let pkg_tbl = ws
            .and_then(|w| w.get("package"))
            .and_then(Item::as_table_like);
        let deps = parse_workspace_dependencies_table(
            ws.and_then(|w| w.get("dependencies"))
                .and_then(Item::as_table_like),
        );
        let (prefer_core, allowed_clippy, forbids_unsafe) =
            extract_lints_summary(ws.and_then(|w| w.get("lints")));
        Self {
            pkg_tbl,
            deps,
            prefer_core,
            allowed_clippy,
            forbids_unsafe,
        }
    }
}

// ============================================================================
// Path B: Pure static `toml_edit` workspace & manifest loader (`static-manifest`)
// ============================================================================

pub(super) struct StaticGuidelinePkg {
    pub(super) name: String,
    pub(super) pkg_dir: PathBuf,
    pub(super) edition: RustEdition,
    pub(super) pkg_rv: Option<RustMinorVersion>,
    pub(super) publish_is_false: bool,
}

/// Lightweight static-manifest loader for `guidelines list`: reads only `[workspace]` / `[package]`
/// headers (skipping dependencies, targets, `[lints]`, and standalone nested crate walks).
pub(super) fn load_static_guideline_packages(
    nearest_manifest: &Path,
) -> Result<(PathBuf, Vec<StaticGuidelinePkg>), String> {
    let nearest_doc = read_toml_doc(nearest_manifest)?;
    let nearest_dir = nearest_manifest
        .parent()
        .ok_or_else(|| "invalid manifest path".to_string())?;

    let (workspace_root, root_manifest_path, root_doc) =
        find_static_workspace_root(nearest_manifest, nearest_dir, &nearest_doc)?;
    let member_manifests = discover_static_member_manifests(
        &workspace_root,
        &root_manifest_path,
        &root_doc,
        nearest_manifest,
    );
    let ws_pkg_tbl = root_doc
        .get("workspace")
        .and_then(Item::as_table_like)
        .and_then(|w| w.get("package"))
        .and_then(Item::as_table_like);

    let mut packages = Vec::with_capacity(member_manifests.len());
    for mem_manifest in member_manifests {
        let doc = if mem_manifest == root_manifest_path {
            root_doc.clone()
        } else {
            read_toml_doc(&mem_manifest)?
        };
        let Some(pkg_tbl) = doc
            .get("package")
            .or_else(|| doc.get("project"))
            .and_then(Item::as_table_like)
        else {
            continue;
        };
        let pkg_dir = mem_manifest
            .parent()
            .unwrap_or(&workspace_root)
            .to_path_buf();
        let pkg_dir = pkg_dir.canonicalize().unwrap_or(pkg_dir);
        let name = pkg_tbl
            .get("name")
            .and_then(Item::as_str)
            .unwrap_or("unknown")
            .to_string();
        let edition = resolve_inherited_str(pkg_tbl, ws_pkg_tbl, "edition")
            .and_then(|s| s.parse::<RustEdition>().ok())
            .unwrap_or(RustEdition::Edition2015);
        let pkg_rv = resolve_inherited_str(pkg_tbl, ws_pkg_tbl, "rust-version")
            .and_then(|s| RustMinorVersion::parse_relaxed(&s));
        let publish_is_false = resolve_publish_is_false(pkg_tbl, ws_pkg_tbl);
        packages.push(StaticGuidelinePkg {
            name,
            pkg_dir,
            edition,
            pkg_rv,
            publish_is_false,
        });
    }
    Ok((workspace_root, packages))
}

pub(super) fn build_from_static_manifests(
    nearest_manifest: &Path,
    opts: &DiscoveryOptions,
    cached_rustc: &mut Option<Result<(RustMinorVersion, String), String>>,
    warnings: &mut Vec<String>,
) -> Result<WorkspaceModel, String> {
    let nearest_doc = read_toml_doc(nearest_manifest)?;
    let nearest_dir = nearest_manifest
        .parent()
        .ok_or_else(|| "invalid manifest path".to_string())?;

    let (workspace_root, root_manifest_path, root_doc) =
        find_static_workspace_root(nearest_manifest, nearest_dir, &nearest_doc)?;

    let vcs_root = find_vcs_root(&workspace_root);
    let ceiling = search_ceiling(&workspace_root, vcs_root.as_deref());

    let member_manifests = discover_static_member_manifests(
        &workspace_root,
        &root_manifest_path,
        &root_doc,
        nearest_manifest,
    );

    let ws_inherit = StaticWorkspaceInherit::from_doc(&root_doc);
    let mut ctx = DiscoveryCtx {
        workspace_root: &workspace_root,
        ceiling: &ceiling,
        opts,
        cached_rustc,
        warnings,
    };

    let mut packages = Vec::new();
    for mem_manifest in member_manifests {
        let doc = if mem_manifest == root_manifest_path {
            root_doc.clone()
        } else {
            read_toml_doc(&mem_manifest)?
        };
        let pkg_dir = mem_manifest
            .parent()
            .unwrap_or(&workspace_root)
            .to_path_buf();
        if let Some(pkg_model) =
            build_static_package_model(&doc, mem_manifest, pkg_dir, true, &ws_inherit, &mut ctx)?
        {
            packages.push(pkg_model);
        }
    }

    finalize_workspace_model(
        root_manifest_path,
        vcs_root,
        true,
        Some(&root_doc),
        packages,
        &mut ctx,
    )
}

fn find_static_workspace_root(
    nearest_manifest: &Path,
    nearest_dir: &Path,
    nearest_doc: &DocumentMut,
) -> Result<(PathBuf, PathBuf, DocumentMut), String> {
    if nearest_doc.get("workspace").is_some() {
        return Ok((
            nearest_dir.to_path_buf(),
            nearest_manifest.to_path_buf(),
            nearest_doc.clone(),
        ));
    }

    if let Some(ws_rel) = nearest_doc
        .get("package")
        .and_then(Item::as_table_like)
        .and_then(|p| p.get("workspace"))
        .and_then(Item::as_str)
    {
        let cand_root = nearest_dir.join(ws_rel);
        let cand_root = cand_root.canonicalize().unwrap_or(cand_root);
        let cand_manifest = cand_root.join("Cargo.toml");
        if cand_manifest.is_file() {
            let doc = read_toml_doc(&cand_manifest)?;
            return Ok((cand_root, cand_manifest, doc));
        }
    }

    let mut cur = nearest_dir.parent();
    while let Some(anc) = cur {
        let cand_manifest = anc.join("Cargo.toml");
        if cand_manifest.is_file()
            && let Ok(doc) = read_toml_doc(&cand_manifest)
            && let Some(ws_tbl) = doc.get("workspace").and_then(Item::as_table_like)
            && static_workspace_claims_member(anc, ws_tbl, nearest_dir)
        {
            return Ok((anc.to_path_buf(), cand_manifest, doc));
        }
        cur = anc.parent();
    }

    Ok((
        nearest_dir.to_path_buf(),
        nearest_manifest.to_path_buf(),
        nearest_doc.clone(),
    ))
}

fn static_workspace_claims_member(
    ws_root: &Path,
    ws_tbl: &dyn TableLike,
    cand_pkg_dir: &Path,
) -> bool {
    let Ok(rel) = cand_pkg_dir.strip_prefix(ws_root) else {
        return false;
    };
    let rel_unix = rel.to_string_lossy().replace('\\', "/");
    if WorkspaceExcludeMatcher::from_workspace_table(Some(ws_tbl)).is_excluded_rel_unix(&rel_unix) {
        return false;
    }

    ws_tbl
        .get("members")
        .and_then(Item::as_array)
        .is_some_and(|mem_arr| {
            mem_arr.iter().filter_map(Value::as_str).any(|mem| {
                let norm = mem.trim_matches('/');
                (norm == "." && rel_unix.is_empty())
                    || rel_unix == norm
                    || Glob::new(norm)
                        .ok()
                        .is_some_and(|g| g.compile_matcher().is_match(&rel_unix))
            })
        })
}

fn discover_static_member_manifests(
    workspace_root: &Path,
    root_manifest_path: &Path,
    root_doc: &DocumentMut,
    fallback_manifest: &Path,
) -> Vec<PathBuf> {
    let Some(ws_tbl) = root_doc.get("workspace").and_then(Item::as_table_like) else {
        return vec![root_manifest_path.to_path_buf()];
    };

    let exclude_matcher = WorkspaceExcludeMatcher::from_workspace_table(Some(ws_tbl));
    let mut found: BTreeSet<PathBuf> = BTreeSet::new();
    if root_doc.get("package").is_some() {
        found.insert(root_manifest_path.to_path_buf());
    }

    if let Some(mem_arr) = ws_tbl.get("members").and_then(Item::as_array) {
        let mut mem_globs = GlobSetBuilder::new();
        let mut any_wildcard = false;
        for mem in mem_arr.iter().filter_map(Value::as_str) {
            let norm = mem.trim().trim_start_matches("./").trim_end_matches('/');
            if norm.is_empty() || norm == "." {
                found.insert(root_manifest_path.to_path_buf());
            } else if norm.contains(['*', '?', '[']) {
                any_wildcard = true;
                if let Ok(g) = Glob::new(norm) {
                    mem_globs.add(g);
                }
            } else {
                let cand = workspace_root.join(norm).join("Cargo.toml");
                if cand.is_file() {
                    found.insert(cand.canonicalize().unwrap_or(cand));
                }
            }
        }
        if any_wildcard {
            let matcher = mem_globs.build().unwrap_or_default();
            expand_member_globs_walk(
                workspace_root,
                workspace_root,
                &matcher,
                &exclude_matcher,
                &mut found,
                0,
            );
        }
    }

    if found.is_empty() && fallback_manifest.is_file() {
        found.insert(fallback_manifest.to_path_buf());
    }

    found.into_iter().collect()
}

const MAX_GLOB_WALK_DEPTH: usize = 64;

fn expand_member_globs_walk(
    ws_root: &Path,
    dir: &Path,
    member_globs: &GlobSet,
    exclude_matcher: &WorkspaceExcludeMatcher,
    out: &mut BTreeSet<PathBuf>,
    depth: usize,
) {
    if depth >= MAX_GLOB_WALK_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        // Use `entry.file_type()` (`lstat`) so symlinked directories cannot trigger
        // exponential/infinite traversal cycles.
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let p = entry.path();
        let dname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        if matches!(dname, "target" | ".git" | ".jj" | "node_modules") {
            continue;
        }
        let Ok(rel) = p.strip_prefix(ws_root) else {
            continue;
        };
        let rel_unix = rel.to_string_lossy().replace('\\', "/");
        if exclude_matcher.is_excluded_rel_unix(&rel_unix) {
            continue;
        }
        if member_globs.is_match(&rel_unix) {
            let cand = p.join("Cargo.toml");
            if cand.is_file() {
                out.insert(cand.canonicalize().unwrap_or(cand));
            }
        }
        expand_member_globs_walk(ws_root, &p, member_globs, exclude_matcher, out, depth + 1);
    }
}

fn resolve_inherited_str(
    pkg_tbl: &dyn TableLike,
    ws_pkg_tbl: Option<&dyn TableLike>,
    key: &str,
) -> Option<String> {
    let item = pkg_tbl.get(key)?;
    if let Some(s) = item.as_str() {
        return Some(s.to_string());
    }
    if item_requests_workspace_inheritance(item) {
        return ws_pkg_tbl?
            .get(key)
            .and_then(Item::as_str)
            .map(str::to_string);
    }
    None
}

fn resolve_publish_is_false(pkg_tbl: &dyn TableLike, ws_pkg_tbl: Option<&dyn TableLike>) -> bool {
    let check_item = |it: &Item| -> Option<bool> {
        if let Some(b) = it.as_bool() {
            return Some(!b);
        }
        if let Some(arr) = it.as_array() {
            return Some(arr.is_empty());
        }
        None
    };
    let Some(item) = pkg_tbl.get("publish") else {
        return false;
    };
    if let Some(res) = check_item(item) {
        return res;
    }
    if item_requests_workspace_inheritance(item)
        && let Some(ws_item) = ws_pkg_tbl.and_then(|ws| ws.get("publish"))
        && let Some(res) = check_item(ws_item)
    {
        return res;
    }
    false
}

fn build_static_package_model(
    doc: &DocumentMut,
    manifest_path: PathBuf,
    pkg_dir: PathBuf,
    is_workspace_member: bool,
    ws_inherit: &StaticWorkspaceInherit<'_>,
    ctx: &mut DiscoveryCtx<'_>,
) -> Result<Option<PackageModel>, String> {
    let Some(pkg_tbl) = doc
        .get("package")
        .or_else(|| doc.get("project"))
        .and_then(Item::as_table_like)
    else {
        return Ok(None);
    };

    let name = pkg_tbl
        .get("name")
        .and_then(Item::as_str)
        .unwrap_or("unknown")
        .to_string();
    let version = resolve_inherited_str(pkg_tbl, ws_inherit.pkg_tbl, "version")
        .unwrap_or_else(|| "0.0.0".to_string());
    let edition = resolve_inherited_str(pkg_tbl, ws_inherit.pkg_tbl, "edition")
        .and_then(|s| s.parse::<RustEdition>().ok())
        .unwrap_or(RustEdition::Edition2015);
    let pkg_rv = resolve_inherited_str(pkg_tbl, ws_inherit.pkg_tbl, "rust-version")
        .and_then(|s| RustMinorVersion::parse_relaxed(&s));
    let publish_is_false = resolve_publish_is_false(pkg_tbl, ws_inherit.pkg_tbl);
    let has_links = pkg_tbl
        .get("links")
        .and_then(Item::as_str)
        .is_some_and(|s| !s.is_empty());

    let basis = ctx.resolve_package_basis(&name, &pkg_dir, pkg_rv, publish_is_false)?;

    let (prefer_core_prefix, manifest_allowed_clippy_lints, manifest_forbids_unsafe_code) =
        resolve_pkg_lints(
            Some(doc),
            ws_inherit.prefer_core,
            &ws_inherit.allowed_clippy,
            ws_inherit.forbids_unsafe,
        );

    let deps = collect_static_deps_from_doc(doc, &ws_inherit.deps);
    let features = collect_static_features_from_doc(doc);
    let targets = discover_static_targets(doc, pkg_tbl, &pkg_dir, &name, edition);

    Ok(Some(PackageModel {
        id: format!("path+file://{}#{name}@{version}", pkg_dir.display()),
        name,
        manifest_path,
        pkg_dir,
        is_workspace_member,
        edition,
        basis,
        publish_is_false,
        has_links,
        prefer_core_prefix,
        manifest_forbids_unsafe_code,
        manifest_allowed_clippy_lints,
        normal_dep_renames: Arc::new(deps.normal_renames),
        dev_dep_renames: Arc::new(deps.dev_renames),
        build_dep_renames: Arc::new(deps.build_renames),
        normal_known_deps: Arc::new(deps.normal_known),
        dev_known_deps: Arc::new(deps.dev_known),
        build_known_deps: Arc::new(deps.build_known),
        features: Arc::new(features),
        targets,
    }))
}

fn collect_static_features_from_doc(doc: &DocumentMut) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let Some(tbl) = doc.get("features").and_then(Item::as_table_like) else {
        return out;
    };
    for (feat, item) in tbl.iter() {
        let vals = item
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        out.insert(feat.to_string(), vals);
    }
    out
}

fn is_cargo_fuzz_manifest(doc: &DocumentMut) -> bool {
    doc.get("package")
        .or_else(|| doc.get("project"))
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("cargo-fuzz"))
        .and_then(Item::as_bool)
        == Some(true)
}

pub(crate) fn parse_workspace_dependencies_table(
    ws_deps: Option<&dyn TableLike>,
) -> BTreeMap<String, WorkspaceDepEntry> {
    let mut out = BTreeMap::new();
    let Some(tbl) = ws_deps else {
        return out;
    };
    for (dep_key, item) in tbl.iter() {
        if let Some(ver) = item.as_str() {
            out.insert(
                dep_key.to_string(),
                WorkspaceDepEntry {
                    version: Some(ver.to_string()),
                    package_rename: None,
                    default_features: true,
                    features: BTreeSet::new(),
                    has_custom_source: false,
                },
            );
        } else if let Some(tl) = item.as_table_like() {
            let version = tl.get("version").and_then(Item::as_str).map(str::to_string);
            let package_rename = tl.get("package").and_then(Item::as_str).map(str::to_string);
            let default_features = tl
                .get("default-features")
                .or_else(|| tl.get("default_features"))
                .and_then(Item::as_bool)
                .unwrap_or(true);
            let features = tl
                .get("features")
                .and_then(Item::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let has_custom_source = tl.contains_key("path")
                || tl.contains_key("git")
                || tl.contains_key("registry")
                || tl.contains_key("registry-index");
            out.insert(
                dep_key.to_string(),
                WorkspaceDepEntry {
                    version,
                    package_rename,
                    default_features,
                    features,
                    has_custom_source,
                },
            );
        }
    }
    out
}

fn collect_static_deps_from_doc(
    doc: &DocumentMut,
    ws_deps: &BTreeMap<String, WorkspaceDepEntry>,
) -> DepBuckets {
    let mut buckets = DepBuckets::default();
    let sections = [
        ("dependencies", DepSectionKind::Normal),
        ("dev-dependencies", DepSectionKind::Dev),
        ("build-dependencies", DepSectionKind::Build),
    ];

    let mut ingest = |kind: DepSectionKind, tbl: &dyn TableLike| {
        for (dep_key, item) in tbl.iter() {
            let local_alias = dep_key.replace('-', "_");
            let real_pkg = extract_real_dep_pkg_name(dep_key, item, ws_deps).replace('-', "_");
            buckets.record(kind, local_alias, real_pkg);
        }
    };

    for (sec, kind) in sections {
        if let Some(tbl) = doc.get(sec).and_then(Item::as_table_like) {
            ingest(kind, tbl);
        }
    }
    if let Some(target_tbl) = doc.get("target").and_then(Item::as_table_like) {
        for (_cfg, cfg_item) in target_tbl.iter() {
            if let Some(ct) = cfg_item.as_table_like() {
                for (sec, kind) in sections {
                    if let Some(tbl) = ct.get(sec).and_then(Item::as_table_like) {
                        ingest(kind, tbl);
                    }
                }
            }
        }
    }
    buckets
}

fn extract_real_dep_pkg_name(
    dep_key: &str,
    item: &Item,
    ws_deps: &BTreeMap<String, WorkspaceDepEntry>,
) -> String {
    if let Some(tl) = item.as_table_like() {
        if let Some(pkg) = tl.get("package").and_then(Item::as_str) {
            return pkg.to_string();
        }
        if tl.get("workspace").and_then(Item::as_bool) == Some(true)
            && let Some(ws_pkg) = ws_deps
                .get(dep_key)
                .and_then(|e| e.package_rename.as_deref())
        {
            return ws_pkg.to_string();
        }
    }
    dep_key.to_string()
}

#[derive(Default)]
struct TargetCollector {
    targets: Vec<TargetModel>,
    seen_paths: BTreeSet<PathBuf>,
}

impl TargetCollector {
    fn push(
        &mut self,
        name: String,
        kind: TargetKind,
        path: PathBuf,
        edition: RustEdition,
        required_features: Vec<String>,
    ) {
        if path.is_file() {
            let can = path.canonicalize().unwrap_or(path);
            if self.seen_paths.insert(can.clone()) {
                self.targets.push(TargetModel {
                    name,
                    kind,
                    src_path: can,
                    edition,
                    required_features,
                });
            }
        }
    }

    /// Discovers `<dir>/*.rs` and `<dir>/*/main.rs`, skipping `<dir>/<subcrate>` when
    /// `<subcrate>/Cargo.toml` exists so standalone subcrates are not misclassified as parent targets.
    fn push_dir(&mut self, dir: &Path, kind: TargetKind, edition: RustEdition) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs") {
                let stem = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("target")
                    .to_string();
                self.push(stem, kind, p, edition, Vec::new());
            } else if p.is_dir() && !p.join("Cargo.toml").is_file() {
                let main_rs = p.join("main.rs");
                if main_rs.is_file() {
                    let dname = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("target")
                        .to_string();
                    self.push(dname, kind, main_rs, edition, Vec::new());
                }
            }
        }
    }
}

fn discover_static_targets(
    doc: &DocumentMut,
    pkg_tbl: &dyn TableLike,
    pkg_dir: &Path,
    pkg_name: &str,
    pkg_edition: RustEdition,
) -> Vec<TargetModel> {
    let mut col = TargetCollector::default();
    let auto_flag = |key: &str| pkg_tbl.get(key).and_then(Item::as_bool).unwrap_or(true);

    // 1. `[lib]` or `src/lib.rs`
    if let Some(lib_tbl) = doc.get("lib").and_then(Item::as_table_like) {
        let is_proc_macro = lib_tbl
            .get("proc-macro")
            .or_else(|| lib_tbl.get("proc_macro"))
            .and_then(Item::as_bool)
            .unwrap_or(false);
        let kind = if is_proc_macro {
            TargetKind::ProcMacro
        } else {
            TargetKind::Lib
        };
        let rel = lib_tbl
            .get("path")
            .and_then(Item::as_str)
            .unwrap_or("src/lib.rs");
        let name = lib_tbl
            .get("name")
            .and_then(Item::as_str)
            .unwrap_or(pkg_name)
            .to_string();
        let ed = lib_tbl
            .get("edition")
            .and_then(Item::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(pkg_edition);
        col.push(
            name,
            kind,
            pkg_dir.join(rel),
            ed,
            extract_required_features(lib_tbl),
        );
    } else if auto_flag("autolib") {
        col.push(
            pkg_name.replace('-', "_"),
            TargetKind::Lib,
            pkg_dir.join("src/lib.rs"),
            pkg_edition,
            Vec::new(),
        );
    }

    // 2. Explicit `[[bin]]`, `[[test]]`, `[[example]]`, `[[bench]]`
    for (arr_key, tk, default_dir) in [
        ("bin", TargetKind::Bin, "src/bin"),
        ("test", TargetKind::Test, "tests"),
        ("example", TargetKind::Example, "examples"),
        ("bench", TargetKind::Bench, "benches"),
    ] {
        if let Some(aot) = doc.get(arr_key).and_then(Item::as_array_of_tables) {
            for tbl in aot.iter() {
                let Some(tname) = tbl.get("name").and_then(Item::as_str) else {
                    continue;
                };
                let ed = tbl
                    .get("edition")
                    .and_then(Item::as_str)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(pkg_edition);
                let path = if let Some(rel) = tbl.get("path").and_then(Item::as_str) {
                    pkg_dir.join(rel)
                } else if tk == TargetKind::Bin
                    && tname == pkg_name
                    && pkg_dir.join("src/main.rs").is_file()
                {
                    pkg_dir.join("src/main.rs")
                } else {
                    let direct = pkg_dir.join(default_dir).join(format!("{tname}.rs"));
                    if direct.is_file() {
                        direct
                    } else {
                        pkg_dir.join(default_dir).join(tname).join("main.rs")
                    }
                };
                col.push(
                    tname.to_string(),
                    tk,
                    path,
                    ed,
                    extract_required_features(tbl),
                );
            }
        }
    }

    // 3. Auto-discovered `src/main.rs`, `src/bin/*`, `tests/*`, `examples/*`, `benches/*`
    if auto_flag("autobins") {
        col.push(
            pkg_name.to_string(),
            TargetKind::Bin,
            pkg_dir.join("src/main.rs"),
            pkg_edition,
            Vec::new(),
        );
    }
    for (flag, dir, tk) in [
        ("autobins", "src/bin", TargetKind::Bin),
        ("autotests", "tests", TargetKind::Test),
        ("autoexamples", "examples", TargetKind::Example),
        ("autobenches", "benches", TargetKind::Bench),
    ] {
        if auto_flag(flag) {
            col.push_dir(&pkg_dir.join(dir), tk, pkg_edition);
        }
    }

    // 4. `build.rs` (`package.build`)
    match pkg_tbl.get("build") {
        Some(it) if it.as_bool() == Some(false) => {}
        Some(it) if it.as_str().is_some() => {
            col.push(
                "build-script-build".to_string(),
                TargetKind::CustomBuild,
                pkg_dir.join(it.as_str().unwrap()),
                pkg_edition,
                Vec::new(),
            );
        }
        _ => {
            col.push(
                "build-script-build".to_string(),
                TargetKind::CustomBuild,
                pkg_dir.join("build.rs"),
                pkg_edition,
                Vec::new(),
            );
        }
    }

    col.targets
}

fn extract_required_features(tbl: &dyn TableLike) -> Vec<String> {
    tbl.get("required-features")
        .or_else(|| tbl.get("required_features"))
        .and_then(Item::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Discovers standalone nested crates and sub-workspaces (`fuzz/`, `examples/<app>/`) inside `workspace_root`
/// that are not in `[workspace].members`:
/// - Non-excluded standalone nested crates are discovered automatically with `is_workspace_member = false`.
/// - `[workspace].exclude`d subcrates are skipped by default unless explicitly targeted via CLI `<paths>`.
pub(super) fn discover_standalone_nested_packages(
    exclude_matcher: &WorkspaceExcludeMatcher,
    ctx: &mut DiscoveryCtx<'_>,
    packages: &mut Vec<PackageModel>,
    excluded_subworkspaces: &mut Vec<String>,
) -> Result<(), String> {
    let known_manifests: BTreeSet<PathBuf> =
        packages.iter().map(|p| p.manifest_path.clone()).collect();
    let canonical_explicit: Vec<PathBuf> = ctx
        .opts
        .explicit_target_paths
        .iter()
        .map(|p| {
            let abs = if p.is_absolute() {
                p.clone()
            } else {
                ctx.workspace_root.join(p)
            };
            abs.canonicalize().unwrap_or(abs)
        })
        .collect();

    let (candidate_manifests, found_excluded_ws) = collect_nested_manifests_walk(
        ctx.workspace_root,
        exclude_matcher,
        &canonical_explicit,
        &known_manifests,
    );
    excluded_subworkspaces.extend(found_excluded_ws);

    for nested_manifest in candidate_manifests {
        let Ok(doc) = read_toml_doc(&nested_manifest) else {
            continue;
        };
        let Some(nested_dir) = nested_manifest.parent() else {
            continue;
        };
        let explicitly_targeted = canonical_explicit
            .iter()
            .any(|ep| ep.starts_with(nested_dir) || nested_dir.starts_with(ep));
        if !explicitly_targeted && is_cargo_fuzz_manifest(&doc) {
            continue;
        }
        let sub_manifests = if doc.get("workspace").is_some() {
            discover_static_member_manifests(nested_dir, &nested_manifest, &doc, &nested_manifest)
        } else {
            vec![nested_manifest.clone()]
        };

        let sub_inherit = StaticWorkspaceInherit::from_doc(&doc);

        for sm in sub_manifests {
            if packages.iter().any(|p| p.manifest_path == sm) {
                continue;
            }
            let Ok(sdoc) = (if sm == nested_manifest {
                Ok(doc.clone())
            } else {
                read_toml_doc(&sm)
            }) else {
                continue;
            };
            let pkg_dir = sm.parent().unwrap_or(nested_dir).to_path_buf();
            if let Some(pkg_model) =
                build_static_package_model(&sdoc, sm, pkg_dir, false, &sub_inherit, ctx)?
            {
                packages.push(pkg_model);
            }
        }
    }

    Ok(())
}

fn collect_nested_manifests_walk(
    ws_root: &Path,
    exclude_matcher: &WorkspaceExcludeMatcher,
    explicit_paths: &[PathBuf],
    known_manifests: &BTreeSet<PathBuf>,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut found_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut nested_crate_roots: Vec<PathBuf> = Vec::new();
    let excluded_subws: std::sync::Arc<std::sync::Mutex<BTreeSet<String>>> =
        std::sync::Arc::default();

    let ws_root_canon = ws_root
        .canonicalize()
        .unwrap_or_else(|_| ws_root.to_path_buf());
    let ws_root_owned = ws_root_canon.clone();
    let known_member_dirs: Vec<PathBuf> = known_manifests
        .iter()
        .filter_map(|m| m.parent().map(Path::to_path_buf))
        .filter(|d| *d != ws_root_canon)
        .collect();
    let explicit_owned = explicit_paths.to_vec();
    let exclude_clone = exclude_matcher.clone();
    let excluded_subws_hook = std::sync::Arc::clone(&excluded_subws);

    let mut builder = ignore::WalkBuilder::new(&ws_root_canon);
    builder
        .hidden(true)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .parents(true)
        .follow_links(false)
        .sort_by_file_name(|a, b| a.cmp(b));

    builder.filter_entry(move |entry| {
        let p = entry.path();
        if p == ws_root_owned {
            return true;
        }
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        if !is_dir {
            return entry.file_name() == "Cargo.toml";
        }
        let dname = entry.file_name().to_str().unwrap_or_default();
        if dname.starts_with('.') || matches!(dname, "target" | "node_modules" | "vendor") {
            return false;
        }
        // `ws_root_owned` is already canonical and `follow_links(false)` is set, so
        // non-symlink paths need no per-entry `canonicalize()` syscall.
        let can_dir = if entry.path_is_symlink() {
            p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
        } else {
            p.to_path_buf()
        };
        let Ok(rel) = can_dir.strip_prefix(&ws_root_owned) else {
            return false;
        };
        let rel_unix = rel.to_string_lossy().replace('\\', "/");
        let explicitly_targeted = explicit_owned
            .iter()
            .any(|ep| ep.starts_with(&can_dir) || can_dir.starts_with(ep));
        if (rel_unix == "tests" || rel_unix.starts_with("tests/")) && !explicitly_targeted {
            return false;
        }
        // Inside an already-known workspace member, prune test/fixture/container subtrees
        // (e.g. `crates/cargo-test-support/containers/*/bar/Cargo.toml`) unless explicitly targeted.
        if !explicitly_targeted
            && matches!(
                dname,
                "tests" | "fixtures" | "containers" | "testdata" | "test_data" | "test-data"
            )
            && known_member_dirs
                .iter()
                .any(|md| can_dir != *md && can_dir.starts_with(md))
        {
            return false;
        }
        if exclude_clone.is_excluded_rel_unix(&rel_unix) && !explicitly_targeted {
            let cand_manifest = can_dir.join("Cargo.toml");
            if cand_manifest.is_file()
                && read_toml_doc(&cand_manifest)
                    .ok()
                    .is_some_and(|doc| doc.get("workspace").is_some())
                && let Ok(mut guard) = excluded_subws_hook.lock()
            {
                guard.insert(rel_unix);
            }
            return false;
        }
        true
    });

    for dent in builder.build().flatten() {
        let p = dent.path();
        if !dent.file_type().is_some_and(|ft| ft.is_dir()) || p == ws_root_canon {
            continue;
        }
        let can_dir = if dent.path_is_symlink() {
            p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
        } else {
            p.to_path_buf()
        };
        if nested_crate_roots
            .iter()
            .any(|root| can_dir != *root && can_dir.starts_with(root))
        {
            continue;
        }
        let cand_manifest = can_dir.join("Cargo.toml");
        if cand_manifest.is_file() && !known_manifests.contains(&cand_manifest) {
            nested_crate_roots.push(can_dir);
            found_set.insert(cand_manifest);
        }
    }

    // Also allow explicit CLI `<paths>` to target a standalone nested crate inside a gitignored path.
    for ep in explicit_paths {
        if !ep.starts_with(ws_root) {
            continue;
        }
        let mut cur = if ep.is_dir() {
            Some(ep.as_path())
        } else {
            ep.parent()
        };
        while let Some(d) = cur {
            if d == ws_root || !d.starts_with(ws_root) {
                break;
            }
            let cand_manifest = d.join("Cargo.toml");
            if cand_manifest.is_file() && !known_manifests.contains(&cand_manifest) {
                found_set.insert(cand_manifest);
                break;
            }
            cur = d.parent();
        }
    }

    let excluded_list: Vec<String> = excluded_subws
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default();
    (found_set.into_iter().collect(), excluded_list)
}
