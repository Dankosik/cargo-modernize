//! Pure static `toml_edit` workspace, target, dependency, and standalone nested crate discovery.

use super::{
    DepBuckets, DepSectionKind, DiscoveryCtx, DiscoveryOptions, LintsSummary, PackageModel,
    PackageModelParts, TargetModel, WorkspaceExcludeMatcher, WorkspaceModel, extract_lints_summary,
    finalize_workspace_model, find_vcs_root, item_requests_workspace_inheritance,
    normalize_workspace_pattern, parse_cargo_edition, read_toml_doc, resolve_pkg_lints,
    search_ceiling, workspace_walk_builder,
};
use crate::context::TargetKind;
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{WorkspaceDepEntry, parse_workspace_dependencies_table};
use crate::path_util::{CanonicalRoot, PathContainmentError, normalize_rel_path_unix};
use crate::syntax_adapter::RustEdition;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Item, TableLike, Value};

const MAX_GLOB_WALK_DEPTH: usize = 64;

struct StaticWorkspaceInherit<'a> {
    pkg_tbl: Option<&'a dyn TableLike>,
    deps: BTreeMap<String, WorkspaceDepEntry>,
    lints: LintsSummary,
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
        let lints = extract_lints_summary(ws.and_then(|w| w.get("lints")));
        Self {
            pkg_tbl,
            deps,
            lints,
        }
    }
}

fn package_table(doc: &DocumentMut) -> Option<&dyn TableLike> {
    doc.get("package")
        .or_else(|| doc.get("project"))
        .and_then(Item::as_table_like)
}

fn toml_string_array(item: &Item) -> Vec<String> {
    item.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

struct StaticPackageHeader {
    name: String,
    edition: RustEdition,
    pkg_rv: Option<RustMinorVersion>,
    publish_is_false: bool,
}

fn extract_static_package_header(
    pkg_tbl: &dyn TableLike,
    ws_pkg_tbl: Option<&dyn TableLike>,
    warnings: Option<&mut Vec<String>>,
) -> StaticPackageHeader {
    let name = pkg_tbl
        .get("name")
        .and_then(Item::as_str)
        .unwrap_or("unknown")
        .to_string();
    let edition = match resolve_inherited_str(pkg_tbl, ws_pkg_tbl, "edition") {
        Some(raw) => parse_cargo_edition(&raw, &format!("package `{name}`"), warnings),
        None => RustEdition::Edition2015,
    };
    let pkg_rv = resolve_inherited_str(pkg_tbl, ws_pkg_tbl, "rust-version")
        .and_then(|s| RustMinorVersion::parse_relaxed(&s));
    let publish_is_false = resolve_publish_is_false(pkg_tbl, ws_pkg_tbl);
    StaticPackageHeader {
        name,
        edition,
        pkg_rv,
        publish_is_false,
    }
}

pub(super) struct StaticGuidelinePkg {
    pub(super) name: String,
    pub(super) manifest_path: PathBuf,
    pub(super) pkg_dir: PathBuf,
    pub(super) edition: RustEdition,
    pub(super) pkg_rv: Option<RustMinorVersion>,
    pub(super) publish_is_false: bool,
}

/// Lightweight static-manifest loader for `guidelines list`: reads only `[workspace]` / `[package]`
/// headers (skipping dependencies, targets, `[lints]`, and standalone nested crate walks).
pub(super) fn load_static_guideline_packages(
    nearest_manifest: &Path,
) -> Result<(CanonicalRoot, Vec<StaticGuidelinePkg>), String> {
    let nearest_doc = read_toml_doc(nearest_manifest)?;
    let nearest_dir = nearest_manifest
        .parent()
        .ok_or_else(|| "invalid manifest path".to_string())?;

    let (canon_ws_root, root_manifest_path, root_doc) =
        find_static_workspace_root(nearest_manifest, nearest_dir, &nearest_doc)?;
    let member_manifests = discover_static_member_manifests(
        &canon_ws_root,
        &root_manifest_path,
        &root_doc,
        nearest_manifest,
        None,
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
        let Some(pkg_tbl) = package_table(&doc) else {
            continue;
        };
        let pkg_dir = mem_manifest
            .parent()
            .unwrap_or_else(|| canon_ws_root.as_path())
            .to_path_buf();
        let header = extract_static_package_header(pkg_tbl, ws_pkg_tbl, None);
        packages.push(StaticGuidelinePkg {
            name: header.name,
            manifest_path: mem_manifest,
            pkg_dir,
            edition: header.edition,
            pkg_rv: header.pkg_rv,
            publish_is_false: header.publish_is_false,
        });
    }
    Ok((canon_ws_root, packages))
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

    let (canon_ws_root, root_manifest_path, root_doc) =
        find_static_workspace_root(nearest_manifest, nearest_dir, &nearest_doc)?;

    let vcs_root = find_vcs_root(canon_ws_root.as_path());
    let canon_ceiling = search_ceiling(&canon_ws_root, vcs_root.as_deref());

    let member_manifests = discover_static_member_manifests(
        &canon_ws_root,
        &root_manifest_path,
        &root_doc,
        nearest_manifest,
        Some(warnings),
    );

    let ws_inherit = StaticWorkspaceInherit::from_doc(&root_doc);
    let mut ctx = DiscoveryCtx::new(canon_ws_root, canon_ceiling, opts, cached_rustc, warnings);

    let mut packages = Vec::new();
    for mem_manifest in member_manifests {
        let doc = if mem_manifest == root_manifest_path {
            root_doc.clone()
        } else {
            read_toml_doc(&mem_manifest)?
        };
        let pkg_dir = mem_manifest
            .parent()
            .unwrap_or_else(|| ctx.workspace_root())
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
) -> Result<(CanonicalRoot, PathBuf, DocumentMut), String> {
    if nearest_doc.get("workspace").is_some() {
        let canon_root = CanonicalRoot::try_new(nearest_dir)
            .map_err(|e| format!("failed to canonicalize workspace root: {e}"))?;
        let canon_manifest = canon_root
            .contain(nearest_manifest)
            .map_err(|e| format!("workspace manifest containment error: {e}"))?;
        return Ok((
            canon_root,
            canon_manifest.into_path_buf(),
            nearest_doc.clone(),
        ));
    }

    if let Some(ws_rel) = nearest_doc
        .get("package")
        .and_then(Item::as_table_like)
        .and_then(|p| p.get("workspace"))
        .and_then(Item::as_str)
    {
        let cand_root_raw = nearest_dir.join(ws_rel);
        let cand_root = CanonicalRoot::try_new(&cand_root_raw).map_err(|e| {
            format!(
                "invalid `package.workspace = \"{ws_rel}\"` pointing to `{}`: {e}",
                cand_root_raw.display()
            )
        })?;
        let cand_manifest_raw = cand_root.as_path().join("Cargo.toml");
        if cand_manifest_raw.is_file() {
            let cand_manifest = cand_root
                .contain(&cand_manifest_raw)
                .map_err(|e| format!("workspace manifest containment error: {e}"))?;
            let doc = read_toml_doc(cand_manifest.as_path())?;
            return Ok((cand_root, cand_manifest.into_path_buf(), doc));
        }
    }

    let mut cur = nearest_dir.parent();
    while let Some(anc) = cur {
        let cand_manifest_raw = anc.join("Cargo.toml");
        if cand_manifest_raw.is_file()
            && let Ok(anc_root) = CanonicalRoot::try_new(anc)
            && let Ok(cand_manifest) = anc_root.contain(&cand_manifest_raw)
            && let Ok(doc) = read_toml_doc(cand_manifest.as_path())
            && let Some(ws_tbl) = doc.get("workspace").and_then(Item::as_table_like)
            && static_workspace_claims_member(anc_root.as_path(), ws_tbl, nearest_dir)
        {
            return Ok((anc_root, cand_manifest.into_path_buf(), doc));
        }
        cur = anc.parent();
    }

    let canon_root = CanonicalRoot::try_new(nearest_dir)
        .map_err(|e| format!("failed to canonicalize workspace root: {e}"))?;
    let canon_manifest = canon_root
        .contain(nearest_manifest)
        .map_err(|e| format!("workspace manifest containment error: {e}"))?;
    Ok((
        canon_root,
        canon_manifest.into_path_buf(),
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
    let rel_unix = normalize_rel_path_unix(&rel.to_string_lossy());
    if WorkspaceExcludeMatcher::from_workspace_table_with_warnings(Some(ws_tbl), None)
        .is_excluded_rel_unix(&rel_unix)
    {
        return false;
    }

    ws_tbl
        .get("members")
        .and_then(Item::as_array)
        .is_some_and(|mem_arr| {
            mem_arr.iter().filter_map(Value::as_str).any(|mem| {
                let norm = normalize_workspace_pattern(mem);
                (norm == "." && rel_unix.is_empty())
                    || (!norm.is_empty() && rel_unix == norm)
                    || (!norm.is_empty()
                        && Glob::new(&norm)
                            .ok()
                            .is_some_and(|g| g.compile_matcher().is_match(&rel_unix)))
            })
        })
}

fn discover_static_member_manifests(
    canon_ws_root: &CanonicalRoot,
    root_manifest_path: &Path,
    root_doc: &DocumentMut,
    fallback_manifest: &Path,
    mut warnings: Option<&mut Vec<String>>,
) -> Vec<PathBuf> {
    let Some(ws_tbl) = root_doc.get("workspace").and_then(Item::as_table_like) else {
        return vec![root_manifest_path.to_path_buf()];
    };

    let exclude_matcher = WorkspaceExcludeMatcher::from_workspace_table_with_warnings(
        Some(ws_tbl),
        warnings.as_deref_mut(),
    );
    let mut found: BTreeSet<PathBuf> = BTreeSet::new();
    if root_doc.get("package").is_some() {
        found.insert(root_manifest_path.to_path_buf());
    }

    if let Some(mem_arr) = ws_tbl.get("members").and_then(Item::as_array) {
        let mut mem_globs = GlobSetBuilder::new();
        let mut any_wildcard = false;
        for mem in mem_arr.iter().filter_map(Value::as_str) {
            let norm = normalize_workspace_pattern(mem);
            if norm.is_empty() || norm == "." {
                found.insert(root_manifest_path.to_path_buf());
            } else if norm.contains(['*', '?', '[']) {
                match Glob::new(&norm) {
                    Ok(g) => {
                        any_wildcard = true;
                        mem_globs.add(g);
                    }
                    Err(err) => {
                        if let Some(ws_warnings) = warnings.as_deref_mut() {
                            ws_warnings.push(format!(
                                "ignoring invalid `[workspace].members` glob `{mem}`: {err}"
                            ));
                        }
                    }
                }
            } else {
                let cand = canon_ws_root.as_path().join(&norm).join("Cargo.toml");
                match canon_ws_root.contain(&cand) {
                    Ok(contained) if contained.as_path().is_file() => {
                        found.insert(contained.into_path_buf());
                    }
                    Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                        if let Some(ws_warnings) = warnings.as_deref_mut() {
                            ws_warnings.push(format!(
                                "skipped workspace member `{mem}` because canonical path `{}` escapes workspace root `{}`",
                                resolved.display(),
                                canon_ws_root.as_path().display()
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        if any_wildcard {
            match mem_globs.build() {
                Ok(matcher) => {
                    expand_member_globs_walk(
                        canon_ws_root,
                        canon_ws_root.as_path(),
                        &matcher,
                        &exclude_matcher,
                        &mut found,
                        warnings.as_deref_mut(),
                        0,
                    );
                }
                Err(err) => {
                    if let Some(ws_warnings) = warnings {
                        ws_warnings.push(format!(
                            "failed to compile `[workspace].members` globs: {err}"
                        ));
                    }
                }
            }
        }
    }

    if found.is_empty()
        && let Ok(contained) = canon_ws_root.contain(fallback_manifest)
        && contained.as_path().is_file()
    {
        found.insert(contained.into_path_buf());
    }

    found.into_iter().collect()
}

fn expand_member_globs_walk(
    canon_ws_root: &CanonicalRoot,
    dir: &Path,
    member_globs: &GlobSet,
    exclude_matcher: &WorkspaceExcludeMatcher,
    out: &mut BTreeSet<PathBuf>,
    mut warnings: Option<&mut Vec<String>>,
    depth: usize,
) {
    if depth >= MAX_GLOB_WALK_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let p = entry.path();
        let dname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        if matches!(dname, "target" | ".git" | ".jj" | "node_modules") {
            continue;
        }
        let Ok(rel) = p.strip_prefix(canon_ws_root.as_path()) else {
            continue;
        };
        let rel_unix = normalize_rel_path_unix(&rel.to_string_lossy());
        if exclude_matcher.is_excluded_rel_unix(&rel_unix) {
            continue;
        }
        if ft.is_symlink() {
            if member_globs.is_match(&rel_unix)
                && let Err(PathContainmentError::EscapesRoot { resolved, .. }) =
                    canon_ws_root.contain(&p)
                && let Some(ws_warnings) = warnings.as_deref_mut()
            {
                ws_warnings.push(format!(
                    "skipped workspace member `{}` because canonical path `{}` escapes workspace root `{}`",
                    p.display(),
                    resolved.display(),
                    canon_ws_root.as_path().display()
                ));
            }
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        if member_globs.is_match(&rel_unix) {
            let cand = p.join("Cargo.toml");
            match canon_ws_root.contain(&cand) {
                Ok(contained) if contained.as_path().is_file() => {
                    out.insert(contained.into_path_buf());
                }
                Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                    if let Some(ws_warnings) = warnings.as_deref_mut() {
                        ws_warnings.push(format!(
                            "skipped workspace member `{}` because canonical path `{}` escapes workspace root `{}`",
                            cand.display(),
                            resolved.display(),
                            canon_ws_root.as_path().display()
                        ));
                    }
                }
                _ => {}
            }
        }
        expand_member_globs_walk(
            canon_ws_root,
            &p,
            member_globs,
            exclude_matcher,
            out,
            warnings.as_deref_mut(),
            depth + 1,
        );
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
    let Some(pkg_tbl) = package_table(doc) else {
        return Ok(None);
    };

    let header = extract_static_package_header(pkg_tbl, ws_inherit.pkg_tbl, Some(ctx.warnings));
    let version = resolve_inherited_str(pkg_tbl, ws_inherit.pkg_tbl, "version")
        .unwrap_or_else(|| "0.0.0".to_string());
    let has_links = pkg_tbl
        .get("links")
        .and_then(Item::as_str)
        .is_some_and(|s| !s.is_empty());

    let basis = ctx.resolve_package_basis(
        &header.name,
        &manifest_path,
        &pkg_dir,
        header.pkg_rv,
        header.publish_is_false,
    )?;

    let pkg_lints = resolve_pkg_lints(Some(doc), &ws_inherit.lints);
    let deps = collect_static_deps_from_doc(doc, &ws_inherit.deps);
    let features = collect_static_features_from_doc(doc);
    let targets = discover_static_targets(
        doc,
        pkg_tbl,
        &pkg_dir,
        &header.name,
        header.edition,
        &ctx.canon_ws_root,
        ctx.warnings,
    );

    Ok(Some(PackageModel::from_parts(PackageModelParts {
        id: format!(
            "path+file://{}#{}@{version}",
            pkg_dir.display(),
            header.name
        ),
        name: header.name,
        manifest_path,
        pkg_dir,
        is_workspace_member,
        edition: header.edition,
        basis,
        publish_is_false: header.publish_is_false,
        has_links,
        lints: pkg_lints,
        deps,
        features,
        targets,
    })))
}

fn collect_static_features_from_doc(doc: &DocumentMut) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let Some(tbl) = doc.get("features").and_then(Item::as_table_like) else {
        return out;
    };
    for (feat, item) in tbl.iter() {
        out.insert(feat.to_string(), toml_string_array(item));
    }
    out
}

fn is_cargo_fuzz_manifest(doc: &DocumentMut) -> bool {
    package_table(doc)
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("cargo-fuzz"))
        .and_then(Item::as_bool)
        == Some(true)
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

struct TargetCollector<'a> {
    canon_ws_root: &'a CanonicalRoot,
    warnings: &'a mut Vec<String>,
    targets: Vec<TargetModel>,
    seen_paths: BTreeSet<PathBuf>,
}

impl<'a> TargetCollector<'a> {
    fn new(canon_ws_root: &'a CanonicalRoot, warnings: &'a mut Vec<String>) -> Self {
        Self {
            canon_ws_root,
            warnings,
            targets: Vec::new(),
            seen_paths: BTreeSet::new(),
        }
    }

    fn push(
        &mut self,
        name: String,
        kind: TargetKind,
        path: PathBuf,
        edition: RustEdition,
        required_features: Vec<String>,
    ) {
        match self.canon_ws_root.contain(&path) {
            Ok(contained) => {
                if !contained.as_path().is_file() {
                    return;
                }
                let can = contained.into_path_buf();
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
            Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                self.warnings.push(format!(
                    "skipped target `{}` because canonical path `{}` escapes workspace root `{}`",
                    path.display(),
                    resolved.display(),
                    self.canon_ws_root.as_path().display()
                ));
            }
            Err(_) => {}
        }
    }

    fn push_dir(&mut self, dir: &Path, kind: TargetKind, edition: RustEdition) {
        let contained_dir = match self.canon_ws_root.contain(dir) {
            Ok(c) if c.as_path().is_dir() => c,
            Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                self.warnings.push(format!(
                    "skipped target directory `{}` because canonical path `{}` escapes workspace root `{}`",
                    dir.display(),
                    resolved.display(),
                    self.canon_ws_root.as_path().display()
                ));
                return;
            }
            _ => return,
        };
        let Ok(rd) = fs::read_dir(contained_dir.as_path()) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let is_dir = meta.file_type().is_dir();
            if !is_dir && p.extension().and_then(|s| s.to_str()) == Some("rs") {
                let stem = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("target")
                    .to_string();
                self.push(stem, kind, p, edition, Vec::new());
            } else if is_dir && !p.join("Cargo.toml").is_file() {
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
    canon_ws_root: &CanonicalRoot,
    warnings: &mut Vec<String>,
) -> Vec<TargetModel> {
    let mut col = TargetCollector::new(canon_ws_root, warnings);
    let auto_flag = |key: &str| pkg_tbl.get(key).and_then(Item::as_bool).unwrap_or(true);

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
        let ed = match lib_tbl.get("edition").and_then(Item::as_str) {
            Some(raw) => parse_cargo_edition(
                raw,
                &format!("`[lib]` target `{name}` in package `{pkg_name}`"),
                Some(col.warnings),
            ),
            None => pkg_edition,
        };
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
                let ed = match tbl.get("edition").and_then(Item::as_str) {
                    Some(raw) => parse_cargo_edition(
                        raw,
                        &format!("target `{tname}` in package `{pkg_name}`"),
                        Some(col.warnings),
                    ),
                    None => pkg_edition,
                };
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

    match pkg_tbl.get("build") {
        Some(it) if it.as_bool() == Some(false) => {}
        Some(it) if it.as_str().is_some() => {
            if let Some(build_rel) = it.as_str() {
                col.push(
                    "build-script-build".to_string(),
                    TargetKind::CustomBuild,
                    pkg_dir.join(build_rel),
                    pkg_edition,
                    Vec::new(),
                );
            }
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
        .map(toml_string_array)
        .unwrap_or_default()
}

/// Discovers standalone nested crates and sub-workspaces (`fuzz/`, `examples/<app>/`) inside `workspace_root`
/// that are not in `[workspace].members`.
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
        .filter_map(|p| ctx.canon_ws_root.contain(p).ok())
        .map(|c| c.into_path_buf())
        .collect();

    let (candidate_manifests, found_excluded_ws) = collect_nested_manifests_walk(
        &ctx.canon_ws_root,
        exclude_matcher,
        &canonical_explicit,
        &known_manifests,
    );
    excluded_subworkspaces.extend(found_excluded_ws);

    for nested_manifest in candidate_manifests {
        let doc = match read_toml_doc(&nested_manifest) {
            Ok(doc) => doc,
            Err(err) => {
                ctx.warnings.push(format!(
                    "skipping malformed nested manifest `{}`: {err}",
                    nested_manifest.display()
                ));
                continue;
            }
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
            let Ok(nested_root) = CanonicalRoot::try_new(nested_dir) else {
                continue;
            };
            discover_static_member_manifests(
                &nested_root,
                &nested_manifest,
                &doc,
                &nested_manifest,
                Some(ctx.warnings),
            )
        } else {
            vec![nested_manifest.clone()]
        };

        let sub_inherit = StaticWorkspaceInherit::from_doc(&doc);

        for sm in sub_manifests {
            let Ok(contained_sm) = ctx.canon_ws_root.contain(&sm) else {
                continue;
            };
            let sm = contained_sm.into_path_buf();
            if packages.iter().any(|p| p.manifest_path == sm) {
                continue;
            }
            let sdoc = if sm == nested_manifest {
                doc.clone()
            } else {
                match read_toml_doc(&sm) {
                    Ok(sdoc) => sdoc,
                    Err(err) => {
                        ctx.warnings.push(format!(
                            "skipping malformed nested member manifest `{}`: {err}",
                            sm.display()
                        ));
                        continue;
                    }
                }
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
    canon_ws_root: &CanonicalRoot,
    exclude_matcher: &WorkspaceExcludeMatcher,
    explicit_paths: &[PathBuf],
    known_manifests: &BTreeSet<PathBuf>,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut found_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut nested_crate_roots: Vec<PathBuf> = Vec::new();
    let excluded_subws: std::sync::Arc<std::sync::Mutex<BTreeSet<String>>> =
        std::sync::Arc::default();

    let ws_root_clone = canon_ws_root.clone();
    let known_member_dirs: Vec<PathBuf> = known_manifests
        .iter()
        .filter_map(|m| m.parent().map(Path::to_path_buf))
        .filter(|d| d.as_path() != canon_ws_root.as_path())
        .collect();
    let explicit_owned = explicit_paths.to_vec();
    let exclude_clone = exclude_matcher.clone();
    let excluded_subws_hook = std::sync::Arc::clone(&excluded_subws);

    let mut builder = workspace_walk_builder(canon_ws_root.as_path(), true);
    builder.parents(true).sort_by_file_name(|a, b| a.cmp(b));

    builder.filter_entry(move |entry| {
        let p = entry.path();
        if p == ws_root_clone.as_path() {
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
        let can_dir = if entry.path_is_symlink() {
            let Ok(contained) = ws_root_clone.contain(p) else {
                return false;
            };
            contained.into_path_buf()
        } else {
            p.to_path_buf()
        };
        let Ok(rel) = can_dir.strip_prefix(ws_root_clone.as_path()) else {
            return false;
        };
        let rel_unix = normalize_rel_path_unix(&rel.to_string_lossy());
        let explicitly_targeted = explicit_owned
            .iter()
            .any(|ep| ep.starts_with(&can_dir) || can_dir.starts_with(ep));
        if (rel_unix == "tests" || rel_unix.starts_with("tests/")) && !explicitly_targeted {
            return false;
        }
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
            if let Ok(contained) = ws_root_clone.contain(&cand_manifest)
                && contained.as_path().is_file()
                && read_toml_doc(contained.as_path())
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

    let mut walked_manifests: Vec<(PathBuf, PathBuf)> = Vec::new();
    for dent in builder.build().flatten() {
        if dent.file_name() != "Cargo.toml" {
            continue;
        }
        if !dent
            .file_type()
            .is_some_and(|ft| ft.is_file() || ft.is_symlink())
        {
            continue;
        }
        let p = dent.path();
        let Some(parent_dir) = p.parent() else {
            continue;
        };
        if parent_dir == canon_ws_root.as_path() {
            continue;
        }
        if !dent.path_is_symlink() && known_manifests.contains(p) {
            continue;
        }
        if let Ok(contained) = canon_ws_root.contain(p)
            && contained.as_path().is_file()
            && !known_manifests.contains(contained.as_path())
        {
            walked_manifests.push((parent_dir.to_path_buf(), contained.into_path_buf()));
        }
    }

    walked_manifests.sort_by(|(a_dir, a_mf), (b_dir, b_mf)| {
        a_dir
            .components()
            .count()
            .cmp(&b_dir.components().count())
            .then_with(|| a_dir.cmp(b_dir))
            .then_with(|| a_mf.cmp(b_mf))
    });
    for (can_dir, manifest) in walked_manifests {
        if nested_crate_roots
            .iter()
            .any(|root| can_dir != *root && can_dir.starts_with(root))
        {
            continue;
        }
        nested_crate_roots.push(can_dir);
        found_set.insert(manifest);
    }

    for ep in explicit_paths {
        if !ep.starts_with(canon_ws_root.as_path()) {
            continue;
        }
        let mut cur = if ep.is_dir() {
            Some(ep.as_path())
        } else {
            ep.parent()
        };
        while let Some(d) = cur {
            if d == canon_ws_root.as_path() || !d.starts_with(canon_ws_root.as_path()) {
                break;
            }
            let cand_manifest = d.join("Cargo.toml");
            if let Ok(contained) = canon_ws_root.contain(&cand_manifest)
                && contained.as_path().is_file()
                && !known_manifests.contains(contained.as_path())
            {
                found_set.insert(contained.into_path_buf());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_slash_member_patterns_match_both_claims_and_discovery() {
        let td = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = td.path().join("ws");
        fs::create_dir_all(ws_dir.join("crates/alpha/src")).expect("mkdir alpha");
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"./crates/alpha/\"]\n",
        )
        .expect("write root Cargo.toml");
        fs::write(
            ws_dir.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        )
        .expect("write alpha Cargo.toml");
        fs::write(ws_dir.join("crates/alpha/src/lib.rs"), "pub fn ok() {}\n")
            .expect("write lib.rs");

        let canon_ws = CanonicalRoot::try_new(&ws_dir).expect("canon ws");
        let root_manifest = canon_ws.as_path().join("Cargo.toml");
        let root_doc = read_toml_doc(&root_manifest).expect("parse root");
        let ws_tbl = root_doc
            .get("workspace")
            .and_then(Item::as_table_like)
            .expect("workspace table");

        assert!(
            static_workspace_claims_member(
                canon_ws.as_path(),
                ws_tbl,
                &canon_ws.as_path().join("crates/alpha")
            ),
            "`./crates/alpha/` must match `crates/alpha` when walking upward"
        );

        let members = discover_static_member_manifests(
            &canon_ws,
            &root_manifest,
            &root_doc,
            &root_manifest,
            None,
        );
        assert_eq!(
            members,
            vec![canon_ws.as_path().join("crates/alpha/Cargo.toml")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn static_discovery_rejects_escaping_target_and_member_symlinks_and_warns_on_malformed_nested()
    {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(ws_dir.join("broken_nested")).expect("mkdir broken_nested");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let outside_rs = outside.join("secret.rs");
        fs::write(&outside_rs, "pub fn secret() {}\n").expect("write secret");
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\nbuild = \"custom_build.rs\"\n\n[lib]\npath = \"src/escaped.rs\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(ws_dir.join("custom_build.rs"), "fn main() {}\n").expect("write build script");
        symlink(&outside_rs, ws_dir.join("src/escaped.rs")).expect("symlink target");
        fs::write(ws_dir.join("broken_nested/Cargo.toml"), "[package\nbad =")
            .expect("write bad toml");

        let mut cached_rustc = None;
        let mut warnings = Vec::new();
        let manifest = fs::canonicalize(ws_dir.join("Cargo.toml")).expect("canon manifest");
        let ws = build_from_static_manifests(
            &manifest,
            &DiscoveryOptions {
                ignore_clippy_conf_dir: true,
                ..Default::default()
            },
            &mut cached_rustc,
            &mut warnings,
        )
        .expect("static discovery succeeds");

        assert_eq!(ws.packages.len(), 1);
        assert!(
            ws.packages[0]
                .targets
                .iter()
                .all(|t| t.kind == TargetKind::CustomBuild),
            "escaping lib symlink must be excluded while custom_build.rs stays: {:?}",
            ws.packages[0].targets
        );
        assert!(
            ws.warnings
                .iter()
                .any(|w| w.contains("escapes workspace root")),
            "expected escape warning: {:?}",
            ws.warnings
        );
        assert!(
            ws.warnings
                .iter()
                .any(|w| w.contains("malformed nested manifest")),
            "expected malformed nested manifest warning: {:?}",
            ws.warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn static_workspace_rejects_escaping_literal_and_glob_members_and_target_dir_symlinks() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("crates/good/src")).expect("mkdir good");
        fs::create_dir_all(ws_dir.join("crates/escaped_manifest/src"))
            .expect("mkdir escaped_manifest");
        fs::create_dir_all(outside.join("ext_literal/src")).expect("mkdir ext_literal");
        fs::create_dir_all(outside.join("ext_glob_dir/src")).expect("mkdir ext_glob_dir");
        fs::create_dir_all(outside.join("ext_manifest/src")).expect("mkdir ext_manifest");
        fs::create_dir_all(outside.join("ext_tests")).expect("mkdir ext_tests");

        fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/good\", \"escaped_literal\", \"crates/*\"]\n",
        )
        .expect("write root Cargo.toml");
        fs::write(
            ws_dir.join("crates/good/Cargo.toml"),
            "[package]\nname = \"good\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        )
        .expect("write good Cargo.toml");
        fs::write(ws_dir.join("crates/good/src/lib.rs"), "pub fn good() {}\n")
            .expect("write good lib.rs");

        for (dir_name, pkg_name) in [
            ("ext_literal", "ext_literal"),
            ("ext_glob_dir", "ext_glob_dir"),
            ("ext_manifest", "ext_manifest"),
        ] {
            fs::write(
                outside.join(dir_name).join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n"
                ),
            )
            .expect("write outside Cargo.toml");
            fs::write(
                outside.join(dir_name).join("src/lib.rs"),
                "pub fn leaked() {}\n",
            )
            .expect("write outside lib.rs");
        }
        fs::write(
            outside.join("ext_tests/secret_canary.rs"),
            "fn canary() {}\n",
        )
        .expect("write secret canary test");

        symlink(outside.join("ext_literal"), ws_dir.join("escaped_literal"))
            .expect("symlink literal member");
        symlink(
            outside.join("ext_glob_dir"),
            ws_dir.join("crates/escaped_glob_dir"),
        )
        .expect("symlink glob dir member");
        symlink(
            outside.join("ext_manifest/Cargo.toml"),
            ws_dir.join("crates/escaped_manifest/Cargo.toml"),
        )
        .expect("symlink glob manifest");
        symlink(outside.join("ext_tests"), ws_dir.join("crates/good/tests"))
            .expect("symlink tests target dir");

        let mut cached_rustc = None;
        let mut warnings = Vec::new();
        let manifest = fs::canonicalize(ws_dir.join("Cargo.toml")).expect("canon root manifest");
        let ws = build_from_static_manifests(
            &manifest,
            &DiscoveryOptions {
                ignore_clippy_conf_dir: true,
                ..Default::default()
            },
            &mut cached_rustc,
            &mut warnings,
        )
        .expect("static workspace discovery succeeds");

        let names: Vec<&str> = ws.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["good"],
            "only in-workspace member `good` must be discovered: {names:?}"
        );
        assert!(
            ws.packages[0]
                .targets
                .iter()
                .all(|t| t.kind == TargetKind::Lib),
            "symlinked `tests/` outside workspace must not contribute targets: {:?}",
            ws.packages[0].targets
        );
        assert!(
            ws.warnings
                .iter()
                .any(|w| w.contains("escaped_literal") && w.contains("escapes workspace root")),
            "expected escape warning for literal member symlink: {:?}",
            ws.warnings
        );
        assert!(
            ws.warnings
                .iter()
                .any(|w| w.contains("escaped_glob_dir") && w.contains("escapes workspace root")),
            "expected escape warning for glob directory symlink: {:?}",
            ws.warnings
        );
        assert!(
            ws.warnings
                .iter()
                .any(|w| w.contains("escaped_manifest") && w.contains("escapes workspace root")),
            "expected escape warning for glob manifest symlink: {:?}",
            ws.warnings
        );
        assert!(
            ws.warnings
                .iter()
                .any(|w| w.contains("target directory") && w.contains("escapes workspace root")),
            "expected escape warning for symlinked `tests` target dir: {:?}",
            ws.warnings
        );
        assert!(
            ws.warnings.iter().all(|w| !w.contains("secret_canary.rs")),
            "escaping target dir must not be traversed or leak external filenames into warnings: {:?}",
            ws.warnings
        );
    }

    #[test]
    fn collect_nested_manifests_walk_prunes_ascii_earlier_children_and_rejects_escapes() {
        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("crates/member/src/deep/sub")).expect("mkdir member");
        fs::create_dir_all(ws_dir.join("examples/tool/src")).expect("mkdir tool");
        fs::create_dir_all(ws_dir.join("subws/AAA/src")).expect("mkdir subws/AAA");
        fs::create_dir_all(ws_dir.join("subws/zzz/src")).expect("mkdir subws/zzz");
        fs::create_dir_all(outside.join("ext_pkg/src")).expect("mkdir ext_pkg");

        fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/member\"]\n",
        )
        .expect("write root Cargo.toml");
        fs::write(
            ws_dir.join("crates/member/Cargo.toml"),
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write member");
        fs::write(
            ws_dir.join("crates/member/src/deep/sub/mod.rs"),
            "pub fn f() {}\n",
        )
        .expect("write mod.rs");
        fs::write(
            ws_dir.join("examples/tool/Cargo.toml"),
            "[package]\nname = \"tool\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write tool");
        fs::write(
            ws_dir.join("subws/Cargo.toml"),
            "[workspace]\nmembers = [\"AAA\", \"zzz\"]\n",
        )
        .expect("write subws");
        fs::write(
            ws_dir.join("subws/AAA/Cargo.toml"),
            "[package]\nname = \"aaa\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write subws/AAA");
        fs::write(
            ws_dir.join("subws/zzz/Cargo.toml"),
            "[package]\nname = \"zzz\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write subws/zzz");
        fs::write(
            outside.join("ext_pkg/Cargo.toml"),
            "[package]\nname = \"ext_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("write ext_pkg");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::create_dir_all(ws_dir.join("nested_escape")).expect("mkdir nested_escape");
            fs::create_dir_all(ws_dir.join("alias_nested")).expect("mkdir alias_nested");
            symlink(
                outside.join("ext_pkg/Cargo.toml"),
                ws_dir.join("nested_escape/Cargo.toml"),
            )
            .expect("symlink escaping manifest");
            symlink(outside.join("ext_pkg"), ws_dir.join("escaped_dir"))
                .expect("symlink escaping dir");
            symlink(
                ws_dir.join("examples/tool/Cargo.toml"),
                ws_dir.join("alias_nested/Cargo.toml"),
            )
            .expect("symlink in-ws manifest");
        }

        let canon_ws = CanonicalRoot::try_new(&ws_dir).expect("canon ws");
        let mut known = BTreeSet::new();
        known.insert(
            canon_ws
                .contain("crates/member/Cargo.toml")
                .expect("member")
                .into_path_buf(),
        );
        let (found, excluded) = collect_nested_manifests_walk(
            &canon_ws,
            &WorkspaceExcludeMatcher::default(),
            &[],
            &known,
        );
        assert!(excluded.is_empty());
        assert_eq!(
            found,
            vec![
                canon_ws
                    .contain("examples/tool/Cargo.toml")
                    .expect("tool")
                    .into_path_buf(),
                canon_ws
                    .contain("subws/Cargo.toml")
                    .expect("subws")
                    .into_path_buf(),
            ],
            "nested walk must return deterministic outer manifests, prune ASCII-earlier children, and reject escaping symlinks"
        );
    }
}
