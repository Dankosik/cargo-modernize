//! Workspace and package discovery, `RUSTUP_AUTO_INSTALL=0` subprocess protection,
//! `cargo metadata` primary path, static `toml_edit` fallback, and MSRV/edition/`[lints]`
//! resolution.

mod static_manifest;
mod toolchain;

#[cfg(test)]
pub(crate) use self::static_manifest::parse_workspace_dependencies_table as parse_ws_deps_for_test;
use self::static_manifest::{
    build_from_static_manifests, discover_standalone_nested_packages,
    load_static_guideline_packages, parse_workspace_dependencies_table,
};
use crate::context::TargetKind;
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{WorkspaceManifestContext, normalize_toml_value};
use crate::syntax_adapter::{RustEdition, Utf8BomText};
use globset::{Glob, GlobSet, GlobSetBuilder};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use toml_edit::{DocumentMut, Item, TableLike, Value};

/// Options controlling workspace discovery and version resolution.
#[derive(Debug, Clone, Default)]
pub struct DiscoveryOptions {
    /// Explicit `--manifest-path` if supplied on CLI.
    pub manifest_path: Option<PathBuf>,
    /// Working directory to start discovery from (defaults to `env::current_dir()`).
    pub cwd: Option<PathBuf>,
    /// Explicit positional `<paths>` passed on CLI (used to include `[workspace].exclude`d subcrates when explicitly targeted).
    pub explicit_target_paths: Vec<PathBuf>,
    /// Explicit `--assume-rust-version 1.NN` override.
    pub assume_rust_version: Option<RustMinorVersion>,
    /// Ignore `CLIPPY_CONF_DIR` environment variable (used by isolated tests).
    pub ignore_clippy_conf_dir: bool,
    /// Optional override for `cargo` binary path (defaults to `CARGO_MODERNIZE_CARGO_BIN` or `"cargo"`).
    pub cargo_bin: Option<PathBuf>,
    /// Optional override for `rustc` binary path (defaults to `CARGO_MODERNIZE_RUSTC_BIN` or `"rustc"`).
    pub rustc_bin: Option<PathBuf>,
}

/// Provenance of a package's effective Rust version for `basis:` lines.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VersionBasis {
    pub version: RustMinorVersion,
    pub reliable: bool,
    pub source_label: String,
}

/// Discovered Cargo target (`lib`, `proc-macro`, `bin`, `test`, `example`, `bench`, `custom-build`).
#[derive(Debug, Clone)]
pub(crate) struct TargetModel {
    pub name: String,
    pub kind: TargetKind,
    pub src_path: PathBuf,
    pub edition: RustEdition,
    /// Cargo `required-features` gating this target.
    pub required_features: Vec<String>,
}

/// Discovered workspace member or standalone nested package with resolved MSRV, edition, dependencies, `[lints]`, and targets.
#[derive(Debug, Clone)]
pub struct PackageModel {
    pub(crate) id: String,
    pub name: String,
    pub manifest_path: PathBuf,
    pub pkg_dir: PathBuf,
    /// True when part of the enclosing `[workspace].members`; false for standalone nested crates/sub-workspaces.
    pub is_workspace_member: bool,
    pub edition: RustEdition,
    pub basis: VersionBasis,
    pub(crate) publish_is_false: bool,
    pub(crate) has_links: bool,
    pub(crate) prefer_core_prefix: bool,
    pub(crate) manifest_forbids_unsafe_code: bool,
    pub(crate) manifest_allowed_clippy_lints: BTreeSet<String>,
    pub(crate) normal_dep_renames: Arc<BTreeMap<String, String>>,
    pub(crate) dev_dep_renames: Arc<BTreeMap<String, String>>,
    pub(crate) build_dep_renames: Arc<BTreeMap<String, String>>,
    pub(crate) normal_known_deps: Arc<BTreeSet<String>>,
    pub(crate) dev_known_deps: Arc<BTreeSet<String>>,
    pub(crate) build_known_deps: Arc<BTreeSet<String>>,
    /// Cargo `[features]` map (`feature_name -> enabled entries`) used to resolve transitive
    /// `feature = "std"` implications in `ConditionalNoStd` crates.
    pub(crate) features: Arc<BTreeMap<String, Vec<String>>>,
    pub(crate) targets: Vec<TargetModel>,
}

impl PackageModel {
    pub(crate) fn dep_renames_for(
        &self,
        kind: TargetKind,
        under_cfg_test: bool,
    ) -> &Arc<BTreeMap<String, String>> {
        if under_cfg_test
            && matches!(
                kind,
                TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin
            )
        {
            return &self.dev_dep_renames;
        }
        match kind {
            TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin => &self.normal_dep_renames,
            TargetKind::Test | TargetKind::Example | TargetKind::Bench => &self.dev_dep_renames,
            TargetKind::CustomBuild => &self.build_dep_renames,
        }
    }

    pub(crate) fn dev_dep_renames_for(&self, kind: TargetKind) -> &Arc<BTreeMap<String, String>> {
        match kind {
            TargetKind::CustomBuild => &self.build_dep_renames,
            _ => &self.dev_dep_renames,
        }
    }

    pub(crate) fn known_deps_for(
        &self,
        kind: TargetKind,
        under_cfg_test: bool,
    ) -> &Arc<BTreeSet<String>> {
        if under_cfg_test
            && matches!(
                kind,
                TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin
            )
        {
            return &self.dev_known_deps;
        }
        match kind {
            TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin => &self.normal_known_deps,
            TargetKind::Test | TargetKind::Example | TargetKind::Bench => &self.dev_known_deps,
            TargetKind::CustomBuild => &self.build_known_deps,
        }
    }

    pub(crate) fn dev_known_deps_for(&self, kind: TargetKind) -> &Arc<BTreeSet<String>> {
        match kind {
            TargetKind::CustomBuild => &self.build_known_deps,
            _ => &self.dev_known_deps,
        }
    }
}

/// Compiled `[workspace].exclude` matcher supporting both literal prefixes and globs (`examples/*`).
#[derive(Debug, Clone, Default)]
pub(crate) struct WorkspaceExcludeMatcher {
    globs: GlobSet,
    prefixes: Vec<String>,
}

impl WorkspaceExcludeMatcher {
    pub(crate) fn from_root_doc(root_doc: Option<&DocumentMut>) -> Self {
        let ws_tbl = root_doc
            .and_then(|d| d.get("workspace"))
            .and_then(Item::as_table_like);
        Self::from_workspace_table(ws_tbl)
    }

    pub(super) fn from_workspace_table(ws_tbl: Option<&dyn TableLike>) -> Self {
        let Some(arr) = ws_tbl
            .and_then(|w| w.get("exclude"))
            .and_then(Item::as_array)
        else {
            return Self::default();
        };
        let mut builder = GlobSetBuilder::new();
        let mut prefixes = Vec::new();
        for v in arr.iter().filter_map(Value::as_str) {
            let norm = v.trim().trim_start_matches("./").trim_end_matches('/');
            if norm.is_empty() {
                continue;
            }
            if let Ok(g) = Glob::new(norm) {
                builder.add(g);
            }
            if let Ok(g_sub) = Glob::new(&format!("{norm}/**")) {
                builder.add(g_sub);
            }
            if !norm.contains(['*', '?', '[']) {
                prefixes.push(norm.to_string());
            }
        }
        Self {
            globs: builder.build().unwrap_or_default(),
            prefixes,
        }
    }

    pub(crate) fn is_excluded_rel_unix(&self, rel_unix: &str) -> bool {
        if rel_unix.is_empty() {
            return false;
        }
        self.prefixes.iter().any(|p| {
            rel_unix
                .strip_prefix(p.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }) || self.globs.is_match(rel_unix)
    }

    pub(crate) fn is_excluded_under(&self, ws_root: &Path, abs_path: &Path) -> bool {
        let Ok(rel) = abs_path.strip_prefix(ws_root) else {
            return false;
        };
        let rel_unix = rel.to_string_lossy().replace('\\', "/");
        self.is_excluded_rel_unix(&rel_unix)
    }
}

/// Finds the item whose directory is the deepest path prefix of `path` (most path components).
pub(crate) fn find_deepest_prefix<'a, T>(
    items: &'a [T],
    path: &Path,
    dir_of: impl Fn(&'a T) -> &'a Path,
) -> Option<(usize, &'a T)> {
    items
        .iter()
        .enumerate()
        .filter(|(_, item)| path.starts_with(dir_of(item)))
        .max_by_key(|(_, item)| dir_of(item).components().count())
}

/// Complete resolved workspace model.
#[derive(Debug, Clone)]
pub struct WorkspaceModel {
    pub workspace_root: PathBuf,
    pub root_manifest_path: PathBuf,
    pub vcs_root: Option<PathBuf>,
    pub used_static_manifest: bool,
    pub(crate) exclude_matcher: WorkspaceExcludeMatcher,
    /// Non-`vendor` directories listed in `[workspace].exclude` whose `Cargo.toml` defines a
    /// standalone nested `[workspace]` (skipped unless explicitly targeted via CLI `<paths>`).
    pub excluded_subworkspaces: Vec<String>,
    pub packages: Vec<PackageModel>,
    pub(crate) manifest_ctx: WorkspaceManifestContext,
    pub warnings: Vec<String>,
}

/// Deduplicated `(msrv, edition)` target bound for a single workspace member in `guidelines list`.
pub type GuidelineMemberBound = (Option<RustMinorVersion>, Option<RustEdition>);

impl WorkspaceModel {
    /// Checks whether `abs_path` falls under a `[workspace].exclude` prefix or glob.
    pub(crate) fn is_excluded_path(&self, abs_path: &Path) -> bool {
        self.exclude_matcher
            .is_excluded_under(&self.workspace_root, abs_path)
    }

    /// Fast member-aware `(msrv, edition)` pair discovery for `guidelines list` without spawning
    /// `cargo metadata`: returns deduplicated per-member pairs so heterogeneous workspaces
    /// (`1.98/ed2021` + `1.85/ed2024`) never synthesize an unattainable `(1.98, 2024)` combination.
    ///
    /// Returns an error when the caller explicitly supplied `--manifest-path` or `-p <pkg>` that
    /// cannot be resolved, instead of silently widening the catalog to all rules.
    pub fn try_detect_guidelines_member_bounds(
        opts: &DiscoveryOptions,
        selected_packages: &[String],
        need_msrv: bool,
        need_edition: bool,
    ) -> Result<Vec<GuidelineMemberBound>, crate::error::ModernizeError> {
        if !need_msrv && !need_edition {
            return Ok(Vec::new());
        }
        let (start_dir, nearest_manifest) = match resolve_start_and_manifest(opts) {
            Ok(pair) => pair,
            Err(err) => {
                if opts.manifest_path.is_some() || !selected_packages.is_empty() {
                    return Err(crate::error::ModernizeError::Workspace(err));
                }
                return Ok(Vec::new());
            }
        };
        let (workspace_root, packages) = match load_static_guideline_packages(&nearest_manifest) {
            Ok(pair) => pair,
            Err(err) => {
                if opts.manifest_path.is_some() || !selected_packages.is_empty() {
                    return Err(crate::error::ModernizeError::Workspace(err));
                }
                return Ok(Vec::new());
            }
        };
        if packages.is_empty() {
            if !selected_packages.is_empty() {
                return Err(crate::error::ModernizeError::Usage(format!(
                    "package `{}` not found in workspace",
                    selected_packages[0]
                )));
            }
            return Ok(Vec::new());
        }

        let canon_cwd = opts
            .cwd
            .as_ref()
            .map(|c| c.canonicalize().unwrap_or_else(|_| c.clone()))
            .unwrap_or(start_dir);
        let canon_ws_root = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.clone());

        let selected: Vec<&static_manifest::StaticGuidelinePkg> = if !selected_packages.is_empty() {
            packages
                .iter()
                .filter(|p| selected_packages.iter().any(|req| req == &p.name))
                .collect()
        } else if packages.len() > 1 && canon_cwd != canon_ws_root {
            find_deepest_prefix(&packages, &canon_cwd, |pkg| pkg.pkg_dir.as_path())
                .map(|(_, p)| vec![p])
                .unwrap_or_else(|| packages.iter().collect())
        } else {
            packages.iter().collect()
        };

        let pkgs: Vec<&static_manifest::StaticGuidelinePkg> = if !selected_packages.is_empty() {
            let missing: Vec<&str> = selected_packages
                .iter()
                .filter(|req| !selected.iter().any(|p| &p.name == *req))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                let ws = Self::discover(opts)?;
                for req in selected_packages {
                    if !ws.packages.iter().any(|p| &p.name == req) {
                        let available: Vec<&str> =
                            ws.packages.iter().map(|p| p.name.as_str()).collect();
                        return Err(crate::error::ModernizeError::Usage(format!(
                            "package `{req}` not found in workspace (available: {})",
                            available.join(", ")
                        )));
                    }
                }
                let mut pairs = BTreeSet::new();
                for p in ws
                    .packages
                    .iter()
                    .filter(|p| selected_packages.iter().any(|req| req == &p.name))
                {
                    pairs.insert((
                        need_msrv.then_some(p.basis.version),
                        need_edition.then_some(p.edition),
                    ));
                }
                return Ok(pairs.into_iter().collect());
            }
            selected
        } else if selected.is_empty() {
            packages.iter().collect()
        } else {
            selected
        };

        if !need_msrv {
            let mut pairs = BTreeSet::new();
            for p in &pkgs {
                pairs.insert((None, need_edition.then_some(p.edition)));
            }
            return Ok(pairs.into_iter().collect());
        }

        let vcs_root = find_vcs_root(&workspace_root);
        let ceiling = search_ceiling(&workspace_root, vcs_root.as_deref());
        let mut cached_rustc = None;
        let mut warnings = Vec::new();
        let mut ctx = DiscoveryCtx::new(
            &workspace_root,
            &ceiling,
            opts,
            &mut cached_rustc,
            &mut warnings,
        );
        let mut pairs = BTreeSet::new();
        for pkg in &pkgs {
            let msrv = ctx
                .resolve_package_basis(&pkg.name, &pkg.pkg_dir, pkg.pkg_rv, pkg.publish_is_false)
                .map(|b| b.version)
                .ok()
                .or(opts.assume_rust_version);
            pairs.insert((msrv, need_edition.then_some(pkg.edition)));
        }
        Ok(pairs.into_iter().collect())
    }

    /// Best-effort wrapper around `try_detect_guidelines_member_bounds` returning an empty list on error.
    pub fn detect_guidelines_member_bounds(
        opts: &DiscoveryOptions,
        selected_packages: &[String],
        need_msrv: bool,
        need_edition: bool,
    ) -> Vec<(Option<RustMinorVersion>, Option<RustEdition>)> {
        Self::try_detect_guidelines_member_bounds(opts, selected_packages, need_msrv, need_edition)
            .unwrap_or_default()
    }

    /// Fast static-manifest MSRV & edition detection for `guidelines list` without spawning
    /// `cargo metadata` or scanning dependencies, targets, or standalone nested crates.
    pub fn detect_guidelines_bounds(
        opts: &DiscoveryOptions,
        selected_packages: &[String],
        need_msrv: bool,
        need_edition: bool,
    ) -> (Option<RustMinorVersion>, Option<RustEdition>) {
        let pairs =
            Self::detect_guidelines_member_bounds(opts, selected_packages, need_msrv, need_edition);
        let max_msrv = pairs.iter().filter_map(|p| p.0).max();
        let max_ed = pairs.iter().filter_map(|p| p.1).max();
        (max_msrv, max_ed)
    }

    /// Discovers the workspace, resolving MSRV, edition, dependencies, and targets safely.
    pub fn discover(opts: &DiscoveryOptions) -> Result<Self, crate::error::ModernizeError> {
        Self::discover_inner(opts).map_err(crate::error::ModernizeError::Workspace)
    }

    fn discover_inner(opts: &DiscoveryOptions) -> Result<Self, String> {
        let (start_dir, nearest_manifest) = resolve_start_and_manifest(opts)?;

        let mut warnings = Vec::new();
        let mut cached_rustc: Option<Result<(RustMinorVersion, String), String>> = None;

        // Try `cargo metadata --no-deps --offline --format-version 1` with `RUSTUP_AUTO_INSTALL=0` first.
        match run_cargo_metadata(&nearest_manifest, &start_dir, opts) {
            Ok(meta) => build_from_cargo_metadata(meta, opts, &mut cached_rustc, &mut warnings),
            Err(meta_err) => {
                let concise = first_non_empty_line(&meta_err);
                warnings.push(format!(
                    "cargo metadata unavailable ({concise}); using static Cargo.toml analysis"
                ));
                build_from_static_manifests(
                    &nearest_manifest,
                    opts,
                    &mut cached_rustc,
                    &mut warnings,
                )
            }
        }
    }
}

fn resolve_start_and_manifest(opts: &DiscoveryOptions) -> Result<(PathBuf, PathBuf), String> {
    let start_dir = match (&opts.manifest_path, &opts.cwd) {
        (Some(mp), _) => {
            if !mp.is_file() {
                return Err(format!("manifest path `{}` does not exist", mp.display()));
            }
            let can = mp.canonicalize().unwrap_or_else(|_| mp.clone());
            can.parent()
                .ok_or_else(|| format!("invalid manifest path `{}`", mp.display()))?
                .to_path_buf()
        }
        (None, Some(c)) => c.canonicalize().unwrap_or_else(|_| c.clone()),
        (None, None) => env::current_dir()
            .map_err(|e| format!("failed to determine current directory: {e}"))?
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from(".")),
    };

    let nearest_manifest = match opts.manifest_path.as_ref() {
        Some(m) => m.canonicalize().unwrap_or_else(|_| m.clone()),
        None => find_nearest_cargo_toml(&start_dir)?,
    };

    Ok((start_dir, nearest_manifest))
}

pub(super) struct DiscoveryCtx<'a> {
    pub(super) workspace_root: &'a Path,
    pub(super) ceiling: &'a Path,
    pub(super) opts: &'a DiscoveryOptions,
    pub(super) cached_rustc: &'a mut Option<Result<(RustMinorVersion, String), String>>,
    pub(super) warnings: &'a mut Vec<String>,
    pub(super) clippy_dir_cache: FxHashMap<PathBuf, Option<(RustMinorVersion, PathBuf)>>,
    pub(super) toolchain_dir_cache: FxHashMap<PathBuf, Option<toolchain::ToolchainSpec>>,
}

impl<'a> DiscoveryCtx<'a> {
    pub(super) fn new(
        workspace_root: &'a Path,
        ceiling: &'a Path,
        opts: &'a DiscoveryOptions,
        cached_rustc: &'a mut Option<Result<(RustMinorVersion, String), String>>,
        warnings: &'a mut Vec<String>,
    ) -> Self {
        Self {
            workspace_root,
            ceiling,
            opts,
            cached_rustc,
            warnings,
            clippy_dir_cache: FxHashMap::default(),
            toolchain_dir_cache: FxHashMap::default(),
        }
    }
}

#[derive(Default)]
pub(super) struct DepBuckets {
    pub(super) normal_renames: BTreeMap<String, String>,
    pub(super) dev_renames: BTreeMap<String, String>,
    pub(super) build_renames: BTreeMap<String, String>,
    pub(super) normal_known: BTreeSet<String>,
    pub(super) dev_known: BTreeSet<String>,
    pub(super) build_known: BTreeSet<String>,
}

#[derive(Clone, Copy)]
pub(super) enum DepSectionKind {
    Normal,
    Dev,
    Build,
}

impl DepBuckets {
    pub(super) fn record(&mut self, kind: DepSectionKind, local_alias: String, real_pkg: String) {
        let renamed = local_alias != real_pkg;
        match kind {
            DepSectionKind::Normal => {
                self.normal_known.insert(local_alias.clone());
                self.normal_known.insert(real_pkg.clone());
                self.dev_known.insert(local_alias.clone());
                self.dev_known.insert(real_pkg.clone());
                if renamed {
                    self.normal_renames
                        .insert(local_alias.clone(), real_pkg.clone());
                    self.dev_renames.insert(local_alias, real_pkg);
                }
            }
            DepSectionKind::Dev => {
                self.dev_known.insert(local_alias.clone());
                self.dev_known.insert(real_pkg.clone());
                if renamed {
                    self.dev_renames.insert(local_alias, real_pkg);
                }
            }
            DepSectionKind::Build => {
                self.build_known.insert(local_alias.clone());
                self.build_known.insert(real_pkg.clone());
                if renamed {
                    self.build_renames.insert(local_alias, real_pkg);
                }
            }
        }
    }
}

pub(super) fn first_non_empty_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("subprocess failed")
        .to_string()
}

fn find_nearest_cargo_toml(start_dir: &Path) -> Result<PathBuf, String> {
    let mut cur = Some(start_dir);
    while let Some(d) = cur {
        let cand = d.join("Cargo.toml");
        if cand.is_file() {
            return Ok(cand);
        }
        cur = d.parent();
    }
    Err(format!(
        "could not find `Cargo.toml` in `{}` or any parent directory",
        start_dir.display()
    ))
}

/// Searches upward for `.jj` (directory) or `.git` (directory or git-worktree/submodule file).
pub(crate) fn find_vcs_root(start_dir: &Path) -> Option<PathBuf> {
    let mut cur = Some(start_dir);
    while let Some(d) = cur {
        if d.join(".jj").is_dir() || d.join(".git").exists() {
            return Some(d.to_path_buf());
        }
        cur = d.parent();
    }
    None
}

/// Upper bound directory for searching `clippy.toml` and `rust-toolchain[.toml]` (`max(workspace_root, vcs_root)`).
pub(super) fn search_ceiling(workspace_root: &Path, vcs_root: Option<&Path>) -> PathBuf {
    if let Some(vcs) = vcs_root
        && workspace_root.starts_with(vcs)
    {
        return vcs.to_path_buf();
    }
    workspace_root.to_path_buf()
}

fn run_cargo_metadata(
    manifest_path: &Path,
    cwd: &Path,
    opts: &DiscoveryOptions,
) -> Result<cargo_metadata::Metadata, String> {
    let cargo_bin = opts
        .cargo_bin
        .clone()
        .or_else(|| env::var_os("CARGO_MODERNIZE_CARGO_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("cargo"));

    let out = Command::new(&cargo_bin)
        .current_dir(cwd)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .arg("--manifest-path")
        .arg(manifest_path)
        .output()
        .map_err(|e| format!("failed to spawn `{}`: {e}", cargo_bin.display()))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(stderr.trim().to_string());
    }

    serde_json::from_slice::<cargo_metadata::Metadata>(&out.stdout)
        .map_err(|e| format!("invalid cargo metadata JSON: {e}"))
}

// ============================================================================
// Path A: Build `WorkspaceModel` from `cargo metadata` + `toml_edit` `[lints]`
// ============================================================================

fn build_from_cargo_metadata(
    meta: cargo_metadata::Metadata,
    opts: &DiscoveryOptions,
    cached_rustc: &mut Option<Result<(RustMinorVersion, String), String>>,
    warnings: &mut Vec<String>,
) -> Result<WorkspaceModel, String> {
    let raw_ws_root = meta.workspace_root.into_std_path_buf();
    let workspace_root = raw_ws_root.canonicalize().unwrap_or(raw_ws_root);
    let root_manifest_path = workspace_root.join("Cargo.toml");
    let vcs_root = find_vcs_root(&workspace_root);
    let ceiling = search_ceiling(&workspace_root, vcs_root.as_deref());

    let root_doc = read_toml_doc(&root_manifest_path).ok();
    let (ws_prefer_core, ws_allowed_clippy, ws_forbids_unsafe) = extract_lints_summary(
        root_doc
            .as_ref()
            .and_then(|d| d.get("workspace"))
            .and_then(Item::as_table_like)
            .and_then(|w| w.get("lints")),
    );

    let mut ctx = DiscoveryCtx::new(&workspace_root, &ceiling, opts, cached_rustc, warnings);

    let member_ids: BTreeSet<_> = meta.workspace_members.iter().cloned().collect();
    let mut packages = Vec::new();

    for pkg in meta.packages {
        if !member_ids.contains(&pkg.id) {
            continue;
        }
        let raw_mp = pkg.manifest_path.into_std_path_buf();
        let manifest_path = raw_mp.canonicalize().unwrap_or(raw_mp);
        let pkg_dir = manifest_path
            .parent()
            .unwrap_or(&workspace_root)
            .to_path_buf();

        let edition = parse_cargo_edition(pkg.edition.as_str());
        let pkg_rv = pkg.rust_version.as_ref().map(|v| {
            RustMinorVersion::new(
                u32::try_from(v.major).unwrap_or(1),
                u32::try_from(v.minor).unwrap_or(56),
            )
        });
        // In `cargo_metadata`, `publish == Some([])` means `publish = false`.
        let publish_is_false = pkg.publish.as_ref().is_some_and(Vec::is_empty);
        let has_links = pkg.links.is_some();

        let basis = ctx.resolve_package_basis(&pkg.name, &pkg_dir, pkg_rv, publish_is_false)?;

        let pkg_doc = read_toml_doc(&manifest_path).ok();
        let (prefer_core_prefix, manifest_allowed_clippy_lints, manifest_forbids_unsafe_code) =
            resolve_pkg_lints(
                pkg_doc.as_ref(),
                ws_prefer_core,
                &ws_allowed_clippy,
                ws_forbids_unsafe,
            );

        let mut deps = DepBuckets::default();
        for dep in &pkg.dependencies {
            let kind = match dep.kind {
                cargo_metadata::DependencyKind::Normal => DepSectionKind::Normal,
                cargo_metadata::DependencyKind::Development => DepSectionKind::Dev,
                cargo_metadata::DependencyKind::Build => DepSectionKind::Build,
                _ => continue,
            };
            let real_crate = dep.name.replace('-', "_");
            let local_alias = dep.rename.as_deref().unwrap_or(&dep.name).replace('-', "_");
            deps.record(kind, local_alias, real_crate);
        }

        let mut targets = Vec::new();
        for t in pkg.targets {
            let Some(tk) = classify_cargo_metadata_target(&t.kind) else {
                continue;
            };
            let raw_src = t.src_path.into_std_path_buf();
            let src_path = raw_src.canonicalize().unwrap_or(raw_src);
            targets.push(TargetModel {
                name: t.name,
                kind: tk,
                src_path,
                edition: parse_cargo_edition(t.edition.as_str()),
                required_features: t.required_features,
            });
        }

        packages.push(PackageModel {
            id: pkg.id.repr,
            name: pkg.name,
            manifest_path,
            pkg_dir,
            is_workspace_member: true,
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
            features: Arc::new(pkg.features.into_iter().collect()),
            targets,
        });
    }

    finalize_workspace_model(
        root_manifest_path,
        vcs_root,
        false,
        root_doc.as_ref(),
        packages,
        &mut ctx,
    )
}

pub(super) fn finalize_workspace_model(
    root_manifest_path: PathBuf,
    vcs_root: Option<PathBuf>,
    used_static_manifest: bool,
    root_doc: Option<&DocumentMut>,
    mut packages: Vec<PackageModel>,
    ctx: &mut DiscoveryCtx<'_>,
) -> Result<WorkspaceModel, String> {
    let exclude_matcher = WorkspaceExcludeMatcher::from_root_doc(root_doc);
    let mut excluded_subworkspaces = Vec::new();
    discover_standalone_nested_packages(
        &exclude_matcher,
        ctx,
        &mut packages,
        &mut excluded_subworkspaces,
    )?;

    if used_static_manifest && packages.is_empty() {
        return Err(format!(
            "no Cargo packages discovered in `{}`",
            ctx.workspace_root.display()
        ));
    }

    packages.sort_by(|a, b| a.manifest_path.cmp(&b.manifest_path));
    let manifest_ctx = build_workspace_manifest_ctx(root_doc, &packages);

    let mut warnings = std::mem::take(ctx.warnings);
    disambiguate_duplicate_package_warnings(&mut warnings, &packages, ctx.workspace_root);

    Ok(WorkspaceModel {
        workspace_root: ctx.workspace_root.to_path_buf(),
        root_manifest_path,
        vcs_root,
        used_static_manifest,
        exclude_matcher,
        excluded_subworkspaces,
        packages,
        manifest_ctx,
        warnings,
    })
}

fn disambiguate_duplicate_package_warnings(
    warnings: &mut [String],
    packages: &[PackageModel],
    workspace_root: &Path,
) {
    let mut paths_by_name: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for pkg in packages {
        let rel = pkg
            .manifest_path
            .strip_prefix(workspace_root)
            .unwrap_or(&pkg.manifest_path)
            .to_string_lossy()
            .replace('\\', "/");
        paths_by_name.entry(&pkg.name).or_default().push(rel);
    }
    let mut cursor_by_name: BTreeMap<String, usize> = BTreeMap::new();
    for w in warnings.iter_mut() {
        let Some(rest) = w.strip_prefix("package `") else {
            continue;
        };
        let Some(end) = rest.find('`') else {
            continue;
        };
        let name = rest[..end].to_string();
        let Some(paths) = paths_by_name.get(name.as_str()) else {
            continue;
        };
        if paths.len() <= 1 {
            continue;
        }
        let idx = cursor_by_name.entry(name.clone()).or_insert(0);
        if let Some(rel_manifest) = paths.get(*idx) {
            let tail = &rest[end + 1..];
            *w = format!("package `{name}` (`{rel_manifest}`){tail}");
        }
        *idx += 1;
    }
}

fn classify_cargo_metadata_target(kinds: &[cargo_metadata::TargetKind]) -> Option<TargetKind> {
    use cargo_metadata::TargetKind as MK;
    for k in kinds {
        match k {
            MK::ProcMacro => return Some(TargetKind::ProcMacro),
            MK::CustomBuild => return Some(TargetKind::CustomBuild),
            MK::Test => return Some(TargetKind::Test),
            MK::Example => return Some(TargetKind::Example),
            MK::Bench => return Some(TargetKind::Bench),
            MK::Bin => return Some(TargetKind::Bin),
            MK::Lib | MK::RLib | MK::DyLib | MK::CDyLib | MK::StaticLib => {
                return Some(TargetKind::Lib);
            }
            _ => {}
        }
    }
    None
}

fn parse_cargo_edition(s: &str) -> RustEdition {
    s.parse::<RustEdition>().unwrap_or(RustEdition::Edition2015)
}

pub(super) fn read_toml_doc(path: &Path) -> Result<DocumentMut, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let bom = Utf8BomText::new(&raw);
    bom.body
        .parse::<DocumentMut>()
        .map_err(|e| format!("invalid TOML in {}: {e}", path.display()))
}

pub(super) fn item_requests_workspace_inheritance(item: &Item) -> bool {
    item.as_table_like()
        .and_then(|t| t.get("workspace"))
        .and_then(Item::as_bool)
        == Some(true)
}

// ============================================================================
// `[lints]` and `WorkspaceManifestContext` helpers
// ============================================================================

pub(super) fn resolve_pkg_lints(
    pkg_doc: Option<&DocumentMut>,
    ws_prefer_core: bool,
    ws_allowed_clippy: &BTreeSet<String>,
    ws_forbids_unsafe: bool,
) -> (bool, BTreeSet<String>, bool) {
    let Some(lints_item) = pkg_doc.and_then(|d| d.get("lints")) else {
        return (false, BTreeSet::new(), false);
    };
    if item_requests_workspace_inheritance(lints_item) {
        return (ws_prefer_core, ws_allowed_clippy.clone(), ws_forbids_unsafe);
    }
    extract_lints_summary(Some(lints_item))
}

pub(super) fn extract_lints_summary(lints_item: Option<&Item>) -> (bool, BTreeSet<String>, bool) {
    let mut prefer_core = false;
    let mut allowed_clippy = BTreeSet::new();
    let mut forbids_unsafe = false;
    let Some(lints_tbl) = lints_item.and_then(Item::as_table_like) else {
        return (false, allowed_clippy, false);
    };
    if let Some(rust_tbl) = lints_tbl.get("rust").and_then(Item::as_table_like)
        && let Some(uc_val) = rust_tbl
            .get("unsafe_code")
            .or_else(|| rust_tbl.get("unsafe-code"))
    {
        let level = uc_val.as_str().or_else(|| {
            uc_val
                .as_table_like()
                .and_then(|t| t.get("level"))
                .and_then(Item::as_str)
        });
        if matches!(level, Some("forbid" | "deny")) {
            forbids_unsafe = true;
        }
    }
    let Some(clippy_tbl) = lints_tbl.get("clippy").and_then(Item::as_table_like) else {
        return (false, allowed_clippy, forbids_unsafe);
    };
    for (lint_name, val) in clippy_tbl.iter() {
        let level = val.as_str().or_else(|| {
            val.as_table_like()
                .and_then(|t| t.get("level"))
                .and_then(Item::as_str)
        });
        match level {
            Some("warn" | "deny" | "forbid") => {
                if matches!(lint_name, "std_instead_of_core" | "alloc_instead_of_core") {
                    prefer_core = true;
                }
            }
            Some("allow" | "expect") => {
                let norm = lint_name.replace('-', "_");
                allowed_clippy.insert(norm.clone());
                allowed_clippy.insert(format!("clippy::{norm}"));
            }
            _ => {}
        }
    }
    (prefer_core, allowed_clippy, forbids_unsafe)
}

fn build_workspace_manifest_ctx(
    root_doc: Option<&DocumentMut>,
    packages: &[PackageModel],
) -> WorkspaceManifestContext {
    let member_slice: Vec<&PackageModel> =
        packages.iter().filter(|p| p.is_workspace_member).collect();
    let effective_pkgs: Vec<&PackageModel> = if member_slice.is_empty() {
        packages.iter().collect()
    } else {
        member_slice
    };
    let min_workspace_msrv = effective_pkgs
        .iter()
        .map(|p| p.basis.version)
        .min()
        .unwrap_or_else(|| RustMinorVersion::new(1, 56));
    let all_msrv_reliable = effective_pkgs.iter().all(|p| p.basis.reliable);

    let Some(doc) = root_doc else {
        return WorkspaceManifestContext {
            has_workspace_table: false,
            min_workspace_msrv,
            all_msrv_reliable,
            workspace_package_values: BTreeMap::new(),
            workspace_package_path_values: BTreeMap::new(),
            workspace_dependencies: BTreeMap::new(),
        };
    };

    let ws_tbl = doc.get("workspace").and_then(Item::as_table_like);
    let has_workspace_table = ws_tbl.is_some();

    let mut workspace_package_values = BTreeMap::new();
    let mut workspace_package_path_values = BTreeMap::new();
    if let Some(wp) = ws_tbl
        .and_then(|w| w.get("package"))
        .and_then(Item::as_table)
    {
        for (k, item) in wp.iter() {
            if let Some(v) = item.as_value() {
                workspace_package_values.insert(k.to_string(), normalize_toml_value(v));
                if matches!(k, "license-file" | "readme")
                    && let Some(raw_path) = v.as_str()
                {
                    workspace_package_path_values.insert(k.to_string(), raw_path.to_string());
                }
            }
        }
    }
    let workspace_dependencies = parse_workspace_dependencies_table(
        ws_tbl
            .and_then(|w| w.get("dependencies"))
            .and_then(Item::as_table_like),
    );

    WorkspaceManifestContext {
        has_workspace_table,
        min_workspace_msrv,
        all_msrv_reliable,
        workspace_package_values,
        workspace_package_path_values,
        workspace_dependencies,
    }
}

#[cfg(test)]
mod tests {
    use super::toolchain::{
        ToolchainChannel, parse_rust_toolchain_str, parse_rustc_version_output,
    };
    use super::*;

    #[test]
    fn parses_rust_toolchain_variants_and_strips_target_triples() {
        assert_eq!(
            parse_rust_toolchain_str("1.75.0-x86_64-unknown-linux-gnu\n"),
            Some(ToolchainChannel::Numeric {
                version: RustMinorVersion::new(1, 75),
                raw: "1.75.0-x86_64-unknown-linux-gnu".to_string(),
            })
        );
        assert_eq!(
            parse_rust_toolchain_str("[toolchain]\nchannel = \"1.85\"\n"),
            Some(ToolchainChannel::Numeric {
                version: RustMinorVersion::new(1, 85),
                raw: "1.85".to_string(),
            })
        );
        assert_eq!(
            parse_rust_toolchain_str(
                "[toolchain]\nchannel = \"nightly-2023-06-01-x86_64-apple-darwin\""
            ),
            Some(ToolchainChannel::DatedNightly {
                raw: "nightly-2023-06-01-x86_64-apple-darwin".to_string(),
            })
        );
        assert_eq!(
            parse_rustc_version_output("rustc 1.102.0-nightly (abcdef 2026-10-01)"),
            Some((RustMinorVersion::new(1, 101), "1.102.0-nightly".to_string()))
        );
        assert_eq!(
            parse_rustc_version_output("rustc 1.99.0-beta.2 (abcdef 2026-09-01)"),
            Some((RustMinorVersion::new(1, 99), "1.99.0-beta.2".to_string()))
        );
    }

    #[test]
    fn parses_workspace_exclude_globs() {
        let doc = "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"examples/*\", \"fuzz\"]\n"
            .parse::<DocumentMut>()
            .unwrap();
        let matcher = WorkspaceExcludeMatcher::from_root_doc(Some(&doc));
        assert!(matcher.is_excluded_rel_unix("examples/demo"));
        assert!(matcher.is_excluded_rel_unix("examples/demo/src/main.rs"));
        assert!(matcher.is_excluded_rel_unix("fuzz"));
        assert!(matcher.is_excluded_rel_unix("fuzz/fuzz_targets/f1.rs"));
        assert!(!matcher.is_excluded_rel_unix("crates/core/src/lib.rs"));
    }
}
