//! Workspace and package discovery, `RUSTUP_AUTO_INSTALL=0` bounded subprocess protection,
//! `cargo metadata` primary path, static `toml_edit` fallback, and MSRV/edition/`[lints]`
//! resolution.

mod static_manifest;
mod toolchain;

use self::static_manifest::{
    build_from_static_manifests, discover_standalone_nested_packages,
    load_static_guideline_packages,
};
use crate::context::TargetKind;
use crate::fs_util::{MAX_FILE_BYTES, read_bounded_utf8, strip_utf8_bom};
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{
    WorkspaceManifestContext, normalize_toml_value, parse_workspace_dependencies_table,
};
use crate::path_util::{CanonicalRoot, PathContainmentError, normalize_rel_path_unix};
use crate::process_util::{
    BoundedCommandOptions, DEFAULT_COMMAND_TIMEOUT, DEFAULT_DIAGNOSTIC_STDERR_BYTES,
    DEFAULT_MAX_STDERR_BYTES, DEFAULT_MAX_STDOUT_BYTES, OutputOverflow, RustupAutoInstall,
    run_command_bounded,
};
use crate::syntax_adapter::RustEdition;
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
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

pub(super) struct PackageModelParts {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) manifest_path: PathBuf,
    pub(super) pkg_dir: PathBuf,
    pub(super) is_workspace_member: bool,
    pub(super) edition: RustEdition,
    pub(super) basis: VersionBasis,
    pub(super) publish_is_false: bool,
    pub(super) has_links: bool,
    pub(super) lints: LintsSummary,
    pub(super) deps: DepBuckets,
    pub(super) features: BTreeMap<String, Vec<String>>,
    pub(super) targets: Vec<TargetModel>,
}

impl PackageModel {
    pub(super) fn from_parts(mut parts: PackageModelParts) -> Self {
        parts.targets.sort_by(|a, b| {
            a.src_path
                .cmp(&b.src_path)
                .then_with(|| a.name.cmp(&b.name))
        });
        Self {
            id: parts.id,
            name: parts.name,
            manifest_path: parts.manifest_path,
            pkg_dir: parts.pkg_dir,
            is_workspace_member: parts.is_workspace_member,
            edition: parts.edition,
            basis: parts.basis,
            publish_is_false: parts.publish_is_false,
            has_links: parts.has_links,
            prefer_core_prefix: parts.lints.prefer_core,
            manifest_forbids_unsafe_code: parts.lints.forbids_unsafe,
            manifest_allowed_clippy_lints: parts.lints.allowed_clippy,
            normal_dep_renames: Arc::new(parts.deps.normal_renames),
            dev_dep_renames: Arc::new(parts.deps.dev_renames),
            build_dep_renames: Arc::new(parts.deps.build_renames),
            normal_known_deps: Arc::new(parts.deps.normal_known),
            dev_known_deps: Arc::new(parts.deps.dev_known),
            build_known_deps: Arc::new(parts.deps.build_known),
            features: Arc::new(parts.features),
            targets: parts.targets,
        }
    }

    fn dep_section_for(kind: TargetKind, under_cfg_test: bool) -> DepSectionKind {
        match kind {
            TargetKind::CustomBuild => DepSectionKind::Build,
            TargetKind::Test | TargetKind::Example | TargetKind::Bench => DepSectionKind::Dev,
            TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin => {
                if under_cfg_test {
                    DepSectionKind::Dev
                } else {
                    DepSectionKind::Normal
                }
            }
        }
    }

    pub(crate) fn dep_renames_for(
        &self,
        kind: TargetKind,
        under_cfg_test: bool,
    ) -> &Arc<BTreeMap<String, String>> {
        match Self::dep_section_for(kind, under_cfg_test) {
            DepSectionKind::Normal => &self.normal_dep_renames,
            DepSectionKind::Dev => &self.dev_dep_renames,
            DepSectionKind::Build => &self.build_dep_renames,
        }
    }

    pub(crate) fn dev_dep_renames_for(&self, kind: TargetKind) -> &Arc<BTreeMap<String, String>> {
        self.dep_renames_for(kind, true)
    }

    pub(crate) fn known_deps_for(
        &self,
        kind: TargetKind,
        under_cfg_test: bool,
    ) -> &Arc<BTreeSet<String>> {
        match Self::dep_section_for(kind, under_cfg_test) {
            DepSectionKind::Normal => &self.normal_known_deps,
            DepSectionKind::Dev => &self.dev_known_deps,
            DepSectionKind::Build => &self.build_known_deps,
        }
    }

    pub(crate) fn dev_known_deps_for(&self, kind: TargetKind) -> &Arc<BTreeSet<String>> {
        self.known_deps_for(kind, true)
    }
}

/// Shared git-aware directory walker configuration used across workspace discovery and scanning.
pub(crate) fn workspace_walk_builder(root: &Path, skip_hidden: bool) -> WalkBuilder {
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(skip_hidden)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false);
    builder
}

pub(super) fn normalize_workspace_pattern(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "." || trimmed == "./" {
        return ".".to_string();
    }
    normalize_rel_path_unix(trimmed)
        .trim_end_matches('/')
        .to_string()
}

/// Compiled `[workspace].exclude` matcher supporting both literal prefixes and globs (`examples/*`).
#[derive(Debug, Clone, Default)]
pub(crate) struct WorkspaceExcludeMatcher {
    globs: GlobSet,
    prefixes: Vec<String>,
}

impl WorkspaceExcludeMatcher {
    pub(crate) fn from_root_doc_with_warnings(
        root_doc: Option<&DocumentMut>,
        warnings: Option<&mut Vec<String>>,
    ) -> Self {
        let ws_tbl = root_doc
            .and_then(|d| d.get("workspace"))
            .and_then(Item::as_table_like);
        Self::from_workspace_table_with_warnings(ws_tbl, warnings)
    }

    pub(super) fn from_workspace_table_with_warnings(
        ws_tbl: Option<&dyn TableLike>,
        mut warnings: Option<&mut Vec<String>>,
    ) -> Self {
        let Some(arr) = ws_tbl
            .and_then(|w| w.get("exclude"))
            .and_then(Item::as_array)
        else {
            return Self::default();
        };
        let mut builder = GlobSetBuilder::new();
        let mut prefixes = Vec::new();
        for raw in arr.iter().filter_map(Value::as_str) {
            let norm = normalize_workspace_pattern(raw);
            if norm.is_empty() || norm == "." {
                continue;
            }
            match Glob::new(&norm) {
                Ok(g) => {
                    builder.add(g);
                }
                Err(err) => {
                    if let Some(ws_warnings) = warnings.as_deref_mut() {
                        ws_warnings.push(format!(
                            "ignoring invalid `[workspace].exclude` glob `{raw}`: {err}"
                        ));
                    }
                    continue;
                }
            }
            match Glob::new(&format!("{norm}/**")) {
                Ok(g_sub) => {
                    builder.add(g_sub);
                }
                Err(err) => {
                    if let Some(ws_warnings) = warnings.as_deref_mut() {
                        ws_warnings.push(format!(
                            "ignoring invalid `[workspace].exclude` subtree glob `{raw}/**`: {err}"
                        ));
                    }
                }
            }
            if !norm.contains(['*', '?', '[']) {
                prefixes.push(norm);
            }
        }
        let globs = match builder.build() {
            Ok(set) => set,
            Err(err) => {
                if let Some(ws_warnings) = warnings {
                    ws_warnings.push(format!(
                        "failed to compile `[workspace].exclude` globs: {err}"
                    ));
                }
                GlobSet::empty()
            }
        };
        Self { globs, prefixes }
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
        let rel_unix = normalize_rel_path_unix(&rel.to_string_lossy());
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
        let (canon_ws_root, packages) = match load_static_guideline_packages(&nearest_manifest) {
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

        let canon_cwd = match opts.cwd.as_ref() {
            Some(c) => fs::canonicalize(c).map_err(|e| {
                crate::error::ModernizeError::io(
                    format!("failed to canonicalize working directory `{}`", c.display()),
                    e,
                )
            })?,
            None => start_dir,
        };

        let selected: Vec<&static_manifest::StaticGuidelinePkg> = if !selected_packages.is_empty() {
            packages
                .iter()
                .filter(|p| selected_packages.iter().any(|req| req == &p.name))
                .collect()
        } else if packages.len() > 1 && canon_cwd != canon_ws_root.as_path() {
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

        let vcs_root = find_vcs_root(canon_ws_root.as_path());
        let ceiling = search_ceiling(&canon_ws_root, vcs_root.as_deref());
        let mut cached_rustc = None;
        let mut warnings = Vec::new();
        let mut ctx = DiscoveryCtx::new(
            canon_ws_root,
            ceiling,
            opts,
            &mut cached_rustc,
            &mut warnings,
        );
        let mut pairs = BTreeSet::new();
        for pkg in &pkgs {
            let msrv = ctx
                .resolve_package_basis(
                    &pkg.name,
                    &pkg.manifest_path,
                    &pkg.pkg_dir,
                    pkg.pkg_rv,
                    pkg.publish_is_false,
                )
                .map(|b| b.version)
                .ok()
                .or(opts.assume_rust_version);
            pairs.insert((msrv, need_edition.then_some(pkg.edition)));
        }
        Ok(pairs.into_iter().collect())
    }

    /// Discovers the workspace, resolving MSRV, edition, dependencies, and targets safely.
    pub fn discover(opts: &DiscoveryOptions) -> Result<Self, crate::error::ModernizeError> {
        Self::discover_inner(opts).map_err(crate::error::ModernizeError::Workspace)
    }

    fn discover_inner(opts: &DiscoveryOptions) -> Result<Self, String> {
        let (start_dir, nearest_manifest) = resolve_start_and_manifest(opts)?;

        let mut warnings = Vec::new();
        let mut cached_rustc: Option<Result<(RustMinorVersion, String), String>> = None;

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
            let can = fs::canonicalize(mp)
                .map_err(|e| format!("failed to canonicalize manifest `{}`: {e}", mp.display()))?;
            can.parent()
                .ok_or_else(|| format!("invalid manifest path `{}`", mp.display()))?
                .to_path_buf()
        }
        (None, Some(c)) => fs::canonicalize(c).map_err(|e| {
            format!(
                "failed to canonicalize working directory `{}`: {e}",
                c.display()
            )
        })?,
        (None, None) => {
            let cwd = env::current_dir()
                .map_err(|e| format!("failed to determine current directory: {e}"))?;
            fs::canonicalize(&cwd).map_err(|e| {
                format!(
                    "failed to canonicalize current directory `{}`: {e}",
                    cwd.display()
                )
            })?
        }
    };

    let nearest_manifest = match opts.manifest_path.as_ref() {
        Some(m) => fs::canonicalize(m)
            .map_err(|e| format!("failed to canonicalize manifest `{}`: {e}", m.display()))?,
        None => find_nearest_cargo_toml(&start_dir)?,
    };

    Ok((start_dir, nearest_manifest))
}

#[derive(Debug, Clone)]
struct ScopedPackageWarning {
    pkg_name: String,
    manifest_path: PathBuf,
    tail: String,
}

struct DiscoveryCtx<'a> {
    canon_ws_root: CanonicalRoot,
    canon_ceiling: CanonicalRoot,
    opts: &'a DiscoveryOptions,
    cached_rustc: &'a mut Option<Result<(RustMinorVersion, String), String>>,
    warnings: &'a mut Vec<String>,
    pkg_warnings: Vec<ScopedPackageWarning>,
    clippy_dir_cache: FxHashMap<PathBuf, Option<(RustMinorVersion, PathBuf)>>,
    toolchain_dir_cache: FxHashMap<PathBuf, Option<toolchain::ToolchainSpec>>,
}

impl<'a> DiscoveryCtx<'a> {
    fn new(
        canon_ws_root: CanonicalRoot,
        canon_ceiling: CanonicalRoot,
        opts: &'a DiscoveryOptions,
        cached_rustc: &'a mut Option<Result<(RustMinorVersion, String), String>>,
        warnings: &'a mut Vec<String>,
    ) -> Self {
        Self {
            canon_ws_root,
            canon_ceiling,
            opts,
            cached_rustc,
            warnings,
            pkg_warnings: Vec::new(),
            clippy_dir_cache: FxHashMap::default(),
            toolchain_dir_cache: FxHashMap::default(),
        }
    }

    fn workspace_root(&self) -> &Path {
        self.canon_ws_root.as_path()
    }

    fn push_pkg_warning(&mut self, pkg_name: &str, manifest_path: &Path, tail: String) {
        self.pkg_warnings.push(ScopedPackageWarning {
            pkg_name: pkg_name.to_string(),
            manifest_path: manifest_path.to_path_buf(),
            tail,
        });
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
            return fs::canonicalize(&cand)
                .map_err(|e| format!("failed to canonicalize manifest `{}`: {e}", cand.display()));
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
pub(super) fn search_ceiling(
    canon_ws_root: &CanonicalRoot,
    vcs_root: Option<&Path>,
) -> CanonicalRoot {
    if let Some(vcs) = vcs_root
        && let Ok(canon_vcs) = CanonicalRoot::try_new(vcs)
        && canon_ws_root.as_path().starts_with(canon_vcs.as_path())
    {
        return canon_vcs;
    }
    canon_ws_root.clone()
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

    let mut manifest_arg = OsString::from("--manifest-path=");
    manifest_arg.push(manifest_path.as_os_str());

    let args: [OsString; 6] = [
        OsString::from("metadata"),
        OsString::from("--no-deps"),
        OsString::from("--offline"),
        OsString::from("--format-version"),
        OsString::from("1"),
        manifest_arg,
    ];
    let cmd_opts = BoundedCommandOptions {
        cwd: Some(cwd),
        rustup_auto_install: RustupAutoInstall::Disable,
        max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
        max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
        stdout_overflow: OutputOverflow::Reject,
        stderr_overflow: OutputOverflow::Truncate,
        timeout: DEFAULT_COMMAND_TIMEOUT,
        ..Default::default()
    };

    let out = run_command_bounded(&cargo_bin, &args, &cmd_opts)
        .map_err(|e| format!("failed to run `{}`: {e}", cargo_bin.display()))?;

    if !out.status.success() {
        return Err(out.stderr_diagnostic(DEFAULT_DIAGNOSTIC_STDERR_BYTES));
    }

    serde_json::from_slice::<cargo_metadata::Metadata>(&out.stdout)
        .map_err(|e| format!("invalid cargo metadata JSON: {e}"))
}

fn build_from_cargo_metadata(
    meta: cargo_metadata::Metadata,
    opts: &DiscoveryOptions,
    cached_rustc: &mut Option<Result<(RustMinorVersion, String), String>>,
    warnings: &mut Vec<String>,
) -> Result<WorkspaceModel, String> {
    let raw_ws_root = meta.workspace_root.into_std_path_buf();
    let canon_ws_root = CanonicalRoot::try_new(&raw_ws_root).map_err(|e| {
        format!(
            "failed to canonicalize workspace root `{}`: {e}",
            raw_ws_root.display()
        )
    })?;
    let root_manifest_path = canon_ws_root.as_path().join("Cargo.toml");
    let vcs_root = find_vcs_root(canon_ws_root.as_path());
    let canon_ceiling = search_ceiling(&canon_ws_root, vcs_root.as_deref());

    let root_doc = match canon_ws_root.contain(&root_manifest_path) {
        Ok(contained) => match read_toml_doc(contained.as_path()) {
            Ok(doc) => Some(doc),
            Err(err) => {
                warnings.push(format!(
                    "failed to read workspace manifest `{}` ({err}); lint inheritance may be incomplete",
                    root_manifest_path.display()
                ));
                None
            }
        },
        Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
            warnings.push(format!(
                "skipped workspace manifest `{}` because canonical path `{}` escapes workspace root `{}`",
                root_manifest_path.display(),
                resolved.display(),
                canon_ws_root.as_path().display()
            ));
            None
        }
        Err(_) => None,
    };
    let ws_lints = extract_lints_summary(
        root_doc
            .as_ref()
            .and_then(|d| d.get("workspace"))
            .and_then(Item::as_table_like)
            .and_then(|w| w.get("lints")),
    );

    let mut ctx = DiscoveryCtx::new(canon_ws_root, canon_ceiling, opts, cached_rustc, warnings);

    let member_ids: BTreeSet<_> = meta.workspace_members.iter().cloned().collect();
    let mut member_pkgs: Vec<(PathBuf, cargo_metadata::Package)> = Vec::new();
    for pkg in meta.packages {
        if !member_ids.contains(&pkg.id) {
            continue;
        }
        let raw_mp = pkg.manifest_path.clone().into_std_path_buf();
        match ctx.canon_ws_root.contain(&raw_mp) {
            Ok(contained) => member_pkgs.push((contained.into_path_buf(), pkg)),
            Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                ctx.warnings.push(format!(
                    "skipped package `{}` manifest `{}` because canonical path `{}` escapes workspace root `{}`",
                    pkg.name,
                    raw_mp.display(),
                    resolved.display(),
                    ctx.workspace_root().display()
                ));
            }
            Err(err) => {
                ctx.warnings.push(format!(
                    "skipped package `{}` manifest `{}`: {err}",
                    pkg.name,
                    raw_mp.display()
                ));
            }
        }
    }
    member_pkgs.sort_by(|(a_mp, a_pkg), (b_mp, b_pkg)| {
        a_mp.cmp(b_mp).then_with(|| a_pkg.name.cmp(&b_pkg.name))
    });

    let mut packages = Vec::with_capacity(member_pkgs.len());
    for (manifest_path, pkg) in member_pkgs {
        let pkg_dir = manifest_path
            .parent()
            .unwrap_or_else(|| ctx.workspace_root())
            .to_path_buf();

        let edition = parse_cargo_edition(
            pkg.edition.as_str(),
            &format!("package `{}`", pkg.name),
            Some(ctx.warnings),
        );
        let pkg_rv = pkg.rust_version.as_ref().map(|v| {
            RustMinorVersion::new(
                u32::try_from(v.major).unwrap_or(1),
                u32::try_from(v.minor).unwrap_or(56),
            )
        });
        let publish_is_false = pkg.publish.as_ref().is_some_and(Vec::is_empty);
        let has_links = pkg.links.is_some();

        let basis = ctx.resolve_package_basis(
            &pkg.name,
            &manifest_path,
            &pkg_dir,
            pkg_rv,
            publish_is_false,
        )?;

        let pkg_doc = match read_toml_doc(&manifest_path) {
            Ok(doc) => Some(doc),
            Err(err) => {
                ctx.warnings.push(format!(
                    "failed to read manifest `{}` ({err}); `[lints]` metadata skipped",
                    manifest_path.display()
                ));
                None
            }
        };
        let pkg_lints = resolve_pkg_lints(pkg_doc.as_ref(), &ws_lints);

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
            match ctx.canon_ws_root.contain(&raw_src) {
                Ok(contained) => {
                    let target_edition = parse_cargo_edition(
                        t.edition.as_str(),
                        &format!("target `{}` in package `{}`", t.name, pkg.name),
                        Some(ctx.warnings),
                    );
                    targets.push(TargetModel {
                        name: t.name,
                        kind: tk,
                        src_path: contained.into_path_buf(),
                        edition: target_edition,
                        required_features: t.required_features,
                    });
                }
                Err(PathContainmentError::EscapesRoot { resolved, .. }) => {
                    ctx.warnings.push(format!(
                        "skipped target `{}` because canonical path `{}` escapes workspace root `{}`",
                        raw_src.display(),
                        resolved.display(),
                        ctx.workspace_root().display()
                    ));
                }
                Err(_) => {}
            }
        }

        packages.push(PackageModel::from_parts(PackageModelParts {
            id: pkg.id.repr,
            name: pkg.name,
            manifest_path,
            pkg_dir,
            is_workspace_member: true,
            edition,
            basis,
            publish_is_false,
            has_links,
            lints: pkg_lints,
            deps,
            features: pkg.features.into_iter().collect(),
            targets,
        }));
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

fn finalize_workspace_model(
    root_manifest_path: PathBuf,
    vcs_root: Option<PathBuf>,
    used_static_manifest: bool,
    root_doc: Option<&DocumentMut>,
    mut packages: Vec<PackageModel>,
    ctx: &mut DiscoveryCtx<'_>,
) -> Result<WorkspaceModel, String> {
    let exclude_matcher =
        WorkspaceExcludeMatcher::from_root_doc_with_warnings(root_doc, Some(ctx.warnings));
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
            ctx.workspace_root().display()
        ));
    }

    packages.sort_by(|a, b| a.manifest_path.cmp(&b.manifest_path));
    let manifest_ctx = build_workspace_manifest_ctx(root_doc, &packages);

    let mut warnings = std::mem::take(ctx.warnings);
    let pkg_warnings = std::mem::take(&mut ctx.pkg_warnings);
    warnings.extend(render_package_warnings(
        pkg_warnings,
        &packages,
        ctx.workspace_root(),
    ));

    Ok(WorkspaceModel {
        workspace_root: ctx.workspace_root().to_path_buf(),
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

fn render_package_warnings(
    mut pkg_warnings: Vec<ScopedPackageWarning>,
    packages: &[PackageModel],
    workspace_root: &Path,
) -> Vec<String> {
    let mut name_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for pkg in packages {
        *name_counts.entry(pkg.name.as_str()).or_insert(0) += 1;
    }
    pkg_warnings.sort_by(|a, b| a.manifest_path.cmp(&b.manifest_path));
    pkg_warnings
        .into_iter()
        .map(|w| {
            let duplicate = name_counts.get(w.pkg_name.as_str()).copied().unwrap_or(0) > 1;
            if duplicate {
                let rel_manifest = w
                    .manifest_path
                    .strip_prefix(workspace_root)
                    .unwrap_or(&w.manifest_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                format!("package `{}` (`{rel_manifest}`){}", w.pkg_name, w.tail)
            } else {
                format!("package `{}`{}", w.pkg_name, w.tail)
            }
        })
        .collect()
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

pub(super) fn parse_cargo_edition(
    raw: &str,
    context_label: &str,
    warnings: Option<&mut Vec<String>>,
) -> RustEdition {
    match raw.parse::<RustEdition>() {
        Ok(ed) => ed,
        Err(_) => {
            if let Some(ws_warnings) = warnings {
                ws_warnings.push(format!(
                    "unrecognized Rust edition `{raw}` in {context_label}; falling back to edition 2015"
                ));
            }
            RustEdition::Edition2015
        }
    }
}

pub(super) fn read_toml_doc(path: &Path) -> Result<DocumentMut, String> {
    let raw = read_bounded_utf8(path, MAX_FILE_BYTES)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    strip_utf8_bom(&raw)
        .parse::<DocumentMut>()
        .map_err(|e| format!("invalid TOML in {}: {e}", path.display()))
}

pub(super) fn item_requests_workspace_inheritance(item: &Item) -> bool {
    item.as_table_like()
        .and_then(|t| t.get("workspace"))
        .and_then(Item::as_bool)
        == Some(true)
}

#[derive(Debug, Clone, Default)]
pub(super) struct LintsSummary {
    pub(super) prefer_core: bool,
    pub(super) allowed_clippy: BTreeSet<String>,
    pub(super) forbids_unsafe: bool,
}

pub(super) fn resolve_pkg_lints(
    pkg_doc: Option<&DocumentMut>,
    ws_lints: &LintsSummary,
) -> LintsSummary {
    let Some(lints_item) = pkg_doc.and_then(|d| d.get("lints")) else {
        return LintsSummary::default();
    };
    if item_requests_workspace_inheritance(lints_item) {
        return ws_lints.clone();
    }
    extract_lints_summary(Some(lints_item))
}

pub(super) fn extract_lints_summary(lints_item: Option<&Item>) -> LintsSummary {
    let mut out = LintsSummary::default();
    let Some(lints_tbl) = lints_item.and_then(Item::as_table_like) else {
        return out;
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
            out.forbids_unsafe = true;
        }
    }
    let Some(clippy_tbl) = lints_tbl.get("clippy").and_then(Item::as_table_like) else {
        return out;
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
                    out.prefer_core = true;
                }
            }
            Some("allow" | "expect") => {
                let norm = lint_name.replace('-', "_");
                out.allowed_clippy.insert(norm.clone());
                out.allowed_clippy.insert(format!("clippy::{norm}"));
            }
            _ => {}
        }
    }
    out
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
    fn parses_workspace_exclude_globs_and_warns_on_invalid_globs() {
        let doc = "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"./examples/*\", \"fuzz\", \"[unclosed\"]\n"
            .parse::<DocumentMut>()
            .expect("valid toml");
        let mut warnings = Vec::new();
        let matcher =
            WorkspaceExcludeMatcher::from_root_doc_with_warnings(Some(&doc), Some(&mut warnings));
        assert!(matcher.is_excluded_rel_unix("examples/demo"));
        assert!(matcher.is_excluded_rel_unix("examples/demo/src/main.rs"));
        assert!(matcher.is_excluded_rel_unix("fuzz"));
        assert!(matcher.is_excluded_rel_unix("fuzz/fuzz_targets/f1.rs"));
        assert!(!matcher.is_excluded_rel_unix("crates/core/src/lib.rs"));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("[unclosed"), "got: {}", warnings[0]);
    }

    #[test]
    fn package_warnings_disambiguate_by_manifest_path_deterministically() {
        let root = Path::new("/ws");
        let mk_pkg = |name: &str, manifest: &str| {
            PackageModel::from_parts(PackageModelParts {
                id: manifest.to_string(),
                name: name.to_string(),
                manifest_path: root.join(manifest),
                pkg_dir: root.join(manifest).parent().expect("parent").to_path_buf(),
                is_workspace_member: true,
                edition: RustEdition::Edition2024,
                basis: VersionBasis {
                    version: RustMinorVersion::new(1, 85),
                    reliable: true,
                    source_label: "test".to_string(),
                },
                publish_is_false: false,
                has_links: false,
                lints: LintsSummary::default(),
                deps: DepBuckets::default(),
                features: BTreeMap::new(),
                targets: Vec::new(),
            })
        };
        let pkgs = vec![mk_pkg("dup", "a/Cargo.toml"), mk_pkg("dup", "b/Cargo.toml")];
        let rendered = render_package_warnings(
            vec![
                ScopedPackageWarning {
                    pkg_name: "dup".to_string(),
                    manifest_path: root.join("b/Cargo.toml"),
                    tail: " warning B".to_string(),
                },
                ScopedPackageWarning {
                    pkg_name: "dup".to_string(),
                    manifest_path: root.join("a/Cargo.toml"),
                    tail: " warning A".to_string(),
                },
            ],
            &pkgs,
            root,
        );
        assert_eq!(
            rendered,
            vec![
                "package `dup` (`a/Cargo.toml`) warning A",
                "package `dup` (`b/Cargo.toml`) warning B",
            ]
        );
    }

    #[test]
    fn parse_cargo_edition_warns_on_future_edition() {
        let mut warnings = Vec::new();
        let ed = parse_cargo_edition("2027", "package `future`", Some(&mut warnings));
        assert_eq!(ed, RustEdition::Edition2015);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("2027"), "got: {}", warnings[0]);
    }
}
