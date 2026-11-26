//! Workspace and package discovery, `RUSTUP_AUTO_INSTALL=0` subprocess protection,
//! `rust-toolchain[.toml]` pre-parsing, static `toml_edit` fallback, and MSRV/edition/`[lints]`
//! resolution.

use crate::context::{TargetKind, compact_attr_tokens, parse_clippy_msrv_attr};
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{WorkspaceDepEntry, WorkspaceManifestContext, normalize_toml_value};
use crate::syntax_adapter::{RustEdition, SyntaxKind, Utf8BomText, parse_source_file};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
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
    /// Optional override for `cargo` binary path (defaults to `CARGO_RENEW_CARGO_BIN` or `"cargo"`).
    pub cargo_bin: Option<PathBuf>,
    /// Optional override for `rustc` binary path (defaults to `CARGO_RENEW_RUSTC_BIN` or `"rustc"`).
    pub rustc_bin: Option<PathBuf>,
}

/// Parsed `rust-toolchain.toml` or `rust-toolchain` channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolchainChannel {
    /// Pin like `"1.85.0"` or `"1.75.0-x86_64-unknown-linux-gnu"`.
    Numeric {
        version: RustMinorVersion,
        raw: String,
    },
    /// Pin like `"nightly-2023-06-01"` or `"nightly-2023-06-01-x86_64-..."`.
    DatedNightly { raw: String },
    /// Unpinned `"nightly"`.
    UnpinnedNightly { raw: String },
    /// Numeric nightly `"1.102.0-nightly"` -> `1.101`.
    NumericNightly {
        effective: RustMinorVersion,
        raw: String,
    },
    /// `"beta"` or `"1.99.0-beta.2"`.
    Beta {
        version: Option<RustMinorVersion>,
        raw: String,
    },
    /// `"stable"` or `"stable-x86_64-..."`.
    Stable { raw: String },
}

#[derive(Debug, Clone)]
pub struct ToolchainSpec {
    pub file_path: PathBuf,
    pub channel: ToolchainChannel,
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
pub struct TargetModel {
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
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_path: PathBuf,
    pub pkg_dir: PathBuf,
    /// True when part of the enclosing `[workspace].members`; false for standalone nested crates/sub-workspaces.
    pub is_workspace_member: bool,
    pub edition: RustEdition,
    pub basis: VersionBasis,
    pub publish_is_false: bool,
    pub has_links: bool,
    pub prefer_core_prefix: bool,
    pub manifest_allowed_clippy_lints: BTreeSet<String>,
    pub normal_dep_renames: BTreeMap<String, String>,
    pub dev_dep_renames: BTreeMap<String, String>,
    pub build_dep_renames: BTreeMap<String, String>,
    pub normal_known_deps: BTreeSet<String>,
    pub dev_known_deps: BTreeSet<String>,
    pub build_known_deps: BTreeSet<String>,
    pub targets: Vec<TargetModel>,
}

impl PackageModel {
    pub fn dep_renames_for(&self, kind: TargetKind) -> &BTreeMap<String, String> {
        match kind {
            TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin => &self.normal_dep_renames,
            TargetKind::Test | TargetKind::Example | TargetKind::Bench => &self.dev_dep_renames,
            TargetKind::CustomBuild => &self.build_dep_renames,
        }
    }

    pub fn known_deps_for(&self, kind: TargetKind) -> &BTreeSet<String> {
        match kind {
            TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin => &self.normal_known_deps,
            TargetKind::Test | TargetKind::Example | TargetKind::Bench => &self.dev_known_deps,
            TargetKind::CustomBuild => &self.build_known_deps,
        }
    }
}

/// Compiled `[workspace].exclude` matcher supporting both literal prefixes and globs (`examples/*`).
#[derive(Debug, Clone, Default)]
pub struct WorkspaceExcludeMatcher {
    globs: GlobSet,
    prefixes: Vec<String>,
}

impl WorkspaceExcludeMatcher {
    pub fn from_root_doc(root_doc: Option<&DocumentMut>) -> Self {
        let ws_tbl = root_doc
            .and_then(|d| d.get("workspace"))
            .and_then(Item::as_table_like);
        Self::from_workspace_table(ws_tbl)
    }

    fn from_workspace_table(ws_tbl: Option<&dyn TableLike>) -> Self {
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

    pub fn is_excluded_rel_unix(&self, rel_unix: &str) -> bool {
        if rel_unix.is_empty() {
            return false;
        }
        self.prefixes
            .iter()
            .any(|p| rel_unix == p || rel_unix.starts_with(&format!("{p}/")))
            || self.globs.is_match(rel_unix)
    }
}

/// Complete resolved workspace model.
#[derive(Debug, Clone)]
pub struct WorkspaceModel {
    pub workspace_root: PathBuf,
    pub root_manifest_path: PathBuf,
    pub vcs_root: Option<PathBuf>,
    pub used_static_manifest: bool,
    pub exclude_matcher: WorkspaceExcludeMatcher,
    pub packages: Vec<PackageModel>,
    pub manifest_ctx: WorkspaceManifestContext,
    pub warnings: Vec<String>,
}

impl WorkspaceModel {
    /// Checks whether `abs_path` falls under a `[workspace].exclude` prefix or glob.
    pub fn is_excluded_path(&self, abs_path: &Path) -> bool {
        let Ok(rel) = abs_path.strip_prefix(&self.workspace_root) else {
            return false;
        };
        let rel_unix = rel.to_string_lossy().replace('\\', "/");
        self.exclude_matcher.is_excluded_rel_unix(&rel_unix)
    }

    /// Discovers the workspace, resolving MSRV, edition, dependencies, and targets safely.
    pub fn discover(opts: &DiscoveryOptions) -> Result<Self, crate::error::RenewError> {
        Self::discover_inner(opts).map_err(crate::error::RenewError::Workspace)
    }

    fn discover_inner(opts: &DiscoveryOptions) -> Result<Self, String> {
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

struct DiscoveryCtx<'a> {
    workspace_root: &'a Path,
    ceiling: &'a Path,
    opts: &'a DiscoveryOptions,
    cached_rustc: &'a mut Option<Result<(RustMinorVersion, String), String>>,
    warnings: &'a mut Vec<String>,
}

struct StaticWorkspaceInherit<'a> {
    pkg_tbl: Option<&'a dyn TableLike>,
    deps: BTreeMap<String, WorkspaceDepEntry>,
    prefer_core: bool,
    allowed_clippy: BTreeSet<String>,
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
        let (prefer_core, allowed_clippy) = extract_lints_summary(ws.and_then(|w| w.get("lints")));
        Self {
            pkg_tbl,
            deps,
            prefer_core,
            allowed_clippy,
        }
    }
}

#[derive(Default)]
struct DepBuckets {
    normal_renames: BTreeMap<String, String>,
    dev_renames: BTreeMap<String, String>,
    build_renames: BTreeMap<String, String>,
    normal_known: BTreeSet<String>,
    dev_known: BTreeSet<String>,
    build_known: BTreeSet<String>,
}

#[derive(Clone, Copy)]
enum DepSectionKind {
    Normal,
    Dev,
    Build,
}

impl DepBuckets {
    fn record(&mut self, kind: DepSectionKind, local_alias: String, real_pkg: String) {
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

fn first_non_empty_line(s: &str) -> String {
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
pub fn find_vcs_root(start_dir: &Path) -> Option<PathBuf> {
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
fn search_ceiling(workspace_root: &Path, vcs_root: Option<&Path>) -> PathBuf {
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
        .or_else(|| env::var_os("CARGO_RENEW_CARGO_BIN").map(PathBuf::from))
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
// `rust-toolchain[.toml]`, `clippy.toml`, and `rustc --version` resolution
// ============================================================================

/// Parses `rust-toolchain.toml` or `rust-toolchain` searching upward from `start_dir` up to `ceiling`
/// before any `rustc --version` subprocess is spawned.
pub fn find_and_parse_rust_toolchain(start_dir: &Path, ceiling: &Path) -> Option<ToolchainSpec> {
    let mut cur = Some(start_dir);
    while let Some(d) = cur {
        for fname in ["rust-toolchain.toml", "rust-toolchain"] {
            let p = d.join(fname);
            if p.is_file()
                && let Ok(raw) = fs::read_to_string(&p)
                && let Some(channel) = parse_rust_toolchain_str(&raw)
            {
                return Some(ToolchainSpec {
                    file_path: p,
                    channel,
                });
            }
        }
        if d == ceiling {
            break;
        }
        cur = d.parent();
    }
    None
}

pub fn parse_rust_toolchain_str(raw: &str) -> Option<ToolchainChannel> {
    let bom = Utf8BomText::new(raw);
    let trimmed = bom.body.trim();
    if trimmed.is_empty() {
        return None;
    }

    let channel_str = if trimmed.starts_with('[') || trimmed.contains("channel") {
        let doc = trimmed.parse::<DocumentMut>().ok()?;
        doc.get("toolchain")
            .and_then(Item::as_table_like)
            .and_then(|t| t.get("channel"))
            .and_then(Item::as_str)
            .or_else(|| doc.get("channel").and_then(Item::as_str))?
            .trim()
            .to_string()
    } else {
        trimmed
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))?
            .to_string()
    };

    classify_toolchain_channel(&channel_str)
}

pub fn classify_toolchain_channel(raw_channel: &str) -> Option<ToolchainChannel> {
    let ch = raw_channel.trim();
    if ch.is_empty() {
        return None;
    }
    let raw = ch.to_string();

    if let Some(rest) = ch.strip_prefix("nightly-") {
        let bytes = rest.as_bytes();
        let is_date = bytes.len() >= 10
            && bytes[0..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[7] == b'-'
            && bytes[8..10].iter().all(u8::is_ascii_digit);
        return Some(if is_date {
            ToolchainChannel::DatedNightly { raw }
        } else {
            ToolchainChannel::UnpinnedNightly { raw }
        });
    }
    if ch == "nightly" {
        return Some(ToolchainChannel::UnpinnedNightly { raw });
    }
    if ch == "beta" || ch.starts_with("beta-") {
        return Some(ToolchainChannel::Beta { version: None, raw });
    }
    if ch == "stable" || ch.starts_with("stable-") {
        return Some(ToolchainChannel::Stable { raw });
    }

    // Numeric prefix: `1.NN[.P][-suffix]`
    if let Some(after_one) = ch.strip_prefix("1.") {
        let minor_end = after_one
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_one.len());
        if minor_end > 0
            && let Ok(minor) = after_one[..minor_end].parse::<u32>()
        {
            let ver = RustMinorVersion::new(1, minor);
            let mut rem = &after_one[minor_end..];
            if let Some(after_dot) = rem.strip_prefix('.') {
                let patch_end = after_dot
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(after_dot.len());
                rem = &after_dot[patch_end..];
            }
            if rem.is_empty() {
                return Some(ToolchainChannel::Numeric { version: ver, raw });
            }
            if rem.starts_with("-nightly") {
                let eff = ver.prev_minor().unwrap_or(ver);
                return Some(ToolchainChannel::NumericNightly {
                    effective: eff,
                    raw,
                });
            }
            if rem.starts_with("-beta") {
                return Some(ToolchainChannel::Beta {
                    version: Some(ver),
                    raw,
                });
            }
            if rem.starts_with('-') {
                return Some(ToolchainChannel::Numeric { version: ver, raw });
            }
        }
    }

    None
}

fn find_clippy_msrv(
    pkg_dir: &Path,
    ceiling: &Path,
    ignore_clippy_conf_dir: bool,
) -> Option<(RustMinorVersion, PathBuf)> {
    if !ignore_clippy_conf_dir && let Some(conf_dir) = env::var_os("CLIPPY_CONF_DIR") {
        let dir = PathBuf::from(conf_dir);
        if let Some(found) = read_clippy_msrv_in_dir(&dir) {
            return Some(found);
        }
    }

    let mut cur = Some(pkg_dir);
    while let Some(d) = cur {
        if let Some(found) = read_clippy_msrv_in_dir(d) {
            return Some(found);
        }
        if d == ceiling {
            break;
        }
        cur = d.parent();
    }
    None
}

/// Parses `msrv` (e.g. `msrv = "1.75.0"`) from `clippy.toml` / `.clippy.toml` contents.
pub fn parse_clippy_msrv_str(raw: &str) -> Option<RustMinorVersion> {
    let bom = Utf8BomText::new(raw);
    let doc = bom.body.parse::<DocumentMut>().ok()?;
    let msrv_str = doc.get("msrv").and_then(Item::as_str)?;
    RustMinorVersion::parse_relaxed(msrv_str)
}

fn read_clippy_msrv_in_dir(dir: &Path) -> Option<(RustMinorVersion, PathBuf)> {
    for fname in ["clippy.toml", ".clippy.toml"] {
        let p = dir.join(fname);
        if p.is_file()
            && let Ok(raw) = fs::read_to_string(&p)
            && let Some(ver) = parse_clippy_msrv_str(&raw)
        {
            return Some((ver, p));
        }
    }
    None
}

/// Parses `rustc --version` output (`rustc 1.102.0-nightly ...` -> `1.101`, `1.99.0-beta.2` -> `1.99`).
pub fn parse_rustc_version_output(stdout: &str) -> Option<(RustMinorVersion, String)> {
    let line = stdout.lines().next()?.trim();
    let ver_tok = line.strip_prefix("rustc ")?.split_whitespace().next()?;
    let ch = classify_toolchain_channel(ver_tok)?;
    match ch {
        ToolchainChannel::Numeric { version, raw } => Some((version, raw)),
        ToolchainChannel::NumericNightly { effective, raw } => Some((effective, raw)),
        ToolchainChannel::Beta {
            version: Some(v),
            raw,
        } => Some((v, raw)),
        _ => None,
    }
}

impl DiscoveryCtx<'_> {
    fn query_active_rustc(&mut self) -> Result<(RustMinorVersion, String), String> {
        if let Some(res) = self.cached_rustc {
            return res.clone();
        }
        let rustc_bin = self
            .opts
            .rustc_bin
            .clone()
            .or_else(|| env::var_os("CARGO_RENEW_RUSTC_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("rustc"));

        let res = Command::new(&rustc_bin)
            .current_dir(self.workspace_root)
            .env("RUSTUP_AUTO_INSTALL", "0")
            .arg("--version")
            .output()
            .map_err(|e| format!("failed to spawn `{}`: {e}", rustc_bin.display()))
            .and_then(|out| {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(format!(
                        "`{} --version` failed: {}",
                        rustc_bin.display(),
                        first_non_empty_line(&stderr)
                    ));
                }
                let stdout = String::from_utf8_lossy(&out.stdout);
                parse_rustc_version_output(&stdout).ok_or_else(|| {
                    format!("unrecognized `rustc --version` output: {}", stdout.trim())
                })
            });

        *self.cached_rustc = Some(res.clone());
        res
    }

    fn resolve_package_basis(
        &mut self,
        pkg_name: &str,
        pkg_dir: &Path,
        pkg_rust_version: Option<RustMinorVersion>,
        publish_is_false: bool,
    ) -> Result<VersionBasis, String> {
        if let Some(assumed) = self.opts.assume_rust_version {
            return Ok(VersionBasis {
                version: assumed,
                reliable: true,
                source_label: "--assume-rust-version".to_string(),
            });
        }

        let clippy_msrv = find_clippy_msrv(pkg_dir, self.ceiling, self.opts.ignore_clippy_conf_dir)
            .or_else(|| find_crate_root_clippy_msrv_attr(pkg_dir));
        let toolchain = find_and_parse_rust_toolchain(pkg_dir, self.ceiling);

        // 1. Explicit `rust-version` and/or `clippy.toml:msrv`.
        if pkg_rust_version.is_some() || clippy_msrv.is_some() {
            let (chosen, label) = match (pkg_rust_version, &clippy_msrv) {
                (Some(rv), Some((cm, cpath))) => {
                    let rel_clippy = cpath
                        .strip_prefix(self.workspace_root)
                        .unwrap_or(cpath)
                        .display();
                    if rv != *cm {
                        let min_v = rv.min(*cm);
                        self.warnings.push(format!(
                            "package `{pkg_name}` has conflicting MSRV declarations: `rust-version = \"{rv}\"` in Cargo.toml vs `msrv = \"{cm}\"` in {rel_clippy}; using conservative minimum Rust {min_v}"
                        ));
                        (
                            min_v,
                            format!("min(rust-version {rv}, {rel_clippy} msrv {cm})"),
                        )
                    } else {
                        (rv, "rust-version in Cargo.toml".to_string())
                    }
                }
                (Some(rv), None) => (rv, "rust-version in Cargo.toml".to_string()),
                (None, Some((cm, cpath))) => {
                    let rel_clippy = cpath
                        .strip_prefix(self.workspace_root)
                        .unwrap_or(cpath)
                        .display();
                    (*cm, format!("msrv in {rel_clippy}"))
                }
                (None, None) => unreachable!(),
            };

            if let Some(ToolchainSpec {
                channel: ToolchainChannel::Numeric { version: tc_v, raw },
                ..
            }) = &toolchain
                && *tc_v < chosen
            {
                self.warnings.push(format!(
                    "package `{pkg_name}` pins `{raw}` in rust-toolchain, which is older than package MSRV Rust {chosen}"
                ));
            }

            return Ok(VersionBasis {
                version: chosen,
                reliable: true,
                source_label: label,
            });
        }

        // 2. `rust-toolchain[.toml]` before invoking `rustc --version`.
        if let Some(tc) = toolchain {
            let rel_tc = tc
                .file_path
                .strip_prefix(self.workspace_root)
                .unwrap_or(&tc.file_path)
                .display()
                .to_string();
            match tc.channel {
                ToolchainChannel::Numeric { version, .. } => {
                    // For private packages (`publish = false`), a numeric toolchain pin is a reliable build contract.
                    let reliable = publish_is_false;
                    if !reliable {
                        self.warnings.push(format!(
                            "package `{pkg_name}` has no `rust-version` in Cargo.toml; using `{rel_tc}` (Rust {version}, unreliable for published crates)"
                        ));
                    }
                    return Ok(VersionBasis {
                        version,
                        reliable,
                        source_label: if reliable {
                            format!("channel in {rel_tc} (publish = false)")
                        } else {
                            format!("channel in {rel_tc} (unreliable, unpinned crate MSRV)")
                        },
                    });
                }
                ToolchainChannel::NumericNightly { effective, raw } => {
                    self.warnings.push(format!(
                        "package `{pkg_name}` uses `{raw}` in `{rel_tc}` without `rust-version`; treating as Rust {effective} (unreliable)"
                    ));
                    return Ok(VersionBasis {
                        version: effective,
                        reliable: false,
                        source_label: format!("{raw} in {rel_tc} (unreliable)"),
                    });
                }
                ToolchainChannel::Beta {
                    version: Some(v),
                    raw,
                } => {
                    self.warnings.push(format!(
                        "package `{pkg_name}` uses `{raw}` in `{rel_tc}` without `rust-version`; treating as Rust {v} (unreliable)"
                    ));
                    return Ok(VersionBasis {
                        version: v,
                        reliable: false,
                        source_label: format!("{raw} in {rel_tc} (unreliable)"),
                    });
                }
                ToolchainChannel::DatedNightly { raw } => {
                    // Never silently trust global `rustc` when a dated nightly is pinned.
                    let (rustc_v, rustc_raw) = self.query_active_rustc().map_err(|e| {
                        format!(
                            "cannot determine Rust version for `{pkg_name}`: `{rel_tc}` pins dated nightly `{raw}` without `rust-version` in Cargo.toml, and `rustc --version` failed ({e})"
                        )
                    })?;
                    self.warnings.push(format!(
                        "package `{pkg_name}` pins dated nightly `{raw}` in `{rel_tc}` without `rust-version` in Cargo.toml; active `rustc` ({rustc_raw}) may not match `{raw}` (applicability capped at MaybeIncorrect)"
                    ));
                    return Ok(VersionBasis {
                        version: rustc_v,
                        reliable: false,
                        source_label: format!(
                            "active rustc {rustc_raw} under pinned {raw} (unreliable)"
                        ),
                    });
                }
                ToolchainChannel::UnpinnedNightly { .. }
                | ToolchainChannel::Beta { version: None, .. }
                | ToolchainChannel::Stable { .. } => {}
            }
        }

        // 3. Active `rustc --version` (`RUSTUP_AUTO_INSTALL=0`).
        let (rustc_v, rustc_raw) = self.query_active_rustc().map_err(|e| {
            format!(
                "could not determine Rust version for package `{pkg_name}` from Cargo.toml, clippy.toml, rust-toolchain, or `rustc --version` ({e}); pass `--assume-rust-version 1.NN` or set `rust-version` in Cargo.toml"
            )
        })?;
        self.warnings.push(format!(
            "package `{pkg_name}` has no `rust-version` or `clippy.toml` msrv; using active toolchain (`rustc {rustc_raw}`, applicability capped at MaybeIncorrect)"
        ));
        Ok(VersionBasis {
            version: rustc_v,
            reliable: false,
            source_label: format!("active toolchain rustc {rustc_raw} (unreliable)"),
        })
    }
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
    let (ws_prefer_core, ws_allowed_clippy) = extract_lints_summary(
        root_doc
            .as_ref()
            .and_then(|d| d.get("workspace"))
            .and_then(Item::as_table_like)
            .and_then(|w| w.get("lints")),
    );

    let mut ctx = DiscoveryCtx {
        workspace_root: &workspace_root,
        ceiling: &ceiling,
        opts,
        cached_rustc,
        warnings,
    };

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
        let (prefer_core_prefix, manifest_allowed_clippy_lints) =
            resolve_pkg_lints(pkg_doc.as_ref(), ws_prefer_core, &ws_allowed_clippy);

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
            version: pkg.version.to_string(),
            manifest_path,
            pkg_dir,
            is_workspace_member: true,
            edition,
            basis,
            publish_is_false,
            has_links,
            prefer_core_prefix,
            manifest_allowed_clippy_lints,
            normal_dep_renames: deps.normal_renames,
            dev_dep_renames: deps.dev_renames,
            build_dep_renames: deps.build_renames,
            normal_known_deps: deps.normal_known,
            dev_known_deps: deps.dev_known,
            build_known_deps: deps.build_known,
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

fn finalize_workspace_model(
    root_manifest_path: PathBuf,
    vcs_root: Option<PathBuf>,
    used_static_manifest: bool,
    root_doc: Option<&DocumentMut>,
    mut packages: Vec<PackageModel>,
    ctx: &mut DiscoveryCtx<'_>,
) -> Result<WorkspaceModel, String> {
    let exclude_matcher = WorkspaceExcludeMatcher::from_root_doc(root_doc);
    discover_standalone_nested_packages(&exclude_matcher, ctx, &mut packages)?;

    if used_static_manifest && packages.is_empty() {
        return Err(format!(
            "no Cargo packages discovered in `{}`",
            ctx.workspace_root.display()
        ));
    }

    packages.sort_by(|a, b| a.manifest_path.cmp(&b.manifest_path));
    let manifest_ctx = build_workspace_manifest_ctx(root_doc, &packages);

    Ok(WorkspaceModel {
        workspace_root: ctx.workspace_root.to_path_buf(),
        root_manifest_path,
        vcs_root,
        used_static_manifest,
        exclude_matcher,
        packages,
        manifest_ctx,
        warnings: std::mem::take(ctx.warnings),
    })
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

// ============================================================================
// Path B: Pure static `toml_edit` workspace & manifest loader (`static-manifest`)
// ============================================================================

fn build_from_static_manifests(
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

fn read_toml_doc(path: &Path) -> Result<DocumentMut, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let bom = Utf8BomText::new(&raw);
    bom.body
        .parse::<DocumentMut>()
        .map_err(|e| format!("invalid TOML in {}: {e}", path.display()))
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
            );
        }
    }

    if found.is_empty() && fallback_manifest.is_file() {
        found.insert(fallback_manifest.to_path_buf());
    }

    found.into_iter().collect()
}

fn expand_member_globs_walk(
    ws_root: &Path,
    dir: &Path,
    member_globs: &GlobSet,
    exclude_matcher: &WorkspaceExcludeMatcher,
    out: &mut BTreeSet<PathBuf>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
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
        expand_member_globs_walk(ws_root, &p, member_globs, exclude_matcher, out);
    }
}

fn item_requests_workspace_inheritance(item: &Item) -> bool {
    item.as_table_like()
        .and_then(|t| t.get("workspace"))
        .and_then(Item::as_bool)
        == Some(true)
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

    let (prefer_core_prefix, manifest_allowed_clippy_lints) = resolve_pkg_lints(
        Some(doc),
        ws_inherit.prefer_core,
        &ws_inherit.allowed_clippy,
    );

    let deps = collect_static_deps_from_doc(doc, &ws_inherit.deps);
    let targets = discover_static_targets(doc, pkg_tbl, &pkg_dir, &name, edition);

    Ok(Some(PackageModel {
        id: format!("path+file://{}#{name}@{version}", pkg_dir.display()),
        name,
        version,
        manifest_path,
        pkg_dir,
        is_workspace_member,
        edition,
        basis,
        publish_is_false,
        has_links,
        prefer_core_prefix,
        manifest_allowed_clippy_lints,
        normal_dep_renames: deps.normal_renames,
        dev_dep_renames: deps.dev_renames,
        build_dep_renames: deps.build_renames,
        normal_known_deps: deps.normal_known,
        dev_known_deps: deps.dev_known,
        build_known_deps: deps.build_known,
        targets,
    }))
}

fn parse_workspace_dependencies_table(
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
            out.insert(
                dep_key.to_string(),
                WorkspaceDepEntry {
                    version,
                    package_rename,
                    default_features,
                    features,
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

// ============================================================================
// `[lints]` and `WorkspaceManifestContext` helpers
// ============================================================================

fn resolve_pkg_lints(
    pkg_doc: Option<&DocumentMut>,
    ws_prefer_core: bool,
    ws_allowed_clippy: &BTreeSet<String>,
) -> (bool, BTreeSet<String>) {
    let Some(lints_item) = pkg_doc.and_then(|d| d.get("lints")) else {
        return (false, BTreeSet::new());
    };
    if item_requests_workspace_inheritance(lints_item) {
        return (ws_prefer_core, ws_allowed_clippy.clone());
    }
    extract_lints_summary(Some(lints_item))
}

fn extract_lints_summary(lints_item: Option<&Item>) -> (bool, BTreeSet<String>) {
    let mut prefer_core = false;
    let mut allowed_clippy = BTreeSet::new();
    let Some(clippy_tbl) = lints_item
        .and_then(Item::as_table_like)
        .and_then(|t| t.get("clippy"))
        .and_then(Item::as_table_like)
    else {
        return (false, allowed_clippy);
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
    (prefer_core, allowed_clippy)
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
            is_virtual_workspace: false,
            min_workspace_msrv,
            all_msrv_reliable,
            workspace_package_values: BTreeMap::new(),
            workspace_dependencies: BTreeMap::new(),
            has_workspace_lints: false,
        };
    };

    let ws_tbl = doc.get("workspace").and_then(Item::as_table_like);
    let has_workspace_table = ws_tbl.is_some();
    let is_virtual_workspace = has_workspace_table && doc.get("package").is_none();

    let mut workspace_package_values = BTreeMap::new();
    if let Some(wp) = ws_tbl
        .and_then(|w| w.get("package"))
        .and_then(Item::as_table)
    {
        for (k, item) in wp.iter() {
            if let Some(v) = item.as_value() {
                workspace_package_values.insert(k.to_string(), normalize_toml_value(v));
            }
        }
    }
    let workspace_dependencies = parse_workspace_dependencies_table(
        ws_tbl
            .and_then(|w| w.get("dependencies"))
            .and_then(Item::as_table_like),
    );
    let has_workspace_lints = ws_tbl.and_then(|w| w.get("lints")).is_some();

    WorkspaceManifestContext {
        has_workspace_table,
        is_virtual_workspace,
        min_workspace_msrv,
        all_msrv_reliable,
        workspace_package_values,
        workspace_dependencies,
        has_workspace_lints,
    }
}

/// Inspects crate-root inner attributes (`#![clippy::msrv = "1.NN"]`) in `src/lib.rs` / `src/main.rs`
/// when `Cargo.toml` `rust-version` and `clippy.toml` `msrv` are both absent.
fn find_crate_root_clippy_msrv_attr(pkg_dir: &Path) -> Option<(RustMinorVersion, PathBuf)> {
    for rel in ["src/lib.rs", "src/main.rs"] {
        let p = pkg_dir.join(rel);
        if !p.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(&p) else {
            continue;
        };
        if bytes.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if !raw.contains("clippy::msrv") {
            continue;
        }
        let bom = Utf8BomText::new(raw);
        let parsed = parse_source_file(bom.body, RustEdition::Edition2024);
        for child in parsed.root.children() {
            if child.kind() != SyntaxKind::ATTR {
                continue;
            }
            let compact = compact_attr_tokens(&child);
            if compact.starts_with("#![")
                && let Some(ver) = parse_clippy_msrv_attr(&compact)
            {
                return Some((ver, p));
            }
        }
    }
    None
}

/// Discovers standalone nested crates and sub-workspaces (`fuzz/`, `examples/<app>/`) inside `workspace_root`
/// that are not in `[workspace].members`:
/// - Non-excluded standalone nested crates are discovered automatically with `is_workspace_member = false`.
/// - `[workspace].exclude`d subcrates are skipped by default unless explicitly targeted via CLI `<paths>`.
fn discover_standalone_nested_packages(
    exclude_matcher: &WorkspaceExcludeMatcher,
    ctx: &mut DiscoveryCtx<'_>,
    packages: &mut Vec<PackageModel>,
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

    let candidate_manifests = collect_nested_manifests_walk(
        ctx.workspace_root,
        exclude_matcher,
        &canonical_explicit,
        &known_manifests,
    );

    for nested_manifest in candidate_manifests {
        let Ok(doc) = read_toml_doc(&nested_manifest) else {
            continue;
        };
        let Some(nested_dir) = nested_manifest.parent() else {
            continue;
        };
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
) -> Vec<PathBuf> {
    let mut found_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut nested_crate_roots: Vec<PathBuf> = Vec::new();

    let ws_root_owned = ws_root.to_path_buf();
    let explicit_owned = explicit_paths.to_vec();
    let exclude_clone = exclude_matcher.clone();

    let mut builder = ignore::WalkBuilder::new(ws_root);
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
        if dname.starts_with('.')
            || matches!(dname, "target" | "node_modules" | "catalog" | "vendor")
        {
            return false;
        }
        let can_dir = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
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
        if exclude_clone.is_excluded_rel_unix(&rel_unix) && !explicitly_targeted {
            return false;
        }
        true
    });

    for dent in builder.build().flatten() {
        let p = dent.path();
        if !dent.file_type().is_some_and(|ft| ft.is_dir()) || p == ws_root {
            continue;
        }
        let can_dir = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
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

    found_set.into_iter().collect()
}

#[cfg(test)]
mod tests {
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
