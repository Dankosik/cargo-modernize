//! Workspace scan coordinator, silent `catch_unwind` panic hook, single-file `why` attachment,
//! and unified `WorkspaceFinding` / `WorkspaceScanReport` output types.

mod discovery;
mod mod_tree;
mod runner;

use self::discovery::{
    PlanScope, find_owning_any_package, make_manifest_task, make_text_task, plan_workspace_files,
    to_ws_rel_unix,
};
use self::mod_tree::get_or_parse_discovery_file;
pub(crate) use self::runner::{
    BoundedRead, has_generated_marker_in_first_30_lines, read_bounded_utf8,
};
use self::runner::{
    LazyWorkerPool, RustTaskResult, ScanAccumulator, TextTaskResult, build_scope_cache,
    run_manifest_file_scan, run_parallel_rust_scans, run_parallel_text_scans,
};
use crate::catalog::{CatalogBundle, CatalogRuleRef};
use crate::config::EffectiveConfig;
use crate::context::{FileContext, SemverPosition, TargetKind};
use crate::engine::FindingOrigin;
use crate::filters::FileInlineKeeps;
use crate::fingerprint::FingerprintV1;
use crate::inventory::RustMinorVersion;
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, Confidence, RuleDefault, RuleStatus, SemverImpact,
    VerifiedBy,
};
use crate::scope_cache::WorkspaceScopeCache;
use crate::syntax_adapter::{LineCol, RustEdition};
use crate::workspace::{PackageModel, VersionBasis, WorkspaceModel};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

pub(crate) const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

// ============================================================================
// Silent `catch_unwind` panic hook (opt-in from CLI binary only)
// ============================================================================

thread_local! {
    static SILENT_PANIC_GUARD: Cell<bool> = const { Cell::new(false) };
}

static INSTALL_PANIC_HOOK: Once = Once::new();

struct SilentPanicScope;

impl SilentPanicScope {
    fn enter() -> Self {
        SILENT_PANIC_GUARD.with(|c| c.set(true));
        Self
    }
}

impl Drop for SilentPanicScope {
    fn drop(&mut self) {
        SILENT_PANIC_GUARD.with(|c| c.set(false));
    }
}

/// Installs a panic-hook wrapper that suppresses default `stderr` output while a scan worker's
/// `catch_unwind` scope is active. Must only be called by the CLI binary (`crates/cargo-modernize/src/main.rs`),
/// never implicitly inside library calls.
pub fn install_cli_silent_panic_hook() {
    INSTALL_PANIC_HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let suppress = SILENT_PANIC_GUARD.with(Cell::get);
            if !suppress {
                prev(info);
            }
        }));
    });
}

pub(super) fn run_with_silent_catch_unwind<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce() -> R,
{
    let _guard = SilentPanicScope::enter();
    let res = catch_unwind(AssertUnwindSafe(f));
    res.map_err(|payload| {
        if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "unexpected panic".to_string()
        }
    })
}

// ============================================================================
// Public ScanScope & Unified WorkspaceFinding types
// ============================================================================

/// Scope of packages and paths to scan.
#[derive(Debug, Clone, Default)]
pub struct ScanScope {
    /// Optional `-p <pkg>` package names.
    pub packages: BTreeSet<String>,
    /// Optional positional `<paths>` or `--diff` changed file paths.
    pub paths: Vec<PathBuf>,
    /// True when `paths` is an exhaustive allowlist (e.g. `--diff` even when 0 files changed).
    pub paths_are_exhaustive: bool,
}

impl ScanScope {
    pub(crate) fn is_narrowed(&self) -> bool {
        self.paths_are_exhaustive || !self.packages.is_empty() || !self.paths.is_empty()
    }
}

/// Diagnostic emitted when a configured `fingerprint` in `.cargo-modernize.toml` no longer matches
/// the unique finding in `(path, rule, scope)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleFingerprintNotice {
    pub config_file: String,
    pub rel_path: String,
    pub rule_id: String,
    pub scope_selector: Option<String>,
    pub old_fingerprint: String,
    pub new_fingerprint_short: String,
    pub new_fingerprint_full: String,
    pub line: usize,
}

/// Provenance track of a workspace finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTrack {
    Ast,
    Manifest,
    Text,
}

/// De-conflicted, fingerprinted finding ready for post-scan filtering and reporting.
#[derive(Debug, Clone)]
pub struct WorkspaceFinding {
    pub track: RuleTrack,
    pub fingerprint: FingerprintV1,
    pub rule_id: String,
    pub rule_aliases: Vec<String>,
    pub since: RustMinorVersion,
    pub confidence: Confidence,
    pub status: RuleStatus,
    pub default: RuleDefault,
    pub message: String,
    pub keep_when: Option<String>,
    pub check_condition: Option<String>,
    pub verified_by: Option<VerifiedBy>,
    pub behavior: BehaviorSpec,
    pub semver: SemverImpact,
    pub semver_position: SemverPosition,
    pub cfg_guarded: bool,
    pub origin: FindingOrigin,
    pub applicability: Option<Applicability>,
    pub suggested_replacement: Option<String>,
    pub package_id: Option<String>,
    pub package_name: String,
    pub manifest_path: PathBuf,
    pub target_name: Option<String>,
    pub target_kind: Option<TargetKind>,
    pub target_src_path: Option<PathBuf>,
    pub target_edition: Option<RustEdition>,
    pub disk_path: PathBuf,
    /// Workspace-relative `/` path for human display and Cargo JSON `spans[0].file_name`.
    pub rel_path: String,
    /// Package-relative `/` path used in `FingerprintV1` and local `.cargo-modernize.toml`.
    pub pkg_rel_path: String,
    pub byte_range: Range<usize>,
    pub start: LineCol,
    pub end: LineCol,
    pub matched_text: String,
    /// Exact full lines of the file intersecting `start.line..=end.line` (without `\r\n`), for JSON `DiagnosticSpanLine`.
    pub context_lines: Vec<(usize, String)>,
    pub scope_chain: String,
    pub structural_sketch: String,
    pub clippy_lints: Vec<ClippyLintSpec>,
    pub allowed_clippy_lints: BTreeSet<String>,
    pub enclosing_anchor_lines: Vec<usize>,
    pub msrv_reliable: bool,
}

/// Aggregated workspace scan statistics and failure signals.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspaceScanStats {
    pub rust_files_scanned: usize,
    pub manifest_files_scanned: usize,
    pub text_files_scanned: usize,
    /// Number of `.rs` files parsed during `ScanScope` module-tree discovery (observable for O(depth) tests).
    pub discovery_rs_files_parsed: usize,
    pub outside_module_tree_files: usize,
    pub outside_module_tree_dirs: BTreeMap<String, usize>,
    pub included_via_include_files: usize,
    pub skipped_generated_files: usize,
    pub skipped_non_utf8_files: usize,
    pub skipped_large_files: Vec<String>,
    pub files_with_parse_errors: usize,
    pub skipped_deep_subtrees: usize,
    pub skipped_macro_defs: usize,
    pub budget_skipped_macros: usize,
    pub unparsed_macro_fragments: usize,
    pub macro_calls_seen: usize,
    pub macro_fragments_parsed: usize,
    pub hidden_by_env_tier: usize,
    pub has_placeholders_count: usize,
    pub panicked_locations: Vec<String>,
    /// Non-`vendor` Cargo sub-workspaces skipped via `[workspace].exclude` (not explicitly targeted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_subworkspaces: Vec<String>,
    /// Rules with `default = "off"` that were not enabled, mapped to their suppressed site count.
    pub off_by_default_rule_sites: BTreeMap<String, usize>,
    /// Total findings suppressed by Clippy (`--clippy-messages` + `same-fix` `allow`/`expect`).
    pub suppressed_by_clippy: usize,
    pub suppressed_by_clippy_messages: usize,
    pub suppressed_by_clippy_allow: usize,
    /// Total findings suppressed by owner `keep` entries or inline `// cargo-modernize: keep`.
    pub suppressed_by_keep: usize,
    pub unused_keep_count: usize,
    pub unused_keeps: Vec<String>,
    pub stale_fingerprint_count: usize,
    pub stale_fingerprints: Vec<StaleFingerprintNotice>,
}

/// Group of packages sharing an identical `(VersionBasis, RustEdition)` for `basis:` header lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasisGroup {
    pub packages: Vec<String>,
    pub basis: VersionBasis,
    pub edition: RustEdition,
    pub static_manifest: bool,
}

/// Complete output of `scan_workspace`.
#[derive(Debug, Clone)]
pub struct WorkspaceScanReport {
    pub covers: [RustMinorVersion; 2],
    pub basis_groups: Vec<BasisGroup>,
    pub warnings: Vec<String>,
    pub findings: Vec<WorkspaceFinding>,
    pub stats: WorkspaceScanStats,
    /// Set of `(rel_path, canonical_rule_id)` pairs actually scanned in this run.
    pub(crate) scanned_file_rules: BTreeSet<(String, String)>,
    /// Extracted inline `// cargo-modernize: keep` directives per scanned file.
    pub(crate) inline_keeps_by_file: BTreeMap<String, FileInlineKeeps>,
    /// Canonical disk path -> all attached package manifest paths (for `--fix --verify` across `#[path]` consumers).
    pub file_manifests: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
}

// ============================================================================
// Workspace Scanner Entry Point
// ============================================================================

pub fn scan_workspace(
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    scope: &ScanScope,
) -> Result<WorkspaceScanReport, crate::error::ModernizeError> {
    let mut warnings = ws.warnings.clone();
    validate_config_rule_ids(catalog, config, &ws.workspace_root, &mut warnings);
    let mut stats = WorkspaceScanStats::default();
    if scope.packages.is_empty() && !scope.paths_are_exhaustive && scope.paths.is_empty() {
        stats.excluded_subworkspaces = ws.excluded_subworkspaces.clone();
    }

    // 1. Canonicalize explicit scope paths relative to CWD / workspace_root.
    let explicit_paths: Vec<PathBuf> = scope
        .paths
        .iter()
        .map(|p| {
            let abs = if p.is_absolute() {
                p.clone()
            } else {
                ws.workspace_root.join(p)
            };
            abs.canonicalize().unwrap_or(abs)
        })
        .collect();

    // 2. Prefix-filter packages before reading any `.rs` files.
    let active_packages: Vec<&PackageModel> = ws
        .packages
        .iter()
        .filter(|pkg| {
            if !scope.packages.is_empty() && !scope.packages.contains(&pkg.name) {
                return false;
            }
            if scope.paths_are_exhaustive || !explicit_paths.is_empty() {
                return explicit_paths.iter().any(|ep| {
                    ep.starts_with(&pkg.pkg_dir)
                        || pkg.pkg_dir.starts_with(ep)
                        || pkg
                            .targets
                            .iter()
                            .any(|t| t.src_path == *ep || t.src_path.starts_with(ep))
                });
            }
            true
        })
        .collect();

    // Build `basis:` groups and check catalog ceiling (`covers[1]`).
    let basis_groups = build_basis_groups(&active_packages, ws, scope);
    let max_cov = catalog.max_covered();
    let min_cov = catalog.min_covered();
    let mut warned_newer = BTreeSet::new();
    for bg in &basis_groups {
        if bg.basis.version > max_cov && warned_newer.insert(bg.basis.version) {
            warnings.push(format!(
                "project targets Rust {}, which is newer than catalog coverage (Rust {min_cov}-{max_cov}); scanning known rules up to {max_cov}",
                bg.basis.version
            ));
        }
    }

    // Fast-path exit when `--diff` is empty (0 changed files), avoiding module discovery & worker pool.
    if scope.paths_are_exhaustive && explicit_paths.is_empty() {
        return Ok(WorkspaceScanReport {
            covers: [min_cov, max_cov],
            basis_groups,
            warnings,
            findings: Vec::new(),
            stats,
            scanned_file_rules: BTreeSet::new(),
            inline_keeps_by_file: BTreeMap::new(),
            file_manifests: BTreeMap::new(),
        });
    }

    // Lazily initialize a shared 16 MiB-stack worker pool only when a discovery wave has enough work;
    // small crates and restricted scans cap their thread count to actual file count.
    let is_restricted = scope.paths_are_exhaustive || !explicit_paths.is_empty();
    let mut shared_pool = LazyWorkerPool::new();

    // 3. Plan Rust module files, manifests, and text files!
    let plan = plan_workspace_files(
        ws,
        PlanScope {
            active_packages: &active_packages,
            explicit_paths: &explicit_paths,
            paths_are_exhaustive: scope.paths_are_exhaustive,
        },
        config,
        &catalog.text_rules,
        &mut stats,
        (!is_restricted && !active_packages.is_empty()).then_some(&mut shared_pool),
    );
    warnings.extend(plan.warnings);

    // 4. Construct thread-safe `WorkspaceScopeCache` (`OnceLock<Option<Arc<ModuleScopeSummary>>>`),
    // pre-seeded with crate-root & parent module scopes built during discovery.
    let scope_cache = build_scope_cache(
        &plan.all_known_mod_files,
        &plan.precomputed_scopes,
        plan.parent_attachments,
    );

    // 5. Execute AST + in-worker `.rs` text-rule scans across `plan.rust_files` on the 16 MiB `rayon` pool.
    let ast_outcomes = run_parallel_rust_scans(
        plan.rust_files,
        &catalog.ast_rules,
        &catalog.text_rules,
        config,
        &scope_cache,
        shared_pool.as_ref(),
    )?;

    let mut acc = ScanAccumulator {
        stats,
        scanned_file_rules: BTreeSet::new(),
        inline_keeps_by_file: BTreeMap::new(),
        findings: Vec::new(),
    };
    let mut crate_root_unconditional_lints: HashMap<PathBuf, (Vec<String>, Vec<String>)> =
        HashMap::new();

    for outcome in ast_outcomes {
        match outcome {
            RustTaskResult::SkippedLarge { rel_path } => {
                acc.stats.skipped_large_files.push(rel_path);
            }
            RustTaskResult::SkippedNonUtf8 => {
                acc.stats.skipped_non_utf8_files += 1;
            }
            RustTaskResult::SkippedGenerated => {
                acc.stats.skipped_generated_files += 1;
            }
            RustTaskResult::Panicked { rel_path, reason } => {
                acc.stats
                    .panicked_locations
                    .push(format!("{rel_path} ({reason})"));
            }
            RustTaskResult::Scanned(done) => {
                acc.stats.rust_files_scanned += 1;
                for rid in done.scanned_rules {
                    acc.scanned_file_rules.insert((done.rel_path.clone(), rid));
                }
                let root_rel_for_lints =
                    (!done.unconditional_root_lints.is_empty()).then(|| done.rel_path.clone());
                if !done.inline_keeps.is_empty() {
                    acc.inline_keeps_by_file
                        .insert(done.rel_path, done.inline_keeps);
                }
                if done.file_stats.parse_errors > 0 {
                    acc.stats.files_with_parse_errors += 1;
                }
                acc.stats.skipped_deep_subtrees += done.file_stats.skipped_deep_subtrees;
                acc.stats.skipped_macro_defs += done.file_stats.skipped_macro_defs;
                acc.stats.budget_skipped_macros += done.file_stats.budget_skipped_macros;
                acc.stats.macro_calls_seen += done.file_stats.macro_calls_seen;
                acc.stats.macro_fragments_parsed += done.file_stats.macro_fragments_parsed;
                acc.stats.unparsed_macro_fragments += done.file_stats.macros_with_unparsed_tokens;
                acc.stats.hidden_by_env_tier += done.file_stats.hidden_by_env_tier;

                for (off_id, cnt) in done.off_by_default_counts {
                    *acc.stats
                        .off_by_default_rule_sites
                        .entry(off_id)
                        .or_insert(0) += cnt;
                }
                if let Some(root_rel) = root_rel_for_lints {
                    let entry = crate_root_unconditional_lints
                        .entry(done.manifest_path)
                        .or_default();
                    entry.0.extend(done.unconditional_root_lints);
                    if !entry.1.contains(&root_rel) {
                        entry.1.push(root_rel);
                    }
                }
                for wf in done.findings {
                    if wf.applicability == Some(Applicability::HasPlaceholders) {
                        acc.stats.has_placeholders_count += 1;
                    }
                    acc.findings.push(wf);
                }
            }
        }
    }

    // 6. Execute structural `Cargo.toml` rules (`catalog/manifest-rules.toml`).
    for mf_task in &plan.manifest_files {
        run_manifest_file_scan(
            mf_task,
            ws,
            &catalog.manifest_rules,
            config,
            &crate_root_unconditional_lints,
            &mut acc,
        );
    }

    // 7. Execute non-Rust text rules (`catalog/text-rules.toml`) in parallel on the shared worker pool.
    if !catalog.text_rules.is_empty() && !plan.text_files.is_empty() {
        let text_outcomes = run_parallel_text_scans(
            &plan.text_files,
            &catalog.text_rules,
            config,
            shared_pool.as_ref(),
        )?;
        for outcome in text_outcomes {
            match outcome {
                TextTaskResult::Skipped => {}
                TextTaskResult::SkippedLarge { rel_path } => {
                    acc.stats.skipped_large_files.push(rel_path);
                }
                TextTaskResult::SkippedNonUtf8 => {
                    acc.stats.skipped_non_utf8_files += 1;
                }
                TextTaskResult::SkippedGenerated => {
                    acc.stats.skipped_generated_files += 1;
                }
                TextTaskResult::Scanned(done) => {
                    acc.stats.text_files_scanned += 1;
                    for rid in done.scanned_rules {
                        acc.scanned_file_rules.insert((done.rel_path.clone(), rid));
                    }
                    if !done.inline_keeps.is_empty() {
                        acc.inline_keeps_by_file
                            .insert(done.rel_path, done.inline_keeps);
                    }
                    for (off_id, cnt) in done.off_by_default_counts {
                        *acc.stats
                            .off_by_default_rule_sites
                            .entry(off_id)
                            .or_insert(0) += cnt;
                    }
                    acc.findings.extend(done.findings);
                }
            }
        }
    }

    // Sort deterministically by `(rel_path, byte_range.start, byte_range.end, rule_id)`.
    acc.findings.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.byte_range.start.cmp(&b.byte_range.start))
            .then_with(|| a.byte_range.end.cmp(&b.byte_range.end))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    Ok(WorkspaceScanReport {
        covers: catalog.covers,
        basis_groups,
        warnings,
        findings: acc.findings,
        stats: acc.stats,
        scanned_file_rules: acc.scanned_file_rules,
        inline_keeps_by_file: acc.inline_keeps_by_file,
        file_manifests: plan.file_manifests,
    })
}

/// Target attachment classification for a single file inside a discovered `WorkspaceModel` (`why`).
#[derive(Clone)]
pub(crate) enum SingleFileAttachment {
    RustModule {
        pkg_dir: PathBuf,
        basis: VersionBasis,
        rel_path: String,
        file_ctx: Box<FileContext>,
        scope_cache: Arc<WorkspaceScopeCache>,
    },
    RustIncludedViaInclude {
        rel_path: String,
    },
    RustOutsideModuleTree {
        rel_path: String,
    },
    Manifest {
        is_workspace_root: bool,
        is_workspace_member: bool,
        package_name: String,
        effective_msrv: RustMinorVersion,
        msrv_reliable: bool,
        effective_edition: Option<RustEdition>,
        rel_path: String,
        unconditional_root_lints: Vec<String>,
        crate_root_lint_files: Vec<String>,
    },
    Text {
        effective_msrv: RustMinorVersion,
        msrv_reliable: bool,
        effective_edition: Option<RustEdition>,
        rel_path: String,
    },
}

/// Attaches a single canonicalized file path to its Cargo package/target context inside `ws` (used by `why`).
pub(crate) fn attach_single_file_in_workspace(
    ws: &WorkspaceModel,
    config: &EffectiveConfig,
    packages_filter: &BTreeSet<String>,
    canon_file: &Path,
) -> SingleFileAttachment {
    let rel_path = to_ws_rel_unix(&ws.workspace_root, canon_file);
    let active_packages: Vec<&PackageModel> = ws
        .packages
        .iter()
        .filter(|pkg| {
            if !packages_filter.is_empty() && !packages_filter.contains(&pkg.name) {
                return false;
            }
            canon_file.starts_with(&pkg.pkg_dir) || pkg.pkg_dir.starts_with(canon_file)
        })
        .collect();

    let fname = canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    if fname == "Cargo.toml" {
        let mf = make_manifest_task(ws, canon_file);
        let mut root_lints = Vec::new();
        let mut root_lint_files = Vec::new();
        if let Some(pkg) = ws.packages.iter().find(|p| p.manifest_path == canon_file) {
            let mut dummy_cache = HashMap::new();
            let mut dummy_stats = WorkspaceScanStats::default();
            for t in &pkg.targets {
                if matches!(
                    t.kind,
                    TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin
                ) && t.src_path.is_file()
                {
                    let root_disp = to_ws_rel_unix(&ws.workspace_root, &t.src_path);
                    if let Some(disc) = get_or_parse_discovery_file(
                        &t.src_path,
                        &root_disp,
                        t.edition,
                        true,
                        &mut dummy_cache,
                        &mut dummy_stats,
                    ) {
                        if !disc.unconditional_root_lints.is_empty()
                            && !root_lint_files.contains(&root_disp)
                        {
                            root_lint_files.push(root_disp);
                        }
                        root_lints.extend(disc.unconditional_root_lints.iter().cloned());
                    }
                }
            }
        }
        return SingleFileAttachment::Manifest {
            is_workspace_root: mf.is_workspace_root,
            is_workspace_member: mf.is_workspace_member,
            package_name: mf.package_name,
            effective_msrv: mf.effective_msrv,
            msrv_reliable: mf.msrv_reliable,
            effective_edition: mf.effective_edition,
            rel_path: mf.rel_path,
            unconditional_root_lints: root_lints,
            crate_root_lint_files: root_lint_files,
        };
    }

    if canon_file.extension().and_then(|s| s.to_str()) == Some("rs") {
        let mut stats = WorkspaceScanStats::default();
        // Bypass `.cargo-modernize.toml` `exclude` when attaching for `why` so we can still explain excluded files!
        let mut unexcluded = config.clone();
        unexcluded.workspace_layer = None;
        unexcluded.package_layers.clear();
        let explicit = vec![canon_file.to_path_buf()];
        let plan = plan_workspace_files(
            ws,
            PlanScope {
                active_packages: &active_packages,
                explicit_paths: &explicit,
                paths_are_exhaustive: true,
            },
            &unexcluded,
            &[],
            &mut stats,
            None,
        );

        if let Some(rf) = plan
            .rust_files
            .into_iter()
            .find(|r| r.disk_path == canon_file)
        {
            let basis = ws
                .packages
                .iter()
                .find(|p| p.name == rf.package_name)
                .map(|p| p.basis.clone())
                .unwrap_or_else(|| VersionBasis {
                    version: rf.file_ctx.msrv,
                    reliable: rf.file_ctx.is_msrv_reliable,
                    source_label: "workspace".to_string(),
                });
            let scope_cache = build_scope_cache(
                &plan.all_known_mod_files,
                &plan.precomputed_scopes,
                plan.parent_attachments,
            );
            return SingleFileAttachment::RustModule {
                pkg_dir: rf.pkg_dir,
                basis,
                rel_path: rf.rel_path,
                file_ctx: Box::new(rf.file_ctx),
                scope_cache,
            };
        }

        if stats.included_via_include_files > 0 {
            return SingleFileAttachment::RustIncludedViaInclude { rel_path };
        }
        return SingleFileAttachment::RustOutsideModuleTree { rel_path };
    }

    let owning = find_owning_any_package(&ws.packages, canon_file);
    let tf = make_text_task(ws, canon_file, owning);
    SingleFileAttachment::Text {
        effective_msrv: tf.effective_msrv,
        msrv_reliable: tf.msrv_reliable,
        effective_edition: tf.effective_edition,
        rel_path: tf.rel_path,
    }
}

fn build_basis_groups(
    active_packages: &[&PackageModel],
    ws: &WorkspaceModel,
    scope: &ScanScope,
) -> Vec<BasisGroup> {
    let mut grouped: BTreeMap<(VersionBasis, RustEdition), Vec<String>> = BTreeMap::new();
    let pkgs: Vec<&PackageModel> = if !active_packages.is_empty() {
        active_packages.to_vec()
    } else {
        ws.packages
            .iter()
            .filter(|p| scope.packages.is_empty() || scope.packages.contains(&p.name))
            .collect()
    };
    for p in pkgs {
        grouped
            .entry((p.basis.clone(), p.edition))
            .or_default()
            .push(p.name.clone());
    }
    grouped
        .into_iter()
        .map(|((basis, edition), mut packages)| {
            packages.sort();
            packages.dedup();
            BasisGroup {
                packages,
                basis,
                edition,
                static_manifest: ws.used_static_manifest,
            }
        })
        .collect()
}

fn validate_config_rule_ids(
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    workspace_root: &Path,
    warnings: &mut Vec<String>,
) {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut check = |id: &str, source: &str, warn_guideline: bool| {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed == crate::rules::TEST_PANIC_RULE_ID {
            return;
        }
        if !seen.insert((trimmed.to_string(), source.to_string())) {
            return;
        }
        match catalog.find_rule(trimmed) {
            None => {
                warnings.push(format!(
                    "unknown rule `{trimmed}` in {source} (ignored); run `cargo modernize guidelines list` to see valid rule IDs"
                ));
            }
            Some(resolved) if warn_guideline => {
                if matches!(resolved.rule, CatalogRuleRef::Guideline(_)) {
                    warnings.push(format!(
                        "rule `{trimmed}` in {source} is guideline-only (C4) and has no CST scanner detector; run `cargo modernize explain {trimmed}`"
                    ));
                }
            }
            Some(_) => {}
        }
    };

    for id in &config.cli_only_rules {
        check(id, "--rule", true);
    }
    for id in &config.cli_enable {
        check(id, "--enable", true);
    }
    for id in &config.cli_disable {
        check(id, "--disable", false);
    }
    if let Some(ref layer) = config.workspace_layer {
        let src = to_ws_rel_unix(workspace_root, &layer.file_path);
        for id in &layer.enable {
            check(id, &src, true);
        }
        for id in &layer.disable {
            check(id, &src, false);
        }
    }
    for layer in config.package_layers.values() {
        let src = to_ws_rel_unix(workspace_root, &layer.file_path);
        for id in &layer.enable {
            check(id, &src, true);
        }
        for id in &layer.disable {
            check(id, &src, false);
        }
    }
}
