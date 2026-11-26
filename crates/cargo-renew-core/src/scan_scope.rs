//! `ScanScope` workspace planner, $O(\text{depth})$ upward target attachment, shared-file
//! constraint intersection, 16 MiB worker pool with silent `catch_unwind`, and unified
//! AST / `Cargo.toml` / text rule execution (`design.md §4.6`, `§6`, `T03`, `Р2-4`, `Р2-6`).

use crate::catalog::CatalogBundle;
use crate::config::EffectiveConfig;
use crate::context::{
    EnvTier, FileContext, InheritedModContext, SemverPosition, TargetKind,
    apply_compact_attr_to_mod_ctx, apply_lint_attr_to_allowed_clippy, compact_attr_tokens,
    detect_crate_root_env_tier, normalize_clippy_lint_name,
};
use crate::engine::{FileScanStats, Finding, FindingOrigin, ScanFileOptions, scan_file_dual};
use crate::filters::{
    FileInlineKeeps, extract_file_inline_keeps, extract_file_inline_keeps_excluding,
};
use crate::fingerprint::{FingerprintV1, normalize_pkg_rel_path_unix};
use crate::fragments::{FragmentStats, extract_fragments_from_tree};
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{
    ManifestFinding, ManifestRuleSpec, TargetManifestInput, scan_manifest_toml,
};
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, CompiledRule, Confidence, RuleDefault, RuleStatus,
    SemverImpact, VerifiedBy,
};
use crate::scope_cache::{ParentAttachment, WorkspaceScopeCache};
use crate::syntax_adapter::{
    LineCol, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, Utf8BomText, WalkEvent,
    parse_source_file, parse_string_token_value, strip_raw_ident,
};
use crate::text_rules::{
    CompiledTextRule, TextFinding, is_hard_excluded_from_text_rules, scan_text_file,
};
use crate::workspace::{PackageModel, TargetModel, VersionBasis, WorkspaceModel};
use ignore::WalkBuilder;
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

// ============================================================================
// Silent `catch_unwind` panic hook (opt-in from CLI binary only, `Р4`)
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
/// `catch_unwind` scope is active. Must only be called by the CLI binary (`crates/cargo-renew/src/main.rs`),
/// never implicitly inside library calls (`Р4`).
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

fn run_with_silent_catch_unwind<F, R>(f: F) -> Result<R, String>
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

/// Scope of packages and paths to scan (`design.md §4.6`, `Р2-6`).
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
    pub fn is_narrowed(&self) -> bool {
        self.paths_are_exhaustive || !self.packages.is_empty() || !self.paths.is_empty()
    }
}

/// Diagnostic emitted when a configured `fingerprint` in `.cargo-renew.toml` no longer matches
/// the unique finding in `(path, rule, scope)` (`design.md §4.6`, `T05`).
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

/// Notice emitted by `--diff` when `Cargo.toml`, `clippy.toml`, or `rust-toolchain[.toml]` raised
/// MSRV or edition, unlocking additional catalog rules across untouched code (`design.md §4.6`, `T05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsrvDeltaNotice {
    pub packages: Vec<String>,
    pub old_msrv: Option<RustMinorVersion>,
    pub new_msrv: RustMinorVersion,
    pub old_edition: Option<RustEdition>,
    pub new_edition: RustEdition,
    pub unlocked_rules_count: usize,
}

/// Provenance track of a workspace finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTrack {
    Ast,
    Manifest,
    Text,
}

/// De-conflicted, fingerprinted finding ready for filtering (`T05`), reporting (`T03`), or fixing (`T14`).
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
    /// Package-relative `/` path used in `FingerprintV1` and local `.cargo-renew.toml`.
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
    pub ast_detail: Option<Finding>,
}

/// Aggregated workspace scan statistics and failure signals (`design.md §6`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspaceScanStats {
    pub rust_files_scanned: usize,
    pub manifest_files_scanned: usize,
    pub text_files_scanned: usize,
    /// Number of `.rs` files parsed during `ScanScope` module-tree discovery (observable for $O(\text{depth})$ tests).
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
    pub macro_arg_total_bytes: usize,
    pub macro_arg_parsed_bytes: usize,
    pub macro_arg_explained_bytes: usize,
    pub hidden_by_env_tier: usize,
    pub has_placeholders_count: usize,
    pub panicked_locations: Vec<String>,
    /// Rules with `default = "off"` that were not enabled, mapped to their suppressed site count (`design.md §4.7`).
    pub off_by_default_rule_sites: BTreeMap<String, usize>,
    /// Total findings suppressed by Clippy (`--clippy-messages` + `same-fix` `allow`/`expect`) (`T05`).
    pub suppressed_by_clippy: usize,
    pub suppressed_by_clippy_messages: usize,
    pub suppressed_by_clippy_allow: usize,
    /// Total findings suppressed by owner `keep` entries or inline `// cargo-renew: keep` (`T05`).
    pub suppressed_by_keep: usize,
    pub unused_keep_count: usize,
    pub unused_keeps: Vec<String>,
    pub stale_fingerprint_count: usize,
    pub stale_fingerprints: Vec<StaleFingerprintNotice>,
    pub msrv_deltas: Vec<MsrvDeltaNotice>,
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
    /// Set of workspace-relative `/` paths actually scanned in this run (used by `T05` unused-`keep` audit).
    pub scanned_rel_paths: BTreeSet<String>,
    /// Set of `(rel_path, canonical_rule_id)` pairs actually scanned in this run (`T05`).
    pub scanned_file_rules: BTreeSet<(String, String)>,
    /// Extracted inline `// cargo-renew: keep` directives per scanned file (`T05`).
    pub inline_keeps_by_file: BTreeMap<String, FileInlineKeeps>,
}

// ============================================================================
// Workspace Scanner Entry Point
// ============================================================================

pub fn scan_workspace(
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    scope: &ScanScope,
) -> Result<WorkspaceScanReport, crate::error::RenewError> {
    let mut warnings = ws.warnings.clone();
    let mut stats = WorkspaceScanStats::default();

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

    // 2. Prefix-filter packages BEFORE reading any `.rs` files (`design.md §4.6`, `Р2-6`)!
    let active_packages: Vec<&PackageModel> = ws
        .packages
        .iter()
        .filter(|pkg| {
            if !scope.packages.is_empty() && !scope.packages.contains(&pkg.name) {
                return false;
            }
            if scope.paths_are_exhaustive || !explicit_paths.is_empty() {
                return explicit_paths
                    .iter()
                    .any(|ep| ep.starts_with(&pkg.pkg_dir) || pkg.pkg_dir.starts_with(ep));
            }
            true
        })
        .collect();

    // Build `basis:` groups and check catalog ceiling (`covers[1]`).
    let basis_groups = build_basis_groups(&active_packages, ws, scope);
    let max_cov = catalog.triage.max_covered();
    let min_cov = catalog.triage.min_covered();
    let mut warned_newer = BTreeSet::new();
    for bg in &basis_groups {
        if bg.basis.version > max_cov && warned_newer.insert(bg.basis.version) {
            warnings.push(format!(
                "project targets Rust {}, which is newer than catalog coverage (Rust {min_cov}-{max_cov}); scanning known rules up to {max_cov}",
                bg.basis.version
            ));
        }
    }

    // Fast-path exit when `--diff` is empty (0 changed files), avoiding module discovery & worker pool (`Р5 §3.3`)!
    if scope.paths_are_exhaustive && explicit_paths.is_empty() {
        return Ok(WorkspaceScanReport {
            covers: [min_cov, max_cov],
            basis_groups,
            warnings,
            findings: Vec::new(),
            stats,
            scanned_rel_paths: BTreeSet::new(),
            scanned_file_rules: BTreeSet::new(),
            inline_keeps_by_file: BTreeMap::new(),
        });
    }

    // 3. Plan Rust module files, manifests, and text files!
    let plan = plan_workspace_files(
        ws,
        &active_packages,
        config,
        &explicit_paths,
        scope.paths_are_exhaustive,
        &mut stats,
    );

    // 4. Construct thread-safe `WorkspaceScopeCache` (`OnceLock<Option<Arc<ModuleScopeSummary>>>`).
    let scope_cache = Arc::new(WorkspaceScopeCache::with_multi_parents_and_buffers(
        plan.all_known_mod_files.iter().map(|(disp, (path, ed))| {
            (
                disp.clone(),
                path.clone(),
                *ed,
                plan.preloaded_buffers.get(path).cloned(),
            )
        }),
        plan.parent_attachments,
    ));

    // 5. Execute AST scans across `plan.rust_files` on a 16 MiB `rayon` worker pool with `catch_unwind`!
    let ast_outcomes =
        run_parallel_rust_scans(&plan.rust_files, &catalog.ast_rules, config, &scope_cache)?;

    let mut all_findings: Vec<WorkspaceFinding> = Vec::new();
    let mut scanned_rel_paths: BTreeSet<String> = BTreeSet::new();
    let mut scanned_file_rules: BTreeSet<(String, String)> = BTreeSet::new();
    let mut inline_keeps_by_file: BTreeMap<String, FileInlineKeeps> = BTreeMap::new();
    let mut crate_root_unconditional_lints: HashMap<PathBuf, Vec<String>> = HashMap::new();

    for outcome in ast_outcomes {
        match outcome {
            RustTaskResult::SkippedLarge { rel_path } => {
                stats.skipped_large_files.push(rel_path);
            }
            RustTaskResult::SkippedNonUtf8 => {
                stats.skipped_non_utf8_files += 1;
            }
            RustTaskResult::SkippedGenerated => {
                stats.skipped_generated_files += 1;
            }
            RustTaskResult::Panicked { rel_path, reason } => {
                stats
                    .panicked_locations
                    .push(format!("{rel_path} ({reason})"));
            }
            RustTaskResult::Scanned(done) => {
                stats.rust_files_scanned += 1;
                scanned_rel_paths.insert(done.planned.rel_path.clone());
                for rid in done.scanned_rules {
                    scanned_file_rules.insert((done.planned.rel_path.clone(), rid));
                }
                if !done.inline_keeps.is_empty() {
                    inline_keeps_by_file.insert(done.planned.rel_path.clone(), done.inline_keeps);
                }
                if done.file_stats.parse_errors > 0 {
                    stats.files_with_parse_errors += 1;
                }
                stats.skipped_deep_subtrees += done.file_stats.skipped_deep_subtrees;
                stats.skipped_macro_defs += done.file_stats.skipped_macro_defs;
                stats.budget_skipped_macros += done.file_stats.budget_skipped_macros;
                stats.macro_calls_seen += done.file_stats.macro_calls_seen;
                stats.macro_fragments_parsed += done.file_stats.macro_fragments_parsed;
                stats.unparsed_macro_fragments += done.file_stats.macros_with_unparsed_tokens;
                stats.macro_arg_total_bytes += done.file_stats.macro_arg_total_bytes;
                stats.macro_arg_parsed_bytes += done.file_stats.macro_arg_parsed_bytes;
                stats.macro_arg_explained_bytes += done.file_stats.macro_arg_explained_bytes;
                stats.hidden_by_env_tier += done.file_stats.hidden_by_env_tier;

                for (off_id, cnt) in done.off_by_default_counts {
                    *stats.off_by_default_rule_sites.entry(off_id).or_insert(0) += cnt;
                }
                if !done.unconditional_root_lints.is_empty() {
                    crate_root_unconditional_lints
                        .entry(done.planned.manifest_path.clone())
                        .or_default()
                        .extend(done.unconditional_root_lints);
                }
                for wf in done.findings {
                    if wf.applicability == Some(Applicability::HasPlaceholders) {
                        stats.has_placeholders_count += 1;
                    }
                    all_findings.push(wf);
                }

                // Also run `text-rules.toml` across attached module-tree `.rs` files (`design.md §4.10`, `§6`),
                // restricting `.rs` matches to string literal tokens (`Р5 §2.5`) while reusing `done.raw_text`!
                if !catalog.text_rules.is_empty() {
                    run_text_rules_on_attached_rust_file(
                        &done.planned,
                        &done.raw_text,
                        &done.string_literal_disk_ranges,
                        &catalog.text_rules,
                        config,
                        &mut stats,
                        &mut scanned_file_rules,
                        &mut all_findings,
                    );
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
            &mut stats,
            &mut scanned_rel_paths,
            &mut scanned_file_rules,
            &mut inline_keeps_by_file,
            &mut all_findings,
        );
    }

    // 7. Execute non-Rust text rules (`catalog/text-rules.toml`).
    if !catalog.text_rules.is_empty() {
        for tf_task in &plan.text_files {
            run_text_file_scan(
                tf_task,
                &catalog.text_rules,
                config,
                &mut stats,
                &mut scanned_rel_paths,
                &mut scanned_file_rules,
                &mut inline_keeps_by_file,
                &mut all_findings,
            );
        }
    }

    // Sort deterministically by `(rel_path, byte_range.start, byte_range.end, rule_id)`.
    all_findings.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.byte_range.start.cmp(&b.byte_range.start))
            .then_with(|| a.byte_range.end.cmp(&b.byte_range.end))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    Ok(WorkspaceScanReport {
        covers: catalog.triage.covers,
        basis_groups,
        warnings,
        findings: all_findings,
        stats,
        scanned_rel_paths,
        scanned_file_rules,
        inline_keeps_by_file,
    })
}

/// Target attachment classification for a single file inside a discovered `WorkspaceModel` (`T06` `why`).
#[derive(Clone)]
pub enum SingleFileAttachment {
    RustModule {
        package_name: String,
        pkg_dir: PathBuf,
        basis: VersionBasis,
        target_name: String,
        target_kind: TargetKind,
        rel_path: String,
        pkg_rel_path: String,
        file_ctx: Box<FileContext>,
        scope_cache: Arc<WorkspaceScopeCache>,
    },
    RustIncludedViaInclude {
        package_name: Option<String>,
        pkg_dir: Option<PathBuf>,
        basis: Option<VersionBasis>,
        edition: RustEdition,
        rel_path: String,
    },
    RustOutsideModuleTree {
        package_name: Option<String>,
        pkg_dir: Option<PathBuf>,
        basis: Option<VersionBasis>,
        edition: RustEdition,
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
    },
    Text {
        package_name: String,
        effective_msrv: RustMinorVersion,
        msrv_reliable: bool,
        effective_edition: Option<RustEdition>,
        rel_path: String,
    },
}

/// Attaches a single canonicalized file path to its Cargo package/target context inside `ws` (`T06` `why`).
pub fn attach_single_file_in_workspace(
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
        let mf = make_manifest_task(ws, canon_file, &active_packages);
        let mut root_lints = Vec::new();
        if let Some(pkg) = ws.packages.iter().find(|p| p.manifest_path == canon_file) {
            let mut dummy_cache = HashMap::new();
            let mut dummy_stats = WorkspaceScanStats::default();
            for t in &pkg.targets {
                if matches!(
                    t.kind,
                    TargetKind::Lib | TargetKind::ProcMacro | TargetKind::Bin
                ) && t.src_path.is_file()
                    && let Some(disc) = get_or_parse_discovery_file(
                        &t.src_path,
                        t.edition,
                        true,
                        &mut dummy_cache,
                        &mut dummy_stats,
                    )
                {
                    root_lints.extend(disc.unconditional_root_lints.iter().cloned());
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
        };
    }

    if canon_file.extension().and_then(|s| s.to_str()) == Some("rs") {
        let mut stats = WorkspaceScanStats::default();
        // Bypass `.cargo-renew.toml` `exclude` when attaching for `why` so we can still explain excluded files!
        let mut unexcluded = config.clone();
        unexcluded.workspace_layer = None;
        unexcluded.package_layers.clear();
        let explicit = vec![canon_file.to_path_buf()];
        let plan = plan_workspace_files(
            ws,
            &active_packages,
            &unexcluded,
            &explicit,
            true,
            &mut stats,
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
            let scope_cache = Arc::new(WorkspaceScopeCache::with_multi_parents_and_buffers(
                plan.all_known_mod_files.iter().map(|(disp, (path, ed))| {
                    (
                        disp.clone(),
                        path.clone(),
                        *ed,
                        plan.preloaded_buffers.get(path).cloned(),
                    )
                }),
                plan.parent_attachments,
            ));
            return SingleFileAttachment::RustModule {
                package_name: rf.package_name,
                pkg_dir: rf.pkg_dir,
                basis,
                target_name: rf.primary_target_name,
                target_kind: rf.primary_target_kind,
                rel_path: rf.rel_path,
                pkg_rel_path: rf.pkg_rel_path,
                file_ctx: Box::new(rf.file_ctx),
                scope_cache,
            };
        }

        let owning = find_owning_any_package(&ws.packages, canon_file);
        let fallback_ed = owning
            .map(|p| p.edition)
            .or_else(|| ws.packages.first().map(|p| p.edition))
            .unwrap_or(RustEdition::Edition2021);
        if stats.included_via_include_files > 0 {
            return SingleFileAttachment::RustIncludedViaInclude {
                package_name: owning.map(|p| p.name.clone()),
                pkg_dir: owning.map(|p| p.pkg_dir.clone()),
                basis: owning.map(|p| p.basis.clone()),
                edition: fallback_ed,
                rel_path,
            };
        }
        return SingleFileAttachment::RustOutsideModuleTree {
            package_name: owning.map(|p| p.name.clone()),
            pkg_dir: owning.map(|p| p.pkg_dir.clone()),
            basis: owning.map(|p| p.basis.clone()),
            edition: fallback_ed,
            rel_path,
        };
    }

    let owning = find_owning_any_package(&ws.packages, canon_file);
    let tf = make_text_task(ws, canon_file, owning);
    SingleFileAttachment::Text {
        package_name: tf.package_name,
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

// ============================================================================
// `ScanScope` Planner & Upward $O(\text{depth})$ Module Tree Discovery
// ============================================================================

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
struct PlannedRustFile {
    disk_path: PathBuf,
    rel_path: String,
    pkg_rel_path: String,
    pkg_dir: PathBuf,
    package_id: String,
    package_name: String,
    manifest_path: PathBuf,
    primary_target_name: String,
    primary_target_kind: TargetKind,
    primary_target_src_path: PathBuf,
    is_crate_root: bool,
    file_ctx: FileContext,
    unconditional_root_lints: Vec<String>,
    preloaded_text: Option<Arc<str>>,
}

#[derive(Debug, Clone)]
struct PlannedManifestFile {
    disk_path: PathBuf,
    rel_path: String,
    pkg_rel_path: String,
    pkg_dir: PathBuf,
    is_workspace_root: bool,
    is_workspace_member: bool,
    package_id: Option<String>,
    package_name: String,
    effective_msrv: RustMinorVersion,
    msrv_reliable: bool,
    effective_edition: Option<RustEdition>,
}

#[derive(Debug, Clone)]
struct PlannedTextFile {
    disk_path: PathBuf,
    rel_path: String,
    pkg_rel_path: String,
    pkg_dir: Option<PathBuf>,
    package_id: Option<String>,
    package_name: String,
    manifest_path: PathBuf,
    effective_msrv: RustMinorVersion,
    msrv_reliable: bool,
    effective_edition: Option<RustEdition>,
}

struct ScanPlan {
    rust_files: Vec<PlannedRustFile>,
    manifest_files: Vec<PlannedManifestFile>,
    text_files: Vec<PlannedTextFile>,
    all_known_mod_files: HashMap<String, (PathBuf, RustEdition)>,
    parent_attachments: HashMap<String, Vec<ParentAttachment>>,
    preloaded_buffers: HashMap<PathBuf, Arc<str>>,
}

#[derive(Debug, Clone)]
struct ModEdge {
    mod_name: String,
    child_candidates: Vec<PathBuf>,
    inline_chain: Vec<String>,
    attr_compacts: Vec<String>,
}

#[derive(Debug, Clone)]
struct ParsedDiscoveryFile {
    raw_text: Arc<str>,
    parsed_as_crate_root: bool,
    mod_edges: Vec<ModEdge>,
    included_paths: Vec<PathBuf>,
    root_env_by_kind: HashMap<TargetKind, (EnvTier, bool)>,
    prefer_core_from_attrs: bool,
    unconditional_root_lints: Vec<String>,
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

fn plan_workspace_files(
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
    // works even in restricted (`--diff` / single-file) mode (`Р3-3`)!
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
        // Expand candidate files inside `explicit_paths` and attach `.rs` files bottom-up in O(depth)!
        let candidate_files = collect_explicit_candidate_files(ws, explicit_paths, config);
        // Lazy per-package `.rs` list used ONLY if upward O(depth) attachment needs byte-search `"path"` fallback.
        let mut pkg_rs_index_cache: HashMap<usize, Vec<PathBuf>> = HashMap::new();

        for cand_file in &candidate_files {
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

    // Remove any `included!("...")` file from standalone `file_targets` (unless it is literally a target root)
    // and count it in `stats.included_via_include_files` (`design.md §4.6` line 645).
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
            manifest_files.push(make_manifest_task(
                ws,
                &ws.root_manifest_path,
                active_packages,
            ));
        }
        for pkg in active_packages {
            if pkg.manifest_path.is_file()
                && !config.is_path_excluded(&pkg.manifest_path, Some(&pkg.pkg_dir))
                && seen_manifests.insert(pkg.manifest_path.clone())
            {
                manifest_files.push(make_manifest_task(ws, &pkg.manifest_path, active_packages));
            }
        }

        let walk_roots: Vec<PathBuf> = if active_packages.len() == ws.packages.len() {
            vec![ws.workspace_root.clone()]
        } else {
            active_packages.iter().map(|p| p.pkg_dir.clone()).collect()
        };
        let mut visited_disk = FxHashSet::default();
        for wroot in walk_roots {
            for file_path in walk_non_ignored_files(&wroot) {
                if !visited_disk.insert(file_path.clone()) {
                    continue;
                }
                let owning = find_owning_any_package(&ws.packages, &file_path);
                // Respect `[workspace].exclude` globs (`examples/*`, `fuzz`), unless an active standalone
                // nested package (`pkg_dir != ws.workspace_root`) explicitly owns `file_path` (`Р3-3`)!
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
        for cand_file in collect_explicit_candidate_files(ws, explicit_paths, config) {
            let owning = find_owning_any_package(&ws.packages, &cand_file);
            let pkg_dir = owning.map(|p| p.pkg_dir.as_path());
            if config.is_path_excluded(&cand_file, pkg_dir) {
                continue;
            }
            let fname = cand_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fname == "Cargo.toml" {
                if seen_manifests.insert(cand_file.clone()) {
                    manifest_files.push(make_manifest_task(ws, &cand_file, active_packages));
                }
                continue;
            }
            if cand_file.extension().and_then(|s| s.to_str()) == Some("rs") {
                continue;
            }
            let rel_unix = to_ws_rel_unix(&ws.workspace_root, &cand_file);
            if is_hard_excluded_from_text_rules(&rel_unix, fname) {
                continue;
            }
            text_files.push(make_text_task(ws, &cand_file, owning));
        }
    }

    let preloaded_buffers: HashMap<PathBuf, Arc<str>> = parse_cache
        .into_iter()
        .map(|(p, d)| (p, d.raw_text))
        .collect();

    // Intersect target constraints for every discovered Rust module file (`design.md §4.6` line 634)!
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

fn make_manifest_task(
    ws: &WorkspaceModel,
    manifest_path: &Path,
    active_packages: &[&PackageModel],
) -> PlannedManifestFile {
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
        let _ = active_packages;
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

fn make_text_task(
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

/// Upward $O(\text{depth})$ attachment of a single `.rs` file `cand_file` to all `Target`s of `pkg`
/// (`06-diff-config-and-stress-testing.md §1.1`, `Р3-3`).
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

        // 2. Enumerate standard $O(1)$ parent module file candidates along the directory chain!
        let mut std_parents = standard_parent_candidates(&curr, pkg);
        std_parents.retain(|p| p.is_file() && p != &curr);

        let mut attached_curr = false;
        for par_cand in &std_parents {
            let par_can = par_cand.canonicalize().unwrap_or_else(|_| par_cand.clone());
            let par_is_root = pkg.targets.iter().any(|t| t.src_path == par_can);
            let Some(disc) =
                get_or_parse_discovery_file(&par_can, pkg.edition, par_is_root, parse_cache, stats)
            else {
                continue;
            };
            for inc in &disc.included_paths {
                included_files.insert(inc.clone());
            }
            if included_files.contains(&curr) {
                attached_curr = true;
                continue;
            }
            for matched_edge in disc_claiming_edges(disc, &curr) {
                attached_curr = true;
                let par_disp = to_ws_rel_unix(&ws.workspace_root, &par_can);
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
                if visited_upward.insert((par_can.clone(), combined.clone())) {
                    queue.push_back((par_can.clone(), combined));
                }
            }
        }

        // 3. Fast byte-prefilter fallback for non-standard `#[path = "../other/foo.rs"]` or `include!("...")`:
        // ONLY executed when `curr` is not a target root and standard $O(1)$ parent candidates did not attach it!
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
                    let other_is_root = pkg.targets.iter().any(|t| t.src_path == other_rs);
                    let Some(disc) = get_or_parse_discovery_file(
                        &other_rs,
                        pkg.edition,
                        other_is_root,
                        parse_cache,
                        stats,
                    ) else {
                        continue;
                    };
                    for inc in &disc.included_paths {
                        included_files.insert(inc.clone());
                    }
                    if included_files.contains(&curr) {
                        continue;
                    }
                    for matched_edge in disc_claiming_edges(disc, &curr) {
                        let par_disp = to_ws_rel_unix(&ws.workspace_root, &other_rs);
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
                        if visited_upward.insert((other_rs.clone(), combined.clone())) {
                            queue.push_back((other_rs.clone(), combined));
                        }
                    }
                }
            }
        }
    }

    // Merge duplicate `(pkg_idx, target_idx)` paths by intersecting their `InheritedModContext`!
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

    if fname == "mod.rs" {
        // `.../a/b/mod.rs` can be declared as `mod b;` inside `.../a/mod.rs`, `.../a.rs`, or any target root in `.../a/` (`src/lib.rs`, `tests/*.rs`)!
        if let Some(parent_dir) = dir.parent() {
            out.push(parent_dir.join("mod.rs"));
            if let Some(dir_name) = dir.file_name().and_then(|s| s.to_str()) {
                out.push(parent_dir.with_file_name(format!("{dir_name}.rs")));
                out.push(parent_dir.join(format!("{dir_name}.rs")));
            }
            for t in &pkg.targets {
                if t.src_path.parent() == Some(parent_dir) {
                    out.push(t.src_path.clone());
                }
            }
            // Also handle `mod inner { mod b; }` where `inner` was inline in `parent_dir.parent()`!
            let mut anc = parent_dir.parent();
            while let Some(a) = anc {
                if !a.starts_with(&pkg.pkg_dir) {
                    break;
                }
                out.push(a.join("mod.rs"));
                for t in &pkg.targets {
                    if t.src_path.parent() == Some(a) {
                        out.push(t.src_path.clone());
                    }
                }
                anc = a.parent();
            }
        }
    } else {
        // `.../a/foo.rs` can be declared as `mod foo;` inside `.../a/mod.rs`, `.../a.rs`, or any target root in `.../a/`!
        out.push(dir.join("mod.rs"));
        if let Some(dir_name) = dir.file_name().and_then(|s| s.to_str())
            && let Some(parent_dir) = dir.parent()
        {
            out.push(parent_dir.join(format!("{dir_name}.rs")));
        }
        for t in &pkg.targets {
            if t.src_path.parent() == Some(dir) {
                out.push(t.src_path.clone());
            }
        }
        // Also walk ancestor `mod.rs` / target roots for inline `mod inner { mod foo; }` (`.../a/inner/foo.rs` -> `.../a/lib.rs`)!
        let mut anc = dir.parent();
        while let Some(a) = anc {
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
            anc = a.parent();
        }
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

fn get_or_parse_discovery_file<'a>(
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
    // Leaf `.rs` files without `mod` or `include` cannot declare child modules or `include!` edges (`Р5 §3.2.2`)!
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
                            // platform `cfg_attr` attributes attach EVERY target file with its `cfg` guard (`Р3-3`)!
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

// ============================================================================
// Parallel Rust Execution (`16 MiB` stack + silent `catch_unwind` + `@generated`)
// ============================================================================

struct ScannedRustDone {
    planned: PlannedRustFile,
    raw_text: Arc<str>,
    string_literal_disk_ranges: Vec<std::ops::Range<usize>>,
    findings: Vec<WorkspaceFinding>,
    file_stats: FileScanStats,
    off_by_default_counts: BTreeMap<String, usize>,
    unconditional_root_lints: Vec<String>,
    scanned_rules: Vec<String>,
    inline_keeps: FileInlineKeeps,
}

enum RustTaskResult {
    SkippedLarge { rel_path: String },
    SkippedNonUtf8,
    SkippedGenerated,
    Panicked { rel_path: String, reason: String },
    Scanned(Box<ScannedRustDone>),
}

fn run_parallel_rust_scans(
    files: &[PlannedRustFile],
    all_ast_rules: &[CompiledRule],
    config: &EffectiveConfig,
    scope_cache: &Arc<WorkspaceScopeCache>,
) -> Result<Vec<RustTaskResult>, crate::error::RenewError> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let worker_count = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(files.len())
        .max(1);

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .stack_size(WORKER_STACK_BYTES)
        .thread_name(|w| format!("cargo-renew-worker-{w}"))
        .build()
        .map_err(|e| {
            crate::error::RenewError::Workspace(format!("failed to build rayon worker pool: {e}"))
        })?;

    Ok(pool.install(|| {
        files
            .par_iter()
            .map(|planned| {
                execute_single_rust_file(planned, all_ast_rules, config, scope_cache.as_ref())
            })
            .collect()
    }))
}

fn execute_single_rust_file(
    planned: &PlannedRustFile,
    all_ast_rules: &[CompiledRule],
    config: &EffectiveConfig,
    scope_cache: &WorkspaceScopeCache,
) -> RustTaskResult {
    let raw_arc: Arc<str> = if let Some(ref pre) = planned.preloaded_text {
        Arc::clone(pre)
    } else {
        let bytes = match fs::read(&planned.disk_path) {
            Ok(b) => b,
            Err(_) => return RustTaskResult::SkippedNonUtf8,
        };
        if bytes.len() > MAX_FILE_BYTES {
            return RustTaskResult::SkippedLarge {
                rel_path: planned.rel_path.clone(),
            };
        }
        let Ok(s) = String::from_utf8(bytes) else {
            return RustTaskResult::SkippedNonUtf8;
        };
        Arc::from(s)
    };
    let raw_text: &str = &raw_arc;

    // Check `@generated` / `DO NOT EDIT` / `rust-bindgen` in first 30 lines AFTER stripping UTF-8 BOM (`design.md §4.6` line 648)!
    if has_generated_marker_in_first_30_lines(raw_text) {
        return RustTaskResult::SkippedGenerated;
    }

    // Partition rules into `&CompiledRule` slices (zero `CompiledRule::clone()` per file, `Р3-5`)!
    let mut active_rules: Vec<&CompiledRule> = Vec::new();
    let mut off_rules: Vec<&CompiledRule> = Vec::new();
    for r in all_ast_rules {
        let (enabled, only_off_by_default) = config.is_rule_enabled(
            &r.meta.id,
            &r.meta.aliases,
            r.meta.status,
            r.meta.default,
            Some(&planned.pkg_dir),
        );
        if enabled {
            active_rules.push(r);
        } else if only_off_by_default {
            off_rules.push(r);
        }
    }

    let mut scanned_rules: Vec<String> = active_rules
        .iter()
        .filter(|r| {
            planned.file_ctx.msrv >= r.meta.since
                && r.meta
                    .edition
                    .is_none_or(|min_ed| planned.file_ctx.edition >= min_ed)
                && (r.meta.targets.is_empty()
                    || r.meta.targets.contains(&planned.file_ctx.target_kind))
                && match (&r.meta.requires_dependency, &planned.file_ctx.known_deps) {
                    (Some(dep), Some(deps)) => {
                        let norm = dep.replace('-', "_");
                        deps.contains(&norm) || deps.contains(dep)
                    }
                    _ => true,
                }
        })
        .map(|r| r.meta.id.clone())
        .collect();

    let scan_outcome = run_with_silent_catch_unwind(|| {
        let dual = scan_file_dual(
            raw_text,
            &planned.file_ctx,
            &active_rules,
            &off_rules,
            scope_cache,
            ScanFileOptions { eager_stats: false },
        );
        if let Some(scope) = dual.file_scope {
            scope_cache.seed_file_root_scope(&planned.file_ctx.display_path, scope);
        }
        let off_counts: BTreeMap<String, usize> = dual.off_by_default_hits.into_iter().collect();
        (
            dual.active_findings,
            dual.stats,
            off_counts,
            dual.string_literal_disk_ranges,
        )
    });

    let (active_findings, file_stats, off_by_default_counts, string_literal_disk_ranges) =
        match scan_outcome {
            Ok(quad) => quad,
            Err(reason) => {
                return RustTaskResult::Panicked {
                    rel_path: planned.rel_path.clone(),
                    reason,
                };
            }
        };

    let inline_keeps = extract_file_inline_keeps_excluding(
        raw_text,
        &planned.rel_path,
        RuleTrack::Ast,
        &string_literal_disk_ranges,
    );

    for f in &active_findings {
        if !scanned_rules.contains(&f.rule_id) {
            scanned_rules.push(f.rule_id.clone());
        }
    }

    let pkg_rel_unix = normalize_pkg_rel_path_unix(&planned.pkg_rel_path);
    let mut ordinal_counters: HashMap<(String, String, String), u32> = HashMap::new();
    let mut findings = Vec::with_capacity(active_findings.len());

    for f in active_findings {
        let ord_key = (
            f.rule_id.clone(),
            f.scope_chain.clone(),
            f.structural_sketch.clone(),
        );
        let local_ordinal = *ordinal_counters
            .entry(ord_key)
            .and_modify(|c| *c += 1)
            .or_insert(0);

        let fp = FingerprintV1::compute(
            &f.rule_id,
            &planned.package_name,
            &pkg_rel_unix,
            &f.scope_chain,
            &f.structural_sketch,
            local_ordinal,
        );

        let matched_text = raw_text
            .get(f.byte_range.clone())
            .unwrap_or_default()
            .to_string();
        let context_lines = extract_span_lines(raw_text, f.start.line, f.end.line);

        let mut check_condition = f.check_condition.clone();
        if !planned.file_ctx.is_msrv_reliable {
            let note = "raises minimum supported Rust version (unpinned MSRV)";
            check_condition = Some(match check_condition {
                Some(prev) if !prev.contains("minimum supported Rust") => {
                    format!("{prev}; {note}")
                }
                Some(prev) => prev,
                None => note.to_string(),
            });
        }

        findings.push(WorkspaceFinding {
            track: RuleTrack::Ast,
            fingerprint: fp,
            rule_id: f.rule_id.clone(),
            rule_aliases: f.rule_aliases.clone(),
            since: f.since,
            confidence: f.confidence,
            status: f.status,
            default: f.default,
            message: f.message.clone(),
            keep_when: f.keep_when.clone(),
            check_condition,
            verified_by: f.verified_by,
            behavior: f.behavior.clone(),
            semver: f.semver,
            semver_position: f.semver_position,
            cfg_guarded: f.cfg_guarded,
            origin: f.origin.clone(),
            applicability: f.applicability,
            suggested_replacement: f.suggested_replacement.clone(),
            package_id: Some(planned.package_id.clone()),
            package_name: planned.package_name.clone(),
            manifest_path: planned.manifest_path.clone(),
            target_name: Some(planned.primary_target_name.clone()),
            target_kind: Some(planned.primary_target_kind),
            target_src_path: Some(planned.primary_target_src_path.clone()),
            target_edition: Some(planned.file_ctx.edition),
            disk_path: planned.disk_path.clone(),
            rel_path: planned.rel_path.clone(),
            pkg_rel_path: pkg_rel_unix.clone(),
            byte_range: f.byte_range.clone(),
            start: f.start,
            end: f.end,
            matched_text,
            context_lines,
            scope_chain: f.scope_chain.clone(),
            structural_sketch: f.structural_sketch.clone(),
            clippy_lints: f.clippy_lints.clone(),
            allowed_clippy_lints: f.allowed_clippy_lints.clone(),
            enclosing_anchor_lines: f.enclosing_anchor_lines.clone(),
            msrv_reliable: planned.file_ctx.is_msrv_reliable,
            ast_detail: Some(f),
        });
    }

    RustTaskResult::Scanned(Box::new(ScannedRustDone {
        planned: planned.clone(),
        raw_text: raw_arc,
        string_literal_disk_ranges,
        findings,
        file_stats,
        off_by_default_counts,
        unconditional_root_lints: if planned.is_crate_root {
            planned.unconditional_root_lints.clone()
        } else {
            Vec::new()
        },
        scanned_rules,
        inline_keeps,
    }))
}

/// Checks the first 30 lines (after stripping UTF-8 BOM) for `@generated`, `DO NOT EDIT`, or `rust-bindgen`
/// (`design.md §4.6` line 648).
pub fn has_generated_marker_in_first_30_lines(raw_text: &str) -> bool {
    let bom = Utf8BomText::new(raw_text);
    for line in bom.body.lines().take(30) {
        if line.contains("@generated") || line.contains("DO NOT EDIT") {
            return true;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("automatically generated by rust-bindgen")
            || lower.contains("generated by rust-bindgen")
        {
            return true;
        }
    }
    false
}

// ============================================================================
// Manifest (`Cargo.toml`) & Text Rule Execution
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn run_manifest_file_scan(
    task: &PlannedManifestFile,
    ws: &WorkspaceModel,
    all_manifest_rules: &[ManifestRuleSpec],
    config: &EffectiveConfig,
    crate_root_lints: &HashMap<PathBuf, Vec<String>>,
    stats: &mut WorkspaceScanStats,
    scanned_rel_paths: &mut BTreeSet<String>,
    scanned_file_rules: &mut BTreeSet<(String, String)>,
    inline_keeps_by_file: &mut BTreeMap<String, FileInlineKeeps>,
    out_findings: &mut Vec<WorkspaceFinding>,
) {
    let Ok(bytes) = fs::read(&task.disk_path) else {
        return;
    };
    if bytes.len() > MAX_FILE_BYTES {
        stats.skipped_large_files.push(task.rel_path.clone());
        return;
    }
    let Ok(raw_text) = std::str::from_utf8(&bytes) else {
        stats.skipped_non_utf8_files += 1;
        return;
    };

    stats.manifest_files_scanned += 1;
    scanned_rel_paths.insert(task.rel_path.clone());
    let inline_keeps = extract_file_inline_keeps(raw_text, &task.rel_path, RuleTrack::Manifest);
    if !inline_keeps.is_empty() {
        inline_keeps_by_file.insert(task.rel_path.clone(), inline_keeps);
    }

    let mut active = Vec::new();
    let mut off_rules = Vec::new();
    for r in all_manifest_rules {
        let (en, only_off) =
            config.is_rule_enabled(&r.id, &r.aliases, r.status, r.default, Some(&task.pkg_dir));
        if en {
            if task.effective_msrv >= r.since
                && r.edition
                    .is_none_or(|min_ed| task.effective_edition.is_none_or(|ed| ed >= min_ed))
            {
                scanned_file_rules.insert((task.rel_path.clone(), r.id.clone()));
            }
            active.push(r.clone());
        } else if only_off {
            off_rules.push(r.clone());
        }
    }

    let root_lints = crate_root_lints
        .get(&task.disk_path)
        .map_or(&[][..], Vec::as_slice);
    let target_in = TargetManifestInput {
        is_workspace_root: task.is_workspace_root,
        is_workspace_member: task.is_workspace_member,
        package_name: &task.package_name,
        effective_msrv: task.effective_msrv,
        msrv_reliable: task.msrv_reliable,
        effective_edition: task.effective_edition,
        unconditional_crate_root_lints: root_lints,
    };

    if !off_rules.is_empty() {
        for f in scan_manifest_toml(raw_text, &target_in, &ws.manifest_ctx, &off_rules) {
            *stats
                .off_by_default_rule_sites
                .entry(f.rule_id)
                .or_insert(0) += 1;
        }
    }
    if active.is_empty() {
        return;
    }

    let hits: Vec<ManifestFinding> =
        scan_manifest_toml(raw_text, &target_in, &ws.manifest_ctx, &active);
    let pkg_rel_unix = normalize_pkg_rel_path_unix(&task.pkg_rel_path);
    let mut ordinals: HashMap<(String, String, String), u32> = HashMap::new();

    for h in hits {
        let ord_key = (
            h.rule_id.clone(),
            h.scope_chain.clone(),
            h.structural_sketch.clone(),
        );
        let ord = *ordinals.entry(ord_key).and_modify(|c| *c += 1).or_insert(0);
        let fp = FingerprintV1::compute(
            &h.rule_id,
            &task.package_name,
            &pkg_rel_unix,
            &h.scope_chain,
            &h.structural_sketch,
            ord,
        );
        let matched_text = raw_text
            .get(h.byte_range.clone())
            .unwrap_or_default()
            .to_string();
        let context_lines = extract_span_lines(raw_text, h.start.line, h.end.line);

        out_findings.push(WorkspaceFinding {
            track: RuleTrack::Manifest,
            fingerprint: fp,
            rule_id: h.rule_id,
            rule_aliases: h.rule_aliases,
            since: h.since,
            confidence: h.confidence,
            status: h.status,
            default: h.default,
            message: h.message,
            keep_when: h.keep_when,
            check_condition: h.check_condition,
            verified_by: h.verified_by,
            behavior: h.behavior,
            semver: SemverImpact::None,
            semver_position: SemverPosition::InternalItem,
            cfg_guarded: false,
            origin: FindingOrigin::Ast,
            applicability: h.applicability,
            suggested_replacement: h.suggested_replacement,
            package_id: task.package_id.clone(),
            package_name: task.package_name.clone(),
            manifest_path: task.disk_path.clone(),
            target_name: None,
            target_kind: None,
            target_src_path: None,
            target_edition: task.effective_edition,
            disk_path: task.disk_path.clone(),
            rel_path: task.rel_path.clone(),
            pkg_rel_path: pkg_rel_unix.clone(),
            byte_range: h.byte_range,
            start: h.start,
            end: h.end,
            matched_text,
            context_lines,
            scope_chain: h.scope_chain,
            structural_sketch: h.structural_sketch,
            clippy_lints: Vec::new(),
            allowed_clippy_lints: BTreeSet::new(),
            enclosing_anchor_lines: vec![h.start.line],
            msrv_reliable: task.msrv_reliable,
            ast_detail: None,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn run_text_file_scan(
    task: &PlannedTextFile,
    all_text_rules: &[CompiledTextRule],
    config: &EffectiveConfig,
    stats: &mut WorkspaceScanStats,
    scanned_rel_paths: &mut BTreeSet<String>,
    scanned_file_rules: &mut BTreeSet<(String, String)>,
    inline_keeps_by_file: &mut BTreeMap<String, FileInlineKeeps>,
    out_findings: &mut Vec<WorkspaceFinding>,
) {
    // Pre-check if ANY rule matches `task.rel_path` before reading disk bytes!
    let matching_path_rules: Vec<&CompiledTextRule> = all_text_rules
        .iter()
        .filter(|r| r.matches_rel_path(&task.rel_path))
        .collect();
    if matching_path_rules.is_empty() {
        return;
    }

    let Ok(bytes) = fs::read(&task.disk_path) else {
        return;
    };
    if bytes.len() > MAX_FILE_BYTES {
        stats.skipped_large_files.push(task.rel_path.clone());
        return;
    }
    let Ok(raw_text) = std::str::from_utf8(&bytes) else {
        stats.skipped_non_utf8_files += 1;
        return;
    };
    if has_generated_marker_in_first_30_lines(raw_text) {
        stats.skipped_generated_files += 1;
        return;
    }

    stats.text_files_scanned += 1;
    scanned_rel_paths.insert(task.rel_path.clone());
    let inline_keeps = extract_file_inline_keeps(raw_text, &task.rel_path, RuleTrack::Text);
    if !inline_keeps.is_empty() {
        inline_keeps_by_file.insert(task.rel_path.clone(), inline_keeps);
    }

    let mut active = Vec::new();
    let mut off_rules = Vec::new();
    for r in matching_path_rules {
        let (en, only_off) = config.is_rule_enabled(
            &r.spec.id,
            &r.spec.aliases,
            r.spec.status,
            r.spec.default,
            task.pkg_dir.as_deref(),
        );
        if en {
            if task.effective_msrv >= r.spec.since
                && r.spec
                    .edition
                    .is_none_or(|min_ed| task.effective_edition.is_none_or(|ed| ed >= min_ed))
            {
                scanned_file_rules.insert((task.rel_path.clone(), r.spec.id.clone()));
            }
            active.push(r.clone());
        } else if only_off {
            off_rules.push(r.clone());
        }
    }

    if !off_rules.is_empty() {
        for f in scan_text_file(
            raw_text,
            &task.rel_path,
            task.effective_msrv,
            task.effective_edition,
            task.msrv_reliable,
            &off_rules,
        ) {
            *stats
                .off_by_default_rule_sites
                .entry(f.rule_id)
                .or_insert(0) += 1;
        }
    }
    if active.is_empty() {
        return;
    }

    let hits: Vec<TextFinding> = scan_text_file(
        raw_text,
        &task.rel_path,
        task.effective_msrv,
        task.effective_edition,
        task.msrv_reliable,
        &active,
    );
    let pkg_rel_unix = normalize_pkg_rel_path_unix(&task.pkg_rel_path);
    let mut ordinals: HashMap<(String, String), u32> = HashMap::new();

    for h in hits {
        let ord_key = (h.rule_id.clone(), h.structural_sketch.clone());
        let ord = *ordinals.entry(ord_key).and_modify(|c| *c += 1).or_insert(0);
        let fp = FingerprintV1::compute(
            &h.rule_id,
            &task.package_name,
            &pkg_rel_unix,
            "",
            &h.structural_sketch,
            ord,
        );
        let matched_text = raw_text
            .get(h.byte_range.clone())
            .unwrap_or_default()
            .to_string();
        let context_lines = extract_span_lines(raw_text, h.start.line, h.end.line);

        out_findings.push(WorkspaceFinding {
            track: RuleTrack::Text,
            fingerprint: fp,
            rule_id: h.rule_id,
            rule_aliases: h.rule_aliases,
            since: h.since,
            confidence: h.confidence,
            status: h.status,
            default: h.default,
            message: h.message,
            keep_when: h.keep_when,
            check_condition: h.check_condition,
            verified_by: h.verified_by,
            behavior: h.behavior,
            semver: SemverImpact::None,
            semver_position: SemverPosition::InternalItem,
            cfg_guarded: false,
            origin: FindingOrigin::Ast,
            applicability: h.applicability,
            suggested_replacement: h.suggested_replacement,
            package_id: task.package_id.clone(),
            package_name: task.package_name.clone(),
            manifest_path: task.manifest_path.clone(),
            target_name: None,
            target_kind: None,
            target_src_path: None,
            target_edition: task.effective_edition,
            disk_path: task.disk_path.clone(),
            rel_path: task.rel_path.clone(),
            pkg_rel_path: pkg_rel_unix.clone(),
            byte_range: h.byte_range,
            start: h.start,
            end: h.end,
            matched_text,
            context_lines,
            scope_chain: String::new(),
            structural_sketch: h.structural_sketch,
            clippy_lints: Vec::new(),
            allowed_clippy_lints: BTreeSet::new(),
            enclosing_anchor_lines: vec![h.start.line],
            msrv_reliable: task.msrv_reliable,
            ast_detail: None,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn run_text_rules_on_attached_rust_file(
    planned: &PlannedRustFile,
    raw_text: &str,
    string_literal_ranges: &[std::ops::Range<usize>],
    all_text_rules: &[CompiledTextRule],
    config: &EffectiveConfig,
    stats: &mut WorkspaceScanStats,
    scanned_file_rules: &mut BTreeSet<(String, String)>,
    out_findings: &mut Vec<WorkspaceFinding>,
) {
    let matching_path_rules: Vec<&CompiledTextRule> = all_text_rules
        .iter()
        .filter(|r| r.matches_rel_path(&planned.rel_path))
        .collect();
    if matching_path_rules.is_empty() {
        return;
    }

    let effective_msrv = planned.file_ctx.msrv;
    let effective_edition = Some(planned.file_ctx.edition);
    let msrv_reliable = planned.file_ctx.is_msrv_reliable;

    let mut active = Vec::new();
    let mut off_rules = Vec::new();
    for r in matching_path_rules {
        let (en, only_off) = config.is_rule_enabled(
            &r.spec.id,
            &r.spec.aliases,
            r.spec.status,
            r.spec.default,
            Some(&planned.pkg_dir),
        );
        if en {
            if effective_msrv >= r.spec.since
                && r.spec
                    .edition
                    .is_none_or(|min_ed| planned.file_ctx.edition >= min_ed)
            {
                scanned_file_rules.insert((planned.rel_path.clone(), r.spec.id.clone()));
            }
            active.push(r.clone());
        } else if only_off {
            off_rules.push(r.clone());
        }
    }

    // Text rules on `.rs` files only match inside Rust string literal tokens (`Р5 §2.5`)!
    if string_literal_ranges.is_empty() {
        return;
    }
    let inside_rust_string_lit = |byte_range: &std::ops::Range<usize>| -> bool {
        let idx = string_literal_ranges.partition_point(|lit| lit.start <= byte_range.start);
        idx > 0 && byte_range.end <= string_literal_ranges[idx - 1].end
    };

    if !off_rules.is_empty() {
        for f in scan_text_file(
            raw_text,
            &planned.rel_path,
            effective_msrv,
            effective_edition,
            msrv_reliable,
            &off_rules,
        ) {
            if inside_rust_string_lit(&f.byte_range) {
                *stats
                    .off_by_default_rule_sites
                    .entry(f.rule_id)
                    .or_insert(0) += 1;
            }
        }
    }
    if active.is_empty() {
        return;
    }

    let hits: Vec<TextFinding> = scan_text_file(
        raw_text,
        &planned.rel_path,
        effective_msrv,
        effective_edition,
        msrv_reliable,
        &active,
    )
    .into_iter()
    .filter(|h| inside_rust_string_lit(&h.byte_range))
    .collect();
    let pkg_rel_unix = normalize_pkg_rel_path_unix(&planned.pkg_rel_path);
    let mut ordinals: HashMap<(String, String), u32> = HashMap::new();

    for h in hits {
        let ord_key = (h.rule_id.clone(), h.structural_sketch.clone());
        let ord = *ordinals.entry(ord_key).and_modify(|c| *c += 1).or_insert(0);
        let fp = FingerprintV1::compute(
            &h.rule_id,
            &planned.package_name,
            &pkg_rel_unix,
            "",
            &h.structural_sketch,
            ord,
        );
        let matched_text = raw_text
            .get(h.byte_range.clone())
            .unwrap_or_default()
            .to_string();
        let context_lines = extract_span_lines(raw_text, h.start.line, h.end.line);

        out_findings.push(WorkspaceFinding {
            track: RuleTrack::Text,
            fingerprint: fp,
            rule_id: h.rule_id,
            rule_aliases: h.rule_aliases,
            since: h.since,
            confidence: h.confidence,
            status: h.status,
            default: h.default,
            message: h.message,
            keep_when: h.keep_when,
            check_condition: h.check_condition,
            verified_by: h.verified_by,
            behavior: h.behavior,
            semver: SemverImpact::None,
            semver_position: SemverPosition::InternalItem,
            cfg_guarded: false,
            origin: FindingOrigin::Ast,
            applicability: h.applicability,
            suggested_replacement: h.suggested_replacement,
            package_id: Some(planned.package_id.clone()),
            package_name: planned.package_name.clone(),
            manifest_path: planned.manifest_path.clone(),
            target_name: Some(planned.primary_target_name.clone()),
            target_kind: Some(planned.primary_target_kind),
            target_src_path: Some(planned.primary_target_src_path.clone()),
            target_edition: effective_edition,
            disk_path: planned.disk_path.clone(),
            rel_path: planned.rel_path.clone(),
            pkg_rel_path: pkg_rel_unix.clone(),
            byte_range: h.byte_range,
            start: h.start,
            end: h.end,
            matched_text,
            context_lines,
            scope_chain: String::new(),
            structural_sketch: h.structural_sketch,
            clippy_lints: Vec::new(),
            allowed_clippy_lints: BTreeSet::new(),
            enclosing_anchor_lines: vec![h.start.line],
            msrv_reliable,
            ast_detail: None,
        });
    }
}

// ============================================================================
// Filesystem & Subslice Helpers
// ============================================================================

fn to_ws_rel_unix(base: &Path, full: &Path) -> String {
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

fn find_owning_any_package<'a>(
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

fn walk_non_ignored_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_str().unwrap_or_default();
            !matches!(name, ".git" | ".jj" | "target" | "node_modules")
        });
    for entry in builder.build().flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            let p = entry.into_path();
            out.push(p.canonicalize().unwrap_or(p));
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

fn extract_span_lines(raw_text: &str, start_line: usize, end_line: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    if start_line == 0 || end_line < start_line {
        return out;
    }
    for (idx, line) in raw_text.split('\n').enumerate() {
        let line_no = idx + 1;
        if line_no < start_line {
            continue;
        }
        if line_no > end_line {
            break;
        }
        let clean = line.strip_suffix('\r').unwrap_or(line).to_string();
        out.push((line_no, clean));
    }
    out
}
