//! Workspace scan coordinator, single-file `why` attachment,
//! and unified `WorkspaceFinding` / `WorkspaceScanReport` output types.

mod discovery;
mod fs_walk;
mod lexer;
mod mod_tree;
mod runner;
mod target_env;

use self::discovery::{
    PathFilter, PlanScope, make_manifest_task, make_text_task, plan_workspace_files,
};
use self::fs_walk::{find_owning_any_package, to_ws_rel_unix};
use self::mod_tree::get_or_parse_discovery_file;
pub(crate) use self::runner::has_generated_marker_in_first_30_lines;
use self::runner::{
    LazyWorkerPool, RustTaskResult, ScanAccumulator, TextTaskResult, build_scope_cache,
    run_manifest_file_scan, run_parallel_rust_scans, run_parallel_text_scans,
};
use crate::catalog::{CatalogBundle, CatalogRuleRef};
use crate::config::EffectiveConfig;
use crate::context::{FileContext, SemverPosition, TargetKind};
use crate::engine::FindingOrigin;
use crate::error::ModernizeError;
use crate::filters::FileInlineKeeps;
use crate::fingerprint::FingerprintV1;
use crate::inventory::RustMinorVersion;
use crate::path_util::CanonicalRoot;
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, Confidence, RuleDefault, RuleStatus, SemverImpact,
    VerifiedBy,
};
use crate::scope_cache::WorkspaceScopeCache;
use crate::syntax_adapter::{LineCol, RustEdition};
use crate::workspace::{PackageModel, VersionBasis, WorkspaceModel};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;
const INLINE_BITSET_WORDS: usize = 4;

#[derive(Debug, Clone, Default)]
pub(crate) struct RuleSlotTable {
    id_to_slot: FxHashMap<String, usize>,
}

impl RuleSlotTable {
    pub(crate) fn from_catalog(catalog: &CatalogBundle) -> Self {
        let cap = catalog.ast_rules.len() + catalog.manifest_rules.len() + catalog.text_rules.len();
        let mut id_to_slot = FxHashMap::with_capacity_and_hasher(cap, Default::default());
        for r in &catalog.ast_rules {
            let next = id_to_slot.len();
            id_to_slot.entry(r.meta.id.clone()).or_insert(next);
        }
        for mr in &catalog.manifest_rules {
            let next = id_to_slot.len();
            id_to_slot.entry(mr.id.clone()).or_insert(next);
        }
        for tr in &catalog.text_rules {
            let next = id_to_slot.len();
            id_to_slot.entry(tr.spec.id.clone()).or_insert(next);
        }
        Self { id_to_slot }
    }

    #[cfg(test)]
    pub(crate) fn from_rule_ids<'a>(rule_ids: impl IntoIterator<Item = &'a str>) -> Self {
        let mut id_to_slot = FxHashMap::default();
        for id in rule_ids {
            let next = id_to_slot.len();
            id_to_slot.entry(id.to_owned()).or_insert(next);
        }
        Self { id_to_slot }
    }

    #[must_use]
    pub(crate) fn slot(&self, rule_id: &str) -> Option<usize> {
        self.id_to_slot.get(rule_id).copied()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RuleBitset {
    words: [u64; INLINE_BITSET_WORDS],
    extra_words: Vec<u64>,
    overflow: Option<Box<FxHashSet<String>>>,
}

impl RuleBitset {
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
            && self.extra_words.iter().all(|&w| w == 0)
            && self.overflow.as_deref().is_none_or(FxHashSet::is_empty)
    }

    pub(crate) fn set_slot(&mut self, slot: usize) {
        let word_idx = slot / 64;
        let mask = 1u64 << (slot % 64);
        if let Some(word) = self.words.get_mut(word_idx) {
            *word |= mask;
            return;
        }
        if let Some(extra_idx) = word_idx.checked_sub(INLINE_BITSET_WORDS) {
            if self.extra_words.len() <= extra_idx {
                self.extra_words.resize(extra_idx + 1, 0);
            }
            if let Some(word) = self.extra_words.get_mut(extra_idx) {
                *word |= mask;
            }
        }
    }

    #[must_use]
    pub(crate) fn contains_slot(&self, slot: usize) -> bool {
        let word_idx = slot / 64;
        let mask = 1u64 << (slot % 64);
        if let Some(&word) = self.words.get(word_idx) {
            return (word & mask) != 0;
        }
        word_idx
            .checked_sub(INLINE_BITSET_WORDS)
            .and_then(|extra_idx| self.extra_words.get(extra_idx))
            .is_some_and(|&word| (word & mask) != 0)
    }

    pub(crate) fn insert_overflow(&mut self, rule_id: &str) {
        let set = self.overflow.get_or_insert_with(Default::default);
        if !set.contains(rule_id) {
            set.insert(rule_id.to_owned());
        }
    }

    #[must_use]
    pub(crate) fn contains_overflow(&self, rule_id: &str) -> bool {
        self.overflow
            .as_deref()
            .is_some_and(|set| set.contains(rule_id))
    }

    pub(crate) fn insert_slot_or_overflow(&mut self, slot: Option<usize>, rule_id: &str) {
        match slot {
            Some(s) => self.set_slot(s),
            None => self.insert_overflow(rule_id),
        }
    }

    pub(crate) fn insert_rule(&mut self, rule_id: &str, slots: &RuleSlotTable) {
        self.insert_slot_or_overflow(slots.slot(rule_id), rule_id);
    }

    pub(crate) fn union_with(&mut self, other: Self) {
        for (dst, src) in self.words.iter_mut().zip(other.words) {
            *dst |= src;
        }
        if !other.extra_words.is_empty() {
            if self.extra_words.len() < other.extra_words.len() {
                self.extra_words.resize(other.extra_words.len(), 0);
            }
            for (dst, src) in self.extra_words.iter_mut().zip(other.extra_words) {
                *dst |= src;
            }
        }
        if let Some(other_overflow) = other.overflow {
            match self.overflow.as_mut() {
                Some(dst_overflow) => {
                    dst_overflow.extend(*other_overflow);
                }
                None => {
                    self.overflow = Some(other_overflow);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ScannedFileRules {
    slots: Arc<RuleSlotTable>,
    by_file: FxHashMap<String, RuleBitset>,
}

impl ScannedFileRules {
    pub(crate) fn with_slots(slots: Arc<RuleSlotTable>) -> Self {
        Self {
            slots,
            by_file: FxHashMap::default(),
        }
    }

    #[must_use]
    pub(crate) fn slots(&self) -> &RuleSlotTable {
        &self.slots
    }

    pub(crate) fn merge_file_bitset(&mut self, rel_path: String, bitset: RuleBitset) {
        if bitset.is_empty() {
            return;
        }
        match self.by_file.entry(rel_path) {
            Entry::Occupied(mut occ) => occ.get_mut().union_with(bitset),
            Entry::Vacant(vac) => {
                vac.insert(bitset);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn insert(&mut self, rel_path: impl Into<String>, rule_id: &str) {
        let mut bitset = RuleBitset::default();
        bitset.insert_rule(rule_id, &self.slots);
        self.merge_file_bitset(rel_path.into(), bitset);
    }

    #[must_use]
    pub(crate) fn contains_file_rule(&self, rel_path: &str, rule_id: &str) -> bool {
        let Some(bits) = self.by_file.get(rel_path) else {
            return false;
        };
        match self.slots.slot(rule_id) {
            Some(slot) => bits.contains_slot(slot),
            None => bits.contains_overflow(rule_id),
        }
    }

    #[must_use]
    pub(crate) fn any_file_with_rule(
        &self,
        rule_id: &str,
        mut predicate: impl FnMut(&str) -> bool,
    ) -> bool {
        let slot = self.slots.slot(rule_id);
        self.by_file.iter().any(|(rel, bits)| {
            let has_rule = match slot {
                Some(s) => bits.contains_slot(s),
                None => bits.contains_overflow(rule_id),
            };
            has_rule && predicate(rel.as_str())
        })
    }
}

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
    /// Creates an unrestricted scan scope covering the whole workspace.
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    /// Creates a restricted scan scope limited to `packages` and an exhaustive allowlist of `paths`.
    #[must_use]
    pub fn only(packages: BTreeSet<String>, paths: Vec<PathBuf>) -> Self {
        Self {
            packages,
            paths,
            paths_are_exhaustive: true,
        }
    }

    pub(crate) fn path_filter(&self) -> PathFilter<'_> {
        if self.paths_are_exhaustive || !self.paths.is_empty() {
            PathFilter::Only(&self.paths)
        } else {
            PathFilter::All
        }
    }

    pub(crate) fn is_narrowed(&self) -> bool {
        !matches!(self.path_filter(), PathFilter::All) || !self.packages.is_empty()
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
    pub(crate) scanned_file_rules: ScannedFileRules,
    /// Extracted inline `// cargo-modernize: keep` directives per scanned file.
    pub(crate) inline_keeps_by_file: BTreeMap<String, FileInlineKeeps>,
    /// Canonical disk path -> all attached package manifest paths (for `--fix --verify` across `#[path]` consumers).
    pub file_manifests: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
}

pub fn scan_workspace(
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    scope: &ScanScope,
) -> Result<WorkspaceScanReport, ModernizeError> {
    let canon_ws_root = CanonicalRoot::try_new(&ws.workspace_root).map_err(|err| {
        ModernizeError::path_containment("failed to canonicalize workspace root", err)
    })?;

    let mut warnings = ws.warnings.clone();
    validate_config_rule_ids(catalog, config, &ws.workspace_root, &mut warnings);
    let mut stats = WorkspaceScanStats::default();
    if !scope.is_narrowed() {
        stats.excluded_subworkspaces = ws.excluded_subworkspaces.clone();
    }

    let raw_filter = scope.path_filter();
    let explicit_paths: Vec<PathBuf> = match raw_filter {
        PathFilter::All => Vec::new(),
        PathFilter::Only(paths) => {
            let mut resolved = Vec::with_capacity(paths.len());
            for p in paths {
                let contained = canon_ws_root.contain(p).map_err(|err| {
                    ModernizeError::path_containment(
                        format!("refusing to scan scope path `{}`", p.display()),
                        err,
                    )
                })?;
                resolved.push(contained.into_path_buf());
            }
            resolved
        }
    };
    let path_filter = match raw_filter {
        PathFilter::All => PathFilter::All,
        PathFilter::Only(_) => PathFilter::Only(&explicit_paths),
    };
    let is_restricted = matches!(path_filter, PathFilter::Only(_));

    let active_packages: Vec<&PackageModel> = ws
        .packages
        .iter()
        .filter(|pkg| {
            if !scope.packages.is_empty() && !scope.packages.contains(&pkg.name) {
                return false;
            }
            if is_restricted {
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

    if is_restricted && explicit_paths.is_empty() {
        return Ok(WorkspaceScanReport {
            covers: [min_cov, max_cov],
            basis_groups,
            warnings,
            findings: Vec::new(),
            stats,
            scanned_file_rules: ScannedFileRules::default(),
            inline_keeps_by_file: BTreeMap::new(),
            file_manifests: BTreeMap::new(),
        });
    }

    let use_discovery_pool = !is_restricted && !active_packages.is_empty();
    let mut shared_pool = if use_discovery_pool {
        LazyWorkerPool::with_init_floor(usize::MAX)
    } else {
        LazyWorkerPool::new()
    };

    let mut plan = plan_workspace_files(
        ws,
        &canon_ws_root,
        PlanScope {
            active_packages: &active_packages,
            path_filter,
        },
        config,
        &catalog.text_rules,
        &mut stats,
        use_discovery_pool.then_some(&mut shared_pool),
    );
    shared_pool.clear_init_floor();
    warnings.extend(std::mem::take(&mut plan.warnings));

    let scope_cache = build_scope_cache(
        std::mem::take(&mut plan.all_known_mod_files),
        std::mem::take(&mut plan.precomputed_scopes),
        std::mem::take(&mut plan.file_alias_summaries),
        std::mem::take(&mut plan.parent_attachments),
    );

    let rule_slots = Arc::new(RuleSlotTable::from_catalog(catalog));
    let rust_files = std::mem::take(&mut plan.rust_files);
    let pool_work_hint = rust_files.len().max(plan.text_files.len());
    let ast_outcomes = run_parallel_rust_scans(
        rust_files,
        catalog,
        config,
        &scope_cache,
        &rule_slots,
        &mut shared_pool,
        pool_work_hint,
    )?;
    drop(scope_cache);

    let mut acc = ScanAccumulator {
        stats,
        scanned_file_rules: ScannedFileRules::with_slots(Arc::clone(&rule_slots)),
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
            RustTaskResult::ReadFailed { rel_path, reason } => {
                warnings.push(format!("skipped `{rel_path}`: {reason}"));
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
                let root_rel_for_lints =
                    (!done.unconditional_root_lints.is_empty()).then(|| done.rel_path.clone());
                acc.ingest_common(
                    done.rel_path,
                    done.scanned_rules,
                    done.inline_keeps,
                    done.off_by_default_counts,
                );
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

    for (lints, files) in crate_root_unconditional_lints.values_mut() {
        lints.sort();
        lints.dedup();
        files.sort();
        files.dedup();
    }

    let manifest_files = std::mem::take(&mut plan.manifest_files);
    for mf_task in &manifest_files {
        run_manifest_file_scan(
            mf_task,
            ws,
            &catalog.manifest_rules,
            config,
            &crate_root_unconditional_lints,
            &mut acc,
            &mut warnings,
        );
    }
    drop(manifest_files);
    drop(crate_root_unconditional_lints);

    let text_files = std::mem::take(&mut plan.text_files);
    if !catalog.text_rules.is_empty() && !text_files.is_empty() {
        let text_outcomes = run_parallel_text_scans(
            &text_files,
            &catalog.text_rules,
            config,
            &rule_slots,
            &mut shared_pool,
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
                TextTaskResult::ReadFailed { rel_path, reason } => {
                    warnings.push(format!("skipped `{rel_path}`: {reason}"));
                }
                TextTaskResult::SkippedGenerated => {
                    acc.stats.skipped_generated_files += 1;
                }
                TextTaskResult::Panicked { rel_path, reason } => {
                    acc.stats
                        .panicked_locations
                        .push(format!("{rel_path} ({reason})"));
                }
                TextTaskResult::Scanned(done) => {
                    acc.stats.text_files_scanned += 1;
                    acc.ingest_common(
                        done.rel_path,
                        done.scanned_rules,
                        done.inline_keeps,
                        done.off_by_default_counts,
                    );
                    acc.findings.extend(done.findings);
                }
            }
        }
    }
    drop(text_files);
    drop(shared_pool);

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
    let Ok(canon_ws_root) = CanonicalRoot::try_new(&ws.workspace_root) else {
        return SingleFileAttachment::RustOutsideModuleTree { rel_path };
    };
    let Ok(contained_file) = canon_ws_root.contain(canon_file) else {
        return SingleFileAttachment::RustOutsideModuleTree { rel_path };
    };
    let canon_file = contained_file.as_path();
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
                ) && let Ok(contained_src) = canon_ws_root.contain(&t.src_path)
                    && contained_src.as_path().is_file()
                {
                    let root_disp = to_ws_rel_unix(&ws.workspace_root, contained_src.as_path());
                    if let Some(disc) = get_or_parse_discovery_file(
                        contained_src.as_path(),
                        &root_disp,
                        t.edition,
                        true,
                        &canon_ws_root,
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
        root_lints.sort();
        root_lints.dedup();
        root_lint_files.sort();
        root_lint_files.dedup();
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
        let mut unexcluded = config.clone();
        unexcluded.workspace_layer = None;
        unexcluded.package_layers.clear();
        let explicit = vec![canon_file.to_path_buf()];
        let plan = plan_workspace_files(
            ws,
            &canon_ws_root,
            PlanScope {
                active_packages: &active_packages,
                path_filter: PathFilter::Only(&explicit),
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
                plan.all_known_mod_files,
                plan.precomputed_scopes,
                plan.file_alias_summaries,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::DiscoveryOptions;
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn scan_workspace_rejects_escaping_scope_path_before_scanning() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside).expect("mkdir outside");

        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"scope-test\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(ws_dir.join("src/lib.rs"), "pub fn ok() {}\n").expect("write lib.rs");
        let secret = outside.join("secret.rs");
        fs::write(&secret, "pub fn secret() {}\n").expect("write secret");
        let link = ws_dir.join("src/escape.rs");
        symlink(&secret, &link).expect("symlink escape");

        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover ws");
        let catalog = CatalogBundle::builtin().expect("builtin catalog");
        let config = EffectiveConfig {
            workspace_layer: None,
            package_layers: BTreeMap::new(),
            cli_enable: BTreeSet::new(),
            cli_disable: BTreeSet::new(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: false,
        };

        let err = scan_workspace(
            &ws,
            catalog,
            &config,
            &ScanScope::only(BTreeSet::new(), vec![link]),
        )
        .expect_err("escaping scope path must fail closed");
        assert!(
            matches!(err, ModernizeError::PathContainment { .. }),
            "expected PathContainment error, got: {err:?}"
        );
    }

    #[test]
    fn scanned_file_rules_handles_inline_extra_words_overflow_and_multi_track_merges() {
        let rule_ids: Vec<String> = (0..300).map(|i| format!("rule-{i:03}")).collect();
        let table = Arc::new(RuleSlotTable::from_rule_ids(
            rule_ids.iter().map(String::as_str),
        ));
        let mut scanned = ScannedFileRules::with_slots(Arc::clone(&table));

        let mut track_a = RuleBitset::default();
        track_a.insert_rule("rule-000", &table);
        track_a.insert_rule("rule-063", &table);
        track_a.insert_rule("rule-255", &table);
        track_a.insert_rule("custom-overflow-a", &table);

        let mut track_b = RuleBitset::default();
        track_b.insert_rule("rule-064", &table);
        track_b.insert_rule("rule-256", &table);
        track_b.insert_rule("rule-299", &table);
        track_b.insert_rule("custom-overflow-b", &table);

        scanned.merge_file_bitset("Cargo.toml".to_string(), track_a);
        scanned.merge_file_bitset("Cargo.toml".to_string(), track_b);
        scanned.merge_file_bitset("src/empty.rs".to_string(), RuleBitset::default());
        scanned.insert("src/other.rs", "rule-256");
        scanned.insert("src/other.rs", "custom-overflow-b");

        for expected in [
            "rule-000",
            "rule-063",
            "rule-064",
            "rule-255",
            "rule-256",
            "rule-299",
            "custom-overflow-a",
            "custom-overflow-b",
        ] {
            assert!(
                scanned.contains_file_rule("Cargo.toml", expected),
                "merged file must contain `{expected}`"
            );
        }

        for absent in ["rule-001", "rule-254", "rule-257", "custom-missing"] {
            assert!(
                !scanned.contains_file_rule("Cargo.toml", absent),
                "merged file must not contain `{absent}`"
            );
        }
        assert!(!scanned.contains_file_rule("src/empty.rs", "rule-000"));
        assert!(!scanned.contains_file_rule("src/missing.rs", "rule-000"));

        assert!(scanned.any_file_with_rule("rule-000", |rel| rel == "Cargo.toml"));
        assert!(!scanned.any_file_with_rule("rule-000", |rel| rel == "src/other.rs"));
        assert!(scanned.any_file_with_rule("rule-256", |rel| rel == "src/other.rs"));
        assert!(scanned.any_file_with_rule("custom-overflow-b", |rel| rel == "src/other.rs"));
        assert!(!scanned.any_file_with_rule("custom-overflow-a", |rel| rel == "src/other.rs"));
    }

    #[test]
    fn scan_workspace_keeps_and_unused_audit_match_for_single_many_and_inline_keeps() {
        use crate::filters::{PostScanFilterOptions, apply_post_scan_filters};

        let tmp = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = tmp.path().join("ws");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir src");
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"keep-audit\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(
            ws_dir.join("src/lib.rs"),
            "pub mod clean;\npub fn hit(flag: bool) -> Result<(), u8> { if flag { Ok(()) } else { Err(1) } }\n",
        )
        .expect("write lib.rs");
        fs::write(
            ws_dir.join("src/clean.rs"),
            "// cargo-modernize: keep option-is-some-and — unused inline keep\npub fn ok() -> usize { 1 }\n",
        )
        .expect("write clean.rs");

        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir.clone()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover ws");
        let catalog = CatalogBundle::builtin().expect("builtin catalog");

        let no_cfg_keeps = EffectiveConfig::load(
            &ws.workspace_root,
            &[],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("load config without keeps");
        let mut inline_report =
            scan_workspace(&ws, catalog, &no_cfg_keeps, &ScanScope::all()).expect("scan");
        apply_post_scan_filters(
            &mut inline_report,
            &ws,
            catalog,
            &no_cfg_keeps,
            &ScanScope::all(),
            PostScanFilterOptions::default(),
        );
        assert_eq!(inline_report.findings.len(), 1);
        assert_eq!(inline_report.findings[0].rule_id, "bool-ok-or");
        assert_eq!(inline_report.stats.unused_keep_count, 1);
        assert!(
            inline_report
                .stats
                .unused_keeps
                .iter()
                .any(|u| u.contains("src/clean.rs:1 option-is-some-and")),
            "inline unused keep must be detected even with 0 config keeps: {:?}",
            inline_report.stats.unused_keeps
        );

        fs::write(
            ws_dir.join(".cargo-modernize.toml"),
            "[keep.\"src/clean.rs\"]\nbool-ok-or = \"unused single keep\"\n",
        )
        .expect("write single keep config");
        let one_keep = EffectiveConfig::load(
            &ws.workspace_root,
            &[],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("load single keep config");
        let mut one_report =
            scan_workspace(&ws, catalog, &one_keep, &ScanScope::all()).expect("scan one keep");
        apply_post_scan_filters(
            &mut one_report,
            &ws,
            catalog,
            &one_keep,
            &ScanScope::all(),
            PostScanFilterOptions::default(),
        );
        assert_eq!(one_report.findings.len(), 1);
        assert_eq!(one_report.stats.unused_keep_count, 2);
        assert!(
            one_report
                .stats
                .unused_keeps
                .iter()
                .any(|u| u.contains("src/clean.rs bool-ok-or")),
            "single config keep unused audit failed: {:?}",
            one_report.stats.unused_keeps
        );

        fs::write(
            ws_dir.join(".cargo-modernize.toml"),
            r#"[keep."src/lib.rs"]
bool-ok-or = "suppress active finding"
[keep."src/clean.rs"]
bool-ok-or = "unused exact keep"
[keep."src/*.rs"]
option-is-some-and = "unused glob keep"
"#,
        )
        .expect("write multi keep config");
        let many_keeps = EffectiveConfig::load(
            &ws.workspace_root,
            &[],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("load multi keep config");
        let mut many_report =
            scan_workspace(&ws, catalog, &many_keeps, &ScanScope::all()).expect("scan many keeps");
        apply_post_scan_filters(
            &mut many_report,
            &ws,
            catalog,
            &many_keeps,
            &ScanScope::all(),
            PostScanFilterOptions::default(),
        );
        assert!(many_report.findings.is_empty());
        assert_eq!(many_report.stats.suppressed_by_keep, 1);
        assert_eq!(many_report.stats.unused_keep_count, 3);
        assert!(
            many_report
                .stats
                .unused_keeps
                .iter()
                .any(|u| u.contains("src/*.rs option-is-some-and")),
            "unused glob keep must be detected via ScannedFileRules::any_file_with_rule: {:?}",
            many_report.stats.unused_keeps
        );
    }
}
