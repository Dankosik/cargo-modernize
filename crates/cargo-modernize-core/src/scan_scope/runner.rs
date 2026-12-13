//! Parallel Rust AST execution (16 MiB worker pool with silent `catch_unwind`),
//! `@generated` detection, unified finding assembly, and panic-isolated `Cargo.toml`/text runners.

use super::discovery::{PlannedManifestFile, PlannedRustFile, PlannedTextFile};
use super::{
    RuleBitset, RuleSlotTable, RuleTrack, ScannedFileRules, WORKER_STACK_BYTES, WorkspaceFinding,
    WorkspaceScanStats,
};
use crate::catalog::CatalogBundle;
use crate::config::{EffectiveConfig, RuleEnablement};
use crate::context::{SemverPosition, TargetKind};
use crate::engine::{FileScanStats, FindingOrigin, ScanFileOptions, scan_file_dual};
use crate::filters::{
    FileInlineKeeps, extract_file_inline_keeps, extract_file_inline_keeps_excluding,
};
use crate::fingerprint::FingerprintV1;
use crate::fs_util::{BoundedReadError, MAX_FILE_BYTES, read_bounded_utf8, strip_utf8_bom};
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{
    ManifestRuleSpec, TargetManifestInput, scan_manifest_toml_dual_checked,
};
use crate::panic_util::run_with_silent_catch_unwind;
use crate::path_util::normalize_rel_path_unix;
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, CompiledRule, Confidence, RuleDefault, RuleStatus,
    SemverImpact, VerifiedBy,
};
use crate::scope::ModuleScopeSummary;
use crate::scope_cache::{ParentAttachment, WorkspaceScopeCache};
use crate::syntax_adapter::{LineCol, LineIndex, RustEdition};
use crate::text_rules::{CompiledTextRule, TextFinding, scan_text_file_with_index};
use crate::workspace::WorkspaceModel;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) struct ScannedRustDone {
    pub(super) rel_path: String,
    pub(super) manifest_path: PathBuf,
    pub(super) findings: Vec<WorkspaceFinding>,
    pub(super) file_stats: FileScanStats,
    pub(super) off_by_default_counts: BTreeMap<String, usize>,
    pub(super) unconditional_root_lints: Vec<String>,
    pub(super) scanned_rules: RuleBitset,
    pub(super) inline_keeps: FileInlineKeeps,
}

pub(super) enum RustTaskResult {
    SkippedLarge { rel_path: String },
    SkippedNonUtf8,
    ReadFailed { rel_path: String, reason: String },
    SkippedGenerated,
    Panicked { rel_path: String, reason: String },
    Scanned(Box<ScannedRustDone>),
}

pub(super) struct LazyWorkerPool {
    pool: Option<rayon::ThreadPool>,
    workers: usize,
    min_workers_on_init: usize,
}

impl LazyWorkerPool {
    pub(super) const fn new() -> Self {
        Self {
            pool: None,
            workers: 0,
            min_workers_on_init: 1,
        }
    }

    pub(super) const fn with_init_floor(min_workers: usize) -> Self {
        Self {
            pool: None,
            workers: 0,
            min_workers_on_init: if min_workers == 0 { 1 } else { min_workers },
        }
    }

    pub(super) const fn clear_init_floor(&mut self) {
        self.min_workers_on_init = 1;
    }

    pub(super) const fn is_initialized(&self) -> bool {
        self.pool.is_some()
    }

    pub(super) fn get_or_init(
        &mut self,
        desired_workers: usize,
    ) -> Result<&rayon::ThreadPool, crate::error::ModernizeError> {
        let effective_desired = if self.pool.is_none() {
            desired_workers.max(self.min_workers_on_init)
        } else {
            desired_workers
        };
        let target = target_worker_count(effective_desired);
        let pool = match self.pool.take() {
            Some(existing) if target <= self.workers => existing,
            prev => match build_worker_pool(target) {
                Ok(built) => {
                    self.workers = target;
                    built
                }
                Err(err) => {
                    self.pool = prev;
                    return Err(err);
                }
            },
        };
        Ok(self.pool.insert(pool))
    }

    #[cfg(test)]
    pub(super) const fn worker_count(&self) -> usize {
        self.workers
    }
}

fn target_worker_count(max_workers: usize) -> usize {
    let host_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    let env_cap = std::env::var("RAYON_NUM_THREADS")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&n| n > 0);
    resolve_worker_count(host_cpus, max_workers, env_cap)
}

fn resolve_worker_count(host_cpus: usize, max_workers: usize, env_cap: Option<usize>) -> usize {
    let cap = host_cpus.max(1).min(max_workers.max(1));
    match env_cap {
        Some(n) if n > 0 => cap.min(n),
        _ => cap,
    }
}

pub(super) fn build_worker_pool(
    max_workers: usize,
) -> Result<rayon::ThreadPool, crate::error::ModernizeError> {
    let worker_count = target_worker_count(max_workers);
    rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .stack_size(WORKER_STACK_BYTES)
        .thread_name(|w| format!("cargo-modernize-worker-{w}"))
        .build()
        .map_err(|e| {
            crate::error::ModernizeError::Workspace(format!(
                "failed to build rayon worker pool: {e}"
            ))
        })
}

#[derive(Clone, Copy)]
struct FindingTargetRef<'a> {
    package_id: Option<&'a str>,
    package_name: &'a str,
    manifest_path: &'a Path,
    target_name: Option<&'a str>,
    target_kind: Option<TargetKind>,
    target_src_path: Option<&'a Path>,
    target_edition: Option<RustEdition>,
    disk_path: &'a Path,
    rel_path: &'a str,
    pkg_rel_unix: &'a str,
    msrv_reliable: bool,
}

struct FindingDraft {
    track: RuleTrack,
    rule_id: String,
    rule_aliases: Vec<String>,
    since: RustMinorVersion,
    confidence: Confidence,
    status: RuleStatus,
    default: RuleDefault,
    message: String,
    keep_when: Option<String>,
    check_condition: Option<String>,
    verified_by: Option<VerifiedBy>,
    behavior: BehaviorSpec,
    semver: SemverImpact,
    semver_position: SemverPosition,
    cfg_guarded: bool,
    origin: FindingOrigin,
    applicability: Option<Applicability>,
    suggested_replacement: Option<String>,
    byte_range: Range<usize>,
    start: LineCol,
    end: LineCol,
    scope_chain: String,
    structural_sketch: String,
    clippy_lints: Vec<ClippyLintSpec>,
    allowed_clippy_lints: BTreeSet<String>,
    enclosing_anchor_lines: Vec<usize>,
}

struct FindingAssembler<'a> {
    raw_text: &'a str,
    line_index: &'a LineIndex,
    target: FindingTargetRef<'a>,
    ordinals: FxHashMap<(String, String, String), u32>,
}

impl<'a> FindingAssembler<'a> {
    fn new(raw_text: &'a str, line_index: &'a LineIndex, target: FindingTargetRef<'a>) -> Self {
        Self {
            raw_text,
            line_index,
            target,
            ordinals: FxHashMap::default(),
        }
    }

    fn build(&mut self, draft: FindingDraft) -> WorkspaceFinding {
        let ord_key = (
            draft.rule_id.clone(),
            draft.scope_chain.clone(),
            draft.structural_sketch.clone(),
        );
        let local_ordinal = *self
            .ordinals
            .entry(ord_key)
            .and_modify(|c| *c += 1)
            .or_insert(0);

        let fingerprint = FingerprintV1::compute(
            &draft.rule_id,
            self.target.package_name,
            self.target.pkg_rel_unix,
            &draft.scope_chain,
            &draft.structural_sketch,
            local_ordinal,
        );
        let matched_text = self
            .raw_text
            .get(draft.byte_range.clone())
            .unwrap_or_default()
            .to_string();
        let context_lines = extract_span_lines_with_index(
            self.raw_text,
            self.line_index,
            draft.start.line,
            draft.end.line,
        );

        WorkspaceFinding {
            track: draft.track,
            fingerprint,
            rule_id: draft.rule_id,
            rule_aliases: draft.rule_aliases,
            since: draft.since,
            confidence: draft.confidence,
            status: draft.status,
            default: draft.default,
            message: draft.message,
            keep_when: draft.keep_when,
            check_condition: draft.check_condition,
            verified_by: draft.verified_by,
            behavior: draft.behavior,
            semver: draft.semver,
            semver_position: draft.semver_position,
            cfg_guarded: draft.cfg_guarded,
            origin: draft.origin,
            applicability: draft.applicability,
            suggested_replacement: draft.suggested_replacement,
            package_id: self.target.package_id.map(str::to_string),
            package_name: self.target.package_name.to_string(),
            manifest_path: self.target.manifest_path.to_path_buf(),
            target_name: self.target.target_name.map(str::to_string),
            target_kind: self.target.target_kind,
            target_src_path: self.target.target_src_path.map(Path::to_path_buf),
            target_edition: self.target.target_edition,
            disk_path: self.target.disk_path.to_path_buf(),
            rel_path: self.target.rel_path.to_string(),
            pkg_rel_path: self.target.pkg_rel_unix.to_string(),
            byte_range: draft.byte_range,
            start: draft.start,
            end: draft.end,
            matched_text,
            context_lines,
            scope_chain: draft.scope_chain,
            structural_sketch: draft.structural_sketch,
            clippy_lints: draft.clippy_lints,
            allowed_clippy_lints: draft.allowed_clippy_lints,
            enclosing_anchor_lines: draft.enclosing_anchor_lines,
            msrv_reliable: self.target.msrv_reliable,
        }
    }
}

#[derive(Default)]
struct PkgRulePartition<'a> {
    active_ast: Vec<&'a CompiledRule>,
    active_ast_slots: Vec<Option<usize>>,
    off_ast: Vec<&'a CompiledRule>,
    rs_text_active: Vec<&'a CompiledTextRule>,
    rs_text_off: Vec<&'a CompiledTextRule>,
}

fn sort_task_indices_by_desc_size(order: &mut [(usize, u64)]) {
    order.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
}

fn run_single_rust_on_worker_stack(
    planned: PlannedRustFile,
    pkg_rules: &PkgRulePartition<'_>,
    has_config_keeps: bool,
    scope_cache: &WorkspaceScopeCache,
    rule_slots: &RuleSlotTable,
) -> Result<RustTaskResult, crate::error::ModernizeError> {
    std::thread::scope(|s| {
        let handle = std::thread::Builder::new()
            .name("cargo-modernize-worker-0".to_string())
            .stack_size(WORKER_STACK_BYTES)
            .spawn_scoped(s, move || {
                execute_single_rust_file(
                    planned,
                    pkg_rules,
                    has_config_keeps,
                    scope_cache,
                    rule_slots,
                )
            })
            .map_err(|e| {
                crate::error::ModernizeError::Workspace(format!(
                    "failed to spawn worker thread: {e}"
                ))
            })?;
        handle.join().map_err(|_| {
            crate::error::ModernizeError::Workspace(
                "worker thread panicked unexpectedly".to_string(),
            )
        })
    })
}

pub(super) fn run_parallel_rust_scans(
    files: Vec<PlannedRustFile>,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    scope_cache: &Arc<WorkspaceScopeCache>,
    rule_slots: &RuleSlotTable,
    shared_pool: &mut LazyWorkerPool,
    pool_work_hint: usize,
) -> Result<Vec<RustTaskResult>, crate::error::ModernizeError> {
    if files.is_empty() {
        return Ok(Vec::new());
    }

    let all_ast_rules = &catalog.ast_rules;
    let all_text_rules = &catalog.text_rules;

    let rs_text_candidates: Vec<&CompiledTextRule> = all_text_rules
        .iter()
        .filter(|r| r.can_match_rs_path())
        .collect();
    let mut rules_by_pkg: FxHashMap<PathBuf, PkgRulePartition<'_>> = FxHashMap::default();
    for planned in &files {
        rules_by_pkg
            .entry(planned.pkg_dir.clone())
            .or_insert_with(|| {
                let mut active_ast = Vec::with_capacity(all_ast_rules.len());
                let mut active_ast_slots = Vec::with_capacity(all_ast_rules.len());
                let mut off_ast = Vec::new();
                for r in all_ast_rules {
                    match config.is_rule_enabled(
                        &r.meta.id,
                        &r.meta.aliases,
                        r.meta.status,
                        r.meta.default,
                        Some(&planned.pkg_dir),
                    ) {
                        RuleEnablement::Enabled => {
                            active_ast.push(r);
                            active_ast_slots.push(rule_slots.slot(&r.meta.id));
                        }
                        RuleEnablement::SkippedDefaultOff => off_ast.push(r),
                        RuleEnablement::Disabled => {}
                    }
                }
                let mut rs_text_active = Vec::with_capacity(rs_text_candidates.len());
                let mut rs_text_off = Vec::new();
                for &tr in &rs_text_candidates {
                    match config.is_rule_enabled(
                        &tr.spec.id,
                        &tr.spec.aliases,
                        tr.spec.status,
                        tr.spec.default,
                        Some(&planned.pkg_dir),
                    ) {
                        RuleEnablement::Enabled => rs_text_active.push(tr),
                        RuleEnablement::SkippedDefaultOff => rs_text_off.push(tr),
                        RuleEnablement::Disabled => {}
                    }
                }
                PkgRulePartition {
                    active_ast,
                    active_ast_slots,
                    off_ast,
                    rs_text_active,
                    rs_text_off,
                }
            });
    }

    let has_config_keeps = config.has_keep_rules();
    let empty_partition = PkgRulePartition::default();
    if files.len() == 1 && !shared_pool.is_initialized() && pool_work_hint < 4 {
        if let Some(planned) = files.into_iter().next() {
            let pkg_rules = rules_by_pkg
                .get(&planned.pkg_dir)
                .unwrap_or(&empty_partition);
            let result = run_single_rust_on_worker_stack(
                planned,
                pkg_rules,
                has_config_keeps,
                scope_cache.as_ref(),
                rule_slots,
            )?;
            return Ok(vec![result]);
        }
        return Ok(Vec::new());
    }

    let desired_workers = pool_work_hint.max(files.len());
    let pool = shared_pool.get_or_init(desired_workers)?;
    let workers = pool.current_num_threads();
    if files.len() <= workers || workers <= 1 {
        return Ok(pool.install(|| {
            files
                .into_par_iter()
                .map(|planned| {
                    let pkg_rules = rules_by_pkg
                        .get(&planned.pkg_dir)
                        .unwrap_or(&empty_partition);
                    execute_single_rust_file(
                        planned,
                        pkg_rules,
                        has_config_keeps,
                        scope_cache.as_ref(),
                        rule_slots,
                    )
                })
                .collect()
        }));
    }

    let total_len = files.len();
    let mut order: Vec<(usize, u64)> = pool.install(|| {
        files
            .par_iter()
            .enumerate()
            .map(|(orig_idx, planned)| {
                let len = std::fs::metadata(&planned.disk_path)
                    .map(|m| m.len())
                    .unwrap_or(0);
                (orig_idx, len)
            })
            .collect()
    });
    sort_task_indices_by_desc_size(&mut order);

    let mut slots: Vec<Option<PlannedRustFile>> = files.into_iter().map(Some).collect();
    let mut ordered_tasks = Vec::with_capacity(total_len);
    for (orig_idx, _) in order {
        if let Some(planned) = slots.get_mut(orig_idx).and_then(Option::take) {
            ordered_tasks.push((orig_idx, planned));
        }
    }

    let queue = std::sync::Mutex::new(ordered_tasks.into_iter());
    let per_worker: Vec<Vec<(usize, RustTaskResult)>> = pool.broadcast(|_| {
        let mut local = Vec::new();
        loop {
            let next = match queue.lock() {
                Ok(mut guard) => guard.next(),
                Err(poisoned) => poisoned.into_inner().next(),
            };
            let Some((orig_idx, planned)) = next else {
                break;
            };
            let pkg_rules = rules_by_pkg
                .get(&planned.pkg_dir)
                .unwrap_or(&empty_partition);
            let result = execute_single_rust_file(
                planned,
                pkg_rules,
                has_config_keeps,
                scope_cache.as_ref(),
                rule_slots,
            );
            local.push((orig_idx, result));
        }
        local
    });

    let mut results: Vec<Option<RustTaskResult>> = (0..total_len).map(|_| None).collect();
    for worker_results in per_worker {
        for (orig_idx, result) in worker_results {
            if let Some(slot) = results.get_mut(orig_idx) {
                *slot = Some(result);
            }
        }
    }
    Ok(results.into_iter().flatten().collect())
}

fn execute_single_rust_file(
    planned: PlannedRustFile,
    pkg_rules: &PkgRulePartition<'_>,
    has_config_keeps: bool,
    scope_cache: &WorkspaceScopeCache,
    rule_slots: &RuleSlotTable,
) -> RustTaskResult {
    if planned.known_generated {
        return RustTaskResult::SkippedGenerated;
    }

    let raw_owned = match read_bounded_utf8(&planned.disk_path, MAX_FILE_BYTES) {
        Ok(s) => s,
        Err(BoundedReadError::TooLarge { .. }) => {
            return RustTaskResult::SkippedLarge {
                rel_path: planned.rel_path,
            };
        }
        Err(BoundedReadError::NonUtf8) => return RustTaskResult::SkippedNonUtf8,
        Err(err @ (BoundedReadError::Io(_) | BoundedReadError::NotRegularFile)) => {
            return RustTaskResult::ReadFailed {
                rel_path: planned.rel_path,
                reason: err.to_string(),
            };
        }
    };
    let raw_text: &str = raw_owned.as_str();

    if has_generated_marker_in_first_30_lines(raw_text) {
        return RustTaskResult::SkippedGenerated;
    }

    let rel_path_for_panic = planned.rel_path.clone();
    match run_with_silent_catch_unwind(|| {
        execute_single_rust_file_inner(
            planned,
            raw_text,
            pkg_rules,
            has_config_keeps,
            scope_cache,
            rule_slots,
        )
    }) {
        Ok(done) => RustTaskResult::Scanned(Box::new(done)),
        Err(reason) => RustTaskResult::Panicked {
            rel_path: rel_path_for_panic,
            reason,
        },
    }
}

fn execute_single_rust_file_inner(
    planned: PlannedRustFile,
    raw_text: &str,
    pkg_rules: &PkgRulePartition<'_>,
    has_config_keeps: bool,
    scope_cache: &WorkspaceScopeCache,
    rule_slots: &RuleSlotTable,
) -> ScannedRustDone {
    let active_rules = pkg_rules.active_ast.as_slice();
    let off_rules = pkg_rules.off_ast.as_slice();
    let rs_text_active = pkg_rules.rs_text_active.as_slice();
    let rs_text_off = pkg_rules.rs_text_off.as_slice();
    let has_inline_keep_marker = raw_text.contains("cargo-modernize:");
    let any_text_rule_hit = rs_text_active.iter().chain(rs_text_off.iter()).any(|r| {
        planned.file_ctx.msrv >= r.spec.since
            && r.spec
                .edition
                .is_none_or(|min_ed| planned.file_ctx.edition >= min_ed)
            && r.matches_rel_path(&planned.rel_path)
            && r.is_match(raw_text)
    });
    let collect_string_ranges = has_inline_keep_marker || any_text_rule_hit;

    let dual = scan_file_dual(
        raw_text,
        &planned.file_ctx,
        active_rules,
        off_rules,
        scope_cache,
        ScanFileOptions { eager_stats: false },
        collect_string_ranges,
    );
    if let Some(scope) = dual.file_scope
        && scope_cache.should_cache_scope(&planned.file_ctx.display_path)
    {
        scope_cache.seed_file_root_scope(&planned.file_ctx.display_path, scope);
    }

    let active_findings = dual.active_findings;
    let file_stats = dual.stats;
    let mut off_by_default_counts: BTreeMap<String, usize> =
        dual.off_by_default_hits.into_iter().collect();
    let string_literal_disk_ranges = dual.string_literal_disk_ranges;
    let mut line_index_opt = dual.line_index;

    let inline_keeps = if has_inline_keep_marker {
        extract_file_inline_keeps_excluding(
            raw_text,
            &planned.rel_path,
            RuleTrack::Ast,
            &string_literal_disk_ranges,
        )
    } else {
        FileInlineKeeps::default()
    };

    let need_scanned_rules = has_config_keeps || !inline_keeps.is_empty();
    let mut scanned_rules = RuleBitset::default();
    if need_scanned_rules {
        for (r, &slot) in active_rules.iter().zip(pkg_rules.active_ast_slots.iter()) {
            if planned.file_ctx.msrv >= r.meta.since
                && r.meta
                    .edition
                    .is_none_or(|min_ed| planned.file_ctx.edition >= min_ed)
                && (r.meta.targets.is_empty()
                    || r.meta.targets.contains(&planned.file_ctx.target_kind))
                && r.meta
                    .requires_dependency
                    .as_deref()
                    .is_none_or(|dep| planned.file_ctx.has_dependency(dep))
            {
                scanned_rules.insert_slot_or_overflow(slot, &r.meta.id);
            }
        }
        for f in &active_findings {
            scanned_rules.insert_rule(&f.rule_id, rule_slots);
        }
    }

    let pkg_rel_unix = if active_findings.is_empty() && !any_text_rule_hit {
        String::new()
    } else {
        normalize_rel_path_unix(&planned.pkg_rel_path)
    };
    let mut findings = Vec::with_capacity(active_findings.len());

    if !active_findings.is_empty() {
        let line_index = line_index_opt.get_or_insert_with(|| LineIndex::new(raw_text));
        let mut assembler = FindingAssembler::new(
            raw_text,
            line_index,
            FindingTargetRef {
                package_id: Some(planned.package_id.as_str()),
                package_name: &planned.package_name,
                manifest_path: &planned.manifest_path,
                target_name: Some(planned.primary_target_name.as_str()),
                target_kind: Some(planned.primary_target_kind),
                target_src_path: Some(planned.primary_target_src_path.as_path()),
                target_edition: Some(planned.file_ctx.edition),
                disk_path: &planned.disk_path,
                rel_path: &planned.rel_path,
                pkg_rel_unix: &pkg_rel_unix,
                msrv_reliable: planned.file_ctx.is_msrv_reliable,
            },
        );
        for f in active_findings {
            findings.push(assembler.build(FindingDraft {
                track: RuleTrack::Ast,
                rule_id: f.rule_id,
                rule_aliases: f.rule_aliases,
                since: f.since,
                confidence: f.confidence,
                status: f.status,
                default: f.default,
                message: f.message,
                keep_when: f.keep_when,
                check_condition: f.check_condition,
                verified_by: f.verified_by,
                behavior: f.behavior,
                semver: f.semver,
                semver_position: f.semver_position,
                cfg_guarded: f.cfg_guarded,
                origin: f.origin,
                applicability: f.applicability,
                suggested_replacement: f.suggested_replacement,
                byte_range: f.byte_range,
                start: f.start,
                end: f.end,
                scope_chain: f.scope_chain,
                structural_sketch: f.structural_sketch,
                clippy_lints: f.clippy_lints,
                allowed_clippy_lints: f.allowed_clippy_lints,
                enclosing_anchor_lines: f.enclosing_anchor_lines,
            }));
        }
    }

    if (!rs_text_active.is_empty() || !rs_text_off.is_empty())
        && (any_text_rule_hit || need_scanned_rules)
    {
        let meta = TextTargetMeta {
            disk_path: &planned.disk_path,
            rel_path: &planned.rel_path,
            pkg_rel_path: &planned.pkg_rel_path,
            package_id: Some(planned.package_id.as_str()),
            package_name: &planned.package_name,
            manifest_path: &planned.manifest_path,
            target_name: Some(planned.primary_target_name.as_str()),
            target_kind: Some(planned.primary_target_kind),
            target_src_path: Some(planned.primary_target_src_path.as_path()),
            effective_msrv: planned.file_ctx.msrv,
            msrv_reliable: planned.file_ctx.is_msrv_reliable,
            effective_edition: Some(planned.file_ctx.edition),
        };
        evaluate_text_rules_into_worker(
            &TextEvalRequest {
                meta: &meta,
                raw_text,
                restrict_to_ranges: Some(&string_literal_disk_ranges),
                active_rules: rs_text_active,
                off_rules: rs_text_off,
                need_scanned_rules,
                rule_slots,
            },
            &mut TextEvalSink {
                line_index: &mut line_index_opt,
                findings: &mut findings,
                off_counts: &mut off_by_default_counts,
                scanned_rules: &mut scanned_rules,
            },
        );
    }

    ScannedRustDone {
        rel_path: planned.rel_path,
        manifest_path: if planned.is_crate_root {
            planned.manifest_path
        } else {
            PathBuf::new()
        },
        findings,
        file_stats,
        off_by_default_counts,
        unconditional_root_lints: if planned.is_crate_root {
            planned.unconditional_root_lints
        } else {
            Vec::new()
        },
        scanned_rules,
        inline_keeps,
    }
}

#[inline]
fn contains_ascii_ignore_case(haystack: &str, needle_lower: &[u8]) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.len();
    if n == 0 || h.len() < n {
        return false;
    }
    let first = needle_lower[0];
    let first_upper = first.to_ascii_uppercase();
    let end = h.len() - n;
    let mut i = 0;
    while i <= end {
        let b = h[i];
        if (b == first || b == first_upper) && h[i..i + n].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        i += 1;
    }
    false
}

/// Checks the first 30 lines (after stripping UTF-8 BOM) for comment-level `@generated`,
/// `DO NOT EDIT`, or `generated by rust-bindgen` markers while ignoring inline-code mentions.
pub(crate) fn has_generated_marker_in_first_30_lines(raw_text: &str) -> bool {
    for line in strip_utf8_bom(raw_text).lines().take(30) {
        let trimmed = line.trim_start();
        let is_comment =
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*');
        if !is_comment {
            continue;
        }
        if contains_unquoted_marker(trimmed, "@generated")
            || contains_unquoted_marker(trimmed, "DO NOT EDIT")
        {
            return true;
        }
        if contains_ascii_ignore_case(trimmed, b"generated by rust-bindgen") {
            return true;
        }
    }
    false
}

fn contains_unquoted_marker(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0usize;
    while let Some(pos) = haystack[offset..].find(needle) {
        let abs = offset + pos;
        let prev = abs.checked_sub(1).map(|i| bytes[i]);
        let next = bytes.get(abs + needle.len()).copied();
        let quoted =
            matches!(prev, Some(b'`' | b'"' | b'\'')) || matches!(next, Some(b'`' | b'"' | b'\''));
        if !quoted {
            return true;
        }
        offset = abs + needle.len();
    }
    false
}

pub(super) struct ScanAccumulator {
    pub(super) stats: WorkspaceScanStats,
    pub(super) scanned_file_rules: ScannedFileRules,
    pub(super) inline_keeps_by_file: BTreeMap<String, FileInlineKeeps>,
    pub(super) findings: Vec<WorkspaceFinding>,
}

impl ScanAccumulator {
    pub(super) fn ingest_common(
        &mut self,
        rel_path: String,
        scanned_rules: RuleBitset,
        inline_keeps: FileInlineKeeps,
        off_by_default_counts: BTreeMap<String, usize>,
    ) {
        if !scanned_rules.is_empty() {
            if inline_keeps.is_empty() {
                self.scanned_file_rules
                    .merge_file_bitset(rel_path, scanned_rules);
            } else {
                self.scanned_file_rules
                    .merge_file_bitset(rel_path.clone(), scanned_rules);
                self.inline_keeps_by_file.insert(rel_path, inline_keeps);
            }
        } else if !inline_keeps.is_empty() {
            self.inline_keeps_by_file.insert(rel_path, inline_keeps);
        }
        for (off_id, cnt) in off_by_default_counts {
            *self
                .stats
                .off_by_default_rule_sites
                .entry(off_id)
                .or_insert(0) += cnt;
        }
    }
}

pub(super) struct TextTargetMeta<'a> {
    pub(super) disk_path: &'a Path,
    pub(super) rel_path: &'a str,
    pub(super) pkg_rel_path: &'a str,
    pub(super) package_id: Option<&'a str>,
    pub(super) package_name: &'a str,
    pub(super) manifest_path: &'a Path,
    pub(super) target_name: Option<&'a str>,
    pub(super) target_kind: Option<TargetKind>,
    pub(super) target_src_path: Option<&'a Path>,
    pub(super) effective_msrv: RustMinorVersion,
    pub(super) msrv_reliable: bool,
    pub(super) effective_edition: Option<RustEdition>,
}

struct TextEvalRequest<'a> {
    meta: &'a TextTargetMeta<'a>,
    raw_text: &'a str,
    restrict_to_ranges: Option<&'a [Range<usize>]>,
    active_rules: &'a [&'a CompiledTextRule],
    off_rules: &'a [&'a CompiledTextRule],
    need_scanned_rules: bool,
    rule_slots: &'a RuleSlotTable,
}

struct TextEvalSink<'a> {
    line_index: &'a mut Option<LineIndex>,
    findings: &'a mut Vec<WorkspaceFinding>,
    off_counts: &'a mut BTreeMap<String, usize>,
    scanned_rules: &'a mut RuleBitset,
}

pub(super) fn build_scope_cache(
    all_known_mod_files: HashMap<String, (PathBuf, RustEdition)>,
    precomputed_scopes: HashMap<PathBuf, Arc<ModuleScopeSummary>>,
    parent_attachments: rustc_hash::FxHashMap<String, Vec<ParentAttachment>>,
) -> Arc<WorkspaceScopeCache> {
    Arc::new(WorkspaceScopeCache::with_multi_parents(
        all_known_mod_files.into_iter().map(|(disp, (path, ed))| {
            let precomputed = precomputed_scopes.get(&path).cloned();
            (disp, path, ed, precomputed)
        }),
        parent_attachments,
    ))
}

struct ScannedManifestDone {
    findings: Vec<WorkspaceFinding>,
    off_by_default_counts: BTreeMap<String, usize>,
    scanned_rules: RuleBitset,
    inline_keeps: FileInlineKeeps,
    parse_warning: Option<String>,
}

pub(super) fn run_manifest_file_scan(
    task: &PlannedManifestFile,
    ws: &WorkspaceModel,
    all_manifest_rules: &[ManifestRuleSpec],
    config: &EffectiveConfig,
    crate_root_lints: &HashMap<PathBuf, (Vec<String>, Vec<String>)>,
    acc: &mut ScanAccumulator,
    warnings: &mut Vec<String>,
) {
    let raw_owned = match read_bounded_utf8(&task.disk_path, MAX_FILE_BYTES) {
        Ok(s) => s,
        Err(BoundedReadError::TooLarge { .. }) => {
            acc.stats.skipped_large_files.push(task.rel_path.clone());
            return;
        }
        Err(BoundedReadError::NonUtf8) => {
            acc.stats.skipped_non_utf8_files += 1;
            return;
        }
        Err(err @ (BoundedReadError::NotRegularFile | BoundedReadError::Io(_))) => {
            warnings.push(format!("skipped manifest `{}`: {err}", task.rel_path));
            return;
        }
    };
    let raw_text = raw_owned.as_str();

    let scan_result = {
        let rule_slots = acc.scanned_file_rules.slots();
        run_with_silent_catch_unwind(|| {
            execute_manifest_scan_inner(
                task,
                ws,
                all_manifest_rules,
                config,
                crate_root_lints,
                rule_slots,
                raw_text,
            )
        })
    };
    match scan_result {
        Ok(done) => {
            acc.stats.manifest_files_scanned += 1;
            if let Some(w) = done.parse_warning {
                warnings.push(w);
            }
            acc.ingest_common(
                task.rel_path.clone(),
                done.scanned_rules,
                done.inline_keeps,
                done.off_by_default_counts,
            );
            acc.findings.extend(done.findings);
        }
        Err(reason) => {
            acc.stats
                .panicked_locations
                .push(format!("{} ({reason})", task.rel_path));
        }
    }
}

fn execute_manifest_scan_inner(
    task: &PlannedManifestFile,
    ws: &WorkspaceModel,
    all_manifest_rules: &[ManifestRuleSpec],
    config: &EffectiveConfig,
    crate_root_lints: &HashMap<PathBuf, (Vec<String>, Vec<String>)>,
    rule_slots: &RuleSlotTable,
    raw_text: &str,
) -> ScannedManifestDone {
    let inline_keeps = if raw_text.contains("cargo-modernize:") {
        extract_file_inline_keeps(raw_text, &task.rel_path, RuleTrack::Manifest)
    } else {
        FileInlineKeeps::default()
    };
    let need_scanned_rules = config.has_keep_rules() || !inline_keeps.is_empty();

    let mut active: Vec<&ManifestRuleSpec> = Vec::new();
    let mut off_rules: Vec<&ManifestRuleSpec> = Vec::new();
    let mut scanned_rules = RuleBitset::default();
    for r in all_manifest_rules {
        match config.is_rule_enabled(&r.id, &r.aliases, r.status, r.default, Some(&task.pkg_dir)) {
            RuleEnablement::Enabled => {
                if need_scanned_rules
                    && task.effective_msrv >= r.since
                    && r.edition
                        .is_none_or(|min_ed| task.effective_edition.is_none_or(|ed| ed >= min_ed))
                {
                    scanned_rules.insert_rule(&r.id, rule_slots);
                }
                active.push(r);
            }
            RuleEnablement::SkippedDefaultOff => off_rules.push(r),
            RuleEnablement::Disabled => {}
        }
    }

    let (root_lints, root_lint_files) = crate_root_lints
        .get(&task.disk_path)
        .map_or((&[][..], &[][..]), |(lints, files)| {
            (lints.as_slice(), files.as_slice())
        });
    let member_rel_dir = task
        .disk_path
        .parent()
        .and_then(|d| d.strip_prefix(&ws.workspace_root).ok());
    let target_in = TargetManifestInput {
        is_workspace_root: task.is_workspace_root,
        is_workspace_member: task.is_workspace_member,
        member_rel_dir,
        effective_msrv: task.effective_msrv,
        msrv_reliable: task.msrv_reliable,
        effective_edition: task.effective_edition,
        unconditional_crate_root_lints: root_lints,
        crate_root_lint_files: root_lint_files,
    };

    let dual = scan_manifest_toml_dual_checked(
        raw_text,
        &target_in,
        &ws.manifest_ctx,
        &active,
        &off_rules,
    );
    let parse_warning = dual
        .parse_error
        .map(|err| format!("failed to parse manifest `{}`: {err}", task.rel_path));
    let mut off_by_default_counts = BTreeMap::new();
    for f in dual.off_hits {
        *off_by_default_counts.entry(f.rule_id).or_insert(0) += 1;
    }

    let mut findings = Vec::with_capacity(dual.active_hits.len());
    if !dual.active_hits.is_empty() {
        let pkg_rel_unix = normalize_rel_path_unix(&task.pkg_rel_path);
        let mut assembler = FindingAssembler::new(
            raw_text,
            &dual.line_index,
            FindingTargetRef {
                package_id: task.package_id.as_deref(),
                package_name: &task.package_name,
                manifest_path: &task.disk_path,
                target_name: None,
                target_kind: None,
                target_src_path: None,
                target_edition: task.effective_edition,
                disk_path: &task.disk_path,
                rel_path: &task.rel_path,
                pkg_rel_unix: &pkg_rel_unix,
                msrv_reliable: task.msrv_reliable,
            },
        );
        for h in dual.active_hits {
            findings.push(assembler.build(FindingDraft {
                track: RuleTrack::Manifest,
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
                origin: FindingOrigin::Manifest,
                applicability: h.applicability,
                suggested_replacement: h.suggested_replacement,
                byte_range: h.byte_range,
                start: h.start,
                end: h.end,
                scope_chain: h.scope_chain,
                structural_sketch: h.structural_sketch,
                clippy_lints: Vec::new(),
                allowed_clippy_lints: BTreeSet::new(),
                enclosing_anchor_lines: vec![h.start.line],
            }));
        }
    }

    ScannedManifestDone {
        findings,
        off_by_default_counts,
        scanned_rules,
        inline_keeps,
        parse_warning,
    }
}

pub(super) struct ScannedTextDone {
    pub(super) rel_path: String,
    pub(super) findings: Vec<WorkspaceFinding>,
    pub(super) off_by_default_counts: BTreeMap<String, usize>,
    pub(super) scanned_rules: RuleBitset,
    pub(super) inline_keeps: FileInlineKeeps,
}

pub(super) enum TextTaskResult {
    Skipped,
    SkippedLarge { rel_path: String },
    SkippedNonUtf8,
    ReadFailed { rel_path: String, reason: String },
    SkippedGenerated,
    Panicked { rel_path: String, reason: String },
    Scanned(Box<ScannedTextDone>),
}

pub(super) fn run_parallel_text_scans(
    tasks: &[PlannedTextFile],
    all_text_rules: &[CompiledTextRule],
    config: &EffectiveConfig,
    rule_slots: &RuleSlotTable,
    shared_pool: &mut LazyWorkerPool,
) -> Result<Vec<TextTaskResult>, crate::error::ModernizeError> {
    if tasks.is_empty() || all_text_rules.is_empty() {
        return Ok(Vec::new());
    }
    let rule_refs: Vec<&CompiledTextRule> = all_text_rules.iter().collect();
    let has_config_keeps = config.has_keep_rules();
    if tasks.len() < 4 {
        return Ok(tasks
            .iter()
            .map(|t| execute_single_text_file(t, &rule_refs, config, has_config_keeps, rule_slots))
            .collect());
    }
    let pool = shared_pool.get_or_init(tasks.len())?;
    Ok(pool.install(|| {
        tasks
            .par_iter()
            .map(|t| execute_single_text_file(t, &rule_refs, config, has_config_keeps, rule_slots))
            .collect()
    }))
}

fn execute_single_text_file(
    task: &PlannedTextFile,
    all_text_rules: &[&CompiledTextRule],
    config: &EffectiveConfig,
    has_config_keeps: bool,
    rule_slots: &RuleSlotTable,
) -> TextTaskResult {
    let matching_rules: Vec<&CompiledTextRule> = all_text_rules
        .iter()
        .copied()
        .filter(|r| r.matches_rel_path(&task.rel_path))
        .collect();
    if matching_rules.is_empty() {
        return TextTaskResult::Skipped;
    }

    let raw_owned = match read_bounded_utf8(&task.disk_path, MAX_FILE_BYTES) {
        Ok(s) => s,
        Err(BoundedReadError::TooLarge { .. }) => {
            return TextTaskResult::SkippedLarge {
                rel_path: task.rel_path.clone(),
            };
        }
        Err(BoundedReadError::NonUtf8) => return TextTaskResult::SkippedNonUtf8,
        Err(err @ (BoundedReadError::NotRegularFile | BoundedReadError::Io(_))) => {
            return TextTaskResult::ReadFailed {
                rel_path: task.rel_path.clone(),
                reason: err.to_string(),
            };
        }
    };
    let raw_text = raw_owned.as_str();
    if has_generated_marker_in_first_30_lines(raw_text) {
        return TextTaskResult::SkippedGenerated;
    }

    match run_with_silent_catch_unwind(|| {
        execute_single_text_file_inner(
            task,
            &matching_rules,
            config,
            has_config_keeps,
            rule_slots,
            raw_text,
        )
    }) {
        Ok(done) => TextTaskResult::Scanned(Box::new(done)),
        Err(reason) => TextTaskResult::Panicked {
            rel_path: task.rel_path.clone(),
            reason,
        },
    }
}

fn execute_single_text_file_inner(
    task: &PlannedTextFile,
    matching_rules: &[&CompiledTextRule],
    config: &EffectiveConfig,
    has_config_keeps: bool,
    rule_slots: &RuleSlotTable,
    raw_text: &str,
) -> ScannedTextDone {
    let inline_keeps = if raw_text.contains("cargo-modernize:") {
        extract_file_inline_keeps(raw_text, &task.rel_path, RuleTrack::Text)
    } else {
        FileInlineKeeps::default()
    };
    let need_scanned_rules = has_config_keeps || !inline_keeps.is_empty();

    let mut active_rules = Vec::with_capacity(matching_rules.len());
    let mut off_rules = Vec::new();
    for &r in matching_rules {
        match config.is_rule_enabled(
            &r.spec.id,
            &r.spec.aliases,
            r.spec.status,
            r.spec.default,
            task.pkg_dir.as_deref(),
        ) {
            RuleEnablement::Enabled => active_rules.push(r),
            RuleEnablement::SkippedDefaultOff => off_rules.push(r),
            RuleEnablement::Disabled => {}
        }
    }

    let meta = TextTargetMeta {
        disk_path: &task.disk_path,
        rel_path: &task.rel_path,
        pkg_rel_path: &task.pkg_rel_path,
        package_id: task.package_id.as_deref(),
        package_name: &task.package_name,
        manifest_path: &task.manifest_path,
        target_name: None,
        target_kind: None,
        target_src_path: None,
        effective_msrv: task.effective_msrv,
        msrv_reliable: task.msrv_reliable,
        effective_edition: task.effective_edition,
    };

    let mut line_index = None;
    let mut findings = Vec::new();
    let mut off_by_default_counts = BTreeMap::new();
    let mut scanned_rules = RuleBitset::default();
    evaluate_text_rules_into_worker(
        &TextEvalRequest {
            meta: &meta,
            raw_text,
            restrict_to_ranges: None,
            active_rules: &active_rules,
            off_rules: &off_rules,
            need_scanned_rules,
            rule_slots,
        },
        &mut TextEvalSink {
            line_index: &mut line_index,
            findings: &mut findings,
            off_counts: &mut off_by_default_counts,
            scanned_rules: &mut scanned_rules,
        },
    );

    ScannedTextDone {
        rel_path: task.rel_path.clone(),
        findings,
        off_by_default_counts,
        scanned_rules,
        inline_keeps,
    }
}

fn evaluate_text_rules_into_worker(req: &TextEvalRequest<'_>, sink: &mut TextEvalSink<'_>) {
    let meta = req.meta;
    if req.need_scanned_rules {
        for &r in req.active_rules {
            if r.matches_rel_path(meta.rel_path)
                && meta.effective_msrv >= r.spec.since
                && r.spec
                    .edition
                    .is_none_or(|min_ed| meta.effective_edition.is_none_or(|ed| ed >= min_ed))
            {
                sink.scanned_rules.insert_rule(&r.spec.id, req.rule_slots);
            }
        }
    }

    if req.restrict_to_ranges.is_some_and(|r| r.is_empty()) {
        return;
    }
    let range_allowed = |byte_range: &Range<usize>| -> bool {
        req.restrict_to_ranges
            .is_none_or(|allowed| crate::engine::range_in_sorted_spans(byte_range, allowed))
    };

    if !req.off_rules.is_empty() {
        for f in scan_text_file_with_index(
            req.raw_text,
            meta.rel_path,
            meta.effective_msrv,
            meta.effective_edition,
            meta.msrv_reliable,
            req.off_rules,
            sink.line_index,
        ) {
            if range_allowed(&f.byte_range) {
                *sink.off_counts.entry(f.rule_id).or_insert(0) += 1;
            }
        }
    }
    if req.active_rules.is_empty() {
        return;
    }

    let hits: Vec<TextFinding> = scan_text_file_with_index(
        req.raw_text,
        meta.rel_path,
        meta.effective_msrv,
        meta.effective_edition,
        meta.msrv_reliable,
        req.active_rules,
        sink.line_index,
    )
    .into_iter()
    .filter(|h| range_allowed(&h.byte_range))
    .collect();
    if hits.is_empty() {
        return;
    }

    let li = sink
        .line_index
        .get_or_insert_with(|| LineIndex::new(req.raw_text));
    let pkg_rel_unix = normalize_rel_path_unix(meta.pkg_rel_path);
    let mut assembler = FindingAssembler::new(
        req.raw_text,
        li,
        FindingTargetRef {
            package_id: meta.package_id,
            package_name: meta.package_name,
            manifest_path: meta.manifest_path,
            target_name: meta.target_name,
            target_kind: meta.target_kind,
            target_src_path: meta.target_src_path,
            target_edition: meta.effective_edition,
            disk_path: meta.disk_path,
            rel_path: meta.rel_path,
            pkg_rel_unix: &pkg_rel_unix,
            msrv_reliable: meta.msrv_reliable,
        },
    );
    for h in hits {
        sink.findings.push(assembler.build(FindingDraft {
            track: RuleTrack::Text,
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
            origin: FindingOrigin::Text,
            applicability: h.applicability,
            suggested_replacement: h.suggested_replacement,
            byte_range: h.byte_range,
            start: h.start,
            end: h.end,
            scope_chain: String::new(),
            structural_sketch: h.structural_sketch,
            clippy_lints: Vec::new(),
            allowed_clippy_lints: BTreeSet::new(),
            enclosing_anchor_lines: vec![h.start.line],
        }));
    }
}

fn extract_span_lines_with_index(
    raw_text: &str,
    line_index: &LineIndex,
    start_line: usize,
    end_line: usize,
) -> Vec<(usize, String)> {
    if start_line == 0 || end_line < start_line {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(end_line - start_line + 1);
    for line_no in start_line..=end_line {
        let Some(range) = line_index.line_content_range(raw_text, line_no) else {
            break;
        };
        out.push((line_no, raw_text[range].to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::FileContext;
    use std::fs;

    #[test]
    fn lazy_worker_pool_caps_to_requested_count_and_reuses_without_panicking() {
        let mut pool = LazyWorkerPool::new();
        assert_eq!(pool.worker_count(), 0);
        let p1 = pool.get_or_init(1).expect("init 1-worker pool") as *const rayon::ThreadPool;
        assert_eq!(pool.worker_count(), 1);
        let p2 = pool.get_or_init(1).expect("reuse 1-worker pool") as *const rayon::ThreadPool;
        assert_eq!(p1, p2, "same-or-smaller request must reuse existing pool");
    }

    #[test]
    fn execute_single_rust_file_separates_io_errors_from_non_utf8() {
        let td = tempfile::TempDir::new().expect("temp dir");
        let missing_path = td.path().join("missing.rs");
        let bad_utf8_path = td.path().join("bad.rs");
        fs::write(&bad_utf8_path, [0xFF, 0xFE, 0x00]).expect("write invalid utf8");

        let mk_planned = |path: PathBuf, rel: &str| PlannedRustFile {
            disk_path: path.clone(),
            rel_path: rel.to_string(),
            pkg_rel_path: rel.to_string(),
            pkg_dir: td.path().to_path_buf(),
            package_id: "demo".to_string(),
            package_name: "demo".to_string(),
            manifest_path: td.path().join("Cargo.toml"),
            primary_target_name: "demo".to_string(),
            primary_target_kind: TargetKind::Lib,
            primary_target_src_path: path,
            is_crate_root: true,
            known_generated: false,
            file_ctx: FileContext::default_for_tests(
                RustMinorVersion::new(1, 85),
                RustEdition::Edition2024,
            ),
            unconditional_root_lints: Vec::new(),
        };

        let empty_rules = PkgRulePartition::default();
        let cache = WorkspaceScopeCache::with_multi_parents(std::iter::empty(), Default::default());
        let rule_slots = RuleSlotTable::default();

        let missing_res = execute_single_rust_file(
            mk_planned(missing_path, "src/missing.rs"),
            &empty_rules,
            false,
            &cache,
            &rule_slots,
        );
        assert!(
            matches!(missing_res, RustTaskResult::ReadFailed { ref rel_path, .. } if rel_path == "src/missing.rs"),
            "missing/IO error must not be conflated with SkippedNonUtf8"
        );

        let utf8_res = execute_single_rust_file(
            mk_planned(bad_utf8_path, "src/bad.rs"),
            &empty_rules,
            false,
            &cache,
            &rule_slots,
        );
        assert!(matches!(utf8_res, RustTaskResult::SkippedNonUtf8));
    }

    #[test]
    fn has_generated_marker_respects_bom_and_ignores_quoted_mentions() {
        assert!(has_generated_marker_in_first_30_lines(
            "\u{FEFF}// @generated by tool\nfn main() {}\n"
        ));
        assert!(!has_generated_marker_in_first_30_lines(
            "// Docs mentioning `@generated` markers.\nfn main() {}\n"
        ));
        assert!(has_generated_marker_in_first_30_lines(
            "/* Automatically generated by rust-bindgen */\nfn f() {}\n"
        ));
    }

    #[test]
    fn lazy_worker_pool_init_floor_avoids_rebuild_and_clear_restores_tiny_fast_path() {
        let mut floor_pool = LazyWorkerPool::with_init_floor(usize::MAX);
        assert!(!floor_pool.is_initialized());
        let expected_full = target_worker_count(usize::MAX);
        let p1 = floor_pool
            .get_or_init(4)
            .expect("init full pool on early wave") as *const rayon::ThreadPool;
        assert!(floor_pool.is_initialized());
        assert_eq!(floor_pool.worker_count(), expected_full);

        floor_pool.clear_init_floor();
        let p2 = floor_pool
            .get_or_init(1_000)
            .expect("reuse full pool on workspace scan")
            as *const rayon::ThreadPool;
        assert_eq!(
            p1, p2,
            "full-workspace pool must be reused without teardown/rebuild"
        );
        assert_eq!(floor_pool.worker_count(), expected_full);

        let mut tiny_pool = LazyWorkerPool::with_init_floor(usize::MAX);
        tiny_pool.clear_init_floor();
        let _ = tiny_pool.get_or_init(1).expect("init 1-worker pool");
        assert_eq!(
            tiny_pool.worker_count(),
            1,
            "clearing floor before first init must preserve single-worker cap"
        );
    }

    #[test]
    fn resolve_worker_count_clamps_env_and_prevents_amplification() {
        assert_eq!(resolve_worker_count(8, 16, None), 8);
        assert_eq!(resolve_worker_count(8, 4, None), 4);
        assert_eq!(resolve_worker_count(8, 16, Some(0)), 8);
        assert_eq!(resolve_worker_count(8, 16, Some(1)), 1);
        assert_eq!(resolve_worker_count(8, 16, Some(3)), 3);
        assert_eq!(resolve_worker_count(8, 4, Some(6)), 4);
        assert_eq!(resolve_worker_count(8, 16, Some(10_000)), 8);
        assert_eq!(resolve_worker_count(0, 0, Some(100)), 1);
    }

    #[test]
    fn sort_task_indices_by_desc_size_orders_largest_first_with_index_tiebreak() {
        let mut order = vec![(0, 100), (1, 5_000), (2, 100), (3, 5_000), (4, 0)];
        sort_task_indices_by_desc_size(&mut order);
        assert_eq!(
            order,
            vec![(1, 5_000), (3, 5_000), (0, 100), (2, 100), (4, 0)]
        );
    }

    #[test]
    fn descending_size_lpt_scheduling_preserves_deterministic_findings_and_task_order() {
        use crate::scan_scope::{ScanScope, scan_workspace};
        use crate::workspace::{DiscoveryOptions, WorkspaceModel};
        use std::fmt::Write as _;

        let tmp = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = tmp.path().join("ws");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir src");
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"lpt-det\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");

        let mut lib_rs = String::from("pub mod a_gen;\npub mod b_bad;\n");
        for i in 0..24 {
            let _ = writeln!(lib_rs, "pub mod m{i:02};");
        }
        lib_rs.push_str("pub mod z_huge;\n");
        fs::write(ws_dir.join("src/lib.rs"), lib_rs).expect("write lib.rs");
        fs::write(
            ws_dir.join("src/a_gen.rs"),
            "// @generated\npub fn g(b: bool) -> Result<(), u8> { if b { Ok(()) } else { Err(1) } }\n",
        )
        .expect("write generated");
        fs::write(ws_dir.join("src/b_bad.rs"), [0xFF, 0xFE, 0x00]).expect("write invalid utf8");

        for i in 0..24 {
            let mut body = String::new();
            for j in 0..=(i % 5) {
                let _ = writeln!(
                    body,
                    "pub fn f_{i}_{j}(flag: bool) -> Result<(), u8> {{ if flag {{ Ok(()) }} else {{ Err({j}) }} }}"
                );
            }
            fs::write(ws_dir.join(format!("src/m{i:02}.rs")), body).expect("write module");
        }

        let mut huge = String::with_capacity(48 * 1024);
        for j in 0..400 {
            let _ = writeln!(
                huge,
                "pub fn huge_fn_{j}(flag: bool) -> Result<(), u32> {{ if flag {{ Ok(()) }} else {{ Err({j}) }} }}"
            );
        }
        fs::write(ws_dir.join("src/z_huge.rs"), huge).expect("write z_huge.rs");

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

        let extract_sig = |report: &crate::scan_scope::WorkspaceScanReport| {
            let findings: Vec<(String, usize, usize, String, String)> = report
                .findings
                .iter()
                .map(|f| {
                    (
                        f.rel_path.clone(),
                        f.byte_range.start,
                        f.byte_range.end,
                        f.rule_id.clone(),
                        f.fingerprint.as_str().to_string(),
                    )
                })
                .collect();
            (
                findings,
                report.stats.rust_files_scanned,
                report.stats.skipped_generated_files,
                report.stats.skipped_non_utf8_files,
                report.warnings.clone(),
            )
        };

        let baseline = scan_workspace(&ws, catalog, &config, &ScanScope::all()).expect("scan 0");
        let baseline_sig = extract_sig(&baseline);
        assert_eq!(baseline.stats.rust_files_scanned, 26);
        assert_eq!(baseline.stats.skipped_generated_files, 1);
        assert_eq!(baseline.stats.skipped_non_utf8_files, 1);
        assert!(
            baseline.findings.len() > 400,
            "expected >400 findings across modules + z_huge.rs, got {}",
            baseline.findings.len()
        );

        for run_idx in 1..5 {
            let next = scan_workspace(&ws, catalog, &config, &ScanScope::all()).expect("rescan");
            assert_eq!(
                extract_sig(&next),
                baseline_sig,
                "parallel LPT run {run_idx} diverged from baseline"
            );
        }
    }

    #[test]
    fn single_rust_file_fast_path_skips_rayon_pool_and_scans_on_worker_stack() {
        let td = tempfile::TempDir::new().expect("temp dir");
        let file_path = td.path().join("src/lib.rs");
        fs::create_dir_all(td.path().join("src")).expect("mkdir src");
        fs::write(
            &file_path,
            "pub fn f(flag: bool) -> Result<(), u8> { if flag { Ok(()) } else { Err(1) } }\n",
        )
        .expect("write lib.rs");

        let planned = PlannedRustFile {
            disk_path: file_path.clone(),
            rel_path: "src/lib.rs".to_string(),
            pkg_rel_path: "src/lib.rs".to_string(),
            pkg_dir: td.path().to_path_buf(),
            package_id: "demo".to_string(),
            package_name: "demo".to_string(),
            manifest_path: td.path().join("Cargo.toml"),
            primary_target_name: "demo".to_string(),
            primary_target_kind: TargetKind::Lib,
            primary_target_src_path: file_path,
            is_crate_root: true,
            known_generated: false,
            file_ctx: FileContext::default_for_tests(
                RustMinorVersion::new(1, 98),
                RustEdition::Edition2024,
            ),
            unconditional_root_lints: Vec::new(),
        };

        let catalog = CatalogBundle::builtin().expect("builtin catalog");
        let config = EffectiveConfig {
            workspace_layer: None,
            package_layers: BTreeMap::new(),
            cli_enable: BTreeSet::new(),
            cli_disable: BTreeSet::new(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: false,
        };
        let scope_cache = Arc::new(WorkspaceScopeCache::with_multi_parents(
            std::iter::empty(),
            Default::default(),
        ));
        let rule_slots = RuleSlotTable::from_catalog(catalog);
        let mut pool = LazyWorkerPool::new();

        let results = run_parallel_rust_scans(
            vec![planned],
            catalog,
            &config,
            &scope_cache,
            &rule_slots,
            &mut pool,
            1,
        )
        .expect("single-file scan");

        assert!(
            !pool.is_initialized(),
            "single-file scan with pool_work_hint < 4 must not allocate a Rayon thread pool"
        );
        assert_eq!(results.len(), 1);
        match &results[0] {
            RustTaskResult::Scanned(done) => {
                assert_eq!(done.findings.len(), 1);
                assert_eq!(done.findings[0].rule_id, "bool-ok-or");
            }
            _ => panic!("expected Scanned outcome"),
        }
    }
}
