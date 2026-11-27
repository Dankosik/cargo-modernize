//! Parallel Rust AST execution (16 MiB worker pool with silent `catch_unwind`),
//! `@generated` detection, and `Cargo.toml` / text rule runners.

use super::discovery::{PlannedManifestFile, PlannedRustFile, PlannedTextFile};
use super::{
    MAX_FILE_BYTES, RuleTrack, WORKER_STACK_BYTES, WorkspaceFinding, WorkspaceScanStats,
    run_with_silent_catch_unwind,
};
use crate::config::EffectiveConfig;
use crate::context::{SemverPosition, TargetKind};
use crate::engine::{FileScanStats, FindingOrigin, ScanFileOptions, scan_file_dual};
use crate::filters::{
    FileInlineKeeps, extract_file_inline_keeps, extract_file_inline_keeps_excluding,
};
use crate::fingerprint::{FingerprintV1, normalize_pkg_rel_path_unix};
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{
    ManifestFinding, ManifestRuleSpec, TargetManifestInput, scan_manifest_toml,
};
use crate::rule::{CompiledRule, SemverImpact};
use crate::scope::ModuleScopeSummary;
use crate::scope_cache::{ParentAttachment, WorkspaceScopeCache};
use crate::syntax_adapter::{LineIndex, RustEdition, Utf8BomText};
use crate::text_rules::{CompiledTextRule, TextFinding, scan_text_file};
use crate::workspace::WorkspaceModel;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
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
    pub(super) scanned_rules: Vec<String>,
    pub(super) inline_keeps: FileInlineKeeps,
}

pub(super) enum RustTaskResult {
    SkippedLarge { rel_path: String },
    SkippedNonUtf8,
    SkippedGenerated,
    Panicked { rel_path: String, reason: String },
    Scanned(Box<ScannedRustDone>),
}

pub(super) struct LazyWorkerPool {
    pool: Option<rayon::ThreadPool>,
}

impl LazyWorkerPool {
    pub(super) const fn new() -> Self {
        Self { pool: None }
    }

    pub(super) fn get_or_init(
        &mut self,
        max_workers: usize,
    ) -> Result<&rayon::ThreadPool, crate::error::ModernizeError> {
        if self.pool.is_none() {
            self.pool = Some(build_worker_pool(max_workers)?);
        }
        Ok(self.pool.as_ref().expect("worker pool initialized"))
    }

    pub(super) fn as_ref(&self) -> Option<&rayon::ThreadPool> {
        self.pool.as_ref()
    }
}

pub(super) fn build_worker_pool(
    max_workers: usize,
) -> Result<rayon::ThreadPool, crate::error::ModernizeError> {
    let worker_count = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(max_workers.max(1))
        .max(1);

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

pub(super) fn run_parallel_rust_scans(
    files: Vec<PlannedRustFile>,
    all_ast_rules: &[CompiledRule],
    all_text_rules: &[CompiledTextRule],
    config: &EffectiveConfig,
    scope_cache: &Arc<WorkspaceScopeCache>,
    shared_pool: Option<&rayon::ThreadPool>,
) -> Result<Vec<RustTaskResult>, crate::error::ModernizeError> {
    if files.is_empty() {
        return Ok(Vec::new());
    }

    // Pre-partition AST rules ONCE per distinct package directory instead of per file.
    let mut rules_by_pkg: FxHashMap<PathBuf, (Vec<&CompiledRule>, Vec<&CompiledRule>)> =
        FxHashMap::default();
    for planned in &files {
        rules_by_pkg
            .entry(planned.pkg_dir.clone())
            .or_insert_with(|| {
                let mut active = Vec::with_capacity(all_ast_rules.len());
                let mut off = Vec::new();
                for r in all_ast_rules {
                    let (enabled, only_off_by_default) = config.is_rule_enabled(
                        &r.meta.id,
                        &r.meta.aliases,
                        r.meta.status,
                        r.meta.default,
                        Some(&planned.pkg_dir),
                    );
                    if enabled {
                        active.push(r);
                    } else if only_off_by_default {
                        off.push(r);
                    }
                }
                (active, off)
            });
    }

    // Pre-filter text rules that can match `.rs` paths ONCE per workspace scan.
    let rs_text_rules: Vec<&CompiledTextRule> = all_text_rules
        .iter()
        .filter(|r| r.can_match_rs_path())
        .collect();

    let has_config_keeps = config.has_keep_rules();
    let owned_pool;
    let pool = match shared_pool {
        Some(p) => p,
        None => {
            owned_pool = build_worker_pool(files.len())?;
            &owned_pool
        }
    };

    Ok(pool.install(|| {
        files
            .into_par_iter()
            .map(|planned| {
                let (active_rules, off_rules) = rules_by_pkg
                    .get(&planned.pkg_dir)
                    .map_or((&[][..], &[][..]), |(a, o)| (a.as_slice(), o.as_slice()));
                execute_single_rust_file(
                    planned,
                    active_rules,
                    off_rules,
                    &rs_text_rules,
                    config,
                    has_config_keeps,
                    scope_cache.as_ref(),
                )
            })
            .collect()
    }))
}

#[allow(clippy::too_many_arguments)]
fn execute_single_rust_file(
    planned: PlannedRustFile,
    active_rules: &[&CompiledRule],
    off_rules: &[&CompiledRule],
    rs_text_rules: &[&CompiledTextRule],
    config: &EffectiveConfig,
    has_config_keeps: bool,
    scope_cache: &WorkspaceScopeCache,
) -> RustTaskResult {
    if planned.known_generated {
        return RustTaskResult::SkippedGenerated;
    }

    let raw_owned = match read_bounded_utf8(&planned.disk_path, MAX_FILE_BYTES) {
        BoundedRead::Ok(s) => s,
        BoundedRead::TooLarge => {
            return RustTaskResult::SkippedLarge {
                rel_path: planned.rel_path,
            };
        }
        BoundedRead::IoErr | BoundedRead::NonUtf8 => return RustTaskResult::SkippedNonUtf8,
    };
    let raw_text: &str = raw_owned.as_str();

    // Check `@generated` / `DO NOT EDIT` / `rust-bindgen` in the first 30 lines after stripping UTF-8 BOM.
    if has_generated_marker_in_first_30_lines(raw_text) {
        return RustTaskResult::SkippedGenerated;
    }

    // Only extract string-literal disk byte ranges when inline `cargo-modernize:` directives exist
    // or an MSRV/edition-eligible `.rs` text rule regex actually matches somewhere in `raw_text`
    // (skips GlobSet + regex + Vec allocation on 99.9% of `.rs` files).
    let has_inline_keep_marker = raw_text.contains("cargo-modernize:");
    let any_text_rule_hit = rs_text_rules.iter().any(|r| {
        planned.file_ctx.msrv >= r.spec.since
            && r.spec
                .edition
                .is_none_or(|min_ed| planned.file_ctx.edition >= min_ed)
            && r.matches_rel_path(&planned.rel_path)
            && r.is_match(raw_text)
    });
    let collect_string_ranges = has_inline_keep_marker || any_text_rule_hit;

    let scan_outcome = run_with_silent_catch_unwind(|| {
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
        let off_counts: BTreeMap<String, usize> = dual.off_by_default_hits.into_iter().collect();
        (
            dual.active_findings,
            dual.stats,
            off_counts,
            dual.string_literal_disk_ranges,
            dual.line_index,
        )
    });

    let (
        active_findings,
        file_stats,
        mut off_by_default_counts,
        string_literal_disk_ranges,
        mut line_index_opt,
    ) = match scan_outcome {
        Ok(res) => res,
        Err(reason) => {
            return RustTaskResult::Panicked {
                rel_path: planned.rel_path,
                reason,
            };
        }
    };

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
    let mut scanned_rules: Vec<String> = if need_scanned_rules {
        active_rules
            .iter()
            .filter(|r| {
                planned.file_ctx.msrv >= r.meta.since
                    && r.meta
                        .edition
                        .is_none_or(|min_ed| planned.file_ctx.edition >= min_ed)
                    && (r.meta.targets.is_empty()
                        || r.meta.targets.contains(&planned.file_ctx.target_kind))
                    && r.meta
                        .requires_dependency
                        .as_deref()
                        .is_none_or(|dep| planned.file_ctx.has_dependency(dep))
            })
            .map(|r| r.meta.id.clone())
            .collect()
    } else {
        Vec::new()
    };

    if need_scanned_rules {
        for f in &active_findings {
            if !scanned_rules.contains(&f.rule_id) {
                scanned_rules.push(f.rule_id.clone());
            }
        }
    }

    let pkg_rel_unix = if active_findings.is_empty() && !any_text_rule_hit {
        String::new()
    } else {
        normalize_pkg_rel_path_unix(&planned.pkg_rel_path)
    };
    let mut ordinal_counters: FxHashMap<(String, String, String), u32> = FxHashMap::default();
    let mut findings = Vec::with_capacity(active_findings.len());

    if !active_findings.is_empty() {
        let line_index = line_index_opt.get_or_insert_with(|| LineIndex::new(raw_text));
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
            let context_lines =
                extract_span_lines_with_index(raw_text, line_index, f.start.line, f.end.line);

            let mut check_condition = f.check_condition;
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
                rule_id: f.rule_id,
                rule_aliases: f.rule_aliases,
                since: f.since,
                confidence: f.confidence,
                status: f.status,
                default: f.default,
                message: f.message,
                keep_when: f.keep_when,
                check_condition,
                verified_by: f.verified_by,
                behavior: f.behavior,
                semver: f.semver,
                semver_position: f.semver_position,
                cfg_guarded: f.cfg_guarded,
                origin: f.origin,
                applicability: f.applicability,
                suggested_replacement: f.suggested_replacement,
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
                byte_range: f.byte_range,
                start: f.start,
                end: f.end,
                matched_text,
                context_lines,
                scope_chain: f.scope_chain,
                structural_sketch: f.structural_sketch,
                clippy_lints: f.clippy_lints,
                allowed_clippy_lints: f.allowed_clippy_lints,
                enclosing_anchor_lines: f.enclosing_anchor_lines,
                msrv_reliable: planned.file_ctx.is_msrv_reliable,
            });
        }
    }

    // Run `text-rules.toml` across attached `.rs` files inside the worker only when a regex matched
    // or `need_scanned_rules` requires recording scanned text rule IDs.
    if !rs_text_rules.is_empty() && (any_text_rule_hit || need_scanned_rules) {
        let meta = TextTargetMeta {
            disk_path: &planned.disk_path,
            rel_path: &planned.rel_path,
            pkg_rel_path: &planned.pkg_rel_path,
            pkg_dir: Some(planned.pkg_dir.as_path()),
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
        let line_index_for_text = if any_text_rule_hit {
            Some(line_index_opt.get_or_insert_with(|| LineIndex::new(raw_text)))
        } else {
            None
        };
        evaluate_text_rules_into_worker(
            &meta,
            raw_text,
            line_index_for_text.as_deref(),
            &string_literal_disk_ranges,
            rs_text_rules,
            config,
            need_scanned_rules,
            &mut findings,
            &mut off_by_default_counts,
            &mut scanned_rules,
        );
    }

    RustTaskResult::Scanned(Box::new(ScannedRustDone {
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
    }))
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

/// Checks the first 30 lines (after stripping UTF-8 BOM) for `@generated`, `DO NOT EDIT`, or `rust-bindgen`.
pub(crate) fn has_generated_marker_in_first_30_lines(raw_text: &str) -> bool {
    let bom = Utf8BomText::new(raw_text);
    for line in bom.body.lines().take(30) {
        if line.contains("@generated") || line.contains("DO NOT EDIT") {
            return true;
        }
        if contains_ascii_ignore_case(line, b"generated by rust-bindgen") {
            return true;
        }
    }
    false
}

// ============================================================================
// Manifest (`Cargo.toml`) & Text Rule Execution
// ============================================================================

pub(super) struct ScanAccumulator {
    pub(super) stats: WorkspaceScanStats,
    pub(super) scanned_file_rules: BTreeSet<(String, String)>,
    pub(super) inline_keeps_by_file: BTreeMap<String, FileInlineKeeps>,
    pub(super) findings: Vec<WorkspaceFinding>,
}

pub(super) struct TextTargetMeta<'a> {
    pub(super) disk_path: &'a Path,
    pub(super) rel_path: &'a str,
    pub(super) pkg_rel_path: &'a str,
    pub(super) pkg_dir: Option<&'a Path>,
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

pub(super) fn build_scope_cache(
    all_known_mod_files: &HashMap<String, (PathBuf, RustEdition)>,
    precomputed_scopes: &HashMap<PathBuf, Arc<ModuleScopeSummary>>,
    parent_attachments: HashMap<String, Vec<ParentAttachment>>,
) -> Arc<WorkspaceScopeCache> {
    Arc::new(WorkspaceScopeCache::with_multi_parents(
        all_known_mod_files.iter().map(|(disp, (path, ed))| {
            (
                disp.clone(),
                path.clone(),
                *ed,
                precomputed_scopes.get(path).cloned(),
            )
        }),
        parent_attachments,
    ))
}

pub(super) fn run_manifest_file_scan(
    task: &PlannedManifestFile,
    ws: &WorkspaceModel,
    all_manifest_rules: &[ManifestRuleSpec],
    config: &EffectiveConfig,
    crate_root_lints: &HashMap<PathBuf, Vec<String>>,
    acc: &mut ScanAccumulator,
) {
    let raw_owned = match read_bounded_utf8(&task.disk_path, MAX_FILE_BYTES) {
        BoundedRead::Ok(s) => s,
        BoundedRead::TooLarge => {
            acc.stats.skipped_large_files.push(task.rel_path.clone());
            return;
        }
        BoundedRead::NonUtf8 => {
            acc.stats.skipped_non_utf8_files += 1;
            return;
        }
        BoundedRead::IoErr => return,
    };
    let raw_text = raw_owned.as_str();

    acc.stats.manifest_files_scanned += 1;
    let inline_keeps = extract_file_inline_keeps(raw_text, &task.rel_path, RuleTrack::Manifest);
    if !inline_keeps.is_empty() {
        acc.inline_keeps_by_file
            .insert(task.rel_path.clone(), inline_keeps);
    }

    let mut active: Vec<&ManifestRuleSpec> = Vec::new();
    let mut off_rules: Vec<&ManifestRuleSpec> = Vec::new();
    for r in all_manifest_rules {
        let (en, only_off) =
            config.is_rule_enabled(&r.id, &r.aliases, r.status, r.default, Some(&task.pkg_dir));
        if en {
            if task.effective_msrv >= r.since
                && r.edition
                    .is_none_or(|min_ed| task.effective_edition.is_none_or(|ed| ed >= min_ed))
            {
                acc.scanned_file_rules
                    .insert((task.rel_path.clone(), r.id.clone()));
            }
            active.push(r);
        } else if only_off {
            off_rules.push(r);
        }
    }

    let root_lints = crate_root_lints
        .get(&task.disk_path)
        .map_or(&[][..], Vec::as_slice);
    let target_in = TargetManifestInput {
        is_workspace_root: task.is_workspace_root,
        is_workspace_member: task.is_workspace_member,
        effective_msrv: task.effective_msrv,
        msrv_reliable: task.msrv_reliable,
        effective_edition: task.effective_edition,
        unconditional_crate_root_lints: root_lints,
    };

    if !off_rules.is_empty() {
        for f in scan_manifest_toml(raw_text, &target_in, &ws.manifest_ctx, &off_rules) {
            *acc.stats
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

        acc.findings.push(WorkspaceFinding {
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
        });
    }
}

pub(crate) enum BoundedRead {
    Ok(String),
    TooLarge,
    NonUtf8,
    IoErr,
}

pub(crate) fn read_bounded_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, BoundedRead> {
    use std::io::Read as _;
    let Ok(file) = fs::File::open(path) else {
        return Err(BoundedRead::IoErr);
    };
    let hint = match file.metadata() {
        Ok(meta) => {
            if meta.len() > max_bytes as u64 {
                return Err(BoundedRead::TooLarge);
            }
            meta.len() as usize
        }
        Err(_) => 0,
    };
    let mut bytes = Vec::with_capacity(hint.min(max_bytes).saturating_add(1));
    if file
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Err(BoundedRead::IoErr);
    }
    if bytes.len() > max_bytes {
        return Err(BoundedRead::TooLarge);
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_utf8(path: &Path, max_bytes: usize) -> BoundedRead {
    match read_bounded_bytes(path, max_bytes) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(s) => BoundedRead::Ok(s),
            Err(_) => BoundedRead::NonUtf8,
        },
        Err(err) => err,
    }
}

pub(super) fn run_text_file_scan(
    task: &PlannedTextFile,
    all_text_rules: &[CompiledTextRule],
    config: &EffectiveConfig,
    acc: &mut ScanAccumulator,
) {
    if !all_text_rules
        .iter()
        .any(|r| r.matches_rel_path(&task.rel_path))
    {
        return;
    }

    let raw_owned = match read_bounded_utf8(&task.disk_path, MAX_FILE_BYTES) {
        BoundedRead::Ok(s) => s,
        BoundedRead::TooLarge => {
            acc.stats.skipped_large_files.push(task.rel_path.clone());
            return;
        }
        BoundedRead::NonUtf8 => {
            acc.stats.skipped_non_utf8_files += 1;
            return;
        }
        BoundedRead::IoErr => return,
    };
    let raw_text = raw_owned.as_str();
    if has_generated_marker_in_first_30_lines(raw_text) {
        acc.stats.skipped_generated_files += 1;
        return;
    }

    acc.stats.text_files_scanned += 1;
    let inline_keeps = extract_file_inline_keeps(raw_text, &task.rel_path, RuleTrack::Text);
    if !inline_keeps.is_empty() {
        acc.inline_keeps_by_file
            .insert(task.rel_path.clone(), inline_keeps);
    }

    let meta = TextTargetMeta {
        disk_path: &task.disk_path,
        rel_path: &task.rel_path,
        pkg_rel_path: &task.pkg_rel_path,
        pkg_dir: task.pkg_dir.as_deref(),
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
    evaluate_text_rules_on_source(&meta, raw_text, None, all_text_rules, config, acc);
}

pub(super) fn evaluate_text_rules_on_source(
    meta: &TextTargetMeta<'_>,
    raw_text: &str,
    restrict_to_ranges: Option<&[Range<usize>]>,
    all_text_rules: &[CompiledTextRule],
    config: &EffectiveConfig,
    acc: &mut ScanAccumulator,
) {
    let mut active: Vec<&CompiledTextRule> = Vec::new();
    let mut off_rules: Vec<&CompiledTextRule> = Vec::new();
    for r in all_text_rules
        .iter()
        .filter(|r| r.matches_rel_path(meta.rel_path))
    {
        let (en, only_off) = config.is_rule_enabled(
            &r.spec.id,
            &r.spec.aliases,
            r.spec.status,
            r.spec.default,
            meta.pkg_dir,
        );
        if en {
            if meta.effective_msrv >= r.spec.since
                && r.spec
                    .edition
                    .is_none_or(|min_ed| meta.effective_edition.is_none_or(|ed| ed >= min_ed))
            {
                acc.scanned_file_rules
                    .insert((meta.rel_path.to_string(), r.spec.id.clone()));
            }
            active.push(r);
        } else if only_off {
            off_rules.push(r);
        }
    }

    if restrict_to_ranges.is_some_and(|r| r.is_empty()) {
        return;
    }
    let range_allowed = |byte_range: &Range<usize>| -> bool {
        let Some(allowed) = restrict_to_ranges else {
            return true;
        };
        let idx = allowed.partition_point(|lit| lit.start <= byte_range.start);
        idx > 0 && byte_range.end <= allowed[idx - 1].end
    };

    if !off_rules.is_empty() {
        for f in scan_text_file(
            raw_text,
            meta.rel_path,
            meta.effective_msrv,
            meta.effective_edition,
            meta.msrv_reliable,
            &off_rules,
        ) {
            if range_allowed(&f.byte_range) {
                *acc.stats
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
        meta.rel_path,
        meta.effective_msrv,
        meta.effective_edition,
        meta.msrv_reliable,
        &active,
    )
    .into_iter()
    .filter(|h| range_allowed(&h.byte_range))
    .collect();

    let pkg_rel_unix = normalize_pkg_rel_path_unix(meta.pkg_rel_path);
    let mut ordinals: HashMap<(String, String), u32> = HashMap::new();

    for h in hits {
        let ord_key = (h.rule_id.clone(), h.structural_sketch.clone());
        let ord = *ordinals.entry(ord_key).and_modify(|c| *c += 1).or_insert(0);
        let fp = FingerprintV1::compute(
            &h.rule_id,
            meta.package_name,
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

        acc.findings.push(WorkspaceFinding {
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
            package_id: meta.package_id.map(str::to_string),
            package_name: meta.package_name.to_string(),
            manifest_path: meta.manifest_path.to_path_buf(),
            target_name: meta.target_name.map(str::to_string),
            target_kind: meta.target_kind,
            target_src_path: meta.target_src_path.map(Path::to_path_buf),
            target_edition: meta.effective_edition,
            disk_path: meta.disk_path.to_path_buf(),
            rel_path: meta.rel_path.to_string(),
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
            msrv_reliable: meta.msrv_reliable,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_text_rules_into_worker(
    meta: &TextTargetMeta<'_>,
    raw_text: &str,
    line_index: Option<&LineIndex>,
    string_literal_disk_ranges: &[Range<usize>],
    rs_text_rules: &[&CompiledTextRule],
    config: &EffectiveConfig,
    need_scanned_rules: bool,
    findings_out: &mut Vec<WorkspaceFinding>,
    off_counts_out: &mut BTreeMap<String, usize>,
    scanned_rules_out: &mut Vec<String>,
) {
    let mut active: Vec<&CompiledTextRule> = Vec::new();
    let mut off_rules: Vec<&CompiledTextRule> = Vec::new();
    for &r in rs_text_rules
        .iter()
        .filter(|r| r.matches_rel_path(meta.rel_path))
    {
        let (en, only_off) = config.is_rule_enabled(
            &r.spec.id,
            &r.spec.aliases,
            r.spec.status,
            r.spec.default,
            meta.pkg_dir,
        );
        if en {
            if need_scanned_rules
                && meta.effective_msrv >= r.spec.since
                && r.spec
                    .edition
                    .is_none_or(|min_ed| meta.effective_edition.is_none_or(|ed| ed >= min_ed))
                && !scanned_rules_out.contains(&r.spec.id)
            {
                scanned_rules_out.push(r.spec.id.clone());
            }
            active.push(r);
        } else if only_off {
            off_rules.push(r);
        }
    }

    if string_literal_disk_ranges.is_empty() {
        return;
    }
    let range_allowed = |byte_range: &Range<usize>| -> bool {
        let idx = string_literal_disk_ranges.partition_point(|lit| lit.start <= byte_range.start);
        idx > 0 && byte_range.end <= string_literal_disk_ranges[idx - 1].end
    };

    if !off_rules.is_empty() {
        for f in scan_text_file(
            raw_text,
            meta.rel_path,
            meta.effective_msrv,
            meta.effective_edition,
            meta.msrv_reliable,
            &off_rules,
        ) {
            if range_allowed(&f.byte_range) {
                *off_counts_out.entry(f.rule_id).or_insert(0) += 1;
            }
        }
    }
    if active.is_empty() {
        return;
    }

    let hits: Vec<TextFinding> = scan_text_file(
        raw_text,
        meta.rel_path,
        meta.effective_msrv,
        meta.effective_edition,
        meta.msrv_reliable,
        &active,
    )
    .into_iter()
    .filter(|h| range_allowed(&h.byte_range))
    .collect();
    if hits.is_empty() {
        return;
    }

    let pkg_rel_unix = normalize_pkg_rel_path_unix(meta.pkg_rel_path);
    let mut ordinals: FxHashMap<(String, String), u32> = FxHashMap::default();
    for h in hits {
        let ord_key = (h.rule_id.clone(), h.structural_sketch.clone());
        let ord = *ordinals.entry(ord_key).and_modify(|c| *c += 1).or_insert(0);
        let fp = FingerprintV1::compute(
            &h.rule_id,
            meta.package_name,
            &pkg_rel_unix,
            "",
            &h.structural_sketch,
            ord,
        );
        let matched_text = raw_text
            .get(h.byte_range.clone())
            .unwrap_or_default()
            .to_string();
        let context_lines = match line_index {
            Some(li) => extract_span_lines_with_index(raw_text, li, h.start.line, h.end.line),
            None => extract_span_lines(raw_text, h.start.line, h.end.line),
        };

        findings_out.push(WorkspaceFinding {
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
            package_id: meta.package_id.map(str::to_string),
            package_name: meta.package_name.to_string(),
            manifest_path: meta.manifest_path.to_path_buf(),
            target_name: meta.target_name.map(str::to_string),
            target_kind: meta.target_kind,
            target_src_path: meta.target_src_path.map(Path::to_path_buf),
            target_edition: meta.effective_edition,
            disk_path: meta.disk_path.to_path_buf(),
            rel_path: meta.rel_path.to_string(),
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
            msrv_reliable: meta.msrv_reliable,
        });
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
