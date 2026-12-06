//! Thread-safe single-file modernization scan engine (`scan_file` / `scan_file_dual`),
//! token-prefiltered `SyntaxKind` dispatch table, `Applicability` classification, 2-step
//! replacement validation, and conflict resolution.

mod coord;
mod eval;

pub(crate) use coord::CoordMapper;
pub(crate) use eval::{subtree_has_escaping_control_flow, trace_rule_rejects_on_line};

use eval::{TreeScanEnv, scan_syntax_tree};

use crate::conflicts::resolve_file_conflicts;
use crate::context::{FileContext, SemverPosition, TargetKind, check_in_const};
use crate::docs::{DocScanStats, for_each_doc_block_lazy};
use crate::fragments::{
    ExtractedFragment, FragmentExtractOpts, FragmentScratch, FragmentSourceKind, FragmentStats,
    MAX_FRAGMENT_DEPTH, for_each_fragment_in_tree_with_opts,
};
use crate::inventory::{CrateTier, RustMinorVersion};
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, CompiledRule, Confidence, RuleDefault, RuleStatus,
    SemverImpact, VerifiedBy,
};
use crate::rules::{
    CompiledDetectorFilter, KindGreenGate, LazyFileScope, compiled_detector_filter,
    filter_ident_table,
};
use crate::scope::{ModuleScopeSummary, ParentScopeLoader};
use crate::syntax_adapter::{
    FragmentFilter, GreenDecision, GreenNodeView, GreenTokenSummaryData, LineCol, LineIndex,
    MAX_AST_DEPTH, RustEdition, SkeletonFlags, SyntaxKind, SyntaxNode, TextRange, Utf8BomText,
    green_masks, parse_source_file_lazy, scan_green_tree_summary, walk_green_matching,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::ops::Range;
use std::sync::Arc;

/// Provenance of a finding within the scanned source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingOrigin {
    Ast,
    MacroArg {
        macro_name: String,
        allowlisted_pure_macro: bool,
    },
    AttrArg {
        attr_name: String,
    },
    DocExample {
        fence_edition: Option<RustEdition>,
        crosses_hidden_line: bool,
    },
    Manifest,
    Text,
}

/// De-conflicted modernization finding with exact disk byte spans, SemVer/`cfg`/`const` metadata,
/// confidence, applicability, rendered suggestion, and `check` condition.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub rule_aliases: Vec<String>,
    pub supersedes: Vec<String>,
    pub message: String,
    /// Exact 0-based disk byte range in `raw_text` (`start < end`, valid UTF-8 boundaries).
    pub byte_range: Range<usize>,
    pub start: LineCol,
    pub end: LineCol,
    pub since: RustMinorVersion,
    pub crate_tier: CrateTier,
    pub confidence: Confidence,
    pub status: RuleStatus,
    pub default: RuleDefault,
    pub semver: SemverImpact,
    pub semver_position: SemverPosition,
    pub in_opaque_pub_body: bool,
    pub cfg_guarded: bool,
    pub under_cfg_test: bool,
    /// `Some(true)` in const, `Some(false)` outside const, `None` (`Unknown`) inside macro fragments.
    pub in_const: Option<bool>,
    pub origin: FindingOrigin,
    pub via_ufcs: bool,
    pub via_return_pair: bool,
    pub skeleton_flags: SkeletonFlags,
    /// `None` when rule/site is diagnostic-only (no replacement); `Some(...)` otherwise.
    pub applicability: Option<Applicability>,
    pub verified_by: Option<VerifiedBy>,
    pub check_condition: Option<String>,
    pub keep_when: Option<String>,
    pub behavior: BehaviorSpec,
    pub clippy_lints: Vec<ClippyLintSpec>,
    /// Validated replacement text (or `None` when diagnostic-only or failed 2-step post-validation).
    pub suggested_replacement: Option<String>,
    /// Disk byte ranges of preserved expression holes inside `byte_range`.
    pub preserved_hole_ranges: Vec<Range<usize>>,
    pub specificity: usize,
    /// Enclosing named AST item chain (`mod:..::impl:..::fn:..`) for `v1` fingerprinting & `@scope` suppression.
    pub scope_chain: String,
    /// Structural sketch for `v1` 64-bit fingerprinting.
    pub structural_sketch: String,
    /// Normalized Clippy lints (`"clippy::<snake_case>"`) effectively allowed/expected at this node.
    pub allowed_clippy_lints: std::collections::BTreeSet<String>,
    /// 1-based disk start lines of enclosing statement / `MACRO_CALL` / `ATTR` / signature item.
    pub enclosing_anchor_lines: Vec<usize>,
    /// True when the finding sits under `#[expect(clippy::...)]`, requiring `cargo clippy` verification.
    pub needs_clippy: bool,
    /// Leading imported identifiers removed by this replacement (used for file-level collective
    /// `unused_imports` downgrading across multiple findings and macro fragments).
    pub(crate) removed_import_uses: Vec<crate::rules::RemovedImportUse>,
}

/// Observability counters emitted per scanned file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileScanStats {
    pub parse_errors: usize,
    pub skipped_deep_subtrees: usize,
    pub skipped_macro_defs: usize,
    pub budget_skipped_macros: usize,
    pub macro_calls_seen: usize,
    pub macro_fragments_parsed: usize,
    pub macros_with_unparsed_tokens: usize,
    pub attr_fragments_parsed: usize,
    pub doc_blocks_seen: usize,
    pub doc_blocks_parsed: usize,
    pub doc_blocks_skipped_compile_fail: usize,
    pub hidden_by_env_tier: usize,
}

/// Execution options for `scan_file_with_options` / `scan_file_dual`.
#[derive(Debug, Clone, Copy)]
pub struct ScanFileOptions {
    /// When `true` (default in `scan_file` / `stress-ui`), always runs fragment & doc extraction
    /// to populate full `FileScanStats` even when no rules match the file's tokens.
    /// When `false` (`scan_scope/` workspace scans), extracts fragments/doctests lazily.
    pub eager_stats: bool,
}

impl Default for ScanFileOptions {
    fn default() -> Self {
        Self { eager_stats: true }
    }
}

/// Complete output of `scan_file`.
#[derive(Debug, Clone)]
pub struct ScanFileOutput {
    pub findings: Vec<Finding>,
    pub stats: FileScanStats,
    pub line_index: LineIndex,
}

/// Single-pass output when evaluating both active rules and `default = "off"` probe rules.
#[derive(Debug, Clone)]
pub(crate) struct DualScanFileOutput {
    pub active_findings: Vec<Finding>,
    pub off_by_default_hits: FxHashMap<String, usize>,
    pub stats: FileScanStats,
    /// Lazily built only when at least one AST finding is emitted.
    pub line_index: Option<LineIndex>,
    /// Built root `ModuleScopeSummary` when AST scanning ran (used to seed `WorkspaceScopeCache`).
    pub file_scope: Option<Arc<ModuleScopeSummary>>,
    /// Disk byte ranges of string literal tokens (`STRING`, `BYTE_STRING`, `C_STRING`) in the main AST
    /// (populated only when `collect_string_ranges` was requested).
    pub string_literal_disk_ranges: Vec<Range<usize>>,
}

/// Convenience entry point using `()` (`ParentScopeLoader`).
pub fn scan_file_default(
    raw_text: &str,
    file_ctx: &FileContext,
    rules: &[CompiledRule],
) -> ScanFileOutput {
    scan_file(raw_text, file_ctx, rules, &())
}

/// Primary thread-safe single-file scanning entry point.
pub(crate) fn scan_file(
    raw_text: &str,
    file_ctx: &FileContext,
    rules: &[CompiledRule],
    parent_loader: &dyn ParentScopeLoader,
) -> ScanFileOutput {
    scan_file_with_options(
        raw_text,
        file_ctx,
        rules,
        parent_loader,
        ScanFileOptions::default(),
    )
}

/// Single-file scanning entry point with explicit `ScanFileOptions`.
pub fn scan_file_with_options(
    raw_text: &str,
    file_ctx: &FileContext,
    rules: &[CompiledRule],
    parent_loader: &dyn ParentScopeLoader,
    opts: ScanFileOptions,
) -> ScanFileOutput {
    let refs: Vec<&CompiledRule> = rules.iter().collect();
    let dual = scan_file_dual(raw_text, file_ctx, &refs, &[], parent_loader, opts, false);
    ScanFileOutput {
        findings: dual.active_findings,
        stats: dual.stats,
        line_index: dual.line_index.unwrap_or_else(|| LineIndex::new(raw_text)),
    }
}

/// Single-pass dual-slice entry point evaluating `active_rules` and `off_by_default_rules`
/// over one AST parse, one zero-red-node green `FileTokenSummary`, and one AST/fragment/doctest traversal.
pub(crate) fn scan_file_dual(
    raw_text: &str,
    file_ctx: &FileContext,
    active_rules: &[&CompiledRule],
    off_by_default_rules: &[&CompiledRule],
    parent_loader: &dyn ParentScopeLoader,
    opts: ScanFileOptions,
    collect_string_ranges: bool,
) -> DualScanFileOutput {
    let bom = Utf8BomText::new(raw_text);
    let line_index: OnceCell<LineIndex> = OnceCell::new();
    let (lazy_parsed, green_summary) = parse_source_file_lazy(
        bom.body,
        file_ctx.edition,
        collect_string_ranges,
        filter_ident_table(),
    );

    let mut stats = FileScanStats {
        parse_errors: lazy_parsed.error_count,
        ..FileScanStats::default()
    };

    let main_token_summary = FileTokenSummary::from_green_data(green_summary);
    let body_has_msrv_attr_keyword = main_token_summary.has_token_kind(SyntaxKind::POUND)
        && main_token_summary.has_msrv_attr_ident;
    let has_msrv_attr_in_tree = body_has_msrv_attr_keyword
        || file_ctx.inherited.rustversion_floor.is_some()
        || file_ctx.inherited.rustversion_ceiling.is_some()
        || file_ctx.inherited.clippy_msrv.is_some();

    let mut lazy_opt = Some(lazy_parsed);
    let mut parsed_opt = None;
    let max_tree_msrv = if body_has_msrv_attr_keyword {
        let p = lazy_opt
            .take()
            .expect("lazy_parsed available")
            .materialize_green();
        stats.parse_errors = p.error_count;
        let msrv = file_ctx.max_possible_msrv_in_tree(&p.root);
        parsed_opt = Some(p);
        msrv
    } else {
        file_ctx
            .msrv
            .max(
                file_ctx
                    .inherited
                    .rustversion_floor
                    .unwrap_or(file_ctx.msrv),
            )
            .max(file_ctx.inherited.clippy_msrv.unwrap_or(file_ctx.msrv))
    };

    let is_rule_target_eligible = |r: &CompiledRule| -> bool {
        max_tree_msrv >= r.meta.since
            && (r.meta.targets.is_empty() || r.meta.targets.contains(&file_ctx.target_kind))
            && r.meta
                .requires_dependency
                .as_deref()
                .is_none_or(|dep| file_ctx.has_dependency_anywhere(dep))
    };

    let eligible_active: Vec<&CompiledRule> = active_rules
        .iter()
        .copied()
        .filter(|r| is_rule_target_eligible(r))
        .collect();
    let eligible_off: Vec<&CompiledRule> = off_by_default_rules
        .iter()
        .copied()
        .filter(|r| is_rule_target_eligible(r))
        .collect();

    let string_literal_disk_ranges = if collect_string_ranges {
        main_token_summary.string_literal_disk_ranges(bom)
    } else {
        Vec::new()
    };

    if eligible_active.is_empty() && eligible_off.is_empty() && !opts.eager_stats {
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index: None,
            file_scope: None,
            string_literal_disk_ranges,
        };
    }

    let main_dispatch = DispatchTable::build_dual(
        &eligible_active,
        &eligible_off,
        file_ctx,
        file_ctx.edition,
        file_ctx.target_kind,
        &main_token_summary,
        true,
    );
    // Macro/attribute `TOKEN_TREE` bodies contain unparsed tokens, so fragment dispatch must NOT
    // prune by main-tree `node_kinds` (only by token/ident/dependency filters).
    let frag_dispatch_opt = if main_token_summary.has_macro_or_attr_tt {
        Some(DispatchTable::build_dual(
            &eligible_active,
            &eligible_off,
            file_ctx,
            file_ctx.edition,
            file_ctx.target_kind,
            &main_token_summary,
            false,
        ))
    } else {
        None
    };
    let frag_dispatch_ref = frag_dispatch_opt.as_ref().unwrap_or(&main_dispatch);

    let should_extract_docs = opts.eager_stats
        || (main_token_summary.has_fenced_doc_comment
            && (!eligible_active.is_empty() || !eligible_off.is_empty()));
    let frag_filter = frag_dispatch_ref.fragment_filter();
    let frag_opts = frag_dispatch_ref.fragment_extract_opts(&frag_filter);
    let should_extract_frags = opts.eager_stats
        || (!frag_dispatch_ref.is_empty() && main_token_summary.has_macro_or_attr_tt);

    if !opts.eager_stats
        && main_dispatch.is_empty()
        && !should_extract_frags
        && !should_extract_docs
    {
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index: None,
            file_scope: None,
            string_literal_disk_ranges,
        };
    }

    let parsed = match parsed_opt {
        Some(p) => p,
        None => {
            let p = lazy_opt
                .take()
                .expect("lazy_parsed available")
                .materialize_green();
            stats.parse_errors = p.error_count;
            p
        }
    };

    if eligible_active.is_empty() && eligible_off.is_empty() {
        if should_extract_docs {
            let mut doc_stats = DocScanStats::default();
            for_each_doc_block_lazy(
                &parsed.root,
                &main_token_summary.fenced_doc_spans,
                file_ctx.edition,
                filter_ident_table(),
                opts.eager_stats,
                &mut doc_stats,
                |_, _| false,
                |_, _| None::<()>,
                |_, ()| {},
            );
            stats.doc_blocks_seen = doc_stats.doc_blocks_seen;
            stats.doc_blocks_parsed = doc_stats.doc_blocks_parsed;
            stats.doc_blocks_skipped_compile_fail = doc_stats.doc_blocks_skipped_compile_fail;
        }
        if should_extract_frags {
            let mut seen_frag_spans: FxHashSet<(usize, usize)> = FxHashSet::default();
            let mut frag_stats = FragmentStats::default();
            for_each_nested_fragment_with_opts(
                &parsed.root,
                bom.body,
                0,
                file_ctx.edition,
                &mut seen_frag_spans,
                &mut frag_stats,
                frag_opts,
                &mut |_| {},
            );
            stats.skipped_macro_defs = frag_stats.skipped_macro_defs;
            stats.budget_skipped_macros = frag_stats.budget_skipped_macros;
            stats.macro_calls_seen = frag_stats.macro_calls_seen;
            stats.macro_fragments_parsed = frag_stats.macro_fragments_parsed;
            stats.macros_with_unparsed_tokens = frag_stats.macros_with_unparsed_tokens;
            stats.attr_fragments_parsed = frag_stats.attr_fragments_parsed;
        }
        stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&parsed.root);
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index: None,
            file_scope: None,
            string_literal_disk_ranges,
        };
    }

    let cached_scope = parent_loader.get_cached_file_scope(&file_ctx.display_path);
    let has_ext_parent =
        cached_scope.is_none() && parent_loader.has_external_parent(&file_ctx.display_path);
    let file_scope = LazyFileScope::new(
        &parsed.root,
        &file_ctx.display_path,
        has_ext_parent,
        cached_scope,
    );

    let mut raw_active_findings: Vec<Finding> = Vec::new();
    let mut raw_off_findings: Vec<Finding> = Vec::new();
    let hidden_by_env_tier = std::cell::Cell::new(0usize);

    if !main_dispatch.is_empty() {
        // Pass 1: Main file AST (before extracting fragments or doctests to minimize peak RAM)
        let coord = CoordMapper::Main { bom };
        let env = TreeScanEnv {
            raw_text,
            tree_text: bom.body,
            line_index: &line_index,
            file_ctx,
            edition: file_ctx.edition,
            has_msrv_attr_in_tree,
            file_scope: &file_scope,
            parent_loader,
            coord: &coord,
            hidden_by_env_tier: &hidden_by_env_tier,
        };
        stats.skipped_deep_subtrees += scan_syntax_tree(
            &parsed.root,
            &main_dispatch,
            &env,
            &mut raw_active_findings,
            &mut raw_off_findings,
        );
    } else if opts.eager_stats {
        stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&parsed.root);
    }

    // Pass 2: Stream macro & attribute `TOKEN_TREE` fragments depth-first so each fragment
    // is scanned and dropped immediately instead of retaining all fragments across the file.
    if should_extract_frags {
        let mut seen_frag_spans: FxHashSet<(usize, usize)> = FxHashSet::default();
        let mut frag_stats = FragmentStats::default();
        if !frag_dispatch_ref.is_empty() {
            for_each_nested_fragment_with_opts(
                &parsed.root,
                bom.body,
                0,
                file_ctx.edition,
                &mut seen_frag_spans,
                &mut frag_stats,
                frag_opts,
                &mut |frag| {
                    let coord = CoordMapper::Fragment {
                        bom,
                        body_offset: frag.body_offset,
                        host_main_node: &frag.host_node,
                        intermediate_hosts: &frag.intermediate_hosts,
                        source_kind: &frag.source_kind,
                        inherited_in_const: frag.inherited_in_const,
                    };
                    let frag_src = bom.body.get(frag.body_offset..).unwrap_or("");
                    let env = TreeScanEnv {
                        raw_text,
                        tree_text: frag_src,
                        line_index: &line_index,
                        file_ctx,
                        edition: file_ctx.edition,
                        has_msrv_attr_in_tree,
                        file_scope: &file_scope,
                        parent_loader,
                        coord: &coord,
                        hidden_by_env_tier: &hidden_by_env_tier,
                    };
                    stats.skipped_deep_subtrees += scan_syntax_tree(
                        &frag.root,
                        frag_dispatch_ref,
                        &env,
                        &mut raw_active_findings,
                        &mut raw_off_findings,
                    );
                },
            );
        } else {
            for_each_nested_fragment_with_opts(
                &parsed.root,
                bom.body,
                0,
                file_ctx.edition,
                &mut seen_frag_spans,
                &mut frag_stats,
                frag_opts,
                &mut |_| {},
            );
        }
        stats.skipped_macro_defs = frag_stats.skipped_macro_defs;
        stats.budget_skipped_macros = frag_stats.budget_skipped_macros;
        stats.macro_calls_seen = frag_stats.macro_calls_seen;
        stats.macro_fragments_parsed = frag_stats.macro_fragments_parsed;
        stats.macros_with_unparsed_tokens = frag_stats.macros_with_unparsed_tokens;
        stats.attr_fragments_parsed = frag_stats.attr_fragments_parsed;
    }

    // Pass 3: Fenced Rust doc-example blocks (streamed lazily after Pass 2 fragments are freed;
    // skips `ra_ap_parser` via `lex_precheck` when `!opts.eager_stats` and skips `GreenNode`
    // allocation for failed unwrapped parses and unmatched doc blocks).
    if should_extract_docs {
        let mut doc_stats = DocScanStats::default();
        for_each_doc_block_lazy(
            &parsed.root,
            &main_token_summary.fenced_doc_spans,
            file_ctx.edition,
            filter_ident_table(),
            opts.eager_stats,
            &mut doc_stats,
            |effective_edition, lex_summary| {
                eligible_active.iter().chain(eligible_off.iter()).any(|r| {
                    r.meta
                        .edition
                        .is_none_or(|min_ed| effective_edition >= min_ed)
                        && compiled_detector_filter(r.spec).passes_bits(
                            &lex_summary.token_kinds,
                            &lex_summary.ident_bits,
                            TargetKind::Test,
                        )
                })
            },
            |effective_edition, green_summary| {
                let doc_summary = FileTokenSummary::from_green_data(green_summary);
                let doc_dispatch = DispatchTable::build_dual(
                    &eligible_active,
                    &eligible_off,
                    file_ctx,
                    effective_edition,
                    TargetKind::Test,
                    &doc_summary,
                    true,
                );
                let doc_frag_dispatch = if doc_summary.has_macro_or_attr_tt {
                    Some(DispatchTable::build_dual(
                        &eligible_active,
                        &eligible_off,
                        file_ctx,
                        effective_edition,
                        TargetKind::Test,
                        &doc_summary,
                        false,
                    ))
                } else {
                    None
                };
                if doc_dispatch.is_empty()
                    && doc_frag_dispatch
                        .as_ref()
                        .is_none_or(DispatchTable::is_empty)
                {
                    None
                } else {
                    Some((doc_summary, doc_dispatch, doc_frag_dispatch))
                }
            },
            |doc_block, (doc_summary, doc_dispatch, doc_frag_dispatch)| {
                let doc_has_msrv_attr = has_msrv_attr_in_tree
                    || (doc_summary.has_token_kind(SyntaxKind::POUND)
                        && doc_summary.has_msrv_attr_ident);
                let doc_scope_key = format!("{}#doctest", file_ctx.display_path);
                let doc_scope = LazyFileScope::new(&doc_block.root, &doc_scope_key, false, None);

                if !doc_dispatch.is_empty() {
                    let coord = CoordMapper::Doc {
                        bom,
                        doc_block: &doc_block,
                        extra_tree_offset: 0,
                        frag_host_in_doc: None,
                        intermediate_hosts: &[],
                        inherited_in_const: None,
                    };
                    let env = TreeScanEnv {
                        raw_text,
                        tree_text: &doc_block.parse_src,
                        line_index: &line_index,
                        file_ctx,
                        edition: doc_block.effective_edition,
                        has_msrv_attr_in_tree: doc_has_msrv_attr,
                        file_scope: &doc_scope,
                        parent_loader,
                        coord: &coord,
                        hidden_by_env_tier: &hidden_by_env_tier,
                    };
                    stats.skipped_deep_subtrees += scan_syntax_tree(
                        &doc_block.root,
                        &doc_dispatch,
                        &env,
                        &mut raw_active_findings,
                        &mut raw_off_findings,
                    );
                }

                if let Some(ref dfd) = doc_frag_dispatch
                    && !dfd.is_empty()
                {
                    let mut doc_seen_spans = FxHashSet::default();
                    let mut dummy_frag_stats = FragmentStats::default();
                    let doc_frag_filter = dfd.fragment_filter();
                    let doc_frag_opts = dfd.fragment_extract_opts(&doc_frag_filter);
                    for_each_nested_fragment_with_opts(
                        &doc_block.root,
                        &doc_block.parse_src,
                        0,
                        doc_block.effective_edition,
                        &mut doc_seen_spans,
                        &mut dummy_frag_stats,
                        doc_frag_opts,
                        &mut |dfrag| {
                            let frag_coord = CoordMapper::Doc {
                                bom,
                                doc_block: &doc_block,
                                extra_tree_offset: dfrag.body_offset,
                                frag_host_in_doc: Some(dfrag.host_node.clone()),
                                intermediate_hosts: &dfrag.intermediate_hosts,
                                inherited_in_const: dfrag.inherited_in_const,
                            };
                            let frag_src =
                                doc_block.parse_src.get(dfrag.body_offset..).unwrap_or("");
                            let frag_env = TreeScanEnv {
                                raw_text,
                                tree_text: frag_src,
                                line_index: &line_index,
                                file_ctx,
                                edition: doc_block.effective_edition,
                                has_msrv_attr_in_tree: doc_has_msrv_attr,
                                file_scope: &doc_scope,
                                parent_loader,
                                coord: &frag_coord,
                                hidden_by_env_tier: &hidden_by_env_tier,
                            };
                            stats.skipped_deep_subtrees += scan_syntax_tree(
                                &dfrag.root,
                                dfd,
                                &frag_env,
                                &mut raw_active_findings,
                                &mut raw_off_findings,
                            );
                        },
                    );
                }
            },
        );
        stats.doc_blocks_seen = doc_stats.doc_blocks_seen;
        stats.doc_blocks_parsed = doc_stats.doc_blocks_parsed;
        stats.doc_blocks_skipped_compile_fail = doc_stats.doc_blocks_skipped_compile_fail;
    }

    stats.hidden_by_env_tier = hidden_by_env_tier.get();
    let mut active_findings = resolve_file_conflicts(raw_active_findings);
    downgrade_collective_unused_imports(&mut active_findings, &parsed.root, bom);
    let mut off_by_default_hits: FxHashMap<String, usize> = FxHashMap::default();
    if !raw_off_findings.is_empty() {
        for f in resolve_file_conflicts(raw_off_findings) {
            *off_by_default_hits.entry(f.rule_id).or_insert(0) += 1;
        }
    }

    DualScanFileOutput {
        active_findings,
        off_by_default_hits,
        stats,
        line_index: line_index.into_inner(),
        file_scope: file_scope.into_inner(),
        string_literal_disk_ranges,
    }
}

/// Checks whether the collective set of `MachineApplicable` replacement findings in a single file
/// eliminates every remaining reference to a local `use` import (including across multiple matched
/// sites and macro-argument fragments). Any `MachineApplicable` finding in such a group is
/// downgraded to `MaybeIncorrect` so unattended `--fix` does not break `-D unused-imports`.
fn downgrade_collective_unused_imports(
    findings: &mut [Finding],
    file_root: &SyntaxNode,
    bom: Utf8BomText<'_>,
) {
    let any_candidates = findings.iter().any(|f| {
        f.applicability == Some(Applicability::MachineApplicable)
            && f.suggested_replacement.is_some()
            && !matches!(f.origin, FindingOrigin::DocExample { .. })
            && !f.removed_import_uses.is_empty()
    });
    if !any_candidates {
        return;
    }

    struct ImportRemovalGroup {
        scope_root: SyntaxNode,
        entries: Vec<(usize, TextRange, bool)>,
    }

    let bom_len = bom.bom_len;
    let root_end = usize::from(file_root.text_range().end());
    let mut groups: std::collections::BTreeMap<(usize, usize, String), ImportRemovalGroup> =
        std::collections::BTreeMap::new();

    for (idx, f) in findings.iter().enumerate() {
        if f.applicability != Some(Applicability::MachineApplicable)
            || f.suggested_replacement.is_none()
            || matches!(f.origin, FindingOrigin::DocExample { .. })
            || f.removed_import_uses.is_empty()
        {
            continue;
        }
        let body_start = f.byte_range.start.saturating_sub(bom_len).min(root_end);
        let body_end = f.byte_range.end.saturating_sub(bom_len).min(root_end);
        if body_start >= body_end {
            continue;
        }
        let (Ok(s32), Ok(e32)) = (u32::try_from(body_start), u32::try_from(body_end)) else {
            continue;
        };
        let body_range = TextRange::new(s32.into(), e32.into());
        let anchor = match file_root.covering_element(body_range) {
            crate::syntax_adapter::NodeOrToken::Node(n) => n,
            crate::syntax_adapter::NodeOrToken::Token(t) => match t.parent() {
                Some(p) => p,
                None => continue,
            },
        };
        for rem in &f.removed_import_uses {
            let Some(scope_root) = crate::rules::find_import_scope_root(&anchor, &rem.ident) else {
                continue;
            };
            let sr = scope_root.text_range();
            let key = (
                usize::from(sr.start()),
                usize::from(sr.end()),
                rem.ident.clone(),
            );
            groups
                .entry(key)
                .or_insert_with(|| ImportRemovalGroup {
                    scope_root,
                    entries: Vec::new(),
                })
                .entries
                .push((idx, body_range, rem.require_path_qualifier));
        }
    }

    for (
        (_, _, ident),
        ImportRemovalGroup {
            scope_root,
            entries,
        },
    ) in groups
    {
        let excluded_ranges: Vec<TextRange> = entries.iter().map(|&(_, r, _)| r).collect();
        let require_path_qualifier = entries.iter().all(|&(_, _, req)| req);
        if !crate::rules::import_may_become_unused_in_scope(
            &scope_root,
            &ident,
            &excluded_ranges,
            require_path_qualifier,
            |_| false,
        ) {
            continue;
        }
        let note = format!(
            "applying replacements in this scope may leave imported `{ident}` unused under `-D warnings`"
        );
        for (f_idx, _, _) in entries {
            let f = &mut findings[f_idx];
            if f.applicability == Some(Applicability::MachineApplicable) {
                f.applicability = Some(Applicability::MaybeIncorrect);
                f.confidence = Confidence::Check;
                if f.verified_by.is_none() {
                    f.verified_by = Some(VerifiedBy::Build);
                }
            }
            let already_noted = f
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains(&format!("imported `{ident}` unused")));
            if !already_noted {
                match f.check_condition {
                    Some(ref mut existing) => {
                        existing.push_str("; ");
                        existing.push_str(&note);
                    }
                    None => {
                        f.check_condition = Some(note.clone());
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn for_each_nested_fragment_with_opts(
    root: &SyntaxNode,
    src: &str,
    base_offset: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    opts: FragmentExtractOpts<'_>,
    on_fragment: &mut impl FnMut(ExtractedFragment),
) {
    fn recurse_children(
        parent: &ExtractedFragment,
        depth: usize,
        src: &str,
        edition: RustEdition,
        seen_spans: &mut FxHashSet<(usize, usize)>,
        stats: &mut FragmentStats,
        opts: FragmentExtractOpts<'_>,
        on_fragment: &mut impl FnMut(ExtractedFragment),
    ) {
        if !parent.has_nested_macro_or_attr || depth + 1 >= MAX_FRAGMENT_DEPTH {
            return;
        }
        let frag_src = src.get(parent.body_offset..).unwrap_or("");
        let mut nested_stats = FragmentStats::default();
        let mut nested_scratch = FragmentScratch::new();
        for_each_fragment_in_tree_with_opts(
            &parent.root,
            frag_src,
            parent.body_offset,
            edition,
            seen_spans,
            &mut nested_stats,
            opts,
            &mut nested_scratch,
            |mut nf, seen, _inner_stats| {
                let inner_is_pure_std_macro = matches!(
                    nf.source_kind,
                    FragmentSourceKind::MacroArg {
                        allowlisted_pure_macro: true,
                        ..
                    }
                );
                let local_ic = check_in_const(&nf.host_node);
                nf.inherited_in_const =
                    if local_ic == Some(true) || parent.inherited_in_const == Some(true) {
                        Some(true)
                    } else if inner_is_pure_std_macro {
                        local_ic.or(parent.inherited_in_const)
                    } else {
                        None
                    };
                nf.intermediate_hosts = parent.intermediate_hosts.clone();
                nf.intermediate_hosts.push(nf.host_node.clone());
                nf.source_kind = propagate_nested_source_kind(&parent.source_kind, &nf.source_kind);
                nf.host_node = parent.host_node.clone();

                let mut child_stats = FragmentStats::default();
                recurse_children(
                    &nf,
                    depth + 1,
                    src,
                    edition,
                    seen,
                    &mut child_stats,
                    opts,
                    on_fragment,
                );
                stats.macro_fragments_parsed += child_stats.macro_fragments_parsed;
                stats.attr_fragments_parsed += child_stats.attr_fragments_parsed;
                stats.budget_skipped_macros += child_stats.budget_skipped_macros;
                stats.macro_calls_seen += child_stats.macro_calls_seen;
                stats.skipped_macro_defs += child_stats.skipped_macro_defs;
                stats.macros_with_unparsed_tokens += child_stats.macros_with_unparsed_tokens;
                on_fragment(nf);
            },
        );
        stats.macro_fragments_parsed += nested_stats.macro_fragments_parsed;
        stats.attr_fragments_parsed += nested_stats.attr_fragments_parsed;
        stats.budget_skipped_macros += nested_stats.budget_skipped_macros;
        stats.macro_calls_seen += nested_stats.macro_calls_seen;
        stats.skipped_macro_defs += nested_stats.skipped_macro_defs;
        stats.macros_with_unparsed_tokens += nested_stats.macros_with_unparsed_tokens;
    }

    let mut top_scratch = FragmentScratch::new();
    for_each_fragment_in_tree_with_opts(
        root,
        src,
        base_offset,
        edition,
        seen_spans,
        stats,
        opts,
        &mut top_scratch,
        |frag, seen, top_stats| {
            recurse_children(&frag, 0, src, edition, seen, top_stats, opts, on_fragment);
            on_fragment(frag);
        },
    );
}

fn is_dbg_macro_name(name: &str) -> bool {
    name == "dbg" || name.ends_with("::dbg")
}

/// Conservatively merges an outer fragment's provenance into a nested fragment so `dbg!(...)`,
/// non-allowlisted custom macros, and attribute arguments can never be upgraded to
/// `allowlisted_pure_macro: true` by an inner standard macro (`dbg!(vec![...])`, `proptest! { assert_eq!(...) }`).
fn propagate_nested_source_kind(
    parent: &FragmentSourceKind,
    inner: &FragmentSourceKind,
) -> FragmentSourceKind {
    match parent {
        FragmentSourceKind::AttrArg { .. } => parent.clone(),
        FragmentSourceKind::MacroArg {
            macro_name,
            allowlisted_pure_macro: false,
        } => {
            if is_dbg_macro_name(macro_name) {
                return parent.clone();
            }
            match inner {
                FragmentSourceKind::MacroArg {
                    allowlisted_pure_macro: true,
                    ..
                } => parent.clone(),
                _ => inner.clone(),
            }
        }
        FragmentSourceKind::MacroArg {
            macro_name,
            allowlisted_pure_macro: true,
        } => {
            // An unqualified outer macro (e.g. `assert_eq!(std::vec![...])`) can be shadowed by a
            // local `macro_rules!`, so never let a qualified inner macro upgrade its provenance.
            if !crate::fragments::is_qualified_machine_applicable_macro(macro_name)
                && matches!(
                    inner,
                    FragmentSourceKind::MacroArg {
                        macro_name: inner_name,
                        allowlisted_pure_macro: true,
                    } if crate::fragments::is_qualified_machine_applicable_macro(inner_name)
                )
            {
                return parent.clone();
            }
            inner.clone()
        }
    }
}

fn count_skipped_deep_subtrees(root: &SyntaxNode) -> usize {
    walk_green_matching(root, MAX_AST_DEPTH, |_| GreenDecision::Descend, |_| {})
}

// ============================================================================
// Single-pass Green-Tree File Token Summary & Flat Direct-Indexed Dispatch Table
// ============================================================================

pub(crate) struct FileTokenSummary {
    ident_bits: [u64; 8],
    token_kinds: [u64; 8],
    node_kinds: [u64; 8],
    pub(crate) has_macro_or_attr_tt: bool,
    pub(crate) has_fenced_doc_comment: bool,
    pub(crate) has_msrv_attr_ident: bool,
    pub(crate) string_token_ranges: Vec<TextRange>,
    pub(crate) fenced_doc_spans: Vec<(u32, u32)>,
}

impl FileTokenSummary {
    pub(crate) fn from_root(root: &SyntaxNode) -> Self {
        Self::from_root_opts(root, true)
    }

    pub(crate) fn from_root_opts(root: &SyntaxNode, collect_string_ranges: bool) -> Self {
        Self::from_green_data(scan_green_tree_summary(
            root,
            collect_string_ranges,
            filter_ident_table(),
        ))
    }

    #[inline]
    pub(crate) fn from_green_data(g: GreenTokenSummaryData) -> Self {
        Self {
            ident_bits: g.ident_bits,
            token_kinds: g.token_kinds,
            node_kinds: g.node_kinds,
            has_macro_or_attr_tt: g.has_macro_or_attr_tt,
            has_fenced_doc_comment: g.has_fenced_doc_comment,
            has_msrv_attr_ident: g.has_msrv_attr_ident,
            string_token_ranges: g.string_token_ranges,
            fenced_doc_spans: g.fenced_doc_spans,
        }
    }

    #[inline]
    pub(crate) fn has_token_kind(&self, kind: SyntaxKind) -> bool {
        let k_idx = kind as usize;
        k_idx >= 512 || (self.token_kinds[k_idx / 64] & (1u64 << (k_idx % 64))) != 0
    }

    #[inline]
    pub(crate) fn has_node_kind(&self, kind: SyntaxKind) -> bool {
        let n_idx = kind as usize;
        n_idx >= 512 || (self.node_kinds[n_idx / 64] & (1u64 << (n_idx % 64))) != 0
    }

    #[inline]
    pub(crate) fn has_filter_ident(&self, ident: &str) -> bool {
        match filter_ident_table().get(ident) {
            Some(bit) => {
                let b = bit as usize;
                b >= 512 || (self.ident_bits[b / 64] & (1u64 << (b % 64))) != 0
            }
            // Custom/synthetic test rules not registered in `all_rule_specs()` fall back conservatively.
            None => true,
        }
    }

    #[inline]
    pub(crate) fn passes_compiled_filter(
        &self,
        filter: &CompiledDetectorFilter,
        target_kind: TargetKind,
    ) -> bool {
        filter.passes_bits(&self.token_kinds, &self.ident_bits, target_kind)
    }

    #[inline]
    pub(crate) fn passes_rule_spec(
        &self,
        spec: &'static crate::rules::RuleSpec,
        target_kind: TargetKind,
    ) -> bool {
        let cf = compiled_detector_filter(spec);
        self.passes_compiled_filter(&cf, target_kind)
    }

    pub(crate) fn string_literal_disk_ranges(&self, bom: Utf8BomText<'_>) -> Vec<Range<usize>> {
        self.string_token_ranges
            .iter()
            .map(|tr| bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end())))
            .collect()
    }
}

/// Returns `true` when `range` lies completely within one of the sorted, non-overlapping `spans`.
#[inline]
pub(crate) fn range_in_sorted_spans(range: &Range<usize>, spans: &[Range<usize>]) -> bool {
    let idx = spans.partition_point(|s| s.start <= range.start);
    idx > 0 && range.end <= spans[idx - 1].end
}

#[derive(Clone, Copy)]
pub(super) struct DispatchEntry<'a> {
    pub(super) rule: &'a CompiledRule,
    pub(super) is_off_probe: bool,
}

const DISPATCH_KIND_SLOTS: usize = 512;

/// Compact name-indexed dispatch table (`name -> slice of DispatchEntry`) plus wildcard fallback,
/// shared by `METHOD_CALL_EXPR`, `CALL_EXPR`, and `MACRO_CALL`.
struct NameDispatch<'a> {
    ranges: Vec<(&'static str, u16, u16)>,
    entries: Vec<DispatchEntry<'a>>,
    wildcard: Vec<DispatchEntry<'a>>,
}

impl<'a> NameDispatch<'a> {
    fn empty() -> Self {
        Self {
            ranges: Vec::new(),
            entries: Vec::new(),
            wildcard: Vec::new(),
        }
    }

    fn build(
        items: &[(DispatchEntry<'a>, &'static [&'static str])],
        wildcard: Vec<DispatchEntry<'a>>,
    ) -> Self {
        if items.is_empty() {
            return Self {
                ranges: Vec::new(),
                entries: Vec::new(),
                wildcard,
            };
        }
        let mut counts: Vec<(&'static str, u16)> = Vec::new();
        for &(_, names) in items {
            for &name in names {
                if let Some(slot) = counts.iter_mut().find(|(k, _)| *k == name) {
                    slot.1 += 1;
                } else {
                    counts.push((name, 1));
                }
            }
        }
        let mut total = 0usize;
        let mut ranges = Vec::with_capacity(counts.len());
        let mut offsets = Vec::with_capacity(counts.len());
        for &(name, cnt) in &counts {
            ranges.push((name, total as u16, cnt));
            offsets.push(total);
            total += cnt as usize;
        }
        let dummy = items[0].0;
        let mut entries = vec![dummy; total];
        for &(entry, names) in items {
            for &name in names {
                if let Some(idx) = ranges.iter().position(|(k, _, _)| *k == name) {
                    let pos = offsets[idx];
                    entries[pos] = entry;
                    offsets[idx] = pos + 1;
                }
            }
        }
        Self {
            ranges,
            entries,
            wildcard,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.wildcard.is_empty()
    }

    #[inline]
    fn has_wildcard(&self) -> bool {
        !self.wildcard.is_empty()
    }

    #[inline]
    fn wildcard_entries(&self) -> &[DispatchEntry<'a>] {
        &self.wildcard
    }

    #[inline]
    fn entries_for(&self, name: &str) -> &[DispatchEntry<'a>] {
        let nlen = name.len();
        for &(k, start, len) in &self.ranges {
            if k.len() == nlen && k == name {
                let s = start as usize;
                return &self.entries[s..s + len as usize];
            }
        }
        &[]
    }
}

/// Contiguous direct-indexed dispatch table (`SyntaxKind as usize -> (start, len)` into `entries`)
/// plus specialized `METHOD_CALL_EXPR`, `CALL_EXPR`, and `MACRO_CALL` name dispatch and bitmasked
/// green-level structural prefilters so 90–99%+ of non-matching nodes skip red-tree materialization
/// and rule callbacks completely.
pub(super) struct DispatchTable<'a> {
    entries: Vec<DispatchEntry<'a>>,
    ranges: [(u16, u16); DISPATCH_KIND_SLOTS],
    methods: NameDispatch<'a>,
    calls: NameDispatch<'a>,
    macros: NameDispatch<'a>,
    method_has_iter_repeat_n: bool,
    method_has_inspect: bool,
    attr_active_mask: u8,
    bin_expr_active_mask: u8,
    stmt_list_active_mask: u8,
    if_expr_active_mask: u8,
    let_stmt_only_let_else: bool,
    cast_expr_only_ptr_from_ref: bool,
    match_arm_only_if_let_guard: bool,
    block_expr_only_c_str: bool,
    try_expr_only_nonzero: bool,
    path_only_core_ffi: bool,
}

impl<'a> DispatchTable<'a> {
    fn build_dual(
        active_rules: &[&'a CompiledRule],
        off_rules: &[&'a CompiledRule],
        file_ctx: &FileContext,
        edition: RustEdition,
        target_kind: TargetKind,
        summary: &FileTokenSummary,
        prune_by_node_kinds: bool,
    ) -> Self {
        let mut generic_passed: Vec<(DispatchEntry<'a>, SyntaxKind)> = Vec::new();
        let mut method_named: Vec<(DispatchEntry<'a>, &'static [&'static str])> = Vec::new();
        let mut method_wildcard: Vec<DispatchEntry<'a>> = Vec::new();
        let mut call_named: Vec<(DispatchEntry<'a>, &'static [&'static str])> = Vec::new();
        let mut call_wildcard: Vec<DispatchEntry<'a>> = Vec::new();
        let mut macro_named: Vec<(DispatchEntry<'a>, &'static [&'static str])> = Vec::new();
        let mut macro_wildcard: Vec<DispatchEntry<'a>> = Vec::new();

        let mut method_has_iter_repeat_n = false;
        let mut method_has_inspect = false;
        let mut attr_active_mask = 0u8;
        let mut bin_expr_active_mask = 0u8;
        let mut stmt_list_active_mask = 0u8;
        let mut if_expr_active_mask = 0u8;
        let mut let_stmt_only_let_else = true;
        let mut cast_expr_only_ptr_from_ref = true;
        let mut match_arm_only_if_let_guard = true;
        let mut block_expr_only_c_str = true;
        let mut try_expr_only_nonzero = true;
        let mut path_only_core_ffi = true;

        let has_matches_ident = summary.has_filter_ident("matches");

        let mut inspect_rule = |rule: &'a CompiledRule, is_off_probe: bool| {
            if let Some(min_ed) = rule.meta.edition
                && edition < min_ed
            {
                return;
            }
            let filter = compiled_detector_filter(rule.spec);
            if !summary.passes_compiled_filter(&filter, target_kind) {
                return;
            }
            let hints = rule.spec.dispatch;
            let entry = DispatchEntry { rule, is_off_probe };
            for &rk in rule.spec.root_kinds {
                if prune_by_node_kinds
                    && (!summary.has_node_kind(rk)
                        || !hints
                            .extra_required_node_kinds(rk)
                            .iter()
                            .all(|&req| summary.has_node_kind(req)))
                {
                    continue;
                }
                if !hints.eligible_for_file(rk, file_ctx, has_matches_ident) {
                    continue;
                }
                match rk {
                    SyntaxKind::METHOD_CALL_EXPR => {
                        let names = hints.method_names;
                        if names.is_empty() {
                            method_wildcard.push(entry);
                        } else {
                            if hints.kind_gate == KindGreenGate::IterRepeatN {
                                method_has_iter_repeat_n = true;
                            } else if hints.kind_gate == KindGreenGate::Inspect {
                                method_has_inspect = true;
                            }
                            method_named.push((entry, names));
                        }
                        continue;
                    }
                    SyntaxKind::CALL_EXPR => {
                        let names = hints.call_names;
                        if names.is_empty() {
                            call_wildcard.push(entry);
                        } else {
                            call_named.push((entry, names));
                        }
                        continue;
                    }
                    SyntaxKind::MACRO_CALL => {
                        let names = hints.macro_names_for_file(file_ctx);
                        if names.is_empty() {
                            macro_wildcard.push(entry);
                        } else {
                            macro_named.push((entry, names));
                        }
                        continue;
                    }
                    SyntaxKind::ATTR => {
                        attr_active_mask |= hints.attr_mask;
                    }
                    SyntaxKind::BIN_EXPR => {
                        bin_expr_active_mask |= hints.bin_expr_mask;
                    }
                    SyntaxKind::STMT_LIST => {
                        stmt_list_active_mask |= hints.stmt_list_mask;
                    }
                    SyntaxKind::IF_EXPR => {
                        if_expr_active_mask |= hints.if_expr_mask;
                    }
                    SyntaxKind::LET_STMT if hints.kind_gate != KindGreenGate::LetElse => {
                        let_stmt_only_let_else = false;
                    }
                    SyntaxKind::CAST_EXPR if hints.kind_gate != KindGreenGate::PtrFromRef => {
                        cast_expr_only_ptr_from_ref = false;
                    }
                    SyntaxKind::MATCH_ARM if hints.kind_gate != KindGreenGate::IfLetGuard => {
                        match_arm_only_if_let_guard = false;
                    }
                    SyntaxKind::BLOCK_EXPR if hints.kind_gate != KindGreenGate::CStrBlock => {
                        block_expr_only_c_str = false;
                    }
                    SyntaxKind::TRY_EXPR if hints.kind_gate != KindGreenGate::NonZeroTry => {
                        try_expr_only_nonzero = false;
                    }
                    SyntaxKind::PATH if hints.kind_gate != KindGreenGate::CoreFfiPath => {
                        path_only_core_ffi = false;
                    }
                    _ => {}
                }
                if (rk as usize) < DISPATCH_KIND_SLOTS {
                    generic_passed.push((entry, rk));
                }
            }
        };

        for &r in active_rules {
            inspect_rule(r, false);
        }
        for &r in off_rules {
            inspect_rule(r, true);
        }

        let methods = NameDispatch::build(&method_named, method_wildcard);
        let calls = NameDispatch::build(&call_named, call_wildcard);
        let macros = NameDispatch::build(&macro_named, macro_wildcard);

        let mut ranges = [(0u16, 0u16); DISPATCH_KIND_SLOTS];
        if generic_passed.is_empty() && methods.is_empty() && calls.is_empty() && macros.is_empty()
        {
            return Self {
                entries: Vec::new(),
                ranges,
                methods: NameDispatch::empty(),
                calls: NameDispatch::empty(),
                macros: NameDispatch::empty(),
                method_has_iter_repeat_n: false,
                method_has_inspect: false,
                attr_active_mask: 0,
                bin_expr_active_mask: 0,
                stmt_list_active_mask: 0,
                if_expr_active_mask: 0,
                let_stmt_only_let_else: true,
                cast_expr_only_ptr_from_ref: true,
                match_arm_only_if_let_guard: true,
                block_expr_only_c_str: true,
                try_expr_only_nonzero: true,
                path_only_core_ffi: true,
            };
        }

        let entries = if generic_passed.is_empty() {
            Vec::new()
        } else {
            generic_passed.sort_unstable_by_key(|&(_, rk)| rk as u16);
            let mut entries = Vec::with_capacity(generic_passed.len());
            let mut i = 0usize;
            while i < generic_passed.len() {
                let rk = generic_passed[i].1;
                let start = entries.len() as u16;
                while i < generic_passed.len() && generic_passed[i].1 == rk {
                    entries.push(generic_passed[i].0);
                    i += 1;
                }
                let len = (entries.len() as u16) - start;
                ranges[rk as usize] = (start, len);
            }
            entries
        };

        Self {
            entries,
            ranges,
            methods,
            calls,
            macros,
            method_has_iter_repeat_n,
            method_has_inspect,
            attr_active_mask,
            bin_expr_active_mask,
            stmt_list_active_mask,
            if_expr_active_mask,
            let_stmt_only_let_else,
            cast_expr_only_ptr_from_ref,
            match_arm_only_if_let_guard,
            block_expr_only_c_str,
            try_expr_only_nonzero,
            path_only_core_ffi,
        }
    }

    #[inline]
    pub(super) fn slice_for(&self, kind: SyntaxKind) -> &[DispatchEntry<'a>] {
        let idx = kind as usize;
        if idx >= DISPATCH_KIND_SLOTS {
            return &[];
        }
        let (start, len) = self.ranges[idx];
        if len == 0 {
            return &[];
        }
        let s = start as usize;
        &self.entries[s..s + len as usize]
    }

    #[inline]
    pub(super) fn method_wildcard_entries(&self) -> &[DispatchEntry<'a>] {
        self.methods.wildcard_entries()
    }

    #[inline]
    pub(super) fn method_entries_for(&self, method_name: &str) -> &[DispatchEntry<'a>] {
        self.methods.entries_for(method_name)
    }

    #[inline]
    pub(super) fn call_wildcard_entries(&self) -> &[DispatchEntry<'a>] {
        self.calls.wildcard_entries()
    }

    #[inline]
    pub(super) fn call_entries_for(&self, leaf_name: &str) -> &[DispatchEntry<'a>] {
        self.calls.entries_for(leaf_name)
    }

    #[inline]
    pub(super) fn macro_wildcard_entries(&self) -> &[DispatchEntry<'a>] {
        self.macros.wildcard_entries()
    }

    #[inline]
    pub(super) fn macro_entries_for(&self, leaf_name: &str) -> &[DispatchEntry<'a>] {
        self.macros.entries_for(leaf_name)
    }

    /// Zero-red-allocation green predicate deciding whether `view` could possibly match any
    /// active rule in `self`. Every branch is a mathematically necessary condition of its rule(s).
    #[inline]
    pub(super) fn matches_green(&self, view: GreenNodeView<'_>) -> bool {
        let kind = view.kind();
        match kind {
            SyntaxKind::METHOD_CALL_EXPR => {
                if self.methods.is_empty() {
                    return false;
                }
                if self.methods.has_wildcard() {
                    return true;
                }
                let Some(name) = view.method_call_name() else {
                    return false;
                };
                if self.methods.entries_for(name).is_empty() {
                    return false;
                }
                let Some(info) = view.method_call_green_info_for_name(name) else {
                    return false;
                };
                match info.name {
                    "unwrap" | "expect" => info.recv_peeled_kind == SyntaxKind::CALL_EXPR,
                    "ok" => info.arg_count == 0 && info.recv_peeled_kind == SyntaxKind::CALL_EXPR,
                    "collect" => info.arg_count == 0 && info.recv_method_name == Some("map"),
                    "take" => info.arg_count == 1 && info.recv_peeled_kind == SyntaxKind::CALL_EXPR,
                    "is_empty" => info.arg_count == 0 && info.recv_method_name == Some("as_os_str"),
                    "into_owned" | "to_string" => {
                        info.arg_count == 0 && info.recv_peeled_kind == SyntaxKind::CALL_EXPR
                    }
                    "with" => {
                        info.arg_count == 1
                            && info.arg0_peeled_kind == Some(SyntaxKind::CLOSURE_EXPR)
                    }
                    "unwrap_or" | "unwrap_or_else" => {
                        info.arg_count == 1
                            && matches!(
                                info.recv_peeled_kind,
                                SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::CALL_EXPR
                            )
                    }
                    "unwrap_or_default" => {
                        info.arg_count == 0
                            && matches!(
                                info.recv_peeled_kind,
                                SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::CALL_EXPR
                            )
                    }
                    "map" => {
                        info.arg_count == 1
                            && ((self.method_has_iter_repeat_n
                                && info.recv_peeled_kind == SyntaxKind::RANGE_EXPR)
                                || (self.method_has_inspect && info.arg0_closure_body_is_block))
                    }
                    "into_string" => {
                        info.arg_count == 0 && info.recv_method_name == Some("into_os_string")
                    }
                    "map_err" => {
                        info.arg_count == 1
                            && (info.arg0_closure_body_is_block
                                || info.recv_method_name == Some("into_string"))
                    }
                    "then" => {
                        info.arg_count == 1
                            && info.recv_peeled_kind == SyntaxKind::BIN_EXPR
                            && info.arg0_peeled_kind == Some(SyntaxKind::CLOSURE_EXPR)
                    }
                    "ok_or" | "ok_or_else" => {
                        info.arg_count == 1 && info.recv_method_name == Some("then_some")
                    }
                    "strip_suffix" => {
                        info.arg_count == 1 && info.recv_peeled_kind == SyntaxKind::TRY_EXPR
                    }
                    "try_exists" => {
                        info.arg_count == 0 && info.recv_peeled_kind == SyntaxKind::CALL_EXPR
                    }
                    "open" => {
                        info.arg_count == 1 && info.recv_peeled_kind == SyntaxKind::METHOD_CALL_EXPR
                    }
                    "get_or_insert_with" => {
                        info.arg_count == 1
                            && matches!(
                                info.arg0_peeled_kind,
                                Some(SyntaxKind::PATH_EXPR | SyntaxKind::CLOSURE_EXPR)
                            )
                    }
                    "set" | "windows" | "and_then" | "encode_utf8" | "encode_utf16" => {
                        info.arg_count == 1
                    }
                    "map_or" | "map_or_else" => info.arg_count == 2,
                    _ => true,
                }
            }
            SyntaxKind::CALL_EXPR => {
                if self.calls.is_empty() {
                    return false;
                }
                if self.calls.has_wildcard() {
                    return true;
                }
                view.call_expr_qualified_leaf_name()
                    .is_some_and(|name| !self.calls.entries_for(name).is_empty())
            }
            SyntaxKind::MACRO_CALL => {
                if self.macros.is_empty() {
                    return false;
                }
                if self.macros.has_wildcard() {
                    return true;
                }
                let Some(name) = view.macro_call_leaf_name() else {
                    return false;
                };
                if self.macros.entries_for(name).is_empty() {
                    return false;
                }
                if matches!(name, "assert" | "debug_assert") {
                    return view.macro_call_tt_contains_ident("matches");
                }
                true
            }
            SyntaxKind::LET_STMT => {
                !self.slice_for(kind).is_empty()
                    && (!self.let_stmt_only_let_else || view.let_stmt_is_match_without_else_or_ty())
            }
            SyntaxKind::CAST_EXPR => {
                !self.slice_for(kind).is_empty()
                    && (!self.cast_expr_only_ptr_from_ref || view.cast_expr_is_ref_to_ptr())
            }
            SyntaxKind::MATCH_ARM => {
                !self.slice_for(kind).is_empty()
                    && (!self.match_arm_only_if_let_guard
                        || view.match_arm_is_unguarded_if_let_no_else())
            }
            SyntaxKind::ATTR => {
                self.attr_active_mask != 0
                    && ((self.attr_active_mask & green_masks::WILDCARD) != 0
                        || (view.attr_green_mask() & self.attr_active_mask) != 0)
            }
            SyntaxKind::BIN_EXPR => {
                self.bin_expr_active_mask != 0
                    && ((self.bin_expr_active_mask & green_masks::WILDCARD) != 0
                        || (view.bin_expr_green_mask() & self.bin_expr_active_mask) != 0)
            }
            SyntaxKind::STMT_LIST => {
                self.stmt_list_active_mask != 0
                    && ((self.stmt_list_active_mask & green_masks::WILDCARD) != 0
                        || (view.stmt_list_green_mask() & self.stmt_list_active_mask) != 0)
            }
            SyntaxKind::IF_EXPR => {
                self.if_expr_active_mask != 0
                    && ((self.if_expr_active_mask & green_masks::WILDCARD) != 0
                        || (view.if_expr_green_mask() & self.if_expr_active_mask) != 0)
            }
            SyntaxKind::BLOCK_EXPR => {
                !self.slice_for(kind).is_empty()
                    && (!self.block_expr_only_c_str
                        || view.block_expr_is_plain_unsafe_single_call())
            }
            SyntaxKind::TRY_EXPR => {
                !self.slice_for(kind).is_empty()
                    && (!self.try_expr_only_nonzero || view.try_expr_wraps_ok_or_method())
            }
            SyntaxKind::PATH => {
                !self.slice_for(kind).is_empty()
                    && (!self.path_only_core_ffi || view.path_is_std_os_raw_c_type())
            }
            _ => !self.slice_for(kind).is_empty(),
        }
    }

    #[inline]
    fn has_kind(&self, kind: SyntaxKind) -> bool {
        match kind {
            SyntaxKind::METHOD_CALL_EXPR => !self.methods.is_empty(),
            SyntaxKind::CALL_EXPR => !self.calls.is_empty(),
            SyntaxKind::MACRO_CALL => !self.macros.is_empty(),
            _ => {
                let idx = kind as usize;
                idx < DISPATCH_KIND_SLOTS && self.ranges[idx].1 > 0
            }
        }
    }

    #[inline]
    fn fragment_filter(&self) -> FragmentFilter<'_> {
        let mut active_kinds_mask = [0u64; 8];
        for (idx, &(_, len)) in self.ranges.iter().enumerate() {
            if len > 0 {
                active_kinds_mask[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        if !self.methods.is_empty() {
            let idx = SyntaxKind::METHOD_CALL_EXPR as usize;
            active_kinds_mask[idx / 64] |= 1u64 << (idx % 64);
        }
        if !self.calls.is_empty() {
            let idx = SyntaxKind::CALL_EXPR as usize;
            active_kinds_mask[idx / 64] |= 1u64 << (idx % 64);
        }
        if !self.macros.is_empty() {
            let idx = SyntaxKind::MACRO_CALL as usize;
            active_kinds_mask[idx / 64] |= 1u64 << (idx % 64);
        }
        FragmentFilter {
            active_kinds_mask,
            method_wildcard: self.methods.has_wildcard(),
            method_names: &self.methods.ranges,
        }
    }

    #[inline]
    fn fragment_extract_opts<'f>(&self, filter: &'f FragmentFilter<'f>) -> FragmentExtractOpts<'f> {
        FragmentExtractOpts {
            skip_atomic_literals: !self.has_kind(SyntaxKind::LITERAL),
            skip_atomic_idents: !self.has_kind(SyntaxKind::PATH_EXPR)
                && !self.has_kind(SyntaxKind::PATH)
                && !self.has_kind(SyntaxKind::NAME_REF),
            filter: Some(filter),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.methods.is_empty()
            && self.calls.is_empty()
            && self.macros.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::CatalogBundle;

    fn builtin_rule(id: &str) -> CompiledRule {
        CatalogBundle::builtin()
            .expect("builtin catalog")
            .ast_rules
            .iter()
            .find(|r| r.id() == id)
            .cloned()
            .unwrap_or_else(|| panic!("missing builtin rule `{id}`"))
    }

    #[test]
    fn applicability_enforces_verified_by_dbg_clippy_expect_proc_macro_and_rustversion() {
        let dur_rule = builtin_rule("duration-units");
        let unsafe_ext_rule = builtin_rule("unsafe-extern");

        // 1. Pure exact C1 rule with resolved `Duration` -> `MachineApplicable` in normal code,
        //    inside allowlisted std macros (`assert_eq!`), and under UNRELATED `#[expect(clippy::...)]`,
        //    while downgrading to `MaybeIncorrect` inside `dbg!(...)`, custom macros, and RELATED
        //    `#[expect(clippy::duration_suboptimal_units)]` / broad `#[expect(clippy::all)]`.
        let src = r#"
use std::time::Duration;

pub fn exact_site() -> Duration {
    Duration::from_secs(120)
}

pub fn dbg_site() -> Duration {
    dbg!(Duration::from_secs(120))
}

#[expect(clippy::duration_suboptimal_units)]
pub fn expect_related_site() -> Duration {
    Duration::from_secs(120)
}

#[expect(clippy::too_many_lines, clippy::disallowed_methods)]
pub fn expect_unrelated_site() -> Duration {
    core::assert_eq!(Duration::from_secs(60), Duration::ZERO);
    Duration::from_secs(120)
}

#[expect(clippy::all)]
pub fn expect_group_site() -> Duration {
    Duration::from_secs(120)
}

pub fn custom_macro_site() {
    my_custom_macro!(Duration::from_secs(120));
}
"#;
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let out = scan_file_default(src, &fc, std::slice::from_ref(&dur_rule));
        assert_eq!(out.findings.len(), 7, "findings: {:?}", out.findings);
        assert_eq!(
            out.findings[0].applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(
            out.findings[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(
            out.findings[1]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("dbg!"))
        );
        assert_eq!(
            out.findings[2].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(out.findings[2].needs_clippy);
        assert!(
            out.findings[2]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("clippy::duration_suboptimal_units"))
        );
        // `expect_unrelated_site`: both qualified `core::assert_eq!` arg and body call stay `MachineApplicable`!
        assert_eq!(
            out.findings[3].applicability,
            Some(Applicability::MachineApplicable),
            "qualified core::assert_eq! arg under unrelated #[expect(clippy::too_many_lines)] must stay MachineApplicable: {:?}",
            out.findings[3]
        );
        assert!(!out.findings[3].needs_clippy);
        assert_eq!(
            out.findings[4].applicability,
            Some(Applicability::MachineApplicable),
            "body under unrelated #[expect(clippy::disallowed_methods)] must stay MachineApplicable: {:?}",
            out.findings[4]
        );
        assert!(!out.findings[4].needs_clippy);
        // `#[expect(clippy::all)]`: broad group still downgrades!
        assert_eq!(
            out.findings[5].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(out.findings[5].needs_clippy);
        // Non-allowlisted custom macro downgrades with explicit reason!
        assert_eq!(
            out.findings[6].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(
            out.findings[6]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("my_custom_macro!")),
            "custom macro downgrade must explain why: {:?}",
            out.findings[6].check_condition
        );

        // 2. Any rule with `verified-by = "reading"` or `"build"` MUST NOT be `MachineApplicable`.
        let let_else_rule = builtin_rule("let-else");
        let le_src = "pub fn f(o: Option<i32>) -> i32 { let x = match o { Some(x) => x, None => return 0 }; x }\n";
        let le_out = scan_file_default(le_src, &fc, std::slice::from_ref(&let_else_rule));
        assert_eq!(le_out.findings.len(), 1);
        assert_eq!(
            le_out.findings[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );

        // 3. `introduces_new_syntax` rule (`unsafe-extern`) under proc-macro attr downgrades to `MaybeIncorrect`.
        let pm_src = "#[my_proc_macro::attr]\nextern \"C\" { fn foo(); }\n";
        let pm_out = scan_file_default(pm_src, &fc, std::slice::from_ref(&unsafe_ext_rule));
        assert_eq!(pm_out.findings.len(), 1);
        assert_eq!(
            pm_out.findings[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );

        // 4. `#[rustversion::since(1.91)]` unlocks `duration-units` inside a Rust 1.70 crate.
        let low_fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 70), RustEdition::Edition2021);
        let rv_src = r#"
use std::time::Duration;
pub fn locked() -> Duration { Duration::from_secs(120) }
#[rustversion::since(1.91)]
pub fn unlocked() -> Duration { Duration::from_secs(120) }
"#;
        let rv_out = scan_file_default(rv_src, &low_fc, std::slice::from_ref(&dur_rule));
        assert_eq!(rv_out.findings.len(), 1);
        assert_eq!(rv_out.findings[0].start.line, 5);
    }

    #[test]
    fn const_context_gating_allows_const_types_consts_and_skips_non_const_apis() {
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let rules = vec![
            builtin_rule("core-ffi-c-types"),
            builtin_rule("char-max-len"),
            builtin_rule("size-of-prelude"),
            builtin_rule("nonzero-min-max"),
            builtin_rule("nonzero-const-block"),
            builtin_rule("bool-ok-or"),
        ];
        let src = r#"
use core::num::NonZeroU32;
pub const C: std::os::raw::c_int = 0;
pub const SZ: usize = std::mem::size_of::<u64>();
pub const ONE: NonZeroU32 = NonZeroU32::new(1).unwrap();
pub const TEN: NonZeroU32 = NonZeroU32::new(10).unwrap();
pub const fn check(ok: bool) -> Result<(), ()> {
    if ok { Ok(()) } else { Err(()) }
}
"#;
        let out = scan_file_default(src, &fc, &rules);
        let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"core-ffi-c-types"), "ids={ids:?}");
        assert!(ids.contains(&"size-of-prelude"), "ids={ids:?}");
        assert!(ids.contains(&"nonzero-min-max"), "ids={ids:?}");
        assert!(
            !ids.contains(&"nonzero-const-block"),
            "already-const `NonZeroU32::new(10).unwrap()` must not match `nonzero-const-block`: {ids:?}"
        );
        assert!(
            !ids.contains(&"bool-ok-or"),
            "non-const `bool-ok-or` must not fire inside `const fn`: {ids:?}"
        );
    }

    #[test]
    fn conflict_resolver_keeps_nested_hole_and_dedups_skeleton_overlap() {
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let rules = vec![builtin_rule("duration-units"), builtin_rule("bool-ok-or")];
        let src = r#"
use std::time::Duration;
pub fn f(valid: bool) -> Result<(), Duration> {
    if valid { Ok(()) } else { Err(Duration::from_secs(120)) }
}
"#;
        let out = scan_file_default(src, &fc, &rules);
        // `Duration::from_secs(120)` sits inside a preserved hole (`err_expr`) of `bool-ok-or`,
        // so both findings survive file-level conflict resolution!
        let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"bool-ok-or"), "ids={ids:?}");
        assert!(ids.contains(&"duration-units"), "ids={ids:?}");
    }

    #[test]
    fn stmt_list_and_attr_structural_sketches_are_scoped_and_non_empty() {
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let rules = vec![
            builtin_rule("bool-ok-or"),
            builtin_rule("io-read-to-string"),
            builtin_rule("cfg-boolean-literals"),
        ];

        // 1. `bool-ok-or` early-return pair (`STMT_LIST`-rooted) must ignore unrelated
        // statements added earlier in the same function and survive local variable renames.
        let ret_before = r#"
fn validate(ready: bool, err_code: u32) -> Result<(), u32> {
    if !ready {
        return Err(err_code);
    }
    Ok(())
}
"#;
        let ret_after = r#"
fn validate(is_ok: bool, code: u32) -> Result<(), u32> {
    let unrelated = 1 + 2;
    eprintln!("checking {unrelated}");
    if !is_ok {
        return Err(code);
    }
    Ok(())
}
"#;
        let out_ret_a = scan_file_default(ret_before, &fc, &rules);
        let out_ret_b = scan_file_default(ret_after, &fc, &rules);
        assert_eq!(out_ret_a.findings.len(), 1);
        assert_eq!(out_ret_b.findings.len(), 1);
        assert!(out_ret_a.findings[0].via_return_pair);
        assert_eq!(
            out_ret_a.findings[0].structural_sketch, out_ret_b.findings[0].structural_sketch,
            "STMT_LIST early-return sketch must not include unrelated statements in the function"
        );
        assert!(
            !out_ret_a.findings[0]
                .structural_sketch
                .contains("unrelated")
        );

        // 2. `io-read-to-string` (`STMT_LIST`-rooted) must sketch only its matched 2-statement
        // pair, surviving unrelated statements and distinguishing distinct reader expressions.
        let io_before = r#"
use std::io::Read;
fn load(mut reader: impl Read) -> std::io::Result<String> {
    let mut buf = String::new();
    reader.read_to_string(&mut buf)?;
    Ok(buf)
}
"#;
        let io_after = r#"
use std::io::Read;
fn load(mut src: impl Read) -> std::io::Result<String> {
    let setup = 99usize;
    let _ = setup;
    let mut out = String::new();
    src.read_to_string(&mut out)?;
    let _extra = out.len();
    Ok(out)
}
"#;
        let out_io_a = scan_file_default(io_before, &fc, &rules);
        let out_io_b = scan_file_default(io_after, &fc, &rules);
        assert_eq!(out_io_a.findings.len(), 1);
        assert_eq!(out_io_b.findings.len(), 1);
        assert_eq!(
            out_io_a.findings[0].structural_sketch,
            out_io_b.findings[0].structural_sketch
        );

        let io_two = r#"
use std::io::Read;
fn load_two(mut a: impl Read, mut b: impl Read) -> std::io::Result<(String, String)> {
    let mut s1 = String::new();
    a.read_to_string(&mut s1)?;
    let mut s2 = String::new();
    b.by_ref().read_to_string(&mut s2)?;
    Ok((s1, s2))
}
"#;
        let out_io_two = scan_file_default(io_two, &fc, &rules);
        assert_eq!(out_io_two.findings.len(), 2);
        assert_ne!(
            out_io_two.findings[0].structural_sketch, out_io_two.findings[1].structural_sketch,
            "distinct io-read-to-string pairs in one function must produce distinct sketches"
        );

        // 3. `cfg-boolean-literals` (`ATTR`-rooted) must produce non-empty distinct sketches.
        let cfg_src = r#"
#[cfg(all())]
fn always() {}
#[cfg(any())]
fn never() {}
"#;
        let out_cfg = scan_file_default(cfg_src, &fc, &rules);
        assert_eq!(out_cfg.findings.len(), 2);
        assert!(!out_cfg.findings[0].structural_sketch.is_empty());
        assert!(!out_cfg.findings[1].structural_sketch.is_empty());
        assert_ne!(
            out_cfg.findings[0].structural_sketch,
            out_cfg.findings[1].structural_sketch
        );
    }

    #[test]
    fn doctest_uses_own_const_context_and_std_env_tier_even_on_nostd_const_fn() {
        let rules = vec![
            builtin_rule("const-option-unwrap"),
            builtin_rule("nonzero-min-max"),
            builtin_rule("nonzero-const-block"),
            builtin_rule("iter-repeat-n"),
        ];
        let src = r#"
#![no_std]

/// ```
/// use std::iter;
/// use std::num::NonZeroU32;
///
/// // Non-const code in a doctest on a `const fn`:
/// let x = Some(1);
/// let _ = match x { Some(v) => v, None => panic!() };
/// let _ = NonZeroU32::new(5).unwrap();
/// let _ = iter::repeat(1u8).take(4);
///
/// // Explicit `const fn` inside the doctest IS in const context:
/// const fn inner(o: Option<u32>) -> u32 {
///     match o { Some(v) => v, None => panic!() }
/// }
/// ```
pub const fn documented_const_fn() {}
"#;
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc.env_tier = crate::context::EnvTier::NoStd { alloc: false };
        let out = scan_file_default(src, &fc, &rules);

        let const_unwrap_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "const-option-unwrap")
            .collect();
        assert_eq!(
            const_unwrap_hits.len(),
            1,
            "only `const fn inner` inside the doctest should match `const-option-unwrap`, not top-level non-const doctest code: {const_unwrap_hits:?}"
        );
        assert_eq!(
            const_unwrap_hits[0].suggested_replacement.as_deref(),
            Some("o.unwrap()")
        );

        let nz_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "nonzero-const-block")
            .collect();
        assert_eq!(
            nz_hits.len(),
            1,
            "non-const `NonZeroU32::new(5).unwrap()` in doctest on `const fn` must match `nonzero-const-block`: {nz_hits:?}"
        );
        assert_eq!(
            nz_hits[0].suggested_replacement.as_deref(),
            Some("const { NonZeroU32::new(5).unwrap() }")
        );

        let repeat_hits: Vec<_> = out
            .findings
            .iter()
            .filter(|f| f.rule_id == "iter-repeat-n")
            .collect();
        assert_eq!(repeat_hits.len(), 1, "repeat hits: {repeat_hits:?}");
        assert_eq!(
            repeat_hits[0].suggested_replacement.as_deref(),
            Some("std::iter::repeat_n(1u8, 4)"),
            "doctest without `#![no_std]` in a `#![no_std]` crate should use `std::` tier"
        );
    }

    #[test]
    fn nonzero_split_enforces_msrv_1_70_vs_1_83_alias_and_applicability() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        assert!(
            cat.has_rule("nonzero-const-min"),
            "legacy alias `nonzero-const-min` must still resolve"
        );
        let min_max = builtin_rule("nonzero-min-max");
        let const_blk = builtin_rule("nonzero-const-block");
        assert_eq!(min_max.meta.since, RustMinorVersion::new(1, 70));
        assert_eq!(const_blk.meta.since, RustMinorVersion::new(1, 83));
        assert!(
            min_max
                .meta
                .aliases
                .iter()
                .any(|a| a == "nonzero-const-min")
        );

        let src = r#"
use core::num::{NonZeroI32, NonZeroU32, NonZeroUsize};

struct Limits;
impl Limits {
    const MAX_PERMITS: usize = 64;
}

pub fn demo() -> Result<(), &'static str> {
    let _a = NonZeroUsize::new(1).unwrap();
    let _b = NonZeroU32::new(u32::MAX).expect("max");
    let _c = NonZeroU32::new(16).expect("nz");
    let _d = NonZeroUsize::new(32 * 1024).unwrap();
    let _d16 = NonZeroUsize::new(64 * 1024).unwrap();
    let _e = NonZeroUsize::new(Limits::MAX_PERMITS + 1).unwrap();
    let _f = NonZeroU32::new(8).ok_or("bad")?;
    let _g = NonZeroI32::new(i32::MIN).unwrap();
    Ok(())
}

#[expect(clippy::too_many_lines)]
pub fn unrelated_expect() -> NonZeroU32 {
    NonZeroU32::new(42).unwrap()
}

#[expect(clippy::unwrap_used)]
pub fn related_expect() -> NonZeroU32 {
    NonZeroU32::new(42).unwrap()
}
"#;
        let rules = vec![min_max, const_blk];

        // At MSRV 1.75: only `nonzero-min-max` (1.70) fires; `nonzero-const-block` (1.83) is silent.
        let fc_175 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 75), RustEdition::Edition2021);
        let out_175 = scan_file_default(src, &fc_175, &rules);
        assert!(
            out_175
                .findings
                .iter()
                .all(|f| f.rule_id == "nonzero-min-max"),
            "MSRV 1.75 must only emit nonzero-min-max: {:?}",
            out_175.findings
        );
        assert_eq!(out_175.findings.len(), 3);
        assert!(
            out_175
                .findings
                .iter()
                .all(|f| f.applicability == Some(Applicability::MachineApplicable))
        );

        // At MSRV 1.83: both fire; literal/pure-arith are MachineApplicable, const-path/.ok_or/expect(unwrap_used) are MaybeIncorrect.
        let fc_183 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 83), RustEdition::Edition2021);
        let out_183 = scan_file_default(src, &fc_183, &rules);
        let by_line = |line: usize| {
            out_183
                .findings
                .iter()
                .find(|f| f.start.line == line)
                .unwrap_or_else(|| panic!("missing finding on line {line}: {:?}", out_183.findings))
        };
        assert_eq!(by_line(10).rule_id, "nonzero-min-max");
        assert_eq!(
            by_line(10).applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(by_line(11).rule_id, "nonzero-min-max");
        assert_eq!(
            by_line(11).suggested_replacement.as_deref(),
            Some("NonZeroU32::MAX")
        );
        assert_eq!(by_line(12).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(12).applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(by_line(13).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(13).applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(by_line(14).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(14).applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(by_line(15).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(15).applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(by_line(16).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(16).applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            by_line(16).suggested_replacement.as_deref(),
            Some("const { NonZeroU32::new(8).unwrap() }")
        );
        assert_eq!(by_line(17).rule_id, "nonzero-min-max");
        assert_eq!(
            by_line(17).suggested_replacement.as_deref(),
            Some("NonZeroI32::MIN")
        );
        assert_eq!(by_line(23).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(23).applicability,
            Some(Applicability::MachineApplicable),
            "unrelated #[expect(clippy::too_many_lines)] must not downgrade nonzero-const-block"
        );
        assert_eq!(by_line(28).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(28).applicability,
            Some(Applicability::MaybeIncorrect),
            "related #[expect(clippy::unwrap_used)] must downgrade nonzero-const-block"
        );
        assert!(
            by_line(28)
                .check_condition
                .as_deref()
                .is_some_and(|n| n.contains("clippy::unwrap_used")),
            "check_condition: {:?}",
            by_line(28).check_condition
        );
    }

    #[test]
    fn nested_macro_provenance_and_const_context_are_preserved() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let dur = cat
            .ast_rules
            .iter()
            .find(|r| r.meta.id == "duration-units")
            .unwrap()
            .clone();
        let nz_min = cat
            .ast_rules
            .iter()
            .find(|r| r.meta.id == "nonzero-min-max")
            .unwrap()
            .clone();
        let nz_blk = cat
            .ast_rules
            .iter()
            .find(|r| r.meta.id == "nonzero-const-block")
            .unwrap()
            .clone();
        let rules = vec![dur, nz_min, nz_blk];

        let src = r#"
use core::num::NonZeroU32;
use std::time::Duration;

pub fn demo(v: Vec<Duration>, x: NonZeroU32) -> Result<NonZeroU32, &'static str> {
    let _a = dbg!(vec![Duration::from_secs(60)]);
    let _b = my_macro!(vec![Duration::from_secs(60)]);
    tracing::info!(timeout = ?Duration::from_secs(60));
    std::assert_eq!(std::vec![Duration::from_secs(60)], v);
    let _c = std::vec![NonZeroU32::new(16).unwrap()];
    core::assert_eq!(x, NonZeroU32::new(16).unwrap());
    let _d = vec![Duration::from_secs(60)];
    let _e = assert_eq!(std::vec![Duration::from_secs(60)], v);
    let one = NonZeroU32::new(1).ok_or("bad")?;
    Ok(one)
}

pub const fn in_const_fn() {
    assert!(NonZeroU32::new(16).unwrap().get() > 0);
}

proptest! {
    const fn inside_macro_const() {
        assert!(NonZeroU32::new(16).unwrap().get() > 0);
    }
}
"#;
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let out = scan_file_default(src, &fc, &rules);
        let by_line = |line: usize| {
            out.findings
                .iter()
                .find(|f| f.start.line == line)
                .unwrap_or_else(|| panic!("missing finding on line {line}: {:?}", out.findings))
        };

        // Line 6: `dbg!(vec![Duration::from_secs(60)])` must stay MaybeIncorrect with `dbg!` note.
        assert_eq!(
            by_line(6).applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(
            by_line(6)
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("dbg!")),
            "expected dbg! note on line 6: {:?}",
            by_line(6).check_condition
        );

        // Line 7: `my_macro!(vec![Duration::from_secs(60)])` must stay MaybeIncorrect naming `my_macro!`.
        assert_eq!(
            by_line(7).applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(
            by_line(7)
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("my_macro!")),
            "expected my_macro! note on line 7: {:?}",
            by_line(7).check_condition
        );

        // Line 8: `tracing::info!` is a third-party macro, NOT a std pure macro -> MaybeIncorrect.
        assert_eq!(
            by_line(8).applicability,
            Some(Applicability::MaybeIncorrect)
        );

        // Line 9: nested qualified std pure macros `std::assert_eq!(std::vec![...], v)` remain MachineApplicable.
        assert_eq!(
            by_line(9).applicability,
            Some(Applicability::MachineApplicable)
        );

        // Lines 10 & 11: qualified `std::vec![...]` and `core::assert_eq!(...)`
        // in runtime `fn` match `nonzero-const-block` as MachineApplicable.
        assert_eq!(by_line(10).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(10).applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(by_line(11).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(11).applicability,
            Some(Applicability::MachineApplicable)
        );

        // Lines 12 & 13: unqualified `vec![...]` and `assert_eq!(std::vec![...])` downgrade to
        // MaybeIncorrect because bare macro names can be shadowed by local `macro_rules!`.
        assert_eq!(
            by_line(12).applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            by_line(13).applicability,
            Some(Applicability::MaybeIncorrect)
        );

        // Line 14: `NonZeroU32::new(1).ok_or("bad")?` belongs to `nonzero-min-max` (Rust 1.70).
        assert_eq!(by_line(14).rule_id, "nonzero-min-max");
        assert_eq!(
            by_line(14).suggested_replacement.as_deref(),
            Some("NonZeroU32::MIN")
        );

        // Lines 17 & 22: `assert!` inside `const fn` (direct and nested inside `proptest!`) must NOT fire `nonzero-const-block`.
        assert!(
            out.findings
                .iter()
                .all(|f| f.start.line != 17 && f.start.line != 22),
            "const fn macro args must not emit nonzero-const-block: {:?}",
            out.findings
        );
    }

    #[test]
    fn nested_macro_context_const_block_parens_fragment_reindent_and_c3_expect_notes() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = |id: &str| {
            cat.ast_rules
                .iter()
                .find(|r| r.meta.id == id)
                .unwrap()
                .clone()
        };
        let rules = vec![
            rule("nonzero-const-block"),
            rule("bool-ok-or"),
            rule("option-is-some-and"),
            rule("duration-units"),
        ];
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let src = r#"
use core::num::NonZeroU32;
use std::time::Duration;

// 1. Non-const `bool-ok-or` MUST be blocked inside custom macro inside `const fn`.
pub const fn const_custom_macro(ok: bool) -> Result<(), u32> {
    my_macro!(if ok { Ok(()) } else { Err(1) })
}

// 2. Nested item-macro (`proptest!` / `cfg_if!`) MUST preserve:
//    - local `SCREAMING_SNAKE_CASE` bindings into nested `vec![...]`
//    - `#[rustversion::before(1.80)]` MSRV cap
//    - `#[tokio::test]` proc-macro attribute -> `introduces_new_syntax` note on nested `vec![...]`
proptest! {
    fn outer_local_shadow() {
        let MAX_CAP = 5u32;
        let _ = vec![NonZeroU32::new(MAX_CAP).unwrap()];
    }

    #[rustversion::before(1.80)]
    fn legacy_msrv_in_macro() {
        let _ = Duration::from_secs(60);
    }

    #[tokio::test]
    async fn proc_macro_nested_vec() {
        let _ = vec![NonZeroU32::new(16).unwrap()];
    }
}

// 3. `bool-ok-or` starting on line 0 of a macro fragment MUST use the real host line indent!
pub fn fragment_line0_reindent(ok: bool) {
    assert_eq!(
        if !ok {
            Err(make_err(
                1,
                2,
            ))
        } else {
            Ok(())
        },
        Ok(()),
    );
}

// 4. `C3` rule (`option-is-some-and`) under related `#[expect(clippy::unnecessary_map_or)]`
//    MUST surface the exact lint-expectation warning in `check_condition`.
#[expect(clippy::unnecessary_map_or)]
pub fn c3_related_expect(opt: Option<u32>) -> bool {
    opt.map_or(false, |v| v > 0)
}

// 5. `nonzero-const-block` in block-terminating infix position MUST emit `(const { ... })`.
pub fn infix_tail(x: NonZeroU32) -> bool {
    NonZeroU32::new(16).unwrap() == x
}
"#;
        let out = scan_file_default(src, &fc, &rules);

        // 1. Line 7 (`my_macro!(if ok ...)` in `const fn`): NO `bool-ok-or`!
        assert!(
            out.findings.iter().all(|f| f.start.line != 7),
            "non-const bool-ok-or must not fire inside custom macro inside const fn: {:?}",
            out.findings
        );

        // 2a. Line 17 (`let MAX_CAP = 5u32; vec![NonZeroU32::new(MAX_CAP).unwrap()]` inside `proptest!`): NO hit!
        assert!(
            out.findings.iter().all(|f| f.start.line != 17),
            "SCREAMING_SNAKE_CASE local inside outer proptest! must block nested vec! nonzero-const-block: {:?}",
            out.findings
        );

        // 2b. Line 22 (`#[rustversion::before(1.80)]` inside `proptest!`): NO `duration-units` (1.91)!
        assert!(
            out.findings.iter().all(|f| f.start.line != 22),
            "#[rustversion::before(1.80)] inside proptest! must suppress 1.91 duration-units: {:?}",
            out.findings
        );

        // 2c. Line 27 (`#[tokio::test]` inside `proptest!` -> nested `vec!`): MUST report proc-macro note!
        let f27 = out
            .findings
            .iter()
            .find(|f| f.start.line == 27)
            .expect("expected finding on line 27");
        assert!(
            f27.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("proc-macro attribute")),
            "expected proc-macro attribute note propagated from intermediate fragment host: {:?}",
            f27.check_condition
        );

        // 3. Line 34 (`if !ok` at byte 0 of `assert_eq!` fragment): continuation lines keep 8-space base indent!
        let f34 = out
            .findings
            .iter()
            .find(|f| f.rule_id == "bool-ok-or" && f.start.line == 34)
            .expect("expected bool-ok-or on line 34");
        assert_eq!(
            f34.suggested_replacement.as_deref(),
            Some("ok.ok_or_else(|| make_err(\n            1,\n            2,\n        ))"),
            "macro fragment line-0 reindent must preserve real 8-space host indent"
        );

        // 4. Line 50 (`C3` `option-is-some-and` under `#[expect(clippy::unnecessary_map_or)]`):
        let f50 = out
            .findings
            .iter()
            .find(|f| f.rule_id == "option-is-some-and" && f.start.line == 50)
            .expect("expected option-is-some-and on line 50");
        assert!(f50.needs_clippy);
        assert!(
            f50.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("clippy::unnecessary_map_or")),
            "C3 rule under related #[expect] must expose exact lint name in check_condition: {:?}",
            f50.check_condition
        );

        // 5. Line 55 (`NonZeroU32::new(16).unwrap() == x` as tail expr): parenthesized `(const { ... })`!
        let f55 = out
            .findings
            .iter()
            .find(|f| f.rule_id == "nonzero-const-block" && f.start.line == 55)
            .expect("expected nonzero-const-block on line 55");
        assert_eq!(
            f55.suggested_replacement.as_deref(),
            Some("(const { NonZeroU32::new(16).unwrap() })")
        );
        assert_eq!(f55.applicability, Some(Applicability::MachineApplicable));
    }

    #[test]
    fn bool_ok_or_handles_nested_if_let_inside_closure_and_block_conditions() {
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let rules = vec![builtin_rule("bool-ok-or")];
        let src = r#"
pub fn closure_cond(items: &[Option<i32>]) -> Result<(), &'static str> {
    if items.iter().any(|x| if let Some(v) = x { *v > 0 } else { false }) {
        Ok(())
    } else {
        Err("bad")
    }
}

pub fn block_cond(opt: Option<i32>) -> Result<(), &'static str> {
    if { if let Some(v) = opt { v > 0 } else { false } } {
        Ok(())
    } else {
        Err("bad")
    }
}

pub fn direct_if_let_negative(opt: Option<i32>) -> Result<(), &'static str> {
    if let Some(_v) = opt { Ok(()) } else { Err("bad") }
}

pub fn let_chain_negative(flag: bool, opt: Option<i32>) -> Result<(), &'static str> {
    if flag && let Some(_v) = opt { Ok(()) } else { Err("bad") }
}
"#;
        let out = scan_file_default(src, &fc, &rules);
        let lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
        assert_eq!(
            lines,
            vec![3, 11],
            "nested `if let` inside closure/block condition must still match `bool-ok-or`, while direct `if let` / let-chain must not: {:?}",
            out.findings
        );
    }

    #[test]
    fn lazy_float_split_preserves_exact_parse_error_counts_for_tuples_and_invalid_floats() {
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let rules = [builtin_rule("duration-units")];
        let scope = ();

        let valid_tuple = "pub fn tuple_chain(t: ((i32, i32),)) -> i32 { t.0.1 }\n";
        let dual_valid = scan_file_dual(
            valid_tuple,
            &fc,
            &[&rules[0]],
            &[],
            &scope,
            ScanFileOptions { eager_stats: false },
            false,
        );
        assert_eq!(dual_valid.stats.parse_errors, 0);
        assert!(dual_valid.active_findings.is_empty());

        let invalid_float = "pub fn bad(x: i32) { let _ = x.1e0; }\n";
        let dual_bad = scan_file_dual(
            invalid_float,
            &fc,
            &[&rules[0]],
            &[],
            &scope,
            ScanFileOptions { eager_stats: false },
            false,
        );
        assert_eq!(dual_bad.stats.parse_errors, 1);
    }
}
