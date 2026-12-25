//! Thread-safe single-file modernization scan engine (`scan_file` / `scan_file_dual`),
//! token-prefiltered `SyntaxKind` dispatch table, `Applicability` classification, 2-step
//! replacement validation, and conflict resolution.

pub(crate) mod admission;
mod coord;
mod eval;
#[cfg(test)]
mod tests;

pub(crate) use coord::CoordMapper;
pub(crate) use eval::{
    LineTraceInput, subtree_has_escaping_control_flow, trace_rule_rejects_on_line,
};

use eval::{LineIndexSlot, TreeScanEnv, scan_syntax_tree};

use crate::conflicts::resolve_file_conflicts;
use crate::context::{FileContext, SemverPosition, TargetKind, check_in_const};
use crate::docs::{DocScanInput, DocScanStats, for_each_doc_block_lazy};
use crate::fragments::{
    ExtractedFragment, FragmentExtractOpts, FragmentScratch, FragmentSourceKind, FragmentStats,
    FragmentTreeInput, MAX_FRAGMENT_DEPTH, for_each_fragment_in_tree_with_opts,
};
use crate::inventory::{CrateTier, RustMinorVersion};
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, CompiledRule, Confidence, RuleDefault, RuleStatus,
    SemverImpact, VerifiedBy,
};
use crate::rules::{
    CompiledDetectorFilter, DepGate, GreenMethodInfo, LazyFileScope, MethodShape, RuleSpec,
    compiled_detector_filter, filter_ident_table,
};
use crate::scope::{ExternalAliasSummary, ModuleScopeSummary, ParentScopeLoader};
use crate::syntax_adapter::{
    FragmentFilter, GreenDecision, GreenNodeView, GreenTokenSummaryData, LineCol, LineIndex,
    MAX_AST_DEPTH, ParsedSource, RustEdition, SkeletonFlags, SyntaxKind, SyntaxNode, TextRange,
    Utf8BomText, green_masks, parse_source_file_lazy, walk_green_matching,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::cmp::Reverse;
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
    /// `unused_imports` downgrading across multiple findings, macro fragments, and doc examples).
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

impl FileScanStats {
    fn apply_fragment_stats(&mut self, fs: &FragmentStats) {
        self.skipped_macro_defs = fs.skipped_macro_defs;
        self.budget_skipped_macros = fs.budget_skipped_macros;
        self.macro_calls_seen = fs.macro_calls_seen;
        self.macro_fragments_parsed = fs.macro_fragments_parsed;
        self.macros_with_unparsed_tokens = fs.macros_with_unparsed_tokens;
        self.attr_fragments_parsed = fs.attr_fragments_parsed;
    }

    fn apply_doc_stats(&mut self, ds: &DocScanStats) {
        self.doc_blocks_seen = ds.doc_blocks_seen;
        self.doc_blocks_parsed = ds.doc_blocks_parsed;
        self.doc_blocks_skipped_compile_fail = ds.doc_blocks_skipped_compile_fail;
    }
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

/// Reusable single-parse bundle (`ParsedSource` + `FileTokenSummary`) shared across multiple scans
/// of the same file (used by `explain/why.rs` to eliminate redundant full parses).
pub(crate) struct ParsedFileInput {
    pub(crate) parsed: ParsedSource,
    pub(crate) summary: FileTokenSummary,
}

/// Parses a Rust source file once and builds its green-tree `FileTokenSummary`.
pub(crate) fn parse_file_once(
    bom: Utf8BomText<'_>,
    edition: RustEdition,
    collect_string_ranges: bool,
) -> ParsedFileInput {
    let (lazy, green_summary) = parse_source_file_lazy(
        bom.body,
        edition,
        collect_string_ranges,
        filter_ident_table(),
    );
    let parsed = lazy.materialize_green();
    let summary = FileTokenSummary::from_green_data(green_summary);
    ParsedFileInput { parsed, summary }
}

/// Cross-module scope loader and precomputed alias summary paired for one file scan.
#[derive(Clone, Copy)]
pub(crate) struct ScopeScanEnv<'a> {
    pub(crate) parent_loader: &'a dyn ParentScopeLoader,
    pub(crate) external_aliases: ExternalAliasSummary,
}

/// Convenience entry point using `()` (`ParentScopeLoader`).
pub fn scan_file_default(
    raw_text: &str,
    file_ctx: &FileContext,
    rules: &[CompiledRule],
) -> ScanFileOutput {
    let refs: Vec<&CompiledRule> = rules.iter().collect();
    let dual = scan_file_dual(
        raw_text,
        file_ctx,
        &refs,
        &[],
        ScopeScanEnv {
            parent_loader: &(),
            external_aliases: ExternalAliasSummary::NONE,
        },
        ScanFileOptions::default(),
        false,
    );
    ScanFileOutput {
        findings: dual.active_findings,
        stats: dual.stats,
    }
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
    let dual = scan_file_dual(
        raw_text,
        file_ctx,
        &refs,
        &[],
        ScopeScanEnv {
            parent_loader,
            external_aliases: ExternalAliasSummary::ALL,
        },
        opts,
        false,
    );
    ScanFileOutput {
        findings: dual.active_findings,
        stats: dual.stats,
    }
}

enum ParseState<L> {
    Lazy(L),
    Materialized(ParsedSource),
}

/// Single-pass dual-slice entry point evaluating `active_rules` and `off_by_default_rules`
/// over one AST parse, one zero-red-node green `FileTokenSummary`, and one AST/fragment/doctest traversal.
pub(crate) fn scan_file_dual(
    raw_text: &str,
    file_ctx: &FileContext,
    active_rules: &[&CompiledRule],
    off_by_default_rules: &[&CompiledRule],
    scope_env: ScopeScanEnv<'_>,
    opts: ScanFileOptions,
    collect_string_ranges: bool,
) -> DualScanFileOutput {
    let bom = Utf8BomText::new(raw_text);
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
    let body_may_have_msrv_attr = body_may_contain_msrv_attr(bom.body, &main_token_summary);
    let has_msrv_attr_in_tree = file_has_msrv_attr(file_ctx, body_may_have_msrv_attr);
    let base_max_msrv = file_ctx.base_max_msrv();
    let any_rule_above_base_msrv = active_rules
        .iter()
        .chain(off_by_default_rules.iter())
        .any(|r| r.meta.since > base_max_msrv);

    let mut parse_state = ParseState::Lazy(lazy_parsed);
    let max_tree_msrv = if body_may_have_msrv_attr && any_rule_above_base_msrv {
        let p = match parse_state {
            ParseState::Materialized(p) => p,
            ParseState::Lazy(lazy) => {
                let p = lazy.materialize_green();
                stats.parse_errors = p.error_count;
                p
            }
        };
        let msrv = file_ctx.max_possible_msrv_in_tree(&p.root);
        parse_state = ParseState::Materialized(p);
        msrv
    } else {
        base_max_msrv
    };

    let (eligible_active, eligible_off) =
        filter_eligible_rules(active_rules, off_by_default_rules, file_ctx, max_tree_msrv);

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

    let (main_dispatch, frag_dispatch_opt) = build_file_dispatches(
        &eligible_active,
        &eligible_off,
        file_ctx,
        &main_token_summary,
        scope_env.external_aliases,
    );
    let frag_dispatch_ref = frag_dispatch_opt.as_ref().unwrap_or(&main_dispatch);
    let should_extract_docs = opts.eager_stats
        || (main_token_summary.has_fenced_doc_comment
            && (!eligible_active.is_empty() || !eligible_off.is_empty()));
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

    let parsed = match parse_state {
        ParseState::Materialized(p) => p,
        ParseState::Lazy(lazy) => {
            let p = lazy.materialize_green();
            stats.parse_errors = p.error_count;
            p
        }
    };

    scan_materialized_file_dual(
        MaterializedScanInput {
            raw_text,
            bom,
            parsed: &parsed,
            main_token_summary: &main_token_summary,
            file_ctx,
            eligible_active: &eligible_active,
            eligible_off: &eligible_off,
            main_dispatch: &main_dispatch,
            frag_dispatch_ref,
            has_msrv_attr_in_tree,
            should_extract_docs,
            should_extract_frags,
            parent_loader: scope_env.parent_loader,
            external_aliases: scope_env.external_aliases,
            opts,
        },
        stats,
        string_literal_disk_ranges,
    )
}

/// Scans an already-parsed `ParsedFileInput` without re-lexing or re-parsing (used by `why`).
pub(crate) fn scan_parsed_file_dual(
    raw_text: &str,
    parsed_input: &ParsedFileInput,
    file_ctx: &FileContext,
    active_rules: &[&CompiledRule],
    off_by_default_rules: &[&CompiledRule],
    scope_env: ScopeScanEnv<'_>,
    opts: ScanFileOptions,
) -> DualScanFileOutput {
    let bom = Utf8BomText::new(raw_text);
    let stats = FileScanStats {
        parse_errors: parsed_input.parsed.error_count,
        ..FileScanStats::default()
    };
    let body_may_have_msrv_attr = body_may_contain_msrv_attr(bom.body, &parsed_input.summary);
    let has_msrv_attr_in_tree = file_has_msrv_attr(file_ctx, body_may_have_msrv_attr);
    let base_max_msrv = file_ctx.base_max_msrv();
    let any_rule_above_base_msrv = active_rules
        .iter()
        .chain(off_by_default_rules.iter())
        .any(|r| r.meta.since > base_max_msrv);
    let max_tree_msrv = if body_may_have_msrv_attr && any_rule_above_base_msrv {
        file_ctx.max_possible_msrv_in_tree(&parsed_input.parsed.root)
    } else {
        base_max_msrv
    };

    let (eligible_active, eligible_off) =
        filter_eligible_rules(active_rules, off_by_default_rules, file_ctx, max_tree_msrv);
    if eligible_active.is_empty() && eligible_off.is_empty() && !opts.eager_stats {
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index: None,
            file_scope: None,
            string_literal_disk_ranges: Vec::new(),
        };
    }

    let (main_dispatch, frag_dispatch_opt) = build_file_dispatches(
        &eligible_active,
        &eligible_off,
        file_ctx,
        &parsed_input.summary,
        scope_env.external_aliases,
    );
    let frag_dispatch_ref = frag_dispatch_opt.as_ref().unwrap_or(&main_dispatch);
    let should_extract_docs = opts.eager_stats
        || (parsed_input.summary.has_fenced_doc_comment
            && (!eligible_active.is_empty() || !eligible_off.is_empty()));
    let should_extract_frags = opts.eager_stats
        || (!frag_dispatch_ref.is_empty() && parsed_input.summary.has_macro_or_attr_tt);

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
            string_literal_disk_ranges: Vec::new(),
        };
    }

    scan_materialized_file_dual(
        MaterializedScanInput {
            raw_text,
            bom,
            parsed: &parsed_input.parsed,
            main_token_summary: &parsed_input.summary,
            file_ctx,
            eligible_active: &eligible_active,
            eligible_off: &eligible_off,
            main_dispatch: &main_dispatch,
            frag_dispatch_ref,
            has_msrv_attr_in_tree,
            should_extract_docs,
            should_extract_frags,
            parent_loader: scope_env.parent_loader,
            external_aliases: scope_env.external_aliases,
            opts,
        },
        stats,
        Vec::new(),
    )
}

#[inline]
pub(crate) fn body_may_contain_msrv_attr(body: &str, summary: &FileTokenSummary) -> bool {
    summary.has_node_kind(SyntaxKind::ATTR)
        && summary.has_msrv_attr_ident
        && (body.contains("rustversion") || body.contains("clippy"))
}

#[inline]
fn file_has_msrv_attr(file_ctx: &FileContext, body_may_have_msrv_attr: bool) -> bool {
    body_may_have_msrv_attr
        || file_ctx.inherited.rustversion_floor.is_some()
        || file_ctx.inherited.rustversion_ceiling.is_some()
        || file_ctx.inherited.clippy_msrv.is_some()
}

fn filter_eligible_rules<'a>(
    active_rules: &[&'a CompiledRule],
    off_by_default_rules: &[&'a CompiledRule],
    file_ctx: &FileContext,
    max_tree_msrv: RustMinorVersion,
) -> (Vec<&'a CompiledRule>, Vec<&'a CompiledRule>) {
    let eligible_active = active_rules
        .iter()
        .copied()
        .filter(|r| admission::admit_ast_rule_for_file(&r.meta, file_ctx, max_tree_msrv).is_ok())
        .collect();
    let eligible_off = off_by_default_rules
        .iter()
        .copied()
        .filter(|r| admission::admit_ast_rule_for_file(&r.meta, file_ctx, max_tree_msrv).is_ok())
        .collect();
    (eligible_active, eligible_off)
}

#[derive(Clone, Copy)]
struct DispatchTarget {
    edition: RustEdition,
    target_kind: TargetKind,
    prune_by_node_kinds: bool,
}

fn build_file_dispatches<'a>(
    eligible_active: &[&'a CompiledRule],
    eligible_off: &[&'a CompiledRule],
    file_ctx: &FileContext,
    summary: &FileTokenSummary,
    external_aliases: ExternalAliasSummary,
) -> (DispatchTable<'a>, Option<DispatchTable<'a>>) {
    let main_dispatch = DispatchTable::build_dual(
        eligible_active,
        eligible_off,
        file_ctx,
        DispatchTarget {
            edition: file_ctx.edition,
            target_kind: file_ctx.target_kind,
            prune_by_node_kinds: true,
        },
        summary,
        external_aliases,
    );
    let frag_dispatch_opt = if summary.has_macro_or_attr_tt {
        Some(DispatchTable::build_dual(
            eligible_active,
            eligible_off,
            file_ctx,
            DispatchTarget {
                edition: file_ctx.edition,
                target_kind: file_ctx.target_kind,
                prune_by_node_kinds: false,
            },
            summary,
            external_aliases,
        ))
    } else {
        None
    };
    (main_dispatch, frag_dispatch_opt)
}

struct MaterializedScanInput<'a> {
    raw_text: &'a str,
    bom: Utf8BomText<'a>,
    parsed: &'a ParsedSource,
    main_token_summary: &'a FileTokenSummary,
    file_ctx: &'a FileContext,
    eligible_active: &'a [&'a CompiledRule],
    eligible_off: &'a [&'a CompiledRule],
    main_dispatch: &'a DispatchTable<'a>,
    frag_dispatch_ref: &'a DispatchTable<'a>,
    has_msrv_attr_in_tree: bool,
    should_extract_docs: bool,
    should_extract_frags: bool,
    parent_loader: &'a dyn ParentScopeLoader,
    external_aliases: ExternalAliasSummary,
    opts: ScanFileOptions,
}

fn scan_materialized_file_dual(
    input: MaterializedScanInput<'_>,
    mut stats: FileScanStats,
    string_literal_disk_ranges: Vec<Range<usize>>,
) -> DualScanFileOutput {
    let line_index: OnceCell<LineIndex> = OnceCell::new();
    let frag_filter = input.frag_dispatch_ref.fragment_filter();
    let frag_opts = input.frag_dispatch_ref.fragment_extract_opts(&frag_filter);

    if input.eligible_active.is_empty() && input.eligible_off.is_empty() {
        if input.should_extract_docs {
            let mut doc_stats = DocScanStats::default();
            for_each_doc_block_lazy(
                DocScanInput {
                    file_root: &input.parsed.root,
                    fenced_spans: &input.main_token_summary.fenced_doc_spans,
                    target_edition: input.file_ctx.edition,
                    ident_table: filter_ident_table(),
                    eager_stats: input.opts.eager_stats,
                },
                &mut doc_stats,
                |_, _| false,
                |_, _| None::<()>,
                |_, ()| {},
            );
            stats.apply_doc_stats(&doc_stats);
        }
        if input.should_extract_frags {
            let mut seen_frag_spans: FxHashSet<(usize, usize)> = FxHashSet::default();
            let mut frag_stats = FragmentStats::default();
            for_each_nested_fragment_with_opts(
                FragmentTreeInput {
                    root: &input.parsed.root,
                    src: input.bom.body,
                    body_base: 0,
                    edition: input.file_ctx.edition,
                },
                &mut seen_frag_spans,
                &mut frag_stats,
                frag_opts,
                &mut |_| {},
            );
            stats.apply_fragment_stats(&frag_stats);
        }
        stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&input.parsed.root);
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index: None,
            file_scope: None,
            string_literal_disk_ranges,
        };
    }

    let cached_scope = input
        .parent_loader
        .get_cached_file_scope(&input.file_ctx.display_path);
    let has_ext_parent = cached_scope.is_none()
        && input
            .parent_loader
            .has_external_parent(&input.file_ctx.display_path);
    let file_scope = LazyFileScope::new(
        &input.parsed.root,
        &input.file_ctx.display_path,
        has_ext_parent,
        cached_scope,
    )
    .with_tree_hints(
        input.main_token_summary.has_node_kind(SyntaxKind::ENUM),
        input.main_token_summary.has_node_kind(SyntaxKind::STATIC),
    );

    let mut raw_active_findings: Vec<Finding> = Vec::new();
    let mut raw_off_findings: Vec<Finding> = Vec::new();
    let hidden_by_env_tier = std::cell::Cell::new(0usize);

    if !input.main_dispatch.is_empty() {
        let coord = CoordMapper::Main { bom: input.bom };
        let env = TreeScanEnv {
            raw_text: input.raw_text,
            tree_text: input.bom.body,
            line_index: LineIndexSlot::Lazy(&line_index),
            file_ctx: input.file_ctx,
            edition: input.file_ctx.edition,
            has_msrv_attr_in_tree: input.has_msrv_attr_in_tree,
            file_scope: &file_scope,
            parent_loader: input.parent_loader,
            coord: &coord,
            hidden_by_env_tier: &hidden_by_env_tier,
        };
        stats.skipped_deep_subtrees += scan_syntax_tree(
            &input.parsed.root,
            input.main_dispatch,
            &env,
            &mut raw_active_findings,
            &mut raw_off_findings,
        );
    } else if input.opts.eager_stats {
        stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&input.parsed.root);
    }

    if input.should_extract_frags {
        let mut seen_frag_spans: FxHashSet<(usize, usize)> = FxHashSet::default();
        let mut frag_stats = FragmentStats::default();
        let root_tree = FragmentTreeInput {
            root: &input.parsed.root,
            src: input.bom.body,
            body_base: 0,
            edition: input.file_ctx.edition,
        };
        if !input.frag_dispatch_ref.is_empty() {
            for_each_nested_fragment_with_opts(
                root_tree,
                &mut seen_frag_spans,
                &mut frag_stats,
                frag_opts,
                &mut |frag| {
                    let coord = CoordMapper::Fragment {
                        bom: input.bom,
                        body_offset: frag.body_offset,
                        host_main_node: &frag.host_node,
                        intermediate_hosts: &frag.intermediate_hosts,
                        intermediate_host_offsets: &frag.intermediate_host_offsets,
                        source_kind: &frag.source_kind,
                        inherited_in_const: frag.inherited_in_const,
                    };
                    let frag_src = input.bom.body.get(frag.body_offset..).unwrap_or("");
                    let env = TreeScanEnv {
                        raw_text: input.raw_text,
                        tree_text: frag_src,
                        line_index: LineIndexSlot::Lazy(&line_index),
                        file_ctx: input.file_ctx,
                        edition: input.file_ctx.edition,
                        has_msrv_attr_in_tree: input.has_msrv_attr_in_tree,
                        file_scope: &file_scope,
                        parent_loader: input.parent_loader,
                        coord: &coord,
                        hidden_by_env_tier: &hidden_by_env_tier,
                    };
                    stats.skipped_deep_subtrees += scan_syntax_tree(
                        &frag.root,
                        input.frag_dispatch_ref,
                        &env,
                        &mut raw_active_findings,
                        &mut raw_off_findings,
                    );
                },
            );
        } else {
            for_each_nested_fragment_with_opts(
                root_tree,
                &mut seen_frag_spans,
                &mut frag_stats,
                frag_opts,
                &mut |_| {},
            );
        }
        stats.apply_fragment_stats(&frag_stats);
    }

    let mut active_findings = resolve_file_conflicts(raw_active_findings);
    downgrade_collective_unused_imports(&mut active_findings, &input.parsed.root);

    let mut doc_active_findings: Vec<Finding> = Vec::new();
    if input.should_extract_docs {
        let mut doc_stats = DocScanStats::default();
        for_each_doc_block_lazy(
            DocScanInput {
                file_root: &input.parsed.root,
                fenced_spans: &input.main_token_summary.fenced_doc_spans,
                target_edition: input.file_ctx.edition,
                ident_table: filter_ident_table(),
                eager_stats: input.opts.eager_stats,
            },
            &mut doc_stats,
            |effective_edition, lex_summary| {
                input
                    .eligible_active
                    .iter()
                    .chain(input.eligible_off.iter())
                    .any(|r| {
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
                    input.eligible_active,
                    input.eligible_off,
                    input.file_ctx,
                    DispatchTarget {
                        edition: effective_edition,
                        target_kind: TargetKind::Test,
                        prune_by_node_kinds: true,
                    },
                    &doc_summary,
                    input.external_aliases,
                );
                let doc_frag_dispatch = if doc_summary.has_macro_or_attr_tt {
                    Some(DispatchTable::build_dual(
                        input.eligible_active,
                        input.eligible_off,
                        input.file_ctx,
                        DispatchTarget {
                            edition: effective_edition,
                            target_kind: TargetKind::Test,
                            prune_by_node_kinds: false,
                        },
                        &doc_summary,
                        input.external_aliases,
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
                let doc_has_msrv_attr = input.has_msrv_attr_in_tree
                    || body_may_contain_msrv_attr(&doc_block.parse_src, &doc_summary);
                let doc_scope_key = format!("{}#doctest", input.file_ctx.display_path);
                let doc_scope = LazyFileScope::new(&doc_block.root, &doc_scope_key, false, None)
                    .with_tree_hints(
                        doc_summary.has_node_kind(SyntaxKind::ENUM),
                        doc_summary.has_node_kind(SyntaxKind::STATIC),
                    );
                let mut doc_raw_active = Vec::new();

                if !doc_dispatch.is_empty() {
                    let coord = CoordMapper::Doc {
                        bom: input.bom,
                        doc_block: &doc_block,
                        extra_tree_offset: 0,
                        frag_host_in_doc: None,
                        intermediate_hosts: &[],
                        intermediate_host_offsets: &[],
                        inherited_in_const: None,
                    };
                    let env = TreeScanEnv {
                        raw_text: input.raw_text,
                        tree_text: &doc_block.parse_src,
                        line_index: LineIndexSlot::Lazy(&line_index),
                        file_ctx: input.file_ctx,
                        edition: doc_block.effective_edition,
                        has_msrv_attr_in_tree: doc_has_msrv_attr,
                        file_scope: &doc_scope,
                        parent_loader: input.parent_loader,
                        coord: &coord,
                        hidden_by_env_tier: &hidden_by_env_tier,
                    };
                    stats.skipped_deep_subtrees += scan_syntax_tree(
                        &doc_block.root,
                        &doc_dispatch,
                        &env,
                        &mut doc_raw_active,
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
                        FragmentTreeInput {
                            root: &doc_block.root,
                            src: &doc_block.parse_src,
                            body_base: 0,
                            edition: doc_block.effective_edition,
                        },
                        &mut doc_seen_spans,
                        &mut dummy_frag_stats,
                        doc_frag_opts,
                        &mut |dfrag| {
                            let frag_coord = CoordMapper::Doc {
                                bom: input.bom,
                                doc_block: &doc_block,
                                extra_tree_offset: dfrag.body_offset,
                                frag_host_in_doc: Some(&dfrag.host_node),
                                intermediate_hosts: &dfrag.intermediate_hosts,
                                intermediate_host_offsets: &dfrag.intermediate_host_offsets,
                                inherited_in_const: dfrag.inherited_in_const,
                            };
                            let frag_src =
                                doc_block.parse_src.get(dfrag.body_offset..).unwrap_or("");
                            let frag_env = TreeScanEnv {
                                raw_text: input.raw_text,
                                tree_text: frag_src,
                                line_index: LineIndexSlot::Lazy(&line_index),
                                file_ctx: input.file_ctx,
                                edition: doc_block.effective_edition,
                                has_msrv_attr_in_tree: doc_has_msrv_attr,
                                file_scope: &doc_scope,
                                parent_loader: input.parent_loader,
                                coord: &frag_coord,
                                hidden_by_env_tier: &hidden_by_env_tier,
                            };
                            stats.skipped_deep_subtrees += scan_syntax_tree(
                                &dfrag.root,
                                dfd,
                                &frag_env,
                                &mut doc_raw_active,
                                &mut raw_off_findings,
                            );
                        },
                    );
                }

                if !doc_raw_active.is_empty() {
                    let mut doc_resolved = resolve_file_conflicts(doc_raw_active);
                    downgrade_collective_unused_imports(&mut doc_resolved, &doc_block.root);
                    doc_active_findings.extend(doc_resolved);
                }
            },
        );
        stats.apply_doc_stats(&doc_stats);
    }

    if !doc_active_findings.is_empty() {
        active_findings.extend(doc_active_findings);
        active_findings.sort_by(|a, b| {
            a.byte_range
                .start
                .cmp(&b.byte_range.start)
                .then_with(|| Reverse(a.byte_range.end).cmp(&Reverse(b.byte_range.end)))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
    }

    stats.hidden_by_env_tier = hidden_by_env_tier.get();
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

/// Checks whether the collective set of replacement findings in `scope_tree_root` (`parsed.root`
/// for main AST + macro fragments, or `doc_block.root` for a fenced rustdoc example) eliminates
/// every remaining reference to a local `use` import.
///
/// Runs two passes:
/// 1. `MachineApplicable`-only pass: downgrades `MachineApplicable` findings to `MaybeIncorrect`
///    only when applying the `MachineApplicable` subset alone leaves an import unused (preserving
///    `--fix` soundness when a sibling `MaybeIncorrect` finding still references the import).
/// 2. All-replacements pass: appends the unused-import note to already-non-`MachineApplicable`
///    findings (including `DocExample` blocks) without downgrading any `MachineApplicable` finding.
fn downgrade_collective_unused_imports(findings: &mut [Finding], scope_tree_root: &SyntaxNode) {
    apply_collective_unused_import_pass(findings, scope_tree_root, true);
    apply_collective_unused_import_pass(findings, scope_tree_root, false);
}

fn apply_collective_unused_import_pass(
    findings: &mut [Finding],
    scope_tree_root: &SyntaxNode,
    machine_only: bool,
) {
    let any_candidates = findings.iter().any(|f| {
        f.suggested_replacement.is_some()
            && (!machine_only || f.applicability == Some(Applicability::MachineApplicable))
            && f.removed_import_uses
                .iter()
                .any(|r| r.scope_tree_range.is_some())
    });
    if !any_candidates {
        return;
    }

    struct ImportRemovalGroup {
        scope_root: SyntaxNode,
        entries: Vec<(usize, TextRange, bool)>,
    }

    let root_end = scope_tree_root.text_range().end();
    let mut groups: std::collections::BTreeMap<(usize, usize, String), ImportRemovalGroup> =
        std::collections::BTreeMap::new();

    for (idx, f) in findings.iter().enumerate() {
        if f.suggested_replacement.is_none()
            || f.removed_import_uses.is_empty()
            || (machine_only && f.applicability != Some(Applicability::MachineApplicable))
        {
            continue;
        }
        for rem in &f.removed_import_uses {
            let Some(tree_range) = rem.scope_tree_range else {
                continue;
            };
            if tree_range.start() >= tree_range.end() || tree_range.end() > root_end {
                continue;
            }
            let anchor = match scope_tree_root.covering_element(tree_range) {
                crate::syntax_adapter::NodeOrToken::Node(n) => n,
                crate::syntax_adapter::NodeOrToken::Token(t) => match t.parent() {
                    Some(p) => p,
                    None => continue,
                },
            };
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
                .push((idx, tree_range, rem.require_path_qualifier));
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
            if machine_only {
                if f.applicability == Some(Applicability::MachineApplicable) {
                    f.applicability = Some(Applicability::MaybeIncorrect);
                    f.confidence = Confidence::Check;
                    if f.verified_by.is_none() {
                        f.verified_by = Some(VerifiedBy::Build);
                    }
                }
            } else if f.applicability == Some(Applicability::MachineApplicable) {
                continue;
            } else {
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

pub(super) fn for_each_nested_fragment_with_opts(
    tree: FragmentTreeInput<'_>,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
    opts: FragmentExtractOpts<'_>,
    on_fragment: &mut impl FnMut(ExtractedFragment),
) {
    #[derive(Clone, Copy)]
    struct RecurseCfg<'a> {
        src: &'a str,
        edition: RustEdition,
        opts: FragmentExtractOpts<'a>,
    }

    fn recurse_children(
        parent: &ExtractedFragment,
        depth: usize,
        cfg: RecurseCfg<'_>,
        seen_spans: &mut FxHashSet<(usize, usize)>,
        stats: &mut FragmentStats,
        on_fragment: &mut impl FnMut(ExtractedFragment),
    ) {
        if !parent.has_nested_macro_or_attr || depth + 1 >= MAX_FRAGMENT_DEPTH {
            return;
        }
        let frag_src = cfg.src.get(parent.body_offset..).unwrap_or("");
        let mut nested_stats = FragmentStats::default();
        let mut nested_scratch = FragmentScratch::new();
        for_each_fragment_in_tree_with_opts(
            FragmentTreeInput {
                root: &parent.root,
                src: frag_src,
                body_base: parent.body_offset,
                edition: cfg.edition,
            },
            seen_spans,
            &mut nested_stats,
            cfg.opts,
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
                nf.intermediate_host_offsets = parent.intermediate_host_offsets.clone();
                nf.intermediate_host_offsets.push(parent.body_offset);
                nf.source_kind = propagate_nested_source_kind(&parent.source_kind, &nf.source_kind);
                nf.host_node = parent.host_node.clone();

                let mut child_stats = FragmentStats::default();
                recurse_children(&nf, depth + 1, cfg, seen, &mut child_stats, on_fragment);
                stats.merge(&child_stats);
                on_fragment(nf);
            },
        );
        stats.merge(&nested_stats);
    }

    let cfg = RecurseCfg {
        src: tree.src,
        edition: tree.edition,
        opts,
    };
    let mut top_scratch = FragmentScratch::new();
    for_each_fragment_in_tree_with_opts(
        tree,
        seen_spans,
        stats,
        opts,
        &mut top_scratch,
        |frag, seen, top_stats| {
            recurse_children(&frag, 0, cfg, seen, top_stats, on_fragment);
            on_fragment(frag);
        },
    );
}

fn is_dbg_macro_name(name: &str) -> bool {
    name == "dbg" || name.ends_with("::dbg")
}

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

pub(crate) struct FileTokenSummary {
    ident_bits: [u64; 8],
    token_kinds: [u64; 8],
    node_kinds: [u64; 8],
    pub(crate) has_macro_or_attr_tt: bool,
    pub(crate) has_fenced_doc_comment: bool,
    pub(crate) has_msrv_attr_ident: bool,
    pub(crate) has_named_use_alias: bool,
    pub(crate) has_scope_type_alias: bool,
    pub(crate) has_cross_module_ref: bool,
    pub(crate) string_token_ranges: Vec<TextRange>,
    pub(crate) fenced_doc_spans: Vec<(u32, u32)>,
}

impl FileTokenSummary {
    #[inline]
    pub(crate) fn from_green_data(g: GreenTokenSummaryData) -> Self {
        Self {
            ident_bits: g.ident_bits,
            token_kinds: g.token_kinds,
            node_kinds: g.node_kinds,
            has_macro_or_attr_tt: g.has_macro_or_attr_tt,
            has_fenced_doc_comment: g.has_fenced_doc_comment,
            has_msrv_attr_ident: g.has_msrv_attr_ident,
            has_named_use_alias: g.has_named_use_alias,
            has_scope_type_alias: g.has_scope_type_alias,
            has_cross_module_ref: g.has_cross_module_ref,
            string_token_ranges: g.string_token_ranges,
            fenced_doc_spans: g.fenced_doc_spans,
        }
    }

    #[inline]
    pub(crate) fn has_use_alias(&self, prune_by_node_kinds: bool) -> bool {
        if prune_by_node_kinds {
            self.has_named_use_alias
        } else {
            self.has_named_use_alias
                || ((self.has_token_kind(SyntaxKind::USE_KW)
                    || self.has_token_kind(SyntaxKind::EXTERN_KW))
                    && self.has_token_kind(SyntaxKind::AS_KW))
        }
    }

    #[inline]
    pub(crate) fn has_type_or_use_alias(&self, prune_by_node_kinds: bool) -> bool {
        if prune_by_node_kinds {
            self.has_named_use_alias || self.has_scope_type_alias
        } else {
            self.has_use_alias(false) || self.has_token_kind(SyntaxKind::TYPE_KW)
        }
    }

    #[inline]
    pub(crate) fn may_reference_external_module(
        &self,
        edition: RustEdition,
        prune_by_node_kinds: bool,
    ) -> bool {
        let ed2015_ref = edition == RustEdition::Edition2015
            && (self.has_token_kind(SyntaxKind::USE_KW) || self.has_token_kind(SyntaxKind::COLON2));
        if prune_by_node_kinds {
            self.has_cross_module_ref || ed2015_ref
        } else {
            self.has_cross_module_ref
                || ed2015_ref
                || self.has_token_kind(SyntaxKind::SUPER_KW)
                || self.has_token_kind(SyntaxKind::CRATE_KW)
                || self.has_token_kind(SyntaxKind::MOD_KW)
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
            None => true,
        }
    }

    #[inline]
    pub(crate) fn passes_compiled_filter_bits(
        &self,
        filter: &CompiledDetectorFilter,
        ident_bits: &[u64; 8],
        target_kind: TargetKind,
    ) -> bool {
        filter.passes_bits(&self.token_kinds, ident_bits, target_kind)
    }

    #[inline]
    pub(crate) fn passes_rule_spec_with_aliases(
        &self,
        spec: &'static RuleSpec,
        target_kind: TargetKind,
        ext_aliases: ExternalAliasSummary,
    ) -> bool {
        let cf = compiled_detector_filter(spec);
        let (allows_use, allows_type) = rule_external_alias_filter_mode(spec);
        if allows_use {
            let bits = ext_aliases.effective_ident_bits(&self.ident_bits, allows_type);
            self.passes_compiled_filter_bits(&cf, &bits, target_kind)
        } else {
            self.passes_compiled_filter_bits(&cf, &self.ident_bits, target_kind)
        }
    }

    pub(crate) fn string_literal_disk_ranges(&self, bom: Utf8BomText<'_>) -> Vec<Range<usize>> {
        self.string_token_ranges
            .iter()
            .map(|tr| bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end())))
            .collect()
    }
}

#[inline]
fn rule_external_alias_filter_mode(spec: &RuleSpec) -> (bool, bool) {
    let allows_use = spec.dispatch.widen_on_use_alias
        || matches!(spec.dispatch.deps, DepGate::MacroDepOrIdent { .. });
    let allows_type = spec.dispatch.widen_on_use_alias
        && spec
            .root_kinds
            .iter()
            .any(|&rk| matches!(rk, SyntaxKind::PATH_TYPE | SyntaxKind::STATIC));
    (allows_use, allows_type)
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
    pub(super) kind_mask: u8,
}

impl DispatchEntry<'_> {
    #[inline]
    fn identity(self) -> (usize, bool) {
        (std::ptr::from_ref(self.rule) as usize, self.is_off_probe)
    }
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

    fn build_from_pairs(
        pairs: &[(DispatchEntry<'a>, &'static str)],
        wildcard: Vec<DispatchEntry<'a>>,
    ) -> Self {
        if pairs.is_empty() {
            return Self {
                ranges: Vec::new(),
                entries: Vec::new(),
                wildcard,
            };
        }
        let mut names_order: Vec<&'static str> = Vec::new();
        let mut grouped: Vec<Vec<DispatchEntry<'a>>> = Vec::new();
        for &(entry, name) in pairs {
            if let Some(idx) = names_order.iter().position(|&k| k == name) {
                let bucket = &mut grouped[idx];
                if !bucket.iter().any(|e| e.identity() == entry.identity()) {
                    bucket.push(entry);
                }
            } else {
                names_order.push(name);
                grouped.push(vec![entry]);
            }
        }
        let total: usize = grouped.iter().map(Vec::len).sum();
        let mut ranges = Vec::with_capacity(names_order.len());
        let mut entries = Vec::with_capacity(total);
        for (name, bucket) in names_order.into_iter().zip(grouped) {
            let start = entries.len() as u16;
            let len = bucket.len() as u16;
            entries.extend(bucket);
            ranges.push((name, start, len));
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
    fn index_of(&self, name: &str) -> Option<usize> {
        let nlen = name.len();
        for (idx, &(k, _, _)) in self.ranges.iter().enumerate() {
            if k.len() == nlen && k == name {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn entries_at(&self, idx: usize) -> &[DispatchEntry<'a>] {
        let (_, start, len) = self.ranges[idx];
        let s = start as usize;
        &self.entries[s..s + len as usize]
    }

    #[inline]
    fn entries_for(&self, name: &str) -> &[DispatchEntry<'a>] {
        let Some(idx) = self.index_of(name) else {
            return &[];
        };
        self.entries_at(idx)
    }
}

#[derive(Clone, Copy)]
enum CompiledMethodGate {
    Always,
    One(MethodShape),
    AnyOf(u16, u16),
}

#[derive(Clone, Copy)]
enum CompiledMacroGate {
    Always,
    AnyTtIdent(u16, u16),
}

/// Contiguous direct-indexed dispatch table (`SyntaxKind as usize -> (start, len)` into `entries`)
/// plus unified 512-byte `kind_masks` and compiled declarative per-method / per-call / per-macro
/// green gates.
pub(super) struct DispatchTable<'a> {
    entries: Vec<DispatchEntry<'a>>,
    ranges: [(u16, u16); DISPATCH_KIND_SLOTS],
    kind_masks: [u8; DISPATCH_KIND_SLOTS],
    methods: NameDispatch<'a>,
    method_gates: Vec<CompiledMethodGate>,
    method_shapes: Vec<MethodShape>,
    calls: NameDispatch<'a>,
    call_allows_bare: Vec<bool>,
    macros: NameDispatch<'a>,
    macro_gates: Vec<CompiledMacroGate>,
    macro_tt_idents: Vec<&'static str>,
}

impl<'a> DispatchTable<'a> {
    fn build_dual(
        active_rules: &[&'a CompiledRule],
        off_rules: &[&'a CompiledRule],
        file_ctx: &FileContext,
        target: DispatchTarget,
        summary: &FileTokenSummary,
        external_aliases: ExternalAliasSummary,
    ) -> Self {
        let DispatchTarget {
            edition,
            target_kind,
            prune_by_node_kinds,
        } = target;
        let has_local_use_alias = summary.has_use_alias(prune_by_node_kinds);
        let has_local_type_or_use_alias = summary.has_type_or_use_alias(prune_by_node_kinds);
        let ext_aliases = if summary.may_reference_external_module(edition, prune_by_node_kinds) {
            external_aliases
        } else {
            ExternalAliasSummary::NONE
        };
        let ext_use_ident_bits = ext_aliases.effective_ident_bits(&summary.ident_bits, false);
        let ext_type_or_use_ident_bits =
            ext_aliases.effective_ident_bits(&summary.ident_bits, true);

        let mut generic_passed: Vec<(DispatchEntry<'a>, SyntaxKind)> = Vec::new();
        let mut kind_masks = [0u8; DISPATCH_KIND_SLOTS];

        let mut method_pairs: Vec<(DispatchEntry<'a>, &'static str)> = Vec::new();
        let mut method_raw_shapes: Vec<(&'static str, MethodShape)> = Vec::new();
        let mut method_wildcard: Vec<DispatchEntry<'a>> = Vec::new();

        let mut call_pairs: Vec<(DispatchEntry<'a>, &'static str)> = Vec::new();
        let mut call_raw_bare: Vec<(&'static str, bool)> = Vec::new();
        let mut call_wildcard: Vec<DispatchEntry<'a>> = Vec::new();

        let mut macro_pairs: Vec<(DispatchEntry<'a>, &'static str)> = Vec::new();
        let mut macro_raw_tt: Vec<(&'static str, Option<&'static str>)> = Vec::new();
        let mut macro_wildcard: Vec<DispatchEntry<'a>> = Vec::new();

        let mut inspect_rule = |rule: &'a CompiledRule, is_off_probe: bool| {
            if let Some(min_ed) = rule.meta.edition
                && edition < min_ed
            {
                return;
            }
            let filter = compiled_detector_filter(rule.spec);
            let (allows_ext_use, allows_ext_type) = rule_external_alias_filter_mode(rule.spec);
            let ident_bits = if allows_ext_type {
                &ext_type_or_use_ident_bits
            } else if allows_ext_use {
                &ext_use_ident_bits
            } else {
                &summary.ident_bits
            };
            if !summary.passes_compiled_filter_bits(&filter, ident_bits, target_kind) {
                return;
            }
            let hints = rule.spec.dispatch;
            let entry = DispatchEntry {
                rule,
                is_off_probe,
                kind_mask: green_masks::WILDCARD,
            };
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
                let kind_allows_use_alias = hints.widen_on_use_alias
                    && matches!(
                        rk,
                        SyntaxKind::CALL_EXPR
                            | SyntaxKind::MACRO_CALL
                            | SyntaxKind::PATH_TYPE
                            | SyntaxKind::STATIC
                    );
                let kind_allows_type_alias = hints.widen_on_use_alias
                    && matches!(rk, SyntaxKind::PATH_TYPE | SyntaxKind::STATIC);
                if !hints.eligible_for_file_with(rk, file_ctx, |id| {
                    summary.has_filter_ident(id)
                        || (kind_allows_use_alias && ext_aliases.may_alias_use_ident(id))
                        || (kind_allows_type_alias && ext_aliases.may_alias_type_ident(id))
                }) {
                    continue;
                }
                match rk {
                    SyntaxKind::METHOD_CALL_EXPR => {
                        if hints.methods.is_empty() {
                            method_wildcard.push(entry);
                        } else {
                            for &md in hints.methods {
                                method_pairs.push((entry, md.name));
                                method_raw_shapes.push((md.name, md.shape));
                            }
                        }
                        continue;
                    }
                    SyntaxKind::CALL_EXPR => {
                        let no_names =
                            hints.call_names.is_empty() && hints.bare_call_names.is_empty();
                        let widen = hints.widen_on_use_alias
                            && !hints.bare_call_names.is_empty()
                            && (has_local_use_alias
                                || hints
                                    .bare_call_names
                                    .iter()
                                    .any(|&name| ext_aliases.may_alias_use_ident(name)));
                        if no_names || widen {
                            call_wildcard.push(entry);
                        } else {
                            for &name in hints.call_names {
                                call_pairs.push((entry, name));
                                call_raw_bare.push((name, false));
                            }
                            for &name in hints.bare_call_names {
                                call_pairs.push((entry, name));
                                call_raw_bare.push((name, true));
                            }
                        }
                        continue;
                    }
                    SyntaxKind::MACRO_CALL => {
                        let macro_has_alias = has_local_use_alias
                            || hints
                                .macros
                                .iter()
                                .any(|md| ext_aliases.may_alias_use_ident(md.name));
                        if hints.macros.is_empty()
                            || hints
                                .deps
                                .widens_macro_dispatch_for_file(file_ctx, macro_has_alias)
                            || (hints.widen_on_use_alias && macro_has_alias)
                        {
                            macro_wildcard.push(entry);
                        } else {
                            for &md in hints.macros {
                                macro_pairs.push((entry, md.name));
                                macro_raw_tt.push((md.name, md.required_tt_ident));
                            }
                        }
                        continue;
                    }
                    _ => {}
                }
                let idx = rk as usize;
                if idx < DISPATCH_KIND_SLOTS {
                    let entry_mask = if rk == SyntaxKind::PATH_TYPE
                        && hints.widen_on_use_alias
                        && (has_local_type_or_use_alias
                            || hints.path_type_matches_alias(
                                |id| ext_aliases.may_alias_type_or_use_ident(id),
                                ext_aliases.has_any_type_or_use_alias(),
                            )) {
                        green_masks::WILDCARD
                    } else {
                        hints.kind_mask_for(rk)
                    };
                    kind_masks[idx] |= entry_mask;
                    generic_passed.push((
                        DispatchEntry {
                            rule,
                            is_off_probe,
                            kind_mask: entry_mask,
                        },
                        rk,
                    ));
                }
            }
        };

        for &r in active_rules {
            inspect_rule(r, false);
        }
        for &r in off_rules {
            inspect_rule(r, true);
        }

        let methods = NameDispatch::build_from_pairs(&method_pairs, method_wildcard);
        let calls = NameDispatch::build_from_pairs(&call_pairs, call_wildcard);
        let macros = NameDispatch::build_from_pairs(&macro_pairs, macro_wildcard);

        if !methods.is_empty() {
            kind_masks[SyntaxKind::METHOD_CALL_EXPR as usize] = green_masks::WILDCARD;
        }
        if !calls.is_empty() {
            kind_masks[SyntaxKind::CALL_EXPR as usize] = green_masks::WILDCARD;
        }
        if !macros.is_empty() {
            kind_masks[SyntaxKind::MACRO_CALL as usize] = green_masks::WILDCARD;
        }

        let mut call_allows_bare = Vec::with_capacity(calls.ranges.len());
        for &(name, _, _) in &calls.ranges {
            let allows_bare = call_raw_bare
                .iter()
                .any(|&(c_name, bare)| c_name == name && bare);
            call_allows_bare.push(allows_bare);
        }

        let mut method_gates = Vec::with_capacity(methods.ranges.len());
        let mut method_shapes = Vec::new();
        for &(name, _, _) in &methods.ranges {
            let start = method_shapes.len();
            let mut is_always = false;
            for &(m_name, shape) in &method_raw_shapes {
                if m_name != name {
                    continue;
                }
                if shape.is_any() {
                    is_always = true;
                    break;
                }
                if !method_shapes[start..].contains(&shape) {
                    method_shapes.push(shape);
                }
            }
            let count = method_shapes.len() - start;
            let gate = if is_always || count == 0 {
                method_shapes.truncate(start);
                CompiledMethodGate::Always
            } else if count == 1 {
                let only = method_shapes[start];
                method_shapes.truncate(start);
                CompiledMethodGate::One(only)
            } else {
                CompiledMethodGate::AnyOf(start as u16, count as u16)
            };
            method_gates.push(gate);
        }

        let mut macro_gates = Vec::with_capacity(macros.ranges.len());
        let mut macro_tt_idents = Vec::new();
        for &(name, _, _) in &macros.ranges {
            let start = macro_tt_idents.len();
            let mut is_always = false;
            for &(m_name, req) in &macro_raw_tt {
                if m_name != name {
                    continue;
                }
                match req {
                    None => {
                        is_always = true;
                        break;
                    }
                    Some(id) => {
                        if !macro_tt_idents[start..].contains(&id) {
                            macro_tt_idents.push(id);
                        }
                    }
                }
            }
            let count = macro_tt_idents.len() - start;
            let gate = if is_always || count == 0 {
                macro_tt_idents.truncate(start);
                CompiledMacroGate::Always
            } else {
                CompiledMacroGate::AnyTtIdent(start as u16, count as u16)
            };
            macro_gates.push(gate);
        }

        let mut ranges = [(0u16, 0u16); DISPATCH_KIND_SLOTS];
        if generic_passed.is_empty() && methods.is_empty() && calls.is_empty() && macros.is_empty()
        {
            return Self {
                entries: Vec::new(),
                ranges,
                kind_masks,
                methods: NameDispatch::empty(),
                method_gates: Vec::new(),
                method_shapes: Vec::new(),
                calls: NameDispatch::empty(),
                call_allows_bare: Vec::new(),
                macros: NameDispatch::empty(),
                macro_gates: Vec::new(),
                macro_tt_idents: Vec::new(),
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
            kind_masks,
            methods,
            method_gates,
            method_shapes,
            calls,
            call_allows_bare,
            macros,
            macro_gates,
            macro_tt_idents,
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
    pub(super) fn call_entries_for_info(
        &self,
        leaf_name: &str,
        is_qualified: bool,
    ) -> &[DispatchEntry<'a>] {
        let Some(idx) = self.calls.index_of(leaf_name) else {
            return &[];
        };
        if is_qualified || self.call_allows_bare[idx] {
            self.calls.entries_at(idx)
        } else {
            &[]
        }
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
    /// active rule in `self`.
    #[cfg(test)]
    #[inline]
    pub(super) fn matches_green(&self, view: GreenNodeView<'_>) -> bool {
        self.match_green_mask(view) != 0
    }

    /// Zero-red-allocation green predicate returning the matched rule bitmask for `view`
    /// (`0` when no active rule can match). Compiled purely from per-rule declarative dispatch hints.
    #[inline]
    pub(super) fn match_green_mask(&self, view: GreenNodeView<'_>) -> u8 {
        let kind = view.kind();
        let idx = kind as usize;
        if idx >= DISPATCH_KIND_SLOTS {
            return 0;
        }
        let mask = self.kind_masks[idx];
        if mask == 0 {
            return 0;
        }
        let hit_or_zero = |ok: bool| if ok { green_masks::WILDCARD } else { 0 };
        let apply_bitmask = |compute: fn(GreenNodeView<'_>) -> u8| -> u8 {
            if mask == green_masks::WILDCARD {
                return u8::MAX;
            }
            let node_mask = compute(view);
            if (mask & green_masks::WILDCARD) != 0 {
                green_masks::WILDCARD | (node_mask & mask)
            } else {
                node_mask & mask
            }
        };
        match kind {
            SyntaxKind::METHOD_CALL_EXPR => {
                if self.methods.has_wildcard() {
                    return green_masks::WILDCARD;
                }
                let Some(name) = view.method_call_name() else {
                    return 0;
                };
                let Some(gate_idx) = self.methods.index_of(name) else {
                    return 0;
                };
                hit_or_zero(match self.method_gates[gate_idx] {
                    CompiledMethodGate::Always => true,
                    CompiledMethodGate::One(shape) => {
                        let Some(raw) = view.method_call_green_info_for_name(name) else {
                            return 0;
                        };
                        debug_assert_eq!(raw.name, name);
                        shape.matches(GreenMethodInfo {
                            recv_peeled_kind: raw.recv_peeled_kind,
                            recv_method_name: raw.recv_method_name,
                            arg_count: raw.arg_count,
                            arg0_peeled_kind: raw.arg0_peeled_kind,
                            arg0_closure_body_is_block: raw.arg0_closure_body_is_block,
                        })
                    }
                    CompiledMethodGate::AnyOf(start, len) => {
                        let Some(raw) = view.method_call_green_info_for_name(name) else {
                            return 0;
                        };
                        debug_assert_eq!(raw.name, name);
                        let info = GreenMethodInfo {
                            recv_peeled_kind: raw.recv_peeled_kind,
                            recv_method_name: raw.recv_method_name,
                            arg_count: raw.arg_count,
                            arg0_peeled_kind: raw.arg0_peeled_kind,
                            arg0_closure_body_is_block: raw.arg0_closure_body_is_block,
                        };
                        let s = start as usize;
                        self.method_shapes[s..s + len as usize]
                            .iter()
                            .any(|shape| shape.matches(info))
                    }
                })
            }
            SyntaxKind::CALL_EXPR => {
                if self.calls.has_wildcard() {
                    return green_masks::WILDCARD;
                }
                hit_or_zero(view.call_expr_leaf_info().is_some_and(|(name, is_qual)| {
                    self.calls
                        .index_of(name)
                        .is_some_and(|ci| is_qual || self.call_allows_bare[ci])
                }))
            }
            SyntaxKind::MACRO_CALL => {
                if self.macros.has_wildcard() {
                    return green_masks::WILDCARD;
                }
                let Some(name) = view.macro_call_leaf_name() else {
                    return 0;
                };
                let Some(gate_idx) = self.macros.index_of(name) else {
                    return 0;
                };
                hit_or_zero(match self.macro_gates[gate_idx] {
                    CompiledMacroGate::Always => true,
                    CompiledMacroGate::AnyTtIdent(start, len) => {
                        let s = start as usize;
                        self.macro_tt_idents[s..s + len as usize]
                            .iter()
                            .any(|&ident| view.macro_call_tt_contains_ident(ident))
                    }
                })
            }
            SyntaxKind::ATTR => apply_bitmask(|v| v.attr_green_mask()),
            SyntaxKind::BIN_EXPR => apply_bitmask(|v| v.bin_expr_green_mask()),
            SyntaxKind::STMT_LIST => apply_bitmask(|v| v.stmt_list_green_mask()),
            SyntaxKind::IF_EXPR => apply_bitmask(|v| v.if_expr_green_mask()),
            SyntaxKind::PATH => apply_bitmask(|v| v.path_green_mask()),
            SyntaxKind::PATH_EXPR => apply_bitmask(|v| v.path_expr_green_mask()),
            SyntaxKind::PATH_TYPE => apply_bitmask(|v| v.path_type_green_mask()),
            SyntaxKind::MATCH_EXPR => apply_bitmask(|v| v.match_expr_green_mask()),
            _ if (mask & green_masks::WILDCARD) != 0 => u8::MAX,
            SyntaxKind::LET_STMT => u8::from(view.let_stmt_is_match_without_else_or_ty()),
            SyntaxKind::CAST_EXPR => u8::from(view.cast_expr_is_ref_to_ptr()),
            SyntaxKind::MATCH_ARM => u8::from(view.match_arm_is_unguarded_if_let_no_else()),
            SyntaxKind::BLOCK_EXPR => u8::from(view.block_expr_is_plain_unsafe_single_call()),
            SyntaxKind::TRY_EXPR => u8::from(view.try_expr_wraps_ok_or_method()),
            _ => u8::MAX,
        }
    }

    #[inline]
    fn has_kind(&self, kind: SyntaxKind) -> bool {
        let idx = kind as usize;
        idx < DISPATCH_KIND_SLOTS && self.kind_masks[idx] != 0
    }

    #[inline]
    fn fragment_filter(&self) -> FragmentFilter<'_> {
        let mut active_kinds_mask = [0u64; 8];
        for (idx, &mask) in self.kind_masks.iter().enumerate() {
            if mask != 0 {
                active_kinds_mask[idx / 64] |= 1u64 << (idx % 64);
            }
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
            skip_atomic_idents: (self.kind_masks[SyntaxKind::PATH_EXPR as usize]
                & !green_masks::PATH_EXPR_QUALIFIED_ONLY)
                == 0
                && !self.has_kind(SyntaxKind::PATH)
                && !self.has_kind(SyntaxKind::NAME_REF),
            skip_attrs: false,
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
