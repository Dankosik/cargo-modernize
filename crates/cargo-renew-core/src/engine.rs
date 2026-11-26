//! Thread-safe single-file modernization scan engine (`scan_file`), 3-stage dispatch table,
//! variant selection, rustc `Applicability` classification, and conflict resolution
//! (`design.md §4.3`–`§4.6`, `T02`).

use crate::conflicts::resolve_file_conflicts;
use crate::context::{
    FileContext, InheritedModContext, NodeEffectiveContext, SemverPosition, TargetKind,
    apply_compact_attr_to_mod_ctx, apply_lint_attr_to_allowed_clippy, check_in_const,
    compact_attr_tokens, compute_node_effective_context, detect_crate_root_env_tier,
};
use crate::detectors::{DetectorCtx, find_detector, run_detector_with_ctx};
use crate::docs::{DocScanStats, ExtractedDocBlock, extract_doc_blocks};
use crate::fingerprint::{compute_scope_chain, compute_structural_sketch};
use crate::fragments::{
    ExtractedFragment, FragmentSourceKind, FragmentStats, MAX_FRAGMENT_DEPTH,
    extract_fragments_from_tree, is_allowlisted_pure_macro,
};
use crate::inventory::{CrateTier, RustMinorVersion};
use crate::matcher::{RawMatch, SkeletonFlags, match_edition_pattern};
use crate::preds::{
    Binds, CapturedBinds, PredEvalContext, Tri, TypeCategory, TypeOracle, UnknownTypeOracle,
    eval_compute_map, eval_resolves_to_node, eval_where_pred, is_place_expr, is_pure_value_expr,
    is_valid_binding_ident_pat, lookup_bind,
};
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, CompiledAfter, CompiledForm, CompiledRule,
    Confidence, RuleDefault, RuleStatus, SemverImpact, VerifiedBy,
};
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, extract_path_segments, resolve_path_at,
    summarize_source_file_scopes,
};
use crate::syntax_adapter::{
    AstNode, LineCol, LineIndex, MAX_AST_DEPTH, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode,
    TextRange, Utf8BomText, WalkEvent, ast, parse_int_literal_node, parse_source_file,
    strip_raw_ident,
};
use crate::template::{
    EditionPattern, FragmentKind, HoleRole, extract_dispatch_anchor, non_noise_tokens,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

/// Provenance of a finding within the scanned source file (`design.md §4.4`, `§4.6`).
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
}

/// Selected `[[form.after]]` replacement template prior to `T04` text rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedAfter {
    pub kind: FragmentKind,
    pub raw_template: String,
}

/// De-conflicted modernization finding with exact disk byte spans, captured bindings,
/// SemVer/`cfg`/`const` metadata, confidence, applicability, and `check` condition (`T02`).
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
    /// `None` when rule/form is diagnostic-only (no replacement); `Some(...)` otherwise.
    pub applicability: Option<Applicability>,
    pub verified_by: Option<VerifiedBy>,
    pub check_condition: Option<String>,
    pub keep_when: Option<String>,
    pub behavior: BehaviorSpec,
    pub clippy_lints: Vec<ClippyLintSpec>,
    pub selected_form_index: Option<usize>,
    pub selected_after: Option<SelectedAfter>,
    /// Populated by `T04` replacement renderer (or `None` when diagnostic-only).
    pub suggested_replacement: Option<String>,
    pub binds: CapturedBinds,
    /// Disk byte ranges of `$hole`s preserved in the replacement (or in `before` for diagnostic-only rules).
    pub preserved_hole_ranges: Vec<Range<usize>>,
    pub specificity: usize,
    /// Enclosing named AST item chain (`mod:..::impl:..::fn:..`) for `v1` fingerprinting & `@scope` suppression (`T03`).
    pub scope_chain: String,
    /// $\alpha$-normalized structural sketch for `v1` 64-bit fingerprinting (`T03`).
    pub structural_sketch: String,
    /// Normalized Clippy lints (`"clippy::<snake_case>"`) effectively allowed/expected at this node (`T05`).
    pub allowed_clippy_lints: std::collections::BTreeSet<String>,
    /// 1-based disk start lines of enclosing statement / `MACRO_CALL` / `ATTR` / signature item (`T05`).
    pub enclosing_anchor_lines: Vec<usize>,
    /// True when the selected `.method(...)` call has an unproven receiver with a younger std namesake (`Р3-2`).
    pub msrv_ambiguous: bool,
    /// True when the finding sits under `#[expect(clippy::...)]`, requiring `cargo clippy` verification (`Р3-2`).
    pub needs_clippy: bool,
}

/// Observability counters emitted per scanned file (`T02`, `T03`, E3, `stress-ui`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileScanStats {
    pub parse_errors: usize,
    pub skipped_deep_subtrees: usize,
    pub skipped_macro_defs: usize,
    pub budget_skipped_macros: usize,
    pub macro_calls_seen: usize,
    pub macro_fragments_parsed: usize,
    pub macros_with_unparsed_tokens: usize,
    pub macro_arg_total_bytes: usize,
    pub macro_arg_parsed_bytes: usize,
    pub macro_arg_explained_bytes: usize,
    pub attr_fragments_parsed: usize,
    pub doc_blocks_seen: usize,
    pub doc_blocks_parsed: usize,
    pub doc_blocks_skipped_compile_fail: usize,
    pub hidden_by_env_tier: usize,
}

/// Execution options for `scan_file_with_options` / `scan_file_dual` (`Р3-5`).
#[derive(Debug, Clone, Copy)]
pub struct ScanFileOptions {
    /// When `true` (default in `scan_file`, E3, `stress-ui`), always runs fragment & doc
    /// extraction to populate full `FileScanStats` even when no rules match the file's tokens.
    /// When `false` (`scan_scope.rs` workspace scans), extracts fragments/doctests lazily.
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

/// Single-pass output when evaluating both active rules and `default = "off"` probe rules (`Р3-5`, `Р5`).
#[derive(Debug, Clone)]
pub struct DualScanFileOutput {
    pub active_findings: Vec<Finding>,
    pub off_by_default_hits: FxHashMap<String, usize>,
    pub stats: FileScanStats,
    pub line_index: LineIndex,
    /// Built root `ModuleScopeSummary` when AST scanning ran (used to seed `WorkspaceScopeCache`, `Р5 §3.2`).
    pub file_scope: Option<Arc<ModuleScopeSummary>>,
    /// Disk byte ranges of string literal tokens (`STRING`, `BYTE_STRING`, `C_STRING`) in the main AST (`Р5 §1.4.2`).
    pub string_literal_disk_ranges: Vec<Range<usize>>,
}

/// Convenience entry point using `()` (`ParentScopeLoader`) and `UnknownTypeOracle`.
pub fn scan_file_default(
    raw_text: &str,
    file_ctx: &FileContext,
    rules: &[CompiledRule],
) -> ScanFileOutput {
    scan_file(raw_text, file_ctx, rules, &(), &UnknownTypeOracle)
}

/// Primary thread-safe single-file scanning entry point (`T02`).
pub fn scan_file(
    raw_text: &str,
    file_ctx: &FileContext,
    rules: &[CompiledRule],
    parent_loader: &dyn ParentScopeLoader,
    type_oracle: &dyn TypeOracle,
) -> ScanFileOutput {
    scan_file_with_options(
        raw_text,
        file_ctx,
        rules,
        parent_loader,
        type_oracle,
        ScanFileOptions::default(),
    )
}

/// Single-file scanning entry point with explicit `ScanFileOptions`.
pub fn scan_file_with_options(
    raw_text: &str,
    file_ctx: &FileContext,
    rules: &[CompiledRule],
    parent_loader: &dyn ParentScopeLoader,
    type_oracle: &dyn TypeOracle,
    opts: ScanFileOptions,
) -> ScanFileOutput {
    let refs: Vec<&CompiledRule> = rules.iter().collect();
    let dual = scan_file_dual(
        raw_text,
        file_ctx,
        &refs,
        &[],
        parent_loader,
        type_oracle,
        opts,
    );
    ScanFileOutput {
        findings: dual.active_findings,
        stats: dual.stats,
        line_index: dual.line_index,
    }
}

/// Single-pass dual-slice entry point evaluating `active_rules` and `off_by_default_rules`
/// over one AST parse, one `FileTokenSummary`, and one AST/fragment/doctest traversal (`Р3-5`).
pub fn scan_file_dual(
    raw_text: &str,
    file_ctx: &FileContext,
    active_rules: &[&CompiledRule],
    off_by_default_rules: &[&CompiledRule],
    parent_loader: &dyn ParentScopeLoader,
    type_oracle: &dyn TypeOracle,
    opts: ScanFileOptions,
) -> DualScanFileOutput {
    let bom = Utf8BomText::new(raw_text);
    let line_index = LineIndex::new(raw_text);
    let parsed = parse_source_file(bom.body, file_ctx.edition);

    let mut stats = FileScanStats {
        parse_errors: parsed.error_count,
        ..FileScanStats::default()
    };

    let main_token_summary = FileTokenSummary::from_root(&parsed.root);
    let max_tree_msrv = if main_token_summary.has_token_kind(SyntaxKind::POUND) {
        file_ctx.max_possible_msrv_in_tree(&parsed.root)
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
        max_tree_msrv >= r.since
            && (r.targets.is_empty() || r.targets.contains(&file_ctx.target_kind))
            && match (&r.requires_dependency, &file_ctx.known_deps) {
                (Some(dep), Some(deps)) => {
                    let norm = dep.replace('-', "_");
                    deps.contains(&norm) || deps.contains(dep)
                }
                _ => true,
            }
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

    let string_literal_disk_ranges: Vec<Range<usize>> = main_token_summary
        .string_token_ranges
        .iter()
        .map(|tr| bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end())))
        .collect();

    if eligible_active.is_empty() && eligible_off.is_empty() && !opts.eager_stats {
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index,
            file_scope: None,
            string_literal_disk_ranges,
        };
    }

    let main_dispatch = DispatchTable::build_dual(
        &eligible_active,
        &eligible_off,
        file_ctx.edition,
        file_ctx.target_kind,
        &main_token_summary,
    );

    let should_extract_docs = opts.eager_stats
        || (main_token_summary.has_fenced_doc_comment
            && (!eligible_active.is_empty() || !eligible_off.is_empty()));
    let doc_blocks = if should_extract_docs {
        let mut doc_stats = DocScanStats::default();
        let blocks = extract_doc_blocks(&parsed.root, bom.body, file_ctx.edition, &mut doc_stats);
        stats.doc_blocks_seen = doc_stats.doc_blocks_seen;
        stats.doc_blocks_parsed = doc_stats.doc_blocks_parsed;
        stats.doc_blocks_skipped_compile_fail = doc_stats.doc_blocks_skipped_compile_fail;
        blocks
    } else {
        Vec::new()
    };

    // Defer macro/attribute `TOKEN_TREE` fragment extraction until AFTER `main_dispatch.is_empty()`
    // unless `opts.eager_stats` is requested (`Р5 §3.2.1`)!
    let should_extract_frags =
        opts.eager_stats || (!main_dispatch.is_empty() && main_token_summary.has_macro_or_attr_tt);
    let top_fragments = if should_extract_frags {
        let mut seen_frag_spans: FxHashSet<(usize, usize)> = FxHashSet::default();
        let mut frag_stats = FragmentStats::default();
        let frags = extract_all_nested_fragments(
            &parsed.root,
            bom.body,
            0,
            file_ctx.edition,
            &mut seen_frag_spans,
            &mut frag_stats,
        );
        stats.skipped_macro_defs = frag_stats.skipped_macro_defs;
        stats.budget_skipped_macros = frag_stats.budget_skipped_macros;
        stats.macro_calls_seen = frag_stats.macro_calls_seen;
        stats.macro_fragments_parsed = frag_stats.macro_fragments_parsed;
        stats.macros_with_unparsed_tokens = frag_stats.macros_with_unparsed_tokens;
        stats.macro_arg_total_bytes = frag_stats.macro_arg_total_bytes;
        stats.macro_arg_parsed_bytes = frag_stats.macro_arg_parsed_bytes;
        stats.macro_arg_explained_bytes = frag_stats.macro_arg_explained_bytes;
        stats.attr_fragments_parsed = frag_stats.attr_fragments_parsed;
        frags
    } else {
        Vec::new()
    };

    if eligible_active.is_empty() && eligible_off.is_empty() {
        stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&parsed.root);
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index,
            file_scope: None,
            string_literal_disk_ranges,
        };
    }

    if main_dispatch.is_empty() && doc_blocks.is_empty() {
        if opts.eager_stats {
            stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&parsed.root);
        }
        return DualScanFileOutput {
            active_findings: Vec::new(),
            off_by_default_hits: FxHashMap::default(),
            stats,
            line_index,
            file_scope: None,
            string_literal_disk_ranges,
        };
    }

    let ext_parent_key = parent_loader
        .has_external_parent(&file_ctx.display_path)
        .then(|| file_ctx.display_path.clone());
    let file_scope =
        summarize_source_file_scopes(&parsed.root, &file_ctx.display_path, ext_parent_key);

    let mut raw_active_findings: Vec<Finding> = Vec::new();
    let mut raw_off_findings: Vec<Finding> = Vec::new();
    let hidden_by_env_tier = std::cell::Cell::new(0usize);

    if !main_dispatch.is_empty() {
        // ====================================================================
        // Pass 1: Main file AST
        // ====================================================================
        {
            let coord = CoordMapper::Main { bom };
            let env = TreeScanEnv {
                raw_text,
                line_index: &line_index,
                file_ctx,
                edition: file_ctx.edition,
                file_scope: &file_scope,
                parent_loader,
                type_oracle,
                dispatch: &main_dispatch,
                coord: &coord,
                hidden_by_env_tier: &hidden_by_env_tier,
            };
            stats.skipped_deep_subtrees += scan_syntax_tree(
                &parsed.root,
                &env,
                &mut raw_active_findings,
                &mut raw_off_findings,
            );
        }

        // ====================================================================
        // Pass 2: Macro & attribute `TOKEN_TREE` fragments
        // ====================================================================
        for frag in &top_fragments {
            let origin = match &frag.source_kind {
                FragmentSourceKind::MacroArg {
                    macro_name,
                    allowlisted_pure_macro,
                } => FindingOrigin::MacroArg {
                    macro_name: macro_name.clone(),
                    allowlisted_pure_macro: *allowlisted_pure_macro,
                },
                FragmentSourceKind::AttrArg { attr_name } => FindingOrigin::AttrArg {
                    attr_name: attr_name.clone(),
                },
            };
            let coord = CoordMapper::Fragment {
                bom,
                body_offset: frag.body_offset,
                host_main_node: frag.host_node.clone(),
                origin,
            };
            let env = TreeScanEnv {
                raw_text,
                line_index: &line_index,
                file_ctx,
                edition: file_ctx.edition,
                file_scope: &file_scope,
                parent_loader,
                type_oracle,
                dispatch: &main_dispatch,
                coord: &coord,
                hidden_by_env_tier: &hidden_by_env_tier,
            };
            stats.skipped_deep_subtrees += scan_syntax_tree(
                &frag.root,
                &env,
                &mut raw_active_findings,
                &mut raw_off_findings,
            );
        }
    } else if opts.eager_stats {
        stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&parsed.root);
    }

    // ========================================================================
    // Pass 3: Fenced Rust doc-example blocks (including macros inside doctests!)
    // ========================================================================
    for doc_block in &doc_blocks {
        let doc_summary = FileTokenSummary::from_root(&doc_block.root);
        let doc_dispatch = DispatchTable::build_dual(
            &eligible_active,
            &eligible_off,
            doc_block.effective_edition,
            TargetKind::Test,
            &doc_summary,
        );
        if doc_dispatch.is_empty() {
            continue;
        }
        let doc_scope = summarize_source_file_scopes(
            &doc_block.root,
            &format!("{}#doctest", file_ctx.display_path),
            None,
        );

        // 3a. Scan doctest AST directly.
        let coord = CoordMapper::Doc {
            bom,
            doc_block,
            extra_tree_offset: 0,
            frag_host_in_doc: None,
        };
        let env = TreeScanEnv {
            raw_text,
            line_index: &line_index,
            file_ctx,
            edition: doc_block.effective_edition,
            file_scope: &doc_scope,
            parent_loader,
            type_oracle,
            dispatch: &doc_dispatch,
            coord: &coord,
            hidden_by_env_tier: &hidden_by_env_tier,
        };
        stats.skipped_deep_subtrees += scan_syntax_tree(
            &doc_block.root,
            &env,
            &mut raw_active_findings,
            &mut raw_off_findings,
        );

        // 3b. Extract & scan macro fragments inside the doctest (e.g. `assert_eq!(Duration::from_secs(3600), ...)`).
        if doc_summary.has_macro_or_attr_tt {
            let mut doc_seen_spans = FxHashSet::default();
            let mut dummy_frag_stats = FragmentStats::default();
            let doc_frags = extract_all_nested_fragments(
                &doc_block.root,
                &doc_block.parse_src,
                0,
                doc_block.effective_edition,
                &mut doc_seen_spans,
                &mut dummy_frag_stats,
            );
            for dfrag in &doc_frags {
                let frag_coord = CoordMapper::Doc {
                    bom,
                    doc_block,
                    extra_tree_offset: dfrag.body_offset,
                    frag_host_in_doc: Some(dfrag.host_node.clone()),
                };
                let frag_env = TreeScanEnv {
                    raw_text,
                    line_index: &line_index,
                    file_ctx,
                    edition: doc_block.effective_edition,
                    file_scope: &doc_scope,
                    parent_loader,
                    type_oracle,
                    dispatch: &doc_dispatch,
                    coord: &frag_coord,
                    hidden_by_env_tier: &hidden_by_env_tier,
                };
                stats.skipped_deep_subtrees += scan_syntax_tree(
                    &dfrag.root,
                    &frag_env,
                    &mut raw_active_findings,
                    &mut raw_off_findings,
                );
            }
        }
    }

    stats.hidden_by_env_tier = hidden_by_env_tier.get();
    let active_findings = resolve_file_conflicts(raw_active_findings);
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
        line_index,
        file_scope: Some(file_scope),
        string_literal_disk_ranges,
    }
}

/// Iteratively extracts fragments from `MACRO_CALL`s inside already-extracted fragments up to `MAX_FRAGMENT_DEPTH`
/// (e.g. `assert_eq!(vec![Duration::from_secs(60)], ...)`), without double-counting outer `macro_arg_total_bytes`.
pub(crate) fn extract_all_nested_fragments(
    root: &SyntaxNode,
    src: &str,
    base_offset: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
) -> Vec<ExtractedFragment> {
    let mut all = extract_fragments_from_tree(root, src, base_offset, edition, seen_spans, stats);
    let mut wave_start = 0usize;
    let mut round = 1usize;

    while wave_start < all.len() && round < MAX_FRAGMENT_DEPTH {
        let wave_end = all.len();
        let mut next_wave = Vec::new();
        let mut nested_stats = FragmentStats::default();
        for frag in &all[wave_start..wave_end] {
            let frag_len = usize::from(frag.root.text_range().end());
            let Some(frag_src) = src.get(
                (frag.body_offset - base_offset)
                    ..((frag.body_offset - base_offset).saturating_add(frag_len)),
            ) else {
                continue;
            };
            let mut sub = extract_fragments_from_tree(
                &frag.root,
                frag_src,
                frag.body_offset,
                edition,
                seen_spans,
                &mut nested_stats,
            );
            // Preserve the outermost `host_node` in the parent AST so `compute_node_effective_context`
            // sees the real file ancestors!
            for s in &mut sub {
                s.host_node = frag.host_node.clone();
            }
            next_wave.extend(sub);
        }
        stats.skipped_macro_defs += nested_stats.skipped_macro_defs;
        stats.budget_skipped_macros += nested_stats.budget_skipped_macros;
        stats.macro_fragments_parsed += nested_stats.macro_fragments_parsed;
        stats.macros_with_unparsed_tokens += nested_stats.macros_with_unparsed_tokens;
        stats.attr_fragments_parsed += nested_stats.attr_fragments_parsed;
        wave_start = wave_end;
        all.extend(next_wave);
        round += 1;
    }

    all
}

fn count_skipped_deep_subtrees(root: &SyntaxNode) -> usize {
    crate::syntax_adapter::walk_bounded_preorder(root, MAX_AST_DEPTH, |_, _| {})
}

pub(crate) fn collect_normalized_idents(root: &SyntaxNode) -> FxHashSet<String> {
    let mut idents = FxHashSet::default();
    for el in root.descendants_with_tokens() {
        if let NodeOrToken::Token(tok) = el
            && tok.kind() == SyntaxKind::IDENT
        {
            let norm = strip_raw_ident(tok.text());
            if !idents.contains(norm) {
                idents.insert(norm.to_string());
            }
        }
    }
    idents
}

/// Single-pass file token summary (`IDENT` set without duplicate `String` allocations,
/// `[u64; 8]` `SyntaxKind` bitset, string literal token ranges, and macro/fenced-doctest presence flags) (`Р3-5`, `Р4`, `Р5`).
pub(crate) struct FileTokenSummary {
    pub(crate) idents: FxHashSet<String>,
    token_kinds: [u64; 8],
    pub(crate) has_macro_or_attr_tt: bool,
    pub(crate) has_fenced_doc_comment: bool,
    pub(crate) string_token_ranges: Vec<TextRange>,
}

impl FileTokenSummary {
    pub(crate) fn from_root(root: &SyntaxNode) -> Self {
        let mut idents = FxHashSet::default();
        let mut token_kinds = [0u64; 8];
        let mut has_macro_or_attr_tt = false;
        let mut has_fenced_doc_comment = false;
        let mut string_token_ranges = Vec::new();

        for el in root.descendants_with_tokens() {
            match el {
                NodeOrToken::Node(n) => {
                    if n.kind() == SyntaxKind::TOKEN_TREE
                        && n.parent().is_some_and(|p| {
                            p.kind() == SyntaxKind::MACRO_CALL || ast::Meta::can_cast(p.kind())
                        })
                    {
                        has_macro_or_attr_tt = true;
                    }
                }
                NodeOrToken::Token(tok) => {
                    let kind = tok.kind();
                    let k_idx = kind as usize;
                    if k_idx < 512 {
                        token_kinds[k_idx / 64] |= 1u64 << (k_idx % 64);
                    }
                    match kind {
                        SyntaxKind::IDENT => {
                            let norm = strip_raw_ident(tok.text());
                            if !idents.contains(norm) {
                                idents.insert(norm.to_string());
                            }
                        }
                        SyntaxKind::STRING | SyntaxKind::BYTE_STRING | SyntaxKind::C_STRING => {
                            string_token_ranges.push(tok.text_range());
                        }
                        SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
                            if !has_fenced_doc_comment =>
                        {
                            let t = tok.text();
                            if t.contains("```") || t.contains("~~~") {
                                has_fenced_doc_comment = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        Self {
            idents,
            token_kinds,
            has_macro_or_attr_tt,
            has_fenced_doc_comment,
            string_token_ranges,
        }
    }

    #[inline]
    pub(crate) fn has_token_kind(&self, kind: SyntaxKind) -> bool {
        let k_idx = kind as usize;
        k_idx >= 512 || (self.token_kinds[k_idx / 64] & (1u64 << (k_idx % 64))) != 0
    }
}

// ============================================================================
// 3-Stage Dispatch Table (`FileTokenSummary` -> `SyntaxKind` -> `anchor`)
// ============================================================================

#[derive(Clone, Copy)]
enum DispatchKind<'a> {
    Form {
        rule: &'a CompiledRule,
        form: &'a CompiledForm,
        ed_pat: &'a EditionPattern,
    },
    Detector {
        rule: &'a CompiledRule,
        det_name: &'a str,
    },
}

#[derive(Clone, Copy)]
struct DispatchEntry<'a> {
    kind: DispatchKind<'a>,
    is_off_probe: bool,
}

#[derive(Default)]
struct KindBucket<'a> {
    by_anchor: FxHashMap<&'a str, Vec<DispatchEntry<'a>>>,
    unanchored: Vec<DispatchEntry<'a>>,
}

struct DispatchTable<'a> {
    buckets: FxHashMap<SyntaxKind, KindBucket<'a>>,
    macro_def_entries: Vec<DispatchEntry<'a>>,
}

impl<'a> DispatchTable<'a> {
    fn build_dual(
        active_rules: &[&'a CompiledRule],
        off_rules: &[&'a CompiledRule],
        edition: RustEdition,
        target_kind: TargetKind,
        summary: &FileTokenSummary,
    ) -> Self {
        let mut buckets: FxHashMap<SyntaxKind, KindBucket<'a>> = FxHashMap::default();
        let mut macro_def_entries: Vec<DispatchEntry<'a>> = Vec::new();

        for (is_off_probe, slice) in [(false, active_rules), (true, off_rules)] {
            for &rule in slice {
                Self::register_rule(
                    rule,
                    is_off_probe,
                    edition,
                    target_kind,
                    summary,
                    &mut buckets,
                    &mut macro_def_entries,
                );
            }
        }

        Self {
            buckets,
            macro_def_entries,
        }
    }

    fn register_rule(
        rule: &'a CompiledRule,
        is_off_probe: bool,
        edition: RustEdition,
        target_kind: TargetKind,
        summary: &FileTokenSummary,
        buckets: &mut FxHashMap<SyntaxKind, KindBucket<'a>>,
        macro_def_entries: &mut Vec<DispatchEntry<'a>>,
    ) {
        if let Some(min_ed) = rule.edition
            && edition < min_ed
        {
            return;
        }

        if let Some(ref det_name) = rule.detector {
            let Some(spec) = find_detector(det_name) else {
                return;
            };
            if let Some(req_tk) = spec.filter.required_target_kind
                && req_tk != target_kind
            {
                return;
            }
            if !spec
                .filter
                .required_tokens
                .iter()
                .all(|&tk| summary.has_token_kind(tk))
            {
                return;
            }
            if !spec
                .filter
                .required_all_idents
                .iter()
                .all(|&id| summary.idents.contains(id))
            {
                return;
            }
            if !spec.filter.required_any_ident.is_empty()
                && !spec
                    .filter
                    .required_any_ident
                    .iter()
                    .any(|&id| summary.idents.contains(id))
            {
                return;
            }

            let entry = DispatchEntry {
                kind: DispatchKind::Detector { rule, det_name },
                is_off_probe,
            };
            if spec.scans_macro_defs {
                macro_def_entries.push(entry);
            }
            for &rk in spec.root_kinds {
                if spec.scans_macro_defs
                    && matches!(rk, SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF)
                {
                    continue;
                }
                let bucket = buckets.entry(rk).or_default();
                if let Some(anchors) = spec.filter.anchor_idents {
                    for &anc in anchors {
                        bucket.by_anchor.entry(anc).or_default().push(entry);
                    }
                } else {
                    bucket.unanchored.push(entry);
                }
            }
            return;
        }

        for form in &rule.forms {
            let Some(ed_pat) = form.pattern.for_edition(edition) else {
                continue;
            };
            // Stage 1: File-level mandatory normalized identifier check!
            if !ed_pat
                .required_idents
                .iter()
                .all(|req| summary.idents.contains(req))
            {
                continue;
            }

            let entry = DispatchEntry {
                kind: DispatchKind::Form { rule, form, ed_pat },
                is_off_probe,
            };

            // Stage 2 & 3: Bucket by `root_kind` and `anchor`.
            let bucket = buckets.entry(ed_pat.root_kind).or_default();
            if let Some(ref anchor) = ed_pat.anchor {
                bucket
                    .by_anchor
                    .entry(anchor.as_str())
                    .or_default()
                    .push(entry);
            } else {
                bucket.unanchored.push(entry);
            }

            // Register UFCS dispatch on `CALL_EXPR` for `METHOD_CALL_EXPR` patterns!
            if ed_pat.root_kind == SyntaxKind::METHOD_CALL_EXPR {
                let call_bucket = buckets.entry(SyntaxKind::CALL_EXPR).or_default();
                if let Some(ref anchor) = ed_pat.anchor {
                    call_bucket
                        .by_anchor
                        .entry(anchor.as_str())
                        .or_default()
                        .push(entry);
                } else {
                    call_bucket.unanchored.push(entry);
                }
            }

            // Register tail `return_pair` dispatch on `STMT_LIST` when `before.expr` is `if C { X } else { Y }`!
            if ed_pat.return_pair.is_some() && ed_pat.root_kind != SyntaxKind::STMT_LIST {
                buckets
                    .entry(SyntaxKind::STMT_LIST)
                    .or_default()
                    .unanchored
                    .push(entry);
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.buckets.is_empty() && self.macro_def_entries.is_empty()
    }
}

// ============================================================================
// Coordinate & Origin Mapping (`Main`, `Fragment`, `Doc`)
// ============================================================================

pub(crate) enum CoordMapper<'a> {
    Main {
        bom: Utf8BomText<'a>,
    },
    Fragment {
        bom: Utf8BomText<'a>,
        body_offset: usize,
        host_main_node: SyntaxNode,
        origin: FindingOrigin,
    },
    Doc {
        bom: Utf8BomText<'a>,
        doc_block: &'a ExtractedDocBlock,
        extra_tree_offset: usize,
        frag_host_in_doc: Option<SyntaxNode>,
    },
}

impl CoordMapper<'_> {
    pub(crate) fn map_tree_range_to_disk(
        &self,
        tree_range: TextRange,
        raw_text: &str,
    ) -> Option<(Range<usize>, FindingOrigin)> {
        let (disk_range, origin) = match self {
            Self::Main { bom } => {
                let r = usize::from(tree_range.start())..usize::from(tree_range.end());
                (bom.to_disk_range(r), FindingOrigin::Ast)
            }
            Self::Fragment {
                bom,
                body_offset,
                origin,
                ..
            } => {
                let start = body_offset.checked_add(usize::from(tree_range.start()))?;
                let end = body_offset.checked_add(usize::from(tree_range.end()))?;
                (bom.to_disk_range(start..end), origin.clone())
            }
            Self::Doc {
                bom,
                doc_block,
                extra_tree_offset,
                ..
            } => {
                let shifted_start =
                    u32::try_from(extra_tree_offset.checked_add(usize::from(tree_range.start()))?)
                        .ok()?;
                let shifted_end =
                    u32::try_from(extra_tree_offset.checked_add(usize::from(tree_range.end()))?)
                        .ok()?;
                let shifted = TextRange::new(shifted_start.into(), shifted_end.into());
                let (body_range, crosses_hidden_line) = doc_block.map_range_to_body(shifted)?;
                (
                    bom.to_disk_range(body_range),
                    FindingOrigin::DocExample {
                        fence_edition: doc_block.fence_edition,
                        crosses_hidden_line,
                    },
                )
            }
        };

        if disk_range.start >= disk_range.end
            || disk_range.end > raw_text.len()
            || !raw_text.is_char_boundary(disk_range.start)
            || !raw_text.is_char_boundary(disk_range.end)
        {
            return None;
        }
        Some((disk_range, origin))
    }

    pub(crate) fn main_node_for<'b>(&'b self, node_in_tree: &'b SyntaxNode) -> &'b SyntaxNode {
        match self {
            Self::Main { .. } => node_in_tree,
            Self::Fragment { host_main_node, .. } => host_main_node,
            Self::Doc { doc_block, .. } => &doc_block.host_node,
        }
    }

    pub(crate) fn host_main_node_opt(&self) -> Option<&SyntaxNode> {
        match self {
            Self::Main { .. } => None,
            Self::Fragment { host_main_node, .. } => Some(host_main_node),
            Self::Doc { doc_block, .. } => Some(&doc_block.host_node),
        }
    }

    pub(crate) fn scope_anchor_override_for<'b>(
        &'b self,
        node_in_tree: &'b SyntaxNode,
    ) -> Option<&'b SyntaxNode> {
        match self {
            Self::Main { .. } | Self::Fragment { .. } => None,
            Self::Doc {
                doc_block,
                extra_tree_offset,
                frag_host_in_doc,
                ..
            } => {
                if *extra_tree_offset == 0 {
                    Some(node_in_tree)
                } else if let Some(host) = frag_host_in_doc {
                    Some(host)
                } else {
                    Some(&doc_block.root)
                }
            }
        }
    }

    pub(crate) fn scope_anchor_node(&self, node_in_tree: &SyntaxNode) -> SyntaxNode {
        match self {
            Self::Main { .. } => node_in_tree.clone(),
            Self::Fragment { host_main_node, .. } => host_main_node.clone(),
            Self::Doc {
                doc_block,
                extra_tree_offset,
                frag_host_in_doc,
                ..
            } => {
                if *extra_tree_offset == 0 {
                    node_in_tree.clone()
                } else if let Some(host) = frag_host_in_doc {
                    host.clone()
                } else {
                    doc_block.root.clone()
                }
            }
        }
    }

    pub(crate) fn make_detector_ctx<'b>(
        &'b self,
        file_ctx: &'b FileContext,
        file_scope: &'b Arc<ModuleScopeSummary>,
        parent_loader: &'b dyn ParentScopeLoader,
        type_oracle: &'b dyn TypeOracle,
        edition: RustEdition,
        candidate: &'b SyntaxNode,
    ) -> DetectorCtx<'b> {
        DetectorCtx {
            file_ctx,
            file_scope,
            parent_loader,
            type_oracle,
            edition,
            host_main_node: self.host_main_node_opt(),
            scope_anchor_override: self.scope_anchor_override_for(candidate),
        }
    }

    pub(crate) fn compute_effective_context(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
    ) -> NodeEffectiveContext {
        let mut nctx = compute_node_effective_context(self.main_node_for(node_in_tree), file_ctx);
        if !matches!(self, Self::Main { .. }) {
            let mut local_mod_ctx = InheritedModContext::default();
            let local_ancs: Vec<SyntaxNode> = node_in_tree.ancestors().collect();
            for anc in local_ancs.into_iter().rev() {
                for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    apply_compact_attr_to_mod_ctx(
                        &compact_attr_tokens(&attr),
                        None,
                        &mut local_mod_ctx,
                    );
                }
            }
            nctx.enclosing_clippy_expect |= local_mod_ctx.enclosing_clippy_expect;
            nctx.enclosing_rustdoc_expect |= local_mod_ctx.enclosing_rustdoc_expect;
        }
        if let Self::Doc { doc_block, .. } = self {
            // Doctests link `std` unless `#![no_std]` is declared inside the doctest itself, and
            // updating a doc comment never breaks downstream SemVer contracts.
            let (doc_tier, _) = detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib);
            nctx.effective_env_tier = doc_tier;
            nctx.semver_position = SemverPosition::InternalItem;
            nctx.in_opaque_pub_body = false;
        }
        nctx
    }

    fn compute_in_const(&self, tail_node: &SyntaxNode) -> Option<bool> {
        match self {
            Self::Main { .. }
            | Self::Doc {
                extra_tree_offset: 0,
                ..
            } => check_in_const(tail_node),
            Self::Fragment {
                host_main_node,
                origin:
                    FindingOrigin::MacroArg {
                        allowlisted_pure_macro,
                        ..
                    },
                ..
            } => {
                // Inside macro fragments (`T02-engine.md` line 20):
                // If the fragment itself establishes constness (`const {}`, `const fn`, `[T; N]`), return it;
                // if the enclosing item in the file is ALREADY `const` (`Some(true)`) and the macro is an
                // allowlisted pure macro (`assert!`), return `Some(true)`; otherwise return `None` (`Unknown`)!
                if let Some(local) = check_in_const(tail_node) {
                    return Some(local);
                }
                if *allowlisted_pure_macro && check_in_const(host_main_node) == Some(true) {
                    return Some(true);
                }
                None
            }
            Self::Fragment { .. } | Self::Doc { .. } => check_in_const(tail_node),
        }
    }

    fn compute_allowed_clippy_lints(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
    ) -> std::collections::BTreeSet<String> {
        let mut allowed = file_ctx.crate_allowed_clippy_lints.clone();
        let main_ancs: Vec<SyntaxNode> = self.main_node_for(node_in_tree).ancestors().collect();
        for anc in main_ancs.into_iter().rev() {
            for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                apply_lint_attr_to_allowed_clippy(&compact_attr_tokens(&attr), &mut allowed);
            }
        }
        if !matches!(self, Self::Main { .. }) {
            let local_ancs: Vec<SyntaxNode> = node_in_tree.ancestors().collect();
            for anc in local_ancs.into_iter().rev() {
                for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    apply_lint_attr_to_allowed_clippy(&compact_attr_tokens(&attr), &mut allowed);
                }
            }
        }
        allowed
    }

    fn compute_enclosing_anchor_lines(
        &self,
        node_in_tree: &SyntaxNode,
        start_line: usize,
        line_index: &LineIndex,
        raw_text: &str,
    ) -> Vec<usize> {
        let mut lines = std::collections::BTreeSet::new();
        lines.insert(start_line);

        for range in collect_local_anchor_ranges(node_in_tree) {
            if let Some((disk_r, _)) = self.map_tree_range_to_disk(range, raw_text) {
                lines.insert(line_index.line_col(raw_text, disk_r.start).line);
            }
        }

        if let Self::Fragment {
            bom,
            host_main_node,
            ..
        } = self
        {
            for range in collect_local_anchor_ranges(host_main_node) {
                let r = bom.to_disk_range(usize::from(range.start())..usize::from(range.end()));
                if r.start <= raw_text.len() && raw_text.is_char_boundary(r.start) {
                    lines.insert(line_index.line_col(raw_text, r.start).line);
                }
            }
        }

        lines.into_iter().collect()
    }
}

fn collect_local_anchor_ranges(leaf: &SyntaxNode) -> Vec<TextRange> {
    let mut out = Vec::new();
    for anc in leaf.ancestors() {
        match anc.kind() {
            SyntaxKind::LET_STMT
            | SyntaxKind::EXPR_STMT
            | SyntaxKind::MACRO_CALL
            | SyntaxKind::ATTR => {
                out.push(anc.text_range());
            }
            SyntaxKind::BLOCK_EXPR | SyntaxKind::ITEM_LIST | SyntaxKind::ASSOC_ITEM_LIST => {
                break;
            }
            SyntaxKind::FN
            | SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::UNION
            | SyntaxKind::CONST
            | SyntaxKind::STATIC
            | SyntaxKind::TYPE_ALIAS
            | SyntaxKind::TRAIT
            | SyntaxKind::IMPL
            | SyntaxKind::MODULE
            | SyntaxKind::USE
            | SyntaxKind::EXTERN_CRATE => {
                out.push(anc.text_range());
                if matches!(
                    anc.kind(),
                    SyntaxKind::FN | SyntaxKind::IMPL | SyntaxKind::TRAIT | SyntaxKind::MODULE
                ) {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}

struct TreeScanEnv<'a> {
    raw_text: &'a str,
    line_index: &'a LineIndex,
    file_ctx: &'a FileContext,
    edition: RustEdition,
    file_scope: &'a Arc<ModuleScopeSummary>,
    parent_loader: &'a dyn ParentScopeLoader,
    type_oracle: &'a dyn TypeOracle,
    dispatch: &'a DispatchTable<'a>,
    coord: &'a CoordMapper<'a>,
    hidden_by_env_tier: &'a std::cell::Cell<usize>,
}

fn scan_syntax_tree(
    root: &SyntaxNode,
    env: &TreeScanEnv<'_>,
    out_active: &mut Vec<Finding>,
    out_off: &mut Vec<Finding>,
) -> usize {
    let mut preorder = root.preorder();
    let mut depth = 0usize;
    let mut skipped_subtrees = 0usize;

    while let Some(event) = preorder.next() {
        match event {
            WalkEvent::Enter(node) => {
                if depth > MAX_AST_DEPTH {
                    skipped_subtrees += 1;
                    preorder.skip_subtree();
                    continue;
                }
                // Never match normal templates inside `macro_rules!` or `macro` item definitions (`design.md §4.4`),
                // except dedicated macro-definition detectors with `scans_macro_defs == true` (`Р3-5`).
                if matches!(node.kind(), SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF) {
                    for entry in &env.dispatch.macro_def_entries {
                        run_dispatch_entry(*entry, &node, env, out_active, out_off);
                    }
                    preorder.skip_subtree();
                    continue;
                }

                if let Some(bucket) = env.dispatch.buckets.get(&node.kind()) {
                    if !bucket.by_anchor.is_empty()
                        && let Some(anchor) = extract_dispatch_anchor(&node)
                        && let Some(anchored_entries) = bucket.by_anchor.get(anchor.as_str())
                    {
                        for entry in anchored_entries {
                            run_dispatch_entry(*entry, &node, env, out_active, out_off);
                        }
                    }
                    for entry in &bucket.unanchored {
                        run_dispatch_entry(*entry, &node, env, out_active, out_off);
                    }
                }

                depth += 1;
            }
            WalkEvent::Leave(_) => {
                depth = depth.saturating_sub(1);
            }
        }
    }

    skipped_subtrees
}

fn run_dispatch_entry(
    entry: DispatchEntry<'_>,
    candidate: &SyntaxNode,
    env: &TreeScanEnv<'_>,
    out_active: &mut Vec<Finding>,
    out_off: &mut Vec<Finding>,
) {
    let target_vec = if entry.is_off_probe {
        out_off
    } else {
        out_active
    };
    match entry.kind {
        DispatchKind::Form { rule, form, ed_pat } => {
            // Note: if `candidate` is `STMT_LIST` and `ed_pat` was registered ONLY for `return_pair`
            // while `ed_pat.root_kind != STMT_LIST`, `match_edition_pattern` runs `try_match_return_pair` cleanly.
            let raw_matches = match_edition_pattern(
                ed_pat,
                form.pattern.kind,
                &form.pattern.raw_src,
                env.edition,
                &form.pattern.hole_counts,
                candidate,
            );
            for rm in raw_matches {
                if let Some(finding) = evaluate_raw_match(
                    candidate,
                    rule,
                    Some(form),
                    Some(ed_pat),
                    &form.where_preds,
                    &form.after,
                    ed_pat.specificity,
                    rm,
                    env,
                ) {
                    target_vec.push(finding);
                }
            }
        }
        DispatchKind::Detector { rule, det_name } => {
            let det_ctx = env.coord.make_detector_ctx(
                env.file_ctx,
                env.file_scope,
                env.parent_loader,
                env.type_oracle,
                env.edition,
                candidate,
            );
            if let Some(rm) = run_detector_with_ctx(det_name, candidate, &det_ctx)
                && let Some(finding) = evaluate_raw_match(
                    candidate,
                    rule,
                    None,
                    None,
                    &rule.detector_where,
                    &rule.detector_after,
                    16,
                    rm,
                    env,
                )
            {
                target_vec.push(finding);
            }
        }
    }
}

/// Zero-cost trace sink shared by `scan_file` (`()`) and `cargo renew why` (`Vec<String>`) (`Р5 §1.1`).
pub(crate) trait EvalTraceSink {
    const ACTIVE: bool;
    #[inline(always)]
    fn reject(&mut self, _reason: impl FnOnce() -> String) {}
}

impl EvalTraceSink for () {
    const ACTIVE: bool = false;
}

impl EvalTraceSink for Vec<String> {
    const ACTIVE: bool = true;
    fn reject(&mut self, reason: impl FnOnce() -> String) {
        self.push(reason());
    }
}

/// Evaluates a structural `RawMatch` for `cargo renew why`, returning `Ok(Finding)` or the exact
/// human-readable rejection reason produced by the unified `engine.rs` pipeline (`Р5 §1.1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_raw_match_for_why(
    candidate: &SyntaxNode,
    rule: &CompiledRule,
    form: Option<&CompiledForm>,
    ed_pat: Option<&EditionPattern>,
    where_preds: &[(String, crate::preds::WherePred)],
    after_variants: &[CompiledAfter],
    specificity: usize,
    raw_match: RawMatch,
    raw_text: &str,
    line_index: &LineIndex,
    file_ctx: &FileContext,
    edition: RustEdition,
    file_scope: &Arc<ModuleScopeSummary>,
    parent_loader: &dyn ParentScopeLoader,
    type_oracle: &dyn TypeOracle,
    coord: &CoordMapper<'_>,
) -> Result<Finding, String> {
    let empty_dispatch = DispatchTable {
        buckets: FxHashMap::default(),
        macro_def_entries: Vec::new(),
    };
    let hidden_by_env_tier = std::cell::Cell::new(0usize);
    let env = TreeScanEnv {
        raw_text,
        line_index,
        file_ctx,
        edition,
        file_scope,
        parent_loader,
        type_oracle,
        dispatch: &empty_dispatch,
        coord,
        hidden_by_env_tier: &hidden_by_env_tier,
    };
    let mut reasons: Vec<String> = Vec::new();
    evaluate_raw_match_traced(
        candidate,
        rule,
        form,
        ed_pat,
        where_preds,
        after_variants,
        specificity,
        raw_match,
        &env,
        &mut reasons,
    )
    .ok_or_else(|| {
        if reasons.is_empty() {
            "rejected during post-match evaluation".to_string()
        } else {
            reasons.join("; ")
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_raw_match(
    candidate: &SyntaxNode,
    rule: &CompiledRule,
    form: Option<&CompiledForm>,
    ed_pat: Option<&EditionPattern>,
    where_preds: &[(String, crate::preds::WherePred)],
    after_variants: &[CompiledAfter],
    specificity: usize,
    raw_match: RawMatch,
    env: &TreeScanEnv<'_>,
) -> Option<Finding> {
    evaluate_raw_match_traced(
        candidate,
        rule,
        form,
        ed_pat,
        where_preds,
        after_variants,
        specificity,
        raw_match,
        env,
        &mut (),
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_raw_match_traced<S: EvalTraceSink>(
    candidate: &SyntaxNode,
    rule: &CompiledRule,
    form: Option<&CompiledForm>,
    ed_pat: Option<&EditionPattern>,
    where_preds: &[(String, crate::preds::WherePred)],
    after_variants: &[CompiledAfter],
    specificity: usize,
    mut raw_match: RawMatch,
    env: &TreeScanEnv<'_>,
    sink: &mut S,
) -> Option<Finding> {
    let Some((disk_range, origin)) = env
        .coord
        .map_tree_range_to_disk(raw_match.tree_range, env.raw_text)
    else {
        sink.reject(|| "matched range could not be mapped cleanly to disk bytes".to_string());
        return None;
    };

    // Populate `disk_range` on every bound hole/sequence (`None` if empty sequence).
    for (_name, bound) in &mut raw_match.binds {
        if let Some(tr) = bound.tree_range {
            if tr.is_empty() {
                bound.disk_range = None;
            } else if let Some((dr, _)) = env.coord.map_tree_range_to_disk(tr, env.raw_text) {
                bound.disk_range = Some(dr);
            }
        }
    }

    let node_ctx = env
        .coord
        .compute_effective_context(&raw_match.tail_node, env.file_ctx);
    if node_ctx.effective_msrv < rule.since {
        sink.reject(|| {
            format!(
                "enclosing `#[rustversion]` lowers effective MSRV to Rust {} (< required {})",
                node_ctx.effective_msrv, rule.since
            )
        });
        return None;
    }

    let in_const = env.coord.compute_in_const(&raw_match.tail_node);

    let to_main_fn = |n: &SyntaxNode| env.coord.scope_anchor_node(n);
    let pred_ctx = PredEvalContext {
        file_scope: env.file_scope,
        effective_env_tier: &node_ctx.effective_env_tier,
        effective_msrv: node_ctx.effective_msrv,
        file_ctx: env.file_ctx,
        parent_loader: env.parent_loader,
        type_oracle: env.type_oracle,
        to_main_node: &to_main_fn,
        matched_tail_node: &raw_match.tail_node,
        in_const_state: in_const,
    };

    let mut check_notes: Vec<String> = std::mem::take(&mut raw_match.check_notes);
    let mut downgraded_to_check = raw_match.downgraded_to_check;

    // 1. Scope-aware `Pat` ↔ `Expr` constant check (`T02` invariant #6, `Р5 §1.3`):
    // Reject scope-imported or local constants when a hole bridges `Pat` and `Expr` in EITHER order!
    if let Some(ep) = ed_pat {
        for (h_name, bound) in &raw_match.binds {
            let bridges_pat_and_expr = ep
                .hole_roles
                .get(h_name)
                .is_some_and(|r| r.contains(&HoleRole::Pat) && r.contains(&HoleRole::Expr));
            if bridges_pat_and_expr && let Some(pnode) = bound.as_node() {
                let valid = if bound.from_pat {
                    is_valid_binding_ident_pat(pnode, true, &pred_ctx)
                } else {
                    // Bound first at `Expr` and matched second at `Pat`: `matcher.rs` already checked
                    // syntactic `IDENT_PAT` shape; verify identifier is not a local/imported constant!
                    let ident = bound.norm_text();
                    !ident.is_empty()
                        && ident != "_"
                        && !ident.starts_with(|c: char| c.is_ascii_uppercase())
                        && !crate::scope::resolves_to_pat_const_or_variant(
                            ident,
                            &to_main_fn(pnode),
                            env.file_scope,
                            &node_ctx.effective_env_tier,
                            node_ctx.effective_msrv,
                            env.file_ctx,
                            env.parent_loader,
                        )
                };
                if !valid {
                    sink.reject(|| {
                        format!(
                            "pattern placeholder `${h_name}` (`{}`) resolves to an imported or local constant rather than a fresh variable binding",
                            compact_snippet_one_line(&pnode.text().to_string())
                        )
                    });
                    return None;
                }
            }
        }
    }

    // 2. UFCS qualifier `T` verification against `resolves_to` & local struct shadowing (`T02` invariant #8)!
    if raw_match.via_ufcs
        && let Some(ref qual_node) = raw_match.ufcs_qualifier
    {
        if let Some(f) = form
            && let Some(ref recv_hole) = raw_match.ufcs_receiver_hole
            && let Some(targets) = f.resolves_to_by_hole.get(recv_hole)
            && eval_resolves_to_node(qual_node, targets, &pred_ctx, &mut check_notes) == Tri::No
        {
            sink.reject(|| {
                format!(
                    "UFCS qualifier `{}` does not resolve to [{}]",
                    compact_snippet_one_line(&qual_node.text().to_string()),
                    targets.join(", ")
                )
            });
            return None;
        }
        // Reject `LocalType::method(...)` when the rule expects a standard library / non-local type!
        if (rule.check_pred.is_some() || form.is_some_and(|f| !f.resolves_to_by_hole.is_empty()))
            && let Some((leading_cc, q_segs)) = extract_path_segments(qual_node)
            && q_segs.first().is_some_and(|s| s != "Self")
            && resolve_path_at(
                leading_cc,
                &q_segs,
                &to_main_fn(qual_node),
                env.file_scope,
                &node_ctx.effective_env_tier,
                node_ctx.effective_msrv,
                env.file_ctx,
                env.parent_loader,
            ) == Res::Local
        {
            sink.reject(|| {
                format!(
                    "UFCS qualifier `{}` resolves to a local type shadowing the standard library type",
                    compact_snippet_one_line(&qual_node.text().to_string())
                )
            });
            return None;
        }
    }

    // 3. Evaluate `where` predicates!
    for (hole, pred) in where_preds {
        let Some(bound) = lookup_bind(&raw_match.binds, hole) else {
            sink.reject(|| format!("missing binding for `${hole}`"));
            return None;
        };
        let outcome = eval_where_pred(pred, bound, &raw_match.binds, &pred_ctx, &mut check_notes);
        match outcome {
            Tri::Yes => {}
            Tri::No => {
                sink.reject(|| {
                    format_where_pred_rejection(hole, pred, bound, outcome, &pred_ctx, &to_main_fn)
                });
                return None;
            }
            Tri::Unknown => {
                let is_not_in_const = matches!(
                    pred,
                    crate::preds::WherePred::Not(inner)
                        if matches!(inner.as_ref(), crate::preds::WherePred::InConst)
                );
                if matches!(pred, crate::preds::WherePred::ResolvesTo(_)) || is_not_in_const {
                    downgraded_to_check = true;
                } else {
                    sink.reject(|| {
                        format_where_pred_rejection(
                            hole,
                            pred,
                            bound,
                            outcome,
                            &pred_ctx,
                            &to_main_fn,
                        )
                    });
                    return None;
                }
            }
        }
    }

    // 4. Evaluate `check` predicate (`Tri::No` silently drops false positive; `Tri::Yes` upgrades `Check -> Exact`)!
    let mut upgraded_check_to_exact = false;
    if let Some(ref cp) = rule.check_pred {
        match cp.eval(&raw_match.binds, &pred_ctx) {
            Tri::No => {
                sink.reject(|| {
                    format!(
                        "`check` condition proved false ({})",
                        cp.human_description()
                    )
                });
                return None;
            }
            Tri::Yes => upgraded_check_to_exact = true,
            Tri::Unknown => {}
        }
    }
    // Built-in `cast_sign` detector type check: if `TypeOracle` proves `$expr` is NOT `$from_ty` (e.g. `f64 as u32`), drop!
    if rule.detector.as_deref() == Some("cast_sign")
        && let (Some(expr_b), Some(from_ty_b)) = (
            lookup_bind(&raw_match.binds, "expr"),
            lookup_bind(&raw_match.binds, "from_ty"),
        )
        && let Some(expr_n) = expr_b.as_node()
    {
        let main_expr = to_main_fn(expr_n);
        match env.type_oracle.eval_type_of(
            expr_n,
            &main_expr,
            &[TypeCategory::parse(from_ty_b.norm_text())],
            &pred_ctx,
        ) {
            Tri::No => {
                sink.reject(|| {
                    format!(
                        "expression `{}` is not of integer type `{}`",
                        expr_b.norm_text(),
                        from_ty_b.norm_text()
                    )
                });
                return None;
            }
            Tri::Yes if rule.check_pred.is_none() => upgraded_check_to_exact = true,
            _ => {}
        }
    }

    // 5. Select best `CompiledAfter` variant (or diagnostic-only mode when `after_variants` is empty).
    let before_counts = form.map(|f| &f.pattern.hole_counts);

    let (
        effective_since,
        effective_tier,
        selected_after,
        variant_verified_by,
        variant_namesake_receivers,
        variant_introduces_new_syntax,
        final_binds,
        preserved_hole_ranges,
        force_placeholder_from_after,
    ) = if after_variants.is_empty() {
        if !node_ctx
            .effective_env_tier
            .supports(rule.crate_tier, env.file_ctx.target_kind)
        {
            env.hidden_by_env_tier.set(env.hidden_by_env_tier.get() + 1);
            sink.reject(|| {
                format!(
                    "requires `{}` crate tier, unavailable in `{:?}`",
                    rule.crate_tier, node_ctx.effective_env_tier
                )
            });
            return None;
        }
        if in_const == Some(true)
            && (!rule.const_allowed
                || rule
                    .const_since
                    .is_none_or(|cs| node_ctx.effective_msrv < cs))
        {
            sink.reject(|| "not allowed in `const` context at this MSRV".to_string());
            return None;
        }
        let eff_since = if in_const == Some(true) {
            rule.const_since.map_or(rule.since, |cs| cs.max(rule.since))
        } else {
            rule.since
        };
        let pres: Vec<Range<usize>> = raw_match
            .binds
            .iter()
            .filter_map(|(_, b)| b.disk_range.clone())
            .collect();
        (
            eff_since,
            rule.crate_tier,
            None,
            rule.verified_by,
            &[][..],
            rule.introduces_new_syntax,
            raw_match.binds,
            pres,
            false,
        )
    } else {
        let mut chosen: Option<(&CompiledAfter, Binds, bool)> = None;
        let mut saw_env_tier_rejection = false;
        let mut variant_trace_notes: Vec<String> = Vec::new();
        for (v_idx, cand_after) in after_variants.iter().enumerate() {
            if node_ctx.effective_msrv < cand_after.since {
                if S::ACTIVE {
                    variant_trace_notes.push(format!(
                        "after #{v_idx} (`{}`): requires Rust >= {} (effective MSRV is {})",
                        compact_snippet_one_line(&cand_after.raw_src),
                        cand_after.since,
                        node_ctx.effective_msrv
                    ));
                }
                continue;
            }
            if let Some(min_ed) = cand_after.min_edition
                && env.edition < min_ed
            {
                if S::ACTIVE {
                    variant_trace_notes.push(format!(
                        "after #{v_idx} (`{}`): requires edition >= {} (site uses edition {})",
                        compact_snippet_one_line(&cand_after.raw_src),
                        min_ed.as_str(),
                        env.edition.as_str()
                    ));
                }
                continue;
            }
            if !node_ctx
                .effective_env_tier
                .supports(cand_after.crate_tier, env.file_ctx.target_kind)
            {
                saw_env_tier_rejection = true;
                if S::ACTIVE {
                    variant_trace_notes.push(format!(
                        "after #{v_idx} (`{}`): requires `{}` crate tier, unavailable in `{:?}`",
                        compact_snippet_one_line(&cand_after.raw_src),
                        cand_after.crate_tier,
                        node_ctx.effective_env_tier
                    ));
                }
                continue;
            }
            if in_const == Some(true)
                && (!cand_after.const_allowed
                    || cand_after
                        .const_since
                        .is_none_or(|cs| node_ctx.effective_msrv < cs))
            {
                if S::ACTIVE {
                    let cs_note = cand_after.const_since.map_or_else(
                        || "never const-stable".to_string(),
                        |cs| format!("const since Rust {cs}"),
                    );
                    variant_trace_notes.push(format!(
                        "after #{v_idx} (`{}`): rejected in `const` context ({cs_note})",
                        compact_snippet_one_line(&cand_after.raw_src)
                    ));
                }
                continue;
            }

            let mut v_binds = raw_match.binds.clone();
            if let Some(ref w) = cand_after.when
                && !w.holds(&v_binds)
            {
                if S::ACTIVE {
                    let eval_str = match w.eval(&v_binds) {
                        Some(crate::preds::EvalVal::Bool(b)) => format!("`{b}`"),
                        Some(crate::preds::EvalVal::Int { value, .. }) => format!("`{value}`"),
                        Some(crate::preds::EvalVal::Text(t)) => format!("`{t:?}`"),
                        None => "non-constant / unevaluable".to_string(),
                    };
                    let binds_str: Vec<String> = v_binds
                        .iter()
                        .map(|(k, b)| {
                            format!("${k} = `{}`", compact_snippet_one_line(b.norm_text()))
                        })
                        .collect();
                    let binds_suffix = if binds_str.is_empty() {
                        String::new()
                    } else {
                        format!(" (bindings: {})", binds_str.join(", "))
                    };
                    variant_trace_notes.push(format!(
                        "after #{v_idx} (`{}`): `when` predicate `{}` evaluated to {eval_str}{binds_suffix}",
                        compact_snippet_one_line(&cand_after.raw_src),
                        w.raw_src
                    ));
                }
                continue;
            }
            if !eval_compute_map(&cand_after.compute, &mut v_binds) {
                if S::ACTIVE {
                    let keys: Vec<&str> = cand_after.compute.keys().map(String::as_str).collect();
                    variant_trace_notes.push(format!(
                        "after #{v_idx} (`{}`): `compute` expression [{}] could not be evaluated (or overflowed)",
                        compact_snippet_one_line(&cand_after.raw_src),
                        keys.join(", ")
                    ));
                }
                continue;
            }

            if !check_after_hole_safety(ed_pat, before_counts, cand_after, &v_binds, &pred_ctx) {
                if S::ACTIVE {
                    variant_trace_notes.push(format!(
                        "after #{v_idx} (`{}`): replacement duplicates an impure expression or uses an unsafe pattern binding in expression position",
                        compact_snippet_one_line(&cand_after.raw_src)
                    ));
                }
                continue;
            }

            let has_placeholder_hazard =
                detect_after_placeholder_hazards(ed_pat, cand_after, &v_binds);
            chosen = Some((cand_after, v_binds, has_placeholder_hazard));
            break;
        }

        let Some((winner, v_binds, hazard)) = chosen else {
            if saw_env_tier_rejection {
                env.hidden_by_env_tier.set(env.hidden_by_env_tier.get() + 1);
            }
            sink.reject(|| variant_trace_notes.join("; "));
            return None;
        };
        let eff_since = if in_const == Some(true) {
            winner
                .const_since
                .map_or(winner.since, |cs| cs.max(winner.since))
        } else {
            winner.since
        };
        let pres = collect_preserved_hole_ranges(winner, &v_binds);
        (
            eff_since,
            winner.crate_tier,
            Some(SelectedAfter {
                kind: winner.kind,
                raw_template: winner.raw_src.clone(),
            }),
            winner.verified_by.or(rule.verified_by),
            winner.namesake_receivers.as_slice(),
            winner.introduces_new_syntax || rule.introduces_new_syntax,
            v_binds,
            pres,
            hazard,
        )
    };

    // 6. Compute final `Confidence`, `check_condition`, `verified_by`, `msrv_ambiguous`, `needs_clippy`, and `Applicability` (`design.md §4.4`, `Р3-2`, `Р3-4`, `Р5 §1.2.1`)!
    let mut effective_verified_by =
        if (raw_match.via_ufcs || downgraded_to_check) && variant_verified_by.is_none() {
            Some(VerifiedBy::Build)
        } else {
            variant_verified_by
        };

    // Preserve `Confidence::Check` when `VerifiedBy::Reading` is set (`Р3-4`: type resolution alone cannot discharge a semantic reading check!).
    let mut effective_confidence = if downgraded_to_check {
        Confidence::Check
    } else if upgraded_check_to_exact
        && check_notes.is_empty()
        && effective_verified_by != Some(VerifiedBy::Reading)
    {
        Confidence::Exact
    } else {
        rule.confidence
    };

    if !check_notes.is_empty() {
        effective_confidence = Confidence::Check;
    }

    let before_proves_std_enum = ed_pat.is_some_and(|ep| {
        ep.required_idents
            .iter()
            .any(|id| matches!(id.as_str(), "Some" | "None" | "Ok" | "Err"))
    }) || rule.detector.as_deref() == Some("result_map");

    let msrv_ambiguous = variant_namesake_receivers.iter().any(|nr| {
        let ceiling_exceeded = nr
            .msrv_ceiling
            .is_some_and(|ceil| node_ctx.effective_msrv < ceil)
            || (in_const == Some(true)
                && nr
                    .const_ceiling
                    .is_some_and(|c_ceil| node_ctx.effective_msrv < c_ceil));
        if !ceiling_exceeded {
            return false;
        }
        let this_receiver_proven = upgraded_check_to_exact
            || before_proves_std_enum
            || nr.receiver_hole.as_deref().is_some_and(|rh| {
                where_preds.iter().any(|(h, p)| {
                    h == rh
                        && matches!(
                            p,
                            crate::preds::WherePred::LocalType { .. }
                                | crate::preds::WherePred::ResolvesTo(_)
                                | crate::preds::WherePred::IntLiteral
                                | crate::preds::WherePred::UintLiteral
                                | crate::preds::WherePred::FloatLiteral
                                | crate::preds::WherePred::StringLiteral
                                | crate::preds::WherePred::ByteStringLiteral
                                | crate::preds::WherePred::CStringLiteral
                                | crate::preds::WherePred::CharLiteral
                        )
                })
            });
        !this_receiver_proven
    });

    let needs_clippy = node_ctx.enclosing_clippy_expect;
    if needs_clippy && effective_verified_by.is_none() {
        effective_verified_by = Some(VerifiedBy::Build);
    }
    if node_ctx.enclosing_rustdoc_expect {
        // `cargo check` and `cargo clippy` both suppress `unfulfilled_lint_expectations` for `#[expect(rustdoc::...)]`.
        effective_verified_by = None;
    }

    // Any replacement introducing new Rust surface syntax inside an item carrying an unknown external
    // proc-macro attribute is capped at `MaybeIncorrect` (`verified_by = Build`), so real `cargo check`
    // validates the actual proc-macro in `--verify` / `--fix --verified` without guessing `Cargo.lock` (`Р4`).
    let proc_macro_syn_risk = variant_introduces_new_syntax
        && (node_ctx.under_proc_macro_attr || node_ctx.under_cfg_proc_macro_attr);
    if (msrv_ambiguous || proc_macro_syn_risk)
        && !node_ctx.enclosing_rustdoc_expect
        && effective_verified_by.is_none()
    {
        effective_verified_by = Some(VerifiedBy::Build);
    }

    let check_condition = if effective_confidence == Confidence::Check {
        let mut parts = Vec::new();
        if let Some(ref msg) = rule.check_message {
            parts.push(msg.clone());
        }
        parts.extend(check_notes);
        (!parts.is_empty()).then(|| parts.join("; "))
    } else {
        None
    };

    let applicability = selected_after.as_ref().map(|_| {
        compute_applicability(
            rule,
            effective_confidence,
            &check_condition,
            effective_verified_by,
            &node_ctx,
            env.file_ctx,
            &origin,
            raw_match.via_ufcs,
            &raw_match.skeleton_flags,
            force_placeholder_from_after,
            msrv_ambiguous,
            proc_macro_syn_risk,
        )
    });

    let start = env.line_index.line_col(env.raw_text, disk_range.start);
    let end = env.line_index.line_col(env.raw_text, disk_range.end);

    let main_host = env.coord.main_node_for(&raw_match.tail_node);
    let in_doc_example = matches!(origin, FindingOrigin::DocExample { .. });
    let scope_chain = compute_scope_chain(main_host, in_doc_example);

    let scalar_lit_ranges: Vec<TextRange> = final_binds
        .iter()
        .filter_map(|(_k, b)| {
            let n = b.as_node()?;
            if n.kind() == SyntaxKind::LITERAL {
                b.tree_range
            } else {
                None
            }
        })
        .collect();
    let structural_sketch = compute_structural_sketch(
        candidate,
        raw_match.tree_range,
        raw_match.via_return_pair,
        &scalar_lit_ranges,
    );
    let allowed_clippy_lints = env
        .coord
        .compute_allowed_clippy_lints(&raw_match.tail_node, env.file_ctx);
    let enclosing_anchor_lines = env.coord.compute_enclosing_anchor_lines(
        &raw_match.tail_node,
        start.line,
        env.line_index,
        env.raw_text,
    );

    Some(Finding {
        rule_id: rule.id.clone(),
        rule_aliases: rule.aliases.clone(),
        supersedes: rule.supersedes.clone(),
        message: rule.message.clone(),
        byte_range: disk_range,
        start,
        end,
        since: effective_since,
        crate_tier: effective_tier,
        confidence: effective_confidence,
        status: rule.status,
        default: rule.default,
        semver: rule.semver,
        semver_position: node_ctx.semver_position,
        in_opaque_pub_body: node_ctx.in_opaque_pub_body,
        cfg_guarded: node_ctx.cfg_guarded,
        under_cfg_test: node_ctx.under_cfg_test,
        in_const,
        origin,
        via_ufcs: raw_match.via_ufcs,
        via_return_pair: raw_match.via_return_pair,
        skeleton_flags: raw_match.skeleton_flags,
        applicability,
        verified_by: effective_verified_by,
        check_condition,
        keep_when: rule.keep_when.clone(),
        behavior: rule.behavior.clone(),
        clippy_lints: rule.clippy_lints.clone(),
        selected_form_index: form.map(|f| f.index),
        selected_after,
        suggested_replacement: None,
        binds: final_binds
            .iter()
            .map(|(k, b)| (k.clone(), b.to_captured()))
            .collect(),
        preserved_hole_ranges,
        specificity,
        scope_chain,
        structural_sketch,
        allowed_clippy_lints,
        enclosing_anchor_lines,
        msrv_ambiguous,
        needs_clippy,
    })
}

fn compact_snippet_one_line(s: &str) -> String {
    let joined = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() > 72 {
        let mut out: String = joined.chars().take(69).collect();
        out.push_str("...");
        out
    } else {
        joined
    }
}

fn format_where_pred_rejection(
    hole: &str,
    pred: &crate::preds::WherePred,
    bound: &crate::preds::Bound,
    outcome: Tri,
    ctx: &PredEvalContext<'_>,
    to_main_fn: &dyn Fn(&SyntaxNode) -> SyntaxNode,
) -> String {
    let bound_text = compact_snippet_one_line(&bound.to_captured().raw_text);
    if let crate::preds::WherePred::ResolvesTo(targets) = pred {
        if let Some(node) = bound.as_node()
            && let Some((leading_cc, segs)) = extract_path_segments(node)
        {
            let main_n = to_main_fn(node);
            let res = resolve_path_at(
                leading_cc,
                &segs,
                &main_n,
                ctx.file_scope,
                ctx.effective_env_tier,
                ctx.effective_msrv,
                ctx.file_ctx,
                ctx.parent_loader,
            );
            let res_desc = match res {
                Res::Local => format!(
                    "`{bound_text}` resolves to a local definition/import in this crate (`Res::Local`), shadowing or distinct from [{}]",
                    targets.join(", ")
                ),
                Res::Path(actual) => format!(
                    "`{bound_text}` resolved to `{actual}`, which does not match expected [{}]",
                    targets.join(", ")
                ),
                Res::Unknown => format!(
                    "`{bound_text}` is unresolved/ambiguous (`Res::Unknown`) and did not match expected [{}]",
                    targets.join(", ")
                ),
            };
            return format!("`where.${hole} = \"{pred}\"` failed: {res_desc}");
        }
        return format!(
            "`where.${hole} = \"{pred}\"` failed: `${hole}` (`{bound_text}`) is not a resolvable path"
        );
    }

    let state_word = match outcome {
        Tri::No => "evaluated to false",
        Tri::Unknown => "could not be proven statically (`Unknown`)",
        Tri::Yes => "passed",
    };
    format!("`where.${hole} = \"{pred}\"` {state_word} on `${hole}` = `{bound_text}`")
}

/// Checks `Pat` -> `Expr` safety and multiplicity changes (`1 -> 2+` or `2+ -> 1`) on `after` (`Р5 §1.2.2`)!
pub(crate) fn check_after_hole_safety(
    ed_pat: Option<&EditionPattern>,
    before_counts: Option<&BTreeMap<String, usize>>,
    after: &CompiledAfter,
    binds: &Binds,
    pred_ctx: &PredEvalContext<'_>,
) -> bool {
    for (h_name, &after_cnt) in &after.hole_counts {
        if after.seq_holes.contains(h_name) {
            continue;
        }
        let Some(bound) = lookup_bind(binds, h_name) else {
            continue;
        };
        let Some(node) = bound.as_node() else {
            continue;
        };

        // If `bound` came from a `Pat` in `before`, and `after` places `$h` into any non-`Pat` position,
        // verify `is_valid_binding_ident_pat` using the pre-parsed `after` AST (`Р5 §1.2.2`)!
        if bound.from_pat && after_cnt >= 1 {
            let pat_only_in_after = after
                .ast_analysis
                .hole_roles
                .get(h_name)
                .is_some_and(|r| !r.is_empty() && r.iter().all(|role| *role == HoleRole::Pat));
            if !pat_only_in_after && !is_valid_binding_ident_pat(node, true, pred_ctx) {
                return false;
            }
        }

        // Multiplicity change check (`T02` invariant #6): `1 -> 2+` or `2+ -> 1` on `Expr` holes
        // requires `is_pure_value_expr(node) || is_place_expr(node)`!
        if let (Some(bc_map), Some(ep)) = (before_counts, ed_pat) {
            let b_cnt = bc_map.get(h_name).copied().unwrap_or(0);
            let is_expr_role = ep
                .hole_roles
                .get(h_name)
                .is_some_and(|r| r.contains(&HoleRole::Expr) && !r.contains(&HoleRole::Pat));
            let multiplicity_changed =
                (b_cnt == 1 && after_cnt >= 2) || (b_cnt >= 2 && after_cnt == 1);
            if is_expr_role
                && multiplicity_changed
                && !(is_pure_value_expr(node) || is_place_expr(node))
            {
                return false;
            }
        }
    }
    true
}

/// Detects `HasPlaceholders` hazards prior to `T04` rendering using pre-parsed AST roles (`design.md §4.4`, `Р5 §1.2.2`):
/// 1. Unsuffixed integer literal before an inherent method call (`E0689`, e.g. `1.cast_signed()`).
/// 2. Moving a `$hole` or `$$$seq` containing escaping control flow into a newly introduced closure or `async`/`try`/`gen` block!
fn detect_after_placeholder_hazards(
    ed_pat: Option<&EditionPattern>,
    after: &CompiledAfter,
    binds: &Binds,
) -> bool {
    let analysis = &after.ast_analysis;
    for (h_name, bound) in binds {
        let newly_in_closure = analysis.closure_holes.contains(h_name)
            && !ed_pat.is_some_and(|ep| ep.closure_holes.contains(h_name));
        let newly_in_async = analysis.async_or_try_holes.contains(h_name)
            && !ed_pat.is_some_and(|ep| ep.async_or_try_holes.contains(h_name));
        let newly_isolated = newly_in_closure || newly_in_async;

        if let Some(node) = bound.as_node() {
            if analysis.direct_receiver_holes.contains(h_name)
                && let Some(int_lit) = parse_int_literal_node(node)
                && int_lit.suffix.is_none()
            {
                // Unsuffixed integer literal receiver on an inherent primitive method (`E0689`)!
                return true;
            }

            if newly_isolated && subtree_has_escaping_control_flow(node) {
                return true;
            }
        } else if let crate::preds::BoundKind::Seq { ref elements, .. } = bound.kind
            && newly_isolated
            && elements
                .iter()
                .filter_map(|el| el.as_node())
                .any(subtree_has_escaping_control_flow)
        {
            return true;
        }
    }
    false
}

/// Checks if `node` contains control-flow constructs (`?`, `.await`, `return`, `break`, `continue`,
/// `yield`, `yeet`, `become`, or non-pure macro calls like `bail!`/`ensure!`/`ready!`) outside
/// already-nested closures or loops (`design.md §4.4` line 515, `Р2-1`).
pub fn subtree_has_escaping_control_flow(node: &SyntaxNode) -> bool {
    check_control_flow_rec(node, false)
}

fn check_control_flow_rec(node: &SyntaxNode, inside_loop: bool) -> bool {
    match node.kind() {
        SyntaxKind::CLOSURE_EXPR | SyntaxKind::FN => return false,
        SyntaxKind::BLOCK_EXPR
            if node
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::ASYNC_KW) =>
        {
            return false;
        }
        SyntaxKind::TRY_EXPR
        | SyntaxKind::AWAIT_EXPR
        | SyntaxKind::RETURN_EXPR
        | SyntaxKind::YIELD_EXPR
        | SyntaxKind::YEET_EXPR
        | SyntaxKind::BECOME_EXPR => return true,
        SyntaxKind::BREAK_EXPR | SyntaxKind::CONTINUE_EXPR => {
            // Unlabeled `break`/`continue` inside a loop already contained inside `node` stays local;
            // labeled `break 'outer` or any `break`/`continue` outside an inner loop escapes!
            let has_label = node
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::LIFETIME_IDENT);
            if !inside_loop || has_label {
                return true;
            }
        }
        SyntaxKind::MACRO_CALL => {
            let mac_name = node
                .children()
                .find(|c| c.kind() == SyntaxKind::PATH)
                .map(|p| {
                    non_noise_tokens(&p)
                        .map(|t| strip_raw_ident(t.text()).to_string())
                        .collect::<String>()
                })
                .unwrap_or_default();
            if !is_allowlisted_pure_macro(&mac_name) {
                return true;
            }
            // Even inside an allowlisted macro (`assert!`, `println!`, `vec!`), scan its `TOKEN_TREE`
            // for `?`, `await`, `return`, `break`, `continue`, `yield`, `yeet`, `become`!
            if let Some(tt) = node.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
                && token_tree_has_control_flow_tokens(&tt)
            {
                return true;
            }
            return false;
        }
        _ => {}
    }

    let next_in_loop = inside_loop
        || matches!(
            node.kind(),
            SyntaxKind::LOOP_EXPR | SyntaxKind::WHILE_EXPR | SyntaxKind::FOR_EXPR
        );
    for child in node.children() {
        if check_control_flow_rec(&child, next_in_loop) {
            return true;
        }
    }
    false
}

fn token_tree_has_control_flow_tokens(tt: &SyntaxNode) -> bool {
    for tok in non_noise_tokens(tt) {
        match tok.kind() {
            SyntaxKind::QUESTION
            | SyntaxKind::AWAIT_KW
            | SyntaxKind::RETURN_KW
            | SyntaxKind::BREAK_KW
            | SyntaxKind::CONTINUE_KW
            | SyntaxKind::YIELD_KW
            | SyntaxKind::BECOME_KW => return true,
            SyntaxKind::IDENT if matches!(strip_raw_ident(tok.text()), "yeet" | "asm") => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn collect_preserved_hole_ranges(after: &CompiledAfter, binds: &Binds) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for h_name in after.hole_counts.keys() {
        if let Some(b) = lookup_bind(binds, h_name)
            && let Some(ref dr) = b.disk_range
        {
            out.push(dr.clone());
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_applicability(
    rule: &CompiledRule,
    effective_confidence: Confidence,
    check_condition: &Option<String>,
    effective_verified_by: Option<VerifiedBy>,
    node_ctx: &NodeEffectiveContext,
    file_ctx: &FileContext,
    origin: &FindingOrigin,
    via_ufcs: bool,
    flags: &SkeletonFlags,
    force_placeholder_from_after: bool,
    msrv_ambiguous: bool,
    proc_macro_syn_risk: bool,
) -> Applicability {
    // 1. `HasPlaceholders` conditions (`design.md §4.4` line 515)
    let crosses_hidden_doc = matches!(
        origin,
        FindingOrigin::DocExample {
            crosses_hidden_line: true,
            ..
        }
    );
    if flags.has_inner_cfg || crosses_hidden_doc || force_placeholder_from_after {
        return Applicability::HasPlaceholders;
    }

    // 2. `MachineApplicable` conditions (`design.md §4.4` line 513, `Р3-2`) — ALL must hold!
    let semver_safe = rule.semver == SemverImpact::None
        || node_ctx.semver_position == SemverPosition::Body
        || (node_ctx.semver_position == SemverPosition::InternalItem
            && !node_ctx.in_opaque_pub_body);

    let origin_allows_machine = match origin {
        FindingOrigin::Ast => true,
        FindingOrigin::MacroArg {
            allowlisted_pure_macro,
            ..
        } => *allowlisted_pure_macro,
        FindingOrigin::AttrArg { .. } | FindingOrigin::DocExample { .. } => false,
    };

    let skeleton_clean = !flags.has_inner_expect
        && !flags.has_inner_other_attr
        && !flags.has_non_hole_comments
        && !flags.has_expect_risk_lint
        && !flags.under_ref_expr
        && !node_ctx.enclosing_clippy_expect
        && !node_ctx.enclosing_rustdoc_expect
        && !msrv_ambiguous
        && !proc_macro_syn_risk;

    if effective_confidence == Confidence::Exact
        && check_condition.is_none()
        && rule.behavior.is_none()
        && semver_safe
        && rule.earned == Some(Applicability::MachineApplicable)
        && file_ctx.is_msrv_reliable
        && origin_allows_machine
        && skeleton_clean
        && !via_ufcs
        && effective_verified_by.is_none()
    {
        Applicability::MachineApplicable
    } else {
        Applicability::MaybeIncorrect
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::InventoryIndex;

    fn compile_rule(toml_src: &str) -> CompiledRule {
        CompiledRule::from_toml_str(toml_src, InventoryIndex::builtin()).unwrap()
    }

    #[test]
    fn scans_bom_crlf_macros_docs_and_resolves_conflicts() {
        let duration_rule = compile_rule(
            r#"
id = "duration-coarser-unit"
message = "Use coarser Duration constructor."
requires = ["duration_constructors_lite"]
confidence = "exact"
status = "stable"
earned = "MachineApplicable"
behavior = "none"

[[form]]
before.expr = "$d::from_secs($n)"
where.d = "resolves_to(std::time::Duration, core::time::Duration)"
where.n = "int_literal"
[[form.after]]
when = "$n > 0 && $n % 3600 == 0"
compute = { m = "$n / 3600" }
expr = "$d::from_hours($m)"
"#,
        );

        let bool_ok_or_rule = compile_rule(
            r#"
id = "bool-ok-or"
message = "Use `bool::ok_or`."
requires = ["bool_to_result"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "if $c { Ok(()) } else { Err($e) }"
where.e = "pure_value"
[[form.after]]
expr = "$c.ok_or($e)"

[[form]]
before.expr = "if $c { Ok(()) } else { Err($e) }"
where.e = "not(pure_value)"
[[form.after]]
const = false
verified-by = "build"
expr = "$c.ok_or_else(|| $e)"
"#,
        );

        // Include UTF-8 BOM (`\u{FEFF}`) + `\r\n` CRLF + ecosystem reexport (`tokio::time::Duration`) + nested hole!
        let src = concat!(
            "\u{FEFF}use tokio::time::Duration;\r\n",
            "\r\n",
            "/// ```rust\r\n",
            "/// # use std::time::Duration;\r\n",
            "/// let _ = Duration::from_secs(7200);\r\n",
            "/// ```\r\n",
            "pub fn check(flag: bool) -> Result<(), Duration> {\r\n",
            "    println!(\"{:?}\", Duration::from_secs(3600));\r\n",
            "    if flag { Ok(()) } else { Err(Duration::from_secs(3600)) }\r\n",
            "}\r\n",
        );

        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2021);
        let rules = vec![duration_rule, bool_ok_or_rule];
        let out = scan_file_default(src, &fctx, &rules);

        // Expect 4 findings:
        // 1. `Duration::from_secs(7200)` in doctest (`MaybeIncorrect` because DocExample)
        // 2. `Duration::from_secs(3600)` in `println!` (`MachineApplicable` because allowlisted pure macro + `earned`)
        // 3. `if flag { Ok(()) } else { Err(Duration::from_secs(3600)) }` (`bool-ok-or`)
        // 4. `Duration::from_secs(3600)` preserved INSIDE `$e` of `bool-ok-or` (`MachineApplicable`)!
        assert_eq!(out.findings.len(), 4);

        for f in &out.findings {
            assert!(src.is_char_boundary(f.byte_range.start));
            assert!(src.is_char_boundary(f.byte_range.end));
        }

        assert_eq!(
            &src[out.findings[0].byte_range.clone()],
            "Duration::from_secs(7200)"
        );
        assert_eq!(
            out.findings[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );

        assert_eq!(
            &src[out.findings[1].byte_range.clone()],
            "Duration::from_secs(3600)"
        );
        assert_eq!(
            out.findings[1].applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(out.findings[1].in_const, None); // `Unknown` inside macro fragment!

        assert_eq!(out.findings[2].rule_id, "bool-ok-or");
        assert_eq!(out.findings[3].rule_id, "duration-coarser-unit");
        assert_eq!(
            &src[out.findings[3].byte_range.clone()],
            "Duration::from_secs(3600)"
        );
    }

    #[test]
    fn conflict_resolver_suppresses_skeleton_overlap_and_honors_supersedes() {
        let inv = InventoryIndex::builtin();
        let outer = CompiledRule::from_toml_str(
            r#"
id = "slice-sorted"
message = "Use is_sorted."
requires = ["is_sorted"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"

[[form]]
before.expr = "$s.windows(2).all(|$w| $w[0] <= $w[1])"
[[form.after]]
expr = "$s.is_sorted()"
"#,
            inv,
        )
        .unwrap();

        let inner_skeleton = CompiledRule::from_toml_str(
            r#"
id = "array-win"
message = "Use array_windows."
requires = ["array_windows"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"

[[form]]
before.expr = "$s.windows(2)"
"#,
            inv,
        )
        .unwrap();

        let code = "fn f(data: &[i32]) -> bool { data.windows(2).all(|w| w[0] <= w[1]) }";
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
        let out = scan_file_default(code, &fctx, &[outer, inner_skeleton]);
        // `array-win` overlaps `.windows(2)` in `slice-sorted`'s skeleton and MUST be suppressed!
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule_id, "slice-sorted");
    }

    #[test]
    fn doctest_macro_resolves_local_import_and_not_in_const_handles_macro_fragments() {
        let inv = InventoryIndex::builtin();
        let dur_rule = CompiledRule::from_toml_str(
            r#"
id = "dur-check"
message = "Use from_mins."
requires = ["duration_constructors_lite"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "$d::from_secs($n)"
where.d = "resolves_to(std::time::Duration)"
where.n = ["int_literal", "not(in_const)"]

[[form.after]]
when = "$n == 60"
expr = "$d::from_mins(1)"
"#,
            inv,
        )
        .unwrap();

        let code = r#"
use std::time::Duration;

/// ```
/// # use std::time::Duration;
/// assert_eq!(Duration::from_secs(60).as_secs(), 60);
/// ```
fn demo() {
    assert_eq!(const { Duration::from_secs(60) }.as_secs(), 60);
    assert_eq!(Duration::from_secs(60).as_secs(), 60);
}
"#;
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
        let out = scan_file_default(code, &fctx, &[dur_rule]);
        // Must match the doctest `assert_eq!` AND the non-const `assert_eq!` in `demo()`,
        // while rejecting `const { Duration::from_secs(60) }`!
        assert_eq!(out.findings.len(), 2);
        assert!(matches!(
            out.findings[0].origin,
            FindingOrigin::DocExample { .. }
        ));
        assert_eq!(out.findings[1].confidence, Confidence::Check);
    }

    #[test]
    fn preserves_reading_check_downgrades_clippy_expect_proc_macro_syn_and_unlocks_rustversion_since()
     {
        struct YesOracle;
        impl TypeOracle for YesOracle {
            fn eval_type_of(
                &self,
                _expr_node: &SyntaxNode,
                _main_node: &SyntaxNode,
                _categories: &[TypeCategory],
                _ctx: &PredEvalContext<'_>,
            ) -> Tri {
                Tri::Yes
            }
            fn eval_implements(
                &self,
                _expr_node: &SyntaxNode,
                _main_node: &SyntaxNode,
                _trait_name: &str,
                _ctx: &PredEvalContext<'_>,
            ) -> Tri {
                Tri::Yes
            }
        }

        let reading_rule = compile_rule(
            r#"
id = "reading-check"
message = "Semantic reading check."
requires = ["bool_to_result"]
confidence = "check"
verified-by = "reading"
check = { predicate = "type_of($x, bool)", message = "verify side effects manually" }
status = "preview"
behavior = "none"
[[form]]
before.expr = "legacy_call($x)"
[[form.after]]
expr = "$x.ok_or(())"
"#,
        );
        let fctx_95 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 99), RustEdition::Edition2024);
        let out_read = scan_file(
            "fn f(b: bool) { let _ = legacy_call(b); }",
            &fctx_95,
            &[reading_rule],
            &(),
            &YesOracle,
        );
        assert_eq!(out_read.findings.len(), 1);
        assert_eq!(out_read.findings[0].confidence, Confidence::Check);
        assert_eq!(out_read.findings[0].verified_by, Some(VerifiedBy::Reading));

        let cstr_rule = compile_rule(
            r#"
id = "cstr-earned"
message = "Use c-string."
requires = ["c_str_literals"]
confidence = "exact"
status = "stable"
earned = "MachineApplicable"
behavior = "none"
[[form]]
before.expr = "make_cstr()"
[[form.after]]
expr = "c\"ok\""
"#,
        );
        let pm_code = r#"
#[tracing::instrument]
fn traced() {
    let _ = make_cstr();
}

#[expect(clippy::something)]
fn under_expect() {
    let _ = make_cstr();
}

fn plain_item() {
    let _ = make_cstr();
}
"#;
        let out_pm = scan_file_default(pm_code, &fctx_95, std::slice::from_ref(&cstr_rule));
        assert_eq!(out_pm.findings.len(), 3);
        // Under external proc-macro `#[tracing::instrument]`, new surface syntax (`c"ok"`) is capped at `MaybeIncorrect` (`Build`):
        assert_eq!(
            out_pm.findings[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(out_pm.findings[0].verified_by, Some(VerifiedBy::Build));
        // Under `#[expect(clippy::...)]`, capped at `MaybeIncorrect` with `needs_clippy = true`:
        assert_eq!(
            out_pm.findings[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(out_pm.findings[1].needs_clippy);
        // Unattributed `plain_item()` keeps `MachineApplicable`:
        assert_eq!(
            out_pm.findings[2].applicability,
            Some(Applicability::MachineApplicable)
        );

        // `#[rustversion::since(1.80)]` inside a crate with MSRV 1.70 unlocks a 1.77 rule!
        let fctx_170 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 70), RustEdition::Edition2021);
        let rv_code = r#"
fn unguarded() { let _ = make_cstr(); }
#[rustversion::since(1.80)]
fn guarded() { let _ = make_cstr(); }
"#;
        let out_rv = scan_file_default(rv_code, &fctx_170, &[cstr_rule]);
        assert_eq!(out_rv.findings.len(), 1);
        assert!(out_rv.findings[0].cfg_guarded);
    }

    #[test]
    fn round5_after_ast_analysis_namesake_receiver_min_edition_pat_expr_dbg_and_async_diverge() {
        // 1. Per-variant `min_edition` (`Р5 §1.2.3`): Variant 0 requires Edition 2024 while Variant 1
        //    is Edition 2021-compatible (`c_str_literals`, 1.77). `rule.edition` MUST remain `None`,
        //    selecting Variant 1 on Edition 2021 and Variant 0 on Edition 2024!
        let dual_ed_rule = compile_rule(
            r#"
id = "dual-edition-fallback"
message = "Modernize."
requires = ["c_str_literals", "edition-2024::let-chains"]
confidence = "exact"
status = "stable"
earned = "MachineApplicable"
behavior = "none"

[[form]]
before.expr = "legacy_op($a, $b)"

[[form.after]]
requires = ["edition-2024::let-chains"]
expr = "$a || $b"

[[form.after]]
requires = ["c_str_literals"]
expr = "fallback_2021($a, $b)"
"#,
        );
        assert_eq!(dual_ed_rule.edition, None);
        let fctx_2021 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2021);
        let fctx_2024 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2024);
        // Also test `$a || $b` with `fallible()?`: `||` is boolean OR (NOT a closure!), so `?` in `$a`
        // MUST NOT be falsely downgraded to `HasPlaceholders`!
        let code_or = "fn run() -> Result<bool, ()> { Ok(legacy_op(step()?, false)) }";
        let out_2021 = scan_file_default(code_or, &fctx_2021, std::slice::from_ref(&dual_ed_rule));
        assert_eq!(out_2021.findings.len(), 1);
        assert_eq!(
            out_2021.findings[0]
                .selected_after
                .as_ref()
                .unwrap()
                .raw_template,
            "fallback_2021($a, $b)"
        );
        assert_eq!(
            out_2021.findings[0].applicability,
            Some(Applicability::MachineApplicable)
        );

        let out_2024 = scan_file_default(code_or, &fctx_2024, std::slice::from_ref(&dual_ed_rule));
        assert_eq!(out_2024.findings.len(), 1);
        assert_eq!(
            out_2024.findings[0]
                .selected_after
                .as_ref()
                .unwrap()
                .raw_template,
            "$a || $b"
        );
        assert_eq!(
            out_2024.findings[0].applicability,
            Some(Applicability::MachineApplicable)
        );

        // 2. Per-receiver `namesake_receivers` (`Р5 §1.2.1`): `extract_if` (1.87 on `Vec`, 1.91 on `BTreeSet`).
        //    `where.n = "int_literal"` constrains `$n`, NOT receiver `$xs`, so at MSRV 1.88 (`< 1.91`)
        //    `msrv_ambiguous` MUST remain `true` (`MaybeIncorrect`)!
        let namesake_rule = compile_rule(
            r#"
id = "vec-extract-if-test"
message = "Use extract_if."
requires = ["extract_if"]
confidence = "exact"
status = "stable"
earned = "MachineApplicable"
behavior = "none"

[[form]]
before.expr = "drain_eq(&mut $xs, $n)"
where.n = "int_literal"

[[form.after]]
expr = "$xs.extract_if(.., |v| *v == $n)"
"#,
        );
        let out_ambig = scan_file_default(
            "fn f(mut xs: BTreeSet<i32>) { let _ = drain_eq(&mut xs, 7); }",
            &fctx_2024,
            &[namesake_rule],
        );
        assert_eq!(out_ambig.findings.len(), 1);
        assert!(
            out_ambig.findings[0].msrv_ambiguous,
            "unrelated `where.n` predicate must NOT clear `msrv_ambiguous` on receiver `$xs`"
        );
        assert_eq!(
            out_ambig.findings[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );

        // 3. Bidirectional `Pat ↔ Expr` local `const` / unit `struct` rejection vs `fn` shadowing (`Р5 §1.3`):
        let pat_bridge_rule = compile_rule(
            r#"
id = "pat-bridge-check"
message = "Use is_some_and."
requires = ["is_some_and"]
confidence = "exact"
status = "stable"
earned = "MachineApplicable"
behavior = "none"

[[form]]
before.expr = "match $opt { Some($x) => $x > 0, None => false }"

[[form.after]]
expr = "$opt.is_some_and(|$x| $x > 0)"
"#,
        );
        let const_vs_fn_code = r#"
const lower_c: i32 = 42;
struct unit_s;
fn helper_fn() -> i32 { 0 }

fn test_sites(a: Option<i32>, b: Option<i32>) -> (bool, bool) {
    let r1 = match a { Some(lower_c) => lower_c > 0, None => false };
    let r2 = match b { Some(helper_fn) => helper_fn > 0, None => false };
    (r1, r2)
}
"#;
        let out_pb = scan_file_default(const_vs_fn_code, &fctx_2024, &[pat_bridge_rule]);
        assert_eq!(
            out_pb.findings.len(),
            1,
            "`const lower_c` must be rejected as a pattern constant, while `fn helper_fn` may be shadowed by a variable binding"
        );
        assert_eq!(out_pb.findings[0].start.line, 8);

        // 4. `dbg!(...)` macro ceiling (`Р5 §4.4`) and `async { return; }` non-divergence in `let_else` (`Р5 §2.2`):
        let dbg_rule = compile_rule(
            r#"
id = "dbg-ceiling-check"
message = "Use c-string."
requires = ["c_str_literals"]
confidence = "exact"
status = "stable"
earned = "MachineApplicable"
behavior = "none"

[[form]]
before.expr = "old_cstr()"

[[form.after]]
expr = "c\"hi\""
"#,
        );
        let out_dbg = scan_file_default(
            "fn f() { let _ = dbg!(old_cstr()); let _ = vec![old_cstr()]; }",
            &fctx_2024,
            &[dbg_rule],
        );
        assert_eq!(out_dbg.findings.len(), 2);
        assert_eq!(
            out_dbg.findings[0].applicability,
            Some(Applicability::MaybeIncorrect),
            "`dbg!` prints `stringify!(expr)` and must cap inner replacements at MaybeIncorrect"
        );
        assert_eq!(
            out_dbg.findings[1].applicability,
            Some(Applicability::MachineApplicable),
            "`vec!` remains an allowlisted pure macro"
        );

        let let_else_rule = compile_rule(
            r#"
id = "let-else-async-check"
message = "Use let-else."
requires = ["1.65::lang::let_else"]
confidence = "check"
verified-by = "reading"
status = "stable"
behavior = "none"
detector = "let_else"

[[after]]
stmts = "let $ok_pat = $scrut else { $diverge };"
"#,
        );
        let async_ret_code = r#"
fn non_diverging(opt: Option<i32>) -> i32 {
    let x = match opt {
        Some(v) => v,
        None => {
            let _fut = async { return; };
            0
        }
    };
    x
}

fn diverging_panic(opt: Option<i32>) -> i32 {
    let x = match opt {
        Some(v) => v,
        None => panic!("missing"),
    };
    x
}
"#;
        let out_le = scan_file_default(async_ret_code, &fctx_2024, &[let_else_rule]);
        assert_eq!(
            out_le.findings.len(),
            1,
            "`async {{ return; }}` must NOT count as diverging from the enclosing function"
        );
        assert_eq!(out_le.findings[0].start.line, 14);
    }
}
