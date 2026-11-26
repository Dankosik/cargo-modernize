//! Thread-safe single-file modernization scan engine (`scan_file` / `scan_file_dual`),
//! token-prefiltered `SyntaxKind` dispatch table, `Applicability` classification, 2-step
//! replacement validation, and conflict resolution.

mod coord;
mod eval;

pub(crate) use coord::CoordMapper;
pub(crate) use eval::{WhyEvalCtx, run_rule_on_node_for_why, subtree_has_escaping_control_flow};

use eval::{TreeScanEnv, scan_syntax_tree};

use crate::conflicts::resolve_file_conflicts;
use crate::context::{FileContext, SemverPosition, TargetKind};
use crate::docs::{DocScanStats, extract_doc_blocks};
use crate::fragments::{
    ExtractedFragment, FragmentSourceKind, FragmentStats, MAX_FRAGMENT_DEPTH,
    extract_fragments_from_tree,
};
use crate::inventory::{CrateTier, RustMinorVersion};
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, CompiledRule, Confidence, RuleDefault, RuleStatus,
    SemverImpact, VerifiedBy,
};
use crate::rules::DetectorFilter;
use crate::scope::{ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes};
use crate::syntax_adapter::{
    AstNode, LineCol, LineIndex, MAX_AST_DEPTH, NodeOrToken, RustEdition, SkeletonFlags,
    SyntaxKind, SyntaxNode, TextRange, Utf8BomText, WalkEvent, ast, is_ident_like,
    parse_source_file, strip_raw_ident,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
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
    pub line_index: LineIndex,
    /// Built root `ModuleScopeSummary` when AST scanning ran (used to seed `WorkspaceScopeCache`).
    pub file_scope: Option<Arc<ModuleScopeSummary>>,
    /// Disk byte ranges of string literal tokens (`STRING`, `BYTE_STRING`, `C_STRING`) in the main AST.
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
    let dual = scan_file_dual(raw_text, file_ctx, &refs, &[], parent_loader, opts);
    ScanFileOutput {
        findings: dual.active_findings,
        stats: dual.stats,
        line_index: dual.line_index,
    }
}

/// Single-pass dual-slice entry point evaluating `active_rules` and `off_by_default_rules`
/// over one AST parse, one `FileTokenSummary`, and one AST/fragment/doctest traversal.
pub(crate) fn scan_file_dual(
    raw_text: &str,
    file_ctx: &FileContext,
    active_rules: &[&CompiledRule],
    off_by_default_rules: &[&CompiledRule],
    parent_loader: &dyn ParentScopeLoader,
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
        max_tree_msrv >= r.meta.since
            && (r.meta.targets.is_empty() || r.meta.targets.contains(&file_ctx.target_kind))
            && match (&r.meta.requires_dependency, &file_ctx.known_deps) {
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
        let blocks = extract_doc_blocks(&parsed.root, file_ctx.edition, &mut doc_stats);
        stats.doc_blocks_seen = doc_stats.doc_blocks_seen;
        stats.doc_blocks_parsed = doc_stats.doc_blocks_parsed;
        stats.doc_blocks_skipped_compile_fail = doc_stats.doc_blocks_skipped_compile_fail;
        blocks
    } else {
        Vec::new()
    };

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
        // Pass 1: Main file AST
        {
            let coord = CoordMapper::Main { bom };
            let env = TreeScanEnv {
                raw_text,
                tree_text: bom.body,
                line_index: &line_index,
                file_ctx,
                edition: file_ctx.edition,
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
        }

        // Pass 2: Macro & attribute `TOKEN_TREE` fragments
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
            let frag_src = bom.body.get(frag.body_offset..).unwrap_or("");
            let env = TreeScanEnv {
                raw_text,
                tree_text: frag_src,
                line_index: &line_index,
                file_ctx,
                edition: file_ctx.edition,
                file_scope: &file_scope,
                parent_loader,
                coord: &coord,
                hidden_by_env_tier: &hidden_by_env_tier,
            };
            stats.skipped_deep_subtrees += scan_syntax_tree(
                &frag.root,
                &main_dispatch,
                &env,
                &mut raw_active_findings,
                &mut raw_off_findings,
            );
        }
    } else if opts.eager_stats {
        stats.skipped_deep_subtrees += count_skipped_deep_subtrees(&parsed.root);
    }

    // Pass 3: Fenced Rust doc-example blocks (including macros inside doctests)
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

        let coord = CoordMapper::Doc {
            bom,
            doc_block,
            extra_tree_offset: 0,
            frag_host_in_doc: None,
        };
        let env = TreeScanEnv {
            raw_text,
            tree_text: &doc_block.parse_src,
            line_index: &line_index,
            file_ctx,
            edition: doc_block.effective_edition,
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
                let frag_src = doc_block.parse_src.get(dfrag.body_offset..).unwrap_or("");
                let frag_env = TreeScanEnv {
                    raw_text,
                    tree_text: frag_src,
                    line_index: &line_index,
                    file_ctx,
                    edition: doc_block.effective_edition,
                    file_scope: &doc_scope,
                    parent_loader,
                    coord: &frag_coord,
                    hidden_by_env_tier: &hidden_by_env_tier,
                };
                stats.skipped_deep_subtrees += scan_syntax_tree(
                    &dfrag.root,
                    &doc_dispatch,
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

pub(crate) fn extract_all_nested_fragments(
    root: &SyntaxNode,
    src: &str,
    base_offset: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
) -> Vec<ExtractedFragment> {
    let first = extract_fragments_from_tree(root, src, base_offset, edition, seen_spans, stats);
    let mut queue: Vec<(ExtractedFragment, usize)> = first.into_iter().map(|f| (f, 0)).collect();
    let mut idx = 0usize;
    while idx < queue.len() {
        let depth = queue[idx].1;
        if depth + 1 < MAX_FRAGMENT_DEPTH {
            let frag_root = queue[idx].0.root.clone();
            let frag_offset = queue[idx].0.body_offset;
            let frag_src = src.get(frag_offset..).unwrap_or("");
            let mut nested_stats = FragmentStats::default();
            let nested = extract_fragments_from_tree(
                &frag_root,
                frag_src,
                frag_offset,
                edition,
                seen_spans,
                &mut nested_stats,
            );
            stats.macro_fragments_parsed += nested_stats.macro_fragments_parsed;
            stats.attr_fragments_parsed += nested_stats.attr_fragments_parsed;
            stats.budget_skipped_macros += nested_stats.budget_skipped_macros;
            for mut nf in nested {
                nf.host_node = queue[idx].0.host_node.clone();
                queue.push((nf, depth + 1));
            }
        }
        idx += 1;
    }
    queue.into_iter().map(|(f, _)| f).collect()
}

fn count_skipped_deep_subtrees(root: &SyntaxNode) -> usize {
    let mut skipped = 0usize;
    let mut depth = 0usize;
    let mut preorder = root.preorder();
    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(_) => {
                depth += 1;
                if depth > MAX_AST_DEPTH {
                    skipped += 1;
                    preorder.skip_subtree();
                    depth -= 1;
                }
            }
            WalkEvent::Leave(_) => {
                depth = depth.saturating_sub(1);
            }
        }
    }
    skipped
}

// ============================================================================
// Single-pass File Token Summary & Dispatch Table
// ============================================================================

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
                        k if is_ident_like(k) => {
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

    pub(crate) fn passes_filter(&self, filter: &DetectorFilter, target_kind: TargetKind) -> bool {
        if let Some(req_tk) = filter.required_target_kind
            && target_kind != req_tk
        {
            return false;
        }
        if !filter
            .required_tokens
            .iter()
            .all(|&tk| self.has_token_kind(tk))
        {
            return false;
        }
        if !filter
            .required_all_idents
            .iter()
            .all(|&id| self.idents.contains(id))
        {
            return false;
        }
        if !filter.required_any_ident.is_empty()
            && !filter
                .required_any_ident
                .iter()
                .any(|&id| self.idents.contains(id))
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Copy)]
pub(super) struct DispatchEntry<'a> {
    pub(super) rule: &'a CompiledRule,
    pub(super) is_off_probe: bool,
}

pub(super) struct DispatchTable<'a> {
    pub(super) by_kind: FxHashMap<SyntaxKind, Vec<DispatchEntry<'a>>>,
    total_entries: usize,
}

impl<'a> DispatchTable<'a> {
    fn build_dual(
        active_rules: &[&'a CompiledRule],
        off_rules: &[&'a CompiledRule],
        edition: RustEdition,
        target_kind: TargetKind,
        summary: &FileTokenSummary,
    ) -> Self {
        let mut by_kind: FxHashMap<SyntaxKind, Vec<DispatchEntry<'a>>> = FxHashMap::default();
        let mut total_entries = 0usize;

        let mut add = |rule: &'a CompiledRule, is_off_probe: bool| {
            if let Some(min_ed) = rule.meta.edition
                && edition < min_ed
            {
                return;
            }
            if !summary.passes_filter(&rule.spec.filter, target_kind) {
                return;
            }
            let entry = DispatchEntry { rule, is_off_probe };
            for &rk in rule.spec.root_kinds {
                by_kind.entry(rk).or_default().push(entry);
                total_entries += 1;
            }
        };

        for &r in active_rules {
            add(r, false);
        }
        for &r in off_rules {
            add(r, true);
        }

        Self {
            by_kind,
            total_entries,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.total_entries == 0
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
        //    downgraded to `MaybeIncorrect` inside `dbg!(...)` and under `#[expect(clippy::...)]`.
        let src = r#"
use std::time::Duration;

pub fn exact_site() -> Duration {
    Duration::from_secs(120)
}

pub fn dbg_site() -> Duration {
    dbg!(Duration::from_secs(120))
}

#[expect(clippy::duration_suboptimal_units)]
pub fn expect_site() -> Duration {
    Duration::from_secs(120)
}
"#;
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let out = scan_file_default(src, &fc, std::slice::from_ref(&dur_rule));
        assert_eq!(out.findings.len(), 3, "findings: {:?}", out.findings);
        assert_eq!(
            out.findings[0].applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(
            out.findings[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            out.findings[2].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(out.findings[2].needs_clippy);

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
            builtin_rule("nonzero-const-min"),
            builtin_rule("bool-ok-or"),
        ];
        let src = r#"
use core::num::NonZeroU32;
pub const C: std::os::raw::c_int = 0;
pub const SZ: usize = std::mem::size_of::<u64>();
pub const ONE: NonZeroU32 = NonZeroU32::new(1).unwrap();
pub const fn check(ok: bool) -> Result<(), ()> {
    if ok { Ok(()) } else { Err(()) }
}
"#;
        let out = scan_file_default(src, &fc, &rules);
        let ids: Vec<&str> = out.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"core-ffi-c-types"), "ids={ids:?}");
        assert!(ids.contains(&"size-of-prelude"), "ids={ids:?}");
        assert!(ids.contains(&"nonzero-const-min"), "ids={ids:?}");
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
}
