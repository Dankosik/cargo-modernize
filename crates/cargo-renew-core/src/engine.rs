//! Thread-safe single-file modernization scan engine (`scan_file` / `scan_file_dual`),
//! token-prefiltered `SyntaxKind` dispatch table, `Applicability` classification, 2-step
//! replacement validation, and conflict resolution.

use crate::conflicts::resolve_file_conflicts;
use crate::context::{
    FileContext, InheritedModContext, NodeEffectiveContext, SemverPosition, TargetKind,
    apply_compact_attr_to_mod_ctx, apply_lint_attr_to_allowed_clippy, check_in_const,
    compact_attr_tokens, compute_node_effective_context, detect_crate_root_env_tier,
};
use crate::docs::{DocScanStats, ExtractedDocBlock, extract_doc_blocks};
use crate::fingerprint::{compute_scope_chain, compute_structural_sketch};
use crate::fragments::{
    ExtractedFragment, FragmentSourceKind, FragmentStats, MAX_FRAGMENT_DEPTH,
    extract_fragments_from_tree, is_allowlisted_pure_macro,
};
use crate::inventory::{CrateTier, RustMinorVersion};
use crate::rule::{
    Applicability, BehaviorSpec, ClippyLintSpec, CompiledRule, Confidence, RuleDefault, RuleStatus,
    SemverImpact, VerifiedBy,
};
use crate::rules::{DetectorFilter, RawEmission, RuleCtx, WhyReject};
use crate::scope::{ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes};
use crate::sugg::validate_replacement;
use crate::syntax_adapter::{
    AstNode, LineCol, LineIndex, MAX_AST_DEPTH, NodeOrToken, RustEdition, SkeletonFlags,
    SyntaxKind, SyntaxNode, TextRange, Utf8BomText, WalkEvent, ast, is_ident_like,
    non_noise_tokens, parse_source_file, scan_skeleton_flags, strip_raw_ident,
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

    // Pass 3: Fenced Rust doc-example blocks (including macros inside doctests!)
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

pub(crate) fn extract_all_nested_fragments(
    root: &SyntaxNode,
    src: &str,
    base_offset: usize,
    edition: RustEdition,
    seen_spans: &mut FxHashSet<(usize, usize)>,
    stats: &mut FragmentStats,
) -> Vec<ExtractedFragment> {
    let mut out = Vec::new();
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
    for (f, _) in queue {
        out.push(f);
    }
    out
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
struct DispatchEntry<'a> {
    rule: &'a CompiledRule,
    is_off_probe: bool,
}

struct DispatchTable<'a> {
    by_kind: FxHashMap<SyntaxKind, Vec<DispatchEntry<'a>>>,
    macro_def_rules: Vec<DispatchEntry<'a>>,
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
        let mut macro_def_rules = Vec::new();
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
            if rule.spec.scans_macro_defs {
                macro_def_rules.push(entry);
            }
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
            macro_def_rules,
            total_entries,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.total_entries == 0 && self.macro_def_rules.is_empty()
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

    pub(crate) fn enclosing_macro_disk_range(&self, raw_text: &str) -> Option<Range<usize>> {
        match self {
            Self::Fragment {
                bom,
                host_main_node,
                origin: FindingOrigin::MacroArg { .. },
                ..
            } => {
                let tr = host_main_node.text_range();
                let r = bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end()));
                (r.end <= raw_text.len()
                    && raw_text.is_char_boundary(r.start)
                    && raw_text.is_char_boundary(r.end))
                .then_some(r)
            }
            _ => None,
        }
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
            let (doc_tier, _) = detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib);
            nctx.effective_env_tier = doc_tier;
            nctx.semver_position = SemverPosition::InternalItem;
            nctx.in_opaque_pub_body = false;
        }
        nctx
    }

    pub(crate) fn compute_in_const(&self, node: &SyntaxNode) -> Option<bool> {
        match self {
            Self::Main { .. }
            | Self::Doc {
                extra_tree_offset: 0,
                ..
            } => check_in_const(node),
            Self::Fragment {
                host_main_node,
                origin:
                    FindingOrigin::MacroArg {
                        allowlisted_pure_macro,
                        ..
                    },
                ..
            } => {
                if let Some(local) = check_in_const(node) {
                    return Some(local);
                }
                if *allowlisted_pure_macro && check_in_const(host_main_node) == Some(true) {
                    return Some(true);
                }
                None
            }
            Self::Fragment { .. } | Self::Doc { .. } => check_in_const(node),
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
            SyntaxKind::BLOCK_EXPR | SyntaxKind::ITEM_LIST | SyntaxKind::ASSOC_ITEM_LIST => break,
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

// ============================================================================
// Tree Traversal & Emission Evaluation
// ============================================================================

struct TreeScanEnv<'a> {
    raw_text: &'a str,
    tree_text: &'a str,
    line_index: &'a LineIndex,
    file_ctx: &'a FileContext,
    edition: RustEdition,
    file_scope: &'a Arc<ModuleScopeSummary>,
    parent_loader: &'a dyn ParentScopeLoader,
    dispatch: &'a DispatchTable<'a>,
    coord: &'a CoordMapper<'a>,
    hidden_by_env_tier: &'a std::cell::Cell<usize>,
}

fn scan_syntax_tree(
    root: &SyntaxNode,
    env: &TreeScanEnv<'_>,
    active_out: &mut Vec<Finding>,
    off_out: &mut Vec<Finding>,
) -> usize {
    let mut skipped_deep = 0usize;
    let mut depth = 0usize;
    let mut preorder = root.preorder();

    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(node) => {
                depth += 1;
                if depth > MAX_AST_DEPTH {
                    skipped_deep += 1;
                    preorder.skip_subtree();
                    depth -= 1;
                    continue;
                }

                let kind = node.kind();
                if matches!(kind, SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF) {
                    for entry in &env.dispatch.macro_def_rules {
                        run_rule_on_node(entry, &node, env, active_out, off_out);
                    }
                    preorder.skip_subtree();
                    depth -= 1;
                    continue;
                }

                if let Some(entries) = env.dispatch.by_kind.get(&kind) {
                    for entry in entries {
                        run_rule_on_node(entry, &node, env, active_out, off_out);
                    }
                }
            }
            WalkEvent::Leave(_) => {
                depth = depth.saturating_sub(1);
            }
        }
    }

    skipped_deep
}

fn run_rule_on_node(
    entry: &DispatchEntry<'_>,
    node: &SyntaxNode,
    env: &TreeScanEnv<'_>,
    active_out: &mut Vec<Finding>,
    off_out: &mut Vec<Finding>,
) {
    let mut rctx = RuleCtx {
        file_ctx: env.file_ctx,
        file_scope: env.file_scope,
        parent_loader: env.parent_loader,
        edition: env.edition,
        tree_text: env.tree_text,
        host_main_node: env.coord.host_main_node_opt(),
        scope_anchor_override: env.coord.scope_anchor_override_for(node),
        emissions: Vec::new(),
        why_rejects: None,
    };
    (entry.rule.spec.check)(node, &mut rctx);
    for em in rctx.emissions {
        if let Some(finding) = evaluate_emission(entry.rule, node, em, env, !entry.is_off_probe) {
            if entry.is_off_probe {
                off_out.push(finding);
            } else {
                active_out.push(finding);
            }
        }
    }
}

/// Borrowed evaluation context for `run_rule_on_node_for_why`.
pub(crate) struct WhyEvalCtx<'a> {
    pub raw_text: &'a str,
    pub tree_text: &'a str,
    pub line_index: &'a LineIndex,
    pub file_ctx: &'a FileContext,
    pub edition: RustEdition,
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub coord: &'a CoordMapper<'a>,
}

/// Evaluates a single rule on a candidate node while capturing `WhyReject` notes (`cargo renew why`).
pub(crate) fn run_rule_on_node_for_why(
    rule: &CompiledRule,
    node: &SyntaxNode,
    wctx: &WhyEvalCtx<'_>,
) -> (Vec<Finding>, Vec<WhyReject>) {
    let mut rejects = Vec::new();
    let mut rctx = RuleCtx {
        file_ctx: wctx.file_ctx,
        file_scope: wctx.file_scope,
        parent_loader: wctx.parent_loader,
        edition: wctx.edition,
        tree_text: wctx.tree_text,
        host_main_node: wctx.coord.host_main_node_opt(),
        scope_anchor_override: wctx.coord.scope_anchor_override_for(node),
        emissions: Vec::new(),
        why_rejects: Some(&mut rejects),
    };
    (rule.spec.check)(node, &mut rctx);

    let dummy_dispatch = DispatchTable {
        by_kind: FxHashMap::default(),
        macro_def_rules: Vec::new(),
        total_entries: 0,
    };
    let hidden = std::cell::Cell::new(0usize);
    let env = TreeScanEnv {
        raw_text: wctx.raw_text,
        tree_text: wctx.tree_text,
        line_index: wctx.line_index,
        file_ctx: wctx.file_ctx,
        edition: wctx.edition,
        file_scope: wctx.file_scope,
        parent_loader: wctx.parent_loader,
        dispatch: &dummy_dispatch,
        coord: wctx.coord,
        hidden_by_env_tier: &hidden,
    };

    let mut findings = Vec::new();
    for em in rctx.emissions {
        if let Some(min_ed) = rule.meta.edition
            && wctx.edition < min_ed
        {
            rejects.push(WhyReject {
                tree_range: em.tree_range,
                reason: format!(
                    "edition {} < rule minimum edition {}",
                    wctx.edition.as_str(),
                    min_ed.as_str()
                ),
            });
            continue;
        }
        let nctx = wctx.coord.compute_effective_context(node, wctx.file_ctx);
        if nctx.effective_msrv < rule.meta.since {
            rejects.push(WhyReject {
                tree_range: em.tree_range,
                reason: format!(
                    "effective MSRV {} < rule minimum Rust {}",
                    nctx.effective_msrv, rule.meta.since
                ),
            });
            continue;
        }
        if !nctx
            .effective_env_tier
            .supports(rule.meta.crate_tier, wctx.file_ctx.target_kind)
        {
            rejects.push(WhyReject {
                tree_range: em.tree_range,
                reason: format!(
                    "crate tier `{}` is unavailable under `{:?}` environment",
                    rule.meta.crate_tier, nctx.effective_env_tier
                ),
            });
            continue;
        }
        if let Some(in_c) = wctx.coord.compute_in_const(node)
            && in_c
        {
            if !em.const_allowed_override.unwrap_or(rule.meta.const_allowed) {
                rejects.push(WhyReject {
                    tree_range: em.tree_range,
                    reason: "rule replacement is not allowed in `const` context".to_string(),
                });
                continue;
            }
            if let Some(cs) = rule.meta.const_since
                && nctx.effective_msrv < cs
            {
                rejects.push(WhyReject {
                    tree_range: em.tree_range,
                    reason: format!(
                        "effective MSRV {} < rule const-stabilization Rust {cs}",
                        nctx.effective_msrv
                    ),
                });
                continue;
            }
        }
        if let Some(f) = evaluate_emission(rule, node, em, &env, false) {
            findings.push(f);
        }
    }
    (findings, rejects)
}

fn evaluate_emission(
    rule: &CompiledRule,
    node: &SyntaxNode,
    em: RawEmission,
    env: &TreeScanEnv<'_>,
    count_hidden: bool,
) -> Option<Finding> {
    let nctx = env.coord.compute_effective_context(node, env.file_ctx);
    let meta = &rule.meta;

    // 1. Edition gate
    if let Some(min_ed) = meta.edition
        && env.edition < min_ed
    {
        return None;
    }

    // 2. Effective MSRV gate (`#[rustversion::since]` / `#[clippy::msrv]`)
    if nctx.effective_msrv < meta.since {
        return None;
    }

    // 3. Crate tier (`core` / `alloc` / `std`) gate
    if !nctx
        .effective_env_tier
        .supports(meta.crate_tier, env.file_ctx.target_kind)
    {
        if count_hidden {
            env.hidden_by_env_tier.set(env.hidden_by_env_tier.get() + 1);
        }
        return None;
    }

    // 4. `const` context gate
    let in_const = env.coord.compute_in_const(node);
    let const_allowed = em.const_allowed_override.unwrap_or(meta.const_allowed);
    if in_const == Some(true) {
        if !const_allowed {
            return None;
        }
        if let Some(cs) = meta.const_since
            && nctx.effective_msrv < cs
        {
            return None;
        }
    }

    // 5. Map tree range -> disk range
    let (disk_range, origin) = env
        .coord
        .map_tree_range_to_disk(em.tree_range, env.raw_text)?;
    let start = env.line_index.line_col(env.raw_text, disk_range.start);
    let end = env.line_index.line_col(env.raw_text, disk_range.end);

    // 6. Map preserved hole ranges -> disk byte ranges
    let preserved_hole_ranges: Vec<Range<usize>> = em
        .preserved_hole_ranges
        .iter()
        .filter_map(|&hr| {
            env.coord
                .map_tree_range_to_disk(hr, env.raw_text)
                .map(|(dr, _)| dr)
        })
        .collect();

    // 7. Scan skeleton flags (inner `#[cfg]`, `#[expect]`, comments, `&expr`)
    let skeleton_flags = scan_skeleton_flags(node, em.tree_range, &em.preserved_hole_ranges);

    // 8. 2-step syntax post-validation for rendered replacement
    let enclosing_macro_range = env.coord.enclosing_macro_disk_range(env.raw_text);
    let suggested_replacement = em.replacement.and_then(|repl| {
        validate_replacement(
            env.raw_text,
            disk_range.clone(),
            &repl,
            env.edition,
            em.replacement_kind,
            enclosing_macro_range,
        )
        .then_some(repl)
    });

    // 9. Check notes, `dbg!` cap, proc-macro `introduces_new_syntax` cap, and `Applicability`
    let mut notes = Vec::new();
    if let Some(ref cm) = meta.check_message {
        notes.push(cm.clone());
    }
    if let Some(ref dn) = em.downgrade_note {
        notes.push(dn.clone());
    }
    let in_dbg_macro = matches!(
        &origin,
        FindingOrigin::MacroArg { macro_name, .. }
            if macro_name == "dbg" || macro_name.ends_with("::dbg")
    );
    if in_dbg_macro {
        notes.push("inside `dbg!(...)`: rewriting changes printed expression text".to_string());
    }
    let proc_macro_syn_risk = meta.introduces_new_syntax
        && (nctx.under_proc_macro_attr || nctx.under_cfg_proc_macro_attr);
    if proc_macro_syn_risk {
        notes.push(
            "under proc-macro attribute: verify the macro parser supports the new syntax"
                .to_string(),
        );
    }
    if !env.file_ctx.is_msrv_reliable {
        notes.push("raises minimum supported Rust version (unpinned MSRV)".to_string());
    }
    // Explain downgrade reasons when a `C1` (`MachineApplicable`-earned, zero-behavior-diff) rule
    // with a replacement is downgraded by enclosing lint expectations, comments, attributes, or `&`.
    if suggested_replacement.is_some()
        && meta.earned == Some(Applicability::MachineApplicable)
        && meta.behavior.is_none()
    {
        if skeleton_flags.has_inner_cfg {
            notes.push("span contains inner #[cfg(...)] attribute (HasPlaceholders)".to_string());
        }
        if nctx.enclosing_clippy_expect {
            notes.push(
                "under enclosing #[expect(clippy::...)]: verify rewriting does not leave an unfulfilled lint expectation"
                    .to_string(),
            );
        }
        if nctx.enclosing_rustdoc_expect {
            notes.push(
                "under enclosing #[expect(rustdoc::...)]: verify rewriting does not leave an unfulfilled lint expectation"
                    .to_string(),
            );
        }
        if skeleton_flags.has_non_hole_comments {
            notes.push("span contains inline comments that would be dropped".to_string());
        }
        if skeleton_flags.has_inner_expect {
            notes.push("span contains inner #[expect(...)] attribute".to_string());
        }
        if skeleton_flags.has_inner_other_attr {
            notes.push("span contains inner attribute".to_string());
        }
        if skeleton_flags.under_ref_expr {
            notes.push("matched expression is directly borrowed (`&...`)".to_string());
        }
    }

    let check_condition = (!notes.is_empty()).then(|| notes.join("; "));
    let effective_verified_by = em.verified_by_override.or(meta.verified_by);
    let effective_confidence = if em.downgrade_note.is_some() {
        Confidence::Check
    } else {
        meta.confidence
    };

    let applicability = suggested_replacement.as_ref().map(|_| {
        compute_applicability(
            rule,
            effective_confidence,
            &check_condition,
            effective_verified_by,
            &nctx,
            env.file_ctx,
            &origin,
            em.via_ufcs,
            &skeleton_flags,
            proc_macro_syn_risk || in_dbg_macro,
        )
    });

    let scope_chain = compute_scope_chain(
        env.coord.main_node_for(node),
        matches!(origin, FindingOrigin::DocExample { .. }),
    );
    let structural_sketch = compute_structural_sketch(node, em.tree_range);
    let allowed_clippy_lints = env.coord.compute_allowed_clippy_lints(node, env.file_ctx);
    let enclosing_anchor_lines =
        env.coord
            .compute_enclosing_anchor_lines(node, start.line, env.line_index, env.raw_text);

    Some(Finding {
        rule_id: meta.id.clone(),
        rule_aliases: meta.aliases.clone(),
        supersedes: meta.supersedes.clone(),
        message: em.message_override.unwrap_or_else(|| meta.message.clone()),
        byte_range: disk_range,
        start,
        end,
        since: meta.since,
        crate_tier: meta.crate_tier,
        confidence: effective_confidence,
        status: meta.status,
        default: meta.default,
        semver: meta.semver,
        semver_position: nctx.semver_position,
        in_opaque_pub_body: nctx.in_opaque_pub_body,
        cfg_guarded: nctx.cfg_guarded,
        under_cfg_test: nctx.under_cfg_test,
        in_const,
        origin,
        via_ufcs: em.via_ufcs,
        via_return_pair: em.via_return_pair,
        skeleton_flags,
        applicability,
        verified_by: effective_verified_by,
        check_condition,
        keep_when: meta.keep_when.clone(),
        behavior: meta.behavior.clone(),
        clippy_lints: meta.clippy_lints.clone(),
        suggested_replacement,
        preserved_hole_ranges,
        specificity: em.specificity,
        scope_chain,
        structural_sketch,
        allowed_clippy_lints,
        enclosing_anchor_lines,
        needs_clippy: nctx.enclosing_clippy_expect,
    })
}

/// Checks if `node` contains control-flow constructs (`?`, `.await`, `return`, `break`, `continue`,
/// `yield`, `yeet`, `become`, or non-pure macro calls) outside nested closures or loops.
pub(crate) fn subtree_has_escaping_control_flow(node: &SyntaxNode) -> bool {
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
    force_maybe_incorrect: bool,
) -> Applicability {
    let meta = &rule.meta;
    let crosses_hidden_doc = matches!(
        origin,
        FindingOrigin::DocExample {
            crosses_hidden_line: true,
            ..
        }
    );
    if flags.has_inner_cfg || crosses_hidden_doc {
        return Applicability::HasPlaceholders;
    }

    let semver_safe = meta.semver == SemverImpact::None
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
        && !flags.under_ref_expr
        && !node_ctx.enclosing_clippy_expect
        && !node_ctx.enclosing_rustdoc_expect
        && !force_maybe_incorrect;

    if effective_confidence == Confidence::Exact
        && check_condition.is_none()
        && meta.behavior.is_none()
        && semver_safe
        && meta.earned == Some(Applicability::MachineApplicable)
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
