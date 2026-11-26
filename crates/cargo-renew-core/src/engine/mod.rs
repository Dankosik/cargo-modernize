//! Thread-safe single-file modernization scan engine (`scan_file` / `scan_file_dual`),
//! token-prefiltered `SyntaxKind` dispatch table, `Applicability` classification, 2-step
//! replacement validation, and conflict resolution.

mod coord;
mod eval;

pub(crate) use coord::CoordMapper;
pub(crate) use eval::{WhyEvalCtx, run_rule_on_node_for_why, subtree_has_escaping_control_flow};

use eval::{TreeScanEnv, scan_syntax_tree};

use crate::conflicts::resolve_file_conflicts;
use crate::context::{FileContext, SemverPosition, TargetKind, check_in_const};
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
                intermediate_hosts: &frag.intermediate_hosts,
                origin,
                inherited_in_const: frag.inherited_in_const,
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
            intermediate_hosts: &[],
            inherited_in_const: None,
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
                    intermediate_hosts: &dfrag.intermediate_hosts,
                    inherited_in_const: dfrag.inherited_in_const,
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
                let parent = &queue[idx].0;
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
                queue.push((nf, depth + 1));
            }
        }
        idx += 1;
    }
    queue.into_iter().map(|(f, _)| f).collect()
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
            allowlisted_pure_macro: true,
            ..
        } => inner.clone(),
    }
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
    assert_eq!(Duration::from_secs(60), Duration::ZERO);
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
        // `expect_unrelated_site`: both `assert_eq!` arg and body call stay `MachineApplicable`!
        assert_eq!(
            out.findings[3].applicability,
            Some(Applicability::MachineApplicable),
            "assert_eq! arg under unrelated #[expect(clippy::too_many_lines)] must stay MachineApplicable: {:?}",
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
    let _d = NonZeroUsize::new(64 * 1024).unwrap();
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
        assert_eq!(
            by_line(15).suggested_replacement.as_deref(),
            Some("const { NonZeroU32::new(8).unwrap() }")
        );
        assert_eq!(by_line(16).rule_id, "nonzero-min-max");
        assert_eq!(
            by_line(16).suggested_replacement.as_deref(),
            Some("NonZeroI32::MIN")
        );
        assert_eq!(by_line(22).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(22).applicability,
            Some(Applicability::MachineApplicable),
            "unrelated #[expect(clippy::too_many_lines)] must not downgrade nonzero-const-block"
        );
        assert_eq!(by_line(27).rule_id, "nonzero-const-block");
        assert_eq!(
            by_line(27).applicability,
            Some(Applicability::MaybeIncorrect),
            "related #[expect(clippy::unwrap_used)] must downgrade nonzero-const-block"
        );
        assert!(
            by_line(27)
                .check_condition
                .as_deref()
                .is_some_and(|n| n.contains("clippy::unwrap_used")),
            "check_condition: {:?}",
            by_line(27).check_condition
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
    assert_eq!(vec![Duration::from_secs(60)], v);
    let _c = vec![NonZeroU32::new(16).unwrap()];
    assert_eq!(x, NonZeroU32::new(16).unwrap());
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

        // Line 9: nested std pure macros `assert_eq!(vec![...], v)` remain MachineApplicable.
        assert_eq!(
            by_line(9).applicability,
            Some(Applicability::MachineApplicable)
        );

        // Lines 10 & 11: `vec![NonZeroU32::new(16).unwrap()]` and `assert_eq!(x, NonZeroU32::new(16).unwrap())`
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

        // Line 12: `NonZeroU32::new(1).ok_or("bad")?` belongs to `nonzero-min-max` (Rust 1.70).
        assert_eq!(by_line(12).rule_id, "nonzero-min-max");
        assert_eq!(
            by_line(12).suggested_replacement.as_deref(),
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
}
