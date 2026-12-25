//! AST traversal, per-emission gating, replacement post-validation,
//! escaping control-flow checks, and `Applicability` classification.

use super::{
    CoordMapper, DispatchEntry, DispatchTable, Finding, FindingOrigin,
    for_each_nested_fragment_with_opts,
};
use crate::context::{
    FileContext, NodeEffectiveContext, SemverPosition, normalize_clippy_lint_name,
};
use crate::docs::{DocScanInput, DocScanStats, for_each_doc_block_lazy};
use crate::fingerprint::{compute_scope_chain, compute_structural_sketch};
use crate::fragments::{
    FragmentExtractOpts, FragmentStats, FragmentTreeInput, is_allowlisted_control_flow_macro,
};
use crate::rule::{
    Applicability, ClippyLintSpec, CompiledRule, Confidence, SemverImpact, UNPINNED_MSRV_NOTE,
    VerifiedBy,
};
use crate::rules::{LazyFileScope, RawEmission, RuleCtx, WhyReject, filter_ident_table};
use crate::scope::{
    FileRole, MacroRootQuery, ModuleScopeSummary, ParentScopeLoader, PreludeMode,
    is_macro_root_unshadowed, summarize_source_file_scopes,
};
use crate::sugg::{
    ReplacementKind, ValidatedExpr, parse_and_validate_replacement_step1, validate_macro_splice,
};
use crate::syntax_adapter::ast::HasLoopBody;
use crate::syntax_adapter::{
    AstNode, GreenDecision, LineIndex, MAX_AST_DEPTH, RustEdition, SkeletonFlags, SyntaxKind,
    SyntaxNode, Utf8BomText, WalkEvent, ast, ast_utils, call_expr_leaf_info_fast,
    macro_call_leaf_name_fast, method_call_name_fast, non_noise_tokens, scan_skeleton_flags,
    strip_raw_ident, walk_green_matching,
};
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Arc;

const MAX_CONTROL_FLOW_TT_TOKENS: usize = 4_096;

pub(super) enum LineIndexSlot<'a> {
    Lazy(&'a std::cell::OnceCell<LineIndex>),
    Ready(&'a LineIndex),
}

pub(super) struct TreeScanEnv<'a> {
    pub(super) raw_text: &'a str,
    pub(super) tree_text: &'a str,
    pub(super) line_index: LineIndexSlot<'a>,
    pub(super) file_ctx: &'a FileContext,
    pub(super) edition: RustEdition,
    pub(super) has_msrv_attr_in_tree: bool,
    pub(super) file_scope: &'a LazyFileScope<'a>,
    pub(super) parent_loader: &'a dyn ParentScopeLoader,
    pub(super) coord: &'a CoordMapper<'a>,
    pub(super) hidden_by_env_tier: &'a std::cell::Cell<usize>,
}

impl TreeScanEnv<'_> {
    #[inline]
    fn get_line_index(&self) -> &LineIndex {
        match self.line_index {
            LineIndexSlot::Lazy(cell) => cell.get_or_init(|| LineIndex::new(self.raw_text)),
            LineIndexSlot::Ready(li) => li,
        }
    }
}

pub(super) fn scan_syntax_tree(
    root: &SyntaxNode,
    dispatch: &DispatchTable<'_>,
    env: &TreeScanEnv<'_>,
    active_out: &mut Vec<Finding>,
    off_out: &mut Vec<Finding>,
) -> usize {
    let mut emissions = Vec::new();
    let matched_mask = std::cell::Cell::new(0u8);

    walk_green_matching(
        root,
        MAX_AST_DEPTH,
        |view| {
            if matches!(view.kind(), SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF) {
                return GreenDecision::Skip;
            }
            let mask = dispatch.match_green_mask(view);
            if mask != 0 {
                matched_mask.set(mask);
                GreenDecision::MatchAndDescend
            } else {
                GreenDecision::Descend
            }
        },
        |node| match node.kind() {
            SyntaxKind::METHOD_CALL_EXPR => {
                if let Some(name) = method_call_name_fast(&node) {
                    for entry in dispatch.method_entries_for(name) {
                        run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
                    }
                }
                for entry in dispatch.method_wildcard_entries() {
                    run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
                }
            }
            SyntaxKind::CALL_EXPR => {
                if let Some((name, is_qualified)) = call_expr_leaf_info_fast(&node) {
                    for entry in dispatch.call_entries_for_info(name, is_qualified) {
                        run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
                    }
                }
                for entry in dispatch.call_wildcard_entries() {
                    run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
                }
            }
            SyntaxKind::MACRO_CALL => {
                if let Some(name) = macro_call_leaf_name_fast(&node) {
                    for entry in dispatch.macro_entries_for(name) {
                        run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
                    }
                }
                for entry in dispatch.macro_wildcard_entries() {
                    run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
                }
            }
            kind => {
                let hit_mask = matched_mask.get();
                debug_assert_ne!(hit_mask, 0);
                for entry in dispatch.slice_for(kind) {
                    if (entry.kind_mask & hit_mask) != 0 {
                        run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
                    }
                }
            }
        },
    )
}

fn run_rule_on_node(
    entry: &DispatchEntry<'_>,
    node: &SyntaxNode,
    env: &TreeScanEnv<'_>,
    emissions: &mut Vec<RawEmission>,
    active_out: &mut Vec<Finding>,
    off_out: &mut Vec<Finding>,
) {
    emissions.clear();
    let mut rctx = RuleCtx {
        file_ctx: env.file_ctx,
        file_scope: env.file_scope,
        parent_loader: env.parent_loader,
        edition: env.edition,
        tree_text: env.tree_text,
        has_msrv_attr_in_tree: env.has_msrv_attr_in_tree,
        coord: env.coord,
        emissions,
        why_rejects: None,
        why_resolve_notes: None,
    };
    (entry.rule.spec.check)(node, &mut rctx);
    for em in emissions.drain(..) {
        if let Some(finding) =
            evaluate_emission(entry.rule, node, em, env, !entry.is_off_probe, None)
        {
            if entry.is_off_probe {
                off_out.push(finding);
            } else {
                active_out.push(finding);
            }
        }
    }
}

/// Inputs for `trace_rule_rejects_on_line`.
pub(crate) struct LineTraceInput<'a> {
    pub(crate) root: &'a SyntaxNode,
    pub(crate) bom: Utf8BomText<'a>,
    pub(crate) raw_text: &'a str,
    pub(crate) line_index: &'a LineIndex,
    pub(crate) line_range: Option<&'a Range<usize>>,
    pub(crate) fenced_doc_spans: &'a [(u32, u32)],
    pub(crate) file_ctx: &'a FileContext,
    pub(crate) rule: &'a CompiledRule,
    pub(crate) parent_loader: &'a dyn ParentScopeLoader,
}

/// Result of tracing a single AST rule's candidates and rejection notes on one source line.
pub(crate) struct AstLineTrace {
    pub candidate_count: usize,
    pub rejects: Vec<(Range<usize>, String)>,
    pub doc_edition_mismatch: Option<RustEdition>,
}

/// Inspects candidate AST nodes intersecting `input.line_range` across the main syntax tree,
/// extracted macro/attribute fragments, fenced doc-example blocks, and fragments inside doc blocks,
/// running `input.rule` to capture `WhyReject` notes.
pub(crate) fn trace_rule_rejects_on_line(input: &LineTraceInput<'_>) -> AstLineTrace {
    let ext_parent_key = input
        .parent_loader
        .has_external_parent(&input.file_ctx.display_path)
        .then(|| input.file_ctx.display_path.clone());
    let file_scope =
        summarize_source_file_scopes(input.root, &input.file_ctx.display_path, ext_parent_key);

    let mut candidate_count = 0usize;
    let mut rejects: Vec<(Range<usize>, String)> = Vec::new();
    let mut doc_edition_mismatch: Option<RustEdition> = None;

    let mut eval_tree = |tree_root: &SyntaxNode,
                         tree_text: &str,
                         mapper: &CoordMapper<'_>,
                         edition: RustEdition,
                         scope: &Arc<ModuleScopeSummary>| {
        let mut candidates = Vec::new();
        let mut depth = 0usize;
        let mut preorder = tree_root.preorder();
        while let Some(ev) = preorder.next() {
            match ev {
                WalkEvent::Enter(node) => {
                    depth += 1;
                    if depth > MAX_AST_DEPTH
                        || matches!(node.kind(), SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF)
                    {
                        preorder.skip_subtree();
                        depth -= 1;
                        continue;
                    }
                    if input.rule.spec.root_kinds.contains(&node.kind())
                        && let Some((dr, _)) =
                            mapper.map_tree_range_to_disk(node.text_range(), input.raw_text)
                        && let Some(lr) = input.line_range
                        && dr.start < lr.end
                        && lr.start < dr.end
                    {
                        candidates.push(node);
                    }
                }
                WalkEvent::Leave(_) => depth = depth.saturating_sub(1),
            }
        }
        if candidates.is_empty() {
            return;
        }
        candidate_count += candidates.len();
        let wctx = WhyEvalCtx {
            tree_root,
            raw_text: input.raw_text,
            tree_text,
            line_index: input.line_index,
            file_ctx: input.file_ctx,
            edition,
            file_scope: scope,
            parent_loader: input.parent_loader,
            coord: mapper,
        };
        for cand in &candidates {
            let (_hits, node_rejects) = run_rule_on_node_for_why(input.rule, cand, &wctx);
            for rej in node_rejects {
                if let Some((dr, _)) = mapper.map_tree_range_to_disk(rej.tree_range, input.raw_text)
                {
                    rejects.push((dr, rej.reason));
                }
            }
        }
    };

    let main_coord = CoordMapper::Main { bom: input.bom };
    eval_tree(
        input.root,
        input.bom.body,
        &main_coord,
        input.file_ctx.edition,
        &file_scope,
    );

    let mut seen_spans = rustc_hash::FxHashSet::default();
    let mut frag_stats = FragmentStats::default();
    for_each_nested_fragment_with_opts(
        FragmentTreeInput {
            root: input.root,
            src: input.bom.body,
            body_base: 0,
            edition: input.file_ctx.edition,
        },
        &mut seen_spans,
        &mut frag_stats,
        FragmentExtractOpts::default(),
        &mut |frag| {
            let frag_coord = CoordMapper::Fragment {
                bom: input.bom,
                body_offset: frag.body_offset,
                host_main_node: &frag.host_node,
                intermediate_hosts: &frag.intermediate_hosts,
                intermediate_host_offsets: &frag.intermediate_host_offsets,
                source_kind: &frag.source_kind,
                inherited_in_const: frag.inherited_in_const,
            };
            let frag_tree_text = input.bom.body.get(frag.body_offset..).unwrap_or("");
            eval_tree(
                &frag.root,
                frag_tree_text,
                &frag_coord,
                input.file_ctx.edition,
                &file_scope,
            );
        },
    );

    if let Some(lr) = input.line_range {
        let mut doc_stats = DocScanStats::default();
        for_each_doc_block_lazy(
            DocScanInput {
                file_root: input.root,
                fenced_spans: input.fenced_doc_spans,
                target_edition: input.file_ctx.edition,
                ident_table: filter_ident_table(),
                eager_stats: true,
            },
            &mut doc_stats,
            |_, _| true,
            |_, _| Some(()),
            |doc_block, ()| {
                let block_overlaps_line = doc_block.lines.iter().any(|l| {
                    let dr = input.bom.to_disk_range(l.body_code_range.clone());
                    dr.start < lr.end && lr.start < dr.end
                });
                if !block_overlaps_line {
                    return;
                }
                if let Some(min_ed) = input.rule.meta.edition
                    && doc_block.effective_edition < min_ed
                {
                    doc_edition_mismatch = Some(doc_block.effective_edition);
                }
                let doc_scope_key = format!("{}#doctest", input.file_ctx.display_path);
                let doc_scope = summarize_source_file_scopes(&doc_block.root, &doc_scope_key, None);
                let doc_coord = CoordMapper::Doc {
                    bom: input.bom,
                    doc_block: &doc_block,
                    extra_tree_offset: 0,
                    frag_host_in_doc: None,
                    intermediate_hosts: &[],
                    intermediate_host_offsets: &[],
                    inherited_in_const: None,
                };
                eval_tree(
                    &doc_block.root,
                    &doc_block.parse_src,
                    &doc_coord,
                    doc_block.effective_edition,
                    &doc_scope,
                );

                let mut doc_seen_spans = rustc_hash::FxHashSet::default();
                let mut doc_frag_stats = FragmentStats::default();
                for_each_nested_fragment_with_opts(
                    FragmentTreeInput {
                        root: &doc_block.root,
                        src: &doc_block.parse_src,
                        body_base: 0,
                        edition: doc_block.effective_edition,
                    },
                    &mut doc_seen_spans,
                    &mut doc_frag_stats,
                    FragmentExtractOpts::default(),
                    &mut |dfrag| {
                        let dfrag_coord = CoordMapper::Doc {
                            bom: input.bom,
                            doc_block: &doc_block,
                            extra_tree_offset: dfrag.body_offset,
                            frag_host_in_doc: Some(&dfrag.host_node),
                            intermediate_hosts: &dfrag.intermediate_hosts,
                            intermediate_host_offsets: &dfrag.intermediate_host_offsets,
                            inherited_in_const: dfrag.inherited_in_const,
                        };
                        let dfrag_src = doc_block.parse_src.get(dfrag.body_offset..).unwrap_or("");
                        eval_tree(
                            &dfrag.root,
                            dfrag_src,
                            &dfrag_coord,
                            doc_block.effective_edition,
                            &doc_scope,
                        );
                    },
                );
            },
        );
    }

    AstLineTrace {
        candidate_count,
        rejects,
        doc_edition_mismatch,
    }
}

struct WhyEvalCtx<'a> {
    tree_root: &'a SyntaxNode,
    raw_text: &'a str,
    tree_text: &'a str,
    line_index: &'a LineIndex,
    file_ctx: &'a FileContext,
    edition: RustEdition,
    file_scope: &'a Arc<ModuleScopeSummary>,
    parent_loader: &'a dyn ParentScopeLoader,
    coord: &'a CoordMapper<'a>,
}

fn run_rule_on_node_for_why(
    rule: &CompiledRule,
    node: &SyntaxNode,
    wctx: &WhyEvalCtx<'_>,
) -> (Vec<Finding>, Vec<WhyReject>) {
    let mut rejects = Vec::new();
    let resolve_notes = std::cell::RefCell::new(Vec::new());
    let mut emissions = Vec::new();
    let lazy_scope = LazyFileScope::ready(wctx.tree_root, Arc::clone(wctx.file_scope));
    let mut rctx = RuleCtx {
        file_ctx: wctx.file_ctx,
        file_scope: &lazy_scope,
        parent_loader: wctx.parent_loader,
        edition: wctx.edition,
        tree_text: wctx.tree_text,
        has_msrv_attr_in_tree: true,
        coord: wctx.coord,
        emissions: &mut emissions,
        why_rejects: Some(&mut rejects),
        why_resolve_notes: Some(&resolve_notes),
    };
    (rule.spec.check)(node, &mut rctx);

    let hidden = std::cell::Cell::new(0usize);
    let env = TreeScanEnv {
        raw_text: wctx.raw_text,
        tree_text: wctx.tree_text,
        line_index: LineIndexSlot::Ready(wctx.line_index),
        file_ctx: wctx.file_ctx,
        edition: wctx.edition,
        has_msrv_attr_in_tree: true,
        file_scope: &lazy_scope,
        parent_loader: wctx.parent_loader,
        coord: wctx.coord,
        hidden_by_env_tier: &hidden,
    };

    let mut findings = Vec::new();
    for em in emissions {
        if let Some(f) = evaluate_emission(rule, node, em, &env, false, Some(&mut rejects)) {
            findings.push(f);
        }
    }
    if findings.is_empty() && rejects.is_empty() {
        rejects.extend(resolve_notes.into_inner());
    }
    (findings, rejects)
}

fn evaluate_emission(
    rule: &CompiledRule,
    node: &SyntaxNode,
    em: RawEmission,
    env: &TreeScanEnv<'_>,
    count_hidden: bool,
    why_rejects: Option<&mut Vec<WhyReject>>,
) -> Option<Finding> {
    let meta = &rule.meta;

    if let Some(min_ed) = meta.edition
        && env.edition < min_ed
    {
        if let Some(rej) = why_rejects {
            rej.push(WhyReject {
                tree_range: em.tree_range,
                reason: format!(
                    "edition {} < rule minimum edition {}",
                    env.edition.as_str(),
                    min_ed.as_str()
                ),
            });
        }
        return None;
    }

    let nctx = env.coord.compute_effective_context(node, env.file_ctx);

    if nctx.effective_msrv < meta.since {
        if let Some(rej) = why_rejects {
            rej.push(WhyReject {
                tree_range: em.tree_range,
                reason: format!(
                    "effective MSRV {} < rule minimum Rust {}",
                    nctx.effective_msrv, meta.since
                ),
            });
        }
        return None;
    }

    if !nctx
        .effective_env_tier
        .supports(meta.crate_tier, env.file_ctx.target_kind)
    {
        if count_hidden {
            env.hidden_by_env_tier.set(env.hidden_by_env_tier.get() + 1);
        }
        if let Some(rej) = why_rejects {
            rej.push(WhyReject {
                tree_range: em.tree_range,
                reason: format!(
                    "crate tier `{}` is unavailable under `{:?}` environment",
                    meta.crate_tier, nctx.effective_env_tier
                ),
            });
        }
        return None;
    }

    if let Some(ref dep) = meta.requires_dependency
        && !env
            .file_ctx
            .has_dependency_in_context(dep, nctx.under_cfg_test)
    {
        if let Some(rej) = why_rejects {
            let msg = if env.file_ctx.has_dev_only_dependency(dep) {
                format!(
                    "crate `{dep}` is declared only in `[dev-dependencies]` and is unavailable outside `#[cfg(test)]`"
                )
            } else {
                format!("crate `{dep}` is not declared for this target")
            };
            rej.push(WhyReject {
                tree_range: em.tree_range,
                reason: msg,
            });
        }
        return None;
    }

    let in_const = env.coord.compute_in_const(node);
    let const_allowed = em.const_allowed_override.unwrap_or(meta.const_allowed);
    if in_const == Some(true) {
        if !const_allowed {
            if let Some(rej) = why_rejects {
                rej.push(WhyReject {
                    tree_range: em.tree_range,
                    reason: "rule replacement is not allowed in `const` context".to_string(),
                });
            }
            return None;
        }
        if let Some(cs) = meta.const_since
            && nctx.effective_msrv < cs
        {
            if let Some(rej) = why_rejects {
                rej.push(WhyReject {
                    tree_range: em.tree_range,
                    reason: format!(
                        "effective MSRV {} < rule const-stabilization Rust {cs}",
                        nctx.effective_msrv
                    ),
                });
            }
            return None;
        }
    }

    let (disk_range, origin) = env
        .coord
        .map_tree_range_to_disk(em.tree_range, env.raw_text)?;
    let line_index = env.get_line_index();
    let start = line_index.line_col(env.raw_text, disk_range.start);
    let end = line_index.line_col(env.raw_text, disk_range.end);

    let preserved_hole_ranges: Vec<Range<usize>> = em
        .preserved_hole_ranges
        .iter()
        .filter_map(|&hr| {
            env.coord
                .map_tree_range_to_disk(hr, env.raw_text)
                .map(|(dr, _)| dr)
        })
        .collect();

    let skeleton_flags = scan_skeleton_flags(node, em.tree_range, &em.preserved_hole_ranges);

    let enclosing_macro_range = env.coord.enclosing_macro_disk_range(env.raw_text);
    let mut validation_reject: Option<String> = None;
    let suggested_replacement = if let Some(repl) = em.replacement {
        match parse_and_validate_replacement_step1(&repl, env.edition, em.replacement_kind) {
            None => {
                validation_reject = Some(format!(
                    "rendered replacement failed syntax validation: `{repl}`"
                ));
                None
            }
            Some(validated) => {
                if em.replacement_kind == ReplacementKind::Expr
                    && let Some(target) = find_replaced_expr_node(node, em.tree_range)
                    && let Some(slot_reject) = parent_slot_expr_rejection(&target, validated.expr)
                {
                    if let Some(rej) = why_rejects {
                        rej.push(WhyReject {
                            tree_range: em.tree_range,
                            reason: slot_reject.to_string(),
                        });
                    }
                    return None;
                }
                if !validate_macro_splice(
                    env.raw_text,
                    disk_range.clone(),
                    &repl,
                    env.edition,
                    enclosing_macro_range,
                ) {
                    validation_reject = Some(format!(
                        "rendered replacement failed syntax validation: `{repl}`"
                    ));
                    None
                } else if let FindingOrigin::DocExample {
                    crosses_hidden_line,
                    ..
                } = origin
                    && repl.contains('\n')
                {
                    if crosses_hidden_line {
                        None
                    } else {
                        env.coord
                            .doc_continuation_prefix(em.tree_range)
                            .map(|prefix| {
                                let eol = if env
                                    .raw_text
                                    .get(disk_range.clone())
                                    .is_some_and(|s| s.contains("\r\n"))
                                {
                                    "\r\n"
                                } else {
                                    "\n"
                                };
                                let mut prefixed =
                                    String::with_capacity(repl.len() + prefix.len() * 4);
                                for (idx, line) in repl.split('\n').enumerate() {
                                    if idx > 0 {
                                        prefixed.push_str(eol);
                                        prefixed.push_str(prefix);
                                    }
                                    prefixed.push_str(line.strip_suffix('\r').unwrap_or(line));
                                }
                                prefixed
                            })
                    }
                } else {
                    Some(repl)
                }
            }
        }
    } else {
        None
    };
    if let Some(reason) = validation_reject
        && let Some(rej) = why_rejects
    {
        rej.push(WhyReject {
            tree_range: em.tree_range,
            reason,
        });
    }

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
    let proc_macro_syn_risk = meta.introduces_new_syntax && nctx.under_proc_macro_attr;
    if proc_macro_syn_risk {
        notes.push(
            "under proc-macro attribute: verify the macro parser supports the new syntax"
                .to_string(),
        );
    }
    if !env.file_ctx.is_msrv_reliable {
        notes.push(UNPINNED_MSRV_NOTE.to_string());
    }
    let matched_clippy_expects =
        matching_enclosing_clippy_expects(&nctx.enclosing_clippy_expects, &meta.clippy_lints);
    let has_related_clippy_expect = !matched_clippy_expects.is_empty();

    if suggested_replacement.is_some() {
        if skeleton_flags.has_inner_cfg {
            notes.push("span contains inner #[cfg(...)] attribute (HasPlaceholders)".to_string());
        }
        if matches!(
            origin,
            FindingOrigin::DocExample {
                crosses_hidden_line: true,
                ..
            }
        ) {
            notes.push("span crosses hidden `# ` doc-example line (HasPlaceholders)".to_string());
        }
        if has_related_clippy_expect {
            notes.push(format!(
                "under enclosing #[expect({})]: verify rewriting does not leave an unfulfilled lint expectation",
                matched_clippy_expects.join(", ")
            ));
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
    }

    let macro_origin_allows_machine =
        macro_chain_allows_machine(env, node, &origin, nctx.no_implicit_prelude);

    if suggested_replacement.is_some()
        && meta.earned == Some(Applicability::MachineApplicable)
        && meta.behavior.is_none()
    {
        match &origin {
            FindingOrigin::MacroArg { macro_name, .. }
                if !macro_origin_allows_machine && !in_dbg_macro =>
            {
                notes.push(format!(
                    "inside `{macro_name}!` macro argument: verify macro is not shadowed and accepts the rewritten expression"
                ));
            }
            FindingOrigin::AttrArg { attr_name } => {
                notes.push(format!("inside `#[{attr_name}(...)]` attribute argument"));
            }
            FindingOrigin::DocExample {
                crosses_hidden_line: false,
                ..
            } => {
                notes.push("inside rustdoc code example".to_string());
            }
            _ => {}
        }
        if skeleton_flags.under_ref_expr {
            notes.push("matched expression is directly borrowed (`&...`)".to_string());
        }
        if em.via_ufcs {
            notes.push("matched via UFCS call syntax".to_string());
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
        compute_applicability(&ApplicabilityInput {
            rule,
            effective_confidence,
            check_condition: check_condition.as_deref(),
            effective_verified_by,
            node_ctx: &nctx,
            file_ctx: env.file_ctx,
            origin: &origin,
            macro_origin_allows_machine,
            via_ufcs: em.via_ufcs,
            flags: &skeleton_flags,
            force_maybe_incorrect: proc_macro_syn_risk || in_dbg_macro || has_related_clippy_expect,
        })
    });

    let scope_chain = compute_scope_chain(
        env.coord.main_node_for(node),
        matches!(origin, FindingOrigin::DocExample { .. }),
    );
    let structural_sketch = compute_structural_sketch(node, em.tree_range);
    let mut removed_import_uses = em.removed_import_uses;
    if !removed_import_uses.is_empty() {
        let scope_tree_range = env.coord.scope_tree_range(em.tree_range);
        for rem in &mut removed_import_uses {
            rem.scope_tree_range = scope_tree_range;
        }
    }
    let allowed_clippy_lints = nctx
        .allowed_clippy_lints
        .unwrap_or_else(|| (*env.file_ctx.crate_allowed_clippy_lints).clone());
    let enclosing_anchor_lines =
        env.coord
            .compute_enclosing_anchor_lines(node, start.line, line_index, env.raw_text);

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
        needs_clippy: has_related_clippy_expect,
        removed_import_uses,
    })
}

/// Checks if `node` contains control-flow constructs (`?`, `.await`, `return`, `break`, `continue`,
/// `yield`, `yeet`, `become`, or non-pure macro calls) outside nested closures or loops.
/// Fails closed (`true`) when nesting depth exceeds `MAX_AST_DEPTH`.
pub(crate) fn subtree_has_escaping_control_flow(node: &SyntaxNode) -> bool {
    let mut stack: Vec<(SyntaxNode, bool, usize)> = vec![(node.clone(), false, 0)];
    while let Some((cur, inside_loop, depth)) = stack.pop() {
        if depth >= MAX_AST_DEPTH {
            return true;
        }
        match cur.kind() {
            SyntaxKind::CLOSURE_EXPR | SyntaxKind::FN => continue,
            SyntaxKind::BLOCK_EXPR
                if cur
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::ASYNC_KW) =>
            {
                continue;
            }
            SyntaxKind::TRY_EXPR
            | SyntaxKind::AWAIT_EXPR
            | SyntaxKind::RETURN_EXPR
            | SyntaxKind::YIELD_EXPR
            | SyntaxKind::YEET_EXPR
            | SyntaxKind::BECOME_EXPR => return true,
            SyntaxKind::BREAK_EXPR | SyntaxKind::CONTINUE_EXPR => {
                let has_label = cur
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::LIFETIME_IDENT);
                if !inside_loop || has_label {
                    return true;
                }
            }
            SyntaxKind::MACRO_CALL => {
                let mac_name = macro_call_path_string(&cur).unwrap_or_default();
                if !is_allowlisted_control_flow_macro(&mac_name) {
                    return true;
                }
                if let Some(tt) = cur.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
                    && token_tree_has_control_flow_tokens(&tt)
                {
                    return true;
                }
                continue;
            }
            _ => {}
        }

        if matches!(cur.kind(), SyntaxKind::FOR_EXPR | SyntaxKind::WHILE_EXPR) {
            let body = match cur.kind() {
                SyntaxKind::FOR_EXPR => crate::syntax_adapter::ast::ForExpr::cast(cur.clone())
                    .and_then(|fe| fe.loop_body()),
                SyntaxKind::WHILE_EXPR => crate::syntax_adapter::ast::WhileExpr::cast(cur.clone())
                    .and_then(|we| we.loop_body()),
                _ => None,
            };
            for child in cur.children() {
                let child_in_loop =
                    inside_loop || body.as_ref().is_some_and(|b| b.syntax() == &child);
                stack.push((child, child_in_loop, depth + 1));
            }
            continue;
        }

        let next_in_loop = inside_loop || cur.kind() == SyntaxKind::LOOP_EXPR;
        for child in cur.children() {
            stack.push((child, next_in_loop, depth + 1));
        }
    }
    false
}

fn macro_call_path_string(mc: &SyntaxNode) -> Option<String> {
    let path = mc.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    let mut text = String::new();
    for tok in non_noise_tokens(&path) {
        text.push_str(strip_raw_ident(tok.text()));
    }
    (!text.is_empty()).then_some(text)
}

fn macro_chain_allows_machine(
    env: &TreeScanEnv<'_>,
    node: &SyntaxNode,
    origin: &FindingOrigin,
    no_implicit_prelude: bool,
) -> bool {
    let FindingOrigin::MacroArg {
        macro_name,
        allowlisted_pure_macro: true,
    } = origin
    else {
        return false;
    };
    let is_crate_root_file = env.file_ctx.crate_root_keys.is_empty()
        || env
            .file_ctx
            .crate_root_keys
            .iter()
            .any(|k| k == &env.file_ctx.display_path);
    let file_role = FileRole::from_is_crate_root(is_crate_root_file);
    let prelude_mode = PreludeMode::from_no_implicit_prelude(no_implicit_prelude);
    let file_scope = env.file_scope.get();
    let edition = env.file_ctx.edition;
    let anchor = env.coord.scope_anchor_for(node);
    let frag_node = env.coord.fragment_node_for(node);
    let inter_hosts = env.coord.intermediate_hosts();
    if !crate::fragments::is_qualified_machine_applicable_macro(macro_name)
        || !is_macro_root_unshadowed(&MacroRootQuery {
            macro_path: macro_name,
            anchor,
            fragment_node: frag_node,
            intermediate_hosts: inter_hosts,
            file_scope,
            edition,
            prelude_mode,
            file_role,
        })
    {
        return false;
    }
    let outer_host = env.coord.main_node_for(node);
    if outer_host.kind() == SyntaxKind::MACRO_CALL {
        let Some(outer_name) = macro_call_path_string(outer_host) else {
            return false;
        };
        if !crate::fragments::is_qualified_machine_applicable_macro(&outer_name)
            || !is_macro_root_unshadowed(&MacroRootQuery {
                macro_path: &outer_name,
                anchor: outer_host,
                fragment_node: None,
                intermediate_hosts: &[],
                file_scope,
                edition,
                prelude_mode,
                file_role,
            })
        {
            return false;
        }
    }
    for (idx, ih) in inter_hosts.iter().enumerate() {
        if ih.kind() == SyntaxKind::MACRO_CALL {
            let Some(mid_name) = macro_call_path_string(ih) else {
                return false;
            };
            if !crate::fragments::is_qualified_machine_applicable_macro(&mid_name)
                || !is_macro_root_unshadowed(&MacroRootQuery {
                    macro_path: &mid_name,
                    anchor,
                    fragment_node: Some(ih),
                    intermediate_hosts: &inter_hosts[..idx],
                    file_scope,
                    edition,
                    prelude_mode,
                    file_role,
                })
            {
                return false;
            }
        }
    }
    true
}

fn token_tree_has_control_flow_tokens(tt: &SyntaxNode) -> bool {
    let mut toks = Vec::new();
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
        if toks.len() >= MAX_CONTROL_FLOW_TT_TOKENS {
            return true;
        }
        toks.push(tok);
    }

    for (i, tok) in toks.iter().enumerate() {
        if tok.kind() == SyntaxKind::BANG
            && i > 0
            && toks[i - 1].kind() == SyntaxKind::IDENT
            && toks.get(i + 1).is_some_and(|next| {
                matches!(
                    next.kind(),
                    SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY
                )
            })
        {
            let mut start = i - 1;
            while start >= 2
                && toks[start - 1].kind() == SyntaxKind::COLON2
                && matches!(
                    toks[start - 2].kind(),
                    SyntaxKind::IDENT
                        | SyntaxKind::CRATE_KW
                        | SyntaxKind::SELF_KW
                        | SyntaxKind::SUPER_KW
                )
            {
                start -= 2;
            }
            if start >= 1 && toks[start - 1].kind() == SyntaxKind::COLON2 {
                start -= 1;
            }
            let nested_name: String = toks[start..i]
                .iter()
                .map(|t| strip_raw_ident(t.text()))
                .collect();
            if !is_allowlisted_control_flow_macro(&nested_name) {
                return true;
            }
        }
    }
    false
}

fn matching_enclosing_clippy_expects<'a>(
    expected: &'a BTreeSet<String>,
    rule_lints: &[ClippyLintSpec],
) -> Vec<&'a str> {
    if expected.is_empty() {
        return Vec::new();
    }
    let rule_norm: Vec<String> = rule_lints
        .iter()
        .map(|cl| normalize_clippy_lint_name(&cl.name))
        .collect();
    expected
        .iter()
        .filter(|exp| {
            matches!(
                exp.as_str(),
                "clippy::all"
                    | "clippy::pedantic"
                    | "clippy::complexity"
                    | "clippy::style"
                    | "clippy::perf"
                    | "clippy::nursery"
                    | "clippy::correctness"
                    | "clippy::suspicious"
                    | "clippy::restriction"
                    | "clippy::cargo"
            ) || rule_norm.iter().any(|rl| rl == *exp)
        })
        .map(String::as_str)
        .collect()
}

struct ApplicabilityInput<'a> {
    rule: &'a CompiledRule,
    effective_confidence: Confidence,
    check_condition: Option<&'a str>,
    effective_verified_by: Option<VerifiedBy>,
    node_ctx: &'a NodeEffectiveContext,
    file_ctx: &'a FileContext,
    origin: &'a FindingOrigin,
    macro_origin_allows_machine: bool,
    via_ufcs: bool,
    flags: &'a SkeletonFlags,
    force_maybe_incorrect: bool,
}

fn compute_applicability(input: &ApplicabilityInput<'_>) -> Applicability {
    let meta = &input.rule.meta;
    let crosses_hidden_doc = matches!(
        input.origin,
        FindingOrigin::DocExample {
            crosses_hidden_line: true,
            ..
        }
    );
    if input.flags.has_inner_cfg || crosses_hidden_doc {
        return Applicability::HasPlaceholders;
    }

    let semver_safe = meta.semver == SemverImpact::None
        || input.node_ctx.semver_position == SemverPosition::Body
        || (input.node_ctx.semver_position == SemverPosition::InternalItem
            && !input.node_ctx.in_opaque_pub_body);

    let origin_allows_machine = match input.origin {
        FindingOrigin::Ast => true,
        FindingOrigin::MacroArg { .. } => input.macro_origin_allows_machine,
        FindingOrigin::AttrArg { .. }
        | FindingOrigin::DocExample { .. }
        | FindingOrigin::Manifest
        | FindingOrigin::Text => false,
    };

    let skeleton_clean = !input.flags.has_inner_expect
        && !input.flags.has_inner_other_attr
        && !input.flags.has_non_hole_comments
        && !input.flags.under_ref_expr
        && !input.node_ctx.enclosing_rustdoc_expect
        && !input.force_maybe_incorrect;

    if input.effective_confidence == Confidence::Exact
        && input.check_condition.is_none()
        && meta.behavior.is_none()
        && semver_safe
        && meta.earned == Some(Applicability::MachineApplicable)
        && input.file_ctx.is_msrv_reliable
        && origin_allows_machine
        && skeleton_clean
        && !input.via_ufcs
        && input.effective_verified_by.is_none()
    {
        Applicability::MachineApplicable
    } else {
        Applicability::MaybeIncorrect
    }
}

fn find_replaced_expr_node(
    node: &SyntaxNode,
    tree_range: crate::syntax_adapter::TextRange,
) -> Option<SyntaxNode> {
    let mut matched = None;
    for anc in node.ancestors() {
        let non_attr = ast_utils::non_attr_range(&anc);
        if non_attr == tree_range {
            if ast::Expr::can_cast(anc.kind()) {
                matched = Some(anc);
            }
            continue;
        }
        if non_attr.start() < tree_range.start() || non_attr.end() > tree_range.end() {
            break;
        }
    }
    matched
}

fn parent_slot_expr_rejection(
    node: &SyntaxNode,
    parsed: Option<ValidatedExpr>,
) -> Option<&'static str> {
    if ast_utils::is_else_if_branch(node)
        && !parsed.is_some_and(|e| e.kind == SyntaxKind::IF_EXPR || e.is_plain_block)
    {
        return Some("cannot replace an `else if` branch with a bare expression");
    }
    if ast_utils::is_commaless_non_final_match_arm(node)
        && !parsed.is_some_and(|e| e.is_comma_optional_block)
    {
        return Some("cannot replace a comma-less non-final `match` arm with a bare expression");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{RustEdition, parse_source_file};

    #[test]
    fn parent_slot_expr_rejection_rejects_non_plain_block_in_else_if_slot() {
        let src = "fn f(a: bool, b: bool) { if a {} else if b {} else {} }";
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let else_if_node = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::IF_EXPR)
            .nth(1)
            .expect("expected nested `else if` node");
        assert!(ast_utils::is_else_if_branch(&else_if_node));

        assert_eq!(
            parent_slot_expr_rejection(
                &else_if_node,
                Some(ValidatedExpr {
                    kind: SyntaxKind::BLOCK_EXPR,
                    is_plain_block: false,
                    is_comma_optional_block: true,
                }),
            ),
            Some("cannot replace an `else if` branch with a bare expression"),
            "modifier/labeled `BLOCK_EXPR` (`is_plain_block: false`) must be rejected in `else if` slot"
        );
        assert_eq!(
            parent_slot_expr_rejection(
                &else_if_node,
                Some(ValidatedExpr {
                    kind: SyntaxKind::BLOCK_EXPR,
                    is_plain_block: true,
                    is_comma_optional_block: true,
                }),
            ),
            None,
            "plain `{{ ... }}` block must be accepted in `else if` slot"
        );
        assert_eq!(
            parent_slot_expr_rejection(
                &else_if_node,
                Some(ValidatedExpr {
                    kind: SyntaxKind::IF_EXPR,
                    is_plain_block: false,
                    is_comma_optional_block: true,
                }),
            ),
            None,
            "`if` expression must be accepted in `else if` slot"
        );
        assert_eq!(
            parent_slot_expr_rejection(
                &else_if_node,
                Some(ValidatedExpr {
                    kind: SyntaxKind::METHOD_CALL_EXPR,
                    is_plain_block: false,
                    is_comma_optional_block: false,
                }),
            ),
            Some("cannot replace an `else if` branch with a bare expression")
        );

        let match_src = "fn g(x: bool) -> i32 { match x { true => { 1 } false => 2 } }";
        let match_parsed = parse_source_file(match_src, RustEdition::Edition2024);
        let arm_block = match_parsed
            .root
            .descendants()
            .find_map(|n| ast::MatchArm::cast(n).and_then(|a| a.expr()))
            .expect("expected first match arm expr")
            .syntax()
            .clone();
        assert!(ast_utils::is_commaless_non_final_match_arm(&arm_block));
        assert_eq!(
            parent_slot_expr_rejection(
                &arm_block,
                Some(ValidatedExpr {
                    kind: SyntaxKind::BLOCK_EXPR,
                    is_plain_block: false,
                    is_comma_optional_block: false,
                }),
            ),
            Some("cannot replace a comma-less non-final `match` arm with a bare expression"),
            "`async`/`gen` blocks are `ExpressionWithoutBlock` and must be rejected in comma-less non-final match arms"
        );
        assert_eq!(
            parent_slot_expr_rejection(
                &arm_block,
                Some(ValidatedExpr {
                    kind: SyntaxKind::BLOCK_EXPR,
                    is_plain_block: false,
                    is_comma_optional_block: true,
                }),
            ),
            None,
            "`unsafe`/`const`/labeled blocks remain valid without a trailing comma in match arms"
        );
    }
}
