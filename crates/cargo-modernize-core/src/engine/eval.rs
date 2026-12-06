//! AST traversal, per-emission gating, replacement post-validation,
//! escaping control-flow checks, and `Applicability` classification.

use super::{
    CoordMapper, DispatchEntry, DispatchTable, Finding, FindingOrigin,
    for_each_nested_fragment_with_opts,
};
use crate::context::{
    FileContext, NodeEffectiveContext, SemverPosition, normalize_clippy_lint_name,
};
use crate::fingerprint::{compute_scope_chain, compute_structural_sketch};
use crate::fragments::{FragmentExtractOpts, FragmentStats, is_allowlisted_control_flow_macro};
use crate::rule::{
    Applicability, ClippyLintSpec, CompiledRule, Confidence, SemverImpact, VerifiedBy,
};
use crate::rules::{LazyFileScope, RawEmission, RuleCtx, WhyReject};
use crate::scope::{ModuleScopeSummary, ParentScopeLoader, summarize_source_file_scopes};
use crate::sugg::validate_replacement;
use crate::syntax_adapter::ast::HasLoopBody;
use crate::syntax_adapter::{
    AstNode, GreenDecision, LineIndex, MAX_AST_DEPTH, RustEdition, SkeletonFlags, SyntaxKind,
    SyntaxNode, Utf8BomText, WalkEvent, call_expr_qualified_leaf_name_fast,
    macro_call_leaf_name_fast, method_call_name_fast, non_noise_tokens, scan_skeleton_flags,
    strip_raw_ident, walk_green_matching,
};
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Arc;

pub(super) struct TreeScanEnv<'a> {
    pub(super) raw_text: &'a str,
    pub(super) tree_text: &'a str,
    pub(super) line_index: &'a std::cell::OnceCell<LineIndex>,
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
        self.line_index
            .get_or_init(|| LineIndex::new(self.raw_text))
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

    walk_green_matching(
        root,
        MAX_AST_DEPTH,
        |view| {
            if matches!(view.kind(), SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF) {
                return GreenDecision::Skip;
            }
            if dispatch.matches_green(view) {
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
                if let Some(name) = call_expr_qualified_leaf_name_fast(&node) {
                    for entry in dispatch.call_entries_for(name) {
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
                for entry in dispatch.slice_for(kind) {
                    run_rule_on_node(entry, &node, env, &mut emissions, active_out, off_out);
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

/// Result of tracing a single AST rule's candidates and rejection notes on one source line.
pub(crate) struct AstLineTrace {
    pub candidate_count: usize,
    pub rejects: Vec<(Range<usize>, String)>,
}

/// Inspects candidate AST nodes intersecting `line_range` across the main syntax tree and
/// extracted macro/attribute fragments, running `rule` to capture `WhyReject` notes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn trace_rule_rejects_on_line(
    root: &SyntaxNode,
    bom: Utf8BomText<'_>,
    raw_text: &str,
    line_index: &LineIndex,
    line_range: Option<&Range<usize>>,
    file_ctx: &FileContext,
    rule: &CompiledRule,
    parent_loader: &dyn ParentScopeLoader,
) -> AstLineTrace {
    let ext_parent_key = parent_loader
        .has_external_parent(&file_ctx.display_path)
        .then(|| file_ctx.display_path.clone());
    let file_scope = summarize_source_file_scopes(root, &file_ctx.display_path, ext_parent_key);

    let mut candidate_count = 0usize;
    let mut rejects: Vec<(Range<usize>, String)> = Vec::new();

    let mut eval_tree = |tree_root: &SyntaxNode, tree_text: &str, mapper: &CoordMapper<'_>| {
        let mut candidates = Vec::new();
        let mut depth = 0usize;
        let mut preorder = tree_root.preorder();
        while let Some(ev) = preorder.next() {
            match ev {
                WalkEvent::Enter(node) => {
                    depth += 1;
                    if depth > MAX_AST_DEPTH {
                        preorder.skip_subtree();
                        depth -= 1;
                        continue;
                    }
                    if rule.spec.root_kinds.contains(&node.kind())
                        && let Some((dr, _)) =
                            mapper.map_tree_range_to_disk(node.text_range(), raw_text)
                        && let Some(lr) = line_range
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
            raw_text,
            tree_text,
            line_index,
            file_ctx,
            edition: file_ctx.edition,
            file_scope: &file_scope,
            parent_loader,
            coord: mapper,
        };
        for cand in &candidates {
            let (_hits, node_rejects) = run_rule_on_node_for_why(rule, cand, &wctx);
            for rej in node_rejects {
                if let Some((dr, _)) = mapper.map_tree_range_to_disk(rej.tree_range, raw_text) {
                    rejects.push((dr, rej.reason));
                }
            }
        }
    };

    let main_coord = CoordMapper::Main { bom };
    eval_tree(root, bom.body, &main_coord);

    let mut seen_spans = rustc_hash::FxHashSet::default();
    let mut frag_stats = FragmentStats::default();
    for_each_nested_fragment_with_opts(
        root,
        bom.body,
        0,
        file_ctx.edition,
        &mut seen_spans,
        &mut frag_stats,
        FragmentExtractOpts::default(),
        &mut |frag| {
            let frag_coord = CoordMapper::Fragment {
                bom,
                body_offset: frag.body_offset,
                host_main_node: &frag.host_node,
                intermediate_hosts: &frag.intermediate_hosts,
                source_kind: &frag.source_kind,
                inherited_in_const: frag.inherited_in_const,
            };
            let frag_tree_text = bom.body.get(frag.body_offset..).unwrap_or("");
            eval_tree(&frag.root, frag_tree_text, &frag_coord);
        },
    );

    AstLineTrace {
        candidate_count,
        rejects,
    }
}

/// Borrowed evaluation context for `run_rule_on_node_for_why`.
struct WhyEvalCtx<'a> {
    raw_text: &'a str,
    tree_text: &'a str,
    line_index: &'a LineIndex,
    file_ctx: &'a FileContext,
    edition: RustEdition,
    file_scope: &'a Arc<ModuleScopeSummary>,
    parent_loader: &'a dyn ParentScopeLoader,
    coord: &'a CoordMapper<'a>,
}

/// Evaluates a single rule on a candidate node while capturing `WhyReject` notes (`cargo modernize why`).
fn run_rule_on_node_for_why(
    rule: &CompiledRule,
    node: &SyntaxNode,
    wctx: &WhyEvalCtx<'_>,
) -> (Vec<Finding>, Vec<WhyReject>) {
    let mut rejects = Vec::new();
    let resolve_notes = std::cell::RefCell::new(Vec::new());
    let mut emissions = Vec::new();
    let lazy_scope = LazyFileScope::ready(node, Arc::clone(wctx.file_scope));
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
    let li_cell = std::cell::OnceCell::new();
    let _ = li_cell.set(wctx.line_index.clone());
    let env = TreeScanEnv {
        raw_text: wctx.raw_text,
        tree_text: wctx.tree_text,
        line_index: &li_cell,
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

    // 1. Edition gate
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

    // 2. Effective MSRV gate (`#[rustversion::since]` / `#[clippy::msrv]`)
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

    // 3. Crate tier (`core` / `alloc` / `std`) gate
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

    // 3b. External dependency gate (unlocks `[dev-dependencies]` inside `#[cfg(test)]`)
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

    // 4. `const` context gate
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

    // 5. Map tree range -> disk range
    let (disk_range, origin) = env
        .coord
        .map_tree_range_to_disk(em.tree_range, env.raw_text)?;
    let line_index = env.get_line_index();
    let start = line_index.line_col(env.raw_text, disk_range.start);
    let end = line_index.line_col(env.raw_text, disk_range.end);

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
    let mut validation_reject: Option<String> = None;
    let suggested_replacement = em.replacement.and_then(|repl| {
        if !validate_replacement(
            env.raw_text,
            disk_range.clone(),
            &repl,
            env.edition,
            em.replacement_kind,
            enclosing_macro_range,
        ) {
            validation_reject = Some(format!(
                "rendered replacement failed syntax validation: `{repl}`"
            ));
            return None;
        }
        if let FindingOrigin::DocExample {
            crosses_hidden_line,
            ..
        } = origin
            && repl.contains('\n')
        {
            if crosses_hidden_line {
                return None;
            }
            let prefix = env.coord.doc_continuation_prefix(em.tree_range)?;
            let eol = if env
                .raw_text
                .get(disk_range.clone())
                .is_some_and(|s| s.contains("\r\n"))
            {
                "\r\n"
            } else {
                "\n"
            };
            let mut prefixed = String::with_capacity(repl.len() + prefix.len() * 4);
            for (idx, line) in repl.split('\n').enumerate() {
                if idx > 0 {
                    prefixed.push_str(eol);
                    prefixed.push_str(prefix);
                }
                prefixed.push_str(line.strip_suffix('\r').unwrap_or(line));
            }
            return Some(prefixed);
        }
        Some(repl)
    });
    if let Some(reason) = validation_reject
        && let Some(rej) = why_rejects
    {
        rej.push(WhyReject {
            tree_range: em.tree_range,
            reason,
        });
    }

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
    let matched_clippy_expects =
        matching_enclosing_clippy_expects(&nctx.enclosing_clippy_expects, &meta.clippy_lints);
    let has_related_clippy_expect = !matched_clippy_expects.is_empty();

    // Always surface lint-expectation and HasPlaceholders hazards on replacement suggestions
    // (both C1 and C3 rules) so `text`/`why`/`json` reports never hide an unfulfilled `#[expect]`.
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

    let is_crate_root_file = env.file_ctx.crate_root_keys.is_empty()
        || env
            .file_ctx
            .crate_root_keys
            .iter()
            .any(|k| k == &env.file_ctx.display_path);
    let macro_origin_allows_machine = macro_chain_allows_machine(
        env.coord,
        node,
        &origin,
        env.file_scope.get(),
        env.file_ctx.edition,
        nctx.no_implicit_prelude,
        is_crate_root_file,
    );

    // Explain remaining downgrade reasons when a `C1` (`MachineApplicable`-earned, zero-behavior-diff)
    // rule with a replacement is downgraded by macro/attr/doc origins or `&`/UFCS.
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
        compute_applicability(
            rule,
            effective_confidence,
            &check_condition,
            effective_verified_by,
            &nctx,
            env.file_ctx,
            &origin,
            macro_origin_allows_machine,
            em.via_ufcs,
            &skeleton_flags,
            proc_macro_syn_risk || in_dbg_macro || has_related_clippy_expect,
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
        removed_import_uses: em.removed_import_uses,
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
            if !is_allowlisted_control_flow_macro(&mac_name) {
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

    match node.kind() {
        SyntaxKind::FOR_EXPR => {
            if let Some(fe) = crate::syntax_adapter::ast::ForExpr::cast(node.clone()) {
                let body = fe.loop_body();
                for child in node.children() {
                    let child_in_loop =
                        inside_loop || body.as_ref().is_some_and(|b| b.syntax() == &child);
                    if check_control_flow_rec(&child, child_in_loop) {
                        return true;
                    }
                }
                return false;
            }
        }
        SyntaxKind::WHILE_EXPR => {
            if let Some(we) = crate::syntax_adapter::ast::WhileExpr::cast(node.clone()) {
                let body = we.loop_body();
                for child in node.children() {
                    let child_in_loop =
                        inside_loop || body.as_ref().is_some_and(|b| b.syntax() == &child);
                    if check_control_flow_rec(&child, child_in_loop) {
                        return true;
                    }
                }
                return false;
            }
        }
        _ => {}
    }

    let next_in_loop = inside_loop || node.kind() == SyntaxKind::LOOP_EXPR;
    for child in node.children() {
        if check_control_flow_rec(&child, next_in_loop) {
            return true;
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
    coord: &CoordMapper<'_>,
    node: &SyntaxNode,
    origin: &FindingOrigin,
    file_scope: &std::sync::Arc<crate::scope::ModuleScopeSummary>,
    edition: crate::syntax_adapter::RustEdition,
    no_implicit_prelude: bool,
    is_crate_root_file: bool,
) -> bool {
    let FindingOrigin::MacroArg {
        macro_name,
        allowlisted_pure_macro: true,
    } = origin
    else {
        return false;
    };
    let anchor = coord.scope_anchor_for(node);
    let frag_node = coord.fragment_node_for(node);
    let inter_hosts = coord.intermediate_hosts();
    if !crate::fragments::is_qualified_machine_applicable_macro(macro_name)
        || !crate::sugg::is_macro_root_unshadowed_with_prefix(
            macro_name,
            anchor,
            frag_node,
            inter_hosts,
            file_scope,
            edition,
            no_implicit_prelude,
            is_crate_root_file,
        )
    {
        return false;
    }
    // Verify the outermost host `MACRO_CALL` and every intermediate enclosing `MACRO_CALL` so a
    // shadowed outer macro (e.g. `use shadow as core; core::assert_eq!(std::vec![...])`) can
    // never be upgraded to `MachineApplicable` by a qualified inner macro.
    let outer_host = coord.main_node_for(node);
    if outer_host.kind() == SyntaxKind::MACRO_CALL {
        let Some(outer_name) = macro_call_path_string(outer_host) else {
            return false;
        };
        if !crate::fragments::is_allowlisted_pure_macro(&outer_name)
            || !crate::fragments::is_qualified_machine_applicable_macro(&outer_name)
            || !crate::sugg::is_macro_root_unshadowed(
                &outer_name,
                outer_host,
                file_scope,
                edition,
                no_implicit_prelude,
                is_crate_root_file,
            )
        {
            return false;
        }
    }
    for (idx, ih) in inter_hosts.iter().enumerate() {
        if ih.kind() == SyntaxKind::MACRO_CALL {
            let Some(mid_name) = macro_call_path_string(ih) else {
                return false;
            };
            if !crate::fragments::is_allowlisted_pure_macro(&mid_name)
                || !crate::fragments::is_qualified_machine_applicable_macro(&mid_name)
                || !crate::sugg::is_macro_root_unshadowed_with_prefix(
                    &mid_name,
                    anchor,
                    Some(ih),
                    &inter_hosts[..idx],
                    file_scope,
                    edition,
                    no_implicit_prelude,
                    is_crate_root_file,
                )
            {
                return false;
            }
        }
    }
    true
}

fn token_tree_has_control_flow_tokens(tt: &SyntaxNode) -> bool {
    let toks: Vec<_> = non_noise_tokens(tt).collect();
    for (i, tok) in toks.iter().enumerate() {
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
            SyntaxKind::BANG
                if i > 0
                    && toks[i - 1].kind() == SyntaxKind::IDENT
                    && toks.get(i + 1).is_some_and(|next| {
                        matches!(
                            next.kind(),
                            SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY
                        )
                    }) =>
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
            _ => {}
        }
    }
    false
}

/// Returns enclosing `#[expect(clippy::...)]` lints that could become unfulfilled when applying
/// a rule: broad Clippy lint groups (`clippy::all`, `clippy::pedantic`, etc.) or lints explicitly
/// associated with the rule in `meta.clippy_lints` (`same-fix` or `risk`).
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

#[allow(clippy::too_many_arguments)]
fn compute_applicability(
    rule: &CompiledRule,
    effective_confidence: Confidence,
    check_condition: &Option<String>,
    effective_verified_by: Option<VerifiedBy>,
    node_ctx: &NodeEffectiveContext,
    file_ctx: &FileContext,
    origin: &FindingOrigin,
    macro_origin_allows_machine: bool,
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
        FindingOrigin::MacroArg { .. } => macro_origin_allows_machine,
        FindingOrigin::AttrArg { .. }
        | FindingOrigin::DocExample { .. }
        | FindingOrigin::Manifest
        | FindingOrigin::Text => false,
    };

    let skeleton_clean = !flags.has_inner_expect
        && !flags.has_inner_other_attr
        && !flags.has_non_hole_comments
        && !flags.under_ref_expr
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
