//! Per-rule execution context (`RuleCtx`, `LazyFileScope`), emission builder (`RawEmission`),
//! and `why` rejection provenance (`WhyReject`).

use super::shared::removed_import_from_path;
use crate::context::{EnvTier, FileContext, NodeEffectiveContext};
use crate::engine::CoordMapper;
use crate::inventory::RustMinorVersion;
use crate::preds::{
    MoveHostContext, PredEvalContext, Tri, eval_resolves_to_node, is_safe_to_move_across_hosts,
};
use crate::reexports::ReexportsTable;
use crate::rule::VerifiedBy;
use crate::scope::{
    BlockScopeCache, LazyCfgTest, LexicalBinding, ModuleScopeSummary, ParentScopeLoader, Res,
    ScopeResolveEnv, ScopeTrail, lookup_prelude_item, summarize_source_file_scopes,
    with_path_segments,
};
use crate::sugg::ReplacementKind;
use crate::syntax_adapter::{
    LocalEnumDebugIndex, RustEdition, SyntaxKind, SyntaxNode, TextRange, collect_static_names_green,
};
use std::cell::OnceCell;
use std::sync::Arc;

/// Lazily initialized `ModuleScopeSummary`, per-file block-scope memoization cache,
/// per-file dev-dependency diff cache, and lazy green-CST enum/static indexes for the
/// currently scanned file/doctest tree.
/// Pre-seeded from `WorkspaceScopeCache` when available (zero re-walk) and dropped at file end.
pub(crate) struct LazyFileScope<'a> {
    cell: OnceCell<Arc<ModuleScopeSummary>>,
    block_cache: BlockScopeCache,
    dev_deps_diff: OnceCell<(bool, bool)>,
    local_enum_debug: OnceCell<LocalEnumDebugIndex>,
    static_names: OnceCell<Box<[String]>>,
    may_have_enum: bool,
    may_have_static: bool,
    root: &'a SyntaxNode,
    display_path: &'a str,
    has_external_parent: bool,
}

impl<'a> LazyFileScope<'a> {
    pub(crate) fn new(
        root: &'a SyntaxNode,
        display_path: &'a str,
        has_external_parent: bool,
        precomputed: Option<Arc<ModuleScopeSummary>>,
    ) -> Self {
        let cell = OnceCell::new();
        if let Some(scope) = precomputed {
            let _ = cell.set(scope);
        }
        Self {
            cell,
            block_cache: BlockScopeCache::new(),
            dev_deps_diff: OnceCell::new(),
            local_enum_debug: OnceCell::new(),
            static_names: OnceCell::new(),
            may_have_enum: true,
            may_have_static: true,
            root,
            display_path,
            has_external_parent,
        }
    }

    pub(crate) fn ready(root: &'a SyntaxNode, scope: Arc<ModuleScopeSummary>) -> Self {
        let cell = OnceCell::new();
        let _ = cell.set(scope);
        Self {
            cell,
            block_cache: BlockScopeCache::new(),
            dev_deps_diff: OnceCell::new(),
            local_enum_debug: OnceCell::new(),
            static_names: OnceCell::new(),
            may_have_enum: true,
            may_have_static: true,
            root,
            display_path: "",
            has_external_parent: false,
        }
    }

    #[inline]
    pub(crate) fn with_tree_hints(mut self, may_have_enum: bool, may_have_static: bool) -> Self {
        self.may_have_enum = may_have_enum;
        self.may_have_static = may_have_static;
        self
    }

    #[inline]
    pub(crate) fn root(&self) -> &'a SyntaxNode {
        self.root
    }

    #[inline]
    pub(crate) fn get(&self) -> &Arc<ModuleScopeSummary> {
        self.cell.get_or_init(|| {
            let ext_parent_key = self
                .has_external_parent
                .then(|| self.display_path.to_string());
            summarize_source_file_scopes(self.root, self.display_path, ext_parent_key)
        })
    }

    #[inline]
    pub(crate) fn block_cache(&self) -> &BlockScopeCache {
        &self.block_cache
    }

    #[inline]
    fn dev_deps_diff(&self, file_ctx: &FileContext) -> (bool, bool) {
        *self
            .dev_deps_diff
            .get_or_init(|| file_ctx.dev_deps_diff_parts())
    }

    #[inline]
    pub(crate) fn has_any_private_non_debug_enum(&self) -> bool {
        if !self.may_have_enum || self.root.kind() != SyntaxKind::SOURCE_FILE {
            return false;
        }
        !self
            .local_enum_debug
            .get_or_init(|| LocalEnumDebugIndex::from_source_file(self.root))
            .is_empty()
    }

    #[inline]
    pub(crate) fn private_enum_lacks_debug(&self, enum_name: &str) -> bool {
        if !self.may_have_enum || self.root.kind() != SyntaxKind::SOURCE_FILE {
            return false;
        }
        self.local_enum_debug
            .get_or_init(|| LocalEnumDebugIndex::from_source_file(self.root))
            .private_enum_lacks_debug(enum_name)
    }

    #[inline]
    pub(crate) fn static_names(&self) -> &[String] {
        if !self.may_have_static {
            return &[];
        }
        self.static_names
            .get_or_init(|| collect_static_names_green(self.root))
    }

    pub(crate) fn into_inner(self) -> Option<Arc<ModuleScopeSummary>> {
        self.cell.into_inner()
    }
}

/// Imported identifier whose usage is removed by a replacement (for file-level collective
/// `unused_imports` analysis across multiple findings, macro fragments, and fenced doctests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemovedImportUse {
    pub(crate) ident: String,
    pub(crate) require_path_qualifier: bool,
    pub(crate) scope_tree_range: Option<TextRange>,
}

/// Raw finding emitted by a Rust rule function before engine-level validation & conflict resolution.
#[derive(Debug, Clone)]
pub(crate) struct RawEmission {
    /// Matched byte range inside the scanned syntax tree (`node`'s coordinate space).
    pub tree_range: TextRange,
    /// Rendered replacement text, or `None` when diagnostic-only.
    pub replacement: Option<String>,
    /// Expected syntax kind for `sugg::parse_and_validate_replacement_step1`.
    pub replacement_kind: ReplacementKind,
    /// Optional per-site `verified-by` override (e.g. `Build` vs `Reading` depending on form).
    pub verified_by_override: Option<VerifiedBy>,
    /// Optional extra `check` note that downgrades applicability from `MachineApplicable` to `MaybeIncorrect`.
    pub downgrade_note: Option<String>,
    /// Optional per-site `const` override when a specific form is `const`-valid even if other forms are not.
    pub const_allowed_override: Option<bool>,
    /// Sub-ranges of preserved expression holes inside `tree_range` (for conflict resolution & skeleton scanning).
    pub preserved_hole_ranges: Vec<TextRange>,
    /// Tie-breaker specificity (higher wins equal/overlapping spans).
    pub specificity: usize,
    pub via_ufcs: bool,
    pub via_return_pair: bool,
    /// Optional diagnostic message override (defaults to `RuleMeta::message`).
    pub message_override: Option<String>,
    /// Leading imported identifier(s) removed by this replacement (checked collectively per scope tree).
    pub removed_import_uses: Vec<RemovedImportUse>,
}

impl RawEmission {
    pub(crate) fn new(tree_range: TextRange, replacement: Option<String>) -> Self {
        Self {
            tree_range,
            replacement,
            replacement_kind: ReplacementKind::Expr,
            verified_by_override: None,
            downgrade_note: None,
            const_allowed_override: None,
            preserved_hole_ranges: Vec::new(),
            specificity: 20,
            via_ufcs: false,
            via_return_pair: false,
            message_override: None,
            removed_import_uses: Vec::new(),
        }
    }

    pub(crate) fn verified_by(&mut self, v: VerifiedBy) -> &mut Self {
        self.verified_by_override = Some(v);
        self
    }

    pub(crate) fn replacement_kind(&mut self, kind: ReplacementKind) -> &mut Self {
        self.replacement_kind = kind;
        self
    }

    pub(crate) fn downgrade_to_check(&mut self, note: impl Into<String>) -> &mut Self {
        let note = note.into();
        if note.is_empty() {
            return self;
        }
        match self.downgrade_note {
            Some(ref mut existing) => {
                if !existing.split("; ").any(|part| part == note) {
                    existing.push_str("; ");
                    existing.push_str(&note);
                }
            }
            None => {
                self.downgrade_note = Some(note);
            }
        }
        self
    }

    pub(crate) fn downgrade_if(&mut self, cond: bool, note: &'static str) -> &mut Self {
        if cond {
            self.downgrade_to_check(note);
        }
        self
    }

    pub(crate) fn downgrade_if_with(
        &mut self,
        cond: bool,
        note: impl FnOnce() -> String,
    ) -> &mut Self {
        if cond {
            self.downgrade_to_check(note());
        }
        self
    }

    pub(crate) fn downgrade_on_unknown(&mut self, res: Tri, target_desc: &str) -> &mut Self {
        if res == Tri::Unknown {
            self.downgrade_to_check(format!(
                "opaque glob import in scope; verify `{target_desc}` is not shadowed"
            ));
        }
        self
    }

    pub(crate) fn downgrade_with_notes(
        &mut self,
        notes: &[String],
        verified_by: VerifiedBy,
    ) -> &mut Self {
        if !notes.is_empty() {
            self.downgrade_to_check(notes.join("; "))
                .verified_by(verified_by);
        }
        self
    }

    pub(crate) fn const_ok(&mut self, allowed: bool) -> &mut Self {
        self.const_allowed_override = Some(allowed);
        self
    }

    pub(crate) fn preserved_holes(&mut self, ranges: Vec<TextRange>) -> &mut Self {
        self.preserved_hole_ranges = ranges;
        self
    }

    pub(crate) fn specificity(&mut self, score: usize) -> &mut Self {
        self.specificity = score;
        self
    }

    pub(crate) fn via_ufcs(&mut self, yes: bool) -> &mut Self {
        self.via_ufcs = yes;
        self
    }

    pub(crate) fn via_return_pair(&mut self, yes: bool) -> &mut Self {
        self.via_return_pair = yes;
        self
    }

    pub(crate) fn message(&mut self, msg: impl Into<String>) -> &mut Self {
        self.message_override = Some(msg.into());
        self
    }

    fn removes_import(
        &mut self,
        ident: impl Into<String>,
        require_path_qualifier: bool,
    ) -> &mut Self {
        let ident = ident.into();
        if !self
            .removed_import_uses
            .iter()
            .any(|r| r.ident == ident && r.require_path_qualifier == require_path_qualifier)
        {
            self.removed_import_uses.push(RemovedImportUse {
                ident,
                require_path_qualifier,
                scope_tree_range: None,
            });
        }
        self
    }

    pub(crate) fn track_removed_import(&mut self, path: &SyntaxNode) -> &mut Self {
        if let Some((ident, require_path_qualifier)) = removed_import_from_path(path) {
            self.removes_import(ident, require_path_qualifier);
        }
        self
    }
}

/// Rejection diagnostic captured only when `cargo modernize why` is actively tracing a target site.
#[derive(Debug, Clone)]
pub(crate) struct WhyReject {
    pub tree_range: TextRange,
    pub reason: String,
}

/// Semantic, scope, and emission context passed to every Rust CST rule function.
pub(crate) struct RuleCtx<'a> {
    pub file_ctx: &'a FileContext,
    pub file_scope: &'a LazyFileScope<'a>,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub edition: RustEdition,
    pub tree_text: &'a str,
    /// True when the scanned file/doc-block or inherited module context contains `rustversion` or `clippy::msrv`.
    pub has_msrv_attr_in_tree: bool,
    /// Coordinate and host-context mapper shared with the scan engine.
    pub coord: &'a CoordMapper<'a>,
    /// Collected findings for the current node visit (borrowed reusable buffer from the tree walker).
    pub emissions: &'a mut Vec<RawEmission>,
    /// Optional collector for `why` rejection explanations (`None` during normal workspace scans -> zero overhead).
    pub why_rejects: Option<&'a mut Vec<WhyReject>>,
    /// Optional fallback collector for path-resolution failure provenance (`None` during normal scans).
    pub why_resolve_notes: Option<&'a std::cell::RefCell<Vec<WhyReject>>>,
}

impl<'a> RuleCtx<'a> {
    /// Emits a candidate finding anchored at `tree_range` with optional rendered `replacement`.
    pub(crate) fn emit(
        &mut self,
        tree_range: TextRange,
        replacement: Option<String>,
    ) -> &mut RawEmission {
        self.emissions
            .push_mut(RawEmission::new(tree_range, replacement))
    }

    /// Records a human-readable rejection reason for `cargo modernize why` (no-op during normal scanning).
    pub(crate) fn reject(&mut self, node: &SyntaxNode, reason: impl Into<String>) {
        if let Some(ref mut sink) = self.why_rejects {
            sink.push(WhyReject {
                tree_range: node.text_range(),
                reason: reason.into(),
            });
        }
    }

    #[inline]
    pub(crate) fn scope_anchor_for<'b>(&'b self, node: &'b SyntaxNode) -> &'b SyntaxNode {
        self.coord.scope_anchor_for(node)
    }

    #[inline]
    pub(crate) fn intermediate_hosts(&self) -> &[SyntaxNode] {
        self.coord.intermediate_hosts()
    }

    /// Builds a cross-host [`ScopeTrail`] rooted at `site` through `intermediate_hosts` and the
    /// enclosing `scope_anchor`.
    #[inline]
    pub(crate) fn lexical_scope<'b>(&'b self, site: &'b SyntaxNode) -> ScopeTrail<'b> {
        ScopeTrail::new(site, self.intermediate_hosts(), self.scope_anchor_for(site))
    }

    /// Value-capture lookup: resolves the innermost lexical value binding (or `ItemBarrier`) for
    /// `ident` at `site`, walking `site`, any macro-fragment `intermediate_hosts`, and `scope_anchor`.
    pub(crate) fn find_lexical_binding(
        &self,
        ident: &str,
        site: &SyntaxNode,
    ) -> Option<LexicalBinding> {
        self.lexical_scope(site)
            .find_binding(ident, site)
            .map(|(binding, _)| binding)
    }

    /// Value-capture predicate: returns `true` when `ident` resolves to a capturable local value
    /// binding (excluding `ItemBarrier`) at `site`, across `intermediate_hosts` and `scope_anchor`.
    pub(crate) fn is_bound_as_local_value(&self, ident: &str, site: &SyntaxNode) -> bool {
        self.lexical_scope(site)
            .is_bound_as_local_value(ident, site)
    }

    /// Name-resolution local-value shadowing predicate: returns `true` when an enclosing local
    /// `let`/param/pattern binding shadows bare `ident` in `rustc_resolve` (walking past
    /// `const {}`, `const`, `static`, `fn`, `impl`, and `trait`, stopping at `mod` or an
    /// unconditional inner value item introducing `ident`).
    pub(crate) fn is_shadowed_by_local_value(&self, ident: &str, site: &SyntaxNode) -> bool {
        self.lexical_scope(site)
            .is_shadowed_by_local_value(ident, site)
    }

    /// Cross-host move liveness check ensuring `var_ident` can be moved at `moved_site` without
    /// reuse in sibling expressions/macro args, subsequent statements, enclosing loops/closures,
    /// or live borrow aliases across macro/doc host boundaries.
    pub(crate) fn is_safe_to_move_after(&self, var_ident: &str, moved_site: &SyntaxNode) -> bool {
        let anchor = self.scope_anchor_for(moved_site);
        is_safe_to_move_across_hosts(
            var_ident,
            moved_site,
            &MoveHostContext {
                site_offset: self.coord.site_scope_offset(),
                intermediate_hosts: self.coord.intermediate_hosts(),
                intermediate_host_offsets: self.coord.intermediate_host_offsets(),
                outer_anchor: (!std::ptr::eq(anchor, moved_site)).then_some(anchor),
            },
        )
    }

    /// Returns `true` when `node` sits inside an enclosing `unsafe { ... }` block or `unsafe fn`
    /// anywhere along its fragment tree, intermediate macro hosts, or host AST ancestors.
    pub(crate) fn is_inside_enclosing_unsafe(&self, node: &SyntaxNode) -> bool {
        let has_unsafe_anc = |start: &SyntaxNode| {
            start.ancestors().any(|anc| {
                (anc.kind() == SyntaxKind::BLOCK_EXPR
                    && anc
                        .children_with_tokens()
                        .any(|e| e.kind() == SyntaxKind::UNSAFE_KW))
                    || (anc.kind() == SyntaxKind::FN
                        && anc
                            .children_with_tokens()
                            .any(|e| e.kind() == SyntaxKind::UNSAFE_KW))
            })
        };
        if has_unsafe_anc(node) {
            return true;
        }
        if self.intermediate_hosts().iter().any(&has_unsafe_anc) {
            return true;
        }
        let anchor = self.scope_anchor_for(node);
        !std::ptr::eq(anchor, node) && has_unsafe_anc(anchor)
    }

    #[inline]
    pub(crate) fn edition(&self) -> RustEdition {
        self.edition
    }

    /// Computes effective MSRV, environment tier, `#[cfg]`, and lint expectation context at `node`.
    pub(crate) fn node_ctx(&self, node: &SyntaxNode) -> NodeEffectiveContext {
        self.coord.compute_effective_context(node, self.file_ctx)
    }

    /// Returns `true` when `std` is available at `node`.
    #[inline]
    pub(crate) fn supports_std(&self, node: &SyntaxNode) -> bool {
        self.coord.supports_std(node, self.file_ctx)
    }

    /// Returns `Some(true)` in const context, `Some(false)` outside const, or `None` when uncertain.
    pub(crate) fn in_const(&self, node: &SyntaxNode) -> Option<bool> {
        self.coord.compute_in_const(node)
    }

    /// Leading whitespace indentation on the line where `node` starts.
    pub(crate) fn line_indent(&self, node: &SyntaxNode) -> &str {
        self.line_indent_at(node.text_range().start().into())
    }

    /// Leading whitespace indentation on the line containing byte offset `start` in the scanned tree.
    pub(crate) fn line_indent_at(&self, start: usize) -> &str {
        self.coord.line_indent_at(start)
    }

    /// Returns the lazily computed (or pre-cached) root `ModuleScopeSummary` for this file/doctest.
    #[inline]
    pub(crate) fn file_scope(&self) -> &Arc<ModuleScopeSummary> {
        self.file_scope.get()
    }

    /// Returns `true` when `dep` is declared for the target/context at `at_node`
    /// (unlocking `[dev-dependencies]` inside `#[cfg(test)]` of `lib`/`bin` targets).
    #[inline]
    pub(crate) fn has_dependency(&self, dep: &str, at_node: &SyntaxNode) -> bool {
        if self.file_ctx.has_dependency(dep) {
            return true;
        }
        if self.file_ctx.inherited.under_cfg_test {
            return self.file_ctx.has_dev_only_dependency(dep);
        }
        let (known_diff, _) = self.file_scope.dev_deps_diff(self.file_ctx);
        if known_diff && self.file_ctx.has_dev_only_dependency(dep) {
            return self.coord.is_under_cfg_test(at_node, self.file_ctx);
        }
        false
    }

    #[inline]
    fn lazy_cfg_test<'b>(&'b self, eval: &'b dyn Fn() -> bool) -> LazyCfgTest<'b> {
        let (known_diff, rename_diff) = self.file_scope.dev_deps_diff(self.file_ctx);
        LazyCfgTest::lazy(
            self.file_ctx.inherited.under_cfg_test,
            known_diff,
            rename_diff,
            eval,
        )
    }

    /// Resolves `path_or_expr` located in an enclosing host `trail` (for example an `impl` header
    /// reached via `ScopeTrail::find_enclosing_fn_for_self` from inside a macro/doc fragment)
    /// without inheriting the inner fragment's host anchor or method-body block scopes.
    pub(crate) fn resolves_to_in_trail(
        &self,
        path_or_expr: &SyntaxNode,
        targets: &[&str],
        trail: ScopeTrail<'_>,
    ) -> Tri {
        let anchor_for_attrs = trail.outer_anchor().unwrap_or(path_or_expr);
        let (effective_env_tier, effective_msrv) = self.coord.compute_env_and_msrv(
            anchor_for_attrs,
            self.file_ctx,
            self.has_msrv_attr_in_tree,
        );
        let eval_cfg_test = || {
            self.coord
                .is_under_cfg_test(anchor_for_attrs, self.file_ctx)
        };
        let under_cfg_test = self.lazy_cfg_test(&eval_cfg_test);
        let to_main = |n: &SyntaxNode| trail.outer_anchor().unwrap_or(n).clone();
        let to_frag = |n: &SyntaxNode| trail.outer_anchor().map(|_| n.clone());
        let pred_ctx = PredEvalContext {
            file_scope: self.file_scope.get(),
            block_cache: Some(self.file_scope.block_cache()),
            effective_env_tier: &effective_env_tier,
            effective_msrv,
            file_ctx: self.file_ctx,
            under_cfg_test: &under_cfg_test,
            parent_loader: self.parent_loader,
            to_main_node: &to_main,
            to_fragment_node: &to_frag,
            intermediate_hosts: trail.intermediate_hosts(),
        };
        eval_resolves_to_node(path_or_expr, targets, &pred_ctx)
    }

    /// Resolves `path_or_expr` against canonical `targets` (`&["core::time::Duration", "std::time::Duration"]`).
    pub(crate) fn resolves_to(&self, path_or_expr: &SyntaxNode, targets: &[&str]) -> Tri {
        let (effective_env_tier, effective_msrv) = self.coord.compute_env_and_msrv(
            path_or_expr,
            self.file_ctx,
            self.has_msrv_attr_in_tree,
        );
        let eval_cfg_test = || self.coord.is_under_cfg_test(path_or_expr, self.file_ctx);
        let under_cfg_test = self.lazy_cfg_test(&eval_cfg_test);
        let to_main = |n: &SyntaxNode| self.scope_anchor_for(n).clone();
        let to_frag = |n: &SyntaxNode| self.coord.fragment_node_for(n).cloned();
        let pred_ctx = PredEvalContext {
            file_scope: self.file_scope.get(),
            block_cache: Some(self.file_scope.block_cache()),
            effective_env_tier: &effective_env_tier,
            effective_msrv,
            file_ctx: self.file_ctx,
            under_cfg_test: &under_cfg_test,
            parent_loader: self.parent_loader,
            to_main_node: &to_main,
            to_fragment_node: &to_frag,
            intermediate_hosts: self.coord.intermediate_hosts(),
        };
        let res = eval_resolves_to_node(path_or_expr, targets, &pred_ctx);
        if res != Tri::Yes
            && let Some(notes) = self.why_resolve_notes
        {
            let stripped = crate::syntax_adapter::strip_plain_parens(path_or_expr);
            with_path_segments(&stripped, |leading_cc, segs| {
                let last = segs.last().copied().unwrap_or_default();
                let leaf_matches_target = targets.iter().any(|t| {
                    let tail = t.rsplit("::").next().unwrap_or_default();
                    tail.strip_suffix('*')
                        .map_or(tail == last, |prefix| last.starts_with(prefix))
                });
                if leaf_matches_target {
                    let raw = segs.join("::");
                    let anchor = self.scope_anchor_for(&stripped);
                    let resolved = ScopeResolveEnv {
                        file_scope: self.file_scope.get(),
                        effective_env_tier: &effective_env_tier,
                        effective_msrv,
                        file_ctx: self.file_ctx,
                        under_cfg_test: &under_cfg_test,
                        parent_loader: self.parent_loader,
                        block_cache: Some(self.file_scope.block_cache()),
                    }
                    .resolve_path_strs(
                        leading_cc,
                        segs,
                        anchor,
                        self.coord.fragment_node_for(&stripped),
                        self.coord.intermediate_hosts(),
                    );
                    let expected = targets.join("` / `");
                    let reason = match resolved {
                        Res::Unknown => format!(
                            "path `{raw}` could not be resolved definitively (opaque glob import `use ...::*` or ambiguous `#[cfg]` binding in scope)"
                        ),
                        Res::Local => format!(
                            "path `{raw}` resolved to a local/shadowed item instead of `{expected}`"
                        ),
                        Res::Path(found) => {
                            format!("path `{raw}` resolved to `{found}` instead of `{expected}`")
                        }
                    };
                    notes.borrow_mut().push(WhyReject {
                        tree_range: path_or_expr.text_range(),
                        reason,
                    });
                }
            });
        }
        res
    }

    /// Resolves an external-crate path (e.g. `tokio::pin`, `scopeguard::defer`).
    /// Returns `Tri::Yes` on exact resolution, `Tri::Unknown` when an opaque glob import is in scope
    /// yet the path is explicitly qualified with a declared external crate (`segs.len() >= 2`),
    /// and `Tri::No` otherwise.
    pub(crate) fn resolves_to_external_dep(
        &self,
        path_or_expr: &SyntaxNode,
        targets: &[&str],
    ) -> Tri {
        match self.resolves_to(path_or_expr, targets) {
            Tri::Yes => Tri::Yes,
            Tri::No => Tri::No,
            Tri::Unknown => {
                let stripped = crate::syntax_adapter::strip_plain_parens(path_or_expr);
                let qualified_external = with_path_segments(&stripped, |leading_cc, segs| {
                    !leading_cc && segs.len() >= 2 && !matches!(segs[0], "self" | "super" | "crate")
                })
                .unwrap_or(false);
                if qualified_external {
                    Tri::Unknown
                } else {
                    Tri::No
                }
            }
        }
    }

    fn resolve_segments_with_env(
        &self,
        leading_cc: bool,
        segs: &[&str],
        at_node: &SyntaxNode,
        effective_env_tier: &EnvTier,
        effective_msrv: RustMinorVersion,
    ) -> Res {
        let eval_cfg_test = || self.coord.is_under_cfg_test(at_node, self.file_ctx);
        let under_cfg_test = self.lazy_cfg_test(&eval_cfg_test);
        let anchor = self.scope_anchor_for(at_node);
        ScopeResolveEnv {
            file_scope: self.file_scope.get(),
            effective_env_tier,
            effective_msrv,
            file_ctx: self.file_ctx,
            under_cfg_test: &under_cfg_test,
            parent_loader: self.parent_loader,
            block_cache: Some(self.file_scope.block_cache()),
        }
        .resolve_path_strs(
            leading_cc,
            segs,
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
        )
    }

    fn resolve_segments_at(&self, leading_cc: bool, segs: &[&str], at_node: &SyntaxNode) -> Res {
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        self.resolve_segments_with_env(
            leading_cc,
            segs,
            at_node,
            &effective_env_tier,
            effective_msrv,
        )
    }

    /// Resolves a single-segment external crate root (e.g. `futures` in `use futures::{future::ready};`)
    /// without treating it as a bare local item, returning `Tri::No` when locally shadowed (`mod futures {}`).
    pub(crate) fn resolves_crate_root_to_external_dep(
        &self,
        crate_name: &str,
        at_node: &SyntaxNode,
    ) -> Tri {
        match self.resolve_segments_at(false, &[crate_name, "__crate_root_probe"], at_node) {
            Res::Path(actual) => {
                let expected = format!("{crate_name}::__crate_root_probe");
                Tri::from_bool(actual == expected)
            }
            Res::Local => Tri::No,
            Res::Unknown => Tri::Unknown,
        }
    }

    /// Resolves bare `ident` in lexical scope against canonical `targets` (e.g. `use std::assert_matches;`
    /// or `use core::pin::pin;`). Returns `true` when `ident` already resolves cleanly to one of `targets`.
    pub(crate) fn is_imported_item(
        &self,
        ident: &str,
        at_node: &SyntaxNode,
        targets: &[&str],
    ) -> bool {
        match self.resolve_segments_at(false, &[ident], at_node) {
            Res::Path(actual) => {
                let reexports = ReexportsTable::builtin();
                targets.iter().any(|t| reexports.matches_target(&actual, t))
            }
            Res::Local | Res::Unknown => false,
        }
    }

    /// Returns `Tri::Yes` when primitive type `prim` (`"u8"`, `"char"`, `"str"`, ...) is unshadowed
    /// in the lexical/module scope at `at_node`, `Tri::No` when shadowed by a local item/alias/generic,
    /// and `Tri::Unknown` when an opaque glob import may shadow it.
    pub(crate) fn is_primitive_unshadowed(&self, prim: &str, at_node: &SyntaxNode) -> Tri {
        match self.resolve_segments_at(false, &[prim, "__primitive_probe"], at_node) {
            Res::Path(actual) => {
                if actual == format!("{prim}::__primitive_probe")
                    || actual == format!("core::primitive::{prim}::__primitive_probe")
                    || actual == format!("std::primitive::{prim}::__primitive_probe")
                {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            Res::Unknown => Tri::Unknown,
            Res::Local => Tri::No,
        }
    }

    /// Returns `Tri::Yes` when bare `str::<fn_name>` resolves cleanly to the primitive `str` or
    /// `core::str` / `std::str`, `Tri::No` when `str` is shadowed by a local module/type or foreign
    /// import, and `Tri::Unknown` when an opaque glob import in scope may shadow it.
    pub(crate) fn is_str_primitive_unshadowed(&self, fn_name: &str, at_node: &SyntaxNode) -> Tri {
        match self.resolve_segments_at(false, &["str", fn_name], at_node) {
            Res::Path(actual) => {
                let bare = format!("str::{fn_name}");
                let core_p = format!("core::str::{fn_name}");
                let std_p = format!("std::str::{fn_name}");
                if actual == bare || actual == core_p || actual == std_p {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            Res::Unknown => Tri::Unknown,
            Res::Local => Tri::No,
        }
    }

    /// Checks whether bare prelude identifier `ident` (`"Ok"`, `"Err"`, `"Some"`, `"None"`, `"Default"`, etc.)
    /// resolves to its unshadowed Rust prelude item at `at_node`.
    pub(crate) fn is_unshadowed_prelude(&self, ident: &str, at_node: &SyntaxNode) -> Tri {
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        let Some(expected_prelude) =
            lookup_prelude_item(ident, self.edition, &effective_env_tier, effective_msrv)
        else {
            return Tri::No;
        };
        if matches!(
            ident,
            "size_of" | "size_of_val" | "align_of" | "align_of_val" | "drop"
        ) && self.is_shadowed_by_local_value(ident, at_node)
        {
            return Tri::No;
        }
        match self.resolve_segments_with_env(
            false,
            &[ident],
            at_node,
            &effective_env_tier,
            effective_msrv,
        ) {
            Res::Path(actual) => {
                if actual == expected_prelude {
                    return Tri::Yes;
                }
                let reexports = ReexportsTable::builtin();
                if reexports.canonicalize_path_cow(&actual).as_ref()
                    == reexports.canonicalize_path_cow(expected_prelude).as_ref()
                {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            Res::Local => Tri::No,
            Res::Unknown => Tri::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{RustEdition, Utf8BomText, parse_source_file};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn raw_emission_downgrade_notes_are_additive_and_deduplicated() {
        let mut em = RawEmission::new(TextRange::new(0.into(), 5.into()), Some("x".to_string()));
        em.downgrade_to_check("first note")
            .downgrade_to_check("first note")
            .downgrade_on_unknown(Tri::Unknown, "core::ptr")
            .downgrade_if_with(true, || "third note".to_string());
        assert_eq!(
            em.downgrade_note.as_deref(),
            Some(
                "first note; opaque glob import in scope; verify `core::ptr` is not shadowed; third note"
            )
        );
    }

    #[test]
    fn raw_emission_track_removed_import_records_local_and_skips_std_roots() {
        let parsed = parse_source_file(
            "fn f() { let _ = ptr::addr_of!(x); let _ = std::ptr::addr_of!(x); }",
            RustEdition::Edition2024,
        );
        let paths: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| {
                n.kind() == SyntaxKind::PATH
                    && n.parent()
                        .is_some_and(|p| p.kind() == SyntaxKind::MACRO_CALL)
            })
            .collect();
        assert_eq!(paths.len(), 2);

        let mut em = RawEmission::new(TextRange::new(0.into(), 5.into()), Some("x".to_string()));
        em.track_removed_import(&paths[0])
            .track_removed_import(&paths[0])
            .track_removed_import(&paths[1]);
        assert_eq!(
            em.removed_import_uses,
            vec![RemovedImportUse {
                ident: "ptr".to_string(),
                require_path_qualifier: true,
                scope_tree_range: None,
            }]
        );
    }

    #[test]
    fn rule_ctx_lazy_under_cfg_test_handles_dev_deps_renames_and_why_notes() {
        let src = r#"
fn normal_fn() {
    let _ = my_dev_alias::TempDir::new();
    let _ = tokio::pin!(x);
}

#[cfg(test)]
fn cfg_test_fn() {
    let _ = my_dev_alias::TempDir::new();
}

#[cfg(all(unix, test))]
fn cfg_all_test_fn() {
    let _ = my_dev_alias::TempDir::new();
}

#[cfg_attr(test, derive(Debug))]
fn cfg_attr_test_fn() {
    let _ = my_dev_alias::TempDir::new();
}

#[cfg_attr(all(), cfg(test))]
fn cfg_attr_all_cfg_test_fn() {
    let _ = my_dev_alias::TempDir::new();
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let mut fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fctx.known_deps = Some(Arc::new(BTreeSet::from(["tokio".to_string()])));
        fctx.dev_known_deps = Some(Arc::new(BTreeSet::from([
            "tokio".to_string(),
            "tempfile".to_string(),
        ])));
        fctx.dep_renames = Arc::new(BTreeMap::new());
        fctx.dev_dep_renames = Arc::new(BTreeMap::from([(
            "my_dev_alias".to_string(),
            "tempfile".to_string(),
        )]));

        let lazy_scope = LazyFileScope::new(&parsed.root, "src/lib.rs", false, None);
        let coord = CoordMapper::Main {
            bom: Utf8BomText::new(src),
        };
        let mut emissions = Vec::new();
        let why_notes = std::cell::RefCell::new(Vec::new());
        let rctx = RuleCtx {
            file_ctx: &fctx,
            file_scope: &lazy_scope,
            parent_loader: &(),
            edition: RustEdition::Edition2024,
            tree_text: src,
            has_msrv_attr_in_tree: false,
            coord: &coord,
            emissions: &mut emissions,
            why_rejects: None,
            why_resolve_notes: Some(&why_notes),
        };

        let calls: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .collect();
        assert_eq!(calls.len(), 5);

        let expected_under_test = [false, true, true, false, true];
        for (call, want_dev) in calls.iter().zip(expected_under_test) {
            assert!(rctx.has_dependency("tokio", call));
            assert_eq!(rctx.has_dependency("tempfile", call), want_dev);
            assert!(!rctx.has_dependency("absent_crate", call));

            let callee = call.first_child().expect("callee");
            let res = rctx.resolves_to(&callee, &["tempfile::TempDir::new"]);
            assert_eq!(res, Tri::from_bool(want_dev));
        }

        let notes = why_notes.borrow();
        assert_eq!(
            notes.len(),
            2,
            "why_resolve_notes must still record mismatches for non-cfg(test) calls: {notes:?}"
        );
        assert!(
            notes
                .iter()
                .all(|n| n.reason.contains("my_dev_alias::TempDir::new")),
            "unexpected why_resolve_notes: {notes:?}"
        );
    }
}
