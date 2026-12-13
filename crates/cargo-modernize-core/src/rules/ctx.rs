//! Per-rule execution context (`RuleCtx`, `LazyFileScope`), emission builders (`RawEmission`,
//! `EmitBuilder`), and `why` rejection provenance (`WhyReject`).

use super::shared::{is_bound_as_local_value, removed_import_from_path};
use crate::context::{EnvTier, FileContext, NodeEffectiveContext};
use crate::engine::CoordMapper;
use crate::inventory::RustMinorVersion;
use crate::preds::{PredEvalContext, Tri, eval_resolves_to_node};
use crate::reexports::ReexportsTable;
use crate::rule::VerifiedBy;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, extract_path_segments, lookup_prelude_item,
    summarize_source_file_scopes,
};
use crate::sugg::ReplacementKind;
use crate::syntax_adapter::{RustEdition, SyntaxKind, SyntaxNode, TextRange};
use std::cell::OnceCell;
use std::sync::Arc;

/// Lazily initialized `ModuleScopeSummary` for the currently scanned file/doctest tree.
/// Pre-seeded from `WorkspaceScopeCache` when available (zero re-walk) and only summarized from
/// `root` on demand when a rule actually queries scope/prelude resolution.
pub(crate) struct LazyFileScope<'a> {
    cell: OnceCell<Arc<ModuleScopeSummary>>,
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
            root,
            display_path: "",
            has_external_parent: false,
        }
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
    /// Expected syntax kind for `sugg::validate_replacement`.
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

    pub(crate) fn removes_import(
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

/// Wave 1 transitional value-chaining adapter over `&mut RawEmission` so unmigrated domain files
/// compile untouched until the Wave 2 integration gate flips `RuleCtx::emit` directly to `&mut RawEmission`.
pub(crate) struct EmitBuilder<'a> {
    emission: &'a mut RawEmission,
}

impl EmitBuilder<'_> {
    pub(crate) fn verified_by(self, v: VerifiedBy) -> Self {
        self.emission.verified_by(v);
        self
    }

    pub(crate) fn replacement_kind(self, kind: ReplacementKind) -> Self {
        self.emission.replacement_kind(kind);
        self
    }

    pub(crate) fn downgrade_to_check(self, note: impl Into<String>) -> Self {
        self.emission.downgrade_to_check(note);
        self
    }

    pub(crate) fn downgrade_if(self, cond: bool, note: &'static str) -> Self {
        self.emission.downgrade_if(cond, note);
        self
    }

    #[allow(dead_code)] // Wave 2 rule migration ergonomic helper.
    pub(crate) fn downgrade_if_with(self, cond: bool, note: impl FnOnce() -> String) -> Self {
        self.emission.downgrade_if_with(cond, note);
        self
    }

    pub(crate) fn downgrade_on_unknown(self, res: Tri, target_desc: &str) -> Self {
        self.emission.downgrade_on_unknown(res, target_desc);
        self
    }

    pub(crate) fn downgrade_with_notes(self, notes: &[String], verified_by: VerifiedBy) -> Self {
        self.emission.downgrade_with_notes(notes, verified_by);
        self
    }

    pub(crate) fn const_ok(self, allowed: bool) -> Self {
        self.emission.const_ok(allowed);
        self
    }

    pub(crate) fn preserved_holes(self, ranges: Vec<TextRange>) -> Self {
        self.emission.preserved_holes(ranges);
        self
    }

    pub(crate) fn specificity(self, score: usize) -> Self {
        self.emission.specificity(score);
        self
    }

    pub(crate) fn via_ufcs(self, yes: bool) -> Self {
        self.emission.via_ufcs(yes);
        self
    }

    pub(crate) fn via_return_pair(self, yes: bool) -> Self {
        self.emission.via_return_pair(yes);
        self
    }

    pub(crate) fn message(self, msg: impl Into<String>) -> Self {
        self.emission.message(msg);
        self
    }

    pub(crate) fn removes_import(
        self,
        ident: impl Into<String>,
        require_path_qualifier: bool,
    ) -> Self {
        self.emission.removes_import(ident, require_path_qualifier);
        self
    }

    #[allow(dead_code)] // Wave 2 rule migration ergonomic helper.
    pub(crate) fn track_removed_import(self, path: &SyntaxNode) -> Self {
        self.emission.track_removed_import(path);
        self
    }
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
    ) -> EmitBuilder<'_> {
        let emission = self
            .emissions
            .push_mut(RawEmission::new(tree_range, replacement));
        EmitBuilder { emission }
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
        if self.file_ctx.has_dev_only_dependency(dep) {
            return self.node_ctx(at_node).under_cfg_test;
        }
        false
    }

    #[inline]
    fn effective_under_cfg_test(&self, at_node: &SyntaxNode) -> bool {
        if self.file_ctx.inherited.under_cfg_test {
            return true;
        }
        if self.file_ctx.has_dev_deps_diff() {
            return self.node_ctx(at_node).under_cfg_test;
        }
        false
    }

    /// Resolves `path_or_expr` against canonical `targets` (`&["core::time::Duration", "std::time::Duration"]`).
    pub(crate) fn resolves_to(&self, path_or_expr: &SyntaxNode, targets: &[&str]) -> Tri {
        let (effective_env_tier, effective_msrv) = self.coord.compute_env_and_msrv(
            path_or_expr,
            self.file_ctx,
            self.has_msrv_attr_in_tree,
        );
        let under_cfg_test = self.effective_under_cfg_test(path_or_expr);
        let to_main = |n: &SyntaxNode| self.scope_anchor_for(n).clone();
        let to_frag = |n: &SyntaxNode| self.coord.fragment_node_for(n).cloned();
        let pred_ctx = PredEvalContext {
            file_scope: self.file_scope.get(),
            effective_env_tier: &effective_env_tier,
            effective_msrv,
            file_ctx: self.file_ctx,
            under_cfg_test,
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
            if let Some((leading_cc, segs)) = extract_path_segments(&stripped) {
                let raw = segs.join("::");
                let last = segs.last().map(String::as_str).unwrap_or_default();
                let leaf_matches_target = targets.iter().any(|t| {
                    let tail = t.rsplit("::").next().unwrap_or_default();
                    tail.strip_suffix('*')
                        .map_or(tail == last, |prefix| last.starts_with(prefix))
                });
                if leaf_matches_target {
                    let anchor = self.scope_anchor_for(&stripped);
                    let resolved = crate::scope::resolve_path_at_in_context_with_prefix(
                        leading_cc,
                        &segs,
                        anchor,
                        self.coord.fragment_node_for(&stripped),
                        self.coord.intermediate_hosts(),
                        self.file_scope.get(),
                        &effective_env_tier,
                        effective_msrv,
                        self.file_ctx,
                        under_cfg_test,
                        self.parent_loader,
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
            }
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
                if let Some((false, segs)) = extract_path_segments(&stripped)
                    && segs.len() >= 2
                    && !matches!(segs[0].as_str(), "self" | "super" | "crate")
                {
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
        let under_cfg_test = self.effective_under_cfg_test(at_node);
        let anchor = self.scope_anchor_for(at_node);
        crate::scope::resolve_path_at_in_context_with_prefix(
            leading_cc,
            segs,
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
            self.file_scope.get(),
            effective_env_tier,
            effective_msrv,
            self.file_ctx,
            under_cfg_test,
            self.parent_loader,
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
        let anchor = self.scope_anchor_for(at_node);
        if matches!(
            ident,
            "size_of" | "size_of_val" | "align_of" | "align_of_val" | "drop"
        ) && (is_bound_as_local_value(ident, at_node)
            || (anchor != at_node && is_bound_as_local_value(ident, anchor)))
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
    use crate::syntax_adapter::{RustEdition, parse_source_file};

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
}
