//! Lexical, block, inline-module, and cross-file (`self`/`super`/`crate`/glob/type-alias)
//! path resolution against `ModuleScopeSummary` and `ParentScopeLoader`.

use super::{
    ModuleScopeSummary, ParentScopeLoader, Res, ScopeBinding, build_scope_summary_recursive,
    classify_scope_macro_call, item_defined_name, lookup_prelude_item,
};
use crate::context::{EnvTier, FileContext};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::syntax_adapter::{RustEdition, SyntaxKind, SyntaxNode};
use rustc_hash::FxHashSet;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Stack-borrowed cycle-detection frame (`depth <= 12` => zero heap allocation across all branches).
struct VisitedFrame<'a> {
    scope_key: &'a str,
    segs: &'a [&'a str],
    prev: Option<&'a VisitedFrame<'a>>,
}

#[inline]
fn visited_contains(mut head: Option<&VisitedFrame<'_>>, scope_key: &str, segs: &[&str]) -> bool {
    while let Some(frame) = head {
        if frame.scope_key == scope_key && frame.segs == segs {
            return true;
        }
        head = frame.prev;
    }
    false
}

/// Shared read-only environment threaded through recursive scope resolution.
struct ResolveCtx<'a> {
    file_scope: &'a Arc<ModuleScopeSummary>,
    effective_env_tier: &'a EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &'a FileContext,
    under_cfg_test: bool,
    parent_loader: &'a dyn ParentScopeLoader,
}

/// Resolves a segmented path at `at_main_node` inside the file's syntax tree, using
/// `file_scope` (the file's pre-built `ModuleScopeSummary`), `effective_env_tier`,
/// `effective_msrv`, `file_ctx`, and lazy `parent_loader`.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn resolve_path_at<S: AsRef<str>>(
    leading_coloncolon: bool,
    segs: &[S],
    at_main_node: &SyntaxNode,
    file_scope: &Arc<ModuleScopeSummary>,
    effective_env_tier: &EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &FileContext,
    parent_loader: &dyn ParentScopeLoader,
) -> Res {
    resolve_path_at_in_context(
        leading_coloncolon,
        segs,
        at_main_node,
        file_scope,
        effective_env_tier,
        effective_msrv,
        file_ctx,
        file_ctx.inherited.under_cfg_test,
        parent_loader,
    )
}

/// Resolves a segmented path with explicit `under_cfg_test` so inline `#[cfg(test)]` modules
/// in `lib`/`bin` targets observe `[dev-dependencies]` renames and `known_deps`.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn resolve_path_at_in_context<S: AsRef<str>>(
    leading_coloncolon: bool,
    segs: &[S],
    at_main_node: &SyntaxNode,
    file_scope: &Arc<ModuleScopeSummary>,
    effective_env_tier: &EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &FileContext,
    under_cfg_test: bool,
    parent_loader: &dyn ParentScopeLoader,
) -> Res {
    resolve_path_at_in_context_with_prefix(
        leading_coloncolon,
        segs,
        at_main_node,
        None,
        &[],
        file_scope,
        effective_env_tier,
        effective_msrv,
        file_ctx,
        under_cfg_test,
        parent_loader,
    )
}

/// Resolves a segmented path starting from optional fragment-local syntax trees
/// (`fragment_node`, then innermost-to-outermost `intermediate_hosts`) before climbing
/// `at_main_node` in the host file's AST. Ensures block-local `struct`/`use`/`type`/generics
/// inside macro arguments (e.g. `std::vec![{ struct Duration; Duration::from_secs(60) }]`)
/// shadow outer imports just as in normal code.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_path_at_in_context_with_prefix<S: AsRef<str>>(
    leading_coloncolon: bool,
    segs: &[S],
    at_main_node: &SyntaxNode,
    fragment_node: Option<&SyntaxNode>,
    intermediate_hosts: &[SyntaxNode],
    file_scope: &Arc<ModuleScopeSummary>,
    effective_env_tier: &EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &FileContext,
    under_cfg_test: bool,
    parent_loader: &dyn ParentScopeLoader,
) -> Res {
    let ctx = ResolveCtx {
        file_scope,
        effective_env_tier,
        effective_msrv,
        file_ctx,
        under_cfg_test,
        parent_loader,
    };
    if segs.len() <= 8 {
        let mut buf = [""; 8];
        for (i, s) in segs.iter().enumerate() {
            buf[i] = s.as_ref();
        }
        ctx.resolve_at(
            leading_coloncolon,
            &buf[..segs.len()],
            at_main_node,
            fragment_node,
            intermediate_hosts,
        )
    } else {
        let vec: Vec<&str> = segs.iter().map(AsRef::as_ref).collect();
        ctx.resolve_at(
            leading_coloncolon,
            &vec,
            at_main_node,
            fragment_node,
            intermediate_hosts,
        )
    }
}

impl ResolveCtx<'_> {
    #[inline]
    fn dep_renames(&self) -> &BTreeMap<String, String> {
        self.file_ctx.dep_renames_for_context(self.under_cfg_test)
    }

    #[inline]
    fn is_known_dep_name(&self, name: &str) -> bool {
        self.file_ctx
            .known_deps_for_context(self.under_cfg_test)
            .is_some_and(|deps| {
                if name.contains('-') {
                    deps.contains(&name.replace('-', "_")) || deps.contains(name)
                } else {
                    deps.contains(name)
                }
            })
    }
    fn resolve_at(
        &self,
        leading_coloncolon: bool,
        segs: &[&str],
        at_main_node: &SyntaxNode,
        fragment_node: Option<&SyntaxNode>,
        intermediate_hosts: &[SyntaxNode],
    ) -> Res {
        let Some(&first) = segs.first() else {
            return Res::Local;
        };
        let rest = &segs[1..];

        if first == "Self" {
            return Res::Local;
        }
        // Explicit `::crate_name::...` in Edition 2018+ bypasses local scopes and names an external crate.
        if leading_coloncolon && self.file_ctx.edition >= RustEdition::Edition2018 {
            return Res::Path(apply_dep_rename(first, rest, self.dep_renames()));
        }
        // In Edition 2015, `::path::...` (and non-`self`/`super`/`crate` `use` paths) resolve
        // from the crate root rather than local blocks or the current submodule.
        let is_2015_crate_root_path = self.file_ctx.edition == RustEdition::Edition2015
            && (leading_coloncolon
                || (!matches!(first, "self" | "super" | "crate")
                    && at_main_node
                        .ancestors()
                        .any(|a| a.kind() == SyntaxKind::USE_TREE)));
        if is_2015_crate_root_path {
            let roots = self.resolve_crate_root_scopes(self.file_scope);
            let roots = if roots.is_empty() && self.file_ctx.crate_root_keys.is_empty() {
                // Standalone single-file scan (no workspace discovery): check `file_scope` itself.
                vec![Arc::clone(self.file_scope)]
            } else {
                roots
            };
            if roots.is_empty() {
                return Res::Unknown;
            }
            let mut root_results = Vec::with_capacity(roots.len());
            for root in &roots {
                if let Some(found) = self.lookup_in_module(segs, root, 0, None) {
                    root_results.push(found);
                } else if root.has_opaque_item_macro {
                    root_results.push(Res::Unknown);
                } else if (first == "std" && *self.effective_env_tier == EnvTier::Std)
                    || (first == "core" && matches!(self.effective_env_tier, EnvTier::NoStd { .. }))
                {
                    root_results.push(Res::Path(apply_dep_rename(first, rest, self.dep_renames())));
                } else {
                    root_results.push(Res::Local);
                }
            }
            return merge_branch_resolutions(&root_results);
        }

        let is_anchored_rel = !leading_coloncolon && matches!(first, "crate" | "self" | "super");
        let check_type_param = !is_anchored_rel && segs.len() <= 2;

        // Collect enclosing fragment-local scopes first (innermost fragment -> intermediate hosts),
        // then climb `at_main_node` in the host file's AST.
        let mut enclosing_module_chain: Vec<String> = Vec::new();
        let mut block_scopes: Vec<(SyntaxNode, crate::syntax_adapter::TextRange)> = Vec::new();
        let mut hit_module = false;
        let mut hit_fragment_module = false;
        let mut shadowed_by_type_param = false;

        let prefix_nodes = fragment_node
            .into_iter()
            .chain(intermediate_hosts.iter().rev());
        for frag_start in prefix_nodes {
            if hit_fragment_module {
                break;
            }
            let start_range = frag_start.text_range();
            for anc in frag_start.ancestors() {
                match anc.kind() {
                    SyntaxKind::STMT_LIST if !hit_fragment_module => {
                        if stmt_list_has_scope_items(&anc, start_range) {
                            block_scopes.push((anc, start_range));
                        }
                    }
                    SyntaxKind::MODULE => {
                        // An inline `mod` inside a macro fragment starts a fresh module boundary
                        // not indexed in `file_scope.inline_children`; never leak outer imports.
                        hit_fragment_module = true;
                        if let Some(il) = anc.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                        {
                            block_scopes.push((il, start_range));
                        }
                        break;
                    }
                    SyntaxKind::FN
                    | SyntaxKind::STRUCT
                    | SyntaxKind::ENUM
                    | SyntaxKind::UNION
                    | SyntaxKind::TRAIT
                    | SyntaxKind::TYPE_ALIAS
                    | SyntaxKind::IMPL
                    | SyntaxKind::CONST
                    | SyntaxKind::FOR_BINDER
                        if check_type_param
                            && !shadowed_by_type_param
                            && node_defines_generic_param(&anc, first) =>
                    {
                        shadowed_by_type_param = true;
                    }
                    SyntaxKind::CLOSURE_EXPR | SyntaxKind::FOR_TYPE | SyntaxKind::WHERE_PRED
                        if check_type_param
                            && !shadowed_by_type_param
                            && anc
                                .children()
                                .find(|c| c.kind() == SyntaxKind::FOR_BINDER)
                                .is_some_and(|fb| node_defines_generic_param(&fb, first)) =>
                    {
                        shadowed_by_type_param = true;
                    }
                    _ => {}
                }
            }
        }

        if !hit_fragment_module {
            let main_range = at_main_node.text_range();
            for anc in at_main_node.ancestors() {
                let k = anc.kind();
                match k {
                    SyntaxKind::STMT_LIST if !hit_module => {
                        if stmt_list_has_scope_items(&anc, main_range) {
                            block_scopes.push((anc, main_range));
                        }
                    }
                    SyntaxKind::MODULE => {
                        hit_module = true;
                        if let Some(mod_name) = item_defined_name(&anc) {
                            enclosing_module_chain.push(mod_name);
                        }
                    }
                    SyntaxKind::FN
                    | SyntaxKind::STRUCT
                    | SyntaxKind::ENUM
                    | SyntaxKind::UNION
                    | SyntaxKind::TRAIT
                    | SyntaxKind::TYPE_ALIAS
                    | SyntaxKind::IMPL
                    | SyntaxKind::CONST
                    | SyntaxKind::FOR_BINDER
                        if check_type_param
                            && !shadowed_by_type_param
                            && node_defines_generic_param(&anc, first) =>
                    {
                        shadowed_by_type_param = true;
                    }
                    SyntaxKind::CLOSURE_EXPR | SyntaxKind::FOR_TYPE | SyntaxKind::WHERE_PRED
                        if check_type_param
                            && !shadowed_by_type_param
                            && anc
                                .children()
                                .find(|c| c.kind() == SyntaxKind::FOR_BINDER)
                                .is_some_and(|fb| node_defines_generic_param(&fb, first)) =>
                    {
                        shadowed_by_type_param = true;
                    }
                    _ => {}
                }
            }
        }

        let start_mod: Option<Arc<ModuleScopeSummary>> = if enclosing_module_chain.is_empty() {
            None
        } else {
            let mut cur = Some(Arc::clone(self.file_scope));
            for mod_name in enclosing_module_chain.iter().rev() {
                cur = cur.and_then(|m| m.inline_children.get(mod_name).cloned());
            }
            if cur.is_none() {
                // Inline `mod` declared inside a function/block body is not part of `file_scope.inline_children`;
                // never fall back to `file_scope` (which would leak outer imports and ignore inner shadowing).
                return Res::Unknown;
            }
            cur
        };
        let current_mod = start_mod.as_ref().unwrap_or(self.file_scope);

        if is_anchored_rel {
            if hit_fragment_module {
                return Res::Unknown;
            }
            return self.resolve_anchored_module_path(segs, current_mod, 0, None);
        }

        let mut shadowed_by_block_glob = false;
        for (idx, (block, self_range)) in block_scopes.iter().enumerate() {
            let block_key = format!("{}::__block_{idx}", current_mod.scope_key);
            let block_summary = build_scope_summary_recursive(
                block,
                block_key,
                Some(Arc::clone(current_mod)),
                None,
                false,
            );
            if let Some(binding) = block_summary.bindings.get(first) {
                if shadowed_by_block_glob {
                    return Res::Unknown;
                }
                return self.finish_binding(binding, first, rest, &block_summary, 0, None);
            }
            shadowed_by_block_glob |= block_summary.has_glob_other
                || block_summary.has_glob_super
                || !block_summary.local_globs.is_empty()
                || !block_summary.bare_local_globs.is_empty()
                || stmt_list_has_opaque_sibling_macro(
                    block,
                    *self_range,
                    &block_summary,
                    current_mod,
                );
        }

        // Check if `first` is shadowed by a generic type or const parameter on an enclosing item.
        if shadowed_by_type_param {
            return Res::Local;
        }

        if hit_fragment_module {
            return Res::Unknown;
        }

        if let Some(found) = self.lookup_in_module(segs, current_mod, 0, None) {
            if shadowed_by_block_glob && found != Res::Unknown {
                return Res::Unknown;
            }
            return found;
        }

        if shadowed_by_block_glob || current_mod.has_opaque_item_macro {
            return Res::Unknown;
        }

        self.resolve_prelude_or_external(first, rest, self.has_no_implicit_prelude(current_mod))
    }

    fn has_no_implicit_prelude(&self, mod_scope: &Arc<ModuleScopeSummary>) -> bool {
        if self.file_ctx.inherited.no_implicit_prelude || mod_scope.has_no_implicit_prelude {
            return true;
        }
        if mod_scope.inline_parent.is_none() && mod_scope.external_parent_key.is_none() {
            return false;
        }
        let mut stack = Vec::new();
        if let Some(ref inline_par) = mod_scope.inline_parent {
            stack.push(Arc::clone(inline_par));
        } else if let Some(ref ext_key) = mod_scope.external_parent_key {
            stack.extend(self.parent_loader.load_parent_scopes(ext_key));
        }
        let mut seen: FxHashSet<String> = FxHashSet::default();
        seen.insert(mod_scope.scope_key.clone());
        while let Some(m) = stack.pop() {
            if m.has_no_implicit_prelude {
                return true;
            }
            if !seen.insert(m.scope_key.clone()) {
                continue;
            }
            if let Some(ref inline_par) = m.inline_parent {
                stack.push(Arc::clone(inline_par));
            } else if let Some(ref ext_key) = m.external_parent_key {
                stack.extend(self.parent_loader.load_parent_scopes(ext_key));
            }
        }
        false
    }

    fn resolve_prelude_or_external(
        &self,
        first: &str,
        rest: &[&str],
        no_implicit_prelude: bool,
    ) -> Res {
        if !no_implicit_prelude
            && let Some(prelude_path) = lookup_prelude_item(
                first,
                self.file_ctx.edition,
                self.effective_env_tier,
                self.effective_msrv,
            )
        {
            let tail_len: usize = rest.iter().map(|s| 2 + s.len()).sum();
            let mut full = String::with_capacity(prelude_path.len() + tail_len);
            full.push_str(prelude_path);
            for seg in rest {
                full.push_str("::");
                full.push_str(seg);
            }
            return Res::Path(full);
        }

        if matches!(
            first,
            "std"
                | "core"
                | "alloc"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "f32"
                | "f64"
                | "bool"
                | "char"
                | "str"
        ) && !rest.is_empty()
        {
            let tail_len: usize = rest.iter().map(|s| 2 + s.len()).sum();
            let mut full = String::with_capacity(first.len() + tail_len);
            full.push_str(first);
            for seg in rest {
                full.push_str("::");
                full.push_str(seg);
            }
            return Res::Path(full);
        }

        if self.file_ctx.edition >= RustEdition::Edition2018 && !rest.is_empty() {
            return Res::Path(apply_dep_rename(first, rest, self.dep_renames()));
        }

        Res::Local
    }

    fn resolve_anchored_module_path(
        &self,
        segs: &[&str],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Res {
        if depth > 12 {
            return Res::Unknown;
        }
        let Some(&head) = segs.first() else {
            return Res::Local;
        };
        match head {
            "self" => {
                let rem = &segs[1..];
                if rem.is_empty() {
                    return Res::Local;
                }
                self.lookup_in_module(rem, current_mod, depth + 1, visited)
                    .unwrap_or(Res::Local)
            }
            "super" => {
                let super_count = segs.iter().take_while(|&&s| s == "super").count();
                let rem = &segs[super_count..];
                if rem.is_empty() {
                    return Res::Local;
                }
                let Some(frontier) = self.step_super_scopes(current_mod, super_count) else {
                    return Res::Unknown;
                };
                self.lookup_across_frontier(rem, &frontier, depth + 1, visited)
            }
            "crate" => {
                let rem = &segs[1..];
                if rem.is_empty() {
                    return Res::Local;
                }
                let roots = self.resolve_crate_root_scopes(current_mod);
                if roots.is_empty() {
                    return Res::Unknown;
                }
                self.lookup_across_frontier(rem, &roots, depth + 1, visited)
            }
            _ => Res::Local,
        }
    }

    fn step_super_scopes(
        &self,
        start: &Arc<ModuleScopeSummary>,
        super_count: usize,
    ) -> Option<Vec<Arc<ModuleScopeSummary>>> {
        let mut frontier = vec![Arc::clone(start)];
        for _ in 0..super_count {
            let mut next = Vec::new();
            for m in &frontier {
                if let Some(ref inline_par) = m.inline_parent {
                    next.push(Arc::clone(inline_par));
                } else {
                    let lookup_key = m.external_parent_key.as_deref().unwrap_or(&m.scope_key);
                    let parents = self.parent_loader.load_parent_scopes(lookup_key);
                    if parents.is_empty() {
                        return None;
                    }
                    next.extend(parents);
                }
            }
            frontier = next;
        }
        Some(frontier)
    }

    fn lookup_across_frontier(
        &self,
        segs: &[&str],
        frontier: &[Arc<ModuleScopeSummary>],
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Res {
        if frontier.len() == 1 {
            return self
                .lookup_in_module(segs, &frontier[0], depth, visited)
                .unwrap_or(Res::Local);
        }
        let mut results = Vec::with_capacity(frontier.len());
        for m in frontier {
            results.push(
                self.lookup_in_module(segs, m, depth, visited)
                    .unwrap_or(Res::Local),
            );
        }
        merge_branch_resolutions(&results)
    }

    fn resolve_crate_root_scopes(
        &self,
        current_mod: &Arc<ModuleScopeSummary>,
    ) -> Vec<Arc<ModuleScopeSummary>> {
        if !self.file_ctx.crate_root_keys.is_empty() {
            let mut out = Vec::with_capacity(self.file_ctx.crate_root_keys.len());
            for key in self.file_ctx.crate_root_keys.iter() {
                if key == &self.file_scope.scope_key {
                    out.push(Arc::clone(self.file_scope));
                } else if let Some(loaded) = self.parent_loader.load_crate_root_scope(key) {
                    out.push(loaded);
                }
            }
            return out;
        }
        if self.file_scope.external_parent_key.is_none() {
            return vec![Arc::clone(self.file_scope)];
        }
        // Fallback: climb parent scopes up to any root (`inline_parent.is_none() && external_parent_key.is_none()`).
        let mut roots = Vec::new();
        let mut stack = vec![Arc::clone(current_mod)];
        let mut seen: FxHashSet<String> = FxHashSet::default();
        while let Some(m) = stack.pop() {
            if !seen.insert(m.scope_key.clone()) {
                continue;
            }
            if let Some(ref inline_par) = m.inline_parent {
                stack.push(Arc::clone(inline_par));
            } else if let Some(ref ext_key) = m.external_parent_key {
                let parents = self.parent_loader.load_parent_scopes(ext_key);
                if parents.is_empty() {
                    return Vec::new();
                }
                stack.extend(parents);
            } else {
                roots.push(m);
            }
        }
        roots
    }

    /// Looks up `segs = [head, tail...]` inside `mod_scope`, returning `Some(Res)` when `head`
    /// is bound directly or via globs (or hits an unresolved glob/cycle), or `None` if absent.
    fn lookup_in_module(
        &self,
        segs: &[&str],
        mod_scope: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Option<Res> {
        if depth > 12 {
            return Some(Res::Unknown);
        }
        let &head = segs.first()?;
        let tail = &segs[1..];

        if visited_contains(visited, &mod_scope.scope_key, segs) {
            return Some(Res::Unknown);
        }

        let frame = VisitedFrame {
            scope_key: &mod_scope.scope_key,
            segs,
            prev: visited,
        };
        let next_visited = Some(&frame);

        // 1. Direct binding in `mod_scope` takes precedence over glob imports.
        if let Some(binding) = mod_scope.bindings.get(head) {
            return Some(self.finish_binding(binding, head, tail, mod_scope, depth, next_visited));
        }

        // Check macro-declared out-of-line `mod child;` (e.g. inside `cfg_if!`) when stepping into `child::...`.
        if !tail.is_empty() && mod_scope.out_of_line_mods.contains(head) {
            let children = self
                .parent_loader
                .load_child_scopes(&mod_scope.scope_key, head);
            if children.is_empty() {
                return Some(Res::Unknown);
            }
            return Some(self.lookup_across_frontier(tail, &children, depth + 1, next_visited));
        }

        // Fast-exit when no glob imports exist in `mod_scope`.
        if !mod_scope.has_glob_super
            && mod_scope.local_globs.is_empty()
            && mod_scope.bare_local_globs.is_empty()
        {
            return mod_scope.has_glob_other.then_some(Res::Unknown);
        }

        // 2. Glob imports: `local_globs` (`use super::super::*;`, `use crate::prelude::*;`),
        // `bare_local_globs` (`use unit::*;`), and `use super::*;`.
        let mut glob_hits: Vec<Res> = Vec::new();
        let mut unknown_glob = mod_scope.has_glob_other;
        let mut unconditional_super_hit: Option<Res> = None;

        for glob_prefix in &mod_scope.local_globs {
            match self.lookup_via_glob_prefix(glob_prefix, segs, mod_scope, depth + 1, next_visited)
            {
                Some(Res::Unknown) => unknown_glob = true,
                Some(hit) => glob_hits.push(hit),
                None => {}
            }
        }

        for bare_prefix in &mod_scope.bare_local_globs {
            let Some(head_mod) = bare_prefix.first() else {
                continue;
            };
            if self.is_known_dep_name(head_mod) {
                unknown_glob = true;
                continue;
            }
            let mut anchored = Vec::with_capacity(bare_prefix.len() + 1);
            anchored.push("self".to_string());
            anchored.extend(bare_prefix.iter().cloned());
            match self.lookup_via_glob_prefix(&anchored, segs, mod_scope, depth + 1, next_visited) {
                Some(Res::Unknown) => unknown_glob = true,
                Some(hit) => glob_hits.push(hit),
                None => {}
            }
        }

        if mod_scope.has_glob_super {
            if let Some(ref inline_par) = mod_scope.inline_parent {
                match self.lookup_in_module(segs, inline_par, depth + 1, next_visited) {
                    Some(Res::Unknown) => unknown_glob = true,
                    Some(hit) => {
                        if mod_scope.has_unconditional_glob_super
                            && inline_par.bindings.contains_key(head)
                            && !inline_par.cfg_guarded_bindings.contains(head)
                        {
                            unconditional_super_hit = Some(hit.clone());
                        }
                        glob_hits.push(hit);
                    }
                    None => {}
                }
            } else {
                let lookup_key = mod_scope
                    .external_parent_key
                    .as_deref()
                    .unwrap_or(&mod_scope.scope_key);
                let parents = self.parent_loader.load_parent_scopes(lookup_key);
                if parents.is_empty() {
                    unknown_glob = true;
                } else {
                    match self.lookup_via_scopes(segs, &parents, depth + 1, next_visited) {
                        Some(Res::Unknown) => unknown_glob = true,
                        Some(hit) => {
                            let all_parents_uncond = mod_scope.has_unconditional_glob_super
                                && parents.iter().all(|p| {
                                    p.bindings.contains_key(head)
                                        && !p.cfg_guarded_bindings.contains(head)
                                });
                            if all_parents_uncond {
                                unconditional_super_hit = Some(hit.clone());
                            }
                            glob_hits.push(hit);
                        }
                        None => {}
                    }
                }
            }
        }

        if !glob_hits.is_empty() {
            let merged = merge_branch_resolutions(&glob_hits);
            if unknown_glob {
                // In compiling Rust code, an unconditional `use super::*;` that brings in an
                // unconditional parent binding cannot be shadowed by an external glob (`use ext::*;`)
                // without triggering `E0659` ambiguity, so the binding's target is definitive.
                if let Some(definitive) = unconditional_super_hit
                    && merged == definitive
                {
                    return Some(definitive);
                }
                return Some(Res::Unknown);
            }
            return Some(merged);
        }

        unknown_glob.then_some(Res::Unknown)
    }

    fn lookup_via_scopes(
        &self,
        segs: &[&str],
        scopes: &[Arc<ModuleScopeSummary>],
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Option<Res> {
        if scopes.len() == 1 {
            return self.lookup_in_module(segs, &scopes[0], depth, visited);
        }
        let mut hits = Vec::with_capacity(scopes.len());
        let mut any_found = false;
        for scope in scopes {
            if let Some(r) = self.lookup_in_module(segs, scope, depth, visited) {
                any_found = true;
                hits.push(r);
            } else {
                hits.push(Res::Unknown);
            }
        }
        any_found.then(|| merge_branch_resolutions(&hits))
    }

    fn lookup_via_glob_prefix(
        &self,
        glob_prefix: &[String],
        item_segs: &[&str],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Option<Res> {
        if depth > 12 || glob_prefix.is_empty() {
            return Some(Res::Unknown);
        }
        let target_mods = if glob_prefix.len() <= 8 {
            let mut buf = [""; 8];
            for (i, s) in glob_prefix.iter().enumerate() {
                buf[i] = s.as_str();
            }
            self.resolve_module_targets(&buf[..glob_prefix.len()], current_mod, depth)?
        } else {
            let v: Vec<&str> = glob_prefix.iter().map(String::as_str).collect();
            self.resolve_module_targets(&v, current_mod, depth)?
        };
        if target_mods.is_empty() {
            return Some(Res::Unknown);
        }
        self.lookup_via_scopes(item_segs, &target_mods, depth + 1, visited)
    }

    /// Resolves a module path (`["super", "super"]`, `["crate", "prelude"]`, `["self", "sub"]`)
    /// to target `ModuleScopeSummary` instances. Returns `None` if a segment hits a non-module item
    /// (e.g. `Enum::*`), or `Some(vec![])` if an external parent/child scope could not be loaded.
    fn resolve_module_targets(
        &self,
        mod_path: &[&str],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
    ) -> Option<Vec<Arc<ModuleScopeSummary>>> {
        if depth > 12 || mod_path.is_empty() {
            return Some(Vec::new());
        }
        let (mut frontier, rem) = match mod_path[0] {
            "self" => (vec![Arc::clone(current_mod)], &mod_path[1..]),
            "super" => {
                let k = mod_path.iter().take_while(|&&s| s == "super").count();
                let Some(cur) = self.step_super_scopes(current_mod, k) else {
                    return Some(Vec::new());
                };
                (cur, &mod_path[k..])
            }
            "crate" => {
                let roots = self.resolve_crate_root_scopes(current_mod);
                if roots.is_empty() {
                    return Some(Vec::new());
                }
                (roots, &mod_path[1..])
            }
            _ => return Some(Vec::new()),
        };

        for &seg in rem {
            let mut next = Vec::new();
            for m in &frontier {
                match m.bindings.get(seg) {
                    Some(ScopeBinding::Module) => {
                        if let Some(ic) = m.inline_children.get(seg) {
                            next.push(Arc::clone(ic));
                        } else {
                            let cs = self.parent_loader.load_child_scopes(&m.scope_key, seg);
                            if cs.is_empty() {
                                return Some(Vec::new());
                            }
                            next.extend(cs);
                        }
                    }
                    Some(ScopeBinding::Use(reexported)) => {
                        let mut stack_buf = [""; 8];
                        let mut spill: Vec<&str> = Vec::new();
                        let mut len = 0usize;
                        for part in reexported.split("::") {
                            if spill.is_empty() && len < stack_buf.len() {
                                stack_buf[len] = part;
                                len += 1;
                            } else {
                                if spill.is_empty() {
                                    spill.extend_from_slice(&stack_buf[..len]);
                                }
                                spill.push(part);
                            }
                        }
                        let re_segs: &[&str] = if spill.is_empty() {
                            &stack_buf[..len]
                        } else {
                            &spill
                        };
                        if matches!(re_segs.first().copied(), Some("crate" | "self" | "super")) {
                            let sub = self.resolve_module_targets(re_segs, m, depth + 1)?;
                            if sub.is_empty() {
                                return Some(Vec::new());
                            }
                            next.extend(sub);
                        } else if let Some(&re_head) = re_segs.first()
                            && !matches!(re_head, "std" | "core" | "alloc")
                            && (m.bindings.get(re_head) == Some(&ScopeBinding::Module)
                                || m.out_of_line_mods.contains(re_head))
                            && !self.is_known_dep_name(re_head)
                        {
                            let mut anchored = Vec::with_capacity(re_segs.len() + 1);
                            anchored.push("self");
                            anchored.extend_from_slice(re_segs);
                            let sub = self.resolve_module_targets(&anchored, m, depth + 1)?;
                            if sub.is_empty() {
                                return Some(Vec::new());
                            }
                            next.extend(sub);
                        } else {
                            return Some(Vec::new());
                        }
                    }
                    Some(ScopeBinding::LocalDef) => {
                        // E.g. `use crate::MyEnum::*;` — variants are local definitions.
                        return None;
                    }
                    _ => {
                        if m.out_of_line_mods.contains(seg) {
                            let cs = self.parent_loader.load_child_scopes(&m.scope_key, seg);
                            if cs.is_empty() {
                                return Some(Vec::new());
                            }
                            next.extend(cs);
                        } else if m.has_glob_other
                            || m.has_glob_super
                            || !m.local_globs.is_empty()
                            || !m.bare_local_globs.is_empty()
                        {
                            return Some(Vec::new());
                        } else {
                            return None;
                        }
                    }
                }
            }
            frontier = next;
        }
        Some(frontier)
    }

    fn finish_binding(
        &self,
        binding: &ScopeBinding,
        bound_ident: &str,
        rest: &[&str],
        defining_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Res {
        match binding {
            ScopeBinding::LocalDef => Res::Local,
            ScopeBinding::AmbiguousCfg => Res::Unknown,
            ScopeBinding::Module => {
                if rest.is_empty() {
                    return Res::Local;
                }
                if let Some(inline_child) = defining_mod.inline_children.get(bound_ident) {
                    return self
                        .lookup_in_module(rest, inline_child, depth + 1, visited)
                        .unwrap_or(Res::Local);
                }
                let children = self
                    .parent_loader
                    .load_child_scopes(&defining_mod.scope_key, bound_ident);
                if children.is_empty() {
                    return Res::Unknown;
                }
                self.lookup_across_frontier(rest, &children, depth + 1, visited)
            }
            ScopeBinding::Use(base) => {
                let mut base_segs = base.split("::");
                let Some(head) = base_segs.next() else {
                    return Res::Local;
                };
                if head == "Self" {
                    return Res::Local;
                }
                // Stack-collect `[head, base_segs..., rest...]` without String allocations.
                let mut stack_buf = [""; 12];
                let mut spill: Vec<&str> = Vec::new();
                let mut len = 0usize;
                for s in std::iter::once(head)
                    .chain(base_segs)
                    .chain(rest.iter().copied())
                {
                    if spill.is_empty() && len < stack_buf.len() {
                        stack_buf[len] = s;
                        len += 1;
                    } else {
                        if spill.is_empty() {
                            spill.extend_from_slice(&stack_buf[..len]);
                        }
                        spill.push(s);
                    }
                }
                let combined: &[&str] = if spill.is_empty() {
                    &stack_buf[..len]
                } else {
                    &spill
                };
                let tail = &combined[1..];

                if matches!(head, "crate" | "self" | "super") {
                    return self.resolve_anchored_module_path(
                        combined,
                        defining_mod,
                        depth + 1,
                        visited,
                    );
                }
                // Local submodule re-export (`mod sub { ... } use sub::Item;`).
                if !matches!(head, "std" | "core" | "alloc")
                    && defining_mod.bindings.get(head) == Some(&ScopeBinding::Module)
                {
                    if self.is_known_dep_name(head) {
                        return Res::Unknown;
                    }
                    return self.finish_binding(
                        &ScopeBinding::Module,
                        head,
                        tail,
                        defining_mod,
                        depth + 1,
                        visited,
                    );
                }
                // `extern crate orig as alias; use alias::Item;`
                if head != bound_ident
                    && !matches!(head, "std" | "core" | "alloc")
                    && let Some(ScopeBinding::Use(alias_target)) = defining_mod.bindings.get(head)
                    && !alias_target.contains("::")
                {
                    return Res::Path(apply_dep_rename(alias_target, tail, self.dep_renames()));
                }
                Res::Path(apply_dep_rename(head, tail, self.dep_renames()))
            }
            ScopeBinding::TypeAlias(alias_segs) => {
                if alias_segs.is_empty() {
                    return Res::Local;
                }
                let total = alias_segs.len() + rest.len();
                if total <= 12 {
                    let mut buf = [""; 12];
                    for (i, s) in alias_segs.iter().enumerate() {
                        buf[i] = s.as_str();
                    }
                    for (j, &s) in rest.iter().enumerate() {
                        buf[alias_segs.len() + j] = s;
                    }
                    self.resolve_type_alias(&buf[..total], defining_mod, depth + 1, visited)
                } else {
                    let mut combined = Vec::with_capacity(total);
                    combined.extend(alias_segs.iter().map(String::as_str));
                    combined.extend(rest.iter().copied());
                    self.resolve_type_alias(&combined, defining_mod, depth + 1, visited)
                }
            }
        }
    }

    fn resolve_type_alias(
        &self,
        segs: &[&str],
        defining_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Res {
        if depth > 12 {
            return Res::Unknown;
        }
        let Some(&first) = segs.first() else {
            return Res::Local;
        };
        let rest = &segs[1..];
        if first == "Self" {
            return Res::Local;
        }
        if matches!(first, "crate" | "self" | "super") {
            return self.resolve_anchored_module_path(segs, defining_mod, depth, visited);
        }
        if let Some(found) = self.lookup_in_module(segs, defining_mod, depth, visited) {
            return found;
        }
        self.resolve_prelude_or_external(first, rest, self.has_no_implicit_prelude(defining_mod))
    }
}

pub(crate) fn stmt_list_has_scope_items(
    block: &SyntaxNode,
    self_range: crate::syntax_adapter::TextRange,
) -> bool {
    block.children().any(|c| match c.kind() {
        SyntaxKind::USE
        | SyntaxKind::EXTERN_CRATE
        | SyntaxKind::MODULE
        | SyntaxKind::TYPE_ALIAS
        | SyntaxKind::STRUCT
        | SyntaxKind::ENUM
        | SyntaxKind::UNION
        | SyntaxKind::TRAIT
        | SyntaxKind::CONST
        | SyntaxKind::STATIC
        | SyntaxKind::FN
        | SyntaxKind::MACRO_RULES
        | SyntaxKind::MACRO_DEF => true,
        SyntaxKind::MACRO_CALL => {
            !c.text_range().contains_range(self_range) && classify_scope_macro_call(&c).is_some()
        }
        SyntaxKind::EXPR_STMT => {
            !c.text_range().contains_range(self_range)
                && c.children()
                    .find(|e| e.kind() == SyntaxKind::MACRO_EXPR)
                    .and_then(|me| me.children().find(|mc| mc.kind() == SyntaxKind::MACRO_CALL))
                    .is_some_and(|mc| classify_scope_macro_call(&mc).is_some())
        }
        _ => false,
    })
}

pub(crate) fn stmt_list_has_opaque_sibling_macro(
    block: &SyntaxNode,
    self_range: crate::syntax_adapter::TextRange,
    block_summary: &ModuleScopeSummary,
    current_mod: &ModuleScopeSummary,
) -> bool {
    block.children().any(|c| {
        if c.text_range().contains_range(self_range) {
            return false;
        }
        let mc = match c.kind() {
            SyntaxKind::MACRO_CALL => Some(c),
            SyntaxKind::EXPR_STMT => c
                .children()
                .find(|e| e.kind() == SyntaxKind::MACRO_EXPR)
                .and_then(|me| me.children().find(|m| m.kind() == SyntaxKind::MACRO_CALL)),
            _ => None,
        };
        let Some(mc) = mc else {
            return false;
        };
        match classify_scope_macro_call(&mc) {
            None => false,
            Some(None) => true,
            Some(Some(ref bare)) => {
                block_summary.bindings.contains_key(bare) || current_mod.bindings.contains_key(bare)
            }
        }
    })
}

fn merge_branch_resolutions(results: &[Res]) -> Res {
    let Some(first) = results.first() else {
        return Res::Unknown;
    };
    if results.len() == 1 {
        return first.clone();
    }
    let reexports = ReexportsTable::builtin();
    match first {
        Res::Unknown => Res::Unknown,
        Res::Local => {
            if results.iter().all(|r| *r == Res::Local) {
                Res::Local
            } else {
                Res::Unknown
            }
        }
        Res::Path(p0) => {
            let c0 = reexports.canonicalize_path_cow(p0);
            let all_match = results.iter().all(|r| {
                matches!(
                    r,
                    Res::Path(pi) if reexports.canonicalize_path_cow(pi).as_ref() == c0.as_ref()
                )
            });
            if all_match {
                Res::Path(p0.clone())
            } else {
                Res::Unknown
            }
        }
    }
}

pub(crate) fn apply_dep_rename(
    first: &str,
    rest: &[&str],
    dep_renames: &BTreeMap<String, String>,
) -> String {
    let tail_len: usize = rest.iter().map(|s| 2 + s.len()).sum();
    let mapped_head: Cow<'_, str> = if dep_renames.is_empty() && !first.contains('-') {
        Cow::Borrowed(first)
    } else {
        let norm_first = first.replace('-', "_");
        match dep_renames
            .get(&norm_first)
            .or_else(|| dep_renames.get(first))
        {
            Some(s) => Cow::Owned(s.replace('-', "_")),
            None => Cow::Owned(norm_first),
        }
    };
    let mut out = String::with_capacity(mapped_head.len() + tail_len);
    out.push_str(&mapped_head);
    for seg in rest {
        out.push_str("::");
        out.push_str(seg);
    }
    out
}

fn node_defines_generic_param(anc: &SyntaxNode, ident: &str) -> bool {
    if let Some(gpl) = anc
        .children()
        .find(|c| c.kind() == SyntaxKind::GENERIC_PARAM_LIST)
    {
        for param in gpl.children() {
            if matches!(
                param.kind(),
                SyntaxKind::TYPE_PARAM | SyntaxKind::CONST_PARAM
            ) && item_defined_name(&param).as_deref() == Some(ident)
            {
                return true;
            }
        }
    }
    false
}
