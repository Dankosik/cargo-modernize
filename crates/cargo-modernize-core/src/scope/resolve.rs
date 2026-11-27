//! Lexical, block, inline-module, and cross-file (`self`/`super`/`crate`/glob/type-alias)
//! path resolution against `ModuleScopeSummary` and `ParentScopeLoader`.

use super::{
    ModuleScopeSummary, ParentScopeLoader, Res, ScopeBinding, build_scope_summary_recursive,
    item_defined_name, lookup_prelude_item,
};
use crate::context::{EnvTier, FileContext};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::syntax_adapter::{RustEdition, SyntaxKind, SyntaxNode};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Shared read-only environment threaded through recursive scope resolution.
struct ResolveCtx<'a> {
    file_scope: &'a Arc<ModuleScopeSummary>,
    effective_env_tier: &'a EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &'a FileContext,
    parent_loader: &'a dyn ParentScopeLoader,
}

/// Resolves a segmented path at `at_main_node` inside the file's syntax tree, using
/// `file_scope` (the file's pre-built `ModuleScopeSummary`), `effective_env_tier`,
/// `effective_msrv`, `file_ctx`, and lazy `parent_loader`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_path_at(
    leading_coloncolon: bool,
    segs: &[String],
    at_main_node: &SyntaxNode,
    file_scope: &Arc<ModuleScopeSummary>,
    effective_env_tier: &EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &FileContext,
    parent_loader: &dyn ParentScopeLoader,
) -> Res {
    let ctx = ResolveCtx {
        file_scope,
        effective_env_tier,
        effective_msrv,
        file_ctx,
        parent_loader,
    };
    let mut visited = BTreeSet::new();
    ctx.resolve_at(leading_coloncolon, segs, at_main_node, &mut visited)
}

impl ResolveCtx<'_> {
    fn resolve_at(
        &self,
        leading_coloncolon: bool,
        segs: &[String],
        at_main_node: &SyntaxNode,
        visited: &mut BTreeSet<(String, Vec<String>)>,
    ) -> Res {
        let Some(first) = segs.first() else {
            return Res::Local;
        };
        let rest = &segs[1..];

        if first == "Self" {
            return Res::Local;
        }
        // Explicit `::crate_name::...` in Edition 2018+ bypasses local scopes and names an external crate.
        if leading_coloncolon && self.file_ctx.edition >= RustEdition::Edition2018 {
            return Res::Path(apply_dep_rename(first, rest, &self.file_ctx.dep_renames));
        }
        if matches!(first.as_str(), "std" | "core" | "alloc") && segs.len() >= 2 {
            return Res::Path(segs.join("::"));
        }

        // Walk enclosing `STMT_LIST` blocks and locate the innermost inline module.
        let mut enclosing_module_chain: Vec<String> = Vec::new();
        let mut block_scopes: Vec<SyntaxNode> = Vec::new();
        let mut hit_module = false;

        for anc in at_main_node.ancestors() {
            match anc.kind() {
                SyntaxKind::STMT_LIST if !hit_module => block_scopes.push(anc),
                SyntaxKind::MODULE => {
                    hit_module = true;
                    if let Some(mod_name) = item_defined_name(&anc) {
                        enclosing_module_chain.push(mod_name);
                    }
                }
                _ => {}
            }
        }
        enclosing_module_chain.reverse();

        let mut start_mod: Option<Arc<ModuleScopeSummary>> = Some(Arc::clone(self.file_scope));
        for mod_name in &enclosing_module_chain {
            start_mod = start_mod.and_then(|m| m.inline_children.get(mod_name).cloned());
        }
        let current_mod = start_mod.as_ref().unwrap_or(self.file_scope);

        if !leading_coloncolon && matches!(first.as_str(), "crate" | "self" | "super") {
            return self.resolve_anchored_module_path(segs, current_mod, 0, visited);
        }

        let mut shadowed_by_block_glob = false;
        for (idx, block) in block_scopes.iter().enumerate() {
            if !stmt_list_has_scope_items(block) {
                continue;
            }
            let block_key = format!("{}::__block_{idx}", current_mod.scope_key);
            let block_summary = build_scope_summary_recursive(
                block,
                block_key,
                Some(Arc::clone(current_mod)),
                None,
            );
            if let Some(binding) = block_summary.bindings.get(first) {
                if shadowed_by_block_glob {
                    return Res::Unknown;
                }
                return self.finish_binding(binding, first, rest, &block_summary, 0, visited);
            }
            shadowed_by_block_glob |= block_summary.has_glob_other
                || block_summary.has_glob_super
                || !block_summary.local_globs.is_empty();
        }

        // Check if `first` is shadowed by a generic type or const parameter on an enclosing item.
        if (rest.is_empty() || segs.len() <= 2) && is_shadowed_by_type_param(at_main_node, first) {
            return Res::Local;
        }

        if let Some(found) = self.lookup_in_module(segs, current_mod, 0, visited) {
            if shadowed_by_block_glob && found != Res::Unknown {
                return Res::Unknown;
            }
            return found;
        }

        if shadowed_by_block_glob {
            return Res::Unknown;
        }

        self.resolve_prelude_or_external(first, rest)
    }

    fn resolve_prelude_or_external(&self, first: &str, rest: &[String]) -> Res {
        if let Some(prelude_path) = lookup_prelude_item(
            first,
            self.file_ctx.edition,
            self.effective_env_tier,
            self.effective_msrv,
        ) {
            let mut full = prelude_path.to_string();
            for seg in rest {
                full.push_str("::");
                full.push_str(seg);
            }
            return Res::Path(full);
        }

        if self.file_ctx.edition >= RustEdition::Edition2018 && !rest.is_empty() {
            return Res::Path(apply_dep_rename(first, rest, &self.file_ctx.dep_renames));
        }

        Res::Local
    }

    fn resolve_anchored_module_path(
        &self,
        segs: &[String],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: &mut BTreeSet<(String, Vec<String>)>,
    ) -> Res {
        if depth > 12 {
            return Res::Unknown;
        }
        let Some(head) = segs.first() else {
            return Res::Local;
        };
        match head.as_str() {
            "self" => {
                let rem = &segs[1..];
                if rem.is_empty() {
                    return Res::Local;
                }
                self.lookup_in_module(rem, current_mod, depth + 1, visited)
                    .unwrap_or(Res::Local)
            }
            "super" => {
                let super_count = segs.iter().take_while(|s| s.as_str() == "super").count();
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
        segs: &[String],
        frontier: &[Arc<ModuleScopeSummary>],
        depth: usize,
        visited: &BTreeSet<(String, Vec<String>)>,
    ) -> Res {
        let results: Vec<Res> = frontier
            .iter()
            .map(|m| {
                let mut branch_vis = visited.clone();
                self.lookup_in_module(segs, m, depth, &mut branch_vis)
                    .unwrap_or(Res::Local)
            })
            .collect();
        merge_branch_resolutions(&results)
    }

    fn resolve_crate_root_scopes(
        &self,
        current_mod: &Arc<ModuleScopeSummary>,
    ) -> Vec<Arc<ModuleScopeSummary>> {
        if !self.file_ctx.crate_root_keys.is_empty() {
            let mut out = Vec::with_capacity(self.file_ctx.crate_root_keys.len());
            for key in &self.file_ctx.crate_root_keys {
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
        let mut seen = BTreeSet::new();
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
        segs: &[String],
        mod_scope: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: &mut BTreeSet<(String, Vec<String>)>,
    ) -> Option<Res> {
        if depth > 12 {
            return Some(Res::Unknown);
        }
        let head = segs.first()?;
        let tail = &segs[1..];

        if !visited.insert((mod_scope.scope_key.clone(), segs.to_vec())) {
            return Some(Res::Unknown);
        }

        // 1. Direct binding in `mod_scope` takes precedence over glob imports.
        if let Some(binding) = mod_scope.bindings.get(head) {
            return Some(self.finish_binding(binding, head, tail, mod_scope, depth, visited));
        }

        // Check macro-declared out-of-line `mod child;` (e.g. inside `cfg_if!`) when stepping into `child::...`.
        if !tail.is_empty() && mod_scope.out_of_line_mods.contains(head) {
            let children = self
                .parent_loader
                .load_child_scopes(&mod_scope.scope_key, head);
            if children.is_empty() {
                return Some(Res::Unknown);
            }
            return Some(self.lookup_across_frontier(tail, &children, depth + 1, visited));
        }

        // 2. Glob imports: `local_globs` (`use super::super::*;`, `use crate::prelude::*;`) and `use super::*;`.
        let mut glob_hits: Vec<Res> = Vec::new();
        let mut unknown_glob = mod_scope.has_glob_other;
        let mut unconditional_super_hit: Option<Res> = None;

        for glob_prefix in &mod_scope.local_globs {
            match self.lookup_via_glob_prefix(glob_prefix, segs, mod_scope, depth + 1, visited) {
                Some(Res::Unknown) => unknown_glob = true,
                Some(hit) => glob_hits.push(hit),
                None => {}
            }
        }

        if mod_scope.has_glob_super {
            if let Some(ref inline_par) = mod_scope.inline_parent {
                let mut branch_vis = visited.clone();
                match self.lookup_in_module(segs, inline_par, depth + 1, &mut branch_vis) {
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
                    match self.lookup_via_scopes(segs, &parents, depth + 1, visited) {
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
        segs: &[String],
        scopes: &[Arc<ModuleScopeSummary>],
        depth: usize,
        visited: &BTreeSet<(String, Vec<String>)>,
    ) -> Option<Res> {
        let mut hits = Vec::new();
        let mut any_found = false;
        for scope in scopes {
            let mut branch_vis = visited.clone();
            if let Some(r) = self.lookup_in_module(segs, scope, depth, &mut branch_vis) {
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
        item_segs: &[String],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: &BTreeSet<(String, Vec<String>)>,
    ) -> Option<Res> {
        if depth > 12 || glob_prefix.is_empty() {
            return Some(Res::Unknown);
        }
        let target_mods = self.resolve_module_targets(glob_prefix, current_mod, depth)?;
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
        mod_path: &[String],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
    ) -> Option<Vec<Arc<ModuleScopeSummary>>> {
        if depth > 12 || mod_path.is_empty() {
            return Some(Vec::new());
        }
        let (mut frontier, rem) = match mod_path[0].as_str() {
            "self" => (vec![Arc::clone(current_mod)], &mod_path[1..]),
            "super" => {
                let k = mod_path
                    .iter()
                    .take_while(|s| s.as_str() == "super")
                    .count();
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

        for seg in rem {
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
                        let re_segs: Vec<String> =
                            reexported.split("::").map(str::to_string).collect();
                        if matches!(
                            re_segs.first().map(String::as_str),
                            Some("crate" | "self" | "super")
                        ) {
                            let sub = self.resolve_module_targets(&re_segs, m, depth + 1)?;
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
                        } else if m.has_glob_other || m.has_glob_super || !m.local_globs.is_empty()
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
        rest: &[String],
        defining_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: &mut BTreeSet<(String, Vec<String>)>,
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
                let tail: Vec<String> = base_segs
                    .map(str::to_string)
                    .chain(rest.iter().cloned())
                    .collect();
                if matches!(head, "crate" | "self" | "super") {
                    let mut combined = Vec::with_capacity(1 + tail.len());
                    combined.push(head.to_string());
                    combined.extend(tail);
                    return self.resolve_anchored_module_path(
                        &combined,
                        defining_mod,
                        depth + 1,
                        visited,
                    );
                }
                // Local submodule re-export (`mod sub { ... } use sub::Item;`).
                if !matches!(head, "std" | "core" | "alloc")
                    && defining_mod.bindings.get(head) == Some(&ScopeBinding::Module)
                {
                    if self
                        .file_ctx
                        .known_deps
                        .as_ref()
                        .is_some_and(|deps| deps.contains(&head.replace('-', "_")))
                    {
                        return Res::Unknown;
                    }
                    return self.finish_binding(
                        &ScopeBinding::Module,
                        head,
                        &tail,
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
                    return Res::Path(apply_dep_rename(
                        alias_target,
                        &tail,
                        &self.file_ctx.dep_renames,
                    ));
                }
                Res::Path(apply_dep_rename(head, &tail, &self.file_ctx.dep_renames))
            }
            ScopeBinding::TypeAlias(alias_segs) => {
                if alias_segs.is_empty() {
                    return Res::Local;
                }
                let mut combined = alias_segs.clone();
                combined.extend(rest.iter().cloned());
                self.resolve_type_alias(&combined, defining_mod, depth + 1, visited)
            }
        }
    }

    fn resolve_type_alias(
        &self,
        segs: &[String],
        defining_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: &mut BTreeSet<(String, Vec<String>)>,
    ) -> Res {
        if depth > 12 {
            return Res::Unknown;
        }
        let Some(first) = segs.first() else {
            return Res::Local;
        };
        let rest = &segs[1..];
        if first == "Self" {
            return Res::Local;
        }
        if matches!(first.as_str(), "std" | "core" | "alloc") && segs.len() >= 2 {
            return Res::Path(segs.join("::"));
        }
        if matches!(first.as_str(), "crate" | "self" | "super") {
            return self.resolve_anchored_module_path(segs, defining_mod, depth, visited);
        }
        if let Some(found) = self.lookup_in_module(segs, defining_mod, depth, visited) {
            return found;
        }
        self.resolve_prelude_or_external(first, rest)
    }
}

fn stmt_list_has_scope_items(block: &SyntaxNode) -> bool {
    block.children().any(|c| {
        matches!(
            c.kind(),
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
                | SyntaxKind::MACRO_DEF
        )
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
            let c0 = reexports.canonicalize_path(p0);
            let all_match = results
                .iter()
                .all(|r| matches!(r, Res::Path(pi) if reexports.canonicalize_path(pi) == c0));
            if all_match {
                Res::Path(p0.clone())
            } else {
                Res::Unknown
            }
        }
    }
}

fn apply_dep_rename(
    first: &str,
    rest: &[String],
    dep_renames: &BTreeMap<String, String>,
) -> String {
    let norm_first = first.replace('-', "_");
    let mapped_head = dep_renames
        .get(&norm_first)
        .or_else(|| dep_renames.get(first))
        .map(|s| s.replace('-', "_"))
        .unwrap_or(norm_first);
    let mut out = mapped_head;
    for seg in rest {
        out.push_str("::");
        out.push_str(seg);
    }
    out
}

fn is_shadowed_by_type_param(node: &SyntaxNode, ident: &str) -> bool {
    for anc in node.ancestors() {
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
    }
    false
}
