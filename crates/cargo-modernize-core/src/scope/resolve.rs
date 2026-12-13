//! Lexical, block, inline-module, and cross-file (`self`/`super`/`crate`/glob/type-alias)
//! path resolution against `ModuleScopeSummary` and `ParentScopeLoader`.

use super::{
    ModuleScopeSummary, ParentScopeLoader, Res, ScopeBinding, ScopeMacroKind,
    build_scope_summary_recursive, classify_scope_macro_call, lookup_prelude_item, stmt_macro_call,
};
use crate::context::{EnvTier, FileContext};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::syntax_adapter::{
    RustEdition, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast_utils, is_primitive_type_name,
    strip_raw_ident,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::Arc;

const MAX_SUPER_STEPS: usize = 32;
const MAX_FRONTIER_SCOPES: usize = 64;
const MAX_SCOPE_GRAPH_VISITS: usize = 512;

fn with_small_strs<'a, const N: usize, R>(
    iter: impl IntoIterator<Item = &'a str>,
    f: impl FnOnce(&[&'a str]) -> R,
) -> R {
    let mut stack_buf = [""; N];
    let mut spill: Vec<&'a str> = Vec::new();
    let mut len = 0usize;
    for s in iter {
        if spill.is_empty() && len < N {
            stack_buf[len] = s;
            len += 1;
        } else {
            if spill.is_empty() {
                spill.extend_from_slice(&stack_buf[..len]);
            }
            spill.push(s);
        }
    }
    if spill.is_empty() {
        f(&stack_buf[..len])
    } else {
        f(&spill)
    }
}

fn join_path(head: &str, rest: &[&str]) -> String {
    let tail_len: usize = rest.iter().map(|s| 2 + s.len()).sum();
    let mut out = String::with_capacity(head.len() + tail_len);
    out.push_str(head);
    for seg in rest {
        out.push_str("::");
        out.push_str(seg);
    }
    out
}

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

enum SuperStepResolution {
    Frontier(Vec<Arc<ModuleScopeSummary>>),
    Unresolved,
}

enum ModuleTargetResolution {
    Modules(Vec<Arc<ModuleScopeSummary>>),
    NonModuleItem,
    Unresolved,
}

pub(super) struct InlineVec<T, const N: usize> {
    inline: [Option<T>; N],
    inline_len: usize,
    overflow: Vec<T>,
}

impl<T, const N: usize> InlineVec<T, N> {
    #[inline]
    pub(super) const fn new() -> Self {
        Self {
            inline: [const { None }; N],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn push(&mut self, value: T) {
        if self.inline_len < N {
            self.inline[self.inline_len] = Some(value);
            self.inline_len += 1;
        } else {
            self.overflow.push(value);
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.inline_len == 0
    }

    #[inline]
    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        self.inline[..self.inline_len]
            .iter()
            .flatten()
            .chain(self.overflow.iter())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OpaqueMacroSpans {
    None,
    Single(TextRange),
    Multiple,
}

impl OpaqueMacroSpans {
    #[inline]
    fn record(&mut self, range: TextRange) {
        *self = match *self {
            Self::None => Self::Single(range),
            Self::Single(existing) if existing == range => Self::Single(existing),
            Self::Single(_) | Self::Multiple => Self::Multiple,
        };
    }

    #[inline]
    pub(super) fn has_sibling_for(self, self_range: TextRange) -> bool {
        match self {
            Self::None => false,
            Self::Single(only) => !only.contains_range(self_range),
            Self::Multiple => true,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum CachedBlockScope {
    Empty,
    OpaqueMacrosOnly(OpaqueMacroSpans),
    WithSummary {
        summary: Arc<ModuleScopeSummary>,
        opaque_macros: OpaqueMacroSpans,
    },
}

/// Per-file memoization cache for analyzed `STMT_LIST` scopes inside the file's main syntax tree.
/// Dropped automatically when the file scan finishes so zero block state is retained across files.
pub(crate) struct BlockScopeCache {
    entries: RefCell<FxHashMap<TextRange, CachedBlockScope>>,
}

impl BlockScopeCache {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            entries: RefCell::new(FxHashMap::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.borrow().len()
    }

    fn get_or_analyze(
        &self,
        block: &SyntaxNode,
        current_mod: &Arc<ModuleScopeSummary>,
    ) -> CachedBlockScope {
        let range = block.text_range();
        if let Some(hit) = self.entries.borrow().get(&range) {
            return hit.clone();
        }
        let analyzed = analyze_stmt_list(block, current_mod);
        self.entries.borrow_mut().insert(range, analyzed.clone());
        analyzed
    }
}

/// Evaluates whether the query site lies under `#[cfg(test)]` on demand, memoizing the result so
/// `#[cfg]` ancestor walks run only when normal and `[dev-dependencies]` bindings diverge for the
/// queried crate identifier.
pub(crate) struct LazyCfgTest<'a> {
    cached: Cell<Option<bool>>,
    known_diff: bool,
    rename_diff: bool,
    eval: Option<&'a dyn Fn() -> bool>,
}

impl<'a> LazyCfgTest<'a> {
    #[cfg(test)]
    #[inline]
    pub(crate) const fn known(under_cfg_test: bool) -> Self {
        Self {
            cached: Cell::new(Some(under_cfg_test)),
            known_diff: true,
            rename_diff: true,
            eval: None,
        }
    }

    #[inline]
    pub(crate) fn lazy(
        inherited_under_cfg_test: bool,
        known_diff: bool,
        rename_diff: bool,
        eval: &'a dyn Fn() -> bool,
    ) -> Self {
        let cached = if inherited_under_cfg_test {
            Some(true)
        } else if !known_diff && !rename_diff {
            Some(false)
        } else {
            None
        };
        Self {
            cached: Cell::new(cached),
            known_diff,
            rename_diff,
            eval: Some(eval),
        }
    }

    #[inline]
    fn get(&self) -> bool {
        if let Some(v) = self.cached.get() {
            return v;
        }
        let v = self.eval.is_some_and(|f| f());
        self.cached.set(Some(v));
        v
    }

    #[inline]
    pub(crate) fn dep_renames_for<'b>(
        &self,
        file_ctx: &'b FileContext,
        crate_ident: &str,
    ) -> &'b BTreeMap<String, String> {
        if let Some(v) = self.cached.get() {
            return file_ctx.dep_renames_for_context(v);
        }
        if !self.rename_diff {
            return &file_ctx.dep_renames;
        }
        let base_hit = lookup_dep_rename(&file_ctx.dep_renames, crate_ident);
        let dev_hit = lookup_dep_rename(&file_ctx.dev_dep_renames, crate_ident);
        if base_hit == dev_hit {
            return &file_ctx.dep_renames;
        }
        file_ctx.dep_renames_for_context(self.get())
    }

    #[inline]
    pub(crate) fn has_dependency_in_context(&self, file_ctx: &FileContext, dep: &str) -> bool {
        if file_ctx.has_dependency(dep) {
            return true;
        }
        if let Some(v) = self.cached.get() {
            return v && file_ctx.has_dev_only_dependency(dep);
        }
        if !self.known_diff || !file_ctx.has_dev_only_dependency(dep) {
            return false;
        }
        self.get()
    }
}

pub(super) struct BlockScopeSite {
    pub(super) node: SyntaxNode,
    pub(super) self_range: TextRange,
    pub(super) in_main_tree: bool,
}

pub(super) struct EnclosingScopes {
    pub(super) block_scopes: InlineVec<BlockScopeSite, 4>,
    pub(super) enclosing_module_chain: InlineVec<SyntaxToken, 4>,
    pub(super) hit_fragment_module: bool,
    pub(super) shadowed_by_type_param: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FragmentModulePolicy {
    CollectItemList,
    StopAtModuleBoundary,
}

pub(super) fn collect_enclosing_scopes(
    at_main_node: &SyntaxNode,
    fragment_node: Option<&SyntaxNode>,
    intermediate_hosts: &[SyntaxNode],
    type_param_ident: Option<&str>,
    fragment_mod_policy: FragmentModulePolicy,
) -> EnclosingScopes {
    let mut block_scopes = InlineVec::new();
    let mut enclosing_module_chain = InlineVec::new();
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
                SyntaxKind::STMT_LIST => {
                    block_scopes.push(BlockScopeSite {
                        node: anc,
                        self_range: start_range,
                        in_main_tree: false,
                    });
                }
                SyntaxKind::MODULE => {
                    hit_fragment_module = true;
                    if fragment_mod_policy == FragmentModulePolicy::CollectItemList
                        && let Some(il) = anc.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                    {
                        block_scopes.push(BlockScopeSite {
                            node: il,
                            self_range: start_range,
                            in_main_tree: false,
                        });
                    }
                    break;
                }
                _ => {
                    if let Some(ident) = type_param_ident
                        && !shadowed_by_type_param
                        && anc_defines_generic_param(&anc, ident)
                    {
                        shadowed_by_type_param = true;
                    }
                }
            }
        }
    }

    if !hit_fragment_module {
        let main_range = at_main_node.text_range();
        let mut hit_module = false;
        for anc in at_main_node.ancestors() {
            match anc.kind() {
                SyntaxKind::STMT_LIST if !hit_module => {
                    block_scopes.push(BlockScopeSite {
                        node: anc,
                        self_range: main_range,
                        in_main_tree: true,
                    });
                }
                SyntaxKind::MODULE => {
                    hit_module = true;
                    if let Some(mod_tok) = ast_utils::child_name_token(&anc) {
                        enclosing_module_chain.push(mod_tok);
                    }
                }
                _ => {
                    if let Some(ident) = type_param_ident
                        && !shadowed_by_type_param
                        && anc_defines_generic_param(&anc, ident)
                    {
                        shadowed_by_type_param = true;
                    }
                }
            }
        }
    }

    EnclosingScopes {
        block_scopes,
        enclosing_module_chain,
        hit_fragment_module,
        shadowed_by_type_param,
    }
}

pub(super) fn walk_enclosing_inline_modules(
    file_scope: &Arc<ModuleScopeSummary>,
    enclosing_chain_inner_to_outer: &InlineVec<SyntaxToken, 4>,
    mut allow_strict_ancestor: impl FnMut(&ModuleScopeSummary) -> bool,
) -> Option<Arc<ModuleScopeSummary>> {
    if enclosing_chain_inner_to_outer.is_empty() {
        return Some(Arc::clone(file_scope));
    }
    if !allow_strict_ancestor(file_scope) {
        return None;
    }
    let mut cur = Arc::clone(file_scope);
    let mut iter = enclosing_chain_inner_to_outer.iter().rev().peekable();
    while let Some(mod_tok) = iter.next() {
        let child = cur.inline_children.get(strip_raw_ident(mod_tok.text()))?;
        cur = Arc::clone(child);
        if iter.peek().is_some() && !allow_strict_ancestor(&cur) {
            return None;
        }
    }
    Some(cur)
}

fn push_unique_bounded_scope(
    out: &mut Vec<Arc<ModuleScopeSummary>>,
    seen_keys: &mut FxHashSet<String>,
    scope: Arc<ModuleScopeSummary>,
) -> bool {
    if !seen_keys.insert(scope.scope_key.clone()) {
        return true;
    }
    if out.len() >= MAX_FRONTIER_SCOPES {
        return false;
    }
    out.push(scope);
    true
}

/// Shared read-only lexical and workspace environment for scope resolution queries.
pub(crate) struct ScopeResolveEnv<'a> {
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub effective_env_tier: &'a EnvTier,
    pub effective_msrv: RustMinorVersion,
    pub file_ctx: &'a FileContext,
    pub under_cfg_test: &'a LazyCfgTest<'a>,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub block_cache: Option<&'a BlockScopeCache>,
}

impl ScopeResolveEnv<'_> {
    /// Resolves a segmented path at `at_main_node` with optional enclosing macro-fragment hosts.
    #[cfg(test)]
    pub(crate) fn resolve_path<S: AsRef<str>>(
        &self,
        leading_coloncolon: bool,
        segs: &[S],
        at_main_node: &SyntaxNode,
        fragment_node: Option<&SyntaxNode>,
        intermediate_hosts: &[SyntaxNode],
    ) -> Res {
        with_small_strs::<8, _>(segs.iter().map(AsRef::as_ref), |seg_strs| {
            self.resolve_at(
                leading_coloncolon,
                seg_strs,
                at_main_node,
                fragment_node,
                intermediate_hosts,
            )
        })
    }

    /// Resolves pre-borrowed `&[&str]` path segments without copying into an intermediate buffer.
    #[inline]
    pub(crate) fn resolve_path_strs(
        &self,
        leading_coloncolon: bool,
        segs: &[&str],
        at_main_node: &SyntaxNode,
        fragment_node: Option<&SyntaxNode>,
        intermediate_hosts: &[SyntaxNode],
    ) -> Res {
        self.resolve_at(
            leading_coloncolon,
            segs,
            at_main_node,
            fragment_node,
            intermediate_hosts,
        )
    }

    #[inline]
    fn dep_renames_for(&self, crate_ident: &str) -> &BTreeMap<String, String> {
        self.under_cfg_test
            .dep_renames_for(self.file_ctx, crate_ident)
    }

    #[inline]
    fn is_known_dep_name(&self, name: &str) -> bool {
        self.file_ctx.known_deps.is_some()
            && self
                .under_cfg_test
                .has_dependency_in_context(self.file_ctx, name)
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
        if leading_coloncolon && self.file_ctx.edition >= RustEdition::Edition2018 {
            return Res::Path(apply_dep_rename(first, rest, self.dep_renames_for(first)));
        }
        let is_2015_crate_root_path = self.file_ctx.edition == RustEdition::Edition2015
            && (leading_coloncolon
                || (!matches!(first, "self" | "super" | "crate")
                    && at_main_node
                        .ancestors()
                        .any(|a| a.kind() == SyntaxKind::USE_TREE)));
        if is_2015_crate_root_path {
            let roots = self.resolve_crate_root_scopes(self.file_scope);
            let roots = if roots.is_empty() && self.file_ctx.crate_root_keys.is_empty() {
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
                    root_results.push(Res::Path(apply_dep_rename(
                        first,
                        rest,
                        self.dep_renames_for(first),
                    )));
                } else {
                    root_results.push(Res::Local);
                }
            }
            return merge_branch_resolutions(&root_results);
        }

        let is_anchored_rel = !leading_coloncolon && matches!(first, "crate" | "self" | "super");
        let type_param_ident = (!is_anchored_rel && segs.len() <= 2).then_some(first);

        let scopes = collect_enclosing_scopes(
            at_main_node,
            fragment_node,
            intermediate_hosts,
            type_param_ident,
            FragmentModulePolicy::CollectItemList,
        );

        let start_mod = if scopes.enclosing_module_chain.is_empty() {
            None
        } else {
            let Some(found) = walk_enclosing_inline_modules(
                self.file_scope,
                &scopes.enclosing_module_chain,
                |_| true,
            ) else {
                return Res::Unknown;
            };
            Some(found)
        };
        let current_mod = start_mod.as_ref().unwrap_or(self.file_scope);

        if is_anchored_rel {
            if scopes.hit_fragment_module {
                return Res::Unknown;
            }
            return self.resolve_anchored_module_path(segs, current_mod, 0, None);
        }

        let mut shadowed_by_block_glob = false;
        for site in scopes.block_scopes.iter() {
            let block_scope = if site.in_main_tree
                && let Some(cache) = self.block_cache
            {
                cache.get_or_analyze(&site.node, current_mod)
            } else {
                analyze_stmt_list(&site.node, current_mod)
            };
            match block_scope {
                CachedBlockScope::Empty => {}
                CachedBlockScope::OpaqueMacrosOnly(opaque_macros) => {
                    shadowed_by_block_glob |= opaque_macros.has_sibling_for(site.self_range);
                }
                CachedBlockScope::WithSummary {
                    summary,
                    opaque_macros,
                } => {
                    if let Some(binding) = summary.bindings.get(first) {
                        if shadowed_by_block_glob {
                            return Res::Unknown;
                        }
                        return self.finish_binding(binding, first, rest, &summary, 0, None);
                    }
                    shadowed_by_block_glob |=
                        summary.has_any_glob() || opaque_macros.has_sibling_for(site.self_range);
                }
            }
        }

        if scopes.shadowed_by_type_param {
            return Res::Local;
        }

        if scopes.hit_fragment_module {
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
        if self.file_ctx.inherited.no_implicit_prelude {
            return true;
        }
        let mut cur = mod_scope.as_ref();
        loop {
            if cur.has_no_implicit_prelude {
                return true;
            }
            if let Some(ref inline_par) = cur.inline_parent {
                cur = inline_par;
            } else {
                break;
            }
        }
        let Some(ref ext_key) = cur.external_parent_key else {
            return false;
        };
        let mut stack = self.parent_loader.load_parent_scopes(ext_key);
        if stack.is_empty() {
            return false;
        }
        let mut seen: FxHashSet<String> = FxHashSet::default();
        seen.insert(cur.scope_key.clone());
        if cur.scope_key != mod_scope.scope_key {
            seen.insert(mod_scope.scope_key.clone());
        }
        while let Some(m) = stack.pop() {
            if seen.len() >= MAX_SCOPE_GRAPH_VISITS {
                return true;
            }
            let mut walk = m.as_ref();
            loop {
                if walk.has_no_implicit_prelude {
                    return true;
                }
                if !seen.insert(walk.scope_key.clone()) {
                    break;
                }
                if seen.len() >= MAX_SCOPE_GRAPH_VISITS {
                    return true;
                }
                if let Some(ref inline_par) = walk.inline_parent {
                    walk = inline_par;
                } else {
                    if let Some(ref next_ext_key) = walk.external_parent_key {
                        stack.extend(self.parent_loader.load_parent_scopes(next_ext_key));
                    }
                    break;
                }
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
            return Res::Path(join_path(prelude_path, rest));
        }

        if (matches!(first, "std" | "core" | "alloc") || is_primitive_type_name(first))
            && !rest.is_empty()
        {
            return Res::Path(join_path(first, rest));
        }

        if self.file_ctx.edition >= RustEdition::Edition2018 && !rest.is_empty() {
            return Res::Path(apply_dep_rename(first, rest, self.dep_renames_for(first)));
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
                let SuperStepResolution::Frontier(frontier) =
                    self.step_super_scopes(current_mod, super_count)
                else {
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
    ) -> SuperStepResolution {
        if super_count > MAX_SUPER_STEPS {
            return SuperStepResolution::Unresolved;
        }
        let mut frontier = vec![Arc::clone(start)];
        for _ in 0..super_count {
            let mut next = Vec::new();
            let mut seen_keys = FxHashSet::default();
            for m in &frontier {
                if let Some(ref inline_par) = m.inline_parent {
                    if !push_unique_bounded_scope(&mut next, &mut seen_keys, Arc::clone(inline_par))
                    {
                        return SuperStepResolution::Unresolved;
                    }
                } else {
                    let lookup_key = m.external_parent_key.as_deref().unwrap_or(&m.scope_key);
                    let parents = self.parent_loader.load_parent_scopes(lookup_key);
                    if parents.is_empty() {
                        return SuperStepResolution::Unresolved;
                    }
                    for parent in parents {
                        if !push_unique_bounded_scope(&mut next, &mut seen_keys, parent) {
                            return SuperStepResolution::Unresolved;
                        }
                    }
                }
            }
            frontier = next;
        }
        SuperStepResolution::Frontier(frontier)
    }

    fn lookup_across_frontier(
        &self,
        segs: &[&str],
        frontier: &[Arc<ModuleScopeSummary>],
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Res {
        if let [only] = frontier {
            return self
                .lookup_in_module(segs, only, depth, visited)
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
        let mut roots = Vec::new();
        let mut stack = vec![Arc::clone(current_mod)];
        let mut seen: FxHashSet<String> = FxHashSet::default();
        while let Some(m) = stack.pop() {
            if !seen.insert(m.scope_key.clone()) {
                continue;
            }
            if seen.len() > MAX_SCOPE_GRAPH_VISITS {
                return Vec::new();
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

        if let Some(binding) = mod_scope.bindings.get(head) {
            return Some(self.finish_binding(binding, head, tail, mod_scope, depth, next_visited));
        }

        if !tail.is_empty() && mod_scope.out_of_line_mods.contains(head) {
            let children = self
                .parent_loader
                .load_child_scopes(&mod_scope.scope_key, head);
            if children.is_empty() {
                return Some(Res::Unknown);
            }
            return Some(self.lookup_across_frontier(tail, &children, depth + 1, next_visited));
        }

        if !mod_scope.has_glob_super
            && mod_scope.local_globs.is_empty()
            && mod_scope.bare_local_globs.is_empty()
        {
            return mod_scope.has_glob_other.then_some(Res::Unknown);
        }

        let mut glob_hits: Vec<Res> = Vec::new();
        let mut unknown_glob = mod_scope.has_glob_other;
        let mut unconditional_super_hit: Option<Res> = None;

        for glob_prefix in &mod_scope.local_globs {
            let res = with_small_strs::<8, _>(glob_prefix.iter().map(String::as_str), |prefix| {
                self.lookup_via_glob_prefix(prefix, segs, mod_scope, depth + 1, next_visited)
            });
            match res {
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
            let res = with_small_strs::<8, _>(
                std::iter::once("self").chain(bare_prefix.iter().map(String::as_str)),
                |anchored| {
                    self.lookup_via_glob_prefix(anchored, segs, mod_scope, depth + 1, next_visited)
                },
            );
            match res {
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
        if let [only] = scopes {
            return self.lookup_in_module(segs, only, depth, visited);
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
        glob_prefix: &[&str],
        item_segs: &[&str],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
        visited: Option<&VisitedFrame<'_>>,
    ) -> Option<Res> {
        if depth > 12 || glob_prefix.is_empty() {
            return Some(Res::Unknown);
        }
        match self.resolve_module_targets(glob_prefix, current_mod, depth) {
            ModuleTargetResolution::NonModuleItem => None,
            ModuleTargetResolution::Unresolved => Some(Res::Unknown),
            ModuleTargetResolution::Modules(target_mods) => {
                if target_mods.is_empty() {
                    return Some(Res::Unknown);
                }
                self.lookup_via_scopes(item_segs, &target_mods, depth + 1, visited)
            }
        }
    }

    fn resolve_module_targets(
        &self,
        mod_path: &[&str],
        current_mod: &Arc<ModuleScopeSummary>,
        depth: usize,
    ) -> ModuleTargetResolution {
        if depth > 12 {
            return ModuleTargetResolution::Unresolved;
        }
        let Some(&head) = mod_path.first() else {
            return ModuleTargetResolution::Unresolved;
        };
        let (mut frontier, rem) = match head {
            "self" => (vec![Arc::clone(current_mod)], &mod_path[1..]),
            "super" => {
                let k = mod_path.iter().take_while(|&&s| s == "super").count();
                let SuperStepResolution::Frontier(cur) = self.step_super_scopes(current_mod, k)
                else {
                    return ModuleTargetResolution::Unresolved;
                };
                (cur, &mod_path[k..])
            }
            "crate" => {
                let roots = self.resolve_crate_root_scopes(current_mod);
                if roots.is_empty() {
                    return ModuleTargetResolution::Unresolved;
                }
                (roots, &mod_path[1..])
            }
            _ => return ModuleTargetResolution::Unresolved,
        };

        for &seg in rem {
            let mut next = Vec::new();
            let mut seen_keys = FxHashSet::default();
            for m in &frontier {
                match m.bindings.get(seg) {
                    Some(ScopeBinding::Module) => {
                        if let Some(ic) = m.inline_children.get(seg) {
                            if !push_unique_bounded_scope(&mut next, &mut seen_keys, Arc::clone(ic))
                            {
                                return ModuleTargetResolution::Unresolved;
                            }
                        } else {
                            let cs = self.parent_loader.load_child_scopes(&m.scope_key, seg);
                            if cs.is_empty() {
                                return ModuleTargetResolution::Unresolved;
                            }
                            for child in cs {
                                if !push_unique_bounded_scope(&mut next, &mut seen_keys, child) {
                                    return ModuleTargetResolution::Unresolved;
                                }
                            }
                        }
                    }
                    Some(ScopeBinding::Use(reexported)) => {
                        let sub = with_small_strs::<8, _>(reexported.split("::"), |re_segs| {
                            if matches!(re_segs.first().copied(), Some("crate" | "self" | "super"))
                            {
                                self.resolve_module_targets(re_segs, m, depth + 1)
                            } else if let Some(&re_head) = re_segs.first()
                                && !matches!(re_head, "std" | "core" | "alloc")
                                && (m.bindings.get(re_head) == Some(&ScopeBinding::Module)
                                    || m.out_of_line_mods.contains(re_head))
                                && !self.is_known_dep_name(re_head)
                            {
                                with_small_strs::<8, _>(
                                    std::iter::once("self").chain(re_segs.iter().copied()),
                                    |anchored| self.resolve_module_targets(anchored, m, depth + 1),
                                )
                            } else {
                                ModuleTargetResolution::Unresolved
                            }
                        });
                        match sub {
                            ModuleTargetResolution::NonModuleItem => {
                                return ModuleTargetResolution::NonModuleItem;
                            }
                            ModuleTargetResolution::Unresolved => {
                                return ModuleTargetResolution::Unresolved;
                            }
                            ModuleTargetResolution::Modules(mods) => {
                                if mods.is_empty() {
                                    return ModuleTargetResolution::Unresolved;
                                }
                                for target in mods {
                                    if !push_unique_bounded_scope(&mut next, &mut seen_keys, target)
                                    {
                                        return ModuleTargetResolution::Unresolved;
                                    }
                                }
                            }
                        }
                    }
                    Some(ScopeBinding::LocalDef) => {
                        return ModuleTargetResolution::NonModuleItem;
                    }
                    Some(ScopeBinding::TypeAlias(_) | ScopeBinding::AmbiguousCfg) | None => {
                        if m.out_of_line_mods.contains(seg) {
                            let cs = self.parent_loader.load_child_scopes(&m.scope_key, seg);
                            if cs.is_empty() {
                                return ModuleTargetResolution::Unresolved;
                            }
                            for child in cs {
                                if !push_unique_bounded_scope(&mut next, &mut seen_keys, child) {
                                    return ModuleTargetResolution::Unresolved;
                                }
                            }
                        } else if m.has_any_glob() {
                            return ModuleTargetResolution::Unresolved;
                        } else {
                            return ModuleTargetResolution::NonModuleItem;
                        }
                    }
                }
            }
            frontier = next;
        }
        ModuleTargetResolution::Modules(frontier)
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
                with_small_strs::<12, _>(
                    std::iter::once(head)
                        .chain(base_segs)
                        .chain(rest.iter().copied()),
                    |combined| {
                        let tail = &combined[1..];
                        if matches!(head, "crate" | "self" | "super") {
                            return self.resolve_anchored_module_path(
                                combined,
                                defining_mod,
                                depth + 1,
                                visited,
                            );
                        }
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
                        if head != bound_ident
                            && !matches!(head, "std" | "core" | "alloc")
                            && let Some(ScopeBinding::Use(alias_target)) =
                                defining_mod.bindings.get(head)
                            && !alias_target.contains("::")
                        {
                            return Res::Path(apply_dep_rename(
                                alias_target,
                                tail,
                                self.dep_renames_for(alias_target),
                            ));
                        }
                        Res::Path(apply_dep_rename(head, tail, self.dep_renames_for(head)))
                    },
                )
            }
            ScopeBinding::TypeAlias(alias_segs) => {
                if alias_segs.is_empty() {
                    return Res::Local;
                }
                with_small_strs::<12, _>(
                    alias_segs
                        .iter()
                        .map(String::as_str)
                        .chain(rest.iter().copied()),
                    |combined| self.resolve_type_alias(combined, defining_mod, depth + 1, visited),
                )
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

pub(super) fn analyze_stmt_list(
    block: &SyntaxNode,
    current_mod: &Arc<ModuleScopeSummary>,
) -> CachedBlockScope {
    let mut has_items = false;
    let mut opaque_macros = OpaqueMacroSpans::None;
    let mut has_unshadowed_bare_macro = false;

    for c in block.children() {
        match c.kind() {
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
            | SyntaxKind::MACRO_DEF => {
                has_items = true;
            }
            SyntaxKind::MACRO_CALL | SyntaxKind::EXPR_STMT => {
                if let Some(mc) = stmt_macro_call(&c) {
                    match classify_scope_macro_call(&mc) {
                        ScopeMacroKind::KnownNonItemQualified => {}
                        ScopeMacroKind::Opaque => {
                            opaque_macros.record(c.text_range());
                        }
                        ScopeMacroKind::KnownNonItemBare(bare) => {
                            if current_mod.bindings.contains_key(bare) {
                                opaque_macros.record(c.text_range());
                            } else {
                                has_unshadowed_bare_macro = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !has_items {
        return match opaque_macros {
            OpaqueMacroSpans::None => CachedBlockScope::Empty,
            other => CachedBlockScope::OpaqueMacrosOnly(other),
        };
    }

    let block_key = format!(
        "{}::__block_{}",
        current_mod.scope_key,
        u32::from(block.text_range().start())
    );
    let summary = build_scope_summary_recursive(
        block,
        block_key,
        Some(Arc::clone(current_mod)),
        None,
        false,
        0,
    );

    if has_unshadowed_bare_macro && opaque_macros != OpaqueMacroSpans::Multiple {
        for c in block.children() {
            if matches!(c.kind(), SyntaxKind::MACRO_CALL | SyntaxKind::EXPR_STMT)
                && let Some(mc) = stmt_macro_call(&c)
                && let ScopeMacroKind::KnownNonItemBare(bare) = classify_scope_macro_call(&mc)
                && summary.bindings.contains_key(bare)
            {
                opaque_macros.record(c.text_range());
                if opaque_macros == OpaqueMacroSpans::Multiple {
                    break;
                }
            }
        }
    }

    CachedBlockScope::WithSummary {
        summary,
        opaque_macros,
    }
}

pub(crate) fn stmt_list_has_opaque_sibling_macro(
    block: &SyntaxNode,
    self_range: TextRange,
    block_summary: &ModuleScopeSummary,
    current_mod: &ModuleScopeSummary,
) -> bool {
    block.children().any(|c| {
        if c.text_range().contains_range(self_range) {
            return false;
        }
        let Some(mc) = stmt_macro_call(&c) else {
            return false;
        };
        match classify_scope_macro_call(&mc) {
            ScopeMacroKind::KnownNonItemQualified => false,
            ScopeMacroKind::Opaque => true,
            ScopeMacroKind::KnownNonItemBare(bare) => {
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

fn lookup_dep_rename<'a>(
    dep_renames: &'a BTreeMap<String, String>,
    first: &str,
) -> Option<&'a str> {
    if dep_renames.is_empty() {
        return None;
    }
    if first.contains('-') {
        let norm = first.replace('-', "_");
        dep_renames
            .get(&norm)
            .or_else(|| dep_renames.get(first))
            .map(String::as_str)
    } else {
        dep_renames.get(first).map(String::as_str)
    }
}

pub(crate) fn apply_dep_rename(
    first: &str,
    rest: &[&str],
    dep_renames: &BTreeMap<String, String>,
) -> String {
    let mapped_head: Cow<'_, str> = match lookup_dep_rename(dep_renames, first) {
        Some(renamed) if renamed.contains('-') => Cow::Owned(renamed.replace('-', "_")),
        Some(renamed) => Cow::Borrowed(renamed),
        None if first.contains('-') => Cow::Owned(first.replace('-', "_")),
        None => Cow::Borrowed(first),
    };
    join_path(&mapped_head, rest)
}

fn anc_defines_generic_param(anc: &SyntaxNode, ident: &str) -> bool {
    match anc.kind() {
        SyntaxKind::FN
        | SyntaxKind::STRUCT
        | SyntaxKind::ENUM
        | SyntaxKind::UNION
        | SyntaxKind::TRAIT
        | SyntaxKind::TYPE_ALIAS
        | SyntaxKind::IMPL
        | SyntaxKind::CONST
        | SyntaxKind::FOR_BINDER => node_defines_generic_param(anc, ident),
        SyntaxKind::CLOSURE_EXPR | SyntaxKind::FOR_TYPE | SyntaxKind::WHERE_PRED => anc
            .children()
            .find(|c| c.kind() == SyntaxKind::FOR_BINDER)
            .is_some_and(|fb| node_defines_generic_param(&fb, ident)),
        _ => false,
    }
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
            ) && ast_utils::child_name_token(&param)
                .is_some_and(|t| strip_raw_ident(t.text()) == ident)
            {
                return true;
            }
        }
    }
    false
}
