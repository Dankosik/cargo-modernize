//! Scope-aware, `Send + Sync` import map, `(edition, env_tier)` prelude, and lazy `ParentScopeLoader`.

use crate::context::{EnvTier, FileContext, compact_attr_tokens};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::syntax_adapter::{RustEdition, SyntaxKind, SyntaxNode, strip_raw_ident};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Resolution outcome for a path expression/type at a specific AST location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Res {
    /// Resolved to an external/canonical crate path (e.g. `std::time::Duration`, `tokio::time::Duration`).
    Path(String),
    /// Defined locally in the current module/crate (`struct`, `fn`, `use crate::...`, `Self`, etc.).
    Local,
    /// Ambiguous due to a glob import (`use foo::*`), unresolved `use super::*`, or conflicting `#[cfg] use`.
    Unknown,
}

/// Compact, `Send + Sync` summary of item/import declarations in a module or block scope.
/// Replaces passing `!Send` `SyntaxNode` across worker threads.
#[derive(Debug, Clone)]
pub struct ModuleScopeSummary {
    /// Unique key identifying this module scope (for cycle detection on `use super::*` chains).
    pub scope_key: String,
    pub bindings: BTreeMap<String, ScopeBinding>,
    /// Local module-relative glob imports (`use super::super::*;`, `use crate::prelude::*;`, `use self::sub::*;`).
    pub local_globs: Vec<Vec<String>>,
    pub has_glob_super: bool,
    pub has_glob_other: bool,
    /// Enclosing lexical inline module (`mod outer { mod inner; }`) in the same file, if any.
    pub inline_parent: Option<Arc<ModuleScopeSummary>>,
    /// Key to pass to `ParentScopeLoader` when reaching file root with `use super::*`.
    pub external_parent_key: Option<String>,
    /// Child inline modules declared with `{ ... }` inside this scope: `mod_name -> summary`.
    pub inline_children: BTreeMap<String, Arc<ModuleScopeSummary>>,
    /// Out-of-line `mod child;` module names declared inside this scope (including inside macros like `cfg_if!`).
    pub out_of_line_mods: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeBinding {
    /// `use some::path::Item;` or `extern crate foo as bar;`
    Use(String),
    /// `type Alias = some::Path;`
    TypeAlias(Vec<String>),
    /// Inline `mod sub { ... }` or out-of-line `mod sub;`.
    Module,
    /// Local `struct`, `enum`, `union`, `trait`, `fn`, `const`, `static`, or non-path `type`.
    LocalDef,
    /// Multiple `#[cfg]`-guarded imports/items bind the same identifier to incompatible targets.
    AmbiguousCfg,
}

/// Thread-safe lazy loader for parent, child, and crate-root module scopes.
pub trait ParentScopeLoader: Send + Sync {
    /// Loads the parent `ModuleScopeSummary` for `scope_key` (which may represent an inline
    /// `ITEM_LIST` inside a parent file if `mod child;` was declared inside `mod inner { ... }`).
    fn load_parent_scope(&self, scope_key: &str) -> Option<Arc<ModuleScopeSummary>>;

    /// Loads all parent scopes when a file is attached to multiple parents (defaults to `load_parent_scope`).
    fn load_parent_scopes(&self, scope_key: &str) -> Vec<Arc<ModuleScopeSummary>> {
        self.load_parent_scope(scope_key).into_iter().collect()
    }

    /// Loads child out-of-line module scope(s) declared inside `parent_scope_key` as `mod <child_mod_name>;`.
    fn load_child_scopes(
        &self,
        _parent_scope_key: &str,
        _child_mod_name: &str,
    ) -> Vec<Arc<ModuleScopeSummary>> {
        Vec::new()
    }

    /// Loads the crate-root `ModuleScopeSummary` for `crate_root_key` (`crate::...`).
    fn load_crate_root_scope(&self, _crate_root_key: &str) -> Option<Arc<ModuleScopeSummary>> {
        None
    }

    /// Whether `scope_key` has an out-of-line parent module (defaults to `true` when unknown so
    /// standalone callers without workspace discovery treat `crate::` / `super::` conservatively).
    fn has_external_parent(&self, _scope_key: &str) -> bool {
        true
    }
}

impl ParentScopeLoader for () {
    fn load_parent_scope(&self, _scope_key: &str) -> Option<Arc<ModuleScopeSummary>> {
        None
    }
}

/// Extracts segment names of a path-like AST node (`NAME_REF`, `PATH`, `PATH_EXPR`, `PATH_TYPE`, `PATH_PAT`),
/// normalizing raw identifiers (`r#Duration` -> `Duration`) and dropping generic argument lists.
/// Returns `None` for type-anchored paths (`<T as Trait>::Assoc`).
pub(crate) fn extract_path_segments(node: &SyntaxNode) -> Option<(bool, Vec<String>)> {
    match node.kind() {
        SyntaxKind::NAME_REF => {
            let tok = node.first_token()?;
            Some((false, vec![strip_raw_ident(tok.text()).to_string()]))
        }
        SyntaxKind::PATH_EXPR | SyntaxKind::PATH_TYPE | SyntaxKind::PATH_PAT => {
            let path = node.children().find(|c| c.kind() == SyntaxKind::PATH)?;
            extract_path_segments(&path)
        }
        SyntaxKind::PATH => {
            let mut segs = Vec::new();
            let mut leading_coloncolon = false;
            if let Some(qual) = node.children().find(|c| c.kind() == SyntaxKind::PATH) {
                let (lc, q_segs) = extract_path_segments(&qual)?;
                leading_coloncolon = lc;
                segs.extend(q_segs);
            }
            let seg = node
                .children()
                .find(|c| c.kind() == SyntaxKind::PATH_SEGMENT)?;
            // Reject `<T as Trait>` / `<T>` type anchors.
            if seg
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::L_ANGLE)
                && seg.children().all(|c| c.kind() != SyntaxKind::NAME_REF)
            {
                return None;
            }
            if segs.is_empty()
                && seg
                    .first_token()
                    .is_some_and(|t| t.kind() == SyntaxKind::COLON2)
            {
                leading_coloncolon = true;
            }
            let name_ref = seg.children().find(|c| c.kind() == SyntaxKind::NAME_REF)?;
            let name_tok = name_ref.first_token()?;
            segs.push(strip_raw_ident(name_tok.text()).to_string());
            Some((leading_coloncolon, segs))
        }
        _ => None,
    }
}

/// Builds a `ModuleScopeSummary` tree for a `SOURCE_FILE` (or standalone `ITEM_LIST`),
/// recursively summarizing inline `mod name { ... }` children with `inline_parent` links.
pub(crate) fn summarize_source_file_scopes(
    root: &SyntaxNode,
    file_scope_key: &str,
    external_parent_key: Option<String>,
) -> Arc<ModuleScopeSummary> {
    build_scope_summary_recursive(root, file_scope_key.to_string(), None, external_parent_key)
}

fn build_scope_summary_recursive(
    container: &SyntaxNode,
    scope_key: String,
    inline_parent: Option<Arc<ModuleScopeSummary>>,
    external_parent_key: Option<String>,
) -> Arc<ModuleScopeSummary> {
    let raw = scan_scope_node(container);
    // Construct this scope before inline children so `use super::*` inside `mod inner { ... }`
    // points back to the enclosing module's bindings.
    let base_arc = Arc::new(ModuleScopeSummary {
        scope_key: scope_key.clone(),
        bindings: raw.bindings.clone(),
        local_globs: raw.local_globs.clone(),
        has_glob_super: raw.has_glob_super,
        has_glob_other: raw.has_glob_other,
        inline_parent: inline_parent.clone(),
        external_parent_key: external_parent_key.clone(),
        inline_children: BTreeMap::new(),
        out_of_line_mods: raw.out_of_line_mods.clone(),
    });

    let mut inline_children = BTreeMap::new();
    for (mod_name, item_list_node) in raw.inline_mods {
        let child_key = format!("{scope_key}::{mod_name}");
        let child_summary = build_scope_summary_recursive(
            &item_list_node,
            child_key,
            Some(Arc::clone(&base_arc)),
            None,
        );
        inline_children.insert(mod_name, child_summary);
    }

    if inline_children.is_empty() {
        base_arc
    } else {
        Arc::new(ModuleScopeSummary {
            scope_key,
            bindings: raw.bindings,
            local_globs: raw.local_globs,
            has_glob_super: raw.has_glob_super,
            has_glob_other: raw.has_glob_other,
            inline_parent,
            external_parent_key,
            inline_children,
            out_of_line_mods: raw.out_of_line_mods,
        })
    }
}

struct RawScannedScope {
    bindings: BTreeMap<String, ScopeBinding>,
    local_globs: Vec<Vec<String>>,
    has_glob_super: bool,
    has_glob_other: bool,
    inline_mods: Vec<(String, SyntaxNode)>,
    out_of_line_mods: BTreeSet<String>,
}

#[derive(Default)]
struct ScopeCollector {
    per_name: BTreeMap<String, Vec<(bool, ScopeBinding)>>,
    local_globs: Vec<Vec<String>>,
    has_glob_super: bool,
    has_glob_other: bool,
    inline_mods: Vec<(String, SyntaxNode)>,
    out_of_line_mods: BTreeSet<String>,
}

impl ScopeCollector {
    fn collect_use_tree(&mut self, tree: &SyntaxNode, prefix: &str, is_cfg: bool) {
        let is_cfg = is_cfg || item_has_cfg_guard(tree);
        let segs = tree
            .children()
            .find(|c| c.kind() == SyntaxKind::PATH)
            .and_then(|p| extract_path_segments(&p))
            .map(|(_, s)| s)
            .unwrap_or_default();

        let mut full: Vec<&str> = prefix.split("::").filter(|s| !s.is_empty()).collect();
        full.extend(segs.iter().map(String::as_str));

        if let Some(list) = tree
            .children()
            .find(|c| c.kind() == SyntaxKind::USE_TREE_LIST)
        {
            let next_prefix = full.join("::");
            for child in list.children().filter(|c| c.kind() == SyntaxKind::USE_TREE) {
                self.collect_use_tree(&child, &next_prefix, is_cfg);
            }
            return;
        }

        if tree
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::STAR)
        {
            if full == ["super"] {
                self.has_glob_super = true;
            } else if !full.is_empty() && matches!(full[0], "crate" | "self" | "super") {
                let path_vec: Vec<String> = full.iter().map(|s| (*s).to_string()).collect();
                if !self.local_globs.contains(&path_vec) {
                    self.local_globs.push(path_vec);
                }
            } else {
                self.has_glob_other = true;
            }
            return;
        }

        if full.last() == Some(&"self") {
            full.pop();
        }
        let rename = tree
            .children()
            .find(|c| c.kind() == SyntaxKind::RENAME)
            .and_then(|r| {
                if r.children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::UNDERSCORE)
                {
                    Some("_".to_string())
                } else {
                    r.children()
                        .find(|c| c.kind() == SyntaxKind::NAME)
                        .and_then(|n| n.first_token())
                        .map(|t| strip_raw_ident(t.text()).to_string())
                }
            });

        let visible = rename.as_deref().or_else(|| full.last().copied());
        if let Some(vis) = visible
            && vis != "_"
            && !full.is_empty()
        {
            self.per_name
                .entry(vis.to_string())
                .or_default()
                .push((is_cfg, ScopeBinding::Use(full.join("::"))));
        }
    }
}

fn scan_scope_node(container: &SyntaxNode) -> RawScannedScope {
    let mut col = ScopeCollector::default();
    let reexports = ReexportsTable::builtin();

    for item in container.children() {
        let is_cfg = item_has_cfg_guard(&item);
        match item.kind() {
            SyntaxKind::USE => {
                if let Some(tree) = item.children().find(|c| c.kind() == SyntaxKind::USE_TREE) {
                    col.collect_use_tree(&tree, "", is_cfg);
                }
            }
            SyntaxKind::EXTERN_CRATE => {
                if let Some(orig) = item
                    .children()
                    .find(|c| c.kind() == SyntaxKind::NAME_REF)
                    .and_then(|n| n.first_token())
                    .map(|t| strip_raw_ident(t.text()).to_string())
                {
                    let visible = item
                        .children()
                        .find(|c| c.kind() == SyntaxKind::RENAME)
                        .and_then(|r| {
                            if r.children_with_tokens()
                                .any(|e| e.kind() == SyntaxKind::UNDERSCORE)
                            {
                                Some("_".to_string())
                            } else {
                                r.children()
                                    .find(|c| c.kind() == SyntaxKind::NAME)
                                    .and_then(|n| n.first_token())
                                    .map(|t| strip_raw_ident(t.text()).to_string())
                            }
                        })
                        .unwrap_or_else(|| orig.clone());
                    if visible != "_" {
                        col.per_name
                            .entry(visible)
                            .or_default()
                            .push((is_cfg, ScopeBinding::Use(orig)));
                    }
                }
            }
            SyntaxKind::MODULE => {
                if let Some(mod_name) = item_defined_name(&item) {
                    col.per_name
                        .entry(mod_name.clone())
                        .or_default()
                        .push((is_cfg, ScopeBinding::Module));
                    if let Some(item_list) =
                        item.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                    {
                        col.inline_mods.push((mod_name, item_list));
                    } else {
                        col.out_of_line_mods.insert(mod_name);
                    }
                }
            }
            SyntaxKind::TYPE_ALIAS => {
                if let Some(name) = item_defined_name(&item) {
                    let binding = item
                        .children()
                        .find(|c| c.kind() == SyntaxKind::PATH_TYPE)
                        .and_then(|pt| extract_path_segments(&pt))
                        .map_or(ScopeBinding::LocalDef, |(_lc, segs)| {
                            ScopeBinding::TypeAlias(segs)
                        });
                    col.per_name
                        .entry(name)
                        .or_default()
                        .push((is_cfg, binding));
                }
            }
            SyntaxKind::CONST
            | SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::UNION
            | SyntaxKind::TRAIT
            | SyntaxKind::STATIC
            | SyntaxKind::FN
            | SyntaxKind::MACRO_RULES
            | SyntaxKind::MACRO_DEF => {
                if let Some(name) = item_defined_name(&item) {
                    col.per_name
                        .entry(name)
                        .or_default()
                        .push((is_cfg, ScopeBinding::LocalDef));
                }
            }
            SyntaxKind::MACRO_CALL => {
                // Detect `mod child;` inside macro invocations such as `cfg_if! { if ... { mod child; } }`.
                collect_macro_call_mod_decls(&item, &mut col.out_of_line_mods);
            }
            _ => {}
        }
    }

    let bindings = col
        .per_name
        .into_iter()
        .map(|(name, candidates)| (name, merge_scope_candidates(candidates, reexports)))
        .collect();

    RawScannedScope {
        bindings,
        local_globs: col.local_globs,
        has_glob_super: col.has_glob_super,
        has_glob_other: col.has_glob_other,
        inline_mods: col.inline_mods,
        out_of_line_mods: col.out_of_line_mods,
    }
}

fn merge_scope_candidates(
    candidates: Vec<(bool, ScopeBinding)>,
    reexports: &ReexportsTable,
) -> ScopeBinding {
    // Keep `ScopeBinding::Module` when all declarations for an identifier are `mod` items
    // (e.g. `#[cfg(unix)] mod sys; #[cfg(windows)] mod sys;`) so `sys::Item` resolves across children.
    if candidates
        .iter()
        .all(|(_, b)| matches!(b, ScopeBinding::Module))
    {
        return ScopeBinding::Module;
    }

    if candidates.len() == 1 {
        let (is_cfg, only) = candidates.into_iter().next().unwrap();
        if is_cfg && matches!(only, ScopeBinding::LocalDef) {
            return ScopeBinding::AmbiguousCfg;
        }
        return only;
    }

    let first_canon = canonical_binding_key(&candidates[0].1, reexports);
    let all_same = first_canon.is_some()
        && candidates
            .iter()
            .all(|(_, b)| canonical_binding_key(b, reexports) == first_canon);
    if all_same {
        return candidates.into_iter().next().unwrap().1;
    }

    if candidates.iter().any(|(is_cfg, _)| *is_cfg) {
        return ScopeBinding::AmbiguousCfg;
    }

    for (_, b) in &candidates {
        if matches!(b, ScopeBinding::LocalDef) {
            return ScopeBinding::LocalDef;
        }
    }
    for (_, b) in &candidates {
        if matches!(b, ScopeBinding::Module) {
            return ScopeBinding::Module;
        }
    }
    candidates.into_iter().last().unwrap().1
}

fn canonical_binding_key(b: &ScopeBinding, reexports: &ReexportsTable) -> Option<String> {
    match b {
        ScopeBinding::Use(p) => Some(reexports.canonicalize_path(p)),
        ScopeBinding::TypeAlias(segs) => Some(reexports.canonicalize_path(&segs.join("::"))),
        ScopeBinding::Module | ScopeBinding::LocalDef | ScopeBinding::AmbiguousCfg => None,
    }
}

fn item_defined_name(item: &SyntaxNode) -> Option<String> {
    item.children()
        .find(|c| c.kind() == SyntaxKind::NAME)
        .and_then(|n| n.first_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
}

fn item_has_cfg_guard(node: &SyntaxNode) -> bool {
    node.children()
        .filter(|c| c.kind() == SyntaxKind::ATTR)
        .any(|attr| {
            let c = compact_attr_tokens(&attr);
            c.starts_with("#[cfg(") || c.starts_with("#[rustversion::")
        })
}

fn collect_macro_call_mod_decls(macro_call: &SyntaxNode, out: &mut BTreeSet<String>) {
    let Some(tt) = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
    else {
        return;
    };
    let toks: Vec<_> = tt
        .descendants_with_tokens()
        .filter_map(|e| e.into_token())
        .filter(|t| !t.kind().is_trivia())
        .collect();
    for win in toks.windows(3) {
        if win[0].kind() == SyntaxKind::MOD_KW
            && win[1].kind() == SyntaxKind::IDENT
            && win[2].kind() == SyntaxKind::SEMICOLON
        {
            out.insert(strip_raw_ident(win[1].text()).to_string());
        }
    }
}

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
                    Some(hit) => glob_hits.push(hit),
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
                        Some(hit) => glob_hits.push(hit),
                        None => {}
                    }
                }
            }
        }

        if !glob_hits.is_empty() {
            if unknown_glob {
                return Some(Res::Unknown);
            }
            return Some(merge_branch_resolutions(&glob_hits));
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

/// Rust standard/core prelude table parameterized by `(edition, env_tier, msrv)`
/// (derived from `library/core/src/prelude/` and `library/std/src/prelude/v1.rs`).
pub(crate) fn lookup_prelude_item(
    ident: &str,
    edition: RustEdition,
    env_tier: &EnvTier,
    msrv: RustMinorVersion,
) -> Option<&'static str> {
    // 1. `core::prelude::v1` (all editions, all `env_tier`s)
    let core_v1 = match ident {
        "Option" => Some("core::option::Option"),
        "Some" => Some("core::option::Option::Some"),
        "None" => Some("core::option::Option::None"),
        "Result" => Some("core::result::Result"),
        "Ok" => Some("core::result::Result::Ok"),
        "Err" => Some("core::result::Result::Err"),
        "From" => Some("core::convert::From"),
        "Into" => Some("core::convert::Into"),
        "AsRef" => Some("core::convert::AsRef"),
        "AsMut" => Some("core::convert::AsMut"),
        "Iterator" => Some("core::iter::Iterator"),
        "IntoIterator" => Some("core::iter::IntoIterator"),
        "DoubleEndedIterator" => Some("core::iter::DoubleEndedIterator"),
        "ExactSizeIterator" => Some("core::iter::ExactSizeIterator"),
        "Extend" => Some("core::iter::Extend"),
        "Clone" => Some("core::clone::Clone"),
        "Copy" => Some("core::marker::Copy"),
        "Debug" => Some("core::fmt::Debug"),
        "Default" => Some("core::default::Default"),
        "Eq" => Some("core::cmp::Eq"),
        "PartialEq" => Some("core::cmp::PartialEq"),
        "Ord" => Some("core::cmp::Ord"),
        "PartialOrd" => Some("core::cmp::PartialOrd"),
        "Hash" => Some("core::hash::Hash"),
        "Send" => Some("core::marker::Send"),
        "Sync" => Some("core::marker::Sync"),
        "Sized" => Some("core::marker::Sized"),
        "Unpin" => Some("core::marker::Unpin"),
        "Drop" => Some("core::ops::Drop"),
        "Fn" => Some("core::ops::Fn"),
        "FnMut" => Some("core::ops::FnMut"),
        "FnOnce" => Some("core::ops::FnOnce"),
        "drop" => Some("core::mem::drop"),
        "size_of" if msrv >= RustMinorVersion::new(1, 80) => Some("core::mem::size_of"),
        "size_of_val" if msrv >= RustMinorVersion::new(1, 80) => Some("core::mem::size_of_val"),
        "align_of" if msrv >= RustMinorVersion::new(1, 80) => Some("core::mem::align_of"),
        "align_of_val" if msrv >= RustMinorVersion::new(1, 80) => Some("core::mem::align_of_val"),
        "AsyncFn" if msrv >= RustMinorVersion::new(1, 85) => Some("core::ops::AsyncFn"),
        "AsyncFnMut" if msrv >= RustMinorVersion::new(1, 85) => Some("core::ops::AsyncFnMut"),
        "AsyncFnOnce" if msrv >= RustMinorVersion::new(1, 85) => Some("core::ops::AsyncFnOnce"),
        _ => None,
    };
    if core_v1.is_some() {
        return core_v1;
    }

    // 2. `core::prelude::rust_2021` (Edition 2021+)
    if edition >= RustEdition::Edition2021 {
        let ed2021 = match ident {
            "TryFrom" => Some("core::convert::TryFrom"),
            "TryInto" => Some("core::convert::TryInto"),
            "FromIterator" => Some("core::iter::FromIterator"),
            _ => None,
        };
        if ed2021.is_some() {
            return ed2021;
        }
    }

    // 3. `core::prelude::rust_2024` (Edition 2024+)
    if edition >= RustEdition::Edition2024 {
        let ed2024 = match ident {
            "Future" => Some("core::future::Future"),
            "IntoFuture" => Some("core::future::IntoFuture"),
            _ => None,
        };
        if ed2024.is_some() {
            return ed2024;
        }
    }

    // 4. `std::prelude::v1` (only when `std` prelude is active, not in `#![no_std]` even with `alloc`)
    if env_tier.has_std_prelude() {
        return match ident {
            "Box" => Some("alloc::boxed::Box"),
            "ToOwned" => Some("alloc::borrow::ToOwned"),
            "String" => Some("alloc::string::String"),
            "ToString" => Some("alloc::string::ToString"),
            "Vec" => Some("alloc::vec::Vec"),
            _ => None,
        };
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::parse_source_file;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingLoader {
        calls: AtomicUsize,
        map: BTreeMap<String, Arc<ModuleScopeSummary>>,
        children: BTreeMap<(String, String), Vec<Arc<ModuleScopeSummary>>>,
        roots: BTreeMap<String, Arc<ModuleScopeSummary>>,
    }

    impl ParentScopeLoader for CountingLoader {
        fn load_parent_scope(&self, scope_key: &str) -> Option<Arc<ModuleScopeSummary>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.map.get(scope_key).cloned()
        }

        fn load_child_scopes(
            &self,
            parent_scope_key: &str,
            child_mod_name: &str,
        ) -> Vec<Arc<ModuleScopeSummary>> {
            self.children
                .get(&(parent_scope_key.to_string(), child_mod_name.to_string()))
                .cloned()
                .unwrap_or_default()
        }

        fn load_crate_root_scope(&self, crate_root_key: &str) -> Option<Arc<ModuleScopeSummary>> {
            self.roots.get(crate_root_key).cloned()
        }
    }

    #[test]
    fn lazy_parent_loader_supports_inline_item_list_and_cycle_guard() {
        let parent_src = r#"
use std::time::Duration as OuterDur;
mod inner {
    use std::time::Duration as InnerDur;
    mod child;
}
"#;
        let child_src = r#"
use super::*;
fn test_fn() {
    let _ = InnerDur::from_secs(60);
    let _ = OuterDur::from_secs(60);
}
"#;
        let parent_parsed = parse_source_file(parent_src, RustEdition::Edition2021);
        let child_parsed = parse_source_file(child_src, RustEdition::Edition2021);

        let parent_root = summarize_source_file_scopes(&parent_parsed.root, "src/lib.rs", None);
        let declaring = parent_root
            .inline_children
            .get("inner")
            .cloned()
            .expect("must find inline `mod inner`'s ITEM_LIST scope");
        assert_eq!(declaring.scope_key, "src/lib.rs::inner");
        assert!(declaring.out_of_line_mods.contains("child"));

        let mut map = BTreeMap::new();
        map.insert("src/inner/child.rs".to_string(), declaring);
        let cyclic = Arc::new(ModuleScopeSummary {
            scope_key: "cycle_a".to_string(),
            bindings: BTreeMap::new(),
            local_globs: Vec::new(),
            has_glob_super: true,
            has_glob_other: false,
            inline_parent: None,
            external_parent_key: Some("cycle_a".to_string()),
            inline_children: BTreeMap::new(),
            out_of_line_mods: BTreeSet::new(),
        });
        map.insert("cycle_a".to_string(), cyclic);

        let loader = CountingLoader {
            calls: AtomicUsize::new(0),
            map,
            children: BTreeMap::new(),
            roots: BTreeMap::new(),
        };
        let child_scope =
            summarize_source_file_scopes(&child_parsed.root, "src/inner/child.rs", None);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2021);
        let call_exprs: Vec<SyntaxNode> = child_parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .collect();

        // `InnerDur::from_secs` resolves through `mod inner`'s `ITEM_LIST`.
        let p0 = call_exprs[0].first_child().unwrap();
        let (lc0, segs0) = extract_path_segments(&p0).unwrap();
        let res0 = resolve_path_at(
            lc0,
            &segs0,
            &p0,
            &child_scope,
            &EnvTier::Std,
            fctx.msrv,
            &fctx,
            &loader,
        );
        assert_eq!(
            res0,
            Res::Path("std::time::Duration::from_secs".to_string())
        );
        assert_eq!(loader.calls.load(Ordering::SeqCst), 1);

        // `OuterDur` is not in `mod inner`, and `mod inner` has no `use super::*`, so `OuterDur`
        // must not leak from `src/lib.rs`.
        let p1 = call_exprs[1].first_child().unwrap();
        let (lc1, segs1) = extract_path_segments(&p1).unwrap();
        let res1 = resolve_path_at(
            lc1,
            &segs1,
            &p1,
            &child_scope,
            &EnvTier::Std,
            fctx.msrv,
            &fctx,
            &loader,
        );
        assert_ne!(
            res1,
            Res::Path("std::time::Duration::from_secs".to_string())
        );

        // Verify cycle termination.
        let cyc_scope = summarize_source_file_scopes(
            &child_parsed.root,
            "cycle_start",
            Some("cycle_a".to_string()),
        );
        let res_cyc = resolve_path_at(
            lc0,
            &segs0,
            &p0,
            &cyc_scope,
            &EnvTier::Std,
            fctx.msrv,
            &fctx,
            &loader,
        );
        assert_eq!(res_cyc, Res::Unknown);
    }

    #[test]
    fn no_std_prelude_excludes_vec_and_conflicting_cfg_use_returns_unknown() {
        let src = r#"
#[cfg(unix)]
use std::time::Duration;
#[cfg(windows)]
use custom_crate::Duration;

fn check() {
    let _ = Vec::new();
    let _ = Duration::from_secs(60);
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2021);
        let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
        let mut fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2021);
        fctx.env_tier = EnvTier::NoStd { alloc: true };

        let calls: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .collect();
        let p_vec = calls[0].first_child().unwrap();
        let (lc_v, segs_v) = extract_path_segments(&p_vec).unwrap();
        let res_vec = resolve_path_at(
            lc_v,
            &segs_v,
            &p_vec,
            &scope,
            &fctx.env_tier,
            fctx.msrv,
            &fctx,
            &(),
        );
        assert_ne!(res_vec, Res::Path("alloc::vec::Vec::new".to_string()));

        let p_dur = calls[1].first_child().unwrap();
        let (lc_d, segs_d) = extract_path_segments(&p_dur).unwrap();
        let res_dur = resolve_path_at(
            lc_d,
            &segs_d,
            &p_dur,
            &scope,
            &fctx.env_tier,
            fctx.msrv,
            &fctx,
            &(),
        );
        assert_eq!(res_dur, Res::Unknown);
    }

    #[test]
    fn resolves_explicit_super_crate_self_imports() {
        let root_src = r#"
pub mod prelude {
    pub use core::time::Duration;
}
pub mod local_types {
    pub struct Duration;
}
pub mod sub;
"#;
        let sub_src = r#"
use super::prelude::Duration as SuperDur;
use crate::prelude::*;
use crate::local_types::Duration as LocalDur;

fn check() {
    let _ = SuperDur::from_secs(60);
    let _ = Duration::from_secs(60);
    let _ = LocalDur::from_secs(60);
    let _ = super::prelude::Duration::from_secs(60);
}
"#;
        let root_parsed = parse_source_file(root_src, RustEdition::Edition2021);
        let sub_parsed = parse_source_file(sub_src, RustEdition::Edition2021);
        let root_scope = summarize_source_file_scopes(&root_parsed.root, "src/lib.rs", None);

        let sub_scope = summarize_source_file_scopes(
            &sub_parsed.root,
            "src/sub.rs",
            Some("src/sub.rs".to_string()),
        );
        let mut map = BTreeMap::new();
        map.insert("src/sub.rs".to_string(), Arc::clone(&root_scope));
        let mut children = BTreeMap::new();
        children.insert(
            ("src/lib.rs".to_string(), "sub".to_string()),
            vec![Arc::clone(&sub_scope)],
        );
        let mut roots = BTreeMap::new();
        roots.insert("src/lib.rs".to_string(), Arc::clone(&root_scope));
        let loader = CountingLoader {
            calls: AtomicUsize::new(0),
            map,
            children,
            roots,
        };

        let mut fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2021);
        fctx.display_path = "src/sub.rs".to_string();
        fctx.crate_root_keys = vec!["src/lib.rs".to_string()];

        let calls: Vec<SyntaxNode> = sub_parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .collect();
        assert_eq!(calls.len(), 4);

        let resolve_call = |idx: usize| {
            let callee = calls[idx].first_child().unwrap();
            let (lc, segs) = extract_path_segments(&callee).unwrap();
            resolve_path_at(
                lc,
                &segs,
                &callee,
                &sub_scope,
                &EnvTier::Std,
                fctx.msrv,
                &fctx,
                &loader,
            )
        };

        assert_eq!(
            resolve_call(0),
            Res::Path("core::time::Duration::from_secs".to_string())
        );
        assert_eq!(
            resolve_call(1),
            Res::Path("core::time::Duration::from_secs".to_string())
        );
        assert_eq!(resolve_call(2), Res::Local);
        assert_eq!(
            resolve_call(3),
            Res::Path("core::time::Duration::from_secs".to_string())
        );
    }
}
