//! Scope-aware, `Send + Sync` import map, `(edition, env_tier)` prelude, and lazy `ParentScopeLoader`.

use crate::context::{EnvTier, FileContext, compact_attr_tokens};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::syntax_adapter::{RustEdition, SyntaxKind, SyntaxNode, strip_raw_ident};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Resolution outcome for a path expression/type at a specific AST location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Res {
    /// Resolved to an external/canonical crate path (e.g. `std::time::Duration`, `tokio::time::Duration`).
    Path(String),
    /// Defined locally in the current module/crate (`struct`, `fn`, `use crate::...`, `Self`, etc.).
    Local,
    /// Ambiguous due to a glob import (`use foo::*`), unresolved `use super::*`, or conflicting `#[cfg] use`.
    Unknown,
}

/// Compact, `Send + Sync` summary of item/import declarations in a module or block scope.
/// Replaces passing `!Send` `SyntaxNode` across threads (`design.md §4.6`, `Р2-6`).
#[derive(Debug, Clone)]
pub struct ModuleScopeSummary {
    /// Unique key identifying this module scope (for cycle detection on `use super::*` chains).
    pub scope_key: String,
    pub bindings: BTreeMap<String, ScopeBinding>,
    pub has_glob_super: bool,
    pub has_glob_other: bool,
    /// Enclosing lexical inline module (`mod outer { mod inner; }`) in the same file, if any.
    pub inline_parent: Option<Arc<ModuleScopeSummary>>,
    /// Key to pass to `ParentScopeLoader` when reaching file root with `use super::*`.
    pub external_parent_key: Option<String>,
    /// Child inline modules declared with `{ ... }` inside this scope: `mod_name -> summary`.
    pub inline_children: BTreeMap<String, Arc<ModuleScopeSummary>>,
    /// Out-of-line `mod child;` declarations inside this scope.
    pub out_of_line_mods: Vec<OutOfLineModDecl>,
}

#[derive(Debug, Clone)]
pub struct OutOfLineModDecl {
    pub name: String,
    pub path_attr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeBinding {
    /// `use some::path::Item;` or `extern crate foo as bar;`
    Use(String),
    /// `type Alias = some::Path;`
    TypeAlias(Vec<String>),
    /// Local `struct`, `enum`, `union`, `trait`, `fn`, `const`, `static`, `mod`, or non-path `type`.
    LocalDef,
    /// Multiple `#[cfg]`-guarded imports/items bind the same identifier to incompatible targets.
    AmbiguousCfg,
}

/// Thread-safe lazy loader for parent module scopes when `use super::*` is encountered (`T02`, `Р2-6`).
pub trait ParentScopeLoader: Send + Sync {
    /// Loads the parent `ModuleScopeSummary` for `scope_key` (which may represent an inline
    /// `ITEM_LIST` inside a parent file if `mod child;` was declared inside `mod inner { ... }`).
    fn load_parent_scope(&self, scope_key: &str) -> Option<Arc<ModuleScopeSummary>>;
}

impl ParentScopeLoader for () {
    fn load_parent_scope(&self, _scope_key: &str) -> Option<Arc<ModuleScopeSummary>> {
        None
    }
}

/// Extracts segment names of a path-like AST node (`NAME_REF`, `PATH`, `PATH_EXPR`, `PATH_TYPE`, `PATH_PAT`),
/// normalizing raw identifiers (`r#Duration` -> `Duration`) and dropping generic argument lists.
/// Returns `None` for type-anchored paths (`<T as Trait>::Assoc`).
pub fn extract_path_segments(node: &SyntaxNode) -> Option<(bool, Vec<String>)> {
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
pub fn summarize_source_file_scopes(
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
    // First construct this scope without inline children, then populate inline children pointing
    // to the parent scope so `use super::*` inside `mod inner { ... }` sees outer items.
    let base_arc = Arc::new(ModuleScopeSummary {
        scope_key: scope_key.clone(),
        bindings: raw.bindings.clone(),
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
            has_glob_super: raw.has_glob_super,
            has_glob_other: raw.has_glob_other,
            inline_parent,
            external_parent_key,
            inline_children,
            out_of_line_mods: raw.out_of_line_mods,
        })
    }
}

/// Finds the `ModuleScopeSummary` inside a parsed parent file that declares out-of-line `mod <child_mod>;`
/// (supporting `mod inner { mod child; }` and `mod child;` inside macro `TOKEN_TREE`s like `cfg_if!`).
pub fn find_declaring_scope_in_parent_file(
    parent_root: &SyntaxNode,
    parent_file_key: &str,
    parent_external_parent_key: Option<String>,
    child_mod_name: &str,
    child_rel_file_name: Option<&str>,
) -> Option<Arc<ModuleScopeSummary>> {
    let root_summary =
        summarize_source_file_scopes(parent_root, parent_file_key, parent_external_parent_key);
    find_declaring_in_summary(
        &root_summary,
        strip_raw_ident(child_mod_name),
        child_rel_file_name,
    )
}

fn find_declaring_in_summary(
    summary: &Arc<ModuleScopeSummary>,
    target_mod: &str,
    child_rel_file_name: Option<&str>,
) -> Option<Arc<ModuleScopeSummary>> {
    for decl in &summary.out_of_line_mods {
        if decl.name == target_mod {
            return Some(Arc::clone(summary));
        }
        if let (Some(attr_path), Some(file_name)) = (&decl.path_attr, child_rel_file_name)
            && attr_path.ends_with(file_name)
        {
            return Some(Arc::clone(summary));
        }
    }
    for child in summary.inline_children.values() {
        if let Some(found) = find_declaring_in_summary(child, target_mod, child_rel_file_name) {
            return Some(found);
        }
    }
    None
}

struct RawScannedScope {
    bindings: BTreeMap<String, ScopeBinding>,
    has_glob_super: bool,
    has_glob_other: bool,
    inline_mods: Vec<(String, SyntaxNode)>,
    out_of_line_mods: Vec<OutOfLineModDecl>,
}

fn scan_scope_node(container: &SyntaxNode) -> RawScannedScope {
    let mut per_name: BTreeMap<String, Vec<(bool, ScopeBinding)>> = BTreeMap::new();
    let mut has_glob_super = false;
    let mut has_glob_other = false;
    let mut inline_mods = Vec::new();
    let mut out_of_line_mods = Vec::new();

    for item in container.children() {
        let is_cfg = item_has_cfg_guard(&item);
        match item.kind() {
            SyntaxKind::USE => {
                if let Some(tree) = item.children().find(|c| c.kind() == SyntaxKind::USE_TREE) {
                    collect_use_tree(
                        &tree,
                        "",
                        is_cfg,
                        &mut per_name,
                        &mut has_glob_super,
                        &mut has_glob_other,
                    );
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
                            r.children()
                                .find(|c| c.kind() == SyntaxKind::NAME)
                                .and_then(|n| n.first_token())
                        })
                        .map(|t| strip_raw_ident(t.text()).to_string())
                        .unwrap_or_else(|| orig.clone());
                    if visible != "_" {
                        per_name
                            .entry(visible)
                            .or_default()
                            .push((is_cfg, ScopeBinding::Use(orig)));
                    }
                }
            }
            SyntaxKind::MODULE => {
                if let Some(mod_name) = item_defined_name(&item) {
                    per_name
                        .entry(mod_name.clone())
                        .or_default()
                        .push((is_cfg, ScopeBinding::LocalDef));
                    if let Some(item_list) =
                        item.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                    {
                        inline_mods.push((mod_name, item_list));
                    } else {
                        let path_attr = extract_path_attr(&item);
                        out_of_line_mods.push(OutOfLineModDecl {
                            name: mod_name,
                            path_attr,
                        });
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
                    per_name.entry(name).or_default().push((is_cfg, binding));
                }
            }
            SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::UNION
            | SyntaxKind::TRAIT
            | SyntaxKind::CONST
            | SyntaxKind::STATIC
            | SyntaxKind::FN
            | SyntaxKind::MACRO_RULES
            | SyntaxKind::MACRO_DEF => {
                if let Some(name) = item_defined_name(&item) {
                    per_name
                        .entry(name)
                        .or_default()
                        .push((is_cfg, ScopeBinding::LocalDef));
                }
            }
            SyntaxKind::MACRO_CALL => {
                // Detect `mod child;` inside macro invocations such as `cfg_if! { if ... { mod child; } }`
                collect_macro_call_mod_decls(&item, &mut out_of_line_mods);
            }
            _ => {}
        }
    }

    let mut bindings = BTreeMap::new();
    let reexports = ReexportsTable::builtin();
    for (name, candidates) in per_name {
        bindings.insert(name, merge_scope_candidates(candidates, reexports));
    }

    RawScannedScope {
        bindings,
        has_glob_super,
        has_glob_other,
        inline_mods,
        out_of_line_mods,
    }
}

fn merge_scope_candidates(
    candidates: Vec<(bool, ScopeBinding)>,
    reexports: &ReexportsTable,
) -> ScopeBinding {
    // Check if all candidates (whether cfg or not) agree on the same effective target!
    if candidates.len() == 1 {
        let (is_cfg, only) = candidates.into_iter().next().unwrap();
        // A single `#[cfg]`-guarded local definition could shadow an outer import only on one platform,
        // whereas a single `#[cfg]`-guarded `use std::time::Duration` when nothing else binds `Duration`
        // either resolves to `Duration` (when cfg is active) or wouldn't compile if `Duration` were used
        // outside that cfg unless prelude/glob supplies it!
        if is_cfg && matches!(only, ScopeBinding::LocalDef) {
            return ScopeBinding::AmbiguousCfg;
        }
        return only;
    }

    // Multiple bindings for the same identifier in the same scope:
    // If there is an unconditional local def alongside an unconditional use (e.g. value + type namespace,
    // like `fn Duration()` + `struct Duration`), prefer `LocalDef` unless they are compatible `Use`s.
    let first_canon = canonical_binding_key(&candidates[0].1, reexports);
    let all_same = first_canon.is_some()
        && candidates
            .iter()
            .all(|(_, b)| canonical_binding_key(b, reexports) == first_canon);
    if all_same {
        return candidates.into_iter().next().unwrap().1;
    }

    let any_cfg = candidates.iter().any(|(is_cfg, _)| *is_cfg);
    if any_cfg {
        ScopeBinding::AmbiguousCfg
    } else {
        // Unconditional shadowing/namespace collision in same scope: local definition wins conservatively.
        for (_, b) in &candidates {
            if matches!(b, ScopeBinding::LocalDef) {
                return ScopeBinding::LocalDef;
            }
        }
        candidates.into_iter().last().unwrap().1
    }
}

fn canonical_binding_key(b: &ScopeBinding, reexports: &ReexportsTable) -> Option<String> {
    match b {
        ScopeBinding::Use(p) => Some(reexports.canonicalize_path(p)),
        ScopeBinding::TypeAlias(segs) => Some(reexports.canonicalize_path(&segs.join("::"))),
        ScopeBinding::LocalDef | ScopeBinding::AmbiguousCfg => None,
    }
}

fn collect_use_tree(
    tree: &SyntaxNode,
    prefix: &str,
    is_cfg: bool,
    out: &mut BTreeMap<String, Vec<(bool, ScopeBinding)>>,
    has_glob_super: &mut bool,
    has_glob_other: &mut bool,
) {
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
            collect_use_tree(
                &child,
                &next_prefix,
                is_cfg,
                out,
                has_glob_super,
                has_glob_other,
            );
        }
        return;
    }

    if tree
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::STAR)
    {
        if full == ["super"] {
            *has_glob_super = true;
        } else {
            *has_glob_other = true;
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
            // `as _` has `UNDERSCORE` token; `as Alias` has `NAME` child.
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
        out.entry(vis.to_string())
            .or_default()
            .push((is_cfg, ScopeBinding::Use(full.join("::"))));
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

fn extract_path_attr(item: &SyntaxNode) -> Option<String> {
    for attr in item.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
        let compact = compact_attr_tokens(&attr);
        // Either `#[path="foo.rs"]` or `#[cfg_attr(...,path="foo.rs")]`
        if let Some(idx) = compact.find("path=\"") {
            let rest = &compact[idx + 6..];
            if let Some(end) = rest.find('"') {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

fn collect_macro_call_mod_decls(macro_call: &SyntaxNode, out: &mut Vec<OutOfLineModDecl>) {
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
            out.push(OutOfLineModDecl {
                name: strip_raw_ident(win[1].text()).to_string(),
                path_attr: None,
            });
        }
    }
}

/// Resolves a segmented path at `at_main_node` inside the file's syntax tree, using
/// `file_scope` (the file's pre-built `ModuleScopeSummary`), `effective_env_tier`,
/// `effective_msrv`, `file_ctx`, and lazy `parent_loader` (queried ONLY when `use super::*`
/// is active and `first` did not resolve locally).
#[allow(clippy::too_many_arguments)]
pub fn resolve_path_at(
    leading_coloncolon: bool,
    segs: &[String],
    at_main_node: &SyntaxNode,
    file_scope: &Arc<ModuleScopeSummary>,
    effective_env_tier: &EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &FileContext,
    parent_loader: &dyn ParentScopeLoader,
) -> Res {
    resolve_path_with_depth(
        leading_coloncolon,
        segs,
        at_main_node,
        file_scope,
        effective_env_tier,
        effective_msrv,
        file_ctx,
        parent_loader,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_path_with_depth(
    leading_coloncolon: bool,
    segs: &[String],
    at_main_node: &SyntaxNode,
    file_scope: &Arc<ModuleScopeSummary>,
    effective_env_tier: &EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &FileContext,
    parent_loader: &dyn ParentScopeLoader,
    alias_depth: usize,
) -> Res {
    if alias_depth > 8 {
        return Res::Local;
    }
    let Some(first) = segs.first() else {
        return Res::Local;
    };
    let rest = &segs[1..];

    if matches!(first.as_str(), "crate" | "self" | "super" | "Self") {
        return Res::Local;
    }

    // Explicit `::crate_name::...` in Edition 2018+ bypasses local scopes and names an external crate.
    if leading_coloncolon && file_ctx.edition >= RustEdition::Edition2018 {
        return Res::Path(apply_dep_rename(first, rest, &file_ctx.dep_renames));
    }

    if matches!(first.as_str(), "std" | "core" | "alloc") && segs.len() >= 2 {
        return Res::Path(segs.join("::"));
    }

    let mut unknown = false;
    let mut shadowed_by_block_glob = false;

    // Step 1: Walk enclosing `STMT_LIST` blocks and locate the innermost module (`ITEM_LIST` or `SOURCE_FILE`).
    let mut enclosing_module_chain: Vec<String> = Vec::new();
    let mut block_scopes: Vec<SyntaxNode> = Vec::new();
    let mut hit_module = false;

    for anc in at_main_node.ancestors() {
        match anc.kind() {
            SyntaxKind::STMT_LIST if !hit_module => {
                block_scopes.push(anc);
            }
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

    // Check local `STMT_LIST` blocks from innermost to outermost before hitting module scope.
    for block in &block_scopes {
        let block_raw = scan_scope_node(block);
        if let Some(binding) = block_raw.bindings.get(first) {
            if shadowed_by_block_glob {
                return Res::Unknown;
            }
            return finish_binding(
                binding,
                rest,
                at_main_node,
                file_scope,
                effective_env_tier,
                effective_msrv,
                file_ctx,
                parent_loader,
                alias_depth,
            );
        }
        unknown |= block_raw.has_glob_other || block_raw.has_glob_super;
        shadowed_by_block_glob |= block_raw.has_glob_other || block_raw.has_glob_super;
    }

    // Also check if `first` is shadowed by a generic type parameter `T` on an enclosing `fn`/`impl`/`trait`/`struct`/`enum`!
    if (rest.is_empty() || segs.len() <= 2) && is_shadowed_by_type_param(at_main_node, first) {
        return Res::Local;
    }

    // Step 2: Locate the starting `ModuleScopeSummary` corresponding to `enclosing_module_chain`.
    let mut curr_mod: Option<Arc<ModuleScopeSummary>> = Some(Arc::clone(file_scope));
    for mod_name in &enclosing_module_chain {
        curr_mod = curr_mod.and_then(|m| m.inline_children.get(mod_name).cloned());
    }

    // Step 3: Walk `ModuleScopeSummary` chain (`use super::*` across inline parents and lazy `ParentScopeLoader`)
    // with cycle protection!
    let mut visited_keys: BTreeSet<String> = BTreeSet::new();
    while let Some(mod_scope) = curr_mod {
        if !visited_keys.insert(mod_scope.scope_key.clone()) {
            // Cycle in `use super::*`! Stop cleanly and degrade to `Unknown`.
            unknown = true;
            break;
        }

        if let Some(binding) = mod_scope.bindings.get(first) {
            if shadowed_by_block_glob {
                return Res::Unknown;
            }
            return finish_binding(
                binding,
                rest,
                at_main_node,
                file_scope,
                effective_env_tier,
                effective_msrv,
                file_ctx,
                parent_loader,
                alias_depth,
            );
        }

        unknown |= mod_scope.has_glob_other;

        if mod_scope.has_glob_super {
            if let Some(ref inline_par) = mod_scope.inline_parent {
                curr_mod = Some(Arc::clone(inline_par));
                continue;
            }
            // Reached file root with `use super::*`: lazily query `ParentScopeLoader`!
            let lookup_key = mod_scope
                .external_parent_key
                .as_deref()
                .unwrap_or(&mod_scope.scope_key);
            if let Some(ext_parent) = parent_loader.load_parent_scope(lookup_key) {
                curr_mod = Some(ext_parent);
                continue;
            } else {
                unknown = true;
                break;
            }
        } else {
            // Without `use super::*`, Rust modules do not inherit parent module items.
            break;
        }
    }

    if unknown {
        return Res::Unknown;
    }

    // Step 4: Check prelude for `(file_ctx.edition, effective_env_tier, effective_msrv)`.
    if let Some(prelude_path) =
        lookup_prelude_item(first, file_ctx.edition, effective_env_tier, effective_msrv)
    {
        let mut full = prelude_path.to_string();
        for seg in rest {
            full.push_str("::");
            full.push_str(seg);
        }
        return Res::Path(full);
    }

    // Step 5: In Edition 2018+, an unshadowed multi-segment path `crate_name::...` names an external crate.
    if file_ctx.edition >= RustEdition::Edition2018 && !rest.is_empty() {
        return Res::Path(apply_dep_rename(first, rest, &file_ctx.dep_renames));
    }

    // A bare single-segment identifier not in scope or prelude cannot resolve to an imported item.
    Res::Local
}

#[allow(clippy::too_many_arguments)]
fn finish_binding(
    binding: &ScopeBinding,
    rest: &[String],
    at_main_node: &SyntaxNode,
    file_scope: &Arc<ModuleScopeSummary>,
    effective_env_tier: &EnvTier,
    effective_msrv: RustMinorVersion,
    file_ctx: &FileContext,
    parent_loader: &dyn ParentScopeLoader,
    alias_depth: usize,
) -> Res {
    match binding {
        ScopeBinding::LocalDef => Res::Local,
        ScopeBinding::AmbiguousCfg => Res::Unknown,
        ScopeBinding::Use(base) => {
            let mut base_segs = base.split("::");
            let Some(head) = base_segs.next() else {
                return Res::Local;
            };
            if matches!(head, "crate" | "self" | "super") {
                return Res::Local;
            }
            let tail: Vec<String> = base_segs
                .map(str::to_string)
                .chain(rest.iter().cloned())
                .collect();
            Res::Path(apply_dep_rename(head, &tail, &file_ctx.dep_renames))
        }
        ScopeBinding::TypeAlias(alias_segs) => {
            if alias_segs.is_empty() {
                return Res::Local;
            }
            let mut combined = alias_segs.clone();
            combined.extend(rest.iter().cloned());
            resolve_path_with_depth(
                false,
                &combined,
                at_main_node,
                file_scope,
                effective_env_tier,
                effective_msrv,
                file_ctx,
                parent_loader,
                alias_depth + 1,
            )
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

/// Exact Rust standard/core prelude table parameterized by `(edition, env_tier, msrv)`
/// (`library/core/src/prelude/` and `library/std/src/prelude/v1.rs`).
pub fn lookup_prelude_item(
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

    // 4. `std::prelude::v1` (ONLY when `std` prelude is active, NOT in `#![no_std]` even with `alloc`!)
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
    }

    impl ParentScopeLoader for CountingLoader {
        fn load_parent_scope(&self, scope_key: &str) -> Option<Arc<ModuleScopeSummary>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.map.get(scope_key).cloned()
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

        let declaring = find_declaring_scope_in_parent_file(
            &parent_parsed.root,
            "src/lib.rs",
            None,
            "child",
            None,
        )
        .expect("must find inline `mod inner`'s ITEM_LIST scope");
        assert_eq!(declaring.scope_key, "src/lib.rs::inner");

        let mut map = BTreeMap::new();
        map.insert("src/inner/child.rs".to_string(), declaring);
        // Also test cycle safety on an artificial self-cycle:
        let cyclic = Arc::new(ModuleScopeSummary {
            scope_key: "cycle_a".to_string(),
            bindings: BTreeMap::new(),
            has_glob_super: true,
            has_glob_other: false,
            inline_parent: None,
            external_parent_key: Some("cycle_a".to_string()),
            inline_children: BTreeMap::new(),
            out_of_line_mods: Vec::new(),
        });
        map.insert("cycle_a".to_string(), cyclic);

        let loader = CountingLoader {
            calls: AtomicUsize::new(0),
            map,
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

        // `InnerDur::from_secs` resolves through `mod inner`'s `ITEM_LIST`!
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

        // `OuterDur` is NOT in `mod inner`, and `mod inner` has NO `use super::*`, so `OuterDur`
        // must NOT leak from `src/lib.rs`!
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

        // Verify cycle termination:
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
        // Even with `alloc: true`, `#![no_std]` uses `core::prelude`, where `Vec` is NOT in scope!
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
        // Conflicting `#[cfg] use` in same scope -> `Res::Unknown` (`check`)!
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
}
