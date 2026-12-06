//! Scope-aware, `Send + Sync` import map, `(edition, env_tier)` prelude, and lazy `ParentScopeLoader`.

mod resolve;

#[cfg(test)]
use resolve::resolve_path_at;
pub(crate) use resolve::{
    apply_dep_rename, resolve_path_at_in_context_with_prefix, stmt_list_has_opaque_sibling_macro,
    stmt_list_has_scope_items,
};

use crate::context::EnvTier;
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::syntax_adapter::{
    RustEdition, SyntaxKind, SyntaxNode, non_noise_tokens, strip_raw_ident,
};
use rustc_hash::{FxHashMap, FxHashSet};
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
    pub(crate) scope_key: String,
    pub(crate) bindings: FxHashMap<String, ScopeBinding>,
    /// Binding names in `bindings` whose declaration(s) are `#[cfg]`/`#[rustversion]`-guarded.
    pub(crate) cfg_guarded_bindings: FxHashSet<String>,
    /// Local module-relative glob imports (`use super::super::*;`, `use crate::prelude::*;`, `use self::sub::*;`).
    pub(crate) local_globs: Vec<Vec<String>>,
    /// Unanchored sibling/child module glob imports (`use unit::*;`, `use sub::inner::*;`) where the
    /// leading segment resolves to a local module in this scope (disambiguated against `known_deps` at resolve time).
    pub(crate) bare_local_globs: Vec<Vec<String>>,
    pub(crate) has_glob_super: bool,
    /// True iff `use super::*;` appears without an enclosing `#[cfg]`/`#[rustversion]` attribute.
    pub(crate) has_unconditional_glob_super: bool,
    pub(crate) has_glob_other: bool,
    /// Enclosing lexical inline module (`mod outer { mod inner; }`) in the same file, if any.
    pub(crate) inline_parent: Option<Arc<ModuleScopeSummary>>,
    /// Key to pass to `ParentScopeLoader` when reaching file root with `use super::*`.
    pub(crate) external_parent_key: Option<String>,
    /// Child inline modules declared with `{ ... }` inside this scope: `mod_name -> summary`.
    pub(crate) inline_children: FxHashMap<String, Arc<ModuleScopeSummary>>,
    /// Out-of-line `mod child;` module names declared inside this scope (including inside macros like `cfg_if!`).
    pub(crate) out_of_line_mods: FxHashSet<String>,
    /// True when `#![no_implicit_prelude]` / `#[no_implicit_prelude]` is active on this scope or an inline ancestor.
    pub(crate) has_no_implicit_prelude: bool,
    /// True when this scope directly contains an opaque macro invocation (e.g. `def_items!();`)
    /// that could expand to item/type/module declarations shadowing outer or prelude bindings.
    pub(crate) has_opaque_item_macro: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScopeBinding {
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

    /// Returns an already-cached root `ModuleScopeSummary` for `display_path` without disk I/O
    /// or re-parsing (e.g. precomputed during module-tree discovery).
    fn get_cached_file_scope(&self, _display_path: &str) -> Option<Arc<ModuleScopeSummary>> {
        None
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
    build_scope_summary_recursive(
        root,
        file_scope_key.to_string(),
        None,
        external_parent_key,
        false,
    )
}

pub(super) fn build_scope_summary_recursive(
    container: &SyntaxNode,
    scope_key: String,
    inline_parent: Option<Arc<ModuleScopeSummary>>,
    external_parent_key: Option<String>,
    forced_no_implicit_prelude: bool,
) -> Arc<ModuleScopeSummary> {
    let raw = scan_scope_node(container);
    let has_no_implicit_prelude = forced_no_implicit_prelude
        || raw.has_no_implicit_prelude
        || inline_parent
            .as_ref()
            .is_some_and(|p| p.has_no_implicit_prelude);
    if raw.inline_mods.is_empty() {
        return Arc::new(ModuleScopeSummary {
            scope_key,
            bindings: raw.bindings,
            cfg_guarded_bindings: raw.cfg_guarded_bindings,
            local_globs: raw.local_globs,
            bare_local_globs: raw.bare_local_globs,
            has_glob_super: raw.has_glob_super,
            has_unconditional_glob_super: raw.has_unconditional_glob_super,
            has_glob_other: raw.has_glob_other,
            inline_parent,
            external_parent_key,
            inline_children: FxHashMap::default(),
            out_of_line_mods: raw.out_of_line_mods,
            has_no_implicit_prelude,
            has_opaque_item_macro: raw.has_opaque_item_macro,
        });
    }

    // Construct this scope before inline children so `use super::*` inside `mod inner { ... }`
    // points back to the enclosing module's bindings.
    let base_arc = Arc::new(ModuleScopeSummary {
        scope_key: scope_key.clone(),
        bindings: raw.bindings.clone(),
        cfg_guarded_bindings: raw.cfg_guarded_bindings.clone(),
        local_globs: raw.local_globs.clone(),
        bare_local_globs: raw.bare_local_globs.clone(),
        has_glob_super: raw.has_glob_super,
        has_unconditional_glob_super: raw.has_unconditional_glob_super,
        has_glob_other: raw.has_glob_other,
        inline_parent: inline_parent.clone(),
        external_parent_key: external_parent_key.clone(),
        inline_children: FxHashMap::default(),
        out_of_line_mods: raw.out_of_line_mods.clone(),
        has_no_implicit_prelude,
        has_opaque_item_macro: raw.has_opaque_item_macro,
    });

    let mut inline_children = FxHashMap::default();
    for (mod_name, item_list_node, mod_no_implicit_prelude) in raw.inline_mods {
        let child_key = format!("{scope_key}::{mod_name}");
        let child_summary = build_scope_summary_recursive(
            &item_list_node,
            child_key,
            Some(Arc::clone(&base_arc)),
            None,
            mod_no_implicit_prelude,
        );
        inline_children.insert(mod_name, child_summary);
    }

    Arc::new(ModuleScopeSummary {
        scope_key,
        bindings: raw.bindings,
        cfg_guarded_bindings: raw.cfg_guarded_bindings,
        local_globs: raw.local_globs,
        bare_local_globs: raw.bare_local_globs,
        has_glob_super: raw.has_glob_super,
        has_unconditional_glob_super: raw.has_unconditional_glob_super,
        has_glob_other: raw.has_glob_other,
        inline_parent,
        external_parent_key,
        inline_children,
        out_of_line_mods: raw.out_of_line_mods,
        has_no_implicit_prelude,
        has_opaque_item_macro: raw.has_opaque_item_macro,
    })
}

struct RawScannedScope {
    bindings: FxHashMap<String, ScopeBinding>,
    cfg_guarded_bindings: FxHashSet<String>,
    local_globs: Vec<Vec<String>>,
    bare_local_globs: Vec<Vec<String>>,
    has_glob_super: bool,
    has_unconditional_glob_super: bool,
    has_glob_other: bool,
    inline_mods: Vec<(String, SyntaxNode, bool)>,
    out_of_line_mods: FxHashSet<String>,
    has_no_implicit_prelude: bool,
    has_opaque_item_macro: bool,
}

#[derive(Default)]
struct ScopeCollector {
    per_name: FxHashMap<String, Vec<(bool, ScopeBinding)>>,
    local_globs: Vec<Vec<String>>,
    bare_globs: Vec<Vec<String>>,
    has_glob_super: bool,
    has_unconditional_glob_super: bool,
    has_glob_other: bool,
    inline_mods: Vec<(String, SyntaxNode, bool)>,
    out_of_line_mods: FxHashSet<String>,
    has_no_implicit_prelude: bool,
    has_opaque_item_macro: bool,
    known_bare_macro_calls: Vec<String>,
}

impl ScopeCollector {
    fn collect_use_tree(
        &mut self,
        tree: &SyntaxNode,
        prefix: &str,
        prefix_leading_cc: bool,
        is_cfg: bool,
    ) {
        let is_cfg = is_cfg || item_has_cfg_guard(tree);
        let (tree_leading_cc, segs) = tree
            .children()
            .find(|c| c.kind() == SyntaxKind::PATH)
            .and_then(|p| extract_path_segments(&p))
            .unwrap_or_default();
        let full_leading_cc = prefix_leading_cc || (prefix.is_empty() && tree_leading_cc);

        let mut full: Vec<&str> = prefix.split("::").filter(|s| !s.is_empty()).collect();
        full.extend(segs.iter().map(String::as_str));

        if let Some(list) = tree
            .children()
            .find(|c| c.kind() == SyntaxKind::USE_TREE_LIST)
        {
            let next_prefix = full.join("::");
            for child in list.children().filter(|c| c.kind() == SyntaxKind::USE_TREE) {
                self.collect_use_tree(&child, &next_prefix, full_leading_cc, is_cfg);
            }
            return;
        }

        if tree
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::STAR)
        {
            if !full_leading_cc && full == ["super"] {
                self.has_glob_super = true;
                if !is_cfg {
                    self.has_unconditional_glob_super = true;
                }
            } else if !full_leading_cc
                && !full.is_empty()
                && matches!(full[0], "crate" | "self" | "super")
            {
                let path_vec: Vec<String> = full.iter().map(|s| (*s).to_string()).collect();
                if !self.local_globs.contains(&path_vec) {
                    self.local_globs.push(path_vec);
                }
            } else if !full_leading_cc
                && !full.is_empty()
                && !matches!(full[0], "std" | "core" | "alloc")
            {
                let path_vec: Vec<String> = full.iter().map(|s| (*s).to_string()).collect();
                if !self.bare_globs.contains(&path_vec) {
                    self.bare_globs.push(path_vec);
                }
            } else {
                self.has_glob_other = true;
            }
            return;
        }

        if full.last() == Some(&"self") {
            full.pop();
        }
        let rename = extract_rename(tree);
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

fn extract_rename(node: &SyntaxNode) -> Option<String> {
    let r = node.children().find(|c| c.kind() == SyntaxKind::RENAME)?;
    if r.children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::UNDERSCORE)
    {
        Some("_".to_string())
    } else {
        item_defined_name(&r)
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
                    col.collect_use_tree(&tree, "", false, is_cfg);
                }
            }
            SyntaxKind::EXTERN_CRATE => {
                if let Some(orig) = item
                    .children()
                    .find(|c| c.kind() == SyntaxKind::NAME_REF)
                    .and_then(|n| n.first_token())
                    .map(|t| strip_raw_ident(t.text()).to_string())
                {
                    let visible = extract_rename(&item).unwrap_or_else(|| orig.clone());
                    if visible != "_" {
                        col.per_name
                            .entry(visible)
                            .or_default()
                            .push((is_cfg, ScopeBinding::Use(orig)));
                    }
                }
            }
            SyntaxKind::ATTR => {
                if attr_is_no_implicit_prelude(&item) {
                    col.has_no_implicit_prelude = true;
                }
            }
            SyntaxKind::MODULE => {
                if let Some(mod_name) = item_defined_name(&item) {
                    col.per_name
                        .entry(mod_name.clone())
                        .or_default()
                        .push((is_cfg, ScopeBinding::Module));
                    let mod_no_implicit_prelude = item
                        .children()
                        .filter(|c| c.kind() == SyntaxKind::ATTR)
                        .any(|a| attr_is_no_implicit_prelude(&a));
                    if let Some(item_list) =
                        item.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                    {
                        col.inline_mods
                            .push((mod_name, item_list, mod_no_implicit_prelude));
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
                record_scope_macro_call(&item, &mut col);
            }
            SyntaxKind::EXPR_STMT => {
                if let Some(mc) = item
                    .children()
                    .find(|c| c.kind() == SyntaxKind::MACRO_EXPR)
                    .and_then(|me| me.children().find(|c| c.kind() == SyntaxKind::MACRO_CALL))
                {
                    record_scope_macro_call(&mc, &mut col);
                }
            }
            _ => {}
        }
    }

    let mut bindings = FxHashMap::default();
    let mut cfg_guarded_bindings = FxHashSet::default();
    for (name, candidates) in col.per_name {
        if candidates.iter().all(|(is_cfg, _)| *is_cfg) {
            cfg_guarded_bindings.insert(name.clone());
        }
        bindings.insert(name, merge_scope_candidates(candidates, reexports));
    }

    if !col.has_opaque_item_macro
        && col
            .known_bare_macro_calls
            .iter()
            .any(|name| bindings.contains_key(name))
    {
        col.has_opaque_item_macro = true;
    }

    let mut bare_local_globs = Vec::new();
    for bare_glob in col.bare_globs {
        let head = &bare_glob[0];
        let is_local_mod = matches!(bindings.get(head), Some(ScopeBinding::Module))
            || col.out_of_line_mods.contains(head);
        if is_local_mod {
            if !bare_local_globs.contains(&bare_glob) {
                bare_local_globs.push(bare_glob);
            }
        } else {
            col.has_glob_other = true;
        }
    }

    RawScannedScope {
        bindings,
        cfg_guarded_bindings,
        local_globs: col.local_globs,
        bare_local_globs,
        has_glob_super: col.has_glob_super,
        has_unconditional_glob_super: col.has_unconditional_glob_super,
        has_glob_other: col.has_glob_other,
        inline_mods: col.inline_mods,
        out_of_line_mods: col.out_of_line_mods,
        has_no_implicit_prelude: col.has_no_implicit_prelude,
        has_opaque_item_macro: col.has_opaque_item_macro,
    }
}

/// Classifies whether a statement/item-position `MACRO_CALL` could define shadowing types/modules/uses.
/// Returns `None` for qualified known non-item macros (e.g. `std::assert_eq!`, `tracing::info!`),
/// `Some(Some(bare))` for unqualified known non-item macros (opaque only if `bare` is locally shadowed),
/// and `Some(None)` for all other (potentially item-defining) macros.
pub(super) fn classify_scope_macro_call(mc: &SyntaxNode) -> Option<Option<String>> {
    const KNOWN_NON_ITEM_MACROS: &[&str] = &[
        "assert",
        "assert_eq",
        "assert_ne",
        "debug_assert",
        "debug_assert_eq",
        "debug_assert_ne",
        "println",
        "eprintln",
        "print",
        "eprint",
        "write",
        "writeln",
        "format",
        "format_args",
        "panic",
        "todo",
        "unimplemented",
        "unreachable",
        "dbg",
        "vec",
        "matches",
        "cfg",
        "compile_error",
        "env",
        "option_env",
        "concat",
        "stringify",
        "include_str",
        "include_bytes",
        "file",
        "line",
        "column",
        "module_path",
        "pin",
        "pin_mut",
        "thread_local",
        "lazy_static",
        "proptest",
        "assert_matches",
    ];
    const KNOWN_LOGGING_CRATES: &[&str] = &["tracing", "log", "slog", "defmt"];
    const KNOWN_LOGGING_MACROS: &[&str] = &[
        "trace",
        "debug",
        "info",
        "warn",
        "error",
        "event",
        "span",
        "trace_span",
        "debug_span",
        "info_span",
        "warn_span",
        "error_span",
        "log",
    ];

    let path = mc.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    let (lc, segs) = extract_path_segments(&path)?;
    match segs.as_slice() {
        [bare] if !lc => {
            if KNOWN_NON_ITEM_MACROS.contains(&bare.as_str())
                || KNOWN_LOGGING_MACROS.contains(&bare.as_str())
            {
                Some(Some(bare.clone()))
            } else {
                Some(None)
            }
        }
        [root, leaf]
            if matches!(root.as_str(), "std" | "core" | "alloc")
                && KNOWN_NON_ITEM_MACROS.contains(&leaf.as_str()) =>
        {
            None
        }
        [root, leaf]
            if matches!(
                (root.as_str(), leaf.as_str()),
                ("lazy_static", "lazy_static")
                    | ("proptest", "proptest")
                    | ("assert_matches", "assert_matches")
                    | ("tokio", "pin")
                    | ("futures", "pin_mut")
                    | ("pin_utils", "pin_mut")
                    | (
                        "scopeguard",
                        "defer" | "defer_on_success" | "defer_on_unwind"
                    )
            ) =>
        {
            None
        }
        [root, leaf]
            if KNOWN_LOGGING_CRATES.contains(&root.as_str())
                && KNOWN_LOGGING_MACROS.contains(&leaf.as_str()) =>
        {
            None
        }
        _ => Some(None),
    }
}

fn record_scope_macro_call(mc: &SyntaxNode, col: &mut ScopeCollector) {
    match classify_scope_macro_call(mc) {
        None => {}
        Some(None) => col.has_opaque_item_macro = true,
        Some(Some(bare)) => col.known_bare_macro_calls.push(bare),
    }
}

fn attr_is_no_implicit_prelude(attr: &SyntaxNode) -> bool {
    let mut toks = non_noise_tokens(attr);
    if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::POUND) {
        return false;
    }
    let Some(t1) = toks.next() else {
        return false;
    };
    let after_lbrack = if t1.kind() == SyntaxKind::BANG {
        if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::L_BRACK) {
            return false;
        }
        toks.next()
    } else if t1.kind() == SyntaxKind::L_BRACK {
        toks.next()
    } else {
        return false;
    };
    let Some(name_tok) = after_lbrack else {
        return false;
    };
    strip_raw_ident(name_tok.text()) == "no_implicit_prelude"
        && toks.next().is_some_and(|t| t.kind() == SyntaxKind::R_BRACK)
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

pub(super) fn item_defined_name(item: &SyntaxNode) -> Option<String> {
    item.children()
        .find(|c| c.kind() == SyntaxKind::NAME)
        .and_then(|n| n.first_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
}

fn item_has_cfg_guard(node: &SyntaxNode) -> bool {
    node.children()
        .filter(|c| c.kind() == SyntaxKind::ATTR)
        .any(|attr| {
            let mut toks = non_noise_tokens(&attr);
            let Some(t0) = toks.next() else {
                return false;
            };
            let Some(t1) = toks.next() else {
                return false;
            };
            let Some(t2) = toks.next() else {
                return false;
            };
            if t0.kind() != SyntaxKind::POUND || t1.kind() != SyntaxKind::L_BRACK {
                return false;
            }
            let head = strip_raw_ident(t2.text());
            if head == "cfg" {
                toks.next()
                    .is_some_and(|t3| t3.kind() == SyntaxKind::L_PAREN)
            } else if head == "rustversion" {
                toks.next()
                    .is_some_and(|t3| t3.kind() == SyntaxKind::COLON2)
            } else {
                false
            }
        })
}

fn collect_macro_call_mod_decls(macro_call: &SyntaxNode, out: &mut FxHashSet<String>) {
    let Some(tt) = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
    else {
        return;
    };
    let mut prev2: Option<SyntaxKind> = None;
    let mut prev1: Option<crate::syntax_adapter::SyntaxToken> = None;
    for el in tt.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        if tok.kind().is_trivia() {
            continue;
        }
        if tok.kind() == SyntaxKind::SEMICOLON
            && prev2 == Some(SyntaxKind::MOD_KW)
            && let Some(ref name_tok) = prev1
            && name_tok.kind() == SyntaxKind::IDENT
        {
            out.insert(strip_raw_ident(name_tok.text()).to_string());
        }
        prev2 = prev1.as_ref().map(|t| t.kind());
        prev1 = Some(tok);
    }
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
    use crate::context::FileContext;
    use crate::syntax_adapter::parse_source_file;
    use std::collections::BTreeMap;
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
            bindings: FxHashMap::default(),
            cfg_guarded_bindings: FxHashSet::default(),
            local_globs: Vec::new(),
            bare_local_globs: Vec::new(),
            has_glob_super: true,
            has_unconditional_glob_super: true,
            has_glob_other: false,
            inline_parent: None,
            external_parent_key: Some("cycle_a".to_string()),
            inline_children: FxHashMap::default(),
            out_of_line_mods: FxHashSet::default(),
            has_no_implicit_prelude: false,
            has_opaque_item_macro: false,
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
        fctx.crate_root_keys = Arc::new(vec!["src/lib.rs".to_string()]);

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

    #[test]
    fn unconditional_super_glob_resolves_alongside_external_glob_while_cfg_super_stays_unknown() {
        let src = r#"
use std::time::Duration;
#[cfg(unix)]
use std::num::NonZeroU32;

mod tests {
    use proptest::prelude::*;
    use super::*;

    fn check() {
        let _ = Duration::from_secs(60);
        let _ = NonZeroU32::new(1);
    }
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let calls: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .collect();
        assert_eq!(calls.len(), 2);

        let resolve_call = |idx: usize| {
            let callee = calls[idx].first_child().unwrap();
            let (lc, segs) = extract_path_segments(&callee).unwrap();
            resolve_path_at(
                lc,
                &segs,
                &callee,
                &scope,
                &EnvTier::Std,
                fctx.msrv,
                &fctx,
                &(),
            )
        };
        assert_eq!(
            resolve_call(0),
            Res::Path("std::time::Duration::from_secs".to_string())
        );
        assert_eq!(resolve_call(1), Res::Unknown);
    }

    #[test]
    fn for_binder_generic_type_param_shadows_prelude_and_imports() {
        let src = r#"
use std::time::Duration;
fn f() {
    let _c = for<Duration> |x: Duration| -> Duration { x };
    let _o: for<Option> fn(Option) -> Option;
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let scope = summarize_source_file_scopes(&parsed.root, "src/lib.rs", None);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let path_types: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::PATH_TYPE)
            .collect();
        assert!(
            path_types.len() >= 4,
            "expected PATH_TYPE nodes inside for<...> binders, got {}",
            path_types.len()
        );
        for pt in &path_types {
            let path = pt.first_child().unwrap();
            let (lc, segs) = extract_path_segments(&path).unwrap();
            let res = resolve_path_at(
                lc,
                &segs,
                &path,
                &scope,
                &EnvTier::Std,
                fctx.msrv,
                &fctx,
                &(),
            );
            assert_eq!(
                res,
                Res::Local,
                "for<T> binder must shadow `{}` as Local",
                pt.text()
            );
        }
    }

    #[test]
    fn bare_sibling_glob_before_mod_decl_does_not_poison_has_glob_other() {
        let support_src = r#"
#[cfg(test)]
pub(crate) use unit::*;

#[cfg(test)]
mod unit {
    pub fn helper() {}
}
"#;
        let tests_src = r#"
use crate::test_support::*;

fn check() {
    tokio::pin!(fut);
}
"#;
        let support_parsed = parse_source_file(support_src, RustEdition::Edition2024);
        let tests_parsed = parse_source_file(tests_src, RustEdition::Edition2024);

        let support_scope =
            summarize_source_file_scopes(&support_parsed.root, "src/test_support.rs", None);
        assert!(
            !support_scope.has_glob_other,
            "bare sibling glob `use unit::*;` before `mod unit` must not set has_glob_other"
        );
        assert_eq!(support_scope.bare_local_globs, vec![vec!["unit"]]);

        let tests_scope = summarize_source_file_scopes(&tests_parsed.root, "src/tests.rs", None);
        let root_parsed =
            parse_source_file("mod test_support;\nmod tests;\n", RustEdition::Edition2024);
        let root_scope = summarize_source_file_scopes(&root_parsed.root, "src/lib.rs", None);

        let mut children = BTreeMap::new();
        children.insert(
            ("src/lib.rs".to_string(), "test_support".to_string()),
            vec![Arc::clone(&support_scope)],
        );
        let mut roots = BTreeMap::new();
        roots.insert("src/lib.rs".to_string(), Arc::clone(&root_scope));
        let loader = CountingLoader {
            calls: AtomicUsize::new(0),
            map: BTreeMap::new(),
            children,
            roots,
        };

        let mut fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fctx.display_path = "src/tests.rs".to_string();
        fctx.crate_root_keys = Arc::new(vec!["src/lib.rs".to_string()]);
        fctx.known_deps = Some(Arc::new(["tokio".to_string()].into_iter().collect()));

        let mc = tests_parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .expect("macro call");
        let path = mc
            .children()
            .find(|c| c.kind() == SyntaxKind::PATH)
            .unwrap();
        let (lc, segs) = extract_path_segments(&path).unwrap();
        let res = resolve_path_at(
            lc,
            &segs,
            &path,
            &tests_scope,
            &EnvTier::Std,
            fctx.msrv,
            &fctx,
            &loader,
        );
        assert_eq!(res, Res::Path("tokio::pin".to_string()));
    }
}
