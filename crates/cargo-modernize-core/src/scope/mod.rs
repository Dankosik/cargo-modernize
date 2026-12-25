//! Scope-aware, `Send + Sync` import map, `(edition, env_tier)` prelude, root-crate
//! qualification, and lazy `ParentScopeLoader`.

mod lexical;
mod resolve;
mod root_crate;
#[cfg(test)]
mod tests;

pub(crate) use lexical::{
    LexicalBinding, ScopeTrail, cond_binds_ident_before, cond_binds_ident_for_body,
    for_each_cond_conjunct, for_each_cond_let_expr,
};
pub(crate) use resolve::{
    BlockScopeCache, LazyCfgTest, ScopeResolveEnv, apply_dep_rename,
    stmt_list_has_opaque_sibling_macro,
};
pub(crate) use root_crate::{
    FileRole, MacroRootQuery, PreludeMode, RootCrateQualifyCtx, is_macro_root_unshadowed,
    qualify_core_prefer, qualify_root_mod,
};

use crate::context::EnvTier;
use crate::ident_table::CompiledIdentTable;
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::rules::filter_ident_table;
use crate::syntax_adapter::{
    RustEdition, SyntaxKind, SyntaxNode, SyntaxToken, ast_utils, non_noise_tokens, strip_raw_ident,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::ops::{ControlFlow, Deref};
use std::sync::Arc;

const MAX_PATH_SEGMENTS: usize = 128;
const MAX_INLINE_MOD_DEPTH: usize = 64;
const MAX_USE_TREE_DEPTH: usize = 64;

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

/// Immutable item/import body shared between a module's base summary (referenced by inline
/// children via `inline_parent`) and its completed summary (with `inline_children` populated).
#[derive(Debug, Clone)]
pub struct ScopeBody {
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
    /// Out-of-line `mod child;` module names declared inside this scope (including inside macros like `cfg_if!`).
    pub(crate) out_of_line_mods: FxHashSet<String>,
    /// True when `#![no_implicit_prelude]` / `#[no_implicit_prelude]` is active on this scope or an inline ancestor.
    pub(crate) has_no_implicit_prelude: bool,
    /// True when this scope directly contains an opaque macro invocation (e.g. `def_items!();`)
    /// that could expand to item/type/module declarations shadowing outer or prelude bindings.
    pub(crate) has_opaque_item_macro: bool,
}

/// Compact, `Copy` summary of renamed `use`/`extern crate` targets and `type` alias RHS targets
/// that external modules may expose to a scanned file via `ParentScopeLoader`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ExternalAliasSummary {
    use_alias_idents: [u64; 8],
    type_alias_idents: [u64; 8],
    any_unmapped_use_alias: bool,
    any_unmapped_type_alias: bool,
    untracked_use_alias: bool,
    untracked_type_alias: bool,
}

impl ExternalAliasSummary {
    pub(crate) const NONE: Self = Self {
        use_alias_idents: [0u64; 8],
        type_alias_idents: [0u64; 8],
        any_unmapped_use_alias: false,
        any_unmapped_type_alias: false,
        untracked_use_alias: false,
        untracked_type_alias: false,
    };

    pub(crate) const ALL: Self = Self {
        use_alias_idents: [0u64; 8],
        type_alias_idents: [0u64; 8],
        any_unmapped_use_alias: true,
        any_unmapped_type_alias: true,
        untracked_use_alias: true,
        untracked_type_alias: true,
    };

    #[inline]
    pub(crate) fn record_use_ident(&mut self, ident: &str, table: &CompiledIdentTable) {
        match table.get(ident) {
            Some(bit) => {
                let b = bit as usize;
                if b < 512 {
                    self.use_alias_idents[b / 64] |= 1u64 << (b % 64);
                } else {
                    self.any_unmapped_use_alias = true;
                }
            }
            None => {
                self.any_unmapped_use_alias = true;
            }
        }
    }

    #[inline]
    pub(crate) fn record_type_ident(&mut self, ident: &str, table: &CompiledIdentTable) {
        match table.get(ident) {
            Some(bit) => {
                let b = bit as usize;
                if b < 512 {
                    self.type_alias_idents[b / 64] |= 1u64 << (b % 64);
                } else {
                    self.any_unmapped_type_alias = true;
                }
            }
            None => {
                self.any_unmapped_type_alias = true;
            }
        }
    }

    #[inline]
    pub(crate) fn merge_use_bits(&mut self, bits: &[u64; 8], any_unmapped: bool) {
        for (dst, &src) in self.use_alias_idents.iter_mut().zip(bits.iter()) {
            *dst |= src;
        }
        self.any_unmapped_use_alias |= any_unmapped;
    }

    #[inline]
    pub(crate) fn merge_from(&mut self, other: &Self) {
        for (dst, &src) in self
            .use_alias_idents
            .iter_mut()
            .zip(other.use_alias_idents.iter())
        {
            *dst |= src;
        }
        for (dst, &src) in self
            .type_alias_idents
            .iter_mut()
            .zip(other.type_alias_idents.iter())
        {
            *dst |= src;
        }
        self.any_unmapped_use_alias |= other.any_unmapped_use_alias;
        self.any_unmapped_type_alias |= other.any_unmapped_type_alias;
        self.untracked_use_alias |= other.untracked_use_alias;
        self.untracked_type_alias |= other.untracked_type_alias;
    }

    #[inline]
    pub(crate) fn may_alias_use_ident(&self, ident: &str) -> bool {
        if self.untracked_use_alias {
            return true;
        }
        match filter_ident_table().get(ident) {
            Some(bit) => {
                let b = bit as usize;
                b >= 512 || (self.use_alias_idents[b / 64] & (1u64 << (b % 64))) != 0
            }
            None => self.any_unmapped_use_alias,
        }
    }

    #[inline]
    pub(crate) fn may_alias_type_ident(&self, ident: &str) -> bool {
        if self.untracked_type_alias {
            return true;
        }
        match filter_ident_table().get(ident) {
            Some(bit) => {
                let b = bit as usize;
                b >= 512 || (self.type_alias_idents[b / 64] & (1u64 << (b % 64))) != 0
            }
            None => self.any_unmapped_type_alias,
        }
    }

    #[inline]
    pub(crate) fn may_alias_type_or_use_ident(&self, ident: &str) -> bool {
        self.may_alias_use_ident(ident) || self.may_alias_type_ident(ident)
    }

    #[inline]
    pub(crate) fn effective_ident_bits(
        &self,
        local_bits: &[u64; 8],
        include_type: bool,
    ) -> [u64; 8] {
        if self.untracked_use_alias || (include_type && self.untracked_type_alias) {
            return [u64::MAX; 8];
        }
        let mut out = *local_bits;
        for (dst, &src) in out.iter_mut().zip(self.use_alias_idents.iter()) {
            *dst |= src;
        }
        if include_type {
            for (dst, &src) in out.iter_mut().zip(self.type_alias_idents.iter()) {
                *dst |= src;
            }
        }
        out
    }

    #[inline]
    pub(crate) fn has_any_type_or_use_alias(&self) -> bool {
        self.untracked_use_alias
            || self.untracked_type_alias
            || self.any_unmapped_use_alias
            || self.any_unmapped_type_alias
            || self.use_alias_idents.iter().any(|&w| w != 0)
            || self.type_alias_idents.iter().any(|&w| w != 0)
    }
}

/// Compact, `Send + Sync` summary of item/import declarations in a module or block scope.
/// Replaces passing `!Send` `SyntaxNode` across worker threads.
#[derive(Debug, Clone)]
pub struct ModuleScopeSummary {
    pub(crate) body: Arc<ScopeBody>,
    /// Child inline modules declared with `{ ... }` inside this scope: `mod_name -> summary`.
    pub(crate) inline_children: FxHashMap<String, Arc<ModuleScopeSummary>>,
    /// Union of renamed `use`/`extern crate` and `type` aliases across this scope and its inline children.
    pub(crate) tree_alias_summary: ExternalAliasSummary,
}

impl Deref for ModuleScopeSummary {
    type Target = ScopeBody;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.body
    }
}

impl ModuleScopeSummary {
    /// Returns `true` when this scope contains any glob import (`use super::*`, local/bare globs, or external globs).
    #[inline]
    pub(crate) fn has_any_glob(&self) -> bool {
        self.has_glob_other
            || self.has_glob_super
            || !self.local_globs.is_empty()
            || !self.bare_local_globs.is_empty()
    }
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

/// Classification of a statement- or item-position `MACRO_CALL` for lexical shadowing analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScopeMacroKind {
    KnownNonItemQualified,
    KnownNonItemBare(&'static str),
    Opaque,
}

/// Thread-safe lazy loader for parent, child, and crate-root module scopes.
pub trait ParentScopeLoader: Send + Sync {
    /// Loads all parent `ModuleScopeSummary` scopes for `scope_key` (which may represent an inline
    /// `ITEM_LIST` inside a parent file if `mod child;` was declared inside `mod inner { ... }`).
    fn load_parent_scopes(&self, _scope_key: &str) -> Vec<Arc<ModuleScopeSummary>> {
        Vec::new()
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

impl ParentScopeLoader for () {}

/// Extracts normalized path segments of a path-like AST node (`NAME_REF`, `PATH`, `PATH_EXPR`,
/// `PATH_TYPE`, `PATH_PAT`) and invokes `f(leading_coloncolon, segs)` without heap allocation for
/// paths up to 8 segments. Returns `None` for type-anchored paths (`<T as Trait>::Assoc`) or paths
/// exceeding `MAX_PATH_SEGMENTS`.
pub(crate) fn with_path_segments<R>(
    node: &SyntaxNode,
    f: impl FnOnce(bool, &[&str]) -> R,
) -> Option<R> {
    let path_node = match node.kind() {
        SyntaxKind::NAME_REF => {
            let tok = node.first_token()?;
            return Some(f(false, &[strip_raw_ident(tok.text())]));
        }
        SyntaxKind::PATH_EXPR | SyntaxKind::PATH_TYPE | SyntaxKind::PATH_PAT => {
            node.children().find(|c| c.kind() == SyntaxKind::PATH)?
        }
        SyntaxKind::PATH => node.clone(),
        _ => return None,
    };

    const INLINE_CAP: usize = 8;
    let mut inline_toks: [Option<SyntaxToken>; INLINE_CAP] = [const { None }; INLINE_CAP];
    let mut inline_len = 0usize;
    let mut overflow_toks: Vec<SyntaxToken> = Vec::new();
    let mut leading_coloncolon = false;

    let mut cur = path_node;
    loop {
        if inline_len + overflow_toks.len() >= MAX_PATH_SEGMENTS {
            return None;
        }
        let mut next_qual = None;
        let mut seg = None;
        for child in cur.children() {
            match child.kind() {
                SyntaxKind::PATH if next_qual.is_none() => next_qual = Some(child),
                SyntaxKind::PATH_SEGMENT if seg.is_none() => seg = Some(child),
                _ => {}
            }
        }
        let seg = seg?;
        if next_qual.is_none()
            && seg
                .first_token()
                .is_some_and(|t| t.kind() == SyntaxKind::COLON2)
        {
            leading_coloncolon = true;
        }
        let name_ref = seg.children().find(|c| c.kind() == SyntaxKind::NAME_REF)?;
        let name_tok = name_ref.first_token()?;

        if inline_len < INLINE_CAP {
            inline_toks[inline_len] = Some(name_tok);
            inline_len += 1;
        } else {
            overflow_toks.push(name_tok);
        }

        match next_qual {
            Some(qual) => cur = qual,
            None => break,
        }
    }

    if overflow_toks.is_empty() {
        let mut strs = [""; INLINE_CAP];
        for (dst_idx, tok_opt) in inline_toks[..inline_len].iter().rev().enumerate() {
            if let Some(tok) = tok_opt {
                strs[dst_idx] = strip_raw_ident(tok.text());
            }
        }
        Some(f(leading_coloncolon, &strs[..inline_len]))
    } else {
        let mut strs = Vec::with_capacity(inline_len + overflow_toks.len());
        for tok in overflow_toks.iter().rev() {
            strs.push(strip_raw_ident(tok.text()));
        }
        for tok in inline_toks[..inline_len].iter().rev().flatten() {
            strs.push(strip_raw_ident(tok.text()));
        }
        Some(f(leading_coloncolon, &strs))
    }
}

/// Extracts segment names of a path-like AST node (`NAME_REF`, `PATH`, `PATH_EXPR`, `PATH_TYPE`, `PATH_PAT`),
/// normalizing raw identifiers (`r#Duration` -> `Duration`) and dropping generic argument lists.
/// Returns `None` for type-anchored paths (`<T as Trait>::Assoc`) or paths exceeding `MAX_PATH_SEGMENTS`.
pub(crate) fn extract_path_segments(node: &SyntaxNode) -> Option<(bool, Vec<String>)> {
    with_path_segments(node, |leading_cc, segs| {
        (leading_cc, segs.iter().map(|&s| s.to_string()).collect())
    })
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
        0,
    )
}

pub(super) fn build_scope_summary_recursive(
    container: &SyntaxNode,
    scope_key: String,
    inline_parent: Option<Arc<ModuleScopeSummary>>,
    external_parent_key: Option<String>,
    forced_no_implicit_prelude: bool,
    depth: usize,
) -> Arc<ModuleScopeSummary> {
    let raw = scan_scope_node(container);
    let has_no_implicit_prelude = forced_no_implicit_prelude
        || raw.has_no_implicit_prelude
        || inline_parent
            .as_ref()
            .is_some_and(|p| p.has_no_implicit_prelude);
    let body = Arc::new(ScopeBody {
        scope_key: scope_key.clone(),
        bindings: raw.bindings,
        cfg_guarded_bindings: raw.cfg_guarded_bindings,
        local_globs: raw.local_globs,
        bare_local_globs: raw.bare_local_globs,
        has_glob_super: raw.has_glob_super,
        has_unconditional_glob_super: raw.has_unconditional_glob_super,
        has_glob_other: raw.has_glob_other,
        inline_parent,
        external_parent_key,
        out_of_line_mods: raw.out_of_line_mods,
        has_no_implicit_prelude,
        has_opaque_item_macro: raw.has_opaque_item_macro,
    });
    let mut tree_alias_summary = raw.alias_summary;
    if raw.inline_mods.is_empty() || depth >= MAX_INLINE_MOD_DEPTH {
        if !raw.inline_mods.is_empty() {
            tree_alias_summary.merge_from(&ExternalAliasSummary::ALL);
        }
        return Arc::new(ModuleScopeSummary {
            body,
            inline_children: FxHashMap::default(),
            tree_alias_summary,
        });
    }

    let base_arc = Arc::new(ModuleScopeSummary {
        body: Arc::clone(&body),
        inline_children: FxHashMap::default(),
        tree_alias_summary,
    });

    let mut inline_children = FxHashMap::default();
    for InlineModDecl {
        name,
        item_list,
        no_implicit_prelude,
    } in raw.inline_mods
    {
        let child_key = format!("{scope_key}::{name}");
        let child_summary = build_scope_summary_recursive(
            &item_list,
            child_key,
            Some(Arc::clone(&base_arc)),
            None,
            no_implicit_prelude,
            depth + 1,
        );
        tree_alias_summary.merge_from(&child_summary.tree_alias_summary);
        inline_children.insert(name, child_summary);
    }

    Arc::new(ModuleScopeSummary {
        body,
        inline_children,
        tree_alias_summary,
    })
}

struct ScopeCandidate {
    cfg_guarded: bool,
    binding: ScopeBinding,
}

struct InlineModDecl {
    name: String,
    item_list: SyntaxNode,
    no_implicit_prelude: bool,
}

struct RawScannedScope {
    bindings: FxHashMap<String, ScopeBinding>,
    cfg_guarded_bindings: FxHashSet<String>,
    local_globs: Vec<Vec<String>>,
    bare_local_globs: Vec<Vec<String>>,
    has_glob_super: bool,
    has_unconditional_glob_super: bool,
    has_glob_other: bool,
    inline_mods: Vec<InlineModDecl>,
    out_of_line_mods: FxHashSet<String>,
    has_no_implicit_prelude: bool,
    has_opaque_item_macro: bool,
    alias_summary: ExternalAliasSummary,
}

#[derive(Default)]
struct ScopeCollector {
    per_name: FxHashMap<String, Vec<ScopeCandidate>>,
    local_globs: Vec<Vec<String>>,
    bare_globs: Vec<Vec<String>>,
    has_glob_super: bool,
    has_unconditional_glob_super: bool,
    has_glob_other: bool,
    inline_mods: Vec<InlineModDecl>,
    out_of_line_mods: FxHashSet<String>,
    has_no_implicit_prelude: bool,
    has_opaque_item_macro: bool,
    known_bare_macro_calls: Vec<&'static str>,
    alias_summary: ExternalAliasSummary,
}

pub(super) enum UseTreeEvent<'a> {
    Binding {
        visible: &'a str,
        path: &'a [&'a str],
        cfg_guarded: bool,
        is_self_module: bool,
    },
    Glob {
        leading_coloncolon: bool,
        path: &'a [&'a str],
        cfg_guarded: bool,
    },
    DepthExceeded,
}

pub(super) fn visit_use_tree(
    tree: &SyntaxNode,
    outer_cfg_guarded: bool,
    f: &mut impl FnMut(UseTreeEvent<'_>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    visit_use_tree_inner(tree, &[], false, outer_cfg_guarded, 0, f)
}

fn use_tree_matches_ident(
    tree: &SyntaxNode,
    ident: &str,
    value_only: bool,
    unconditional_only: bool,
) -> bool {
    visit_use_tree(tree, false, &mut |event| match event {
        UseTreeEvent::Binding {
            visible,
            cfg_guarded,
            is_self_module,
            ..
        } if visible == ident
            && (!value_only || !is_self_module)
            && (!unconditional_only || !cfg_guarded) =>
        {
            ControlFlow::Break(())
        }
        _ => ControlFlow::Continue(()),
    })
    .is_break()
}

/// Returns `true` when `tree` (`USE_TREE`) binds visible identifier `ident` (including `self`
/// module imports such as `use core::fmt::self;` / `use core::fmt::{self};` and `as` renames),
/// bounded by `MAX_USE_TREE_DEPTH`.
pub(crate) fn use_tree_binds_ident(tree: &SyntaxNode, ident: &str) -> bool {
    use_tree_matches_ident(tree, ident, false, false)
}

/// Returns `true` when `tree` (`USE_TREE`) binds visible value-namespace identifier `ident`
/// (excluding module-only `self` imports such as `use m::foo::{self};` / `use m::foo::self;`),
/// bounded by `MAX_USE_TREE_DEPTH`.
pub(crate) fn use_tree_binds_value_ident(tree: &SyntaxNode, ident: &str) -> bool {
    use_tree_matches_ident(tree, ident, true, false)
}

/// Returns `true` when `tree` (`USE_TREE`) unconditionally (without `#[cfg]`) binds visible
/// value-namespace identifier `ident`, bounded by `MAX_USE_TREE_DEPTH`.
pub(crate) fn use_tree_binds_unconditional_value_ident(tree: &SyntaxNode, ident: &str) -> bool {
    use_tree_matches_ident(tree, ident, true, true)
}

fn visit_use_tree_inner(
    tree: &SyntaxNode,
    prefix: &[&str],
    prefix_leading_cc: bool,
    is_cfg: bool,
    depth: usize,
    f: &mut impl FnMut(UseTreeEvent<'_>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if depth > MAX_USE_TREE_DEPTH {
        return f(UseTreeEvent::DepthExceeded);
    }
    let is_cfg = is_cfg || item_has_cfg_guard(tree);
    let mut handle = |tree_leading_cc: bool, segs: &[&str]| -> ControlFlow<()> {
        let full_leading_cc = prefix_leading_cc || (prefix.is_empty() && tree_leading_cc);

        let mut full: Vec<&str> = Vec::with_capacity(prefix.len() + segs.len());
        full.extend_from_slice(prefix);
        full.extend_from_slice(segs);

        if let Some(list) = tree
            .children()
            .find(|c| c.kind() == SyntaxKind::USE_TREE_LIST)
        {
            for child in list.children().filter(|c| c.kind() == SyntaxKind::USE_TREE) {
                visit_use_tree_inner(&child, &full, full_leading_cc, is_cfg, depth + 1, f)?;
            }
            return ControlFlow::Continue(());
        }

        if tree
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::STAR)
        {
            return f(UseTreeEvent::Glob {
                leading_coloncolon: full_leading_cc,
                path: &full,
                cfg_guarded: is_cfg,
            });
        }

        let is_self_module = if full.last() == Some(&"self") {
            full.pop();
            true
        } else {
            false
        };
        let rename = extract_rename(tree);
        let visible = rename.as_deref().or_else(|| full.last().copied());
        if let Some(vis) = visible
            && vis != "_"
            && !full.is_empty()
        {
            return f(UseTreeEvent::Binding {
                visible: vis,
                path: &full,
                cfg_guarded: is_cfg,
                is_self_module,
            });
        }
        ControlFlow::Continue(())
    };

    if let Some(path) = tree.children().find(|c| c.kind() == SyntaxKind::PATH) {
        with_path_segments(&path, |lc, segs| handle(lc, segs)).unwrap_or_else(|| handle(false, &[]))
    } else {
        handle(false, &[])
    }
}

impl ScopeCollector {
    fn collect_use_tree(&mut self, tree: &SyntaxNode, is_cfg: bool) {
        let _ = visit_use_tree(tree, is_cfg, &mut |event| {
            match event {
                UseTreeEvent::DepthExceeded => {
                    self.has_glob_other = true;
                }
                UseTreeEvent::Glob {
                    leading_coloncolon,
                    path,
                    cfg_guarded,
                } => {
                    if !leading_coloncolon && path == ["super"] {
                        self.has_glob_super = true;
                        if !cfg_guarded {
                            self.has_unconditional_glob_super = true;
                        }
                    } else if !leading_coloncolon
                        && path
                            .first()
                            .is_some_and(|head| matches!(*head, "crate" | "self" | "super"))
                    {
                        let path_vec: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
                        if !self.local_globs.contains(&path_vec) {
                            self.local_globs.push(path_vec);
                        }
                    } else if !leading_coloncolon
                        && path
                            .first()
                            .is_some_and(|head| !matches!(*head, "std" | "core" | "alloc"))
                    {
                        let path_vec: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
                        if !self.bare_globs.contains(&path_vec) {
                            self.bare_globs.push(path_vec);
                        }
                    } else {
                        self.has_glob_other = true;
                    }
                }
                UseTreeEvent::Binding {
                    visible,
                    path,
                    cfg_guarded,
                    ..
                } => {
                    if let Some(&orig_leaf) = path.last()
                        && orig_leaf != visible
                    {
                        self.alias_summary
                            .record_use_ident(orig_leaf, filter_ident_table());
                    }
                    self.per_name
                        .entry(visible.to_string())
                        .or_default()
                        .push(ScopeCandidate {
                            cfg_guarded,
                            binding: ScopeBinding::Use(path.join("::")),
                        });
                }
            }
            ControlFlow::Continue(())
        });
    }
}

fn extract_rename(node: &SyntaxNode) -> Option<String> {
    let r = node.children().find(|c| c.kind() == SyntaxKind::RENAME)?;
    if r.children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::UNDERSCORE)
    {
        Some("_".to_string())
    } else {
        ast_utils::child_name_ident(&r)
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
                    col.collect_use_tree(&tree, is_cfg);
                }
            }
            SyntaxKind::EXTERN_CRATE => {
                if let Some(orig) = item
                    .children()
                    .find(|c| c.kind() == SyntaxKind::NAME_REF)
                    .and_then(|n| n.first_token())
                    .map(|t| strip_raw_ident(t.text()).to_string())
                {
                    let rename = extract_rename(&item);
                    let visible = rename.unwrap_or_else(|| orig.clone());
                    if visible != "_" {
                        if visible != orig {
                            col.alias_summary
                                .record_use_ident(&orig, filter_ident_table());
                        }
                        col.per_name
                            .entry(visible)
                            .or_default()
                            .push(ScopeCandidate {
                                cfg_guarded: is_cfg,
                                binding: ScopeBinding::Use(orig),
                            });
                    }
                }
            }
            SyntaxKind::ATTR => {
                if attr_is_no_implicit_prelude(&item) {
                    col.has_no_implicit_prelude = true;
                }
            }
            SyntaxKind::MODULE => {
                if let Some(mod_name) = ast_utils::child_name_ident(&item) {
                    col.per_name
                        .entry(mod_name.clone())
                        .or_default()
                        .push(ScopeCandidate {
                            cfg_guarded: is_cfg,
                            binding: ScopeBinding::Module,
                        });
                    let no_implicit_prelude = item
                        .children()
                        .filter(|c| c.kind() == SyntaxKind::ATTR)
                        .any(|a| attr_is_no_implicit_prelude(&a));
                    if let Some(item_list) =
                        item.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                    {
                        col.inline_mods.push(InlineModDecl {
                            name: mod_name,
                            item_list,
                            no_implicit_prelude,
                        });
                    } else {
                        col.out_of_line_mods.insert(mod_name);
                    }
                }
            }
            SyntaxKind::TYPE_ALIAS => {
                if let Some(name) = ast_utils::child_name_ident(&item) {
                    let binding = item
                        .children()
                        .find(|c| c.kind() == SyntaxKind::PATH_TYPE)
                        .and_then(|pt| extract_path_segments(&pt))
                        .map_or(ScopeBinding::LocalDef, |(_lc, segs)| {
                            if let Some(rhs_leaf) = segs.last() {
                                col.alias_summary
                                    .record_type_ident(rhs_leaf, filter_ident_table());
                            }
                            ScopeBinding::TypeAlias(segs)
                        });
                    col.per_name.entry(name).or_default().push(ScopeCandidate {
                        cfg_guarded: is_cfg,
                        binding,
                    });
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
                if let Some(name) = ast_utils::child_name_ident(&item) {
                    col.per_name.entry(name).or_default().push(ScopeCandidate {
                        cfg_guarded: is_cfg,
                        binding: ScopeBinding::LocalDef,
                    });
                }
            }
            SyntaxKind::MACRO_CALL => {
                collect_macro_call_mod_decls(&item, &mut col.out_of_line_mods);
                record_scope_macro_call(&item, &mut col);
            }
            SyntaxKind::EXPR_STMT => {
                if let Some(mc) = stmt_macro_call(&item) {
                    record_scope_macro_call(&mc, &mut col);
                }
            }
            _ => {}
        }
    }

    let mut bindings = FxHashMap::default();
    let mut cfg_guarded_bindings = FxHashSet::default();
    for (name, candidates) in col.per_name {
        let all_cfg_guarded = !candidates.is_empty() && candidates.iter().all(|c| c.cfg_guarded);
        if let Some(merged) = merge_scope_candidates(candidates, reexports) {
            if all_cfg_guarded {
                cfg_guarded_bindings.insert(name.clone());
            }
            bindings.insert(name, merged);
        }
    }

    if !col.has_opaque_item_macro
        && col
            .known_bare_macro_calls
            .iter()
            .any(|&name| bindings.contains_key(name))
    {
        col.has_opaque_item_macro = true;
    }

    let mut bare_local_globs = Vec::new();
    for bare_glob in col.bare_globs {
        let Some(head) = bare_glob.first() else {
            continue;
        };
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
        alias_summary: col.alias_summary,
    }
}

fn lookup_known_non_item_macro(name: &str) -> Option<&'static str> {
    Some(match name {
        "assert" => "assert",
        "assert_eq" => "assert_eq",
        "assert_ne" => "assert_ne",
        "debug_assert" => "debug_assert",
        "debug_assert_eq" => "debug_assert_eq",
        "debug_assert_ne" => "debug_assert_ne",
        "println" => "println",
        "eprintln" => "eprintln",
        "print" => "print",
        "eprint" => "eprint",
        "write" => "write",
        "writeln" => "writeln",
        "format" => "format",
        "format_args" => "format_args",
        "panic" => "panic",
        "todo" => "todo",
        "unimplemented" => "unimplemented",
        "unreachable" => "unreachable",
        "dbg" => "dbg",
        "vec" => "vec",
        "matches" => "matches",
        "cfg" => "cfg",
        "compile_error" => "compile_error",
        "env" => "env",
        "option_env" => "option_env",
        "concat" => "concat",
        "stringify" => "stringify",
        "include_str" => "include_str",
        "include_bytes" => "include_bytes",
        "file" => "file",
        "line" => "line",
        "column" => "column",
        "module_path" => "module_path",
        "pin" => "pin",
        "pin_mut" => "pin_mut",
        "thread_local" => "thread_local",
        "lazy_static" => "lazy_static",
        "proptest" => "proptest",
        "assert_matches" => "assert_matches",
        _ => return None,
    })
}

fn lookup_known_logging_macro(name: &str) -> Option<&'static str> {
    Some(match name {
        "trace" => "trace",
        "debug" => "debug",
        "info" => "info",
        "warn" => "warn",
        "error" => "error",
        "event" => "event",
        "span" => "span",
        "trace_span" => "trace_span",
        "debug_span" => "debug_span",
        "info_span" => "info_span",
        "warn_span" => "warn_span",
        "error_span" => "error_span",
        "log" => "log",
        _ => return None,
    })
}

pub(super) fn classify_scope_macro_call(mc: &SyntaxNode) -> ScopeMacroKind {
    let Some(path) = mc.children().find(|c| c.kind() == SyntaxKind::PATH) else {
        return ScopeMacroKind::Opaque;
    };
    with_path_segments(&path, |lc, segs| match segs {
        [bare] if !lc => {
            if let Some(known) =
                lookup_known_non_item_macro(bare).or_else(|| lookup_known_logging_macro(bare))
            {
                ScopeMacroKind::KnownNonItemBare(known)
            } else {
                ScopeMacroKind::Opaque
            }
        }
        [root, leaf]
            if matches!(*root, "std" | "core" | "alloc")
                && lookup_known_non_item_macro(leaf).is_some() =>
        {
            ScopeMacroKind::KnownNonItemQualified
        }
        [root, leaf]
            if matches!(
                (*root, *leaf),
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
            ScopeMacroKind::KnownNonItemQualified
        }
        [root, leaf]
            if matches!(*root, "tracing" | "log" | "slog" | "defmt")
                && lookup_known_logging_macro(leaf).is_some() =>
        {
            ScopeMacroKind::KnownNonItemQualified
        }
        _ => ScopeMacroKind::Opaque,
    })
    .unwrap_or(ScopeMacroKind::Opaque)
}

fn record_scope_macro_call(mc: &SyntaxNode, col: &mut ScopeCollector) {
    match classify_scope_macro_call(mc) {
        ScopeMacroKind::KnownNonItemQualified => {}
        ScopeMacroKind::Opaque => col.has_opaque_item_macro = true,
        ScopeMacroKind::KnownNonItemBare(bare) => col.known_bare_macro_calls.push(bare),
    }
}

pub(super) fn stmt_macro_call(stmt: &SyntaxNode) -> Option<SyntaxNode> {
    match stmt.kind() {
        SyntaxKind::MACRO_CALL => Some(stmt.clone()),
        SyntaxKind::EXPR_STMT => stmt
            .children()
            .find(|c| c.kind() == SyntaxKind::MACRO_EXPR)
            .and_then(|me| me.children().find(|c| c.kind() == SyntaxKind::MACRO_CALL)),
        _ => None,
    }
}

fn attr_body_tokens(
    attr: &SyntaxNode,
    allow_inner: bool,
) -> Option<(SyntaxToken, impl Iterator<Item = SyntaxToken>)> {
    let mut toks = non_noise_tokens(attr);
    if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::POUND) {
        return None;
    }
    let t1 = toks.next()?;
    let after_lbrack = if allow_inner && t1.kind() == SyntaxKind::BANG {
        if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::L_BRACK) {
            return None;
        }
        toks.next()?
    } else if t1.kind() == SyntaxKind::L_BRACK {
        toks.next()?
    } else {
        return None;
    };
    Some((after_lbrack, toks))
}

fn attr_is_no_implicit_prelude(attr: &SyntaxNode) -> bool {
    let Some((name_tok, mut toks)) = attr_body_tokens(attr, true) else {
        return false;
    };
    strip_raw_ident(name_tok.text()) == "no_implicit_prelude"
        && toks.next().is_some_and(|t| t.kind() == SyntaxKind::R_BRACK)
}

fn merge_scope_candidates(
    mut candidates: Vec<ScopeCandidate>,
    reexports: &ReexportsTable,
) -> Option<ScopeBinding> {
    let (first, rest) = candidates.split_first()?;
    if rest.is_empty() {
        let only = candidates.pop()?;
        return Some(
            if only.cfg_guarded && matches!(only.binding, ScopeBinding::LocalDef) {
                ScopeBinding::AmbiguousCfg
            } else {
                only.binding
            },
        );
    }

    if matches!(first.binding, ScopeBinding::Module)
        && rest
            .iter()
            .all(|c| matches!(c.binding, ScopeBinding::Module))
    {
        return Some(ScopeBinding::Module);
    }

    let first_canon = canonical_binding_key(&first.binding, reexports);
    if first_canon.is_some()
        && rest
            .iter()
            .all(|c| canonical_binding_key(&c.binding, reexports) == first_canon)
    {
        return candidates.into_iter().next().map(|c| c.binding);
    }

    if first.cfg_guarded || rest.iter().any(|c| c.cfg_guarded) {
        return Some(ScopeBinding::AmbiguousCfg);
    }

    if candidates
        .iter()
        .any(|c| matches!(c.binding, ScopeBinding::LocalDef))
    {
        return Some(ScopeBinding::LocalDef);
    }
    if candidates
        .iter()
        .any(|c| matches!(c.binding, ScopeBinding::Module))
    {
        return Some(ScopeBinding::Module);
    }
    candidates.pop().map(|c| c.binding)
}

fn canonical_binding_key(b: &ScopeBinding, reexports: &ReexportsTable) -> Option<String> {
    match b {
        ScopeBinding::Use(p) => Some(reexports.canonicalize_path(p)),
        ScopeBinding::TypeAlias(segs) => Some(reexports.canonicalize_path(&segs.join("::"))),
        ScopeBinding::Module | ScopeBinding::LocalDef | ScopeBinding::AmbiguousCfg => None,
    }
}

pub(super) fn item_has_cfg_guard(node: &SyntaxNode) -> bool {
    node.children()
        .filter(|c| c.kind() == SyntaxKind::ATTR)
        .any(|attr| {
            let Some((head_tok, mut toks)) = attr_body_tokens(&attr, false) else {
                return false;
            };
            match strip_raw_ident(head_tok.text()) {
                "cfg" => toks
                    .next()
                    .is_some_and(|t3| t3.kind() == SyntaxKind::L_PAREN),
                "rustversion" => toks
                    .next()
                    .is_some_and(|t3| t3.kind() == SyntaxKind::COLON2),
                _ => false,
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
    let mut prev1: Option<SyntaxToken> = None;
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
        prev2 = prev1.as_ref().map(SyntaxToken::kind);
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
