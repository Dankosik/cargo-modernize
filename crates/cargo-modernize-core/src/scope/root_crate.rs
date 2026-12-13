//! Scope-aware root crate qualification (`core::` / `std::` / `::core::`) and macro root
//! shadowing checks sharing module-chain and block traversal with [`super::resolve`].

use super::resolve::{
    BlockScopeSite, CachedBlockScope, FragmentModulePolicy, InlineVec, analyze_stmt_list,
    collect_enclosing_scopes, walk_enclosing_inline_modules,
};
use super::{ModuleScopeSummary, ParentScopeLoader, ScopeBinding};
use crate::context::{EnvTier, FileContext};
use crate::syntax_adapter::{RustEdition, SyntaxNode, SyntaxToken, strip_raw_ident};
use std::sync::Arc;

/// Whether the implicit extern/std prelude is active at the query site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreludeMode {
    Implicit,
    NoImplicitPrelude,
}

impl PreludeMode {
    #[inline]
    pub(crate) const fn from_no_implicit_prelude(no_implicit_prelude: bool) -> Self {
        if no_implicit_prelude {
            Self::NoImplicitPrelude
        } else {
            Self::Implicit
        }
    }
}

/// Whether the current file acts as a crate root for Edition 2015 `::crate` macro lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileRole {
    CrateRoot,
    Submodule,
}

impl FileRole {
    #[inline]
    pub(crate) const fn from_is_crate_root(is_crate_root_file: bool) -> Self {
        if is_crate_root_file {
            Self::CrateRoot
        } else {
            Self::Submodule
        }
    }
}

/// Context required to qualify a root stdlib module path (`core::...` vs `std::...`).
pub(crate) struct RootCrateQualifyCtx<'a> {
    pub anchor: &'a SyntaxNode,
    pub fragment_node: Option<&'a SyntaxNode>,
    pub intermediate_hosts: &'a [SyntaxNode],
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub effective_env_tier: &'a EnvTier,
    pub prelude_mode: PreludeMode,
    pub file_ctx: &'a FileContext,
    pub parent_loader: &'a dyn ParentScopeLoader,
}

/// Query parameters for checking whether a stdlib macro invocation root crate is unshadowed.
pub(crate) struct MacroRootQuery<'a> {
    pub macro_path: &'a str,
    pub anchor: &'a SyntaxNode,
    pub fragment_node: Option<&'a SyntaxNode>,
    pub intermediate_hosts: &'a [SyntaxNode],
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub edition: RustEdition,
    pub prelude_mode: PreludeMode,
    pub file_role: FileRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootCrateState {
    MayBeShadowed,
    ExplicitlyImported,
    ImplicitPrelude,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockRootCrateCheck {
    MayBeShadowed,
    ExplicitlyImported,
    Unbound,
}

enum EnclosingModuleLookup {
    Resolved(Arc<ModuleScopeSummary>),
    ShadowedOrUnindexed,
}

/// Like [`qualify_root_mod`], preferring `core_mod` on Edition 2018+ (where `core` is always in
/// the extern prelude) and falling back to `std_mod` on Edition 2015 in `std` crates.
pub(crate) fn qualify_core_prefer(
    qctx: &RootCrateQualifyCtx<'_>,
    core_mod: &str,
    std_mod: &str,
) -> Option<String> {
    let std_fallback = if qctx.file_ctx.edition == RustEdition::Edition2015 {
        std_mod
    } else {
        core_mod
    };
    qualify_root_mod(qctx, core_mod, std_fallback)
}

/// Safely qualifies a root crate module path (`core::ffi` vs `std::ffi`), guarding against local
/// shadowing (`mod core {}`, glob imports, opaque macros -> `::core::ffi`), `#[no_implicit_prelude]`,
/// and Edition 2015 without `extern crate core;` or with crate-root shadowing.
pub(crate) fn qualify_root_mod(
    qctx: &RootCrateQualifyCtx<'_>,
    core_mod: &str,
    std_mod: &str,
) -> Option<String> {
    let preferred = match qctx.effective_env_tier {
        EnvTier::Std => std_mod,
        EnvTier::NoStd { .. } | EnvTier::ConditionalNoStd { .. } => core_mod,
    };
    let root_crate = preferred.split("::").next().unwrap_or("core");
    let is_crate_root_file = qctx.file_ctx.crate_root_keys.is_empty()
        || qctx
            .file_ctx
            .crate_root_keys
            .iter()
            .any(|k| k == &qctx.file_ctx.display_path);

    let finish = |path: &str, crate_name: &str| {
        let needs_cc = root_crate_needs_leading_coloncolon(
            qctx.anchor,
            qctx.fragment_node,
            qctx.intermediate_hosts,
            qctx.file_scope,
            qctx.prelude_mode,
            crate_name,
        );
        if needs_cc {
            format!("::{path}")
        } else {
            path.to_string()
        }
    };

    if qctx.file_ctx.edition == RustEdition::Edition2015 {
        let crate_root_shadows = |crate_name: &str| {
            if is_crate_root_file {
                scope_may_shadow_root_crate(qctx.file_scope, crate_name)
            } else {
                qctx.file_ctx.crate_root_keys.iter().any(|k| {
                    qctx.parent_loader
                        .load_crate_root_scope(k)
                        .is_none_or(|root| scope_may_shadow_root_crate(&root, crate_name))
                })
            }
        };
        if root_crate == "core" {
            let core_available = matches!(qctx.effective_env_tier, EnvTier::NoStd { .. })
                || scope_explicitly_imports_root_crate(qctx.file_scope, "core");
            if core_available && !crate_root_shadows("core") {
                return Some(finish(preferred, "core"));
            }
            if *qctx.effective_env_tier == EnvTier::Std
                && std_mod.starts_with("std")
                && !crate_root_shadows("std")
            {
                return Some(finish(std_mod, "std"));
            }
            return None;
        }
        if crate_root_shadows(root_crate) {
            return None;
        }
        return Some(finish(preferred, root_crate));
    }

    Some(finish(preferred, root_crate))
}

/// Returns `true` when a qualified stdlib macro path (`std::vec`, `::core::assert_eq`, `alloc::vec`)
/// cannot have its root crate shadowed at `query.anchor` (including enclosing macro fragments).
pub(crate) fn is_macro_root_unshadowed(query: &MacroRootQuery<'_>) -> bool {
    let trimmed = query.macro_path.trim();
    if let Some(after_cc) = trimmed.strip_prefix("::") {
        let Some(root) = after_cc.split("::").next().map(str::trim) else {
            return false;
        };
        let root = strip_raw_ident(root);
        if !matches!(root, "std" | "core" | "alloc") {
            return false;
        }
        if query.edition >= RustEdition::Edition2018 {
            return true;
        }
        return query.file_role == FileRole::CrateRoot
            && !scope_may_shadow_root_crate(query.file_scope, root);
    }
    let Some(root) = trimmed.split("::").next().map(str::trim) else {
        return false;
    };
    let root = strip_raw_ident(root);
    if !matches!(root, "std" | "core" | "alloc") {
        return false;
    }
    !root_crate_needs_leading_coloncolon(
        query.anchor,
        query.fragment_node,
        query.intermediate_hosts,
        query.file_scope,
        query.prelude_mode,
        root,
    )
}

fn binding_shadows_root_crate(binding: &ScopeBinding, root_crate: &str) -> bool {
    !matches!(binding, ScopeBinding::Use(p) if p == root_crate)
}

fn scope_explicitly_imports_root_crate(scope: &ModuleScopeSummary, root_crate: &str) -> bool {
    matches!(
        scope.bindings.get(root_crate),
        Some(ScopeBinding::Use(p)) if p == root_crate
    ) && !scope.cfg_guarded_bindings.contains(root_crate)
}

fn scope_may_shadow_root_crate(scope: &ModuleScopeSummary, root_crate: &str) -> bool {
    if let Some(binding) = scope.bindings.get(root_crate) {
        return binding_shadows_root_crate(binding, root_crate)
            || scope.cfg_guarded_bindings.contains(root_crate);
    }
    scope.has_any_glob() || scope.has_opaque_item_macro
}

fn check_stmt_list_root_crate(
    site: &BlockScopeSite,
    current_mod: &Arc<ModuleScopeSummary>,
    root_crate: &str,
) -> BlockRootCrateCheck {
    match analyze_stmt_list(&site.node, current_mod) {
        CachedBlockScope::Empty => BlockRootCrateCheck::Unbound,
        CachedBlockScope::OpaqueMacrosOnly(opaque_macros) => {
            if opaque_macros.has_sibling_for(site.self_range) {
                BlockRootCrateCheck::MayBeShadowed
            } else {
                BlockRootCrateCheck::Unbound
            }
        }
        CachedBlockScope::WithSummary {
            summary,
            opaque_macros,
        } => {
            if let Some(b) = summary.bindings.get(root_crate) {
                if binding_shadows_root_crate(b, root_crate)
                    || summary.cfg_guarded_bindings.contains(root_crate)
                {
                    return BlockRootCrateCheck::MayBeShadowed;
                }
                return BlockRootCrateCheck::ExplicitlyImported;
            }
            if summary.has_any_glob() || opaque_macros.has_sibling_for(site.self_range) {
                return BlockRootCrateCheck::MayBeShadowed;
            }
            BlockRootCrateCheck::Unbound
        }
    }
}

fn resolve_enclosing_module_for_root(
    enclosing_module_chain: &InlineVec<SyntaxToken, 4>,
    file_scope: &Arc<ModuleScopeSummary>,
    root_crate: &str,
) -> EnclosingModuleLookup {
    match walk_enclosing_inline_modules(file_scope, enclosing_module_chain, |anc| {
        !anc.bindings
            .get(root_crate)
            .is_some_and(|b| binding_shadows_root_crate(b, root_crate))
    }) {
        Some(found) => EnclosingModuleLookup::Resolved(found),
        None => EnclosingModuleLookup::ShadowedOrUnindexed,
    }
}

fn classify_root_crate_with_prefix(
    anchor: &SyntaxNode,
    fragment_node: Option<&SyntaxNode>,
    intermediate_hosts: &[SyntaxNode],
    file_scope: &Arc<ModuleScopeSummary>,
    root_crate: &str,
) -> RootCrateState {
    let scopes = collect_enclosing_scopes(
        anchor,
        fragment_node,
        intermediate_hosts,
        None,
        FragmentModulePolicy::StopAtModuleBoundary,
    );
    if scopes.hit_fragment_module {
        return RootCrateState::MayBeShadowed;
    }

    let EnclosingModuleLookup::Resolved(current_mod) =
        resolve_enclosing_module_for_root(&scopes.enclosing_module_chain, file_scope, root_crate)
    else {
        return RootCrateState::MayBeShadowed;
    };

    let mut explicitly_imported = false;
    for site in scopes.block_scopes.iter() {
        match check_stmt_list_root_crate(site, &current_mod, root_crate) {
            BlockRootCrateCheck::MayBeShadowed => return RootCrateState::MayBeShadowed,
            BlockRootCrateCheck::ExplicitlyImported => explicitly_imported = true,
            BlockRootCrateCheck::Unbound => {}
        }
    }

    if explicitly_imported || scope_explicitly_imports_root_crate(&current_mod, root_crate) {
        return RootCrateState::ExplicitlyImported;
    }
    if scope_may_shadow_root_crate(&current_mod, root_crate) {
        return RootCrateState::MayBeShadowed;
    }
    RootCrateState::ImplicitPrelude
}

fn root_crate_needs_leading_coloncolon(
    anchor: &SyntaxNode,
    fragment_node: Option<&SyntaxNode>,
    intermediate_hosts: &[SyntaxNode],
    file_scope: &Arc<ModuleScopeSummary>,
    prelude_mode: PreludeMode,
    root_crate: &str,
) -> bool {
    match classify_root_crate_with_prefix(
        anchor,
        fragment_node,
        intermediate_hosts,
        file_scope,
        root_crate,
    ) {
        RootCrateState::MayBeShadowed => true,
        RootCrateState::ExplicitlyImported => false,
        RootCrateState::ImplicitPrelude => prelude_mode == PreludeMode::NoImplicitPrelude,
    }
}
