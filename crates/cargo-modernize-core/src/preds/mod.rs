//! Pure structural AST, liveness, constant-integer, and scope-resolution predicates used by Rust modernization rules.

mod const_int;
mod expr;
mod liveness;

pub(crate) use const_int::{ConstIntTy, ConstIntVal, eval_const_int_typed};
pub(crate) use expr::{
    expr_is_tail_of_callable, extract_binding_ident_str, extract_move_ident_str, is_let_condition,
    is_place_expr, is_pure_value_expr, same_pure_expr,
};
pub(crate) use liveness::{
    MoveHostContext, is_safe_to_move_across_hosts,
    is_str_mutated_after_stmt_slice as is_mutated_after_stmt_slice, is_unused_after_stmt_slice,
};

use crate::context::{EnvTier, FileContext};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::scope::{
    BlockScopeCache, LazyCfgTest, ModuleScopeSummary, ParentScopeLoader, Res, ScopeResolveEnv,
    apply_dep_rename, lookup_prelude_item, with_path_segments,
};
use crate::syntax_adapter::{RustEdition, SyntaxNode, is_primitive_type_name, strip_plain_parens};
use std::sync::Arc;

/// Three-valued logic outcome for lexical path resolution and context checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    #[inline]
    pub(crate) const fn from_bool(v: bool) -> Self {
        if v { Self::Yes } else { Self::No }
    }
}

/// Read-only lexical scope context for path/pattern resolution queries.
pub(crate) struct PredEvalContext<'a> {
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub block_cache: Option<&'a BlockScopeCache>,
    pub effective_env_tier: &'a EnvTier,
    pub effective_msrv: RustMinorVersion,
    pub file_ctx: &'a FileContext,
    pub under_cfg_test: &'a LazyCfgTest<'a>,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub to_main_node: &'a dyn Fn(&SyntaxNode) -> SyntaxNode,
    pub to_fragment_node: &'a dyn Fn(&SyntaxNode) -> Option<SyntaxNode>,
    pub intermediate_hosts: &'a [SyntaxNode],
}

/// Resolves `node` against canonical target paths (`&["core::time::Duration", "std::time::Duration"]`).
pub(crate) fn eval_resolves_to_node(
    node: &SyntaxNode,
    targets: &[&str],
    ctx: &PredEvalContext<'_>,
) -> Tri {
    let stripped = strip_plain_parens(node);
    with_path_segments(&stripped, |leading_cc, segs| {
        let main_at = (ctx.to_main_node)(&stripped);
        let frag_at = (ctx.to_fragment_node)(&stripped);
        let reexports = ReexportsTable::builtin();
        let resolve_env = ScopeResolveEnv {
            file_scope: ctx.file_scope,
            effective_env_tier: ctx.effective_env_tier,
            effective_msrv: ctx.effective_msrv,
            file_ctx: ctx.file_ctx,
            under_cfg_test: ctx.under_cfg_test,
            parent_loader: ctx.parent_loader,
            block_cache: ctx.block_cache,
        };

        match resolve_env.resolve_path_strs(
            leading_cc,
            segs,
            &main_at,
            frag_at.as_ref(),
            ctx.intermediate_hosts,
        ) {
            Res::Path(found) => {
                Tri::from_bool(targets.iter().any(|t| reexports.matches_target(&found, t)))
            }
            Res::Local => Tri::No,
            Res::Unknown => {
                let last = segs.last().copied().unwrap_or_default();
                let matching_target = targets.iter().any(|t| {
                    let tail = t.rsplit("::").next().unwrap_or_default();
                    tail.strip_suffix('*')
                        .map_or(tail == last, |prefix| last.starts_with(prefix))
                });
                let is_bare_or_local_rel = segs.len() == 1
                    || (!leading_cc
                        && segs
                            .first()
                            .is_some_and(|h| matches!(*h, "self" | "super" | "crate")));
                let is_known_external_dep = segs.len() >= 2
                    && !leading_cc
                    && ctx.file_ctx.edition >= RustEdition::Edition2018
                    && ctx
                        .under_cfg_test
                        .has_dependency_in_context(ctx.file_ctx, segs[0])
                    && {
                        let first = segs[0];
                        let rest = &segs[1..];
                        let candidate = apply_dep_rename(
                            first,
                            rest,
                            ctx.under_cfg_test.dep_renames_for(ctx.file_ctx, first),
                        );
                        targets
                            .iter()
                            .any(|t| reexports.matches_target(&candidate, t))
                    };
                let is_std_or_prim_root = !leading_cc
                    && segs.len() >= 2
                    && (matches!(segs[0], "std" | "core" | "alloc")
                        || is_primitive_type_name(segs[0]))
                    && {
                        let joined = segs.join("::");
                        targets.iter().any(|t| reexports.matches_target(&joined, t))
                    };
                let is_prelude_rooted = !leading_cc
                    && segs.len() >= 2
                    && lookup_prelude_item(
                        segs[0],
                        ctx.file_ctx.edition,
                        ctx.effective_env_tier,
                        ctx.effective_msrv,
                    )
                    .is_some_and(|pre| {
                        let mut full = String::from(pre);
                        for s in &segs[1..] {
                            full.push_str("::");
                            full.push_str(s);
                        }
                        targets.iter().any(|t| reexports.matches_target(&full, t))
                    });
                if (matching_target && is_bare_or_local_rel)
                    || is_known_external_dep
                    || is_std_or_prim_root
                    || is_prelude_rooted
                {
                    Tri::Unknown
                } else {
                    Tri::No
                }
            }
        }
    })
    .unwrap_or(Tri::No)
}
