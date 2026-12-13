use super::expand::expand_macro_call;
use super::relaxation::{SignatureInput, record_signature_for_diff};
use super::resolve::{flatten_use_tree, is_unrestricted_pub, resolve_use_source_path};
use super::{ExtractedAttrItem, LibraryScanSnapshot, ScanContext};
use crate::normalize::{
    build_docs_url, extract_concise_fn_body, format_fn_signature, format_trait_impl_signature,
    is_primitive_name, normalize_generic_param_list, normalize_type_or_bounds,
    normalize_where_clause, strip_outer_attrs_from_node, tidy_rust_spacing,
};
use cargo_modernize_core::{ItemKind, RustMinorVersion};
use ra_ap_mbe::DeclarativeMacro;
use ra_ap_syntax::{
    AstNode, SyntaxKind, SyntaxNode,
    ast::{self, HasGenericParams, HasName, HasTypeBounds, HasVisibility},
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_MACRO_EXPANSION_DEPTH: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StabilityAttrKind {
    Outer,
    Inner,
    RustcConst,
}

#[derive(Clone)]
pub(super) struct EnclosingImplCtx {
    pub(super) self_owner: String,
    pub(super) trait_ref: Option<String>,
    pub(super) impl_stable: Option<(String, RustMinorVersion)>,
    pub(super) impl_const_stable: Option<(String, RustMinorVersion)>,
}

pub(super) struct ContainerScope<'a> {
    pub(super) mod_path: &'a str,
    pub(super) mod_stability: Option<&'a (String, RustMinorVersion)>,
    pub(super) enclosing_impl: Option<&'a EnclosingImplCtx>,
    pub(super) file_macros: &'a BTreeMap<String, DeclarativeMacro>,
    pub(super) depth: usize,
}

struct NominalItem<'a> {
    syntax: &'a SyntaxNode,
    item_kind: ItemKind,
    name: Option<ast::Name>,
    vis: Option<ast::Visibility>,
    gp_list: Option<ast::GenericParamList>,
    wc: Option<ast::WhereClause>,
}

struct ConstOrStaticItem<'a> {
    syntax: &'a SyntaxNode,
    name: Option<ast::Name>,
    vis: Option<ast::Visibility>,
    is_const_item: bool,
}

struct MacroItem<'a> {
    syntax: &'a SyntaxNode,
    name: Option<ast::Name>,
    is_pub: bool,
}

pub(super) fn extract_items_from_container(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    container: &SyntaxNode,
    snapshot: &mut LibraryScanSnapshot,
) {
    if scope.depth > MAX_MACRO_EXPANSION_DEPTH {
        return;
    }

    for child in container.children() {
        match child.kind() {
            SyntaxKind::MODULE => {
                let Some(m) = ast::Module::cast(child) else {
                    continue;
                };
                let Some(name) = m.name() else {
                    continue;
                };
                let sub_path = format!("{}::{}", scope.mod_path, name.text());
                let own_stab = extract_stability_attr(m.syntax(), StabilityAttrKind::Outer)
                    .or_else(|| {
                        m.item_list().and_then(|l| {
                            extract_stability_attr(l.syntax(), StabilityAttrKind::Inner)
                        })
                    });
                let eff_mod_stab = pick_newer_stability(scope.mod_stability.cloned(), own_stab);
                if let Some(list) = m.item_list() {
                    let child_scope = ContainerScope {
                        mod_path: &sub_path,
                        mod_stability: eff_mod_stab.as_ref(),
                        enclosing_impl: None,
                        file_macros: scope.file_macros,
                        depth: scope.depth,
                    };
                    extract_items_from_container(ctx, &child_scope, list.syntax(), snapshot);
                }
            }
            SyntaxKind::IMPL => {
                if let Some(imp) = ast::Impl::cast(child) {
                    process_impl_item(ctx, scope, &imp, snapshot);
                }
            }
            SyntaxKind::FN => {
                if let Some(func) = ast::Fn::cast(child) {
                    process_fn_item(ctx, scope, &func, snapshot);
                }
            }
            SyntaxKind::TRAIT => {
                let Some(tr) = ast::Trait::cast(child) else {
                    continue;
                };
                process_nominal_item(
                    ctx,
                    scope,
                    NominalItem {
                        syntax: tr.syntax(),
                        item_kind: ItemKind::Trait,
                        name: tr.name(),
                        vis: tr.visibility(),
                        gp_list: tr.generic_param_list(),
                        wc: tr.where_clause(),
                    },
                    snapshot,
                );
                if let Some(name) = tr.name()
                    && let Some(assoc_list) = tr.assoc_item_list()
                {
                    let trait_canon = ctx.resolver.canonicalize_path(&format!(
                        "{}::{}",
                        scope.mod_path,
                        name.text()
                    ));
                    let trait_stab = extract_stability_attr(tr.syntax(), StabilityAttrKind::Outer);
                    let impl_ctx = EnclosingImplCtx {
                        self_owner: trait_canon,
                        trait_ref: None,
                        impl_stable: trait_stab,
                        impl_const_stable: None,
                    };
                    let child_scope = ContainerScope {
                        mod_path: scope.mod_path,
                        mod_stability: scope.mod_stability,
                        enclosing_impl: Some(&impl_ctx),
                        file_macros: scope.file_macros,
                        depth: scope.depth,
                    };
                    extract_items_from_container(ctx, &child_scope, assoc_list.syntax(), snapshot);
                }
            }
            SyntaxKind::STRUCT => {
                if let Some(it) = ast::Struct::cast(child) {
                    process_nominal_item(
                        ctx,
                        scope,
                        NominalItem {
                            syntax: it.syntax(),
                            item_kind: ItemKind::Struct,
                            name: it.name(),
                            vis: it.visibility(),
                            gp_list: it.generic_param_list(),
                            wc: it.where_clause(),
                        },
                        snapshot,
                    );
                }
            }
            SyntaxKind::ENUM => {
                if let Some(it) = ast::Enum::cast(child) {
                    process_nominal_item(
                        ctx,
                        scope,
                        NominalItem {
                            syntax: it.syntax(),
                            item_kind: ItemKind::Enum,
                            name: it.name(),
                            vis: it.visibility(),
                            gp_list: it.generic_param_list(),
                            wc: it.where_clause(),
                        },
                        snapshot,
                    );
                }
            }
            SyntaxKind::UNION => {
                if let Some(it) = ast::Union::cast(child) {
                    process_nominal_item(
                        ctx,
                        scope,
                        NominalItem {
                            syntax: it.syntax(),
                            item_kind: ItemKind::Union,
                            name: it.name(),
                            vis: it.visibility(),
                            gp_list: it.generic_param_list(),
                            wc: it.where_clause(),
                        },
                        snapshot,
                    );
                }
            }
            SyntaxKind::TYPE_ALIAS => {
                if let Some(it) = ast::TypeAlias::cast(child) {
                    process_type_alias(ctx, scope, &it, snapshot);
                }
            }
            SyntaxKind::CONST => {
                if let Some(it) = ast::Const::cast(child) {
                    process_const_or_static(
                        ctx,
                        scope,
                        ConstOrStaticItem {
                            syntax: it.syntax(),
                            name: it.name(),
                            vis: it.visibility(),
                            is_const_item: true,
                        },
                        snapshot,
                    );
                }
            }
            SyntaxKind::STATIC => {
                if let Some(it) = ast::Static::cast(child) {
                    process_const_or_static(
                        ctx,
                        scope,
                        ConstOrStaticItem {
                            syntax: it.syntax(),
                            name: it.name(),
                            vis: it.visibility(),
                            is_const_item: false,
                        },
                        snapshot,
                    );
                }
            }
            SyntaxKind::MACRO_RULES => {
                if let Some(mr) = ast::MacroRules::cast(child) {
                    process_macro_item(
                        ctx,
                        scope,
                        MacroItem {
                            syntax: mr.syntax(),
                            name: mr.name(),
                            is_pub: true,
                        },
                        snapshot,
                    );
                }
            }
            SyntaxKind::MACRO_DEF => {
                if let Some(md) = ast::MacroDef::cast(child) {
                    process_macro_item(
                        ctx,
                        scope,
                        MacroItem {
                            syntax: md.syntax(),
                            name: md.name(),
                            is_pub: is_unrestricted_pub(md.visibility()),
                        },
                        snapshot,
                    );
                }
            }
            SyntaxKind::USE => {
                if let Some(u) = ast::Use::cast(child) {
                    process_use_item(ctx, scope.mod_path, &u, snapshot);
                }
            }
            SyntaxKind::MACRO_CALL => {
                if let Some(mc) = ast::MacroCall::cast(child) {
                    expand_macro_call(ctx, scope, &mc, snapshot);
                }
            }
            _ => {}
        }
    }
}

fn process_impl_item(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    imp: &ast::Impl,
    snapshot: &mut LibraryScanSnapshot,
) {
    let impl_generics = collect_generic_param_idents(imp.generic_param_list());
    let raw_self = imp
        .self_ty()
        .map(|t| normalize_type_or_bounds(&t.syntax().text().to_string(), ctx.tier))
        .unwrap_or_default();
    let self_owner =
        ctx.resolver
            .resolve_self_ty_owner(&raw_self, scope.mod_path, &impl_generics, ctx.tier);
    let impl_stable = extract_stability_attr(imp.syntax(), StabilityAttrKind::Outer);
    let impl_const = extract_stability_attr(imp.syntax(), StabilityAttrKind::RustcConst);
    let impl_depr = extract_deprecated_attr(imp.syntax());

    if imp.trait_().is_some() {
        let is_const = impl_const.is_some();
        let (sig, trait_ref, norm_self, where_bounds) =
            format_trait_impl_signature(imp, is_const, ctx.tier);
        let canonical_self = if is_primitive_name(&norm_self).is_some() {
            norm_self.clone()
        } else {
            self_owner.clone()
        };
        let trait_name = trait_ref.clone().unwrap_or_default();
        let canonical_path = format!("<{canonical_self} as {trait_name}>");

        let mut methods = Vec::new();
        if let Some(assoc_list) = imp.assoc_item_list() {
            for assoc in assoc_list.assoc_items() {
                if let ast::AssocItem::Fn(f) = assoc
                    && let Some((body_str, _)) = extract_concise_fn_body(&f)
                    && methods.len() < 4
                {
                    let m_sig = format_fn_signature(&f, is_const, false, ctx.tier);
                    methods.push(format!("{m_sig} {{ {body_str} }}"));
                }
            }
        }

        if impl_stable.is_some() || impl_const.is_some() || impl_depr.is_some() {
            snapshot.items.push(ExtractedAttrItem {
                crate_tier: ctx.tier,
                stable_feat: impl_stable.clone(),
                const_feat: impl_const.clone(),
                deprecated: impl_depr,
                module_stability: scope.mod_stability.cloned(),
                item_kind: ItemKind::TraitImpl,
                canonical_path: canonical_path.clone(),
                trait_ref: Some(trait_name.clone()),
                self_ty: Some(canonical_self.clone()),
                where_bounds,
                reexport_of: None,
                is_prelude: false,
                signature_at_item_stab: sig.clone(),
                signature_const_enabled: impl_const
                    .as_ref()
                    .map(|_| format_trait_impl_signature(imp, true, ctx.tier).0),
                body: None,
                has_trivial_body: false,
                methods,
                has_default_body: true,
            });
        }

        if let Some((_, since)) = &impl_stable {
            let docs_url = build_docs_url(
                ctx.ref_ver_for_docs,
                ctx.tier,
                ItemKind::TraitImpl,
                &canonical_path,
                Some(&trait_name),
                Some(&canonical_self),
                true,
            );
            record_signature_for_diff(
                snapshot,
                SignatureInput {
                    crate_tier: ctx.tier,
                    item_kind: ItemKind::TraitImpl,
                    canonical_path,
                    since: *since,
                    signature: sig,
                    gp_list: imp.generic_param_list(),
                    wc: imp.where_clause(),
                    docs_url,
                },
            );
        }

        if let Some(assoc_list) = imp.assoc_item_list() {
            let impl_ctx = EnclosingImplCtx {
                self_owner,
                trait_ref: Some(trait_name),
                impl_stable,
                impl_const_stable: impl_const,
            };
            let child_scope = ContainerScope {
                mod_path: scope.mod_path,
                mod_stability: scope.mod_stability,
                enclosing_impl: Some(&impl_ctx),
                file_macros: scope.file_macros,
                depth: scope.depth,
            };
            extract_items_from_container(ctx, &child_scope, assoc_list.syntax(), snapshot);
        }
    } else if let Some(assoc_list) = imp.assoc_item_list() {
        let impl_ctx = EnclosingImplCtx {
            self_owner,
            trait_ref: None,
            impl_stable,
            impl_const_stable: impl_const,
        };
        let child_scope = ContainerScope {
            mod_path: scope.mod_path,
            mod_stability: scope.mod_stability,
            enclosing_impl: Some(&impl_ctx),
            file_macros: scope.file_macros,
            depth: scope.depth,
        };
        extract_items_from_container(ctx, &child_scope, assoc_list.syntax(), snapshot);
    }
}

fn process_fn_item(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    func: &ast::Fn,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name_node) = func.name() else {
        return;
    };
    let in_trait_impl = scope.enclosing_impl.is_some_and(|c| c.trait_ref.is_some());
    let in_trait_def = func
        .syntax()
        .parent()
        .and_then(|p| p.parent())
        .is_some_and(|gp| gp.kind() == SyntaxKind::TRAIT);
    if !in_trait_impl && !in_trait_def && !is_unrestricted_pub(func.visibility()) {
        return;
    }

    let fname = name_node.text().to_string();
    let direct_stable = extract_stability_attr(func.syntax(), StabilityAttrKind::Outer);
    let direct_const = extract_stability_attr(func.syntax(), StabilityAttrKind::RustcConst);
    let own_stable = direct_stable
        .clone()
        .or_else(|| scope.enclosing_impl.and_then(|c| c.impl_stable.clone()));
    let own_const = direct_const.clone().or_else(|| {
        scope
            .enclosing_impl
            .and_then(|c| c.impl_const_stable.clone())
    });
    let own_depr = extract_deprecated_attr(func.syntax());

    if own_stable.is_none() && own_const.is_none() && own_depr.is_none() {
        return;
    }

    if in_trait_impl && direct_stable.is_none() && direct_const.is_none() && own_depr.is_none() {
        return;
    }

    let (item_kind, canonical_path) = if let Some(impl_ctx) = scope.enclosing_impl {
        if let Some(ref tr) = impl_ctx.trait_ref {
            (
                ItemKind::AssocFn,
                format!("<{} as {tr}>::{fname}", impl_ctx.self_owner),
            )
        } else {
            (
                ItemKind::AssocFn,
                format!("{}::{fname}", impl_ctx.self_owner),
            )
        }
    } else {
        (
            ItemKind::Fn,
            ctx.resolver
                .canonicalize_path(&format!("{}::{fname}", scope.mod_path)),
        )
    };

    let const_at_stab = match (&own_stable, &own_const) {
        (Some((_, sv)), Some((_, cv))) => cv <= sv,
        (None, Some(_)) => true,
        _ => false,
    };
    let sig_stab = format_fn_signature(func, const_at_stab, true, ctx.tier);
    let sig_const = own_const
        .as_ref()
        .map(|_| format_fn_signature(func, true, true, ctx.tier));
    let (body, has_trivial_body) = match extract_concise_fn_body(func) {
        Some((b, triv)) => (Some(b), triv),
        None => (None, false),
    };
    let has_default_body = func.body().is_some();

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: ctx.tier,
        stable_feat: own_stable.clone(),
        const_feat: own_const,
        deprecated: own_depr,
        module_stability: scope.mod_stability.cloned(),
        item_kind,
        canonical_path: canonical_path.clone(),
        trait_ref: scope.enclosing_impl.and_then(|c| c.trait_ref.clone()),
        self_ty: scope.enclosing_impl.map(|c| c.self_owner.clone()),
        where_bounds: normalize_where_clause(func.where_clause(), ctx.tier),
        reexport_of: None,
        is_prelude: false,
        signature_at_item_stab: sig_stab.clone(),
        signature_const_enabled: sig_const.clone(),
        body,
        has_trivial_body,
        methods: Vec::new(),
        has_default_body,
    });

    if let Some((_, since)) = own_stable {
        let cur_sig = sig_const.unwrap_or(sig_stab);
        let docs_url = build_docs_url(
            ctx.ref_ver_for_docs,
            ctx.tier,
            item_kind,
            &canonical_path,
            None,
            scope.enclosing_impl.map(|c| c.self_owner.as_str()),
            has_default_body,
        );
        record_signature_for_diff(
            snapshot,
            SignatureInput {
                crate_tier: ctx.tier,
                item_kind,
                canonical_path,
                since,
                signature: cur_sig,
                gp_list: func.generic_param_list(),
                wc: func.where_clause(),
                docs_url,
            },
        );
    }
}

fn process_nominal_item(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    item: NominalItem<'_>,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = item.name else {
        return;
    };
    if !is_unrestricted_pub(item.vis) {
        return;
    }
    let ident = name.text().to_string();
    let canonical_path = ctx
        .resolver
        .canonicalize_path(&format!("{}::{ident}", scope.mod_path));

    if let Some(ref gpl) = item.gp_list {
        for param in gpl.generic_params() {
            if let Some((p_feat, p_since)) =
                extract_stability_attr(param.syntax(), StabilityAttrKind::Outer)
            {
                let param_clean = normalize_type_or_bounds(
                    &strip_outer_attrs_from_node(param.syntax()),
                    ctx.tier,
                );
                snapshot.items.push(ExtractedAttrItem {
                    crate_tier: ctx.tier,
                    stable_feat: Some((p_feat, p_since)),
                    const_feat: None,
                    deprecated: None,
                    module_stability: scope.mod_stability.cloned(),
                    item_kind: ItemKind::TypeParamDefault,
                    canonical_path: canonical_path.clone(),
                    trait_ref: None,
                    self_ty: None,
                    where_bounds: None,
                    reexport_of: None,
                    is_prelude: false,
                    signature_at_item_stab: format!("{canonical_path}: <{param_clean}>"),
                    signature_const_enabled: None,
                    body: None,
                    has_trivial_body: false,
                    methods: Vec::new(),
                    has_default_body: true,
                });
            }
        }
    }

    let own_stable = extract_stability_attr(item.syntax, StabilityAttrKind::Outer);
    let own_depr = extract_deprecated_attr(item.syntax);
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }

    let kw = match item.item_kind {
        ItemKind::Struct => "pub struct",
        ItemKind::Enum => "pub enum",
        ItemKind::Union => "pub union",
        ItemKind::Trait => "pub trait",
        _ => "pub",
    };
    let generics = normalize_generic_param_list(item.gp_list.clone(), ctx.tier);
    let supertraits = if item.item_kind == ItemKind::Trait
        && let Some(tr) = ast::Trait::cast(item.syntax.clone())
        && let Some(bounds) = tr.type_bound_list()
    {
        let b = normalize_type_or_bounds(&bounds.syntax().text().to_string(), ctx.tier);
        if b.is_empty() {
            String::new()
        } else {
            format!(": {b}")
        }
    } else {
        String::new()
    };
    let mut sig = format!("{kw} {ident}{generics}{supertraits}");
    if let Some(w) = normalize_where_clause(item.wc.clone(), ctx.tier) {
        sig.push(' ');
        sig.push_str(&w);
    }
    let sig = tidy_rust_spacing(&sig);

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: ctx.tier,
        stable_feat: own_stable.clone(),
        const_feat: None,
        deprecated: own_depr,
        module_stability: scope.mod_stability.cloned(),
        item_kind: item.item_kind,
        canonical_path: canonical_path.clone(),
        trait_ref: None,
        self_ty: None,
        where_bounds: normalize_where_clause(item.wc.clone(), ctx.tier),
        reexport_of: None,
        is_prelude: false,
        signature_at_item_stab: sig.clone(),
        signature_const_enabled: None,
        body: None,
        has_trivial_body: false,
        methods: Vec::new(),
        has_default_body: true,
    });

    if let Some((_, since)) = own_stable {
        let docs_url = build_docs_url(
            ctx.ref_ver_for_docs,
            ctx.tier,
            item.item_kind,
            &canonical_path,
            None,
            None,
            true,
        );
        record_signature_for_diff(
            snapshot,
            SignatureInput {
                crate_tier: ctx.tier,
                item_kind: item.item_kind,
                canonical_path,
                since,
                signature: sig,
                gp_list: item.gp_list,
                wc: item.wc,
                docs_url,
            },
        );
    }
}

fn process_type_alias(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    ta: &ast::TypeAlias,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = ta.name() else {
        return;
    };
    if scope.enclosing_impl.is_none() && !is_unrestricted_pub(ta.visibility()) {
        return;
    }
    let own_stable = extract_stability_attr(ta.syntax(), StabilityAttrKind::Outer);
    let own_depr = extract_deprecated_attr(ta.syntax());
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }
    let ident = name.text().to_string();
    let canonical_path = if let Some(impl_ctx) = scope.enclosing_impl {
        format!("{}::{ident}", impl_ctx.self_owner)
    } else {
        ctx.resolver
            .canonicalize_path(&format!("{}::{ident}", scope.mod_path))
    };
    let generics = normalize_generic_param_list(ta.generic_param_list(), ctx.tier);
    let rhs = ta
        .ty()
        .map(|t| {
            format!(
                " = {}",
                normalize_type_or_bounds(&t.syntax().text().to_string(), ctx.tier)
            )
        })
        .unwrap_or_default();
    let sig = tidy_rust_spacing(&format!("pub type {ident}{generics}{rhs}"));

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: ctx.tier,
        stable_feat: own_stable,
        const_feat: None,
        deprecated: own_depr,
        module_stability: scope.mod_stability.cloned(),
        item_kind: ItemKind::TypeAlias,
        canonical_path,
        trait_ref: None,
        self_ty: None,
        where_bounds: None,
        reexport_of: None,
        is_prelude: false,
        signature_at_item_stab: sig,
        signature_const_enabled: None,
        body: None,
        has_trivial_body: false,
        methods: Vec::new(),
        has_default_body: true,
    });
}

fn process_const_or_static(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    item: ConstOrStaticItem<'_>,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = item.name else {
        return;
    };
    if scope.enclosing_impl.is_none() && !is_unrestricted_pub(item.vis) {
        return;
    }
    let direct_stable = extract_stability_attr(item.syntax, StabilityAttrKind::Outer);
    let own_stable = direct_stable
        .clone()
        .or_else(|| scope.enclosing_impl.and_then(|c| c.impl_stable.clone()));
    let own_depr = extract_deprecated_attr(item.syntax);
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }
    if scope.enclosing_impl.is_some_and(|c| c.trait_ref.is_some())
        && direct_stable.is_none()
        && own_depr.is_none()
    {
        return;
    }
    let ident = name.text().to_string();
    let (item_kind, canonical_path) = if let Some(impl_ctx) = scope.enclosing_impl {
        (
            ItemKind::AssocConst,
            format!("{}::{ident}", impl_ctx.self_owner),
        )
    } else if item.is_const_item {
        (
            ItemKind::Const,
            ctx.resolver
                .canonicalize_path(&format!("{}::{ident}", scope.mod_path)),
        )
    } else {
        (
            ItemKind::Static,
            ctx.resolver
                .canonicalize_path(&format!("{}::{ident}", scope.mod_path)),
        )
    };
    let sig = if item.is_const_item {
        let ty_str = ast::Const::cast(item.syntax.clone())
            .and_then(|c| c.ty())
            .map(|t| normalize_type_or_bounds(&t.syntax().text().to_string(), ctx.tier))
            .unwrap_or_else(|| "_".to_string());
        tidy_rust_spacing(&format!("pub const {ident}: {ty_str}"))
    } else {
        let st = ast::Static::cast(item.syntax.clone());
        let mut_kw = if st.as_ref().and_then(|s| s.mut_token()).is_some() {
            "mut "
        } else {
            ""
        };
        let ty_str = st
            .and_then(|s| s.ty())
            .map(|t| normalize_type_or_bounds(&t.syntax().text().to_string(), ctx.tier))
            .unwrap_or_else(|| "_".to_string());
        tidy_rust_spacing(&format!("pub static {mut_kw}{ident}: {ty_str}"))
    };

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: ctx.tier,
        stable_feat: own_stable,
        const_feat: None,
        deprecated: own_depr,
        module_stability: scope.mod_stability.cloned(),
        item_kind,
        canonical_path,
        trait_ref: None,
        self_ty: scope.enclosing_impl.map(|c| c.self_owner.clone()),
        where_bounds: None,
        reexport_of: None,
        is_prelude: false,
        signature_at_item_stab: sig,
        signature_const_enabled: None,
        body: None,
        has_trivial_body: false,
        methods: Vec::new(),
        has_default_body: true,
    });
}

fn process_macro_item(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    item: MacroItem<'_>,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = item.name else {
        return;
    };
    let exported = item.is_pub || has_outer_attr_named(item.syntax, "macro_export");
    if !exported {
        return;
    }
    let own_stable = extract_stability_attr(item.syntax, StabilityAttrKind::Outer);
    let own_depr = extract_deprecated_attr(item.syntax);
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }
    let ident = name.text().to_string();
    let canonical_path = if has_outer_attr_named(item.syntax, "macro_export") {
        format!("{}::{ident}", ctx.tier.as_str())
    } else {
        ctx.resolver
            .canonicalize_path(&format!("{}::{ident}", scope.mod_path))
    };
    snapshot.items.push(ExtractedAttrItem {
        crate_tier: ctx.tier,
        stable_feat: own_stable,
        const_feat: None,
        deprecated: own_depr,
        module_stability: scope.mod_stability.cloned(),
        item_kind: ItemKind::Macro,
        canonical_path,
        trait_ref: None,
        self_ty: None,
        where_bounds: None,
        reexport_of: None,
        is_prelude: false,
        signature_at_item_stab: format!("macro_rules! {ident}"),
        signature_const_enabled: None,
        body: None,
        has_trivial_body: false,
        methods: Vec::new(),
        has_default_body: true,
    });
}

fn process_use_item(
    ctx: &ScanContext<'_>,
    mod_path: &str,
    u: &ast::Use,
    snapshot: &mut LibraryScanSnapshot,
) {
    if !is_unrestricted_pub(u.visibility()) {
        return;
    }
    let own_stable = extract_stability_attr(u.syntax(), StabilityAttrKind::Outer);
    let own_depr = extract_deprecated_attr(u.syntax());
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }
    let Some(tree) = u.use_tree() else {
        return;
    };
    let is_prelude = mod_path.contains("::prelude");
    let mut leaves = Vec::new();
    flatten_use_tree(&tree, "", &mut leaves);
    for (src_rel, alias, is_glob) in leaves {
        if is_glob {
            continue;
        }
        let Some(exported_name) = alias else {
            continue;
        };
        let resolved_src = ctx
            .resolver
            .canonicalize_path(&resolve_use_source_path(&src_rel, mod_path, ctx.tier));
        let public_path = format!("{mod_path}::{exported_name}");
        snapshot.items.push(ExtractedAttrItem {
            crate_tier: ctx.tier,
            stable_feat: own_stable.clone(),
            const_feat: None,
            deprecated: own_depr.clone(),
            module_stability: None,
            item_kind: ItemKind::Reexport,
            canonical_path: public_path,
            trait_ref: None,
            self_ty: None,
            where_bounds: None,
            reexport_of: Some(resolved_src.clone()),
            is_prelude,
            signature_at_item_stab: format!("pub use {resolved_src} as {exported_name}"),
            signature_const_enabled: None,
            body: None,
            has_trivial_body: false,
            methods: Vec::new(),
            has_default_body: true,
        });
    }
}

pub(super) fn pick_newer_stability(
    a: Option<(String, RustMinorVersion)>,
    b: Option<(String, RustMinorVersion)>,
) -> Option<(String, RustMinorVersion)> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if y.1 >= x.1 {
                Some(y)
            } else {
                Some(x)
            }
        }
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

pub(super) fn extract_stability_attr(
    node: &SyntaxNode,
    kind: StabilityAttrKind,
) -> Option<(String, RustMinorVersion)> {
    let (want_inner, target_name) = match kind {
        StabilityAttrKind::Outer => (false, "stable"),
        StabilityAttrKind::Inner => (true, "stable"),
        StabilityAttrKind::RustcConst => (false, "rustc_const_stable"),
    };
    for attr in node.children().filter_map(ast::Attr::cast) {
        if (attr.excl_token().is_some()) != want_inner {
            continue;
        }
        if attr_name(&attr).as_deref() == Some(target_name) {
            let txt = attr.syntax().text().to_string();
            let feat = extract_kv(&txt, "feature")?;
            let since_str = extract_kv(&txt, "since")?;
            let since = RustMinorVersion::parse_relaxed(&since_str)?;
            return Some((feat, since));
        }
    }
    None
}

fn extract_deprecated_attr(node: &SyntaxNode) -> Option<(RustMinorVersion, Option<String>)> {
    for attr in node.children().filter_map(ast::Attr::cast) {
        if attr.excl_token().is_some() {
            continue;
        }
        if attr_name(&attr).as_deref() == Some("deprecated") {
            let txt = attr.syntax().text().to_string();
            let since_str = extract_kv(&txt, "since")?;
            if since_str.eq_ignore_ascii_case("TBD") {
                return None;
            }
            let since = RustMinorVersion::parse_relaxed(&since_str)?;
            let note = extract_kv(&txt, "note");
            return Some((since, note));
        }
    }
    None
}

fn has_outer_attr_named(node: &SyntaxNode, target: &str) -> bool {
    node.children()
        .filter_map(ast::Attr::cast)
        .any(|a| a.excl_token().is_none() && attr_name(&a).as_deref() == Some(target))
}

fn attr_name(attr: &ast::Attr) -> Option<String> {
    attr.path().map(|p| p.syntax().text().to_string())
}

fn collect_generic_param_idents(gp_list: Option<ast::GenericParamList>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Some(gp_list) = gp_list else {
        return set;
    };
    for p in gp_list.generic_params() {
        match p {
            ast::GenericParam::TypeParam(tp) => {
                if let Some(n) = tp.name() {
                    set.insert(n.text().to_string());
                }
            }
            ast::GenericParam::ConstParam(cp) => {
                if let Some(n) = cp.name() {
                    set.insert(n.text().to_string());
                }
            }
            ast::GenericParam::LifetimeParam(_) => {}
        }
    }
    set
}

pub(super) fn extract_kv(text: &str, key: &str) -> Option<String> {
    let mut rest = text;
    while let Some(pos) = rest.find(key) {
        let before_ok = pos == 0
            || (!rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[pos - 1] != b'_');
        let after = &rest[pos + key.len()..];
        let trimmed = after.trim_start();
        if before_ok
            && let Some(after_eq) = trimmed.strip_prefix('=')
            && let Some(in_quote) = after_eq.trim_start().strip_prefix('"')
        {
            let mut out = String::new();
            let mut chars = in_quote.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(nc) = chars.next() {
                        out.push(nc);
                    }
                } else if c == '"' {
                    return Some(out);
                } else {
                    out.push(c);
                }
            }
        }
        rest = &rest[pos + key.len()..];
    }
    None
}
