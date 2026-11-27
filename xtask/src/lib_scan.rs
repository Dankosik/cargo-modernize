use crate::normalize::{
    FLOAT_PRIMS, INT_PRIMS, UINT_PRIMS, build_docs_url, collapse_ws_outside_strings,
    extract_concise_fn_body, format_fn_signature, format_trait_impl_signature,
    normalize_generic_param_list, normalize_type_or_bounds, normalize_where_clause,
    strip_outer_attrs_from_node, tidy_rust_spacing,
};
use cargo_modernize_core::inventory::{
    CrateTier, EntryKind, InventoryEntry, InventoryItem, ItemKind, RustMinorVersion, TriageHint,
};
use ra_ap_mbe::{DeclarativeMacro, MacroCallStyle};
use ra_ap_parser::TopEntryPoint;
use ra_ap_span::Edition as SpanEdition;
use ra_ap_syntax::{
    AstNode, Edition, SourceFile, SyntaxKind, SyntaxNode,
    ast::{self, HasGenericParams, HasName, HasTypeBounds, HasVisibility},
};
use ra_ap_syntax_bridge::{dummy_test_span_utils::DUMMY, token_tree_to_syntax_node};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) struct ExtractedAttrItem {
    pub crate_tier: CrateTier,
    pub stable_feat: Option<(String, RustMinorVersion)>,
    pub const_feat: Option<(String, RustMinorVersion)>,
    pub deprecated: Option<(RustMinorVersion, Option<String>)>,
    pub module_stability: Option<(String, RustMinorVersion)>,
    pub item_kind: ItemKind,
    pub canonical_path: String,
    pub trait_ref: Option<String>,
    pub self_ty: Option<String>,
    pub where_bounds: Option<String>,
    pub reexport_of: Option<String>,
    pub is_prelude: bool,
    pub signature_at_item_stab: String,
    pub signature_const_enabled: Option<String>,
    pub body: Option<String>,
    pub has_trivial_body: bool,
    pub methods: Vec<String>,
    pub has_default_body: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParamBoundProfile {
    pub has_unsized: bool,
    pub has_default: bool,
    pub bounds: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SignatureRecord {
    pub crate_tier: CrateTier,
    pub item_kind: ItemKind,
    pub canonical_path: String,
    pub since: RustMinorVersion,
    pub signature: String,
    pub param_profiles: Vec<ParamBoundProfile>,
    pub where_predicates: BTreeSet<String>,
    pub docs_url: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct LibraryScanSnapshot {
    pub items: Vec<ExtractedAttrItem>,
    pub raw_tt_stable: BTreeMap<(RustMinorVersion, String), Vec<String>>,
    pub raw_tt_const: BTreeMap<(RustMinorVersion, String), Vec<String>>,
    pub signatures: BTreeMap<(ItemKind, String), SignatureRecord>,
    pub parse_error_files: usize,
}

#[derive(Default, Clone)]
struct CratePathResolver {
    /// Lexical private module paths (`core::num::nonzero`) that are glob-reexported in their parent (`pub use nonzero::*;`).
    glob_promoted_private_mods: BTreeSet<String>,
    /// Explicit `pub use` rewrites from `(source_full_path) -> shortest_public_path` (excluding prelude).
    explicit_rewrites: BTreeMap<String, String>,
    /// Nominal types declared in each lexical module `(mod_path, type_ident) -> canonical_type_path`.
    module_types: BTreeMap<(String, String), String>,
    /// Crate-wide unique nominal type fallback `type_ident -> canonical_type_path`.
    unique_types: BTreeMap<String, Option<String>>,
    /// Module-level `#![stable]` or `#[stable] pub mod` map: `mod_path -> (feature, since)`.
    module_stability: BTreeMap<String, (String, RustMinorVersion)>,
    /// Private modules (`mod foo;` without `pub`).
    private_mods: BTreeSet<String>,
}

impl CratePathResolver {
    fn canonicalize_path(&self, raw_path: &str) -> String {
        if let Some(mapped) = self.explicit_rewrites.get(raw_path) {
            return mapped.clone();
        }
        // Check if a prefix of `raw_path` is in `explicit_rewrites` (e.g. `core::cell::lazy::LazyCell::new`).
        let segments: Vec<&str> = raw_path.split("::").collect();
        for prefix_len in (2..segments.len()).rev() {
            let prefix = segments[..prefix_len].join("::");
            if let Some(mapped_prefix) = self.explicit_rewrites.get(&prefix) {
                let mut out = mapped_prefix.clone();
                for tail in &segments[prefix_len..] {
                    out.push_str("::");
                    out.push_str(tail);
                }
                return out;
            }
        }
        // Strip private intermediate module segments that are glob-reexported (`pub use owned::*;`) or private leaf implementation modules (`mod convert;`).
        let mut cur_segments: Vec<&str> = segments;
        for _ in 0..4 {
            let mut changed = false;
            for idx in (1..cur_segments.len().saturating_sub(1)).rev() {
                let mod_prefix = cur_segments[..=idx].join("::");
                if self.glob_promoted_private_mods.contains(&mod_prefix)
                    || self.private_mods.contains(&mod_prefix)
                {
                    cur_segments.remove(idx);
                    changed = true;
                    break;
                }
            }
            if !changed {
                break;
            }
        }
        cur_segments.join("::")
    }

    fn resolve_self_ty_owner(
        &self,
        raw_self_ty: &str,
        mod_path: &str,
        impl_generic_names: &BTreeSet<String>,
        crate_tier: CrateTier,
    ) -> String {
        let norm = normalize_type_or_bounds(raw_self_ty, crate_tier);
        let trimmed = norm.trim();
        if crate::normalize::is_primitive_name(trimmed).is_some() {
            // Normalize `*const T` / `[T]` / `&[T]` cleanly.
            return trimmed.to_string();
        }
        let (head, gen_tail) = match trimmed.find('<') {
            Some(idx) => (trimmed[..idx].trim(), Some(trimmed[idx..].trim())),
            None => (trimmed, None),
        };
        let resolved_head = if head.contains("::") {
            self.canonicalize_path(head)
        } else if let Some(p) = self
            .module_types
            .get(&(mod_path.to_string(), head.to_string()))
        {
            self.canonicalize_path(p)
        } else if let Some(Some(p)) = self.unique_types.get(head) {
            self.canonicalize_path(p)
        } else {
            self.canonicalize_path(&format!("{mod_path}::{head}"))
        };

        // Keep concrete type arguments (`NonZero<u8>`), drop purely generic ones (`LazyCell<T>`).
        if let Some(tail) = gen_tail
            && has_concrete_type_arg(tail, impl_generic_names)
        {
            format!("{resolved_head}{tail}")
        } else {
            resolved_head
        }
    }

    fn effective_module_stability(&self, mod_path: &str) -> Option<(String, RustMinorVersion)> {
        let segs: Vec<&str> = mod_path.split("::").collect();
        let mut best: Option<(String, RustMinorVersion)> = None;
        for len in 1..=segs.len() {
            let prefix = segs[..len].join("::");
            if let Some((feat, ver)) = self.module_stability.get(&prefix)
                && best.as_ref().is_none_or(|(_, bv)| *ver > *bv)
            {
                best = Some((feat.clone(), *ver));
            }
        }
        best
    }
}

fn has_concrete_type_arg(gen_tail: &str, impl_generic_names: &BTreeSet<String>) -> bool {
    let inner = gen_tail
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(gen_tail);
    for arg in split_top_level_commas(inner) {
        let a = arg.trim();
        if a.is_empty() || a.starts_with('\'') {
            continue;
        }
        if !impl_generic_names.contains(a) {
            return true;
        }
    }
    false
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

/// Scans `library/{core,alloc,std,proc_macro}/src` at a single checked-out tree.
pub(crate) fn scan_library_tree(
    lib_root: &Path,
    ref_ver_for_docs: RustMinorVersion,
) -> LibraryScanSnapshot {
    let mut snapshot = LibraryScanSnapshot::default();
    let db = salsa::DatabaseImpl::default();
    let ed = SpanEdition::Edition2024;

    let tiers = [
        (CrateTier::Core, "core"),
        (CrateTier::Alloc, "alloc"),
        (CrateTier::Std, "std"),
        (CrateTier::ProcMacro, "proc_macro"),
    ];

    let mut upstream_macros: BTreeMap<String, Vec<DeclarativeMacro>> = BTreeMap::new();

    for (tier, dir_name) in tiers {
        let src_dir = lib_root.join(dir_name).join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        walk_rs_excluding_tests(&src_dir, &mut files);
        files.sort();

        let mut parsed_files: Vec<(PathBuf, String, String, String, ast::SourceFile)> = Vec::new();
        let mut crate_macros: BTreeMap<String, Vec<DeclarativeMacro>> = BTreeMap::new();
        let mut file_local_macros: BTreeMap<PathBuf, BTreeMap<String, DeclarativeMacro>> =
            BTreeMap::new();
        let mut resolver = CratePathResolver::default();

        // Pass 1: parse all files, build module paths, collect macros, module stability, and nominal types.
        for f in &files {
            let Ok(src) = fs::read_to_string(f) else {
                continue;
            };
            let rel = f
                .strip_prefix(&src_dir)
                .unwrap_or(f)
                .to_string_lossy()
                .replace('\\', "/");
            let mod_path = file_rel_to_mod_path(tier.as_str(), &rel);
            let parsed = SourceFile::parse(&src, Edition::Edition2024);
            if !parsed.errors().is_empty() {
                snapshot.parse_error_files += 1;
            }
            let root = parsed.tree();

            // Inner `#![stable]` on file root
            if let Some((feat, since)) = extract_inner_stable_attr(root.syntax()) {
                resolver
                    .module_stability
                    .insert(mod_path.clone(), (feat, since));
            }

            // Collect macros in this file
            let mut local_map = BTreeMap::new();
            for node in root.syntax().descendants() {
                if let Some(mr) = ast::MacroRules::cast(node.clone())
                    && let Some(name) = mr.name()
                    && let Some(tt) = mr.token_tree()
                {
                    let mname = name.text().to_string();
                    let decl_tt = node_to_tt(&tt);
                    let dm = DeclarativeMacro::parse_macro_rules(&decl_tt, |_| ed);
                    local_map.insert(mname.clone(), dm.clone());
                    crate_macros.entry(mname).or_default().push(dm);
                } else if let Some(md) = ast::MacroDef::cast(node)
                    && let Some(name) = md.name()
                    && let Some(body) = md.body()
                {
                    let mname = name.text().to_string();
                    let body_tt = node_to_tt(&body);
                    let args_tt = md.args().map(|a| node_to_tt(&a));
                    let dm = DeclarativeMacro::parse_macro2(args_tt.as_ref(), &body_tt, |_| ed);
                    local_map.insert(mname.clone(), dm.clone());
                    crate_macros.entry(mname).or_default().push(dm);
                }
            }
            file_local_macros.insert(f.clone(), local_map);

            // Collect module declarations, nominal types, and `pub use` rewrites.
            collect_module_metadata(root.syntax(), &mod_path, &mut resolver);

            parsed_files.push((f.clone(), rel, mod_path, src, root));
        }

        // Second sub-pass on `pub use` after all private_mods are known.
        for (_, _, mod_path, _, root) in &parsed_files {
            collect_pub_use_rewrites(root.syntax(), mod_path, tier, &mut resolver);
        }

        // Pass 2: AST + MBE item extraction and Zero-Loss raw TOKEN_TREE check.
        for (f, rel, mod_path, src, root) in &parsed_files {
            let rel_with_crate = format!("{}/{rel}", tier.as_str());
            let mut seen_attr_hash_offsets = BTreeSet::new();
            record_direct_ast_attr_offsets(root.syntax(), &mut seen_attr_hash_offsets);
            scan_raw_token_trees_for_zero_loss(
                root.syntax(),
                src,
                &rel_with_crate,
                &seen_attr_hash_offsets,
                &mut snapshot.raw_tt_stable,
                &mut snapshot.raw_tt_const,
            );

            let inherited_mod_stab = resolver.effective_module_stability(mod_path);
            extract_items_from_container(
                &db,
                root.syntax(),
                mod_path,
                tier,
                ref_ver_for_docs,
                inherited_mod_stab.as_ref(),
                None,
                &resolver,
                &file_local_macros[f],
                &crate_macros,
                &upstream_macros,
                0,
                &mut snapshot,
            );
        }

        for (k, v) in crate_macros {
            upstream_macros.entry(k).or_default().extend(v);
        }
    }

    snapshot
}

fn walk_rs_excluding_tests(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if p.is_dir() {
            if matches!(
                name.as_str(),
                "tests" | "benches" | "stdarch" | "std_detect"
            ) {
                continue;
            }
            walk_rs_excluding_tests(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

fn file_rel_to_mod_path(crate_name: &str, rel: &str) -> String {
    if rel == "lib.rs" {
        return crate_name.to_string();
    }
    let without_ext = rel.strip_suffix(".rs").unwrap_or(rel);
    let without_mod = without_ext.strip_suffix("/mod").unwrap_or(without_ext);
    format!("{crate_name}::{}", without_mod.replace('/', "::"))
}

fn collect_module_metadata(
    container: &SyntaxNode,
    mod_path: &str,
    resolver: &mut CratePathResolver,
) {
    for child in container.children() {
        match child.kind() {
            SyntaxKind::MODULE => {
                let Some(m) = ast::Module::cast(child) else {
                    continue;
                };
                let Some(name_node) = m.name() else {
                    continue;
                };
                let sub_name = name_node.text().to_string();
                let child_mod_path = format!("{mod_path}::{sub_name}");
                let is_pub = is_unrestricted_pub(m.visibility());
                if !is_pub {
                    resolver.private_mods.insert(child_mod_path.clone());
                }
                if let Some((feat, since)) = extract_outer_stable_attr(m.syntax()) {
                    resolver
                        .module_stability
                        .insert(child_mod_path.clone(), (feat, since));
                }
                if let Some(item_list) = m.item_list() {
                    if let Some((feat, since)) = extract_inner_stable_attr(item_list.syntax()) {
                        resolver
                            .module_stability
                            .insert(child_mod_path.clone(), (feat, since));
                    }
                    collect_module_metadata(item_list.syntax(), &child_mod_path, resolver);
                }
            }
            SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::UNION
            | SyntaxKind::TRAIT
            | SyntaxKind::TYPE_ALIAS => {
                if let Some(name) = item_name(&child) {
                    let full = format!("{mod_path}::{name}");
                    resolver
                        .module_types
                        .insert((mod_path.to_string(), name.clone()), full.clone());
                    resolver
                        .unique_types
                        .entry(name)
                        .and_modify(|slot| {
                            if slot.as_deref() != Some(full.as_str()) {
                                *slot = None;
                            }
                        })
                        .or_insert_with(|| Some(full));
                }
            }
            _ => {}
        }
    }
}

fn collect_pub_use_rewrites(
    container: &SyntaxNode,
    mod_path: &str,
    tier: CrateTier,
    resolver: &mut CratePathResolver,
) {
    let is_prelude_mod = mod_path.contains("::prelude");
    for child in container.children() {
        if let Some(m) = ast::Module::cast(child.clone())
            && let Some(name) = m.name()
            && let Some(list) = m.item_list()
        {
            let sub_path = format!("{mod_path}::{}", name.text());
            collect_pub_use_rewrites(list.syntax(), &sub_path, tier, resolver);
        } else if let Some(u) = ast::Use::cast(child) {
            if !is_unrestricted_pub(u.visibility()) || is_prelude_mod {
                continue;
            }
            if let Some(tree) = u.use_tree() {
                let mut leaves = Vec::new();
                flatten_use_tree(&tree, "", &mut leaves);
                for (src_rel, alias, is_glob) in leaves {
                    let resolved_src = resolve_use_source_path(&src_rel, mod_path, tier);
                    if is_glob {
                        if resolver.private_mods.contains(&resolved_src) {
                            resolver.glob_promoted_private_mods.insert(resolved_src);
                        }
                    } else if let Some(exported_name) = alias {
                        // Only rewrite paths within the same crate (`core::...` -> `core::...`).
                        if resolved_src.starts_with(&format!("{}::", tier.as_str())) {
                            let public_target = format!("{mod_path}::{exported_name}");
                            let replace = resolver.explicit_rewrites.get(&resolved_src).is_none_or(
                                |existing| {
                                    public_target.matches("::").count()
                                        < existing.matches("::").count()
                                },
                            );
                            if replace && public_target != resolved_src {
                                resolver
                                    .explicit_rewrites
                                    .insert(resolved_src, public_target);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn flatten_use_tree(
    tree: &ast::UseTree,
    prefix: &str,
    out: &mut Vec<(String, Option<String>, bool)>,
) {
    let cur_path = if let Some(p) = tree.path() {
        let p_txt = collapse_ws_outside_strings(&p.syntax().text().to_string()).replace(' ', "");
        if prefix.is_empty() {
            p_txt
        } else if p_txt == "self" {
            prefix.to_string()
        } else {
            format!("{prefix}::{p_txt}")
        }
    } else {
        prefix.to_string()
    };

    if tree.star_token().is_some() {
        out.push((cur_path, None, true));
        return;
    }
    if let Some(list) = tree.use_tree_list() {
        for sub in list.use_trees() {
            flatten_use_tree(&sub, &cur_path, out);
        }
        return;
    }
    if !cur_path.is_empty() {
        let alias = if let Some(ren) = tree.rename() {
            if ren.underscore_token().is_some() {
                None
            } else {
                ren.name().map(|n| n.text().to_string())
            }
        } else {
            cur_path.rsplit("::").next().map(|s| s.to_string())
        };
        out.push((cur_path, alias, false));
    }
}

fn resolve_use_source_path(src: &str, mod_path: &str, tier: CrateTier) -> String {
    if let Some(rest) = src.strip_prefix("crate::") {
        format!("{}::{rest}", tier.as_str())
    } else if let Some(rest) = src.strip_prefix("self::") {
        format!("{mod_path}::{rest}")
    } else if let Some(rest) = src.strip_prefix("super::") {
        let parent = mod_path
            .rsplit_once("::")
            .map(|(p, _)| p)
            .unwrap_or(mod_path);
        resolve_use_source_path(rest, parent, tier)
    } else if let Some(rest) = src.strip_prefix("alloc_crate::") {
        format!("alloc::{rest}")
    } else if src.starts_with("core::") || src.starts_with("alloc::") || src.starts_with("std::") {
        src.to_string()
    } else {
        format!("{mod_path}::{src}")
    }
}

#[derive(Clone)]
struct EnclosingImplCtx {
    self_owner: String,
    trait_ref: Option<String>,
    impl_stable: Option<(String, RustMinorVersion)>,
    impl_const_stable: Option<(String, RustMinorVersion)>,
}

#[allow(clippy::too_many_arguments)]
fn extract_items_from_container(
    db: &salsa::DatabaseImpl,
    container: &SyntaxNode,
    mod_path: &str,
    tier: CrateTier,
    ref_ver_for_docs: RustMinorVersion,
    mod_stability: Option<&(String, RustMinorVersion)>,
    enclosing_impl: Option<&EnclosingImplCtx>,
    resolver: &CratePathResolver,
    file_macros: &BTreeMap<String, DeclarativeMacro>,
    crate_macros: &BTreeMap<String, Vec<DeclarativeMacro>>,
    upstream_macros: &BTreeMap<String, Vec<DeclarativeMacro>>,
    depth: usize,
    snapshot: &mut LibraryScanSnapshot,
) {
    if depth > 24 {
        return;
    }
    let ed = SpanEdition::Edition2024;

    for child in container.children() {
        match child.kind() {
            SyntaxKind::MODULE => {
                let Some(m) = ast::Module::cast(child) else {
                    continue;
                };
                let Some(name) = m.name() else {
                    continue;
                };
                let sub_path = format!("{mod_path}::{}", name.text());
                let own_stab = extract_outer_stable_attr(m.syntax()).or_else(|| {
                    m.item_list()
                        .and_then(|l| extract_inner_stable_attr(l.syntax()))
                });
                let eff_mod_stab = pick_newer_stability(mod_stability.cloned(), own_stab);
                if let Some(list) = m.item_list() {
                    extract_items_from_container(
                        db,
                        list.syntax(),
                        &sub_path,
                        tier,
                        ref_ver_for_docs,
                        eff_mod_stab.as_ref(),
                        None,
                        resolver,
                        file_macros,
                        crate_macros,
                        upstream_macros,
                        depth,
                        snapshot,
                    );
                }
            }
            SyntaxKind::IMPL => {
                let Some(imp) = ast::Impl::cast(child) else {
                    continue;
                };
                let impl_generics = collect_generic_param_idents(imp.generic_param_list());
                let raw_self = imp
                    .self_ty()
                    .map(|t| normalize_type_or_bounds(&t.syntax().text().to_string(), tier))
                    .unwrap_or_default();
                let self_owner =
                    resolver.resolve_self_ty_owner(&raw_self, mod_path, &impl_generics, tier);
                let impl_stable = extract_outer_stable_attr(imp.syntax());
                let impl_const = extract_rustc_const_stable_attr(imp.syntax());
                let impl_depr = extract_deprecated_attr(imp.syntax());

                if imp.trait_().is_some() {
                    let is_const = impl_const.is_some();
                    let (sig, trait_ref, norm_self, where_bounds) =
                        format_trait_impl_signature(&imp, is_const, tier);
                    let canonical_self =
                        if crate::normalize::is_primitive_name(&norm_self).is_some() {
                            norm_self.clone()
                        } else {
                            self_owner.clone()
                        };
                    let trait_name = trait_ref.clone().unwrap_or_default();
                    let canonical_path = format!("<{canonical_self} as {trait_name}>");

                    // Record short trait impl method snippets (`fn from(small: bool) -> f64 { ... }`)
                    let mut methods = Vec::new();
                    if let Some(assoc_list) = imp.assoc_item_list() {
                        for assoc in assoc_list.assoc_items() {
                            if let ast::AssocItem::Fn(f) = assoc
                                && let Some((body_str, _)) = extract_concise_fn_body(&f)
                                && methods.len() < 4
                            {
                                let m_sig = format_fn_signature(&f, is_const, false, tier);
                                methods.push(format!("{m_sig} {{ {body_str} }}"));
                            }
                        }
                    }

                    if impl_stable.is_some() || impl_const.is_some() || impl_depr.is_some() {
                        snapshot.items.push(ExtractedAttrItem {
                            crate_tier: tier,
                            stable_feat: impl_stable.clone(),
                            const_feat: impl_const.clone(),
                            deprecated: impl_depr,
                            module_stability: mod_stability.cloned(),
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
                                .map(|_| format_trait_impl_signature(&imp, true, tier).0),
                            body: None,
                            has_trivial_body: false,
                            methods,
                            has_default_body: true,
                        });
                    }

                    if let Some((_, since)) = &impl_stable {
                        let docs_url = build_docs_url(
                            ref_ver_for_docs,
                            tier,
                            ItemKind::TraitImpl,
                            &canonical_path,
                            Some(&trait_name),
                            Some(&canonical_self),
                            true,
                        );
                        record_signature_for_diff(
                            snapshot,
                            tier,
                            ItemKind::TraitImpl,
                            canonical_path,
                            *since,
                            sig,
                            imp.generic_param_list(),
                            imp.where_clause(),
                            docs_url,
                        );
                    }

                    // Also descend into trait impl items in case individual associated items or macro calls inside carry attributes!
                    if let Some(assoc_list) = imp.assoc_item_list() {
                        let ctx = EnclosingImplCtx {
                            self_owner,
                            trait_ref: Some(trait_name),
                            impl_stable,
                            impl_const_stable: impl_const,
                        };
                        extract_items_from_container(
                            db,
                            assoc_list.syntax(),
                            mod_path,
                            tier,
                            ref_ver_for_docs,
                            mod_stability,
                            Some(&ctx),
                            resolver,
                            file_macros,
                            crate_macros,
                            upstream_macros,
                            depth,
                            snapshot,
                        );
                    }
                } else if let Some(assoc_list) = imp.assoc_item_list() {
                    // Inherent `impl Type { ... }`
                    let ctx = EnclosingImplCtx {
                        self_owner,
                        trait_ref: None,
                        impl_stable,
                        impl_const_stable: impl_const,
                    };
                    extract_items_from_container(
                        db,
                        assoc_list.syntax(),
                        mod_path,
                        tier,
                        ref_ver_for_docs,
                        mod_stability,
                        Some(&ctx),
                        resolver,
                        file_macros,
                        crate_macros,
                        upstream_macros,
                        depth,
                        snapshot,
                    );
                }
            }
            SyntaxKind::FN => {
                let Some(func) = ast::Fn::cast(child) else {
                    continue;
                };
                process_fn_item(
                    &func,
                    mod_path,
                    tier,
                    ref_ver_for_docs,
                    mod_stability,
                    enclosing_impl,
                    resolver,
                    snapshot,
                );
            }
            SyntaxKind::TRAIT => {
                let Some(tr) = ast::Trait::cast(child) else {
                    continue;
                };
                process_nominal_item(
                    tr.syntax(),
                    ItemKind::Trait,
                    tr.name(),
                    tr.visibility(),
                    tr.generic_param_list(),
                    tr.where_clause(),
                    mod_path,
                    tier,
                    ref_ver_for_docs,
                    mod_stability,
                    resolver,
                    snapshot,
                );
                // Associated methods on traits (`Iterator::is_sorted`, `BuildHasher::hash_one`, etc.)
                if let Some(name) = tr.name()
                    && let Some(assoc_list) = tr.assoc_item_list()
                {
                    let trait_canon =
                        resolver.canonicalize_path(&format!("{mod_path}::{}", name.text()));
                    let trait_stab = extract_outer_stable_attr(tr.syntax());
                    let ctx = EnclosingImplCtx {
                        self_owner: trait_canon,
                        trait_ref: None,
                        impl_stable: trait_stab,
                        impl_const_stable: None,
                    };
                    extract_items_from_container(
                        db,
                        assoc_list.syntax(),
                        mod_path,
                        tier,
                        ref_ver_for_docs,
                        mod_stability,
                        Some(&ctx),
                        resolver,
                        file_macros,
                        crate_macros,
                        upstream_macros,
                        depth,
                        snapshot,
                    );
                }
            }
            SyntaxKind::STRUCT => {
                if let Some(it) = ast::Struct::cast(child) {
                    process_nominal_item(
                        it.syntax(),
                        ItemKind::Struct,
                        it.name(),
                        it.visibility(),
                        it.generic_param_list(),
                        it.where_clause(),
                        mod_path,
                        tier,
                        ref_ver_for_docs,
                        mod_stability,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::ENUM => {
                if let Some(it) = ast::Enum::cast(child) {
                    process_nominal_item(
                        it.syntax(),
                        ItemKind::Enum,
                        it.name(),
                        it.visibility(),
                        it.generic_param_list(),
                        it.where_clause(),
                        mod_path,
                        tier,
                        ref_ver_for_docs,
                        mod_stability,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::UNION => {
                if let Some(it) = ast::Union::cast(child) {
                    process_nominal_item(
                        it.syntax(),
                        ItemKind::Union,
                        it.name(),
                        it.visibility(),
                        it.generic_param_list(),
                        it.where_clause(),
                        mod_path,
                        tier,
                        ref_ver_for_docs,
                        mod_stability,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::TYPE_ALIAS => {
                if let Some(it) = ast::TypeAlias::cast(child) {
                    process_type_alias(
                        &it,
                        mod_path,
                        tier,
                        mod_stability,
                        enclosing_impl,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::CONST => {
                if let Some(it) = ast::Const::cast(child) {
                    process_const_or_static(
                        it.syntax(),
                        it.name(),
                        it.visibility(),
                        true,
                        mod_path,
                        tier,
                        mod_stability,
                        enclosing_impl,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::STATIC => {
                if let Some(it) = ast::Static::cast(child) {
                    process_const_or_static(
                        it.syntax(),
                        it.name(),
                        it.visibility(),
                        false,
                        mod_path,
                        tier,
                        mod_stability,
                        enclosing_impl,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::MACRO_RULES => {
                if let Some(mr) = ast::MacroRules::cast(child) {
                    process_macro_item(
                        mr.syntax(),
                        mr.name(),
                        true,
                        mod_path,
                        tier,
                        mod_stability,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::MACRO_DEF => {
                if let Some(md) = ast::MacroDef::cast(child) {
                    process_macro_item(
                        md.syntax(),
                        md.name(),
                        is_unrestricted_pub(md.visibility()),
                        mod_path,
                        tier,
                        mod_stability,
                        resolver,
                        snapshot,
                    );
                }
            }
            SyntaxKind::USE => {
                if let Some(u) = ast::Use::cast(child) {
                    process_use_item(&u, mod_path, tier, resolver, snapshot);
                }
            }
            SyntaxKind::MACRO_CALL => {
                if let Some(mc) = ast::MacroCall::cast(child) {
                    expand_macro_call(
                        db,
                        &mc,
                        mod_path,
                        tier,
                        ref_ver_for_docs,
                        mod_stability,
                        enclosing_impl,
                        resolver,
                        file_macros,
                        crate_macros,
                        upstream_macros,
                        depth,
                        ed,
                        snapshot,
                    );
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_macro_call(
    db: &salsa::DatabaseImpl,
    mc: &ast::MacroCall,
    mod_path: &str,
    tier: CrateTier,
    ref_ver_for_docs: RustMinorVersion,
    mod_stability: Option<&(String, RustMinorVersion)>,
    enclosing_impl: Option<&EnclosingImplCtx>,
    resolver: &CratePathResolver,
    file_macros: &BTreeMap<String, DeclarativeMacro>,
    crate_macros: &BTreeMap<String, Vec<DeclarativeMacro>>,
    upstream_macros: &BTreeMap<String, Vec<DeclarativeMacro>>,
    depth: usize,
    ed: SpanEdition,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(path) = mc.path() else {
        return;
    };
    let mname = path
        .segment()
        .and_then(|s| s.name_ref())
        .map(|n| n.text().to_string())
        .unwrap_or_default();
    if mname.is_empty() {
        return;
    }
    let Some(tt_node) = mc.token_tree() else {
        return;
    };

    let mut candidates: Vec<&DeclarativeMacro> = Vec::new();
    if let Some(fm) = file_macros.get(&mname) {
        candidates.push(fm);
    }
    if let Some(cm) = crate_macros.get(&mname) {
        candidates.extend(cm.iter());
    }
    if let Some(um) = upstream_macros.get(&mname) {
        candidates.extend(um.iter());
    }
    if candidates.is_empty() {
        return;
    }

    // Some macro invocations carry outer `#[stable]` directly on the `MacroCall` itself!
    let call_outer_stable = extract_outer_stable_attr(mc.syntax());
    let eff_mod_stab = pick_newer_stability(mod_stability.cloned(), call_outer_stable);

    let arg_tt = node_to_tt(&tt_node);
    for mac in candidates {
        let res = mac.expand(db, &arg_tt, |_| (), MacroCallStyle::FnLike, DUMMY);
        if res.err.is_some() {
            continue;
        }
        let (parsed_exp, _) =
            token_tree_to_syntax_node(&res.value.0, TopEntryPoint::MacroItems, &mut |_| ed);
        let exp_node = parsed_exp.syntax_node();

        let mut merged_file_macros = file_macros.clone();
        for sub in exp_node.children() {
            if let Some(mr) = ast::MacroRules::cast(sub.clone())
                && let Some(name) = mr.name()
                && let Some(tt) = mr.token_tree()
            {
                let decl_tt = node_to_tt(&tt);
                let dm = DeclarativeMacro::parse_macro_rules(&decl_tt, |_| ed);
                merged_file_macros.insert(name.text().to_string(), dm);
            } else if let Some(md) = ast::MacroDef::cast(sub)
                && let Some(name) = md.name()
                && let Some(body) = md.body()
            {
                let body_tt = node_to_tt(&body);
                let args_tt = md.args().map(|a| node_to_tt(&a));
                let dm = DeclarativeMacro::parse_macro2(args_tt.as_ref(), &body_tt, |_| ed);
                merged_file_macros.insert(name.text().to_string(), dm);
            }
        }

        extract_items_from_container(
            db,
            &exp_node,
            mod_path,
            tier,
            ref_ver_for_docs,
            eff_mod_stab.as_ref(),
            enclosing_impl,
            resolver,
            &merged_file_macros,
            crate_macros,
            upstream_macros,
            depth + 1,
            snapshot,
        );
        break;
    }
}

#[allow(clippy::too_many_arguments)]
fn process_fn_item(
    func: &ast::Fn,
    mod_path: &str,
    tier: CrateTier,
    ref_ver_for_docs: RustMinorVersion,
    mod_stability: Option<&(String, RustMinorVersion)>,
    enclosing_impl: Option<&EnclosingImplCtx>,
    resolver: &CratePathResolver,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name_node) = func.name() else {
        return;
    };
    // Skip private helper functions unless inside a trait or trait impl.
    let in_trait_impl = enclosing_impl.is_some_and(|c| c.trait_ref.is_some());
    let in_trait_def = func
        .syntax()
        .parent()
        .and_then(|p| p.parent())
        .is_some_and(|gp| gp.kind() == SyntaxKind::TRAIT);
    if !in_trait_impl && !in_trait_def && !is_unrestricted_pub(func.visibility()) {
        return;
    }

    let fname = name_node.text().to_string();
    let own_stable = extract_outer_stable_attr(func.syntax())
        .or_else(|| enclosing_impl.and_then(|c| c.impl_stable.clone()));
    let own_const = extract_rustc_const_stable_attr(func.syntax())
        .or_else(|| enclosing_impl.and_then(|c| c.impl_const_stable.clone()));
    let own_depr = extract_deprecated_attr(func.syntax());

    if own_stable.is_none() && own_const.is_none() && own_depr.is_none() {
        return;
    }

    // If inside a `TraitImpl` where the `TraitImpl` itself carries the exact same `stable` feature,
    // don't duplicate the trait method as a standalone `AssocFn` unless it has its own distinct feature!
    if in_trait_impl
        && extract_outer_stable_attr(func.syntax()).is_none()
        && extract_rustc_const_stable_attr(func.syntax()).is_none()
        && own_depr.is_none()
    {
        return;
    }

    let (item_kind, canonical_path) = if let Some(ctx) = enclosing_impl {
        if let Some(ref tr) = ctx.trait_ref {
            (
                ItemKind::AssocFn,
                format!("<{} as {tr}>::{fname}", ctx.self_owner),
            )
        } else {
            (ItemKind::AssocFn, format!("{}::{fname}", ctx.self_owner))
        }
    } else {
        (
            ItemKind::Fn,
            resolver.canonicalize_path(&format!("{mod_path}::{fname}")),
        )
    };

    let const_at_stab = match (&own_stable, &own_const) {
        (Some((_, sv)), Some((_, cv))) => cv <= sv,
        (None, Some(_)) => true,
        _ => false,
    };
    let sig_stab = format_fn_signature(func, const_at_stab, true, tier);
    let sig_const = own_const
        .as_ref()
        .map(|_| format_fn_signature(func, true, true, tier));
    let (body, has_trivial_body) = match extract_concise_fn_body(func) {
        Some((b, triv)) => (Some(b), triv),
        None => (None, false),
    };
    let has_default_body = func.body().is_some();

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: tier,
        stable_feat: own_stable.clone(),
        const_feat: own_const,
        deprecated: own_depr,
        module_stability: mod_stability.cloned(),
        item_kind,
        canonical_path: canonical_path.clone(),
        trait_ref: enclosing_impl.and_then(|c| c.trait_ref.clone()),
        self_ty: enclosing_impl.map(|c| c.self_owner.clone()),
        where_bounds: normalize_where_clause(func.where_clause(), tier),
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
            ref_ver_for_docs,
            tier,
            item_kind,
            &canonical_path,
            None,
            enclosing_impl.map(|c| c.self_owner.as_str()),
            has_default_body,
        );
        record_signature_for_diff(
            snapshot,
            tier,
            item_kind,
            canonical_path,
            since,
            cur_sig,
            func.generic_param_list(),
            func.where_clause(),
            docs_url,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn process_nominal_item(
    syntax: &SyntaxNode,
    item_kind: ItemKind,
    name: Option<ast::Name>,
    vis: Option<ast::Visibility>,
    gp_list: Option<ast::GenericParamList>,
    wc: Option<ast::WhereClause>,
    mod_path: &str,
    tier: CrateTier,
    ref_ver_for_docs: RustMinorVersion,
    mod_stability: Option<&(String, RustMinorVersion)>,
    resolver: &CratePathResolver,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = name else {
        return;
    };
    if !is_unrestricted_pub(vis) {
        return;
    }
    let ident = name.text().to_string();
    let canonical_path = resolver.canonicalize_path(&format!("{mod_path}::{ident}"));

    // Check `#[stable]` on individual generic parameters (e.g. `#[stable] A = Global`)!
    if let Some(ref gpl) = gp_list {
        for param in gpl.generic_params() {
            if let Some((p_feat, p_since)) = extract_outer_stable_attr(param.syntax()) {
                let param_clean =
                    normalize_type_or_bounds(&strip_outer_attrs_from_node(param.syntax()), tier);
                snapshot.items.push(ExtractedAttrItem {
                    crate_tier: tier,
                    stable_feat: Some((p_feat, p_since)),
                    const_feat: None,
                    deprecated: None,
                    module_stability: mod_stability.cloned(),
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

    let own_stable = extract_outer_stable_attr(syntax);
    let own_depr = extract_deprecated_attr(syntax);
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }

    let kw = match item_kind {
        ItemKind::Struct => "pub struct",
        ItemKind::Enum => "pub enum",
        ItemKind::Union => "pub union",
        ItemKind::Trait => "pub trait",
        _ => "pub",
    };
    let generics = normalize_generic_param_list(gp_list.clone(), tier);
    let supertraits = if item_kind == ItemKind::Trait
        && let Some(tr) = ast::Trait::cast(syntax.clone())
        && let Some(bounds) = tr.type_bound_list()
    {
        let b = normalize_type_or_bounds(&bounds.syntax().text().to_string(), tier);
        if b.is_empty() {
            String::new()
        } else {
            format!(": {b}")
        }
    } else {
        String::new()
    };
    let mut sig = format!("{kw} {ident}{generics}{supertraits}");
    if let Some(w) = normalize_where_clause(wc.clone(), tier) {
        sig.push(' ');
        sig.push_str(&w);
    }
    let sig = tidy_rust_spacing(&sig);

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: tier,
        stable_feat: own_stable.clone(),
        const_feat: None,
        deprecated: own_depr,
        module_stability: mod_stability.cloned(),
        item_kind,
        canonical_path: canonical_path.clone(),
        trait_ref: None,
        self_ty: None,
        where_bounds: normalize_where_clause(wc.clone(), tier),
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
            ref_ver_for_docs,
            tier,
            item_kind,
            &canonical_path,
            None,
            None,
            true,
        );
        record_signature_for_diff(
            snapshot,
            tier,
            item_kind,
            canonical_path,
            since,
            sig,
            gp_list,
            wc,
            docs_url,
        );
    }
}

fn process_type_alias(
    ta: &ast::TypeAlias,
    mod_path: &str,
    tier: CrateTier,
    mod_stability: Option<&(String, RustMinorVersion)>,
    enclosing_impl: Option<&EnclosingImplCtx>,
    resolver: &CratePathResolver,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = ta.name() else {
        return;
    };
    if enclosing_impl.is_none() && !is_unrestricted_pub(ta.visibility()) {
        return;
    }
    let own_stable = extract_outer_stable_attr(ta.syntax());
    let own_depr = extract_deprecated_attr(ta.syntax());
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }
    let ident = name.text().to_string();
    let canonical_path = if let Some(ctx) = enclosing_impl {
        format!("{}::{ident}", ctx.self_owner)
    } else {
        resolver.canonicalize_path(&format!("{mod_path}::{ident}"))
    };
    let generics = normalize_generic_param_list(ta.generic_param_list(), tier);
    let rhs = ta
        .ty()
        .map(|t| {
            format!(
                " = {}",
                normalize_type_or_bounds(&t.syntax().text().to_string(), tier)
            )
        })
        .unwrap_or_default();
    let sig = tidy_rust_spacing(&format!("pub type {ident}{generics}{rhs}"));

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: tier,
        stable_feat: own_stable,
        const_feat: None,
        deprecated: own_depr,
        module_stability: mod_stability.cloned(),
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

#[allow(clippy::too_many_arguments)]
fn process_const_or_static(
    syntax: &SyntaxNode,
    name: Option<ast::Name>,
    vis: Option<ast::Visibility>,
    is_const_item: bool,
    mod_path: &str,
    tier: CrateTier,
    mod_stability: Option<&(String, RustMinorVersion)>,
    enclosing_impl: Option<&EnclosingImplCtx>,
    resolver: &CratePathResolver,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = name else {
        return;
    };
    if enclosing_impl.is_none() && !is_unrestricted_pub(vis) {
        return;
    }
    let own_stable = extract_outer_stable_attr(syntax)
        .or_else(|| enclosing_impl.and_then(|c| c.impl_stable.clone()));
    let own_depr = extract_deprecated_attr(syntax);
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }
    if enclosing_impl.is_some_and(|c| c.trait_ref.is_some())
        && extract_outer_stable_attr(syntax).is_none()
        && own_depr.is_none()
    {
        return;
    }
    let ident = name.text().to_string();
    let (item_kind, canonical_path) = if let Some(ctx) = enclosing_impl {
        (ItemKind::AssocConst, format!("{}::{ident}", ctx.self_owner))
    } else if is_const_item {
        (
            ItemKind::Const,
            resolver.canonicalize_path(&format!("{mod_path}::{ident}")),
        )
    } else {
        (
            ItemKind::Static,
            resolver.canonicalize_path(&format!("{mod_path}::{ident}")),
        )
    };
    let sig = if is_const_item {
        let ty_str = ast::Const::cast(syntax.clone())
            .and_then(|c| c.ty())
            .map(|t| normalize_type_or_bounds(&t.syntax().text().to_string(), tier))
            .unwrap_or_else(|| "_".to_string());
        tidy_rust_spacing(&format!("pub const {ident}: {ty_str}"))
    } else {
        let st = ast::Static::cast(syntax.clone());
        let mut_kw = if st.as_ref().and_then(|s| s.mut_token()).is_some() {
            "mut "
        } else {
            ""
        };
        let ty_str = st
            .and_then(|s| s.ty())
            .map(|t| normalize_type_or_bounds(&t.syntax().text().to_string(), tier))
            .unwrap_or_else(|| "_".to_string());
        tidy_rust_spacing(&format!("pub static {mut_kw}{ident}: {ty_str}"))
    };

    snapshot.items.push(ExtractedAttrItem {
        crate_tier: tier,
        stable_feat: own_stable,
        const_feat: None,
        deprecated: own_depr,
        module_stability: mod_stability.cloned(),
        item_kind,
        canonical_path,
        trait_ref: None,
        self_ty: enclosing_impl.map(|c| c.self_owner.clone()),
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

#[allow(clippy::too_many_arguments)]
fn process_macro_item(
    syntax: &SyntaxNode,
    name: Option<ast::Name>,
    is_pub: bool,
    mod_path: &str,
    tier: CrateTier,
    mod_stability: Option<&(String, RustMinorVersion)>,
    resolver: &CratePathResolver,
    snapshot: &mut LibraryScanSnapshot,
) {
    let Some(name) = name else {
        return;
    };
    let exported = is_pub || has_outer_attr_named(syntax, "macro_export");
    if !exported {
        return;
    }
    let own_stable = extract_outer_stable_attr(syntax);
    let own_depr = extract_deprecated_attr(syntax);
    if own_stable.is_none() && own_depr.is_none() {
        return;
    }
    let ident = name.text().to_string();
    let canonical_path = if has_outer_attr_named(syntax, "macro_export") {
        format!("{}::{ident}", tier.as_str())
    } else {
        resolver.canonicalize_path(&format!("{mod_path}::{ident}"))
    };
    snapshot.items.push(ExtractedAttrItem {
        crate_tier: tier,
        stable_feat: own_stable,
        const_feat: None,
        deprecated: own_depr,
        module_stability: mod_stability.cloned(),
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
    u: &ast::Use,
    mod_path: &str,
    tier: CrateTier,
    resolver: &CratePathResolver,
    snapshot: &mut LibraryScanSnapshot,
) {
    if !is_unrestricted_pub(u.visibility()) {
        return;
    }
    let own_stable = extract_outer_stable_attr(u.syntax());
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
        let resolved_src =
            resolver.canonicalize_path(&resolve_use_source_path(&src_rel, mod_path, tier));
        let public_path = format!("{mod_path}::{exported_name}");
        snapshot.items.push(ExtractedAttrItem {
            crate_tier: tier,
            stable_feat: own_stable.clone(),
            const_feat: None,
            deprecated: own_depr.clone(),
            module_stability: None,
            item_kind: ItemKind::Reexport,
            canonical_path: public_path.clone(),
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

#[allow(clippy::too_many_arguments)]
fn record_signature_for_diff(
    snapshot: &mut LibraryScanSnapshot,
    crate_tier: CrateTier,
    item_kind: ItemKind,
    canonical_path: String,
    since: RustMinorVersion,
    signature: String,
    gp_list: Option<ast::GenericParamList>,
    wc: Option<ast::WhereClause>,
    docs_url: Option<String>,
) {
    // Only record the minimum crate tier (`core` before `alloc` before `std`).
    let key = (item_kind, canonical_path.clone());
    if snapshot.signatures.contains_key(&key) {
        return;
    }
    let param_profiles = extract_param_bound_profiles(gp_list, crate_tier);
    let where_predicates = extract_where_predicate_set(wc, crate_tier);
    snapshot.signatures.insert(
        key,
        SignatureRecord {
            crate_tier,
            item_kind,
            canonical_path,
            since,
            signature,
            param_profiles,
            where_predicates,
            docs_url,
        },
    );
}

fn extract_param_bound_profiles(
    gp_list: Option<ast::GenericParamList>,
    tier: CrateTier,
) -> Vec<ParamBoundProfile> {
    let Some(gp_list) = gp_list else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for param in gp_list.generic_params() {
        let raw_txt = param.syntax().text().to_string();
        if raw_txt.contains("#[unstable(") {
            continue;
        }
        match param {
            ast::GenericParam::TypeParam(tp) => {
                let has_default = tp.default_type().is_some();
                let mut has_unsized = false;
                let mut bounds = BTreeSet::new();
                if let Some(tbl) = tp.type_bound_list() {
                    for b in tbl.bounds() {
                        let nb = normalize_type_or_bounds(&b.syntax().text().to_string(), tier);
                        let nb = nb.trim();
                        if nb.is_empty() || nb == "Destruct" {
                            continue;
                        }
                        if nb == "?Sized" {
                            has_unsized = true;
                        } else if nb != "Sized" {
                            bounds.insert(nb.to_string());
                        }
                    }
                }
                out.push(ParamBoundProfile {
                    has_unsized,
                    has_default,
                    bounds,
                });
            }
            ast::GenericParam::ConstParam(cp) => {
                out.push(ParamBoundProfile {
                    has_unsized: false,
                    has_default: cp.default_val().is_some(),
                    bounds: BTreeSet::new(),
                });
            }
            ast::GenericParam::LifetimeParam(_) => {}
        }
    }
    out
}

fn extract_where_predicate_set(wc: Option<ast::WhereClause>, tier: CrateTier) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(wc) = wc else {
        return out;
    };
    for pred in wc.predicates() {
        let stripped = strip_outer_attrs_from_node(pred.syntax());
        let cleaned = normalize_type_or_bounds(&stripped, tier);
        let cleaned = cleaned.trim().trim_end_matches(',').trim();
        if !cleaned.is_empty() && cleaned.contains(':') {
            out.insert(cleaned.to_string());
        }
    }
    out
}

/// Computes `kind = "bound_relaxation"` entries between `prev` (`1.(NN-1).0`) and `curr` (`1.NN.0`).
pub(crate) fn diff_bound_relaxations(
    ver: RustMinorVersion,
    prev: &LibraryScanSnapshot,
    curr: &LibraryScanSnapshot,
    already_emitted_type_param_defaults: &BTreeSet<String>,
) -> Vec<InventoryEntry> {
    let mut entries = Vec::new();

    for (key, cur_rec) in &curr.signatures {
        if cur_rec.since >= ver {
            continue;
        }
        let Some(prev_rec) = prev.signatures.get(key) else {
            continue;
        };
        if prev_rec.signature == cur_rec.signature {
            continue;
        }
        if !is_genuine_bound_relaxation(prev_rec, cur_rec, already_emitted_type_param_defaults) {
            continue;
        }

        let slug = slugify_target(&cur_rec.canonical_path);
        entries.push(InventoryEntry {
            id: format!("{ver}::relax::{slug}"),
            kind: EntryKind::BoundRelaxation,
            feature: None,
            since: ver,
            const_since: None,
            available_in: Some(cur_rec.crate_tier),
            triage_hint: None,
            clippy_msrvs: Vec::new(),
            section: None,
            summary: None,
            pr_url: None,
            items: vec![InventoryItem {
                item_kind: cur_rec.item_kind,
                family: None,
                paths: vec![cur_rec.canonical_path.clone()],
                trait_ref: None,
                self_types: Vec::new(),
                where_bounds: None,
                previously_in: None,
                previous_since: None,
                reexport_of: None,
                is_prelude: None,
                signature: None,
                before_signature: Some(prev_rec.signature.clone()),
                after_signature: Some(cur_rec.signature.clone()),
                body: None,
                methods: Vec::new(),
                docs_url: cur_rec.docs_url.clone(),
            }],
        });
    }

    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

fn is_genuine_bound_relaxation(
    prev: &SignatureRecord,
    curr: &SignatureRecord,
    already_emitted_defaults: &BTreeSet<String>,
) -> bool {
    let mut gained_unsized = false;
    let mut dropped_param_bound = false;
    let mut gained_default = false;

    let common_len = prev.param_profiles.len().min(curr.param_profiles.len());
    for i in 0..common_len {
        let p = &prev.param_profiles[i];
        let c = &curr.param_profiles[i];
        // If `curr` added a brand-new stricter bound on an existing param, it is NOT a relaxation.
        if !c.bounds.is_subset(&p.bounds) {
            return false;
        }
        if !p.has_unsized && c.has_unsized {
            gained_unsized = true;
        }
        if c.bounds.len() < p.bounds.len() {
            dropped_param_bound = true;
        }
        if !p.has_default
            && c.has_default
            && !already_emitted_defaults.contains(&curr.canonical_path)
        {
            gained_default = true;
        }
    }

    // Check `where` clause relaxations (`?Sized` added in `where` or predicate dropped).
    let mut where_relaxed = false;
    if curr.where_predicates != prev.where_predicates {
        if curr.where_predicates.is_subset(&prev.where_predicates)
            && curr.where_predicates.len() < prev.where_predicates.len()
        {
            where_relaxed = true;
        } else {
            // Check if the only new `where` predicate change is adding `?Sized` (e.g. `T: Trait` -> `T: Trait + ?Sized`).
            let norm_prev: BTreeSet<String> = prev
                .where_predicates
                .iter()
                .map(|s| s.replace(" + ?Sized", "").replace("?Sized + ", ""))
                .collect();
            let norm_curr: BTreeSet<String> = curr
                .where_predicates
                .iter()
                .map(|s| s.replace(" + ?Sized", "").replace("?Sized + ", ""))
                .collect();
            if norm_curr.is_subset(&norm_prev)
                && curr
                    .where_predicates
                    .iter()
                    .filter(|s| s.contains("?Sized"))
                    .count()
                    > prev
                        .where_predicates
                        .iter()
                        .filter(|s| s.contains("?Sized"))
                        .count()
            {
                where_relaxed = true;
            } else if !curr.where_predicates.is_subset(&prev.where_predicates) {
                return false;
            }
        }
    }

    gained_unsized || dropped_param_bound || gained_default || where_relaxed
}

/// Builds `lib`, `const`, and `deprecated` `InventoryEntry` records for `target_ver` from a snapshot,
/// enforcing the Zero-Loss Gate against raw `TOKEN_TREE` stability attributes.
pub(crate) fn assemble_library_entries_for_release(
    target_ver: RustMinorVersion,
    snapshot: &LibraryScanSnapshot,
    clippy_gates: &[String],
) -> Result<(Vec<InventoryEntry>, BTreeSet<String>), String> {
    let mut lib_groups: BTreeMap<String, Vec<&ExtractedAttrItem>> = BTreeMap::new();
    let mut const_groups: BTreeMap<String, Vec<&ExtractedAttrItem>> = BTreeMap::new();
    let mut promo_groups: BTreeMap<String, Vec<&ExtractedAttrItem>> = BTreeMap::new();
    let mut depr_items: Vec<&ExtractedAttrItem> = Vec::new();
    let mut type_param_default_paths: BTreeSet<String> = BTreeSet::new();

    for item in &snapshot.items {
        if let Some((ref feat, ver)) = item.stable_feat
            && ver == target_ver
        {
            if item.item_kind == ItemKind::TypeParamDefault {
                type_param_default_paths.insert(item.canonical_path.clone());
            }
            lib_groups.entry(feat.clone()).or_default().push(item);
        } else if let Some((ref mod_feat, mod_ver)) = item.module_stability
            && mod_ver == target_ver
            && item
                .stable_feat
                .as_ref()
                .is_some_and(|(_, item_ver)| *item_ver < target_ver)
        {
            promo_groups.entry(mod_feat.clone()).or_default().push(item);
        }

        if let Some((ref cfeat, cver)) = item.const_feat
            && cver == target_ver
        {
            const_groups.entry(cfeat.clone()).or_default().push(item);
        }

        if let Some((dver, _)) = item.deprecated
            && dver == target_ver
        {
            depr_items.push(item);
        }
    }

    // Merge module-promoted items (`error_in_core`, `ip_in_core`) into `lib_groups`.
    for (mod_feat, p_items) in promo_groups {
        lib_groups.entry(mod_feat).or_default().extend(p_items);
    }

    // Zero-Loss Gate verification!
    let mut missing_raw = Vec::new();
    for ((ver, feat), locs) in &snapshot.raw_tt_stable {
        if *ver == target_ver && !lib_groups.contains_key(feat) {
            missing_raw.push(format!("#[stable(feature = \"{feat}\")] in {:?}", locs));
        }
    }
    for ((ver, feat), locs) in &snapshot.raw_tt_const {
        if *ver == target_ver && !const_groups.contains_key(feat) && !lib_groups.contains_key(feat)
        {
            missing_raw.push(format!(
                "#[rustc_const_stable(feature = \"{feat}\")] in {:?}",
                locs
            ));
        }
    }
    if !missing_raw.is_empty() {
        return Err(format!(
            "Zero-Loss Gate failed for Rust {target_ver}: unexpanded macro attributes: {}",
            missing_raw.join("; ")
        ));
    }

    let mut out_entries = Vec::new();
    let mut const_folded_into_lib: BTreeSet<String> = BTreeSet::new();

    // 1. `kind = "lib"` entries
    for (feat, raw_list) in &lib_groups {
        // Deduplicate & prefer minimum crate tier (`core` < `alloc` < `std` < `proc_macro`).
        let deduped = deduplicate_extracted_items(raw_list, target_ver);
        if deduped.is_empty() {
            continue;
        }
        let min_tier = deduped.iter().map(|i| i.crate_tier).min();

        // Did `#[rustc_const_stable]` stabilize in the exact same release for the same feature (or all fn items)?
        let matching_const = const_groups.contains_key(feat)
            || deduped.iter().any(|i| {
                i.const_feat
                    .as_ref()
                    .is_some_and(|(_, cv)| *cv == target_ver)
            });
        if const_groups.contains_key(feat) {
            const_folded_into_lib.insert(feat.clone());
        }

        let inv_items = build_grouped_inventory_items(&deduped, target_ver, false);
        let all_paths: Vec<String> = inv_items
            .iter()
            .flat_map(|it| it.paths.iter().cloned())
            .collect();
        let triage_hint = compute_lib_triage_hint(feat, &deduped, &inv_items);
        let clippy_msrvs =
            crate::msrvs::match_msrvs_for_entry(clippy_gates, Some(feat), &all_paths);

        out_entries.push(InventoryEntry {
            id: format!("{target_ver}::lib::{feat}"),
            kind: EntryKind::Lib,
            feature: Some(feat.clone()),
            since: target_ver,
            const_since: matching_const.then_some(target_ver),
            available_in: min_tier,
            triage_hint,
            clippy_msrvs,
            section: None,
            summary: None,
            pr_url: None,
            items: inv_items,
        });
    }

    // 2. Standalone `kind = "const"` entries (where `const_since > since` or distinct feature key)
    for (cfeat, raw_list) in &const_groups {
        if const_folded_into_lib.contains(cfeat) {
            continue;
        }
        // Filter out items whose `stable_feat` was ALSO `target_ver` (already folded into `const_since` on their `lib` entry).
        let standalone: Vec<&ExtractedAttrItem> = raw_list
            .iter()
            .copied()
            .filter(|i| {
                i.stable_feat
                    .as_ref()
                    .is_none_or(|(_, sv)| *sv < target_ver)
            })
            .collect();
        let deduped = deduplicate_extracted_items(&standalone, target_ver);
        if deduped.is_empty() {
            continue;
        }
        let min_tier = deduped.iter().map(|i| i.crate_tier).min();
        let inv_items = build_grouped_inventory_items(&deduped, target_ver, true);
        let all_paths: Vec<String> = inv_items
            .iter()
            .flat_map(|it| it.paths.iter().cloned())
            .collect();
        let has_lifting = all_paths.iter().any(|p| {
            let tail = p.rsplit("::").next().unwrap_or("");
            matches!(tail, "new" | "unwrap" | "expect" | "default") || tail.starts_with("from_")
        });
        let clippy_msrvs =
            crate::msrvs::match_msrvs_for_entry(clippy_gates, Some(cfeat), &all_paths);

        out_entries.push(InventoryEntry {
            id: format!("{target_ver}::const::{cfeat}"),
            kind: EntryKind::Const,
            feature: Some(cfeat.clone()),
            since: target_ver,
            const_since: Some(target_ver),
            available_in: min_tier,
            triage_hint: has_lifting.then_some(TriageHint::ConstLifting),
            clippy_msrvs,
            section: None,
            summary: None,
            pr_url: None,
            items: inv_items,
        });
    }

    // 3. `kind = "deprecated"` entries
    let dedup_depr = deduplicate_extracted_items(&depr_items, target_ver);
    for d in dedup_depr {
        let note = d.deprecated.as_ref().and_then(|(_, n)| n.clone());
        let slug = slugify_target(&d.canonical_path);
        let docs_url = build_docs_url(
            target_ver,
            d.crate_tier,
            d.item_kind,
            &d.canonical_path,
            d.trait_ref.as_deref(),
            d.self_ty.as_deref(),
            d.has_default_body,
        );
        out_entries.push(InventoryEntry {
            id: format!("{target_ver}::deprecated::{slug}"),
            kind: EntryKind::Deprecated,
            feature: None,
            since: target_ver,
            const_since: None,
            available_in: Some(d.crate_tier),
            triage_hint: None,
            clippy_msrvs: Vec::new(),
            section: None,
            summary: note,
            pr_url: None,
            items: vec![InventoryItem {
                item_kind: d.item_kind,
                family: None,
                paths: vec![d.canonical_path.clone()],
                trait_ref: d.trait_ref.clone(),
                self_types: d.self_ty.iter().cloned().collect(),
                where_bounds: d.where_bounds.clone(),
                previously_in: None,
                previous_since: None,
                reexport_of: d.reexport_of.clone(),
                is_prelude: d.is_prelude.then_some(true),
                signature: Some(d.signature_at_item_stab.clone()),
                before_signature: None,
                after_signature: None,
                body: None,
                methods: Vec::new(),
                docs_url,
            }],
        });
    }

    Ok((out_entries, type_param_default_paths))
}

fn deduplicate_extracted_items<'a>(
    items: &[&'a ExtractedAttrItem],
    target_ver: RustMinorVersion,
) -> Vec<&'a ExtractedAttrItem> {
    // Sort by crate_tier first so `core` wins over `std` wrapper duplicates,
    // and direct definitions win over non-prelude reexports of the same release!
    let mut sorted: Vec<&ExtractedAttrItem> = items.to_vec();
    sorted.sort_by(|a, b| {
        let a_reexp = a.item_kind == ItemKind::Reexport && !a.is_prelude;
        let b_reexp = b.item_kind == ItemKind::Reexport && !b.is_prelude;
        a_reexp
            .cmp(&b_reexp)
            .then_with(|| a.crate_tier.cmp(&b.crate_tier))
            .then_with(|| a.canonical_path.cmp(&b.canonical_path))
    });

    let mut defined_targets = BTreeSet::new();
    for it in &sorted {
        if it.item_kind != ItemKind::Reexport {
            defined_targets.insert(it.canonical_path.clone());
            if let Some((_, tail)) = it.canonical_path.split_once("::") {
                defined_targets.insert(tail.to_string());
            }
        }
    }

    let mut seen_keys = BTreeSet::new();
    let mut out = Vec::new();
    for it in sorted {
        // Drop redundant `pub use self::sub::Foo;` reexports inside the same feature when `Foo` itself is already in `defined_targets` (unless `is_prelude`).
        if it.item_kind == ItemKind::Reexport
            && !it.is_prelude
            && let Some(ref target) = it.reexport_of
        {
            let tail = target.split_once("::").map(|(_, t)| t).unwrap_or(target);
            if defined_targets.contains(target) || defined_targets.contains(tail) {
                continue;
            }
        }
        // Normalize cross-crate duplicate key (`core::time::Duration::from_mins` vs `std::time::Duration::from_mins`) when same feature.
        let tier_agnostic = if it.item_kind != ItemKind::Reexport
            && it
                .stable_feat
                .as_ref()
                .is_some_and(|(_, sv)| *sv == target_ver)
        {
            it.canonical_path
                .strip_prefix("core::")
                .or_else(|| it.canonical_path.strip_prefix("alloc::"))
                .or_else(|| it.canonical_path.strip_prefix("std::"))
                .unwrap_or(&it.canonical_path)
                .to_string()
        } else {
            it.canonical_path.clone()
        };

        let key = (
            it.item_kind,
            tier_agnostic,
            it.trait_ref.clone(),
            it.self_ty.clone(),
        );
        if seen_keys.insert(key) {
            out.push(it);
        }
    }
    out
}

fn build_grouped_inventory_items(
    items: &[&ExtractedAttrItem],
    ver: RustMinorVersion,
    use_const_sig: bool,
) -> Vec<InventoryItem> {
    let raw_inv: Vec<InventoryItem> = items
        .iter()
        .map(|it| {
            let is_promo = it.stable_feat.as_ref().is_some_and(|(_, sv)| *sv < ver)
                && it
                    .module_stability
                    .as_ref()
                    .is_some_and(|(_, mv)| *mv == ver);
            let item_kind = if is_promo {
                ItemKind::CratePromotion
            } else {
                it.item_kind
            };
            let sig = if use_const_sig {
                it.signature_const_enabled
                    .clone()
                    .unwrap_or_else(|| it.signature_at_item_stab.clone())
            } else {
                it.signature_at_item_stab.clone()
            };
            let docs_url = build_docs_url(
                ver,
                it.crate_tier,
                item_kind,
                &it.canonical_path,
                it.trait_ref.as_deref(),
                it.self_ty.as_deref(),
                it.has_default_body,
            );
            InventoryItem {
                item_kind,
                family: None,
                paths: if item_kind == ItemKind::TraitImpl {
                    Vec::new()
                } else {
                    vec![it.canonical_path.clone()]
                },
                trait_ref: it.trait_ref.clone(),
                self_types: if item_kind == ItemKind::TraitImpl {
                    it.self_ty.iter().cloned().collect()
                } else {
                    Vec::new()
                },
                where_bounds: it.where_bounds.clone(),
                previously_in: is_promo.then_some(CrateTier::Std),
                previous_since: is_promo
                    .then(|| it.stable_feat.as_ref().map(|(_, s)| *s))
                    .flatten(),
                reexport_of: it.reexport_of.clone(),
                is_prelude: it.is_prelude.then_some(true),
                signature: Some(sig),
                before_signature: None,
                after_signature: None,
                body: it.body.clone(),
                methods: it.methods.clone(),
                docs_url,
            }
        })
        .collect();

    collapse_primitive_families(&raw_inv)
}

fn collapse_primitive_families(items: &[InventoryItem]) -> Vec<InventoryItem> {
    let families: [(&str, &[&str], &str); 5] = [
        ("uint_primitives", &UINT_PRIMS, "u32"),
        ("int_primitives", &INT_PRIMS, "i32"),
        ("float_primitives", &FLOAT_PRIMS, "f64"),
        (
            "nonzero_uint",
            &[
                "core::num::NonZero<u8>",
                "core::num::NonZero<u16>",
                "core::num::NonZero<u32>",
                "core::num::NonZero<u64>",
                "core::num::NonZero<u128>",
                "core::num::NonZero<usize>",
            ],
            "core::num::NonZero<u32>",
        ),
        (
            "nonzero_int",
            &[
                "core::num::NonZero<i8>",
                "core::num::NonZero<i16>",
                "core::num::NonZero<i32>",
                "core::num::NonZero<i64>",
                "core::num::NonZero<i128>",
                "core::num::NonZero<isize>",
            ],
            "core::num::NonZero<i32>",
        ),
    ];

    let mut consumed = vec![false; items.len()];
    let mut out = Vec::new();

    // 1. Group `AssocFn` / `AssocConst` by `(item_kind, member_name)` across complete families.
    for (fam_name, members, rep_owner) in families {
        // Collect unique member suffixes (`cast_signed`, `BITS`, etc.)
        let mut suffixes = BTreeSet::new();
        for (idx, it) in items.iter().enumerate() {
            if consumed[idx] || !matches!(it.item_kind, ItemKind::AssocFn | ItemKind::AssocConst) {
                continue;
            }
            if let Some(p) = it.paths.first()
                && let Some((owner, member)) = p.rsplit_once("::")
                && members.contains(&owner)
            {
                suffixes.insert((it.item_kind, member.to_string()));
            }
        }

        for (ik, member_name) in suffixes {
            let mut matched_indices = Vec::new();
            let mut rep_idx = None;
            for &m_owner in members {
                let target_path = format!("{m_owner}::{member_name}");
                if let Some(pos) = items.iter().enumerate().position(|(idx, it)| {
                    !consumed[idx]
                        && it.item_kind == ik
                        && it.paths.len() == 1
                        && it.paths[0] == target_path
                }) {
                    if m_owner == rep_owner {
                        rep_idx = Some(pos);
                    }
                    matched_indices.push(pos);
                }
            }
            if matched_indices.len() == members.len()
                && let Some(r_idx) = rep_idx
            {
                let mut grouped = items[r_idx].clone();
                grouped.family = Some(fam_name.to_string());
                grouped.paths = matched_indices
                    .iter()
                    .map(|&i| items[i].paths[0].clone())
                    .collect();
                for &i in &matched_indices {
                    consumed[i] = true;
                }
                out.push(grouped);
            }
        }

        // 2. Group `TraitImpl` by `trait_ref` across complete families (e.g. `From<bool>` for `f32`, `f64`).
        let mut trait_refs = BTreeSet::new();
        for (idx, it) in items.iter().enumerate() {
            if consumed[idx] || it.item_kind != ItemKind::TraitImpl {
                continue;
            }
            if it.self_types.len() == 1
                && members.contains(&it.self_types[0].as_str())
                && let Some(ref tr) = it.trait_ref
            {
                trait_refs.insert(tr.clone());
            }
        }
        for tr in trait_refs {
            let mut matched_indices = Vec::new();
            let mut rep_idx = None;
            for &m_owner in members {
                if let Some(pos) = items.iter().enumerate().position(|(idx, it)| {
                    !consumed[idx]
                        && it.item_kind == ItemKind::TraitImpl
                        && it.trait_ref.as_deref() == Some(tr.as_str())
                        && it.self_types.len() == 1
                        && it.self_types[0] == m_owner
                }) {
                    if m_owner == rep_owner {
                        rep_idx = Some(pos);
                    }
                    matched_indices.push(pos);
                }
            }
            if matched_indices.len() == members.len()
                && let Some(r_idx) = rep_idx
            {
                let mut grouped = items[r_idx].clone();
                grouped.family = Some(fam_name.to_string());
                grouped.self_types = members.iter().map(|s| (*s).to_string()).collect();
                for &i in &matched_indices {
                    consumed[i] = true;
                }
                out.push(grouped);
            }
        }
    }

    // Append remaining ungrouped items (also merging multiple `Reexport`s in the same prelude module if clean, or keeping them sorted).
    for (idx, it) in items.iter().enumerate() {
        if !consumed[idx] {
            out.push(it.clone());
        }
    }
    out
}

fn compute_lib_triage_hint(
    feature: &str,
    raw_items: &[&ExtractedAttrItem],
    grouped: &[InventoryItem],
) -> Option<TriageHint> {
    if matches!(
        feature,
        "generic_nonzero" | "c_size_t" | "io_safety" | "non_zero"
    ) {
        return Some(TriageHint::NonDeprecatedAliasCompanion);
    }
    if !grouped.is_empty()
        && grouped
            .iter()
            .all(|i| matches!(i.item_kind, ItemKind::CratePromotion | ItemKind::Reexport))
    {
        return Some(TriageHint::PreludeOrPromotion);
    }
    if raw_items.iter().any(|i| i.has_trivial_body) {
        return Some(TriageHint::HasTrivialBody);
    }
    if grouped.iter().any(|i| {
        i.item_kind == ItemKind::TraitImpl
            && i.trait_ref.as_deref().is_some_and(|tr| {
                let head = tr.split('<').next().unwrap_or(tr);
                let tail = head.rsplit("::").next().unwrap_or(head);
                matches!(
                    tail,
                    "From"
                        | "TryFrom"
                        | "PartialEq"
                        | "AsRef"
                        | "AsMut"
                        | "IntoIterator"
                        | "Default"
                )
            })
    }) {
        return Some(TriageHint::TraitConversion);
    }
    None
}

fn slugify_target(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_under = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_under = false;
        } else if !prev_under && !out.is_empty() {
            out.push('_');
            prev_under = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn pick_newer_stability(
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

fn is_unrestricted_pub(vis: Option<ast::Visibility>) -> bool {
    let Some(v) = vis else {
        return false;
    };
    let txt = v.syntax().text().to_string();
    txt.trim() == "pub"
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

fn item_name(node: &SyntaxNode) -> Option<String> {
    if let Some(s) = ast::Struct::cast(node.clone()) {
        s.name().map(|n| n.text().to_string())
    } else if let Some(e) = ast::Enum::cast(node.clone()) {
        e.name().map(|n| n.text().to_string())
    } else if let Some(u) = ast::Union::cast(node.clone()) {
        u.name().map(|n| n.text().to_string())
    } else if let Some(t) = ast::Trait::cast(node.clone()) {
        t.name().map(|n| n.text().to_string())
    } else if let Some(ta) = ast::TypeAlias::cast(node.clone()) {
        ta.name().map(|n| n.text().to_string())
    } else {
        None
    }
}

fn has_outer_attr_named(node: &SyntaxNode, target: &str) -> bool {
    node.children()
        .filter_map(ast::Attr::cast)
        .any(|a| a.excl_token().is_none() && attr_name(&a).as_deref() == Some(target))
}

fn extract_outer_stable_attr(node: &SyntaxNode) -> Option<(String, RustMinorVersion)> {
    for attr in node.children().filter_map(ast::Attr::cast) {
        if attr.excl_token().is_some() {
            continue;
        }
        if attr_name(&attr).as_deref() == Some("stable") {
            let txt = attr.syntax().text().to_string();
            let feat = extract_kv(&txt, "feature")?;
            let since_str = extract_kv(&txt, "since")?;
            let since = RustMinorVersion::parse_relaxed(&since_str)?;
            return Some((feat, since));
        }
    }
    None
}

fn extract_inner_stable_attr(node: &SyntaxNode) -> Option<(String, RustMinorVersion)> {
    for attr in node.children().filter_map(ast::Attr::cast) {
        if attr.excl_token().is_none() {
            continue;
        }
        if attr_name(&attr).as_deref() == Some("stable") {
            let txt = attr.syntax().text().to_string();
            let feat = extract_kv(&txt, "feature")?;
            let since_str = extract_kv(&txt, "since")?;
            let since = RustMinorVersion::parse_relaxed(&since_str)?;
            return Some((feat, since));
        }
    }
    None
}

fn extract_rustc_const_stable_attr(node: &SyntaxNode) -> Option<(String, RustMinorVersion)> {
    for attr in node.children().filter_map(ast::Attr::cast) {
        if attr.excl_token().is_some() {
            continue;
        }
        if attr_name(&attr).as_deref() == Some("rustc_const_stable") {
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

fn attr_name(attr: &ast::Attr) -> Option<String> {
    attr.path().map(|p| p.syntax().text().to_string())
}

fn record_direct_ast_attr_offsets(root: &SyntaxNode, out: &mut BTreeSet<usize>) {
    for node in root.descendants() {
        if let Some(attr) = ast::Attr::cast(node) {
            out.insert(usize::from(attr.syntax().text_range().start()));
        }
    }
}

fn scan_raw_token_trees_for_zero_loss(
    root: &SyntaxNode,
    src: &str,
    rel_file: &str,
    seen_ast_offsets: &BTreeSet<usize>,
    raw_stable: &mut BTreeMap<(RustMinorVersion, String), Vec<String>>,
    raw_const: &mut BTreeMap<(RustMinorVersion, String), Vec<String>>,
) {
    for el in root.descendants_with_tokens() {
        let Some(t) = el.into_token() else {
            continue;
        };
        if t.kind() != SyntaxKind::IDENT {
            continue;
        }
        let kind_name = t.text();
        if !matches!(kind_name, "stable" | "rustc_const_stable") {
            continue;
        }
        let offset = usize::from(t.text_range().start());
        let before = src[..offset].trim_end();
        if !(before.ends_with("#[") || before.ends_with("#![")) {
            continue;
        }
        let Some(hash_pos) = before.rfind('#') else {
            continue;
        };
        if seen_ast_offsets.contains(&hash_pos) {
            continue;
        }
        let slice = &src[hash_pos..(hash_pos + 320).min(src.len())];
        let end_br = slice.find(']').map(|i| i + 1).unwrap_or(slice.len());
        let attr_txt = &slice[..end_br];
        let Some(since_str) = extract_kv(attr_txt, "since") else {
            continue;
        };
        let Some(ver) = RustMinorVersion::parse_relaxed(&since_str) else {
            continue;
        };
        if ver < RustMinorVersion::new(1, 56) {
            continue;
        }
        let Some(feat) = extract_kv(attr_txt, "feature") else {
            continue;
        };
        let line_no = src[..hash_pos].lines().count().max(1);
        let loc = format!("{rel_file}:{line_no}");
        if kind_name == "stable" {
            raw_stable.entry((ver, feat)).or_default().push(loc);
        } else {
            raw_const.entry((ver, feat)).or_default().push(loc);
        }
    }
}

fn is_ident_or_lifetime_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'\''
}

fn node_to_tt(tt: &ast::TokenTree) -> ra_ap_tt::TopSubtree {
    let syn = tt.syntax();
    let first = syn.first_token();
    let last = syn.last_token();
    let mut buf = String::with_capacity(syn.text_range().len().into());
    for el in syn.descendants_with_tokens() {
        if let Some(tok) = el.into_token() {
            if Some(&tok) == first.as_ref() || Some(&tok) == last.as_ref() {
                continue;
            }
            let t = tok.text();
            if tok.kind() == SyntaxKind::COMMENT || t.starts_with("//") || t.starts_with("/*") {
                buf.push('\n');
                continue;
            }
            if let (Some(&prev_b), Some(&next_b)) = (buf.as_bytes().last(), t.as_bytes().first())
                && ((is_ident_or_lifetime_byte(prev_b) && is_ident_or_lifetime_byte(next_b))
                    || (prev_b == b'$' && next_b == b'$'))
            {
                buf.push(' ');
            }
            buf.push_str(t);
        }
    }
    let buf = normalize_legacy_metavar_exprs(&buf);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ra_ap_syntax_bridge::parse_to_token_tree_static_span(SpanEdition::Edition2024, DUMMY, &buf)
    }))
    .ok()
    .flatten()
    .unwrap_or_else(|| {
        ra_ap_tt::TopSubtree::empty(ra_ap_tt::DelimSpan {
            open: DUMMY,
            close: DUMMY,
        })
    })
}

/// Normalizes pre-1.84 nightly `macro_metavar_expr` syntax `${count(T)}` / `${ignore(T)}`
/// into `${count($T)}` / `${ignore($T)}` expected by `ra_ap_mbe = "=0.0.352"`.
fn normalize_legacy_metavar_exprs(input: &str) -> String {
    if !input.contains("${") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len() + 16);
    let mut rest = input;
    while let Some(pos) = rest.find("${") {
        out.push_str(&rest[..pos + 2]);
        let after_brace = &rest[pos + 2..];
        let ws_len = after_brace.len() - after_brace.trim_start().len();
        out.push_str(&after_brace[..ws_len]);
        let kw_slice = &after_brace[ws_len..];
        let matched_kw = ["ignore", "count"]
            .into_iter()
            .find(|kw| kw_slice.starts_with(kw));
        if let Some(kw) = matched_kw {
            out.push_str(kw);
            let after_kw = &kw_slice[kw.len()..];
            let ws2 = after_kw.len() - after_kw.trim_start().len();
            out.push_str(&after_kw[..ws2]);
            let paren_slice = &after_kw[ws2..];
            if let Some(inside) = paren_slice.strip_prefix('(') {
                out.push('(');
                let ws3 = inside.len() - inside.trim_start().len();
                out.push_str(&inside[..ws3]);
                let arg_slice = &inside[ws3..];
                if let Some(&first_b) = arg_slice.as_bytes().first()
                    && (first_b.is_ascii_alphabetic() || first_b == b'_')
                {
                    out.push('$');
                }
                rest = arg_slice;
                continue;
            }
            rest = paren_slice;
        } else {
            rest = kw_slice;
        }
    }
    out.push_str(rest);
    out
}

pub(crate) fn extract_kv(text: &str, key: &str) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_item(kind: ItemKind) -> InventoryItem {
        InventoryItem {
            item_kind: kind,
            family: None,
            paths: Vec::new(),
            trait_ref: None,
            self_types: Vec::new(),
            where_bounds: None,
            previously_in: None,
            previous_since: None,
            reexport_of: None,
            is_prelude: None,
            signature: None,
            before_signature: None,
            after_signature: None,
            body: None,
            methods: Vec::new(),
            docs_url: None,
        }
    }

    #[test]
    fn mixed_items_with_reexport_do_not_yield_prelude_or_promotion() {
        let mixed = vec![
            dummy_item(ItemKind::Struct),
            dummy_item(ItemKind::AssocFn),
            dummy_item(ItemKind::Reexport),
        ];
        assert_eq!(compute_lib_triage_hint("new_range_api", &[], &mixed), None);

        let pure_promos = vec![
            dummy_item(ItemKind::CratePromotion),
            dummy_item(ItemKind::Reexport),
        ];
        assert_eq!(
            compute_lib_triage_hint("error_in_core", &[], &pure_promos),
            Some(TriageHint::PreludeOrPromotion)
        );
        assert_eq!(
            compute_lib_triage_hint("io_safety", &[], &[]),
            Some(TriageHint::NonDeprecatedAliasCompanion)
        );
    }
}
