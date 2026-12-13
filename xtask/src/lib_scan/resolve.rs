use super::extract::{StabilityAttrKind, extract_stability_attr};
use crate::normalize::{collapse_ws_outside_strings, is_primitive_name, normalize_type_or_bounds};
use cargo_modernize_core::{CrateTier, RustMinorVersion};
use ra_ap_syntax::{
    AstNode, SyntaxKind, SyntaxNode,
    ast::{self, HasName, HasVisibility},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Clone)]
pub(super) struct CratePathResolver {
    pub(super) glob_promoted_private_mods: BTreeSet<String>,
    pub(super) explicit_rewrites: BTreeMap<String, String>,
    pub(super) module_types: BTreeMap<(String, String), String>,
    pub(super) unique_types: BTreeMap<String, Option<String>>,
    pub(super) module_stability: BTreeMap<String, (String, RustMinorVersion)>,
    pub(super) private_mods: BTreeSet<String>,
}

impl CratePathResolver {
    pub(super) fn canonicalize_path(&self, raw_path: &str) -> String {
        if let Some(mapped) = self.explicit_rewrites.get(raw_path) {
            return mapped.clone();
        }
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

    pub(super) fn resolve_self_ty_owner(
        &self,
        raw_self_ty: &str,
        mod_path: &str,
        impl_generic_names: &BTreeSet<String>,
        crate_tier: CrateTier,
    ) -> String {
        let norm = normalize_type_or_bounds(raw_self_ty, crate_tier);
        let trimmed = norm.trim();
        if is_primitive_name(trimmed).is_some() {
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

        if let Some(tail) = gen_tail
            && has_concrete_type_arg(tail, impl_generic_names)
        {
            format!("{resolved_head}{tail}")
        } else {
            resolved_head
        }
    }

    pub(super) fn effective_module_stability(
        &self,
        mod_path: &str,
    ) -> Option<(String, RustMinorVersion)> {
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

pub(super) fn file_rel_to_mod_path(crate_name: &str, rel: &str) -> String {
    if rel == "lib.rs" {
        return crate_name.to_string();
    }
    let without_ext = rel.strip_suffix(".rs").unwrap_or(rel);
    let without_mod = without_ext.strip_suffix("/mod").unwrap_or(without_ext);
    format!("{crate_name}::{}", without_mod.replace('/', "::"))
}

pub(super) fn collect_module_metadata(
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
                if let Some((feat, since)) =
                    extract_stability_attr(m.syntax(), StabilityAttrKind::Outer)
                {
                    resolver
                        .module_stability
                        .insert(child_mod_path.clone(), (feat, since));
                }
                if let Some(item_list) = m.item_list() {
                    if let Some((feat, since)) =
                        extract_stability_attr(item_list.syntax(), StabilityAttrKind::Inner)
                    {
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

pub(super) fn collect_pub_use_rewrites(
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
                    } else if let Some(exported_name) = alias
                        && resolved_src.starts_with(&format!("{}::", tier.as_str()))
                    {
                        let public_target = format!("{mod_path}::{exported_name}");
                        let replace =
                            resolver
                                .explicit_rewrites
                                .get(&resolved_src)
                                .is_none_or(|existing| {
                                    public_target.matches("::").count()
                                        < existing.matches("::").count()
                                });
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

pub(super) fn flatten_use_tree(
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
            cur_path.rsplit("::").next().map(str::to_string)
        };
        out.push((cur_path, alias, false));
    }
}

pub(super) fn resolve_use_source_path(src: &str, mod_path: &str, tier: CrateTier) -> String {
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

pub(super) fn is_unrestricted_pub(vis: Option<ast::Visibility>) -> bool {
    let Some(v) = vis else {
        return false;
    };
    v.syntax().text().to_string().trim() == "pub"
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
