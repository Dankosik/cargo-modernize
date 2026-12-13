use super::extract::{
    ContainerScope, StabilityAttrKind, extract_items_from_container, extract_kv,
    extract_stability_attr, pick_newer_stability,
};
use super::{LibraryScanSnapshot, ScanContext};
use crate::normalize::is_ident_or_lifetime_byte;
use cargo_modernize_core::RustMinorVersion;
use ra_ap_mbe::{DeclarativeMacro, MacroCallStyle};
use ra_ap_parser::TopEntryPoint;
use ra_ap_span::Edition as SpanEdition;
use ra_ap_syntax::{
    AstNode, SyntaxKind, SyntaxNode,
    ast::{self, HasName},
};
use ra_ap_syntax_bridge::{dummy_test_span_utils::DUMMY, token_tree_to_syntax_node};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn collect_file_macros(
    root: &SyntaxNode,
    ed: SpanEdition,
    crate_macros: &mut BTreeMap<String, Vec<DeclarativeMacro>>,
) -> BTreeMap<String, DeclarativeMacro> {
    let mut local_map = BTreeMap::new();
    for node in root.descendants() {
        if let Some((mname, dm)) = parse_declarative_macro(&node, ed) {
            local_map.insert(mname.clone(), dm.clone());
            crate_macros.entry(mname).or_default().push(dm);
        }
    }
    local_map
}

fn parse_declarative_macro(
    node: &SyntaxNode,
    ed: SpanEdition,
) -> Option<(String, DeclarativeMacro)> {
    if let Some(mr) = ast::MacroRules::cast(node.clone()) {
        let name = mr.name()?;
        let tt = mr.token_tree()?;
        let decl_tt = node_to_tt(&tt);
        let dm = DeclarativeMacro::parse_macro_rules(&decl_tt, |_| ed);
        return Some((name.text().to_string(), dm));
    }
    if let Some(md) = ast::MacroDef::cast(node.clone()) {
        let name = md.name()?;
        let body = md.body()?;
        let body_tt = node_to_tt(&body);
        let args_tt = md.args().map(|a| node_to_tt(&a));
        let dm = DeclarativeMacro::parse_macro2(args_tt.as_ref(), &body_tt, |_| ed);
        return Some((name.text().to_string(), dm));
    }
    None
}

pub(super) fn expand_macro_call(
    ctx: &ScanContext<'_>,
    scope: &ContainerScope<'_>,
    mc: &ast::MacroCall,
    snapshot: &mut LibraryScanSnapshot,
) {
    let ed = SpanEdition::Edition2024;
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
    if let Some(fm) = scope.file_macros.get(&mname) {
        candidates.push(fm);
    }
    if let Some(cm) = ctx.crate_macros.get(&mname) {
        candidates.extend(cm.iter());
    }
    if let Some(um) = ctx.upstream_macros.get(&mname) {
        candidates.extend(um.iter());
    }
    if candidates.is_empty() {
        return;
    }

    let call_outer_stable = extract_stability_attr(mc.syntax(), StabilityAttrKind::Outer);
    let eff_mod_stab = pick_newer_stability(scope.mod_stability.cloned(), call_outer_stable);

    let arg_tt = node_to_tt(&tt_node);
    for mac in candidates {
        let res = mac.expand(ctx.db, &arg_tt, |_| (), MacroCallStyle::FnLike, DUMMY);
        if res.err.is_some() {
            continue;
        }
        let (parsed_exp, _) =
            token_tree_to_syntax_node(&res.value.0, TopEntryPoint::MacroItems, &mut |_| ed);
        let exp_node = parsed_exp.syntax_node();

        let mut merged_file_macros = scope.file_macros.clone();
        for sub in exp_node.children() {
            if let Some((name, dm)) = parse_declarative_macro(&sub, ed) {
                merged_file_macros.insert(name, dm);
            }
        }

        let child_scope = ContainerScope {
            mod_path: scope.mod_path,
            mod_stability: eff_mod_stab.as_ref(),
            enclosing_impl: scope.enclosing_impl,
            file_macros: &merged_file_macros,
            depth: scope.depth + 1,
        };
        extract_items_from_container(ctx, &child_scope, &exp_node, snapshot);
        break;
    }
}

pub(super) fn record_direct_ast_attr_offsets(root: &SyntaxNode, out: &mut BTreeSet<usize>) {
    for node in root.descendants() {
        if let Some(attr) = ast::Attr::cast(node) {
            out.insert(usize::from(attr.syntax().text_range().start()));
        }
    }
}

pub(super) fn scan_raw_token_trees_for_zero_loss(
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
