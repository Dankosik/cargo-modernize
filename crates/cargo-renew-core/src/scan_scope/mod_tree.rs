//! Single-file AST inspection for Rust module-tree discovery (`mod` edges,
//! `#[path]`, `include!`, local mod-declaring macros, and crate-root inner attributes).

use super::{MAX_FILE_BYTES, WorkspaceScanStats};
use crate::context::{EnvTier, TargetKind, compact_attr_tokens, detect_crate_root_env_tier};
use crate::fragments::{FragmentSourceKind, FragmentStats, extract_fragments_from_tree};
use crate::syntax_adapter::{
    NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, Utf8BomText, WalkEvent, parse_source_file,
    parse_string_token_value, strip_raw_ident,
};
use rustc_hash::FxHashSet;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(super) struct ModEdge {
    pub(super) mod_name: String,
    pub(super) child_candidates: Vec<PathBuf>,
    pub(super) inline_chain: Vec<String>,
    pub(super) attr_compacts: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedDiscoveryFile {
    pub(super) raw_text: Arc<str>,
    parsed_as_crate_root: bool,
    pub(super) mod_edges: Vec<ModEdge>,
    pub(super) included_paths: Vec<PathBuf>,
    pub(super) root_env_by_kind: HashMap<TargetKind, (EnvTier, bool)>,
    pub(super) prefer_core_from_attrs: bool,
    pub(super) unconditional_root_lints: Vec<String>,
    pub(super) root_inner_attrs: Vec<String>,
}

pub(super) fn disc_claiming_edges<'a>(
    disc: &'a ParsedDiscoveryFile,
    child: &Path,
) -> Vec<&'a ModEdge> {
    let mut out = Vec::new();
    for edge in &disc.mod_edges {
        let matches_child = edge.child_candidates.iter().any(|cand| {
            cand == child || (cand.is_file() && cand.canonicalize().ok().as_deref() == Some(child))
        });
        if matches_child {
            out.push(edge);
        }
    }
    out
}

pub(super) fn get_or_parse_discovery_file<'a>(
    path: &Path,
    edition: RustEdition,
    is_crate_root: bool,
    cache: &'a mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> Option<&'a ParsedDiscoveryFile> {
    let existing_raw = cache.get(path).and_then(|d| {
        if !is_crate_root || d.parsed_as_crate_root {
            None
        } else {
            Some(Arc::clone(&d.raw_text))
        }
    });
    if !cache.contains_key(path) || existing_raw.is_some() {
        let raw_arc: Arc<str> = if let Some(r) = existing_raw {
            r
        } else {
            let bytes = fs::read(path).ok()?;
            if bytes.len() > MAX_FILE_BYTES {
                return None;
            }
            let s = String::from_utf8(bytes).ok()?;
            Arc::from(s)
        };
        let (parsed, did_ast_parse) = parse_discovery_file(path, raw_arc, edition, is_crate_root);
        if did_ast_parse {
            stats.discovery_rs_files_parsed += 1;
        }
        cache.insert(path.to_path_buf(), parsed);
    }
    cache.get(path)
}

fn parse_discovery_file(
    file_path: &Path,
    raw_arc: Arc<str>,
    edition: RustEdition,
    is_crate_root: bool,
) -> (ParsedDiscoveryFile, bool) {
    let bom = Utf8BomText::new(&raw_arc);
    // Leaf `.rs` files without `mod` or `include` cannot declare child modules or `include!` edges.
    if !is_crate_root && !bom.body.contains("mod") && !bom.body.contains("include") {
        return (
            ParsedDiscoveryFile {
                raw_text: raw_arc,
                parsed_as_crate_root: false,
                mod_edges: Vec::new(),
                included_paths: Vec::new(),
                root_env_by_kind: HashMap::new(),
                prefer_core_from_attrs: false,
                unconditional_root_lints: Vec::new(),
                root_inner_attrs: Vec::new(),
            },
            false,
        );
    }
    let parsed = parse_source_file(bom.body, edition);

    let file_dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    let fname = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let base_mod_dir = if is_crate_root || fname == "mod.rs" {
        file_dir.to_path_buf()
    } else {
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        file_dir.join(stem)
    };

    // File-level inner `#![...]` attributes on non-root module files also apply to child modules declared inside them.
    let mut file_inner_attrs = Vec::new();
    for child in parsed.root.children() {
        if child.kind() == SyntaxKind::ATTR {
            let compact = compact_attr_tokens(&child);
            if compact.starts_with("#![") {
                file_inner_attrs.push(compact);
            }
        }
    }
    let initial_tree_attrs: &[String] = if is_crate_root {
        &[]
    } else {
        &file_inner_attrs
    };

    let mut mod_edges = Vec::new();
    let mut included_paths = Vec::new();
    let local_mod_macros = collect_local_mod_declaring_macros(&parsed.root);

    // Scan main AST + macro fragments (so `cfg_if! { if #[cfg(unix)] { mod unix; } }` and local `decl_mod!(leaf)` work).
    collect_mod_and_include_from_tree(
        &parsed.root,
        file_dir,
        &base_mod_dir,
        &[],
        initial_tree_attrs,
        &local_mod_macros,
        &mut mod_edges,
        &mut included_paths,
    );

    let mut seen_spans = FxHashSet::default();
    let mut frag_stats = FragmentStats::default();
    let frags = extract_fragments_from_tree(
        &parsed.root,
        bom.body,
        0,
        edition,
        &mut seen_spans,
        &mut frag_stats,
    );
    for frag in &frags {
        // Compute enclosing inline `mod` chain & outer attributes for `frag.host_node` in `parsed.root`.
        let (inline_chain, frag_mod_dir, mut host_attrs) =
            enclosing_inline_mod_context(&frag.host_node, &base_mod_dir, initial_tree_attrs);
        if let FragmentSourceKind::MacroArg { ref macro_name, .. } = frag.source_kind {
            let leaf = macro_name.rsplit("::").next().unwrap_or(macro_name);
            if matches!(leaf, "cfg_if" | "cfg_select") {
                host_attrs.push("#[cfg(cfg_if)]".to_string());
            }
        }
        collect_mod_and_include_from_tree(
            &frag.root,
            file_dir,
            &frag_mod_dir,
            &inline_chain,
            &host_attrs,
            &local_mod_macros,
            &mut mod_edges,
            &mut included_paths,
        );
    }

    let mut root_env_by_kind = HashMap::new();
    let mut prefer_core_from_attrs = false;
    let mut unconditional_root_lints = Vec::new();
    let mut root_inner_attrs = Vec::new();

    if is_crate_root {
        for tk in [
            TargetKind::Lib,
            TargetKind::ProcMacro,
            TargetKind::Bin,
            TargetKind::Test,
            TargetKind::Example,
            TargetKind::Bench,
            TargetKind::CustomBuild,
        ] {
            root_env_by_kind.insert(tk, detect_crate_root_env_tier(&parsed.root, tk));
        }
        for compact in file_inner_attrs {
            if (compact.contains("std_instead_of_core")
                || compact.contains("alloc_instead_of_core"))
                && (compact.starts_with("#![warn(")
                    || compact.starts_with("#![deny(")
                    || compact.starts_with("#![forbid("))
            {
                prefer_core_from_attrs = true;
            }
            // Unconditional crate-root lint attributes (`#![warn(...)]`, `#![deny(...)]`, `#![forbid(...)]`,
            // `#![allow(...)]`, `#![expect(...)]`), strictly excluding `#![cfg_attr(...)]`.
            if compact.starts_with("#![warn(")
                || compact.starts_with("#![deny(")
                || compact.starts_with("#![forbid(")
                || compact.starts_with("#![allow(")
                || compact.starts_with("#![expect(")
            {
                unconditional_root_lints.push(compact.clone());
            }
            root_inner_attrs.push(compact);
        }
    }

    (
        ParsedDiscoveryFile {
            raw_text: raw_arc,
            parsed_as_crate_root: is_crate_root,
            mod_edges,
            included_paths,
            root_env_by_kind,
            prefer_core_from_attrs,
            unconditional_root_lints,
            root_inner_attrs,
        },
        true,
    )
}

fn enclosing_inline_mod_context(
    host_node: &SyntaxNode,
    root_mod_dir: &Path,
    initial_attrs: &[String],
) -> (Vec<String>, PathBuf, Vec<String>) {
    let mut chain = Vec::new();
    let mut attrs = initial_attrs.to_vec();
    let mut anc_list: Vec<SyntaxNode> = host_node.ancestors().collect();
    anc_list.reverse();

    let mut curr_dir = root_mod_dir.to_path_buf();
    for anc in anc_list {
        if anc.kind() == SyntaxKind::SOURCE_FILE {
            continue;
        }
        for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
            attrs.push(compact_attr_tokens(&attr));
        }
        if anc.kind() == SyntaxKind::MODULE {
            let Some(name) = module_item_name(&anc) else {
                continue;
            };
            chain.push(name.clone());
            let explicit = extract_path_attrs_on_module(&anc);
            if let Some((_, first_rel)) = explicit.first() {
                curr_dir = curr_dir.join(first_rel);
            } else {
                curr_dir = curr_dir.join(&name);
            }
        }
    }
    (chain, curr_dir, attrs)
}

#[allow(clippy::too_many_arguments)]
fn collect_mod_and_include_from_tree(
    tree_root: &SyntaxNode,
    file_dir: &Path,
    base_mod_dir: &Path,
    initial_chain: &[String],
    initial_attrs: &[String],
    local_mod_macros: &FxHashSet<String>,
    mod_edges: &mut Vec<ModEdge>,
    included_paths: &mut Vec<PathBuf>,
) {
    let mut stack: Vec<(String, PathBuf, Vec<String>)> = Vec::new();
    let mut preorder = tree_root.preorder();

    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(node) => match node.kind() {
                SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF => {
                    preorder.skip_subtree();
                }
                SyntaxKind::MODULE => {
                    let Some(mod_name) = module_item_name(&node) else {
                        continue;
                    };
                    let curr_dir = stack
                        .last()
                        .map_or_else(|| base_mod_dir.to_path_buf(), |(_, d, _)| d.clone());
                    let mut acc_attrs: Vec<String> = stack
                        .last()
                        .map_or_else(|| initial_attrs.to_vec(), |(_, _, a)| a.clone());
                    for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                        acc_attrs.push(compact_attr_tokens(&attr));
                    }

                    let explicit_paths = extract_path_attrs_on_module(&node);
                    let has_inline_body =
                        node.children().any(|c| c.kind() == SyntaxKind::ITEM_LIST);

                    if has_inline_body {
                        if let Some(item_list) =
                            node.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST)
                        {
                            for inner_attr in item_list
                                .children()
                                .filter(|c| c.kind() == SyntaxKind::ATTR)
                            {
                                let c = compact_attr_tokens(&inner_attr);
                                if c.starts_with("#![") {
                                    acc_attrs.push(c);
                                }
                            }
                        }
                        let next_dir = if let Some((_, first_rel)) = explicit_paths.first() {
                            curr_dir.join(first_rel)
                        } else {
                            curr_dir.join(&mod_name)
                        };
                        stack.push((mod_name, next_dir, acc_attrs));
                    } else {
                        let mut full_chain = initial_chain.to_vec();
                        full_chain.extend(stack.iter().map(|(n, _, _)| n.clone()));

                        if !explicit_paths.is_empty() {
                            // Emit a separate `ModEdge` per `#[path]` / `#[cfg_attr(pred, path)]` so paired
                            // platform `cfg_attr` attributes attach every target file with its `cfg` guard.
                            for (opt_cfg_pred, rel) in explicit_paths {
                                let mut cands = vec![curr_dir.join(&rel)];
                                if curr_dir != file_dir {
                                    cands.push(file_dir.join(&rel));
                                }
                                let mut edge_attrs = acc_attrs.clone();
                                if let Some(pred) = opt_cfg_pred
                                    && pred != "all()"
                                {
                                    edge_attrs.push(format!("#[cfg({pred})]"));
                                }
                                mod_edges.push(ModEdge {
                                    mod_name: mod_name.clone(),
                                    child_candidates: cands,
                                    inline_chain: full_chain.clone(),
                                    attr_compacts: edge_attrs,
                                });
                            }
                        } else {
                            mod_edges.push(ModEdge {
                                mod_name: mod_name.clone(),
                                child_candidates: default_mod_child_candidates(
                                    &curr_dir,
                                    file_dir,
                                    base_mod_dir,
                                    &mod_name,
                                ),
                                inline_chain: full_chain,
                                attr_compacts: acc_attrs,
                            });
                        }
                        preorder.skip_subtree();
                    }
                }
                SyntaxKind::MACRO_CALL => {
                    if let Some(inc_rel) = extract_literal_include_path(&node) {
                        let resolved = file_dir.join(inc_rel);
                        if resolved.is_file()
                            && let Ok(can) = resolved.canonicalize()
                        {
                            included_paths.push(can);
                        }
                    } else if !local_mod_macros.is_empty()
                        && let Some((callee, idents)) = extract_local_mod_macro_call(&node)
                        && local_mod_macros.contains(&callee)
                    {
                        let curr_dir = stack
                            .last()
                            .map_or_else(|| base_mod_dir.to_path_buf(), |(_, d, _)| d.clone());
                        let mut acc_attrs: Vec<String> = stack
                            .last()
                            .map_or_else(|| initial_attrs.to_vec(), |(_, _, a)| a.clone());
                        for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                            acc_attrs.push(compact_attr_tokens(&attr));
                        }
                        let mut full_chain = initial_chain.to_vec();
                        full_chain.extend(stack.iter().map(|(n, _, _)| n.clone()));
                        for mod_name in idents {
                            mod_edges.push(ModEdge {
                                mod_name: mod_name.clone(),
                                child_candidates: default_mod_child_candidates(
                                    &curr_dir,
                                    file_dir,
                                    base_mod_dir,
                                    &mod_name,
                                ),
                                inline_chain: full_chain.clone(),
                                attr_compacts: acc_attrs.clone(),
                            });
                        }
                    }
                }
                _ => {}
            },
            WalkEvent::Leave(node) => {
                if node.kind() == SyntaxKind::MODULE
                    && node.children().any(|c| c.kind() == SyntaxKind::ITEM_LIST)
                {
                    stack.pop();
                }
            }
        }
    }
}

fn default_mod_child_candidates(
    curr_dir: &Path,
    file_dir: &Path,
    base_mod_dir: &Path,
    mod_name: &str,
) -> Vec<PathBuf> {
    let mut out = vec![
        curr_dir.join(format!("{mod_name}.rs")),
        curr_dir.join(mod_name).join("mod.rs"),
    ];
    // If `foo.rs` was itself loaded via `#[path = "dir/foo.rs"]`, `rustc` resolves its submodules
    // relative to `file_dir` (`dir/`) rather than `file_dir.join("foo")`.
    if base_mod_dir != file_dir
        && let Ok(rel_sub) = curr_dir.strip_prefix(base_mod_dir)
    {
        let alt_dir = file_dir.join(rel_sub);
        out.push(alt_dir.join(format!("{mod_name}.rs")));
        out.push(alt_dir.join(mod_name).join("mod.rs"));
    }
    out
}

/// Finds same-file `macro_rules! foo { ... mod $m; ... }` helper macros (used across `tokio`, `clap`, etc.).
fn collect_local_mod_declaring_macros(root: &SyntaxNode) -> FxHashSet<String> {
    let mut out = FxHashSet::default();
    for node in root
        .descendants()
        .filter(|n| n.kind() == SyntaxKind::MACRO_RULES)
    {
        let Some(name) = node
            .children()
            .find(|c| c.kind() == SyntaxKind::NAME)
            .and_then(|n| n.first_token())
            .map(|t| strip_raw_ident(t.text()).to_string())
        else {
            continue;
        };
        let toks: Vec<_> = node
            .descendants_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .filter(|t| !t.kind().is_trivia())
            .collect();
        // Match `mod $ <ident> ;` inside the macro body.
        let declares_mod = toks.windows(4).any(|w| {
            w[0].kind() == SyntaxKind::MOD_KW
                && w[1].kind() == SyntaxKind::DOLLAR
                && w[2].kind() == SyntaxKind::IDENT
                && w[3].kind() == SyntaxKind::SEMICOLON
        });
        if declares_mod {
            out.insert(name);
        }
    }
    out
}

fn extract_local_mod_macro_call(macro_call: &SyntaxNode) -> Option<(String, Vec<String>)> {
    let path_node = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)?;
    let leaf = path_node
        .descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| t.kind() == SyntaxKind::IDENT)
        .last()?;
    let callee = strip_raw_ident(leaf.text()).to_string();
    let tt = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let mut idents = Vec::new();
    for elem in tt.children_with_tokens() {
        if let NodeOrToken::Token(tok) = elem
            && tok.kind() == SyntaxKind::IDENT
        {
            idents.push(strip_raw_ident(tok.text()).to_string());
        }
    }
    (!idents.is_empty()).then_some((callee, idents))
}

fn module_item_name(mod_node: &SyntaxNode) -> Option<String> {
    mod_node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)
        .and_then(|n| n.first_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
}

/// Extracts `(optional_cfg_attr_predicate, path_value)` from both `#[path = "..."]` and `#[cfg_attr(pred, path = "...")]` on a `MODULE`.
fn extract_path_attrs_on_module(mod_node: &SyntaxNode) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    for attr in mod_node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
        let compact = compact_attr_tokens(&attr);
        let opt_cfg_pred = compact
            .strip_prefix("#[cfg_attr(")
            .and_then(|s| s.strip_suffix(")]"))
            .and_then(|inner| inner.split_once(','))
            .map(|(pred, _)| pred.trim().to_string());

        let toks: Vec<_> = attr
            .descendants_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .filter(|t| !t.kind().is_trivia())
            .collect();
        for win in toks.windows(3) {
            if win[0].kind() == SyntaxKind::IDENT
                && strip_raw_ident(win[0].text()) == "path"
                && win[1].kind() == SyntaxKind::EQ
                && let Some(val) = parse_string_token_value(&win[2])
            {
                out.push((opt_cfg_pred.clone(), val));
            }
        }
    }
    out
}

/// Extracts `"path/to/file.rs"` from a literal `include!("path/to/file.rs")` call, ignoring `include!(concat!(...))`.
fn extract_literal_include_path(macro_call: &SyntaxNode) -> Option<String> {
    let path_node = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)?;
    let leaf = path_node
        .descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| t.kind() == SyntaxKind::IDENT)
        .last()?;
    if strip_raw_ident(leaf.text()) != "include" {
        return None;
    }
    let tt = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let inner_toks: Vec<_> = tt
        .children_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| !t.kind().is_trivia())
        .collect();
    // Expect `[L_PAREN, STRING, R_PAREN]` (optionally with trailing comma `[L_PAREN, STRING, COMMA, R_PAREN]`).
    if inner_toks.len() == 3 || (inner_toks.len() == 4 && inner_toks[2].kind() == SyntaxKind::COMMA)
    {
        return parse_string_token_value(&inner_toks[1]);
    }
    None
}
