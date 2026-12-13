//! Single-file CST inspection for Rust module-tree discovery (`mod` edges,
//! `#[path]`, contained `include!`, local mod-declaring macros, and crate-root inner attributes).

use super::WorkspaceScanStats;
use super::lexer::{
    default_mod_child_candidates, may_contain_mod_or_include, scan_leaf_file_aliases,
    try_fast_extract_mod_edges,
};
use super::runner::has_generated_marker_in_first_30_lines;
use crate::context::{EnvTier, TargetKind, compact_attr_tokens, detect_crate_root_env_tier};
use crate::fragments::{
    FragmentSourceKind, FragmentStats, FragmentTreeInput, extract_fragments_from_tree_with_filter,
};
use crate::fs_util::{MAX_FILE_BYTES, read_bounded_utf8};
use crate::panic_util::run_with_silent_catch_unwind;
use crate::path_util::CanonicalRoot;
use crate::rules::filter_ident_table;
use crate::scope::{ExternalAliasSummary, ModuleScopeSummary, summarize_source_file_scopes};
use crate::syntax_adapter::{
    GreenDecision, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, Utf8BomText, ast_utils,
    parse_source_file, parse_string_token_value, strip_raw_ident, walk_green_matching,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::HashMap;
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
struct ClaimingEdgeIndex {
    canon_ws_root: CanonicalRoot,
    by_child: FxHashMap<PathBuf, Vec<usize>>,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedDiscoveryFile {
    pub(super) is_generated: bool,
    pub(super) parsed_as_crate_root: bool,
    pub(super) mod_edges: Vec<ModEdge>,
    pub(super) included_paths: Vec<PathBuf>,
    root_lib_env: (EnvTier, bool),
    pub(super) prefer_core_from_attrs: bool,
    pub(super) unconditional_root_lints: Vec<String>,
    pub(super) root_inner_attrs: Vec<String>,
    pub(super) precomputed_scope: Option<Arc<ModuleScopeSummary>>,
    pub(super) alias_summary: ExternalAliasSummary,
    claiming_edge_index: Option<ClaimingEdgeIndex>,
}

impl ParsedDiscoveryFile {
    fn non_root_fast(
        is_generated: bool,
        mod_edges: Vec<ModEdge>,
        alias_summary: ExternalAliasSummary,
    ) -> Self {
        Self {
            is_generated,
            parsed_as_crate_root: false,
            mod_edges,
            included_paths: Vec::new(),
            root_lib_env: (EnvTier::Std, true),
            prefer_core_from_attrs: false,
            unconditional_root_lints: Vec::new(),
            root_inner_attrs: Vec::new(),
            precomputed_scope: None,
            alias_summary,
            claiming_edge_index: None,
        }
    }

    pub(super) fn env_for_target_kind(&self, tk: TargetKind) -> (EnvTier, bool) {
        if matches!(
            tk,
            TargetKind::CustomBuild | TargetKind::ProcMacro | TargetKind::Test
        ) {
            (EnvTier::Std, true)
        } else {
            self.root_lib_env.clone()
        }
    }

    fn ensure_claiming_edge_index(&mut self, canon_ws_root: &CanonicalRoot) {
        if self
            .claiming_edge_index
            .as_ref()
            .is_some_and(|idx| idx.canon_ws_root == *canon_ws_root)
        {
            return;
        }
        let mut by_child: FxHashMap<PathBuf, Vec<usize>> = FxHashMap::default();
        for (edge_idx, edge) in self.mod_edges.iter().enumerate() {
            for cand in &edge.child_candidates {
                if let Ok(contained) = canon_ws_root.contain(cand)
                    && contained.as_path().is_file()
                {
                    let indices = by_child.entry(contained.into_path_buf()).or_default();
                    if indices.last().copied() != Some(edge_idx) {
                        indices.push(edge_idx);
                    }
                }
            }
        }
        self.claiming_edge_index = Some(ClaimingEdgeIndex {
            canon_ws_root: canon_ws_root.clone(),
            by_child,
        });
    }
}

pub(super) enum DiscoveryParseOutcome {
    Parsed {
        file: Box<ParsedDiscoveryFile>,
        did_ast_parse: bool,
    },
    Skipped,
    Panicked {
        display_path: String,
        reason: String,
    },
}

pub(super) fn record_discovery_panic(
    stats: &mut WorkspaceScanStats,
    display_path: &str,
    reason: &str,
) {
    let entry = format!("{display_path} ({reason})");
    if !stats.panicked_locations.contains(&entry) {
        stats.panicked_locations.push(entry);
    }
}

pub(super) fn disc_claiming_edges<'a>(
    disc: &'a mut ParsedDiscoveryFile,
    child: &Path,
    canon_ws_root: &CanonicalRoot,
) -> Vec<&'a ModEdge> {
    if disc.mod_edges.is_empty() {
        return Vec::new();
    }
    disc.ensure_claiming_edge_index(canon_ws_root);
    let Some(indices) = disc
        .claiming_edge_index
        .as_ref()
        .and_then(|idx| idx.by_child.get(child))
    else {
        return Vec::new();
    };
    indices
        .iter()
        .filter_map(|&idx| disc.mod_edges.get(idx))
        .collect()
}

pub(super) fn get_or_parse_discovery_file<'a>(
    path: &Path,
    display_path: &str,
    edition: RustEdition,
    is_crate_root: bool,
    canon_ws_root: &CanonicalRoot,
    cache: &'a mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> Option<&'a ParsedDiscoveryFile> {
    get_or_parse_discovery_file_mut(
        path,
        display_path,
        edition,
        is_crate_root,
        canon_ws_root,
        cache,
        stats,
    )
    .map(|d| &*d)
}

pub(super) fn get_or_parse_discovery_file_mut<'a>(
    path: &Path,
    display_path: &str,
    edition: RustEdition,
    is_crate_root: bool,
    canon_ws_root: &CanonicalRoot,
    cache: &'a mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> Option<&'a mut ParsedDiscoveryFile> {
    let needs_upgrade = cache
        .get(path)
        .is_some_and(|d| is_crate_root && !d.parsed_as_crate_root);
    if !cache.contains_key(path) || needs_upgrade {
        match parse_discovery_file_from_disk(
            path,
            display_path,
            edition,
            is_crate_root,
            canon_ws_root,
        ) {
            DiscoveryParseOutcome::Parsed {
                file,
                did_ast_parse,
            } => {
                if did_ast_parse {
                    stats.discovery_rs_files_parsed += 1;
                }
                cache.insert(path.to_path_buf(), *file);
            }
            DiscoveryParseOutcome::Panicked {
                display_path,
                reason,
            } => {
                record_discovery_panic(stats, &display_path, &reason);
                return None;
            }
            DiscoveryParseOutcome::Skipped => return None,
        }
    }
    cache.get_mut(path)
}

/// Reads and inspects a single `.rs` file for discovery inside a silent `catch_unwind` guard.
pub(super) fn parse_discovery_file_from_disk(
    path: &Path,
    display_path: &str,
    edition: RustEdition,
    is_crate_root: bool,
    canon_ws_root: &CanonicalRoot,
) -> DiscoveryParseOutcome {
    let Ok(contained) = canon_ws_root.contain(path) else {
        return DiscoveryParseOutcome::Skipped;
    };
    let Ok(s) = read_bounded_utf8(contained.as_path(), MAX_FILE_BYTES) else {
        return DiscoveryParseOutcome::Skipped;
    };
    let is_generated = has_generated_marker_in_first_30_lines(&s);
    parse_discovery_file_caught(
        contained.as_path(),
        display_path,
        &s,
        is_generated,
        edition,
        is_crate_root,
        Some(canon_ws_root),
    )
}

pub(super) fn parse_discovery_file_caught(
    file_path: &Path,
    display_path: &str,
    raw_text: &str,
    is_generated: bool,
    edition: RustEdition,
    is_crate_root: bool,
    canon_ws_root: Option<&CanonicalRoot>,
) -> DiscoveryParseOutcome {
    match run_with_silent_catch_unwind(|| {
        parse_discovery_file_inner(
            file_path,
            display_path,
            raw_text,
            is_generated,
            edition,
            is_crate_root,
            canon_ws_root,
        )
    }) {
        Ok((file, did_ast_parse)) => DiscoveryParseOutcome::Parsed {
            file: Box::new(file),
            did_ast_parse,
        },
        Err(reason) => DiscoveryParseOutcome::Panicked {
            display_path: display_path.to_string(),
            reason,
        },
    }
}

fn parse_discovery_file_inner(
    file_path: &Path,
    display_path: &str,
    raw_text: &str,
    is_generated: bool,
    edition: RustEdition,
    is_crate_root: bool,
    canon_ws_root: Option<&CanonicalRoot>,
) -> (ParsedDiscoveryFile, bool) {
    let bom = Utf8BomText::new(raw_text);
    if !is_crate_root && !may_contain_mod_or_include(bom.body) {
        let alias_summary = scan_leaf_file_aliases(bom.body, filter_ident_table());
        return (
            ParsedDiscoveryFile::non_root_fast(is_generated, Vec::new(), alias_summary),
            false,
        );
    }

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

    if !is_crate_root
        && is_generated
        && let Some(mod_edges) = try_fast_extract_mod_edges(bom.body, file_dir, &base_mod_dir)
    {
        let alias_summary = scan_leaf_file_aliases(bom.body, filter_ident_table());
        return (
            ParsedDiscoveryFile::non_root_fast(true, mod_edges, alias_summary),
            false,
        );
    }

    let parsed = parse_source_file(bom.body, edition);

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

    let local_mod_macros = if bom.body.contains("macro_rules!") {
        collect_local_mod_declaring_macros(&parsed.root)
    } else {
        FxHashSet::default()
    };

    let mut collector = ModTreeCollector {
        file_dir,
        canon_ws_root,
        local_mod_macros: &local_mod_macros,
        mod_edges: Vec::new(),
        included_paths: Vec::new(),
        saw_non_include_macro: false,
    };
    collector.collect_tree(&parsed.root, &base_mod_dir, &[], initial_tree_attrs, true);

    if collector.saw_non_include_macro {
        let mut seen_spans = FxHashSet::default();
        let mut frag_stats = FragmentStats::default();
        let frags = extract_fragments_from_tree_with_filter(
            FragmentTreeInput {
                root: &parsed.root,
                src: bom.body,
                body_base: 0,
                edition,
            },
            &mut seen_spans,
            &mut frag_stats,
            false,
            |_macro_name, inner_src| {
                may_contain_mod_or_include(inner_src)
                    || (!local_mod_macros.is_empty()
                        && local_mod_macros
                            .iter()
                            .any(|m| inner_src.contains(m.as_str())))
            },
        );
        for frag in &frags {
            let (inline_chain, frag_mod_dir, mut host_attrs) = enclosing_mod_context(
                &frag.host_node,
                true,
                &base_mod_dir,
                &[],
                initial_tree_attrs,
            );
            if let FragmentSourceKind::MacroArg { ref macro_name, .. } = frag.source_kind {
                let leaf = macro_name.rsplit("::").next().unwrap_or(macro_name);
                if matches!(leaf, "cfg_if" | "cfg_select") {
                    host_attrs.push("#[cfg(cfg_if)]".to_string());
                }
            }
            collector.collect_tree(&frag.root, &frag_mod_dir, &inline_chain, &host_attrs, false);
        }
    }
    let ModTreeCollector {
        mod_edges,
        included_paths,
        ..
    } = collector;

    let mut root_lib_env = (EnvTier::Std, true);
    let mut prefer_core_from_attrs = false;
    let mut unconditional_root_lints = Vec::new();
    let mut root_inner_attrs = Vec::new();

    if is_crate_root {
        root_lib_env = detect_crate_root_env_tier(&parsed.root, TargetKind::Lib);
        for compact in file_inner_attrs {
            if (compact.contains("std_instead_of_core")
                || compact.contains("alloc_instead_of_core"))
                && (compact.starts_with("#![warn(")
                    || compact.starts_with("#![deny(")
                    || compact.starts_with("#![forbid("))
            {
                prefer_core_from_attrs = true;
            }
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

    let precomputed_scope = if !is_generated && (is_crate_root || !mod_edges.is_empty()) {
        let ext_parent_key = (!is_crate_root).then(|| display_path.to_string());
        Some(summarize_source_file_scopes(
            &parsed.root,
            display_path,
            ext_parent_key,
        ))
    } else {
        None
    };
    let alias_summary = precomputed_scope.as_ref().map_or_else(
        || scan_leaf_file_aliases(bom.body, filter_ident_table()),
        |s| s.tree_alias_summary,
    );

    (
        ParsedDiscoveryFile {
            is_generated,
            parsed_as_crate_root: is_crate_root,
            mod_edges,
            included_paths,
            root_lib_env,
            prefer_core_from_attrs,
            unconditional_root_lints,
            root_inner_attrs,
            precomputed_scope,
            alias_summary,
            claiming_edge_index: None,
        },
        true,
    )
}

/// Computes enclosing inline module chain, resolved directory, and accumulated outer/inner
/// attributes for a syntax node (unified across direct module items and macro fragments).
fn enclosing_mod_context(
    node: &SyntaxNode,
    include_self: bool,
    base_mod_dir: &Path,
    initial_chain: &[String],
    initial_attrs: &[String],
) -> (Vec<String>, PathBuf, Vec<String>) {
    let mut anc_list: Vec<SyntaxNode> = if include_self {
        node.ancestors().collect()
    } else {
        node.ancestors().skip(1).collect()
    };
    anc_list.reverse();

    let mut chain = initial_chain.to_vec();
    let mut curr_dir = base_mod_dir.to_path_buf();
    let mut attrs = initial_attrs.to_vec();

    for anc in anc_list {
        if anc.kind() == SyntaxKind::SOURCE_FILE {
            continue;
        }
        for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
            attrs.push(compact_attr_tokens(&attr));
        }
        if anc.kind() == SyntaxKind::MODULE {
            let Some(name) = ast_utils::child_name_ident(&anc) else {
                continue;
            };
            if let Some(item_list) = anc.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST) {
                for inner_attr in item_list
                    .children()
                    .filter(|c| c.kind() == SyntaxKind::ATTR)
                {
                    let compact = compact_attr_tokens(&inner_attr);
                    if compact.starts_with("#![") {
                        attrs.push(compact);
                    }
                }
            }
            let explicit = extract_path_attrs_on_module(&anc);
            if let Some((_, first_rel)) = explicit.first() {
                curr_dir = curr_dir.join(first_rel);
            } else {
                curr_dir = curr_dir.join(&name);
            }
            chain.push(name);
        }
    }

    (chain, curr_dir, attrs)
}

struct ModTreeCollector<'a> {
    file_dir: &'a Path,
    canon_ws_root: Option<&'a CanonicalRoot>,
    local_mod_macros: &'a FxHashSet<String>,
    mod_edges: Vec<ModEdge>,
    included_paths: Vec<PathBuf>,
    saw_non_include_macro: bool,
}

impl ModTreeCollector<'_> {
    fn collect_tree(
        &mut self,
        tree_root: &SyntaxNode,
        base_mod_dir: &Path,
        initial_chain: &[String],
        initial_attrs: &[String],
        track_non_include_macros: bool,
    ) {
        let file_dir = self.file_dir;
        let canon_ws_root = self.canon_ws_root;
        let local_mod_macros = self.local_mod_macros;
        let mod_edges = &mut self.mod_edges;
        let included_paths = &mut self.included_paths;
        let saw_non_include_macro = &mut self.saw_non_include_macro;

        walk_green_matching(
            tree_root,
            usize::MAX,
            |view| match view.kind() {
                SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF | SyntaxKind::ATTR => {
                    GreenDecision::Skip
                }
                SyntaxKind::MODULE => {
                    if view.has_child_kind(SyntaxKind::ITEM_LIST) {
                        GreenDecision::Descend
                    } else {
                        GreenDecision::MatchAndSkip
                    }
                }
                SyntaxKind::MACRO_CALL => {
                    let leaf = view.macro_call_leaf_name();
                    if track_non_include_macros && leaf != Some("include") {
                        *saw_non_include_macro = true;
                    }
                    let is_relevant =
                        leaf.is_some_and(|l| l == "include" || local_mod_macros.contains(l));
                    if is_relevant {
                        GreenDecision::MatchAndSkip
                    } else {
                        GreenDecision::Skip
                    }
                }
                _ => GreenDecision::Descend,
            },
            |node| match node.kind() {
                SyntaxKind::MODULE => {
                    let Some(mod_name) = ast_utils::child_name_ident(&node) else {
                        return;
                    };
                    let (full_chain, curr_dir, mut acc_attrs) = enclosing_mod_context(
                        &node,
                        false,
                        base_mod_dir,
                        initial_chain,
                        initial_attrs,
                    );
                    for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                        acc_attrs.push(compact_attr_tokens(&attr));
                    }
                    let explicit_paths = extract_path_attrs_on_module(&node);
                    if !explicit_paths.is_empty() {
                        let has_unconditional_path = explicit_paths
                            .iter()
                            .any(|(pred, _)| pred.is_none() || pred.as_deref() == Some("all()"));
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
                        if !has_unconditional_path {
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
                }
                SyntaxKind::MACRO_CALL => {
                    if let Some(inc_rel) = extract_literal_include_path(&node) {
                        if let Some(ws_root) = canon_ws_root {
                            let inc_path = Path::new(&inc_rel);
                            if !inc_path.is_absolute() || inc_path.starts_with(ws_root.as_path()) {
                                let resolved = file_dir.join(inc_path);
                                if let Ok(contained) = ws_root.contain(&resolved)
                                    && contained.as_path().is_file()
                                {
                                    included_paths.push(contained.into_path_buf());
                                }
                            }
                        }
                    } else if !local_mod_macros.is_empty()
                        && let Some((callee, idents)) = extract_local_mod_macro_call(&node)
                        && local_mod_macros.contains(&callee)
                    {
                        let (full_chain, curr_dir, mut acc_attrs) = enclosing_mod_context(
                            &node,
                            false,
                            base_mod_dir,
                            initial_chain,
                            initial_attrs,
                        );
                        for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                            acc_attrs.push(compact_attr_tokens(&attr));
                        }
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
        );
    }
}

fn collect_local_mod_declaring_macros(root: &SyntaxNode) -> FxHashSet<String> {
    let mut out = FxHashSet::default();
    walk_green_matching(
        root,
        usize::MAX,
        |view| match view.kind() {
            SyntaxKind::MACRO_RULES => GreenDecision::MatchAndSkip,
            SyntaxKind::ATTR => GreenDecision::Skip,
            _ => GreenDecision::Descend,
        },
        |node| {
            let Some(name) = ast_utils::child_name_ident(&node) else {
                return;
            };
            let toks: Vec<_> = node
                .descendants_with_tokens()
                .filter_map(NodeOrToken::into_token)
                .filter(|t| !t.kind().is_trivia())
                .collect();
            let declares_mod = toks.windows(4).any(|w| {
                w[0].kind() == SyntaxKind::MOD_KW
                    && w[1].kind() == SyntaxKind::DOLLAR
                    && w[2].kind() == SyntaxKind::IDENT
                    && w[3].kind() == SyntaxKind::SEMICOLON
            });
            if declares_mod {
                out.insert(name);
            }
        },
    );
    out
}

fn macro_call_leaf_and_tt(macro_call: &SyntaxNode) -> Option<(String, SyntaxNode)> {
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
    Some((callee, tt))
}

fn extract_local_mod_macro_call(macro_call: &SyntaxNode) -> Option<(String, Vec<String>)> {
    let (callee, tt) = macro_call_leaf_and_tt(macro_call)?;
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

fn extract_path_attrs_on_module(mod_node: &SyntaxNode) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    for attr in mod_node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
        let compact = compact_attr_tokens(&attr);
        let opt_cfg_pred = compact
            .strip_prefix("#[cfg_attr(")
            .and_then(|s| s.strip_suffix(")]"))
            .and_then(crate::context::split_top_level_comma_once)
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

fn extract_literal_include_path(macro_call: &SyntaxNode) -> Option<String> {
    let (callee, tt) = macro_call_leaf_and_tt(macro_call)?;
    if callee != "include" {
        return None;
    }
    let inner_toks: Vec<_> = tt
        .children_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| !t.kind().is_trivia())
        .collect();
    if inner_toks.len() == 3 || (inner_toks.len() == 4 && inner_toks[2].kind() == SyntaxKind::COMMA)
    {
        return parse_string_token_value(&inner_toks[1]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn fast_extract_mod_edges_matches_ast_and_falls_back_on_complex_syntax() {
        let file_path = Path::new("/ws/src/config.rs");
        let file_dir = Path::new("/ws/src");
        let base_mod_dir = Path::new("/ws/src/config");

        let generated_src = r##"// Code generated by software.amazon.smithy.rust.codegen.smithy-rs. DO NOT EDIT.
#![allow(clippy::empty_line_after_doc_comments)]
#![allow(missing_docs)]

/// Doc mentioning `mod fake;` and `include!("nope.rs")`.
#[derive(Debug, Clone)]
pub struct Config {
    field: &'static str,
}

impl Config {
    pub fn check(&self) {
        let _s = "mod in_string; include!(\"x.rs\");";
        let _r = r#"mod in_raw;"#;
        let _q = '"';
        let r#mod = 1;
        let _ = r#mod;
    }
}

#[cfg(test)]
mod inline_tests {
    fn helper() {
        let _ = 1;
    }
}

pub mod endpoint;

#[cfg(feature = "http")]
#[allow(dead_code)]
pub(crate) mod http;

pub mod r#type;
"##;

        let fast_edges = try_fast_extract_mod_edges(generated_src, file_dir, base_mod_dir)
            .expect("straightforward generated file must take fast path");
        let (ast_disc, did_ast) = parse_discovery_file_inner(
            file_path,
            "src/config.rs",
            generated_src,
            false,
            RustEdition::Edition2024,
            false,
            None,
        );
        assert!(did_ast);
        assert_eq!(fast_edges.len(), ast_disc.mod_edges.len());
        for (fast, ast) in fast_edges.iter().zip(&ast_disc.mod_edges) {
            assert_eq!(fast.mod_name, ast.mod_name);
            assert_eq!(fast.child_candidates, ast.child_candidates);
            assert_eq!(fast.inline_chain, ast.inline_chain);
            assert_eq!(fast.attr_compacts, ast.attr_compacts);
        }

        for fallback_case in [
            "#[path = \"custom.rs\"] pub mod a;",
            "#[cfg_attr(unix, path = \"u.rs\")] pub mod a;",
            "include!(\"generated_part.rs\"); pub mod a;",
            "macro_rules! decl { ($m:ident) => { mod $m; }; } decl!(a);",
            "mod outer { pub mod nested; }",
            "cfg_if::cfg_if! { if #[cfg(unix)] { pub mod unix; } }",
            "fn unbalanced() { pub mod a;",
        ] {
            assert!(
                try_fast_extract_mod_edges(fallback_case, file_dir, base_mod_dir).is_none(),
                "expected AST fallback for `{fallback_case}`"
            );
        }

        let cfg_attr_src = r#"
#[cfg_attr(any(windows, miri), path = "windows_syscalls.rs")]
pub(crate) mod syscalls;
"#;
        let (disc, did_ast) = parse_discovery_file_inner(
            Path::new("/ws/src/io/mod.rs"),
            "src/io/mod.rs",
            cfg_attr_src,
            false,
            RustEdition::Edition2024,
            false,
            None,
        );
        assert!(did_ast);
        assert_eq!(disc.mod_edges.len(), 2);
        assert_eq!(
            disc.mod_edges[0].child_candidates,
            vec![PathBuf::from("/ws/src/io/windows_syscalls.rs")]
        );
        assert!(
            disc.mod_edges[0]
                .attr_compacts
                .iter()
                .any(|a| a == "#[cfg(any(windows,miri))]")
        );
        assert!(
            disc.mod_edges[1]
                .child_candidates
                .contains(&PathBuf::from("/ws/src/io/syscalls.rs"))
        );
    }

    #[test]
    fn unified_enclosing_mod_context_preserves_inner_attrs_for_macro_fragments() {
        let src = r#"
mod inner {
    #![cfg(unix)]
    cfg_if::cfg_if! {
        if #[cfg(target_os = "linux")] {
            pub mod linux_part;
        }
    }
}
"#;
        let (disc, _) = parse_discovery_file_inner(
            Path::new("/ws/src/lib.rs"),
            "src/lib.rs",
            src,
            false,
            RustEdition::Edition2024,
            true,
            None,
        );
        assert_eq!(disc.mod_edges.len(), 1);
        assert_eq!(disc.mod_edges[0].mod_name, "linux_part");
        assert!(
            disc.mod_edges[0]
                .attr_compacts
                .iter()
                .any(|a| a == "#![cfg(unix)]"),
            "inner #![cfg(unix)] on enclosing inline mod must propagate into macro fragments: {:?}",
            disc.mod_edges[0].attr_compacts
        );
    }

    #[cfg(unix)]
    #[test]
    fn include_macro_enforces_workspace_containment_and_blocks_outside_probes() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let inside_inc = ws.join("src/part.rs");
        fs::write(&inside_inc, "pub const OK: u8 = 1;\n").expect("write inside");
        let secret = outside.join("secret.rs");
        fs::write(&secret, "pub const SECRET: u8 = 2;\n").expect("write secret");
        symlink(&secret, ws.join("src/escape_inc.rs")).expect("symlink escape");

        let canon_ws = CanonicalRoot::try_new(&ws).expect("canon ws");
        let lib_path = canon_ws.as_path().join("src/lib.rs");
        let src = format!(
            "include!(\"part.rs\");\ninclude!(\"escape_inc.rs\");\ninclude!(\"../../outside/secret.rs\");\ninclude!(\"{}\");\n",
            secret.display()
        );
        fs::write(&lib_path, &src).expect("write lib.rs");

        let (disc, _) = parse_discovery_file_inner(
            &lib_path,
            "src/lib.rs",
            &src,
            false,
            RustEdition::Edition2024,
            true,
            Some(&canon_ws),
        );
        assert_eq!(
            disc.included_paths,
            vec![
                canon_ws
                    .contain("src/part.rs")
                    .expect("part")
                    .into_path_buf()
            ],
            "only in-workspace include! targets may be recorded"
        );
    }

    #[test]
    fn disc_claiming_edges_caches_multi_edge_order_dedups_and_rejects_escape() {
        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws.join("src/sub")).expect("mkdir ws/src/sub");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let shared = ws.join("src/shared.rs");
        let normal = ws.join("src/normal.rs");
        let secret = outside.join("secret.rs");
        fs::write(&shared, "pub fn s() {}\n").expect("write shared");
        fs::write(&normal, "pub fn n() {}\n").expect("write normal");
        fs::write(&secret, "pub fn secret() {}\n").expect("write secret");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&normal, ws.join("src/alias.rs")).expect("symlink in-ws alias");
            symlink(&secret, ws.join("src/escaped.rs")).expect("symlink escape");
        }

        let canon_ws = CanonicalRoot::try_new(&ws).expect("canon ws");
        let lib_path = canon_ws.as_path().join("src/lib.rs");
        let src = r#"
#[cfg(unix)]
#[path = "shared.rs"]
pub mod first_unix;

#[cfg(windows)]
#[path = "shared.rs"]
pub mod second_win;

pub mod normal;
pub mod alias;
pub mod escaped;
"#;
        fs::write(&lib_path, src).expect("write lib.rs");

        let (mut disc, _) = parse_discovery_file_inner(
            &lib_path,
            "src/lib.rs",
            src,
            false,
            RustEdition::Edition2024,
            true,
            Some(&canon_ws),
        );
        disc.mod_edges[2]
            .child_candidates
            .push(canon_ws.as_path().join("src/sub/../normal.rs"));

        let shared_can = canon_ws.contain("src/shared.rs").expect("shared");
        let normal_can = canon_ws.contain("src/normal.rs").expect("normal");
        assert!(disc.claiming_edge_index.is_none());

        let shared_edges: Vec<&str> =
            disc_claiming_edges(&mut disc, shared_can.as_path(), &canon_ws)
                .into_iter()
                .map(|e| e.mod_name.as_str())
                .collect();
        assert_eq!(shared_edges, vec!["first_unix", "second_win"]);
        assert!(disc.claiming_edge_index.is_some());

        let normal_edges: Vec<&str> =
            disc_claiming_edges(&mut disc, normal_can.as_path(), &canon_ws)
                .into_iter()
                .map(|e| e.mod_name.as_str())
                .collect();
        #[cfg(unix)]
        assert_eq!(normal_edges, vec!["normal", "alias"]);
        #[cfg(not(unix))]
        assert_eq!(normal_edges, vec!["normal"]);

        let secret_can = fs::canonicalize(&secret).expect("canon secret");
        assert!(disc_claiming_edges(&mut disc, &secret_can, &canon_ws).is_empty());
        assert!(disc_claiming_edges(&mut disc, &ws.join("src/escaped.rs"), &canon_ws).is_empty());

        let other_root = CanonicalRoot::try_new(&outside).expect("outside root");
        assert!(disc_claiming_edges(&mut disc, normal_can.as_path(), &other_root).is_empty());
    }
}
