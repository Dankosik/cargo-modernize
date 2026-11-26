//! Coordinate, origin, and host-node context mapping across main ASTs,
//! macro/attribute token-tree fragments, and fenced doc-example blocks.

use super::FindingOrigin;
use crate::context::{
    FileContext, InheritedModContext, NodeEffectiveContext, SemverPosition, TargetKind,
    apply_compact_attr_to_mod_ctx, apply_lint_attr_to_allowed_clippy, check_in_const,
    compact_attr_tokens, compute_node_effective_context, detect_crate_root_env_tier,
};
use crate::docs::ExtractedDocBlock;
use crate::syntax_adapter::{LineIndex, SyntaxKind, SyntaxNode, TextRange, Utf8BomText};
use std::collections::BTreeSet;
use std::ops::Range;

pub(crate) enum CoordMapper<'a> {
    Main {
        bom: Utf8BomText<'a>,
    },
    Fragment {
        bom: Utf8BomText<'a>,
        body_offset: usize,
        host_main_node: SyntaxNode,
        origin: FindingOrigin,
        inherited_in_const: Option<bool>,
        inherited_clippy_expects: &'a BTreeSet<String>,
        inherited_rustdoc_expect: bool,
    },
    Doc {
        bom: Utf8BomText<'a>,
        doc_block: &'a ExtractedDocBlock,
        extra_tree_offset: usize,
        frag_host_in_doc: Option<SyntaxNode>,
        inherited_in_const: Option<bool>,
    },
}

impl CoordMapper<'_> {
    pub(crate) fn map_tree_range_to_disk(
        &self,
        tree_range: TextRange,
        raw_text: &str,
    ) -> Option<(Range<usize>, FindingOrigin)> {
        let (disk_range, origin) = match self {
            Self::Main { bom } => {
                let r = usize::from(tree_range.start())..usize::from(tree_range.end());
                (bom.to_disk_range(r), FindingOrigin::Ast)
            }
            Self::Fragment {
                bom,
                body_offset,
                origin,
                ..
            } => {
                let start = body_offset.checked_add(usize::from(tree_range.start()))?;
                let end = body_offset.checked_add(usize::from(tree_range.end()))?;
                (bom.to_disk_range(start..end), origin.clone())
            }
            Self::Doc {
                bom,
                doc_block,
                extra_tree_offset,
                ..
            } => {
                let shifted_start =
                    u32::try_from(extra_tree_offset.checked_add(usize::from(tree_range.start()))?)
                        .ok()?;
                let shifted_end =
                    u32::try_from(extra_tree_offset.checked_add(usize::from(tree_range.end()))?)
                        .ok()?;
                let shifted = TextRange::new(shifted_start.into(), shifted_end.into());
                let (body_range, crosses_hidden_line) = doc_block.map_range_to_body(shifted)?;
                (
                    bom.to_disk_range(body_range),
                    FindingOrigin::DocExample {
                        fence_edition: doc_block.fence_edition,
                        crosses_hidden_line,
                    },
                )
            }
        };

        if disk_range.start >= disk_range.end
            || disk_range.end > raw_text.len()
            || !raw_text.is_char_boundary(disk_range.start)
            || !raw_text.is_char_boundary(disk_range.end)
        {
            return None;
        }
        Some((disk_range, origin))
    }

    pub(crate) fn enclosing_macro_disk_range(&self, raw_text: &str) -> Option<Range<usize>> {
        match self {
            Self::Fragment {
                bom,
                host_main_node,
                origin: FindingOrigin::MacroArg { .. },
                ..
            } => {
                let tr = host_main_node.text_range();
                let r = bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end()));
                (r.end <= raw_text.len()
                    && raw_text.is_char_boundary(r.start)
                    && raw_text.is_char_boundary(r.end))
                .then_some(r)
            }
            _ => None,
        }
    }

    pub(crate) fn main_node_for<'b>(&'b self, node_in_tree: &'b SyntaxNode) -> &'b SyntaxNode {
        match self {
            Self::Main { .. } => node_in_tree,
            Self::Fragment { host_main_node, .. } => host_main_node,
            Self::Doc { doc_block, .. } => &doc_block.host_node,
        }
    }

    pub(crate) fn scope_anchor_for<'b>(&'b self, node_in_tree: &'b SyntaxNode) -> &'b SyntaxNode {
        match self {
            Self::Main { .. } => node_in_tree,
            Self::Fragment { host_main_node, .. } => host_main_node,
            Self::Doc {
                doc_block,
                extra_tree_offset,
                frag_host_in_doc,
                ..
            } => {
                if *extra_tree_offset == 0 {
                    node_in_tree
                } else if let Some(host) = frag_host_in_doc {
                    host
                } else {
                    &doc_block.root
                }
            }
        }
    }

    pub(crate) fn compute_effective_context(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
    ) -> NodeEffectiveContext {
        let mut nctx = compute_node_effective_context(self.main_node_for(node_in_tree), file_ctx);
        if !matches!(self, Self::Main { .. }) {
            let mut local_mod_ctx = InheritedModContext::default();
            let local_ancs: Vec<SyntaxNode> = node_in_tree.ancestors().collect();
            for anc in local_ancs.into_iter().rev() {
                for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    apply_compact_attr_to_mod_ctx(
                        &compact_attr_tokens(&attr),
                        None,
                        &mut local_mod_ctx,
                    );
                }
            }
            nctx.enclosing_clippy_expects
                .extend(local_mod_ctx.enclosing_clippy_expects);
            nctx.enclosing_rustdoc_expect |= local_mod_ctx.enclosing_rustdoc_expect;
            if let Self::Fragment {
                inherited_clippy_expects,
                inherited_rustdoc_expect,
                ..
            } = self
            {
                nctx.enclosing_clippy_expects
                    .extend(inherited_clippy_expects.iter().cloned());
                nctx.enclosing_rustdoc_expect |= *inherited_rustdoc_expect;
            }
        }
        if let Self::Doc { doc_block, .. } = self {
            let (doc_tier, _) = detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib);
            nctx.effective_env_tier = doc_tier;
            nctx.semver_position = SemverPosition::InternalItem;
            nctx.in_opaque_pub_body = false;
        }
        nctx
    }

    pub(crate) fn compute_in_const(&self, node: &SyntaxNode) -> Option<bool> {
        match self {
            Self::Main { .. }
            | Self::Doc {
                extra_tree_offset: 0,
                ..
            } => check_in_const(node),
            Self::Fragment {
                host_main_node,
                origin:
                    FindingOrigin::MacroArg {
                        allowlisted_pure_macro,
                        ..
                    },
                inherited_in_const,
                ..
            } => {
                if let Some(local) = check_in_const(node) {
                    return Some(local);
                }
                if let Some(inherited) = *inherited_in_const {
                    return Some(inherited);
                }
                if *allowlisted_pure_macro {
                    return check_in_const(host_main_node);
                }
                None
            }
            Self::Fragment {
                inherited_in_const, ..
            } => check_in_const(node).or(*inherited_in_const),
            Self::Doc {
                frag_host_in_doc,
                inherited_in_const,
                ..
            } => check_in_const(node).or(*inherited_in_const).or_else(|| {
                frag_host_in_doc
                    .as_ref()
                    .and_then(check_in_const)
                    .filter(|&ic| ic)
            }),
        }
    }

    pub(super) fn compute_allowed_clippy_lints(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
    ) -> BTreeSet<String> {
        let mut allowed = file_ctx.crate_allowed_clippy_lints.clone();
        apply_ancestor_clippy_attrs(self.main_node_for(node_in_tree), &mut allowed);
        if !matches!(self, Self::Main { .. }) {
            apply_ancestor_clippy_attrs(node_in_tree, &mut allowed);
        }
        allowed
    }

    pub(super) fn compute_enclosing_anchor_lines(
        &self,
        node_in_tree: &SyntaxNode,
        start_line: usize,
        line_index: &LineIndex,
        raw_text: &str,
    ) -> Vec<usize> {
        let mut lines = BTreeSet::new();
        lines.insert(start_line);

        for range in collect_local_anchor_ranges(node_in_tree) {
            if let Some((disk_r, _)) = self.map_tree_range_to_disk(range, raw_text) {
                lines.insert(line_index.line_col(raw_text, disk_r.start).line);
            }
        }
        if let Self::Fragment {
            bom,
            host_main_node,
            ..
        } = self
        {
            for range in collect_local_anchor_ranges(host_main_node) {
                let r = bom.to_disk_range(usize::from(range.start())..usize::from(range.end()));
                if r.start <= raw_text.len() && raw_text.is_char_boundary(r.start) {
                    lines.insert(line_index.line_col(raw_text, r.start).line);
                }
            }
        }
        lines.into_iter().collect()
    }
}

fn apply_ancestor_clippy_attrs(node: &SyntaxNode, allowed: &mut BTreeSet<String>) {
    let ancs: Vec<SyntaxNode> = node.ancestors().collect();
    for anc in ancs.into_iter().rev() {
        for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
            apply_lint_attr_to_allowed_clippy(&compact_attr_tokens(&attr), allowed);
        }
    }
}

fn collect_local_anchor_ranges(leaf: &SyntaxNode) -> Vec<TextRange> {
    let mut out = Vec::new();
    for anc in leaf.ancestors() {
        match anc.kind() {
            SyntaxKind::LET_STMT
            | SyntaxKind::EXPR_STMT
            | SyntaxKind::MACRO_CALL
            | SyntaxKind::ATTR => {
                out.push(anc.text_range());
            }
            SyntaxKind::BLOCK_EXPR | SyntaxKind::ITEM_LIST | SyntaxKind::ASSOC_ITEM_LIST => break,
            SyntaxKind::FN
            | SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::UNION
            | SyntaxKind::CONST
            | SyntaxKind::STATIC
            | SyntaxKind::TYPE_ALIAS
            | SyntaxKind::TRAIT
            | SyntaxKind::IMPL
            | SyntaxKind::MODULE
            | SyntaxKind::USE
            | SyntaxKind::EXTERN_CRATE => {
                out.push(anc.text_range());
                if matches!(
                    anc.kind(),
                    SyntaxKind::FN | SyntaxKind::IMPL | SyntaxKind::TRAIT | SyntaxKind::MODULE
                ) {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}
