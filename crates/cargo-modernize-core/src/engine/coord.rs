//! Coordinate, origin, and host-node context mapping across main ASTs,
//! macro/attribute token-tree fragments, and fenced doc-example blocks.

use super::FindingOrigin;
use crate::context::{
    EnvTier, FileContext, NodeEffectiveContext, SemverPosition, TargetKind,
    apply_lint_attr_to_allowed_clippy, check_in_const, compact_attr_tokens,
    compute_node_effective_context, compute_node_effective_context_with_extras,
    detect_crate_root_env_tier,
};
use crate::docs::ExtractedDocBlock;
use crate::fragments::FragmentSourceKind;
use crate::inventory::RustMinorVersion;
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
        host_main_node: &'a SyntaxNode,
        intermediate_hosts: &'a [SyntaxNode],
        source_kind: &'a FragmentSourceKind,
        inherited_in_const: Option<bool>,
    },
    Doc {
        bom: Utf8BomText<'a>,
        doc_block: &'a ExtractedDocBlock,
        extra_tree_offset: usize,
        frag_host_in_doc: Option<SyntaxNode>,
        intermediate_hosts: &'a [SyntaxNode],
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
                source_kind,
                ..
            } => {
                let start = body_offset.checked_add(usize::from(tree_range.start()))?;
                let end = body_offset.checked_add(usize::from(tree_range.end()))?;
                let origin = match source_kind {
                    FragmentSourceKind::MacroArg {
                        macro_name,
                        allowlisted_pure_macro,
                    } => FindingOrigin::MacroArg {
                        macro_name: macro_name.to_string(),
                        allowlisted_pure_macro: *allowlisted_pure_macro,
                    },
                    FragmentSourceKind::AttrArg { attr_name } => FindingOrigin::AttrArg {
                        attr_name: attr_name.to_string(),
                    },
                };
                (bom.to_disk_range(start..end), origin)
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

    pub(crate) fn doc_continuation_prefix(&self, tree_range: TextRange) -> Option<&str> {
        match self {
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
                doc_block.continuation_prefix(bom.body, shifted)
            }
            _ => None,
        }
    }

    pub(crate) fn enclosing_macro_disk_range(&self, raw_text: &str) -> Option<Range<usize>> {
        match self {
            Self::Fragment {
                bom,
                host_main_node,
                source_kind: FragmentSourceKind::MacroArg { .. },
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

    /// Returns `Some(node_in_tree)` when `node_in_tree` lives inside a parsed macro/attribute
    /// fragment separate from `scope_anchor_for(node_in_tree)`, so scope resolution inspects
    /// fragment-local blocks/items/generics before climbing the host file's AST.
    pub(crate) fn fragment_node_for<'b>(
        &'b self,
        node_in_tree: &'b SyntaxNode,
    ) -> Option<&'b SyntaxNode> {
        match self {
            Self::Main { .. } => None,
            Self::Fragment { .. } => Some(node_in_tree),
            Self::Doc {
                extra_tree_offset, ..
            } => (*extra_tree_offset != 0).then_some(node_in_tree),
        }
    }

    pub(crate) fn intermediate_hosts(&self) -> &[SyntaxNode] {
        match self {
            Self::Main { .. } => &[],
            Self::Fragment {
                intermediate_hosts, ..
            }
            | Self::Doc {
                intermediate_hosts, ..
            } => intermediate_hosts,
        }
    }

    /// Leading horizontal whitespace indentation on the line containing byte offset `start` in the
    /// scanned tree, resolved against the full enclosing buffer (`bom.body` or `doc_block.parse_src`)
    /// so nodes starting at byte 0 of a macro fragment see their real host line indentation.
    pub(crate) fn line_indent_at(&self, start: usize) -> &str {
        let (buf, abs_start) = match self {
            Self::Main { bom } => (bom.body, start),
            Self::Fragment {
                bom, body_offset, ..
            } => (bom.body, body_offset.saturating_add(start)),
            Self::Doc {
                doc_block,
                extra_tree_offset,
                ..
            } => (
                doc_block.parse_src.as_str(),
                extra_tree_offset.saturating_add(start),
            ),
        };
        let clamped = abs_start.min(buf.len());
        if !buf.is_char_boundary(clamped) {
            return "";
        }
        let before = &buf[..clamped];
        let line_start = before.rfind('\n').map_or(0, |idx| idx + 1);
        let prefix = &before[line_start..];
        let indent_len = prefix
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        &prefix[..indent_len]
    }

    /// O(1) fast-path for `RuleCtx::supports_std`: avoids full ancestor/attribute/SemVer walking
    /// whenever the enclosing crate target is unconditionally `EnvTier::Std` (or a doc block lacks `no_std`).
    #[inline]
    pub(crate) fn supports_std(&self, node_in_tree: &SyntaxNode, file_ctx: &FileContext) -> bool {
        match self {
            Self::Main { .. } | Self::Fragment { .. } => {
                if file_ctx.env_tier == EnvTier::Std {
                    return true;
                }
            }
            Self::Doc { doc_block, .. } => {
                if !doc_block.parse_src.contains("no_std") {
                    return true;
                }
                let (doc_tier, _) = detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib);
                return doc_tier == EnvTier::Std;
            }
        }
        self.compute_effective_context(node_in_tree, file_ctx)
            .effective_env_tier
            == EnvTier::Std
    }

    /// Lightweight `(effective_env_tier, effective_msrv)` query for path/prelude resolution.
    /// Avoids walking ancestors, compacting attributes, and classifying SemVer position on the
    /// 99%+ common case (`EnvTier::Std` with no `rustversion`/`clippy::msrv` attributes in the tree).
    #[inline]
    pub(crate) fn compute_env_and_msrv(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
        has_msrv_attr_in_tree: bool,
    ) -> (EnvTier, RustMinorVersion) {
        if !has_msrv_attr_in_tree {
            match self {
                Self::Main { .. } | Self::Fragment { .. } => {
                    if file_ctx.env_tier == EnvTier::Std {
                        return (EnvTier::Std, file_ctx.msrv);
                    }
                }
                Self::Doc { doc_block, .. } => {
                    if !doc_block.parse_src.contains("no_std") {
                        return (EnvTier::Std, file_ctx.msrv);
                    }
                    let (doc_tier, _) =
                        detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib);
                    return (doc_tier, file_ctx.msrv);
                }
            }
        }
        let nctx = self.compute_effective_context(node_in_tree, file_ctx);
        (nctx.effective_env_tier, nctx.effective_msrv)
    }

    pub(crate) fn compute_effective_context(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
    ) -> NodeEffectiveContext {
        match self {
            Self::Main { .. } => compute_node_effective_context(node_in_tree, file_ctx),
            Self::Fragment {
                host_main_node,
                intermediate_hosts,
                ..
            } => {
                let mut extras: Vec<&SyntaxNode> = Vec::with_capacity(intermediate_hosts.len() + 1);
                extras.extend(intermediate_hosts.iter());
                extras.push(node_in_tree);
                compute_node_effective_context_with_extras(host_main_node, &extras, file_ctx)
            }
            Self::Doc {
                doc_block,
                frag_host_in_doc,
                intermediate_hosts,
                ..
            } => {
                let mut extras: Vec<&SyntaxNode> = Vec::with_capacity(intermediate_hosts.len() + 2);
                if let Some(host) = frag_host_in_doc {
                    extras.push(host);
                }
                extras.extend(intermediate_hosts.iter());
                extras.push(node_in_tree);
                let mut nctx = compute_node_effective_context_with_extras(
                    &doc_block.host_node,
                    &extras,
                    file_ctx,
                );
                let (doc_tier, _) = detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib);
                nctx.effective_env_tier = doc_tier;
                nctx.semver_position = SemverPosition::InternalItem;
                nctx.in_opaque_pub_body = false;
                nctx
            }
        }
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
                source_kind:
                    FragmentSourceKind::MacroArg {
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
                // Even for custom macros, if the outer call site is inside a `const` context and
                // the fragment did not enter a runtime `fn`/closure, preserve `Some(true)` so
                // non-const rules never fire inside `const fn`.
                check_in_const(host_main_node).filter(|&ic| ic)
            }
            Self::Fragment {
                host_main_node,
                inherited_in_const,
                ..
            } => check_in_const(node)
                .or(*inherited_in_const)
                .or_else(|| check_in_const(host_main_node).filter(|&ic| ic)),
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
        let mut allowed = (*file_ctx.crate_allowed_clippy_lints).clone();
        apply_ancestor_clippy_attrs(self.main_node_for(node_in_tree), &mut allowed);
        if let Self::Doc {
            frag_host_in_doc: Some(host),
            ..
        } = self
        {
            apply_ancestor_clippy_attrs(host, &mut allowed);
        }
        for ih in self.intermediate_hosts() {
            apply_ancestor_clippy_attrs(ih, &mut allowed);
        }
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
