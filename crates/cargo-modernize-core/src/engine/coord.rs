//! Coordinate, origin, and host-node context mapping across main ASTs,
//! macro/attribute token-tree fragments, and fenced doc-example blocks.

use super::FindingOrigin;
use crate::context::{
    EnvTier, FileContext, NodeEffectiveContext, SemverPosition, TargetKind, check_in_const,
    compute_node_effective_context, compute_node_effective_context_with_extras,
    compute_node_env_and_msrv_with_extras, detect_crate_root_env_tier, node_is_under_cfg_test,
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
        intermediate_host_offsets: &'a [usize],
        source_kind: &'a FragmentSourceKind,
        inherited_in_const: Option<bool>,
    },
    Doc {
        bom: Utf8BomText<'a>,
        doc_block: &'a ExtractedDocBlock,
        extra_tree_offset: usize,
        frag_host_in_doc: Option<&'a SyntaxNode>,
        intermediate_hosts: &'a [SyntaxNode],
        intermediate_host_offsets: &'a [usize],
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

    /// Maps `tree_range` into the coordinate space of its owning scope syntax tree
    /// (`parsed.root` for `Main`/`Fragment`, `doc_block.root` for `Doc`).
    pub(crate) fn scope_tree_range(&self, tree_range: TextRange) -> Option<TextRange> {
        let offset = match self {
            Self::Main { .. } => return Some(tree_range),
            Self::Fragment { body_offset, .. } => *body_offset,
            Self::Doc {
                extra_tree_offset, ..
            } => *extra_tree_offset,
        };
        let start = u32::try_from(offset.checked_add(usize::from(tree_range.start()))?).ok()?;
        let end = u32::try_from(offset.checked_add(usize::from(tree_range.end()))?).ok()?;
        Some(TextRange::new(start.into(), end.into()))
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

    pub(crate) fn intermediate_host_offsets(&self) -> &[usize] {
        match self {
            Self::Main { .. } => &[],
            Self::Fragment {
                intermediate_host_offsets,
                ..
            }
            | Self::Doc {
                intermediate_host_offsets,
                ..
            } => intermediate_host_offsets,
        }
    }

    pub(crate) fn site_scope_offset(&self) -> usize {
        match self {
            Self::Main { .. } => 0,
            Self::Fragment { body_offset, .. } => *body_offset,
            Self::Doc {
                extra_tree_offset, ..
            } => *extra_tree_offset,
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

    /// Lightweight check whether `node_in_tree` lies under `#[cfg(test)]` (including inherited
    /// module context and macro/doctest host chains) without SemVer or non-`cfg` attribute work.
    #[inline]
    pub(crate) fn is_under_cfg_test(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
    ) -> bool {
        if file_ctx.inherited.under_cfg_test {
            return true;
        }
        match self {
            Self::Main { .. } => node_is_under_cfg_test(node_in_tree),
            Self::Fragment {
                host_main_node,
                intermediate_hosts,
                ..
            } => {
                node_is_under_cfg_test(node_in_tree)
                    || intermediate_hosts.iter().any(node_is_under_cfg_test)
                    || node_is_under_cfg_test(host_main_node)
            }
            Self::Doc {
                doc_block,
                frag_host_in_doc,
                intermediate_hosts,
                ..
            } => {
                node_is_under_cfg_test(node_in_tree)
                    || intermediate_hosts.iter().any(node_is_under_cfg_test)
                    || frag_host_in_doc.is_some_and(node_is_under_cfg_test)
                    || node_is_under_cfg_test(&doc_block.host_node)
            }
        }
    }

    /// O(1) fast-path for `RuleCtx::supports_std`: avoids full ancestor/attribute/SemVer walking
    /// whenever the enclosing crate target is unconditionally `EnvTier::Std` (or a doc block lacks `no_std`).
    #[inline]
    pub(crate) fn supports_std(&self, node_in_tree: &SyntaxNode, file_ctx: &FileContext) -> bool {
        match self {
            Self::Main { .. } | Self::Fragment { .. } => match &file_ctx.env_tier {
                EnvTier::Std => true,
                EnvTier::NoStd { .. } => {
                    file_ctx.has_cfg_test_extern_std
                        && self.is_under_cfg_test(node_in_tree, file_ctx)
                }
                EnvTier::ConditionalNoStd { .. } => {
                    self.compute_env_and_msrv(node_in_tree, file_ctx, false).0 == EnvTier::Std
                }
            },
            Self::Doc { doc_block, .. } => {
                if !doc_block.parse_src.contains("no_std") {
                    return true;
                }
                let (doc_tier, _) = detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib);
                doc_tier == EnvTier::Std
            }
        }
    }

    /// Lightweight `(effective_env_tier, effective_msrv)` query for path/prelude resolution.
    /// Avoids walking ancestors, compacting non-`cfg`/non-MSRV attributes, and classifying SemVer position.
    #[inline]
    pub(crate) fn compute_env_and_msrv(
        &self,
        node_in_tree: &SyntaxNode,
        file_ctx: &FileContext,
        has_msrv_attr_in_tree: bool,
    ) -> (EnvTier, RustMinorVersion) {
        if !has_msrv_attr_in_tree {
            match self {
                Self::Main { .. } | Self::Fragment { .. } => match &file_ctx.env_tier {
                    EnvTier::Std => return (EnvTier::Std, file_ctx.msrv),
                    EnvTier::NoStd { alloc } if !file_ctx.has_cfg_test_extern_std => {
                        return (EnvTier::NoStd { alloc: *alloc }, file_ctx.msrv);
                    }
                    EnvTier::NoStd { alloc } => {
                        let tier = if self.is_under_cfg_test(node_in_tree, file_ctx) {
                            EnvTier::Std
                        } else {
                            EnvTier::NoStd { alloc: *alloc }
                        };
                        return (tier, file_ctx.msrv);
                    }
                    EnvTier::ConditionalNoStd { .. } => {}
                },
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

        match self {
            Self::Main { .. } => compute_node_env_and_msrv_with_extras(
                node_in_tree,
                &[],
                file_ctx,
                true,
                has_msrv_attr_in_tree,
            ),
            Self::Fragment {
                host_main_node,
                intermediate_hosts,
                ..
            } => {
                if intermediate_hosts.is_empty() {
                    compute_node_env_and_msrv_with_extras(
                        host_main_node,
                        &[node_in_tree],
                        file_ctx,
                        true,
                        has_msrv_attr_in_tree,
                    )
                } else {
                    let mut extras: Vec<&SyntaxNode> =
                        Vec::with_capacity(intermediate_hosts.len() + 1);
                    extras.extend(intermediate_hosts.iter());
                    extras.push(node_in_tree);
                    compute_node_env_and_msrv_with_extras(
                        host_main_node,
                        &extras,
                        file_ctx,
                        true,
                        has_msrv_attr_in_tree,
                    )
                }
            }
            Self::Doc {
                doc_block,
                frag_host_in_doc,
                intermediate_hosts,
                ..
            } => {
                let (_, effective_msrv) =
                    if frag_host_in_doc.is_none() && intermediate_hosts.is_empty() {
                        compute_node_env_and_msrv_with_extras(
                            &doc_block.host_node,
                            &[node_in_tree],
                            file_ctx,
                            false,
                            has_msrv_attr_in_tree,
                        )
                    } else {
                        let mut extras: Vec<&SyntaxNode> =
                            Vec::with_capacity(intermediate_hosts.len() + 2);
                        if let Some(host) = frag_host_in_doc {
                            extras.push(host);
                        }
                        extras.extend(intermediate_hosts.iter());
                        extras.push(node_in_tree);
                        compute_node_env_and_msrv_with_extras(
                            &doc_block.host_node,
                            &extras,
                            file_ctx,
                            false,
                            has_msrv_attr_in_tree,
                        )
                    };
                let doc_tier = if !doc_block.parse_src.contains("no_std") {
                    EnvTier::Std
                } else {
                    detect_crate_root_env_tier(&doc_block.root, TargetKind::Lib).0
                };
                (doc_tier, effective_msrv)
            }
        }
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
            } => check_in_const(node)
                .or(*inherited_in_const)
                .or_else(|| frag_host_in_doc.and_then(check_in_const).filter(|&ic| ic)),
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{RustEdition, parse_source_file};

    #[test]
    fn coord_mapper_is_under_cfg_test_and_env_msrv_match_full_context_across_variants() {
        let main_src = r#"
#[doc = "plain host"]
fn plain_host() {
    let _ = 1;
}

#[cfg(test)]
#[rustversion::since(1.90)]
fn test_host() {
    let _ = 2;
}
"#;
        let main_parsed = parse_source_file(main_src, RustEdition::Edition2024);
        let main_fns: Vec<SyntaxNode> = main_parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();
        assert_eq!(main_fns.len(), 2);
        let plain_host = &main_fns[0];
        let test_host = &main_fns[1];

        let frag_plain_src = "fn frag_plain() { let _ = 1; }";
        let frag_plain_parsed = parse_source_file(frag_plain_src, RustEdition::Edition2024);
        let frag_plain_fn = frag_plain_parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::FN)
            .expect("frag plain fn");

        let frag_test_src = "#[cfg(all(unix, test))]\nfn frag_test() { let _ = 1; }";
        let frag_test_parsed = parse_source_file(frag_test_src, RustEdition::Edition2024);
        let frag_test_fn = frag_test_parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::FN)
            .expect("frag test fn");

        let doc_std_src = "fn doc_fn() { let _ = 1; }";
        let doc_std_parsed = parse_source_file(doc_std_src, RustEdition::Edition2024);
        let doc_std_fn = doc_std_parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::FN)
            .expect("doc std fn");

        let doc_nostd_src = "#![no_std]\nfn doc_nostd_fn() { let _ = 1; }";
        let doc_nostd_parsed = parse_source_file(doc_nostd_src, RustEdition::Edition2024);
        let doc_nostd_fn = doc_nostd_parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::FN)
            .expect("doc nostd fn");

        let mut fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 80), RustEdition::Edition2024);
        fctx.env_tier = EnvTier::NoStd { alloc: false };
        fctx.has_cfg_test_extern_std = true;

        let bom = Utf8BomText::new(main_src);
        let source_kind = FragmentSourceKind::MacroArg {
            macro_name: std::rc::Rc::from("demo"),
            allowlisted_pure_macro: false,
        };

        let check_mapper = |mapper: &CoordMapper<'_>,
                            node: &SyntaxNode,
                            has_msrv: bool,
                            want_test: bool,
                            label: &str| {
            let full = mapper.compute_effective_context(node, &fctx);
            assert_eq!(
                mapper.is_under_cfg_test(node, &fctx),
                want_test,
                "{label}: is_under_cfg_test expected {want_test}"
            );
            assert_eq!(
                mapper.is_under_cfg_test(node, &fctx),
                full.under_cfg_test,
                "{label}: is_under_cfg_test diverged from full context"
            );
            assert_eq!(
                mapper.supports_std(node, &fctx),
                full.effective_env_tier == EnvTier::Std,
                "{label}: supports_std diverged from full context"
            );
            let (env, msrv) = mapper.compute_env_and_msrv(node, &fctx, has_msrv);
            assert_eq!(env, full.effective_env_tier, "{label}: env diverged");
            assert_eq!(msrv, full.effective_msrv, "{label}: msrv diverged");
        };

        let main_mapper = CoordMapper::Main { bom };
        check_mapper(&main_mapper, plain_host, true, false, "main plain");
        check_mapper(&main_mapper, test_host, true, true, "main test");

        let frag_host_test = CoordMapper::Fragment {
            bom,
            body_offset: 0,
            host_main_node: test_host,
            intermediate_hosts: &[],
            intermediate_host_offsets: &[],
            source_kind: &source_kind,
            inherited_in_const: None,
        };
        check_mapper(
            &frag_host_test,
            &frag_plain_fn,
            true,
            true,
            "fragment with #[cfg(test)] host",
        );

        let frag_local_test = CoordMapper::Fragment {
            bom,
            body_offset: 0,
            host_main_node: plain_host,
            intermediate_hosts: &[],
            intermediate_host_offsets: &[],
            source_kind: &source_kind,
            inherited_in_const: None,
        };
        check_mapper(
            &frag_local_test,
            &frag_test_fn,
            true,
            true,
            "fragment with local #[cfg(all(unix, test))]",
        );
        check_mapper(
            &frag_local_test,
            &frag_plain_fn,
            true,
            false,
            "fragment plain host + plain node",
        );

        let inter_hosts = [frag_test_fn.clone()];
        let frag_inter_test = CoordMapper::Fragment {
            bom,
            body_offset: 0,
            host_main_node: plain_host,
            intermediate_hosts: &inter_hosts,
            intermediate_host_offsets: &[0],
            source_kind: &source_kind,
            inherited_in_const: None,
        };
        check_mapper(
            &frag_inter_test,
            &frag_plain_fn,
            true,
            true,
            "fragment with #[cfg(test)] intermediate host",
        );

        let doc_on_test_host = ExtractedDocBlock {
            root: doc_std_parsed.root.clone(),
            parse_src: doc_std_src.to_string(),
            wrapper_prefix_len: 0,
            assembled_code_len: doc_std_src.len(),
            lines: Vec::new(),
            effective_edition: RustEdition::Edition2024,
            fence_edition: None,
            host_node: test_host.clone(),
        };
        let doc_mapper_test = CoordMapper::Doc {
            bom,
            doc_block: &doc_on_test_host,
            extra_tree_offset: 0,
            frag_host_in_doc: None,
            intermediate_hosts: &[],
            intermediate_host_offsets: &[],
            inherited_in_const: None,
        };
        check_mapper(
            &doc_mapper_test,
            &doc_std_fn,
            true,
            true,
            "doc on #[cfg(test)] host",
        );

        let doc_nostd_on_plain = ExtractedDocBlock {
            root: doc_nostd_parsed.root.clone(),
            parse_src: doc_nostd_src.to_string(),
            wrapper_prefix_len: 0,
            assembled_code_len: doc_nostd_src.len(),
            lines: Vec::new(),
            effective_edition: RustEdition::Edition2024,
            fence_edition: None,
            host_node: plain_host.clone(),
        };
        let doc_mapper_nostd = CoordMapper::Doc {
            bom,
            doc_block: &doc_nostd_on_plain,
            extra_tree_offset: 0,
            frag_host_in_doc: None,
            intermediate_hosts: &[],
            intermediate_host_offsets: &[],
            inherited_in_const: None,
        };
        check_mapper(
            &doc_mapper_nostd,
            &doc_nostd_fn,
            true,
            false,
            "no_std doc on plain host",
        );
    }
}
