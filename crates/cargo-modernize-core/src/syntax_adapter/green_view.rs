use super::{
    AstNode, SmallStack, SyntaxKind, SyntaxNode, ast, green_masks, is_ident_like,
    is_matching_delim_pair, is_noise_kind, strip_raw_ident,
};
#[cfg(test)]
use super::{GreenTokenSummaryData, TextRange, has_doc_fence_marker};
#[cfg(test)]
use crate::ident_table::CompiledIdentTable;
use rustc_hash::{FxHashMap, FxHashSet};
use std::ops::Range;

/// Walks `root.green()` iteratively with zero red-tree `SyntaxNode`/`SyntaxToken` allocations and
/// zero identifier `String` allocations, populating token-kind bits, filter-ident bits, doc/macro
/// presence flags, and optional string-literal byte ranges.
#[cfg(test)]
pub(crate) fn scan_green_tree_summary(
    root: &SyntaxNode,
    collect_string_ranges: bool,
    ident_lookup: &CompiledIdentTable,
) -> GreenTokenSummaryData {
    let mut out = GreenTokenSummaryData {
        ident_bits: [0u64; 8],
        token_kinds: [0u64; 8],
        node_kinds: [0u64; 8],
        has_macro_or_attr_tt: false,
        has_fenced_doc_comment: false,
        has_msrv_attr_ident: false,
        has_named_use_alias: false,
        has_scope_type_alias: false,
        has_cross_module_ref: false,
        string_token_ranges: Vec::new(),
        fenced_doc_spans: Vec::new(),
    };

    let green = root.green();
    let root_kind = SyntaxKind::from(green.kind().0);
    let rk_idx = root_kind as usize;
    if rk_idx < 512 {
        out.node_kinds[rk_idx / 64] |= 1u64 << (rk_idx % 64);
    }
    let mut stack = Vec::with_capacity(64);
    let mut visibility_depth: usize = usize::from(root_kind == SyntaxKind::VISIBILITY);
    let mut token_tree_depth: usize = usize::from(root_kind == SyntaxKind::TOKEN_TREE);
    stack.push((SyntaxKind::TOMBSTONE, root_kind, green.children()));
    let mut offset: u32 = 0;

    while let Some((grandparent_kind, parent_kind, iter)) = stack.last_mut() {
        let Some(child) = iter.next() else {
            if let Some((_, popped_kind, _)) = stack.pop() {
                if popped_kind == SyntaxKind::VISIBILITY {
                    visibility_depth = visibility_depth.saturating_sub(1);
                } else if popped_kind == SyntaxKind::TOKEN_TREE {
                    token_tree_depth = token_tree_depth.saturating_sub(1);
                }
            }
            continue;
        };
        match child {
            rowan::NodeOrToken::Node(child_node) => {
                let kind = SyntaxKind::from(child_node.kind().0);
                let nk_idx = kind as usize;
                if nk_idx < 512 {
                    out.node_kinds[nk_idx / 64] |= 1u64 << (nk_idx % 64);
                }
                match kind {
                    SyntaxKind::VISIBILITY => {
                        visibility_depth += 1;
                    }
                    SyntaxKind::TOKEN_TREE => {
                        token_tree_depth += 1;
                        if *parent_kind == SyntaxKind::MACRO_CALL
                            || ast::Meta::can_cast(*parent_kind)
                        {
                            out.has_macro_or_attr_tt = true;
                        }
                    }
                    SyntaxKind::NAME
                        if *parent_kind == SyntaxKind::RENAME
                            && matches!(
                                *grandparent_kind,
                                SyntaxKind::USE_TREE | SyntaxKind::EXTERN_CRATE
                            ) =>
                    {
                        out.has_named_use_alias = true;
                    }
                    SyntaxKind::TYPE_ALIAS if *parent_kind != SyntaxKind::ASSOC_ITEM_LIST => {
                        out.has_scope_type_alias = true;
                    }
                    _ => {}
                }
                let next_gp = *parent_kind;
                stack.push((next_gp, kind, child_node.children()));
            }
            rowan::NodeOrToken::Token(tok) => {
                let len: u32 = tok.text_len().into();
                let kind = SyntaxKind::from(tok.kind().0);
                let k_idx = kind as usize;
                if k_idx < 512 {
                    out.token_kinds[k_idx / 64] |= 1u64 << (k_idx % 64);
                }
                if kind == SyntaxKind::EQ2 {
                    let eq_idx = SyntaxKind::EQ as usize;
                    out.token_kinds[eq_idx / 64] |= 1u64 << (eq_idx % 64);
                }
                match kind {
                    SyntaxKind::SUPER_KW | SyntaxKind::CRATE_KW
                        if *parent_kind == SyntaxKind::NAME_REF && visibility_depth == 0 =>
                    {
                        out.has_cross_module_ref = true;
                    }
                    SyntaxKind::SEMICOLON if *parent_kind == SyntaxKind::MODULE => {
                        out.has_cross_module_ref = true;
                    }
                    SyntaxKind::MOD_KW if token_tree_depth > 0 => {
                        out.has_cross_module_ref = true;
                    }
                    _ => {}
                }
                match kind {
                    k if is_ident_like(k) => {
                        ident_lookup.record_ident(
                            strip_raw_ident(tok.text()),
                            &mut out.ident_bits,
                            &mut out.has_msrv_attr_ident,
                        );
                    }
                    SyntaxKind::STRING | SyntaxKind::BYTE_STRING | SyntaxKind::C_STRING
                        if collect_string_ranges =>
                    {
                        out.string_token_ranges
                            .push(TextRange::new(offset.into(), (offset + len).into()));
                    }
                    SyntaxKind::INNER_DOC_COMMENT | SyntaxKind::OUTER_DOC_COMMENT
                        if !out.has_fenced_doc_comment && has_doc_fence_marker(tok.text()) =>
                    {
                        out.has_fenced_doc_comment = true;
                    }
                    _ => {}
                }
                offset += len;
            }
        }
    }

    out
}

/// Zero-allocation summary of a `METHOD_CALL_EXPR` green node for fast pre-filtering.
#[derive(Clone, Copy)]
pub(crate) struct MethodCallGreenInfo<'g> {
    pub(crate) name: &'g str,
    pub(crate) recv_peeled_kind: SyntaxKind,
    pub(crate) recv_method_name: Option<&'g str>,
    pub(crate) arg_count: u8,
    pub(crate) arg0_peeled_kind: Option<SyntaxKind>,
    pub(crate) arg0_closure_body_is_block: bool,
}

#[inline]
fn green_kind(n: &rowan::GreenNodeData) -> SyntaxKind {
    SyntaxKind::from(n.kind().0)
}

#[inline]
fn green_first_expr_child(node: &rowan::GreenNodeData) -> Option<&rowan::GreenNodeData> {
    for ch in node.children() {
        if let rowan::NodeOrToken::Node(n) = ch
            && ast::Expr::can_cast(green_kind(n))
        {
            return Some(n);
        }
    }
    None
}

#[inline]
fn peel_green_parens(mut node: &rowan::GreenNodeData) -> &rowan::GreenNodeData {
    while green_kind(node) == SyntaxKind::PAREN_EXPR {
        if let Some(inner) = green_first_expr_child(node) {
            node = inner;
        } else {
            break;
        }
    }
    node
}

#[inline]
fn peel_green_plain_parens(mut node: &rowan::GreenNodeData) -> &rowan::GreenNodeData {
    while green_kind(node) == SyntaxKind::PAREN_EXPR {
        let mut has_attr = false;
        let mut inner = None;
        for ch in node.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                let k = green_kind(n);
                if k == SyntaxKind::ATTR {
                    has_attr = true;
                    break;
                }
                if inner.is_none() && ast::Expr::can_cast(k) {
                    inner = Some(n);
                }
            }
        }
        if has_attr {
            break;
        }
        if let Some(next) = inner {
            node = next;
        } else {
            break;
        }
    }
    node
}

/// Exact zero-red-node mirror of `preds::is_let_condition` (iterative, never descends into
/// closures, blocks, or call arguments).
fn green_is_let_condition(node: &rowan::GreenNodeData) -> bool {
    let mut stack = SmallStack::<&rowan::GreenNodeData, 16>::new();
    stack.push(node);
    while let Some(cur) = stack.pop() {
        let n = peel_green_plain_parens(cur);
        match green_kind(n) {
            SyntaxKind::LET_EXPR => return true,
            SyntaxKind::BIN_EXPR => {
                let is_amp2 = n.children().any(|ch| {
                    matches!(
                        ch,
                        rowan::NodeOrToken::Token(t)
                            if SyntaxKind::from(t.kind().0) == SyntaxKind::AMP2
                    )
                });
                if is_amp2 {
                    for ch in n.children() {
                        if let rowan::NodeOrToken::Node(cn) = ch
                            && ast::Expr::can_cast(green_kind(cn))
                        {
                            stack.push(cn);
                        }
                    }
                } else if let Some(lhs) = green_first_expr_child(n) {
                    stack.push(lhs);
                }
            }
            SyntaxKind::RANGE_EXPR => {
                if let Some(lhs) = green_first_expr_child(n) {
                    stack.push(lhs);
                }
            }
            _ => {}
        }
    }
    false
}

#[inline]
fn green_stmt_list_single_node(sl: &rowan::GreenNodeData) -> Option<&rowan::GreenNodeData> {
    let mut single: Option<&rowan::GreenNodeData> = None;
    for ch in sl.children() {
        if let rowan::NodeOrToken::Node(n) = ch {
            if green_kind(n) == SyntaxKind::ATTR || single.is_some() {
                return None;
            }
            single = Some(n);
        }
    }
    single
}

fn green_block_single_tail_expr(block: &rowan::GreenNodeData) -> Option<&rowan::GreenNodeData> {
    let mut stmt_list: Option<&rowan::GreenNodeData> = None;
    for ch in block.children() {
        match ch {
            rowan::NodeOrToken::Token(t) => {
                if !is_noise_kind(SyntaxKind::from(t.kind().0)) {
                    return None;
                }
            }
            rowan::NodeOrToken::Node(n) => {
                let k = green_kind(n);
                if k == SyntaxKind::STMT_LIST && stmt_list.is_none() {
                    stmt_list = Some(n);
                } else if k != SyntaxKind::ATTR {
                    return None;
                }
            }
        }
    }
    let only = green_stmt_list_single_node(stmt_list?)?;
    ast::Expr::can_cast(green_kind(only)).then_some(only)
}

#[inline]
fn peel_green_blocks_and_parens(mut node: &rowan::GreenNodeData) -> &rowan::GreenNodeData {
    loop {
        match green_kind(node) {
            SyntaxKind::PAREN_EXPR => {
                if let Some(inner) = green_first_expr_child(node) {
                    node = inner;
                    continue;
                }
            }
            SyntaxKind::BLOCK_EXPR => {
                if let Some(tail) = green_block_single_tail_expr(node) {
                    node = tail;
                    continue;
                }
            }
            _ => {}
        }
        return node;
    }
}

#[inline]
fn green_path_leaf_ident(path: &rowan::GreenNodeData) -> Option<&str> {
    let seg_raw = rowan::SyntaxKind(SyntaxKind::PATH_SEGMENT.into());
    let nr_raw = rowan::SyntaxKind(SyntaxKind::NAME_REF.into());
    let seg = path.children().rev().find_map(|ch| match ch {
        rowan::NodeOrToken::Node(n) if n.kind() == seg_raw => Some(n),
        _ => None,
    })?;
    let nr = seg.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Node(n) if n.kind() == nr_raw => Some(n),
        _ => None,
    })?;
    nr.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Token(t) if is_ident_like(SyntaxKind::from(t.kind().0)) => {
            Some(strip_raw_ident(t.text()))
        }
        _ => None,
    })
}

fn green_subtree_has_ident_in(node: &rowan::GreenNodeData, needles: &[&str]) -> bool {
    let mut stack = SmallStack::<&rowan::GreenNodeData, 16>::new();
    stack.push(node);
    while let Some(cur) = stack.pop() {
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => stack.push(cn),
                rowan::NodeOrToken::Token(tok) if is_ident_like(SyntaxKind::from(tok.kind().0)) => {
                    let norm = strip_raw_ident(tok.text());
                    if needles.contains(&norm) {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

#[inline]
fn green_if_has_else(if_node: &rowan::GreenNodeData) -> bool {
    let else_raw = rowan::SyntaxKind(SyntaxKind::ELSE_KW.into());
    if_node
        .children()
        .any(|ch| matches!(ch, rowan::NodeOrToken::Token(t) if t.kind() == else_raw))
}

/// Read-only view of a `rowan::GreenNodeData` for zero-red-allocation pre-filtering during
/// `walk_green_matching`.
#[derive(Clone, Copy)]
pub(crate) struct GreenNodeView<'g>(pub(super) &'g rowan::GreenNodeData);

impl<'g> GreenNodeView<'g> {
    #[inline]
    pub(crate) fn kind(&self) -> SyntaxKind {
        SyntaxKind::from(self.0.kind().0)
    }

    #[inline]
    pub(crate) fn has_child_kind(&self, target: SyntaxKind) -> bool {
        let raw = rowan::SyntaxKind(target.into());
        self.0.children().any(|ch| match ch {
            rowan::NodeOrToken::Node(n) => n.kind() == raw,
            rowan::NodeOrToken::Token(_) => false,
        })
    }

    /// For a `MACRO_CALL` green node, returns the normalized final segment identifier of its `PATH`
    /// (e.g. `"include"` for `std::include!(...)`) with zero red-node allocations.
    #[inline]
    pub(crate) fn macro_call_leaf_name(&self) -> Option<&'g str> {
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        let path = self.0.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
            _ => None,
        })?;
        green_path_leaf_ident(path)
    }

    /// For a `MACRO_CALL` green node, returns `true` iff its `TOKEN_TREE` contains `needle` as an
    /// identifier token (`strip_raw_ident`).
    #[inline]
    pub(crate) fn macro_call_tt_contains_ident(&self, needle: &str) -> bool {
        let tt_raw = rowan::SyntaxKind(SyntaxKind::TOKEN_TREE.into());
        let Some(tt) = self.0.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == tt_raw => Some(n),
            _ => None,
        }) else {
            return false;
        };
        green_subtree_has_ident_in(tt, &[needle])
    }

    /// For a `CALL_EXPR` green node whose peeled callee is a `PATH_EXPR`, returns
    /// `(normalized_leaf_ident, is_qualified)` with zero red-node allocations.
    #[inline]
    pub(crate) fn call_expr_leaf_info(&self) -> Option<(&'g str, bool)> {
        let callee = peel_green_parens(green_first_expr_child(self.0)?);
        if green_kind(callee) != SyntaxKind::PATH_EXPR {
            return None;
        }
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        let path = callee.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
            _ => None,
        })?;
        let is_qualified = path
            .children()
            .any(|ch| matches!(ch, rowan::NodeOrToken::Node(n) if n.kind() == path_raw));
        Some((green_path_leaf_ident(path)?, is_qualified))
    }

    /// For a `METHOD_CALL_EXPR` green node, returns the normalized method name (`strip_raw_ident`)
    /// directly from its `NAME_REF -> IDENT` child with zero red-node allocations.
    #[inline]
    pub(crate) fn method_call_name(&self) -> Option<&'g str> {
        for child in self.0.children() {
            if let rowan::NodeOrToken::Node(n) = child
                && SyntaxKind::from(n.kind().0) == SyntaxKind::NAME_REF
            {
                for tok_el in n.children() {
                    if let rowan::NodeOrToken::Token(tok) = tok_el
                        && SyntaxKind::from(tok.kind().0) == SyntaxKind::IDENT
                    {
                        return Some(strip_raw_ident(tok.text()));
                    }
                }
                return None;
            }
        }
        None
    }

    /// Single-pass structural summary of a `METHOD_CALL_EXPR` green node for zero-allocation
    /// receiver/argument prefiltering, reusing the already-extracted normalized `name`.
    #[inline]
    pub(crate) fn method_call_green_info_for_name(
        &self,
        name: &'g str,
    ) -> Option<MethodCallGreenInfo<'g>> {
        let mut recv: Option<&'g rowan::GreenNodeData> = None;
        let mut arg_list: Option<&'g rowan::GreenNodeData> = None;

        for ch in self.0.children() {
            let rowan::NodeOrToken::Node(n) = ch else {
                continue;
            };
            match green_kind(n) {
                SyntaxKind::ARG_LIST => arg_list = Some(n),
                k if recv.is_none() && ast::Expr::can_cast(k) => recv = Some(n),
                _ => {}
            }
        }

        let recv_peeled = peel_green_parens(recv?);
        let recv_peeled_kind = green_kind(recv_peeled);
        let recv_method_name = if recv_peeled_kind == SyntaxKind::METHOD_CALL_EXPR {
            GreenNodeView(recv_peeled).method_call_name()
        } else {
            None
        };

        let mut arg_count: u8 = 0;
        let mut arg0: Option<&'g rowan::GreenNodeData> = None;
        if let Some(al) = arg_list {
            for ch in al.children() {
                if let rowan::NodeOrToken::Node(n) = ch
                    && ast::Expr::can_cast(green_kind(n))
                {
                    if arg_count == 0 {
                        arg0 = Some(n);
                    }
                    arg_count = arg_count.saturating_add(1);
                }
            }
        }
        let arg0_peeled = arg0.map(peel_green_parens);
        let arg0_peeled_kind = arg0_peeled.map(green_kind);
        let arg0_closure_body_is_block = arg0_peeled.is_some_and(|a| {
            green_kind(a) == SyntaxKind::CLOSURE_EXPR
                && green_first_expr_child(a).is_some_and(|body| {
                    green_kind(peel_green_parens(body)) == SyntaxKind::BLOCK_EXPR
                })
        });

        Some(MethodCallGreenInfo {
            name,
            recv_peeled_kind,
            recv_method_name,
            arg_count,
            arg0_peeled_kind,
            arg0_closure_body_is_block,
        })
    }

    /// `LET_STMT` prefilter for `let-else`: requires direct `MATCH_EXPR` initializer, no `LET_ELSE`,
    /// and no explicit `: Type` annotation (`COLON` direct token).
    #[inline]
    pub(crate) fn let_stmt_is_match_without_else_or_ty(&self) -> bool {
        let mut has_match = false;
        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Token(t)
                    if SyntaxKind::from(t.kind().0) == SyntaxKind::COLON =>
                {
                    return false;
                }
                rowan::NodeOrToken::Node(n) => match green_kind(n) {
                    SyntaxKind::LET_ELSE => return false,
                    SyntaxKind::MATCH_EXPR => has_match = true,
                    _ => {}
                },
                _ => {}
            }
        }
        has_match
    }

    /// `CAST_EXPR` prefilter for `ptr-from-ref`: requires peeled expr to be `REF_EXPR` and target
    /// type to be `PTR_TYPE`.
    #[inline]
    pub(crate) fn cast_expr_is_ref_to_ptr(&self) -> bool {
        let mut saw_ref = false;
        let mut saw_ptr_ty = false;
        for ch in self.0.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                let k = green_kind(n);
                if !saw_ref && ast::Expr::can_cast(k) {
                    if green_kind(peel_green_parens(n)) != SyntaxKind::REF_EXPR {
                        return false;
                    }
                    saw_ref = true;
                } else if !saw_ptr_ty && ast::Type::can_cast(k) {
                    saw_ptr_ty = k == SyntaxKind::PTR_TYPE;
                    break;
                }
            }
        }
        saw_ref && saw_ptr_ty
    }

    /// `MATCH_ARM` prefilter for `if-let-guard`: unguarded arm whose peeled body is an `IF_EXPR`
    /// without `else` and whose condition contains a `LET_EXPR`.
    #[inline]
    pub(crate) fn match_arm_is_unguarded_if_let_no_else(&self) -> bool {
        let mut body: Option<&rowan::GreenNodeData> = None;
        for ch in self.0.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                let k = green_kind(n);
                if k == SyntaxKind::MATCH_GUARD {
                    return false;
                }
                if ast::Expr::can_cast(k) {
                    body = Some(n);
                }
            }
        }
        let Some(body) = body else { return false };
        let peeled = peel_green_blocks_and_parens(body);
        if green_kind(peeled) != SyntaxKind::IF_EXPR || green_if_has_else(peeled) {
            return false;
        }
        green_first_expr_child(peeled).is_some_and(green_is_let_condition)
    }

    /// `ATTR` prefilter bitmask:
    /// - bit 0 (`1`): exact outer `#[cfg(all())]` or `#[cfg(any())]` (`cfg-boolean-literals`)
    /// - bit 1 (`2`): outer `#[no_mangle|export_name|link_section|cfg_attr(...)]` (`unsafe-attributes`)
    /// - bit 2 (`4`): exact outer/inner `#[allow(deprecated)]` / `#![allow(deprecated)]` (`std-env-home-dir`)
    #[inline]
    pub(crate) fn attr_green_mask(&self) -> u8 {
        #[derive(Clone, Copy)]
        enum AttrState {
            ExpectPound,
            ExpectBangOrLBrack,
            ExpectLBrackAfterBang,
            ExpectHead,
            Cfg(u8),
            CfgAttrWaitUnsafe,
            Allow(u8),
            Done(u8),
            Reject,
        }

        let mut is_inner = false;
        let mut st = AttrState::ExpectPound;
        let mut stack = SmallStack::<rowan::Children<'_>, 8>::new();
        stack.push(self.0.children());

        while !matches!(st, AttrState::Reject | AttrState::Done(_)) {
            let Some(top) = stack.last_mut() else {
                break;
            };
            let Some(ch) = top.next() else {
                stack.pop();
                continue;
            };
            match ch {
                rowan::NodeOrToken::Node(cn) => stack.push(cn.children()),
                rowan::NodeOrToken::Token(t) => {
                    let k = SyntaxKind::from(t.kind().0);
                    if is_noise_kind(k) {
                        continue;
                    }
                    st = match st {
                        AttrState::ExpectPound => {
                            if k == SyntaxKind::POUND {
                                AttrState::ExpectBangOrLBrack
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::ExpectBangOrLBrack => match k {
                            SyntaxKind::L_BRACK => AttrState::ExpectHead,
                            SyntaxKind::BANG => {
                                is_inner = true;
                                AttrState::ExpectLBrackAfterBang
                            }
                            _ => AttrState::Reject,
                        },
                        AttrState::ExpectLBrackAfterBang => {
                            if k == SyntaxKind::L_BRACK {
                                AttrState::ExpectHead
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::ExpectHead => match strip_raw_ident(t.text()) {
                            "cfg" if !is_inner && t.text() == "cfg" => AttrState::Cfg(0),
                            "no_mangle" | "export_name" | "link_section"
                                if !is_inner
                                    && matches!(
                                        t.text(),
                                        "no_mangle" | "export_name" | "link_section"
                                    ) =>
                            {
                                AttrState::Done(green_masks::ATTR_UNSAFE_ATTRIBUTES)
                            }
                            "cfg_attr" if !is_inner && t.text() == "cfg_attr" => {
                                AttrState::CfgAttrWaitUnsafe
                            }
                            "allow" => AttrState::Allow(0),
                            _ => AttrState::Reject,
                        },
                        AttrState::Cfg(step) => {
                            let ok = match step {
                                0 => k == SyntaxKind::L_PAREN,
                                1 => matches!(t.text(), "all" | "any"),
                                2 => k == SyntaxKind::L_PAREN,
                                3 => k == SyntaxKind::R_PAREN,
                                4 => k == SyntaxKind::R_PAREN,
                                5 => k == SyntaxKind::R_BRACK,
                                _ => false,
                            };
                            if ok {
                                AttrState::Cfg(step + 1)
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::CfgAttrWaitUnsafe => {
                            if matches!(
                                strip_raw_ident(t.text()),
                                "no_mangle" | "export_name" | "link_section"
                            ) {
                                AttrState::Done(green_masks::ATTR_UNSAFE_ATTRIBUTES)
                            } else {
                                AttrState::CfgAttrWaitUnsafe
                            }
                        }
                        AttrState::Allow(step) => {
                            let ok = match step {
                                0 => k == SyntaxKind::L_PAREN,
                                1 => {
                                    k == SyntaxKind::IDENT
                                        && strip_raw_ident(t.text()) == "deprecated"
                                }
                                2 => k == SyntaxKind::R_PAREN,
                                3 => k == SyntaxKind::R_BRACK,
                                _ => false,
                            };
                            if ok {
                                AttrState::Allow(step + 1)
                            } else {
                                AttrState::Reject
                            }
                        }
                        other => other,
                    };
                }
            }
        }

        match st {
            AttrState::Cfg(6) => green_masks::ATTR_CFG_BOOLEAN_LITERALS,
            AttrState::Allow(4) => green_masks::ATTR_ALLOW_DEPRECATED,
            AttrState::Done(m) => m,
            _ => 0,
        }
    }

    /// `BIN_EXPR` prefilter bitmask:
    /// - bit 0 (`1`): `bool-toggle` (`x = !...`)
    /// - bit 1 (`2`): `ptr-addr-eq` (`(... as ...) == (... as ...)`)
    /// - bit 2 (`4`): `uint-bit-width` (`PATH_EXPR - _.leading_zeros()`)
    /// - bit 3 (`8`): `strip-circumfix` (`_.starts_with(_) && _.ends_with(_)`)
    /// - bit 4 (`16`): `io-error-kind-more` (`_.raw_os_error() ==/!= _`)
    #[inline]
    pub(crate) fn bin_expr_green_mask(&self) -> u8 {
        let mut lhs: Option<&rowan::GreenNodeData> = None;
        let mut rhs: Option<&rowan::GreenNodeData> = None;
        let mut op: Option<SyntaxKind> = None;
        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Node(n) if ast::Expr::can_cast(green_kind(n)) => {
                    if lhs.is_none() {
                        lhs = Some(n);
                    } else if rhs.is_none() {
                        rhs = Some(n);
                    }
                }
                rowan::NodeOrToken::Token(t) if op.is_none() => {
                    let k = SyntaxKind::from(t.kind().0);
                    if !is_noise_kind(k) {
                        op = Some(k);
                    }
                }
                _ => {}
            }
        }
        let (Some(op), Some(lhs), Some(rhs)) = (op, lhs, rhs) else {
            return 0;
        };
        let is_raw_os_error_call = |n: &rowan::GreenNodeData| {
            green_kind(n) == SyntaxKind::METHOD_CALL_EXPR
                && GreenNodeView(n).method_call_name() == Some("raw_os_error")
        };
        match op {
            SyntaxKind::EQ => {
                let r = peel_green_parens(rhs);
                if green_kind(r) == SyntaxKind::PREFIX_EXPR
                    && r.children().any(|c| {
                        matches!(c, rowan::NodeOrToken::Token(t) if SyntaxKind::from(t.kind().0) == SyntaxKind::BANG)
                    })
                {
                    green_masks::BIN_BOOL_TOGGLE
                } else {
                    0
                }
            }
            SyntaxKind::EQ2 => {
                let l = peel_green_parens(lhs);
                let r = peel_green_parens(rhs);
                let mut mask = 0u8;
                if green_kind(l) == SyntaxKind::CAST_EXPR && green_kind(r) == SyntaxKind::CAST_EXPR
                {
                    mask |= green_masks::BIN_PTR_ADDR_EQ;
                }
                if is_raw_os_error_call(l) || is_raw_os_error_call(r) {
                    mask |= green_masks::BIN_IO_ERROR_KIND_MORE;
                }
                mask
            }
            SyntaxKind::NEQ => {
                let l = peel_green_parens(lhs);
                let r = peel_green_parens(rhs);
                if is_raw_os_error_call(l) || is_raw_os_error_call(r) {
                    green_masks::BIN_IO_ERROR_KIND_MORE
                } else {
                    0
                }
            }
            SyntaxKind::MINUS => {
                let l = peel_green_parens(lhs);
                let r = peel_green_parens(rhs);
                if green_kind(l) == SyntaxKind::PATH_EXPR
                    && green_kind(r) == SyntaxKind::METHOD_CALL_EXPR
                    && GreenNodeView(r).method_call_name() == Some("leading_zeros")
                {
                    green_masks::BIN_UINT_BIT_WIDTH
                } else {
                    0
                }
            }
            SyntaxKind::AMP2 => {
                let l = peel_green_parens(lhs);
                let r = peel_green_parens(rhs);
                let is_sw_ew = green_kind(l) == SyntaxKind::METHOD_CALL_EXPR
                    && green_kind(r) == SyntaxKind::METHOD_CALL_EXPR
                    && GreenNodeView(l).method_call_name() == Some("starts_with")
                    && GreenNodeView(r).method_call_name() == Some("ends_with");
                if is_sw_ew
                    || green_kind(l) == SyntaxKind::BIN_EXPR
                    || green_kind(r) == SyntaxKind::BIN_EXPR
                {
                    green_masks::BIN_STRIP_CIRCUMFIX
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    /// `STMT_LIST` prefilter bitmask:
    /// - bit 0 (`1`): `bool-ok-or` (last child is expr, second-to-last is un-elsed `IF_EXPR`)
    /// - bit 1 (`2`): `io-read-to-string` (`LET_STMT` immediately followed by `EXPR_STMT(TRY_EXPR)`)
    /// - bit 2 (`4`): `build-hasher-hash-one` (`>= 3` non-`ATTR` children including a `LET_STMT`)
    #[inline]
    pub(crate) fn stmt_list_green_mask(&self) -> u8 {
        let mut count = 0usize;
        let mut prev: Option<&rowan::GreenNodeData> = None;
        let mut last: Option<&rowan::GreenNodeData> = None;
        let mut has_let = false;
        let mut has_let_then_try = false;
        let mut prev_was_let = false;

        for ch in self.0.children() {
            let rowan::NodeOrToken::Node(n) = ch else {
                continue;
            };
            let k = green_kind(n);
            if k == SyntaxKind::ATTR {
                continue;
            }
            count += 1;
            if prev_was_let
                && k == SyntaxKind::EXPR_STMT
                && green_first_expr_child(n).is_some_and(|e| {
                    let ek = green_kind(e);
                    ek == SyntaxKind::TRY_EXPR
                        || (ek == SyntaxKind::METHOD_CALL_EXPR
                            && matches!(
                                GreenNodeView(e).method_call_name(),
                                Some("unwrap" | "expect")
                            ))
                })
            {
                has_let_then_try = true;
            }
            prev_was_let = k == SyntaxKind::LET_STMT;
            if prev_was_let {
                has_let = true;
            }
            prev = last;
            last = Some(n);
        }

        let mut mask = 0u8;
        if count >= 2
            && let (Some(p), Some(l)) = (prev, last)
            && ast::Expr::can_cast(green_kind(l))
        {
            let if_cand = if green_kind(p) == SyntaxKind::EXPR_STMT {
                green_first_expr_child(p)
            } else {
                Some(p)
            };
            if let Some(if_n) = if_cand
                && green_kind(if_n) == SyntaxKind::IF_EXPR
                && !green_if_has_else(if_n)
            {
                mask |= green_masks::STMT_LIST_BOOL_OK_OR;
            }
        }
        if has_let_then_try {
            mask |= green_masks::STMT_LIST_IO_READ_TO_STRING;
        }
        if count >= 3 && has_let {
            mask |= green_masks::STMT_LIST_BUILD_HASHER_HASH_ONE;
        }
        mask
    }

    /// `IF_EXPR` prefilter bitmask:
    /// - bit 0 (`1`): `let-chains` (no `else`, `then` block contains single nested `IF_EXPR` without `else`)
    /// - bit 1 (`2`): `bool-ok-or` (`else` is `BLOCK_EXPR`, condition is not `LET_EXPR`)
    /// - bit 2 (`4`): `trim-affix` / `slice-split-once` (`else` is `BLOCK_EXPR`, peeled condition is `LET_EXPR`)
    /// - bit 3 (`8`): `vec-pop-if` / `vec-deque-pop-if` / `option-take-if` (`else` is `BLOCK_EXPR`, cond is `_.is_some_and(_)`)
    /// - bit 4 (`16`): `int-lowest-highest-one` (`else` is `BLOCK_EXPR`, cond is `==` / `!=` `BIN_EXPR`)
    /// - bit 5 (`32`): `slice-split-off` (peeled condition is `let ... = _.split_first()` / `_.split_last()`)
    /// - bit 6 (`64`): `vec-try-remove` (`else` is `BLOCK_EXPR`, cond is `<` / `<=` / `>` / `>=` `BIN_EXPR`)
    #[inline]
    pub(crate) fn if_expr_green_mask(&self) -> u8 {
        let mut cond: Option<&rowan::GreenNodeData> = None;
        let mut then_blk: Option<&rowan::GreenNodeData> = None;
        let mut has_else_kw = false;
        let mut else_node: Option<&rowan::GreenNodeData> = None;

        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Token(t)
                    if SyntaxKind::from(t.kind().0) == SyntaxKind::ELSE_KW =>
                {
                    has_else_kw = true;
                }
                rowan::NodeOrToken::Node(n) if ast::Expr::can_cast(green_kind(n)) => {
                    if cond.is_none() {
                        cond = Some(n);
                    } else if then_blk.is_none() {
                        then_blk = Some(n);
                    } else if else_node.is_none() {
                        else_node = Some(n);
                    }
                }
                _ => {}
            }
        }
        let (Some(cond), Some(then_blk)) = (cond, then_blk) else {
            return 0;
        };

        let peeled_cond = peel_green_parens(cond);
        let cond_kind = green_kind(peeled_cond);
        let mut mask = 0u8;

        if cond_kind == SyntaxKind::LET_EXPR
            && green_first_expr_child(peeled_cond).is_some_and(|scrut| {
                let s = peel_green_parens(scrut);
                green_kind(s) == SyntaxKind::METHOD_CALL_EXPR
                    && matches!(
                        GreenNodeView(s).method_call_name(),
                        Some("split_first" | "split_last")
                    )
            })
        {
            mask |= green_masks::IF_SLICE_SPLIT_OFF;
        }

        if !has_else_kw {
            let mut stmt_list: Option<&rowan::GreenNodeData> = None;
            for ch in then_blk.children() {
                match ch {
                    rowan::NodeOrToken::Token(t) if !SyntaxKind::from(t.kind().0).is_trivia() => {
                        return mask;
                    }
                    rowan::NodeOrToken::Node(n) => {
                        if green_kind(n) == SyntaxKind::STMT_LIST && stmt_list.is_none() {
                            stmt_list = Some(n);
                        } else {
                            return mask;
                        }
                    }
                    _ => {}
                }
            }
            let Some(only) = stmt_list.and_then(green_stmt_list_single_node) else {
                return mask;
            };
            let inner = if green_kind(only) == SyntaxKind::EXPR_STMT {
                let Some(e) = green_first_expr_child(only) else {
                    return mask;
                };
                e
            } else {
                only
            };
            if green_kind(inner) == SyntaxKind::IF_EXPR && !green_if_has_else(inner) {
                mask |= green_masks::IF_LET_CHAINS;
            }
            return mask;
        }

        if else_node.is_none_or(|e| green_kind(e) != SyntaxKind::BLOCK_EXPR) {
            return mask;
        }
        if cond_kind == SyntaxKind::LET_EXPR {
            mask |= green_masks::IF_LET_WITH_ELSE_BLOCK;
        } else {
            if !green_is_let_condition(cond) {
                mask |= green_masks::IF_BOOL_OK_OR;
            }
            if cond_kind == SyntaxKind::METHOD_CALL_EXPR
                && GreenNodeView(peeled_cond).method_call_name() == Some("is_some_and")
            {
                mask |= green_masks::IF_CONDITIONAL_POP_OR_TAKE;
            } else if cond_kind == SyntaxKind::BIN_EXPR {
                for ch in peeled_cond.children() {
                    if let rowan::NodeOrToken::Token(t) = ch {
                        match SyntaxKind::from(t.kind().0) {
                            SyntaxKind::EQ2 | SyntaxKind::NEQ => {
                                mask |= green_masks::IF_INT_LOWEST_HIGHEST_ONE;
                                break;
                            }
                            SyntaxKind::L_ANGLE
                            | SyntaxKind::LTEQ
                            | SyntaxKind::R_ANGLE
                            | SyntaxKind::GTEQ => {
                                mask |= green_masks::IF_VEC_TRY_REMOVE;
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        mask
    }

    /// `BLOCK_EXPR` prefilter for `c-str-literals`: plain `unsafe { call(...) }` with single tail `CALL_EXPR`.
    #[inline]
    pub(crate) fn block_expr_is_plain_unsafe_single_call(&self) -> bool {
        let mut has_unsafe = false;
        let mut stmt_list: Option<&rowan::GreenNodeData> = None;
        for ch in self.0.children() {
            match ch {
                rowan::NodeOrToken::Token(t) => match SyntaxKind::from(t.kind().0) {
                    SyntaxKind::UNSAFE_KW => has_unsafe = true,
                    SyntaxKind::ASYNC_KW
                    | SyntaxKind::TRY_KW
                    | SyntaxKind::CONST_KW
                    | SyntaxKind::GEN_KW => return false,
                    _ => {}
                },
                rowan::NodeOrToken::Node(n) => match green_kind(n) {
                    SyntaxKind::LABEL => return false,
                    SyntaxKind::STMT_LIST => stmt_list = Some(n),
                    _ => {}
                },
            }
        }
        if !has_unsafe {
            return false;
        }
        stmt_list
            .and_then(green_stmt_list_single_node)
            .is_some_and(|n| green_kind(peel_green_parens(n)) == SyntaxKind::CALL_EXPR)
    }

    /// `TRY_EXPR` prefilter for `nonzero-min-max` / `nonzero-const-block`: inner expr is `.ok_or(...)`.
    #[inline]
    pub(crate) fn try_expr_wraps_ok_or_method(&self) -> bool {
        green_first_expr_child(self.0).is_some_and(|inner| {
            let p = peel_green_parens(inner);
            green_kind(p) == SyntaxKind::METHOD_CALL_EXPR
                && GreenNodeView(p).method_call_name() == Some("ok_or")
        })
    }

    /// `PATH` prefilter bitmask:
    /// - bit 0 (`1`): `core-ffi-c-types` (`std::os::raw::c_*`)
    /// - bit 1 (`2`): `future-prelude` (`std|core::future::Future|IntoFuture`)
    /// - bit 2 (`4`): `std-hash-exports` (`std::collections::hash_map::DefaultHasher|RandomState`)
    #[inline]
    pub(crate) fn path_green_mask(&self) -> u8 {
        let Some((segs, len)) = green_path_segments_4(self.0) else {
            return 0;
        };
        match len {
            3 if matches!(segs[0], "std" | "core")
                && segs[1] == "future"
                && matches!(segs[2], "Future" | "IntoFuture") =>
            {
                green_masks::PATH_FUTURE_PRELUDE
            }
            4 if segs[0] == "std"
                && segs[1] == "os"
                && segs[2] == "raw"
                && segs[3].starts_with("c_") =>
            {
                green_masks::PATH_CORE_FFI_C_TYPE
            }
            4 if segs[0] == "std"
                && segs[1] == "collections"
                && segs[2] == "hash_map"
                && matches!(segs[3], "DefaultHasher" | "RandomState") =>
            {
                green_masks::PATH_STD_HASH_EXPORTS
            }
            _ => 0,
        }
    }

    /// `PATH_TYPE` prefilter bitmask:
    /// - bit 0 (`1`): `std-lazy-lock` (`...Lazy`)
    /// - bit 1 (`2`): `std-once-lock` (`...OnceCell`)
    /// - bit 2 (`4`): `sync-view` (`...SyncWrapper`)
    #[inline]
    pub(crate) fn path_type_green_mask(&self) -> u8 {
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        let Some(path) = self.0.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
            _ => None,
        }) else {
            return 0;
        };
        match green_path_leaf_ident(path) {
            Some("Lazy") => green_masks::PATH_TYPE_ONCE_CELL_LAZY,
            Some("OnceCell") => green_masks::PATH_TYPE_ONCE_CELL,
            Some("SyncWrapper") => green_masks::PATH_TYPE_SYNC_WRAPPER,
            _ => 0,
        }
    }

    /// `PATH_EXPR` prefilter bitmask:
    /// - bit 0 (`1`): `sync-view` qualified constructor fn-item path (`...::new|from_mut|from_pin_mut|into_inner|from|default`)
    #[inline]
    pub(crate) fn path_expr_green_mask(&self) -> u8 {
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        let Some(path) = self.0.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
            _ => None,
        }) else {
            return 0;
        };
        let has_qualifier = path.children().any(|ch| match ch {
            rowan::NodeOrToken::Node(n) => n.kind() == path_raw,
            rowan::NodeOrToken::Token(_) => false,
        });
        if !has_qualifier {
            return 0;
        }
        match green_path_leaf_ident(path) {
            Some("new" | "from_mut" | "from_pin_mut" | "into_inner" | "from" | "default") => {
                green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR
            }
            _ => 0,
        }
    }

    /// `MATCH_EXPR` prefilter bitmask:
    /// - bit 0 (`1`): `result-flatten` (`Ok(v) => v`, `Err(e) => Err(e)`)
    /// - bit 1 (`2`): `option-as-slice` (`Some(x) => call(..)`, `None => ..`)
    /// - bit 2 (`4`): `option-unzip` (2 unguarded arms with `TUPLE_EXPR` bodies)
    /// - bit 3 (`8`): `const-option-unwrap` (`Some(v) => v`, `None => panic!(..)`)
    /// - bit 4 (`16`): `task-ready` (unguarded `Pending => return ..` arm)
    #[inline]
    pub(crate) fn match_expr_green_mask(&self) -> u8 {
        let arm_list_raw = rowan::SyntaxKind(SyntaxKind::MATCH_ARM_LIST.into());
        let Some(arm_list) = self.0.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == arm_list_raw => Some(n),
            _ => None,
        }) else {
            return 0;
        };

        let mut arm_count = 0usize;
        let mut any_guarded = false;
        let mut has_pending_return = false;
        let mut arm0: Option<(&rowan::GreenNodeData, &rowan::GreenNodeData)> = None;
        let mut arm1: Option<(&rowan::GreenNodeData, &rowan::GreenNodeData)> = None;

        for ch in arm_list.children() {
            let rowan::NodeOrToken::Node(arm) = ch else {
                continue;
            };
            if green_kind(arm) != SyntaxKind::MATCH_ARM {
                continue;
            }
            let mut has_guard = false;
            let mut pat: Option<&rowan::GreenNodeData> = None;
            let mut body: Option<&rowan::GreenNodeData> = None;
            for ach in arm.children() {
                let rowan::NodeOrToken::Node(an) = ach else {
                    continue;
                };
                let ak = green_kind(an);
                match ak {
                    SyntaxKind::ATTR => return 0,
                    SyntaxKind::MATCH_GUARD => has_guard = true,
                    k if pat.is_none() && ast::Pat::can_cast(k) => pat = Some(an),
                    k if body.is_none() && ast::Expr::can_cast(k) => body = Some(an),
                    _ => {}
                }
            }
            let (Some(pat), Some(body)) = (pat, body) else {
                return 0;
            };
            if has_guard {
                any_guarded = true;
            } else if !has_pending_return {
                let (pk, leaf) = green_pat_kind_and_leaf(pat);
                if matches!(pk, SyntaxKind::PATH_PAT | SyntaxKind::IDENT_PAT)
                    && leaf == Some("Pending")
                    && green_kind(peel_green_blocks_and_parens(body)) == SyntaxKind::RETURN_EXPR
                {
                    has_pending_return = true;
                }
            }
            if arm_count == 0 {
                arm0 = Some((pat, body));
            } else if arm_count == 1 {
                arm1 = Some((pat, body));
            }
            arm_count += 1;
        }

        let mut mask = 0u8;
        if arm_count >= 2 && has_pending_return {
            mask |= green_masks::MATCH_TASK_READY;
        }
        if arm_count != 2 || any_guarded {
            return mask;
        }
        let (Some((p0, b0)), Some((p1, b1))) = (arm0, arm1) else {
            return mask;
        };
        let (pk0, leaf0) = green_pat_kind_and_leaf(p0);
        let (pk1, leaf1) = green_pat_kind_and_leaf(p1);
        let bk0 = green_kind(peel_green_blocks_and_parens(b0));
        let bk1 = green_kind(peel_green_blocks_and_parens(b1));

        let is_tuple_pat = |pk: SyntaxKind, leaf: Option<&str>, expected: &str| {
            pk == SyntaxKind::TUPLE_STRUCT_PAT && leaf == Some(expected)
        };
        let is_unit_variant_pat = |pk: SyntaxKind, leaf: Option<&str>, expected: &str| {
            matches!(pk, SyntaxKind::PATH_PAT | SyntaxKind::IDENT_PAT) && leaf == Some(expected)
        };

        if (is_tuple_pat(pk0, leaf0, "Ok")
            && bk0 == SyntaxKind::PATH_EXPR
            && is_tuple_pat(pk1, leaf1, "Err")
            && bk1 == SyntaxKind::CALL_EXPR)
            || (is_tuple_pat(pk1, leaf1, "Ok")
                && bk1 == SyntaxKind::PATH_EXPR
                && is_tuple_pat(pk0, leaf0, "Err")
                && bk0 == SyntaxKind::CALL_EXPR)
        {
            mask |= green_masks::MATCH_RESULT_FLATTEN;
        }

        let some0 = is_tuple_pat(pk0, leaf0, "Some");
        let some1 = is_tuple_pat(pk1, leaf1, "Some");
        let none0 = is_unit_variant_pat(pk0, leaf0, "None");
        let none1 = is_unit_variant_pat(pk1, leaf1, "None");

        if (some0 && bk0 == SyntaxKind::CALL_EXPR && none1)
            || (some1 && bk1 == SyntaxKind::CALL_EXPR && none0)
        {
            mask |= green_masks::MATCH_OPTION_AS_SLICE;
        }

        if bk0 == SyntaxKind::TUPLE_EXPR
            && bk1 == SyntaxKind::TUPLE_EXPR
            && ((some0 && (none1 || pk1 == SyntaxKind::WILDCARD_PAT))
                || (some1 && (none0 || pk0 == SyntaxKind::WILDCARD_PAT)))
        {
            mask |= green_masks::MATCH_OPTION_UNZIP;
        }

        if (some0 && bk0 == SyntaxKind::PATH_EXPR && none1 && bk1 == SyntaxKind::MACRO_EXPR)
            || (some1 && bk1 == SyntaxKind::PATH_EXPR && none0 && bk0 == SyntaxKind::MACRO_EXPR)
        {
            mask |= green_masks::MATCH_CONST_OPTION_UNWRAP;
        }

        mask
    }

    /// Returns `true` iff an `ATTR` green node contains any `META` descendant with a `TOKEN_TREE`
    /// child whose path name is not matched by `is_skipped_attr`.
    pub(crate) fn attr_may_have_extractable_meta(
        &self,
        is_skipped_attr: impl Fn(&str) -> bool,
    ) -> bool {
        let mut stack = SmallStack::<&rowan::GreenNodeData, 16>::new();
        stack.push(self.0);
        while let Some(node) = stack.pop() {
            let kind = SyntaxKind::from(node.kind().0);
            if ast::Meta::can_cast(kind) {
                let mut has_tt = false;
                let mut path_node: Option<&rowan::GreenNodeData> = None;
                for ch in node.children() {
                    if let rowan::NodeOrToken::Node(cn) = ch {
                        let ck = SyntaxKind::from(cn.kind().0);
                        if ck == SyntaxKind::TOKEN_TREE {
                            has_tt = true;
                        } else if ck == SyntaxKind::PATH && path_node.is_none() {
                            path_node = Some(cn);
                        }
                    }
                }
                if has_tt
                    && !path_node
                        .is_some_and(|p| green_path_is_skipped_attr_name(p, &is_skipped_attr))
                {
                    return true;
                }
            }
            for ch in node.children() {
                if let rowan::NodeOrToken::Node(cn) = ch {
                    stack.push(cn);
                }
            }
        }
        false
    }

    /// For a `MACRO_CALL` green node rooted at `node_offset` in its tree source, extracts the
    /// inner byte range strictly between its `TOKEN_TREE` delimiters and writes the normalized
    /// non-trivia macro path (`strip_raw_ident`) into `path_buf` with zero red-node allocations.
    pub(crate) fn macro_call_tt_and_path(
        &self,
        node_offset: u32,
        path_buf: &mut String,
    ) -> Option<Range<usize>> {
        path_buf.clear();
        let mut cur_offset = node_offset;
        let mut tt_range: Option<Range<usize>> = None;
        let mut path_node: Option<&rowan::GreenNodeData> = None;

        for ch in self.0.children() {
            let len: u32 = ch.text_len().into();
            if let rowan::NodeOrToken::Node(n) = ch {
                match green_kind(n) {
                    SyntaxKind::PATH if path_node.is_none() => {
                        path_node = Some(n);
                    }
                    SyntaxKind::TOKEN_TREE if tt_range.is_none() => {
                        tt_range = green_token_tree_inner_range(n, cur_offset);
                    }
                    _ => {}
                }
            }
            cur_offset += len;
        }

        let inner_range = tt_range?;
        if let Some(p) = path_node {
            collect_green_path_name_into(p, path_buf);
        }
        Some(inner_range)
    }
}

fn green_token_tree_inner_range(tt: &rowan::GreenNodeData, tt_offset: u32) -> Option<Range<usize>> {
    let mut first_kind: Option<SyntaxKind> = None;
    let mut first_end: u32 = tt_offset;
    let mut last_kind: Option<SyntaxKind> = None;
    let mut last_start: u32 = tt_offset;

    let mut cur = tt;
    let mut off = tt_offset;
    'first: loop {
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Token(t) => {
                    first_kind = Some(SyntaxKind::from(t.kind().0));
                    first_end = off + u32::from(t.text_len());
                    break 'first;
                }
                rowan::NodeOrToken::Node(n) => {
                    if u32::from(n.text_len()) > 0 {
                        cur = n;
                        continue 'first;
                    }
                }
            }
            off += u32::from(ch.text_len());
        }
        break;
    }

    let mut cur_r = tt;
    let mut end_off = tt_offset + u32::from(tt.text_len());
    'last: loop {
        for ch in cur_r.children().rev() {
            let len = u32::from(ch.text_len());
            match ch {
                rowan::NodeOrToken::Token(t) => {
                    last_kind = Some(SyntaxKind::from(t.kind().0));
                    last_start = end_off - len;
                    break 'last;
                }
                rowan::NodeOrToken::Node(n) => {
                    if len > 0 {
                        cur_r = n;
                        continue 'last;
                    }
                }
            }
            end_off -= len;
        }
        break;
    }

    if !is_matching_delim_pair(first_kind?, last_kind?) || first_end > last_start {
        return None;
    }
    Some((first_end as usize)..(last_start as usize))
}

fn collect_green_path_name_into(path: &rowan::GreenNodeData, out: &mut String) {
    let mut stack = SmallStack::<rowan::Children<'_>, 8>::new();
    stack.push(path.children());
    while let Some(top) = stack.last_mut() {
        let Some(ch) = top.next() else {
            stack.pop();
            continue;
        };
        match ch {
            rowan::NodeOrToken::Node(cn) => stack.push(cn.children()),
            rowan::NodeOrToken::Token(tok) => {
                if !SyntaxKind::from(tok.kind().0).is_trivia() {
                    out.push_str(strip_raw_ident(tok.text()));
                }
            }
        }
    }
}

/// Zero-red-node check whether `pat` binds `ident` as an `IDENT_PAT` anywhere within it.
pub(crate) fn pat_green_introduces_ident(pat: &SyntaxNode, ident: &str) -> bool {
    let ident_pat_raw = rowan::SyntaxKind(SyntaxKind::IDENT_PAT.into());
    let name_raw = rowan::SyntaxKind(SyntaxKind::NAME.into());
    let ident_raw = rowan::SyntaxKind(SyntaxKind::IDENT.into());
    let mut stack = SmallStack::<&rowan::GreenNodeData, 16>::new();
    stack.push(pat.green());
    while let Some(cur) = stack.pop() {
        if cur.kind() == ident_pat_raw {
            for ch in cur.children() {
                if let rowan::NodeOrToken::Node(nm) = ch
                    && nm.kind() == name_raw
                {
                    for tok_el in nm.children() {
                        if let rowan::NodeOrToken::Token(t) = tok_el
                            && t.kind() == ident_raw
                            && strip_raw_ident(t.text()) == ident
                        {
                            return true;
                        }
                    }
                }
            }
        }
        for ch in cur.children() {
            if let rowan::NodeOrToken::Node(cn) = ch {
                stack.push(cn);
            }
        }
    }
    false
}

/// Writes the normalized non-trivia path text (`strip_raw_ident`) of `path` directly from its
/// green tree into `out`.
#[inline]
pub(crate) fn collect_path_name_into(path: &SyntaxNode, out: &mut String) {
    out.clear();
    collect_green_path_name_into(path.green(), out);
}

/// Extracts `(normalized_leaf_name, is_qualified)` from a `CALL_EXPR` directly from green children.
#[inline]
pub(crate) fn call_expr_leaf_info_fast(node: &SyntaxNode) -> Option<(&str, bool)> {
    GreenNodeView(node.green()).call_expr_leaf_info()
}

/// Extracts the normalized outer macro leaf name (`path::mac!(...)`) directly from green children.
#[inline]
pub(crate) fn macro_call_leaf_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).macro_call_leaf_name()
}

fn green_path_is_skipped_attr_name(
    path: &rowan::GreenNodeData,
    is_skipped_attr: &impl Fn(&str) -> bool,
) -> bool {
    let mut single_tok: Option<&str> = None;
    let mut stack = SmallStack::<&rowan::GreenNodeData, 8>::new();
    stack.push(path);
    while let Some(cur) = stack.pop() {
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => stack.push(cn),
                rowan::NodeOrToken::Token(tok) => {
                    let k = SyntaxKind::from(tok.kind().0);
                    if k.is_trivia() {
                        continue;
                    }
                    if single_tok.is_some() {
                        return false;
                    }
                    single_tok = Some(strip_raw_ident(tok.text()));
                }
            }
        }
    }
    single_tok.is_some_and(is_skipped_attr)
}

/// Extracts the normalized outer method name (`strip_raw_ident`) of a `METHOD_CALL_EXPR`
/// directly from its immutable green children with zero red-node allocations.
#[inline]
pub(crate) fn method_call_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).method_call_name()
}

#[inline]
fn green_path_segment_ident(seg: &rowan::GreenNodeData) -> Option<&str> {
    let nr_raw = rowan::SyntaxKind(SyntaxKind::NAME_REF.into());
    let nr = seg.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Node(n) if n.kind() == nr_raw => Some(n),
        _ => None,
    })?;
    nr.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Token(t) if is_ident_like(SyntaxKind::from(t.kind().0)) => {
            Some(strip_raw_ident(t.text()))
        }
        _ => None,
    })
}

#[inline]
fn green_path_segments_4(mut path: &rowan::GreenNodeData) -> Option<([&str; 4], usize)> {
    let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
    let seg_raw = rowan::SyntaxKind(SyntaxKind::PATH_SEGMENT.into());
    let mut rev = [""; 4];
    let mut len = 0usize;
    loop {
        if len >= 4 {
            return None;
        }
        let mut next_qual: Option<&rowan::GreenNodeData> = None;
        let mut seg: Option<&rowan::GreenNodeData> = None;
        for ch in path.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                if n.kind() == path_raw && next_qual.is_none() {
                    next_qual = Some(n);
                } else if n.kind() == seg_raw && seg.is_none() {
                    seg = Some(n);
                }
            }
        }
        rev[len] = green_path_segment_ident(seg?)?;
        len += 1;
        match next_qual {
            Some(q) => path = q,
            None => break,
        }
    }
    let mut out = [""; 4];
    for i in 0..len {
        out[i] = rev[len - 1 - i];
    }
    Some((out, len))
}

#[inline]
fn peel_green_pat_parens(mut pat: &rowan::GreenNodeData) -> &rowan::GreenNodeData {
    while green_kind(pat) == SyntaxKind::PAREN_PAT {
        let Some(inner) = pat.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if ast::Pat::can_cast(green_kind(n)) => Some(n),
            _ => None,
        }) else {
            break;
        };
        pat = inner;
    }
    pat
}

#[inline]
fn green_pat_kind_and_leaf(pat: &rowan::GreenNodeData) -> (SyntaxKind, Option<&str>) {
    let p = peel_green_pat_parens(pat);
    let pk = green_kind(p);
    let leaf = match pk {
        SyntaxKind::TUPLE_STRUCT_PAT | SyntaxKind::PATH_PAT => {
            let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
            p.children()
                .find_map(|ch| match ch {
                    rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
                    _ => None,
                })
                .and_then(green_path_leaf_ident)
        }
        SyntaxKind::IDENT_PAT => {
            let name_raw = rowan::SyntaxKind(SyntaxKind::NAME.into());
            let ident_raw = rowan::SyntaxKind(SyntaxKind::IDENT.into());
            p.children()
                .find_map(|ch| match ch {
                    rowan::NodeOrToken::Node(n) if n.kind() == name_raw => Some(n),
                    _ => None,
                })
                .and_then(|nm| {
                    nm.children().find_map(|ch| match ch {
                        rowan::NodeOrToken::Token(t) if t.kind() == ident_raw => {
                            Some(strip_raw_ident(t.text()))
                        }
                        _ => None,
                    })
                })
        }
        _ => None,
    };
    (pk, leaf)
}

/// Per-file index of unique private same-file `enum` declarations that provably lack a `Debug`
/// implementation (built lazily in one zero-red-allocation walk over `SOURCE_FILE.green()`).
pub(crate) struct LocalEnumDebugIndex {
    private_non_debug_enums: Box<[String]>,
}

impl LocalEnumDebugIndex {
    pub(crate) fn from_source_file(root: &SyntaxNode) -> Self {
        if root.kind() != SyntaxKind::SOURCE_FILE {
            return Self {
                private_non_debug_enums: Box::new([]),
            };
        }

        let root_green = root.green();
        let mut enums: FxHashMap<&str, Option<bool>> = FxHashMap::default();
        let mut debug_impl_self_tys: Vec<&rowan::GreenNodeData> = Vec::new();
        let mut item_macro_calls: Vec<&rowan::GreenNodeData> = Vec::new();
        let mut stack: Vec<(rowan::Children<'_>, bool)> = Vec::with_capacity(64);
        let mut fn_depth = 0usize;
        stack.push((root_green.children(), false));

        while let Some((iter, _)) = stack.last_mut() {
            let Some(ch) = iter.next() else {
                if let Some((_, is_fn)) = stack.pop()
                    && is_fn
                {
                    fn_depth = fn_depth.saturating_sub(1);
                }
                continue;
            };
            let rowan::NodeOrToken::Node(node) = ch else {
                continue;
            };
            let kind = green_kind(node);
            match kind {
                SyntaxKind::TOKEN_TREE => continue,
                SyntaxKind::MODULE => {
                    if !GreenNodeView(node).has_child_kind(SyntaxKind::ITEM_LIST) {
                        return Self {
                            private_non_debug_enums: Box::new([]),
                        };
                    }
                    stack.push((node.children(), false));
                }
                SyntaxKind::ENUM => {
                    if let Some(name) = green_enum_name(node) {
                        match enums.entry(name) {
                            std::collections::hash_map::Entry::Vacant(slot) => {
                                let lacks_debug = !GreenNodeView(node)
                                    .has_child_kind(SyntaxKind::VISIBILITY)
                                    && green_enum_attrs_exclude_debug(node);
                                slot.insert(Some(lacks_debug));
                            }
                            std::collections::hash_map::Entry::Occupied(mut slot) => {
                                slot.insert(None);
                            }
                        }
                    }
                    stack.push((node.children(), false));
                }
                SyntaxKind::IMPL => {
                    if let Some(self_ty) = green_debug_impl_self_ty(node) {
                        debug_impl_self_tys.push(self_ty);
                    }
                    stack.push((node.children(), false));
                }
                SyntaxKind::MACRO_CALL => {
                    if fn_depth == 0 {
                        item_macro_calls.push(node);
                    }
                }
                SyntaxKind::FN => {
                    fn_depth += 1;
                    stack.push((node.children(), true));
                }
                _ => {
                    if node
                        .children()
                        .any(|el| matches!(el, rowan::NodeOrToken::Node(_)))
                    {
                        stack.push((node.children(), false));
                    }
                }
            }
        }

        let mut candidates: FxHashSet<&str> = enums
            .into_iter()
            .filter_map(|(name, state)| (state == Some(true)).then_some(name))
            .collect();
        if candidates.is_empty() {
            return Self {
                private_non_debug_enums: Box::new([]),
            };
        }

        for self_ty in debug_impl_self_tys {
            green_subtree_remove_mentioned_idents(self_ty, &mut candidates);
            if candidates.is_empty() {
                return Self {
                    private_non_debug_enums: Box::new([]),
                };
            }
        }
        for mc in item_macro_calls {
            green_subtree_remove_mentioned_idents(mc, &mut candidates);
            if candidates.is_empty() {
                return Self {
                    private_non_debug_enums: Box::new([]),
                };
            }
        }

        let mut names: Vec<String> = candidates.into_iter().map(str::to_string).collect();
        names.sort_unstable();
        Self {
            private_non_debug_enums: names.into_boxed_slice(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.private_non_debug_enums.is_empty()
    }

    #[inline]
    pub(crate) fn private_enum_lacks_debug(&self, enum_name: &str) -> bool {
        self.private_non_debug_enums
            .binary_search_by(|s| s.as_str().cmp(enum_name))
            .is_ok()
    }
}

/// Collects deduplicated normalized names (`strip_raw_ident`) of all `STATIC` items anywhere in
/// `root` using a zero-red-allocation green walk.
pub(crate) fn collect_static_names_green(root: &SyntaxNode) -> Box<[String]> {
    let name_raw = rowan::SyntaxKind(SyntaxKind::NAME.into());
    let mut names: FxHashSet<&str> = FxHashSet::default();
    let mut stack: Vec<&rowan::GreenNodeData> = Vec::with_capacity(64);
    stack.push(root.green());

    while let Some(node) = stack.pop() {
        let kind = green_kind(node);
        if kind == SyntaxKind::TOKEN_TREE {
            continue;
        }
        if kind == SyntaxKind::STATIC
            && let Some(nm) = node.children().find_map(|ch| match ch {
                rowan::NodeOrToken::Node(n) if n.kind() == name_raw => Some(n),
                _ => None,
            })
            && let Some(tok) = nm.children().find_map(|ch| match ch {
                rowan::NodeOrToken::Token(t) => Some(t),
                _ => None,
            })
        {
            names.insert(strip_raw_ident(tok.text()));
        }
        for ch in node.children() {
            if let rowan::NodeOrToken::Node(cn) = ch
                && green_kind(cn) != SyntaxKind::TOKEN_TREE
            {
                stack.push(cn);
            }
        }
    }

    let mut sorted: Vec<String> = names.into_iter().map(str::to_string).collect();
    sorted.sort_unstable();
    sorted.into_boxed_slice()
}

fn green_enum_name(en: &rowan::GreenNodeData) -> Option<&str> {
    let name_raw = rowan::SyntaxKind(SyntaxKind::NAME.into());
    let ident_raw = rowan::SyntaxKind(SyntaxKind::IDENT.into());
    let nm = en.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Node(n) if n.kind() == name_raw => Some(n),
        _ => None,
    })?;
    nm.children().find_map(|ch| match ch {
        rowan::NodeOrToken::Token(t) if t.kind() == ident_raw => Some(strip_raw_ident(t.text())),
        _ => None,
    })
}

fn green_debug_impl_self_ty(imp: &rowan::GreenNodeData) -> Option<&rowan::GreenNodeData> {
    let for_raw = rowan::SyntaxKind(SyntaxKind::FOR_KW.into());
    let mut saw_for = false;
    let mut trait_ty: Option<&rowan::GreenNodeData> = None;
    let mut self_ty: Option<&rowan::GreenNodeData> = None;
    for ch in imp.children() {
        match ch {
            rowan::NodeOrToken::Token(t) if t.kind() == for_raw => {
                saw_for = true;
            }
            rowan::NodeOrToken::Node(n) if ast::Type::can_cast(green_kind(n)) => {
                if !saw_for && trait_ty.is_none() {
                    trait_ty = Some(n);
                } else if saw_for && self_ty.is_none() {
                    self_ty = Some(n);
                }
            }
            _ => {}
        }
    }
    if !saw_for {
        return None;
    }
    let tr = trait_ty?;
    let st = self_ty?;
    green_subtree_text_contains(tr, "Debug").then_some(st)
}

fn green_subtree_text_contains(node: &rowan::GreenNodeData, needle: &str) -> bool {
    let mut stack = SmallStack::<&rowan::GreenNodeData, 16>::new();
    stack.push(node);
    while let Some(cur) = stack.pop() {
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => stack.push(cn),
                rowan::NodeOrToken::Token(t) if t.text().contains(needle) => return true,
                _ => {}
            }
        }
    }
    false
}

fn green_path_valid_leaf(mut path: &rowan::GreenNodeData) -> Option<&str> {
    const MAX_PATH_SEGS: usize = 128;
    let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
    let seg_raw = rowan::SyntaxKind(SyntaxKind::PATH_SEGMENT.into());
    let nr_raw = rowan::SyntaxKind(SyntaxKind::NAME_REF.into());
    let mut leaf: Option<&str> = None;
    let mut count = 0usize;

    loop {
        if count >= MAX_PATH_SEGS {
            return None;
        }
        let mut next_qual: Option<&rowan::GreenNodeData> = None;
        let mut seg: Option<&rowan::GreenNodeData> = None;
        for ch in path.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                if n.kind() == path_raw && next_qual.is_none() {
                    next_qual = Some(n);
                } else if n.kind() == seg_raw && seg.is_none() {
                    seg = Some(n);
                }
            }
        }
        let seg = seg?;
        let nr = seg.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == nr_raw => Some(n),
            _ => None,
        })?;
        let tok = nr.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Token(t) => Some(t),
            _ => None,
        })?;
        if leaf.is_none() {
            leaf = Some(strip_raw_ident(tok.text()));
        }
        count += 1;
        match next_qual {
            Some(q) => path = q,
            None => break,
        }
    }
    leaf
}

fn green_find_first_token_tree(node: &rowan::GreenNodeData) -> Option<&rowan::GreenNodeData> {
    let tt_raw = rowan::SyntaxKind(SyntaxKind::TOKEN_TREE.into());
    let mut stack = SmallStack::<rowan::Children<'_>, 8>::new();
    stack.push(node.children());
    while let Some(top) = stack.last_mut() {
        let Some(ch) = top.next() else {
            stack.pop();
            continue;
        };
        if let rowan::NodeOrToken::Node(cn) = ch {
            if cn.kind() == tt_raw {
                return Some(cn);
            }
            stack.push(cn.children());
        }
    }
    None
}

fn green_enum_attrs_exclude_debug(en: &rowan::GreenNodeData) -> bool {
    const SAFE_NON_DEBUG_DERIVES: &[&str] = &[
        "Clone",
        "Copy",
        "PartialEq",
        "Eq",
        "PartialOrd",
        "Ord",
        "Hash",
        "Default",
    ];
    const SAFE_BUILTIN_ATTRS: &[&str] = &[
        "doc",
        "allow",
        "warn",
        "deny",
        "expect",
        "cfg",
        "cfg_attr",
        "derive",
        "repr",
        "non_exhaustive",
        "must_use",
        "deprecated",
    ];

    let attr_raw = rowan::SyntaxKind(SyntaxKind::ATTR.into());
    let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
    let ident_raw = rowan::SyntaxKind(SyntaxKind::IDENT.into());
    let error_raw = rowan::SyntaxKind(SyntaxKind::ERROR.into());
    const MAX_META_VISITS: usize = 64;

    let mut stack = SmallStack::<&rowan::GreenNodeData, 8>::new();
    let mut visited = 0usize;

    for ch in en.children() {
        let rowan::NodeOrToken::Node(attr) = ch else {
            continue;
        };
        if attr.kind() != attr_raw {
            continue;
        }
        let Some(root_meta) = attr.children().find_map(|c| match c {
            rowan::NodeOrToken::Node(n) if ast::Meta::can_cast(green_kind(n)) => Some(n),
            _ => None,
        }) else {
            return false;
        };
        stack.push(root_meta);
        while let Some(meta) = stack.pop() {
            visited += 1;
            if visited > MAX_META_VISITS {
                return false;
            }
            match green_kind(meta) {
                SyntaxKind::CFG_META => continue,
                SyntaxKind::CFG_ATTR_META => {
                    let mut saw_inner = false;
                    for c in meta.children() {
                        if let rowan::NodeOrToken::Node(n) = c {
                            if n.kind() == error_raw {
                                return false;
                            }
                            if ast::Meta::can_cast(green_kind(n)) {
                                saw_inner = true;
                                stack.push(n);
                            }
                        }
                    }
                    if !saw_inner && green_subtree_text_contains(meta, "Debug") {
                        return false;
                    }
                    continue;
                }
                SyntaxKind::UNSAFE_META => {
                    let Some(inner) = meta.children().find_map(|c| match c {
                        rowan::NodeOrToken::Node(n) if ast::Meta::can_cast(green_kind(n)) => {
                            Some(n)
                        }
                        _ => None,
                    }) else {
                        return false;
                    };
                    stack.push(inner);
                    continue;
                }
                _ => {}
            }
            let Some(ap) = meta.children().find_map(|c| match c {
                rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
                _ => None,
            }) else {
                return false;
            };
            let Some(attr_leaf) = green_path_valid_leaf(ap) else {
                return false;
            };
            if !SAFE_BUILTIN_ATTRS.contains(&attr_leaf) {
                return false;
            }
            if attr_leaf == "derive" {
                let Some(tt) = green_find_first_token_tree(meta) else {
                    return false;
                };
                let mut tt_stack = SmallStack::<&rowan::GreenNodeData, 8>::new();
                tt_stack.push(tt);
                while let Some(cur) = tt_stack.pop() {
                    for el in cur.children() {
                        match el {
                            rowan::NodeOrToken::Node(cn) => tt_stack.push(cn),
                            rowan::NodeOrToken::Token(tok) if tok.kind() == ident_raw => {
                                let id = strip_raw_ident(tok.text());
                                if id == "Debug" || !SAFE_NON_DEBUG_DERIVES.contains(&id) {
                                    return false;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            } else if attr_leaf == "cfg_attr" && green_subtree_text_contains(meta, "Debug") {
                return false;
            }
        }
    }
    true
}

fn green_subtree_remove_mentioned_idents(
    root: &rowan::GreenNodeData,
    candidates: &mut FxHashSet<&str>,
) {
    let ident_raw = rowan::SyntaxKind(SyntaxKind::IDENT.into());
    let string_raw = rowan::SyntaxKind(SyntaxKind::STRING.into());
    let mut stack = SmallStack::<(SyntaxKind, SyntaxKind, &rowan::GreenNodeData), 16>::new();
    stack.push((SyntaxKind::TOMBSTONE, green_kind(root), root));

    while let Some((grandparent_kind, parent_kind, cur)) = stack.pop() {
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => {
                    stack.push((parent_kind, green_kind(cn), cn));
                }
                rowan::NodeOrToken::Token(tok) => {
                    let tk = tok.kind();
                    if tk == ident_raw {
                        if parent_kind == SyntaxKind::NAME_REF
                            && matches!(
                                grandparent_kind,
                                SyntaxKind::FIELD_EXPR | SyntaxKind::METHOD_CALL_EXPR
                            )
                        {
                            continue;
                        }
                        candidates.remove(strip_raw_ident(tok.text()));
                    } else if tk == string_raw && tok.text().contains('{') {
                        green_format_string_remove_candidates(tok.text(), candidates);
                    }
                    if candidates.is_empty() {
                        return;
                    }
                }
            }
        }
    }
}

fn green_format_string_remove_candidates(raw: &str, candidates: &mut FxHashSet<&str>) {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() && !candidates.is_empty() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            i += 2;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'}' {
            end += 1;
        }
        let inner = &bytes[start..end];
        let mut p = 0;
        while p < inner.len() && inner[p].is_ascii_whitespace() {
            p += 1;
        }
        let id_start = p;
        while p < inner.len() && (inner[p].is_ascii_alphanumeric() || inner[p] == b'_') {
            p += 1;
        }
        if p > id_start {
            let mut q = p;
            while q < inner.len() && inner[q].is_ascii_whitespace() {
                q += 1;
            }
            if (q == inner.len() || inner[q] == b':')
                && let Some(ident) = raw.get((start + id_start)..(start + p))
            {
                candidates.remove(ident);
            }
        }
        if let Some(colon) = inner.iter().position(|&b| b == b':') {
            let spec_base = start + colon + 1;
            let spec = &inner[colon + 1..];
            let mut k = 0;
            while k < spec.len() {
                if spec[k].is_ascii_alphabetic() || spec[k] == b'_' {
                    let s0 = k;
                    while k < spec.len() && (spec[k].is_ascii_alphanumeric() || spec[k] == b'_') {
                        k += 1;
                    }
                    if k < spec.len()
                        && spec[k] == b'$'
                        && let Some(ident) = raw.get((spec_base + s0)..(spec_base + k))
                    {
                        candidates.remove(ident);
                    }
                } else {
                    k += 1;
                }
            }
        }
        i = if end < bytes.len() { end + 1 } else { end };
    }
}
