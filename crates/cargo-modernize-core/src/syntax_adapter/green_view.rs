use super::{
    AstNode, GreenTokenSummaryData, SyntaxKind, SyntaxNode, TextRange, ast, green_masks,
    has_doc_fence_marker, is_ident_like, is_noise_kind, strip_raw_ident,
};
use crate::rules::CompiledIdentTable;
use std::ops::Range;

/// Walks `root.green()` iteratively with zero red-tree `SyntaxNode`/`SyntaxToken` allocations and
/// zero identifier `String` allocations, populating token-kind bits, filter-ident bits, doc/macro
/// presence flags, and optional string-literal byte ranges.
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
    stack.push((root_kind, green.children()));
    let mut offset: u32 = 0;

    while let Some((parent_kind, iter)) = stack.last_mut() {
        let Some(child) = iter.next() else {
            stack.pop();
            continue;
        };
        match child {
            rowan::NodeOrToken::Node(child_node) => {
                let kind = SyntaxKind::from(child_node.kind().0);
                let nk_idx = kind as usize;
                if nk_idx < 512 {
                    out.node_kinds[nk_idx / 64] |= 1u64 << (nk_idx % 64);
                }
                if kind == SyntaxKind::TOKEN_TREE
                    && (*parent_kind == SyntaxKind::MACRO_CALL || ast::Meta::can_cast(*parent_kind))
                {
                    out.has_macro_or_attr_tt = true;
                }
                stack.push((kind, child_node.children()));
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
    let mut stack = [node; 16];
    let mut sp = 1usize;
    let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
    while sp > 0 {
        sp -= 1;
        let cur = if sp < stack.len() {
            stack[sp]
        } else {
            overflow.pop().expect("overflow node")
        };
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
                            if sp < stack.len() {
                                stack[sp] = cn;
                            } else {
                                overflow.push(cn);
                            }
                            sp += 1;
                        }
                    }
                } else if let Some(lhs) = green_first_expr_child(n) {
                    if sp < stack.len() {
                        stack[sp] = lhs;
                    } else {
                        overflow.push(lhs);
                    }
                    sp += 1;
                }
            }
            SyntaxKind::RANGE_EXPR => {
                if let Some(lhs) = green_first_expr_child(n) {
                    if sp < stack.len() {
                        stack[sp] = lhs;
                    } else {
                        overflow.push(lhs);
                    }
                    sp += 1;
                }
            }
            _ => {}
        }
    }
    false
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
    let sl = stmt_list?;
    let mut single: Option<&rowan::GreenNodeData> = None;
    for ch in sl.children() {
        if let rowan::NodeOrToken::Node(n) = ch {
            let k = green_kind(n);
            if k == SyntaxKind::ATTR {
                return None;
            }
            if single.is_some() {
                return None;
            }
            single = Some(n);
        }
    }
    let only = single?;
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
    let mut stack = [node; 16];
    let mut sp = 1usize;
    let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
    while sp > 0 {
        sp -= 1;
        let cur = if sp < stack.len() {
            stack[sp]
        } else {
            overflow.pop().expect("overflow node")
        };
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => {
                    if sp < stack.len() {
                        stack[sp] = cn;
                    } else {
                        overflow.push(cn);
                    }
                    sp += 1;
                }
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

    /// For a `CALL_EXPR` green node whose peeled callee is a qualified `PATH_EXPR` (`qual::leaf`),
    /// returns the normalized final segment identifier `leaf` with zero red-node allocations.
    #[inline]
    pub(crate) fn call_expr_qualified_leaf_name(&self) -> Option<&'g str> {
        let callee = peel_green_parens(green_first_expr_child(self.0)?);
        if green_kind(callee) != SyntaxKind::PATH_EXPR {
            return None;
        }
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        let path = callee.children().find_map(|ch| match ch {
            rowan::NodeOrToken::Node(n) if n.kind() == path_raw => Some(n),
            _ => None,
        })?;
        // Must have a qualifier (`PATH` child inside `PATH`).
        if !path
            .children()
            .any(|ch| matches!(ch, rowan::NodeOrToken::Node(n) if n.kind() == path_raw))
        {
            return None;
        }
        green_path_leaf_ident(path)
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
    /// receiver/argument prefiltering.
    #[inline]
    pub(crate) fn method_call_green_info(&self) -> Option<MethodCallGreenInfo<'g>> {
        let mut recv: Option<&'g rowan::GreenNodeData> = None;
        let mut name: Option<&'g str> = None;
        let mut arg_list: Option<&'g rowan::GreenNodeData> = None;

        for ch in self.0.children() {
            let rowan::NodeOrToken::Node(n) = ch else {
                continue;
            };
            match green_kind(n) {
                SyntaxKind::NAME_REF => {
                    for tok_el in n.children() {
                        if let rowan::NodeOrToken::Token(tok) = tok_el
                            && SyntaxKind::from(tok.kind().0) == SyntaxKind::IDENT
                        {
                            name = Some(strip_raw_ident(tok.text()));
                            break;
                        }
                    }
                }
                SyntaxKind::ARG_LIST => arg_list = Some(n),
                k if recv.is_none() && ast::Expr::can_cast(k) => recv = Some(n),
                _ => {}
            }
        }

        let name = name?;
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
    /// - bit 0 (`1`): exact `#[cfg(all())]` or `#[cfg(any())]` (`cfg-boolean-literals`)
    /// - bit 1 (`2`): outer `#[no_mangle|export_name|link_section|cfg_attr(...)]` (`unsafe-attributes`)
    #[inline]
    pub(crate) fn attr_green_mask(&self) -> u8 {
        // Iterative L->R green token scan mirroring `check_cfg_boolean_literals` & `check_unsafe_attributes`.
        #[derive(Clone, Copy)]
        enum AttrState {
            ExpectPound,
            ExpectLBrack,
            ExpectHead,
            Cfg(u8),
            CfgAttrWaitUnsafe,
            Done(u8),
            Reject,
        }

        let mut st = AttrState::ExpectPound;
        let mut inline_stack: [Option<rowan::Children<'_>>; 8] = [const { None }; 8];
        inline_stack[0] = Some(self.0.children());
        let mut sp = 1usize;
        let mut overflow: Vec<rowan::Children<'_>> = Vec::new();

        while sp > 0 && !matches!(st, AttrState::Reject | AttrState::Done(_)) {
            let next_el = if sp <= inline_stack.len() {
                inline_stack[sp - 1].as_mut().and_then(Iterator::next)
            } else {
                overflow.last_mut().and_then(Iterator::next)
            };
            let Some(ch) = next_el else {
                sp -= 1;
                if sp < inline_stack.len() {
                    inline_stack[sp] = None;
                } else {
                    overflow.pop();
                }
                continue;
            };
            match ch {
                rowan::NodeOrToken::Node(cn) => {
                    if sp < inline_stack.len() {
                        inline_stack[sp] = Some(cn.children());
                    } else {
                        overflow.push(cn.children());
                    }
                    sp += 1;
                }
                rowan::NodeOrToken::Token(t) => {
                    let k = SyntaxKind::from(t.kind().0);
                    if is_noise_kind(k) {
                        continue;
                    }
                    st = match st {
                        AttrState::ExpectPound => {
                            if k == SyntaxKind::POUND {
                                AttrState::ExpectLBrack
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::ExpectLBrack => {
                            // Reject inner attributes `#![...]`.
                            if k == SyntaxKind::L_BRACK {
                                AttrState::ExpectHead
                            } else {
                                AttrState::Reject
                            }
                        }
                        AttrState::ExpectHead => match t.text() {
                            "cfg" => AttrState::Cfg(0),
                            "no_mangle" | "export_name" | "link_section" => {
                                AttrState::Done(green_masks::ATTR_UNSAFE_ATTRIBUTES)
                            }
                            "cfg_attr" => AttrState::CfgAttrWaitUnsafe,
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
                        other => other,
                    };
                }
            }
        }

        match st {
            AttrState::Cfg(6) => green_masks::ATTR_CFG_BOOLEAN_LITERALS,
            AttrState::Done(m) => m,
            _ => 0,
        }
    }

    /// `BIN_EXPR` prefilter bitmask:
    /// - bit 0 (`1`): `bool-toggle` (`x = !...`)
    /// - bit 1 (`2`): `ptr-addr-eq` (`(... as ...) == (... as ...)`)
    /// - bit 2 (`4`): `uint-bit-width` (`PATH_EXPR - _.leading_zeros()`)
    /// - bit 3 (`8`): `strip-circumfix` (`_.starts_with(_) && _.ends_with(_)`)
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
                if green_kind(peel_green_parens(lhs)) == SyntaxKind::CAST_EXPR
                    && green_kind(peel_green_parens(rhs)) == SyntaxKind::CAST_EXPR
                {
                    green_masks::BIN_PTR_ADDR_EQ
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
    /// - bit 2 (`4`): `trim-affix` (`else` is `BLOCK_EXPR`, peeled condition is `LET_EXPR`)
    /// - bit 3 (`8`): `vec-pop-if` / `vec-deque-pop-if` / `option-take-if` (`else` is `BLOCK_EXPR`, cond is `_.is_some_and(_)`)
    /// - bit 4 (`16`): `int-lowest-highest-one` (`else` is `BLOCK_EXPR`, cond is `==` / `!=` `BIN_EXPR`)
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

        if !has_else_kw {
            // Only `let-chains` accepts an `IF_EXPR` without `else`.
            let mut stmt_list: Option<&rowan::GreenNodeData> = None;
            for ch in then_blk.children() {
                match ch {
                    rowan::NodeOrToken::Token(t) if !SyntaxKind::from(t.kind().0).is_trivia() => {
                        return 0;
                    }
                    rowan::NodeOrToken::Node(n) => {
                        if green_kind(n) == SyntaxKind::STMT_LIST && stmt_list.is_none() {
                            stmt_list = Some(n);
                        } else {
                            return 0;
                        }
                    }
                    _ => {}
                }
            }
            let Some(sl) = stmt_list else { return 0 };
            let mut only: Option<&rowan::GreenNodeData> = None;
            for ch in sl.children() {
                if let rowan::NodeOrToken::Node(n) = ch {
                    if green_kind(n) == SyntaxKind::ATTR || only.is_some() {
                        return 0;
                    }
                    only = Some(n);
                }
            }
            let Some(only) = only else { return 0 };
            let inner = if green_kind(only) == SyntaxKind::EXPR_STMT {
                let Some(e) = green_first_expr_child(only) else {
                    return 0;
                };
                e
            } else {
                only
            };
            if green_kind(inner) == SyntaxKind::IF_EXPR && !green_if_has_else(inner) {
                return green_masks::IF_LET_CHAINS;
            }
            return 0;
        }

        // All remaining `IF_EXPR` rules require `else { ... }` (`BLOCK_EXPR`).
        if else_node.is_none_or(|e| green_kind(e) != SyntaxKind::BLOCK_EXPR) {
            return 0;
        }
        let peeled_cond = peel_green_parens(cond);
        let cond_kind = green_kind(peeled_cond);
        let mut mask = 0u8;
        if cond_kind == SyntaxKind::LET_EXPR {
            mask |= green_masks::IF_TRIM_AFFIX;
        } else {
            if !green_is_let_condition(cond) {
                mask |= green_masks::IF_BOOL_OK_OR;
            }
            if cond_kind == SyntaxKind::METHOD_CALL_EXPR
                && GreenNodeView(peeled_cond).method_call_name() == Some("is_some_and")
            {
                mask |= green_masks::IF_CONDITIONAL_POP_OR_TAKE;
            } else if cond_kind == SyntaxKind::BIN_EXPR {
                let is_eq_or_neq = peeled_cond.children().any(|ch| {
                    matches!(
                        ch,
                        rowan::NodeOrToken::Token(t)
                            if matches!(
                                SyntaxKind::from(t.kind().0),
                                SyntaxKind::EQ2 | SyntaxKind::NEQ
                            )
                    )
                });
                if is_eq_or_neq {
                    mask |= green_masks::IF_INT_LOWEST_HIGHEST_ONE;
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
        let Some(sl) = stmt_list else { return false };
        let mut single: Option<&rowan::GreenNodeData> = None;
        for ch in sl.children() {
            if let rowan::NodeOrToken::Node(n) = ch {
                if green_kind(n) == SyntaxKind::ATTR || single.is_some() {
                    return false;
                }
                single = Some(n);
            }
        }
        single.is_some_and(|n| green_kind(peel_green_parens(n)) == SyntaxKind::CALL_EXPR)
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

    /// `PATH` prefilter for `core-ffi-c-types`: qualified path whose leaf segment starts with `"c_"`.
    #[inline]
    pub(crate) fn path_is_std_os_raw_c_type(&self) -> bool {
        let path_raw = rowan::SyntaxKind(SyntaxKind::PATH.into());
        if !self
            .0
            .children()
            .any(|ch| matches!(ch, rowan::NodeOrToken::Node(n) if n.kind() == path_raw))
        {
            return false;
        }
        green_path_leaf_ident(self.0).is_some_and(|leaf| leaf.starts_with("c_"))
    }

    /// Returns `true` iff an `ATTR` green node contains any `META` descendant with a `TOKEN_TREE`
    /// child whose path name is not on `fragments.rs`'s non-extractable attribute skip list.
    pub(crate) fn attr_may_have_extractable_meta(&self) -> bool {
        let mut stack = [self.0; 16];
        let mut sp = 1usize;
        let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
        while sp > 0 {
            sp -= 1;
            let node = if sp < stack.len() {
                stack[sp]
            } else {
                overflow.pop().expect("overflow node")
            };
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
                if has_tt && !path_node.is_some_and(green_path_is_skipped_attr_name) {
                    return true;
                }
            }
            for ch in node.children() {
                if let rowan::NodeOrToken::Node(cn) = ch {
                    if sp < stack.len() {
                        stack[sp] = cn;
                    } else {
                        overflow.push(cn);
                    }
                    sp += 1;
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

    // Walk first token (leftmost leaf) and last token (rightmost leaf) in O(depth).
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

    let matching_delim = matches!(
        (first_kind?, last_kind?),
        (SyntaxKind::L_PAREN, SyntaxKind::R_PAREN)
            | (SyntaxKind::L_BRACK, SyntaxKind::R_BRACK)
            | (SyntaxKind::L_CURLY, SyntaxKind::R_CURLY)
    );
    if !matching_delim || first_end > last_start {
        return None;
    }
    Some((first_end as usize)..(last_start as usize))
}

fn collect_green_path_name_into(path: &rowan::GreenNodeData, out: &mut String) {
    let mut inline_stack: [Option<rowan::Children<'_>>; 8] = [const { None }; 8];
    inline_stack[0] = Some(path.children());
    let mut sp = 1usize;
    let mut overflow: Vec<rowan::Children<'_>> = Vec::new();
    while sp > 0 {
        let next_el = if sp <= inline_stack.len() {
            inline_stack[sp - 1].as_mut().and_then(Iterator::next)
        } else {
            overflow.last_mut().and_then(Iterator::next)
        };
        let Some(ch) = next_el else {
            sp -= 1;
            if sp < inline_stack.len() {
                inline_stack[sp] = None;
            } else {
                overflow.pop();
            }
            continue;
        };
        match ch {
            rowan::NodeOrToken::Node(cn) => {
                if sp < inline_stack.len() {
                    inline_stack[sp] = Some(cn.children());
                } else {
                    overflow.push(cn.children());
                }
                sp += 1;
            }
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
    let mut stack = [pat.green(); 16];
    let mut sp = 1usize;
    let mut overflow: Vec<&rowan::GreenNodeData> = Vec::new();
    while sp > 0 {
        sp -= 1;
        let cur = if sp < stack.len() {
            stack[sp]
        } else {
            overflow.pop().expect("overflow node")
        };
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
                if sp < stack.len() {
                    stack[sp] = cn;
                } else {
                    overflow.push(cn);
                }
                sp += 1;
            }
        }
    }
    false
}

/// Extracts the normalized outer qualified call leaf name (`qual::leaf(...)`) directly from green children.
#[inline]
pub(crate) fn call_expr_qualified_leaf_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).call_expr_qualified_leaf_name()
}

/// Extracts the normalized outer macro leaf name (`path::mac!(...)`) directly from green children.
#[inline]
pub(crate) fn macro_call_leaf_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).macro_call_leaf_name()
}

fn green_path_is_skipped_attr_name(path: &rowan::GreenNodeData) -> bool {
    let mut single_tok: Option<&str> = None;
    let mut stack = [path; 8];
    let mut sp = 1usize;
    while sp > 0 {
        sp -= 1;
        let cur = stack[sp];
        for ch in cur.children() {
            match ch {
                rowan::NodeOrToken::Node(cn) => {
                    if sp < stack.len() {
                        stack[sp] = cn;
                        sp += 1;
                    } else {
                        return false;
                    }
                }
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
    single_tok.is_some_and(crate::fragments::is_skipped_fragment_attr_name)
}

/// Extracts the normalized outer method name (`strip_raw_ident`) of a `METHOD_CALL_EXPR`
/// directly from its immutable green children with zero red-node allocations.
#[inline]
pub(crate) fn method_call_name_fast(node: &SyntaxNode) -> Option<&str> {
    GreenNodeView(node.green()).method_call_name()
}
