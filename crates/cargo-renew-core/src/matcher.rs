//! Structural AST/CST pattern matcher with closed equivalences, $O(|ps| \cdot |cs|)$ `$$$`
//! sequence memoization, `$l<$t>` qualifier binding, safe `Pat` ↔ `Expr` binding, and
//! non-hole skeleton preservation flags (`design.md §4.3`, `§4.4`, `T02`, `Р2-2`).

use crate::context::compact_attr_tokens;
use crate::preds::{
    Binds, Bound, block_is_tail_of_callable, canonical_bound_tokens, canonical_qualifier_tokens,
    is_place_expr, is_pure_value_expr, lookup_bind,
};
use crate::scope::extract_path_segments;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, MAX_AST_DEPTH, NodeOrToken, RustEdition, SyntaxElement,
    SyntaxKind, SyntaxNode, SyntaxToken, TextRange, WalkEvent, ast, ident_eq,
    is_comment_token_kind, is_noise_kind, parse_snippet, strip_plain_parens, strip_raw_ident,
};
use crate::template::{
    CompiledShape, EditionPattern, FragmentKind, HoleRole, non_noise_tokens,
    plain_single_tail_expr, seq_hole_name_element, seq_hole_name_node, single_hole_name,
};
use std::collections::{BTreeMap, BTreeSet};

/// Non-hole attributes, comments, and syntactic context flags recorded on a raw match (`design.md §4.4`).
#[derive(Debug, Clone, Default)]
pub struct SkeletonFlags {
    /// `#[cfg(...)]` or `#[rustversion::...]` inside the rewritten span outside preserved `$hole`s.
    pub has_inner_cfg: bool,
    /// `#[expect(...)]` inside the rewritten span outside preserved `$hole`s.
    pub has_inner_expect: bool,
    /// Any other `#[...]` attribute inside the rewritten span outside preserved `$hole`s.
    pub has_inner_other_attr: bool,
    /// `//` or `/* ... */` comment inside the rewritten span outside preserved `$hole`s.
    pub has_non_hole_comments: bool,
    /// Preserved leading item `VISIBILITY` (`pub`, `pub(crate)`, etc.) excluded from `tree_range`.
    pub preserved_visibility: Option<String>,
    /// Matched node sits directly beneath `&expr` or `&mut expr` (`REF_EXPR`), risking loss of rvalue static promotion.
    pub under_ref_expr: bool,
    /// Enclosing `#[expect(...)]` on a risk lint (populated by detectors/engine when applicable).
    pub has_expect_risk_lint: bool,
}

/// Unfiltered structural match produced by `matcher` or a first-class detector on a syntax tree.
#[derive(Debug, Clone)]
pub struct RawMatch {
    /// Matched byte range inside the syntax tree (`candidate`'s coordinate space).
    pub tree_range: TextRange,
    /// Representative AST node for context/tail/liveness queries (`last_stmt` for `stmts` / `return_pair`).
    pub tail_node: SyntaxNode,
    /// Captured `$hole` and `$$$seq` bindings.
    pub binds: Binds,
    /// Matched via `T::method(x, a)` UFCS equivalence (`MaybeIncorrect`, `verified-by = "build"`).
    pub via_ufcs: bool,
    /// Qualifier node `T` when matched via `T::method(x, a)` (for `resolves_to` verification).
    pub ufcs_qualifier: Option<SyntaxNode>,
    /// Name of the receiver `$hole` in `p` when matched via UFCS, if receiver was a single hole.
    pub ufcs_receiver_hole: Option<String>,
    /// Matched via tail `if c { return x; } y` equivalence.
    pub via_return_pair: bool,
    pub skeleton_flags: SkeletonFlags,
    /// Set by a detector when scope/type ambiguity requires downgrading `Exact -> Check` (`Р5 §2.3`).
    pub downgraded_to_check: bool,
    /// Human-readable check notes attached by a detector when downgrading to `Confidence::Check` (`Р5 §2.3`).
    pub check_notes: Vec<String>,
}

/// Builder for `RawMatch` in first-class Rust detectors (`Р5 §2.3`), guaranteeing automatic
/// `non_attr_range`, `scan_skeleton_flags`, and `under_ref_expr` population.
pub struct MatchBuilder<'a> {
    candidate: &'a SyntaxNode,
    tree_range: TextRange,
    tail_node: SyntaxNode,
    binds: Binds,
    has_expect_risk_lint: bool,
    downgraded_to_check: bool,
    check_notes: Vec<String>,
}

impl<'a> MatchBuilder<'a> {
    pub fn new(candidate: &'a SyntaxNode) -> Self {
        Self {
            candidate,
            tree_range: crate::syntax_adapter::ast_utils::non_attr_range(candidate),
            tail_node: candidate.clone(),
            binds: Vec::new(),
            has_expect_risk_lint: false,
            downgraded_to_check: false,
            check_notes: Vec::new(),
        }
    }

    pub fn with_range(mut self, tree_range: TextRange) -> Self {
        self.tree_range = tree_range;
        self
    }

    pub fn with_tail_node(mut self, tail_node: SyntaxNode) -> Self {
        self.tail_node = tail_node;
        self
    }

    pub fn bind(mut self, name: &str, node: SyntaxNode) -> Self {
        self.binds
            .push((name.to_string(), Bound::from_node(node, None, false)));
        self
    }

    pub fn bind_pat(mut self, name: &str, node: SyntaxNode) -> Self {
        self.binds
            .push((name.to_string(), Bound::from_node(node, None, true)));
        self
    }

    pub fn bind_raw(mut self, name: &str, bound: Bound) -> Self {
        self.binds.push((name.to_string(), bound));
        self
    }

    pub fn bind_computed(
        mut self,
        name: &str,
        text: impl Into<String>,
        int_val: Option<i128>,
    ) -> Self {
        self.binds
            .push((name.to_string(), Bound::from_computed(text.into(), int_val)));
        self
    }

    pub fn with_binds(mut self, binds: Binds) -> Self {
        self.binds = binds;
        self
    }

    pub fn expect_risk_lint(mut self, flag: bool) -> Self {
        self.has_expect_risk_lint |= flag;
        self
    }

    pub fn downgrade_to_check(mut self, note: impl Into<String>) -> Self {
        self.downgraded_to_check = true;
        self.check_notes.push(note.into());
        self
    }

    pub fn finish(self) -> RawMatch {
        let mut flags = scan_skeleton_flags(self.candidate, self.tree_range, &self.binds);
        flags.under_ref_expr = is_directly_under_ref_expr(self.candidate);
        flags.has_expect_risk_lint |= self.has_expect_risk_lint;
        RawMatch {
            tree_range: self.tree_range,
            tail_node: self.tail_node,
            binds: self.binds,
            via_ufcs: false,
            ufcs_qualifier: None,
            ufcs_receiver_hole: None,
            via_return_pair: false,
            skeleton_flags: flags,
            downgraded_to_check: self.downgraded_to_check,
            check_notes: self.check_notes,
        }
    }
}

struct MatchCtx<'a> {
    edition: RustEdition,
    hole_counts: &'a BTreeMap<String, usize>,
    hole_roles: &'a BTreeMap<String, BTreeSet<HoleRole>>,
    via_ufcs: bool,
    ufcs_qualifier: Option<SyntaxNode>,
    ufcs_receiver_hole: Option<String>,
}

impl<'a> MatchCtx<'a> {
    fn new(
        edition: RustEdition,
        hole_counts: &'a BTreeMap<String, usize>,
        hole_roles: &'a BTreeMap<String, BTreeSet<HoleRole>>,
    ) -> Self {
        Self {
            edition,
            hole_counts,
            hole_roles,
            via_ufcs: false,
            ufcs_qualifier: None,
            ufcs_receiver_hole: None,
        }
    }

    fn hole_bridges_pat_and_expr(&self, hole: &str) -> bool {
        self.hole_roles
            .get(hole)
            .is_some_and(|roles| roles.contains(&HoleRole::Pat) && roles.contains(&HoleRole::Expr))
    }

    fn hole_is_repeated_expr(&self, hole: &str) -> bool {
        let count = self.hole_counts.get(hole).copied().unwrap_or(0);
        count >= 2
            && self
                .hole_roles
                .get(hole)
                .is_some_and(|r| r.contains(&HoleRole::Expr) && !r.contains(&HoleRole::Pat))
    }
}

/// Attempts to match `ed_pat` at `candidate`, returning all structural matches at this node.
pub fn match_edition_pattern(
    ed_pat: &EditionPattern,
    pattern_kind: FragmentKind,
    raw_pattern_src: &str,
    edition: RustEdition,
    hole_counts: &BTreeMap<String, usize>,
    candidate: &SyntaxNode,
) -> Vec<RawMatch> {
    let mut out = Vec::new();

    match &ed_pat.shape {
        CompiledShape::Node(shared_root) => {
            let p_root_owned;
            // Check direct match (when `candidate.kind() == ed_pat.root_kind` or UFCS `CALL_EXPR` for `METHOD_CALL_EXPR`).
            let can_try_direct = candidate.kind() == ed_pat.root_kind
                || (ed_pat.root_kind == SyntaxKind::METHOD_CALL_EXPR
                    && candidate.kind() == SyntaxKind::CALL_EXPR);

            if can_try_direct {
                p_root_owned = shared_root.to_node();
                let p_root = &p_root_owned;
                // Avoid matching outer `(expr)` or `{ expr }` when `p_root` is neither, so we only emit
                // once on the inner node.
                let skip_outer_wrapper = (candidate.kind() == SyntaxKind::PAREN_EXPR
                    && p_root.kind() != SyntaxKind::PAREN_EXPR)
                    || (candidate.kind() == SyntaxKind::BLOCK_EXPR
                        && p_root.kind() != SyntaxKind::BLOCK_EXPR);

                if !skip_outer_wrapper {
                    let mut mctx = MatchCtx::new(edition, hole_counts, &ed_pat.hole_roles);
                    let mut binds = Vec::new();
                    if match_node(p_root, candidate, &mut binds, &mut mctx, 0, true) {
                        let (tree_range, preserved_vis) = compute_matched_node_range(
                            pattern_kind,
                            raw_pattern_src,
                            p_root,
                            candidate,
                        );
                        let mut flags = scan_skeleton_flags(candidate, tree_range, &binds);
                        flags.preserved_visibility = preserved_vis;
                        flags.under_ref_expr = is_directly_under_ref_expr(candidate);
                        out.push(RawMatch {
                            tree_range,
                            tail_node: candidate.clone(),
                            binds,
                            via_ufcs: mctx.via_ufcs,
                            ufcs_qualifier: mctx.ufcs_qualifier,
                            ufcs_receiver_hole: mctx.ufcs_receiver_hole,
                            via_return_pair: false,
                            skeleton_flags: flags,
                            downgraded_to_check: false,
                            check_notes: Vec::new(),
                        });
                    }
                }
            }

            // Tail `return` pair equivalence (`if C { return X; } Y` inside `STMT_LIST` of callable tail block).
            if candidate.kind() == SyntaxKind::STMT_LIST
                && let Some((ref s_cond, ref s_then, ref s_else)) = ed_pat.return_pair
            {
                let p_cond = s_cond.to_node();
                let p_then = s_then.to_node();
                let p_else = s_else.to_node();
                if let Some(rm) = try_match_return_pair(
                    &p_cond,
                    &p_then,
                    &p_else,
                    candidate,
                    edition,
                    hole_counts,
                    &ed_pat.hole_roles,
                ) {
                    out.push(rm);
                }
            }
        }
        CompiledShape::Stmts(shared_stmts) => {
            if candidate.kind() == SyntaxKind::STMT_LIST {
                let p_stmts: Vec<SyntaxNode> = shared_stmts.iter().map(|s| s.to_node()).collect();
                match_stmts_slices_in_list(
                    &p_stmts,
                    candidate,
                    edition,
                    hole_counts,
                    &ed_pat.hole_roles,
                    &mut out,
                );
            }
        }
    }

    out
}

fn compute_matched_node_range(
    pattern_kind: FragmentKind,
    raw_pattern_src: &str,
    p_root: &SyntaxNode,
    candidate: &SyntaxNode,
) -> (TextRange, Option<String>) {
    if pattern_kind == FragmentKind::Attr
        && raw_pattern_src.trim_start().starts_with('#')
        && let Some(parent_attr) = candidate.parent().filter(|p| p.kind() == SyntaxKind::ATTR)
    {
        return (parent_attr.text_range(), None);
    }

    let p_has_attr = p_root.children().any(|c| c.kind() == SyntaxKind::ATTR);
    let p_has_vis = p_root
        .children()
        .any(|c| c.kind() == SyntaxKind::VISIBILITY);

    let mut preserved_vis: Option<String> = None;
    let mut start_offset = candidate.text_range().start();

    if !p_has_attr {
        for el in candidate.children_with_tokens() {
            match el {
                NodeOrToken::Node(ref n) => {
                    if n.kind() == SyntaxKind::ATTR || n.kind() == SyntaxKind::DOC_COMMENT {
                        continue;
                    }
                    if n.kind() == SyntaxKind::VISIBILITY && !p_has_vis {
                        preserved_vis = Some(n.text().to_string().trim().to_string());
                        continue;
                    }
                    start_offset = n.text_range().start();
                    break;
                }
                NodeOrToken::Token(ref t) => {
                    if is_noise_kind(t.kind()) {
                        continue;
                    }
                    start_offset = t.text_range().start();
                    break;
                }
            }
        }
    }

    let end_offset = if candidate.kind() == SyntaxKind::MACRO_CALL {
        candidate
            .children()
            .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
            .map_or_else(|| candidate.text_range().end(), |tt| tt.text_range().end())
    } else {
        candidate.text_range().end()
    };
    let start = start_offset.min(end_offset);
    (TextRange::new(start, end_offset), preserved_vis)
}

fn is_directly_under_ref_expr(node: &SyntaxNode) -> bool {
    let mut curr = node.parent();
    while let Some(p) = curr {
        if p.kind() == SyntaxKind::PAREN_EXPR {
            curr = p.parent();
            continue;
        }
        return p.kind() == SyntaxKind::REF_EXPR;
    }
    false
}

/// Scans non-hole tokens and `ATTR` nodes inside `matched_range` of `container` to detect
/// inner `#[cfg]`, `#[expect]`, other attributes, and comments that rewriting the skeleton would lose.
pub fn scan_skeleton_flags(
    container: &SyntaxNode,
    matched_range: TextRange,
    binds: &Binds,
) -> SkeletonFlags {
    let hole_ranges: Vec<TextRange> = binds.iter().filter_map(|(_, b)| b.tree_range).collect();
    let inside_any_hole = |r: TextRange| {
        hole_ranges
            .iter()
            .any(|hr| hr.start() <= r.start() && r.end() <= hr.end())
    };

    let mut flags = SkeletonFlags::default();
    let mut preorder = container.preorder_with_tokens();
    while let Some(ev) = preorder.next() {
        let WalkEvent::Enter(el) = ev else {
            continue;
        };
        let r = el.text_range();
        let is_root = matches!(&el, NodeOrToken::Node(n) if n == container);
        // Skip anything strictly outside `matched_range` (such as outer attributes before `matched_range.start()`).
        if !is_root && (r.end() <= matched_range.start() || r.start() >= matched_range.end()) {
            if matches!(el, NodeOrToken::Node(_)) {
                preorder.skip_subtree();
            }
            continue;
        }
        if !is_root && inside_any_hole(r) {
            if matches!(el, NodeOrToken::Node(_)) {
                preorder.skip_subtree();
            }
            continue;
        }
        if is_root && inside_any_hole(r) {
            break;
        }
        match el {
            NodeOrToken::Node(ref n) if n.kind() == SyntaxKind::ATTR => {
                let compact = compact_attr_tokens(n);
                if compact.starts_with("#[cfg(")
                    || compact.starts_with("#![cfg(")
                    || compact.starts_with("#[cfg_attr(")
                    || compact.starts_with("#![cfg_attr(")
                    || compact.starts_with("#[rustversion::")
                    || compact.starts_with("#![rustversion::")
                {
                    flags.has_inner_cfg = true;
                } else if compact.starts_with("#[expect(") || compact.starts_with("#![expect(") {
                    flags.has_inner_expect = true;
                } else {
                    flags.has_inner_other_attr = true;
                }
                preorder.skip_subtree();
            }
            NodeOrToken::Token(ref t) if t.kind() == SyntaxKind::COMMENT => {
                flags.has_non_hole_comments = true;
            }
            _ => {}
        }
    }
    flags
}

// ============================================================================
// Core recursive AST/CST matcher
// ============================================================================

fn match_node(
    p: &SyntaxNode,
    c: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
    is_root: bool,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }

    // Closed equivalence #1: unwrap plain `PAREN_EXPR` and plain `{ expr }` at non-root positions
    // (and unwrap `p` unconditionally if the template author wrote grouping parens).
    let p_unwrapped = unwrap_equiv_expr(p, true);
    let c_unwrapped = if is_root {
        c.clone()
    } else {
        unwrap_equiv_expr(c, false)
    };
    let p = &p_unwrapped;
    let c = &c_unwrapped;

    // Single-node `$hole` binding check!
    if let Some(hole_name) = single_hole_name(p) {
        return bind_single_hole(&hole_name, p, c, None, binds, mctx);
    }

    // `$l<$t>` qualifier binding on `PATH` (`T02` invariant #5)!
    if p.kind() == SyntaxKind::PATH
        && c.kind() == SyntaxKind::PATH
        && let Some((hole_name, p_gen_args)) = extract_path_generic_head_hole(p)
    {
        return match_path_generic_head(&hole_name, &p_gen_args, c, binds, mctx, depth);
    }

    // Closed equivalence #3: `ufcs` (`$recv.method($a)` matching `T::method(recv, a)`).
    if p.kind() == SyntaxKind::METHOD_CALL_EXPR && c.kind() == SyntaxKind::CALL_EXPR {
        return try_match_ufcs(p, c, binds, mctx, depth);
    }

    if p.kind() != c.kind() {
        return false;
    }

    // Distinguish `[val; N]` repeat arrays from `[a, b, c]` element-list arrays!
    if p.kind() == SyntaxKind::ARRAY_EXPR {
        let p_semi = p
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::SEMICOLON);
        let c_semi = c
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::SEMICOLON);
        if p_semi != c_semi {
            return false;
        }
    }

    // Closed equivalence #2: disjoint `MATCH_ARM_LIST` permutation!
    if p.kind() == SyntaxKind::MATCH_ARM_LIST {
        return match_arm_list(p, c, binds, mctx, depth);
    }

    // `TOKEN_TREE` matching (handles `$$$seq` and multi-token `$hole` inside `before.macro` / `before.attr`!).
    if p.kind() == SyntaxKind::TOKEN_TREE {
        return match_token_tree(p, c, binds, mctx, depth);
    }

    // Comma/statement list nodes containing `$$$seq` (`ARG_LIST`, `STMT_LIST`, `PARAM_LIST`, `TUPLE_EXPR`, `ARRAY_EXPR`, `TUPLE_PAT`, `GENERIC_ARG_LIST`).
    if is_seq_capable_list_kind(p.kind())
        && p.children().any(|ch| seq_hole_name_node(&ch).is_some())
    {
        return match_node_list_with_seq(p, c, binds, mctx, depth);
    }

    // Standard structural child-by-child comparison (filtering noise, outer `ATTR` when absent in `p`,
    // and item `VISIBILITY` when absent in `p`).
    let p_has_attr = p.children().any(|ch| ch.kind() == SyntaxKind::ATTR);
    let p_has_vis = p.children().any(|ch| ch.kind() == SyntaxKind::VISIBILITY);

    let filter_el = |el: SyntaxElement| -> Option<SyntaxElement> {
        if is_noise_kind(el.kind()) {
            return None;
        }
        if let NodeOrToken::Node(ref n) = el {
            if n.kind() == SyntaxKind::ATTR && !p_has_attr {
                return None;
            }
            if n.kind() == SyntaxKind::VISIBILITY && !p_has_vis {
                return None;
            }
        }
        // Ignore optional trailing commas inside lists/arms so `Some(x) => y` matches `Some(x) => y,`,
        // and ignore contextual trailing `;` on `MACRO_CALL` (`assert!(...);` vs `let _ = assert!(...)` / `mac! { ... }`).
        if let NodeOrToken::Token(ref t) = el {
            if t.kind() == SyntaxKind::SEMICOLON && p.kind() == SyntaxKind::MACRO_CALL {
                return None;
            }
            if t.kind() == SyntaxKind::COMMA
                && matches!(
                    p.kind(),
                    SyntaxKind::MATCH_ARM
                        | SyntaxKind::ARG_LIST
                        | SyntaxKind::PARAM_LIST
                        | SyntaxKind::RECORD_EXPR_FIELD_LIST
                        | SyntaxKind::RECORD_PAT_FIELD_LIST
                        | SyntaxKind::GENERIC_ARG_LIST
                )
            {
                return None;
            }
        }
        Some(el)
    };

    let ps: Vec<SyntaxElement> = p.children_with_tokens().filter_map(filter_el).collect();
    let cs: Vec<SyntaxElement> = c.children_with_tokens().filter_map(filter_el).collect();

    // Note: in `TUPLE_EXPR`, `(a,)` is a 1-tuple (has `COMMA`), so we intentionally did NOT strip `COMMA` on `TUPLE_EXPR`!
    // However, `(a, b,)` with trailing comma vs `(a, b)`: handle trailing comma on multi-element tuples/arrays if needed:
    if matches!(p.kind(), SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR)
        && ps.len() >= 4
        && cs.len() == ps.len() + 1
        && cs
            .get(cs.len().saturating_sub(2))
            .is_some_and(|e| e.kind() == SyntaxKind::COMMA)
    {
        let mut cs_trimmed = cs.clone();
        cs_trimmed.remove(cs_trimmed.len() - 2);
        return match_element_pair_slices(&ps, &cs_trimmed, binds, mctx, depth + 1);
    }

    match_element_pair_slices(&ps, &cs, binds, mctx, depth + 1)
}

fn match_element_pair_slices(
    ps: &[SyntaxElement],
    cs: &[SyntaxElement],
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
) -> bool {
    if ps.len() != cs.len() {
        return false;
    }
    let mark = binds.len();
    for (pe, ce) in ps.iter().zip(cs.iter()) {
        let ok = match (pe, ce) {
            (NodeOrToken::Node(pn), NodeOrToken::Node(cn)) => {
                match_node(pn, cn, binds, mctx, depth, false)
            }
            (NodeOrToken::Token(pt), NodeOrToken::Token(ct)) => tokens_match(pt, ct),
            _ => false,
        };
        if !ok {
            binds.truncate(mark);
            return false;
        }
    }
    true
}

#[inline]
fn tokens_match(pt: &SyntaxToken, ct: &SyntaxToken) -> bool {
    if pt.kind() == SyntaxKind::IDENT && ct.kind() == SyntaxKind::IDENT {
        return ident_eq(pt.text(), ct.text());
    }
    pt.kind() == ct.kind() && pt.text() == ct.text()
}

fn unwrap_equiv_expr(node: &SyntaxNode, allow_unwrap_root: bool) -> SyntaxNode {
    if !allow_unwrap_root && !ast::Expr::can_cast(node.kind()) {
        return node.clone();
    }
    let mut curr = node.clone();
    loop {
        let next = strip_plain_parens(&curr);
        if let Some(tail) = plain_single_tail_expr(&next) {
            curr = tail;
            continue;
        }
        return next;
    }
}

// ============================================================================
// Safe `$hole` binding (`Pat` ↔ `Expr`, raw-ident normalization, multiplicity)
// ============================================================================

fn bind_single_hole(
    hole_name: &str,
    p_hole_node: &SyntaxNode,
    c: &SyntaxNode,
    qualifier_range: Option<TextRange>,
    binds: &mut Binds,
    mctx: &MatchCtx<'_>,
) -> bool {
    // Check syntactic category compatibility between `p` and `c`.
    let p_is_pat = ast::Pat::can_cast(p_hole_node.kind());
    let p_is_expr = ast::Expr::can_cast(p_hole_node.kind());
    let p_is_type = ast::Type::can_cast(p_hole_node.kind());

    if p_is_pat && !ast::Pat::can_cast(c.kind()) {
        return false;
    }
    if p_is_expr && !ast::Expr::can_cast(c.kind()) {
        return false;
    }
    if p_is_type && !ast::Type::can_cast(c.kind()) {
        return false;
    }

    // Safe `Pat` ↔ `Expr` binding (`T02` invariant #6):
    // When `$hole` bridges `Pat` and `Expr`, reject constants (`PATH_PAT`), literals (`LITERAL_PAT`),
    // `ref x`, `&x`, `x @ subpat`, `_`, and uppercase unit variants/consts (`None`, `MY_CONST`).
    if p_is_pat
        && mctx.hole_bridges_pat_and_expr(hole_name)
        && !is_syntactically_safe_pat_for_expr(c)
    {
        return false;
    }

    // Repeated `Expr` hole (`$a == $a`, `if $x < $y { $x } else { $y }`): require place or pure value
    // so `rng.gen() == rng.gen()` never matches `$a == $a`!
    if p_is_expr
        && mctx.hole_is_repeated_expr(hole_name)
        && !(is_pure_value_expr(c) || is_place_expr(c))
    {
        return false;
    }

    if let Some(existing) = lookup_bind(binds, hole_name) {
        // When matching a `Pat`-bound hole against an `Expr` occurrence (or vice versa), verify
        // syntactic `Pat` safety on the `Pat` side as well.
        if existing.from_pat
            && p_is_expr
            && let Some(prev_node) = existing.as_node()
            && !is_syntactically_safe_pat_for_expr(prev_node)
        {
            return false;
        }
        let cand_norm = canonical_bound_tokens(c, p_is_pat);
        return existing.norm_text() == cand_norm;
    }

    binds.push((
        hole_name.to_string(),
        Bound::from_node(c.clone(), qualifier_range, p_is_pat),
    ));
    true
}

/// Checks syntactic invariants for a `Pat` node that also participates as an `Expr` (`|$x| $x`, `Err($e) => Err($e)`).
pub fn is_syntactically_safe_pat_for_expr(pat_node: &SyntaxNode) -> bool {
    if pat_node.kind() != SyntaxKind::IDENT_PAT {
        return false;
    }
    // Reject `ref x`, `ref mut x`, and `x @ subpat`! (`mut x` IS allowed and normalized to `x`.)
    let has_ref_or_at = pat_node
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::REF_KW | SyntaxKind::AT))
        || pat_node.children().any(|c| ast::Pat::can_cast(c.kind()));
    if has_ref_or_at {
        return false;
    }
    let has_mut = pat_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::MUT_KW);
    let Some(tok) = pat_node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)
        .and_then(|n| n.first_token())
    else {
        return false;
    };
    let ident = strip_raw_ident(tok.text());
    if ident.is_empty() || ident == "_" {
        return false;
    }
    // Without `mut`, uppercase identifiers in pattern position (`None`, `MY_CONST`) can be unit variants or constants!
    if !has_mut && ident.starts_with(|ch: char| ch.is_ascii_uppercase()) {
        return false;
    }
    true
}

// ============================================================================
// `$l<$t>` path qualifier binding (`T02` invariant #5)
// ============================================================================

fn extract_path_generic_head_hole(p: &SyntaxNode) -> Option<(String, SyntaxNode)> {
    if p.children().any(|c| c.kind() == SyntaxKind::PATH) {
        return None;
    }
    let seg = p
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH_SEGMENT)?;
    let name_ref = seg.children().find(|c| c.kind() == SyntaxKind::NAME_REF)?;
    let hole_name = single_hole_name(&name_ref)?;
    let gen_args = seg
        .children()
        .find(|c| c.kind() == SyntaxKind::GENERIC_ARG_LIST)?;
    Some((hole_name, gen_args))
}

fn match_path_generic_head(
    hole_name: &str,
    p_gen_args: &SyntaxNode,
    c: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
) -> bool {
    let Some(c_seg) = c
        .children()
        .find(|ch| ch.kind() == SyntaxKind::PATH_SEGMENT)
    else {
        return false;
    };
    // Reject `<T as Trait>` type-anchored paths without `NAME_REF`.
    if !c_seg.children().any(|ch| ch.kind() == SyntaxKind::NAME_REF) {
        return false;
    }
    let Some(c_gen_args) = c_seg
        .children()
        .find(|ch| ch.kind() == SyntaxKind::GENERIC_ARG_LIST)
    else {
        return false;
    };

    // Qualifier ends strictly BEFORE `::<$t>` (if turbofish `COLON2` is present in `c_seg`) or `<$t>`!
    let qual_end = c_seg
        .children_with_tokens()
        .filter_map(|e| e.into_token())
        .find(|t| {
            t.kind() == SyntaxKind::COLON2
                && t.text_range().end() <= c_gen_args.text_range().start()
        })
        .map_or_else(
            || c_gen_args.text_range().start(),
            |colon2| colon2.text_range().start(),
        );
    let qual_range = TextRange::new(c.text_range().start(), qual_end);

    let mark = binds.len();
    if let Some(existing) = lookup_bind(binds, hole_name) {
        let qual_norm = canonical_qualifier_tokens(c, qual_end);
        if existing.norm_text() != qual_norm {
            return false;
        }
    } else {
        let bound = Bound::from_node(c.clone(), Some(qual_range), false);
        binds.push((hole_name.to_string(), bound));
    }

    if !match_node(p_gen_args, &c_gen_args, binds, mctx, depth + 1, false) {
        binds.truncate(mark);
        return false;
    }
    true
}

// ============================================================================
// `$$$name` memoized sequence matching ($O(|ps| \cdot |cs|)$, `T02` invariant #4)
// ============================================================================

fn is_seq_capable_list_kind(kind: SyntaxKind) -> bool {
    matches!(
        kind,
        SyntaxKind::ARG_LIST
            | SyntaxKind::STMT_LIST
            | SyntaxKind::PARAM_LIST
            | SyntaxKind::TUPLE_EXPR
            | SyntaxKind::ARRAY_EXPR
            | SyntaxKind::TUPLE_PAT
            | SyntaxKind::GENERIC_ARG_LIST
    )
}

fn match_node_list_with_seq(
    p: &SyntaxNode,
    c: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
) -> bool {
    let ps: Vec<SyntaxNode> = p
        .children()
        .filter(|n| n.kind() != SyntaxKind::ATTR)
        .collect();
    let cs: Vec<SyntaxNode> = c
        .children()
        .filter(|n| n.kind() != SyntaxKind::ATTR)
        .collect();

    let can_memoize = !slice_has_duplicate_holes(&ps);
    let cols = cs.len() + 1;
    let mut failed = vec![false; (ps.len() + 1) * cols];
    match_nodes_seq_dp(
        c,
        &ps,
        &cs,
        0,
        0,
        binds,
        mctx,
        depth + 1,
        can_memoize,
        &mut failed,
    )
}

#[allow(clippy::too_many_arguments)]
fn match_nodes_seq_dp(
    c_container: &SyntaxNode,
    ps: &[SyntaxNode],
    cs: &[SyntaxNode],
    pi: usize,
    ci: usize,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
    can_memoize: bool,
    failed: &mut [bool],
) -> bool {
    let cols = cs.len() + 1;
    let state_idx = pi * cols + ci;
    if can_memoize && failed[state_idx] {
        return false;
    }
    if pi == ps.len() {
        return ci == cs.len();
    }

    let mark = binds.len();
    if let Some(seq_name) = seq_hole_name_node(&ps[pi]) {
        for end_ci in ci..=cs.len() {
            binds.truncate(mark);
            if bind_node_seq_slice(c_container, &seq_name, &cs[ci..end_ci], binds)
                && match_nodes_seq_dp(
                    c_container,
                    ps,
                    cs,
                    pi + 1,
                    end_ci,
                    binds,
                    mctx,
                    depth,
                    can_memoize,
                    failed,
                )
            {
                return true;
            }
        }
        binds.truncate(mark);
        if can_memoize {
            failed[state_idx] = true;
        }
        return false;
    }

    if ci < cs.len()
        && match_node(&ps[pi], &cs[ci], binds, mctx, depth, false)
        && match_nodes_seq_dp(
            c_container,
            ps,
            cs,
            pi + 1,
            ci + 1,
            binds,
            mctx,
            depth,
            can_memoize,
            failed,
        )
    {
        return true;
    }

    binds.truncate(mark);
    if can_memoize {
        failed[state_idx] = true;
    }
    false
}

fn bind_node_seq_slice(
    c_container: &SyntaxNode,
    seq_name: &str,
    slice: &[SyntaxNode],
    binds: &mut Binds,
) -> bool {
    let (range, raw_text, norm_text) = if slice.is_empty() {
        (None, String::new(), String::new())
    } else {
        let start = slice.first().unwrap().text_range().start();
        let end = slice.last().unwrap().text_range().end();
        let combined = TextRange::new(start, end);
        let container_start = c_container.text_range().start();
        let rel_start = usize::from(start - container_start);
        let rel_end = usize::from(end - container_start);
        let container_str = c_container.text().to_string();
        let raw = container_str
            .get(rel_start..rel_end)
            .unwrap_or_default()
            .to_string();
        let norm = slice
            .iter()
            .map(|n| canonical_bound_tokens(n, false))
            .collect::<Vec<_>>()
            .join(" , ");
        (Some(combined), raw, norm)
    };

    if let Some(existing) = lookup_bind(binds, seq_name) {
        return existing.norm_text() == norm_text;
    }

    let elements: Vec<SyntaxElement> = slice.iter().cloned().map(NodeOrToken::Node).collect();
    binds.push((
        seq_name.to_string(),
        Bound::from_seq(elements, range, raw_text, norm_text),
    ));
    true
}

fn slice_has_duplicate_holes(nodes: &[SyntaxNode]) -> bool {
    let mut seen = BTreeSet::new();
    for n in nodes {
        for tok in non_noise_tokens(n) {
            let s = strip_raw_ident(tok.text());
            if (s.starts_with(crate::template::SINGLE_HOLE_PREFIX)
                || s.starts_with(crate::template::SEQ_HOLE_PREFIX))
                && !seen.insert(s.to_string())
            {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// `TOKEN_TREE` matching (`before.macro`, `before.attr`, nested macro tokens)
// ============================================================================

fn match_token_tree(
    p: &SyntaxNode,
    c: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
) -> bool {
    let p_open = p.first_token().map(|t| t.kind());
    let p_close = p.last_token().map(|t| t.kind());
    let c_open = c.first_token().map(|t| t.kind());
    let c_close = c.last_token().map(|t| t.kind());
    let is_outer_macro_tt = p
        .parent()
        .is_some_and(|par| par.kind() == SyntaxKind::MACRO_CALL);
    let is_delim_pair = |open: Option<SyntaxKind>, close: Option<SyntaxKind>| {
        matches!(
            (open, close),
            (Some(SyntaxKind::L_PAREN), Some(SyntaxKind::R_PAREN))
                | (Some(SyntaxKind::L_BRACK), Some(SyntaxKind::R_BRACK))
                | (Some(SyntaxKind::L_CURLY), Some(SyntaxKind::R_CURLY))
        )
    };
    if is_outer_macro_tt {
        if !is_delim_pair(p_open, p_close) || !is_delim_pair(c_open, c_close) {
            return false;
        }
    } else if p_open != c_open || p_close != c_close {
        return false;
    }

    let interior_elements = |tt: &SyntaxNode| -> Vec<SyntaxElement> {
        let all: Vec<SyntaxElement> = tt.children_with_tokens().collect();
        if all.len() < 2 {
            return Vec::new();
        }
        all[1..all.len() - 1]
            .iter()
            .filter(|e| !is_noise_kind(e.kind()))
            .cloned()
            .collect()
    };

    let ps = interior_elements(p);
    let cs = interior_elements(c);

    let can_memoize = !tt_elements_have_duplicate_holes(&ps);
    let cols = cs.len() + 1;
    let mut failed = vec![false; (ps.len() + 1) * cols];

    match_tt_elements_dp(
        c,
        &ps,
        &cs,
        0,
        0,
        binds,
        mctx,
        depth + 1,
        can_memoize,
        &mut failed,
    )
}

#[allow(clippy::too_many_arguments)]
fn match_tt_elements_dp(
    c_tt: &SyntaxNode,
    ps: &[SyntaxElement],
    cs: &[SyntaxElement],
    pi: usize,
    ci: usize,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
    can_memoize: bool,
    failed: &mut [bool],
) -> bool {
    let cols = cs.len() + 1;
    let state_idx = pi * cols + ci;
    if can_memoize && failed[state_idx] {
        return false;
    }
    if pi == ps.len() {
        return ci == cs.len();
    }

    let mark = binds.len();

    // 1. `$$$seq` placeholder inside `TOKEN_TREE` (`0..=N` elements).
    if let Some(seq_name) = seq_hole_name_element(&ps[pi]) {
        for end_ci in ci..=cs.len() {
            binds.truncate(mark);
            if bind_tt_seq_slice(c_tt, &seq_name, &cs[ci..end_ci], binds)
                && match_tt_elements_dp(
                    c_tt,
                    ps,
                    cs,
                    pi + 1,
                    end_ci,
                    binds,
                    mctx,
                    depth,
                    can_memoize,
                    failed,
                )
            {
                return true;
            }
        }
        binds.truncate(mark);
        if can_memoize {
            failed[state_idx] = true;
        }
        return false;
    }

    // 2. Single `$hole` token inside `TOKEN_TREE` (e.g. `assert!(matches!($x, $p))` where `$x` is `a + b`
    // and `$p` is `Some(y) | None`): matches `1..=K` non-separator elements and parses them into a `SyntaxNode`!
    if let Some(hole_name) = single_hole_name_tt_element(&ps[pi]) {
        // Compute maximal end index before hitting a top-level `,` or `;` separator.
        let mut max_end = ci;
        while max_end < cs.len() {
            if matches!(
                cs[max_end].kind(),
                SyntaxKind::COMMA | SyntaxKind::SEMICOLON
            ) {
                break;
            }
            max_end += 1;
        }
        // Try longest slice first when followed by `,`/`;`/end so `$x` greedily takes the whole expr/pat!
        for end_ci in (ci + 1..=max_end).rev() {
            binds.truncate(mark);
            if bind_tt_single_hole_slice(c_tt, &hole_name, &cs[ci..end_ci], binds, mctx)
                && match_tt_elements_dp(
                    c_tt,
                    ps,
                    cs,
                    pi + 1,
                    end_ci,
                    binds,
                    mctx,
                    depth,
                    can_memoize,
                    failed,
                )
            {
                return true;
            }
        }
        binds.truncate(mark);
        if can_memoize {
            failed[state_idx] = true;
        }
        return false;
    }

    // 3. Ordinary token or nested `TOKEN_TREE`.
    if ci < cs.len() {
        let elem_ok = match (&ps[pi], &cs[ci]) {
            (NodeOrToken::Node(pn), NodeOrToken::Node(cn)) => {
                match_node(pn, cn, binds, mctx, depth, false)
            }
            (NodeOrToken::Token(pt), NodeOrToken::Token(ct)) => tokens_match(pt, ct),
            _ => false,
        };
        if elem_ok
            && match_tt_elements_dp(
                c_tt,
                ps,
                cs,
                pi + 1,
                ci + 1,
                binds,
                mctx,
                depth,
                can_memoize,
                failed,
            )
        {
            return true;
        }
    }

    binds.truncate(mark);
    if can_memoize {
        failed[state_idx] = true;
    }
    false
}

fn single_hole_name_tt_element(el: &SyntaxElement) -> Option<String> {
    match el {
        NodeOrToken::Token(t) if t.kind() == SyntaxKind::IDENT => strip_raw_ident(t.text())
            .strip_prefix(crate::template::SINGLE_HOLE_PREFIX)
            .map(str::to_string),
        _ => None,
    }
}

fn bind_tt_single_hole_slice(
    c_tt: &SyntaxNode,
    hole_name: &str,
    slice: &[SyntaxElement],
    binds: &mut Binds,
    mctx: &MatchCtx<'_>,
) -> bool {
    if slice.is_empty() {
        return false;
    }
    let start = slice.first().unwrap().text_range().start();
    let end = slice.last().unwrap().text_range().end();
    let tree_range = TextRange::new(start, end);
    let tt_start = c_tt.text_range().start();
    let tt_str = c_tt.text().to_string();
    let Some(raw_slice) = tt_str.get(usize::from(start - tt_start)..usize::from(end - tt_start))
    else {
        return false;
    };

    // Parse `raw_slice` as `Expr`, `Pattern`, or `Type` so `where` predicates and `T04` precedence checks
    // receive a real typed `SyntaxNode`!
    let parsed_node = parse_snippet(raw_slice, FragmentEntryPoint::Expr, mctx.edition)
        .or_else(|_| parse_snippet(raw_slice, FragmentEntryPoint::Pattern, mctx.edition))
        .or_else(|_| parse_snippet(raw_slice, FragmentEntryPoint::Type, mctx.edition))
        .ok();

    let Some(node) = parsed_node else {
        return false;
    };

    if mctx.hole_is_repeated_expr(hole_name) && !(is_pure_value_expr(&node) || is_place_expr(&node))
    {
        return false;
    }

    let bound = Bound::from_node_with_tree_range(node, tree_range, false);
    if let Some(existing) = lookup_bind(binds, hole_name) {
        return existing.norm_text() == bound.norm_text();
    }
    binds.push((hole_name.to_string(), bound));
    true
}

fn bind_tt_seq_slice(
    c_tt: &SyntaxNode,
    seq_name: &str,
    slice: &[SyntaxElement],
    binds: &mut Binds,
) -> bool {
    let (range, raw_text, norm_text) = if slice.is_empty() {
        (None, String::new(), String::new())
    } else {
        let start = slice.first().unwrap().text_range().start();
        let end = slice.last().unwrap().text_range().end();
        let combined = TextRange::new(start, end);
        let tt_start = c_tt.text_range().start();
        let tt_str = c_tt.text().to_string();
        let raw = tt_str
            .get(usize::from(start - tt_start)..usize::from(end - tt_start))
            .unwrap_or_default()
            .to_string();
        let norm = slice
            .iter()
            .flat_map(|el| match el {
                NodeOrToken::Token(t) => vec![t.clone()],
                NodeOrToken::Node(n) => non_noise_tokens(n).collect(),
            })
            .map(|t| {
                if t.kind() == SyntaxKind::IDENT {
                    strip_raw_ident(t.text()).to_string()
                } else {
                    t.text().to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        (Some(combined), raw, norm)
    };

    if let Some(existing) = lookup_bind(binds, seq_name) {
        return existing.norm_text() == norm_text;
    }

    binds.push((
        seq_name.to_string(),
        Bound::from_seq(slice.to_vec(), range, raw_text, norm_text),
    ));
    true
}

fn tt_elements_have_duplicate_holes(elems: &[SyntaxElement]) -> bool {
    let mut seen = BTreeSet::new();
    for el in elems {
        match el {
            NodeOrToken::Token(t) if t.kind() == SyntaxKind::IDENT => {
                let s = strip_raw_ident(t.text());
                if (s.starts_with(crate::template::SINGLE_HOLE_PREFIX)
                    || s.starts_with(crate::template::SEQ_HOLE_PREFIX))
                    && !seen.insert(s.to_string())
                {
                    return true;
                }
            }
            NodeOrToken::Node(n) => {
                for t in non_noise_tokens(n) {
                    let s = strip_raw_ident(t.text());
                    if (s.starts_with(crate::template::SINGLE_HOLE_PREFIX)
                        || s.starts_with(crate::template::SEQ_HOLE_PREFIX))
                        && !seen.insert(s.to_string())
                    {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

// ============================================================================
// Closed equivalence #2: Disjoint `match` arm permutation (`MATCH_ARM_LIST`)
// ============================================================================

fn match_arm_list(
    p: &SyntaxNode,
    c: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
) -> bool {
    let p_arms: Vec<SyntaxNode> = p
        .children()
        .filter(|n| n.kind() == SyntaxKind::MATCH_ARM)
        .collect();
    let c_arms: Vec<SyntaxNode> = c
        .children()
        .filter(|n| n.kind() == SyntaxKind::MATCH_ARM)
        .collect();
    if p_arms.len() != c_arms.len() {
        return false;
    }

    // 1. Try source order `[0, 1, ..., n - 1]` first.
    let mark = binds.len();
    let mut direct_ok = true;
    for (pa, ca) in p_arms.iter().zip(c_arms.iter()) {
        if !match_node(pa, ca, binds, mctx, depth + 1, false) {
            direct_ok = false;
            break;
        }
    }
    if direct_ok {
        return true;
    }
    binds.truncate(mark);

    // 2. Permute arms ONLY when `2 <= n <= 4` and `c_arms` are proven mutually disjoint without guards/attrs!
    let n = c_arms.len();
    if !(2..=4).contains(&n) || !arms_are_safely_permutable(&c_arms) {
        return false;
    }

    let mut perm: Vec<usize> = (0..n).collect();
    while next_permutation(&mut perm) {
        binds.truncate(mark);
        let mut ok = true;
        for (i, &ci) in perm.iter().enumerate() {
            if !match_node(&p_arms[i], &c_arms[ci], binds, mctx, depth + 1, false) {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    binds.truncate(mark);
    false
}

fn arms_are_safely_permutable(c_arms: &[SyntaxNode]) -> bool {
    let mut seen_tags = BTreeSet::new();
    for arm in c_arms {
        // Reject arms with attributes (`#[cfg(...)]`) or match guards (`if cond`).
        if arm
            .children()
            .any(|ch| matches!(ch.kind(), SyntaxKind::ATTR | SyntaxKind::MATCH_GUARD))
        {
            return false;
        }
        let Some(pat) = arm.children().find(|ch| ast::Pat::can_cast(ch.kind())) else {
            return false;
        };
        let mut arm_tags = Vec::new();
        if !collect_disjoint_pat_tags(&pat, &mut arm_tags) || arm_tags.is_empty() {
            return false;
        }
        for tag in arm_tags {
            if !seen_tags.insert(tag) {
                // Overlapping constructor tag across two arms (e.g. `Some(1)` and `Some(x)`)!
                return false;
            }
        }
    }
    true
}

fn collect_disjoint_pat_tags(pat: &SyntaxNode, out: &mut Vec<String>) -> bool {
    match pat.kind() {
        SyntaxKind::PAREN_PAT => pat
            .children()
            .find(|c| ast::Pat::can_cast(c.kind()))
            .is_some_and(|inner| collect_disjoint_pat_tags(&inner, out)),
        SyntaxKind::OR_PAT => {
            let branches: Vec<SyntaxNode> = pat
                .children()
                .filter(|c| ast::Pat::can_cast(c.kind()))
                .collect();
            !branches.is_empty() && branches.iter().all(|b| collect_disjoint_pat_tags(b, out))
        }
        SyntaxKind::IDENT_PAT => {
            // Only an un-`mut`, un-`ref`, un-`@` PascalCase identifier (`None`, `Pending`) can be a unit variant;
            // lowercase `IDENT_PAT`s are catch-all bindings and must NEVER be reordered!
            let has_mod = pat.children_with_tokens().any(|e| {
                matches!(
                    e.kind(),
                    SyntaxKind::MUT_KW | SyntaxKind::REF_KW | SyntaxKind::AT
                )
            }) || pat.children().any(|c| ast::Pat::can_cast(c.kind()));
            if has_mod {
                return false;
            }
            let Some(tok) = pat
                .children()
                .find(|c| c.kind() == SyntaxKind::NAME)
                .and_then(|n| n.first_token())
            else {
                return false;
            };
            let ident = strip_raw_ident(tok.text());
            if !ident.starts_with(|c: char| c.is_ascii_uppercase()) {
                return false;
            }
            out.push(format!("ctor:{ident}"));
            true
        }
        SyntaxKind::PATH_PAT => {
            let Some((_lc, segs)) = extract_path_segments(pat) else {
                return false;
            };
            let Some(last) = segs.last() else {
                return false;
            };
            out.push(format!("ctor:{last}"));
            true
        }
        SyntaxKind::TUPLE_STRUCT_PAT | SyntaxKind::RECORD_PAT => {
            let Some(path) = pat.children().find(|c| c.kind() == SyntaxKind::PATH) else {
                return false;
            };
            let Some((_lc, segs)) = extract_path_segments(&path) else {
                return false;
            };
            let Some(last) = segs.last() else {
                return false;
            };
            out.push(format!("ctor:{last}"));
            true
        }
        SyntaxKind::LITERAL_PAT => {
            let text: String = non_noise_tokens(pat)
                .map(|t| t.text().to_string())
                .collect();
            if text.is_empty() {
                return false;
            }
            out.push(format!("lit:{text}"));
            true
        }
        _ => false,
    }
}

fn next_permutation(arr: &mut [usize]) -> bool {
    if arr.len() < 2 {
        return false;
    }
    let mut i = arr.len() - 1;
    while i > 0 && arr[i - 1] >= arr[i] {
        i -= 1;
    }
    if i == 0 {
        return false;
    }
    let mut j = arr.len() - 1;
    while arr[j] <= arr[i - 1] {
        j -= 1;
    }
    arr.swap(i - 1, j);
    arr[i..].reverse();
    true
}

// ============================================================================
// Closed equivalence #3: `ufcs` (`$recv.method(a)` matching `T::method(recv, a)`)
// ============================================================================

const PRIMITIVE_TYPE_NAMES: &[&str] = &[
    "bool", "char", "str", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64",
    "i128", "isize", "f32", "f64",
];

fn try_match_ufcs(
    p_method_call: &SyntaxNode,
    c_call: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
) -> bool {
    // Reject if `p` had turbofish generic arguments that `c` may place on the type vs method.
    if p_method_call
        .children()
        .any(|ch| ch.kind() == SyntaxKind::GENERIC_ARG_LIST)
    {
        return false;
    }
    let Some(p_recv) = p_method_call.first_child() else {
        return false;
    };
    let Some(p_method_tok) = p_method_call
        .children()
        .find(|ch| ch.kind() == SyntaxKind::NAME_REF)
        .and_then(|nr| nr.first_token())
    else {
        return false;
    };
    let p_method_name = strip_raw_ident(p_method_tok.text());
    if p_method_name.starts_with(crate::template::SINGLE_HOLE_PREFIX) {
        return false;
    }

    // Inspect `c_call`: callee must be `PATH_EXPR` -> `PATH` with a type qualifier before `p_method_name`!
    let Some(c_callee) = c_call
        .first_child()
        .filter(|ch| ch.kind() == SyntaxKind::PATH_EXPR)
    else {
        return false;
    };
    let Some(c_path) = c_callee.children().find(|ch| ch.kind() == SyntaxKind::PATH) else {
        return false;
    };
    let Some(c_last_seg) = c_path
        .children()
        .find(|ch| ch.kind() == SyntaxKind::PATH_SEGMENT)
    else {
        return false;
    };
    let Some(c_method_tok) = c_last_seg
        .children()
        .find(|ch| ch.kind() == SyntaxKind::NAME_REF)
        .and_then(|nr| nr.first_token())
    else {
        return false;
    };
    if strip_raw_ident(c_method_tok.text()) != p_method_name {
        return false;
    }

    // Check type qualifier before `::method`: `<T>::method` OR `Type::method` (primitive or PascalCase, NEVER `module::func`!).
    let qual_node: Option<SyntaxNode>;
    if let Some(q_path) = c_path.children().find(|ch| ch.kind() == SyntaxKind::PATH) {
        if q_path
            .first_token()
            .is_some_and(|t| t.kind() == SyntaxKind::L_ANGLE)
        {
            // `<[u8]>::windows(bytes, 2)` or `<T as Trait>::method(recv, ...)` where `<...>` is a child `PATH`.
            qual_node = q_path
                .descendants()
                .find(|ch| ast::Type::can_cast(ch.kind()));
        } else {
            let Some((_lc, q_segs)) = extract_path_segments(&q_path) else {
                return false;
            };
            let Some(type_seg) = q_segs.last() else {
                return false;
            };
            let is_type = PRIMITIVE_TYPE_NAMES.contains(&type_seg.as_str())
                || type_seg.starts_with(|ch: char| ch.is_ascii_uppercase());
            if !is_type {
                return false;
            }
            qual_node = Some(q_path);
        }
    } else if c_last_seg
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::L_ANGLE)
    {
        // `<T>::method` or `<T as Trait>::method`
        qual_node = c_last_seg
            .children()
            .find(|ch| ast::Type::can_cast(ch.kind()));
    } else {
        return false;
    }

    let Some(p_arg_list) = p_method_call
        .children()
        .find(|ch| ch.kind() == SyntaxKind::ARG_LIST)
    else {
        return false;
    };
    let Some(c_arg_list) = c_call
        .children()
        .find(|ch| ch.kind() == SyntaxKind::ARG_LIST)
    else {
        return false;
    };

    let p_args: Vec<SyntaxNode> = p_arg_list
        .children()
        .filter(|n| n.kind() != SyntaxKind::ATTR)
        .collect();
    let c_args: Vec<SyntaxNode> = c_arg_list
        .children()
        .filter(|n| n.kind() != SyntaxKind::ATTR)
        .collect();
    if c_args.is_empty() {
        return false;
    }

    let c_recv_arg = &c_args[0];
    let c_rest_args = &c_args[1..];
    let mark = binds.len();

    // Match receiver: do NOT strip `&mut` unless `$recv` was already bound to the exact underlying place
    // (e.g. `let mut v = Vec::new(); Vec::push(&mut v, 1);`); for shared `&place`, unwrap shared `&`
    // only if direct match fails or receiver is `&x` on a place expression.
    let recv_hole = single_hole_name(&p_recv);
    let mut recv_matched = match_node(&p_recv, c_recv_arg, binds, mctx, depth + 1, false);
    if !recv_matched && c_recv_arg.kind() == SyntaxKind::REF_EXPR {
        let is_mut_ref = c_recv_arg
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MUT_KW);
        if let Some(inner_recv) = c_recv_arg.last_child()
            && is_place_expr(&inner_recv)
        {
            // Only allow unwrapping `&mut place` if `recv_hole` was ALREADY pre-bound in `binds`!
            let allow_unwrap = !is_mut_ref
                || recv_hole
                    .as_deref()
                    .and_then(|h| lookup_bind(binds, h))
                    .is_some();
            if allow_unwrap {
                binds.truncate(mark);
                recv_matched = match_node(&p_recv, &inner_recv, binds, mctx, depth + 1, false);
            }
        }
    }
    if !recv_matched {
        binds.truncate(mark);
        return false;
    }

    // Match remaining arguments (supporting `$$$seq` if present in `p_args`).
    let can_memoize = !slice_has_duplicate_holes(&p_args);
    let cols = c_rest_args.len() + 1;
    let mut failed = vec![false; (p_args.len() + 1) * cols];
    if !match_nodes_seq_dp(
        &c_arg_list,
        &p_args,
        c_rest_args,
        0,
        0,
        binds,
        mctx,
        depth + 1,
        can_memoize,
        &mut failed,
    ) {
        binds.truncate(mark);
        return false;
    }

    mctx.via_ufcs = true;
    if mctx.ufcs_qualifier.is_none() {
        mctx.ufcs_qualifier = qual_node;
        mctx.ufcs_receiver_hole = recv_hole;
    }
    true
}

// ============================================================================
// Closed equivalence #4: Tail `return` pair (`if C { return X; } Y`)
// ============================================================================

fn try_match_return_pair(
    p_cond: &SyntaxNode,
    p_then: &SyntaxNode,
    p_else: &SyntaxNode,
    stmt_list: &SyntaxNode,
    edition: RustEdition,
    hole_counts: &BTreeMap<String, usize>,
    hole_roles: &BTreeMap<String, BTreeSet<HoleRole>>,
) -> Option<RawMatch> {
    let block = stmt_list.parent()?;
    if !block_is_tail_of_callable(&block) {
        return None;
    }
    let children: Vec<SyntaxNode> = stmt_list
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if children.len() < 2 {
        return None;
    }

    let if_stmt = &children[children.len() - 2];
    let tail_expr = &children[children.len() - 1];

    // Trailing item MUST be a tail expression (not an `EXPR_STMT` ending in `;`).
    if !ast::Expr::can_cast(tail_expr.kind()) {
        return None;
    }

    // FORBID attributes on either statement (`T02` invariant #8)!
    if node_has_outer_attr(if_stmt) || node_has_outer_attr(tail_expr) {
        return None;
    }

    let if_node = if if_stmt.kind() == SyntaxKind::EXPR_STMT {
        let inner = if_stmt.first_child()?;
        if node_has_outer_attr(&inner) {
            return None;
        }
        inner
    } else {
        if_stmt.clone()
    };
    if if_node.kind() != SyntaxKind::IF_EXPR {
        return None;
    }

    // `if` must have NO `else` branch (`[c_cond, c_then_block]`).
    let if_parts: Vec<SyntaxNode> = if_node
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    let [c_cond, c_then_block]: [SyntaxNode; 2] = if_parts.try_into().ok()?;
    if c_then_block.kind() != SyntaxKind::BLOCK_EXPR || node_has_outer_attr(&c_then_block) {
        return None;
    }
    // Reject `unsafe`/`async`/`const`/labeled blocks.
    if c_then_block.children_with_tokens().any(|el| match el {
        NodeOrToken::Token(t) => !t.kind().is_trivia() && !is_comment_token_kind(t.kind()),
        NodeOrToken::Node(n) => n.kind() != SyntaxKind::STMT_LIST,
    }) {
        return None;
    }

    let then_stmt_list = c_then_block
        .children()
        .find(|c| c.kind() == SyntaxKind::STMT_LIST)?;
    let mut then_kids = then_stmt_list.children();
    let only_stmt = then_kids.next()?;
    if then_kids.next().is_some() || node_has_outer_attr(&only_stmt) {
        return None;
    }

    let ret_node = if only_stmt.kind() == SyntaxKind::EXPR_STMT {
        let inner = only_stmt.first_child()?;
        if node_has_outer_attr(&inner) {
            return None;
        }
        inner
    } else {
        only_stmt
    };
    if ret_node.kind() != SyntaxKind::RETURN_EXPR {
        return None;
    }
    let c_ret_val = ret_node.first_child()?;

    let mut mctx = MatchCtx::new(edition, hole_counts, hole_roles);
    let mut binds = Vec::new();
    if !match_node(p_cond, &c_cond, &mut binds, &mut mctx, 1, false)
        || !match_node(p_then, &c_ret_val, &mut binds, &mut mctx, 1, false)
        || !match_node(p_else, tail_expr, &mut binds, &mut mctx, 1, false)
    {
        return None;
    }

    let tree_range = TextRange::new(if_stmt.text_range().start(), tail_expr.text_range().end());
    let flags = scan_skeleton_flags(stmt_list, tree_range, &binds);
    Some(RawMatch {
        tree_range,
        tail_node: tail_expr.clone(),
        binds,
        via_ufcs: mctx.via_ufcs,
        ufcs_qualifier: mctx.ufcs_qualifier,
        ufcs_receiver_hole: mctx.ufcs_receiver_hole,
        via_return_pair: true,
        skeleton_flags: flags,
        downgraded_to_check: false,
        check_notes: Vec::new(),
    })
}

fn node_has_outer_attr(node: &SyntaxNode) -> bool {
    node.children().any(|c| c.kind() == SyntaxKind::ATTR)
}

// ============================================================================
// Contiguous `before.stmts` subslice matching (`T02` invariant #7)
// ============================================================================

fn match_stmts_slices_in_list(
    p_stmts: &[SyntaxNode],
    stmt_list: &SyntaxNode,
    edition: RustEdition,
    hole_counts: &BTreeMap<String, usize>,
    hole_roles: &BTreeMap<String, BTreeSet<HoleRole>>,
    out: &mut Vec<RawMatch>,
) {
    let c_stmts: Vec<SyntaxNode> = stmt_list
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if c_stmts.is_empty() || p_stmts.is_empty() {
        return;
    }

    let can_memoize = !slice_has_duplicate_holes(p_stmts);

    for start_idx in 0..c_stmts.len() {
        let rem = &c_stmts[start_idx..];
        let cols = rem.len() + 1;
        let mut failed = vec![false; (p_stmts.len() + 1) * cols];
        let mut mctx = MatchCtx::new(edition, hole_counts, hole_roles);
        let mut binds = Vec::new();

        if let Some(consumed) = match_stmts_prefix_dp(
            stmt_list,
            p_stmts,
            rem,
            0,
            0,
            &mut binds,
            &mut mctx,
            can_memoize,
            &mut failed,
        ) && consumed > 0
        {
            let end_idx = start_idx + consumed;
            let first_stmt = &c_stmts[start_idx];
            let last_stmt = &c_stmts[end_idx - 1];

            let start_offset = if consumed == 1 {
                compute_matched_node_range(FragmentKind::Stmts, "", &p_stmts[0], first_stmt)
                    .0
                    .start()
            } else {
                // Multi-statement slice: include any `#[cfg]` on the first statement so `scan_skeleton_flags`
                // detects conditional compilation across statement boundaries!
                first_stmt.text_range().start()
            };
            let tree_range = TextRange::new(start_offset, last_stmt.text_range().end());
            let flags = scan_skeleton_flags(stmt_list, tree_range, &binds);
            out.push(RawMatch {
                tree_range,
                tail_node: last_stmt.clone(),
                binds,
                via_ufcs: mctx.via_ufcs,
                ufcs_qualifier: mctx.ufcs_qualifier,
                ufcs_receiver_hole: mctx.ufcs_receiver_hole,
                via_return_pair: false,
                skeleton_flags: flags,
                downgraded_to_check: false,
                check_notes: Vec::new(),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn match_stmts_prefix_dp(
    stmt_list: &SyntaxNode,
    ps: &[SyntaxNode],
    cs: &[SyntaxNode],
    pi: usize,
    ci: usize,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    can_memoize: bool,
    failed: &mut [bool],
) -> Option<usize> {
    let cols = cs.len() + 1;
    let state_idx = pi * cols + ci;
    if can_memoize && failed[state_idx] {
        return None;
    }
    if pi == ps.len() {
        return Some(ci);
    }

    let mark = binds.len();
    if let Some(seq_name) = seq_hole_name_node(&ps[pi]) {
        for end_ci in ci..=cs.len() {
            binds.truncate(mark);
            if bind_node_seq_slice(stmt_list, &seq_name, &cs[ci..end_ci], binds)
                && let Some(total) = match_stmts_prefix_dp(
                    stmt_list,
                    ps,
                    cs,
                    pi + 1,
                    end_ci,
                    binds,
                    mctx,
                    can_memoize,
                    failed,
                )
            {
                return Some(total);
            }
        }
        binds.truncate(mark);
        if can_memoize {
            failed[state_idx] = true;
        }
        return None;
    }

    if ci < cs.len()
        && match_stmt_item(&ps[pi], &cs[ci], binds, mctx)
        && let Some(total) = match_stmts_prefix_dp(
            stmt_list,
            ps,
            cs,
            pi + 1,
            ci + 1,
            binds,
            mctx,
            can_memoize,
            failed,
        )
    {
        return Some(total);
    }

    binds.truncate(mark);
    if can_memoize {
        failed[state_idx] = true;
    }
    None
}

fn match_stmt_item(
    p_stmt: &SyntaxNode,
    c_stmt: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
) -> bool {
    //Note: inside `fn __renew_stmts() { ... }`, a trailing `$expr` without `;` is parsed as `Expr`,
    // whereas in `c_stmt` an expression statement with `;` is `EXPR_STMT` (not equivalent unless `p_stmt` also had `;`!).
    match_node(p_stmt, c_stmt, binds, mctx, 1, false)
}

// ============================================================================
// Diagnostic Structural Divergence Tracer for `cargo renew why` (`T06`)
// ============================================================================

/// Deepest structural divergence recorded when `ed_pat` fails to match `candidate` (`T06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternMismatchTrace {
    /// AST recursion depth reached before the pattern diverged from `candidate`.
    pub matched_depth: usize,
    /// Tie-breaker favoring specific token / hole-constraint reasons over generic count mismatches.
    pub detail_rank: u8,
    /// Human-readable explanation of the divergence.
    pub reason: String,
    /// Restored pattern snippet (`$hole` / `$$$seq`) at the diverging node/token.
    pub pattern_fragment: String,
    /// Candidate code snippet at the diverging node/token.
    pub candidate_fragment: String,
}

impl PatternMismatchTrace {
    fn score(&self) -> (usize, u8) {
        (self.matched_depth, self.detail_rank)
    }
}

struct TraceRecorder {
    best: Option<PatternMismatchTrace>,
}

impl TraceRecorder {
    fn new() -> Self {
        Self { best: None }
    }

    fn record(&mut self, trace: PatternMismatchTrace) {
        let replace = match &self.best {
            None => true,
            Some(prev) => trace.score() > prev.score(),
        };
        if replace {
            self.best = Some(trace);
        }
    }
}

/// Traces why `ed_pat` did not structurally match `candidate` (used only by `cargo renew why`,
/// keeping the fast `match_edition_pattern` scan path completely untouched).
///
/// Returns `None` if `ed_pat` *does* structurally match `candidate`.
pub fn trace_edition_pattern_mismatch(
    ed_pat: &EditionPattern,
    pattern_kind: FragmentKind,
    raw_pattern_src: &str,
    edition: RustEdition,
    hole_counts: &BTreeMap<String, usize>,
    candidate: &SyntaxNode,
) -> Option<PatternMismatchTrace> {
    if !match_edition_pattern(
        ed_pat,
        pattern_kind,
        raw_pattern_src,
        edition,
        hole_counts,
        candidate,
    )
    .is_empty()
    {
        return None;
    }

    let mut rec = TraceRecorder::new();
    match &ed_pat.shape {
        CompiledShape::Node(shared_root) => {
            let p_root = shared_root.to_node();
            let can_try_direct = candidate.kind() == ed_pat.root_kind
                || (ed_pat.root_kind == SyntaxKind::METHOD_CALL_EXPR
                    && candidate.kind() == SyntaxKind::CALL_EXPR);
            if can_try_direct {
                let mut mctx = MatchCtx::new(edition, hole_counts, &ed_pat.hole_roles);
                let mut binds = Vec::new();
                let _ = trace_node(&p_root, candidate, &mut binds, &mut mctx, 0, true, &mut rec);
            } else {
                rec.record(PatternMismatchTrace {
                    matched_depth: 0,
                    detail_rank: 1,
                    reason: format!(
                        "expected AST node kind `{:?}`, found `{:?}`",
                        ed_pat.root_kind,
                        candidate.kind()
                    ),
                    pattern_fragment: compact_pattern_preview(&p_root.text().to_string()),
                    candidate_fragment: compact_code_preview(&candidate.text().to_string()),
                });
            }
        }
        CompiledShape::Stmts(shared_stmts) => {
            let p_stmts: Vec<SyntaxNode> = shared_stmts.iter().map(|s| s.to_node()).collect();
            if candidate.kind() != SyntaxKind::STMT_LIST {
                rec.record(PatternMismatchTrace {
                    matched_depth: 0,
                    detail_rank: 1,
                    reason: format!(
                        "statement-sequence pattern expects `STMT_LIST` block, found `{:?}`",
                        candidate.kind()
                    ),
                    pattern_fragment: compact_pattern_preview(raw_pattern_src),
                    candidate_fragment: compact_code_preview(&candidate.text().to_string()),
                });
            } else {
                let c_stmts: Vec<SyntaxNode> = candidate
                    .children()
                    .filter(|c| c.kind() != SyntaxKind::ATTR)
                    .collect();
                if c_stmts.is_empty() {
                    rec.record(PatternMismatchTrace {
                        matched_depth: 1,
                        detail_rank: 1,
                        reason: format!(
                            "block has 0 statements, expected {} statement(s)",
                            p_stmts.len()
                        ),
                        pattern_fragment: compact_pattern_preview(raw_pattern_src),
                        candidate_fragment: compact_code_preview(&candidate.text().to_string()),
                    });
                } else {
                    for start_idx in 0..c_stmts.len() {
                        let rem = &c_stmts[start_idx..];
                        let mut mctx = MatchCtx::new(edition, hole_counts, &ed_pat.hole_roles);
                        let mut binds = Vec::new();
                        trace_stmt_slice(&p_stmts, rem, &mut binds, &mut mctx, &mut rec);
                    }
                }
            }
        }
    }

    rec.best
}

fn trace_stmt_slice(
    p_stmts: &[SyntaxNode],
    c_stmts: &[SyntaxNode],
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    rec: &mut TraceRecorder,
) {
    for (idx, p_stmt) in p_stmts.iter().enumerate() {
        if seq_hole_name_node(p_stmt).is_some() {
            // Sequence hole can consume 0..; trace remaining fixed statements if any.
            if idx + 1 < p_stmts.len() && idx < c_stmts.len() {
                let _ = trace_node(&p_stmts[idx + 1], &c_stmts[idx], binds, mctx, 1, false, rec);
            }
            return;
        }
        if idx >= c_stmts.len() {
            rec.record(PatternMismatchTrace {
                matched_depth: 1 + idx,
                detail_rank: 1,
                reason: format!(
                    "expected at least {} statement(s), found {}",
                    p_stmts.len(),
                    c_stmts.len()
                ),
                pattern_fragment: compact_pattern_preview(&p_stmt.text().to_string()),
                candidate_fragment: "<end of block>".to_string(),
            });
            return;
        }
        if !trace_node(p_stmt, &c_stmts[idx], binds, mctx, 1 + idx, false, rec) {
            return;
        }
    }
}

fn trace_node(
    p: &SyntaxNode,
    c: &SyntaxNode,
    binds: &mut Binds,
    mctx: &mut MatchCtx<'_>,
    depth: usize,
    is_root: bool,
    rec: &mut TraceRecorder,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }

    let p_unwrapped = unwrap_equiv_expr(p, true);
    let c_unwrapped = if is_root {
        c.clone()
    } else {
        unwrap_equiv_expr(c, false)
    };
    let p = &p_unwrapped;
    let c = &c_unwrapped;

    if let Some(hole_name) = single_hole_name(p) {
        return trace_bind_single_hole(&hole_name, p, c, binds, mctx, depth, rec);
    }

    if p.kind() == SyntaxKind::PATH
        && c.kind() == SyntaxKind::PATH
        && let Some((hole_name, p_gen_args)) = extract_path_generic_head_hole(p)
    {
        if match_path_generic_head(&hole_name, &p_gen_args, c, binds, mctx, depth) {
            return true;
        }
        rec.record(PatternMismatchTrace {
            matched_depth: depth + 1,
            detail_rank: 2,
            reason: format!(
                "qualified generic path `${hole_name}<...>` did not match `{}`",
                compact_code_preview(&c.text().to_string())
            ),
            pattern_fragment: compact_pattern_preview(&p.text().to_string()),
            candidate_fragment: compact_code_preview(&c.text().to_string()),
        });
        return false;
    }

    if p.kind() == SyntaxKind::METHOD_CALL_EXPR && c.kind() == SyntaxKind::CALL_EXPR {
        if try_match_ufcs(p, c, binds, mctx, depth) {
            return true;
        }
        trace_ufcs_mismatch(p, c, depth, rec);
        return false;
    }

    if p.kind() != c.kind() {
        rec.record(PatternMismatchTrace {
            matched_depth: depth,
            detail_rank: 2,
            reason: format!(
                "expected AST node kind `{:?}`, found `{:?}`",
                p.kind(),
                c.kind()
            ),
            pattern_fragment: compact_pattern_preview(&p.text().to_string()),
            candidate_fragment: compact_code_preview(&c.text().to_string()),
        });
        return false;
    }

    if p.kind() == SyntaxKind::ARRAY_EXPR {
        let p_semi = p
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::SEMICOLON);
        let c_semi = c
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::SEMICOLON);
        if p_semi != c_semi {
            rec.record(PatternMismatchTrace {
                matched_depth: depth + 1,
                detail_rank: 3,
                reason: if p_semi {
                    "expected repeat array `[val; N]`, found element-list array `[...]`".to_string()
                } else {
                    "expected element-list array `[...]`, found repeat array `[val; N]`".to_string()
                },
                pattern_fragment: compact_pattern_preview(&p.text().to_string()),
                candidate_fragment: compact_code_preview(&c.text().to_string()),
            });
            return false;
        }
    }

    if p.kind() == SyntaxKind::MATCH_ARM_LIST {
        if match_arm_list(p, c, binds, mctx, depth) {
            return true;
        }
        let p_arms: Vec<SyntaxNode> = p
            .children()
            .filter(|ch| ch.kind() == SyntaxKind::MATCH_ARM)
            .collect();
        let c_arms: Vec<SyntaxNode> = c
            .children()
            .filter(|ch| ch.kind() == SyntaxKind::MATCH_ARM)
            .collect();
        if p_arms.len() != c_arms.len() {
            rec.record(PatternMismatchTrace {
                matched_depth: depth + 1,
                detail_rank: 2,
                reason: format!(
                    "expected {} match arm(s), found {}",
                    p_arms.len(),
                    c_arms.len()
                ),
                pattern_fragment: compact_pattern_preview(&p.text().to_string()),
                candidate_fragment: compact_code_preview(&c.text().to_string()),
            });
        } else {
            for (pa, ca) in p_arms.iter().zip(c_arms.iter()) {
                let mut tmp_binds = binds.clone();
                if !trace_node(pa, ca, &mut tmp_binds, mctx, depth + 1, false, rec) {
                    break;
                }
            }
        }
        return false;
    }

    if p.kind() == SyntaxKind::TOKEN_TREE {
        if match_token_tree(p, c, binds, mctx, depth) {
            return true;
        }
        let p_open = p.first_token().map(|t| t.text().to_string());
        let c_open = c.first_token().map(|t| t.text().to_string());
        let reason = if p_open != c_open {
            format!(
                "token-tree delimiter mismatch (expected `{}` vs found `{}`)",
                p_open.unwrap_or_default(),
                c_open.unwrap_or_default()
            )
        } else {
            "macro/attribute token-tree arguments did not match pattern".to_string()
        };
        rec.record(PatternMismatchTrace {
            matched_depth: depth + 1,
            detail_rank: 2,
            reason,
            pattern_fragment: compact_pattern_preview(&p.text().to_string()),
            candidate_fragment: compact_code_preview(&c.text().to_string()),
        });
        return false;
    }

    if is_seq_capable_list_kind(p.kind())
        && p.children().any(|ch| seq_hole_name_node(&ch).is_some())
    {
        if match_node_list_with_seq(p, c, binds, mctx, depth) {
            return true;
        }
        rec.record(PatternMismatchTrace {
            matched_depth: depth + 1,
            detail_rank: 2,
            reason: format!(
                "elements inside `{:?}` did not match sequence pattern",
                p.kind()
            ),
            pattern_fragment: compact_pattern_preview(&p.text().to_string()),
            candidate_fragment: compact_code_preview(&c.text().to_string()),
        });
        return false;
    }

    let p_has_attr = p.children().any(|ch| ch.kind() == SyntaxKind::ATTR);
    let p_has_vis = p.children().any(|ch| ch.kind() == SyntaxKind::VISIBILITY);

    let filter_el = |el: SyntaxElement| -> Option<SyntaxElement> {
        if is_noise_kind(el.kind()) {
            return None;
        }
        if let NodeOrToken::Node(ref n) = el {
            if n.kind() == SyntaxKind::ATTR && !p_has_attr {
                return None;
            }
            if n.kind() == SyntaxKind::VISIBILITY && !p_has_vis {
                return None;
            }
        }
        if let NodeOrToken::Token(ref t) = el
            && t.kind() == SyntaxKind::COMMA
            && matches!(
                p.kind(),
                SyntaxKind::MATCH_ARM
                    | SyntaxKind::ARG_LIST
                    | SyntaxKind::PARAM_LIST
                    | SyntaxKind::RECORD_EXPR_FIELD_LIST
                    | SyntaxKind::RECORD_PAT_FIELD_LIST
                    | SyntaxKind::GENERIC_ARG_LIST
            )
        {
            return None;
        }
        Some(el)
    };

    let ps: Vec<SyntaxElement> = p.children_with_tokens().filter_map(filter_el).collect();
    let mut cs: Vec<SyntaxElement> = c.children_with_tokens().filter_map(filter_el).collect();

    if matches!(p.kind(), SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR)
        && ps.len() >= 4
        && cs.len() == ps.len() + 1
        && cs
            .get(cs.len().saturating_sub(2))
            .is_some_and(|e| e.kind() == SyntaxKind::COMMA)
    {
        cs.remove(cs.len() - 2);
    }

    // Walk matching prefix elements first so an earlier token/method mismatch (e.g. `.map_or` vs `.unwrap_or`)
    // is recorded at a deeper/higher rank than a trailing child-count difference!
    let mark = binds.len();
    let common_len = ps.len().min(cs.len());
    for i in 0..common_len {
        match (&ps[i], &cs[i]) {
            (NodeOrToken::Node(pn), NodeOrToken::Node(cn)) => {
                if !trace_node(pn, cn, binds, mctx, depth + 1, false, rec) {
                    binds.truncate(mark);
                    return false;
                }
            }
            (NodeOrToken::Token(pt), NodeOrToken::Token(ct)) => {
                if !tokens_match(pt, ct) {
                    let p_disp = restore_pattern_placeholders(pt.text());
                    rec.record(PatternMismatchTrace {
                        matched_depth: depth + 1,
                        detail_rank: 4,
                        reason: format!(
                            "expected token `{p_disp}` (`{:?}`), found `{}` (`{:?}`)",
                            pt.kind(),
                            ct.text(),
                            ct.kind()
                        ),
                        pattern_fragment: compact_pattern_preview(&p.text().to_string()),
                        candidate_fragment: compact_code_preview(&c.text().to_string()),
                    });
                    binds.truncate(mark);
                    return false;
                }
            }
            (pe, ce) => {
                let p_disp = compact_pattern_preview(&pe.to_string());
                let c_disp = compact_code_preview(&ce.to_string());
                rec.record(PatternMismatchTrace {
                    matched_depth: depth + 1,
                    detail_rank: 3,
                    reason: format!(
                        "expected `{:?}` (`{p_disp}`), found `{:?}` (`{c_disp}`)",
                        pe.kind(),
                        ce.kind()
                    ),
                    pattern_fragment: compact_pattern_preview(&p.text().to_string()),
                    candidate_fragment: compact_code_preview(&c.text().to_string()),
                });
                binds.truncate(mark);
                return false;
            }
        }
    }

    if ps.len() != cs.len() {
        binds.truncate(mark);
        let reason = if p.kind() == SyntaxKind::ARG_LIST {
            let p_arg_cnt = p
                .children()
                .filter(|n| n.kind() != SyntaxKind::ATTR)
                .count();
            let c_arg_cnt = c
                .children()
                .filter(|n| n.kind() != SyntaxKind::ATTR)
                .count();
            format!("expected {p_arg_cnt} argument(s) in `ARG_LIST`, found {c_arg_cnt}")
        } else {
            format!(
                "expected {} child element(s) in `{:?}`, found {}",
                ps.len(),
                p.kind(),
                cs.len()
            )
        };
        rec.record(PatternMismatchTrace {
            matched_depth: depth + 1,
            detail_rank: 2,
            reason,
            pattern_fragment: compact_pattern_preview(&p.text().to_string()),
            candidate_fragment: compact_code_preview(&c.text().to_string()),
        });
        return false;
    }

    true
}

fn trace_bind_single_hole(
    hole_name: &str,
    p_hole_node: &SyntaxNode,
    c: &SyntaxNode,
    binds: &mut Binds,
    mctx: &MatchCtx<'_>,
    depth: usize,
    rec: &mut TraceRecorder,
) -> bool {
    if bind_single_hole(hole_name, p_hole_node, c, None, binds, mctx) {
        return true;
    }

    let p_is_pat = ast::Pat::can_cast(p_hole_node.kind());
    let p_is_expr = ast::Expr::can_cast(p_hole_node.kind());
    let p_is_type = ast::Type::can_cast(p_hole_node.kind());

    let c_snip = compact_code_preview(&c.text().to_string());
    let reason = if p_is_pat && !ast::Pat::can_cast(c.kind()) {
        format!(
            "placeholder `${hole_name}` expects a pattern (`Pat`), found `{:?}`",
            c.kind()
        )
    } else if p_is_expr && !ast::Expr::can_cast(c.kind()) {
        format!(
            "placeholder `${hole_name}` expects an expression (`Expr`), found `{:?}`",
            c.kind()
        )
    } else if p_is_type && !ast::Type::can_cast(c.kind()) {
        format!(
            "placeholder `${hole_name}` expects a type (`Type`), found `{:?}`",
            c.kind()
        )
    } else if p_is_pat
        && mctx.hole_bridges_pat_and_expr(hole_name)
        && !is_syntactically_safe_pat_for_expr(c)
    {
        format!(
            "placeholder `${hole_name}` bridges pattern and expression positions, so pattern must be a plain non-constant identifier binding (found `{c_snip}`)"
        )
    } else if p_is_expr
        && mctx.hole_is_repeated_expr(hole_name)
        && !(is_pure_value_expr(c) || is_place_expr(c))
    {
        format!(
            "repeated placeholder `${hole_name}` requires a pure value or place expression without side effects (found `{c_snip}`)"
        )
    } else if let Some(existing) = lookup_bind(binds, hole_name) {
        let cand_norm = canonical_bound_tokens(c, p_is_pat);
        format!(
            "repeated placeholder `${hole_name}` bound earlier to `{}` conflicted with `{cand_norm}`",
            existing.norm_text()
        )
    } else {
        format!("placeholder `${hole_name}` could not bind `{c_snip}`")
    };

    rec.record(PatternMismatchTrace {
        matched_depth: depth + 1,
        detail_rank: 4,
        reason,
        pattern_fragment: format!("${hole_name}"),
        candidate_fragment: c_snip,
    });
    false
}

fn trace_ufcs_mismatch(
    p_method_call: &SyntaxNode,
    c_call: &SyntaxNode,
    depth: usize,
    rec: &mut TraceRecorder,
) {
    let p_method = p_method_call
        .children()
        .find(|ch| ch.kind() == SyntaxKind::NAME_REF)
        .map(|nr| restore_pattern_placeholders(&nr.text().to_string()))
        .unwrap_or_default();
    let c_callee = c_call
        .first_child()
        .map(|n| compact_code_preview(&n.text().to_string()))
        .unwrap_or_default();
    rec.record(PatternMismatchTrace {
        matched_depth: depth + 1,
        detail_rank: 2,
        reason: format!(
            "method-call pattern `.{p_method}(...)` did not match call expression `{c_callee}(...)` (neither direct `METHOD_CALL_EXPR` nor matching `Type::{p_method}(recv, ...)` UFCS)"
        ),
        pattern_fragment: compact_pattern_preview(&p_method_call.text().to_string()),
        candidate_fragment: compact_code_preview(&c_call.text().to_string()),
    });
}

/// Restores internal `__renew_ph_foo` / `__renew_phs_bar` tokens back to `$foo` / `$$$bar` for diagnostics.
pub fn restore_pattern_placeholders(s: &str) -> String {
    let mut out = s.replace(crate::template::SEQ_HOLE_PREFIX, "$$$");
    out = out.replace(crate::template::SINGLE_HOLE_PREFIX, "$");
    out
}

fn compact_pattern_preview(s: &str) -> String {
    compact_code_preview(&restore_pattern_placeholders(s))
}

fn compact_code_preview(s: &str) -> String {
    let collapsed: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= 80 {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(77).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{parse_source_file, walk_bounded_preorder};
    use crate::template::CompiledPattern;

    fn run_pattern_on_src(kind: FragmentKind, pat_src: &str, code: &str) -> Vec<RawMatch> {
        let pat = CompiledPattern::compile(kind, pat_src, None).unwrap();
        let ed = RustEdition::Edition2024;
        let ed_pat = pat.for_edition(ed).unwrap();
        let parsed = parse_source_file(code, ed);
        let mut hits = Vec::new();
        walk_bounded_preorder(&parsed.root, MAX_AST_DEPTH, |node, _| {
            hits.extend(match_edition_pattern(
                ed_pat,
                kind,
                pat_src,
                ed,
                &pat.hole_counts,
                node,
            ));
        });
        hits
    }

    #[test]
    fn path_qualifier_excludes_generic_arg_list() {
        let code = "static X: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();";
        let hits = run_pattern_on_src(FragmentKind::Path, "$l<$t>", code);
        assert_eq!(hits.len(), 2);
        let l0 = lookup_bind(&hits[0].binds, "l").unwrap();
        let qr0 = l0.qualifier_range().unwrap();
        assert_eq!(
            &code[usize::from(qr0.start())..usize::from(qr0.end())],
            "std::sync::OnceLock"
        );
        let t0 = lookup_bind(&hits[0].binds, "t").unwrap();
        assert_eq!(t0.norm_text(), "Vec < u8 >");

        let l1 = lookup_bind(&hits[1].binds, "l").unwrap();
        let qr1 = l1.qualifier_range().unwrap();
        assert_eq!(
            &code[usize::from(qr1.start())..usize::from(qr1.end())],
            "Vec"
        );
        let t1 = lookup_bind(&hits[1].binds, "t").unwrap();
        assert_eq!(t1.norm_text(), "u8");
    }

    #[test]
    fn attr_pattern_matches_both_plain_attr_and_cfg_attr_nested_meta() {
        let code = r#"
#[allow(dead_code)]
#[cfg_attr(unix, allow(unused_variables))]
fn demo() {}
"#;
        let hits = run_pattern_on_src(FragmentKind::Attr, "allow($lint)", code);
        assert_eq!(hits.len(), 2);
        assert_eq!(
            lookup_bind(&hits[0].binds, "lint").unwrap().norm_text(),
            "dead_code"
        );
        assert_eq!(
            lookup_bind(&hits[1].binds, "lint").unwrap().norm_text(),
            "unused_variables"
        );
    }

    #[test]
    fn pat_expr_binding_rejects_consts_and_normalizes_mut() {
        let code = r#"
fn test(opt: Option<i32>) {
    let _ = opt.map(|mut x| x);
    let _ = opt.map(|None| None);
    let _ = opt.map(|ref x| x);
}
"#;
        let hits = run_pattern_on_src(FragmentKind::Expr, "$o.map(|$x| $x)", code);
        // Only `|mut x| x` is a genuine value-preserving identity binding!
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn match_arm_permutation_requires_disjoint_unguarded_arms() {
        let code = r#"
fn a(o: Option<i32>) -> Result<i32, &'static str> {
    match o {
        None => Err("missing"),
        Some(v) => Ok(v),
    }
}
fn b(o: Option<i32>) -> Result<i32, &'static str> {
    match o {
        Some(v) if v > 0 => Ok(v),
        _ => Err("missing"),
    }
}
"#;
        let hits = run_pattern_on_src(
            FragmentKind::Expr,
            "match $o { Some($v) => Ok($v), None => Err($e) }",
            code,
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ufcs_accepts_types_and_rejects_modules() {
        let code = r#"
fn test(s: &str) {
    let _ = str::trim_start_matches(s, 'a');
    let _ = util::trim_start_matches(s, 'a');
}
"#;
        let hits = run_pattern_on_src(FragmentKind::Expr, "$s.trim_start_matches($p)", code);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].via_ufcs);
    }

    #[test]
    fn return_pair_forbids_attributes_and_non_tail_blocks() {
        let code = r#"
fn ok_tail(c: bool) -> Result<(), u32> {
    if c { return Err(1); }
    Ok(())
}
fn attr_stmt(c: bool) -> Result<(), u32> {
    #[cfg(unix)]
    if c { return Err(1); }
    Ok(())
}
fn mid_block(c: bool) -> Result<(), u32> {
    let _ = {
        if c { return Err(1); }
        Ok::<(), u32>(())
    };
    Ok(())
}
"#;
        let hits = run_pattern_on_src(
            FragmentKind::Expr,
            "if $c { Err($e) } else { Ok(()) }",
            code,
        );
        assert_eq!(hits.len(), 1);
        assert!(hits[0].via_return_pair);
    }

    #[test]
    fn seq_matching_is_memoized_on_long_lists() {
        let args = (0..80)
            .map(|i| format!("x{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let code = format!("fn f() {{ call({args}); }}");
        let hits = run_pattern_on_src(FragmentKind::Expr, "call($$$a, not_present, $$$b)", &code);
        assert!(hits.is_empty());

        let hits_ok = run_pattern_on_src(FragmentKind::Expr, "call(x0, $$$mid, x79)", &code);
        assert_eq!(hits_ok.len(), 1);
        let mid = lookup_bind(&hits_ok[0].binds, "mid").unwrap();
        assert!(mid.norm_text().starts_with("x1 , x2"));
    }

    #[test]
    fn macro_call_matches_any_outer_delimiter_and_preserves_trailing_semicolon() {
        let code = r#"
fn check_mac(xs: &[u8]) {
    debug_assert![matches!(xs.first(), Some(_))];
}
"#;
        let hits = run_pattern_on_src(FragmentKind::Macro, "debug_assert!(matches!($$$a))", code);
        assert_eq!(hits.len(), 1);
        let matched =
            &code[usize::from(hits[0].tree_range.start())..usize::from(hits[0].tree_range.end())];
        assert_eq!(matched, "debug_assert![matches!(xs.first(), Some(_))]");
    }

    #[test]
    fn angle_bracket_type_ufcs_matches_method_pattern() {
        let code = r#"
fn check_ufcs(items: &[u32]) {
    let _ = <[u32]>::chunks(items, 4);
}
"#;
        let hits = run_pattern_on_src(FragmentKind::Expr, "$s.chunks($n)", code);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].via_ufcs);
    }
}
