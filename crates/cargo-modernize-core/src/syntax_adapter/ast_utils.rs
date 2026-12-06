//! Zero-allocation structural AST navigation and control-flow helpers for Rust rules.

use super::{
    AstNode, LexedBuffer, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, SyntaxToken, TextRange,
    ast, is_comment_token_kind, is_noise_kind, non_noise_tokens, strip_plain_parens,
    strip_raw_ident,
};
use ast::HasName;

/// Computes `node.text_range()` excluding leading outer attributes, doc comments, and trivia.
pub(crate) fn non_attr_range(node: &SyntaxNode) -> TextRange {
    let mut cur = node.clone();
    let end = node.text_range().end();
    let start = loop {
        let mut next_node = None;
        let mut found_start = None;
        for el in cur.children_with_tokens() {
            match el {
                NodeOrToken::Node(ref n)
                    if matches!(n.kind(), SyntaxKind::ATTR | SyntaxKind::DOC_COMMENT) =>
                {
                    continue;
                }
                NodeOrToken::Token(ref t) if is_noise_kind(t.kind()) => continue,
                NodeOrToken::Node(n) => {
                    next_node = Some(n);
                    break;
                }
                NodeOrToken::Token(t) => {
                    found_start = Some(t.text_range().start());
                    break;
                }
            }
        }
        if let Some(s) = found_start {
            break s;
        }
        match next_node {
            Some(n) => cur = n,
            None => break node.text_range().start(),
        }
    };
    TextRange::new(start.min(end), end)
}

/// Clips `child.text_range()` to start no earlier than `outer_span.start()` so leading outer
/// attributes attached by `ra_ap_parser` to a leftmost operand (and already excluded from
/// `outer_span = non_attr_range(outer)`) are not duplicated into replacements. Interior
/// attributes whose ranges start inside `outer_span` remain untouched.
#[inline]
pub(crate) fn range_within_outer(outer_span: TextRange, child: &SyntaxNode) -> TextRange {
    let r = child.text_range();
    if r.start() < outer_span.start() {
        TextRange::new(outer_span.start().min(r.end()), r.end())
    } else {
        r
    }
}

/// Unwraps outer `PAREN_EXPR` wrappers that carry no attributes or comments.
#[inline]
pub(crate) fn peel_parens(node: &SyntaxNode) -> SyntaxNode {
    strip_plain_parens(node)
}

/// Returns the first token inside a direct `SyntaxKind::NAME` child node, if present.
#[inline]
pub(crate) fn child_name_token(node: &SyntaxNode) -> Option<SyntaxToken> {
    node.children()
        .find(|c| c.kind() == SyntaxKind::NAME)
        .and_then(|n| n.first_token())
}

/// Extracts the normalized identifier text (`r#ident` -> `ident`) of a direct `NAME` child.
#[inline]
pub(crate) fn child_name_ident(node: &SyntaxNode) -> Option<String> {
    child_name_token(node).map(|t| strip_raw_ident(t.text()).to_string())
}

/// Returns the `StmtList` of a modifier-free, label-free, attribute-free `BlockExpr` (allowing
/// comments inside the block; callers decide whether comments would be dropped).
pub(crate) fn plain_block_stmt_list(block: &ast::BlockExpr) -> Option<ast::StmtList> {
    let is_plain = block.syntax().children_with_tokens().all(|el| match el {
        NodeOrToken::Token(t) => t.kind().is_trivia(),
        NodeOrToken::Node(sub) => sub.kind() == SyntaxKind::STMT_LIST,
    });
    if !is_plain {
        return None;
    }
    let stmt_list = block.stmt_list()?;
    if stmt_list
        .syntax()
        .children()
        .any(|c| c.kind() == SyntaxKind::ATTR)
    {
        return None;
    }
    Some(stmt_list)
}

/// Returns `true` when `node` contains any comment token (`//`, `/*`, or doc comment).
pub(crate) fn has_any_comment(node: &SyntaxNode) -> bool {
    node.descendants_with_tokens()
        .any(|el| matches!(el, NodeOrToken::Token(ref t) if is_comment_token_kind(t.kind())))
}

/// Returns `true` when `node` contains any comment token whose range is NOT contained inside any
/// range in `kept_ranges`.
pub(crate) fn has_comment_outside(node: &SyntaxNode, kept_ranges: &[TextRange]) -> bool {
    has_comment_outside_in_span(node, node.text_range(), kept_ranges)
}

/// Returns `true` when `node` contains any comment token overlapping `span` whose range is NOT
/// contained inside any range in `kept_ranges`.
pub(crate) fn has_comment_outside_in_span(
    node: &SyntaxNode,
    span: TextRange,
    kept_ranges: &[TextRange],
) -> bool {
    node.descendants_with_tokens().any(|el| {
        let NodeOrToken::Token(t) = el else {
            return false;
        };
        if !is_comment_token_kind(t.kind()) {
            return false;
        }
        let tr = t.text_range();
        if tr.end() <= span.start() || tr.start() >= span.end() {
            return false;
        }
        !kept_ranges
            .iter()
            .any(|kept| kept.start() <= tr.start() && tr.end() <= kept.end())
    })
}

/// Extracts the interior source text between the outer delimiters (`(...)`, `[...]`, `{...}`) of a
/// `MacroCall`'s token tree.
pub(crate) fn macro_tt_interior(mc: &ast::MacroCall) -> Option<String> {
    let raw = mc.token_tree()?.syntax().text().to_string();
    if raw.len() < 2 {
        return None;
    }
    let valid_delims = (raw.starts_with('(') && raw.ends_with(')'))
        || (raw.starts_with('[') && raw.ends_with(']'))
        || (raw.starts_with('{') && raw.ends_with('}'));
    valid_delims.then(|| raw[1..raw.len() - 1].to_string())
}

/// Matches a qualified path expression `qual::leaf` (peeling outer plain parens), returning
/// `(qualifier_path, final_segment, leaf_ident_token)`.
pub(crate) fn match_qualified_path_expr(
    expr: &SyntaxNode,
) -> Option<(ast::Path, ast::PathSegment, SyntaxToken)> {
    let (path, seg, leaf) = match_path_expr_leaf(expr)?;
    let qual = path.qualifier()?;
    Some((qual, seg, leaf))
}

/// Extracts `(path, final_segment, leaf_ident_token)` from any `PATH_EXPR` (peeling outer parens).
pub(crate) fn match_path_expr_leaf(
    expr: &SyntaxNode,
) -> Option<(ast::Path, ast::PathSegment, SyntaxToken)> {
    let pe = ast::PathExpr::cast(strip_plain_parens(expr))?;
    let path = pe.path()?;
    let seg = path.segment()?;
    let leaf = seg.name_ref()?.ident_token()?;
    Some((path, seg, leaf))
}

/// Unwraps plain `(expr)` and modifier-free, attr-free, single-tail `{ expr }` blocks.
/// Comments inside the block are still tracked by `scan_skeleton_flags` to cap `Applicability`.
pub(crate) fn peel_blocks_and_parens(node: &SyntaxNode) -> SyntaxNode {
    let mut curr = strip_plain_parens(node);
    while let Some(block) = ast::BlockExpr::cast(curr.clone()) {
        let Some(stmt_list) = plain_block_stmt_list(&block) else {
            break;
        };
        let mut children = stmt_list.syntax().children();
        let Some(only) = children.next() else {
            break;
        };
        if children.next().is_some()
            || !ast::Expr::can_cast(only.kind())
            || only.children().any(|c| c.kind() == SyntaxKind::ATTR)
        {
            break;
        }
        curr = strip_plain_parens(&only);
    }
    curr
}

/// Compares a `PATH`, `PATH_EXPR`, `PATH_TYPE`, `PATH_PAT`, or `NAME_REF` against `expected`
/// segment names (`&["std", "io", "stdout"]` or `&["Ok"]`) with zero heap allocation.
pub(crate) fn path_eq_segments(node: &SyntaxNode, expected: &[&str]) -> bool {
    if expected.is_empty() {
        return false;
    }
    let mut seg_idx = 0usize;
    let mut expect_ident = true;
    for el in node.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        if is_noise_kind(tok.kind()) {
            continue;
        }
        if expect_ident {
            if tok.kind() != SyntaxKind::IDENT {
                return false;
            }
            if seg_idx >= expected.len() || strip_raw_ident(tok.text()) != expected[seg_idx] {
                return false;
            }
            seg_idx += 1;
            expect_ident = false;
        } else if tok.kind() == SyntaxKind::COLON2 {
            expect_ident = true;
        } else {
            return false;
        }
    }
    !expect_ident && seg_idx == expected.len()
}

/// Extracts `(callee_expr, args)` from a `CALL_EXPR` node (peeling outer plain parens).
pub(crate) fn match_call(node: &SyntaxNode) -> Option<(SyntaxNode, Vec<SyntaxNode>)> {
    use ra_ap_syntax::ast::HasArgList;
    let stripped = strip_plain_parens(node);
    let call = ast::CallExpr::cast(stripped)?;
    let callee = call.expr()?.syntax().clone();
    let args = call
        .arg_list()?
        .args()
        .map(|a| a.syntax().clone())
        .collect();
    Some((callee, args))
}

/// Extracts `(receiver_expr, method_ident_token, args)` from a `METHOD_CALL_EXPR` node.
pub(crate) fn match_method_call(
    node: &SyntaxNode,
) -> Option<(SyntaxNode, SyntaxToken, Vec<SyntaxNode>)> {
    use ra_ap_syntax::ast::HasArgList;
    let stripped = strip_plain_parens(node);
    let mc = ast::MethodCallExpr::cast(stripped)?;
    let recv = mc.receiver()?.syntax().clone();
    let name_tok = mc.name_ref()?.ident_token()?;
    let args = mc.arg_list()?.args().map(|a| a.syntax().clone()).collect();
    Some((recv, name_tok, args))
}

/// Fast zero-allocation pre-check variant of `match_method_call`: checks the normalized method
/// name against `allowed` BEFORE inspecting the receiver or allocating the argument `Vec`.
pub(crate) fn match_method_call_if_name(
    node: &SyntaxNode,
    allowed: &[&str],
) -> Option<(SyntaxNode, SyntaxToken, Vec<SyntaxNode>)> {
    use ra_ap_syntax::ast::HasArgList;
    let stripped = strip_plain_parens(node);
    let mc = ast::MethodCallExpr::cast(stripped)?;
    let name_tok = mc.name_ref()?.ident_token()?;
    if !allowed.contains(&strip_raw_ident(name_tok.text())) {
        return None;
    }
    let recv = mc.receiver()?.syntax().clone();
    let args = mc.arg_list()?.args().map(|a| a.syntax().clone()).collect();
    Some((recv, name_tok, args))
}

/// Extracts `(pat, body_expr)` pairs for every arm of a `MATCH_EXPR`, returning `None` if any
/// arm carries an outer attribute (`#[cfg]`) or a `MATCH_GUARD` (`if cond`).
pub(crate) fn unguarded_match_arms(
    match_expr: &SyntaxNode,
) -> Option<Vec<(SyntaxNode, SyntaxNode)>> {
    let arm_list = match_expr
        .children()
        .find(|c| c.kind() == SyntaxKind::MATCH_ARM_LIST)?;
    let mut out = Vec::new();
    for arm in arm_list
        .children()
        .filter(|c| c.kind() == SyntaxKind::MATCH_ARM)
    {
        if arm
            .children()
            .any(|c| matches!(c.kind(), SyntaxKind::ATTR | SyntaxKind::MATCH_GUARD))
        {
            return None;
        }
        let pat = arm.children().find(|c| ast::Pat::can_cast(c.kind()))?;
        let val = arm.children().find(|c| ast::Expr::can_cast(c.kind()))?;
        out.push((pat, val));
    }
    Some(out)
}

/// Returns `true` when evaluating `expr` unconditionally diverges from the enclosing block/function
/// (`return`, `become`, unscoped `break`/`continue`, or standard diverging panic macro), while
/// treating nested `CLOSURE_EXPR`, `FN`, and `async`/`try`/`const`/`gen` `BLOCK_EXPR`s as boundaries.
pub(crate) fn expr_diverges(expr: &SyntaxNode) -> bool {
    let stripped = strip_plain_parens(expr);
    if is_callable_or_isolated_block(&stripped) {
        return false;
    }
    expr_diverges_rec(&stripped, false)
}

fn is_callable_or_isolated_block(node: &SyntaxNode) -> bool {
    match node.kind() {
        SyntaxKind::CLOSURE_EXPR | SyntaxKind::FN => true,
        SyntaxKind::BLOCK_EXPR => node.children_with_tokens().any(|e| {
            matches!(
                e.kind(),
                SyntaxKind::ASYNC_KW
                    | SyntaxKind::TRY_KW
                    | SyntaxKind::CONST_KW
                    | SyntaxKind::GEN_KW
            )
        }),
        _ => false,
    }
}

fn is_diverging_std_macro(node: &SyntaxNode) -> bool {
    if node.kind() != SyntaxKind::MACRO_CALL {
        return false;
    }
    let Some(path) = node.children().find(|c| c.kind() == SyntaxKind::PATH) else {
        return false;
    };
    for name in ["panic", "unreachable", "todo", "unimplemented"] {
        if path_eq_segments(&path, &[name])
            || path_eq_segments(&path, &["std", name])
            || path_eq_segments(&path, &["core", name])
        {
            return true;
        }
    }
    false
}

fn expr_diverges_rec(node: &SyntaxNode, inside_loop: bool) -> bool {
    match node.kind() {
        SyntaxKind::RETURN_EXPR | SyntaxKind::BECOME_EXPR => return true,
        SyntaxKind::BREAK_EXPR | SyntaxKind::CONTINUE_EXPR => {
            if !inside_loop {
                return true;
            }
        }
        SyntaxKind::MACRO_CALL if is_diverging_std_macro(node) => return true,
        _ => {}
    }

    // Only descend into statement lists / block / parens / control-flow structures where an
    // executed statement diverges; never cross into closures, items, or `async`/`try`/`const`/`gen` blocks!
    match node.kind() {
        SyntaxKind::BLOCK_EXPR => {
            if is_callable_or_isolated_block(node) {
                return false;
            }
            node.children().any(|c| expr_diverges_rec(&c, inside_loop))
        }
        SyntaxKind::STMT_LIST
        | SyntaxKind::EXPR_STMT
        | SyntaxKind::PAREN_EXPR
        | SyntaxKind::MACRO_EXPR => node.children().any(|c| expr_diverges_rec(&c, inside_loop)),
        SyntaxKind::LET_STMT => {
            // In `let pat = init;`, `init` always executes (whereas `else { ... }` only executes on refutation).
            node.children()
                .filter(|c| c.kind() != SyntaxKind::LET_ELSE && ast::Expr::can_cast(c.kind()))
                .any(|c| expr_diverges_rec(&c, inside_loop))
        }
        SyntaxKind::IF_EXPR => {
            // `if cond { then } else { els }` diverges if `cond` diverges OR both branches exist and diverge.
            let exprs: Vec<SyntaxNode> = node
                .children()
                .filter(|c| ast::Expr::can_cast(c.kind()))
                .collect();
            if exprs
                .first()
                .is_some_and(|c| expr_diverges_rec(c, inside_loop))
            {
                return true;
            }
            exprs.len() == 3
                && expr_diverges_rec(&exprs[1], inside_loop)
                && expr_diverges_rec(&exprs[2], inside_loop)
        }
        SyntaxKind::LOOP_EXPR | SyntaxKind::WHILE_EXPR | SyntaxKind::FOR_EXPR => {
            // Do not treat inner loops' unlabeled `break`/`continue` as diverging the outer block.
            false
        }
        _ => false,
    }
}

/// Checks whether two AST nodes have identical non-noise token sequences (normalizing `r#ident`).
pub(crate) fn same_tokens(a: &SyntaxNode, b: &SyntaxNode) -> bool {
    same_tokens_in_range(a, a.text_range(), b)
}

/// Like `same_tokens`, but restricts tokens considered from `a` to those starting at or after
/// `a_range.start()` (useful when `ra_ap_parser` attached an outer `BIN_EXPR` attribute onto
/// `a` before `outer_span.start()`).
pub(crate) fn same_tokens_in_range(a: &SyntaxNode, a_range: TextRange, b: &SyntaxNode) -> bool {
    let pa = strip_plain_parens(a);
    let pb = strip_plain_parens(b);
    let mut ta = non_noise_tokens(&pa).filter(|t| t.text_range().start() >= a_range.start());
    let mut tb = non_noise_tokens(&pb);
    loop {
        match (ta.next(), tb.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if x.kind() != y.kind() {
                    return false;
                }
                let tx = if x.kind() == SyntaxKind::IDENT {
                    strip_raw_ident(x.text())
                } else {
                    x.text()
                };
                let ty = if y.kind() == SyntaxKind::IDENT {
                    strip_raw_ident(y.text())
                } else {
                    y.text()
                };
                if tx != ty {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Checks whether `node` mentions variable identifier `ident` (skipping `.field` / `.method()` names).
pub(crate) fn mentions_ident(node: &SyntaxNode, ident: &str) -> bool {
    for el in node.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        if tok.kind() == SyntaxKind::IDENT && strip_raw_ident(tok.text()) == ident {
            if let Some(nr) = tok.parent().filter(|p| p.kind() == SyntaxKind::NAME_REF)
                && let Some(gp) = nr.parent()
                && matches!(
                    gp.kind(),
                    SyntaxKind::FIELD_EXPR | SyntaxKind::METHOD_CALL_EXPR
                )
            {
                continue;
            }
            return true;
        }
        if tok.kind() == SyntaxKind::STRING
            && tok.text().contains('{')
            && format_string_captures_ident(tok.text(), ident)
        {
            return true;
        }
    }
    false
}

/// Returns `true` when a Rust format string literal may capture `ident` inline
/// (`{ident}`, `{ident:?}`, `{ident :?}`, `{:ident$}`, `{:.ident$}`), ignoring escaped `{{`.
fn format_string_captures_ident(raw: &str, ident: &str) -> bool {
    let bytes = raw.as_bytes();
    let ident_bytes = ident.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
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
        // 1. Leading captured argument identifier (allowing whitespace before `:` / `}` as rustc accepts `{buf :?}`).
        let mut p = 0;
        while p < inner.len() && inner[p].is_ascii_whitespace() {
            p += 1;
        }
        let id_start = p;
        while p < inner.len() && (inner[p].is_ascii_alphanumeric() || inner[p] == b'_') {
            p += 1;
        }
        if p > id_start && &inner[id_start..p] == ident_bytes {
            let mut q = p;
            while q < inner.len() && inner[q].is_ascii_whitespace() {
                q += 1;
            }
            if q == inner.len() || inner[q] == b':' {
                return true;
            }
        }
        // 2. Width / precision parameter capture inside format spec (`{:width$}`, `{:.prec$}`).
        if let Some(colon) = inner.iter().position(|&b| b == b':') {
            let spec = &inner[colon + 1..];
            let mut k = 0;
            while k < spec.len() {
                if spec[k].is_ascii_alphabetic() || spec[k] == b'_' {
                    let s0 = k;
                    while k < spec.len() && (spec[k].is_ascii_alphanumeric() || spec[k] == b'_') {
                        k += 1;
                    }
                    if k < spec.len() && spec[k] == b'$' && &spec[s0..k] == ident_bytes {
                        return true;
                    }
                } else {
                    k += 1;
                }
            }
        }
        i = if end < bytes.len() { end + 1 } else { end };
    }
    false
}

/// Matches binary expression `lhs <op> rhs` (peeling outer parens).
pub(crate) fn match_bin_op(expr: &SyntaxNode, op: SyntaxKind) -> Option<(SyntaxNode, SyntaxNode)> {
    let stripped = strip_plain_parens(expr);
    if stripped.kind() != SyntaxKind::BIN_EXPR {
        return None;
    }
    let has_op = stripped
        .children_with_tokens()
        .filter_map(|e| e.into_token())
        .any(|t| t.kind() == op);
    if !has_op {
        return None;
    }
    let mut kids = stripped
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()));
    let lhs = kids.next()?;
    let rhs = kids.next()?;
    Some((lhs, rhs))
}

/// Flattens a left- or right-associative binary operator chain (`a && b && c`) into its operands.
pub(crate) fn flatten_bin_op(expr: &SyntaxNode, op: SyntaxKind) -> Vec<SyntaxNode> {
    let mut out = Vec::new();
    fn rec(node: &SyntaxNode, op: SyntaxKind, out: &mut Vec<SyntaxNode>) {
        let stripped = strip_plain_parens(node);
        if let Some((lhs, rhs)) = match_bin_op(&stripped, op) {
            rec(&lhs, op, out);
            rec(&rhs, op, out);
        } else {
            out.push(stripped);
        }
    }
    rec(expr, op, &mut out);
    out
}

/// Parsed simple 1-parameter closure `|x| body` (non-`async`, non-`const`, no explicit return
/// type, no param type annotation, no `ref`/`mut`/`@` binding, and not `_`).
pub(crate) struct SimpleClosure1 {
    pub closure: ast::ClosureExpr,
    pub param_tok: SyntaxToken,
    pub body: SyntaxNode,
}

/// Matches a simple single-parameter non-`async`, non-`const`, unannotated closure `|x| body`
/// without `ref`, `mut`, `@`, or explicit return type.
pub(crate) fn match_simple_closure_1(expr: &SyntaxNode) -> Option<SimpleClosure1> {
    let closure = ast::ClosureExpr::cast(strip_plain_parens(expr))?;
    if closure.async_token().is_some()
        || closure.const_token().is_some()
        || closure.ret_type().is_some()
    {
        return None;
    }
    let param_list = closure.param_list()?;
    let mut params = param_list.params();
    let only_param = params.next()?;
    if params.next().is_some() || only_param.ty().is_some() {
        return None;
    }
    let ast::Pat::IdentPat(ip) = only_param.pat()? else {
        return None;
    };
    if ip.ref_token().is_some() || ip.mut_token().is_some() || ip.pat().is_some() {
        return None;
    }
    let param_tok = ip.name()?.ident_token()?;
    if strip_raw_ident(param_tok.text()) == "_" {
        return None;
    }
    let body = closure.body()?.syntax().clone();
    Some(SimpleClosure1 {
        closure,
        param_tok,
        body,
    })
}

/// Matches a single-parameter non-`async`, non-`const` closure `|x| body` (without type annotations
/// or `move` restriction mismatches), returning `(param_ident, body_expr)`.
pub(crate) fn match_closure_1(expr: &SyntaxNode) -> Option<(String, SyntaxNode)> {
    let stripped = strip_plain_parens(expr);
    let closure = ast::ClosureExpr::cast(stripped)?;
    if closure.async_token().is_some() || closure.const_token().is_some() {
        return None;
    }
    let param_list = closure.param_list()?;
    let mut params = param_list.params();
    let only = params.next()?;
    if params.next().is_some() {
        return None;
    }
    let pat = only.pat()?;
    let ident = match pat {
        ast::Pat::IdentPat(ip) => {
            if ip.ref_token().is_some() || ip.pat().is_some() {
                return None;
            }
            let name = ip.name()?.ident_token()?;
            let s = strip_raw_ident(name.text());
            if s == "_" {
                return None;
            }
            s.to_string()
        }
        _ => return None,
    };
    let body = closure.body()?.syntax().clone();
    Some((ident, body))
}

/// Matches a 1-argument call `callee(arg)` where `callee` matches `path_segs` (peeling parens).
pub(crate) fn extract_call_1(expr: &SyntaxNode, path_segs: &[&str]) -> Option<SyntaxNode> {
    let (callee, args) = match_call(expr)?;
    if args.len() != 1 {
        return None;
    }
    if path_eq_segments(&callee, path_segs) {
        Some(args.into_iter().next().unwrap())
    } else {
        None
    }
}

/// Matches a 1-element tuple-struct or tuple-variant pattern `Variant(inner_pat)`
/// (also accepting `core::...::Variant` / `std::...::Variant` when last segment matches `variant`).
pub(crate) fn extract_tuple_pat_1(pat: &SyntaxNode, variant: &str) -> Option<SyntaxNode> {
    let stripped = strip_plain_parens(pat);
    let tp = ast::TupleStructPat::cast(stripped)?;
    let path = tp.path()?;
    let last_seg = path.segment()?.name_ref()?.ident_token()?;
    if strip_raw_ident(last_seg.text()) != variant {
        return None;
    }
    let mut fields = tp.fields();
    let only = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    Some(only.syntax().clone())
}

/// Matches either a method call `recv.method(args...)` or a UFCS call `Type::method(recv, args...)`
/// where the final path segment equals `method_name`.
/// Returns `(receiver, remaining_args, via_ufcs, optional_qualifier_path)`.
pub(crate) fn match_method_or_ufcs(
    node: &SyntaxNode,
    method_name: &str,
) -> Option<(SyntaxNode, Vec<SyntaxNode>, bool, Option<SyntaxNode>)> {
    if let Some((recv, m_tok, args)) = match_method_call(node)
        && strip_raw_ident(m_tok.text()) == method_name
    {
        return Some((recv, args, false, None));
    }
    if let Some((callee, mut args)) = match_call(node)
        && !args.is_empty()
        && let Some(pe) = ast::PathExpr::cast(strip_plain_parens(&callee))
        && let Some(path) = pe.path()
        && let Some(qual) = path.qualifier()
        && let Some(seg) = path.segment()
        && let Some(nr) = seg.name_ref()
        && let Some(tok) = nr.ident_token()
        && strip_raw_ident(tok.text()) == method_name
    {
        let qual_is_type_or_trait = qual.segment().is_some_and(|qs| {
            qs.type_anchor().is_some()
                || qs
                    .name_ref()
                    .and_then(|qnr| qnr.ident_token())
                    .is_some_and(|qt| {
                        strip_raw_ident(qt.text()).starts_with(|c: char| c.is_ascii_uppercase())
                    })
                || qs.self_type_token().is_some()
        });
        if !qual_is_type_or_trait {
            return None;
        }
        let recv = args.remove(0);
        return Some((recv, args, true, Some(qual.syntax().clone())));
    }
    None
}

/// Splits `src` at every top-level comma (respecting nested `(...)`, `[...]`, `{...}`, strings,
/// comments, and Rust edition lexing), returning `(start, end)` byte ranges for each segment.
/// A trailing whitespace-only segment after a final comma is omitted; empty interior segments
/// (`a, , b`) are preserved.
pub(crate) fn split_top_level_comma_spans(src: &str, edition: RustEdition) -> Vec<(usize, usize)> {
    let lexed = LexedBuffer::new(src, edition);
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    let mut seg_start = 0usize;
    for i in 0..lexed.len() {
        match lexed.kind(i) {
            SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY => depth += 1,
            SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY => {
                depth = (depth - 1).max(0);
            }
            SyntaxKind::COMMA if depth == 0 => {
                let r = lexed.text_range(i);
                out.push((seg_start, r.start));
                seg_start = r.end;
            }
            _ => {}
        }
    }
    if seg_start <= src.len() && !src[seg_start..].trim().is_empty() {
        out.push((seg_start, src.len()));
    }
    out
}

/// Splits a raw macro token-tree argument slice at the first top-level comma (respecting
/// nested `(...)`, `[...]`, `{...}`, strings, comments, and Rust edition lexing).
pub(crate) fn split_first_top_comma(src: &str, edition: RustEdition) -> (&str, Option<&str>) {
    let lexed = LexedBuffer::new(src, edition);
    let mut depth: i32 = 0;
    for i in 0..lexed.len() {
        let kind = lexed.kind(i);
        match kind {
            SyntaxKind::L_PAREN | SyntaxKind::L_BRACK | SyntaxKind::L_CURLY => depth += 1,
            SyntaxKind::R_PAREN | SyntaxKind::R_BRACK | SyntaxKind::R_CURLY => {
                depth = (depth - 1).max(0);
            }
            SyntaxKind::COMMA if depth == 0 => {
                let range = lexed.text_range(i);
                let head = &src[..range.start];
                let tail = &src[range.end..];
                return (head, Some(tail));
            }
            _ => {}
        }
    }
    (src, None)
}

/// Matches an early-return statement followed by a tail expression in a `STMT_LIST`:
/// `if cond { return early_val; } tail_val` (no `else` branch).
/// Returns `(cond, early_val, tail_val, span_range)` for the pair ending at `tail_expr`.
pub(crate) fn match_if_return_pair(
    stmt_list: &SyntaxNode,
) -> Option<(SyntaxNode, SyntaxNode, SyntaxNode, TextRange)> {
    let stmts: Vec<SyntaxNode> = stmt_list
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if stmts.len() < 2 {
        return None;
    }
    let tail = stmts.last()?;
    if !ast::Expr::can_cast(tail.kind()) || tail.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    let prev = &stmts[stmts.len() - 2];
    if prev.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    let if_node = if prev.kind() == SyntaxKind::EXPR_STMT {
        prev.first_child()?
    } else {
        prev.clone()
    };
    if if_node.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    let if_expr = ast::IfExpr::cast(if_node)?;
    if if_expr.else_branch().is_some() {
        return None;
    }
    let cond = if_expr.condition()?.syntax().clone();
    let then_blk = if_expr.then_branch()?;
    let inner_stmts: Vec<SyntaxNode> = then_blk
        .stmt_list()?
        .syntax()
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if inner_stmts.len() != 1 {
        return None;
    }
    let only = &inner_stmts[0];
    if only.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    let ret_node = if only.kind() == SyntaxKind::EXPR_STMT {
        only.first_child()?
    } else {
        only.clone()
    };
    if ret_node.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    let ret_expr = ast::ReturnExpr::cast(ret_node)?;
    let ret_val = ret_expr.expr()?.syntax().clone();
    let span = TextRange::new(non_attr_range(prev).start(), tail.text_range().end());
    Some((cond, ret_val, tail.clone(), span))
}
