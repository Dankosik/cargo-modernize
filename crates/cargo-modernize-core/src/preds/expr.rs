//! Pure structural expression, place, let-condition, and callable-tail predicates.

use crate::scope::extract_path_segments;
use crate::syntax_adapter::{
    AstNode, MAX_AST_DEPTH, SyntaxKind, SyntaxNode, ast, ast_utils, is_any_literal_node,
    is_float_literal_node, non_noise_tokens, parse_int_literal_node, strip_plain_parens,
    strip_raw_ident,
};

const MAX_EXPR_DEPTH: usize = 64;
const MAX_LET_COND_STEPS: usize = 4096;

/// Strictly pure value expression: guaranteed side-effect-free, panic-free, and safe to evaluate
/// eagerly without changing `Drop` order (literals, known `Copy` stdlib unit/variant paths,
/// immutable references to pure values, tuples/arrays of pure values, literal prefix ops, and
/// `Some`/`Ok`/`Err` wrappers over pure values). Never treats arbitrary local bindings, struct
/// literals, or user `Type::new()` / `Type::default()` calls as pure.
pub(crate) fn is_pure_value_expr(node: &SyntaxNode) -> bool {
    is_pure_value_expr_depth(node, 0)
}

fn is_pure_value_expr_depth(node: &SyntaxNode, depth: usize) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return false;
    }
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL => true,
        SyntaxKind::PATH_EXPR | SyntaxKind::PATH => is_pure_unit_or_variant_path(&n),
        SyntaxKind::REF_EXPR => {
            !n.children_with_tokens()
                .any(|e| matches!(e.kind(), SyntaxKind::MUT_KW | SyntaxKind::RAW_KW))
                && n.children()
                    .filter(|c| ast::Expr::can_cast(c.kind()))
                    .all(|c| is_pure_value_expr_depth(&c, depth + 1))
        }
        SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_pure_value_expr_depth(&c, depth + 1)),
        SyntaxKind::PREFIX_EXPR => {
            parse_int_literal_node(&n).is_some()
                || is_float_literal_node(&n)
                || (n
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::BANG)
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| is_any_literal_node(&c)))
        }
        SyntaxKind::CALL_EXPR => is_pure_value_call_expr(&n, depth),
        _ => false,
    }
}

fn is_pure_unit_or_variant_path(node: &SyntaxNode) -> bool {
    let Some((_lc, segs)) = extract_path_segments(node) else {
        return false;
    };
    match segs.as_slice() {
        [only] => only == "None",
        [ty, variant] => ty == "Option" && variant == "None",
        [root, module, ty] => {
            matches!(root.as_str(), "core" | "std") && module == "fmt" && ty == "Error"
        }
        [root, module, ty, variant] => {
            matches!(root.as_str(), "core" | "std")
                && module == "option"
                && ty == "Option"
                && variant == "None"
        }
        _ => false,
    }
}

fn is_pure_value_call_expr(call: &SyntaxNode, depth: usize) -> bool {
    let Some(callee) = call.first_child() else {
        return false;
    };
    let Some((_leading_cc, segs)) = extract_path_segments(&callee) else {
        return false;
    };
    let Some(last) = segs.last().map(String::as_str) else {
        return false;
    };
    if !matches!(last, "Some" | "Ok" | "Err") {
        return false;
    }
    let is_std_wrapper = match segs.as_slice() {
        [_] => true,
        [ty, _] => matches!(ty.as_str(), "Option" | "Result"),
        [root, module, ty, _] => {
            matches!(root.as_str(), "core" | "std")
                && matches!(
                    (module.as_str(), ty.as_str()),
                    ("option", "Option") | ("result", "Result")
                )
        }
        _ => false,
    };
    if !is_std_wrapper {
        return false;
    }
    let Some(arg_list) = call.children().find(|c| c.kind() == SyntaxKind::ARG_LIST) else {
        return false;
    };
    arg_list
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .all(|arg| is_pure_value_expr_depth(&arg, depth + 1))
}

/// Pure memory place expression (`x`, `x.field`, `x.0`, `*x` where inner is place) safe for
/// multiplicity changes.
pub(crate) fn is_place_expr(node: &SyntaxNode) -> bool {
    let mut cur = strip_plain_parens(node);
    for _ in 0..=MAX_EXPR_DEPTH {
        match cur.kind() {
            SyntaxKind::PATH_EXPR | SyntaxKind::NAME_REF => return true,
            SyntaxKind::FIELD_EXPR => {
                let Some(base) = cur.children().find(|c| c.kind() != SyntaxKind::ATTR) else {
                    return false;
                };
                cur = strip_plain_parens(&base);
            }
            SyntaxKind::PREFIX_EXPR => {
                if !cur
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::STAR)
                {
                    return false;
                }
                let Some(base) = cur.last_child() else {
                    return false;
                };
                cur = strip_plain_parens(&base);
            }
            _ => return false,
        }
    }
    false
}

/// Returns `true` when `a` and `b` have identical non-noise tokens AND are pure/place expressions.
pub(crate) fn same_pure_expr(a: &SyntaxNode, b: &SyntaxNode) -> bool {
    (is_pure_value_expr(a) || is_place_expr(a)) && ast_utils::same_tokens(a, b)
}

/// `let pat = expr` or `&&` conjunction containing a `LET_EXPR` outside nested blocks/closures
/// (including `ra_ap_parser` trees where a low-precedence RHS like `let _x = a || b` or
/// `let _r = 0..10` parses with `LET_EXPR` as the leftmost child of `BIN_EXPR`/`RANGE_EXPR`).
pub(crate) fn is_let_condition(node: &SyntaxNode) -> bool {
    let mut stack = vec![node.clone()];
    let mut steps = 0usize;
    while let Some(cur) = stack.pop() {
        if steps >= MAX_LET_COND_STEPS {
            return false;
        }
        steps += 1;
        let n = strip_plain_parens(&cur);
        match n.kind() {
            SyntaxKind::LET_EXPR => return true,
            SyntaxKind::BIN_EXPR => {
                if n.children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::AMP2)
                {
                    for child in n.children().filter(|c| ast::Expr::can_cast(c.kind())) {
                        stack.push(child);
                    }
                } else if let Some(lhs) = n.children().find(|c| ast::Expr::can_cast(c.kind())) {
                    stack.push(lhs);
                }
            }
            SyntaxKind::RANGE_EXPR => {
                if let Some(lhs) = n.children().find(|c| ast::Expr::can_cast(c.kind())) {
                    stack.push(lhs);
                }
            }
            _ => {}
        }
    }
    false
}

/// Extracts bare variable name from `IDENT_PAT` (`x` or `mut x` -> `Some("x")`) or single-segment
/// variable `PATH_EXPR` / `PATH` (`x` -> `Some("x")`), failing on `ref`, `@`, `_`, or paths with `::`/generics.
pub(crate) fn extract_binding_ident_str(node: &SyntaxNode) -> Option<String> {
    let node = strip_plain_parens(node);
    if node.kind() == SyntaxKind::NAME || node.kind() == SyntaxKind::NAME_REF {
        let tok = node.first_token()?;
        let ident = strip_raw_ident(tok.text());
        return (ident != "_").then(|| ident.to_string());
    }
    if matches!(node.kind(), SyntaxKind::PATH_EXPR | SyntaxKind::PATH) {
        let mut toks = non_noise_tokens(&node);
        let first = toks.next()?;
        if toks.next().is_some() || first.kind() != SyntaxKind::IDENT {
            return None;
        }
        let ident = strip_raw_ident(first.text());
        if ident == "_" || ident.starts_with(|c: char| c.is_ascii_uppercase()) {
            return None;
        }
        return Some(ident.to_string());
    }
    if node.kind() != SyntaxKind::IDENT_PAT {
        return None;
    }
    let has_ref_or_at = node
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::REF_KW | SyntaxKind::AT))
        || node.children().any(|c| ast::Pat::can_cast(c.kind()));
    if has_ref_or_at {
        return None;
    }
    let tok = node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)?
        .first_token()?;
    let ident = strip_raw_ident(tok.text());
    (ident != "_").then(|| ident.to_string())
}

/// Extracts a movable local variable name from `expr`, returning `Some("self")` for a bare
/// `self` path expression and otherwise delegating to [`extract_binding_ident_str`].
pub(crate) fn extract_move_ident_str(expr: &SyntaxNode) -> Option<String> {
    if ast_utils::is_self_path_expr(expr) {
        Some("self".to_string())
    } else {
        extract_binding_ident_str(expr)
    }
}

enum TailWalk {
    Expr(SyntaxNode),
    Block(SyntaxNode),
}

fn walk_is_tail_of_callable(mut cur: TailWalk) -> bool {
    for _ in 0..=MAX_AST_DEPTH {
        match cur {
            TailWalk::Expr(expr) => {
                let Some(par) = expr.parent() else {
                    return false;
                };
                match par.kind() {
                    SyntaxKind::STMT_LIST => {
                        if par.last_child().as_ref() != Some(&expr) {
                            return false;
                        }
                        let Some(block) = par.parent() else {
                            return false;
                        };
                        cur = TailWalk::Block(block);
                    }
                    SyntaxKind::IF_EXPR => {
                        if par.first_child().as_ref() == Some(&expr) {
                            return false;
                        }
                        cur = TailWalk::Expr(par);
                    }
                    SyntaxKind::MATCH_ARM => {
                        let Some(match_expr) = par.parent().and_then(|arm_list| arm_list.parent())
                        else {
                            return false;
                        };
                        cur = TailWalk::Expr(match_expr);
                    }
                    SyntaxKind::PAREN_EXPR => {
                        cur = TailWalk::Expr(par);
                    }
                    SyntaxKind::RETURN_EXPR | SyntaxKind::CLOSURE_EXPR => return true,
                    _ => return false,
                }
            }
            TailWalk::Block(block) => {
                if block.kind() != SyntaxKind::BLOCK_EXPR {
                    return false;
                }
                if block
                    .children_with_tokens()
                    .any(|e| matches!(e.kind(), SyntaxKind::CONST_KW | SyntaxKind::TRY_KW))
                {
                    return false;
                }
                if block
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::ASYNC_KW)
                {
                    return true;
                }
                let Some(par) = block.parent() else {
                    return false;
                };
                match par.kind() {
                    SyntaxKind::FN | SyntaxKind::CLOSURE_EXPR => return true,
                    _ => cur = TailWalk::Expr(block),
                }
            }
        }
    }
    false
}

/// Checks whether `expr` sits in the tail return value position of its enclosing `fn`, closure, or `async` block.
pub(crate) fn expr_is_tail_of_callable(expr: &SyntaxNode) -> bool {
    walk_is_tail_of_callable(TailWalk::Expr(expr.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{
        FragmentEntryPoint, RustEdition, parse_snippet, parse_source_file,
    };

    #[test]
    fn pure_value_and_place_expr_enforce_depth_caps() {
        let ed = RustEdition::Edition2024;
        let shallow_pure =
            parse_snippet("Some(Ok((1, &\"hi\")))", FragmentEntryPoint::Expr, ed).expect("parse");
        assert!(is_pure_value_expr(&shallow_pure));

        let deep_depth = MAX_EXPR_DEPTH + 40;
        let mut deep_some = String::new();
        for _ in 0..deep_depth {
            deep_some.push_str("Some(");
        }
        deep_some.push('1');
        for _ in 0..deep_depth {
            deep_some.push(')');
        }
        let deep_some_node =
            parse_snippet(&deep_some, FragmentEntryPoint::Expr, ed).expect("parse deep Some");
        assert!(!is_pure_value_expr(&deep_some_node));

        let shallow_place =
            parse_snippet("*x.a.b", FragmentEntryPoint::Expr, ed).expect("parse place");
        assert!(is_place_expr(&shallow_place));

        let mut deep_field = String::from("x");
        for _ in 0..deep_depth {
            deep_field.push_str(".a");
        }
        let deep_field_node =
            parse_snippet(&deep_field, FragmentEntryPoint::Expr, ed).expect("parse deep field");
        assert!(!is_place_expr(&deep_field_node));

        let mut deep_deref = "*".repeat(deep_depth);
        deep_deref.push('x');
        let deep_deref_node =
            parse_snippet(&deep_deref, FragmentEntryPoint::Expr, ed).expect("parse deep deref");
        assert!(!is_place_expr(&deep_deref_node));
    }

    #[test]
    fn is_let_condition_handles_deep_conjunction_iteratively() {
        let ed = RustEdition::Edition2024;
        let mut src = String::new();
        for _ in 0..250 {
            src.push_str("flag && ");
        }
        src.push_str("let Some(x) = opt");
        let node = parse_snippet(&src, FragmentEntryPoint::Expr, ed).expect("parse let cond");
        assert!(is_let_condition(&node));

        let mut bool_only = String::new();
        for _ in 0..250 {
            bool_only.push_str("flag && ");
        }
        bool_only.push_str("other");
        let bool_node =
            parse_snippet(&bool_only, FragmentEntryPoint::Expr, ed).expect("parse bool cond");
        assert!(!is_let_condition(&bool_node));
    }

    #[test]
    fn tail_of_callable_handles_deep_nested_ifs_without_stack_overflow() {
        let ed = RustEdition::Edition2024;
        let mut shallow = String::from("fn f(c: bool) -> i32 { ");
        for _ in 0..10 {
            shallow.push_str("if c { ");
        }
        shallow.push_str("42");
        for _ in 0..10 {
            shallow.push_str(" } else { 0 }");
        }
        shallow.push_str(" }");
        let parsed_shallow = parse_source_file(&shallow, ed);
        let lit = parsed_shallow
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::LITERAL && n.text() == "42")
            .expect("find 42");
        assert!(expr_is_tail_of_callable(&lit));

        let deep_levels = (MAX_AST_DEPTH / 2) + 40;
        let mut deep = String::from("fn f(c: bool) -> i32 { ");
        for _ in 0..deep_levels {
            deep.push_str("if c { ");
        }
        deep.push_str("42");
        for _ in 0..deep_levels {
            deep.push_str(" } else { 0 }");
        }
        deep.push_str(" }");
        let parsed_deep = parse_source_file(&deep, ed);
        let deep_lit = parsed_deep
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::LITERAL && n.text() == "42")
            .expect("find deep 42");
        assert!(!expr_is_tail_of_callable(&deep_lit));
    }
}
