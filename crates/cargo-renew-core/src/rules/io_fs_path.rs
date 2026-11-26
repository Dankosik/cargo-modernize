//! `std::io`, `std::fs`, `std::path`, and terminal detection modernization rules.

use crate::preds::{
    Tri, extract_binding_ident_str, is_mutated_after_stmt_slice, is_unused_after_stmt_slice,
};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec, pat_introduces_ident};
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::HasName;
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, non_noise_tokens, strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] =
    &[IO_READ_TO_STRING, FS_EXISTS, STD_IS_TERMINAL, PATH_IS_EMPTY];

// ============================================================================
// 11. `io-read-to-string` (1.65::lib::io_read_to_string, C3, `std`)
// ============================================================================

pub(crate) const IO_READ_TO_STRING: RuleSpec = RuleSpec {
    id: "io-read-to-string",
    root_kinds: &[SyntaxKind::STMT_LIST],
    filter: DetectorFilter::all_idents(&["String", "new", "read_to_string"]),
    check: check_io_read_to_string,
};

fn check_io_read_to_string(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let stmts: Vec<SyntaxNode> = n
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    if stmts.len() < 2 {
        return;
    }
    for win in stmts.windows(2) {
        let Some(let_s) = ast::LetStmt::cast(win[0].clone()) else {
            continue;
        };
        if let_s.let_else().is_some() || let_s.ty().is_some() {
            continue;
        }
        let Some(ast::Pat::IdentPat(ip)) = let_s.pat() else {
            continue;
        };
        if ip.mut_token().is_none() || ip.ref_token().is_some() || ip.pat().is_some() {
            continue;
        }
        let Some(var_name) = ip
            .name()
            .and_then(|nm| nm.ident_token())
            .map(|t| strip_raw_ident(t.text()).to_string())
        else {
            continue;
        };
        let Some(init) = let_s.initializer() else {
            continue;
        };
        let Some((callee, c_args)) = ast_utils::match_call(init.syntax()) else {
            continue;
        };
        if !c_args.is_empty()
            || !(ast_utils::path_eq_segments(&callee, &["String", "new"])
                || ast_utils::path_eq_segments(&callee, &["std", "string", "String", "new"])
                || ast_utils::path_eq_segments(&callee, &["alloc", "string", "String", "new"]))
        {
            continue;
        }

        // Second statement: `r.read_to_string(&mut s)?;`
        let expr_node = if win[1].kind() == SyntaxKind::EXPR_STMT {
            let Some(e) = win[1].first_child() else {
                continue;
            };
            e
        } else {
            continue;
        };
        let Some(try_expr) = ast::TryExpr::cast(expr_node) else {
            continue;
        };
        let Some(inner_call) = try_expr.expr() else {
            continue;
        };
        let Some((reader, rm, r_args)) = ast_utils::match_method_call(inner_call.syntax()) else {
            continue;
        };
        if strip_raw_ident(rm.text()) != "read_to_string" || r_args.len() != 1 {
            continue;
        }
        let arg = ast_utils::peel_parens(&r_args[0]);
        let passes_mut_var = arg.kind() == SyntaxKind::REF_EXPR
            && arg
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::MUT_KW)
            && arg.last_child().is_some_and(|x| {
                ast_utils::path_eq_segments(&ast_utils::peel_parens(&x), &[&var_name])
            });
        if !passes_mut_var {
            continue;
        }
        // Guard against E0507 (`self.reader` / `arr[i]` cannot be moved out) and E0382 (moving a
        // reader variable that is used later in this block or declared outside an enclosing loop!).
        let peeled_reader = ast_utils::peel_parens(&reader);
        if matches!(
            peeled_reader.kind(),
            SyntaxKind::FIELD_EXPR | SyntaxKind::INDEX_EXPR
        ) {
            ctx.reject(
                &win[1],
                "field/index reader cannot be moved by value into `std::io::read_to_string`",
            );
            continue;
        }
        if let Some(r_ident) = extract_binding_ident_str(&peeled_reader) {
            if !is_unused_after_stmt_slice(&r_ident, &win[1]) {
                ctx.reject(
                    &win[1],
                    format!("reader `{r_ident}` is still used after `read_to_string`"),
                );
                continue;
            }
            let inside_loop = n.ancestors().any(|a| {
                matches!(
                    a.kind(),
                    SyntaxKind::LOOP_EXPR | SyntaxKind::WHILE_EXPR | SyntaxKind::FOR_EXPR
                )
            });
            if inside_loop {
                let declared_here_before = stmts
                    .iter()
                    .take_while(|s| s.text_range().start() < win[0].text_range().start())
                    .filter_map(|s| ast::LetStmt::cast(s.clone()))
                    .filter_map(|ls| ls.pat())
                    .any(|p| pat_introduces_ident(p.syntax(), &r_ident));
                if !declared_here_before {
                    ctx.reject(
                        &win[1],
                        format!("reader `{r_ident}` may be reused across loop iterations"),
                    );
                    continue;
                }
            }
        }
        let mut_kw = if is_mutated_after_stmt_slice(&var_name, &win[1]) {
            "mut "
        } else {
            ""
        };
        let span = TextRange::new(
            ast_utils::non_attr_range(&win[0]).start(),
            win[1].text_range().end(),
        );
        let repl = format!(
            "let {mut_kw}{var_name} = std::io::read_to_string({})?;",
            reader.text()
        );
        ctx.emit(span, Some(repl))
            .replacement_kind(ReplacementKind::Stmts)
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![reader.text_range()]);
    }
}

// ============================================================================
// 21. `fs-exists` (1.81::lib::fs_try_exists, C1, `std`)
// ============================================================================

pub(crate) const FS_EXISTS: RuleSpec = RuleSpec {
    id: "fs-exists",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["Path", "new", "try_exists"]),
    check: check_fs_exists,
};

fn check_fs_exists(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "try_exists" || !args.is_empty() {
        return;
    }
    let Some((callee, c_args)) = ast_utils::match_call(&recv) else {
        return;
    };
    if c_args.len() != 1 {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    let res = ctx.resolves_to(qual.syntax(), &["std::path::Path"]);
    if res == Tri::No {
        return;
    }
    let Some(std_fs) = sugg::qualify_root_mod(ctx, n, "std::fs", "std::fs") else {
        return;
    };
    let repl = format!("{std_fs}::exists({})", c_args[0].text());
    let mut eb = ctx
        .emit(n.text_range(), Some(repl))
        .preserved_holes(vec![c_args[0].text_range()]);
    if res != Tri::Yes {
        eb = eb
            .downgrade_to_check("verify `Path` resolves to `std::path::Path`")
            .verified_by(VerifiedBy::Build);
    }
    let _ = eb;
}

// ============================================================================
// 9. `std-is-terminal` (1.70::lib::is_terminal, C1, `std`)
// ============================================================================

pub(crate) const STD_IS_TERMINAL: RuleSpec = RuleSpec {
    id: "std-is-terminal",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["atty"]),
    check: check_std_is_terminal,
};

fn check_std_is_terminal(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if args.len() != 1 || !ast_utils::path_eq_segments(&callee, &["atty", "is"]) {
        return;
    }
    let arg_txt: String = non_noise_tokens(&args[0])
        .map(|t| t.text().to_string())
        .collect();
    let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io") else {
        return;
    };
    let std_stream = if arg_txt.ends_with("Stream::Stdout") {
        format!("{std_io}::stdout()")
    } else if arg_txt.ends_with("Stream::Stderr") {
        format!("{std_io}::stderr()")
    } else if arg_txt.ends_with("Stream::Stdin") {
        format!("{std_io}::stdin()")
    } else {
        return;
    };
    let repl = format!("{std_io}::IsTerminal::is_terminal(&{std_stream})");
    ctx.emit(n.text_range(), Some(repl));
}

// ============================================================================
// 20. `path-is-empty` (1.98::lib::path_is_empty, C1)
// ============================================================================

pub(crate) const PATH_IS_EMPTY: RuleSpec = RuleSpec {
    id: "path-is-empty",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["as_os_str", "is_empty"]),
    check: check_path_is_empty,
};

fn check_path_is_empty(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(m.text()) != "is_empty" || !args.is_empty() {
        return;
    }
    let Some((path_recv, m1, a1)) = ast_utils::match_method_call(&recv) else {
        return;
    };
    if strip_raw_ident(m1.text()) != "as_os_str" || !a1.is_empty() {
        return;
    }
    let repl = format!("{}.is_empty()", sugg::recv(&path_recv));
    ctx.emit(n.text_range(), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![path_recv.text_range()]);
}
