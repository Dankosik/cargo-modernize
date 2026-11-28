//! `std::io`, `std::fs`, `std::path`, and terminal detection modernization rules.

use crate::preds::{
    Tri, extract_binding_ident_str, is_mutated_after_stmt_slice, is_unused_after_stmt_slice,
};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec, pat_introduces_ident};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasName};
use crate::syntax_adapter::{
    AstNode, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, strip_raw_ident,
};

pub(crate) const RULES: &[RuleSpec] = &[
    IO_READ_TO_STRING,
    FS_EXISTS,
    STD_IS_TERMINAL,
    PATH_IS_EMPTY,
    IO_ERROR_OTHER,
    FILE_CREATE_NEW,
    STD_IO_PIPE,
    STD_FS_FILE_LOCK,
];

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

        // Second statement: `r.read_to_string(&mut s)?;` / `.unwrap();` / `.expect(...);`
        // or UFCS `std::io::Read::read_to_string(&mut r, &mut s)?;` / `.unwrap();` / `.expect(...);`
        let expr_node = if win[1].kind() == SyntaxKind::EXPR_STMT {
            let Some(e) = win[1].first_child() else {
                continue;
            };
            e
        } else {
            continue;
        };
        let (inner_call, suffix_txt, extra_holes): (SyntaxNode, String, Vec<TextRange>) =
            if let Some(try_expr) = ast::TryExpr::cast(expr_node.clone()) {
                let Some(inner) = try_expr.expr() else {
                    continue;
                };
                (inner.syntax().clone(), "?".to_string(), Vec::new())
            } else if let Some((call_recv, um, u_args)) = ast_utils::match_method_call(&expr_node)
                && ((strip_raw_ident(um.text()) == "unwrap" && u_args.is_empty())
                    || (strip_raw_ident(um.text()) == "expect" && u_args.len() == 1))
            {
                if strip_raw_ident(um.text()) == "unwrap" {
                    (call_recv, ".unwrap()".to_string(), Vec::new())
                } else {
                    (
                        call_recv,
                        format!(".expect({})", u_args[0].text()),
                        vec![u_args[0].text_range()],
                    )
                }
            } else {
                continue;
            };

        let (raw_reader, buf_arg, via_ufcs) = if let Some((reader, rm, r_args)) =
            ast_utils::match_method_call(&inner_call)
            && strip_raw_ident(rm.text()) == "read_to_string"
            && r_args.len() == 1
        {
            (reader, r_args[0].clone(), false)
        } else if let Some((callee, c_args)) = ast_utils::match_call(&inner_call)
            && c_args.len() == 2
            && let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
            && let Some(path) = pe.path()
            && let Some(seg) = path.segment()
            && seg.generic_arg_list().is_none()
            && seg
                .name_ref()
                .and_then(|nr| nr.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == "read_to_string")
            && let Some(qual) = path.qualifier()
            && {
                let res = ctx.resolves_to(qual.syntax(), &["std::io::Read"]);
                res == Tri::Yes
                    || (res == Tri::Unknown
                        && extract_path_segments(qual.syntax()).is_some_and(|(_, ss)| {
                            matches!(
                                ss.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
                                ["Read"] | ["io", "Read"] | ["std", "io", "Read"]
                            )
                        }))
            }
        {
            (c_args[0].clone(), c_args[1].clone(), true)
        } else {
            continue;
        };

        let arg = ast_utils::peel_parens(&buf_arg);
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

        // For UFCS `Read::read_to_string(&mut r, &mut s)`, unwrap `&mut r` -> `r` when `r` is an
        // un-reused local identifier not declared outside an enclosing loop; otherwise pass the
        // `&mut ...` reference as-is (`impl<R: Read + ?Sized> Read for &mut R`).
        let peeled_raw = ast_utils::peel_parens(&raw_reader);
        let ufcs_mut_ref_inner = if via_ufcs
            && peeled_raw.kind() == SyntaxKind::REF_EXPR
            && peeled_raw
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::MUT_KW)
        {
            peeled_raw.last_child()
        } else {
            None
        };

        let inside_loop = n.ancestors().any(|a| {
            matches!(
                a.kind(),
                SyntaxKind::LOOP_EXPR | SyntaxKind::WHILE_EXPR | SyntaxKind::FOR_EXPR
            )
        });
        let declared_here_before = |ident: &str| {
            stmts
                .iter()
                .take_while(|s| s.text_range().start() < win[0].text_range().start())
                .filter_map(|s| ast::LetStmt::cast(s.clone()))
                .filter_map(|ls| ls.pat())
                .any(|p| pat_introduces_ident(p.syntax(), ident))
        };

        let reader = if let Some(inner) = ufcs_mut_ref_inner {
            let peeled_inner = ast_utils::peel_parens(&inner);
            if let Some(r_ident) = extract_binding_ident_str(&peeled_inner)
                && is_unused_after_stmt_slice(&r_ident, &win[1])
                && (!inside_loop || declared_here_before(&r_ident))
            {
                inner
            } else {
                raw_reader
            }
        } else {
            // Guard against E0507 (`self.reader` / `arr[i]` cannot be moved out) and E0382 (moving a
            // reader variable that is used later in this block or declared outside an enclosing loop!).
            if matches!(
                peeled_raw.kind(),
                SyntaxKind::FIELD_EXPR | SyntaxKind::INDEX_EXPR
            ) {
                ctx.reject(
                    &win[1],
                    "field/index reader cannot be moved by value into `std::io::read_to_string`",
                );
                continue;
            }
            if let Some(r_ident) = extract_binding_ident_str(&peeled_raw) {
                if !is_unused_after_stmt_slice(&r_ident, &win[1]) {
                    ctx.reject(
                        &win[1],
                        format!("reader `{r_ident}` is still used after `read_to_string`"),
                    );
                    continue;
                }
                if inside_loop && !declared_here_before(&r_ident) {
                    ctx.reject(
                        &win[1],
                        format!("reader `{r_ident}` may be reused across loop iterations"),
                    );
                    continue;
                }
            }
            raw_reader
        };
        // Reject if either statement carries outer or inner attributes (e.g. `#[cfg(...)]` or
        // `#[expect(...)]` on `win[0]` would otherwise be attached to the collapsed `read_to_string`).
        if win
            .iter()
            .any(|s| s.descendants().any(|c| c.kind() == SyntaxKind::ATTR))
        {
            continue;
        }
        let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io") else {
            continue;
        };
        let mut_kw = if is_mutated_after_stmt_slice(&var_name, &win[1]) {
            "mut "
        } else {
            ""
        };
        let span = TextRange::new(win[0].text_range().start(), win[1].text_range().end());
        let repl = format!(
            "let {mut_kw}{var_name} = {std_io}::read_to_string({}){suffix_txt};",
            reader.text()
        );
        let mut holes = vec![reader.text_range()];
        holes.extend(extra_holes);
        ctx.emit(span, Some(repl))
            .replacement_kind(ReplacementKind::Stmts)
            .via_ufcs(via_ufcs)
            .verified_by(VerifiedBy::Build)
            .preserved_holes(holes);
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
    if ast::MethodCallExpr::cast(n.clone())
        .and_then(|mc| mc.generic_arg_list())
        .is_some()
    {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(seg) = path.segment() else { return };
    if seg.generic_arg_list().is_some()
        || !seg
            .name_ref()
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
        .emit(ast_utils::non_attr_range(n), Some(repl))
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
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::USE_TREE],
    filter: DetectorFilter::any_ident(&["atty", "is", "is_terminal", "IsTerminal"]),
    check: check_std_is_terminal,
};

fn check_std_is_terminal(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        if n.ancestors()
            .skip(1)
            .any(|a| a.kind() == SyntaxKind::USE_TREE)
            || !ctx.has_dependency("is-terminal", n)
        {
            return;
        }
        let Some(path) = ut.path() else { return };
        let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
            return;
        };
        if segs.as_slice() == ["is_terminal", "IsTerminal"]
            && ut.use_tree_list().is_none()
            && ut.star_token().is_none()
            && ctx.resolves_to_external_dep(path.syntax(), &["is_terminal::IsTerminal"]) != Tri::No
            && let Some(qual) = path.qualifier()
            && let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io")
        {
            ctx.emit(qual.syntax().text_range(), Some(std_io))
                .replacement_kind(ReplacementKind::Path)
                .downgrade_to_check(
                    "verify receiver implements sealed `std::io::IsTerminal` (unlike `is-terminal`'s blanket `AsFd`/`AsHandle` impl)",
                )
                .verified_by(VerifiedBy::Build);
        } else if segs.as_slice() == ["is_terminal"]
            && ut.use_tree_list().is_some_and(|list| {
                list.use_trees().any(|sub| {
                    sub.path()
                        .and_then(|p| extract_path_segments(p.syntax()))
                        .is_some_and(|(_, ss)| ss.first().is_some_and(|s| s == "IsTerminal"))
                })
            })
        {
            ctx.emit(ast_utils::non_attr_range(n), None)
                .downgrade_to_check(
                    "verify receiver implements sealed `std::io::IsTerminal` (unlike `is-terminal`'s blanket `AsFd`/`AsHandle` impl)",
                )
                .verified_by(VerifiedBy::Reading);
        }
        return;
    }

    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if args.len() != 1 {
        return;
    }
    if ctx.has_dependency("atty", n) {
        let callee_res =
            ctx.resolves_to_external_dep(&ast_utils::peel_parens(&callee), &["atty::is"]);
        if callee_res != Tri::No {
            let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io") else {
                return;
            };
            let stream_arg = ast_utils::peel_parens(&args[0]);
            let stdout_res = ctx.resolves_to_external_dep(&stream_arg, &["atty::Stream::Stdout"]);
            let stderr_res = ctx.resolves_to_external_dep(&stream_arg, &["atty::Stream::Stderr"]);
            let stdin_res = ctx.resolves_to_external_dep(&stream_arg, &["atty::Stream::Stdin"]);
            let (std_stream, stream_res) = if stdout_res != Tri::No {
                (format!("{std_io}::stdout()"), stdout_res)
            } else if stderr_res != Tri::No {
                (format!("{std_io}::stderr()"), stderr_res)
            } else if stdin_res != Tri::No {
                (format!("{std_io}::stdin()"), stdin_res)
            } else {
                return;
            };
            let repl = format!("{std_io}::IsTerminal::is_terminal(&{std_stream})");
            let mut em = ctx.emit(ast_utils::non_attr_range(n), Some(repl));
            if callee_res == Tri::Unknown || stream_res == Tri::Unknown {
                em = em.downgrade_to_check(
                    "opaque glob import in scope; verify `atty` path resolves to external crate",
                );
            }
            let _ = em;
            return;
        }
    }

    if ctx.has_dependency("is-terminal", n)
        && let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee))
        && let Some(path) = pe.path()
        && path
            .segment()
            .and_then(|s| s.name_ref())
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "is_terminal")
        && let Some(qual) = path.qualifier()
        && let Some((_lc, qsegs)) = extract_path_segments(qual.syntax())
        && qsegs.as_slice() == ["is_terminal", "IsTerminal"]
        && ctx.resolves_to_external_dep(qual.syntax(), &["is_terminal::IsTerminal"]) != Tri::No
        && let Some(crate_qual) = qual.qualifier()
        && let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io")
    {
        ctx.emit(crate_qual.syntax().text_range(), Some(std_io))
            .replacement_kind(ReplacementKind::Path)
            .downgrade_to_check(
                "verify receiver implements sealed `std::io::IsTerminal` (unlike `is-terminal`'s blanket `AsFd`/`AsHandle` impl)",
            )
            .verified_by(VerifiedBy::Build);
    }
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
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![path_recv.text_range()]);
}

// ============================================================================
// 29. `io-error-other` (1.74::lib::io_error_other, C1, `std`)
// ============================================================================

pub(crate) const IO_ERROR_OTHER: RuleSpec = RuleSpec {
    id: "io-error-other",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["new", "Other"]),
    check: check_io_error_other,
};

fn check_io_error_other(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if args.len() != 2 {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(seg) = path.segment() else { return };
    if seg.generic_arg_list().is_some()
        || !seg
            .name_ref()
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    if ctx.resolves_to(qual.syntax(), &["std::io::Error"]) != Tri::Yes {
        return;
    }
    let kind_arg = ast_utils::peel_parens(&args[0]);
    if ctx.resolves_to(&kind_arg, &["std::io::ErrorKind::Other"]) != Tri::Yes {
        return;
    }
    let target_indent = ctx.line_indent(n);
    let err_txt = sugg::reindent_node(&args[1], target_indent, ctx);
    let repl = format!("{}::other({err_txt})", qual.syntax().text());
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![args[1].text_range()]);
}

// ============================================================================
// 30. `file-create-new` (1.77::lib::file_create_new, C1, `std`)
// ============================================================================

pub(crate) const FILE_CREATE_NEW: RuleSpec = RuleSpec {
    id: "file-create-new",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["OpenOptions", "create_new", "open"]),
    check: check_file_create_new,
};

fn is_true_lit(expr: &SyntaxNode) -> bool {
    let p = ast_utils::peel_parens(expr);
    p.kind() == SyntaxKind::LITERAL
        && p.first_token()
            .is_some_and(|t| t.kind() == SyntaxKind::TRUE_KW)
}

fn check_file_create_new(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    if ast::MethodCallExpr::cast(n.clone())
        .and_then(|mc| mc.generic_arg_list())
        .is_some()
    {
        return;
    }
    let Some((mut cur, open_m, open_args)) = ast_utils::match_method_call(n) else {
        return;
    };
    if strip_raw_ident(open_m.text()) != "open" || open_args.len() != 1 {
        return;
    }

    let mut saw_read = 0usize;
    let mut saw_write = 0usize;
    let mut saw_create_new = 0usize;
    loop {
        let peeled = ast_utils::peel_parens(&cur);
        if let Some((recv, m, args)) = ast_utils::match_method_call(&peeled) {
            if args.len() != 1 || !is_true_lit(&args[0]) {
                return;
            }
            match strip_raw_ident(m.text()) {
                "read" => saw_read += 1,
                "write" => saw_write += 1,
                "create_new" => saw_create_new += 1,
                _ => return,
            }
            cur = recv;
            continue;
        }
        break;
    }

    if saw_write != 1 || saw_create_new != 1 || saw_read > 1 {
        return;
    }

    let Some((callee, new_args)) = ast_utils::match_call(&cur) else {
        return;
    };
    if !new_args.is_empty() {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(seg) = path.segment() else { return };
    if seg.generic_arg_list().is_some()
        || !seg
            .name_ref()
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "new")
    {
        return;
    }
    let Some(qual) = path.qualifier() else { return };
    if ctx.resolves_to(qual.syntax(), &["std::fs::OpenOptions"]) != Tri::Yes {
        return;
    }
    let Some(std_fs) = sugg::qualify_root_mod(ctx, n, "std::fs", "std::fs") else {
        return;
    };
    let target_indent = ctx.line_indent(n);
    let path_txt = sugg::reindent_node(&open_args[0], target_indent, ctx);
    let repl = format!("{std_fs}::File::create_new({path_txt})");
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![open_args[0].text_range()]);
    if saw_read == 0 {
        // `File::create_new` opens with `.read(true).write(true).create_new(true)` (`O_RDWR`);
        // rewriting write-only (`O_WRONLY`) can fail on write-only paths or strict sandboxes.
        eb = eb
            .downgrade_to_check(
                "`File::create_new` opens read-write (`O_RDWR`), unlike write-only `OpenOptions::write(true).create_new(true)` (`O_WRONLY`); verify read access is acceptable",
            )
            .verified_by(VerifiedBy::Reading);
    }
    let _ = eb;
}

// ============================================================================
// 31. `std-io-pipe` (1.87::lib::anonymous_pipe, C1 advisory for `os_pipe`)
// ============================================================================

pub(crate) const STD_IO_PIPE: RuleSpec = RuleSpec {
    id: "std-io-pipe",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["pipe"]),
    check: check_std_io_pipe,
};

fn check_std_io_pipe(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("os_pipe", n) || !ctx.supports_std(n) {
        return;
    }
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if !args.is_empty() {
        return;
    }
    let res = ctx.resolves_to_external_dep(&ast_utils::peel_parens(&callee), &["os_pipe::pipe"]);
    if res != Tri::No {
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
        if res == Tri::Unknown {
            em = em.downgrade_to_check(
                "opaque glob import in scope; verify `os_pipe::pipe` resolves to external crate",
            );
        }
        let _ = em;
    }
}

// ============================================================================
// 32. `std-fs-file-lock` (1.89::lib::file_lock, C1 advisory for `fs2`/`fd-lock`)
// ============================================================================

pub(crate) const STD_FS_FILE_LOCK: RuleSpec = RuleSpec {
    id: "std-fs-file-lock",
    root_kinds: &[SyntaxKind::USE_TREE, SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&["fs2", "fd_lock", "FileExt", "RwLock"]),
    check: check_std_fs_file_lock,
};

const FS2_LOCK_METHODS: &[&str] = &[
    "lock_exclusive",
    "lock_shared",
    "try_lock_exclusive",
    "try_lock_shared",
    "unlock",
];

fn scope_calls_fs2_lock_method(use_node: &SyntaxNode) -> bool {
    let scope = use_node
        .ancestors()
        .skip(1)
        .find(|a| {
            matches!(
                a.kind(),
                SyntaxKind::BLOCK_EXPR | SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE
            )
        })
        .unwrap_or_else(|| use_node.clone());
    scope.descendants().any(|sub| {
        if let Some((_, m, _)) = ast_utils::match_method_call(&sub) {
            return FS2_LOCK_METHODS.contains(&strip_raw_ident(m.text()));
        }
        false
    })
}

fn fs2_use_tree_imports_file_ext(ut: &ast::UseTree, ctx: &RuleCtx<'_>) -> bool {
    let Some(path) = ut.path() else { return false };
    let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
        return false;
    };
    if segs.as_slice() == ["fs2", "FileExt"] {
        return ctx.resolves_to_external_dep(path.syntax(), &["fs2::FileExt"]) != Tri::No;
    }
    if segs.as_slice() == ["fs2"] {
        if ctx.resolves_to(path.syntax(), &["fs2"]) == Tri::No {
            return false;
        }
        if ut.star_token().is_some() {
            return true;
        }
        if let Some(list) = ut.use_tree_list() {
            return list.use_trees().any(|sub| {
                sub.path()
                    .and_then(|p| extract_path_segments(p.syntax()))
                    .is_some_and(|(_, ss)| ss.first().is_some_and(|s| s == "FileExt"))
            });
        }
    }
    false
}

fn check_std_fs_file_lock(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        if n.ancestors()
            .skip(1)
            .any(|a| a.kind() == SyntaxKind::USE_TREE)
        {
            return;
        }
        if ctx.has_dependency("fs2", n)
            && fs2_use_tree_imports_file_ext(&ut, ctx)
            && scope_calls_fs2_lock_method(n)
        {
            ctx.emit(ast_utils::non_attr_range(n), None)
                .verified_by(VerifiedBy::Reading);
        }
        return;
    }

    let Some((callee, _args)) = ast_utils::match_call(n) else {
        return;
    };
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(method_tok) = path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
    else {
        return;
    };
    let method_name = strip_raw_ident(method_tok.text());
    let Some(qual) = path.qualifier() else { return };

    let fs2_res = if ctx.has_dependency("fs2", n) && FS2_LOCK_METHODS.contains(&method_name) {
        ctx.resolves_to_external_dep(qual.syntax(), &["fs2::FileExt"])
    } else {
        Tri::No
    };
    let fd_lock_res = if ctx.has_dependency("fd-lock", n) && method_name == "new" {
        ctx.resolves_to_external_dep(qual.syntax(), &["fd_lock::RwLock"])
    } else {
        Tri::No
    };
    if fs2_res != Tri::No || fd_lock_res != Tri::No {
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading);
        if fs2_res == Tri::Unknown || fd_lock_res == Tri::Unknown {
            em = em.downgrade_to_check(
                "opaque glob import in scope; verify lock crate path resolves to external crate",
            );
        }
        let _ = em;
    }
}
