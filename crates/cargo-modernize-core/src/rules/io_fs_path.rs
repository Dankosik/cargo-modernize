//! `std::io`, `std::fs`, `std::path`, and terminal detection modernization rules.

use super::{DispatchHints, MacroNames};
use crate::inventory::RustMinorVersion;
use crate::preds::{
    Tri, extract_binding_ident_str, is_mutated_after_stmt_slice, is_safe_to_move_after,
};
use crate::rule::VerifiedBy;
use crate::rules::{DetectorFilter, RuleCtx, RuleSpec, import_may_become_unused};
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasName};
use crate::syntax_adapter::green_masks;
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, parse_snippet,
    parse_string_literal_value, strip_raw_ident,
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
    STD_ENV_HOME_DIR,
    STD_FS_SET_TIMES,
    PATHBUF_INTO_STRING,
    IO_ERROR_KIND_MORE,
];

// ============================================================================
// 11. `io-read-to-string` (1.65::lib::io_read_to_string, C3, `std`)
// ============================================================================

pub(crate) const IO_READ_TO_STRING: RuleSpec = RuleSpec {
    id: "io-read-to-string",
    root_kinds: &[SyntaxKind::STMT_LIST],
    filter: DetectorFilter::all_idents(&["String", "new", "read_to_string"]),
    dispatch: DispatchHints {
        stmt_list_mask: green_masks::STMT_LIST_IO_READ_TO_STRING,
        ..DispatchHints::DEFAULT
    },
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

        let reader = if let Some(inner) = ufcs_mut_ref_inner {
            let peeled_inner = ast_utils::peel_parens(&inner);
            if let Some(r_ident) = extract_binding_ident_str(&peeled_inner)
                && is_safe_to_move_after(&r_ident, &win[1])
            {
                inner
            } else {
                raw_reader
            }
        } else {
            // Guard against E0507 (`self.reader` / `arr[i]` cannot be moved out) and E0382 (moving a
            // reader variable that is used later in this/outer block, loop, or closure).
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
            if let Some(r_ident) = extract_binding_ident_str(&peeled_raw)
                && !is_safe_to_move_after(&r_ident, &win[1])
            {
                ctx.reject(
                    &win[1],
                    format!("reader `{r_ident}` may still be used after `read_to_string`"),
                );
                continue;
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
        let mut eb = ctx
            .emit(span, Some(repl))
            .replacement_kind(ReplacementKind::Stmts)
            .via_ufcs(via_ufcs)
            .preserved_holes(holes);
        if extract_binding_ident_str(&ast_utils::peel_parens(&reader)).is_some() {
            eb = eb
                .downgrade_to_check(
                    "moves reader into `std::io::read_to_string`, dropping it on return instead of at enclosing block exit; verify `Drop` timing is acceptable",
                )
                .verified_by(VerifiedBy::Reading);
        } else {
            eb = eb.verified_by(VerifiedBy::Build);
        }
        let _ = eb;
    }
}

// ============================================================================
// 21. `fs-exists` (1.81::lib::fs_try_exists, C1, `std`)
// ============================================================================

pub(crate) const FS_EXISTS: RuleSpec = RuleSpec {
    id: "fs-exists",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["new", "try_exists"]),
    dispatch: DispatchHints {
        method_names: &["try_exists"],
        ..DispatchHints::DEFAULT
    },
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
    let mut notes = Vec::new();
    if res != Tri::Yes {
        notes.push("verify `Path` resolves to `std::path::Path`".to_string());
    }
    // `Path::new` takes `&S: AsRef<OsStr>` (auto-reborrowing `&mut String`/`&mut PathBuf`),
    // whereas `std::fs::exists` takes `P: AsRef<Path>` by value (moving `&mut` refs -> E0382 and
    // rejecting `AsRef<OsStr>`-only wrappers -> E0277). Only string literals are provably safe.
    let arg_is_str_lit = parse_string_literal_value(&ast_utils::peel_parens(&c_args[0])).is_some();
    if !arg_is_str_lit {
        notes.push(
            "verify argument implements `AsRef<Path>` (not only `AsRef<OsStr>`) and is not a `&mut` reference used afterward (`std::fs::exists` takes `P` by value)"
                .to_string(),
        );
    }
    if let Some((lc, segs)) = extract_path_segments(qual.syntax())
        && !lc
        && let Some(lead) = segs.first().map(String::as_str)
        && !matches!(lead, "std" | "core")
    {
        eb = eb.removes_import(lead, segs.len() >= 2);
        if import_may_become_unused(n, lead, n.text_range(), segs.len() >= 2, |_| false) {
            notes.push(format!(
                "removing `Path::new` may leave imported `{lead}` unused under `-D warnings`"
            ));
        }
    }
    if !notes.is_empty() {
        eb = eb
            .downgrade_to_check(notes.join("; "))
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
    dispatch: DispatchHints {
        dep_gate: Some(|rk, fc, _| match rk {
            SyntaxKind::USE_TREE => fc.has_dependency_anywhere("is-terminal"),
            SyntaxKind::CALL_EXPR => {
                fc.has_dependency_anywhere("atty") || fc.has_dependency_anywhere("is-terminal")
            }
            _ => true,
        }),
        ..DispatchHints::DEFAULT
    },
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
            let mut notes = Vec::new();
            if callee_res == Tri::Unknown || stream_res == Tri::Unknown {
                notes.push(
                    "opaque glob import in scope; verify `atty` path resolves to external crate"
                        .to_string(),
                );
            }
            for imported_node in [&ast_utils::peel_parens(&callee), &stream_arg] {
                if let Some((lc, segs)) = extract_path_segments(imported_node)
                    && !lc
                    && let Some(lead) = segs.first().map(String::as_str)
                    && !matches!(lead, "std" | "core")
                {
                    em = em.removes_import(lead, segs.len() >= 2);
                    if import_may_become_unused(n, lead, n.text_range(), segs.len() >= 2, |_| false)
                    {
                        let msg = format!(
                            "removing `atty::is` may leave imported `{lead}` unused under `-D warnings`"
                        );
                        if !notes.contains(&msg) {
                            notes.push(msg);
                        }
                    }
                }
            }
            if !notes.is_empty() {
                em = em
                    .downgrade_to_check(notes.join("; "))
                    .verified_by(VerifiedBy::Build);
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
    dispatch: DispatchHints {
        method_names: &["is_empty"],
        ..DispatchHints::DEFAULT
    },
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
    dispatch: DispatchHints {
        call_names: &["new"],
        ..DispatchHints::DEFAULT
    },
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
    let emit_range = ast_utils::non_attr_range(n);
    let mut eb = ctx
        .emit(emit_range, Some(repl))
        .preserved_holes(vec![args[1].text_range()]);
    if let Some((lc, segs)) = extract_path_segments(&kind_arg)
        && !lc
        && let Some(lead) = segs.first().map(String::as_str)
        && !matches!(lead, "std" | "core")
    {
        eb = eb.removes_import(lead, segs.len() >= 2);
        if import_may_become_unused(n, lead, emit_range, segs.len() >= 2, |_| false) {
            eb = eb
                .downgrade_to_check(format!(
                    "removing `ErrorKind::Other` may leave imported `{lead}` unused under `-D warnings`"
                ))
                .verified_by(VerifiedBy::Build);
        }
    }
    let _ = eb;
}

// ============================================================================
// 30. `file-create-new` (1.77::lib::file_create_new, C1, `std`)
// ============================================================================

pub(crate) const FILE_CREATE_NEW: RuleSpec = RuleSpec {
    id: "file-create-new",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["create_new", "open"]),
    dispatch: DispatchHints {
        method_names: &["open"],
        ..DispatchHints::DEFAULT
    },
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
    let file_path = if ctx.is_imported_item("File", n, &["std::fs::File"]) {
        "File".to_string()
    } else {
        let Some(std_fs) = sugg::qualify_root_mod(ctx, n, "std::fs", "std::fs") else {
            return;
        };
        format!("{std_fs}::File")
    };
    let target_indent = ctx.line_indent(n);
    let path_txt = sugg::reindent_node(&open_args[0], target_indent, ctx);
    let repl = format!("{file_path}::create_new({path_txt})");
    let mut eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![open_args[0].text_range()]);
    let removed_lead = extract_path_segments(qual.syntax()).and_then(|(lc, segs)| {
        let is_mod_qual = segs.len() >= 2;
        (!lc && !matches!(segs.first().map(String::as_str), Some("std" | "core")))
            .then(|| segs.into_iter().next().map(|lead| (lead, is_mod_qual)))
            .flatten()
    });
    if let Some((ref lead, is_mod_qual)) = removed_lead {
        eb = eb.removes_import(lead.clone(), is_mod_qual);
    }
    let unused_import_ident = removed_lead
        .filter(|(lead, is_mod_qual)| {
            import_may_become_unused(n, lead, n.text_range(), *is_mod_qual, |_| false)
        })
        .map(|(lead, _)| lead);
    if saw_read == 0 {
        // `File::create_new` opens with `.read(true).write(true).create_new(true)` (`O_RDWR`);
        // rewriting write-only (`O_WRONLY`) can fail on write-only paths or strict sandboxes.
        let mut note = "`File::create_new` opens read-write (`O_RDWR`), unlike write-only `OpenOptions::write(true).create_new(true)` (`O_WRONLY`); verify read access is acceptable".to_string();
        if let Some(lead) = unused_import_ident {
            note.push_str(&format!(
                "; removing this call may also leave imported `{lead}` unused under `-D warnings`"
            ));
        }
        eb = eb.downgrade_to_check(note).verified_by(VerifiedBy::Reading);
    } else if let Some(lead) = unused_import_ident {
        eb = eb
            .downgrade_to_check(format!(
                "removing `OpenOptions` call may leave imported `{lead}` unused under `-D warnings`"
            ))
            .verified_by(VerifiedBy::Build);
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
    dispatch: DispatchHints {
        dep_gate: Some(|_, fc, _| fc.has_dependency_anywhere("os_pipe")),
        ..DispatchHints::DEFAULT
    },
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
    dispatch: DispatchHints {
        call_names: &[
            "new",
            "lock_exclusive",
            "lock_shared",
            "try_lock_exclusive",
            "try_lock_shared",
            "unlock",
        ],
        dep_gate: Some(|rk, fc, _| match rk {
            SyntaxKind::USE_TREE => fc.has_dependency_anywhere("fs2"),
            SyntaxKind::CALL_EXPR => {
                fc.has_dependency_anywhere("fs2") || fc.has_dependency_anywhere("fd-lock")
            }
            _ => true,
        }),
        ..DispatchHints::DEFAULT
    },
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

// ============================================================================
// 33. `std-env-home-dir` (1.87::note::libraries::pr137327, C1 for `home` crate
//     and stale `#[allow(deprecated)]` around `std::env::home_dir()`)
// ============================================================================

pub(crate) const STD_ENV_HOME_DIR: RuleSpec = RuleSpec {
    id: "std-env-home-dir",
    root_kinds: &[
        SyntaxKind::USE_TREE,
        SyntaxKind::CALL_EXPR,
        SyntaxKind::ATTR,
    ],
    filter: DetectorFilter::all_idents(&["home_dir"]),
    dispatch: DispatchHints {
        call_names: &["home_dir"],
        dep_gate: Some(|rk, fc, _| match rk {
            SyntaxKind::USE_TREE | SyntaxKind::CALL_EXPR => fc.has_dependency_anywhere("home"),
            _ => true,
        }),
        ..DispatchHints::DEFAULT
    },
    check: check_std_env_home_dir,
};

fn check_std_env_home_dir(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        ctx.reject(n, "`std::env::home_dir` requires `std`");
        return;
    }
    if ctx.file_ctx.package_name == "home" {
        ctx.reject(n, "skipping `home` crate implementation itself");
        return;
    }

    if let Some(attr) = ast::Attr::cast(n.clone()) {
        check_stale_home_dir_allow_deprecated(&attr, n, ctx);
        return;
    }

    if !ctx.has_dependency("home", n) {
        return;
    }
    let Some(std_env) = sugg::qualify_root_mod(ctx, n, "std::env", "std::env") else {
        return;
    };

    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        if n.ancestors()
            .skip(1)
            .any(|a| a.kind() == SyntaxKind::USE_TREE)
        {
            return;
        }
        let Some(path) = ut.path() else { return };
        let Some((_lc, segs)) = extract_path_segments(path.syntax()) else {
            return;
        };
        match segs
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["home", "home_dir"] if ut.use_tree_list().is_none() && ut.star_token().is_none() => {
                let res = ctx.resolves_to_external_dep(path.syntax(), &["home::home_dir"]);
                if res != Tri::No
                    && let Some(qual) = path.qualifier()
                {
                    let mut em = ctx
                        .emit(qual.syntax().text_range(), Some(std_env))
                        .replacement_kind(ReplacementKind::Path)
                        .verified_by(VerifiedBy::Build);
                    if res == Tri::Unknown {
                        em = em.downgrade_to_check(
                            "opaque glob import in scope; verify `home::home_dir` resolves to external `home` crate",
                        );
                    }
                    let _ = em;
                }
            }
            ["home"] if ut.use_tree_list().is_some() => {
                let res = ctx.resolves_crate_root_to_external_dep("home", n);
                if res == Tri::No {
                    return;
                }
                let list = ut.use_tree_list().unwrap();
                let mut saw_any = false;
                let mut has_home_dir = false;
                let mut all_home_dir = true;
                for sub in list.use_trees() {
                    saw_any = true;
                    let is_home_dir = sub.use_tree_list().is_none()
                        && sub.star_token().is_none()
                        && sub
                            .path()
                            .and_then(|sp| extract_path_segments(sp.syntax()))
                            .is_some_and(|(lc, s)| !lc && s.as_slice() == ["home_dir"]);
                    if is_home_dir {
                        has_home_dir = true;
                    } else {
                        all_home_dir = false;
                    }
                }
                if saw_any && all_home_dir {
                    let mut em = ctx
                        .emit(path.syntax().text_range(), Some(std_env))
                        .replacement_kind(ReplacementKind::Path)
                        .verified_by(VerifiedBy::Build);
                    if res == Tri::Unknown {
                        em = em.downgrade_to_check(
                            "opaque glob import in scope; verify `home` resolves to external `home` crate",
                        );
                    }
                    let _ = em;
                } else if has_home_dir {
                    ctx.emit(ast_utils::non_attr_range(n), None)
                        .verified_by(VerifiedBy::Reading);
                }
            }
            _ => {}
        }
        return;
    }

    // Qualified `home::home_dir()` call (bare imported calls are handled by the `USE_TREE` branch).
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if !args.is_empty() {
        return;
    }
    let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(&callee)) else {
        return;
    };
    let Some(path) = pe.path() else { return };
    let Some(qual) = path.qualifier() else {
        return;
    };
    if !path
        .segment()
        .and_then(|s| s.name_ref())
        .and_then(|nr| nr.ident_token())
        .is_some_and(|t| strip_raw_ident(t.text()) == "home_dir")
    {
        return;
    }
    let res = ctx.resolves_to_external_dep(path.syntax(), &["home::home_dir"]);
    if res == Tri::No {
        return;
    }
    let mut em = ctx
        .emit(qual.syntax().text_range(), Some(std_env))
        .replacement_kind(ReplacementKind::Path)
        .verified_by(VerifiedBy::Build);
    if res == Tri::Unknown {
        em = em.downgrade_to_check(
            "opaque glob import in scope; verify `home::home_dir` resolves to external `home` crate",
        );
    }
    let _ = em;
}

fn check_stale_home_dir_allow_deprecated(
    attr: &ast::Attr,
    attr_node: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) {
    let Some(meta) = attr.meta() else { return };
    let Some(path) = meta.path() else { return };
    let Some((_, segs)) = extract_path_segments(path.syntax()) else {
        return;
    };
    if segs.as_slice() != ["allow"] {
        return;
    }
    let Some(tt) = meta
        .syntax()
        .descendants()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)
    else {
        return;
    };
    let mut idents = Vec::new();
    for el in tt.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        if tok.kind().is_trivia() || matches!(tok.kind(), SyntaxKind::L_PAREN | SyntaxKind::R_PAREN)
        {
            continue;
        }
        if tok.kind() == SyntaxKind::IDENT {
            idents.push(strip_raw_ident(tok.text()).to_string());
        } else {
            return;
        }
    }
    if idents.as_slice() != ["deprecated"] {
        return;
    }

    let is_inner = attr.excl_token().is_some();
    let Some(parent) = attr_node.parent() else {
        return;
    };
    let scope_node = if is_inner {
        match parent.kind() {
            SyntaxKind::BLOCK_EXPR | SyntaxKind::STMT_LIST => parent,
            _ => return,
        }
    } else {
        match parent.kind() {
            SyntaxKind::FN => {
                let Some(body) = ast::Fn::cast(parent).and_then(|f| f.body()) else {
                    return;
                };
                body.syntax().clone()
            }
            SyntaxKind::EXPR_STMT | SyntaxKind::LET_STMT | SyntaxKind::BLOCK_EXPR => parent,
            _ => return,
        }
    };

    let mut home_dir_calls = 0usize;
    for desc in scope_node.descendants() {
        match desc.kind() {
            SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::MACRO_CALL => return,
            SyntaxKind::CALL_EXPR => {
                let Some((callee, args)) = ast_utils::match_call(&desc) else {
                    return;
                };
                if !args.is_empty()
                    || ctx.resolves_to(&ast_utils::peel_parens(&callee), &["std::env::home_dir"])
                        != Tri::Yes
                {
                    return;
                }
                home_dir_calls += 1;
            }
            _ => {}
        }
    }
    if home_dir_calls == 0 {
        return;
    }
    ctx.emit(attr_node.text_range(), None)
        .verified_by(VerifiedBy::Build)
        .message("`std::env::home_dir()` was un-deprecated in Rust 1.87; this `allow(deprecated)` attribute is no longer needed");
}

// ============================================================================
// 34. `std-fs-set-times` (1.75::lib::file_set_times + 1.99::lib::fs_set_times,
//     C1 advisory for `filetime`)
// ============================================================================

pub(crate) const STD_FS_SET_TIMES: RuleSpec = RuleSpec {
    id: "std-fs-set-times",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::any_ident(&[
        "set_file_handle_times",
        "set_file_times",
        "set_file_mtime",
        "set_file_atime",
        "set_symlink_file_times",
    ]),
    dispatch: DispatchHints {
        dep_gate: Some(|_, fc, _| fc.has_dependency_anywhere("filetime")),
        ..DispatchHints::DEFAULT
    },
    check: check_std_fs_set_times,
};

fn check_std_fs_set_times(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("filetime", n) || !ctx.supports_std(n) {
        return;
    }
    let Some((callee, _args)) = ast_utils::match_call(n) else {
        return;
    };
    let peeled = ast_utils::peel_parens(&callee);

    let handle_res = ctx.resolves_to_external_dep(&peeled, &["filetime::set_file_handle_times"]);
    if handle_res != Tri::No {
        let mut em = ctx
            .emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading)
            .message(
                "use `std::fs::File::set_times` with `std::fs::FileTimes` (Rust 1.75) instead of `filetime::set_file_handle_times`",
            );
        if handle_res == Tri::Unknown {
            em = em.downgrade_to_check(
                "opaque glob import in scope; verify call resolves to the external `filetime` crate",
            );
        }
        let _ = em;
        return;
    }

    let path_res = ctx.resolves_to_external_dep(
        &peeled,
        &[
            "filetime::set_file_times",
            "filetime::set_file_mtime",
            "filetime::set_file_atime",
        ],
    );
    let symlink_res = if path_res == Tri::No {
        ctx.resolves_to_external_dep(&peeled, &["filetime::set_symlink_file_times"])
    } else {
        Tri::No
    };
    let active_res = if path_res != Tri::No {
        path_res
    } else if symlink_res != Tri::No {
        symlink_res
    } else {
        return;
    };

    if ctx.node_ctx(n).effective_msrv < RustMinorVersion::new(1, 99) {
        ctx.reject(
            n,
            "path-based `std::fs::set_times` / `std::fs::set_times_nofollow` require Rust 1.99+",
        );
        return;
    }

    let msg = if symlink_res != Tri::No {
        "use `std::fs::set_times_nofollow` with `std::fs::FileTimes` (Rust 1.99) instead of `filetime::set_symlink_file_times`"
    } else {
        "use `std::fs::set_times` with `std::fs::FileTimes` (Rust 1.99) instead of the `filetime` crate"
    };
    let mut em = ctx
        .emit(ast_utils::non_attr_range(n), None)
        .verified_by(VerifiedBy::Reading)
        .message(msg);
    if active_res == Tri::Unknown {
        em = em.downgrade_to_check(
            "opaque glob import in scope; verify call resolves to the external `filetime` crate",
        );
    }
    let _ = em;
}

// ============================================================================
// 35. `pathbuf-into-string` (1.98::lib::pathbuf_into_string, C3)
// ============================================================================

pub(crate) const PATHBUF_INTO_STRING: RuleSpec = RuleSpec {
    id: "pathbuf-into-string",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["into_os_string", "into_string"]),
    dispatch: DispatchHints {
        method_names: &["into_string", "map_err"],
        ..DispatchHints::DEFAULT
    },
    check: check_pathbuf_into_string,
};

fn is_pathbuf_from_mapper(arg: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    let a = ast_utils::peel_parens(arg);
    let is_pb_from_path = |node: &SyntaxNode| -> bool {
        let p = ast_utils::peel_parens(node);
        let Some(pe) = ast::PathExpr::cast(p) else {
            return false;
        };
        let Some(path) = pe.path() else { return false };
        if !path
            .segment()
            .and_then(|s| s.name_ref())
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "from")
        {
            return false;
        }
        path.qualifier()
            .is_some_and(|q| ctx.resolves_to(q.syntax(), &["std::path::PathBuf"]) == Tri::Yes)
    };
    if is_pb_from_path(&a) {
        return true;
    }
    if let Some((param, body)) = ast_utils::match_closure_1(&a)
        && let Some((callee, c_args)) =
            ast_utils::match_call(&ast_utils::peel_blocks_and_parens(&body))
        && c_args.len() == 1
        && is_pb_from_path(&callee)
        && ast_utils::path_eq_segments(&ast_utils::peel_parens(&c_args[0]), &[&param])
    {
        return true;
    }
    false
}

fn closure_ignores_single_param(arg: &SyntaxNode) -> bool {
    let a = ast_utils::peel_parens(arg);
    let Some(cl) = ast::ClosureExpr::cast(a) else {
        return false;
    };
    let (Some(pl), Some(body)) = (cl.param_list(), cl.body()) else {
        return false;
    };
    let params: Vec<ast::Param> = pl.params().collect();
    let [only] = params.as_slice() else {
        return false;
    };
    let Some(pat) = only.pat() else {
        return false;
    };
    if pat.syntax().kind() == SyntaxKind::WILDCARD_PAT {
        return true;
    }
    if let Some(ident) = extract_binding_ident_str(pat.syntax()) {
        return !ast_utils::mentions_ident(body.syntax(), &ident);
    }
    if let ast::Pat::IdentPat(ip) = pat
        && let Some(tok) = ip.name().and_then(|n| n.ident_token())
    {
        let name = strip_raw_ident(tok.text());
        return !ast_utils::mentions_ident(body.syntax(), name);
    }
    false
}

fn match_into_os_string_into_string(node: &SyntaxNode) -> Option<SyntaxNode> {
    if ast::MethodCallExpr::cast(node.clone())
        .and_then(|mc| mc.generic_arg_list())
        .is_some()
    {
        return None;
    }
    let (recv, m, args) = ast_utils::match_method_call(node)?;
    if strip_raw_ident(m.text()) != "into_string" || !args.is_empty() {
        return None;
    }
    let peeled_recv = ast_utils::peel_parens(&recv);
    if ast::MethodCallExpr::cast(peeled_recv.clone())
        .and_then(|mc| mc.generic_arg_list())
        .is_some()
    {
        return None;
    }
    let (inner_recv, inner_m, inner_args) = ast_utils::match_method_call(&peeled_recv)?;
    if strip_raw_ident(inner_m.text()) != "into_os_string" || !inner_args.is_empty() {
        return None;
    }
    Some(inner_recv)
}

fn check_pathbuf_into_string(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    let Some((recv, m, args)) = ast_utils::match_method_call(n) else {
        return;
    };
    let m_name = strip_raw_ident(m.text());

    // Form 2: `<p>.into_os_string().into_string().map_err(PathBuf::from)` -> `<p>.into_string()`
    if m_name == "map_err" && args.len() == 1 {
        let peeled_recv = ast_utils::peel_parens(&recv);
        let Some(path_recv) = match_into_os_string_into_string(&peeled_recv) else {
            return;
        };
        if !is_pathbuf_from_mapper(&args[0], ctx) {
            return;
        }
        let repl = format!("{}.into_string()", sugg::recv(&path_recv));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![path_recv.text_range()]);
        return;
    }

    // Form 1: `<p>.into_os_string().into_string()` when outer combinator discards `Err(OsString)`.
    if m_name != "into_string" {
        return;
    }
    let Some(path_recv) = match_into_os_string_into_string(n) else {
        return;
    };
    let Some(parent) = n.parent() else {
        ctx.reject(
            n,
            "caller may observe `Err(OsString)`; `PathBuf::into_string()` returns `Result<String, PathBuf>`",
        );
        return;
    };
    let Some((p_recv, p_m, p_args)) = ast_utils::match_method_call(&parent) else {
        ctx.reject(
            n,
            "caller may observe `Err(OsString)`; `PathBuf::into_string()` returns `Result<String, PathBuf>`",
        );
        return;
    };
    if p_recv != *n {
        return;
    }
    let outer_ok = match strip_raw_ident(p_m.text()) {
        "ok" | "unwrap" | "is_ok" | "is_err" | "unwrap_or_default" if p_args.is_empty() => true,
        "expect" | "unwrap_or" if p_args.len() == 1 => true,
        "unwrap_or_else" if p_args.len() == 1 => closure_ignores_single_param(&p_args[0]),
        "map_err" if p_args.len() == 1 => {
            if is_pathbuf_from_mapper(&p_args[0], ctx) {
                return;
            }
            closure_ignores_single_param(&p_args[0])
        }
        _ => false,
    };
    if !outer_ok {
        ctx.reject(
            n,
            "caller inspects `Err(OsString)`; `PathBuf::into_string()` returns `Result<String, PathBuf>` instead",
        );
        return;
    }
    let repl = format!("{}.into_string()", sugg::recv(&path_recv));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![path_recv.text_range()]);
}

// ============================================================================
// 36. `io-error-kind-more` (1.83 & 1.85 `io::ErrorKind` variants, C3 for `libc`)
// ============================================================================

pub(crate) const IO_ERROR_KIND_MORE: RuleSpec = RuleSpec {
    id: "io-error-kind-more",
    root_kinds: &[SyntaxKind::BIN_EXPR, SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["raw_os_error"]),
    dispatch: DispatchHints {
        macro_names: MacroNames::Static(&["matches"]),
        dep_gate: Some(|_, fc, _| fc.has_dependency_anywhere("libc")),
        ..DispatchHints::DEFAULT
    },
    check: check_io_error_kind_more,
};

/// Strictly 1-to-1 Unix `libc` errno -> `std::io::ErrorKind` mappings (16 in 1.83 + 2 in 1.85).
/// Ambiguous/merged errnos (`EPERM`/`EACCES`, `EAGAIN`/`EWOULDBLOCK`, `EDEADLOCK`) are excluded.
const LIBC_ERRNO_TO_ERROR_KIND: &[(&str, &str, u32)] = &[
    ("EROFS", "ReadOnlyFilesystem", 83),
    ("E2BIG", "ArgumentListTooLong", 83),
    ("EBUSY", "ResourceBusy", 83),
    ("ENOTDIR", "NotADirectory", 83),
    ("EISDIR", "IsADirectory", 83),
    ("ENOTEMPTY", "DirectoryNotEmpty", 83),
    ("ENOSPC", "StorageFull", 83),
    ("EFBIG", "FileTooLarge", 83),
    ("EMLINK", "TooManyLinks", 83),
    ("ESPIPE", "NotSeekable", 83),
    ("EDEADLK", "Deadlock", 83),
    ("ETXTBSY", "ExecutableFileBusy", 83),
    ("EHOSTUNREACH", "HostUnreachable", 83),
    ("ENETUNREACH", "NetworkUnreachable", 83),
    ("ENETDOWN", "NetworkDown", 83),
    ("ESTALE", "StaleNetworkFileHandle", 83),
    ("EXDEV", "CrossesDevices", 85),
    ("EDQUOT", "QuotaExceeded", 85),
];

fn lookup_libc_errno(
    node: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<(&'static str, &'static str, u32)> {
    let p = ast_utils::peel_parens(node);
    let (_, segs) = extract_path_segments(&p)?;
    let leaf = segs.last()?.as_str();
    let &(errno, kind, min_minor) = LIBC_ERRNO_TO_ERROR_KIND
        .iter()
        .find(|&&(e, _, _)| e == leaf)?;
    let target = format!("libc::{errno}");
    let res = ctx.resolves_to_external_dep(&p, &[&target]);
    (res != Tri::No).then_some((errno, kind, min_minor))
}

fn lookup_libc_errno_in_snippet(
    node: &SyntaxNode,
    scope_site: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<(&'static str, &'static str, u32)> {
    let p = ast_utils::peel_parens(node);
    let (lc, segs) = extract_path_segments(&p)?;
    let leaf = segs.last()?.as_str();
    let &(errno, kind, min_minor) = LIBC_ERRNO_TO_ERROR_KIND
        .iter()
        .find(|&&(e, _, _)| e == leaf)?;
    let is_libc = match segs
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["libc", _] => true,
        [_] if !lc => {
            let target = format!("libc::{errno}");
            ctx.is_imported_item(errno, scope_site, &[&target])
        }
        _ => false,
    };
    is_libc.then_some((errno, kind, min_minor))
}

fn match_raw_os_error_call(expr: &SyntaxNode) -> Option<SyntaxNode> {
    let e = ast_utils::peel_parens(expr);
    let (recv, m, args) = ast_utils::match_method_call(&e)?;
    (strip_raw_ident(m.text()) == "raw_os_error" && args.is_empty()).then_some(recv)
}

fn match_some_libc_errno_expr(
    expr: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<(&'static str, &'static str, u32)> {
    let e = ast_utils::peel_parens(expr);
    let (callee, args) = ast_utils::match_call(&e)?;
    if args.len() != 1 {
        return None;
    }
    let c = ast_utils::peel_parens(&callee);
    let is_some = (ast_utils::path_eq_segments(&c, &["Some"])
        && ctx.is_unshadowed_prelude("Some", &c) != Tri::No)
        || ast_utils::path_eq_segments(&c, &["core", "option", "Option", "Some"])
        || ast_utils::path_eq_segments(&c, &["std", "option", "Option", "Some"]);
    if !is_some {
        return None;
    }
    lookup_libc_errno(&args[0], ctx)
}

fn subtree_calls_raw_os_error(node: &SyntaxNode) -> bool {
    node.descendants().any(|d| {
        ast_utils::match_method_call(&d)
            .is_some_and(|(_, m, _)| strip_raw_ident(m.text()) == "raw_os_error")
    })
}

fn has_sibling_raw_os_error_check(bin_expr: &SyntaxNode) -> bool {
    let mut cur = bin_expr.clone();
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            SyntaxKind::PAREN_EXPR => {}
            SyntaxKind::BIN_EXPR => {
                if ast_utils::match_bin_op(&parent, SyntaxKind::PIPE2).is_some()
                    || ast_utils::match_bin_op(&parent, SyntaxKind::AMP2).is_some()
                {
                    for sib in parent.children() {
                        if sib != cur && subtree_calls_raw_os_error(&sib) {
                            return true;
                        }
                    }
                } else {
                    break;
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(parent.clone())
                    && ie.condition().is_some_and(|c| c.syntax() == &cur)
                {
                    if let Some(ast::ElseBranch::IfExpr(else_if)) = ie.else_branch()
                        && subtree_calls_raw_os_error(else_if.syntax())
                    {
                        return true;
                    }
                    if let Some(outer_if) = parent.parent().and_then(ast::IfExpr::cast)
                        && outer_if
                            .condition()
                            .is_some_and(|c| subtree_calls_raw_os_error(c.syntax()))
                    {
                        return true;
                    }
                }
                break;
            }
            SyntaxKind::MATCH_GUARD => {}
            SyntaxKind::MATCH_ARM => {
                if let Some(arm_list) = parent.parent()
                    && arm_list.kind() == SyntaxKind::MATCH_ARM_LIST
                {
                    for sib_arm in arm_list.children() {
                        if sib_arm != parent && subtree_calls_raw_os_error(&sib_arm) {
                            return true;
                        }
                    }
                }
                break;
            }
            _ => break,
        }
        cur = parent;
    }
    false
}

fn qualify_error_kind_variant(
    variant: &str,
    site: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<String> {
    if ctx.is_imported_item("ErrorKind", site, &["std::io::ErrorKind"]) {
        Some(format!("ErrorKind::{variant}"))
    } else if ctx.is_imported_item("io", site, &["std::io"]) {
        Some(format!("io::ErrorKind::{variant}"))
    } else {
        let std_io = sugg::qualify_root_mod(ctx, site, "std::io", "std::io")?;
        Some(format!("{std_io}::ErrorKind::{variant}"))
    }
}

fn check_io_error_kind_more(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("libc", n) || !ctx.supports_std(n) {
        return;
    }

    if let Some(mc) = ast::MacroCall::cast(n.clone()) {
        let Some(path) = mc.path() else { return };
        let is_matches = ast_utils::path_eq_segments(path.syntax(), &["matches"])
            || ast_utils::path_eq_segments(path.syntax(), &["core", "matches"])
            || ast_utils::path_eq_segments(path.syntax(), &["std", "matches"]);
        if !is_matches {
            return;
        }
        let Some(tt) = mc.token_tree() else { return };
        let tt_text = tt.syntax().text().to_string();
        let Some(inner) = tt_text.get(1..tt_text.len().saturating_sub(1)) else {
            return;
        };
        let (scrut_src, pat_opt) = ast_utils::split_first_top_comma(inner, ctx.edition());
        let Some(pat_src) = pat_opt else { return };
        let pat_trimmed = pat_src.trim().trim_end_matches(',').trim();
        if pat_trimmed.is_empty() || pat_trimmed.contains('|') {
            return;
        }
        let Ok(scrut_node) =
            parse_snippet(scrut_src.trim(), FragmentEntryPoint::Expr, ctx.edition())
        else {
            return;
        };
        let Some(err_recv) = match_raw_os_error_call(&scrut_node) else {
            return;
        };
        let Ok(pat_node) = parse_snippet(pat_trimmed, FragmentEntryPoint::Pattern, ctx.edition())
        else {
            return;
        };
        let peeled_pat = ast_utils::peel_parens(&pat_node);
        let Some(tp) = ast::TupleStructPat::cast(peeled_pat) else {
            return;
        };
        let Some(tp_path) = tp.path() else { return };
        let is_some = (ast_utils::path_eq_segments(tp_path.syntax(), &["Some"])
            && ctx.is_unshadowed_prelude("Some", n) != Tri::No)
            || ast_utils::path_eq_segments(tp_path.syntax(), &["core", "option", "Option", "Some"])
            || ast_utils::path_eq_segments(tp_path.syntax(), &["std", "option", "Option", "Some"]);
        if !is_some {
            return;
        }
        let fields: Vec<_> = tp.fields().collect();
        let [only_field] = fields.as_slice() else {
            return;
        };
        let Some((errno, variant, min_minor)) =
            lookup_libc_errno_in_snippet(only_field.syntax(), n, ctx)
        else {
            return;
        };
        if ctx.node_ctx(n).effective_msrv < RustMinorVersion::new(1, min_minor) {
            ctx.reject(
                n,
                format!(
                    "`io::ErrorKind::{variant}` (for `libc::{errno}`) requires Rust 1.{min_minor}+"
                ),
            );
            return;
        }
        let Some(ek_path) = qualify_error_kind_variant(variant, n, ctx) else {
            return;
        };
        let repl = format!("{}.kind() == {ek_path}", sugg::recv(&err_recv));
        let anchor = n
            .parent()
            .filter(|p| p.kind() == SyntaxKind::MACRO_EXPR)
            .unwrap_or_else(|| n.clone());
        ctx.emit(ast_utils::non_attr_range(&anchor), Some(repl))
            .verified_by(VerifiedBy::Build);
        return;
    }

    // Form 1: `err.raw_os_error() == Some(libc::EROFS)` (or `!=`, or reversed operand order)
    let (op_str, lhs, rhs) = if let Some((l, r)) = ast_utils::match_bin_op(n, SyntaxKind::EQ2) {
        ("==", l, r)
    } else if let Some((l, r)) = ast_utils::match_bin_op(n, SyntaxKind::NEQ) {
        ("!=", l, r)
    } else {
        return;
    };
    let Some((err_recv, (errno, variant, min_minor))) = match_raw_os_error_call(&lhs)
        .and_then(|r| match_some_libc_errno_expr(&rhs, ctx).map(|e| (r, e)))
        .or_else(|| {
            match_raw_os_error_call(&rhs)
                .and_then(|r| match_some_libc_errno_expr(&lhs, ctx).map(|e| (r, e)))
        })
    else {
        return;
    };
    if has_sibling_raw_os_error_check(n) {
        ctx.reject(
            n,
            "sibling branch also inspects `raw_os_error()`; keep raw errno checks uniform",
        );
        return;
    }
    if ctx.node_ctx(n).effective_msrv < RustMinorVersion::new(1, min_minor) {
        ctx.reject(
            n,
            format!(
                "`io::ErrorKind::{variant}` (for `libc::{errno}`) requires Rust 1.{min_minor}+"
            ),
        );
        return;
    }
    let Some(ek_path) = qualify_error_kind_variant(variant, n, ctx) else {
        return;
    };
    let repl = format!("{}.kind() {op_str} {ek_path}", sugg::recv(&err_recv));
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![err_recv.text_range()]);
}
