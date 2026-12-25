//! `std::io`, `std::fs`, `std::path`, and terminal detection modernization rules.

use super::{
    DepGate, DetectorFilter, DispatchHints, KindGate, KindGateCond, MacroDispatch, MethodDispatch,
    MethodShape, RecvShape, RuleCtx, RuleSpec, UseTreeMatch, classify_top_level_use_tree,
    is_option_variant_path,
};
use crate::inventory::RustMinorVersion;
use crate::preds::{
    Tri, extract_binding_ident_str, extract_move_ident_str, is_mutated_after_stmt_slice,
};
use crate::rule::VerifiedBy;
use crate::scope::extract_path_segments;
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::{HasGenericArgs, HasName};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, green_masks,
    parse_snippet, parse_string_literal_value, strip_raw_ident,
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

const IO_READ_TO_STRING: RuleSpec = RuleSpec {
    id: "io-read-to-string",
    root_kinds: &[SyntaxKind::STMT_LIST],
    filter: DetectorFilter::all_idents(&["String", "new", "read_to_string"]),
    dispatch: DispatchHints {
        kind_gates: &[KindGate::StmtList(green_masks::STMT_LIST_IO_READ_TO_STRING)],
        ..DispatchHints::DEFAULT
    },
    check: check_io_read_to_string,
};

struct ReadToStringStmt {
    raw_reader: SyntaxNode,
    buf_arg: SyntaxNode,
    suffix_txt: String,
    extra_holes: Vec<TextRange>,
    via_ufcs: bool,
}

fn match_empty_string_let_stmt(stmt: &SyntaxNode) -> Option<String> {
    let let_s = ast::LetStmt::cast(stmt.clone())?;
    if let_s.let_else().is_some() || let_s.ty().is_some() {
        return None;
    }
    let ast::Pat::IdentPat(ip) = let_s.pat()? else {
        return None;
    };
    if ip.mut_token().is_none() || ip.ref_token().is_some() || ip.pat().is_some() {
        return None;
    }
    let var_name = ip
        .name()
        .and_then(|nm| nm.ident_token())
        .map(|t| strip_raw_ident(t.text()).to_string())?;
    let init = let_s.initializer()?;
    let (callee, c_args) = ast_utils::match_call(init.syntax())?;
    if !c_args.is_empty()
        || !(ast_utils::path_eq_segments(&callee, &["String", "new"])
            || ast_utils::path_eq_segments(&callee, &["std", "string", "String", "new"])
            || ast_utils::path_eq_segments(&callee, &["alloc", "string", "String", "new"]))
    {
        return None;
    }
    Some(var_name)
}

fn match_read_to_string_stmt(stmt: &SyntaxNode, ctx: &RuleCtx<'_>) -> Option<ReadToStringStmt> {
    if stmt.kind() != SyntaxKind::EXPR_STMT {
        return None;
    }
    let expr_node = stmt.first_child()?;
    let (inner_call, suffix_txt, extra_holes) =
        if let Some(try_expr) = ast::TryExpr::cast(expr_node.clone()) {
            let inner = try_expr.expr()?;
            (inner.syntax().clone(), "?".to_string(), Vec::new())
        } else if let Some((call_recv, um, u_args)) = ast_utils::match_method_call(&expr_node) {
            match (strip_raw_ident(um.text()), u_args.as_slice()) {
                ("unwrap", []) => (call_recv, ".unwrap()".to_string(), Vec::new()),
                ("expect", [msg]) => (
                    call_recv,
                    format!(".expect({})", msg.text()),
                    vec![msg.text_range()],
                ),
                _ => return None,
            }
        } else {
            return None;
        };

    if let Some((reader, rm, r_args)) = ast_utils::match_method_call(&inner_call)
        && strip_raw_ident(rm.text()) == "read_to_string"
        && let [buf_arg] = r_args.as_slice()
    {
        return Some(ReadToStringStmt {
            raw_reader: reader,
            buf_arg: buf_arg.clone(),
            suffix_txt,
            extra_holes,
            via_ufcs: false,
        });
    }

    let (callee, c_args) = ast_utils::match_call(&inner_call)?;
    let [reader_arg, buf_arg] = c_args.as_slice() else {
        return None;
    };
    let pe = ast::PathExpr::cast(ast_utils::peel_parens(&callee))?;
    let path = pe.path()?;
    let seg = path.segment()?;
    if seg.generic_arg_list().is_some()
        || !seg
            .name_ref()
            .and_then(|nr| nr.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == "read_to_string")
    {
        return None;
    }
    let qual = path.qualifier()?;
    let res = ctx.resolves_to(qual.syntax(), &["std::io::Read"]);
    let qual_ok = res == Tri::Yes
        || (res == Tri::Unknown
            && extract_path_segments(qual.syntax()).is_some_and(|(_, ss)| {
                matches!(
                    ss.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
                    ["Read"] | ["io", "Read"] | ["std", "io", "Read"]
                )
            }));
    if !qual_ok {
        return None;
    }
    Some(ReadToStringStmt {
        raw_reader: reader_arg.clone(),
        buf_arg: buf_arg.clone(),
        suffix_txt,
        extra_holes,
        via_ufcs: true,
    })
}

fn is_mut_ref_to_var(expr: &SyntaxNode, var_name: &str) -> bool {
    let arg = ast_utils::peel_parens(expr);
    arg.kind() == SyntaxKind::REF_EXPR
        && arg
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MUT_KW)
        && arg
            .last_child()
            .is_some_and(|x| ast_utils::path_eq_segments(&ast_utils::peel_parens(&x), &[var_name]))
}

fn resolve_read_to_string_reader(
    raw_reader: SyntaxNode,
    via_ufcs: bool,
    second_stmt: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> Option<SyntaxNode> {
    let peeled_raw = ast_utils::peel_parens(&raw_reader);
    if via_ufcs
        && peeled_raw.kind() == SyntaxKind::REF_EXPR
        && peeled_raw
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::MUT_KW)
        && let Some(inner) = peeled_raw.last_child()
    {
        return if let Some(r_ident) = extract_move_ident_str(&inner)
            && ctx.is_safe_to_move_after(&r_ident, second_stmt)
        {
            Some(inner)
        } else {
            Some(raw_reader)
        };
    }

    if matches!(
        peeled_raw.kind(),
        SyntaxKind::FIELD_EXPR | SyntaxKind::INDEX_EXPR
    ) {
        ctx.reject(
            second_stmt,
            "field/index reader cannot be moved by value into `std::io::read_to_string`",
        );
        return None;
    }
    if let Some(r_ident) = extract_move_ident_str(&peeled_raw)
        && !ctx.is_safe_to_move_after(&r_ident, second_stmt)
    {
        ctx.reject(
            second_stmt,
            format!("reader `{r_ident}` may still be used after `read_to_string`"),
        );
        return None;
    }
    Some(raw_reader)
}

fn check_io_read_to_string(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let stmts: Vec<SyntaxNode> = n
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    for win in stmts.windows(2) {
        let [first, second] = win else { continue };
        let Some(var_name) = match_empty_string_let_stmt(first) else {
            continue;
        };
        let Some(matched) = match_read_to_string_stmt(second, ctx) else {
            continue;
        };
        if !is_mut_ref_to_var(&matched.buf_arg, &var_name) {
            continue;
        }
        let Some(reader) =
            resolve_read_to_string_reader(matched.raw_reader, matched.via_ufcs, second, ctx)
        else {
            continue;
        };
        if win
            .iter()
            .any(|s| s.descendants().any(|c| c.kind() == SyntaxKind::ATTR))
        {
            continue;
        }
        let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io") else {
            continue;
        };
        let mut_kw = if is_mutated_after_stmt_slice(&var_name, second) {
            "mut "
        } else {
            ""
        };
        let span = TextRange::new(first.text_range().start(), second.text_range().end());
        let repl = format!(
            "let {mut_kw}{var_name} = {std_io}::read_to_string({}){};",
            reader.text(),
            matched.suffix_txt
        );
        let mut holes = vec![reader.text_range()];
        holes.extend(matched.extra_holes);
        let moves_local_reader = extract_move_ident_str(&reader).is_some();
        ctx.emit(span, Some(repl))
            .replacement_kind(ReplacementKind::Stmts)
            .via_ufcs(matched.via_ufcs)
            .preserved_holes(holes)
            .downgrade_if(
                moves_local_reader,
                "moves reader into `std::io::read_to_string`, dropping it on return instead of at enclosing block exit; verify `Drop` timing is acceptable",
            )
            .verified_by(if moves_local_reader {
                VerifiedBy::Reading
            } else {
                VerifiedBy::Build
            });
    }
}

const FS_EXISTS: RuleSpec = RuleSpec {
    id: "fs-exists",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["new", "try_exists"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "try_exists",
            shape: MethodShape::args(0).with_recv(RecvShape::CallExpr),
        }],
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
    let [path_arg] = c_args.as_slice() else {
        return;
    };
    if ast::MethodCallExpr::cast(n.clone())
        .and_then(|mc| mc.generic_arg_list())
        .is_some()
    {
        return;
    }
    let Some((qual, seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    if seg.generic_arg_list().is_some() || strip_raw_ident(leaf.text()) != "new" {
        return;
    }
    let res = ctx.resolves_to(qual.syntax(), &["std::path::Path"]);
    if res == Tri::No {
        return;
    }
    let Some(std_fs) = sugg::qualify_root_mod(ctx, n, "std::fs", "std::fs") else {
        return;
    };
    let repl = format!("{std_fs}::exists({})", path_arg.text());
    let arg_is_str_lit = parse_string_literal_value(&ast_utils::peel_parens(path_arg)).is_some();
    let downgraded = res != Tri::Yes || !arg_is_str_lit;
    let eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![path_arg.text_range()])
        .track_removed_import(qual.syntax())
        .downgrade_if(res != Tri::Yes, "verify `Path` resolves to `std::path::Path`")
        .downgrade_if(
            !arg_is_str_lit,
            "verify argument implements `AsRef<Path>` (not only `AsRef<OsStr>`) and is not a `&mut` reference used afterward (`std::fs::exists` takes `P` by value)",
        );
    if downgraded {
        eb.verified_by(VerifiedBy::Build);
    }
}

const IS_TERMINAL_SEALED_NOTE: &str = "verify receiver implements sealed `std::io::IsTerminal` (unlike `is-terminal`'s blanket `AsFd`/`AsHandle` impl)";

const STD_IS_TERMINAL: RuleSpec = RuleSpec {
    id: "std-is-terminal",
    root_kinds: &[SyntaxKind::CALL_EXPR, SyntaxKind::USE_TREE],
    filter: DetectorFilter::any_ident(&["atty", "is", "is_terminal", "IsTerminal"]),
    dispatch: DispatchHints {
        call_names: &["is_terminal"],
        bare_call_names: &["is"],
        deps: DepGate::PerKindAny(&[
            KindGateCond {
                kind: SyntaxKind::USE_TREE,
                any_dep: &["is-terminal"],
                any_ident: &["is_terminal", "IsTerminal"],
            },
            KindGateCond {
                kind: SyntaxKind::CALL_EXPR,
                any_dep: &["atty"],
                any_ident: &["is"],
            },
            KindGateCond {
                kind: SyntaxKind::CALL_EXPR,
                any_dep: &["is-terminal"],
                any_ident: &["is_terminal"],
            },
        ]),
        widen_on_use_alias: true,
        ..DispatchHints::DEFAULT
    },
    check: check_std_is_terminal,
};

fn check_std_is_terminal_use_tree(ut: &ast::UseTree, n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("is-terminal", n) {
        return;
    }
    match classify_top_level_use_tree(n, &[&["is_terminal"]], &["IsTerminal"]) {
        Some(UseTreeMatch::SingleItem { prefix_range, .. }) => {
            if let Some(path) = ut.path()
                && ctx.resolves_to_external_dep(path.syntax(), &["is_terminal::IsTerminal"])
                    != Tri::No
                && let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io")
            {
                ctx.emit(prefix_range, Some(std_io))
                    .replacement_kind(ReplacementKind::Path)
                    .downgrade_to_check(IS_TERMINAL_SEALED_NOTE)
                    .verified_by(VerifiedBy::Build);
            }
        }
        Some(UseTreeMatch::AllMatchingList { .. } | UseTreeMatch::PartialMatchingList { .. }) => {
            ctx.emit(ast_utils::non_attr_range(n), None)
                .downgrade_to_check(IS_TERMINAL_SEALED_NOTE)
                .verified_by(VerifiedBy::Reading);
        }
        Some(UseTreeMatch::Glob { .. }) | None => {}
    }
}

fn check_atty_is_call(
    callee: &SyntaxNode,
    stream_arg_raw: &SyntaxNode,
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
) -> bool {
    let peeled_callee = ast_utils::peel_parens(callee);
    let callee_res = ctx.resolves_to_external_dep(&peeled_callee, &["atty::is"]);
    if callee_res == Tri::No {
        return false;
    }
    let Some(std_io) = sugg::qualify_root_mod(ctx, n, "std::io", "std::io") else {
        return true;
    };
    let stream_arg = ast_utils::peel_parens(stream_arg_raw);
    const ATTY_STREAMS: &[(&str, &str)] = &[
        ("atty::Stream::Stdout", "stdout()"),
        ("atty::Stream::Stderr", "stderr()"),
        ("atty::Stream::Stdin", "stdin()"),
    ];
    let Some((std_stream, stream_res)) = ATTY_STREAMS.iter().find_map(|&(target, fn_call)| {
        let res = ctx.resolves_to_external_dep(&stream_arg, &[target]);
        (res != Tri::No).then(|| (format!("{std_io}::{fn_call}"), res))
    }) else {
        return true;
    };
    let repl = format!("{std_io}::IsTerminal::is_terminal(&{std_stream})");
    let unknown_res = if callee_res == Tri::Unknown || stream_res == Tri::Unknown {
        Tri::Unknown
    } else {
        Tri::Yes
    };
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .downgrade_on_unknown(unknown_res, "atty")
        .track_removed_import(&peeled_callee)
        .track_removed_import(&stream_arg);
    true
}

fn check_is_terminal_ufcs_call(callee: &SyntaxNode, n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if let Some(pe) = ast::PathExpr::cast(ast_utils::peel_parens(callee))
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
            .downgrade_to_check(IS_TERMINAL_SEALED_NOTE)
            .verified_by(VerifiedBy::Build);
    }
}

fn check_std_is_terminal(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        check_std_is_terminal_use_tree(&ut, n, ctx);
        return;
    }

    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    let [arg] = args.as_slice() else { return };
    if ctx.has_dependency("atty", n) && check_atty_is_call(&callee, arg, n, ctx) {
        return;
    }
    if ctx.has_dependency("is-terminal", n) {
        check_is_terminal_ufcs_call(&callee, n, ctx);
    }
}

const PATH_IS_EMPTY: RuleSpec = RuleSpec {
    id: "path-is-empty",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["as_os_str", "is_empty"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "is_empty",
            shape: MethodShape::args(0).with_recv(RecvShape::MethodNamed("as_os_str")),
        }],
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

const IO_ERROR_OTHER: RuleSpec = RuleSpec {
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
    let [kind_raw, err_arg] = args.as_slice() else {
        return;
    };
    let Some((qual, seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    if seg.generic_arg_list().is_some() || strip_raw_ident(leaf.text()) != "new" {
        return;
    }
    if ctx.resolves_to(qual.syntax(), &["std::io::Error"]) != Tri::Yes {
        return;
    }
    let kind_arg = ast_utils::peel_parens(kind_raw);
    if ctx.resolves_to(&kind_arg, &["std::io::ErrorKind::Other"]) != Tri::Yes {
        return;
    }
    let target_indent = ctx.line_indent(n);
    let err_txt = sugg::reindent_node(err_arg, target_indent, ctx);
    let repl = format!("{}::other({err_txt})", qual.syntax().text());
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![err_arg.text_range()])
        .track_removed_import(&kind_arg);
}

const FILE_CREATE_NEW: RuleSpec = RuleSpec {
    id: "file-create-new",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["create_new", "open"]),
    dispatch: DispatchHints {
        methods: &[MethodDispatch {
            name: "open",
            shape: MethodShape::args(1).with_recv(RecvShape::MethodCall),
        }],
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
    let [path_arg] = open_args.as_slice() else {
        return;
    };
    if strip_raw_ident(open_m.text()) != "open" {
        return;
    }

    let mut saw_read = 0usize;
    let mut saw_write = 0usize;
    let mut saw_create_new = 0usize;
    loop {
        let peeled = ast_utils::peel_parens(&cur);
        if let Some((recv, m, args)) = ast_utils::match_method_call(&peeled) {
            let [flag_arg] = args.as_slice() else { return };
            if !is_true_lit(flag_arg) {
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
    let Some((qual, seg, leaf)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    if seg.generic_arg_list().is_some() || strip_raw_ident(leaf.text()) != "new" {
        return;
    }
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
    let path_txt = sugg::reindent_node(path_arg, target_indent, ctx);
    let repl = format!("{file_path}::create_new({path_txt})");
    let eb = ctx
        .emit(ast_utils::non_attr_range(n), Some(repl))
        .preserved_holes(vec![path_arg.text_range()])
        .track_removed_import(qual.syntax());
    if saw_read == 0 {
        eb.downgrade_to_check(
            "`File::create_new` opens read-write (`O_RDWR`), unlike write-only `OpenOptions::write(true).create_new(true)` (`O_WRONLY`); verify read access is acceptable",
        )
        .verified_by(VerifiedBy::Reading);
    }
}

const STD_IO_PIPE: RuleSpec = RuleSpec {
    id: "std-io-pipe",
    root_kinds: &[SyntaxKind::CALL_EXPR],
    filter: DetectorFilter::all_idents(&["pipe"]),
    dispatch: DispatchHints {
        bare_call_names: &["pipe"],
        deps: DepGate::Any(&["os_pipe"]),
        widen_on_use_alias: true,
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
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading)
            .downgrade_on_unknown(res, "os_pipe::pipe");
    }
}

const STD_FS_FILE_LOCK: RuleSpec = RuleSpec {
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
        deps: DepGate::PerKind(&[
            (SyntaxKind::USE_TREE, &["fs2"]),
            (SyntaxKind::CALL_EXPR, &["fs2", "fd-lock"]),
        ]),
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

fn fs2_use_tree_imports_file_ext(ut: &ast::UseTree, n: &SyntaxNode, ctx: &RuleCtx<'_>) -> bool {
    match classify_top_level_use_tree(n, &[&["fs2"]], &["FileExt"]) {
        Some(UseTreeMatch::SingleItem { .. }) => ut.path().is_some_and(|path| {
            ctx.resolves_to_external_dep(path.syntax(), &["fs2::FileExt"]) != Tri::No
        }),
        Some(
            UseTreeMatch::AllMatchingList { prefix_node, .. }
            | UseTreeMatch::PartialMatchingList { prefix_node }
            | UseTreeMatch::Glob { prefix_node, .. },
        ) => ctx.resolves_to(&prefix_node, &["fs2"]) != Tri::No,
        None => false,
    }
}

fn check_std_fs_file_lock(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.supports_std(n) {
        return;
    }
    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        if ctx.has_dependency("fs2", n)
            && fs2_use_tree_imports_file_ext(&ut, n, ctx)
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
    let Some((qual, _seg, method_tok)) = ast_utils::match_qualified_path_expr(&callee) else {
        return;
    };
    let method_name = strip_raw_ident(method_tok.text());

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
        let unknown_res = if fs2_res == Tri::Unknown || fd_lock_res == Tri::Unknown {
            Tri::Unknown
        } else {
            Tri::Yes
        };
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading)
            .downgrade_on_unknown(unknown_res, "fs2 / fd_lock");
    }
}

const STD_ENV_HOME_DIR: RuleSpec = RuleSpec {
    id: "std-env-home-dir",
    root_kinds: &[
        SyntaxKind::USE_TREE,
        SyntaxKind::CALL_EXPR,
        SyntaxKind::ATTR,
    ],
    filter: DetectorFilter::all_idents(&["home_dir"]),
    dispatch: DispatchHints {
        call_names: &["home_dir"],
        kind_gates: &[KindGate::Attr(green_masks::ATTR_ALLOW_DEPRECATED)],
        deps: DepGate::PerKind(&[
            (SyntaxKind::USE_TREE, &["home"]),
            (SyntaxKind::CALL_EXPR, &["home"]),
        ]),
        ..DispatchHints::DEFAULT
    },
    check: check_std_env_home_dir,
};

fn check_std_env_home_dir_use_tree(ut: &ast::UseTree, n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    match classify_top_level_use_tree(n, &[&["home"]], &["home_dir"]) {
        Some(UseTreeMatch::SingleItem { prefix_range, .. }) => {
            let Some(path) = ut.path() else { return };
            let res = ctx.resolves_to_external_dep(path.syntax(), &["home::home_dir"]);
            if res != Tri::No
                && let Some(std_env) = sugg::qualify_root_mod(ctx, n, "std::env", "std::env")
            {
                ctx.emit(prefix_range, Some(std_env))
                    .replacement_kind(ReplacementKind::Path)
                    .verified_by(VerifiedBy::Build)
                    .downgrade_on_unknown(res, "home::home_dir");
            }
        }
        Some(UseTreeMatch::AllMatchingList { prefix_range, .. }) => {
            let res = ctx.resolves_crate_root_to_external_dep("home", n);
            if res != Tri::No
                && let Some(std_env) = sugg::qualify_root_mod(ctx, n, "std::env", "std::env")
            {
                ctx.emit(prefix_range, Some(std_env))
                    .replacement_kind(ReplacementKind::Path)
                    .verified_by(VerifiedBy::Build)
                    .downgrade_on_unknown(res, "home");
            }
        }
        Some(UseTreeMatch::PartialMatchingList { .. }) => {
            if ctx.resolves_crate_root_to_external_dep("home", n) != Tri::No {
                ctx.emit(ast_utils::non_attr_range(n), None)
                    .verified_by(VerifiedBy::Reading);
            }
        }
        Some(UseTreeMatch::Glob { .. }) | None => {}
    }
}

fn check_std_env_home_dir_call(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some((callee, args)) = ast_utils::match_call(n) else {
        return;
    };
    if !args.is_empty() {
        return;
    }
    let Some((path, _seg, leaf)) = ast_utils::match_path_expr_leaf(&callee) else {
        return;
    };
    let Some(qual) = path.qualifier() else {
        return;
    };
    if strip_raw_ident(leaf.text()) != "home_dir" {
        return;
    }
    let res = ctx.resolves_to_external_dep(path.syntax(), &["home::home_dir"]);
    if res == Tri::No {
        return;
    }
    let Some(std_env) = sugg::qualify_root_mod(ctx, n, "std::env", "std::env") else {
        return;
    };
    ctx.emit(qual.syntax().text_range(), Some(std_env))
        .replacement_kind(ReplacementKind::Path)
        .verified_by(VerifiedBy::Build)
        .downgrade_on_unknown(res, "home::home_dir");
}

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

    if let Some(ut) = ast::UseTree::cast(n.clone()) {
        check_std_env_home_dir_use_tree(&ut, n, ctx);
    } else {
        check_std_env_home_dir_call(n, ctx);
    }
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

const STD_FS_SET_TIMES: RuleSpec = RuleSpec {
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
        bare_call_names: &[
            "set_file_handle_times",
            "set_file_times",
            "set_file_mtime",
            "set_file_atime",
            "set_symlink_file_times",
        ],
        deps: DepGate::Any(&["filetime"]),
        widen_on_use_alias: true,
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
        ctx.emit(ast_utils::non_attr_range(n), None)
            .verified_by(VerifiedBy::Reading)
            .message(
                "use `std::fs::File::set_times` with `std::fs::FileTimes` (Rust 1.75) instead of `filetime::set_file_handle_times`",
            )
            .downgrade_on_unknown(handle_res, "filetime");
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
    ctx.emit(ast_utils::non_attr_range(n), None)
        .verified_by(VerifiedBy::Reading)
        .message(msg)
        .downgrade_on_unknown(active_res, "filetime");
}

const PATHBUF_INTO_STRING: RuleSpec = RuleSpec {
    id: "pathbuf-into-string",
    root_kinds: &[SyntaxKind::METHOD_CALL_EXPR],
    filter: DetectorFilter::all_idents(&["into_os_string", "into_string"]),
    dispatch: DispatchHints {
        methods: &[
            MethodDispatch {
                name: "into_string",
                shape: MethodShape::args(0).with_recv(RecvShape::MethodNamed("into_os_string")),
            },
            MethodDispatch {
                name: "map_err",
                shape: MethodShape::args(1).with_recv(RecvShape::MethodNamed("into_string")),
            },
        ],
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
        && let [c_arg] = c_args.as_slice()
        && is_pb_from_path(&callee)
        && ast_utils::path_eq_segments(&ast_utils::peel_parens(c_arg), &[&param])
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

    if m_name == "map_err"
        && let [arg] = args.as_slice()
    {
        let peeled_recv = ast_utils::peel_parens(&recv);
        let Some(path_recv) = match_into_os_string_into_string(&peeled_recv) else {
            return;
        };
        if !is_pathbuf_from_mapper(arg, ctx) {
            return;
        }
        let repl = format!("{}.into_string()", sugg::recv(&path_recv));
        ctx.emit(ast_utils::non_attr_range(n), Some(repl))
            .verified_by(VerifiedBy::Build)
            .preserved_holes(vec![path_recv.text_range()]);
        return;
    }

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
    let outer_ok = match (strip_raw_ident(p_m.text()), p_args.as_slice()) {
        ("ok" | "unwrap" | "is_ok" | "is_err" | "unwrap_or_default", []) => true,
        ("expect" | "unwrap_or", [_]) => true,
        ("unwrap_or_else", [arg]) => closure_ignores_single_param(arg),
        ("map_err", [arg]) => {
            if is_pathbuf_from_mapper(arg, ctx) {
                return;
            }
            closure_ignores_single_param(arg)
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

const IO_ERROR_KIND_MORE: RuleSpec = RuleSpec {
    id: "io-error-kind-more",
    root_kinds: &[SyntaxKind::BIN_EXPR, SyntaxKind::MACRO_CALL],
    filter: DetectorFilter::all_idents(&["raw_os_error"]),
    dispatch: DispatchHints {
        macros: &[MacroDispatch {
            name: "matches",
            required_tt_ident: Some("raw_os_error"),
        }],
        kind_gates: &[KindGate::BinExpr(green_masks::BIN_IO_ERROR_KIND_MORE)],
        deps: DepGate::Any(&["libc"]),
        ..DispatchHints::DEFAULT
    },
    check: check_io_error_kind_more,
};

const ONE_TO_ONE_LIBC_ERRNO_TO_ERROR_KIND: &[(&str, &str, u32)] = &[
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

fn find_libc_errno_entry(leaf: &str) -> Option<(&'static str, &'static str, u32)> {
    ONE_TO_ONE_LIBC_ERRNO_TO_ERROR_KIND
        .iter()
        .copied()
        .find(|&(e, _, _)| e == leaf)
}

fn lookup_libc_errno(
    node: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> Option<(&'static str, &'static str, u32)> {
    let p = ast_utils::peel_parens(node);
    let (_, segs) = extract_path_segments(&p)?;
    let (errno, kind, min_minor) = find_libc_errno_entry(segs.last()?.as_str())?;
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
    let (errno, kind, min_minor) = find_libc_errno_entry(segs.last()?.as_str())?;
    let is_libc = match segs.as_slice() {
        [root, _] if root == "libc" => true,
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
    let [arg] = args.as_slice() else { return None };
    let c = ast_utils::peel_parens(&callee);
    if !is_option_variant_path(&c, "Some", &c, ctx) {
        return None;
    }
    lookup_libc_errno(arg, ctx)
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

fn emit_io_error_kind_more(
    n: &SyntaxNode,
    anchor: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    err_recv: &SyntaxNode,
    op_str: &str,
    (errno, variant, min_minor): (&str, &str, u32),
    holes: Vec<TextRange>,
) {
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
    let repl = format!("{}.kind() {op_str} {ek_path}", sugg::recv(err_recv));
    ctx.emit(ast_utils::non_attr_range(anchor), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(holes);
}

fn check_io_error_kind_more_macro(mc: &ast::MacroCall, n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    let Some(path) = mc.path() else { return };
    let is_matches = ast_utils::path_eq_segments(path.syntax(), &["matches"])
        || ast_utils::path_eq_segments(path.syntax(), &["core", "matches"])
        || ast_utils::path_eq_segments(path.syntax(), &["std", "matches"]);
    if !is_matches {
        return;
    }
    let Some(inner) = ast_utils::macro_tt_interior(mc) else {
        return;
    };
    if !inner.contains("raw_os_error") {
        return;
    }
    let (scrut_src, pat_opt) = ast_utils::split_first_top_comma(&inner, ctx.edition());
    let Some(pat_src) = pat_opt else { return };
    let pat_trimmed = pat_src.trim().trim_end_matches(',').trim();
    if pat_trimmed.is_empty() || pat_trimmed.contains('|') {
        return;
    }
    let Ok(scrut_node) = parse_snippet(scrut_src.trim(), FragmentEntryPoint::Expr, ctx.edition())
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
    if !is_option_variant_path(tp_path.syntax(), "Some", n, ctx) {
        return;
    }
    let fields: Vec<_> = tp.fields().collect();
    let [only_field] = fields.as_slice() else {
        return;
    };
    let Some(entry) = lookup_libc_errno_in_snippet(only_field.syntax(), n, ctx) else {
        return;
    };
    let anchor = n
        .parent()
        .filter(|p| p.kind() == SyntaxKind::MACRO_EXPR)
        .unwrap_or_else(|| n.clone());
    emit_io_error_kind_more(n, &anchor, ctx, &err_recv, "==", entry, Vec::new());
}

fn check_io_error_kind_more(n: &SyntaxNode, ctx: &mut RuleCtx<'_>) {
    if !ctx.has_dependency("libc", n) || !ctx.supports_std(n) {
        return;
    }

    if let Some(mc) = ast::MacroCall::cast(n.clone()) {
        check_io_error_kind_more_macro(&mc, n, ctx);
        return;
    }

    let (op_str, lhs, rhs) = if let Some((l, r)) = ast_utils::match_bin_op(n, SyntaxKind::EQ2) {
        ("==", l, r)
    } else if let Some((l, r)) = ast_utils::match_bin_op(n, SyntaxKind::NEQ) {
        ("!=", l, r)
    } else {
        return;
    };
    let Some((err_recv, entry)) = match_raw_os_error_call(&lhs)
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
    let hole = vec![err_recv.text_range()];
    emit_io_error_kind_more(n, n, ctx, &err_recv, op_str, entry, hole);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CatalogBundle;
    use crate::context::FileContext;
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;
    use crate::rule::{Applicability, Confidence};
    use crate::syntax_adapter::RustEdition;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    fn file_ctx_with_deps(minor: u32, deps: &[&str]) -> FileContext {
        let mut fc = FileContext::default_for_tests(
            RustMinorVersion::new(1, minor),
            RustEdition::Edition2024,
        );
        fc.known_deps = Some(Arc::new(deps.iter().map(|&d| d.to_string()).collect()));
        fc
    }

    #[test]
    fn rules_declare_declarative_dispatch_hints() {
        for spec in RULES {
            if spec.root_kinds.contains(&SyntaxKind::METHOD_CALL_EXPR) {
                assert!(
                    !spec.dispatch.methods.is_empty(),
                    "`{}` must declare `dispatch.methods`",
                    spec.id
                );
            }
        }

        assert_eq!(
            IO_READ_TO_STRING
                .dispatch
                .kind_mask_for(SyntaxKind::STMT_LIST),
            green_masks::STMT_LIST_IO_READ_TO_STRING
        );
        assert_eq!(
            IO_READ_TO_STRING
                .dispatch
                .extra_required_node_kinds(SyntaxKind::STMT_LIST),
            &[SyntaxKind::LET_STMT]
        );

        let no_deps = file_ctx_with_deps(100, &[]);
        assert!(
            !STD_IS_TERMINAL
                .dispatch
                .eligible_for_file(SyntaxKind::USE_TREE, &no_deps, false)
        );
        assert!(!STD_IS_TERMINAL.dispatch.eligible_for_file(
            SyntaxKind::CALL_EXPR,
            &no_deps,
            false
        ));
        assert!(
            STD_ENV_HOME_DIR
                .dispatch
                .eligible_for_file(SyntaxKind::ATTR, &no_deps, false)
        );
        assert!(!STD_ENV_HOME_DIR.dispatch.eligible_for_file(
            SyntaxKind::USE_TREE,
            &no_deps,
            false
        ));

        let atty_only = file_ctx_with_deps(100, &["atty"]);
        assert!(!STD_IS_TERMINAL.dispatch.eligible_for_file_with(
            SyntaxKind::USE_TREE,
            &atty_only,
            |id| id == "IsTerminal"
        ));
        assert!(STD_IS_TERMINAL.dispatch.eligible_for_file_with(
            SyntaxKind::CALL_EXPR,
            &atty_only,
            |id| id == "is"
        ));
        assert!(!STD_IS_TERMINAL.dispatch.eligible_for_file_with(
            SyntaxKind::CALL_EXPR,
            &atty_only,
            |id| id == "is_terminal"
        ));
        assert_eq!(
            STD_ENV_HOME_DIR.dispatch.kind_mask_for(SyntaxKind::ATTR),
            green_masks::ATTR_ALLOW_DEPRECATED
        );
        assert_eq!(
            IO_ERROR_KIND_MORE
                .dispatch
                .kind_mask_for(SyntaxKind::BIN_EXPR),
            green_masks::BIN_IO_ERROR_KIND_MORE
        );
    }

    #[test]
    fn track_removed_import_preserves_notes_and_non_attr_range_across_io_fs_path_rules() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let fs_src = r#"
use std::path::Path;
pub fn check() -> std::io::Result<bool> {
    #[allow(unused)]
    Path::new("config.toml").try_exists()
}
"#;
        let fs_out = scan_file_default(fs_src, &fc, &cat.ast_rules);
        assert_eq!(fs_out.findings.len(), 1, "{:?}", fs_out.findings);
        let f = &fs_out.findings[0];
        assert_eq!(f.rule_id, "fs-exists");
        assert!(!fs_src[f.byte_range.clone()].contains("#[allow"));
        assert_eq!(f.applicability, Some(Applicability::MaybeIncorrect));
        assert_eq!(f.verified_by, Some(VerifiedBy::Build));
        assert!(
            f.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `Path` unused")),
            "{f:?}"
        );

        let fcn_write_only = r#"
use std::fs::OpenOptions;
use std::path::Path;
pub fn w(p: &Path) -> std::io::Result<std::fs::File> {
    #[allow(unused)]
    OpenOptions::new().write(true).create_new(true).open(p)
}
"#;
        let fcn_out = scan_file_default(fcn_write_only, &fc, &cat.ast_rules);
        assert_eq!(fcn_out.findings.len(), 1, "{:?}", fcn_out.findings);
        let f = &fcn_out.findings[0];
        assert_eq!(f.rule_id, "file-create-new");
        assert!(!fcn_write_only[f.byte_range.clone()].contains("#[allow"));
        assert_eq!(f.applicability, Some(Applicability::MaybeIncorrect));
        assert_eq!(f.confidence, Confidence::Check);
        assert_eq!(f.verified_by, Some(VerifiedBy::Reading));
        let cond = f.check_condition.as_deref().unwrap_or_default();
        assert!(cond.contains("O_WRONLY"), "{f:?}");
        assert!(cond.contains("imported `OpenOptions` unused"), "{f:?}");

        let io_err_src = r#"
use std::io::{Error, ErrorKind};
pub fn mk() -> Error {
    #[allow(unused)]
    Error::new(ErrorKind::Other, "boom")
}
"#;
        let io_err_out = scan_file_default(io_err_src, &fc, &cat.ast_rules);
        assert_eq!(io_err_out.findings.len(), 1, "{:?}", io_err_out.findings);
        let f = &io_err_out.findings[0];
        assert_eq!(f.rule_id, "io-error-other");
        assert_eq!(f.applicability, Some(Applicability::MaybeIncorrect));
        assert_eq!(f.verified_by, Some(VerifiedBy::Build));
        assert!(
            f.check_condition
                .as_deref()
                .is_some_and(|c| c.contains("imported `ErrorKind` unused")),
            "{f:?}"
        );

        let atty_fc = file_ctx_with_deps(100, &["atty"]);
        let atty_src = r#"
use atty::{Stream, is};
pub fn tty() -> bool {
    #[allow(unused)]
    is(Stream::Stdout)
}
"#;
        let atty_out = scan_file_default(atty_src, &atty_fc, &cat.ast_rules);
        assert_eq!(atty_out.findings.len(), 1, "{:?}", atty_out.findings);
        let f = &atty_out.findings[0];
        assert_eq!(f.rule_id, "std-is-terminal");
        let cond = f.check_condition.as_deref().unwrap_or_default();
        assert!(cond.contains("imported `is` unused"), "{f:?}");
        assert!(cond.contains("imported `Stream` unused"), "{f:?}");
    }

    #[test]
    fn use_tree_migrations_handle_lists_globs_and_malformed_input_without_panicking() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc = file_ctx_with_deps(100, &["home", "is-terminal", "fs2"]);

        let src = r#"
use other_mod::*;
use home::{home_dir};
use is_terminal::{IsTerminal};
use fs2::*;
pub fn lock(f: &std::fs::File) {
    let _ = f.lock_exclusive();
    let _ = home_dir();
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        let home_hit = out
            .findings
            .iter()
            .find(|f| f.rule_id == "std-env-home-dir")
            .expect("expected std-env-home-dir finding");
        assert_eq!(
            home_hit.suggested_replacement.as_deref(),
            Some("::std::env")
        );
        assert!(
            home_hit
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("opaque glob import in scope")),
            "{home_hit:?}"
        );

        let clean_list_out = scan_file_default(
            "use home::{home_dir};\npub fn h() -> Option<std::path::PathBuf> { home_dir() }\n",
            &fc,
            &cat.ast_rules,
        );
        let clean_home_hit = clean_list_out
            .findings
            .iter()
            .find(|f| f.rule_id == "std-env-home-dir")
            .expect("expected clean list std-env-home-dir finding");
        assert_eq!(
            clean_home_hit.suggested_replacement.as_deref(),
            Some("std::env")
        );

        let term_hit = out
            .findings
            .iter()
            .find(|f| f.rule_id == "std-is-terminal")
            .expect("expected std-is-terminal finding");
        assert_eq!(term_hit.suggested_replacement, None);
        assert_eq!(term_hit.verified_by, Some(VerifiedBy::Reading));

        assert!(
            out.findings.iter().any(|f| f.rule_id == "std-fs-file-lock"),
            "expected std-fs-file-lock on `use fs2::*;`: {:?}",
            out.findings
        );

        let malformed = "use home::{\nuse is_terminal::{\nuse fs2::{\n";
        let _ = scan_file_default(malformed, &fc, &cat.ast_rules);
    }

    #[test]
    fn home_dir_glob_downgrade_and_all_deps_empty_safe() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let mut fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc.known_deps = Some(Arc::new(BTreeSet::from(["home".to_string()])));
        let src =
            "use some_mod::*;\npub fn h() -> Option<std::path::PathBuf> { home::home_dir() }\n";
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert_eq!(out.findings.len(), 1, "{:?}", out.findings);
        assert_eq!(out.findings[0].rule_id, "std-env-home-dir");
        assert!(
            out.findings[0]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("opaque glob import in scope")),
            "{:?}",
            out.findings[0]
        );
    }

    #[test]
    fn io_read_to_string_checks_cross_host_macro_liveness() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let unsafe_src = r#"
use std::io::Read;

pub fn reused_after_vec_macro<R: Read>(mut r: R) -> (Vec<String>, String) {
    let items = vec![{
        let mut s = String::new();
        r.read_to_string(&mut s).unwrap();
        s
    }];
    let mut rest = String::new();
    let _ = r.read_to_string(&mut rest);
    (items, rest)
}

pub fn reused_in_sibling_vec_arg<R: Read>(mut r: R) -> Vec<String> {
    vec![
        {
            let mut s = String::new();
            r.read_to_string(&mut s).unwrap();
            s
        },
        {
            let mut rest = String::new();
            let _ = r.read_to_string(&mut rest);
            rest
        },
    ]
}
"#;
        let out_unsafe = scan_file_default(unsafe_src, &fc, &cat.ast_rules);
        assert!(
            !out_unsafe
                .findings
                .iter()
                .any(|f| f.rule_id == "io-read-to-string"),
            "reader reused after or across sibling args of an enclosing macro must emit 0 `io-read-to-string` findings: {:?}",
            out_unsafe.findings
        );

        let safe_src = r#"
use std::io::Read;

pub fn last_use_in_vec_macro<R: Read>(mut r: R) -> Vec<String> {
    vec![{
        let mut s = String::new();
        r.read_to_string(&mut s).unwrap();
        s
    }]
}
"#;
        let out_safe = scan_file_default(safe_src, &fc, &cat.ast_rules);
        let hits: Vec<_> = out_safe
            .findings
            .iter()
            .filter(|f| f.rule_id == "io-read-to-string")
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "last-use reader inside `vec![{{ ... }}]` must still match: {:?}",
            out_safe.findings
        );
    }

    #[test]
    fn io_read_to_string_handles_self_reader_liveness_moves_and_macro_hosts() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 101), RustEdition::Edition2024);

        let reused_direct_and_macro = r#"
use std::io::{self, Read};

pub trait ReadExt: Read + Sized {
    fn reused_direct(&mut self) -> io::Result<(String, String)> {
        let mut s = String::new();
        self.read_to_string(&mut s)?;
        let mut rest = String::new();
        let _ = self.read_to_string(&mut rest);
        Ok((s, rest))
    }

    fn reused_ufcs_by_value(&mut self) -> io::Result<(String, String)> {
        let mut s = String::new();
        std::io::Read::read_to_string(self, &mut s)?;
        let mut rest = String::new();
        let _ = self.read_to_string(&mut rest);
        Ok((s, rest))
    }

    fn reused_after_vec_macro(mut self) -> (Vec<String>, Self) {
        let items = vec![{
            let mut s = String::new();
            self.read_to_string(&mut s).unwrap();
            s
        }];
        (items, self)
    }

    fn reused_in_sibling_vec_arg(&mut self) -> Vec<String> {
        vec![
            {
                let mut s = String::new();
                self.read_to_string(&mut s).unwrap();
                s
            },
            {
                let mut rest = String::new();
                let _ = self.read_to_string(&mut rest);
                rest
            },
        ]
    }
}
"#;
        let out_reused = scan_file_default(reused_direct_and_macro, &fc, &cat.ast_rules);
        assert!(
            !out_reused
                .findings
                .iter()
                .any(|f| f.rule_id == "io-read-to-string"),
            "reused `self` (direct, by-value UFCS, and cross-host macro) must emit 0 `io-read-to-string` findings: {:?}",
            out_reused.findings
        );

        let reused_ufcs_mut_ref = r#"
use std::io::{self, Read};

pub trait ReadUfcsExt: Read + Sized {
    fn reused_ufcs_mut_ref(mut self) -> io::Result<(String, Self)> {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut self, &mut s)?;
        Ok((s, self))
    }
}
"#;
        let out_ufcs_reused = scan_file_default(reused_ufcs_mut_ref, &fc, &cat.ast_rules);
        let ufcs_hits: Vec<_> = out_ufcs_reused
            .findings
            .iter()
            .filter(|f| f.rule_id == "io-read-to-string")
            .collect();
        assert_eq!(ufcs_hits.len(), 1, "{:?}", out_ufcs_reused.findings);
        assert_eq!(
            ufcs_hits[0].suggested_replacement.as_deref(),
            Some("let s = std::io::read_to_string(&mut self)?;"),
            "reused UFCS `&mut self` must keep `&mut self` instead of moving `self`: {:?}",
            ufcs_hits[0]
        );
        assert_eq!(ufcs_hits[0].verified_by, Some(VerifiedBy::Build));
        assert!(
            ufcs_hits[0]
                .check_condition
                .as_deref()
                .is_none_or(|c| !c.contains("Drop")),
            "borrowed `&mut self` UFCS rewrite must not carry move `Drop`-timing downgrade: {:?}",
            ufcs_hits[0]
        );

        let last_use_self = r#"
use std::io::{self, Read};

pub trait ReadOwnedExt: Read + Sized {
    fn into_text_direct(mut self) -> io::Result<String> {
        let mut s = String::new();
        self.read_to_string(&mut s)?;
        Ok(s)
    }

    fn into_text_ufcs(mut self) -> io::Result<String> {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut self, &mut s)?;
        Ok(s)
    }

    fn into_text_in_vec_macro(mut self) -> Vec<String> {
        vec![{
            let mut s = String::new();
            self.read_to_string(&mut s).unwrap();
            s
        }]
    }
}
"#;
        let out_last_use = scan_file_default(last_use_self, &fc, &cat.ast_rules);
        let last_hits: Vec<_> = out_last_use
            .findings
            .iter()
            .filter(|f| f.rule_id == "io-read-to-string")
            .collect();
        assert_eq!(
            last_hits.len(),
            3,
            "last-use `mut self` (direct, UFCS, and inside `vec!`) must all match: {:?}",
            out_last_use.findings
        );
        assert_eq!(
            last_hits
                .iter()
                .map(|f| f.suggested_replacement.as_deref())
                .collect::<Vec<_>>(),
            vec![
                Some("let s = std::io::read_to_string(self)?;"),
                Some("let s = std::io::read_to_string(self)?;"),
                Some("let s = std::io::read_to_string(self).unwrap();"),
            ]
        );
        for hit in &last_hits {
            assert_eq!(
                hit.verified_by,
                Some(VerifiedBy::Reading),
                "moving `mut self` must preserve `VerifiedBy::Reading`: {hit:?}"
            );
            assert_eq!(
                hit.confidence,
                Confidence::Check,
                "moving `mut self` must downgrade confidence to `Check`: {hit:?}"
            );
            assert!(
                hit.check_condition
                    .as_deref()
                    .is_some_and(|c| c.contains("verify `Drop` timing")),
                "moving `mut self` must carry the `Drop`-timing downgrade note: {hit:?}"
            );
        }
    }
}
