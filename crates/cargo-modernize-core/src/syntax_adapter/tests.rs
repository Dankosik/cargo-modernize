use super::green_builder::with_fast_green_builder;
use super::*;
use ra_ap_parser::{LexedStr, TopEntryPoint};

#[test]
fn bom_and_crlf_line_index_are_exact() {
    let raw = "\u{FEFF}fn a() {\r\n    let x = \"привет\";\r\n}\r\n";
    let bom = Utf8BomText::new(raw);
    assert_eq!(bom.bom_len, 3);
    assert!(bom.body.starts_with("fn a()"));

    let idx = LineIndex::new(raw);
    assert_eq!(idx.num_lines(), 4);
    let lc = idx.line_col(raw, 17);
    assert_eq!(lc.line, 2);
    assert_eq!(lc.column, 5);

    let line2_range = idx.line_content_range(raw, 2).unwrap();
    assert_eq!(&raw[line2_range.clone()], "    let x = \"привет\";");
    let lc_end = idx.line_col(raw, line2_range.end);
    assert_eq!(lc_end.line, 2);
    assert_eq!(lc_end.column, "    let x = \"привет\";".chars().count() + 1);
}

#[test]
fn parses_hex_neg_and_escaped_literals() {
    let expr = parse_snippet(
        "-0x10_i64",
        FragmentEntryPoint::Expr,
        RustEdition::Edition2024,
    )
    .unwrap();
    let p = parse_int_literal_node(&expr).unwrap();
    assert_eq!(p.signed, Some(-16));
    assert_eq!(p.unsigned, None);
    assert_eq!(p.radix_prefix, "0x");
    assert_eq!(p.suffix.as_deref(), Some("i64"));

    let s = parse_snippet(
        r#""\n\x61Я""#,
        FragmentEntryPoint::Expr,
        RustEdition::Edition2024,
    )
    .unwrap();
    assert_eq!(literal_pattern_bytes(&s), Some("\naЯ".as_bytes().to_vec()));

    let raw_s = parse_snippet(
        r##"r#"a"b"#"##,
        FragmentEntryPoint::Expr,
        RustEdition::Edition2024,
    )
    .unwrap();
    assert_eq!(literal_pattern_bytes(&raw_s), Some(b"a\"b".to_vec()));
}

#[test]
fn edition_2021_allows_gen_ident_while_2024_reserves_it() {
    let code = "let gen = 1;";
    let ok_2021 = parse_snippet(
        code,
        FragmentEntryPoint::MacroStmts,
        RustEdition::Edition2021,
    );
    assert!(ok_2021.is_ok());
    let err_2024 = parse_snippet(
        code,
        FragmentEntryPoint::MacroStmts,
        RustEdition::Edition2024,
    );
    assert!(err_2024.is_err());
}

#[test]
fn fused_parse_with_summary_matches_green_tree_summary_and_walk_matches_preorder() {
    let src = r#"
/// Doc comment with fenced code:
/// ```rust
/// let x = 1;
/// ```
#[rustversion::since(1.80)]
#[cfg(unix)]
#[my_attr(a + b)]
pub fn demo(v: Option<i32>) -> i32 {
let s = "hello";
let b = b"bytes";
let c = c"cstr";
let _ = stringify!(foo);
let _ = std::include!("other.rs");
if let Some(x) = v {
    x.wrapping_add(1)
} else {
    ((((((0))))))
}
}
"#;
    let lookup = crate::ident_table::CompiledIdentTable::build(
        [
            "Duration",
            "from_secs",
            "include",
            "Some",
            "wrapping_add",
            "matches",
        ],
        &["rustversion", "msrv"],
    );
    let (parsed_fused, sum_fused) =
        parse_source_file_with_summary(src, RustEdition::Edition2024, true, &lookup);
    let parsed_plain = parse_source_file(src, RustEdition::Edition2024);
    let sum_green = scan_green_tree_summary(&parsed_plain.root, true, &lookup);

    assert_eq!(parsed_fused.error_count, parsed_plain.error_count);
    assert_eq!(parsed_fused.root.text().to_string(), src);
    assert_eq!(sum_fused.ident_bits, sum_green.ident_bits);
    assert_eq!(sum_fused.token_kinds, sum_green.token_kinds);
    assert_eq!(
        sum_fused.has_macro_or_attr_tt,
        sum_green.has_macro_or_attr_tt
    );
    assert_eq!(
        sum_fused.has_fenced_doc_comment,
        sum_green.has_fenced_doc_comment
    );
    assert_eq!(sum_fused.has_msrv_attr_ident, sum_green.has_msrv_attr_ident);
    assert_eq!(sum_fused.string_token_ranges, sum_green.string_token_ranges);
    assert!(sum_fused.has_msrv_attr_ident);
    assert!(sum_fused.has_fenced_doc_comment);
    assert!(sum_fused.has_macro_or_attr_tt);
    assert_eq!(sum_fused.string_token_ranges.len(), 4);

    let mut doc_groups = Vec::new();
    for_each_fenced_doc_group_green_in_spans(
        &parsed_fused.root,
        &sum_fused.fenced_doc_spans,
        MAX_AST_DEPTH,
        |materialize_host, toks| {
            doc_groups.push((materialize_host().expect("host node").kind(), toks.len()));
        },
    );
    assert_eq!(doc_groups, vec![(SyntaxKind::FN, 4)]);

    for max_depth in [1usize, 3, 6, 32] {
        let mut expected = Vec::new();
        let mut expected_skipped = 0usize;
        let mut depth = 0usize;
        let mut pre = parsed_fused.root.preorder();
        while let Some(ev) = pre.next() {
            match ev {
                WalkEvent::Enter(n) => {
                    depth += 1;
                    if depth > max_depth {
                        expected_skipped += 1;
                        pre.skip_subtree();
                        continue;
                    }
                    if matches!(
                        n.kind(),
                        SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::MACRO_CALL | SyntaxKind::ATTR
                    ) {
                        expected.push((n.kind(), n.text_range(), n.index()));
                    }
                }
                WalkEvent::Leave(_) => {
                    depth -= 1;
                }
            }
        }

        let mut actual = Vec::new();
        let actual_skipped = walk_green_matching(
            &parsed_fused.root,
            max_depth,
            |view| match view.kind() {
                SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::MACRO_CALL | SyntaxKind::ATTR => {
                    GreenDecision::MatchAndDescend
                }
                _ => GreenDecision::Descend,
            },
            |n| actual.push((n.kind(), n.text_range(), n.index())),
        );
        assert_eq!(actual_skipped, expected_skipped, "max_depth={max_depth}");
        assert_eq!(actual, expected, "max_depth={max_depth}");
    }

    let malformed = parse_source_file("fn broken( { let x = ;;;", RustEdition::Edition2024);
    assert!(malformed.error_count > 0);
    let mut visited = 0usize;
    let _ = walk_green_matching(
        &malformed.root,
        MAX_AST_DEPTH,
        |_| GreenDecision::MatchAndDescend,
        |_| visited += 1,
    );
    assert!(visited > 0);
}

#[test]
fn static_dispatch_green_builder_matches_intersperse_trivia_across_edge_cases() {
    use ra_ap_parser::StrStep;

    let cases = [
        (
            RustEdition::Edition2024,
            "// leading comment\nfn a() {}\n\n// outer\n\n/* block */\nstruct S { /* field */ x: i32 }\n//! inner\nfn b() {}\n",
        ),
        (
            RustEdition::Edition2024,
            "fn tuples(t: ((i32, i32),)) -> i32 { let _ = t.0.1; t.0. }\n",
        ),
        (
            RustEdition::Edition2024,
            "fn bad(x: i32) { let _ = x.1e0; }\n",
        ),
        (
            RustEdition::Edition2015,
            "fn f(dyn: i32, async: i32) { let raw = union; default + dyn + async; }\n",
        ),
        (
            RustEdition::Edition2024,
            "fn f(x: &dyn Send) { let p = &raw const x; }\n",
        ),
        (
            RustEdition::Edition2021,
            "fn broken( { let x = ;;; struct Foo { a: , }\n",
        ),
    ];

    for (edition, src) in cases {
        let ra_ed = edition.to_ra();
        let lexed = LexedStr::new(ra_ed, src);
        let input = lexed.to_input(ra_ed);
        let output = TopEntryPoint::SourceFile.parse(&input);

        let mut ref_errors = lexed.errors().count();
        let ref_green = with_fast_green_builder(lexed.len(), |b| {
            let _ = lexed.intersperse_trivia(&output, &mut |step| match step {
                StrStep::Token { kind, text } => b.token(kind, text),
                StrStep::Enter { kind } => b.start_node(kind),
                StrStep::Exit => b.finish_node(),
                StrStep::Error { .. } => ref_errors += 1,
            });
            b.finish()
        });
        let ref_root = SyntaxNode::new_root(ref_green);

        let lookup = crate::ident_table::CompiledIdentTable::build(
            ["foo", "bar", "Some", "Duration", "matches"],
            &["rustversion", "msrv"],
        );
        let (lazy, sum_lazy) = parse_source_file_lazy(src, edition, true, &lookup);
        let lazy_pre_errors = lazy.error_count;
        let actual = lazy.materialize_green();

        assert_eq!(
            actual.error_count, ref_errors,
            "errors mismatch for {src:?}"
        );
        assert_eq!(
            lazy_pre_errors, ref_errors,
            "pre-materialize errors mismatch for {src:?}"
        );
        assert_eq!(
            format!("{:#?}", actual.root),
            format!("{:#?}", ref_root),
            "tree mismatch for {src:?}"
        );

        let ref_sum = scan_green_tree_summary(&ref_root, true, &lookup);
        assert_eq!(
            sum_lazy.ident_bits, ref_sum.ident_bits,
            "ident_bits for {src:?}"
        );
        assert_eq!(
            sum_lazy.has_macro_or_attr_tt, ref_sum.has_macro_or_attr_tt,
            "has_macro_or_attr_tt for {src:?}"
        );
        assert_eq!(
            sum_lazy.has_fenced_doc_comment, ref_sum.has_fenced_doc_comment,
            "has_fenced_doc_comment for {src:?}"
        );
        assert_eq!(
            sum_lazy.has_msrv_attr_ident, ref_sum.has_msrv_attr_ident,
            "has_msrv_attr_ident for {src:?}"
        );
        assert_eq!(
            sum_lazy.string_token_ranges, ref_sum.string_token_ranges,
            "string_token_ranges for {src:?}"
        );
        for (a, b) in sum_lazy.token_kinds.iter().zip(ref_sum.token_kinds.iter()) {
            assert_eq!(a & b, *b, "token_kinds must be a superset for {src:?}");
        }
        assert_eq!(
            sum_lazy.node_kinds, ref_sum.node_kinds,
            "node_kinds mismatch for {src:?}"
        );
    }
}

#[test]
fn ident_like_mask_matches_contextual_keywords_across_all_editions() {
    let last = SyntaxKind::__LAST as u16;
    assert!((last as usize) < 512, "SyntaxKind exceeded 512-bit mask");
    let editions = [
        ra_ap_syntax::Edition::Edition2015,
        ra_ap_syntax::Edition::Edition2018,
        ra_ap_syntax::Edition::Edition2021,
        ra_ap_syntax::Edition::Edition2024,
    ];
    for raw in 0..last {
        let kind = SyntaxKind::from(raw);
        let expected =
            kind == SyntaxKind::IDENT || editions.iter().any(|&ed| kind.is_contextual_keyword(ed));
        assert_eq!(
            is_ident_like(kind),
            expected,
            "IDENT_LIKE_MASK mismatch for {kind:?} (raw={raw})"
        );
    }
}

#[test]
fn fenced_doc_span_pruned_walk_matches_unpruned_walk() {
    let src = r#"//! Inner fenced doctest:
//! ```
//! let a = 1;
//! ```
//!
//! Plain inner doc without fence.

/// Plain doc without fence.
pub fn no_fence() {}

/// Struct doc with backticks:
/// ```no_run
/// let s = 2;
/// ```
pub struct Foo;

impl Foo {
/// Method doc with tildes:
/// ~~~
/// let m = 3;
/// ~~~
pub fn bar(&self) {}
}

mod inner {
/// Separated by blank line — first group has no fence, second has fence:
/// plain line

/// ```
/// let inner_v = 4;
/// ```
pub fn baz() {}
}
"#;
    let lookup = crate::ident_table::CompiledIdentTable::build(["foo"], &["rustversion", "msrv"]);
    let (lazy, sum) = parse_source_file_lazy(src, RustEdition::Edition2024, false, &lookup);
    assert!(sum.has_fenced_doc_comment);
    assert_eq!(sum.fenced_doc_spans.len(), 4);
    let parsed = lazy.materialize_green();

    type DocGroupRecord = (SyntaxKind, TextRange, Vec<(usize, String)>);
    let mut pruned: Vec<DocGroupRecord> = Vec::new();
    for_each_fenced_doc_group_green_in_spans(
        &parsed.root,
        &sum.fenced_doc_spans,
        MAX_AST_DEPTH,
        |mat, toks| {
            let h = mat().expect("host node");
            pruned.push((
                h.kind(),
                h.text_range(),
                toks.iter().map(|&(o, s)| (o, s.to_string())).collect(),
            ));
        },
    );

    let mut unpruned: Vec<DocGroupRecord> = Vec::new();
    for_each_fenced_doc_group_green_in_spans(&parsed.root, &[], MAX_AST_DEPTH, |mat, toks| {
        let h = mat().expect("host node");
        unpruned.push((
            h.kind(),
            h.text_range(),
            toks.iter().map(|&(o, s)| (o, s.to_string())).collect(),
        ));
    });

    assert_eq!(pruned, unpruned);
    assert_eq!(pruned.len(), 4);

    let mut shallow_count = 0usize;
    for_each_fenced_doc_group_green_in_spans(&parsed.root, &[], 2, |_, _| {
        shallow_count += 1;
    });
    assert!(
        shallow_count < unpruned.len(),
        "max_depth=2 must skip deeply nested doc comments (got {shallow_count} vs {})",
        unpruned.len()
    );
}

#[test]
fn iterative_attr_green_helpers_handle_deep_nesting_without_stack_overflow() {
    let is_skipped = |name: &str| {
        matches!(
            name,
            "doc" | "cfg" | "derive" | "repr" | "allow" | "warn" | "deny" | "forbid" | "expect"
        )
    };
    for depth in [1usize, 16, 64, 128] {
        let mut src = String::from("#[cfg_attr(");
        for _ in 0..depth {
            src.push_str("all(");
        }
        src.push_str("unix");
        for _ in 0..depth {
            src.push(')');
        }
        src.push_str(", my_attr(");
        for _ in 0..depth {
            src.push('(');
        }
        src.push('1');
        for _ in 0..depth {
            src.push(')');
        }
        src.push_str("), no_mangle)]\npub fn f() {}\n");

        let parsed = parse_source_file(&src, RustEdition::Edition2024);
        assert_eq!(parsed.error_count, 0, "depth={depth} should parse cleanly");
        let mut found_attr = false;
        walk_green_matching(
            &parsed.root,
            MAX_AST_DEPTH,
            |view| {
                if view.kind() == SyntaxKind::ATTR {
                    found_attr = true;
                    assert!(
                        view.attr_may_have_extractable_meta(is_skipped),
                        "depth={depth} expected extractable meta"
                    );
                    assert_eq!(
                        view.attr_green_mask(),
                        2,
                        "depth={depth} expected unsafe-attributes bit (2)"
                    );
                    GreenDecision::Skip
                } else {
                    GreenDecision::Descend
                }
            },
            |_| {},
        );
        assert!(found_attr, "depth={depth}");
    }
}

#[test]
fn deeply_nested_parens_binops_and_blocks_never_overflow_stack() {
    const DEPTH: usize = 2_000;
    const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

    let mut binop_src = String::with_capacity(DEPTH * 5 + 32);
    binop_src.push_str("fn g(a: bool) -> bool { a");
    for _ in 0..DEPTH {
        binop_src.push_str(" && a");
    }
    binop_src.push_str(" }\n");
    let parsed_binop = parse_source_file(&binop_src, RustEdition::Edition2024);
    assert_eq!(parsed_binop.error_count, 0);
    let top_bin = parsed_binop
        .root
        .descendants()
        .find(|n| n.kind() == SyntaxKind::BIN_EXPR)
        .expect("outer BIN_EXPR");
    let flat = ast_utils::flatten_bin_op(&top_bin, SyntaxKind::AMP2);
    assert_eq!(flat.len(), MAX_AST_DEPTH + 1);

    let handle = std::thread::Builder::new()
        .name("deep-cst-worker".to_string())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(|| {
            let mut paren_src = String::with_capacity(DEPTH * 2 + 32);
            paren_src.push_str("fn f() -> i32 { ");
            for _ in 0..DEPTH {
                paren_src.push('(');
            }
            paren_src.push('1');
            for _ in 0..DEPTH {
                paren_src.push(')');
            }
            paren_src.push_str(" }\n");
            let parsed_parens = parse_source_file(&paren_src, RustEdition::Edition2024);
            assert_eq!(parsed_parens.error_count, 0);
            let top_paren = parsed_parens
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::PAREN_EXPR)
                .expect("outer PAREN_EXPR");
            assert_eq!(strip_plain_parens(&top_paren).text(), "1");
            assert!(!ast_utils::expr_diverges(&top_paren));

            let mut block_src = String::with_capacity(DEPTH * 4 + 32);
            block_src.push_str("fn h() { ");
            for _ in 0..DEPTH {
                block_src.push_str("{ ");
            }
            block_src.push_str("return;");
            for _ in 0..DEPTH {
                block_src.push_str(" }");
            }
            block_src.push_str(" }\n");
            let parsed_blocks = parse_source_file(&block_src, RustEdition::Edition2024);
            let top_blk = parsed_blocks
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::BLOCK_EXPR)
                .expect("outer BLOCK_EXPR");
            assert!(!ast_utils::expr_diverges(&top_blk));
        })
        .expect("spawn 16 MiB worker thread");
    handle.join().expect("deep CST worker thread panicked");
}

#[test]
fn small_stack_preserves_lifo_across_inline_and_overflow_boundaries() {
    let mut stack = SmallStack::<usize, 4>::new();
    assert_eq!(stack.last(), None);
    assert_eq!(stack.pop(), None);

    for i in 0..10 {
        stack.push(i);
        assert_eq!(stack.last(), Some(&i));
    }
    if let Some(top) = stack.last_mut() {
        *top = 99;
    }
    assert_eq!(stack.pop(), Some(99));
    for expected in (0..9).rev() {
        assert_eq!(stack.pop(), Some(expected));
    }
    assert_eq!(stack.pop(), None);
    assert_eq!(stack.last(), None);
}

#[test]
fn lexed_source_must_wrap_matches_standalone_source_file_parse() {
    let must_wrap_cases = [
        "let x = 1;",
        "use std::time::Duration;\nlet d = Duration::from_secs(60);",
        "#[allow(unused)]\nlet x = 1;",
        "#![allow(unused)]\nlet x = 1;",
        "if true { 1 } else { 2 }",
        "match x { _ => 1 }",
        "const { 1 + 2 }",
        "unsafe { foo() }",
        "async { bar().await }",
        "async move { bar().await }",
        "foo(1, 2);",
        "x.method();",
        "x = 1;",
        "x += 1;",
        "a + b",
        "42",
    ];
    for src in must_wrap_cases {
        let lexed = LexedSource::new(src, RustEdition::Edition2024);
        assert!(
            lexed.must_wrap_for_source_file(),
            "expected must_wrap=true for {src:?}"
        );
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        assert!(
            parsed.error_count > 0,
            "must_wrap=true MUST imply standalone SourceFile fails for {src:?}"
        );
    }

    let standalone_item_cases = [
        "fn main() {}",
        "pub struct Foo(u32);",
        "use std::time::Duration;",
        "const X: i32 = if let Some(a) = None { a } else { 0 };",
        "const fn f() -> u32 { 1 }",
        "unsafe fn g() {}",
        "async fn h() {}",
        "unsafe extern \"C\" { fn c_fn(); }",
        "macro_rules! m { () => {}; }",
        "assert_eq!(1, 1);",
        "std::assert_eq!(1, 1);",
        "#![allow(unused)]\nfn f() {}",
        "#[cfg(test)]\nmod tests {}",
        "union U { a: u8 }",
    ];
    for src in standalone_item_cases {
        let lexed = LexedSource::new(src, RustEdition::Edition2024);
        assert!(
            !lexed.must_wrap_for_source_file(),
            "valid standalone SourceFile MUST NOT set must_wrap=true for {src:?}"
        );
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        assert_eq!(
            parsed.error_count, 0,
            "expected standalone SourceFile to parse cleanly for {src:?}"
        );
    }
}

#[test]
fn local_enum_debug_index_matches_exact_visibility_derive_impl_macro_and_fn_body_rules() {
    let src = r#"
enum PrivateNoDebug { A }

#[derive(Clone, Copy)]
#[allow(dead_code)]
#[cfg(unix)]
#[cfg_attr(unix, repr(u8))]
enum SafeAttrsOnly { A }

pub enum PubNoDebug { A }
pub(crate) enum CrateNoDebug { A }

enum Dup { A }
mod inner {
    enum Dup { B }
}

#[derive(Debug)]
enum DerivedDebug { A }

#[derive(Clone, CustomMacro)]
enum UnknownDerive { A }

#[cfg_attr(test, derive(Debug))]
enum CfgAttrDebug { A }

#[cfg_attr(test, derive(CustomDerive))]
enum CfgAttrCustomDerive { A }

#[cfg_attr(test, my_proc_macro)]
enum CfgAttrCustomAttr { A }

#[my_attr]
enum UnknownAttr { A }

enum ManualDebug { A }
impl std::fmt::Debug for ManualDebug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManualDebug")
    }
}

enum ItemMacroMentioned { A }
my_item_macro!(ItemMacroMentioned);

enum FmtMentioned { A }
my_item_macro!("{FmtMentioned}");

#[test]
fn fn_body_local_enum_is_indexed_and_fn_macros_do_not_disqualify() {
    enum LocalInTestFn { A }
    let x = LocalInTestFn::A;
    assert!(matches!(x, LocalInTestFn::A));
}
"#;
    let parsed = parse_source_file(src, RustEdition::Edition2024);
    let idx = LocalEnumDebugIndex::from_source_file(&parsed.root);
    assert!(!idx.is_empty());
    assert!(idx.private_enum_lacks_debug("PrivateNoDebug"));
    assert!(idx.private_enum_lacks_debug("SafeAttrsOnly"));
    assert!(idx.private_enum_lacks_debug("LocalInTestFn"));
    for excluded in [
        "PubNoDebug",
        "CrateNoDebug",
        "Dup",
        "DerivedDebug",
        "UnknownDerive",
        "CfgAttrDebug",
        "CfgAttrCustomDerive",
        "CfgAttrCustomAttr",
        "UnknownAttr",
        "ManualDebug",
        "ItemMacroMentioned",
        "FmtMentioned",
        "Missing",
    ] {
        assert!(
            !idx.private_enum_lacks_debug(excluded),
            "expected `{excluded}` to be excluded from LocalEnumDebugIndex"
        );
    }

    let out_of_line = parse_source_file(
        "mod external_sub;\nenum Unreachable { A }\n",
        RustEdition::Edition2024,
    );
    assert!(LocalEnumDebugIndex::from_source_file(&out_of_line.root).is_empty());

    let no_enums = parse_source_file("pub fn f() -> u32 { 1 }\n", RustEdition::Edition2024);
    assert!(LocalEnumDebugIndex::from_source_file(&no_enums.root).is_empty());
}

#[test]
fn collect_static_names_green_finds_top_level_nested_and_raw_statics() {
    let src = r#"
static TOP: u32 = 1;
static r#RAW_STAT: u32 = 2;
const NOT_STATIC: u32 = 3;
fn f() {
    static INNER: u32 = 4;
    foo!(static IN_MACRO: u32 = 5);
}
"#;
    let parsed = parse_source_file(src, RustEdition::Edition2024);
    let names = collect_static_names_green(&parsed.root);
    assert_eq!(names.as_ref(), &["INNER", "RAW_STAT", "TOP"]);
}

#[test]
fn summary_tracks_named_use_aliases_and_scope_type_aliases_precisely() {
    let lookup = crate::ident_table::CompiledIdentTable::build(["Lazy"], &[]);
    let cases = [
        ("use std::future::Future as _;\n", false, false, false),
        ("extern crate foo as _;\n", false, false, false),
        ("extern crate foo as bar;\n", true, false, false),
        (
            "pub(crate) fn f() {}\npub(super) fn g() {}\nmod inner { pub fn h() {} }\n",
            false,
            false,
            false,
        ),
        (
            "impl Future for S { type Output = (); }\n",
            false,
            false,
            false,
        ),
        ("trait Tr { type Assoc; }\n", false, false, false),
        ("use once_cell::sync::Lazy as MyLazy;\n", true, false, false),
        (
            "use once_cell::sync::{self, Lazy as L};\n",
            true,
            false,
            false,
        ),
        (
            "type MyLazy<T> = once_cell::sync::Lazy<T>;\n",
            false,
            true,
            false,
        ),
        (
            "fn f() { type LocalAlias = once_cell::sync::Lazy<u32>; }\n",
            false,
            true,
            false,
        ),
        ("use super::my_am;\n", false, false, true),
        (
            "pub fn f() { crate::helpers::is_tty(); }\n",
            false,
            false,
            true,
        ),
        ("mod helpers;\n", false, false, true),
        (
            "cfg_if! { if #[cfg(unix)] { mod helpers; } }\n",
            false,
            false,
            true,
        ),
    ];
    for (src, expect_use_alias, expect_type_alias, expect_cross_mod) in cases {
        let (parsed_fused, sum_fused) =
            parse_source_file_with_summary(src, RustEdition::Edition2024, false, &lookup);
        let (_lazy, sum_lazy) =
            parse_source_file_lazy(src, RustEdition::Edition2024, false, &lookup);
        let sum_green = scan_green_tree_summary(&parsed_fused.root, false, &lookup);
        for (label, sum) in [
            ("fused", &sum_fused),
            ("lazy", &sum_lazy),
            ("green", &sum_green),
        ] {
            assert_eq!(
                sum.has_named_use_alias, expect_use_alias,
                "{label} has_named_use_alias mismatch for {src:?}"
            );
            assert_eq!(
                sum.has_scope_type_alias, expect_type_alias,
                "{label} has_scope_type_alias mismatch for {src:?}"
            );
            assert_eq!(
                sum.has_cross_module_ref, expect_cross_mod,
                "{label} has_cross_module_ref mismatch for {src:?}"
            );
        }
    }
}

#[test]
fn path_expr_green_mask_gates_qualified_sync_wrapper_constructors() {
    let cases = [
        ("new", 0),
        ("::new", 0),
        ("Foo::bar", 0),
        ("SyncWrapper::new", green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR),
        ("Sw::from", green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR),
        ("Sw::default", green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR),
        (
            "sync_wrapper::SyncWrapper::<u32>::from_mut",
            green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR,
        ),
        (
            "SyncWrapper::from_pin_mut",
            green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR,
        ),
        ("Sw::r#into_inner", green_masks::PATH_EXPR_SYNC_WRAPPER_CTOR),
    ];
    for (expr_src, expected) in cases {
        let node = parse_snippet(expr_src, FragmentEntryPoint::Expr, RustEdition::Edition2024)
            .unwrap_or_else(|e| panic!("failed to parse `{expr_src}`: {e}"));
        assert_eq!(node.kind(), SyntaxKind::PATH_EXPR, "{expr_src}");
        assert_eq!(
            GreenNodeView(node.green()).path_expr_green_mask(),
            expected,
            "path_expr_green_mask mismatch for `{expr_src}`"
        );
    }
}
