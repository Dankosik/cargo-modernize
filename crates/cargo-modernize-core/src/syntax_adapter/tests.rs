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
    // Offset of `let` on line 2: 3 (BOM) + 10 ("fn a() {\r\n") + 4 ("    ") = 17
    let lc = idx.line_col(raw, 17);
    assert_eq!(lc.line, 2);
    assert_eq!(lc.column, 5);

    // End of line 2 right at `\r`: column counts Unicode scalar chars ("привет" = 6 chars, not 12 bytes!)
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

    // Verify green doc collector matches host node & token count.
    let mut doc_groups = Vec::new();
    for_each_fenced_doc_group_green_in_spans(
        &parsed_fused.root,
        &sum_fused.fenced_doc_spans,
        |materialize_host, toks| {
            doc_groups.push((materialize_host().kind(), toks.len()));
        },
    );
    assert_eq!(doc_groups, vec![(SyntaxKind::FN, 4)]);

    // Verify `walk_green_matching` matches `root.preorder()` node-for-node and depth-for-depth.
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

    // Verify malformed/empty syntax never panics in `walk_green_matching`.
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
        // Attached line/block comments, blank-line separation, inner comments, doc comments.
        (
            RustEdition::Edition2024,
            "// leading comment\nfn a() {}\n\n// outer\n\n/* block */\nstruct S { /* field */ x: i32 }\n//! inner\nfn b() {}\n",
        ),
        // Tuple field access FloatSplit (`t.0.1`) and pseudo-dot (`t.0.`).
        (
            RustEdition::Edition2024,
            "fn tuples(t: ((i32, i32),)) -> i32 { let _ = t.0.1; t.0. }\n",
        ),
        // Illegal float literal without dot (`x.1e0`) triggering FloatSplit None error.
        (
            RustEdition::Edition2024,
            "fn bad(x: i32) { let _ = x.1e0; }\n",
        ),
        // Contextual keywords across Edition 2015 vs 2024.
        (
            RustEdition::Edition2015,
            "fn f(dyn: i32, async: i32) { let raw = union; default + dyn + async; }\n",
        ),
        (
            RustEdition::Edition2024,
            "fn f(x: &dyn Send) { let p = &raw const x; }\n",
        ),
        // Broken syntax recovery.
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
    for_each_fenced_doc_group_green_in_spans(&parsed.root, &sum.fenced_doc_spans, |mat, toks| {
        let h = mat();
        pruned.push((
            h.kind(),
            h.text_range(),
            toks.iter().map(|&(o, s)| (o, s.to_string())).collect(),
        ));
    });

    let mut unpruned: Vec<DocGroupRecord> = Vec::new();
    for_each_fenced_doc_group_green_in_spans(&parsed.root, &[], |mat, toks| {
        let h = mat();
        unpruned.push((
            h.kind(),
            h.text_range(),
            toks.iter().map(|&(o, s)| (o, s.to_string())).collect(),
        ));
    });

    assert_eq!(pruned, unpruned);
    assert_eq!(pruned.len(), 4);
}

#[test]
fn iterative_attr_green_helpers_handle_deep_nesting_without_stack_overflow() {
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
                        view.attr_may_have_extractable_meta(),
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
