use cargo_modernize_core::{
    Applicability, CatalogBundle, CompiledRule, Confidence, FileContext, RustEdition,
    RustMinorVersion, scan_file_default,
};
use proptest::prelude::*;
use std::sync::Arc;

fn builtin_rules_subset(ids: &[&str]) -> Vec<CompiledRule> {
    let cat = CatalogBundle::builtin().expect("builtin catalog");
    let rules: Vec<CompiledRule> = cat
        .ast_rules
        .iter()
        .filter(|r| ids.contains(&r.id()))
        .cloned()
        .collect();
    assert_eq!(
        rules.len(),
        ids.len(),
        "missing expected built-in rule IDs from subset {ids:?}"
    );
    rules
}

fn all_builtin_rules() -> Vec<CompiledRule> {
    CatalogBundle::builtin()
        .expect("builtin catalog")
        .ast_rules
        .clone()
}

fn test_ctx() -> FileContext {
    FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2021)
}

fn wrap_parens(expr: &str, depth: usize) -> String {
    let mut out = expr.to_string();
    for _ in 0..depth {
        out = format!("({out})");
    }
    out
}

fn wrap_plain_blocks(expr: &str, depth: usize) -> String {
    let mut out = expr.to_string();
    for _ in 0..depth {
        out = format!("{{ {out} }}");
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_bom_and_crlf_preserve_findings_and_exact_spans(
        mins in 1u32..120u32,
        prefix_comment in "[a-zA-Z0-9_ АБВГДяюэ😀🦀]{0,24}",
        indent in 0usize..8usize,
    ) {
        let rules = builtin_rules_subset(&["duration-units", "option-is-none-or"]);
        let ctx = test_ctx();
        let secs = mins * 60;
        let pad = " ".repeat(indent);

        let lf_src = format!(
            "// {prefix_comment}\nuse std::time::Duration;\n\n/// Example:\n/// ```\n/// # use std::time::Duration;\n/// let d = Duration::from_secs({secs});\n/// ```\npub fn demo(opt: Option<i32>) -> Duration {{\n{pad}let _ = assert_eq!(Duration::from_secs({secs}), Duration::from_secs(5));\n{pad}let _ = opt.map_or(true, |x| x > 0);\n{pad}Duration::from_secs({secs})\n}}\n"
        );
        let bom_lf_src = format!("\u{FEFF}{lf_src}");
        let crlf_src = lf_src.replace('\n', "\r\n");
        let bom_crlf_src = format!("\u{FEFF}{crlf_src}");

        let out_lf = scan_file_default(&lf_src, &ctx, &rules);
        let out_bom_lf = scan_file_default(&bom_lf_src, &ctx, &rules);
        let out_crlf = scan_file_default(&crlf_src, &ctx, &rules);
        let out_bom_crlf = scan_file_default(&bom_crlf_src, &ctx, &rules);

        prop_assert_eq!(out_lf.findings.len(), 4);
        prop_assert_eq!(out_bom_lf.findings.len(), out_lf.findings.len());
        prop_assert_eq!(out_crlf.findings.len(), out_lf.findings.len());
        prop_assert_eq!(out_bom_crlf.findings.len(), out_lf.findings.len());

        for i in 0..out_lf.findings.len() {
            let f_lf = &out_lf.findings[i];
            let f_bom = &out_bom_lf.findings[i];
            let f_crlf = &out_crlf.findings[i];
            let f_bom_crlf = &out_bom_crlf.findings[i];

            prop_assert_eq!(&f_bom.rule_id, &f_lf.rule_id);
            prop_assert_eq!(f_bom.byte_range.start, f_lf.byte_range.start + 3);
            prop_assert_eq!(f_bom.byte_range.end, f_lf.byte_range.end + 3);
            prop_assert_eq!(f_bom.start.byte_offset, f_lf.start.byte_offset + 3);
            prop_assert_eq!(f_bom.end.byte_offset, f_lf.end.byte_offset + 3);
            prop_assert_eq!(
                (f_bom.start.line, f_bom.start.column, f_bom.end.line, f_bom.end.column),
                (f_lf.start.line, f_lf.start.column, f_lf.end.line, f_lf.end.column)
            );
            prop_assert_eq!(
                &bom_lf_src[f_bom.byte_range.clone()],
                &lf_src[f_lf.byte_range.clone()]
            );

            prop_assert_eq!(&f_crlf.rule_id, &f_lf.rule_id);
            prop_assert_eq!(
                (f_crlf.start.line, f_crlf.start.column, f_crlf.end.line, f_crlf.end.column),
                (f_lf.start.line, f_lf.start.column, f_lf.end.line, f_lf.end.column)
            );
            prop_assert_eq!(
                crlf_src[f_crlf.byte_range.clone()].replace("\r\n", "\n"),
                &lf_src[f_lf.byte_range.clone()]
            );

            prop_assert_eq!(f_bom_crlf.byte_range.start, f_crlf.byte_range.start + 3);
            prop_assert_eq!(f_bom_crlf.byte_range.end, f_crlf.byte_range.end + 3);
            prop_assert_eq!(
                (f_bom_crlf.start.line, f_bom_crlf.start.column, f_bom_crlf.end.line, f_bom_crlf.end.column),
                (f_lf.start.line, f_lf.start.column, f_lf.end.line, f_lf.end.column)
            );
        }
    }

    #[test]
    fn prop_raw_identifiers_preserve_matches_and_replacements(
        mins in 1u32..59u32,
        raw_type in any::<bool>(),
        raw_method in any::<bool>(),
        raw_var in any::<bool>(),
    ) {
        let rules = builtin_rules_subset(&["duration-units", "option-is-none-or"]);
        let ctx = test_ctx();
        let secs = mins * 60;

        let dur_ident = if raw_type { "r#Duration" } else { "Duration" };
        let from_secs_ident = if raw_method { "r#from_secs" } else { "from_secs" };
        let map_or_ident = if raw_method { "r#map_or" } else { "map_or" };
        let var_ident = if raw_var { "r#opt_val" } else { "opt_val" };

        let plain_src = format!(
            "use std::time::Duration;\nfn f(opt_val: Option<i32>) -> Duration {{\n    let _ = opt_val.map_or(true, |v| v > 0);\n    Duration::from_secs({secs})\n}}\n"
        );
        let raw_src = format!(
            "use std::time::{dur_ident};\nfn f({var_ident}: Option<i32>) -> {dur_ident} {{\n    let _ = {var_ident}.{map_or_ident}(true, |v| v > 0);\n    {dur_ident}::{from_secs_ident}({secs})\n}}\n"
        );

        let out_plain = scan_file_default(&plain_src, &ctx, &rules);
        let out_raw = scan_file_default(&raw_src, &ctx, &rules);

        prop_assert_eq!(out_plain.findings.len(), 2);
        prop_assert_eq!(out_raw.findings.len(), 2);
        for (fp, fr) in out_plain.findings.iter().zip(out_raw.findings.iter()) {
            prop_assert_eq!(&fp.rule_id, &fr.rule_id);
            prop_assert!(fr.suggested_replacement.is_some());
        }
    }

    #[test]
    fn prop_parens_and_plain_blocks_collapse_while_attributed_or_unsafe_blocks_do_not(
        paren_depth in 0usize..5usize,
        block_depth in 0usize..4usize,
        arg_parens in 0usize..4usize,
    ) {
        let rules = builtin_rules_subset(&["option-is-none-or"]);
        let ctx = test_ctx();

        let recv = wrap_plain_blocks(&wrap_parens("opt", paren_depth), block_depth);
        let true_arg = wrap_plain_blocks(&wrap_parens("true", arg_parens), block_depth);
        let src = format!(
            "fn f(opt: Option<i32>) -> bool {{\n    {recv}.map_or({true_arg}, |x| x > 1)\n}}\n"
        );
        let out = scan_file_default(&src, &ctx, &rules);
        prop_assert_eq!(out.findings.len(), 1);
        prop_assert_eq!(out.findings[0].rule_id.as_str(), "option-is-none-or");

        let src_neg = r#"
fn f(opt: Option<i32>) -> bool {
    let a = opt.map_or({ #[allow(unused)] true }, |x| x > 1);
    let c = opt.map_or(unsafe { true }, |x| x > 1);
    a && c
}
"#;
        let out_neg = scan_file_default(src_neg, &ctx, &rules);
        prop_assert_eq!(out_neg.findings.len(), 0);
    }

    #[test]
    fn prop_ufcs_matches_types_with_maybe_incorrect_and_rejects_modules(
        thresh in -50i32..50i32,
    ) {
        let rules = builtin_rules_subset(&["option-is-none-or"]);
        let ctx = test_ctx();

        let pos_src = format!(
            "fn f(opt: Option<i32>) -> bool {{\n    Option::map(opt, |x| x > {thresh}).unwrap_or(true)\n}}\n"
        );
        let out_pos = scan_file_default(&pos_src, &ctx, &rules);
        prop_assert_eq!(out_pos.findings.len(), 1);
        prop_assert_eq!(out_pos.findings[0].rule_id.as_str(), "option-is-none-or");
        prop_assert!(out_pos.findings[0].via_ufcs);
        prop_assert_eq!(out_pos.findings[0].applicability, Some(Applicability::MaybeIncorrect));

        let neg_src = format!(
            "mod helper_mod {{ pub fn map(_o: Option<i32>, _f: impl FnOnce(i32) -> bool) -> Option<bool> {{ None }} }}\nfn f(opt: Option<i32>) -> bool {{\n    helper_mod::map(opt, |x| x > {thresh}).unwrap_or(true)\n}}\n"
        );
        let out_neg = scan_file_default(&neg_src, &ctx, &rules);
        prop_assert_eq!(out_neg.findings.len(), 0);
    }

    #[test]
    fn prop_match_arm_permutation_and_tail_return_pair_invariants(
        swap_arms in any::<bool>(),
        thresh in 0i32..100i32,
    ) {
        let rules = builtin_rules_subset(&["task-ready", "bool-ok-or"]);
        let ctx = test_ctx();

        let match_expr = if swap_arms {
            "match poll_expr { Poll::Pending => return Poll::Pending, Poll::Ready(v) => v }"
        } else {
            "match poll_expr { Poll::Ready(v) => v, Poll::Pending => return Poll::Pending }"
        };
        let src = format!(
            "use core::task::Poll;\nfn f(poll_expr: Poll<i32>) -> Poll<i32> {{ let x = {match_expr}; Poll::Ready(x) }}\n"
        );
        let out = scan_file_default(&src, &ctx, &rules);
        prop_assert_eq!(out.findings.len(), 1);
        prop_assert_eq!(out.findings[0].rule_id.as_str(), "task-ready");

        let neg_match = format!(
            "use core::task::Poll;\nfn f(p: Poll<i32>, flag: bool) -> Poll<i32> {{\n    let _a = match p {{ _ => return Poll::Pending, Poll::Ready(v) => v }};\n    let _b = match p {{ Poll::Pending if flag => return Poll::Pending, Poll::Ready(v) => v, Poll::Pending => {thresh} }};\n    Poll::Pending\n}}\n"
        );
        prop_assert_eq!(scan_file_default(&neg_match, &ctx, &rules).findings.len(), 0);

        let ret_pos = format!(
            "fn check(c: bool) -> Result<(), i32> {{\n    let _cl = |flag: bool| -> Result<(), i32> {{\n        if flag {{ return Err({thresh}); }}\n        Ok(())\n    }};\n    if c {{ return Err({thresh}); }}\n    Ok(())\n}}\n"
        );
        let out_ret = scan_file_default(&ret_pos, &ctx, &rules);
        prop_assert_eq!(out_ret.findings.len(), 2);
        prop_assert!(out_ret.findings.iter().all(|f| f.via_return_pair));

        let ret_neg = format!(
            "fn check(c: bool) -> Result<(), i32> {{\n    #[allow(unused)]\n    if c {{ return Err({thresh}); }}\n    Ok(())\n}}\nfn mid_block(c: bool) -> Result<(), i32> {{\n    let _ = {{\n        if c {{ return Err({thresh}); }}\n        Ok::<(), i32>(())\n    }};\n    Ok(())\n}}\n"
        );
        prop_assert_eq!(scan_file_default(&ret_neg, &ctx, &rules).findings.len(), 0);
    }

    #[test]
    fn prop_arbitrary_utf8_and_malformed_snippets_never_panic_or_split_char_boundaries(
        has_bom in any::<bool>(),
        use_crlf in any::<bool>(),
        chunks in prop::collection::vec(
            prop_oneof![
                Just("Duration::from_secs(120)".to_string()),
                Just("opt.map_or(true, |x| x > 0)".to_string()),
                Just("assert!(matches!(res, Ok(_)));".to_string()),
                Just("/// ```\n/// let _ = Duration::from_secs(180);\n/// ```\n".to_string()),
                Just("macro_rules! m { ($x:expr) => { Duration::from_secs(60) }; }".to_string()),
                "[a-zA-Z0-9_{}()\\[\\];,.!#\"'\\\\/\\n\\t АБВГД😀🦀]{0,60}",
            ],
            1..12,
        ),
    ) {
        let rules = all_builtin_rules();
        let ctx = test_ctx();

        let mut src = String::from("use std::time::Duration;\nfn fuzz(opt: Option<i32>, d: Duration, res: Result<i32, ()>) {\n");
        for ch in chunks {
            src.push_str(&ch);
            src.push('\n');
        }
        src.push_str("}\n");

        if use_crlf {
            src = src.replace('\n', "\r\n");
        }
        if has_bom {
            src.insert(0, '\u{FEFF}');
        }

        let out = scan_file_default(&src, &ctx, &rules);
        for f in &out.findings {
            prop_assert!(f.byte_range.start <= f.byte_range.end);
            prop_assert!(f.byte_range.end <= src.len());
            prop_assert!(src.is_char_boundary(f.byte_range.start));
            prop_assert!(src.is_char_boundary(f.byte_range.end));
        }
    }

    #[test]
    fn prop_non_transitive_and_mutual_supersedes_never_panic_and_are_permutation_invariant(
        extra_specs in prop::collection::vec(
            (60u32..95u32, any::<bool>(), prop::collection::vec(0usize..12usize, 0..3)),
            3..24,
        ),
        rotate_by in 0usize..32usize,
    ) {
        let base = builtin_rules_subset(&["duration-units"]).remove(0);
        let ctx = test_ctx();
        let src = "use std::time::Duration;\npub fn demo() -> Duration { Duration::from_secs(120) }\n";

        let make_rule = |id: &str, minor: u32, exact: bool, supersedes: Vec<String>| -> CompiledRule {
            let mut meta = (*base.meta).clone();
            meta.id = id.to_string();
            meta.aliases.clear();
            meta.since = RustMinorVersion::new(1, minor);
            meta.confidence = if exact { Confidence::Exact } else { Confidence::Check };
            meta.supersedes = supersedes;
            CompiledRule {
                meta: Arc::new(meta),
                spec: base.spec,
            }
        };

        let mut rules = vec![
            make_rule("synth-a", 65, true, vec!["synth-c".to_string()]),
            make_rule("synth-b", 75, true, vec![]),
            make_rule("synth-c", 85, true, vec![]),
            make_rule("synth-m0", 70, true, vec!["synth-m1".to_string()]),
            make_rule("synth-m1", 80, true, vec!["synth-m0".to_string()]),
        ];
        for (idx, (minor, exact, sup_idxs)) in extra_specs.into_iter().enumerate() {
            let id = format!("synth-x{idx:02}");
            let sups = sup_idxs
                .into_iter()
                .map(|s| match s {
                    0 => "synth-a".to_string(),
                    1 => "synth-b".to_string(),
                    2 => "synth-c".to_string(),
                    3 => "synth-m0".to_string(),
                    4 => "synth-m1".to_string(),
                    other => format!("synth-x{:02}", other - 5),
                })
                .collect();
            rules.push(make_rule(&id, minor, exact, sups));
        }

        let out_fwd = scan_file_default(src, &ctx, &rules);
        let mut permuted = rules;
        let shift = rotate_by % permuted.len();
        permuted.rotate_left(shift);
        permuted.reverse();
        let out_perm = scan_file_default(src, &ctx, &permuted);

        prop_assert_eq!(out_fwd.findings.len(), 1);
        prop_assert_eq!(out_perm.findings.len(), 1);
        prop_assert_eq!(&out_fwd.findings[0].rule_id, &out_perm.findings[0].rule_id);
        prop_assert_eq!(&out_fwd.findings[0].byte_range, &out_perm.findings[0].byte_range);
    }
}

#[test]
fn asymmetric_supersedes_still_beats_higher_since_while_mutual_falls_back_to_priority() {
    let base = builtin_rules_subset(&["duration-units"]).remove(0);
    let ctx = test_ctx();
    let src = "use std::time::Duration;\npub fn demo() -> Duration { Duration::from_secs(120) }\n";

    let mut low = (*base.meta).clone();
    low.id = "synth-low".to_string();
    low.aliases.clear();
    low.since = RustMinorVersion::new(1, 60);
    low.confidence = Confidence::Check;
    low.supersedes = vec!["synth-high".to_string()];

    let mut high = (*base.meta).clone();
    high.id = "synth-high".to_string();
    high.aliases.clear();
    high.since = RustMinorVersion::new(1, 95);
    high.confidence = Confidence::Exact;
    high.supersedes = vec![];

    let r_low = CompiledRule {
        meta: Arc::new(low),
        spec: base.spec,
    };
    let r_high = CompiledRule {
        meta: Arc::new(high),
        spec: base.spec,
    };

    let out1 = scan_file_default(src, &ctx, &[r_low.clone(), r_high.clone()]);
    let out2 = scan_file_default(src, &ctx, &[r_high, r_low]);
    assert_eq!(out1.findings.len(), 1);
    assert_eq!(out1.findings[0].rule_id, "synth-low");
    assert_eq!(out2.findings.len(), 1);
    assert_eq!(out2.findings[0].rule_id, "synth-low");
}

#[test]
fn regression_unclosed_macro_with_trailing_doc_comment_does_not_panic() {
    let rules = all_builtin_rules();
    let ctx = test_ctx();
    let src = concat!(
        "use std::time::Duration;\n",
        "fn fuzz(opt: Option<i32>, d: Duration, res: Result<i32, ()>) {\n",
        "A!{\n",
        "assert!(matches!(res, Ok(_)));\n",
        "/// ```\n/// let _ = Duration::from_secs(180);\n/// ```\n\n",
        "}\n",
    );
    let out = scan_file_default(src, &ctx, &rules);
    for f in &out.findings {
        assert!(f.byte_range.start <= f.byte_range.end);
        assert!(f.byte_range.end <= src.len());
        assert!(src.is_char_boundary(f.byte_range.start));
        assert!(src.is_char_boundary(f.byte_range.end));
    }
}
