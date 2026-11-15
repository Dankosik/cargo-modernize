use cargo_renew_core::context::FileContext;
use cargo_renew_core::engine::scan_file_default;
use cargo_renew_core::inventory::RustMinorVersion;
use cargo_renew_core::preds::lookup_captured_bind;
use cargo_renew_core::rule::{Applicability, CompiledRule, InventoryIndex};
use cargo_renew_core::syntax_adapter::RustEdition;
use proptest::prelude::*;

fn compile_synthetic_rules() -> Vec<CompiledRule> {
    let inv = InventoryIndex::builtin();
    let rule_tomls = [
        // 1. Expression + resolves_to + const arithmetic rule (exercises literals, paths, macros, docs)
        r#"
id = "synth-duration-from-mins"
message = "Synthetic Duration::from_mins rule."
requires = ["duration_constructors_lite"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "$d::from_secs($secs)"
where.d = "resolves_to(std::time::Duration, core::time::Duration)"
where.secs = "int_literal"

[[form.after]]
when = "$secs >= 60 && $secs % 60 == 0"
compute = { mins = "$secs / 60" }
expr = "$d::from_mins($mins)"
"#,
        // 2. Method-call rule (exercises parens, blocks, ufcs, r#ident)
        r#"
id = "synth-is-none-or"
message = "Synthetic Option::is_none_or rule."
requires = ["is_none_or"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "$opt.map_or(true, $f)"

[[form.after]]
expr = "$opt.is_none_or($f)"
"#,
        // 3. Disjoint match-arm rule (exercises match-arm permutation + guards + wildcards)
        r#"
id = "synth-match-bool-then"
message = "Synthetic match Option -> is_some_and."
requires = ["is_some_and"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "match $opt { Some($v) => $body, None => false }"

[[form.after]]
expr = "$opt.is_some_and(|$v| $body)"
"#,
        // 4. Tail `if { Err } else { Ok }` rule (exercises callable-tail return-pair equivalence)
        r#"
id = "synth-ensure-ok"
message = "Synthetic tail if-err-else-ok rule."
requires = ["bool_to_result"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "if $cond { Err($err) } else { Ok(()) }"

[[form.after]]
expr = "(!$cond).then_some(()).ok_or($err)"
"#,
        // 5. Built-in `result_map` detector
        r#"
id = "synth-result-inspect-err"
message = "Synthetic result_map detector rule."
requires = ["result_option_inspect"]
confidence = "exact"
status = "stable"
behavior = "none"
detector = "result_map"
"#,
    ];

    rule_tomls
        .iter()
        .map(|src| CompiledRule::from_toml_str(src, inv).expect("valid synthetic rule TOML"))
        .collect()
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
        let rules = compile_synthetic_rules();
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

        // Expect 4 findings: 1 in doctest, 1 inside `assert_eq!`, 1 `map_or`, 1 tail `Duration::from_secs`.
        prop_assert_eq!(out_lf.findings.len(), 4);
        prop_assert_eq!(out_bom_lf.findings.len(), out_lf.findings.len());
        prop_assert_eq!(out_crlf.findings.len(), out_lf.findings.len());
        prop_assert_eq!(out_bom_crlf.findings.len(), out_lf.findings.len());

        for i in 0..out_lf.findings.len() {
            let f_lf = &out_lf.findings[i];
            let f_bom = &out_bom_lf.findings[i];
            let f_crlf = &out_crlf.findings[i];
            let f_bom_crlf = &out_bom_crlf.findings[i];

            // BOM shifts disk byte offsets by exact `+3` without changing matched slices or line/column.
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

            // CRLF preserves rule_id, 1-based line, and 1-based Unicode scalar column (excluding `\r`).
            prop_assert_eq!(&f_crlf.rule_id, &f_lf.rule_id);
            prop_assert_eq!(
                (f_crlf.start.line, f_crlf.start.column, f_crlf.end.line, f_crlf.end.column),
                (f_lf.start.line, f_lf.start.column, f_lf.end.line, f_lf.end.column)
            );
            prop_assert_eq!(
                crlf_src[f_crlf.byte_range.clone()].replace("\r\n", "\n"),
                &lf_src[f_lf.byte_range.clone()]
            );

            // BOM + CRLF composes both invariants cleanly.
            prop_assert_eq!(f_bom_crlf.byte_range.start, f_crlf.byte_range.start + 3);
            prop_assert_eq!(f_bom_crlf.byte_range.end, f_crlf.byte_range.end + 3);
            prop_assert_eq!(
                (f_bom_crlf.start.line, f_bom_crlf.start.column, f_bom_crlf.end.line, f_bom_crlf.end.column),
                (f_lf.start.line, f_lf.start.column, f_lf.end.line, f_lf.end.column)
            );
        }
    }

    #[test]
    fn prop_raw_identifiers_preserve_matches_and_bindings(
        mins in 1u32..60u32,
        raw_type in any::<bool>(),
        raw_method in any::<bool>(),
        raw_var in any::<bool>(),
    ) {
        let rules = compile_synthetic_rules();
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
            prop_assert_eq!(
                lookup_captured_bind(&fp.binds, "mins").map(|b| &b.norm_text),
                lookup_captured_bind(&fr.binds, "mins").map(|b| &b.norm_text)
            );
        }
    }

    #[test]
    fn prop_parens_and_plain_blocks_collapse_while_attributed_or_commented_blocks_do_not(
        paren_depth in 0usize..5usize,
        block_depth in 0usize..4usize,
        arg_parens in 0usize..4usize,
    ) {
        let rules = compile_synthetic_rules();
        let ctx = test_ctx();

        let recv = wrap_plain_blocks(&wrap_parens("opt", paren_depth), block_depth);
        let true_arg = wrap_plain_blocks(&wrap_parens("true", arg_parens), block_depth);
        let src = format!(
            "fn f(opt: Option<i32>) -> bool {{\n    {recv}.map_or({true_arg}, |x| x > 1)\n}}\n"
        );
        let out = scan_file_default(&src, &ctx, &rules);
        prop_assert_eq!(out.findings.len(), 1);
        prop_assert_eq!(out.findings[0].rule_id.as_str(), "synth-is-none-or");

        // Attributed, commented, or `unsafe` blocks around `true` MUST NOT collapse to literal `true`!
        let src_neg = r#"
fn f(opt: Option<i32>) -> bool {
    let a = opt.map_or({ #[allow(unused)] true }, |x| x > 1);
    let b = opt.map_or({ /* preserve comment */ true }, |x| x > 1);
    let c = opt.map_or(unsafe { true }, |x| x > 1);
    a && b && c
}
"#;
        let out_neg = scan_file_default(src_neg, &ctx, &rules);
        prop_assert_eq!(out_neg.findings.len(), 0);
    }

    #[test]
    fn prop_ufcs_matches_types_with_maybe_incorrect_and_rejects_modules(
        thresh in -50i32..50i32,
    ) {
        let rules = compile_synthetic_rules();
        let ctx = test_ctx();

        let pos_src = format!(
            "fn f(opt: Option<i32>) -> bool {{\n    Option::map_or(opt, true, |x| x > {thresh})\n}}\n"
        );
        let out_pos = scan_file_default(&pos_src, &ctx, &rules);
        prop_assert_eq!(out_pos.findings.len(), 1);
        prop_assert_eq!(out_pos.findings[0].rule_id.as_str(), "synth-is-none-or");
        prop_assert!(out_pos.findings[0].via_ufcs);
        prop_assert_eq!(out_pos.findings[0].applicability, Some(Applicability::MaybeIncorrect));

        // Snake-case module path `helper_mod::map_or(...)` MUST NOT be treated as UFCS!
        let neg_src = format!(
            "mod helper_mod {{ pub fn map_or(_o: Option<i32>, _d: bool, _f: impl FnOnce(i32) -> bool) -> bool {{ false }} }}\nfn f(opt: Option<i32>) -> bool {{\n    helper_mod::map_or(opt, true, |x| x > {thresh})\n}}\n"
        );
        let out_neg = scan_file_default(&neg_src, &ctx, &rules);
        prop_assert_eq!(out_neg.findings.len(), 0);
    }

    #[test]
    fn prop_match_arm_permutation_and_tail_return_pair_invariants(
        swap_arms in any::<bool>(),
        thresh in 0i32..100i32,
    ) {
        let rules = compile_synthetic_rules();
        let ctx = test_ctx();

        let match_expr = if swap_arms {
            format!("match opt {{ None => false, Some(v) => v > {thresh} }}")
        } else {
            format!("match opt {{ Some(v) => v > {thresh}, None => false }}")
        };
        let src = format!("fn f(opt: Option<i32>) -> bool {{ {match_expr} }}\n");
        let out = scan_file_default(&src, &ctx, &rules);
        prop_assert_eq!(out.findings.len(), 1);
        prop_assert_eq!(out.findings[0].rule_id.as_str(), "synth-match-bool-then");

        // Guarded arms and `_` wildcard arms MUST NOT permute/match `None => false`!
        let neg_match = format!(
            "fn f(opt: Option<i32>, flag: bool) -> bool {{\n    let a = match opt {{ _ => false, Some(v) => v > {thresh} }};\n    let b = match opt {{ None if flag => false, Some(v) => v > {thresh}, None => true }};\n    a && b\n}}\n"
        );
        prop_assert_eq!(scan_file_default(&neg_match, &ctx, &rules).findings.len(), 0);

        // Callable-tail `return`-pair matches in `fn` and closure tails, NEVER mid-block or when attributed!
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
                Just("assert!(Duration::from_secs(60) == d);".to_string()),
                Just("/// ```\n/// let _ = Duration::from_secs(180);\n/// ```\n".to_string()),
                Just("macro_rules! m { ($x:expr) => { Duration::from_secs(60) }; }".to_string()),
                "[a-zA-Z0-9_{}()\\[\\];,.!#\"'\\\\/\\n\\t АБВГД😀🦀]{0,60}",
            ],
            1..12,
        ),
    ) {
        let rules = compile_synthetic_rules();
        let ctx = test_ctx();

        let mut src = String::from("use std::time::Duration;\nfn fuzz(opt: Option<i32>, d: Duration) {\n");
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
}
