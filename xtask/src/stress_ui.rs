use crate::git_repo;
use cargo_renew_core::context::{EnvTier, FileContext, InheritedModContext, TargetKind};
use cargo_renew_core::detectors::CATALOG_DETECTORS;
use cargo_renew_core::engine::{ScanFileOptions, scan_file_with_options};
use cargo_renew_core::inventory::RustMinorVersion;
use cargo_renew_core::preds::UnknownTypeOracle;
use cargo_renew_core::rule::{CompiledRule, InventoryIndex, validate_rule_set};
use cargo_renew_core::syntax_adapter::RustEdition;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB (`T02-engine.md`)
const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024; // 16 MiB (`design.md §4.6`)

pub fn cmd_stress_ui(raw_args: &[String], workspace_root: &Path) -> Result<(), String> {
    let mut rust_repo: Option<PathBuf> = None;
    let mut git_ref = String::from("1.100.0");
    let mut max_ms: f64 = 200.0;

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "\
cargo xtask stress-ui — run cargo-renew-core across rustc UI & crash test suites

USAGE:
    cargo xtask stress-ui [OPTIONS]

OPTIONS:
    --rust-repo <PATH>   Path to cached rust-lang/rust repo (default: target/rust-inventory-repo)
    --ref <GIT_REF>      Tag or commit to check out (default: 1.100.0)
    --max-ms <MS>        Maximum allowed wall-clock milliseconds per file <= 2 MiB (default: 200)"
                );
                return Ok(());
            }
            "--rust-repo" => {
                i += 1;
                let p = raw_args
                    .get(i)
                    .ok_or_else(|| "--rust-repo requires a <PATH>".to_string())?;
                rust_repo = Some(PathBuf::from(p));
            }
            "--ref" => {
                i += 1;
                let r = raw_args
                    .get(i)
                    .ok_or_else(|| "--ref requires a <GIT_REF>".to_string())?;
                git_ref = r.clone();
            }
            "--max-ms" => {
                i += 1;
                let m = raw_args
                    .get(i)
                    .ok_or_else(|| "--max-ms requires a number".to_string())?;
                max_ms = m
                    .parse::<f64>()
                    .map_err(|e| format!("invalid --max-ms `{m}`: {e}"))?;
            }
            other => {
                return Err(format!(
                    "unknown `stress-ui` option `{other}` (run `cargo xtask stress-ui --help`)"
                ));
            }
        }
        i += 1;
    }

    let repo_dir = rust_repo.unwrap_or_else(|| workspace_root.join("target/rust-inventory-repo"));
    eprintln!(
        "Preparing sparse UI & crash suites in {} at `{git_ref}` ...",
        repo_dir.display()
    );
    let sha = git_repo::ensure_sparse_ui_suite(&repo_dir, &git_ref)?;
    eprintln!("Checked out rust-lang/rust@{sha}");

    let rules = Arc::new(build_stress_ruleset()?);
    eprintln!(
        "Compiled {} stress rules (9 fragment kinds + 6 detectors)",
        rules.len()
    );

    // Collect `.rs` files under `tests/ui`, `tests/rustdoc-ui`, and `tests/crashes`.
    let mut candidate_paths = Vec::new();
    let mut skipped_over_2mib = 0usize;
    for subdir in ["tests/ui", "tests/rustdoc-ui", "tests/crashes"] {
        let dir = repo_dir.join(subdir);
        if dir.is_dir() {
            collect_rs_files(&dir, &mut candidate_paths, &mut skipped_over_2mib)?;
        }
    }
    candidate_paths.sort();

    if candidate_paths.is_empty() {
        return Err(format!(
            "found 0 `.rs` files under {}/tests/{{ui,rustdoc-ui,crashes}}",
            repo_dir.display()
        ));
    }

    // Build synthetic pathological cases (1000-deep nesting, huge DSL macro, $$$ DP trap, BOM+CRLF).
    let synthetic_cases = build_synthetic_pathological_cases();
    let synthetic_count = synthetic_cases.len();

    eprintln!(
        "Scanning {} rustc test files (<= 2 MiB) + {} synthetic pathological inputs ...",
        candidate_paths.len(),
        synthetic_count
    );

    let wall_start = Instant::now();

    // 1. Run synthetic pathological inputs first on a 16 MiB worker thread (no catch_unwind!).
    let synth_rules = Arc::clone(&rules);
    let synth_outcomes = thread::Builder::new()
        .name("stress-synthetic".to_string())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || {
            let mut out = Vec::with_capacity(synthetic_cases.len());
            for (name, target_kind, edition, src) in synthetic_cases {
                out.push(run_one_buffer(
                    &name,
                    &src,
                    edition,
                    target_kind,
                    &synth_rules,
                )?);
            }
            Ok::<Vec<FileOutcome>, String>(out)
        })
        .map_err(|e| format!("failed to spawn synthetic stress thread: {e}"))?
        .join()
        .map_err(|_| "PANIC detected on synthetic pathological stress case!".to_string())??;

    // 2. Run all rustc UI / crash files in parallel across 16 MiB worker threads (ZERO catch_unwind!).
    let num_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1);
    let paths_arc = Arc::new(candidate_paths);
    let next_idx = Arc::new(AtomicUsize::new(0));
    let skipped_non_utf8 = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(num_threads);
    for worker_id in 0..num_threads {
        let paths_ref = Arc::clone(&paths_arc);
        let idx_ref = Arc::clone(&next_idx);
        let non_utf8_ref = Arc::clone(&skipped_non_utf8);
        let rules_ref = Arc::clone(&rules);
        let repo_root = repo_dir.clone();

        let handle = thread::Builder::new()
            .name(format!("stress-ui-{worker_id}"))
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                let mut local_outcomes = Vec::new();
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= paths_ref.len() {
                        break;
                    }
                    let path = &paths_ref[i];
                    let bytes = match fs::read(path) {
                        Ok(b) => b,
                        Err(e) => {
                            return Err(format!("failed to read {}: {e}", path.display()));
                        }
                    };
                    let Ok(src) = std::str::from_utf8(&bytes) else {
                        non_utf8_ref.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let rel = path
                        .strip_prefix(&repo_root)
                        .unwrap_or(path)
                        .to_string_lossy()
                        .to_string();
                    let edition = sniff_compiletest_edition(src);
                    let target_kind = if rel.ends_with("build.rs") {
                        TargetKind::CustomBuild
                    } else {
                        TargetKind::Lib
                    };
                    let outcome = run_one_buffer(&rel, src, edition, target_kind, &rules_ref)?;
                    local_outcomes.push(outcome);
                }
                Ok::<Vec<FileOutcome>, String>(local_outcomes)
            })
            .map_err(|e| format!("failed to spawn worker thread {worker_id}: {e}"))?;
        handles.push(handle);
    }

    let mut all_outcomes = synth_outcomes;
    for h in handles {
        let worker_res = h
            .join()
            .map_err(|_| "PANIC detected while scanning rustc UI/crash suite!".to_string())??;
        all_outcomes.extend(worker_res);
    }

    let total_wall_secs = wall_start.elapsed().as_secs_f64();
    let non_utf8_count = skipped_non_utf8.load(Ordering::Relaxed);

    // Aggregate metrics & latency distribution.
    let mut elapsed_ms_list: Vec<f64> = all_outcomes.iter().map(|o| o.elapsed_ms).collect();
    elapsed_ms_list.sort_by(|a, b| a.total_cmp(b));

    let total_scanned = all_outcomes.len();
    let mut total_findings = 0usize;
    let mut skipped_deep_subtrees = 0usize;
    let mut skipped_macro_defs = 0usize;
    let mut budget_skipped_macros = 0usize;
    let mut macro_fragments_parsed = 0usize;
    let mut doc_blocks_scanned = 0usize;
    let mut over_budget_files: Vec<(String, f64)> = Vec::new();
    let mut slowest = ("<none>".to_string(), 0.0f64);

    for o in &all_outcomes {
        total_findings += o.findings;
        skipped_deep_subtrees += o.skipped_deep_subtrees;
        skipped_macro_defs += o.skipped_macro_defs;
        budget_skipped_macros += o.budget_skipped_macros;
        macro_fragments_parsed += o.macro_fragments_parsed;
        doc_blocks_scanned += o.doc_blocks_scanned;
        if o.elapsed_ms > slowest.1 {
            slowest = (o.name.clone(), o.elapsed_ms);
        }
        if o.elapsed_ms > max_ms {
            over_budget_files.push((o.name.clone(), o.elapsed_ms));
        }
    }

    let p50_ms = percentile(&elapsed_ms_list, 0.50);
    let p99_ms = percentile(&elapsed_ms_list, 0.99);

    println!("=== cargo xtask stress-ui report (rust-lang/rust@{sha}) ===");
    println!(
        "files_scanned:          {total_scanned} (including {synthetic_count} synthetic pathological cases)"
    );
    println!("skipped_non_utf8:       {non_utf8_count}");
    println!("skipped_over_2mib:      {skipped_over_2mib}");
    println!("total_findings:         {total_findings}");
    println!("macro_fragments_parsed: {macro_fragments_parsed}");
    println!("doc_blocks_scanned:     {doc_blocks_scanned}");
    println!("skipped_deep_subtrees:  {skipped_deep_subtrees}");
    println!("skipped_macro_defs:     {skipped_macro_defs}");
    println!("budget_skipped_macros:  {budget_skipped_macros}");
    println!("p50_file_ms:            {p50_ms:.3}");
    println!("p99_file_ms:            {p99_ms:.3}");
    println!("max_file_ms:            {:.3} ({})", slowest.1, slowest.0);
    println!("total_wall_s:           {total_wall_secs:.2}");

    if !over_budget_files.is_empty() {
        over_budget_files.sort_by(|a, b| b.1.total_cmp(&a.1));
        let preview: Vec<String> = over_budget_files
            .iter()
            .take(10)
            .map(|(n, ms)| format!("{n} ({ms:.2} ms)"))
            .collect();
        return Err(format!(
            "{} file(s) <= 2 MiB exceeded {:.1} ms latency budget: {}",
            over_budget_files.len(),
            max_ms,
            preview.join(", ")
        ));
    }

    Ok(())
}

struct FileOutcome {
    name: String,
    elapsed_ms: f64,
    findings: usize,
    skipped_deep_subtrees: usize,
    skipped_macro_defs: usize,
    budget_skipped_macros: usize,
    macro_fragments_parsed: usize,
    doc_blocks_scanned: usize,
}

fn run_one_buffer(
    display_name: &str,
    src: &str,
    edition: RustEdition,
    target_kind: TargetKind,
    rules: &[CompiledRule],
) -> Result<FileOutcome, String> {
    let ctx = FileContext {
        package_name: "stress-ui".to_string(),
        display_path: display_name.to_string(),
        edition,
        msrv: RustMinorVersion::new(1, 100),
        is_msrv_reliable: true,
        env_tier: EnvTier::Std,
        has_cfg_test_extern_std: true,
        target_kind,
        is_published_api_target: true,
        has_links: target_kind == TargetKind::CustomBuild,
        prefer_core_prefix: false,
        dep_renames: BTreeMap::new(),
        known_deps: None,
        crate_allowed_clippy_lints: std::collections::BTreeSet::new(),
        inherited: InheritedModContext::default(),
        crate_root_keys: Vec::new(),
    };

    let t0 = Instant::now();
    let out = scan_file_with_options(
        src,
        &ctx,
        rules,
        &(),
        &UnknownTypeOracle,
        ScanFileOptions { eager_stats: true },
    );
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Validate UTF-8 char boundaries and ordering on every finding!
    for f in &out.findings {
        if f.byte_range.start > f.byte_range.end || f.byte_range.end > src.len() {
            return Err(format!(
                "{display_name}: invalid byte_range {:?} (file len {}) for rule `{}`",
                f.byte_range,
                src.len(),
                f.rule_id
            ));
        }
        if !src.is_char_boundary(f.byte_range.start) || !src.is_char_boundary(f.byte_range.end) {
            return Err(format!(
                "{display_name}: non-UTF-8 char boundary {:?} for rule `{}`",
                f.byte_range, f.rule_id
            ));
        }
        if f.start.line == 0 || f.start.column == 0 || f.end.line == 0 || f.end.column == 0 {
            return Err(format!(
                "{display_name}: 0-based line/col {:?}..{:?} for rule `{}`",
                f.start, f.end, f.rule_id
            ));
        }
    }

    Ok(FileOutcome {
        name: display_name.to_string(),
        elapsed_ms,
        findings: out.findings.len(),
        skipped_deep_subtrees: out.stats.skipped_deep_subtrees,
        skipped_macro_defs: out.stats.skipped_macro_defs,
        budget_skipped_macros: out.stats.budget_skipped_macros,
        macro_fragments_parsed: out.stats.macro_fragments_parsed,
        doc_blocks_scanned: out.stats.doc_blocks_parsed,
    })
}

fn collect_rs_files(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    skipped_over_2mib: &mut usize,
) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error in {}: {e}", dir.display()))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type error in {}: {e}", dir.display()))?;
        let path = entry.path();
        if ft.is_dir() {
            collect_rs_files(&path, out, skipped_over_2mib)?;
        } else if ft.is_file() && path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let meta = fs::metadata(&path)
                .map_err(|e| format!("metadata error on {}: {e}", path.display()))?;
            if meta.len() > MAX_FILE_BYTES {
                *skipped_over_2mib += 1;
            } else {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn sniff_compiletest_edition(src: &str) -> RustEdition {
    for line in src.lines().take(30) {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("//@")
            .or_else(|| trimmed.strip_prefix("//"))
        else {
            continue;
        };
        let rest = rest.trim();
        if let Some(ed_val) = rest.strip_prefix("edition:") {
            let token = ed_val
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(',');
            match token {
                "2015" => return RustEdition::Edition2015,
                "2018" => return RustEdition::Edition2018,
                "2021" => return RustEdition::Edition2021,
                "2024" => return RustEdition::Edition2024,
                _ => {}
            }
        }
    }
    RustEdition::Edition2021
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn build_synthetic_pathological_cases() -> Vec<(String, TargetKind, RustEdition, String)> {
    let mut cases = Vec::new();

    // 1. 1,000-deep nested parentheses (`MAX_AST_DEPTH = 500` guard).
    let deep_parens = format!(
        "fn deep_p() -> i32 {{ {}1{} }}\n",
        "(".repeat(1000),
        ")".repeat(1000)
    );
    cases.push((
        "synthetic://deep_parens_1000.rs".to_string(),
        TargetKind::Lib,
        RustEdition::Edition2024,
        deep_parens,
    ));

    // 2. 1,000-deep nested blocks (`MAX_AST_DEPTH = 500` guard).
    let deep_blocks = format!(
        "fn deep_b() -> i32 {{ {}42{} }}\n",
        "{ ".repeat(1000),
        " }".repeat(1000)
    );
    cases.push((
        "synthetic://deep_blocks_1000.rs".to_string(),
        TargetKind::Lib,
        RustEdition::Edition2024,
        deep_blocks,
    ));

    // 3. 1,000-deep nested macros (`MAX_FRAGMENT_DEPTH = 16` + `MAX_AST_DEPTH = 500` guard).
    let deep_macros = format!(
        "fn deep_m() {{ {}Duration::from_secs(60){} }}\n",
        "wrap!(".repeat(1000),
        ")".repeat(1000)
    );
    cases.push((
        "synthetic://deep_macros_1000.rs".to_string(),
        TargetKind::Lib,
        RustEdition::Edition2021,
        deep_macros,
    ));

    // 4. Huge custom DSL macro with 4,000 tokens (exercises linear `8 * tokens + 256` budget).
    let mut dsl = String::from("fn huge_dsl() {\n    html! {\n");
    for i in 0..800 {
        dsl.push_str(&format!(
            "        <div class=\"c{i}\">{{ val_{i} + 1 }}</div>\n"
        ));
    }
    dsl.push_str("    };\n}\n");
    cases.push((
        "synthetic://huge_dsl_macro_4000_tokens.rs".to_string(),
        TargetKind::Lib,
        RustEdition::Edition2021,
        dsl,
    ));

    // 5. Pathological `$$$` sequence DP input (`200` args against `f($$$a, 999, $$$b, 999)`).
    let args_200 = std::iter::repeat_n("1", 200).collect::<Vec<_>>().join(", ");
    let dp_trap = format!("fn dp_trap() {{ stress_seq({args_200}); }}\n");
    cases.push((
        "synthetic://seq_dp_memoization_200_args.rs".to_string(),
        TargetKind::Lib,
        RustEdition::Edition2024,
        dp_trap,
    ));

    // 6. BOM + CRLF + multi-byte UTF-8 + build.rs `cargo:` directives + doctest.
    let build_script = "\u{FEFF}// Привет 🦀\r\n/// ```\r\n/// use std::time::Duration;\r\n/// let _ = Duration::from_secs(120);\r\n/// ```\r\nfn main() {\r\n    println!(\"cargo:rerun-if-changed=build.rs\");\r\n    println!(\"cargo:custom-meta=1\");\r\n}\r\n".to_string();
    cases.push((
        "synthetic://bom_crlf_build.rs".to_string(),
        TargetKind::CustomBuild,
        RustEdition::Edition2021,
        build_script,
    ));

    cases
}

fn build_stress_ruleset() -> Result<Vec<CompiledRule>, String> {
    let inv = InventoryIndex::builtin();
    let rule_tomls = [
        // 1. `expr` + `resolves_to` + `compute`
        r#"
id = "stress-duration-mins"
message = "Use coarser Duration constructor."
requires = ["duration_constructors_lite"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "$d::from_secs($n)"
where.d = "resolves_to(std::time::Duration, core::time::Duration)"
where.n = "int_literal"

[[form.after]]
when = "$n >= 60 && $n % 60 == 0"
compute = { m = "$n / 60" }
expr = "$d::from_mins($m)"
"#,
        // 2. `expr` method call + `ufcs` + `$$$` sequence hole DP stress
        r#"
id = "stress-is-none-or"
message = "Use is_none_or."
requires = ["is_none_or"]
confidence = "exact"
status = "stable"
behavior = "none"

[[form]]
before.expr = "$opt.map_or(true, $f)"

[[form.after]]
expr = "$opt.is_none_or($f)"

[[form]]
before.expr = "stress_seq($$$a, 999, $$$b, 999)"

[[form.after]]
expr = "stress_seq($$$a, $$$b)"
"#,
        // 3. `stmts` + `unused_after`
        r#"
id = "stress-stmts-push"
message = "Stmts slice stress rule."
requires = ["is_none_or"]
confidence = "exact"
status = "preview"
behavior = "none"

[[form]]
before.stmts = "let mut $tmp = Vec::new(); $tmp.push($x);"
where.tmp = "unused_after($tmp)"

[[form.after]]
stmts = "let _ = vec![$x];"
"#,
        // 4. `item`
        r#"
id = "stress-item-extern-crate"
message = "Item stress rule."
requires = ["is_none_or"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"

[[form]]
before.item = "extern crate std;"
"#,
        // 5. `type`
        r#"
id = "stress-type-box-slice"
message = "Type stress rule."
requires = ["is_none_or"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"

[[form]]
before.type = "Option<Option<$t>>"
"#,
        // 6. `pat`
        r#"
id = "stress-pat-or"
message = "Pat stress rule."
requires = ["is_none_or"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"

[[form]]
before.pat = "Some(None)"
"#,
        // 7. `path` (`$l<$t>` qualifier test)
        r#"
id = "stress-path-lazy"
message = "Path stress rule."
requires = ["lazy_cell"]
confidence = "exact"
status = "preview"
behavior = "none"

[[form]]
before.path = "$l<$t>"
where.l = "resolves_to(once_cell::sync::Lazy)"

[[form.after]]
path = "std::sync::LazyLock<$t>"
"#,
        // 8. `arm`
        r#"
id = "stress-arm"
message = "Arm stress rule."
requires = ["is_none_or"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"

[[form]]
before.arm = "Some($x) => Some($x),"
"#,
        // 9. `macro` (`before.macro` with multi-token holes)
        r#"
id = "stress-assert-matches"
message = "Macro stress rule."
requires = ["assert_matches"]
confidence = "exact"
status = "preview"
behavior = "none"

[[form]]
before.macro = "assert!(matches!($x, $p))"

[[form.after]]
macro = "assert_matches!($x, $p)"
"#,
        // 10. `attr` (`before.attr`)
        r#"
id = "stress-attr-allow"
message = "Attr stress rule."
requires = ["lint_reasons"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"

[[form]]
before.attr = "allow(bare_trait_objects)"
"#,
        // 11..16. All 6 built-in detectors!
        r#"
id = "stress-det-cast-sign"
message = "cast_sign detector."
requires = ["integer_sign_cast"]
confidence = "exact"
status = "stable"
behavior = "none"
detector = "cast_sign"
"#,
        r#"
id = "stress-det-let-else"
message = "let_else detector."
requires = ["let_chains"]
confidence = "exact"
status = "stable"
behavior = "none"
detector = "let_else"
"#,
        r#"
id = "stress-det-impl-trait-capture"
message = "impl_trait_capture detector."
requires = ["precise_capturing"]
confidence = "check"
verified-by = "build"
status = "stable"
behavior = "none"
detector = "impl_trait_capture"
"#,
        r#"
id = "stress-det-if-let-guard"
message = "if_let_guard detector."
requires = ["let_chains"]
confidence = "exact"
status = "stable"
behavior = "none"
detector = "if_let_guard"
"#,
        r#"
id = "stress-det-result-map"
message = "result_map detector."
requires = ["result_option_inspect"]
confidence = "exact"
status = "stable"
behavior = "none"
detector = "result_map"
"#,
        r#"
id = "stress-det-cargo-directives"
message = "cargo_directives detector."
requires = ["lint_reasons"]
targets = ["custom-build"]
confidence = "exact"
status = "stable"
behavior = "none"
detector = "cargo_directives"
"#,
    ];

    let mut compiled = Vec::with_capacity(rule_tomls.len() + CATALOG_DETECTORS.len());
    for src in rule_tomls {
        compiled.push(CompiledRule::from_toml_str(src, inv)?);
    }
    for spec in CATALOG_DETECTORS {
        let synthetic_toml = format!(
            r#"
id = "stress-cat-det-{id}"
message = "Catalog detector `{name}` stress rule."
requires = ["is_none_or"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"
detector = "{name}"
"#,
            id = spec.name.replace('_', "-"),
            name = spec.name,
        );
        compiled.push(CompiledRule::from_toml_str(&synthetic_toml, inv)?);
    }
    validate_rule_set(&compiled)?;
    Ok(compiled)
}
