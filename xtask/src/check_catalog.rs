//! Disk-based catalog verifier (`cargo xtask check-catalog [--rule <id>] [--no-compile]`):
//! validates `catalog/entries/**/*.toml`, `catalog/triage.toml`, `catalog/manifest-rules.toml`,
//! `catalog/text-rules.toml`, `catalog/reexports.toml`, disk-vs-builtin parity, 1-to-1
//! correspondence with compiled `RuleSpec`s, orphan fixtures, paired `<id>.rs` / `<id>.fixed.rs`
//! fixtures (`//~ <id>` positive & negative twins), and optional `rustc` compilation.

use crate::cli_args::ArgCursor;
use cargo_modernize_core::{
    BoundedCommandOptions, CatalogBundle, CompiledRule, CompiledTextRule, EnvTier, FileContext,
    Finding, InventoryIndex, ManifestRuleSpec, ManifestRulesFile, RawRuleEntryFile, ReexportsTable,
    RuleMeta, RuleTrackKind, RustEdition, RustMinorVersion, RustupAutoInstall, TargetKind,
    TextRulesFile, TriageFile, all_rule_specs, find_rule_spec, run_command_bounded,
    scan_file_default, validate_rule_metas,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn cmd_check_catalog(raw_args: &[String], workspace_root: &Path) -> Result<(), String> {
    let mut filter_rule: Option<String> = None;
    let mut compile_fixtures = true;
    let mut strict_triage = true;

    let mut args = ArgCursor::new(raw_args);
    while let Some(arg) = args.next_arg() {
        match arg {
            "-h" | "--help" => {
                println!(
                    "\
cargo xtask check-catalog — verify catalog entries, triage coverage, and paired rule fixtures from disk

USAGE:
    cargo xtask check-catalog [OPTIONS]

OPTIONS:
    --rule <ID>          Check only a single rule fixture (schema & registry checks still run)
    --no-compile         Skip compiling `.rs` / `.fixed.rs` fixtures with `rustc`
    --allow-partial-triage  Do not fail if triage.toml does not yet cover all inventory entries in `covers`"
                );
                return Ok(());
            }
            "--rule" => {
                filter_rule = Some(args.next_value("--rule", "a rule ID")?.to_string());
            }
            "--no-compile" => compile_fixtures = false,
            "--allow-partial-triage" => strict_triage = false,
            other => return Err(format!("unknown `check-catalog` option `{other}`")),
        }
    }

    let catalog_dir = workspace_root.join("catalog");
    let inventory =
        InventoryIndex::from_dir(&catalog_dir.join("inventory")).map_err(|e| e.to_string())?;
    let triage =
        TriageFile::load_from_path(&catalog_dir.join("triage.toml")).map_err(|e| e.to_string())?;
    let manifest_file =
        ManifestRulesFile::load_from_path(&catalog_dir.join("manifest-rules.toml"))?;
    let text_file = TextRulesFile::load_from_path(&catalog_dir.join("text-rules.toml"))?;
    let text_rules = text_file.compile_all()?;

    let disk_reexports = validate_reexports_file(&catalog_dir.join("reexports.toml"))?;

    let metas = load_disk_rule_metas(&catalog_dir.join("entries"), &inventory)?;
    validate_rule_metas(&metas).map_err(|e| e.to_string())?;

    let all_ids =
        validate_cross_track_rules(&metas, &manifest_file.rules, &text_rules, &inventory)?;

    let mut ast_rules = Vec::new();
    let mut bound_spec_ids = BTreeSet::new();
    for meta in &metas {
        if meta.track == RuleTrackKind::RustAst {
            let Some(spec) = find_rule_spec(&meta.id) else {
                return Err(format!(
                    "catalog entry `{}` has track = \"rust-ast\" without a matching `RuleSpec` in `cargo-modernize-core::rules`",
                    meta.id
                ));
            };
            bound_spec_ids.insert(spec.id);
            ast_rules.push(CompiledRule {
                meta: Arc::new(meta.clone()),
                spec,
            });
        }
    }
    for spec in all_rule_specs() {
        if !bound_spec_ids.contains(spec.id) {
            return Err(format!(
                "orphan Rust `RuleSpec` `{}` in `cargo-modernize-core::rules` has no declarative passport in `catalog/entries/`",
                spec.id
            ));
        }
    }

    let builtin = CatalogBundle::builtin()
        .map_err(|e| format!("failed to load built-in catalog bundle: {e}"))?;
    verify_disk_builtin_parity(
        &triage,
        &metas,
        &ast_rules,
        &manifest_file.rules,
        &text_rules,
        &disk_reexports,
        builtin,
    )?;

    validate_triage(&triage, &inventory, &all_ids, strict_triage)?;

    let fixtures_dir = catalog_dir.join("fixtures");
    let ast_rule_ids: BTreeSet<&str> = ast_rules.iter().map(|r| r.meta.id.as_str()).collect();
    validate_no_orphan_fixtures(&fixtures_dir, &ast_rule_ids)?;

    let selected_rules = select_fixture_rules(&ast_rules, filter_rule.as_deref())?;

    let mut checked_fixtures = 0usize;
    let mut compiled_count = 0usize;
    let rustc_bin = find_best_rustc();
    let fixture_out_dir = TempDir::new("cargo-modernize-fixture-check")?;

    for rule in selected_rules {
        let before_path = fixtures_dir.join(format!("{}.rs", rule.meta.id));
        if !before_path.is_file() {
            return Err(format!(
                "missing fixture `{}` for rust-ast rule `{}`",
                before_path.display(),
                rule.meta.id
            ));
        }
        let before_src = fs::read_to_string(&before_path)
            .map_err(|e| format!("failed to read {}: {e}", before_path.display()))?;
        let scan_src = strip_fixture_markers(&before_src);
        let cfg = parse_fixture_headers(&before_src, &rule.meta, &before_path)?;

        let mut file_ctx = FileContext::default_for_tests(cfg.msrv, cfg.edition);
        file_ctx.display_path = before_path.to_string_lossy().to_string();
        file_ctx.env_tier = cfg.env_tier;
        file_ctx.target_kind = cfg.target_kind;
        file_ctx.has_links = cfg.has_links;
        let out = scan_file_default(&scan_src, &file_ctx, std::slice::from_ref(rule));

        let expected_lines = parse_fixture_markers(&before_src, &rule.meta.id, &before_path)?;
        if expected_lines.is_empty() {
            return Err(format!(
                "fixture `{}` must contain at least one `//~ {}` positive annotation",
                before_path.display(),
                rule.meta.id
            ));
        }

        let mut actual_lines: BTreeMap<usize, usize> = BTreeMap::new();
        for f in &out.findings {
            *actual_lines.entry(f.start.line).or_insert(0) += 1;
        }
        if expected_lines != actual_lines {
            return Err(format!(
                "fixture mismatch for `{}` ({}): expected line counts {:?}, got {:?}",
                rule.meta.id,
                before_path.display(),
                expected_lines,
                actual_lines
            ));
        }

        let fixed_path = fixtures_dir.join(format!("{}.fixed.rs", rule.meta.id));
        let has_replacements = out
            .findings
            .iter()
            .any(|f| f.suggested_replacement.is_some());
        if has_replacements && !fixed_path.is_file() {
            return Err(format!(
                "rule `{}` emits suggested replacements in `{}` but paired `{}` is missing",
                rule.meta.id,
                before_path.display(),
                fixed_path.display()
            ));
        }
        if fixed_path.is_file() {
            let expected_fixed = fs::read_to_string(&fixed_path)
                .map_err(|e| format!("failed to read {}: {e}", fixed_path.display()))?;
            let _ = parse_fixture_headers(&expected_fixed, &rule.meta, &fixed_path)?;
            let _ = parse_fixture_markers(&expected_fixed, &rule.meta.id, &fixed_path)?;
            let actual_fixed = apply_replacements(&scan_src, &out.findings).map_err(|e| {
                format!(
                    "invalid replacement ranges for `{}` ({}): {e}",
                    rule.meta.id,
                    before_path.display()
                )
            })?;
            if normalize_fixture_text(&actual_fixed) != normalize_fixture_text(&expected_fixed) {
                return Err(format!(
                    "fixed fixture mismatch for `{}`:\n--- expected ({}) ---\n{}\n--- actual ---\n{}",
                    rule.meta.id,
                    fixed_path.display(),
                    expected_fixed,
                    actual_fixed
                ));
            }
            let expected_remaining = out
                .findings
                .iter()
                .filter(|f| f.suggested_replacement.is_none())
                .count();
            let mut fixed_ctx = file_ctx.clone();
            fixed_ctx.display_path = fixed_path.to_string_lossy().to_string();
            let fixed_scan_src = strip_fixture_markers(&expected_fixed);
            let rescan = scan_file_default(&fixed_scan_src, &fixed_ctx, std::slice::from_ref(rule));
            if rescan.findings.len() != expected_remaining {
                let rescan_lines: Vec<usize> =
                    rescan.findings.iter().map(|f| f.start.line).collect();
                return Err(format!(
                    "idempotency failure for `{}` on `{}`: expected {} remaining finding(s), got {} on lines {:?}",
                    rule.meta.id,
                    fixed_path.display(),
                    expected_remaining,
                    rescan.findings.len(),
                    rescan_lines
                ));
            }
        }

        if compile_fixtures && !cfg.no_compile {
            compile_rust_fixture(
                &rustc_bin,
                &before_path,
                cfg.edition,
                cfg.target_kind,
                fixture_out_dir.path(),
            )?;
            compiled_count += 1;
            if fixed_path.is_file() {
                compile_rust_fixture(
                    &rustc_bin,
                    &fixed_path,
                    cfg.edition,
                    cfg.target_kind,
                    fixture_out_dir.path(),
                )?;
                compiled_count += 1;
            }
        }

        checked_fixtures += 1;
    }

    let mut by_class: BTreeMap<&str, usize> = BTreeMap::new();
    for m in &metas {
        *by_class.entry(m.class.label()).or_insert(0) += 1;
    }
    eprintln!(
        "check-catalog PASS: {} entries ({:?}), {} rust-ast rules, {} manifest rules, {} text rules, {} triage records, {} fixtures verified ({} rustc-compiled with `{}`)",
        metas.len(),
        by_class,
        ast_rules.len(),
        manifest_file.rules.len(),
        text_rules.len(),
        triage.entries().len(),
        checked_fixtures,
        compiled_count,
        rustc_bin
    );
    Ok(())
}

fn register_rule_name<'a>(
    seen_names: &mut BTreeMap<&'a str, String>,
    name: &'a str,
    owner: String,
) -> Result<(), String> {
    if let Some(prev_owner) = seen_names.insert(name, owner.clone()) {
        return Err(format!(
            "duplicate rule id or alias `{name}` collides between {prev_owner} and {owner}"
        ));
    }
    Ok(())
}

fn validate_cross_track_rules(
    metas: &[RuleMeta],
    manifest_rules: &[ManifestRuleSpec],
    text_rules: &[CompiledTextRule],
    inventory: &InventoryIndex,
) -> Result<BTreeSet<String>, String> {
    let mut all_ids = BTreeSet::new();
    let mut seen_names: BTreeMap<&str, String> = BTreeMap::new();

    for meta in metas {
        all_ids.insert(meta.id.clone());
        register_rule_name(
            &mut seen_names,
            &meta.id,
            format!("entries rule `{}`", meta.id),
        )?;
        for alias in &meta.aliases {
            register_rule_name(
                &mut seen_names,
                alias,
                format!("entries rule `{}` alias", meta.id),
            )?;
        }
    }

    for m in manifest_rules {
        all_ids.insert(m.id.clone());
        register_rule_name(&mut seen_names, &m.id, format!("manifest rule `{}`", m.id))?;
        for alias in &m.aliases {
            register_rule_name(
                &mut seen_names,
                alias,
                format!("manifest rule `{}` alias", m.id),
            )?;
        }
        for req in &m.requires {
            if !inventory.by_id.contains_key(req) && !inventory.edition_by_id.contains_key(req) {
                return Err(format!(
                    "manifest rule `{}` references unknown inventory key `{req}`",
                    m.id
                ));
            }
        }
    }

    for t in text_rules {
        all_ids.insert(t.spec.id.clone());
        register_rule_name(
            &mut seen_names,
            &t.spec.id,
            format!("text rule `{}`", t.spec.id),
        )?;
        for alias in &t.spec.aliases {
            register_rule_name(
                &mut seen_names,
                alias,
                format!("text rule `{}` alias", t.spec.id),
            )?;
        }
        for req in &t.spec.requires {
            if !inventory.by_id.contains_key(req) && !inventory.edition_by_id.contains_key(req) {
                return Err(format!(
                    "text rule `{}` references unknown inventory key `{req}`",
                    t.spec.id
                ));
            }
        }
    }

    Ok(all_ids)
}

fn validate_triage(
    triage: &TriageFile,
    inventory: &InventoryIndex,
    all_ids: &BTreeSet<String>,
    strict_triage: bool,
) -> Result<(), String> {
    let mut triage_keys = BTreeSet::new();
    for te in triage.entries() {
        if !triage_keys.insert(te.key.clone()) {
            return Err(format!("duplicate triage key `{}` in triage.toml", te.key));
        }
        if !inventory.by_id.contains_key(&te.key) && !inventory.edition_by_id.contains_key(&te.key)
        {
            return Err(format!(
                "triage key `{}` does not exist in catalog/inventory",
                te.key
            ));
        }
        for rid in &te.rules {
            if !all_ids.contains(rid) {
                return Err(format!(
                    "triage key `{}` references unknown rule `{rid}`",
                    te.key
                ));
            }
        }
    }
    if strict_triage {
        let lo = triage.min_covered();
        let hi = triage.max_covered();
        let mut missing = Vec::new();
        for (id, entry) in &inventory.by_id {
            if entry.since >= lo && entry.since <= hi && !triage_keys.contains(id) {
                missing.push(id.as_str());
            }
        }
        for (id, (_ed, ver, _)) in &inventory.edition_by_id {
            if *ver >= lo && *ver <= hi && !triage_keys.contains(id) {
                missing.push(id.as_str());
            }
        }
        if !missing.is_empty() {
            return Err(format!(
                "triage.toml is missing {} inventory entries in {}..={} (first 10: {})",
                missing.len(),
                lo,
                hi,
                missing
                    .iter()
                    .take(10)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskReexportsFile {
    schema_version: u32,
    #[serde(default)]
    exceptions: Vec<String>,
    #[serde(default)]
    std_to_core_modules: Vec<String>,
    #[serde(default)]
    alloc_to_core_modules: Vec<String>,
    #[serde(default)]
    std_to_alloc_modules: Vec<String>,
    #[serde(default)]
    prefix_map: Vec<DiskPathRewriteEntry>,
    #[serde(default)]
    ecosystem_reexport: Vec<DiskPathRewriteEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskPathRewriteEntry {
    from: String,
    to: String,
}

fn validate_reexports_file(path: &Path) -> Result<ReexportsTable, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    validate_reexports_toml(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    ReexportsTable::from_toml_str(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

fn validate_reexports_toml(raw: &str) -> Result<(), String> {
    let parsed: DiskReexportsFile =
        toml::from_str(raw).map_err(|e| format!("invalid reexports.toml: {e}"))?;
    if parsed.schema_version != 1 {
        return Err(format!(
            "unsupported reexports.toml schema_version {} (expected 1)",
            parsed.schema_version
        ));
    }

    let check_unique_non_empty = |list: &[String], field: &str| -> Result<(), String> {
        if list.is_empty() {
            return Err(format!("reexports.toml `{field}` must not be empty"));
        }
        let mut seen = BTreeSet::new();
        for item in list {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                return Err(format!("reexports.toml `{field}` contains an empty entry"));
            }
            if !seen.insert(trimmed) {
                return Err(format!(
                    "reexports.toml `{field}` contains duplicate entry `{trimmed}`"
                ));
            }
        }
        Ok(())
    };

    check_unique_non_empty(&parsed.exceptions, "exceptions")?;
    check_unique_non_empty(&parsed.std_to_core_modules, "std_to_core_modules")?;
    check_unique_non_empty(&parsed.alloc_to_core_modules, "alloc_to_core_modules")?;
    check_unique_non_empty(&parsed.std_to_alloc_modules, "std_to_alloc_modules")?;

    if !parsed
        .exceptions
        .iter()
        .any(|e| e == "std::panic::PanicInfo")
    {
        return Err("reexports.toml `exceptions` must protect `std::panic::PanicInfo`".to_string());
    }

    let mut seen_from = BTreeSet::new();
    for (section, entries) in [
        ("prefix_map", &parsed.prefix_map),
        ("ecosystem_reexport", &parsed.ecosystem_reexport),
    ] {
        if entries.is_empty() {
            return Err(format!("reexports.toml `{section}` must not be empty"));
        }
        for entry in entries {
            let from = entry.from.trim();
            let to = entry.to.trim();
            if from.is_empty() || to.is_empty() {
                return Err(format!(
                    "reexports.toml `{section}` contains empty `from` or `to`"
                ));
            }
            if from == to {
                return Err(format!(
                    "reexports.toml `{section}` has no-op rewrite `{from}` -> `{to}`"
                ));
            }
            if !seen_from.insert(from) {
                return Err(format!(
                    "reexports.toml contains duplicate rewrite source `{from}`"
                ));
            }
            if !(to.starts_with("core::") || to.starts_with("alloc::") || to.starts_with("std::")) {
                return Err(format!(
                    "reexports.toml `{section}` target `{to}` must start with `core::`, `alloc::`, or `std::`"
                ));
            }
            if from.starts_with("core::")
                || (from.starts_with("alloc::") && !to.starts_with("core::"))
                || (from.starts_with("std::") && to.starts_with("std::"))
            {
                return Err(format!(
                    "reexports.toml `{section}` violates one-way tier rewrite: `{from}` -> `{to}`"
                ));
            }
        }
    }

    Ok(())
}

fn verify_disk_builtin_parity(
    triage: &TriageFile,
    disk_metas: &[RuleMeta],
    disk_ast_rules: &[CompiledRule],
    disk_manifest_rules: &[ManifestRuleSpec],
    disk_text_rules: &[CompiledTextRule],
    disk_reexports: &ReexportsTable,
    builtin: &CatalogBundle,
) -> Result<(), String> {
    if disk_reexports != ReexportsTable::builtin() {
        return Err(
            "disk vs builtin parity mismatch: `catalog/reexports.toml` differs from `ReexportsTable::builtin()`"
                .to_string(),
        );
    }

    if triage.covers() != builtin.covers() {
        return Err(format!(
            "disk vs builtin parity mismatch: triage covers {:?} != builtin {:?}",
            triage.covers(),
            builtin.covers()
        ));
    }

    let disk_entries: BTreeMap<&str, &RuleMeta> =
        disk_metas.iter().map(|m| (m.id.as_str(), m)).collect();
    let builtin_entries: BTreeMap<&str, &RuleMeta> = builtin
        .entries
        .iter()
        .map(|m| (m.id.as_str(), m.as_ref()))
        .collect();
    if disk_entries.len() != builtin_entries.len() {
        return Err(format!(
            "disk vs builtin parity mismatch: {} disk entries != {} builtin entries",
            disk_entries.len(),
            builtin_entries.len()
        ));
    }
    for (id, dm) in &disk_entries {
        let Some(bm) = builtin_entries.get(id) else {
            return Err(format!(
                "disk vs builtin parity mismatch: rule `{id}` exists on disk but not in `CatalogBundle::builtin()`"
            ));
        };
        if dm != bm {
            return Err(format!(
                "disk vs builtin parity mismatch for rule `{id}`: disk metadata differs from `CatalogBundle::builtin()`"
            ));
        }
    }

    let disk_ast_ids: BTreeSet<&str> = disk_ast_rules.iter().map(|r| r.meta.id.as_str()).collect();
    let builtin_ast_ids: BTreeSet<&str> = builtin
        .ast_rules
        .iter()
        .map(|r| r.meta.id.as_str())
        .collect();
    if disk_ast_ids != builtin_ast_ids {
        return Err(format!(
            "disk vs builtin parity mismatch: ast rule IDs differ (disk {}, builtin {})",
            disk_ast_ids.len(),
            builtin_ast_ids.len()
        ));
    }

    if disk_manifest_rules.len() != builtin.manifest_rules.len() {
        return Err(format!(
            "disk vs builtin parity mismatch: {} disk manifest rules != {} builtin manifest rules",
            disk_manifest_rules.len(),
            builtin.manifest_rules.len()
        ));
    }
    for (dm, bm) in disk_manifest_rules.iter().zip(&builtin.manifest_rules) {
        let d_ser = toml::to_string(dm)
            .map_err(|e| format!("failed to serialize disk manifest rule `{}`: {e}", dm.id))?;
        let b_ser = toml::to_string(bm)
            .map_err(|e| format!("failed to serialize builtin manifest rule `{}`: {e}", bm.id))?;
        if d_ser != b_ser {
            return Err(format!(
                "disk vs builtin parity mismatch for manifest rule `{}`",
                dm.id
            ));
        }
    }

    if disk_text_rules.len() != builtin.text_rules.len() {
        return Err(format!(
            "disk vs builtin parity mismatch: {} disk text rules != {} builtin text rules",
            disk_text_rules.len(),
            builtin.text_rules.len()
        ));
    }
    for (dt, bt) in disk_text_rules.iter().zip(&builtin.text_rules) {
        let d_ser = toml::to_string(&dt.spec)
            .map_err(|e| format!("failed to serialize disk text rule `{}`: {e}", dt.spec.id))?;
        let b_ser = toml::to_string(&bt.spec).map_err(|e| {
            format!(
                "failed to serialize builtin text rule `{}`: {e}",
                bt.spec.id
            )
        })?;
        if d_ser != b_ser {
            return Err(format!(
                "disk vs builtin parity mismatch for text rule `{}`",
                dt.spec.id
            ));
        }
    }

    Ok(())
}

fn validate_no_orphan_fixtures(
    fixtures_dir: &Path,
    ast_rule_ids: &BTreeSet<&str>,
) -> Result<(), String> {
    let mut rs_files = Vec::new();
    collect_files_with_ext(fixtures_dir, "rs", &mut rs_files)?;
    for path in rs_files {
        let rel = path.strip_prefix(fixtures_dir).unwrap_or(&path);
        if rel.components().count() != 1 {
            return Err(format!(
                "orphan fixture `{}` in unexpected subdirectory of `{}`",
                path.display(),
                fixtures_dir.display()
            ));
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            return Err(format!(
                "fixture path `{}` has non-UTF-8 file name",
                path.display()
            ));
        };
        let stem = file_name
            .strip_suffix(".fixed.rs")
            .or_else(|| file_name.strip_suffix(".rs"))
            .unwrap_or(file_name);
        if !ast_rule_ids.contains(stem) {
            return Err(format!(
                "orphan fixture `{}` does not belong to any live `rust-ast` rule",
                path.display()
            ));
        }
    }
    Ok(())
}

fn select_fixture_rules<'a>(
    ast_rules: &'a [CompiledRule],
    filter_rule: Option<&str>,
) -> Result<Vec<&'a CompiledRule>, String> {
    let Some(only) = filter_rule else {
        return Ok(ast_rules.iter().collect());
    };
    let selected: Vec<&CompiledRule> = ast_rules.iter().filter(|r| r.meta.id == only).collect();
    if selected.is_empty() {
        return Err(format!(
            "--rule `{only}` did not match any executable `rust-ast` rule"
        ));
    }
    Ok(selected)
}

#[derive(Debug)]
struct FixtureConfig {
    edition: RustEdition,
    msrv: RustMinorVersion,
    env_tier: EnvTier,
    target_kind: TargetKind,
    has_links: bool,
    no_compile: bool,
}

fn parse_fixture_headers(src: &str, meta: &RuleMeta, path: &Path) -> Result<FixtureConfig, String> {
    let mut cfg = FixtureConfig {
        edition: meta.edition.unwrap_or(RustEdition::Edition2024),
        msrv: RustMinorVersion::new(1, 100),
        env_tier: EnvTier::Std,
        target_kind: meta.targets.first().copied().unwrap_or(TargetKind::Lib),
        has_links: false,
        no_compile: false,
    };
    for (idx, line) in src.lines().enumerate() {
        let Some(rest) = line.trim().strip_prefix("//@") else {
            continue;
        };
        let line_no = idx + 1;
        let rest = rest.trim();
        if let Some(ed) = rest.strip_prefix("edition:") {
            cfg.edition = ed.trim().parse::<RustEdition>().map_err(|e| {
                format!(
                    "{}:{line_no}: invalid `//@ edition:` directive: {e}",
                    path.display()
                )
            })?;
        } else if let Some(m) = rest.strip_prefix("msrv:") {
            cfg.msrv = m.trim().parse::<RustMinorVersion>().map_err(|e| {
                format!(
                    "{}:{line_no}: invalid `//@ msrv:` directive: {e}",
                    path.display()
                )
            })?;
        } else if rest == "no-compile" {
            cfg.no_compile = true;
        } else if rest == "no-std" {
            cfg.env_tier = EnvTier::NoStd { alloc: false };
        } else if rest == "has-links" {
            cfg.has_links = true;
        } else if let Some(tk) = rest.strip_prefix("target:") {
            cfg.target_kind = tk.trim().parse::<TargetKind>().map_err(|e| {
                format!(
                    "{}:{line_no}: invalid `//@ target:` directive: {e}",
                    path.display()
                )
            })?;
        } else {
            return Err(format!(
                "{}:{line_no}: unknown fixture directive `//@ {rest}`",
                path.display()
            ));
        }
    }
    Ok(cfg)
}

fn parse_fixture_markers(
    src: &str,
    expected_rule_id: &str,
    path: &Path,
) -> Result<BTreeMap<usize, usize>, String> {
    let mut expected_lines: BTreeMap<usize, usize> = BTreeMap::new();
    for (idx, line) in src.lines().enumerate() {
        let Some((_, after_first)) = line.split_once("//~") else {
            continue;
        };
        let mut count = 0usize;
        for seg in after_first.split("//~") {
            let marker_id = seg.trim();
            if marker_id != expected_rule_id {
                return Err(format!(
                    "{}:{}: unexpected `//~` marker `{marker_id}` (expected `{expected_rule_id}`)",
                    path.display(),
                    idx + 1
                ));
            }
            count += 1;
        }
        if count > 0 {
            expected_lines.insert(idx + 1, count);
        }
    }
    Ok(expected_lines)
}

fn apply_replacements(src: &str, findings: &[Finding]) -> Result<String, String> {
    let edits: Vec<(usize, usize, &str)> = findings
        .iter()
        .filter_map(|f| {
            f.suggested_replacement
                .as_deref()
                .map(|repl| (f.byte_range.start, f.byte_range.end, repl))
        })
        .collect();
    apply_text_edits(src, edits)
}

fn apply_text_edits(src: &str, mut edits: Vec<(usize, usize, &str)>) -> Result<String, String> {
    for &(s, e, _) in &edits {
        if s > e || e > src.len() {
            return Err(format!(
                "replacement range {s}..{e} out of bounds for input length {}",
                src.len()
            ));
        }
        if !src.is_char_boundary(s) || !src.is_char_boundary(e) {
            return Err(format!(
                "replacement range {s}..{e} does not lie on UTF-8 char boundaries"
            ));
        }
    }

    edits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut prev: Option<(usize, usize)> = None;
    for &(s, e, _) in &edits {
        if let Some((ps, pe)) = prev
            && (s < pe || (s == ps && e == pe))
        {
            return Err(format!(
                "overlapping replacement ranges {ps}..{pe} and {s}..{e}"
            ));
        }
        prev = Some((s, e));
    }

    let mut out = src.to_string();
    for (s, e, repl) in edits.into_iter().rev() {
        out.replace_range(s..e, repl);
    }
    Ok(out)
}

fn strip_fixture_markers(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for chunk in src.split_inclusive('\n') {
        let (line, nl) = if let Some(l) = chunk.strip_suffix("\r\n") {
            (l, "\r\n")
        } else if let Some(l) = chunk.strip_suffix('\n') {
            (l, "\n")
        } else {
            (chunk, "")
        };
        if let Some((code, _)) = line.split_once("//~") {
            out.push_str(code.trim_end());
        } else {
            out.push_str(line);
        }
        out.push_str(nl);
    }
    out
}

fn normalize_fixture_text(s: &str) -> String {
    s.lines()
        .map(|l| {
            if let Some((code, _)) = l.split_once("//~") {
                code.trim_end()
            } else {
                l.trim_end()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn find_best_rustc() -> String {
    let opts = BoundedCommandOptions {
        rustup_auto_install: RustupAutoInstall::Disable,
        ..Default::default()
    };
    if let Ok(out) = run_command_bounded(
        "rustup",
        ["which", "--toolchain", "1.100.0", "rustc"],
        &opts,
    ) && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return p;
        }
    }
    "rustc".to_string()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("{prefix}-{pid}-{seq}"));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!("failed to create temp dir {}: {e}", dir.display()));
                }
            }
        }
        Err(format!(
            "failed to allocate unique temp dir under {} for prefix `{prefix}`",
            base.display()
        ))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn compile_rust_fixture(
    rustc: &str,
    path: &Path,
    edition: RustEdition,
    target_kind: TargetKind,
    out_dir: &Path,
) -> Result<(), String> {
    let crate_type = match target_kind {
        TargetKind::Bin | TargetKind::CustomBuild => "bin",
        _ => "lib",
    };
    let opts = BoundedCommandOptions {
        rustup_auto_install: RustupAutoInstall::Disable,
        ..Default::default()
    };
    let out = run_command_bounded(
        rustc,
        [
            std::ffi::OsStr::new("--crate-name"),
            std::ffi::OsStr::new("fixture_check"),
            std::ffi::OsStr::new("--crate-type"),
            std::ffi::OsStr::new(crate_type),
            std::ffi::OsStr::new("--edition"),
            std::ffi::OsStr::new(edition.as_str()),
            std::ffi::OsStr::new("--emit=metadata"),
            std::ffi::OsStr::new("-A"),
            std::ffi::OsStr::new("warnings"),
            std::ffi::OsStr::new("--out-dir"),
            out_dir.as_os_str(),
            path.as_os_str(),
        ],
        &opts,
    )
    .map_err(|e| format!("failed to run `{rustc}` for {}: {e}", path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "fixture `{}` failed to compile with `{rustc}`:\n{}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

pub(crate) fn load_disk_rule_metas(
    entries_dir: &Path,
    inventory: &InventoryIndex,
) -> Result<Vec<RuleMeta>, String> {
    let mut entry_paths = Vec::new();
    collect_files_with_ext(entries_dir, "toml", &mut entry_paths)?;
    let mut metas = Vec::new();
    for p in &entry_paths {
        let raw =
            fs::read_to_string(p).map_err(|e| format!("failed to read {}: {e}", p.display()))?;
        let file: RawRuleEntryFile =
            toml::from_str(&raw).map_err(|e| format!("failed to parse {}: {e}", p.display()))?;
        for raw_entry in file.entries {
            let meta = RuleMeta::from_raw(raw_entry, inventory)
                .map_err(|e| format!("invalid entry in {}: {e}", p.display()))?;
            metas.push(meta);
        }
    }
    Ok(metas)
}

fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    let mut entries = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_files_with_ext(&p, ext, out)?;
        } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_modernize_core::{
        Applicability, BehaviorSpec, Confidence, CrateTier, RuleClass, RuleDefault, RuleImpact,
        RuleStatus, SemverImpact,
    };

    fn sample_rule_meta(id: &str, aliases: Vec<&str>) -> RuleMeta {
        RuleMeta {
            id: id.to_string(),
            aliases: aliases.into_iter().map(str::to_string).collect(),
            class: RuleClass::C1,
            impact: RuleImpact::Medium,
            track: RuleTrackKind::RustAst,
            summary: "summary".to_string(),
            message: "message".to_string(),
            requires: Vec::new(),
            requires_dependency: None,
            since: RustMinorVersion::new(1, 70),
            const_since: None,
            const_allowed: true,
            crate_tier: CrateTier::Core,
            edition: None,
            targets: Vec::new(),
            supersedes: Vec::new(),
            semver: SemverImpact::None,
            confidence: Confidence::Exact,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            earned: Some(Applicability::MachineApplicable),
            check_message: None,
            verified_by: None,
            behavior: BehaviorSpec::None,
            keep_when: None,
            clippy_lints: Vec::new(),
            introduces_new_syntax: false,
            before_example: None,
            after_example: None,
            clippy_candidate_note: None,
        }
    }

    #[test]
    fn fixture_headers_fail_closed_on_unknown_and_unparseable_directives() {
        let meta = sample_rule_meta("sample-rule", vec![]);
        let path = Path::new("sample-rule.rs");

        let err = parse_fixture_headers("//@ no_std\nfn f() {}\n", &meta, path)
            .expect_err("unknown directive `//@ no_std` must fail");
        assert!(err.contains("unknown fixture directive"), "got: {err}");

        let err = parse_fixture_headers("//@ edition: 2099\nfn f() {}\n", &meta, path)
            .expect_err("unparseable edition must fail");
        assert!(err.contains("edition:"), "got: {err}");

        let err = parse_fixture_headers("//@ msrv: 1.abc\nfn f() {}\n", &meta, path)
            .expect_err("unparseable msrv must fail");
        assert!(err.contains("msrv:"), "got: {err}");

        let err = parse_fixture_headers("//@ target: bogus\nfn f() {}\n", &meta, path)
            .expect_err("unknown target must fail");
        assert!(err.contains("target:"), "got: {err}");

        let ok = parse_fixture_headers(
            "//@ edition: 2021\n//@ msrv: 1.85\n//@ no-std\n//@ has-links\n//@ no-compile\n//@ target: custom-build\n",
            &meta,
            path,
        )
        .expect("valid directives must parse");
        assert_eq!(ok.edition, RustEdition::Edition2021);
        assert_eq!(ok.msrv, RustMinorVersion::new(1, 85));
        assert_eq!(ok.env_tier, EnvTier::NoStd { alloc: false });
        assert!(ok.has_links);
        assert!(ok.no_compile);
        assert_eq!(ok.target_kind, TargetKind::CustomBuild);
    }

    #[test]
    fn fixture_markers_reject_wrong_or_empty_rule_id_and_count_multi_markers() {
        let path = Path::new("my-rule.rs");
        let err = parse_fixture_markers("let x = 1; //~ wrong-id\n", "my-rule", path)
            .expect_err("typoed marker must fail");
        assert!(err.contains("wrong-id"), "got: {err}");

        let err = parse_fixture_markers("let x = 1; //~\n", "my-rule", path)
            .expect_err("empty marker must fail");
        assert!(err.contains("expected `my-rule`"), "got: {err}");

        let counts = parse_fixture_markers(
            "fn f() {\n    a(); //~ my-rule //~ my-rule\n    b();\n    c(); //~ my-rule\n}\n",
            "my-rule",
            path,
        )
        .expect("valid markers must parse");
        assert_eq!(counts.get(&2), Some(&2));
        assert_eq!(counts.get(&4), Some(&1));
        assert_eq!(counts.len(), 2);
    }

    #[test]
    fn apply_replacements_rejects_overlapping_oob_inverted_and_non_utf8_ranges() {
        let err = apply_text_edits("abcdefghij", vec![(2, 6, "X"), (4, 8, "Y")])
            .expect_err("overlapping edits must fail");
        assert!(err.contains("overlapping"), "got: {err}");

        let err = apply_text_edits("abcdefghij", vec![(3, 3, "X"), (3, 3, "Y")])
            .expect_err("duplicate zero-width edits at same offset must fail");
        assert!(err.contains("overlapping"), "got: {err}");

        let err = apply_text_edits("abc", vec![(2, 1, "X")]).expect_err("inverted range must fail");
        assert!(err.contains("out of bounds"), "got: {err}");

        let err =
            apply_text_edits("abc", vec![(0, 10, "X")]).expect_err("out-of-bounds range must fail");
        assert!(err.contains("out of bounds"), "got: {err}");

        let err =
            apply_text_edits("🦀abc", vec![(1, 4, "X")]).expect_err("non-UTF-8 boundary must fail");
        assert!(err.contains("UTF-8"), "got: {err}");

        let applied = apply_text_edits("foobarbaz", vec![(0, 3, "FOO"), (3, 6, "BAR")])
            .expect("adjacent non-overlapping edits must succeed");
        assert_eq!(applied, "FOOBARbaz");
    }

    #[test]
    fn select_fixture_rules_fails_closed_for_nonexistent_rule() {
        let builtin = CatalogBundle::builtin().expect("builtin catalog");
        let err = select_fixture_rules(&builtin.ast_rules, Some("nonexistent-rule"))
            .expect_err("nonexistent --rule must fail");
        assert!(err.contains("nonexistent-rule"), "got: {err}");

        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let cli_err = cmd_check_catalog(
            &[
                "--no-compile".to_string(),
                "--rule".to_string(),
                "nonexistent-rule".to_string(),
            ],
            &workspace_root,
        )
        .expect_err("cmd_check_catalog --rule nonexistent-rule must fail closed");
        assert!(cli_err.contains("nonexistent-rule"), "got: {cli_err}");

        let first_id = builtin.ast_rules[0].meta.id.as_str();
        let selected =
            select_fixture_rules(&builtin.ast_rules, Some(first_id)).expect("live rule must match");
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].meta.id, first_id);
    }

    #[test]
    fn orphan_fixture_detection_rejects_unowned_rs_and_fixed_rs() {
        let dir = TempDir::new("xtask-orphan-fixture-test").expect("temp dir");
        fs::write(dir.path().join("live-rule.rs"), "fn f() {}\n").expect("write live");
        fs::write(dir.path().join("live-rule.fixed.rs"), "fn f() {}\n").expect("write fixed");
        let live: BTreeSet<&str> = BTreeSet::from(["live-rule"]);
        validate_no_orphan_fixtures(dir.path(), &live).expect("live fixtures pass");

        let orphan_rs = dir.path().join("stale-rule.rs");
        fs::write(&orphan_rs, "fn f() {}\n").expect("write orphan");
        let err = validate_no_orphan_fixtures(dir.path(), &live).expect_err("orphan .rs must fail");
        assert!(err.contains("orphan fixture"), "got: {err}");
        fs::remove_file(&orphan_rs).expect("remove orphan");

        let orphan_fixed = dir.path().join("stale-rule.fixed.rs");
        fs::write(&orphan_fixed, "fn f() {}\n").expect("write orphan fixed");
        let err =
            validate_no_orphan_fixtures(dir.path(), &live).expect_err("orphan .fixed.rs must fail");
        assert!(err.contains("orphan fixture"), "got: {err}");

        let missing = dir.path().join("does-not-exist");
        let err = validate_no_orphan_fixtures(&missing, &live)
            .expect_err("unreadable fixtures dir must propagate error");
        assert!(err.contains("failed to read directory"), "got: {err}");
    }

    #[test]
    fn cross_track_validation_checks_manifest_requires_and_alias_collisions() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let catalog_dir = workspace_root.join("catalog");
        let inventory =
            InventoryIndex::from_dir(&catalog_dir.join("inventory")).expect("load inventory");
        let builtin = CatalogBundle::builtin().expect("builtin catalog");

        let mut bad_manifest = builtin.manifest_rules.clone();
        bad_manifest[0]
            .requires
            .push("1.99::note::cargo::nonexistent".to_string());
        let err = validate_cross_track_rules(&[], &bad_manifest, &[], &inventory)
            .expect_err("unknown manifest requires key must fail");
        assert!(err.contains("manifest rule"), "got: {err}");
        assert!(err.contains("unknown inventory key"), "got: {err}");

        let entry_with_alias = sample_rule_meta("entry-a", vec!["shared-alias"]);
        let mut colliding_manifest = builtin.manifest_rules[..1].to_vec();
        colliding_manifest[0].aliases = vec!["shared-alias".to_string()];
        let err = validate_cross_track_rules(
            std::slice::from_ref(&entry_with_alias),
            &colliding_manifest,
            &[],
            &inventory,
        )
        .expect_err("cross-track alias collision with manifest rule must fail");
        assert!(err.contains("shared-alias"), "got: {err}");

        let mut colliding_text = builtin.text_rules[..1].to_vec();
        colliding_text[0].spec.aliases = vec!["entry-a".to_string()];
        let err = validate_cross_track_rules(&[entry_with_alias], &[], &colliding_text, &inventory)
            .expect_err("text alias colliding with entry canonical id must fail");
        assert!(err.contains("entry-a"), "got: {err}");
    }

    #[test]
    fn reexports_validation_rejects_bad_schema_upward_rewrites_and_missing_panic_info() {
        let valid = r#"
schema_version = 1
exceptions = ["std::panic::PanicInfo"]
std_to_core_modules = ["time"]
alloc_to_core_modules = ["str"]
std_to_alloc_modules = ["vec"]
[[prefix_map]]
from = "std::time::Duration"
to = "core::time::Duration"
[[ecosystem_reexport]]
from = "tokio::time::Duration"
to = "core::time::Duration"
"#;
        validate_reexports_toml(valid).expect("valid reexports must pass");

        let bad_upward = valid.replace(
            "from = \"std::time::Duration\"\nto = \"core::time::Duration\"",
            "from = \"core::time::Duration\"\nto = \"std::time::Duration\"",
        );
        let err =
            validate_reexports_toml(&bad_upward).expect_err("upward core -> std rewrite must fail");
        assert!(err.contains("one-way"), "got: {err}");

        let missing_panic = valid.replace("std::panic::PanicInfo", "std::fmt::format");
        let err = validate_reexports_toml(&missing_panic)
            .expect_err("missing PanicInfo exception must fail");
        assert!(err.contains("PanicInfo"), "got: {err}");

        let unknown_field = format!("{valid}\nextra_unknown = true\n");
        assert!(
            validate_reexports_toml(&unknown_field).is_err(),
            "unknown field must be rejected"
        );

        let bad_schema = valid.replace("schema_version = 1", "schema_version = 2");
        let err =
            validate_reexports_toml(&bad_schema).expect_err("unsupported schema_version must fail");
        assert!(err.contains("schema_version"), "got: {err}");

        let dup_from = format!(
            "{valid}\n[[prefix_map]]\nfrom = \"std::time::Duration\"\nto = \"core::time::Duration\"\n"
        );
        let err =
            validate_reexports_toml(&dup_from).expect_err("duplicate rewrite source must fail");
        assert!(err.contains("duplicate rewrite source"), "got: {err}");
    }

    #[test]
    fn disk_builtin_parity_fails_on_drift_and_temp_dir_cleans_up_on_drop() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let catalog_dir = workspace_root.join("catalog");
        let inventory =
            InventoryIndex::from_dir(&catalog_dir.join("inventory")).expect("load inventory");
        let triage =
            TriageFile::load_from_path(&catalog_dir.join("triage.toml")).expect("load triage");
        let manifest_file =
            ManifestRulesFile::load_from_path(&catalog_dir.join("manifest-rules.toml"))
                .expect("load manifest");
        let text_rules = TextRulesFile::load_from_path(&catalog_dir.join("text-rules.toml"))
            .expect("load text")
            .compile_all()
            .expect("compile text");
        let mut metas =
            load_disk_rule_metas(&catalog_dir.join("entries"), &inventory).expect("load entries");
        let disk_reexports =
            validate_reexports_file(&catalog_dir.join("reexports.toml")).expect("load reexports");
        let builtin = CatalogBundle::builtin().expect("builtin catalog");

        verify_disk_builtin_parity(
            &triage,
            &metas,
            &builtin.ast_rules,
            &manifest_file.rules,
            &text_rules,
            &disk_reexports,
            builtin,
        )
        .expect("live disk matches builtin");

        let drifted_reexports = ReexportsTable::from_toml_str(
            r#"
schema_version = 1
exceptions = ["std::panic::PanicInfo"]
std_to_core_modules = ["time"]
"#,
        )
        .expect("parse drifted reexports");
        let reexp_err = verify_disk_builtin_parity(
            &triage,
            &metas,
            &builtin.ast_rules,
            &manifest_file.rules,
            &text_rules,
            &drifted_reexports,
            builtin,
        )
        .expect_err("drifted reexports.toml must fail parity");
        assert!(reexp_err.contains("parity mismatch"), "got: {reexp_err}");

        metas[0].summary.push_str(" drifted");
        let err = verify_disk_builtin_parity(
            &triage,
            &metas,
            &builtin.ast_rules,
            &manifest_file.rules,
            &text_rules,
            &disk_reexports,
            builtin,
        )
        .expect_err("drifted entry summary must fail parity");
        assert!(err.contains("parity mismatch"), "got: {err}");

        let leaked_path = {
            let t1 = TempDir::new("xtask-raii-test").expect("t1");
            let t2 = TempDir::new("xtask-raii-test").expect("t2");
            assert_ne!(t1.path(), t2.path());
            assert!(t1.path().is_dir());
            assert!(t2.path().is_dir());
            t1.path().to_path_buf()
        };
        assert!(!leaked_path.exists(), "TempDir must be removed on Drop");
    }
}
