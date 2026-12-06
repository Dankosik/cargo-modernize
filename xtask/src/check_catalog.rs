//! Disk-based catalog verifier (`cargo xtask check-catalog [--rule <id>] [--compile-fixtures]`):
//! validates `catalog/entries/**/*.toml`, `catalog/triage.toml`, `catalog/manifest-rules.toml`,
//! `catalog/text-rules.toml`, 1-to-1 correspondence with compiled `RuleSpec`s, paired `<id>.rs` /
//! `<id>.fixed.rs` fixtures (`//~ <id>` positive & negative twins), and optional `rustc` compilation.

use cargo_modernize_core::inventory::RustMinorVersion;
use cargo_modernize_core::rule::{
    CompiledRule, InventoryIndex, RawRuleEntryFile, RuleMeta, RuleTrackKind, validate_rule_metas,
};
use cargo_modernize_core::triage::TriageFile;
use cargo_modernize_core::{
    EnvTier, FileContext, ManifestRulesFile, RustEdition, TargetKind, TextRulesFile,
    all_rule_specs, find_rule_spec, scan_file_default,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub(crate) fn cmd_check_catalog(raw_args: &[String], workspace_root: &Path) -> Result<(), String> {
    let mut filter_rule: Option<String> = None;
    let mut compile_fixtures = true;
    let mut strict_triage = true;

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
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
                i += 1;
                let id = raw_args
                    .get(i)
                    .ok_or_else(|| "--rule requires a rule ID".to_string())?;
                filter_rule = Some(id.clone());
            }
            "--no-compile" => compile_fixtures = false,
            "--allow-partial-triage" => strict_triage = false,
            other => return Err(format!("unknown `check-catalog` option `{other}`")),
        }
        i += 1;
    }

    let catalog_dir = workspace_root.join("catalog");
    let inventory = InventoryIndex::from_dir(&catalog_dir.join("inventory"))?;
    let triage = TriageFile::load_from_path(&catalog_dir.join("triage.toml"))?;
    let manifest_file =
        ManifestRulesFile::load_from_path(&catalog_dir.join("manifest-rules.toml"))?;
    let text_file = TextRulesFile::load_from_path(&catalog_dir.join("text-rules.toml"))?;
    let text_rules = text_file.compile_all()?;

    // 1. Load & validate all declarative rule passports from `catalog/entries/**/*.toml`.
    let metas = load_disk_rule_metas(&catalog_dir.join("entries"), &inventory)?;
    validate_rule_metas(&metas)?;

    // 2. Check cross-track ID uniqueness & 1-to-1 binding between `rust-ast` entries and `all_rule_specs()`.
    let mut all_ids = BTreeSet::new();
    let mut ast_rules = Vec::new();
    let mut bound_spec_ids = BTreeSet::new();
    for meta in &metas {
        all_ids.insert(meta.id.clone());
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
    for m in &manifest_file.rules {
        if !all_ids.insert(m.id.clone()) {
            return Err(format!("duplicate id `{}` across entries/manifest", m.id));
        }
    }
    for t in &text_rules {
        if !all_ids.insert(t.spec.id.clone()) {
            return Err(format!("duplicate id `{}` across entries/text", t.spec.id));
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

    // 3. Check `catalog/triage.toml` integrity & coverage over `covers` (`min..=max` + edition entries).
    let mut triage_keys = BTreeSet::new();
    for te in &triage.entries {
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

    // 4. Verify paired fixtures `<id>.rs` (and optional `<id>.fixed.rs`) for every `rust-ast` rule!
    let fixtures_dir = catalog_dir.join("fixtures");
    let mut checked_fixtures = 0usize;
    let mut compiled_count = 0usize;
    let rustc_bin = find_best_rustc();
    let fixture_out_dir = TempOutDir::new("cargo-modernize-fixture-check")?;

    for rule in &ast_rules {
        if let Some(ref only) = filter_rule
            && rule.meta.id != *only
        {
            continue;
        }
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
        let cfg = parse_fixture_headers(&before_src, &rule.meta);

        let mut file_ctx = FileContext::default_for_tests(cfg.msrv, cfg.edition);
        file_ctx.display_path = before_path.to_string_lossy().to_string();
        file_ctx.env_tier = cfg.env_tier;
        file_ctx.target_kind = cfg.target_kind;
        file_ctx.has_links = cfg.has_links;
        let out = scan_file_default(&scan_src, &file_ctx, std::slice::from_ref(rule));

        // Expected positive counts per line: each occurrence of `//~ <id>` on a line expects one finding.
        let marker = format!("//~ {}", rule.meta.id);
        let mut expected_lines: BTreeMap<usize, usize> = BTreeMap::new();
        for (idx, line) in before_src.lines().enumerate() {
            let count = line.matches(&marker).count();
            if count > 0 {
                expected_lines.insert(idx + 1, count);
            }
        }
        if expected_lines.is_empty() {
            return Err(format!(
                "fixture `{}` must contain at least one `{marker}` positive annotation",
                before_path.display()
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

        // Check `<id>.fixed.rs`: mandatory whenever the rule emits replacements, and verify idempotency!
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
            let actual_fixed = apply_replacements(&scan_src, &out.findings);
            if normalize_fixture_text(&actual_fixed) != normalize_fixture_text(&expected_fixed) {
                return Err(format!(
                    "fixed fixture mismatch for `{}`:\n--- expected ({}) ---\n{}\n--- actual ---\n{}",
                    rule.meta.id,
                    fixed_path.display(),
                    expected_fixed,
                    actual_fixed
                ));
            }
            // Idempotency check: re-scanning the fixed fixture must not re-fire on any replaced site.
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
        triage.entries.len(),
        checked_fixtures,
        compiled_count,
        rustc_bin
    );
    Ok(())
}

struct FixtureConfig {
    edition: RustEdition,
    msrv: RustMinorVersion,
    env_tier: EnvTier,
    target_kind: TargetKind,
    has_links: bool,
    no_compile: bool,
}

fn parse_fixture_headers(src: &str, meta: &RuleMeta) -> FixtureConfig {
    let mut cfg = FixtureConfig {
        edition: meta.edition.unwrap_or(RustEdition::Edition2024),
        msrv: RustMinorVersion::new(1, 100),
        env_tier: EnvTier::Std,
        target_kind: meta.targets.first().copied().unwrap_or(TargetKind::Lib),
        has_links: false,
        no_compile: false,
    };
    for line in src.lines().take(15) {
        let Some(rest) = line.trim().strip_prefix("//@") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(ed) = rest.strip_prefix("edition:") {
            if let Ok(parsed) = ed.trim().parse::<RustEdition>() {
                cfg.edition = parsed;
            }
        } else if let Some(m) = rest.strip_prefix("msrv:") {
            if let Ok(parsed) = m.trim().parse::<RustMinorVersion>() {
                cfg.msrv = parsed;
            }
        } else if rest == "no-compile" {
            cfg.no_compile = true;
        } else if rest == "no-std" {
            cfg.env_tier = EnvTier::NoStd { alloc: false };
        } else if rest == "has-links" {
            cfg.has_links = true;
        } else if let Some(tk) = rest.strip_prefix("target:") {
            match tk.trim() {
                "custom-build" => cfg.target_kind = TargetKind::CustomBuild,
                "bin" => cfg.target_kind = TargetKind::Bin,
                "test" => cfg.target_kind = TargetKind::Test,
                _ => cfg.target_kind = TargetKind::Lib,
            }
        }
    }
    cfg
}

fn apply_replacements(src: &str, findings: &[cargo_modernize_core::Finding]) -> String {
    let mut edits: Vec<(usize, usize, &str)> = findings
        .iter()
        .filter_map(|f| {
            f.suggested_replacement
                .as_deref()
                .map(|r| (f.byte_range.start, f.byte_range.end, r))
        })
        .collect();
    edits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut out = src.to_string();
    let mut last_start = usize::MAX;
    for (s, e, repl) in edits {
        if e <= last_start && s <= e && e <= out.len() {
            out.replace_range(s..e, repl);
            last_start = s;
        }
    }
    out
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
    // Prefer installed `1.100.0` via `rustup which` if present so 1.99/1.100 std API fixtures compile cleanly!
    if let Ok(out) = Command::new("rustup")
        .args(["which", "--toolchain", "1.100.0", "rustc"])
        .output()
        && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return p;
        }
    }
    "rustc".to_string()
}

struct TempOutDir(PathBuf);

impl TempOutDir {
    fn new(prefix: &str) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", std::process::id()));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create temp dir {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempOutDir {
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
    let out = Command::new(rustc)
        .arg("--crate-name")
        .arg("fixture_check")
        .arg("--crate-type")
        .arg(crate_type)
        .arg("--edition")
        .arg(edition.as_str())
        .arg("--emit=metadata")
        .arg("-A")
        .arg("warnings")
        .arg("--out-dir")
        .arg(out_dir)
        .arg(path)
        .output()
        .map_err(|e| format!("failed to spawn `{rustc}` for {}: {e}", path.display()))?;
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
    collect_toml_files(entries_dir, &mut entry_paths);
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

fn collect_toml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_toml_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("toml") {
            out.push(p);
        }
    }
}
