#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
    )
)]

mod accepted;
mod check_catalog;
mod cli_args;
mod editions;
mod export_clippy;
mod git_repo;
mod lib_scan;
mod msrvs;
mod normalize;
mod release_symbols;
mod releases_md;
mod stress_ui;

use cargo_modernize_core::{
    EntryKind, InventoryEntry, InventoryFile, ReleasesMdStatus, RustMinorVersion,
};
use cli_args::ArgCursor;
use lib_scan::{
    LibraryScanSnapshot, assemble_library_entries_for_release, diff_bound_relaxations,
    scan_library_tree,
};
use release_symbols::{collect_covered_symbol_tokens, is_stabilized_bullet_covered};
use releases_md::{ReleaseNoteBullet, ReleaseNotesSectionData};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return Ok(());
    }

    match args[0].as_str() {
        "inventory" => cmd_inventory(&args[1..]),
        "check-catalog" => {
            let workspace_root = locate_workspace_root()?;
            check_catalog::cmd_check_catalog(&args[1..], &workspace_root)
        }
        "export-clippy-candidates" => {
            let workspace_root = locate_workspace_root()?;
            export_clippy::cmd_export_clippy_candidates(&args[1..], &workspace_root)
        }
        "stress-ui" => {
            let workspace_root = locate_workspace_root()?;
            stress_ui::cmd_stress_ui(&args[1..], &workspace_root)
        }
        other => Err(format!(
            "unknown xtask subcommand `{other}` (run `cargo xtask --help`)"
        )),
    }
}

fn print_help() {
    println!(
        "\
cargo xtask — internal maintainer tooling for cargo-modernize

USAGE:
    cargo xtask inventory <TARGET> [OPTIONS]
    cargo xtask check-catalog [OPTIONS]
    cargo xtask export-clippy-candidates [OPTIONS]
    cargo xtask stress-ui [OPTIONS]

SUBCOMMANDS:
    inventory                 Extract versioned Rust release & edition inventories from rust-lang/rust
    check-catalog             Verify catalog entries, triage coverage, and paired compilable fixtures from disk
    export-clippy-candidates  Export C4 (needs-types) catalog entries as Markdown for rust-clippy
    stress-ui                 Stress-test cargo-modernize-core on rustc tests/ui, tests/rustdoc-ui, and tests/crashes

INVENTORY TARGETS:
    1.NN            Generate catalog/inventory/1.NN.toml (with 1.(NN-1).0 -> 1.NN.0 AST diff)
    1.56..=1.101    Generate all release inventories in the inclusive range
    --all           Alias for 1.56..=1.101 --editions
    beta            Generate inventory for the current origin/beta branch

INVENTORY OPTIONS:
    --rust-repo <PATH>      Path to a rust-lang/rust git repository (default: target/rust-inventory-repo)
    --out-dir <PATH>        Output directory (default: catalog/inventory)
    --editions              Also generate edition-2021.toml and edition-2024.toml

STRESS-UI OPTIONS:
    --rust-repo <PATH>      Path to cached rust-lang/rust repo (default: target/rust-inventory-repo)
    --ref <GIT_REF>         Tag or commit to check out (default: latest catalog inventory release tag)
    --max-ms <MS>           Max wall-clock milliseconds per file <= 2 MiB (default: 200)"
    );
}

#[derive(Debug)]
enum InventoryTarget {
    Single(RustMinorVersion),
    Range(RustMinorVersion, RustMinorVersion),
    Beta,
}

fn cmd_inventory(raw_args: &[String]) -> Result<(), String> {
    if raw_args.is_empty() || matches!(raw_args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(());
    }

    let workspace_root = locate_workspace_root()?;
    let mut target: Option<InventoryTarget> = None;
    let mut rust_repo: Option<PathBuf> = None;
    let mut out_dir = workspace_root.join("catalog/inventory");
    let mut gen_editions = false;

    let mut args = ArgCursor::new(raw_args);
    while let Some(arg) = args.next_arg() {
        match arg {
            "--all" => {
                target = Some(InventoryTarget::Range(
                    RustMinorVersion::new(1, 56),
                    RustMinorVersion::new(1, 101),
                ));
                gen_editions = true;
            }
            "--editions" => {
                gen_editions = true;
            }
            "--rust-repo" => {
                rust_repo = Some(args.next_path("--rust-repo")?);
            }
            "--out-dir" => {
                out_dir = args.next_path("--out-dir")?;
            }
            "beta" => {
                target = Some(InventoryTarget::Beta);
            }
            arg if arg.contains("..=") => {
                let (lo_s, hi_s) = arg
                    .split_once("..=")
                    .ok_or_else(|| format!("invalid range `{arg}`"))?;
                let lo: RustMinorVersion = lo_s.parse()?;
                let hi: RustMinorVersion = hi_s.parse()?;
                if lo.major != 1 || hi.major != 1 || lo > hi {
                    return Err(format!("invalid release range `{arg}`"));
                }
                target = Some(InventoryTarget::Range(lo, hi));
            }
            arg if !arg.starts_with('-') => {
                let ver: RustMinorVersion = arg.parse()?;
                target = Some(InventoryTarget::Single(ver));
            }
            other => {
                return Err(format!("unknown option `{other}`"));
            }
        }
    }

    let target =
        target.ok_or_else(|| "missing <TARGET> for `cargo xtask inventory`".to_string())?;
    let repo_dir = rust_repo.unwrap_or_else(|| workspace_root.join("target/rust-inventory-repo"));
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

    match target {
        InventoryTarget::Beta => run_beta_inventory(&repo_dir, &out_dir),
        InventoryTarget::Single(ver) => {
            run_tag_range_inventory(&workspace_root, &repo_dir, &out_dir, ver, ver, gen_editions)
        }
        InventoryTarget::Range(lo, hi) => {
            run_tag_range_inventory(&workspace_root, &repo_dir, &out_dir, lo, hi, gen_editions)
        }
    }
}

fn run_tag_range_inventory(
    workspace_root: &Path,
    repo_dir: &Path,
    out_dir: &Path,
    lo: RustMinorVersion,
    hi: RustMinorVersion,
    gen_editions: bool,
) -> Result<(), String> {
    let prev_start = lo
        .prev_minor()
        .ok_or_else(|| format!("cannot compute predecessor tag for {lo}"))?;
    let top_meta_ver = hi.max(RustMinorVersion::new(1, 101));

    let mut needed_tags = Vec::new();
    for minor in prev_start.minor..=hi.minor {
        needed_tags.push(RustMinorVersion::new(1, minor));
    }
    if !needed_tags.contains(&top_meta_ver) {
        needed_tags.push(top_meta_ver);
    }

    git_repo::ensure_sparse_rust_repo(repo_dir, &needed_tags, false)?;

    let top_tag = top_meta_ver.full_tag();
    git_repo::checkout_ref(repo_dir, &top_tag)?;
    let accepted_map = read_accepted_from_repo(repo_dir)?;
    let releases_map = read_releases_from_repo(repo_dir)?;
    let msrvs_map = read_msrvs_from_repo(repo_dir)?;

    if gen_editions {
        let ed_cache = workspace_root.join("target/rust-edition-guide");
        let (ed_src, ed_ref) = git_repo::ensure_edition_guide_src(repo_dir, &ed_cache)?;
        let ed2021 = editions::extract_edition_inventory(
            &ed_src,
            "2021",
            RustMinorVersion::new(1, 56),
            &ed_ref,
        )?;
        write_toml_deterministic(&out_dir.join("edition-2021.toml"), &ed2021)?;
        let ed2024 = editions::extract_edition_inventory(
            &ed_src,
            "2024",
            RustMinorVersion::new(1, 85),
            &ed_ref,
        )?;
        write_toml_deterministic(&out_dir.join("edition-2024.toml"), &ed2024)?;
        eprintln!(
            "Wrote edition-2021.toml ({} entries) and edition-2024.toml ({} entries)",
            ed2021.entries.len(),
            ed2024.entries.len()
        );
    }

    let prev_tag = prev_start.full_tag();
    eprintln!("Scanning baseline library/ at {prev_tag} ...");
    git_repo::checkout_ref(repo_dir, &prev_tag)?;
    let mut prev_snapshot = scan_library_tree(&repo_dir.join("library"), prev_start)?;

    for minor in lo.minor..=hi.minor {
        let ver = RustMinorVersion::new(1, minor);
        let cur_tag = ver.full_tag();
        let prev_ver = ver
            .prev_minor()
            .ok_or_else(|| format!("cannot compute predecessor tag for {ver}"))?;
        git_repo::checkout_ref(repo_dir, &cur_tag)?;
        let curr_snapshot = scan_library_tree(&repo_dir.join("library"), ver)?;

        let inv_file = build_release_inventory_file(ReleaseInventoryInput {
            ver,
            source_ref: cur_tag,
            prev_ref: prev_ver.full_tag(),
            prev_snapshot: &prev_snapshot,
            curr_snapshot: &curr_snapshot,
            lang_features: accepted_map.get(&ver).map(Vec::as_slice).unwrap_or(&[]),
            relnotes: releases_map.get(&ver),
            clippy_gates: msrvs_map.get(&ver).map(Vec::as_slice).unwrap_or(&[]),
        })?;

        let out_path = out_dir.join(format!("{ver}.toml"));
        write_toml_deterministic(&out_path, &inv_file)?;
        eprintln!(
            "Wrote {ver}.toml ({} entries; parse_error_files={})",
            inv_file.entries.len(),
            curr_snapshot.parse_error_files
        );

        prev_snapshot = curr_snapshot;
    }

    Ok(())
}

fn run_beta_inventory(repo_dir: &Path, out_dir: &Path) -> Result<(), String> {
    git_repo::ensure_sparse_rust_repo(repo_dir, &[], true)?;
    let beta_sha = git_repo::checkout_ref(repo_dir, "origin/beta")?;
    let version_raw = fs::read_to_string(repo_dir.join("src/version"))
        .map_err(|e| format!("failed to read src/version on beta: {e}"))?;
    let beta_ver = RustMinorVersion::parse_relaxed(&version_raw)
        .ok_or_else(|| format!("invalid src/version `{}` on beta", version_raw.trim()))?;
    let prev_ver = beta_ver
        .prev_minor()
        .ok_or_else(|| format!("cannot compute predecessor for beta {beta_ver}"))?;

    let accepted_map = read_accepted_from_repo(repo_dir)?;
    let releases_map = read_releases_from_repo(repo_dir)?;
    let msrvs_map = read_msrvs_from_repo(repo_dir)?;
    let beta_snapshot = scan_library_tree(&repo_dir.join("library"), beta_ver)?;

    git_repo::ensure_sparse_rust_repo(repo_dir, &[prev_ver], false)?;
    git_repo::checkout_ref(repo_dir, &prev_ver.full_tag())?;
    let prev_snapshot = scan_library_tree(&repo_dir.join("library"), prev_ver)?;

    let source_ref = format!("beta ({} @ {beta_sha})", beta_ver.full_tag());
    let inv_file = build_release_inventory_file(ReleaseInventoryInput {
        ver: beta_ver,
        source_ref,
        prev_ref: prev_ver.full_tag(),
        prev_snapshot: &prev_snapshot,
        curr_snapshot: &beta_snapshot,
        lang_features: accepted_map
            .get(&beta_ver)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        relnotes: releases_map.get(&beta_ver),
        clippy_gates: msrvs_map.get(&beta_ver).map(Vec::as_slice).unwrap_or(&[]),
    })?;

    let out_path = out_dir.join(format!("{beta_ver}.toml"));
    write_toml_deterministic(&out_path, &inv_file)?;
    eprintln!(
        "Wrote beta inventory {beta_ver}.toml ({} entries, releases_md_status={:?})",
        inv_file.entries.len(),
        inv_file.releases_md_status
    );
    Ok(())
}

struct ReleaseInventoryInput<'a> {
    ver: RustMinorVersion,
    source_ref: String,
    prev_ref: String,
    prev_snapshot: &'a LibraryScanSnapshot,
    curr_snapshot: &'a LibraryScanSnapshot,
    lang_features: &'a [accepted::LangFeatureRecord],
    relnotes: Option<&'a ReleaseNotesSectionData>,
    clippy_gates: &'a [String],
}

fn build_release_inventory_file(input: ReleaseInventoryInput<'_>) -> Result<InventoryFile, String> {
    let ver = input.ver;
    let mut entries = Vec::new();

    for lf in input.lang_features {
        let clippy_msrvs = msrvs::match_msrvs_for_entry(input.clippy_gates, Some(&lf.feature), &[]);
        let pr_url = lf
            .issue
            .map(|iss| format!("https://github.com/rust-lang/rust/issues/{iss}"));
        entries.push(InventoryEntry {
            id: format!("{ver}::lang::{}", lf.feature),
            kind: EntryKind::Lang,
            feature: Some(lf.feature.clone()),
            since: ver,
            const_since: None,
            available_in: None,
            triage_hint: None,
            clippy_msrvs,
            section: None,
            summary: lf.summary.clone(),
            pr_url,
            items: Vec::new(),
        });
    }

    let (lib_const_depr, type_param_defaults) =
        assemble_library_entries_for_release(ver, input.curr_snapshot, input.clippy_gates)?;
    entries.extend(lib_const_depr);

    let relax_entries = diff_bound_relaxations(
        ver,
        input.prev_snapshot,
        input.curr_snapshot,
        &type_param_defaults,
    );
    entries.extend(relax_entries);

    let covered_tokens = collect_covered_symbol_tokens(&entries);

    let releases_md_status = if let Some(rn) = input.relnotes {
        let mut seen_note_ids = BTreeSet::new();
        for bullet in &rn.notes {
            push_note_bullet(&mut entries, &mut seen_note_ids, ver, bullet);
        }
        for stab_bullet in &rn.stabilized_api_bullets {
            if !is_stabilized_bullet_covered(stab_bullet, &covered_tokens) {
                push_note_bullet(&mut entries, &mut seen_note_ids, ver, stab_bullet);
            }
        }
        rn.status.unwrap_or(ReleasesMdStatus::Complete)
    } else {
        ReleasesMdStatus::Pending
    };

    entries.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
    disambiguate_duplicate_ids(&mut entries);

    Ok(InventoryFile {
        schema_version: 1,
        rust_version: ver,
        source_ref: input.source_ref,
        prev_ref: input.prev_ref,
        releases_md_status,
        entries,
    })
}

fn push_note_bullet(
    entries: &mut Vec<InventoryEntry>,
    seen_ids: &mut BTreeSet<String>,
    ver: RustMinorVersion,
    bullet: &ReleaseNoteBullet,
) {
    let mut id = bullet.deterministic_id(ver);
    if !seen_ids.insert(id.clone()) {
        let mut idx = 2usize;
        loop {
            let candidate = format!("{id}_{idx}");
            if seen_ids.insert(candidate.clone()) {
                id = candidate;
                break;
            }
            idx += 1;
        }
    }
    entries.push(InventoryEntry {
        id,
        kind: EntryKind::Note,
        feature: None,
        since: ver,
        const_since: None,
        available_in: None,
        triage_hint: None,
        clippy_msrvs: Vec::new(),
        section: Some(bullet.section.clone()),
        summary: Some(bullet.text.clone()),
        pr_url: bullet.pr_url.clone(),
        items: Vec::new(),
    });
}

fn disambiguate_duplicate_ids(entries: &mut [InventoryEntry]) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries.iter_mut() {
        let c = counts.entry(e.id.clone()).or_insert(0);
        *c += 1;
        if *c > 1 {
            e.id = format!("{}_{}", e.id, *c);
        }
    }
}

fn read_accepted_from_repo(
    repo_dir: &Path,
) -> Result<BTreeMap<RustMinorVersion, Vec<accepted::LangFeatureRecord>>, String> {
    let p = repo_dir.join("compiler/rustc_feature/src/accepted.rs");
    let src = fs::read_to_string(&p).map_err(|e| format!("failed to read {}: {e}", p.display()))?;
    Ok(accepted::parse_accepted_rs(&src))
}

fn read_releases_from_repo(
    repo_dir: &Path,
) -> Result<BTreeMap<RustMinorVersion, ReleaseNotesSectionData>, String> {
    let p = repo_dir.join("RELEASES.md");
    let src = fs::read_to_string(&p).map_err(|e| format!("failed to read {}: {e}", p.display()))?;
    Ok(releases_md::parse_releases_md(&src))
}

fn read_msrvs_from_repo(
    repo_dir: &Path,
) -> Result<BTreeMap<RustMinorVersion, Vec<String>>, String> {
    let p = repo_dir.join("src/tools/clippy/clippy_utils/src/msrvs.rs");
    if !p.is_file() {
        return Ok(BTreeMap::new());
    }
    let src = fs::read_to_string(&p).map_err(|e| format!("failed to read {}: {e}", p.display()))?;
    Ok(msrvs::parse_clippy_msrvs(&src))
}

fn write_toml_deterministic<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let encoded =
        toml::to_string_pretty(value).map_err(|e| format!("TOML serialization failed: {e}"))?;
    fs::write(path, encoded).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn locate_workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root".to_string())
}
