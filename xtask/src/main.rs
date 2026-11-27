mod accepted;
mod check_catalog;
mod editions;
mod export_clippy;
mod git_repo;
mod lib_scan;
mod msrvs;
mod normalize;
mod releases_md;
mod stress_ui;

use cargo_modernize_core::inventory::{
    EntryKind, InventoryEntry, InventoryFile, ItemKind, ReleasesMdStatus, RustMinorVersion,
};
use lib_scan::{
    LibraryScanSnapshot, assemble_library_entries_for_release, diff_bound_relaxations,
    scan_library_tree,
};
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
    1.56..=1.100    Generate all release inventories in the inclusive range
    --all           Alias for 1.56..=1.100 --editions
    beta            Generate inventory for the current origin/beta branch

INVENTORY OPTIONS:
    --rust-repo <PATH>      Path to a rust-lang/rust git repository (default: target/rust-inventory-repo)
    --out-dir <PATH>        Output directory (default: catalog/inventory)
    --editions              Also generate edition-2021.toml and edition-2024.toml

STRESS-UI OPTIONS:
    --rust-repo <PATH>      Path to cached rust-lang/rust repo (default: target/rust-inventory-repo)
    --ref <GIT_REF>         Tag or commit to check out (default: 1.100.0)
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

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--all" => {
                target = Some(InventoryTarget::Range(
                    RustMinorVersion::new(1, 56),
                    RustMinorVersion::new(1, 100),
                ));
                gen_editions = true;
            }
            "--editions" => {
                gen_editions = true;
            }
            "--rust-repo" => {
                i += 1;
                let p = raw_args
                    .get(i)
                    .ok_or_else(|| "--rust-repo requires a <PATH>".to_string())?;
                rust_repo = Some(PathBuf::from(p));
            }
            "--out-dir" => {
                i += 1;
                let p = raw_args
                    .get(i)
                    .ok_or_else(|| "--out-dir requires a <PATH>".to_string())?;
                out_dir = PathBuf::from(p);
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
        i += 1;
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
    let top_meta_ver = hi.max(RustMinorVersion::new(1, 100));

    let mut needed_tags = Vec::new();
    for minor in prev_start.minor..=hi.minor {
        needed_tags.push(RustMinorVersion::new(1, minor));
    }
    if !needed_tags.contains(&top_meta_ver) {
        needed_tags.push(top_meta_ver);
    }

    git_repo::ensure_sparse_rust_repo(repo_dir, &needed_tags, false)?;

    // Step 1: Read cumulative metadata (`accepted.rs`, `RELEASES.md`, `msrvs.rs`) from the highest tag (`1.100.0` or `hi`).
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

    // Step 2: Walk tags sequentially from `prev_start` (`1.(lo-1).0`) up to `hi` (`1.hi.0`),
    // scanning `library/` once per tag and diffing adjacent public signatures!
    let prev_tag = prev_start.full_tag();
    eprintln!("Scanning baseline library/ at {prev_tag} ...");
    git_repo::checkout_ref(repo_dir, &prev_tag)?;
    let mut prev_snapshot = scan_library_tree(&repo_dir.join("library"), prev_start);

    for minor in lo.minor..=hi.minor {
        let ver = RustMinorVersion::new(1, minor);
        let cur_tag = ver.full_tag();
        let prev_ver = ver.prev_minor().unwrap();
        git_repo::checkout_ref(repo_dir, &cur_tag)?;
        let curr_snapshot = scan_library_tree(&repo_dir.join("library"), ver);

        let inv_file = build_release_inventory_file(
            ver,
            cur_tag.clone(),
            prev_ver.full_tag(),
            &prev_snapshot,
            &curr_snapshot,
            accepted_map.get(&ver).map(Vec::as_slice).unwrap_or(&[]),
            releases_map.get(&ver),
            msrvs_map.get(&ver).map(Vec::as_slice).unwrap_or(&[]),
        )?;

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
    let beta_snapshot = scan_library_tree(&repo_dir.join("library"), beta_ver);

    // Ensure `prev_ver` tag is fetched for AST bound-relaxation diff.
    git_repo::ensure_sparse_rust_repo(repo_dir, &[prev_ver], false)?;
    git_repo::checkout_ref(repo_dir, &prev_ver.full_tag())?;
    let prev_snapshot = scan_library_tree(&repo_dir.join("library"), prev_ver);

    let source_ref = format!("beta ({} @ {beta_sha})", beta_ver.full_tag());
    let inv_file = build_release_inventory_file(
        beta_ver,
        source_ref,
        prev_ver.full_tag(),
        &prev_snapshot,
        &beta_snapshot,
        accepted_map
            .get(&beta_ver)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        releases_map.get(&beta_ver),
        msrvs_map.get(&beta_ver).map(Vec::as_slice).unwrap_or(&[]),
    )?;

    let out_path = out_dir.join(format!("{beta_ver}.toml"));
    write_toml_deterministic(&out_path, &inv_file)?;
    eprintln!(
        "Wrote beta inventory {beta_ver}.toml ({} entries, releases_md_status={:?})",
        inv_file.entries.len(),
        inv_file.releases_md_status
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_release_inventory_file(
    ver: RustMinorVersion,
    source_ref: String,
    prev_ref: String,
    prev_snapshot: &LibraryScanSnapshot,
    curr_snapshot: &LibraryScanSnapshot,
    lang_features: &[accepted::LangFeatureRecord],
    relnotes: Option<&ReleaseNotesSectionData>,
    clippy_gates: &[String],
) -> Result<InventoryFile, String> {
    let mut entries = Vec::new();

    // 1. `kind = "lang"` from `accepted.rs`
    for lf in lang_features {
        let clippy_msrvs = msrvs::match_msrvs_for_entry(clippy_gates, Some(&lf.feature), &[]);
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

    // 2. `kind = "lib"`, `kind = "const"`, `kind = "deprecated"` from AST + `ra_ap_mbe`
    let (lib_const_depr, type_param_defaults) =
        assemble_library_entries_for_release(ver, curr_snapshot, clippy_gates)?;
    entries.extend(lib_const_depr);

    // 3. `kind = "bound_relaxation"` from `1.(NN-1).0 -> 1.NN.0` AST public signature diff
    let relax_entries =
        diff_bound_relaxations(ver, prev_snapshot, curr_snapshot, &type_param_defaults);
    entries.extend(relax_entries);

    // Build set of covered symbol tokens for cross-checking `Stabilized APIs` bullets in `RELEASES.md`.
    let covered_tokens = collect_covered_symbol_tokens(&entries);

    // 4. `kind = "note"` from `RELEASES.md` (`Language`, `Libraries`, `Cargo`, `Rustdoc`, `Compatibility Notes`,
    // plus any `Stabilized APIs` bullet not already covered by `lib`/`const`/`bound_relaxation`).
    let releases_md_status = if let Some(rn) = relnotes {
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

    // Sort deterministically by `(kind, id)` and ensure unique IDs!
    entries.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
    disambiguate_duplicate_ids(&mut entries);

    Ok(InventoryFile {
        schema_version: 1,
        rust_version: ver,
        source_ref,
        prev_ref,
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

fn strip_trailing_turbofish(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some((head, tail)) = trimmed.rsplit_once("::<")
        && tail.ends_with('>')
    {
        return head.trim();
    }
    trimmed
}

fn insert_normalized_symbol_variants(path: &str, tokens: &mut BTreeSet<String>) {
    tokens.insert(path.to_string());
    let path_no_turbo = strip_trailing_turbofish(path);
    if path_no_turbo != path {
        tokens.insert(path_no_turbo.to_string());
    }
    let segs: Vec<&str> = path_no_turbo.split("::").collect();
    if segs.len() < 2 {
        return;
    }
    let raw_recv = segs[segs.len() - 2].trim();
    let method = segs[segs.len() - 1]
        .trim()
        .trim_end_matches("()")
        .trim_end_matches('!');
    if method.is_empty() {
        return;
    }
    let two = format!("{raw_recv}::{method}");
    tokens.insert(two);
    let recv_no_gen = raw_recv
        .trim_start_matches('<')
        .trim_end_matches('>')
        .split('<')
        .next()
        .unwrap_or(raw_recv)
        .trim();
    if !recv_no_gen.is_empty() {
        tokens.insert(format!("{recv_no_gen}::{method}"));
    }

    // Normalize primitive integer/float families, `NonZero*`, raw pointers, and slices/arrays.
    match recv_no_gen {
        "u8" | "u16" | "u32" | "u64" | "u128" | "usize" => {
            tokens.insert(format!("{{integer}}::{method}"));
            tokens.insert(format!("{{unsigned}}::{method}"));
        }
        "i8" | "i16" | "i32" | "i64" | "i128" | "isize" => {
            tokens.insert(format!("{{integer}}::{method}"));
            tokens.insert(format!("{{signed}}::{method}"));
        }
        "f16" | "f32" | "f64" | "f128" => {
            tokens.insert(format!("{{float}}::{method}"));
        }
        _ => {}
    }
    if recv_no_gen.starts_with("NonZero") {
        tokens.insert(format!("NonZero::{method}"));
        tokens.insert(format!("NonZero*::{method}"));
    }
    let recv_unwrapped = raw_recv.trim_start_matches('<').trim_end_matches('>');
    if recv_unwrapped.starts_with("*const") {
        tokens.insert(format!("*const::{method}"));
        tokens.insert(format!("<*const T>::{method}"));
    } else if recv_unwrapped.starts_with("*mut") {
        tokens.insert(format!("*mut::{method}"));
        tokens.insert(format!("<*mut T>::{method}"));
    } else if recv_unwrapped.starts_with('[') && recv_unwrapped.ends_with(']') {
        if recv_unwrapped.contains(';') {
            tokens.insert(format!("array::{method}"));
            tokens.insert(format!("<[T; N]>::{method}"));
        } else {
            tokens.insert(format!("slice::{method}"));
            tokens.insert(format!("<[T]>::{method}"));
        }
        tokens.insert(format!("{recv_unwrapped}::{method}"));
    }
}

fn collect_covered_symbol_tokens(entries: &[InventoryEntry]) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for entry in entries {
        if let Some(ref f) = entry.feature {
            tokens.insert(f.clone());
        }
        for item in &entry.items {
            for p in &item.paths {
                if item.item_kind == ItemKind::Macro
                    && let Some((_, tail)) = p.rsplit_once("::")
                {
                    tokens.insert(tail.to_string());
                }
                // Insert `Type::method` and normalized family aliases, never bare method names like `new`/`get`.
                insert_normalized_symbol_variants(p, &mut tokens);
            }
            if let Some(ref tr) = item.trait_ref {
                let tr_head = tr.split('<').next().unwrap_or(tr);
                let tr_tail = tr_head.rsplit("::").next().unwrap_or(tr_head);
                tokens.insert(tr_tail.to_string());
            }
            for st in &item.self_types {
                let st_head = st.split('<').next().unwrap_or(st);
                let st_tail = st_head.rsplit("::").next().unwrap_or(st_head);
                tokens.insert(st_tail.to_string());
            }
        }
    }
    tokens
}

fn strip_item_kw_prefix(s: &str) -> &str {
    for kw in [
        "mod ", "trait ", "struct ", "enum ", "fn ", "type ", "const ", "macro ",
    ] {
        if let Some(rest) = s.strip_prefix(kw) {
            return rest.trim();
        }
    }
    s
}

fn is_stabilized_bullet_covered(bullet: &ReleaseNoteBullet, covered: &BTreeSet<String>) -> bool {
    if bullet.code_spans.is_empty() {
        return false;
    }
    bullet.code_spans.iter().any(|span| {
        let clean = strip_item_kw_prefix(span.trim())
            .trim_end_matches("()")
            .trim_end_matches('!');
        if covered.contains(clean) {
            return true;
        }
        let mut candidate_tokens = BTreeSet::new();
        let clean_no_turbo = strip_trailing_turbofish(clean);
        insert_normalized_symbol_variants(clean_no_turbo, &mut candidate_tokens);
        // Handle `<&[T]>::method`, `<[T; N]>::method`, `<*const [T]>::method`, `NonZero<T>::method`, etc.
        if let Some((raw_recv, raw_method)) = clean_no_turbo.rsplit_once("::") {
            let method = raw_method.trim();
            let recv_inner = raw_recv
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .trim();
            let recv_no_ref = recv_inner
                .strip_prefix("&mut ")
                .or_else(|| recv_inner.strip_prefix('&'))
                .unwrap_or(recv_inner)
                .trim();
            if recv_no_ref.starts_with("*const") {
                candidate_tokens.insert(format!("*const::{method}"));
            } else if recv_no_ref.starts_with("*mut") {
                candidate_tokens.insert(format!("*mut::{method}"));
            } else if recv_no_ref.starts_with('[') && recv_no_ref.ends_with(']') {
                if recv_no_ref.contains(';') {
                    candidate_tokens.insert(format!("array::{method}"));
                    candidate_tokens.insert(format!("<[T; N]>::{method}"));
                } else {
                    candidate_tokens.insert(format!("slice::{method}"));
                    candidate_tokens.insert(format!("<[T]>::{method}"));
                }
            }
            let recv_tail = recv_no_ref
                .split('<')
                .next()
                .unwrap_or(recv_no_ref)
                .rsplit("::")
                .next()
                .unwrap_or(recv_no_ref)
                .trim();
            if recv_tail.starts_with("NonZero") {
                candidate_tokens.insert(format!("NonZero::{method}"));
            }
            if !recv_tail.is_empty() {
                candidate_tokens.insert(format!("{recv_tail}::{method}"));
            }
        }
        if candidate_tokens.iter().any(|tok| covered.contains(tok)) {
            return true;
        }

        // Check `[impl] Trait for Type` spans (`impl From<bool> for f64`, `FusedIterator for StepBy<I>`)
        let rest = clean.strip_prefix("impl").unwrap_or(clean);
        if let Some((tr_part, ty_part)) = rest.split_once(" for ") {
            let tr_clean = tr_part
                .rsplit('>')
                .next()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(tr_part)
                .trim();
            let tr_head = tr_clean.split('<').next().unwrap_or(tr_clean).trim();
            let tr_tail = tr_head.rsplit("::").next().unwrap_or(tr_head);
            let ty_head = ty_part.trim().split('<').next().unwrap_or(ty_part).trim();
            let ty_tail = ty_head.rsplit("::").next().unwrap_or(ty_head);
            if covered.contains(tr_tail) && covered.contains(ty_tail) {
                return true;
            }
        } else if let Some((ty_part, tr_part)) = clean.split_once(": ") {
            // Also check `Type: Trait` shorthand (`MaybeUninit<[T; N]>: AsMut<...>`)
            let ty_head = ty_part.trim().split('<').next().unwrap_or(ty_part).trim();
            let ty_tail = ty_head.rsplit("::").next().unwrap_or(ty_head);
            let tr_head = tr_part.trim().split('<').next().unwrap_or(tr_part).trim();
            let tr_tail = tr_head.rsplit("::").next().unwrap_or(tr_head);
            if covered.contains(tr_tail) && covered.contains(ty_tail) {
                return true;
            }
        }
        false
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_modernize_core::inventory::{InventoryItem, ItemKind};

    #[test]
    fn stabilized_bullet_matching_avoids_bare_method_names_and_handles_macros() {
        let entries = vec![
            InventoryEntry {
                id: "1.96::lib::assert_matches".to_string(),
                kind: EntryKind::Lib,
                feature: Some("assert_matches".to_string()),
                since: RustMinorVersion::new(1, 96),
                const_since: None,
                available_in: None,
                triage_hint: None,
                clippy_msrvs: Vec::new(),
                section: None,
                summary: None,
                pr_url: None,
                items: vec![InventoryItem {
                    item_kind: ItemKind::Macro,
                    family: None,
                    paths: vec!["core::assert_matches".to_string()],
                    trait_ref: None,
                    self_types: Vec::new(),
                    where_bounds: None,
                    previously_in: None,
                    previous_since: None,
                    reexport_of: None,
                    is_prelude: None,
                    signature: None,
                    before_signature: None,
                    after_signature: None,
                    body: None,
                    methods: Vec::new(),
                    docs_url: None,
                }],
            },
            InventoryEntry {
                id: "1.96::lib::bar_new".to_string(),
                kind: EntryKind::Lib,
                feature: Some("bar_new".to_string()),
                since: RustMinorVersion::new(1, 96),
                const_since: None,
                available_in: None,
                triage_hint: None,
                clippy_msrvs: Vec::new(),
                section: None,
                summary: None,
                pr_url: None,
                items: vec![InventoryItem {
                    item_kind: ItemKind::AssocFn,
                    family: None,
                    paths: vec!["core::bar::Bar::new".to_string()],
                    trait_ref: None,
                    self_types: Vec::new(),
                    where_bounds: None,
                    previously_in: None,
                    previous_since: None,
                    reexport_of: None,
                    is_prelude: None,
                    signature: None,
                    before_signature: None,
                    after_signature: None,
                    body: None,
                    methods: Vec::new(),
                    docs_url: None,
                }],
            },
        ];

        let covered = collect_covered_symbol_tokens(&entries);
        let macro_bullet = ReleaseNoteBullet {
            section: "Stabilized APIs".to_string(),
            section_slug: "stabilized_apis".to_string(),
            text: "`assert_matches!`".to_string(),
            pr_url: None,
            pr_number: None,
            code_spans: vec!["assert_matches!".to_string()],
        };
        assert!(is_stabilized_bullet_covered(&macro_bullet, &covered));

        let foo_new_bullet = ReleaseNoteBullet {
            section: "Stabilized APIs".to_string(),
            section_slug: "stabilized_apis".to_string(),
            text: "`std::foo::Foo::new`".to_string(),
            pr_url: None,
            pr_number: None,
            code_spans: vec!["std::foo::Foo::new".to_string()],
        };
        assert!(!is_stabilized_bullet_covered(&foo_new_bullet, &covered));
    }

    #[test]
    fn stabilized_bullet_normalizes_nonzero_pointers_integers_and_slices() {
        let make_entry = |id: &str, paths: Vec<&str>| InventoryEntry {
            id: id.to_string(),
            kind: EntryKind::Lib,
            feature: None,
            since: RustMinorVersion::new(1, 97),
            const_since: None,
            available_in: None,
            triage_hint: None,
            clippy_msrvs: Vec::new(),
            section: None,
            summary: None,
            pr_url: None,
            items: vec![InventoryItem {
                item_kind: ItemKind::AssocFn,
                family: None,
                paths: paths.into_iter().map(str::to_string).collect(),
                trait_ref: None,
                self_types: Vec::new(),
                where_bounds: None,
                previously_in: None,
                previous_since: None,
                reexport_of: None,
                is_prelude: None,
                signature: None,
                before_signature: None,
                after_signature: None,
                body: None,
                methods: Vec::new(),
                docs_url: None,
            }],
        };
        let entries = vec![
            make_entry("1.97::lib::a", vec!["core::num::NonZero::is_multiple_of"]),
            make_entry("1.97::lib::b", vec!["*const T::as_ref_unchecked"]),
            make_entry("1.97::lib::c", vec!["u32::bit_width"]),
            make_entry("1.97::lib::d", vec!["[T]::as_chunks"]),
            make_entry("1.97::lib::e", vec!["[T; N]::each_ref"]),
        ];
        let covered = collect_covered_symbol_tokens(&entries);
        for span in [
            "NonZero*::is_multiple_of",
            "<*const T>::as_ref_unchecked",
            "{integer}::bit_width",
            "<[T]>::as_chunks",
            "<[T]>::as_chunks::<N>",
            "<[T; N]>::each_ref",
        ] {
            let b = ReleaseNoteBullet {
                section: "Stabilized APIs".to_string(),
                section_slug: "stabilized_apis".to_string(),
                text: format!("`{span}`"),
                pr_url: None,
                pr_number: None,
                code_spans: vec![span.to_string()],
            };
            assert!(
                is_stabilized_bullet_covered(&b, &covered),
                "expected `{span}` to be recognized as covered"
            );
        }
        // Array and slice families must not cross-alias unrelated methods.
        let array_only_mismatch = ReleaseNoteBullet {
            section: "Stabilized APIs".to_string(),
            section_slug: "stabilized_apis".to_string(),
            text: "`<[T; N]>::as_chunks`".to_string(),
            pr_url: None,
            pr_number: None,
            code_spans: vec!["<[T; N]>::as_chunks".to_string()],
        };
        assert!(!is_stabilized_bullet_covered(
            &array_only_mismatch,
            &covered
        ));
    }
}
