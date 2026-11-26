//! `cargo renew` / `cargo-renew` CLI entry point (`design.md §4.6`, `§4.7`, `T03`).

mod cli;
mod report;

use crate::cli::{CliArgs, OutputFormat, RenewSubcommand};
use crate::report::{
    ReportRenderOptions, render_compact_report, render_github_report, render_json_report,
    render_text_report,
};
use cargo_renew_core::{
    BaselineKeepEntry, CONFIG_FILE_NAME, CatalogBundle, ClippyMessagesIndex, DiffSpec,
    DiscoveryOptions, EffectiveConfig, PostScanFilterOptions, RenewError, ScanScope, VcsOptions,
    WhyOptions, WorkspaceModel, apply_post_scan_filters, explain_rule, explain_why_not_matched,
    install_cli_silent_panic_hook, resolve_diff, scan_workspace, write_keep_entries_to_config,
};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    install_cli_silent_panic_hook();
    let args = CliArgs::parse_from_env();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            // Exit code `2` signals CLI/config/VCS/runtime errors, reserving `1` strictly for `--check` findings (`Р3-6`).
            ExitCode::from(2)
        }
    }
}

fn run(args: CliArgs) -> Result<(), RenewError> {
    // 1. Load built-in (`&'static CatalogBundle`, zero clone, `Р5 §3.1`) or `--rules <dir>` catalog bundle.
    let owned_catalog: CatalogBundle;
    let catalog: &CatalogBundle = match &args.rules_dir {
        Some(dir) => {
            owned_catalog = CatalogBundle::from_rules_dir(dir)?;
            &owned_catalog
        }
        None => CatalogBundle::builtin()?,
    };

    // 1b. Handle `explain <id>` and `why <id> <file:line[:col]>` subcommands (`T06`).
    if let Some(ref subcmd) = args.command {
        if args.write_keep || args.reason.is_some() {
            return Err(RenewError::Usage(
                "`--write-keep` and `--reason` cannot be combined with `explain` or `why`"
                    .to_string(),
            ));
        }
        let output = match subcmd {
            RenewSubcommand::Explain { id } => explain_rule(catalog, id)?,
            RenewSubcommand::Why { id, location } => {
                let cwd = std::env::current_dir().map_err(|e| {
                    RenewError::io("failed to determine current working directory", e)
                })?;
                let why_opts = WhyOptions {
                    manifest_path: args.manifest_path.clone(),
                    cwd: Some(cwd),
                    assume_rust_version: args.assume_rust_version,
                    packages: args.packages.clone(),
                    enable: args.enable.clone(),
                    disable: args.disable.clone(),
                    preview: args.preview,
                    ignore_clippy_conf_dir: args.ignore_clippy_conf_dir,
                };
                explain_why_not_matched(catalog, id, location, &why_opts)?
            }
        };
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(output.as_bytes())
            .map_err(|e| RenewError::io("failed to write to stdout", e))?;
        stdout
            .flush()
            .map_err(|e| RenewError::io("failed to flush stdout", e))?;
        return Ok(());
    }

    // 2. Validate `--write-keep` / `--reason`, `--rule <id>` filters, and stdin flag exclusivity (`Р3-6`, `Р5`).
    if args.write_keep && args.reason.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(RenewError::Usage(
            "`--write-keep` requires `--reason <TEXT>` explaining why baseline findings are kept"
                .to_string(),
        ));
    }
    if !args.write_keep && args.reason.is_some() {
        return Err(RenewError::Usage(
            "`--reason` can only be used together with `--write-keep`".to_string(),
        ));
    }
    let diff_uses_stdin = args.diff.as_deref() == Some("-");
    let clippy_uses_stdin = args
        .clippy_messages
        .as_deref()
        .is_some_and(|p| p == Path::new("-"));
    if diff_uses_stdin && clippy_uses_stdin {
        return Err(RenewError::Usage(
            "`--diff -` and `--clippy-messages -` cannot both read from stdin at the same time"
                .to_string(),
        ));
    }
    if !args.rules_only.is_empty() {
        validate_known_rules(&args.rules_only, catalog)?;
    }

    // 3. Discover workspace, packages, targets, MSRV, edition, and `[lints]` safely (`RUSTUP_AUTO_INSTALL=0`).
    let cwd = std::env::current_dir()
        .map_err(|e| RenewError::io("failed to determine current working directory", e))?;
    let mut discovery_target_paths = args.paths.clone();
    if discovery_target_paths.is_empty()
        && let Some(ref raw_rev) = args.diff
        && !raw_rev.is_empty()
        && raw_rev != "-"
    {
        let cand = Path::new(raw_rev);
        if cand.exists() || cwd.join(cand).exists() {
            discovery_target_paths.push(PathBuf::from(raw_rev));
        }
    }
    let disc_opts = DiscoveryOptions {
        manifest_path: args.manifest_path.clone(),
        cwd: Some(cwd.clone()),
        explicit_target_paths: discovery_target_paths,
        assume_rust_version: args.assume_rust_version,
        ignore_clippy_conf_dir: args.ignore_clippy_conf_dir,
        cargo_bin: None,
        rustc_bin: None,
    };
    let ws = WorkspaceModel::discover(&disc_opts)?;

    // 4. Validate `-p <pkg>` filters against workspace member packages.
    for pkg_name in &args.packages {
        if !ws.packages.iter().any(|p| &p.name == pkg_name) {
            let available: Vec<&str> = ws.packages.iter().map(|p| p.name.as_str()).collect();
            return Err(RenewError::Usage(format!(
                "package `{pkg_name}` not found in workspace (available: {})",
                available.join(", ")
            )));
        }
    }

    // 5. Resolve explicit positional `<paths>` relative to `cwd` (or `ws.workspace_root`).
    let mut resolved_paths = Vec::with_capacity(args.paths.len());
    for raw_p in &args.paths {
        let resolved = resolve_cli_scope_path(raw_p, &cwd, &ws.workspace_root)?;
        resolved_paths.push(resolved);
    }

    // 6. Load hierarchical `.cargo-renew.toml` (`workspace_root` + member `pkg_dir`s) merged with CLI flags.
    let pkg_dirs: Vec<PathBuf> = ws.packages.iter().map(|p| p.pkg_dir.clone()).collect();
    let config = EffectiveConfig::load(
        &ws.workspace_root,
        &pkg_dirs,
        env!("CARGO_PKG_VERSION"),
        args.enable.iter().cloned().collect(),
        args.disable.iter().cloned().collect(),
        args.rules_only.iter().cloned().collect(),
        args.preview,
    )?;

    // 7. Resolve optional `--clippy-messages` (file or `-` stdin) and `--diff` (`ScanScope` provider, `T05`, `Р3-6`, `Р5`).
    let clippy_index = match &args.clippy_messages {
        Some(cp) if cp == Path::new("-") => {
            let stdin = io::stdin();
            Some(ClippyMessagesIndex::from_reader(
                stdin.lock(),
                &ws.workspace_root,
                &cwd,
                "<stdin>",
            )?)
        }
        Some(cp) => Some(ClippyMessagesIndex::from_path(
            cp,
            &ws.workspace_root,
            &cwd,
        )?),
        None => None,
    };

    let pkg_set: BTreeSet<String> = args.packages.iter().cloned().collect();
    let resolved_diff = match &args.diff {
        Some(raw_rev) => {
            if raw_rev.is_empty() {
                Some(resolve_diff(
                    &ws,
                    catalog,
                    &config,
                    &pkg_set,
                    &DiffSpec::WorkingTree,
                    &VcsOptions::default(),
                )?)
            } else if raw_rev == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| RenewError::io("failed to read unified diff from stdin", e))?;
                Some(resolve_diff(
                    &ws,
                    catalog,
                    &config,
                    &pkg_set,
                    &DiffSpec::Stdin(buf),
                    &VcsOptions::default(),
                )?)
            } else {
                match resolve_diff(
                    &ws,
                    catalog,
                    &config,
                    &pkg_set,
                    &DiffSpec::Revision(raw_rev.clone()),
                    &VcsOptions::default(),
                ) {
                    Ok(diff) => Some(diff),
                    Err(vcs_err) => {
                        // Disambiguate `cargo renew --diff <path>` (`Р5 §5.1`): if `<raw_rev>` is not a valid VCS
                        // revision, `args.paths` is empty, and `<raw_rev>` exists on disk inside the project,
                        // treat `--diff` as working-tree diff narrowed to `<raw_rev>`!
                        if args.paths.is_empty()
                            && let Ok(disambig_path) =
                                resolve_cli_scope_path(Path::new(raw_rev), &cwd, &ws.workspace_root)
                        {
                            resolved_paths.push(disambig_path);
                            Some(resolve_diff(
                                &ws,
                                catalog,
                                &config,
                                &pkg_set,
                                &DiffSpec::WorkingTree,
                                &VcsOptions::default(),
                            )?)
                        } else {
                            return Err(vcs_err);
                        }
                    }
                }
            }
        }
        None => None,
    };

    let scope = match &resolved_diff {
        Some(diff) => diff.build_scan_scope(pkg_set, &resolved_paths),
        None => ScanScope {
            packages: pkg_set,
            paths_are_exhaustive: !resolved_paths.is_empty(),
            paths: resolved_paths,
        },
    };
    let mut scan_report = scan_workspace(&ws, catalog, &config, &scope)?;

    // 8. Apply Clippy deduplication, `keep` suppressions (BEFORE `--since`/`--diff` slice), `stale-fingerprint`,
    //    unused-`keep` audit, and final `--since` / `--diff` filters (`T05`, `Р3-6`).
    apply_post_scan_filters(
        &mut scan_report,
        &ws,
        catalog,
        &config,
        &scope,
        PostScanFilterOptions {
            clippy_index: clippy_index.as_ref(),
            resolved_diff: resolved_diff.as_ref(),
            since_filter: args.since,
        },
    );

    // 9. Apply optional `--limit <N>`.
    let displayed_slice = match args.limit {
        Some(limit) if limit < scan_report.findings.len() => &scan_report.findings[..limit],
        _ => &scan_report.findings[..],
    };

    // 9b. Handle `--write-keep --reason <TEXT>` day-one baseline onboarding (`Р5 §5.4`).
    if args.write_keep {
        let reason = args.reason.as_deref().unwrap_or_default().trim();
        let entries: Vec<BaselineKeepEntry> = displayed_slice
            .iter()
            .map(|f| BaselineKeepEntry {
                path: f.rel_path.clone(),
                rule_id: f.rule_id.clone(),
                fingerprint: f.fingerprint.as_str().to_string(),
            })
            .collect();
        let config_path = ws.workspace_root.join(CONFIG_FILE_NAME);
        let added = write_keep_entries_to_config(&config_path, &entries, reason)?;
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "wrote {added} new keep {} ({} matched) to {}",
            if added == 1 { "entry" } else { "entries" },
            entries.len(),
            config_path.display()
        )
        .map_err(|e| RenewError::io("failed to write to stdout", e))?;
        stdout
            .flush()
            .map_err(|e| RenewError::io("failed to flush stdout", e))?;
        return Ok(());
    }

    // 10. Format and write report (`text`, `compact`, `github`, or Cargo `compiler-message` `json`).
    let render_opts = ReportRenderOptions {
        summary_only: args.summary,
        is_narrowed: args.is_narrowed(),
        is_check_mode: false,
        clippy_messages_supplied: clippy_index.is_some(),
    };
    let rendered = match args.format {
        OutputFormat::Text => render_text_report(&scan_report, displayed_slice, render_opts),
        OutputFormat::Compact => render_compact_report(&scan_report, displayed_slice, render_opts),
        OutputFormat::Github => render_github_report(&scan_report, displayed_slice, render_opts),
        OutputFormat::Json => {
            render_json_report(&scan_report, displayed_slice, catalog, render_opts)
        }
    };

    let mut stdout = io::stdout().lock();
    stdout
        .write_all(rendered.as_bytes())
        .map_err(|e| RenewError::io("failed to write report to stdout", e))?;
    stdout
        .flush()
        .map_err(|e| RenewError::io("failed to flush stdout", e))?;

    Ok(())
}

fn validate_known_rules(requested: &[String], catalog: &CatalogBundle) -> Result<(), RenewError> {
    for req in requested {
        let found_ast = catalog
            .ast_rules
            .iter()
            .any(|r| r.id == *req || r.aliases.iter().any(|a| a == req));
        let found_mf = catalog
            .manifest_rules
            .iter()
            .any(|r| r.id == *req || r.aliases.iter().any(|a| a == req));
        let found_txt = catalog
            .text_rules
            .iter()
            .any(|r| r.spec.id == *req || r.spec.aliases.iter().any(|a| a == req));
        if !found_ast && !found_mf && !found_txt {
            return Err(RenewError::Usage(format!(
                "unknown rule `{req}` in active catalog"
            )));
        }
    }
    Ok(())
}

fn resolve_cli_scope_path(
    raw: &Path,
    cwd: &Path,
    workspace_root: &Path,
) -> Result<PathBuf, RenewError> {
    if raw.is_absolute() {
        if raw.exists() {
            return Ok(raw.canonicalize().unwrap_or_else(|_| raw.to_path_buf()));
        }
        return Err(RenewError::Usage(format!(
            "path `{}` does not exist",
            raw.display()
        )));
    }
    let from_cwd = cwd.join(raw);
    if from_cwd.exists() {
        return Ok(from_cwd.canonicalize().unwrap_or(from_cwd));
    }
    let from_ws = workspace_root.join(raw);
    if from_ws.exists() {
        return Ok(from_ws.canonicalize().unwrap_or(from_ws));
    }
    Err(RenewError::Usage(format!(
        "path `{}` does not exist",
        raw.display()
    )))
}
