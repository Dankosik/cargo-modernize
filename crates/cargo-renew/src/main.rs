//! `cargo renew` / `cargo-renew` CLI entry point (`design.md §4.6`, `§4.7`, `T03`).

mod cli;
mod report;

use crate::cli::{CliArgs, OutputFormat, RenewSubcommand};
use crate::report::{ReportRenderOptions, render_json_report, render_text_report};
use cargo_renew_core::{
    CatalogBundle, ClippyMessagesIndex, DiffSpec, DiscoveryOptions, EffectiveConfig, ScanScope,
    VcsOptions, WhyOptions, WorkspaceModel, apply_post_scan_filters, explain_rule,
    explain_why_not_matched, resolve_diff, scan_workspace,
};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = CliArgs::parse_from_env();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(args: CliArgs) -> Result<(), String> {
    // 1. Load built-in or `--rules <dir>` catalog bundle.
    let catalog = match &args.rules_dir {
        Some(dir) => CatalogBundle::from_rules_dir(dir)?,
        None => CatalogBundle::builtin()?,
    };

    // 1b. Handle `explain <id>` and `why <id> <file:line[:col]>` subcommands (`T06`).
    if let Some(ref subcmd) = args.command {
        let output = match subcmd {
            RenewSubcommand::Explain { id } => explain_rule(&catalog, id)?,
            RenewSubcommand::Why { id, location } => {
                let cwd = std::env::current_dir()
                    .map_err(|e| format!("failed to determine current working directory: {e}"))?;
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
                explain_why_not_matched(&catalog, id, location, &why_opts)?
            }
        };
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(output.as_bytes())
            .map_err(|e| format!("failed to write to stdout: {e}"))?;
        stdout
            .flush()
            .map_err(|e| format!("failed to flush stdout: {e}"))?;
        return Ok(());
    }

    // 2. Validate `--rule <id>` filters against known rule IDs and aliases.
    if !args.rules_only.is_empty() {
        validate_known_rules(&args.rules_only, &catalog)?;
    }

    // 3. Discover workspace, packages, targets, MSRV, edition, and `[lints]` safely (`RUSTUP_AUTO_INSTALL=0`).
    let cwd = std::env::current_dir()
        .map_err(|e| format!("failed to determine current working directory: {e}"))?;
    let disc_opts = DiscoveryOptions {
        manifest_path: args.manifest_path.clone(),
        cwd: Some(cwd.clone()),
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
            return Err(format!(
                "package `{pkg_name}` not found in workspace (available: {})",
                available.join(", ")
            ));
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

    // 7. Resolve optional `--clippy-messages` and `--diff` (`ScanScope` provider, `T05`), then run passes.
    let clippy_index = match &args.clippy_messages {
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
            let diff_spec = if raw_rev == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read unified diff from stdin: {e}"))?;
                DiffSpec::Stdin(buf)
            } else {
                DiffSpec::Revision(raw_rev.clone())
            };
            Some(resolve_diff(
                &ws,
                &catalog,
                &config,
                &pkg_set,
                &diff_spec,
                &VcsOptions::default(),
            )?)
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
    let mut scan_report = scan_workspace(&ws, &catalog, &config, &scope)?;

    // 8. Apply Clippy deduplication, `keep` suppressions (BEFORE `--diff` slice), `stale-fingerprint`,
    //    unused-`keep` audit, and final `--diff` line filter (`T05`).
    apply_post_scan_filters(
        &mut scan_report,
        &ws,
        &catalog,
        &config,
        &scope,
        clippy_index.as_ref(),
        resolved_diff.as_ref(),
    );

    // 9. Apply optional `--limit <N>`.
    let displayed_slice = match args.limit {
        Some(limit) if limit < scan_report.findings.len() => &scan_report.findings[..limit],
        _ => &scan_report.findings[..],
    };

    // 10. Format and write report (`text` or Cargo `compiler-message` `json`).
    let render_opts = ReportRenderOptions {
        summary_only: args.summary,
        is_narrowed: args.is_narrowed(),
        clippy_messages_supplied: clippy_index.is_some(),
    };
    let rendered = match args.format {
        OutputFormat::Text => render_text_report(&scan_report, displayed_slice, render_opts),
        OutputFormat::Json => {
            render_json_report(&scan_report, displayed_slice, &catalog, render_opts)
        }
    };

    let mut stdout = io::stdout().lock();
    stdout
        .write_all(rendered.as_bytes())
        .map_err(|e| format!("failed to write report to stdout: {e}"))?;
    stdout
        .flush()
        .map_err(|e| format!("failed to flush stdout: {e}"))?;

    Ok(())
}

fn validate_known_rules(requested: &[String], catalog: &CatalogBundle) -> Result<(), String> {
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
            return Err(format!("unknown rule `{req}` in active catalog"));
        }
    }
    Ok(())
}

fn resolve_cli_scope_path(
    raw: &Path,
    cwd: &Path,
    workspace_root: &Path,
) -> Result<PathBuf, String> {
    if raw.is_absolute() {
        if raw.exists() {
            return Ok(raw.canonicalize().unwrap_or_else(|_| raw.to_path_buf()));
        }
        return Err(format!("path `{}` does not exist", raw.display()));
    }
    let from_cwd = cwd.join(raw);
    if from_cwd.exists() {
        return Ok(from_cwd.canonicalize().unwrap_or(from_cwd));
    }
    let from_ws = workspace_root.join(raw);
    if from_ws.exists() {
        return Ok(from_ws.canonicalize().unwrap_or(from_ws));
    }
    Err(format!("path `{}` does not exist", raw.display()))
}
