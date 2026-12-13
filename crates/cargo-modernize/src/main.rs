//! `cargo modernize` / `cargo-modernize` CLI entry point.

mod cli;
mod fix;
mod report;

use crate::cli::{
    CliArgs, GuidelinesFormat, GuidelinesSubcommand, ModernizeSubcommand, OutputFormat,
};
use crate::fix::{FixOptions, run_fix_mode};
use crate::report::{
    ReportRenderOptions, write_compact_report, write_github_report, write_json_report,
    write_text_report,
};
use cargo_modernize_core::{
    BaselineKeepEntry, CONFIG_FILE_NAME, CatalogBundle, ClippyMessagesIndex, DiffSpec,
    DiscoveryOptions, EffectiveConfig, GuidelinesFilter, ModernizeError, PostScanFilterOptions,
    ResolvedDiff, ScanScope, VcsOptions, WhyOptions, WorkspaceModel, apply_post_scan_filters,
    explain_builtin_rules, explain_why_not_matched, install_cli_silent_panic_hook,
    list_builtin_guidelines, render_guidelines_compact, render_guidelines_json,
    render_guidelines_text, resolve_diff, scan_workspace, write_keep_entries_to_config,
};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    install_cli_silent_panic_hook();
    let args = CliArgs::parse_from_env();
    match run(args) {
        Ok(code) => code,
        Err(err) => {
            let _ = write_error_chain(&err, &mut io::stderr());
            ExitCode::from(2)
        }
    }
}

pub(crate) fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

fn write_error_chain(err: &dyn std::error::Error, out: &mut impl Write) -> io::Result<()> {
    write!(out, "error: {err}")?;
    let mut source = err.source();
    while let Some(cause) = source {
        write!(out, ": {cause}")?;
        source = cause.source();
    }
    writeln!(out)
}

fn run(args: CliArgs) -> Result<ExitCode, ModernizeError> {
    // 1. Handle `guidelines`, `explain`, and `why` subcommands (`guidelines` and `explain` read
    //    precompiled `&'static` tables directly without materializing `CatalogBundle::builtin()`).
    if let Some(ref subcmd) = args.command {
        return run_subcommand(&args, subcmd);
    }

    // 1b. Load built-in `&'static CatalogBundle` for workspace scanning (zero startup TOML parsing).
    let catalog: &CatalogBundle = CatalogBundle::builtin()?;

    // 2. Validate `--write-keep` / `--reason`, `--fix`, `--rule <id>`, and stdin flag exclusivity.
    validate_scan_flags(&args, catalog)?;

    // 3. Discover workspace, packages, targets, MSRV, edition, and `[lints]` safely (`RUSTUP_AUTO_INSTALL=0`).
    let cwd = std::env::current_dir()
        .map_err(|e| ModernizeError::io("failed to determine current working directory", e))?;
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
            return Err(ModernizeError::Usage(format!(
                "package `{pkg_name}` not found in workspace (available: {})",
                available.join(", ")
            )));
        }
    }

    // 5. Resolve explicit positional `<paths>` relative to `cwd` (or `ws.workspace_root`).
    let canon_ws = ws
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| ws.workspace_root.clone());
    let mut resolved_paths = Vec::with_capacity(args.paths.len());
    for raw_p in &args.paths {
        resolved_paths.push(resolve_cli_scope_path(
            raw_p,
            &cwd,
            &ws.workspace_root,
            &canon_ws,
        )?);
    }

    // 6. Load hierarchical `.cargo-modernize.toml` merged with CLI flags.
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

    // 7. Resolve optional `--clippy-messages` and `--diff`.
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
    let fix_pkg_set = pkg_set.clone();
    let resolved_diff = resolve_cli_diff(&args, &ws, &cwd, &canon_ws, &mut resolved_paths)?;

    let scope = match &resolved_diff {
        Some(diff) => diff.build_scan_scope(pkg_set, &resolved_paths),
        None => ScanScope {
            packages: pkg_set,
            paths_are_exhaustive: !resolved_paths.is_empty(),
            paths: resolved_paths,
        },
    };
    let mut scan_report = scan_workspace(&ws, catalog, &config, &scope)?;
    if let Some(ref diff) = resolved_diff {
        scan_report.warnings.extend(diff.warnings.iter().cloned());
    }

    // 8. Apply Clippy deduplication, `keep` suppressions, `stale-fingerprint`, and `--since`/`--diff` filters.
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

    // 9b. Handle `--write-keep --reason <TEXT>` day-one baseline onboarding.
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
        .map_err(|e| ModernizeError::io("failed to write to stdout", e))?;
        stdout
            .flush()
            .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;
        return Ok(ExitCode::SUCCESS);
    }

    // 9c. Handle opt-in `--fix` mode (transactional with `--verify`, read-only with `--dry-run`).
    if args.fix {
        for warn in &scan_report.warnings {
            eprintln!("warning: {warn}");
        }
        let mut stdout = io::stdout().lock();
        run_fix_mode(
            &ws,
            catalog,
            &config,
            &fix_pkg_set,
            clippy_index.as_ref(),
            displayed_slice,
            &scan_report.file_manifests,
            FixOptions {
                allow_maybe_incorrect: args.allow_maybe_incorrect,
                dry_run: args.dry_run,
                allow_dirty: args.allow_dirty,
                verify: args.verify,
                has_limit: args.limit.is_some(),
                has_diff: resolved_diff.is_some(),
                since_filter: args.since,
            },
            &mut stdout,
        )?;
        stdout
            .flush()
            .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;
        return Ok(ExitCode::SUCCESS);
    }

    // 10. Stream formatted report (`text`, `compact`, `github`, or Cargo `compiler-message` `json`) directly to buffered stdout.
    let render_opts = ReportRenderOptions {
        summary_only: args.summary,
        is_narrowed: args.is_narrowed(),
        is_check_mode: args.check,
        clippy_messages_supplied: clippy_index.is_some(),
    };
    let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    let write_res = match args.format {
        OutputFormat::Text => {
            write_text_report(&scan_report, displayed_slice, render_opts, &mut stdout)
        }
        OutputFormat::Compact => {
            write_compact_report(&scan_report, displayed_slice, render_opts, &mut stdout)
        }
        OutputFormat::Github => {
            write_github_report(&scan_report, displayed_slice, render_opts, &mut stdout)
        }
        OutputFormat::Json => write_json_report(
            &scan_report,
            displayed_slice,
            catalog,
            render_opts,
            &mut stdout,
        ),
    };
    write_res.map_err(|e| ModernizeError::io("failed to write report to stdout", e))?;
    stdout
        .flush()
        .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;

    if args.check && !scan_report.stats.panicked_locations.is_empty() {
        Ok(ExitCode::from(2))
    } else if args.check && !scan_report.findings.is_empty() {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn run_subcommand(
    args: &CliArgs,
    subcmd: &ModernizeSubcommand,
) -> Result<ExitCode, ModernizeError> {
    if args.write_keep
        || args.reason.is_some()
        || args.check
        || args.fix
        || args.allow_maybe_incorrect
        || args.dry_run
        || args.allow_dirty
        || args.verify
    {
        return Err(ModernizeError::Usage(
            "`--write-keep`, `--reason`, `--check`, and `--fix` options cannot be combined with subcommands"
                .to_string(),
        ));
    }
    let output = match subcmd {
        ModernizeSubcommand::Guidelines { action } => match action {
            GuidelinesSubcommand::List {
                msrv,
                since,
                edition,
                impact,
                class,
                format,
            } => {
                let need_msrv = msrv.is_none() && args.assume_rust_version.is_none();
                let need_edition = edition.is_none();
                let member_bounds = if need_msrv || need_edition {
                    detect_workspace_guidelines_member_bounds(args, need_msrv, need_edition)?
                } else {
                    Vec::new()
                };
                let filter = GuidelinesFilter {
                    msrv: (*msrv).or(args.assume_rust_version),
                    since: *since,
                    edition: *edition,
                    impact: *impact,
                    class: *class,
                    member_bounds,
                    include_preview: true,
                };
                let rows = list_builtin_guidelines(&filter);
                match format {
                    GuidelinesFormat::Text => render_guidelines_text(&rows, &filter),
                    GuidelinesFormat::Compact => render_guidelines_compact(&rows, &filter),
                    GuidelinesFormat::Json => render_guidelines_json(&rows)?,
                }
            }
        },
        ModernizeSubcommand::Explain { ids } => explain_builtin_rules(ids)?,
        ModernizeSubcommand::Why { id, location } => {
            let catalog: &CatalogBundle = CatalogBundle::builtin()?;
            let cwd = std::env::current_dir().map_err(|e| {
                ModernizeError::io("failed to determine current working directory", e)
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
        .map_err(|e| ModernizeError::io("failed to write to stdout", e))?;
    stdout
        .flush()
        .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;
    Ok(ExitCode::SUCCESS)
}

fn validate_scan_flags(args: &CliArgs, catalog: &CatalogBundle) -> Result<(), ModernizeError> {
    if args.write_keep && args.reason.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(ModernizeError::Usage(
            "`--write-keep` requires `--reason <TEXT>` explaining why baseline findings are kept"
                .to_string(),
        ));
    }
    if !args.write_keep && args.reason.is_some() {
        return Err(ModernizeError::Usage(
            "`--reason` can only be used together with `--write-keep`".to_string(),
        ));
    }
    if args.write_keep && args.check {
        return Err(ModernizeError::Usage(
            "`--write-keep` cannot be combined with `--check`".to_string(),
        ));
    }
    if !args.fix && (args.allow_maybe_incorrect || args.dry_run || args.allow_dirty || args.verify)
    {
        return Err(ModernizeError::Usage(
            "`--allow-maybe-incorrect`, `--dry-run`, `--allow-dirty`, and `--verify` require `--fix`"
                .to_string(),
        ));
    }
    if args.fix && (args.check || args.write_keep) {
        return Err(ModernizeError::Usage(
            "`--fix` cannot be combined with `--check` or `--write-keep`".to_string(),
        ));
    }
    if args.dry_run && args.verify {
        return Err(ModernizeError::Usage(
            "`--verify` cannot be combined with `--dry-run`".to_string(),
        ));
    }
    let diff_uses_stdin = args.diff.as_deref() == Some("-");
    let clippy_uses_stdin = args
        .clippy_messages
        .as_deref()
        .is_some_and(|p| p == Path::new("-"));
    if diff_uses_stdin && clippy_uses_stdin {
        return Err(ModernizeError::Usage(
            "`--diff -` and `--clippy-messages -` cannot both read from stdin at the same time"
                .to_string(),
        ));
    }
    if !args.rules_only.is_empty() {
        validate_known_rules(&args.rules_only, catalog)?;
    }
    Ok(())
}

fn resolve_cli_diff(
    args: &CliArgs,
    ws: &WorkspaceModel,
    cwd: &Path,
    canon_ws: &Path,
    resolved_paths: &mut Vec<PathBuf>,
) -> Result<Option<ResolvedDiff>, ModernizeError> {
    let Some(ref raw_rev) = args.diff else {
        return Ok(None);
    };
    if raw_rev.is_empty() {
        return Ok(Some(resolve_diff(
            ws,
            &DiffSpec::WorkingTree,
            &VcsOptions::default(),
        )?));
    }
    if raw_rev == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| ModernizeError::io("failed to read unified diff from stdin", e))?;
        return Ok(Some(resolve_diff(
            ws,
            &DiffSpec::Stdin(buf),
            &VcsOptions::default(),
        )?));
    }
    match resolve_diff(
        ws,
        &DiffSpec::Revision(raw_rev.clone()),
        &VcsOptions::default(),
    ) {
        Ok(diff) => Ok(Some(diff)),
        Err(vcs_err) => {
            if args.paths.is_empty()
                && let Ok(disambig_path) =
                    resolve_cli_scope_path(Path::new(raw_rev), cwd, &ws.workspace_root, canon_ws)
            {
                resolved_paths.push(disambig_path);
                Ok(Some(resolve_diff(
                    ws,
                    &DiffSpec::WorkingTree,
                    &VcsOptions::default(),
                )?))
            } else {
                Err(vcs_err)
            }
        }
    }
}

fn detect_workspace_guidelines_member_bounds(
    args: &CliArgs,
    need_msrv: bool,
    need_edition: bool,
) -> Result<Vec<cargo_modernize_core::GuidelineMemberBound>, ModernizeError> {
    let Ok(cwd) = std::env::current_dir() else {
        if args.manifest_path.is_some() || !args.packages.is_empty() {
            return Err(ModernizeError::Usage(
                "failed to determine current working directory".to_string(),
            ));
        }
        return Ok(args
            .assume_rust_version
            .map_or_default(|v| vec![(Some(v), None)]));
    };
    let disc = DiscoveryOptions {
        manifest_path: args.manifest_path.clone(),
        cwd: Some(cwd),
        explicit_target_paths: Vec::new(),
        assume_rust_version: args.assume_rust_version,
        ignore_clippy_conf_dir: args.ignore_clippy_conf_dir,
        cargo_bin: None,
        rustc_bin: None,
    };
    WorkspaceModel::try_detect_guidelines_member_bounds(
        &disc,
        &args.packages,
        need_msrv,
        need_edition,
    )
}

fn validate_known_rules(
    requested: &[String],
    catalog: &CatalogBundle,
) -> Result<(), ModernizeError> {
    for req in requested {
        if !catalog.has_rule(req) {
            return Err(ModernizeError::Usage(format!(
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
    canon_ws: &Path,
) -> Result<PathBuf, ModernizeError> {
    let resolved = if raw.is_absolute() {
        if raw.exists() {
            raw.canonicalize().unwrap_or_else(|_| raw.to_path_buf())
        } else {
            return Err(ModernizeError::Usage(format!(
                "path `{}` does not exist",
                raw.display()
            )));
        }
    } else {
        let from_cwd = cwd.join(raw);
        if from_cwd.exists() {
            from_cwd.canonicalize().unwrap_or(from_cwd)
        } else {
            let from_ws = workspace_root.join(raw);
            if from_ws.exists() {
                from_ws.canonicalize().unwrap_or(from_ws)
            } else {
                return Err(ModernizeError::Usage(format!(
                    "path `{}` does not exist",
                    raw.display()
                )));
            }
        }
    };
    if !resolved.starts_with(canon_ws) {
        return Err(ModernizeError::Usage(format!(
            "path `{}` is outside workspace root `{}` (pass `--manifest-path` to scan another workspace)",
            raw.display(),
            canon_ws.display()
        )));
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::write_error_chain;
    use cargo_modernize_core::{ModernizeError, PathContainmentError, ProcessError};
    use std::io;
    use std::path::PathBuf;

    fn render_chain(err: &dyn std::error::Error) -> String {
        let mut buf = Vec::new();
        write_error_chain(err, &mut buf).expect("write into Vec");
        String::from_utf8(buf).expect("valid utf8")
    }

    #[test]
    fn renders_single_level_error_without_extra_separators() {
        let err = ModernizeError::Usage("unknown rule `foo` in active catalog".to_string());
        assert_eq!(
            render_chain(&err),
            "error: unknown rule `foo` in active catalog\n"
        );
    }

    #[test]
    fn renders_io_error_source_exactly_once() {
        let err = ModernizeError::io(
            "failed to read `.cargo-modernize.toml`",
            io::Error::new(io::ErrorKind::NotFound, "file not found"),
        );
        let rendered = render_chain(&err);
        assert_eq!(
            rendered,
            "error: failed to read `.cargo-modernize.toml`: file not found\n"
        );
        assert_eq!(rendered.matches("file not found").count(), 1);
    }

    #[test]
    fn renders_multi_level_nested_causes_without_dropping_or_duplicating() {
        let containment = ModernizeError::path_containment(
            "refusing to scan target",
            PathContainmentError::CanonicalizeCandidate {
                path: PathBuf::from("src/link.rs"),
                source: io::Error::new(io::ErrorKind::NotFound, "broken symlink"),
            },
        );
        let rendered = render_chain(&containment);
        assert_eq!(
            rendered,
            "error: refusing to scan target: failed to canonicalize path `src/link.rs`: broken symlink\n"
        );
        assert_eq!(rendered.matches("broken symlink").count(), 1);

        let proc_err = ModernizeError::process(
            "cargo metadata failed",
            ProcessError::Spawn {
                program: PathBuf::from("cargo"),
                source: io::Error::new(io::ErrorKind::PermissionDenied, "not executable"),
            },
        );
        let proc_rendered = render_chain(&proc_err);
        assert_eq!(
            proc_rendered,
            "error: cargo metadata failed: failed to spawn `cargo`: not executable\n"
        );
        assert_eq!(proc_rendered.matches("not executable").count(), 1);
    }
}
