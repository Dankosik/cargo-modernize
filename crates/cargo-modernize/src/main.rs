//! `cargo modernize` / `cargo-modernize` CLI entry point.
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

mod cli;
mod fix;
mod report;

use crate::cli::{
    CliAction, CliArgs, ClippyInput, DiffInput, DirtyTreePolicy, FixExecutionMode, FixPlan,
    GuidelinesFormat, GuidelinesListPlan, KeepPlan, OutputFormat, ScanInputArgs, ScanPlan, WhyPlan,
    WorkspaceScopeArgs,
};
use crate::fix::{
    FixContext, FollowUpPasses, VerifiedCleanGitTree, ensure_clean_git_tree, run_fix_mode,
};
use crate::report::{
    CompactRenderOptions, GithubRenderOptions, JsonRenderOptions, TextDetailMode,
    TextRenderOptions, write_compact_report, write_github_report, write_json_report,
    write_text_report,
};
use cargo_modernize_core::{
    BaselineKeepEntry, BoundedReadError, CONFIG_FILE_NAME, CanonicalRoot, CatalogBundle,
    ClippyMessagesIndex, ContainedPath, DEFAULT_MAX_STDOUT_BYTES, DiffSpec, DiscoveryOptions,
    EffectiveConfig, GuidelinesFilter, ModernizeError, PathContainmentError, PostScanFilterOptions,
    ResolvedDiff, ScanScope, VcsOptions, WhyOptions, WorkspaceModel, WorkspaceScanReport,
    apply_post_scan_filters, explain_builtin_rules, explain_why_not_matched,
    install_cli_silent_panic_hook, list_builtin_guidelines, render_guidelines_compact,
    render_guidelines_json, render_guidelines_text, resolve_diff, scan_workspace, strip_utf8_bom,
    write_keep_entries_to_config,
};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_STDIN_BYTES: usize = DEFAULT_MAX_STDOUT_BYTES;

fn main() -> ExitCode {
    install_cli_silent_panic_hook();
    let args = CliArgs::parse_from_env();
    let outcome = args.into_action().and_then(run);
    match outcome {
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

fn run(action: CliAction) -> Result<ExitCode, ModernizeError> {
    match action {
        CliAction::Guidelines(plan) => run_guidelines(plan),
        CliAction::Explain { ids } => run_explain(&ids),
        CliAction::Why(plan) => run_why(plan),
        CliAction::Scan(plan) => {
            let catalog: &CatalogBundle = CatalogBundle::builtin()?;
            let prepared = execute_scan_pipeline(&plan.scan, catalog, PreScanGuard::None)?;
            let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
            let code = finish_scan_action(
                &prepared.report,
                &plan,
                catalog,
                prepared.clippy_index.is_some(),
                &mut stdout,
            )?;
            stdout
                .flush()
                .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;
            Ok(code)
        }
        CliAction::Fix(plan) => {
            let catalog: &CatalogBundle = CatalogBundle::builtin()?;
            let pre_scan_guard = match plan.execution {
                FixExecutionMode::Apply {
                    dirty_tree: DirtyTreePolicy::RequireClean,
                    ..
                } => PreScanGuard::RequireCleanGitTree,
                FixExecutionMode::DryRun
                | FixExecutionMode::Apply {
                    dirty_tree: DirtyTreePolicy::AllowDirty,
                    ..
                } => PreScanGuard::None,
            };
            let prepared = execute_scan_pipeline(&plan.scan, catalog, pre_scan_guard)?;
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            let code = finish_fix_action(&prepared, &plan, catalog, &mut stdout, &mut stderr)?;
            stdout
                .flush()
                .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;
            Ok(code)
        }
        CliAction::WriteKeep(plan) => {
            let catalog: &CatalogBundle = CatalogBundle::builtin()?;
            let prepared = execute_scan_pipeline(&plan.scan, catalog, PreScanGuard::None)?;
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            let code = finish_write_keep_action(&prepared, &plan, &mut stdout, &mut stderr)?;
            stdout
                .flush()
                .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;
            Ok(code)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreScanGuard {
    None,
    RequireCleanGitTree,
}

struct PreparedScan {
    ws: WorkspaceModel,
    config: EffectiveConfig,
    pkg_set: BTreeSet<String>,
    clippy_index: Option<ClippyMessagesIndex>,
    has_diff: bool,
    verified_clean_tree: Option<VerifiedCleanGitTree>,
    report: WorkspaceScanReport,
}

fn execute_scan_pipeline(
    scan_args: &ScanInputArgs,
    catalog: &CatalogBundle,
    pre_scan_guard: PreScanGuard,
) -> Result<PreparedScan, ModernizeError> {
    if !scan_args.rules_only.is_empty() {
        validate_known_rules(&scan_args.rules_only, catalog)?;
    }

    let cwd = std::env::current_dir()
        .map_err(|e| ModernizeError::io("failed to determine current working directory", e))?;
    let mut discovery_target_paths = scan_args.paths.clone();
    if discovery_target_paths.is_empty()
        && let Some(DiffInput::RevOrPath(ref raw_rev)) = scan_args.diff
    {
        let cand = Path::new(raw_rev);
        if cand.exists() || cwd.join(cand).exists() {
            discovery_target_paths.push(PathBuf::from(raw_rev));
        }
    }

    let disc_opts = DiscoveryOptions {
        manifest_path: scan_args.workspace.manifest_path.clone(),
        cwd: Some(cwd.clone()),
        explicit_target_paths: discovery_target_paths,
        assume_rust_version: scan_args.workspace.assume_rust_version,
        ignore_clippy_conf_dir: scan_args.workspace.ignore_clippy_conf_dir,
        cargo_bin: None,
        rustc_bin: None,
    };
    let ws = WorkspaceModel::discover(&disc_opts)?;

    for pkg_name in &scan_args.workspace.packages {
        if !ws.packages.iter().any(|p| &p.name == pkg_name) {
            let available: Vec<&str> = ws.packages.iter().map(|p| p.name.as_str()).collect();
            return Err(ModernizeError::Usage(format!(
                "package `{pkg_name}` not found in workspace (available: {})",
                available.join(", ")
            )));
        }
    }

    let canon_ws = CanonicalRoot::try_new(&ws.workspace_root).map_err(|e| {
        ModernizeError::path_containment(
            format!(
                "failed to canonicalize workspace root `{}`",
                ws.workspace_root.display()
            ),
            e,
        )
    })?;

    let mut resolved_paths = Vec::with_capacity(scan_args.paths.len());
    for raw_p in &scan_args.paths {
        resolved_paths.push(
            resolve_cli_scope_path(raw_p, &cwd, &ws.workspace_root, &canon_ws)?.into_path_buf(),
        );
    }

    let verified_clean_tree = match pre_scan_guard {
        PreScanGuard::None => None,
        PreScanGuard::RequireCleanGitTree => Some(ensure_clean_git_tree(&ws)?),
    };

    let pkg_dirs: Vec<PathBuf> = ws.packages.iter().map(|p| p.pkg_dir.clone()).collect();
    let config = EffectiveConfig::load(
        &ws.workspace_root,
        &pkg_dirs,
        env!("CARGO_PKG_VERSION"),
        scan_args.enable.iter().cloned().collect(),
        scan_args.disable.iter().cloned().collect(),
        scan_args.rules_only.iter().cloned().collect(),
        scan_args.preview,
    )?;

    let clippy_index = match &scan_args.clippy {
        Some(ClippyInput::Stdin) => {
            let bytes = read_bounded_bytes_from_reader(
                io::stdin().lock(),
                MAX_STDIN_BYTES,
                "`--clippy-messages -` stdin",
            )?;
            Some(ClippyMessagesIndex::from_reader(
                Cursor::new(bytes),
                &ws.workspace_root,
                &cwd,
                "<stdin>",
            )?)
        }
        Some(ClippyInput::File(cp)) => Some(ClippyMessagesIndex::from_path(
            cp,
            &ws.workspace_root,
            &cwd,
        )?),
        None => None,
    };

    let pkg_set: BTreeSet<String> = scan_args.workspace.packages.iter().cloned().collect();
    let resolved_diff = resolve_cli_diff(
        scan_args.diff.as_ref(),
        !scan_args.paths.is_empty(),
        &ws,
        &cwd,
        &canon_ws,
        &mut resolved_paths,
    )?;

    let scope = match &resolved_diff {
        Some(diff) => diff.build_scan_scope(pkg_set.clone(), &resolved_paths),
        None => ScanScope {
            packages: pkg_set.clone(),
            paths_are_exhaustive: !resolved_paths.is_empty(),
            paths: resolved_paths,
        },
    };
    let mut scan_report = scan_workspace(&ws, catalog, &config, &scope)?;
    if let Some(ref diff) = resolved_diff {
        scan_report.warnings.extend(diff.warnings.iter().cloned());
    }

    apply_post_scan_filters(
        &mut scan_report,
        &ws,
        catalog,
        &config,
        &scope,
        PostScanFilterOptions {
            clippy_index: clippy_index.as_ref(),
            resolved_diff: resolved_diff.as_ref(),
            since_filter: scan_args.since,
        },
    );

    Ok(PreparedScan {
        ws,
        config,
        pkg_set,
        clippy_index,
        has_diff: resolved_diff.is_some(),
        verified_clean_tree,
        report: scan_report,
    })
}

fn finish_scan_action(
    scan_report: &WorkspaceScanReport,
    plan: &ScanPlan,
    catalog: &CatalogBundle,
    clippy_messages_supplied: bool,
    out: &mut impl Write,
) -> Result<ExitCode, ModernizeError> {
    let displayed_slice = apply_display_limit(&scan_report.findings, plan.scan.limit);
    let write_res = match plan.format {
        OutputFormat::Text => {
            let detail = if plan.summary_only {
                TextDetailMode::SummaryOnly
            } else if plan.check || plan.scan.is_narrowed() {
                TextDetailMode::Detailed
            } else {
                TextDetailMode::AutoCollapse
            };
            write_text_report(
                scan_report,
                displayed_slice,
                TextRenderOptions {
                    detail,
                    clippy_messages_supplied,
                },
                out,
            )
        }
        OutputFormat::Compact => write_compact_report(
            scan_report,
            displayed_slice,
            CompactRenderOptions {
                summary_only: plan.summary_only,
                clippy_messages_supplied,
            },
            out,
        ),
        OutputFormat::Github => write_github_report(
            scan_report,
            displayed_slice,
            GithubRenderOptions {
                summary_only: plan.summary_only,
            },
            out,
        ),
        OutputFormat::Json => write_json_report(
            scan_report,
            displayed_slice,
            catalog,
            JsonRenderOptions {
                summary_only: plan.summary_only,
                clippy_messages_supplied,
            },
            out,
        ),
    };
    write_res.map_err(|e| ModernizeError::io("failed to write report to stdout", e))?;

    if plan.check && !scan_report.stats.panicked_locations.is_empty() {
        Ok(ExitCode::from(2))
    } else if plan.check && !scan_report.findings.is_empty() {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn finish_fix_action(
    prepared: &PreparedScan,
    plan: &FixPlan,
    catalog: &CatalogBundle,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, ModernizeError> {
    emit_scan_warnings(&prepared.report.warnings, err_out);
    if !prepared.report.stats.panicked_locations.is_empty() {
        return Err(ModernizeError::Workspace(format!(
            "aborting `--fix` because {} worker panic(s) occurred while scanning: {} (please file a bug report)",
            prepared.report.stats.panicked_locations.len(),
            prepared.report.stats.panicked_locations.join(", ")
        )));
    }

    let displayed_slice = apply_display_limit(&prepared.report.findings, plan.scan.limit);
    let follow_up = if plan.scan.limit.is_none() && !prepared.has_diff {
        FollowUpPasses::Bounded
    } else {
        FollowUpPasses::SinglePassOnly
    };
    let ctx = FixContext {
        ws: &prepared.ws,
        catalog,
        config: &prepared.config,
        packages: &prepared.pkg_set,
        clippy_index: prepared.clippy_index.as_ref(),
        since_filter: plan.scan.since,
        applicability: plan.applicability,
        execution: plan.execution,
        follow_up,
        verified_clean_tree: prepared.verified_clean_tree,
    };
    run_fix_mode(
        &ctx,
        displayed_slice,
        &prepared.report.file_manifests,
        out,
        err_out,
    )?;
    Ok(ExitCode::SUCCESS)
}

fn finish_write_keep_action(
    prepared: &PreparedScan,
    plan: &KeepPlan,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<ExitCode, ModernizeError> {
    emit_scan_warnings(&prepared.report.warnings, err_out);
    if !prepared.report.stats.panicked_locations.is_empty() {
        return Err(ModernizeError::Workspace(format!(
            "aborting `--write-keep` because {} worker panic(s) occurred while scanning: {} (please file a bug report)",
            prepared.report.stats.panicked_locations.len(),
            prepared.report.stats.panicked_locations.join(", ")
        )));
    }

    let displayed_slice = apply_display_limit(&prepared.report.findings, plan.scan.limit);
    let entries: Vec<BaselineKeepEntry> = displayed_slice
        .iter()
        .map(|f| BaselineKeepEntry {
            path: f.rel_path.clone(),
            rule_id: f.rule_id.clone(),
            fingerprint: f.fingerprint.as_str().to_string(),
        })
        .collect();
    let config_path = prepared.ws.workspace_root.join(CONFIG_FILE_NAME);
    let added = write_keep_entries_to_config(&config_path, &entries, &plan.reason)?;
    writeln!(
        out,
        "wrote {added} new keep {} ({} matched) to {}",
        if added == 1 { "entry" } else { "entries" },
        entries.len(),
        config_path.display()
    )
    .map_err(|e| ModernizeError::io("failed to write to stdout", e))?;
    Ok(ExitCode::SUCCESS)
}

fn emit_scan_warnings(warnings: &[String], err_out: &mut impl Write) {
    for warn in warnings {
        let _ = writeln!(err_out, "warning: {warn}");
    }
}

fn apply_display_limit<T>(findings: &[T], limit: Option<usize>) -> &[T] {
    match limit {
        Some(n) if n < findings.len() => &findings[..n],
        _ => findings,
    }
}

fn write_stdout_text(output: &str) -> Result<ExitCode, ModernizeError> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(output.as_bytes())
        .map_err(|e| ModernizeError::io("failed to write to stdout", e))?;
    stdout
        .flush()
        .map_err(|e| ModernizeError::io("failed to flush stdout", e))?;
    Ok(ExitCode::SUCCESS)
}

fn run_guidelines(plan: GuidelinesListPlan) -> Result<ExitCode, ModernizeError> {
    let need_msrv = plan.msrv.is_none() && plan.workspace.assume_rust_version.is_none();
    let need_edition = plan.edition.is_none();
    let member_bounds = if need_msrv || need_edition {
        detect_workspace_guidelines_member_bounds(&plan.workspace, need_msrv, need_edition)?
    } else {
        Vec::new()
    };
    let filter = GuidelinesFilter {
        msrv: plan.msrv.or(plan.workspace.assume_rust_version),
        since: plan.since,
        edition: plan.edition,
        impact: plan.impact,
        class: plan.class,
        member_bounds,
        include_preview: true,
    };
    let rows = list_builtin_guidelines(&filter);
    let output = match plan.format {
        GuidelinesFormat::Text => render_guidelines_text(&rows, &filter),
        GuidelinesFormat::Compact => render_guidelines_compact(&rows, &filter),
        GuidelinesFormat::Json => render_guidelines_json(&rows)?,
    };
    write_stdout_text(&output)
}

fn run_explain(ids: &[String]) -> Result<ExitCode, ModernizeError> {
    let output = explain_builtin_rules(ids)?;
    write_stdout_text(&output)
}

fn run_why(plan: WhyPlan) -> Result<ExitCode, ModernizeError> {
    let catalog: &CatalogBundle = CatalogBundle::builtin()?;
    let cwd = std::env::current_dir()
        .map_err(|e| ModernizeError::io("failed to determine current working directory", e))?;
    let why_opts = WhyOptions {
        manifest_path: plan.workspace.manifest_path,
        cwd: Some(cwd),
        assume_rust_version: plan.workspace.assume_rust_version,
        packages: plan.workspace.packages,
        enable: plan.enable,
        disable: plan.disable,
        preview: plan.preview,
        ignore_clippy_conf_dir: plan.workspace.ignore_clippy_conf_dir,
    };
    let output = explain_why_not_matched(catalog, &plan.id, &plan.location, &why_opts)?;
    write_stdout_text(&output)
}

fn read_bounded_bytes_from_reader(
    reader: impl Read,
    max_bytes: usize,
    source_label: &str,
) -> Result<Vec<u8>, ModernizeError> {
    let mut buf = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ModernizeError::io(format!("failed to read {source_label}"), e))?;
    if buf.len() > max_bytes {
        return Err(ModernizeError::bounded_read(
            PathBuf::from(source_label),
            BoundedReadError::TooLarge { max_bytes },
        ));
    }
    Ok(buf)
}

fn resolve_cli_diff(
    diff_input: Option<&DiffInput>,
    has_explicit_paths: bool,
    ws: &WorkspaceModel,
    cwd: &Path,
    canon_ws: &CanonicalRoot,
    resolved_paths: &mut Vec<PathBuf>,
) -> Result<Option<ResolvedDiff>, ModernizeError> {
    let Some(diff) = diff_input else {
        return Ok(None);
    };
    match diff {
        DiffInput::WorkingTree => Ok(Some(resolve_diff(
            ws,
            &DiffSpec::WorkingTree,
            &VcsOptions::default(),
        )?)),
        DiffInput::Stdin => {
            let bytes = read_bounded_bytes_from_reader(
                io::stdin().lock(),
                MAX_STDIN_BYTES,
                "`--diff -` stdin",
            )?;
            let raw_utf8 = String::from_utf8(bytes).map_err(|_| {
                ModernizeError::bounded_read(
                    PathBuf::from("`--diff -` stdin"),
                    BoundedReadError::NonUtf8,
                )
            })?;
            let stripped = strip_utf8_bom(&raw_utf8);
            let patch = if stripped.len() == raw_utf8.len() {
                raw_utf8
            } else {
                stripped.to_string()
            };
            Ok(Some(resolve_diff(
                ws,
                &DiffSpec::Stdin(patch),
                &VcsOptions::default(),
            )?))
        }
        DiffInput::RevOrPath(raw_rev) => {
            match resolve_diff(
                ws,
                &DiffSpec::Revision(raw_rev.clone()),
                &VcsOptions::default(),
            ) {
                Ok(resolved) => Ok(Some(resolved)),
                Err(vcs_err) => {
                    if !has_explicit_paths
                        && let Ok(disambig_path) = resolve_cli_scope_path(
                            Path::new(raw_rev),
                            cwd,
                            &ws.workspace_root,
                            canon_ws,
                        )
                    {
                        resolved_paths.push(disambig_path.into_path_buf());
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
    }
}

fn detect_workspace_guidelines_member_bounds(
    ws_args: &WorkspaceScopeArgs,
    need_msrv: bool,
    need_edition: bool,
) -> Result<Vec<cargo_modernize_core::GuidelineMemberBound>, ModernizeError> {
    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(source) => {
            if ws_args.manifest_path.is_some() || !ws_args.packages.is_empty() {
                return Err(ModernizeError::io(
                    "failed to determine current working directory",
                    source,
                ));
            }
            return Ok(ws_args
                .assume_rust_version
                .map_or_default(|v| vec![(Some(v), None)]));
        }
    };
    let disc = DiscoveryOptions {
        manifest_path: ws_args.manifest_path.clone(),
        cwd: Some(cwd),
        explicit_target_paths: Vec::new(),
        assume_rust_version: ws_args.assume_rust_version,
        ignore_clippy_conf_dir: ws_args.ignore_clippy_conf_dir,
        cargo_bin: None,
        rustc_bin: None,
    };
    WorkspaceModel::try_detect_guidelines_member_bounds(
        &disc,
        &ws_args.packages,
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

fn map_scope_containment_err(
    raw: &Path,
    canon_ws: &CanonicalRoot,
    err: PathContainmentError,
) -> ModernizeError {
    match err {
        PathContainmentError::EscapesRoot { .. } => ModernizeError::path_containment(
            format!(
                "path `{}` is outside workspace root `{}` (pass `--manifest-path` to scan another workspace)",
                raw.display(),
                canon_ws.as_path().display()
            ),
            err,
        ),
        other => ModernizeError::path_containment(
            format!("failed to resolve path `{}`", raw.display()),
            other,
        ),
    }
}

fn resolve_cli_scope_path(
    raw: &Path,
    cwd: &Path,
    workspace_root: &Path,
    canon_ws: &CanonicalRoot,
) -> Result<ContainedPath, ModernizeError> {
    if raw.is_absolute() {
        return canon_ws
            .contain(raw)
            .map_err(|e| map_scope_containment_err(raw, canon_ws, e));
    }

    let from_cwd = cwd.join(raw);
    match fs::symlink_metadata(&from_cwd) {
        Ok(_) => canon_ws
            .contain(&from_cwd)
            .map_err(|e| map_scope_containment_err(raw, canon_ws, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let from_ws = workspace_root.join(raw);
            canon_ws
                .contain(&from_ws)
                .map_err(|err| map_scope_containment_err(raw, canon_ws, err))
        }
        Err(e) => Err(ModernizeError::io(
            format!("failed to inspect path `{}`", raw.display()),
            e,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{DirtyTreePolicy, FixApplicabilityPolicy, FixExecutionMode, VerifyMode};
    use cargo_modernize_core::{ProcessError, TEST_PANIC_RULE_ID};

    fn render_chain(err: &dyn std::error::Error) -> String {
        let mut buf = Vec::new();
        write_error_chain(err, &mut buf).expect("write into Vec");
        String::from_utf8(buf).expect("valid utf8")
    }

    fn prepare_panicking_scan(dir: &Path) -> (CatalogBundle, PreparedScan) {
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"panic-cli-test\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn trigger_modernize_test_panic() {}\n",
        )
        .expect("write lib.rs");

        let panic_cat = CatalogBundle::builtin()
            .expect("builtin catalog")
            .clone_with_test_panic_rule();
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover");
        let mut enabled = BTreeSet::new();
        enabled.insert(TEST_PANIC_RULE_ID.to_string());
        let cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            enabled,
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("config");
        let mut report =
            scan_workspace(&ws, &panic_cat, &cfg, &ScanScope::default()).expect("scan");
        report.warnings.push("synthetic test warning".to_string());
        assert_eq!(report.stats.panicked_locations.len(), 1);
        (
            panic_cat,
            PreparedScan {
                ws,
                config: cfg,
                pkg_set: BTreeSet::new(),
                clippy_index: None,
                has_diff: false,
                verified_clean_tree: None,
                report,
            },
        )
    }

    fn empty_scan_args() -> ScanInputArgs {
        ScanInputArgs {
            workspace: WorkspaceScopeArgs {
                packages: Vec::new(),
                manifest_path: None,
                assume_rust_version: None,
                ignore_clippy_conf_dir: true,
            },
            paths: Vec::new(),
            since: None,
            rules_only: Vec::new(),
            enable: Vec::new(),
            disable: Vec::new(),
            preview: false,
            diff: None,
            clippy: None,
            limit: None,
        }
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

    #[test]
    fn bounded_stdin_reader_accepts_exact_cap_and_rejects_overflow() {
        let ok = read_bounded_bytes_from_reader(Cursor::new(b"abcd"), 4, "<stdin>")
            .expect("exact cap must succeed");
        assert_eq!(ok, b"abcd");

        let err = read_bounded_bytes_from_reader(Cursor::new(b"abcde"), 4, "<stdin>")
            .expect_err("cap + 1 must fail closed");
        assert!(matches!(
            err,
            ModernizeError::BoundedRead {
                source: BoundedReadError::TooLarge { max_bytes: 4 },
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_cli_scope_path_fails_closed_on_dangling_and_escaping_symlinks() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let outside = outer.path().join("secret.rs");
        fs::write(&outside, "pub fn secret() {}\n").expect("write outside");

        let escaping = ws.join("escape.rs");
        symlink(&outside, &escaping).expect("symlink escape");
        let dangling = ws.join("dangling.rs");
        symlink(ws.join("missing.rs"), &dangling).expect("symlink dangling");

        let canon_ws = CanonicalRoot::try_new(&ws).expect("canon ws");

        let esc_err = resolve_cli_scope_path(Path::new("escape.rs"), &ws, &ws, &canon_ws)
            .expect_err("escaping symlink must fail closed");
        let esc_msg = format_error_chain(&esc_err);
        assert!(
            esc_msg.contains("outside workspace root") && esc_msg.contains("--manifest-path"),
            "unexpected escape error: {esc_msg}"
        );

        let dang_err = resolve_cli_scope_path(Path::new("dangling.rs"), &ws, &ws, &canon_ws)
            .expect_err("dangling symlink must fail closed");
        assert!(matches!(
            dang_err,
            ModernizeError::PathContainment {
                source: PathContainmentError::CanonicalizeCandidate { .. },
                ..
            }
        ));
    }

    #[test]
    fn worker_panic_returns_exit_code_2_in_check_and_aborts_fix_and_write_keep() {
        let td = tempfile::TempDir::new().expect("temp dir");
        let (panic_cat, prepared) = prepare_panicking_scan(td.path());

        let mut scan_out = Vec::new();
        let check_plan = ScanPlan {
            scan: empty_scan_args(),
            format: OutputFormat::Text,
            summary_only: false,
            check: true,
        };
        let check_code = finish_scan_action(
            &prepared.report,
            &check_plan,
            &panic_cat,
            false,
            &mut scan_out,
        )
        .expect("check mode renders report");
        assert_eq!(check_code, ExitCode::from(2));
        let rendered = String::from_utf8(scan_out).expect("utf8");
        assert!(
            rendered.contains("panics caught") && rendered.contains("src/lib.rs"),
            "check report must surface caught panic:\n{rendered}"
        );

        let mut fix_out = Vec::new();
        let mut fix_err = Vec::new();
        let fix_plan = FixPlan {
            scan: empty_scan_args(),
            applicability: FixApplicabilityPolicy::MachineApplicableOnly,
            execution: FixExecutionMode::Apply {
                dirty_tree: DirtyTreePolicy::AllowDirty,
                verify: VerifyMode::Skip,
            },
        };
        let fix_res =
            finish_fix_action(&prepared, &fix_plan, &panic_cat, &mut fix_out, &mut fix_err)
                .expect_err("worker panic must abort --fix (exit 2)");
        let fix_err_str = String::from_utf8(fix_err).expect("utf8");
        assert!(
            fix_err_str.contains("warning: synthetic test warning"),
            "fix stderr must emit warnings: {fix_err_str}"
        );
        assert!(
            fix_res.to_string().contains("worker panic")
                && fix_res.to_string().contains("src/lib.rs"),
            "fix error must surface panicked location: {fix_res}"
        );

        let mut keep_out = Vec::new();
        let mut keep_err = Vec::new();
        let keep_plan = KeepPlan {
            scan: empty_scan_args(),
            reason: "baseline".to_string(),
        };
        let keep_res =
            finish_write_keep_action(&prepared, &keep_plan, &mut keep_out, &mut keep_err)
                .expect_err("worker panic must abort --write-keep (exit 2)");
        let keep_err_str = String::from_utf8(keep_err).expect("utf8");
        assert!(
            keep_err_str.contains("warning: synthetic test warning"),
            "write-keep stderr must emit warnings: {keep_err_str}"
        );
        assert!(
            keep_res.to_string().contains("worker panic")
                && keep_res.to_string().contains("src/lib.rs"),
            "write-keep error must surface panicked location: {keep_res}"
        );
        assert!(
            !td.path().join(CONFIG_FILE_NAME).exists(),
            "aborted --write-keep must not create .cargo-modernize.toml"
        );
    }
}
