//! Opt-in in-place `--fix` application with canonical workspace-root containment, Git dirty-tree
//! guard, multi-pass non-overlapping edits, atomic writes, and transactional `--verify` rollback.

use crate::cli::{DirtyTreePolicy, FixApplicabilityPolicy, FixExecutionMode, VerifyMode};
use crate::report::compute_rustfix_deferrals;
use cargo_modernize_core::{
    Applicability, BoundedCommandOptions, BoundedReadError, CanonicalRoot, CatalogBundle,
    ClippyMessagesIndex, ContainedPath, DEFAULT_COMMAND_TIMEOUT, DEFAULT_DIAGNOSTIC_STDERR_BYTES,
    DEFAULT_MAX_STDERR_BYTES, EffectiveConfig, MAX_FILE_BYTES, ModernizeError, OutputOverflow,
    PackageModel, PostScanFilterOptions, RustMinorVersion, RustupAutoInstall, ScanScope,
    WorkspaceFinding, WorkspaceModel, apply_post_scan_filters, format_stderr_diagnostic,
    normalize_rel_path_unix, read_bounded_bytes, run_command_bounded, scan_workspace,
    write_file_atomically,
};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_FIX_PASSES: usize = 4;
const VERIFY_CARGO_CHECK_TIMEOUT: Duration = Duration::from_secs(300);
const VERIFY_MAX_STDOUT_BYTES: usize = 256 * 1024;
const GIT_STATUS_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Controls whether `--fix` may run follow-up passes for deferred nested edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FollowUpPasses {
    Bounded,
    SinglePassOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PassStage {
    Initial,
    FollowUp,
}

/// Proof that the workspace's Git working tree was checked clean for `--fix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedCleanGitTree(());

/// Shared immutable context for one `--fix` invocation.
pub(crate) struct FixContext<'a> {
    pub ws: &'a WorkspaceModel,
    pub catalog: &'a CatalogBundle,
    pub config: &'a EffectiveConfig,
    pub packages: &'a BTreeSet<String>,
    pub clippy_index: Option<&'a ClippyMessagesIndex>,
    pub since_filter: Option<RustMinorVersion>,
    pub applicability: FixApplicabilityPolicy,
    pub execution: FixExecutionMode,
    pub follow_up: FollowUpPasses,
    pub verified_clean_tree: Option<VerifiedCleanGitTree>,
}

#[derive(Debug, Clone)]
struct FileBackup {
    original: Vec<u8>,
    last_written: Vec<u8>,
}

#[derive(Debug)]
struct RollbackErrors(Vec<ModernizeError>);

impl RollbackErrors {
    #[cfg(test)]
    fn errors(&self) -> &[ModernizeError] {
        &self.0
    }
}

impl fmt::Display for RollbackErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.as_slice() {
            [] => Ok(()),
            [single] => write!(f, "{single}"),
            many => {
                write!(f, "{} rollback failures: ", many.len())?;
                for (idx, err) in many.iter().enumerate() {
                    if idx > 0 {
                        f.write_str("; ")?;
                    }
                    f.write_str(&crate::format_error_chain(err))?;
                }
                Ok(())
            }
        }
    }
}

impl Error for RollbackErrors {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self.0.as_slice() {
            [single] => single.source(),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct FixSummary {
    applied_edits: usize,
    touched_files: BTreeMap<String, usize>,
    applied_rules: BTreeSet<String>,
    skipped_maybe_incorrect: usize,
    skipped_diagnostic_only: usize,
    remaining_deferred: usize,
    passes_run: usize,
    verified: bool,
}

struct PassOutcome {
    applied_in_pass: usize,
    deferred_count: usize,
    deferred_files: BTreeSet<PathBuf>,
}

struct CanonicalCandidate<'a> {
    finding: &'a WorkspaceFinding,
    canon_target: ContainedPath,
    canon_key: String,
    is_canonical_path: bool,
}

/// Applies eligible replacements from `initial_findings` (and bounded follow-up passes for
/// deferred overlapping edits), then optionally runs `cargo check --workspace --all-targets`
/// and rolls back all modified files if verification fails.
pub(crate) fn run_fix_mode(
    ctx: &FixContext<'_>,
    initial_findings: &[WorkspaceFinding],
    initial_file_manifests: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    out: &mut impl Write,
    err_out: &mut impl Write,
) -> Result<(), ModernizeError> {
    if let FixExecutionMode::Apply {
        dirty_tree: DirtyTreePolicy::RequireClean,
        ..
    } = ctx.execution
        && ctx.verified_clean_tree.is_none()
    {
        ensure_clean_git_tree(ctx.ws)?;
    }

    let canon_root = CanonicalRoot::try_new(&ctx.ws.workspace_root).map_err(|e| {
        ModernizeError::path_containment(
            format!(
                "failed to canonicalize workspace root `{}`",
                ctx.ws.workspace_root.display()
            ),
            e,
        )
    })?;

    let mut summary = FixSummary::default();
    let mut originals: BTreeMap<ContainedPath, FileBackup> = BTreeMap::new();
    let mut deferred_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut file_manifests = initial_file_manifests.clone();

    summary.passes_run = 1;
    let pass1 = match apply_pass(
        initial_findings,
        &canon_root,
        ctx.applicability,
        ctx.execution,
        PassStage::Initial,
        &mut summary,
        &mut originals,
    ) {
        Ok(res) => res,
        Err(err) => return Err(rollback_on_fix_error(&canon_root, &originals, err)),
    };
    deferred_files.extend(pass1.deferred_files);
    summary.remaining_deferred = pass1.deferred_count;

    let touched_manifest = originals
        .keys()
        .any(|p| p.as_path().file_name().is_some_and(|n| n == "Cargo.toml"));
    let run_follow_up = matches!(ctx.execution, FixExecutionMode::Apply { .. })
        && ctx.follow_up == FollowUpPasses::Bounded
        && ctx.clippy_index.is_none()
        && !touched_manifest;

    if run_follow_up {
        for pass_num in 2..=MAX_FIX_PASSES {
            if deferred_files.is_empty() {
                break;
            }
            let scope = ScanScope {
                packages: ctx.packages.clone(),
                paths: deferred_files.iter().cloned().collect(),
                paths_are_exhaustive: true,
            };
            let mut next_report = match scan_workspace(ctx.ws, ctx.catalog, ctx.config, &scope) {
                Ok(rep) => rep,
                Err(err) => return Err(rollback_on_fix_error(&canon_root, &originals, err)),
            };
            for warn in &next_report.warnings {
                let _ = writeln!(err_out, "warning: {warn}");
            }
            if !next_report.stats.panicked_locations.is_empty() {
                let panic_err = ModernizeError::Workspace(format!(
                    "worker panic(s) during follow-up `--fix` pass {pass_num}: {} (please file a bug report)",
                    next_report.stats.panicked_locations.join(", ")
                ));
                return Err(rollback_on_fix_error(&canon_root, &originals, panic_err));
            }
            for (path, manifests) in &next_report.file_manifests {
                file_manifests
                    .entry(path.clone())
                    .or_default()
                    .extend(manifests.iter().cloned());
            }
            apply_post_scan_filters(
                &mut next_report,
                ctx.ws,
                ctx.catalog,
                ctx.config,
                &scope,
                PostScanFilterOptions {
                    clippy_index: ctx.clippy_index,
                    resolved_diff: None,
                    since_filter: ctx.since_filter,
                },
            );
            summary.passes_run = pass_num;
            let pass_res = match apply_pass(
                &next_report.findings,
                &canon_root,
                ctx.applicability,
                ctx.execution,
                PassStage::FollowUp,
                &mut summary,
                &mut originals,
            ) {
                Ok(res) => res,
                Err(err) => return Err(rollback_on_fix_error(&canon_root, &originals, err)),
            };
            deferred_files = pass_res.deferred_files;
            summary.remaining_deferred = pass_res.deferred_count;
            if pass_res.applied_in_pass == 0 {
                break;
            }
        }
    }

    if let FixExecutionMode::Apply {
        verify: VerifyMode::CargoCheck,
        ..
    } = ctx.execution
        && !originals.is_empty()
    {
        verify_or_rollback(ctx.ws, &canon_root, &file_manifests, &originals)?;
        summary.verified = true;
    }

    write_fix_summary(&summary, ctx.execution, out)
        .map_err(|e| ModernizeError::io("failed to write fix summary to stdout", e))
}

fn is_eligible(f: &WorkspaceFinding, policy: FixApplicabilityPolicy) -> bool {
    if f.suggested_replacement.is_none() {
        return false;
    }
    match f.applicability {
        Some(Applicability::MachineApplicable) => true,
        Some(Applicability::MaybeIncorrect) => {
            policy == FixApplicabilityPolicy::IncludeMaybeIncorrect
        }
        _ => false,
    }
}

fn canonical_rel_key(canon_target: &ContainedPath, canon_root: &CanonicalRoot) -> String {
    canon_target.relative_to(canon_root).map_or_else(
        || normalize_rel_path_unix(&canon_target.as_path().to_string_lossy()),
        |rel| normalize_rel_path_unix(&rel.to_string_lossy()),
    )
}

fn apply_pass(
    findings: &[WorkspaceFinding],
    canon_root: &CanonicalRoot,
    applicability: FixApplicabilityPolicy,
    execution: FixExecutionMode,
    stage: PassStage,
    summary: &mut FixSummary,
    originals: &mut BTreeMap<ContainedPath, FileBackup>,
) -> Result<PassOutcome, ModernizeError> {
    let mut eligible: Vec<&WorkspaceFinding> = Vec::new();
    for f in findings {
        if is_eligible(f, applicability) {
            eligible.push(f);
        } else if stage == PassStage::Initial {
            if f.suggested_replacement.is_some()
                && f.applicability == Some(Applicability::MaybeIncorrect)
            {
                summary.skipped_maybe_incorrect += 1;
            } else {
                summary.skipped_diagnostic_only += 1;
            }
        }
    }

    if eligible.is_empty() {
        return Ok(PassOutcome {
            applied_in_pass: 0,
            deferred_count: 0,
            deferred_files: BTreeSet::new(),
        });
    }

    let mut contained_cache: BTreeMap<&Path, ContainedPath> = BTreeMap::new();
    let mut candidates: Vec<CanonicalCandidate<'_>> = Vec::with_capacity(eligible.len());
    let mut seen_exact: BTreeMap<(ContainedPath, usize, usize, &str), usize> = BTreeMap::new();

    for &f in &eligible {
        let canon_target = if let Some(cached) = contained_cache.get(f.disk_path.as_path()) {
            cached.clone()
        } else {
            let contained = resolve_contained_target(&f.disk_path, canon_root)?;
            contained_cache.insert(f.disk_path.as_path(), contained.clone());
            contained
        };
        let canon_key = canonical_rel_key(&canon_target, canon_root);
        let is_canonical_path = f.disk_path == canon_target.as_path();
        let repl = f.suggested_replacement.as_deref().unwrap_or_default();

        let dedup_key = (
            canon_target.clone(),
            f.byte_range.start,
            f.byte_range.end,
            repl,
        );
        if let Some(&existing_idx) = seen_exact.get(&dedup_key) {
            if let Some(existing) = candidates.get_mut(existing_idx)
                && !existing.is_canonical_path
                && is_canonical_path
            {
                existing.finding = f;
                existing.is_canonical_path = true;
            }
            continue;
        }
        seen_exact.insert(dedup_key, candidates.len());

        candidates.push(CanonicalCandidate {
            finding: f,
            canon_target,
            canon_key,
            is_canonical_path,
        });
    }

    let deferred = compute_rustfix_deferrals(&candidates, |c| (c.finding, c.canon_key.as_str()));

    let mut per_file: BTreeMap<ContainedPath, (String, Vec<&WorkspaceFinding>)> = BTreeMap::new();
    let mut deferred_files = BTreeSet::new();
    let mut deferred_count = 0usize;
    for (cand, &is_deferred) in candidates.into_iter().zip(&deferred) {
        if is_deferred {
            deferred_count += 1;
            deferred_files.insert(cand.canon_target.into_path_buf());
        } else {
            per_file
                .entry(cand.canon_target)
                .or_insert_with(|| (cand.canon_key, Vec::new()))
                .1
                .push(cand.finding);
        }
    }

    let mut applied_in_pass = 0usize;
    for (canon_target, (canon_key, mut edits)) in per_file {
        let raw_bytes = read_bounded_bytes(canon_target.as_path(), MAX_FILE_BYTES)
            .map_err(|e| ModernizeError::bounded_read(canon_target.as_path(), e))?;
        if let Some(backup) = originals.get(&canon_target)
            && raw_bytes != backup.last_written
        {
            return Err(ModernizeError::Workspace(format!(
                "refusing to modify `{}` in follow-up `--fix` pass because its contents changed externally since the previous pass",
                canon_target.as_path().display()
            )));
        }
        let text = std::str::from_utf8(&raw_bytes).map_err(|_| {
            ModernizeError::Usage(format!(
                "refusing to modify non-UTF-8 file `{}`",
                canon_target.as_path().display()
            ))
        })?;

        edits.sort_by(|a, b| {
            a.byte_range
                .start
                .cmp(&b.byte_range.start)
                .then_with(|| a.byte_range.end.cmp(&b.byte_range.end))
        });

        let Some((updated, file_applied)) = apply_sorted_edits(text, &edits)? else {
            continue;
        };

        for f in &edits {
            if f.suggested_replacement.is_some() {
                summary.applied_rules.insert(f.rule_id.clone());
            }
        }
        summary.applied_edits += file_applied;
        *summary.touched_files.entry(canon_key).or_insert(0) += file_applied;
        applied_in_pass += file_applied;
        if matches!(execution, FixExecutionMode::Apply { .. }) {
            let updated_bytes = updated.into_bytes();
            write_file_atomically(canon_target.as_path(), &updated_bytes)?;
            originals
                .entry(canon_target)
                .and_modify(|backup| backup.last_written = updated_bytes.clone())
                .or_insert(FileBackup {
                    original: raw_bytes,
                    last_written: updated_bytes,
                });
        }
    }

    Ok(PassOutcome {
        applied_in_pass,
        deferred_count,
        deferred_files,
    })
}

fn apply_sorted_edits(
    text: &str,
    edits: &[&WorkspaceFinding],
) -> Result<Option<(String, usize)>, ModernizeError> {
    let mut cursor = 0usize;
    let mut out_len = text.len();
    let mut file_applied = 0usize;

    for f in edits {
        let s = f.byte_range.start;
        let e = f.byte_range.end;
        let Some(repl) = f.suggested_replacement.as_deref() else {
            continue;
        };
        if s < cursor
            || s > e
            || e > text.len()
            || !text.is_char_boundary(s)
            || !text.is_char_boundary(e)
        {
            return Err(ModernizeError::Workspace(format!(
                "refusing to apply invalid/overlapping byte range {s}..{e} in `{}`",
                f.rel_path
            )));
        }
        if text.get(s..e) != Some(f.matched_text.as_str()) {
            return Err(ModernizeError::Workspace(format!(
                "file `{}` changed on disk since scan (expected `{}` at {s}..{e})",
                f.rel_path, f.matched_text
            )));
        }
        out_len = out_len.saturating_sub(e - s).saturating_add(repl.len());
        cursor = e;
        file_applied += 1;
    }

    if file_applied == 0 {
        return Ok(None);
    }

    let mut updated = String::with_capacity(out_len);
    let mut pos = 0usize;
    for f in edits {
        let Some(repl) = f.suggested_replacement.as_deref() else {
            continue;
        };
        let s = f.byte_range.start;
        let e = f.byte_range.end;
        if let Some(unchanged) = text.get(pos..s) {
            updated.push_str(unchanged);
        }
        updated.push_str(repl);
        pos = e;
    }
    if let Some(tail) = text.get(pos..) {
        updated.push_str(tail);
    }

    Ok(Some((updated, file_applied)))
}

pub(crate) fn ensure_clean_git_tree(
    ws: &WorkspaceModel,
) -> Result<VerifiedCleanGitTree, ModernizeError> {
    let Some(ref vcs_root) = ws.vcs_root else {
        return Ok(VerifiedCleanGitTree(()));
    };
    if !vcs_root.join(".git").exists() {
        return Ok(VerifiedCleanGitTree(()));
    }
    let cmd_opts = BoundedCommandOptions {
        max_stdout_bytes: GIT_STATUS_MAX_OUTPUT_BYTES,
        max_stderr_bytes: GIT_STATUS_MAX_OUTPUT_BYTES,
        stdout_overflow: OutputOverflow::Truncate,
        stderr_overflow: OutputOverflow::Truncate,
        timeout: DEFAULT_COMMAND_TIMEOUT,
        ..Default::default()
    };
    let output = run_command_bounded(
        "git",
        [
            OsStr::new("--no-optional-locks"),
            OsStr::new("-C"),
            vcs_root.as_os_str(),
            OsStr::new("status"),
            OsStr::new("--porcelain"),
        ],
        &cmd_opts,
    )
    .map_err(|e| {
        ModernizeError::process("failed to run `git status --porcelain` before --fix", e)
    })?;
    if !output.status.success() {
        let stderr = output.stderr_diagnostic(DEFAULT_DIAGNOSTIC_STDERR_BYTES);
        return Err(ModernizeError::Vcs(format!(
            "`git status --porcelain` failed before --fix: {stderr}"
        )));
    }
    if output.stdout_truncated || !output.stdout.is_empty() {
        return Err(ModernizeError::Vcs(
            "refusing to run `--fix` on a dirty Git working tree (commit or stash changes, or pass `--allow-dirty`)"
                .to_string(),
        ));
    }
    Ok(VerifiedCleanGitTree(()))
}

fn resolve_contained_target(
    disk_path: &Path,
    canon_root: &CanonicalRoot,
) -> Result<ContainedPath, ModernizeError> {
    canon_root.contain(disk_path).map_err(|e| {
        ModernizeError::path_containment(
            format!(
                "refusing to modify `{}` because it fails workspace-root containment",
                disk_path.display()
            ),
            e,
        )
    })
}

fn rollback_files(
    canon_root: &CanonicalRoot,
    originals: &BTreeMap<ContainedPath, FileBackup>,
) -> Result<(), RollbackErrors> {
    let mut errors: Vec<ModernizeError> = Vec::new();
    for (orig_target, backup) in originals {
        let verified = match canon_root.contain(orig_target.as_path()) {
            Ok(v) => v,
            Err(e) => {
                errors.push(ModernizeError::path_containment(
                    format!(
                        "failed to verify `{}` before rollback",
                        orig_target.as_path().display()
                    ),
                    e,
                ));
                continue;
            }
        };
        if verified != *orig_target {
            errors.push(ModernizeError::Workspace(format!(
                "refusing to roll back `{}` because target path now resolves to `{}`",
                orig_target.as_path().display(),
                verified.as_path().display()
            )));
            continue;
        }
        let read_limit = MAX_FILE_BYTES.max(backup.last_written.len());
        match read_bounded_bytes(verified.as_path(), read_limit) {
            Ok(current) if current != backup.last_written => {
                errors.push(ModernizeError::Workspace(format!(
                    "refusing to roll back `{}` because its contents changed externally after `--fix` wrote it",
                    orig_target.as_path().display()
                )));
                continue;
            }
            Ok(_) => {}
            Err(BoundedReadError::TooLarge { .. }) => {
                errors.push(ModernizeError::Workspace(format!(
                    "refusing to roll back `{}` because its contents changed externally after `--fix` wrote it",
                    orig_target.as_path().display()
                )));
                continue;
            }
            Err(BoundedReadError::Io(e)) => {
                errors.push(ModernizeError::io(
                    format!(
                        "failed to verify `{}` before rollback",
                        orig_target.as_path().display()
                    ),
                    e,
                ));
                continue;
            }
            Err(e) => {
                errors.push(ModernizeError::bounded_read(orig_target.as_path(), e));
                continue;
            }
        }
        if let Err(err) = write_file_atomically(verified.as_path(), &backup.original) {
            errors.push(err);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(RollbackErrors(errors))
    }
}

fn rollback_and_format<C>(
    canon_root: &CanonicalRoot,
    originals: &BTreeMap<ContainedPath, FileBackup>,
    ctx: C,
    on_ok: impl FnOnce(usize, C) -> ModernizeError,
    on_err: impl FnOnce(usize, C, RollbackErrors) -> ModernizeError,
) -> ModernizeError {
    let count = originals.len();
    match rollback_files(canon_root, originals) {
        Ok(()) => on_ok(count, ctx),
        Err(rb_err) => on_err(count, ctx, rb_err),
    }
}

fn rollback_on_fix_error(
    canon_root: &CanonicalRoot,
    originals: &BTreeMap<ContainedPath, FileBackup>,
    primary: ModernizeError,
) -> ModernizeError {
    if originals.is_empty() {
        return primary;
    }
    rollback_and_format(
        canon_root,
        originals,
        primary,
        |n, p| {
            ModernizeError::Workspace(format!(
                "{} (rolled back {n} modified file(s))",
                crate::format_error_chain(&p)
            ))
        },
        |n, p, rb_err| {
            ModernizeError::Workspace(format!(
                "{}; FAILED to roll back {n} modified file(s): {}",
                crate::format_error_chain(&p),
                crate::format_error_chain(&rb_err)
            ))
        },
    )
}

fn verify_or_rollback(
    ws: &WorkspaceModel,
    canon_root: &CanonicalRoot,
    file_manifests: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    originals: &BTreeMap<ContainedPath, FileBackup>,
) -> Result<(), ModernizeError> {
    let mut check_root_ws = false;
    let mut standalone_manifests: BTreeSet<PathBuf> = BTreeSet::new();
    let mut canonical_pkgs: Option<Vec<(PathBuf, usize, &PackageModel)>> = None;

    for modified_path in originals.keys() {
        if let Some(attached) = file_manifests.get(modified_path.as_path())
            && !attached.is_empty()
        {
            for manifest_path in attached {
                match ws
                    .packages
                    .iter()
                    .find(|p| p.manifest_path == *manifest_path)
                {
                    Some(pkg) if !pkg.is_workspace_member => {
                        standalone_manifests.insert(pkg.manifest_path.clone());
                    }
                    _ => check_root_ws = true,
                }
            }
            continue;
        }
        let pkgs = canonical_pkgs.get_or_insert_with(|| {
            ws.packages
                .iter()
                .filter_map(|pkg| {
                    let pkg_can = fs::canonicalize(&pkg.pkg_dir).ok()?;
                    let depth = pkg_can.components().count();
                    Some((pkg_can, depth, pkg))
                })
                .collect()
        });
        let mut best_pkg: Option<(usize, &PackageModel)> = None;
        for (pkg_can, depth, pkg) in pkgs.iter() {
            if modified_path.as_path().starts_with(pkg_can)
                && best_pkg.is_none_or(|(d, _)| *depth > d)
            {
                best_pkg = Some((*depth, *pkg));
            }
        }
        match best_pkg {
            Some((_, pkg)) if !pkg.is_workspace_member => {
                standalone_manifests.insert(pkg.manifest_path.clone());
            }
            _ => check_root_ws = true,
        }
    }

    let mut targets: Vec<(PathBuf, bool)> = Vec::new();
    if check_root_ws || standalone_manifests.is_empty() {
        targets.push((ws.root_manifest_path.clone(), true));
    }
    for manifest in standalone_manifests {
        targets.push((manifest, false));
    }

    let cargo_bin = std::env::var_os("CARGO_MODERNIZE_CARGO_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));

    for (manifest_path, is_workspace) in targets {
        let mut manifest_arg = OsString::from("--manifest-path=");
        manifest_arg.push(&manifest_path);
        let mut cmd_args: Vec<OsString> = vec![OsString::from("check"), manifest_arg];
        if is_workspace {
            cmd_args.push(OsString::from("--workspace"));
        }
        cmd_args.push(OsString::from("--all-targets"));

        let work_dir = manifest_path.parent().unwrap_or(&ws.workspace_root);
        let cmd_opts = BoundedCommandOptions {
            cwd: Some(work_dir),
            rustup_auto_install: RustupAutoInstall::Disable,
            max_stdout_bytes: VERIFY_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
            stdout_overflow: OutputOverflow::Truncate,
            stderr_overflow: OutputOverflow::Truncate,
            timeout: VERIFY_CARGO_CHECK_TIMEOUT,
            ..Default::default()
        };

        let output = match run_command_bounded(&cargo_bin, &cmd_args, &cmd_opts) {
            Ok(out) => out,
            Err(proc_err) => {
                return Err(rollback_and_format(
                    canon_root,
                    originals,
                    proc_err,
                    |n, err| {
                        ModernizeError::process(
                            format!(
                                "failed to run `cargo check` for `--verify` (rolled back {n} modified file(s))"
                            ),
                            err,
                        )
                    },
                    |n, err, rb_err| {
                        ModernizeError::Workspace(format!(
                            "failed to run `cargo check` for `--verify` ({}); FAILED to roll back {n} modified file(s): {}",
                            crate::format_error_chain(&err),
                            crate::format_error_chain(&rb_err)
                        ))
                    },
                ));
            }
        };

        if !output.status.success() {
            let raw_stderr = String::from_utf8_lossy(&output.stderr);
            let tail: Vec<&str> = raw_stderr
                .lines()
                .rev()
                .take(25)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let tail_joined = tail.join("\n");
            let safe_tail = format_stderr_diagnostic(
                tail_joined.as_bytes(),
                output.stderr_truncated,
                DEFAULT_DIAGNOSTIC_STDERR_BYTES,
            );
            let scope_desc = if is_workspace {
                "cargo check --workspace --all-targets".to_string()
            } else {
                format!(
                    "cargo check --manifest-path {} --all-targets",
                    manifest_path.display()
                )
            };
            return Err(rollback_and_format(
                canon_root,
                originals,
                (),
                |n, ()| {
                    ModernizeError::Workspace(format!(
                        "`--verify` failed (`{scope_desc}` exited with {}); rolled back {n} modified file(s):\n{safe_tail}",
                        output.status
                    ))
                },
                |n, (), rb_err| {
                    ModernizeError::Workspace(format!(
                        "`--verify` failed (`{scope_desc}` exited with {}); FAILED to roll back {n} modified file(s) ({}):\n{safe_tail}",
                        output.status,
                        crate::format_error_chain(&rb_err)
                    ))
                },
            ));
        }
    }
    Ok(())
}

fn write_fix_summary(
    summary: &FixSummary,
    execution: FixExecutionMode,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let is_dry_run = matches!(execution, FixExecutionMode::DryRun);
    let prefix = if is_dry_run {
        "dry-run: would apply"
    } else {
        "applied"
    };
    if summary.applied_edits == 0 {
        write!(
            out,
            "{}no applicable fixes",
            if is_dry_run { "dry-run: " } else { "" }
        )?;
    } else {
        write!(
            out,
            "{prefix} {} {} across {} {} ({} {})",
            summary.applied_edits,
            if summary.applied_edits == 1 {
                "fix"
            } else {
                "fixes"
            },
            summary.touched_files.len(),
            if summary.touched_files.len() == 1 {
                "file"
            } else {
                "files"
            },
            summary.applied_rules.len(),
            if summary.applied_rules.len() == 1 {
                "rule"
            } else {
                "rules"
            },
        )?;
        if summary.passes_run > 1 {
            write!(out, " in {} passes", summary.passes_run)?;
        }
    }

    let mut skipped_parts = Vec::new();
    if summary.skipped_maybe_incorrect > 0 {
        skipped_parts.push(format!(
            "{} maybe-incorrect (pass --allow-maybe-incorrect)",
            summary.skipped_maybe_incorrect
        ));
    }
    if summary.skipped_diagnostic_only > 0 {
        skipped_parts.push(format!(
            "{} diagnostic-only",
            summary.skipped_diagnostic_only
        ));
    }
    if !skipped_parts.is_empty() {
        write!(out, "; skipped {}", skipped_parts.join(", "))?;
    }
    if summary.remaining_deferred > 0 {
        write!(
            out,
            "; {} deferred overlapping {} remaining",
            summary.remaining_deferred,
            if summary.remaining_deferred == 1 {
                "edit"
            } else {
                "edits"
            }
        )?;
    }
    if summary.verified {
        write!(out, "; verified: cargo check passed")?;
    }
    writeln!(out)?;

    if is_dry_run && !summary.touched_files.is_empty() {
        for (rel_path, count) in &summary.touched_files {
            writeln!(
                out,
                "  {rel_path}: {count} {}",
                if *count == 1 { "fix" } else { "fixes" }
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_modernize_core::{DiscoveryOptions, PathContainmentError};

    fn make_contained(root: &CanonicalRoot, path: &Path) -> ContainedPath {
        root.contain(path).expect("contained path")
    }

    #[cfg(unix)]
    #[test]
    fn resolve_contained_target_rejects_escaping_symlink() {
        use std::os::unix::fs::symlink;

        let base = tempfile::TempDir::new().expect("temp dir");
        let ws = base.path().join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let outside = base.path().join("outside.rs");
        fs::write(&outside, "fn x() {}\n").expect("write outside");
        let link = ws.join("escaped.rs");
        symlink(&outside, &link).expect("symlink");

        let canon_root = CanonicalRoot::try_new(&ws).expect("canon root");
        let err = resolve_contained_target(&link, &canon_root).expect_err("must reject escape");
        let chain = crate::format_error_chain(&err);
        assert!(
            matches!(
                err,
                ModernizeError::PathContainment {
                    source: PathContainmentError::EscapesRoot { .. },
                    ..
                }
            ),
            "expected EscapesRoot, got {err:?}"
        );
        assert!(
            chain.contains("outside workspace root"),
            "unexpected error chain: {chain}"
        );
    }

    #[test]
    fn rollback_on_fix_error_preserves_nested_io_cause_once() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let canon_root = CanonicalRoot::try_new(dir.path()).expect("canon root");
        let file = dir.path().join("a.rs");
        let orig = b"fn old() {}\n".to_vec();
        let written = b"fn new() {}\n".to_vec();
        fs::write(&file, &written).expect("write modified file");

        let mut originals = BTreeMap::new();
        originals.insert(
            make_contained(&canon_root, &file),
            FileBackup {
                original: orig.clone(),
                last_written: written,
            },
        );

        let primary = ModernizeError::io(
            "failed to create temporary file in `src/z_ro`",
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied"),
        );
        let err = rollback_on_fix_error(&canon_root, &originals, primary);
        let msg = crate::format_error_chain(&err);
        assert!(msg.contains("rolled back 1 modified file(s)"), "got: {msg}");
        assert_eq!(
            msg.matches("permission denied").count(),
            1,
            "nested io cause must appear exactly once: {msg}"
        );
        assert_eq!(fs::read(&file).expect("read restored file"), orig);

        let disappearing = dir.path().join("b.rs");
        fs::write(&disappearing, b"written").expect("write b.rs");
        let contained_b = make_contained(&canon_root, &disappearing);
        fs::remove_file(&disappearing).expect("delete b.rs before rollback");

        let mut failing_originals = BTreeMap::new();
        failing_originals.insert(
            contained_b,
            FileBackup {
                original: b"orig".to_vec(),
                last_written: b"written".to_vec(),
            },
        );
        let primary2 = ModernizeError::io(
            "failed to write target",
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "primary denied"),
        );
        let err2 = rollback_on_fix_error(&canon_root, &failing_originals, primary2);
        let msg2 = crate::format_error_chain(&err2);
        assert!(msg2.contains("FAILED to roll back"), "got: {msg2}");
        assert_eq!(msg2.matches("primary denied").count(), 1, "got: {msg2}");
        assert!(
            msg2.contains("failed to verify"),
            "expected rollback verification context in: {msg2}"
        );
        assert!(
            !msg2.ends_with("before rollback"),
            "expected nested rollback cause after context: {msg2}"
        );
    }

    #[test]
    fn rollback_aggregates_all_failures_refuses_external_edit_and_restores_clean_files() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let canon_root = CanonicalRoot::try_new(dir.path()).expect("canon root");

        let edited = dir.path().join("a_external.rs");
        let deleted = dir.path().join("b_deleted.rs");
        let clean = dir.path().join("c_clean.rs");

        fs::write(&edited, b"fixed-a").expect("write a");
        fs::write(&deleted, b"fixed-b").expect("write b");
        fs::write(&clean, b"fixed-c").expect("write c");

        let mut originals = BTreeMap::new();
        originals.insert(
            make_contained(&canon_root, &edited),
            FileBackup {
                original: b"orig-a".to_vec(),
                last_written: b"fixed-a".to_vec(),
            },
        );
        originals.insert(
            make_contained(&canon_root, &deleted),
            FileBackup {
                original: b"orig-b".to_vec(),
                last_written: b"fixed-b".to_vec(),
            },
        );
        originals.insert(
            make_contained(&canon_root, &clean),
            FileBackup {
                original: b"orig-c".to_vec(),
                last_written: b"fixed-c".to_vec(),
            },
        );

        fs::write(&edited, b"external-concurrent-edit").expect("external edit a");
        fs::remove_file(&deleted).expect("remove b");

        let rb_err = rollback_files(&canon_root, &originals).expect_err("must report both errors");
        assert_eq!(rb_err.errors().len(), 2, "must aggregate both errors");
        let rendered = crate::format_error_chain(&rb_err);
        assert!(
            rendered.contains("a_external.rs") && rendered.contains("changed externally"),
            "missing external-edit refusal: {rendered}"
        );
        assert!(
            rendered.contains("b_deleted.rs") && rendered.contains("failed to verify"),
            "missing deleted-file error: {rendered}"
        );
        assert_eq!(
            fs::read(&edited).expect("read a"),
            b"external-concurrent-edit",
            "externally modified file must not be clobbered by rollback"
        );
        assert_eq!(
            fs::read(&clean).expect("read c"),
            b"orig-c",
            "untouched modified file must still be restored"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rollback_refuses_symlink_escape_swap() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        let outside = outer.path().join("secret.rs");
        fs::write(&outside, b"fixed").expect("write outside matching last_written");

        let target = ws.join("lib.rs");
        fs::write(&target, b"fixed").expect("write target");
        let canon_root = CanonicalRoot::try_new(&ws).expect("canon root");
        let contained = make_contained(&canon_root, &target);

        let mut originals = BTreeMap::new();
        originals.insert(
            contained,
            FileBackup {
                original: b"orig".to_vec(),
                last_written: b"fixed".to_vec(),
            },
        );

        fs::remove_file(&target).expect("remove target");
        symlink(&outside, &target).expect("swap with escaping symlink");

        let rb_err = rollback_files(&canon_root, &originals)
            .expect_err("rollback must refuse swapped escaping symlink");
        let rendered = crate::format_error_chain(&rb_err);
        assert!(
            rendered.contains("outside workspace root"),
            "expected containment error: {rendered}"
        );
        assert_eq!(
            fs::read(&outside).expect("read outside"),
            b"fixed",
            "outside file must remain untouched"
        );

        let sibling = ws.join("other.rs");
        fs::write(&sibling, b"fixed").expect("write sibling matching last_written");
        fs::remove_file(&target).expect("remove escaping symlink");
        symlink(&sibling, &target).expect("swap with in-workspace symlink");

        let in_ws_err = rollback_files(&canon_root, &originals)
            .expect_err("rollback must refuse in-workspace symlink redirection");
        let in_ws_rendered = crate::format_error_chain(&in_ws_err);
        assert!(
            in_ws_rendered.contains("now resolves to"),
            "expected redirection error: {in_ws_rendered}"
        );
        assert_eq!(
            fs::read(&sibling).expect("read sibling"),
            b"fixed",
            "in-workspace sibling file must remain untouched"
        );
    }

    #[test]
    fn apply_pass_rejects_file_changed_since_scan_and_rolls_back_earlier_files() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"changed-scan\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir src");
        let a_orig = "pub fn a() -> std::time::Duration { std::time::Duration::from_secs(60) }\n";
        let z_orig = "pub fn z() -> std::time::Duration { std::time::Duration::from_secs(120) }\n";
        fs::write(ws_dir.join("src/lib.rs"), "pub mod a;\npub mod z;\n").expect("write lib.rs");
        fs::write(ws_dir.join("src/a.rs"), a_orig).expect("write a.rs");
        fs::write(ws_dir.join("src/z.rs"), z_orig).expect("write z.rs");

        let catalog = CatalogBundle::builtin().expect("catalog");
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover");
        let cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("config");
        let report = scan_workspace(&ws, catalog, &cfg, &ScanScope::default()).expect("scan");
        assert_eq!(report.findings.len(), 2);

        let z_external =
            "pub fn z() -> std::time::Duration { std::time::Duration::from_secs(180) }\n";
        fs::write(ws_dir.join("src/z.rs"), z_external).expect("mutate z.rs after scan");

        let pkgs = BTreeSet::new();
        let ctx = FixContext {
            ws: &ws,
            catalog,
            config: &cfg,
            packages: &pkgs,
            clippy_index: None,
            since_filter: None,
            applicability: FixApplicabilityPolicy::MachineApplicableOnly,
            execution: FixExecutionMode::Apply {
                dirty_tree: DirtyTreePolicy::AllowDirty,
                verify: VerifyMode::Skip,
            },
            follow_up: FollowUpPasses::SinglePassOnly,
            verified_clean_tree: None,
        };
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        let err = run_fix_mode(
            &ctx,
            &report.findings,
            &report.file_manifests,
            &mut out,
            &mut err_out,
        )
        .expect_err("changed file since scan must fail");
        let msg = crate::format_error_chain(&err);
        assert!(
            msg.contains("changed on disk since scan")
                && msg.contains("rolled back 1 modified file(s)"),
            "unexpected error: {msg}"
        );
        assert_eq!(
            fs::read_to_string(ws_dir.join("src/a.rs")).expect("read a.rs"),
            a_orig,
            "earlier file in pass must be rolled back"
        );
        assert_eq!(
            fs::read_to_string(ws_dir.join("src/z.rs")).expect("read z.rs"),
            z_external,
            "mutated file must remain untouched"
        );
    }

    #[cfg(unix)]
    #[test]
    fn apply_pass_deduplicates_in_workspace_symlink_aliases_by_canonical_path() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"alias-fix\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir src");
        let real_path = ws_dir.join("src/real.rs");
        let alias_path = ws_dir.join("src/alias.rs");
        fs::write(ws_dir.join("src/lib.rs"), "pub mod real;\n").expect("write lib.rs");
        fs::write(
            &real_path,
            "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(120) }\n",
        )
        .expect("write real.rs");
        symlink(&real_path, &alias_path).expect("symlink alias.rs -> real.rs");

        let catalog = CatalogBundle::builtin().expect("catalog");
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover");
        let cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("config");
        let report = scan_workspace(&ws, catalog, &cfg, &ScanScope::default()).expect("scan");
        assert_eq!(report.findings.len(), 1);

        let mut alias_finding = report.findings[0].clone();
        alias_finding.disk_path = alias_path.clone();
        alias_finding.rel_path = "src/alias.rs".to_string();
        let duplicated = vec![alias_finding, report.findings[0].clone()];

        let pkgs = BTreeSet::new();
        let ctx = FixContext {
            ws: &ws,
            catalog,
            config: &cfg,
            packages: &pkgs,
            clippy_index: None,
            since_filter: None,
            applicability: FixApplicabilityPolicy::MachineApplicableOnly,
            execution: FixExecutionMode::Apply {
                dirty_tree: DirtyTreePolicy::AllowDirty,
                verify: VerifyMode::Skip,
            },
            follow_up: FollowUpPasses::Bounded,
            verified_clean_tree: None,
        };
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        run_fix_mode(
            &ctx,
            &duplicated,
            &report.file_manifests,
            &mut out,
            &mut err_out,
        )
        .expect("aliased findings must deduplicate and apply cleanly");

        let summary = String::from_utf8(out).expect("utf8");
        assert_eq!(
            summary.trim(),
            "applied 1 fix across 1 file (1 rule)",
            "aliased findings must deduplicate in Pass 1 without deferred follow-up passes"
        );
        assert!(
            fs::symlink_metadata(&alias_path)
                .expect("lstat alias")
                .file_type()
                .is_symlink(),
            "in-workspace symlink must remain a symlink"
        );
        assert!(
            fs::read_to_string(&real_path)
                .expect("read real.rs")
                .contains("Duration::from_mins(2)")
        );
    }

    #[test]
    fn follow_up_pass_worker_panic_rolls_back_pass1_edits() {
        use cargo_modernize_core::TEST_PANIC_RULE_ID;

        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"pass2-panic\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir src");
        let orig = r#"use std::time::Duration;

pub fn get_or_default(opt: Option<Duration>) -> Duration {
    let v = match opt {
        Some(v) => v,
        None => return Duration::from_secs(300),
    };
    v
}

pub fn trigger_modernize_test_panic() {}
"#;
        let lib_rs = ws_dir.join("src/lib.rs");
        fs::write(&lib_rs, orig).expect("write lib.rs");

        let clean_cat = CatalogBundle::builtin().expect("catalog");
        let panic_cat = clean_cat.clone_with_test_panic_rule();
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover");
        let clean_cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("clean config");
        let pass1_report =
            scan_workspace(&ws, clean_cat, &clean_cfg, &ScanScope::default()).expect("scan");

        let mut panic_enabled = BTreeSet::new();
        panic_enabled.insert(TEST_PANIC_RULE_ID.to_string());
        let panic_cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            panic_enabled,
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("panic config");

        let pkgs = BTreeSet::new();
        let ctx = FixContext {
            ws: &ws,
            catalog: &panic_cat,
            config: &panic_cfg,
            packages: &pkgs,
            clippy_index: None,
            since_filter: None,
            applicability: FixApplicabilityPolicy::IncludeMaybeIncorrect,
            execution: FixExecutionMode::Apply {
                dirty_tree: DirtyTreePolicy::AllowDirty,
                verify: VerifyMode::Skip,
            },
            follow_up: FollowUpPasses::Bounded,
            verified_clean_tree: None,
        };
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        let err = run_fix_mode(
            &ctx,
            &pass1_report.findings,
            &pass1_report.file_manifests,
            &mut out,
            &mut err_out,
        )
        .expect_err("Pass 2 worker panic must abort and roll back Pass 1 edits");
        let msg = crate::format_error_chain(&err);
        assert!(
            msg.contains("worker panic") && msg.contains("rolled back 1 modified file(s)"),
            "unexpected error: {msg}"
        );
        assert_eq!(
            fs::read_to_string(&lib_rs).expect("read lib.rs"),
            orig,
            "Pass 1 edit must be rolled back byte-for-byte on Pass 2 worker panic"
        );
    }

    fn stub_edit_finding(
        template: &WorkspaceFinding,
        range: std::ops::Range<usize>,
        matched: &str,
        replacement: Option<&str>,
    ) -> WorkspaceFinding {
        let mut f = template.clone();
        f.byte_range = range;
        f.matched_text = matched.to_string();
        f.suggested_replacement = replacement.map(ToString::to_string);
        f
    }

    #[test]
    fn apply_sorted_edits_handles_adjacent_unicode_growth_shrink_and_rejects_invalid_ranges() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"edit-asm\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir src");
        fs::write(
            ws_dir.join("src/lib.rs"),
            "pub fn d() -> std::time::Duration { std::time::Duration::from_secs(60) }\n",
        )
        .expect("write lib.rs");

        let catalog = CatalogBundle::builtin().expect("catalog");
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover");
        let cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("config");
        let report = scan_workspace(&ws, catalog, &cfg, &ScanScope::default()).expect("scan");
        let template = &report.findings[0];

        let src = "let 🦀 = alpha + beta + café + omega;";
        let alpha_start = src.find("alpha").expect("alpha");
        let alpha_end = alpha_start + "alpha".len();
        let plus_end = alpha_end + " + ".len();
        let beta_end = plus_end + "beta".len();
        let omega_start = src.find("omega").expect("omega");
        let omega_end = omega_start + "omega".len();

        let e1 = stub_edit_finding(template, alpha_start..alpha_end, "alpha", Some("A"));
        let e_ins = stub_edit_finding(template, alpha_end..alpha_end, "", Some("/*ins*/"));
        let e2 = stub_edit_finding(template, alpha_end..plus_end, " + ", Some(" * "));
        let e3 = stub_edit_finding(template, plus_end..beta_end, "beta", Some("LONGER_BETA"));
        let e4 = stub_edit_finding(template, omega_start..omega_end, "omega", Some("Ω"));
        let edits = [&e1, &e_ins, &e2, &e3, &e4];

        let (updated, count) = apply_sorted_edits(src, &edits)
            .expect("valid adjacent and unicode edits must succeed")
            .expect("must apply edits");
        assert_eq!(count, 5);
        assert_eq!(updated, "let 🦀 = A/*ins*/ * LONGER_BETA + café + Ω;");

        let no_repl = stub_edit_finding(template, alpha_start..alpha_end, "alpha", None);
        assert!(
            apply_sorted_edits(src, &[&no_repl])
                .expect("none replacement")
                .is_none()
        );

        let ov1 = stub_edit_finding(template, alpha_start..plus_end, "alpha + ", Some("X"));
        let ov2 = stub_edit_finding(template, alpha_end..beta_end, " + beta", Some("Y"));
        let ov_err = apply_sorted_edits(src, &[&ov1, &ov2]).expect_err("overlap must fail");
        assert!(ov_err.to_string().contains("invalid/overlapping"));

        let crab_start = src.find('🦀').expect("crab");
        let mid_utf8 =
            stub_edit_finding(template, (crab_start + 1)..(crab_start + 2), "", Some("x"));
        let utf8_err = apply_sorted_edits(src, &[&mid_utf8]).expect_err("mid-char must fail");
        assert!(utf8_err.to_string().contains("invalid/overlapping"));

        let mismatch = stub_edit_finding(template, alpha_start..alpha_end, "wrong", Some("A"));
        let mm_err = apply_sorted_edits(src, &[&mismatch]).expect_err("mismatch must fail");
        assert!(mm_err.to_string().contains("changed on disk since scan"));
    }
}
