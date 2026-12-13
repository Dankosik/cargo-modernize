//! Opt-in in-place `--fix` application with workspace-root containment, Git dirty-tree guard,
//! multi-pass non-overlapping edits, atomic writes, and transactional `--verify` rollback.

use cargo_modernize_core::{
    Applicability, CatalogBundle, ClippyMessagesIndex, EffectiveConfig, ModernizeError,
    PostScanFilterOptions, RustMinorVersion, ScanScope, SpanSuggestionSlot, WorkspaceFinding,
    WorkspaceModel, apply_post_scan_filters, compute_rustfix_deferred_indices, scan_workspace,
    write_file_atomically,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_FIX_PASSES: usize = 4;

#[derive(Debug, Clone, Copy)]
pub(crate) struct FixOptions {
    pub allow_maybe_incorrect: bool,
    pub dry_run: bool,
    pub allow_dirty: bool,
    pub verify: bool,
    pub has_limit: bool,
    pub has_diff: bool,
    pub since_filter: Option<RustMinorVersion>,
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

/// Applies eligible replacements from `initial_findings` (and bounded follow-up passes for
/// deferred overlapping edits), then optionally runs `cargo check --workspace --all-targets`
/// and rolls back all modified files if verification fails.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_fix_mode(
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    pkg_set: &BTreeSet<String>,
    clippy_index: Option<&ClippyMessagesIndex>,
    initial_findings: &[WorkspaceFinding],
    initial_file_manifests: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    opts: FixOptions,
    out: &mut impl Write,
) -> Result<(), ModernizeError> {
    if !opts.dry_run && !opts.allow_dirty {
        ensure_clean_git_tree(ws)?;
    }

    let canon_root = fs::canonicalize(&ws.workspace_root).map_err(|e| {
        ModernizeError::io(
            format!(
                "failed to canonicalize workspace root `{}`",
                ws.workspace_root.display()
            ),
            e,
        )
    })?;

    let mut summary = FixSummary::default();
    // Maps each modified canonical path to `(original_bytes, last_written_bytes)` so rollback
    // restores the original contents without silently clobbering concurrent external edits.
    let mut originals: BTreeMap<PathBuf, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    let mut deferred_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut file_manifests = initial_file_manifests.clone();

    // Pass 1 operates directly on the already-filtered `initial_findings`.
    summary.passes_run = 1;
    let pass1 = match apply_pass(
        initial_findings,
        &canon_root,
        opts,
        true,
        &mut summary,
        &mut originals,
    ) {
        Ok(res) => res,
        Err(err) => return Err(rollback_on_fix_error(&originals, err)),
    };
    deferred_files.extend(pass1.deferred_files);
    summary.remaining_deferred = pass1.deferred_count;

    // Follow-up passes (2..=MAX_FIX_PASSES) resolve leaf-first deferred nested edits on only the
    // files that had deferred edits. Skipped in `--dry-run`, `--limit`, `--diff`, when
    // `--clippy-messages` was supplied (Pass 1 shifts byte ranges, making the pre-fix Clippy JSON
    // index stale), or when Pass 1 modified a `Cargo.toml` (which would leave `WorkspaceModel` stale).
    let touched_manifest = originals
        .keys()
        .any(|p| p.file_name().is_some_and(|n| n == "Cargo.toml"));
    if !opts.dry_run
        && !opts.has_limit
        && !opts.has_diff
        && clippy_index.is_none()
        && !touched_manifest
    {
        for pass_num in 2..=MAX_FIX_PASSES {
            if deferred_files.is_empty() {
                break;
            }
            let scope = ScanScope {
                packages: pkg_set.clone(),
                paths: deferred_files.iter().cloned().collect(),
                paths_are_exhaustive: true,
            };
            let mut next_report = match scan_workspace(ws, catalog, config, &scope) {
                Ok(rep) => rep,
                Err(err) => return Err(rollback_on_fix_error(&originals, err)),
            };
            for (path, manifests) in &next_report.file_manifests {
                file_manifests
                    .entry(path.clone())
                    .or_default()
                    .extend(manifests.iter().cloned());
            }
            apply_post_scan_filters(
                &mut next_report,
                ws,
                catalog,
                config,
                &scope,
                PostScanFilterOptions {
                    clippy_index,
                    resolved_diff: None,
                    since_filter: opts.since_filter,
                },
            );
            summary.passes_run = pass_num;
            let pass_res = match apply_pass(
                &next_report.findings,
                &canon_root,
                opts,
                false,
                &mut summary,
                &mut originals,
            ) {
                Ok(res) => res,
                Err(err) => return Err(rollback_on_fix_error(&originals, err)),
            };
            deferred_files = pass_res.deferred_files;
            summary.remaining_deferred = pass_res.deferred_count;
            if pass_res.applied_in_pass == 0 {
                break;
            }
        }
    }

    if opts.verify && !opts.dry_run && !originals.is_empty() {
        verify_or_rollback(ws, &file_manifests, &originals)?;
        summary.verified = true;
    }

    write_fix_summary(&summary, opts, out)
        .map_err(|e| ModernizeError::io("failed to write fix summary to stdout", e))
}

struct PassOutcome {
    applied_in_pass: usize,
    deferred_count: usize,
    deferred_files: BTreeSet<PathBuf>,
}

fn is_eligible(f: &WorkspaceFinding, allow_maybe_incorrect: bool) -> bool {
    if f.suggested_replacement.is_none() {
        return false;
    }
    match f.applicability {
        Some(Applicability::MachineApplicable) => true,
        Some(Applicability::MaybeIncorrect) => allow_maybe_incorrect,
        _ => false,
    }
}

fn apply_pass(
    findings: &[WorkspaceFinding],
    canon_root: &Path,
    opts: FixOptions,
    count_skipped: bool,
    summary: &mut FixSummary,
    originals: &mut BTreeMap<PathBuf, (Vec<u8>, Vec<u8>)>,
) -> Result<PassOutcome, ModernizeError> {
    let mut eligible: Vec<&WorkspaceFinding> = Vec::new();
    for f in findings {
        if is_eligible(f, opts.allow_maybe_incorrect) {
            eligible.push(f);
        } else if count_skipped {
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

    let slots: Vec<SpanSuggestionSlot> = eligible
        .iter()
        .enumerate()
        .map(|(index, f)| SpanSuggestionSlot {
            index,
            rel_path: f.rel_path.clone(),
            byte_range: f.byte_range.clone(),
            applicability: f.applicability.unwrap_or(Applicability::MaybeIncorrect),
        })
        .collect();
    let deferred = compute_rustfix_deferred_indices(&slots);

    let mut per_file: BTreeMap<PathBuf, Vec<&WorkspaceFinding>> = BTreeMap::new();
    let mut deferred_files = BTreeSet::new();
    let mut deferred_count = 0usize;
    for (idx, &f) in eligible.iter().enumerate() {
        if deferred[idx] {
            deferred_count += 1;
            deferred_files.insert(f.disk_path.clone());
        } else {
            per_file.entry(f.disk_path.clone()).or_default().push(f);
        }
    }

    // Validate canonical containment for every target file BEFORE writing anything.
    let mut validated: Vec<(PathBuf, Vec<&WorkspaceFinding>)> = Vec::with_capacity(per_file.len());
    for (disk_path, edits) in per_file {
        let canon_target = resolve_contained_target(&disk_path, canon_root)?;
        validated.push((canon_target, edits));
    }

    let mut applied_in_pass = 0usize;
    for (canon_target, mut edits) in validated {
        let raw_bytes = fs::read(&canon_target).map_err(|e| {
            ModernizeError::io(
                format!("failed to read `{}` for --fix", canon_target.display()),
                e,
            )
        })?;
        // In multi-pass `--fix`, verify a file modified in an earlier pass has not been altered
        // externally before applying another pass (otherwise rollback could clobber external edits).
        if let Some((_, prev_written)) = originals.get(&canon_target)
            && raw_bytes != *prev_written
        {
            return Err(ModernizeError::Workspace(format!(
                "refusing to modify `{}` in follow-up `--fix` pass because its contents changed externally since the previous pass",
                canon_target.display()
            )));
        }
        let text = String::from_utf8(raw_bytes.clone()).map_err(|_| {
            ModernizeError::Usage(format!(
                "refusing to modify non-UTF-8 file `{}`",
                canon_target.display()
            ))
        })?;

        // Sort reverse by byte offset so splicing preserves earlier offsets.
        edits.sort_by(|a, b| {
            b.byte_range
                .start
                .cmp(&a.byte_range.start)
                .then_with(|| b.byte_range.end.cmp(&a.byte_range.end))
        });

        let mut updated = text.clone();
        let mut last_start = usize::MAX;
        let mut file_applied = 0usize;

        for f in &edits {
            let s = f.byte_range.start;
            let e = f.byte_range.end;
            let Some(repl) = f.suggested_replacement.as_deref() else {
                continue;
            };
            if e > last_start
                || s > e
                || e > updated.len()
                || !updated.is_char_boundary(s)
                || !updated.is_char_boundary(e)
            {
                return Err(ModernizeError::Workspace(format!(
                    "refusing to apply invalid/overlapping byte range {s}..{e} in `{}`",
                    f.rel_path
                )));
            }
            if text[s..e] != f.matched_text {
                return Err(ModernizeError::Workspace(format!(
                    "file `{}` changed on disk since scan (expected `{}` at {s}..{e})",
                    f.rel_path, f.matched_text
                )));
            }
            updated.replace_range(s..e, repl);
            last_start = s;
            file_applied += 1;
            summary.applied_edits += 1;
            summary.applied_rules.insert(f.rule_id.clone());
            *summary.touched_files.entry(f.rel_path.clone()).or_insert(0) += 1;
        }

        if file_applied > 0 {
            applied_in_pass += file_applied;
            if !opts.dry_run {
                let updated_bytes = updated.into_bytes();
                write_file_atomically(&canon_target, &updated_bytes)?;
                originals
                    .entry(canon_target)
                    .and_modify(|(_, last_written)| *last_written = updated_bytes.clone())
                    .or_insert((raw_bytes, updated_bytes));
            }
        }
    }

    Ok(PassOutcome {
        applied_in_pass,
        deferred_count,
        deferred_files,
    })
}

fn ensure_clean_git_tree(ws: &WorkspaceModel) -> Result<(), ModernizeError> {
    let Some(ref vcs_root) = ws.vcs_root else {
        return Ok(());
    };
    if !vcs_root.join(".git").exists() {
        return Ok(());
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(vcs_root)
        .args(["status", "--porcelain"])
        .output()
        .map_err(|e| {
            ModernizeError::io("failed to run `git status --porcelain` before --fix", e)
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ModernizeError::Vcs(format!(
            "`git status --porcelain` failed before --fix: {}",
            stderr.trim()
        )));
    }
    if !output.stdout.is_empty() {
        return Err(ModernizeError::Vcs(
            "refusing to run `--fix` on a dirty Git working tree (commit or stash changes, or pass `--allow-dirty`)"
                .to_string(),
        ));
    }
    Ok(())
}

fn resolve_contained_target(
    disk_path: &Path,
    canon_root: &Path,
) -> Result<PathBuf, ModernizeError> {
    let canon_target = fs::canonicalize(disk_path).map_err(|e| {
        ModernizeError::io(
            format!(
                "failed to canonicalize target file `{}`",
                disk_path.display()
            ),
            e,
        )
    })?;
    if !canon_target.starts_with(canon_root) {
        return Err(ModernizeError::Usage(format!(
            "refusing to modify `{}` because canonical path `{}` escapes workspace root `{}`",
            disk_path.display(),
            canon_target.display(),
            canon_root.display()
        )));
    }
    Ok(canon_target)
}

fn rollback_files(originals: &BTreeMap<PathBuf, (Vec<u8>, Vec<u8>)>) -> Result<(), ModernizeError> {
    let mut first_err: Option<ModernizeError> = None;
    for (path, (orig_bytes, expected_written)) in originals {
        match fs::read(path) {
            Ok(current) if current != *expected_written => {
                if first_err.is_none() {
                    first_err = Some(ModernizeError::Workspace(format!(
                        "refusing to roll back `{}` because its contents changed externally after `--fix` wrote it",
                        path.display()
                    )));
                }
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(ModernizeError::io(
                        format!("failed to verify `{}` before rollback", path.display()),
                        e,
                    ));
                }
                continue;
            }
        }
        if let Err(err) = write_file_atomically(path, orig_bytes)
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn rollback_and_format<C>(
    originals: &BTreeMap<PathBuf, (Vec<u8>, Vec<u8>)>,
    ctx: C,
    on_ok: impl FnOnce(usize, C) -> ModernizeError,
    on_err: impl FnOnce(usize, C, ModernizeError) -> ModernizeError,
) -> ModernizeError {
    let count = originals.len();
    match rollback_files(originals) {
        Ok(()) => on_ok(count, ctx),
        Err(rb_err) => on_err(count, ctx, rb_err),
    }
}

fn rollback_on_fix_error(
    originals: &BTreeMap<PathBuf, (Vec<u8>, Vec<u8>)>,
    primary: ModernizeError,
) -> ModernizeError {
    if originals.is_empty() {
        return primary;
    }
    rollback_and_format(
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
    file_manifests: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    originals: &BTreeMap<PathBuf, (Vec<u8>, Vec<u8>)>,
) -> Result<(), ModernizeError> {
    // Verify the root workspace when any workspace-member or root file was touched, AND verify
    // each distinct modified standalone nested crate (`is_workspace_member == false`) separately
    // — including standalone crates that pull in a modified file via `#[path = "..."]` — so
    // `--verify` never reports green without compiling every edited crate.
    let mut check_root_ws = false;
    let mut standalone_manifests: BTreeSet<PathBuf> = BTreeSet::new();
    for modified_path in originals.keys() {
        if let Some(attached) = file_manifests.get(modified_path)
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
        let mut best_pkg: Option<(usize, &cargo_modernize_core::PackageModel)> = None;
        for pkg in &ws.packages {
            let pkg_can = pkg
                .pkg_dir
                .canonicalize()
                .unwrap_or_else(|_| pkg.pkg_dir.clone());
            if modified_path.starts_with(&pkg_can) {
                let depth = pkg_can.components().count();
                if best_pkg.is_none_or(|(d, _)| depth > d) {
                    best_pkg = Some((depth, pkg));
                }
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
        let mut cmd = Command::new(&cargo_bin);
        cmd.env("RUSTUP_AUTO_INSTALL", "0")
            .args(["check", "--manifest-path"])
            .arg(&manifest_path);
        if is_workspace {
            cmd.arg("--workspace");
        }
        cmd.arg("--all-targets");
        let work_dir = manifest_path.parent().unwrap_or(&ws.workspace_root);
        let output = cmd.current_dir(work_dir).output();

        let output = match output {
            Ok(out) => out,
            Err(err) => {
                return Err(rollback_and_format(
                    originals,
                    err,
                    |n, io_err| {
                        ModernizeError::io(
                            format!(
                                "failed to run `cargo check` for `--verify` (rolled back {n} file(s))"
                            ),
                            io_err,
                        )
                    },
                    |n, io_err, rb_err| {
                        ModernizeError::Workspace(format!(
                            "failed to run `cargo check` for `--verify` ({}); FAILED to roll back {n} modified file(s): {}",
                            crate::format_error_chain(&io_err),
                            crate::format_error_chain(&rb_err)
                        ))
                    },
                ));
            }
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let tail: Vec<&str> = stderr
                .lines()
                .rev()
                .take(25)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let scope_desc = if is_workspace {
                "cargo check --workspace --all-targets".to_string()
            } else {
                format!(
                    "cargo check --manifest-path {} --all-targets",
                    manifest_path.display()
                )
            };
            let tail_joined = tail.join("\n");
            return Err(rollback_and_format(
                originals,
                (),
                |n, ()| {
                    ModernizeError::Workspace(format!(
                        "`--verify` failed (`{scope_desc}` exited with {}); rolled back {n} modified file(s):\n{tail_joined}",
                        output.status
                    ))
                },
                |n, (), rb_err| {
                    ModernizeError::Workspace(format!(
                        "`--verify` failed (`{scope_desc}` exited with {}); FAILED to roll back {n} modified file(s) ({}):\n{tail_joined}",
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
    opts: FixOptions,
    out: &mut impl Write,
) -> std::io::Result<()> {
    let prefix = if opts.dry_run {
        "dry-run: would apply"
    } else {
        "applied"
    };
    if summary.applied_edits == 0 {
        write!(
            out,
            "{}no applicable fixes",
            if opts.dry_run { "dry-run: " } else { "" }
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

    if opts.dry_run && !summary.touched_files.is_empty() {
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

    #[cfg(unix)]
    #[test]
    fn resolve_contained_target_rejects_escaping_symlink() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("cm_fix_contain_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let outside = base.join("outside.rs");
        fs::write(&outside, "fn x() {}\n").unwrap();
        let link = ws.join("escaped.rs");
        symlink(&outside, &link).unwrap();

        let canon_ws = fs::canonicalize(&ws).unwrap();
        let err = resolve_contained_target(&link, &canon_ws).unwrap_err();
        assert!(
            err.to_string().contains("escapes workspace root"),
            "unexpected error: {err}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rollback_on_fix_error_preserves_nested_io_cause_once() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let file = dir.path().join("a.rs");
        let orig = b"fn old() {}\n".to_vec();
        let written = b"fn new() {}\n".to_vec();
        fs::write(&file, &written).expect("write modified file");

        let mut originals = BTreeMap::new();
        originals.insert(file.clone(), (orig.clone(), written));

        let primary = ModernizeError::io(
            "failed to create temporary file in `src/z_ro`",
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied"),
        );
        let err = rollback_on_fix_error(&originals, primary);
        let msg = crate::format_error_chain(&err);
        assert!(msg.contains("rolled back 1 modified file(s)"), "got: {msg}");
        assert_eq!(
            msg.matches("permission denied").count(),
            1,
            "nested io cause must appear exactly once: {msg}"
        );
        assert_eq!(fs::read(&file).expect("read restored file"), orig);

        let missing = dir.path().join("missing-dir").join("b.rs");
        let mut failing_originals = BTreeMap::new();
        failing_originals.insert(missing, (b"orig".to_vec(), b"written".to_vec()));
        let primary2 = ModernizeError::io(
            "failed to write target",
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "primary denied"),
        );
        let err2 = rollback_on_fix_error(&failing_originals, primary2);
        let msg2 = crate::format_error_chain(&err2);
        assert!(msg2.contains("FAILED to roll back"), "got: {msg2}");
        assert_eq!(msg2.matches("primary denied").count(), 1, "got: {msg2}");
        assert!(
            msg2.contains("failed to verify"),
            "expected rollback io context in: {msg2}"
        );
        assert!(
            !msg2.ends_with("before rollback"),
            "expected nested rollback io cause after context: {msg2}"
        );
    }
}
