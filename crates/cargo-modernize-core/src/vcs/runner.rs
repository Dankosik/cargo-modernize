//! VCS backend discovery, strict ref/revset validation, and bounded Git/Jujutsu execution.

use super::diff_parse::parse_unified_diff_checked;
use super::{ResolvedDiff, VcsOptions, assemble_resolved_diff};
use crate::path_util::{CanonicalRoot, normalize_rel_path_unix};
use crate::process_util::{
    BoundedCommandOptions, BoundedCommandOutput, DEFAULT_COMMAND_TIMEOUT,
    DEFAULT_DIAGNOSTIC_STDERR_BYTES, DEFAULT_MAX_STDERR_BYTES, DEFAULT_MAX_STDOUT_BYTES,
    OutputOverflow, run_command_bounded,
};
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SMALL_VCS_STDOUT_BYTES: usize = 64 * 1024;
const SMALL_VCS_STDERR_BYTES: usize = 64 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub(super) enum VcsBackend {
    Jujutsu {
        vcs_root: CanonicalRoot,
        jj_bin: PathBuf,
    },
    Git {
        vcs_root: CanonicalRoot,
        git_bin: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GitRevisionSpec<'a> {
    Single(&'a str),
    Range {
        left: &'a str,
        right: &'a str,
        is_triple_dot: bool,
    },
}

pub(super) fn validate_git_ref_component(component: &str, full_rev: &str) -> Result<(), String> {
    if component.is_empty() {
        return Err(format!(
            "invalid `--diff` Git revision `{full_rev}`: empty ref component"
        ));
    }
    if component.starts_with('-') {
        return Err(format!(
            "invalid `--diff` Git revision `{full_rev}`: ref component `{component}` must not start with `-`"
        ));
    }
    if component
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "invalid `--diff` Git revision `{full_rev}`: ref component `{component}` contains whitespace or control characters"
        ));
    }
    if component.contains("..") {
        return Err(format!(
            "invalid `--diff` Git revision `{full_rev}`: ref component `{component}` contains nested range syntax"
        ));
    }
    Ok(())
}

pub(super) fn parse_git_revision_spec(rev: &str) -> Result<GitRevisionSpec<'_>, String> {
    if rev.is_empty() {
        return Err("`--diff` revision must not be empty".to_string());
    }
    if rev.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid `--diff` Git revision `{rev}`: must not contain whitespace or control characters"
        ));
    }
    if let Some((left, right)) = rev.split_once("...") {
        if left.contains("..") || right.contains("..") || right.starts_with('.') {
            return Err(format!(
                "invalid `--diff` Git revision range `{rev}`: malformed range operator"
            ));
        }
        if !left.is_empty() {
            validate_git_ref_component(left, rev)?;
        }
        if !right.is_empty() {
            validate_git_ref_component(right, rev)?;
        }
        return Ok(GitRevisionSpec::Range {
            left: if left.is_empty() { "HEAD" } else { left },
            right: if right.is_empty() { "HEAD" } else { right },
            is_triple_dot: true,
        });
    }
    if let Some((left, right)) = rev.split_once("..") {
        if left.contains("..") || right.contains("..") || right.starts_with('.') {
            return Err(format!(
                "invalid `--diff` Git revision range `{rev}`: malformed range operator"
            ));
        }
        if !left.is_empty() {
            validate_git_ref_component(left, rev)?;
        }
        if !right.is_empty() {
            validate_git_ref_component(right, rev)?;
        }
        return Ok(GitRevisionSpec::Range {
            left: if left.is_empty() { "HEAD" } else { left },
            right: if right.is_empty() { "HEAD" } else { right },
            is_triple_dot: false,
        });
    }
    validate_git_ref_component(rev, rev)?;
    Ok(GitRevisionSpec::Single(rev))
}

/// Validates a revision string interpolated into Jujutsu `fork_point(<rev> | @)` revsets.
///
/// Only the zero-argument built-in `trunk()` and plain revision/bookmark/change-id tokens are
/// permitted; revset operators (`|`, `&`, `~`, `:`, `..`), parentheses, quotes, leading `-`,
/// whitespace, and control characters are rejected.
pub(super) fn validate_jj_revision(rev: &str, direct_from_rev: bool) -> Result<(), String> {
    if rev.is_empty() {
        return Err("`--diff` Jujutsu revision must not be empty".to_string());
    }
    if direct_from_rev && rev == "@-" {
        return Ok(());
    }
    if rev == "trunk()" {
        return Ok(());
    }
    if rev.starts_with('-') {
        return Err(format!(
            "invalid `--diff` Jujutsu revision `{rev}`: must not start with `-`"
        ));
    }
    if rev.contains("..") {
        return Err(format!(
            "invalid `--diff` Jujutsu revision `{rev}`: range expressions are not allowed inside `fork_point(...)`"
        ));
    }
    let valid_token = rev
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-' | b'+' | b'@'));
    if !valid_token {
        return Err(format!(
            "invalid `--diff` Jujutsu revision `{rev}`: disallowed revset character or whitespace"
        ));
    }
    Ok(())
}

pub(super) fn discover_vcs_backend(
    start_root: &CanonicalRoot,
    opts: &VcsOptions,
) -> Result<VcsBackend, String> {
    let git_bin = opts
        .git_bin
        .clone()
        .or_else(|| env::var_os("CARGO_MODERNIZE_GIT_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("git"));
    let jj_bin = opts
        .jj_bin
        .clone()
        .or_else(|| env::var_os("CARGO_MODERNIZE_JJ_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("jj"));

    let Some(raw_vcs_root) = crate::workspace::find_vcs_root(start_root.as_path()) else {
        return Err(format!(
            "`--diff` requires a Git or Jujutsu repository in `{}` or a parent directory (or use `--diff -` to read from stdin)",
            start_root.as_path().display()
        ));
    };
    let vcs_root = CanonicalRoot::try_new(&raw_vcs_root).map_err(|e| {
        format!(
            "failed to canonicalize VCS root `{}`: {e}",
            raw_vcs_root.display()
        )
    })?;

    if vcs_root.as_path().join(".jj").is_dir() {
        if is_jj_runnable(&jj_bin) {
            return Ok(VcsBackend::Jujutsu { vcs_root, jj_bin });
        }
        if vcs_root.as_path().join(".git").exists() {
            return Ok(VcsBackend::Git { vcs_root, git_bin });
        }
        return Err(format!(
            "Jujutsu repository detected at `{}`, but `{}` binary is not available",
            vcs_root.as_path().display(),
            jj_bin.display()
        ));
    }

    Ok(VcsBackend::Git { vcs_root, git_bin })
}

fn is_jj_runnable(jj_bin: &Path) -> bool {
    let opts = BoundedCommandOptions {
        max_stdout_bytes: SMALL_VCS_STDOUT_BYTES,
        max_stderr_bytes: SMALL_VCS_STDERR_BYTES,
        stdout_overflow: OutputOverflow::Truncate,
        stderr_overflow: OutputOverflow::Truncate,
        timeout: PROBE_TIMEOUT,
        ..Default::default()
    };
    run_command_bounded(jj_bin, ["--version"], &opts).is_ok_and(|o| o.status.success())
}

fn run_git_bounded(
    vcs_root: &CanonicalRoot,
    git_bin: &Path,
    git_args: &[&str],
    max_stdout_bytes: usize,
) -> Result<BoundedCommandOutput, String> {
    let env = [
        (OsStr::new("GIT_OPTIONAL_LOCKS"), OsStr::new("0")),
        (OsStr::new("GIT_TERMINAL_PROMPT"), OsStr::new("0")),
    ];
    let opts = BoundedCommandOptions {
        cwd: Some(vcs_root.as_path()),
        env: &env,
        max_stdout_bytes,
        max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
        stdout_overflow: OutputOverflow::Reject,
        stderr_overflow: OutputOverflow::Truncate,
        timeout: DEFAULT_COMMAND_TIMEOUT,
        ..Default::default()
    };
    let mut args: Vec<&str> = Vec::with_capacity(git_args.len() + 1);
    args.push("--no-optional-locks");
    args.extend_from_slice(git_args);
    run_command_bounded(git_bin, args, &opts).map_err(|e| format!("failed to run `git`: {e}"))
}

pub(super) fn resolve_git_diff(
    ws_root: &CanonicalRoot,
    vcs_root: &CanonicalRoot,
    git_bin: &Path,
    rev: &str,
) -> Result<ResolvedDiff, String> {
    let parsed_spec = parse_git_revision_spec(rev)?;

    let (diff_target, include_untracked, commit_range_left) = match parsed_spec {
        GitRevisionSpec::Range {
            left,
            right,
            is_triple_dot,
        } => {
            verify_git_commit(vcs_root, git_bin, left)?;
            let right_oid = verify_git_commit(vcs_root, git_bin, right)?;
            let head_oid = verify_git_commit(vcs_root, git_bin, "HEAD")?;
            if right_oid != head_oid {
                return Err(format!(
                    "`--diff {rev}` right-hand revision `{right}` ({}) does not match checked-out `HEAD` ({}); `--diff` scans files in the current working tree, so check out `{right}` first or pass a base revision like `--diff {left}`",
                    &right_oid[..right_oid.floor_char_boundary(12)],
                    &head_oid[..head_oid.floor_char_boundary(12)],
                ));
            }
            if is_triple_dot {
                compute_git_merge_base(vcs_root, git_bin, left, right)?;
            }
            (rev.to_string(), false, Some(left.to_string()))
        }
        GitRevisionSpec::Single("HEAD") => {
            verify_git_commit(vcs_root, git_bin, "HEAD")?;
            ("HEAD".to_string(), true, None)
        }
        GitRevisionSpec::Single(single_rev) => {
            verify_git_commit(vcs_root, git_bin, single_rev)?;
            verify_git_commit(vcs_root, git_bin, "HEAD")?;
            let base = compute_git_merge_base(vcs_root, git_bin, single_rev, "HEAD")?;
            (base, true, None)
        }
    };

    let diff_out = run_git_bounded(
        vcs_root,
        git_bin,
        &[
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-U0",
            "--end-of-options",
            &diff_target,
            "--",
        ],
        DEFAULT_MAX_STDOUT_BYTES,
    )?;

    if !diff_out.status.success() {
        let stderr = diff_out.stderr_diagnostic(DEFAULT_DIAGNOSTIC_STDERR_BYTES);
        return Err(format!("`git diff` failed: {stderr}"));
    }

    let diff_str = String::from_utf8_lossy(&diff_out.stdout);
    let parsed_files = parse_unified_diff_checked(&diff_str)?;

    if let Some(left_ref) = commit_range_left
        && !parsed_files.is_empty()
    {
        let dirty_out = run_git_bounded(
            vcs_root,
            git_bin,
            &[
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-only",
                "-z",
                "--end-of-options",
                "HEAD",
                "--",
            ],
            DEFAULT_MAX_STDOUT_BYTES,
        )?;
        if dirty_out.status.success() {
            let dirty_set: BTreeSet<String> = dirty_out
                .stdout
                .split(|&b| b == 0)
                .filter(|raw| !raw.is_empty())
                .filter_map(|raw| str::from_utf8(raw).ok())
                .map(normalize_rel_path_unix)
                .collect();
            let conflicting: Vec<String> = parsed_files
                .iter()
                .filter(|pf| !pf.is_deleted_file)
                .filter_map(|pf| pf.effective_path().map(normalize_rel_path_unix))
                .filter(|rel| dirty_set.contains(rel.as_str()))
                .collect();
            if !conflicting.is_empty() {
                let preview = conflicting
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = if conflicting.len() > 3 {
                    format!(" (+{} more)", conflicting.len() - 3)
                } else {
                    String::new()
                };
                return Err(format!(
                    "`--diff {rev}` computes line numbers at committed `HEAD`, but the working tree has uncommitted changes in `{preview}`{more}; commit or stash those edits first, or pass `--diff {left_ref}` to diff against the working tree"
                ));
            }
        }
    }

    let mut untracked_vcs_rel: Vec<String> = Vec::new();
    if include_untracked {
        let ls_out = run_git_bounded(
            vcs_root,
            git_bin,
            &[
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ],
            DEFAULT_MAX_STDOUT_BYTES,
        )?;
        if ls_out.status.success() {
            for raw_entry in ls_out.stdout.split(|&b| b == 0) {
                if !raw_entry.is_empty()
                    && let Ok(rel) = std::str::from_utf8(raw_entry)
                {
                    untracked_vcs_rel.push(normalize_rel_path_unix(rel));
                }
            }
        }
    }

    Ok(assemble_resolved_diff(
        ws_root,
        &parsed_files,
        &untracked_vcs_rel,
        |rel| vcs_root.as_path().join(rel),
    ))
}

fn verify_git_commit(
    vcs_root: &CanonicalRoot,
    git_bin: &Path,
    rev: &str,
) -> Result<String, String> {
    validate_git_ref_component(rev, rev)?;
    let spec = format!("{rev}^{{commit}}");
    let out = run_git_bounded(
        vcs_root,
        git_bin,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ],
        SMALL_VCS_STDOUT_BYTES,
    )?;
    if !out.status.success() {
        if is_shallow_git_repo(vcs_root, git_bin) {
            return Err(format!(
                "unknown or invalid Git commit revision `{rev}` in `{}` (repository is a shallow clone; use `fetch-depth: 0` in `actions/checkout` or run `git fetch --unshallow`)",
                vcs_root.as_path().display()
            ));
        }
        return Err(format!(
            "unknown or invalid Git commit revision `{rev}` in `{}`",
            vcs_root.as_path().display()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn is_shallow_git_repo(vcs_root: &CanonicalRoot, git_bin: &Path) -> bool {
    run_git_bounded(
        vcs_root,
        git_bin,
        &["rev-parse", "--is-shallow-repository"],
        SMALL_VCS_STDOUT_BYTES,
    )
    .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

fn compute_git_merge_base(
    vcs_root: &CanonicalRoot,
    git_bin: &Path,
    rev_a: &str,
    rev_b: &str,
) -> Result<String, String> {
    validate_git_ref_component(rev_a, rev_a)?;
    validate_git_ref_component(rev_b, rev_b)?;
    let out = run_git_bounded(
        vcs_root,
        git_bin,
        &["merge-base", "--end-of-options", rev_a, rev_b],
        SMALL_VCS_STDOUT_BYTES,
    )?;

    if out.status.success() {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !sha.is_empty() {
            return Ok(sha);
        }
    }

    if is_shallow_git_repo(vcs_root, git_bin) {
        return Err(format!(
            "cannot compute `git merge-base {rev_a} {rev_b}` in a shallow Git clone; fetch deeper history (e.g. `git fetch --unshallow` or `git fetch --deepen=...`)"
        ));
    }

    let detail = out.stderr_diagnostic(DEFAULT_DIAGNOSTIC_STDERR_BYTES);
    if detail.is_empty() {
        Err(format!(
            "no common `merge-base` ancestor found between `{rev_a}` and `{rev_b}`"
        ))
    } else {
        Err(format!("`git merge-base {rev_a} {rev_b}` failed: {detail}"))
    }
}

pub(super) fn resolve_jj_diff(
    ws_root: &CanonicalRoot,
    vcs_root: &CanonicalRoot,
    jj_bin: &Path,
    rev: &str,
    direct_from_rev: bool,
) -> Result<ResolvedDiff, String> {
    validate_jj_revision(rev, direct_from_rev)?;
    let from_revset = if direct_from_rev {
        rev.to_string()
    } else {
        format!("fork_point({rev} | @)")
    };
    let force_ignore_wc = env::var_os("CARGO_MODERNIZE_JJ_IGNORE_WORKING_COPY")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let run_diff_cmd = |ignore_wc: bool| -> Result<BoundedCommandOutput, String> {
        let mut args: Vec<&OsStr> = Vec::with_capacity(14);
        args.push(OsStr::new("--repository"));
        args.push(vcs_root.as_path().as_os_str());
        args.push(OsStr::new("--no-pager"));
        args.push(OsStr::new("--color=never"));
        if ignore_wc {
            args.push(OsStr::new("--ignore-working-copy"));
        }
        args.push(OsStr::new("diff"));
        args.push(OsStr::new("--from"));
        args.push(OsStr::new(&from_revset));
        args.push(OsStr::new("--to"));
        args.push(OsStr::new("@"));
        args.push(OsStr::new("--git"));
        args.push(OsStr::new("--context"));
        args.push(OsStr::new("0"));

        let opts = BoundedCommandOptions {
            cwd: Some(vcs_root.as_path()),
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
            stdout_overflow: OutputOverflow::Reject,
            stderr_overflow: OutputOverflow::Truncate,
            timeout: DEFAULT_COMMAND_TIMEOUT,
            ..Default::default()
        };
        run_command_bounded(jj_bin, args, &opts)
            .map_err(|e| format!("failed to run `{}`: {e}", jj_bin.display()))
    };

    let mut out = run_diff_cmd(force_ignore_wc)?;
    let mut jj_warnings = Vec::new();
    if !out.status.success() && !force_ignore_wc {
        let stderr_lc = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if stderr_lc.contains("read-only")
            || stderr_lc.contains("permission denied")
            || stderr_lc.contains("working copy")
            || stderr_lc.contains("snapshot")
        {
            let retry = run_diff_cmd(true)?;
            if retry.status.success() {
                jj_warnings.push(
                    "`jj diff` could not snapshot the working copy and fell back to `--ignore-working-copy`; uncommitted working-copy edits may be missing from `--diff`"
                        .to_string(),
                );
                out = retry;
            }
        }
    }

    if !out.status.success() {
        let stderr = out.stderr_diagnostic(DEFAULT_DIAGNOSTIC_STDERR_BYTES);
        return Err(format!("`jj diff` failed: {stderr}"));
    }

    let diff_str = String::from_utf8_lossy(&out.stdout);
    let parsed_files = parse_unified_diff_checked(&diff_str)?;

    let mut resolved = assemble_resolved_diff(ws_root, &parsed_files, &[], |rel| {
        vcs_root.as_path().join(rel)
    });
    resolved.warnings = jj_warnings;
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_git_option_and_control_character_injection_in_refs_and_ranges() {
        assert_eq!(
            parse_git_revision_spec("HEAD~1..HEAD").expect("valid range"),
            GitRevisionSpec::Range {
                left: "HEAD~1",
                right: "HEAD",
                is_triple_dot: false,
            }
        );
        assert_eq!(
            parse_git_revision_spec("origin/main...HEAD").expect("valid triple-dot range"),
            GitRevisionSpec::Range {
                left: "origin/main",
                right: "HEAD",
                is_triple_dot: true,
            }
        );
        assert_eq!(
            parse_git_revision_spec("main").expect("valid single ref"),
            GitRevisionSpec::Single("main")
        );

        for bad in [
            "--all",
            "-n",
            "HEAD..--all",
            "HEAD...--output=/tmp/pwn",
            "--all..HEAD",
            "..--all",
            "HEAD --all",
            "HEAD\n--all",
            "HEAD\0foo",
            "a..b..c",
            "HEAD....HEAD",
        ] {
            assert!(
                parse_git_revision_spec(bad).is_err(),
                "git revision `{bad:?}` must be rejected"
            );
        }
    }

    #[test]
    fn rejects_jj_revset_injection_while_allowing_safe_symbols_and_trunk() {
        for ok in [
            "trunk()",
            "main",
            "origin/main",
            "main@origin",
            "@",
            "@-",
            "@--",
            "kxyzpqrs",
            "v1.2.3",
            "feat/my-branch_1",
        ] {
            assert!(
                validate_jj_revision(ok, false).is_ok(),
                "valid jj revision `{ok}` must be accepted"
            );
        }

        for bad in [
            "-r",
            "--config=foo",
            "main) | all() | (main",
            "main | all()",
            "main & all()",
            "all()",
            "file(src/lib.rs)",
            "main ~ @",
            "main::@",
            "main..@",
            "main @",
            "main\n@",
            "\"main\"",
            "main;id",
        ] {
            assert!(
                validate_jj_revision(bad, false).is_err(),
                "malicious jj revset `{bad:?}` must be rejected"
            );
        }
    }
}
