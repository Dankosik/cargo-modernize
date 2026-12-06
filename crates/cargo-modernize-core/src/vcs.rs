//! VCS diff layer (`--diff`, `--diff <rev>`, and `--diff -`): early `ScanScope` file list and
//! line-level unified diff hunk parser supporting `-U0`, `-U3`, Git, and Jujutsu repositories.

use crate::fingerprint::normalize_pkg_rel_path_unix;
use crate::scan_scope::ScanScope;
use crate::workspace::WorkspaceModel;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Line-level change mask for a single file in a diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChangedLines {
    /// Entire file is newly added or untracked.
    All,
    /// Sorted, merged 1-based inclusive line ranges (`start..=end`).
    Ranges(Vec<RangeInclusive<usize>>),
}

impl Default for ChangedLines {
    fn default() -> Self {
        Self::Ranges(Vec::new())
    }
}

impl ChangedLines {
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::All => false,
            Self::Ranges(ranges) => ranges.is_empty(),
        }
    }

    pub(crate) fn intersects(&self, start_line: usize, end_line: usize) -> bool {
        match self {
            Self::All => true,
            Self::Ranges(ranges) => ranges
                .iter()
                .any(|r| *r.start() <= end_line && start_line <= *r.end()),
        }
    }

    pub(crate) fn add_range(&mut self, start: usize, end: usize) {
        if start == 0 || end < start {
            return;
        }
        match self {
            Self::All => {}
            Self::Ranges(ranges) => {
                ranges.push(start..=end);
                ranges.sort_by_key(|r| (*r.start(), *r.end()));
                let mut merged: Vec<RangeInclusive<usize>> = Vec::with_capacity(ranges.len());
                for r in ranges.drain(..) {
                    if let Some(last) = merged.last_mut()
                        && *r.start() <= last.end().saturating_add(1)
                    {
                        let new_end = (*last.end()).max(*r.end());
                        *last = *last.start()..=new_end;
                    } else {
                        merged.push(r);
                    }
                }
                *ranges = merged;
            }
        }
    }

    pub(crate) fn merge_from(&mut self, other: &Self) {
        match other {
            Self::All => *self = Self::All,
            Self::Ranges(rs) => {
                for r in rs {
                    self.add_range(*r.start(), *r.end());
                }
            }
        }
    }
}

/// Specification for `--diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffSpec {
    /// Compare the working tree against the current commit (`HEAD` in Git / `@-` in Jujutsu; bare `--diff`).
    WorkingTree,
    /// Read unified diff from standard input (`--diff -`).
    Stdin(String),
    /// Compare against a Git/Jujutsu revision or range (`--diff <rev>`).
    Revision(String),
}

/// Optional binary overrides for VCS subprocesses.
#[derive(Debug, Clone, Default)]
pub struct VcsOptions {
    pub git_bin: Option<PathBuf>,
    pub jj_bin: Option<PathBuf>,
}

/// Resolved diff context supplying both the early `ScanScope` file list and the post-`keep`
/// line-level filter.
#[derive(Debug, Clone)]
pub struct ResolvedDiff {
    /// Changed lines keyed by normalized workspace-relative `/` path (`rel_path`).
    pub(crate) changed_lines_by_rel_path: BTreeMap<String, ChangedLines>,
    /// Canonical disk paths of existing workspace files with non-empty `ChangedLines`.
    pub(crate) changed_disk_paths: Vec<PathBuf>,
    /// Non-fatal VCS warnings (e.g. Jujutsu `--ignore-working-copy` fallback).
    pub warnings: Vec<String>,
}

impl ResolvedDiff {
    /// Builds the narrowed `ScanScope` combining `-p`, positional `<paths>`, and `--diff` changed files.
    pub fn build_scan_scope(
        &self,
        packages: BTreeSet<String>,
        cli_resolved_paths: &[PathBuf],
    ) -> ScanScope {
        let paths = if cli_resolved_paths.is_empty() {
            self.changed_disk_paths.clone()
        } else {
            self.changed_disk_paths
                .iter()
                .filter(|df| {
                    cli_resolved_paths
                        .iter()
                        .any(|cp| df.starts_with(cp) || df == &cp)
                })
                .cloned()
                .collect()
        };
        ScanScope {
            packages,
            paths,
            paths_are_exhaustive: true,
        }
    }

    /// Checks whether a finding at `(rel_path, start_line..=end_line)` intersects the diff.
    pub(crate) fn matches_finding(
        &self,
        rel_path: &str,
        start_line: usize,
        end_line: usize,
    ) -> bool {
        let norm = normalize_pkg_rel_path_unix(rel_path);
        self.changed_lines_by_rel_path
            .get(&norm)
            .is_some_and(|cl| cl.intersects(start_line, end_line))
    }
}

// ============================================================================
// Unified Diff Parser (`-U0` & `-U3`, `+c` 1-line, `+c,0` pure deletion)
// ============================================================================

#[derive(Debug, Clone, Default)]
struct ParsedFileDiff {
    old_path: Option<String>,
    new_path: Option<String>,
    is_new_file: bool,
    is_deleted_file: bool,
    has_hunks: bool,
    changed_lines: ChangedLines,
}

impl ParsedFileDiff {
    fn effective_path(&self) -> Option<&str> {
        self.new_path.as_deref().or(self.old_path.as_deref())
    }
}

/// Parses a unified diff (`git diff`, `jj diff --git`, or standard unified patch) into per-file
/// changed line sets, excluding unchanged context lines and pure deletions (`+c,0`).
fn parse_unified_diff(diff_text: &str) -> Vec<ParsedFileDiff> {
    parse_unified_diff_checked(diff_text).unwrap_or_default()
}

fn parse_unified_diff_checked(diff_text: &str) -> Result<Vec<ParsedFileDiff>, String> {
    let mut files: Vec<ParsedFileDiff> = Vec::new();
    let mut current: Option<ParsedFileDiff> = None;

    let raw_lines: Vec<&str> = diff_text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let lines: &[&str] = if raw_lines.last() == Some(&"") {
        &raw_lines[..raw_lines.len() - 1]
    } else {
        &raw_lines[..]
    };

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];

        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(prev) = current.take() {
                files.push(prev);
            }
            let (old_p, new_p) = parse_diff_git_header_paths(rest);
            current = Some(ParsedFileDiff {
                old_path: old_p,
                new_path: new_p,
                ..ParsedFileDiff::default()
            });
            i += 1;
            continue;
        }

        if line.starts_with("new file mode ") {
            if let Some(ref mut cur) = current {
                cur.is_new_file = true;
            }
            i += 1;
            continue;
        }

        if line.starts_with("deleted file mode ") {
            if let Some(ref mut cur) = current {
                cur.is_deleted_file = true;
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("rename from ") {
            if let Some(ref mut cur) = current {
                cur.old_path = Some(clean_diff_header_path(rest, ""));
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("rename to ") {
            if let Some(ref mut cur) = current {
                cur.new_path = Some(clean_diff_header_path(rest, ""));
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("--- ") {
            // Standalone unified diff without `diff --git` header: start a new file if current already has hunks.
            if current.as_ref().is_some_and(|c| c.has_hunks)
                && let Some(prev) = current.take()
            {
                files.push(prev);
            }
            let cur = current.get_or_insert_with(ParsedFileDiff::default);
            let p = strip_timestamp_tab(rest);
            if p == "/dev/null" {
                cur.is_new_file = true;
            } else {
                cur.old_path = Some(clean_diff_header_path(p, "a/"));
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("+++ ") {
            let cur = current.get_or_insert_with(ParsedFileDiff::default);
            let p = strip_timestamp_tab(rest);
            if p == "/dev/null" {
                cur.is_deleted_file = true;
            } else {
                cur.new_path = Some(clean_diff_header_path(p, "b/"));
            }
            i += 1;
            continue;
        }

        if line.starts_with("@@ ") {
            let Some((_old_start, old_count, new_start, new_count)) = parse_hunk_header(line)
            else {
                return Err(format!(
                    "malformed unified diff hunk header on line {}: `{line}`",
                    i + 1
                ));
            };
            let cur = current.get_or_insert_with(ParsedFileDiff::default);
            cur.has_hunks = true;
            let mut rem_old = old_count;
            let mut rem_new = new_count;
            let mut curr_new_line = new_start;
            let mut saw_body_line = false;

            i += 1;
            while i < lines.len() && (rem_old > 0 || rem_new > 0) {
                let bline = lines[i];
                if bline.starts_with('\\') {
                    // `\ No newline at end of file`
                    i += 1;
                    continue;
                }
                if bline.starts_with('+') {
                    if rem_new == 0 {
                        break;
                    }
                    saw_body_line = true;
                    cur.changed_lines.add_range(curr_new_line, curr_new_line);
                    curr_new_line += 1;
                    rem_new -= 1;
                    i += 1;
                } else if bline.starts_with('-') {
                    if rem_old == 0 {
                        break;
                    }
                    saw_body_line = true;
                    rem_old -= 1;
                    i += 1;
                } else if bline.starts_with(' ') || (bline.is_empty() && rem_old > 0 && rem_new > 0)
                {
                    if rem_old == 0 || rem_new == 0 {
                        break;
                    }
                    saw_body_line = true;
                    curr_new_line += 1;
                    rem_old -= 1;
                    rem_new -= 1;
                    i += 1;
                } else {
                    break;
                }
            }
            while i < lines.len() && lines[i].starts_with('\\') {
                i += 1;
            }

            // Fallback for header-only `-U0` hunks without body lines; `+c,0` pure deletions remain empty.
            if !saw_body_line && new_count > 0 && new_start > 0 {
                cur.changed_lines
                    .add_range(new_start, new_start + new_count - 1);
            }
            continue;
        }

        i += 1;
    }

    if let Some(prev) = current {
        files.push(prev);
    }

    Ok(files)
}

/// Parses `@@ -a[,b] +c[,d] @@ ...` into `(old_start, old_count, new_start, new_count)`.
///
/// - When `,d` is omitted (`+15`), count is `1` (`15..=15`).
/// - When `,0` is specified (`+15,0`, pure deletion), count is `0` (empty range).
pub(crate) fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ ")?;
    let end_at = rest.find(" @@")?;
    let coords = rest[..end_at].trim();
    let (old_spec, new_spec) = coords.split_once(' ')?;
    let (old_start, old_count) = parse_hunk_range_spec(old_spec.strip_prefix('-')?)?;
    let (new_start, new_count) = parse_hunk_range_spec(new_spec.strip_prefix('+')?)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_hunk_range_spec(spec: &str) -> Option<(usize, usize)> {
    match spec.split_once(',') {
        Some((start_s, count_s)) => Some((start_s.parse().ok()?, count_s.parse().ok()?)),
        None => Some((spec.parse().ok()?, 1)),
    }
}

fn strip_timestamp_tab(s: &str) -> &str {
    s.split('\t').next().unwrap_or(s).trim()
}

fn clean_diff_header_path(raw: &str, prefix_to_strip: &str) -> String {
    let unquoted = unquote_c_escaped_path(raw.trim());
    let stripped = if !prefix_to_strip.is_empty() {
        unquoted
            .strip_prefix(prefix_to_strip)
            .unwrap_or(&unquoted)
            .to_string()
    } else {
        unquoted
    };
    normalize_pkg_rel_path_unix(&stripped)
}

fn parse_diff_git_header_paths(rest: &str) -> (Option<String>, Option<String>) {
    let trimmed = rest.trim();
    if trimmed.starts_with('"')
        && let Some((first, rem)) = take_quoted_token(trimmed)
    {
        let rem = rem.trim();
        let second = if rem.starts_with('"') {
            take_quoted_token(rem).map(|(s, _)| s)
        } else {
            Some(rem.to_string())
        };
        return (
            Some(clean_diff_header_path(&first, "a/")),
            second.map(|s| clean_diff_header_path(&s, "b/")),
        );
    }
    if let Some(a_rest) = trimmed.strip_prefix("a/")
        && let Some((a_part, b_part)) = a_rest.split_once(" b/")
    {
        return (
            Some(normalize_pkg_rel_path_unix(a_part)),
            Some(normalize_pkg_rel_path_unix(b_part)),
        );
    }
    (None, None)
}

fn take_quoted_token(s: &str) -> Option<(String, &str)> {
    let mut chars = s.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some((s[..=idx].to_string(), &s[idx + 1..]));
        }
    }
    None
}

fn unquote_c_escaped_path(s: &str) -> String {
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return s.to_string();
    }
    let inner = &s[1..s.len() - 1];
    let bytes = inner.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                c if (b'0'..=b'7').contains(&c)
                    && i + 3 < bytes.len()
                    && bytes[i + 2..=i + 3]
                        .iter()
                        .all(|b| (b'0'..=b'7').contains(b)) =>
                {
                    let val = u16::from(bytes[i + 1] - b'0') * 64
                        + u16::from(bytes[i + 2] - b'0') * 8
                        + u16::from(bytes[i + 3] - b'0');
                    if let Ok(byte) = u8::try_from(val) {
                        out.push(byte);
                        i += 4;
                    } else {
                        out.push(bytes[i + 1]);
                        i += 2;
                    }
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ============================================================================
// VCS Backend Discovery & Execution (`.jj` priority + `.git` worktree/submodule)
// ============================================================================

#[derive(Debug, Clone)]
enum VcsBackend {
    Jujutsu { vcs_root: PathBuf, jj_bin: PathBuf },
    Git { vcs_root: PathBuf, git_bin: PathBuf },
}

fn discover_vcs_backend(start_dir: &Path, opts: &VcsOptions) -> Result<VcsBackend, String> {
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

    let canon_start = start_dir
        .canonicalize()
        .unwrap_or_else(|_| start_dir.to_path_buf());
    let mut cur: Option<&Path> = Some(canon_start.as_path());

    while let Some(d) = cur {
        let has_jj = d.join(".jj").is_dir();
        // `.git` is a regular file in `git worktree` and submodules, so check `.exists()`.
        let has_git = d.join(".git").exists();

        if has_jj {
            if is_jj_runnable(&jj_bin) {
                return Ok(VcsBackend::Jujutsu {
                    vcs_root: d.to_path_buf(),
                    jj_bin,
                });
            }
            if has_git {
                return Ok(VcsBackend::Git {
                    vcs_root: d.to_path_buf(),
                    git_bin,
                });
            }
            return Err(format!(
                "Jujutsu repository detected at `{}`, but `{}` binary is not available",
                d.display(),
                jj_bin.display()
            ));
        }

        if has_git {
            return Ok(VcsBackend::Git {
                vcs_root: d.to_path_buf(),
                git_bin,
            });
        }

        cur = d.parent();
    }

    Err(format!(
        "`--diff` requires a Git or Jujutsu repository in `{}` or a parent directory (or use `--diff -` to read from stdin)",
        start_dir.display()
    ))
}

fn is_jj_runnable(jj_bin: &Path) -> bool {
    Command::new(jj_bin)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Resolves `--diff`, `--diff <rev>`, or `--diff -` into `ResolvedDiff` (`ScanScope` + line filter).
pub fn resolve_diff(
    ws: &WorkspaceModel,
    spec: &DiffSpec,
    vcs_opts: &VcsOptions,
) -> Result<ResolvedDiff, crate::error::ModernizeError> {
    resolve_diff_inner(ws, spec, vcs_opts).map_err(crate::error::ModernizeError::Vcs)
}

fn resolve_diff_inner(
    ws: &WorkspaceModel,
    spec: &DiffSpec,
    vcs_opts: &VcsOptions,
) -> Result<ResolvedDiff, String> {
    let ws_root_canon = ws
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| ws.workspace_root.clone());

    match spec {
        DiffSpec::Stdin(raw_patch) => {
            let parsed_files = parse_unified_diff_checked(raw_patch)?;
            if !raw_patch.trim().is_empty()
                && parsed_files.is_empty()
                && !looks_like_unified_diff(raw_patch)
            {
                return Err(
                    "stdin for `--diff -` did not contain a valid unified diff patch (expected `diff --git`, `---`/`+++`, or `@@` headers)"
                        .to_string(),
                );
            }
            let vcs_base = ws
                .vcs_root
                .as_deref()
                .and_then(|p| p.canonicalize().ok())
                .unwrap_or_else(|| ws_root_canon.clone());
            Ok(assemble_resolved_diff(
                &ws_root_canon,
                &parsed_files,
                &[],
                |rel_raw| {
                    let cand_ws = ws_root_canon.join(rel_raw);
                    if cand_ws.exists() || vcs_base == ws_root_canon {
                        cand_ws
                    } else {
                        let cand_vcs = vcs_base.join(rel_raw);
                        if cand_vcs.exists() { cand_vcs } else { cand_ws }
                    }
                },
            ))
        }
        DiffSpec::WorkingTree => match discover_vcs_backend(&ws_root_canon, vcs_opts)? {
            VcsBackend::Git { vcs_root, git_bin } => {
                resolve_git_diff(&ws_root_canon, &vcs_root, &git_bin, "HEAD")
            }
            VcsBackend::Jujutsu { vcs_root, jj_bin } => {
                resolve_jj_diff(&ws_root_canon, &vcs_root, &jj_bin, "@-", true)
            }
        },
        DiffSpec::Revision(rev) => {
            let rev_trimmed = rev.trim();
            if rev_trimmed.is_empty() {
                return Err("`--diff` revision must not be empty".to_string());
            }
            if rev_trimmed.starts_with('-') {
                return Err(format!(
                    "invalid `--diff` revision `{rev_trimmed}` (must not start with `-`; use `--diff -` for stdin)"
                ));
            }
            match discover_vcs_backend(&ws_root_canon, vcs_opts)? {
                VcsBackend::Git { vcs_root, git_bin } => {
                    resolve_git_diff(&ws_root_canon, &vcs_root, &git_bin, rev_trimmed)
                }
                VcsBackend::Jujutsu { vcs_root, jj_bin } => {
                    resolve_jj_diff(&ws_root_canon, &vcs_root, &jj_bin, rev_trimmed, false)
                }
            }
        }
    }
}

fn resolve_git_diff(
    ws_root_canon: &Path,
    vcs_root: &Path,
    git_bin: &Path,
    rev: &str,
) -> Result<ResolvedDiff, String> {
    let vcs_root_canon = vcs_root
        .canonicalize()
        .unwrap_or_else(|_| vcs_root.to_path_buf());

    let (diff_target, include_untracked, commit_range_left) = if let Some((left, right)) =
        rev.split_once("...")
    {
        let left_ref = if left.is_empty() { "HEAD" } else { left };
        let right_ref = if right.is_empty() { "HEAD" } else { right };
        verify_git_commit(&vcs_root_canon, git_bin, left_ref)?;
        let right_oid = verify_git_commit(&vcs_root_canon, git_bin, right_ref)?;
        let head_oid = verify_git_commit(&vcs_root_canon, git_bin, "HEAD")?;
        if right_oid != head_oid {
            return Err(format!(
                "`--diff {rev}` right-hand revision `{right_ref}` ({}) does not match checked-out `HEAD` ({}); `--diff` scans files in the current working tree, so check out `{right_ref}` first or pass a base revision like `--diff {left_ref}`",
                &right_oid[..right_oid.len().min(12)],
                &head_oid[..head_oid.len().min(12)],
            ));
        }
        compute_git_merge_base(&vcs_root_canon, git_bin, left_ref, right_ref)?;
        (rev.to_string(), false, Some(left_ref.to_string()))
    } else if let Some((left, right)) = rev.split_once("..") {
        let left_ref = if left.is_empty() { "HEAD" } else { left };
        let right_ref = if right.is_empty() { "HEAD" } else { right };
        verify_git_commit(&vcs_root_canon, git_bin, left_ref)?;
        let right_oid = verify_git_commit(&vcs_root_canon, git_bin, right_ref)?;
        let head_oid = verify_git_commit(&vcs_root_canon, git_bin, "HEAD")?;
        if right_oid != head_oid {
            return Err(format!(
                "`--diff {rev}` right-hand revision `{right_ref}` ({}) does not match checked-out `HEAD` ({}); `--diff` scans files in the current working tree, so check out `{right_ref}` first or pass a base revision like `--diff {left_ref}`",
                &right_oid[..right_oid.len().min(12)],
                &head_oid[..head_oid.len().min(12)],
            ));
        }
        (rev.to_string(), false, Some(left_ref.to_string()))
    } else if rev == "HEAD" {
        verify_git_commit(&vcs_root_canon, git_bin, "HEAD")?;
        ("HEAD".to_string(), true, None)
    } else {
        verify_git_commit(&vcs_root_canon, git_bin, rev)?;
        verify_git_commit(&vcs_root_canon, git_bin, "HEAD")?;
        let base = compute_git_merge_base(&vcs_root_canon, git_bin, rev, "HEAD")?;
        (base, true, None)
    };

    let diff_out = git_no_locks(&vcs_root_canon, git_bin)
        .args([
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-U0",
            &diff_target,
            "--",
        ])
        .output()
        .map_err(|e| format!("failed to run `git diff`: {e}"))?;

    if !diff_out.status.success() {
        let stderr = String::from_utf8_lossy(&diff_out.stderr);
        return Err(format!("`git diff` failed: {}", stderr.trim()));
    }

    let diff_str = String::from_utf8_lossy(&diff_out.stdout);
    let parsed_files = parse_unified_diff(&diff_str);

    // For commit-to-HEAD ranges (`A..HEAD` / `A...HEAD`), line numbers in the diff belong to
    // committed `HEAD`, whereas `--diff` scans files from the working tree on disk. Reject when
    // any diff-touched file also has uncommitted staged/unstaged changes relative to `HEAD`.
    if let Some(left_ref) = commit_range_left
        && !parsed_files.is_empty()
    {
        let dirty_out = git_no_locks(&vcs_root_canon, git_bin)
            .args([
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-only",
                "-z",
                "HEAD",
                "--",
            ])
            .output()
            .map_err(|e| format!("failed to run `git diff --name-only HEAD`: {e}"))?;
        if dirty_out.status.success() {
            let dirty_set: BTreeSet<String> = dirty_out
                .stdout
                .split(|&b| b == 0)
                .filter(|raw| !raw.is_empty())
                .filter_map(|raw| str::from_utf8(raw).ok())
                .map(normalize_pkg_rel_path_unix)
                .collect();
            let conflicting: Vec<String> = parsed_files
                .iter()
                .filter(|pf| !pf.is_deleted_file)
                .filter_map(|pf| pf.effective_path().map(normalize_pkg_rel_path_unix))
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
        let ls_out = git_no_locks(&vcs_root_canon, git_bin)
            .args([
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ])
            .output()
            .map_err(|e| format!("failed to run `git ls-files`: {e}"))?;
        if ls_out.status.success() {
            for raw_entry in ls_out.stdout.split(|&b| b == 0) {
                if !raw_entry.is_empty()
                    && let Ok(rel) = std::str::from_utf8(raw_entry)
                {
                    untracked_vcs_rel.push(normalize_pkg_rel_path_unix(rel));
                }
            }
        }
    }

    Ok(assemble_resolved_diff(
        ws_root_canon,
        &parsed_files,
        &untracked_vcs_rel,
        |rel| vcs_root_canon.join(rel),
    ))
}

fn git_no_locks(vcs_root: &Path, git_bin: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.current_dir(vcs_root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("--no-optional-locks");
    cmd
}

fn looks_like_unified_diff(raw_patch: &str) -> bool {
    raw_patch.lines().any(|line| {
        line.starts_with("diff --git ")
            || line.starts_with("--- ")
            || line.starts_with("+++ ")
            || (line.starts_with("@@ ") && parse_hunk_header(line).is_some())
            || line.starts_with("Binary files ")
    })
}

fn verify_git_commit(vcs_root: &Path, git_bin: &Path, rev: &str) -> Result<String, String> {
    let spec = format!("{rev}^{{commit}}");
    let out = git_no_locks(vcs_root, git_bin)
        .args(["rev-parse", "--verify", "--quiet", &spec])
        .output()
        .map_err(|e| format!("failed to run `git rev-parse`: {e}"))?;
    if !out.status.success() {
        if is_shallow_git_repo(vcs_root, git_bin) {
            return Err(format!(
                "unknown or invalid Git commit revision `{rev}` in `{}` (repository is a shallow clone; use `fetch-depth: 0` in `actions/checkout` or run `git fetch --unshallow`)",
                vcs_root.display()
            ));
        }
        return Err(format!(
            "unknown or invalid Git commit revision `{rev}` in `{}`",
            vcs_root.display()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn is_shallow_git_repo(vcs_root: &Path, git_bin: &Path) -> bool {
    git_no_locks(vcs_root, git_bin)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

fn compute_git_merge_base(
    vcs_root: &Path,
    git_bin: &Path,
    rev_a: &str,
    rev_b: &str,
) -> Result<String, String> {
    let out = git_no_locks(vcs_root, git_bin)
        .args(["merge-base", rev_a, rev_b])
        .output()
        .map_err(|e| format!("failed to run `git merge-base`: {e}"))?;

    if out.status.success() {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !sha.is_empty() {
            return Ok(sha);
        }
    }

    // Never silently fall back to two-dot `git diff <rev>` in a shallow clone.
    if is_shallow_git_repo(vcs_root, git_bin) {
        return Err(format!(
            "cannot compute `git merge-base {rev_a} {rev_b}` in a shallow Git clone; fetch deeper history (e.g. `git fetch --unshallow` or `git fetch --deepen=...`)"
        ));
    }

    let stderr = String::from_utf8_lossy(&out.stderr);
    let detail = stderr.trim();
    if detail.is_empty() {
        Err(format!(
            "no common `merge-base` ancestor found between `{rev_a}` and `{rev_b}`"
        ))
    } else {
        Err(format!("`git merge-base {rev_a} {rev_b}` failed: {detail}"))
    }
}

fn resolve_jj_diff(
    ws_root_canon: &Path,
    vcs_root: &Path,
    jj_bin: &Path,
    rev: &str,
    direct_from_rev: bool,
) -> Result<ResolvedDiff, String> {
    let vcs_root_canon = vcs_root
        .canonicalize()
        .unwrap_or_else(|_| vcs_root.to_path_buf());
    let from_revset = if direct_from_rev {
        rev.to_string()
    } else {
        format!("fork_point({rev} | @)")
    };
    let force_ignore_wc = env::var_os("CARGO_MODERNIZE_JJ_IGNORE_WORKING_COPY")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let run_diff_cmd = |ignore_wc: bool| -> Result<std::process::Output, String> {
        let mut cmd = Command::new(jj_bin);
        cmd.current_dir(&vcs_root_canon)
            .arg("--repository")
            .arg(&vcs_root_canon)
            .arg("--no-pager")
            .arg("--color=never");
        if ignore_wc {
            cmd.arg("--ignore-working-copy");
        }
        cmd.args([
            "diff",
            "--from",
            &from_revset,
            "--to",
            "@",
            "--git",
            "--context",
            "0",
        ]);
        cmd.output()
            .map_err(|e| format!("failed to spawn `{}`: {e}", jj_bin.display()))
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
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("`jj diff` failed: {}", stderr.trim()));
    }

    let diff_str = String::from_utf8_lossy(&out.stdout);
    let parsed_files = parse_unified_diff(&diff_str);

    let mut resolved = assemble_resolved_diff(ws_root_canon, &parsed_files, &[], |rel| {
        vcs_root_canon.join(rel)
    });
    resolved.warnings = jj_warnings;
    Ok(resolved)
}

fn assemble_resolved_diff(
    ws_root_canon: &Path,
    parsed_files: &[ParsedFileDiff],
    untracked_rel_paths: &[String],
    resolve_path: impl Fn(&str) -> PathBuf,
) -> ResolvedDiff {
    let mut changed_lines_by_rel_path: BTreeMap<String, ChangedLines> = BTreeMap::new();
    let mut changed_disk_set: BTreeSet<PathBuf> = BTreeSet::new();

    for pf in parsed_files {
        let Some(rel_raw) = pf.effective_path() else {
            continue;
        };
        let raw_abs = resolve_path(rel_raw);
        let abs = raw_abs.canonicalize().unwrap_or(raw_abs);
        if pf.is_deleted_file || !abs.starts_with(ws_root_canon) {
            continue;
        }
        let file_changes = if pf.is_new_file && !pf.has_hunks {
            ChangedLines::All
        } else {
            pf.changed_lines.clone()
        };
        if file_changes.is_empty() {
            continue;
        }
        if let Ok(ws_rel) = abs.strip_prefix(ws_root_canon) {
            let ws_rel_unix = normalize_pkg_rel_path_unix(&ws_rel.to_string_lossy());
            changed_lines_by_rel_path
                .entry(ws_rel_unix)
                .and_modify(|e| e.merge_from(&file_changes))
                .or_insert(file_changes);
            if abs.is_file() {
                changed_disk_set.insert(abs);
            }
        }
    }

    for unt_rel in untracked_rel_paths {
        let raw_abs = resolve_path(unt_rel);
        let abs = raw_abs.canonicalize().unwrap_or(raw_abs);
        if !abs.starts_with(ws_root_canon) || !abs.is_file() {
            continue;
        }
        if let Ok(ws_rel) = abs.strip_prefix(ws_root_canon) {
            let ws_rel_unix = normalize_pkg_rel_path_unix(&ws_rel.to_string_lossy());
            changed_lines_by_rel_path.insert(ws_rel_unix, ChangedLines::All);
            changed_disk_set.insert(abs);
        }
    }

    ResolvedDiff {
        changed_lines_by_rel_path,
        changed_disk_paths: changed_disk_set.into_iter().collect(),
        warnings: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hunk_headers_including_omitted_count_and_pure_deletions() {
        assert_eq!(
            parse_hunk_header("@@ -10 +15 @@ fn foo()"),
            Some((10, 1, 15, 1))
        );
        assert_eq!(
            parse_hunk_header("@@ -10,2 +15,0 @@ fn foo()"),
            Some((10, 2, 15, 0))
        );
        assert_eq!(parse_hunk_header("@@ -0,0 +1,4 @@"), Some((0, 0, 1, 4)));

        let patch = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -5,2 +5,0 @@
-let removed_1 = 1;
-let removed_2 = 2;
@@ -20 +18 @@
-let old = 1;
+let new = 2;
";
        let files = parse_unified_diff(patch);
        assert_eq!(files.len(), 1);
        let cl = &files[0].changed_lines;
        // Pure deletion `+5,0` must not mark line 5.
        assert!(!cl.intersects(5, 5));
        assert!(!cl.intersects(4, 6));
        // Single-line modification `+18` marks only line 18.
        assert!(cl.intersects(18, 18));
        assert!(!cl.intersects(17, 17));
        assert!(!cl.intersects(19, 19));
    }

    #[test]
    fn context_lines_in_u3_patches_are_not_marked_changed() {
        let patch = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -10,5 +10,5 @@
 let unchanged_before_1 = 1;
 let unchanged_before_2 = 2;
-let old_target = 3;
+let new_target = 4;
 let unchanged_after_1 = 5;
 let unchanged_after_2 = 6;
";
        let files = parse_unified_diff(patch);
        assert_eq!(files.len(), 1);
        let cl = &files[0].changed_lines;
        assert!(!cl.intersects(10, 11));
        assert!(cl.intersects(12, 12));
        assert!(!cl.intersects(13, 14));
    }

    #[test]
    fn unquote_c_escaped_path_handles_octal_utf8_and_non_ascii_safely() {
        assert_eq!(
            unquote_c_escaped_path(r#""src/caf\303\251.rs""#),
            "src/café.rs"
        );
        // Must not panic when `\0..7` is followed by multi-byte UTF-8 rather than 3 octal digits.
        assert_eq!(unquote_c_escaped_path("\"src/\\1🦀.rs\""), "src/1🦀.rs");
        // Octal > 255 (`\777`) falls back without panicking.
        assert_eq!(unquote_c_escaped_path(r#""src/\777.rs""#), "src/777.rs");
    }
}
