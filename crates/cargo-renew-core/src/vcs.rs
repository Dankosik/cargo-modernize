//! VCS diff layer (`--diff <rev>` and `--diff -`), early `ScanScope` provider, `-U0`/`-U3`
//! unified diff hunk parser, and $O(\text{\#rules})$ MSRV/edition delta detector
//! (`design.md §4.6`, `T05`, `Р2-6`).

use crate::catalog::CatalogBundle;
use crate::config::EffectiveConfig;
use crate::fingerprint::normalize_pkg_rel_path_unix;
use crate::inventory::RustMinorVersion;
use crate::scan_scope::{MsrvDeltaNotice, ScanScope};
use crate::syntax_adapter::{RustEdition, Utf8BomText};
use crate::workspace::{
    PackageModel, ToolchainChannel, WorkspaceModel, parse_clippy_msrv_str, parse_rust_toolchain_str,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;
use toml_edit::{DocumentMut, Item, TableLike};

/// Line-level change mask for a single file in a diff (`T05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangedLines {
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
    pub fn is_empty(&self) -> bool {
        match self {
            Self::All => false,
            Self::Ranges(ranges) => ranges.is_empty(),
        }
    }

    pub fn intersects(&self, start_line: usize, end_line: usize) -> bool {
        match self {
            Self::All => true,
            Self::Ranges(ranges) => ranges
                .iter()
                .any(|r| *r.start() <= end_line && start_line <= *r.end()),
        }
    }

    pub fn add_range(&mut self, start: usize, end: usize) {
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

    pub fn merge_from(&mut self, other: &Self) {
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
/// line-level filter (`design.md §4.6`, `T05`).
#[derive(Debug, Clone)]
pub struct ResolvedDiff {
    /// Changed lines keyed by normalized workspace-relative `/` path (`rel_path`).
    pub changed_lines_by_rel_path: BTreeMap<String, ChangedLines>,
    /// Canonical disk paths of existing workspace files with non-empty `ChangedLines`.
    pub changed_disk_paths: Vec<PathBuf>,
    /// MSRV/edition delta notices computed in $O(\text{\#rules})$ when config files changed.
    pub msrv_deltas: Vec<MsrvDeltaNotice>,
    /// Formatted `warning:` lines describing MSRV/edition bumps and unlocked rule counts.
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
    pub fn matches_finding(&self, rel_path: &str, start_line: usize, end_line: usize) -> bool {
        let norm = normalize_pkg_rel_path_unix(rel_path);
        self.changed_lines_by_rel_path
            .get(&norm)
            .is_some_and(|cl| cl.intersects(start_line, end_line))
    }
}

// ============================================================================
// Unified Diff Parser (`-U0` & `-U3`, `+c` 1-line, `+c,0` pure deletion)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum HunkLine {
    Context(String),
    Removed(String),
    Added(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffHunk {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
    lines: Vec<HunkLine>,
}

#[derive(Debug, Clone, Default)]
struct ParsedFileDiff {
    old_path: Option<String>,
    new_path: Option<String>,
    is_new_file: bool,
    is_deleted_file: bool,
    changed_lines: ChangedLines,
    hunks: Vec<DiffHunk>,
}

impl ParsedFileDiff {
    fn effective_path(&self) -> Option<&str> {
        self.new_path.as_deref().or(self.old_path.as_deref())
    }
}

/// Parses a unified diff (`git diff`, `jj diff --git`, or standard unified patch) into per-file records.
fn parse_unified_diff(diff_text: &str) -> Vec<ParsedFileDiff> {
    let mut files: Vec<ParsedFileDiff> = Vec::new();
    let mut current: Option<ParsedFileDiff> = None;

    let raw_lines: Vec<&str> = diff_text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    // Drop trailing empty element created by trailing `\n`.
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
            // Standalone unified diff without `diff --git` header: start a new file if current already has hunks!
            if current.as_ref().is_some_and(|c| !c.hunks.is_empty())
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

        if line.starts_with("@@ ")
            && let Some((old_start, old_count, new_start, new_count)) = parse_hunk_header(line)
        {
            let cur = current.get_or_insert_with(ParsedFileDiff::default);
            let mut rem_old = old_count;
            let mut rem_new = new_count;
            let mut curr_new_line = new_start;
            let mut hunk_lines = Vec::new();
            let mut saw_body_line = false;

            i += 1;
            while i < lines.len() && (rem_old > 0 || rem_new > 0) {
                let bline = lines[i];
                if bline.starts_with('\\') {
                    // `\ No newline at end of file`
                    i += 1;
                    continue;
                }
                if let Some(added) = bline.strip_prefix('+') {
                    if rem_new == 0 {
                        break;
                    }
                    saw_body_line = true;
                    cur.changed_lines.add_range(curr_new_line, curr_new_line);
                    curr_new_line += 1;
                    rem_new -= 1;
                    hunk_lines.push(HunkLine::Added(added.to_string()));
                    i += 1;
                } else if let Some(removed) = bline.strip_prefix('-') {
                    if rem_old == 0 {
                        break;
                    }
                    saw_body_line = true;
                    rem_old -= 1;
                    hunk_lines.push(HunkLine::Removed(removed.to_string()));
                    i += 1;
                } else if let Some(ctx) = bline.strip_prefix(' ') {
                    if rem_old == 0 || rem_new == 0 {
                        break;
                    }
                    saw_body_line = true;
                    curr_new_line += 1;
                    rem_old -= 1;
                    rem_new -= 1;
                    hunk_lines.push(HunkLine::Context(ctx.to_string()));
                    i += 1;
                } else if bline.is_empty() && rem_old > 0 && rem_new > 0 {
                    // Some editors strip the single space on empty context lines in patches.
                    saw_body_line = true;
                    curr_new_line += 1;
                    rem_old -= 1;
                    rem_new -= 1;
                    hunk_lines.push(HunkLine::Context(String::new()));
                    i += 1;
                } else {
                    break;
                }
            }
            // Skip trailing `\ No newline at end of file` immediately after the last hunk line.
            while i < lines.len() && lines[i].starts_with('\\') {
                i += 1;
            }

            // Fallback for header-only `-U0` hunks without body lines:
            // Note that `new_count == 0` (`+c,0` pure deletion) MUST remain empty!
            if !saw_body_line && new_count > 0 && new_start > 0 {
                cur.changed_lines
                    .add_range(new_start, new_start + new_count - 1);
            }

            cur.hunks.push(DiffHunk {
                old_start,
                old_count,
                new_start,
                new_count,
                lines: hunk_lines,
            });
            continue;
        }

        i += 1;
    }

    if let Some(prev) = current {
        files.push(prev);
    }

    files
}

/// Parses `@@ -a[,b] +c[,d] @@ ...` into `(old_start, old_count, new_start, new_count)`.
///
/// - When `,d` is omitted (`+15`), count is `1` (`15..=15`).
/// - When `,0` is specified (`+15,0`, pure deletion), count is `0` (empty range!).
pub fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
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
    // Common non-quoted form: `a/foo bar.rs b/foo bar.rs` -> look for `" b/"` split or quotes.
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
                c if (b'0'..=b'7').contains(&c) && i + 3 < bytes.len() => {
                    let oct = &inner[i + 1..i + 4];
                    if let Ok(val) = u8::from_str_radix(oct, 8) {
                        out.push(val);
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
        .or_else(|| env::var_os("CARGO_RENEW_GIT_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("git"));
    let jj_bin = opts
        .jj_bin
        .clone()
        .or_else(|| env::var_os("CARGO_RENEW_JJ_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("jj"));

    let canon_start = start_dir
        .canonicalize()
        .unwrap_or_else(|_| start_dir.to_path_buf());
    let mut cur: Option<&Path> = Some(canon_start.as_path());

    while let Some(d) = cur {
        let has_jj = d.join(".jj").is_dir();
        // CRITICAL (`T05`, `Р2-6`): `.git` is a regular FILE in `git worktree` and submodules!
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

/// Resolves `--diff <rev>` or `--diff -` into `ResolvedDiff` (`ScanScope` + line filter + MSRV deltas).
pub fn resolve_diff(
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    package_filter: &BTreeSet<String>,
    spec: &DiffSpec,
    vcs_opts: &VcsOptions,
) -> Result<ResolvedDiff, crate::error::RenewError> {
    resolve_diff_inner(ws, catalog, config, package_filter, spec, vcs_opts)
        .map_err(crate::error::RenewError::Vcs)
}

fn resolve_diff_inner(
    ws: &WorkspaceModel,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    package_filter: &BTreeSet<String>,
    spec: &DiffSpec,
    vcs_opts: &VcsOptions,
) -> Result<ResolvedDiff, String> {
    let ws_root_canon = ws
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| ws.workspace_root.clone());

    match spec {
        DiffSpec::Stdin(raw_patch) => resolve_stdin_diff(
            ws,
            &ws_root_canon,
            catalog,
            config,
            package_filter,
            raw_patch,
        ),
        DiffSpec::WorkingTree => {
            let backend = discover_vcs_backend(&ws_root_canon, vcs_opts)?;
            match backend {
                VcsBackend::Git { vcs_root, git_bin } => resolve_git_diff(
                    ws,
                    &ws_root_canon,
                    &vcs_root,
                    &git_bin,
                    "HEAD",
                    catalog,
                    config,
                    package_filter,
                ),
                VcsBackend::Jujutsu { vcs_root, jj_bin } => resolve_jj_diff(
                    ws,
                    &ws_root_canon,
                    &vcs_root,
                    &jj_bin,
                    "@-",
                    true,
                    catalog,
                    config,
                    package_filter,
                ),
            }
        }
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
            let backend = discover_vcs_backend(&ws_root_canon, vcs_opts)?;
            match backend {
                VcsBackend::Git { vcs_root, git_bin } => resolve_git_diff(
                    ws,
                    &ws_root_canon,
                    &vcs_root,
                    &git_bin,
                    rev_trimmed,
                    catalog,
                    config,
                    package_filter,
                ),
                VcsBackend::Jujutsu { vcs_root, jj_bin } => resolve_jj_diff(
                    ws,
                    &ws_root_canon,
                    &vcs_root,
                    &jj_bin,
                    rev_trimmed,
                    false,
                    catalog,
                    config,
                    package_filter,
                ),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_git_diff(
    ws: &WorkspaceModel,
    ws_root_canon: &Path,
    vcs_root: &Path,
    git_bin: &Path,
    rev: &str,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    package_filter: &BTreeSet<String>,
) -> Result<ResolvedDiff, String> {
    let vcs_root_canon = vcs_root
        .canonicalize()
        .unwrap_or_else(|_| vcs_root.to_path_buf());

    let (diff_target, base_commit, include_untracked) =
        if let Some((left, right)) = rev.split_once("...") {
            let left_ref = if left.is_empty() { "HEAD" } else { left };
            let right_ref = if right.is_empty() { "HEAD" } else { right };
            verify_git_commit(&vcs_root_canon, git_bin, left_ref)?;
            verify_git_commit(&vcs_root_canon, git_bin, right_ref)?;
            let base = compute_git_merge_base(&vcs_root_canon, git_bin, left_ref, right_ref)?;
            (rev.to_string(), base, false)
        } else if let Some((left, right)) = rev.split_once("..") {
            let left_ref = if left.is_empty() { "HEAD" } else { left };
            let right_ref = if right.is_empty() { "HEAD" } else { right };
            verify_git_commit(&vcs_root_canon, git_bin, left_ref)?;
            verify_git_commit(&vcs_root_canon, git_bin, right_ref)?;
            (rev.to_string(), left_ref.to_string(), false)
        } else if rev == "HEAD" {
            verify_git_commit(&vcs_root_canon, git_bin, "HEAD")?;
            ("HEAD".to_string(), "HEAD".to_string(), true)
        } else {
            verify_git_commit(&vcs_root_canon, git_bin, rev)?;
            verify_git_commit(&vcs_root_canon, git_bin, "HEAD")?;
            let base = compute_git_merge_base(&vcs_root_canon, git_bin, rev, "HEAD")?;
            (base.clone(), base, true)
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
                if raw_entry.is_empty() {
                    continue;
                }
                if let Ok(rel) = std::str::from_utf8(raw_entry) {
                    untracked_vcs_rel.push(normalize_pkg_rel_path_unix(rel));
                }
            }
        }
    }

    build_resolved_diff_from_vcs(
        ws,
        ws_root_canon,
        &vcs_root_canon,
        &parsed_files,
        &untracked_vcs_rel,
        catalog,
        config,
        package_filter,
        |vcs_rel_unix| git_show_file_at_rev(&vcs_root_canon, git_bin, &base_commit, vcs_rel_unix),
    )
}

fn git_no_locks(vcs_root: &Path, git_bin: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.current_dir(vcs_root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("--no-optional-locks");
    cmd
}

fn verify_git_commit(vcs_root: &Path, git_bin: &Path, rev: &str) -> Result<(), String> {
    let spec = format!("{rev}^{{commit}}");
    let out = git_no_locks(vcs_root, git_bin)
        .args(["rev-parse", "--verify", "--quiet", &spec])
        .output()
        .map_err(|e| format!("failed to run `git rev-parse`: {e}"))?;
    if !out.status.success() {
        let is_shallow = git_no_locks(vcs_root, git_bin)
            .args(["rev-parse", "--is-shallow-repository"])
            .output()
            .is_ok_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true"
            });
        if is_shallow {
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
    Ok(())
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

    // Explicit shallow-clone check (`T05`, `Р2-6`): NEVER silently fall back to two-dot `git diff <rev>`!
    let shallow_out = git_no_locks(vcs_root, git_bin)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .ok();
    let is_shallow = shallow_out
        .as_ref()
        .is_some_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true");

    if is_shallow {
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

fn git_show_file_at_rev(
    vcs_root: &Path,
    git_bin: &Path,
    rev: &str,
    vcs_rel_unix: &str,
) -> Option<String> {
    let spec = format!("{rev}:{vcs_rel_unix}");
    let out = git_no_locks(vcs_root, git_bin)
        .args(["show", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

#[allow(clippy::too_many_arguments)]
fn resolve_jj_diff(
    ws: &WorkspaceModel,
    ws_root_canon: &Path,
    vcs_root: &Path,
    jj_bin: &Path,
    rev: &str,
    direct_from_rev: bool,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    package_filter: &BTreeSet<String>,
) -> Result<ResolvedDiff, String> {
    let vcs_root_canon = vcs_root
        .canonicalize()
        .unwrap_or_else(|_| vcs_root.to_path_buf());
    let from_revset = if direct_from_rev {
        rev.to_string()
    } else {
        format!("fork_point({rev} | @)")
    };
    let force_ignore_wc = env::var_os("CARGO_RENEW_JJ_IGNORE_WORKING_COPY")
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

    let mut used_ignore_wc = force_ignore_wc;
    let mut out = run_diff_cmd(used_ignore_wc)?;
    if !out.status.success() && !used_ignore_wc {
        let stderr_lc = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if stderr_lc.contains("read-only")
            || stderr_lc.contains("permission denied")
            || stderr_lc.contains("working copy")
            || stderr_lc.contains("snapshot")
        {
            let retry = run_diff_cmd(true)?;
            if retry.status.success() {
                used_ignore_wc = true;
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

    build_resolved_diff_from_vcs(
        ws,
        ws_root_canon,
        &vcs_root_canon,
        &parsed_files,
        &[],
        catalog,
        config,
        package_filter,
        |vcs_rel_unix| {
            let mut cmd = Command::new(jj_bin);
            cmd.current_dir(&vcs_root_canon)
                .arg("--repository")
                .arg(&vcs_root_canon)
                .arg("--no-pager")
                .arg("--color=never");
            if used_ignore_wc {
                cmd.arg("--ignore-working-copy");
            }
            cmd.args(["file", "show", "-r", &from_revset, vcs_rel_unix]);
            let show_out = cmd.output().ok()?;
            if !show_out.status.success() {
                return None;
            }
            String::from_utf8(show_out.stdout).ok()
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn build_resolved_diff_from_vcs<F>(
    ws: &WorkspaceModel,
    ws_root_canon: &Path,
    vcs_root_canon: &Path,
    parsed_files: &[ParsedFileDiff],
    untracked_vcs_rel: &[String],
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    package_filter: &BTreeSet<String>,
    mut read_base_file: F,
) -> Result<ResolvedDiff, String>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut changed_lines_by_rel_path: BTreeMap<String, ChangedLines> = BTreeMap::new();
    let mut changed_disk_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut touched_configs: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();

    for pf in parsed_files {
        let Some(vcs_rel) = pf.effective_path() else {
            continue;
        };
        let raw_abs = vcs_root_canon.join(vcs_rel);
        let abs = raw_abs.canonicalize().unwrap_or(raw_abs);

        if is_msrv_relevant_config_file(&abs) {
            let old_src = if pf.is_new_file {
                None
            } else {
                let old_rel = pf.old_path.as_deref().unwrap_or(vcs_rel);
                read_base_file(old_rel)
            };
            touched_configs.insert(abs.clone(), old_src);
        }

        if pf.is_deleted_file || !abs.starts_with(ws_root_canon) {
            continue;
        }

        let file_changes = if pf.is_new_file && pf.hunks.is_empty() {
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

    for unt_rel in untracked_vcs_rel {
        let raw_abs = vcs_root_canon.join(unt_rel);
        let abs = raw_abs.canonicalize().unwrap_or(raw_abs);
        if is_msrv_relevant_config_file(&abs) {
            touched_configs.entry(abs.clone()).or_insert(None);
        }
        if !abs.starts_with(ws_root_canon) || !abs.is_file() {
            continue;
        }
        if let Ok(ws_rel) = abs.strip_prefix(ws_root_canon) {
            let ws_rel_unix = normalize_pkg_rel_path_unix(&ws_rel.to_string_lossy());
            changed_lines_by_rel_path.insert(ws_rel_unix, ChangedLines::All);
            changed_disk_set.insert(abs);
        }
    }

    let ceiling = if ws_root_canon.starts_with(vcs_root_canon) {
        vcs_root_canon
    } else {
        ws_root_canon
    };
    let (msrv_deltas, warnings) = if touched_configs.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        compute_msrv_deltas(
            ws,
            ws_root_canon,
            ceiling,
            &touched_configs,
            catalog,
            config,
            package_filter,
        )
    };

    Ok(ResolvedDiff {
        changed_lines_by_rel_path,
        changed_disk_paths: changed_disk_set.into_iter().collect(),
        msrv_deltas,
        warnings,
    })
}

fn resolve_stdin_diff(
    ws: &WorkspaceModel,
    ws_root_canon: &Path,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    package_filter: &BTreeSet<String>,
    raw_patch: &str,
) -> Result<ResolvedDiff, String> {
    let parsed_files = parse_unified_diff(raw_patch);
    let mut changed_lines_by_rel_path: BTreeMap<String, ChangedLines> = BTreeMap::new();
    let mut changed_disk_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut touched_configs: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();

    let vcs_base = ws
        .vcs_root
        .as_deref()
        .and_then(|p| p.canonicalize().ok())
        .unwrap_or_else(|| ws_root_canon.to_path_buf());

    for pf in &parsed_files {
        let Some(rel_raw) = pf.effective_path() else {
            continue;
        };
        // Resolve relative to `workspace_root` first; if absent and `vcs_base != ws_root_canon`, try `vcs_base`.
        let cand_ws = ws_root_canon.join(rel_raw);
        let raw_abs = if cand_ws.exists() || vcs_base == ws_root_canon {
            cand_ws
        } else {
            let cand_vcs = vcs_base.join(rel_raw);
            if cand_vcs.exists() { cand_vcs } else { cand_ws }
        };
        let abs = raw_abs.canonicalize().unwrap_or(raw_abs);

        if is_msrv_relevant_config_file(&abs) {
            let old_src = if pf.is_new_file {
                None
            } else {
                reconstruct_old_file_from_patch(&abs, pf)
            };
            touched_configs.insert(abs.clone(), old_src);
        }

        if pf.is_deleted_file || !abs.starts_with(ws_root_canon) {
            continue;
        }

        let file_changes = if pf.is_new_file && pf.hunks.is_empty() {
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

    let ceiling = if ws_root_canon.starts_with(&vcs_base) {
        vcs_base.as_path()
    } else {
        ws_root_canon
    };
    let (msrv_deltas, warnings) = if touched_configs.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        compute_msrv_deltas(
            ws,
            ws_root_canon,
            ceiling,
            &touched_configs,
            catalog,
            config,
            package_filter,
        )
    };

    Ok(ResolvedDiff {
        changed_lines_by_rel_path,
        changed_disk_paths: changed_disk_set.into_iter().collect(),
        msrv_deltas,
        warnings,
    })
}

fn is_msrv_relevant_config_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some(
            "Cargo.toml"
                | "clippy.toml"
                | ".clippy.toml"
                | "rust-toolchain.toml"
                | "rust-toolchain"
        )
    )
}

/// Reconstructs the pre-diff contents of a config file for `--diff -`:
/// first attempts exact reverse-application of hunks on the current disk file (preserving TOML
/// section headers like `[workspace.package]` even on `-U0` patches!), falling back to removed `-` lines.
fn reconstruct_old_file_from_patch(disk_path: &Path, pf: &ParsedFileDiff) -> Option<String> {
    if let Ok(current_raw) = fs::read_to_string(disk_path)
        && let Some(reversed) = try_reverse_apply_hunks(&current_raw, &pf.hunks)
    {
        return Some(reversed);
    }
    // Fallback: concatenate context + removed lines across hunks.
    let mut fallback = Vec::new();
    for h in &pf.hunks {
        for hl in &h.lines {
            match hl {
                HunkLine::Context(s) | HunkLine::Removed(s) => fallback.push(s.as_str()),
                HunkLine::Added(_) => {}
            }
        }
    }
    (!fallback.is_empty()).then(|| fallback.join("\n"))
}

fn try_reverse_apply_hunks(current_raw: &str, hunks: &[DiffHunk]) -> Option<String> {
    let raw_lines: Vec<&str> = current_raw
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let new_lines: &[&str] = if raw_lines.last() == Some(&"") {
        &raw_lines[..raw_lines.len() - 1]
    } else {
        &raw_lines[..]
    };

    let mut out: Vec<String> = Vec::with_capacity(new_lines.len());
    let mut new_cursor = 1usize; // 1-based line index into `new_lines`

    for h in hunks {
        let target_new_pos = if h.new_count == 0 {
            // Pure deletion `+c,0` in `-U0` occurred AFTER line `c` in `new_lines`!
            h.new_start.saturating_add(1)
        } else {
            h.new_start
        };
        if target_new_pos < new_cursor || target_new_pos > new_lines.len() + 1 {
            return None;
        }
        while new_cursor < target_new_pos {
            out.push(new_lines[new_cursor - 1].to_string());
            new_cursor += 1;
        }
        // Verify & consume `h.new_count` lines from `new_lines`, while emitting old lines (`Context` + `Removed`).
        let mut consumed_new = 0usize;
        for hl in &h.lines {
            match hl {
                HunkLine::Context(s) => {
                    if new_lines.get(new_cursor - 1).copied() != Some(s.as_str()) {
                        return None;
                    }
                    out.push(s.clone());
                    new_cursor += 1;
                    consumed_new += 1;
                }
                HunkLine::Added(s) => {
                    if new_lines.get(new_cursor - 1).copied() != Some(s.as_str()) {
                        return None;
                    }
                    new_cursor += 1;
                    consumed_new += 1;
                }
                HunkLine::Removed(s) => {
                    out.push(s.clone());
                }
            }
        }
        if consumed_new != h.new_count {
            return None;
        }
    }

    while new_cursor <= new_lines.len() {
        out.push(new_lines[new_cursor - 1].to_string());
        new_cursor += 1;
    }

    out.push(String::new());
    Some(out.join("\n"))
}

// ============================================================================
// $O(\text{\#rules})$ MSRV / Edition Delta Detector (`design.md §4.6`, `T05`)
// ============================================================================

fn compute_msrv_deltas(
    ws: &WorkspaceModel,
    ws_root_canon: &Path,
    ceiling: &Path,
    touched_configs: &BTreeMap<PathBuf, Option<String>>,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
    package_filter: &BTreeSet<String>,
) -> (Vec<MsrvDeltaNotice>, Vec<String>) {
    let read_old_or_disk = |path: &Path| -> Option<String> {
        let can = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        if let Some(entry) = touched_configs.get(&can) {
            return entry.clone();
        }
        fs::read_to_string(&can).ok()
    };

    let old_root_doc: Option<DocumentMut> =
        read_old_or_disk(&ws.root_manifest_path).and_then(|s| parse_toml_doc(&s));
    let old_ws_pkg_tbl = old_root_doc
        .as_ref()
        .and_then(|d| d.get("workspace"))
        .and_then(Item::as_table_like)
        .and_then(|w| w.get("package"))
        .and_then(Item::as_table_like);

    // Group packages sharing identical `(old_msrv, new_msrv, old_edition, new_edition, unlocked_count)`.
    type DeltaKey = (
        Option<RustMinorVersion>,
        RustMinorVersion,
        Option<RustEdition>,
        RustEdition,
        usize,
    );
    let mut grouped: BTreeMap<DeltaKey, Vec<String>> = BTreeMap::new();

    for pkg in &ws.packages {
        if !package_filter.is_empty() && !package_filter.contains(&pkg.name) {
            continue;
        }

        let old_pkg_doc = if pkg.manifest_path == ws.root_manifest_path {
            old_root_doc.clone()
        } else {
            read_old_or_disk(&pkg.manifest_path).and_then(|s| parse_toml_doc(&s))
        };

        let (old_msrv, old_edition) = resolve_old_pkg_msrv_and_edition(
            &pkg.pkg_dir,
            ceiling,
            old_pkg_doc.as_ref(),
            old_ws_pkg_tbl,
            &read_old_or_disk,
        );

        let new_msrv = pkg.basis.version;
        let new_edition = pkg.edition;

        let msrv_raised = old_msrv.is_some_and(|old_v| new_msrv > old_v);
        let edition_raised = old_edition.is_some_and(|old_ed| new_edition > old_ed);

        if !msrv_raised && !edition_raised {
            continue;
        }

        let eff_old_msrv = old_msrv.unwrap_or(new_msrv);
        let eff_old_ed = old_edition.unwrap_or(new_edition);
        let unlocked = count_newly_unlocked_rules(
            pkg,
            eff_old_msrv,
            eff_old_ed,
            new_msrv,
            new_edition,
            catalog,
            config,
        );

        grouped
            .entry((old_msrv, new_msrv, old_edition, new_edition, unlocked))
            .or_default()
            .push(pkg.name.clone());
    }

    let _ = ws_root_canon;
    let mut notices = Vec::new();
    let mut warnings = Vec::new();

    for ((old_msrv, new_msrv, old_edition, new_edition, unlocked_rules_count), mut packages) in
        grouped
    {
        packages.sort();
        packages.dedup();

        let pkg_label = if packages.len() == 1 {
            format!("`{}`", packages[0])
        } else {
            format!(
                "[{}]",
                packages
                    .iter()
                    .map(|p| format!("`{p}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };

        let mut transitions = Vec::new();
        if let Some(ov) = old_msrv
            && new_msrv > ov
        {
            transitions.push(format!("Rust {ov} -> {new_msrv}"));
        }
        if let Some(oed) = old_edition
            && new_edition > oed
        {
            transitions.push(format!("edition {oed} -> {new_edition}"));
        }
        let trans_str = transitions.join(", ");

        let mut rerun_parts = vec!["cargo renew".to_string()];
        if packages.len() != ws.packages.len() {
            for p in &packages {
                rerun_parts.push(format!("-p {p}"));
            }
        }
        if let Some(ov) = old_msrv
            && new_msrv > ov
        {
            let next_since = RustMinorVersion::new(ov.major, ov.minor.saturating_add(1));
            let edition_min = match new_edition {
                RustEdition::Edition2015 => RustMinorVersion::new(1, 0),
                RustEdition::Edition2018 => RustMinorVersion::new(1, 31),
                RustEdition::Edition2021 => RustMinorVersion::new(1, 56),
                RustEdition::Edition2024 => RustMinorVersion::new(1, 85),
            };
            let edition_also_raised = old_edition.is_some_and(|oed| new_edition > oed);
            if !edition_also_raised || edition_min >= next_since {
                rerun_parts.push(format!("--since {next_since}"));
            }
        }
        let rerun_cmd = rerun_parts.join(" ");

        let rule_word = if unlocked_rules_count == 1 {
            "1 catalog rule"
        } else {
            &format!("{unlocked_rules_count} catalog rules")
        };

        warnings.push(format!(
            "MSRV/edition raised for {pkg_label} ({trans_str}): {rule_word} newly unlocked across existing code; run `{rerun_cmd}` for a full package scan"
        ));

        notices.push(MsrvDeltaNotice {
            packages,
            old_msrv,
            new_msrv,
            old_edition,
            new_edition,
            unlocked_rules_count,
        });
    }

    (notices, warnings)
}

fn parse_toml_doc(raw: &str) -> Option<DocumentMut> {
    let bom = Utf8BomText::new(raw);
    bom.body.parse::<DocumentMut>().ok()
}

fn resolve_old_pkg_msrv_and_edition<F>(
    pkg_dir: &Path,
    ceiling: &Path,
    old_pkg_doc: Option<&DocumentMut>,
    old_ws_pkg_tbl: Option<&dyn TableLike>,
    read_old_or_disk: &F,
) -> (Option<RustMinorVersion>, Option<RustEdition>)
where
    F: Fn(&Path) -> Option<String>,
{
    let pkg_tbl = old_pkg_doc
        .and_then(|d| d.get("package"))
        .and_then(Item::as_table_like);

    let old_pkg_rv = pkg_tbl
        .and_then(|pt| old_inherited_str(pt, old_ws_pkg_tbl, "rust-version"))
        .and_then(|s| RustMinorVersion::parse_relaxed(&s));

    let old_edition = pkg_tbl
        .and_then(|pt| old_inherited_str(pt, old_ws_pkg_tbl, "edition"))
        .and_then(|s| s.parse::<RustEdition>().ok())
        .or_else(|| pkg_tbl.map(|_| RustEdition::Edition2015));

    let old_publish_false = pkg_tbl.is_some_and(|pt| {
        if let Some(it) = pt.get("publish") {
            if let Some(b) = it.as_bool() {
                return !b;
            }
            if let Some(arr) = it.as_array() {
                return arr.is_empty();
            }
            if it
                .as_table_like()
                .and_then(|t| t.get("workspace"))
                .and_then(Item::as_bool)
                == Some(true)
                && let Some(ws) = old_ws_pkg_tbl
                && let Some(ws_it) = ws.get("publish")
            {
                if let Some(b) = ws_it.as_bool() {
                    return !b;
                }
                if let Some(arr) = ws_it.as_array() {
                    return arr.is_empty();
                }
            }
        }
        false
    });

    // Walk upward from `pkg_dir` to `ceiling` for old `clippy.toml` / `.clippy.toml`.
    let mut old_clippy_msrv = None;
    let mut cur = Some(pkg_dir);
    while let Some(d) = cur {
        for fname in ["clippy.toml", ".clippy.toml"] {
            if let Some(raw) = read_old_or_disk(&d.join(fname))
                && let Some(ver) = parse_clippy_msrv_str(&raw)
            {
                old_clippy_msrv = Some(ver);
                break;
            }
        }
        if old_clippy_msrv.is_some() || d == ceiling {
            break;
        }
        cur = d.parent();
    }

    // Walk upward from `pkg_dir` to `ceiling` for old `rust-toolchain[.toml]`.
    let mut old_toolchain_num = None;
    let mut cur_tc = Some(pkg_dir);
    while let Some(d) = cur_tc {
        for fname in ["rust-toolchain.toml", "rust-toolchain"] {
            if let Some(raw) = read_old_or_disk(&d.join(fname))
                && let Some(ToolchainChannel::Numeric { version, .. }) =
                    parse_rust_toolchain_str(&raw)
            {
                old_toolchain_num = Some(version);
                break;
            }
        }
        if old_toolchain_num.is_some() || d == ceiling {
            break;
        }
        cur_tc = d.parent();
    }

    let old_msrv = match (old_pkg_rv, old_clippy_msrv) {
        (Some(rv), Some(cm)) => Some(rv.min(cm)),
        (Some(rv), None) => Some(rv),
        (None, Some(cm)) => Some(cm),
        (None, None) if old_publish_false => old_toolchain_num,
        // Also support repos that pin numeric `rust-toolchain.toml` without `rust-version` and bump `rust-version` or `rust-toolchain.toml`:
        (None, None) => old_toolchain_num,
    };

    (old_msrv, old_edition)
}

fn old_inherited_str(
    pkg_tbl: &dyn TableLike,
    ws_pkg_tbl: Option<&dyn TableLike>,
    key: &str,
) -> Option<String> {
    let item = pkg_tbl.get(key)?;
    if let Some(s) = item.as_str() {
        return Some(s.to_string());
    }
    if item
        .as_table_like()
        .and_then(|t| t.get("workspace"))
        .and_then(Item::as_bool)
        == Some(true)
    {
        return ws_pkg_tbl?
            .get(key)
            .and_then(Item::as_str)
            .map(str::to_string);
    }
    None
}

fn count_newly_unlocked_rules(
    pkg: &PackageModel,
    old_msrv: RustMinorVersion,
    old_ed: RustEdition,
    new_msrv: RustMinorVersion,
    new_ed: RustEdition,
    catalog: &CatalogBundle,
    config: &EffectiveConfig,
) -> usize {
    let mut count = 0usize;

    let unlocked_pair = |since: RustMinorVersion, req_ed: Option<RustEdition>| -> bool {
        let now_ok = new_msrv >= since && req_ed.is_none_or(|e| new_ed >= e);
        let was_ok = old_msrv >= since && req_ed.is_none_or(|e| old_ed >= e);
        now_ok && !was_ok
    };

    for r in &catalog.ast_rules {
        let (enabled, _) = config.is_rule_enabled(
            &r.meta.id,
            &r.meta.aliases,
            r.meta.status,
            r.meta.default,
            Some(&pkg.pkg_dir),
        );
        if !enabled {
            continue;
        }
        if !r.meta.targets.is_empty()
            && !pkg.targets.iter().any(|t| r.meta.targets.contains(&t.kind))
        {
            continue;
        }
        if unlocked_pair(r.meta.since, r.meta.edition) {
            count += 1;
        }
    }

    for mr in &catalog.manifest_rules {
        let (enabled, _) = config.is_rule_enabled(
            &mr.id,
            &mr.aliases,
            mr.status,
            mr.default,
            Some(&pkg.pkg_dir),
        );
        if enabled && unlocked_pair(mr.since, mr.edition) {
            count += 1;
        }
    }

    for tr in &catalog.text_rules {
        let (enabled, _) = config.is_rule_enabled(
            &tr.spec.id,
            &tr.spec.aliases,
            tr.spec.status,
            tr.spec.default,
            Some(&pkg.pkg_dir),
        );
        if enabled && unlocked_pair(tr.spec.since, tr.spec.edition) {
            count += 1;
        }
    }

    count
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
        // Pure deletion `+5,0` MUST NOT mark line 5!
        assert!(!cl.intersects(5, 5));
        assert!(!cl.intersects(4, 6));
        // Single-line modification `+18` marks ONLY line 18!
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
    fn reverse_applies_u0_hunks_preserving_toml_headers() {
        let current = "[workspace]\nmembers = [\"a\"]\n\n[workspace.package]\nrust-version = \"1.85\"\nedition = \"2021\"\n";
        let patch = "\
diff --git a/Cargo.toml b/Cargo.toml
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -5 +5 @@
-rust-version = \"1.70\"
+rust-version = \"1.85\"
";
        let files = parse_unified_diff(patch);
        let reversed = try_reverse_apply_hunks(current, &files[0].hunks).unwrap();
        assert_eq!(
            reversed,
            "[workspace]\nmembers = [\"a\"]\n\n[workspace.package]\nrust-version = \"1.70\"\nedition = \"2021\"\n"
        );
    }
}
