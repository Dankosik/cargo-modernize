//! VCS diff layer (`--diff`, `--diff <rev>`, and `--diff -`): early `ScanScope` file list and
//! line-level unified diff hunk parser supporting `-U0`, `-U3`, Git, and Jujutsu repositories.

mod diff_parse;
mod runner;

pub(crate) use self::diff_parse::ChangedLines;
use self::diff_parse::{ParsedFileDiff, looks_like_unified_diff, parse_unified_diff_checked};
use self::runner::{VcsBackend, discover_vcs_backend, resolve_git_diff, resolve_jj_diff};
use crate::fs_util::strip_utf8_bom;
use crate::path_util::{CanonicalRoot, normalize_rel_path_unix};
use crate::scan_scope::ScanScope;
use crate::workspace::WorkspaceModel;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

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
        let cl = if !rel_path.contains('\\')
            && !rel_path.starts_with('/')
            && !rel_path.starts_with("./")
        {
            self.changed_lines_by_rel_path.get(rel_path)
        } else {
            let norm = normalize_rel_path_unix(rel_path);
            self.changed_lines_by_rel_path.get(&norm)
        };
        cl.is_some_and(|cl| cl.intersects(start_line, end_line))
    }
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
    let ws_root = CanonicalRoot::try_new(&ws.workspace_root).map_err(|e| {
        format!(
            "failed to canonicalize workspace root `{}`: {e}",
            ws.workspace_root.display()
        )
    })?;

    match spec {
        DiffSpec::Stdin(raw_patch) => {
            let patch_body = strip_utf8_bom(raw_patch);
            let parsed_files = parse_unified_diff_checked(patch_body)?;
            if !patch_body.trim().is_empty()
                && parsed_files.is_empty()
                && !looks_like_unified_diff(patch_body)
            {
                return Err(
                    "stdin for `--diff -` did not contain a valid unified diff patch (expected `diff --git`, `---`/`+++`, or `@@` headers)"
                        .to_string(),
                );
            }
            let vcs_base = ws
                .vcs_root
                .as_deref()
                .and_then(|p| CanonicalRoot::try_new(p).ok())
                .unwrap_or_else(|| ws_root.clone());
            Ok(assemble_resolved_diff(
                &ws_root,
                &parsed_files,
                &[],
                |rel_raw| {
                    let cand_ws = ws_root.as_path().join(rel_raw);
                    if cand_ws.exists() || vcs_base == ws_root {
                        cand_ws
                    } else {
                        let cand_vcs = vcs_base.as_path().join(rel_raw);
                        if cand_vcs.exists() { cand_vcs } else { cand_ws }
                    }
                },
            ))
        }
        DiffSpec::WorkingTree => match discover_vcs_backend(&ws_root, vcs_opts)? {
            VcsBackend::Git { vcs_root, git_bin } => {
                resolve_git_diff(&ws_root, &vcs_root, &git_bin, "HEAD")
            }
            VcsBackend::Jujutsu { vcs_root, jj_bin } => {
                resolve_jj_diff(&ws_root, &vcs_root, &jj_bin, "@-", true)
            }
        },
        DiffSpec::Revision(rev) => {
            if rev.chars().any(char::is_control) {
                return Err(format!(
                    "invalid `--diff` revision `{rev}`: must not contain control characters"
                ));
            }
            let rev_trimmed = rev.trim();
            if rev_trimmed.is_empty() {
                return Err("`--diff` revision must not be empty".to_string());
            }
            if rev_trimmed.starts_with('-') {
                return Err(format!(
                    "invalid `--diff` revision `{rev_trimmed}` (must not start with `-`; use `--diff -` for stdin)"
                ));
            }
            match discover_vcs_backend(&ws_root, vcs_opts)? {
                VcsBackend::Git { vcs_root, git_bin } => {
                    resolve_git_diff(&ws_root, &vcs_root, &git_bin, rev_trimmed)
                }
                VcsBackend::Jujutsu { vcs_root, jj_bin } => {
                    resolve_jj_diff(&ws_root, &vcs_root, &jj_bin, rev_trimmed, false)
                }
            }
        }
    }
}

fn assemble_resolved_diff(
    ws_root: &CanonicalRoot,
    parsed_files: &[ParsedFileDiff],
    untracked_rel_paths: &[String],
    resolve_path: impl Fn(&str) -> PathBuf,
) -> ResolvedDiff {
    let mut changed_lines_by_rel_path: BTreeMap<String, ChangedLines> = BTreeMap::new();
    let mut changed_disk_set: BTreeSet<PathBuf> = BTreeSet::new();

    let resolve_in_ws = |rel_raw: &str| -> Option<(PathBuf, String)> {
        let raw_abs = resolve_path(rel_raw);
        let contained = ws_root.contain(&raw_abs).ok()?;
        let ws_rel = contained.relative_to(ws_root)?;
        let ws_rel_unix = normalize_rel_path_unix(&ws_rel.to_string_lossy());
        Some((contained.into_path_buf(), ws_rel_unix))
    };

    for pf in parsed_files {
        let Some(rel_raw) = pf.effective_path() else {
            continue;
        };
        if pf.is_deleted_file {
            continue;
        }
        let Some((abs, ws_rel_unix)) = resolve_in_ws(rel_raw) else {
            continue;
        };
        let file_changes = if pf.is_new_file && !pf.has_hunks {
            ChangedLines::All
        } else {
            pf.changed_lines.clone()
        };
        if file_changes.is_empty() {
            continue;
        }
        changed_lines_by_rel_path
            .entry(ws_rel_unix)
            .and_modify(|e| e.merge_from(&file_changes))
            .or_insert(file_changes);
        if abs.is_file() {
            changed_disk_set.insert(abs);
        }
    }

    for unt_rel in untracked_rel_paths {
        let Some((abs, ws_rel_unix)) = resolve_in_ws(unt_rel) else {
            continue;
        };
        if !abs.is_file() {
            continue;
        }
        changed_lines_by_rel_path.insert(ws_rel_unix, ChangedLines::All);
        changed_disk_set.insert(abs);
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
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn assemble_resolved_diff_rejects_escaping_symlinks_and_parent_traversal() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws_dir = outer.path().join("ws");
        let outside_dir = outer.path().join("outside");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let inside = ws_dir.join("src/lib.rs");
        fs::write(&inside, "pub fn ok() {}\n").expect("write inside");
        let secret = outside_dir.join("secret.rs");
        fs::write(&secret, "pub fn secret() {}\n").expect("write secret");
        let escape_link = ws_dir.join("src/escape.rs");
        symlink(&secret, &escape_link).expect("create symlink");

        let patch = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-old
+pub fn ok() {}
diff --git a/src/escape.rs b/src/escape.rs
--- a/src/escape.rs
+++ b/src/escape.rs
@@ -1 +1 @@
-old
+pub fn secret() {}
diff --git a/../outside/secret.rs b/../outside/secret.rs
--- a/../outside/secret.rs
+++ b/../outside/secret.rs
@@ -1 +1 @@
-old
+pub fn secret() {}
";
        let ws_root = CanonicalRoot::try_new(&ws_dir).expect("canonical ws root");
        let parsed = parse_unified_diff_checked(patch).expect("parse patch");
        let resolved =
            assemble_resolved_diff(&ws_root, &parsed, &["src/escape.rs".to_string()], |rel| {
                ws_root.as_path().join(rel)
            });

        assert_eq!(resolved.changed_disk_paths.len(), 1);
        assert!(resolved.matches_finding("src/lib.rs", 1, 1));
        assert!(!resolved.matches_finding("src/escape.rs", 1, 1));
        assert!(!resolved.matches_finding("../outside/secret.rs", 1, 1));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_diff_propagates_malformed_hunk_error_from_git_subprocess() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = tmp.path().join("repo");
        fs::create_dir_all(ws_dir.join(".git")).expect("mkdir .git");
        fs::create_dir_all(ws_dir.join("src")).expect("mkdir src");
        fs::write(
            ws_dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(ws_dir.join("src/lib.rs"), "pub fn ok() {}\n").expect("write lib.rs");

        let fake_git = tmp.path().join("fake-git");
        fs::write(
            &fake_git,
            "#!/bin/sh\ncase \"$*\" in\n  *rev-parse*) echo 0123456789abcdef0123456789abcdef01234567; exit 0 ;;\n  *diff*) printf 'diff --git a/src/lib.rs b/src/lib.rs\\n@@ invalid @@\\n+x\\n'; exit 0 ;;\nesac\nexit 0\n",
        )
        .expect("write fake git");
        let mut perms = fs::metadata(&fake_git).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_git, perms).expect("chmod");

        let ws = WorkspaceModel::discover(&crate::workspace::DiscoveryOptions {
            cwd: Some(ws_dir.clone()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover workspace");

        let err = resolve_diff(
            &ws,
            &DiffSpec::WorkingTree,
            &VcsOptions {
                git_bin: Some(fake_git.clone()),
                jj_bin: None,
            },
        )
        .expect_err("malformed git diff hunk must propagate error");
        assert!(
            err.to_string().contains("malformed unified diff hunk"),
            "unexpected error: {err}"
        );

        let inj_err = resolve_diff(
            &ws,
            &DiffSpec::Revision("HEAD..--all".to_string()),
            &VcsOptions {
                git_bin: Some(fake_git),
                jj_bin: None,
            },
        )
        .expect_err("range right-hand option injection must fail closed");
        assert!(
            inj_err.to_string().contains("must not start with `-`"),
            "unexpected injection error: {inj_err}"
        );
    }

    #[test]
    fn matches_finding_handles_normalized_and_unnormalized_paths() {
        let mut changed_lines_by_rel_path = BTreeMap::new();
        let mut cl = ChangedLines::default();
        cl.add_range(10, 12);
        changed_lines_by_rel_path.insert("crates/a/src/lib.rs".to_string(), cl);
        let diff = ResolvedDiff {
            changed_lines_by_rel_path,
            changed_disk_paths: Vec::new(),
            warnings: Vec::new(),
        };

        for rel in [
            "crates/a/src/lib.rs",
            "crates\\a\\src\\lib.rs",
            "./crates/a/src/lib.rs",
            "/crates/a/src/lib.rs",
            ".\\crates\\a\\src\\lib.rs",
        ] {
            assert!(
                diff.matches_finding(rel, 10, 10),
                "expected match for `{rel}`"
            );
            assert!(
                !diff.matches_finding(rel, 9, 9),
                "unexpected match on untouched line for `{rel}`"
            );
        }
        assert!(!diff.matches_finding("crates/b/src/lib.rs", 10, 10));
    }
}
