use cargo_modernize_core::RustMinorVersion;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SPARSE_CONE_DIRS: &[&str] = &[
    "compiler/rustc_feature/src",
    "library/core/src",
    "library/alloc/src",
    "library/std/src",
    "library/proc_macro/src",
    "src/tools/clippy/clippy_utils/src",
    "src/doc/edition-guide",
];

pub(crate) fn validate_git_ref(git_ref: &str) -> Result<(), String> {
    if git_ref.is_empty() {
        return Err("git ref must not be empty".to_string());
    }
    if git_ref.starts_with('-') {
        return Err(format!(
            "invalid git ref `{git_ref}`: leading `-` is rejected"
        ));
    }
    if git_ref.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "invalid git ref `{git_ref}`: whitespace and control characters are rejected"
        ));
    }
    Ok(())
}

pub(crate) fn ensure_sparse_rust_repo(
    cache_dir: &Path,
    required_tags: &[RustMinorVersion],
    need_beta: bool,
) -> Result<(), String> {
    if !cache_dir.join(".git").exists() {
        fs::create_dir_all(cache_dir)
            .map_err(|e| format!("failed to create {}: {e}", cache_dir.display()))?;
        eprintln!(
            "Initializing shallow sparse blobless rust-lang/rust in {} ...",
            cache_dir.display()
        );
        run_git(Some(cache_dir), ["init", "-q"])?;
        run_git(
            Some(cache_dir),
            [
                "remote",
                "add",
                "origin",
                "https://github.com/rust-lang/rust.git",
            ],
        )?;
        run_git(
            Some(cache_dir),
            ["config", "extensions.partialClone", "origin"],
        )?;
    }

    let mut sc_args = vec!["sparse-checkout", "set", "--cone", "--skip-checks", "--"];
    sc_args.extend_from_slice(SPARSE_CONE_DIRS);
    run_git(Some(cache_dir), sc_args)?;

    let existing_tags = git_stdout(cache_dir, ["tag", "-l"])?;
    let existing_set: std::collections::BTreeSet<&str> =
        existing_tags.lines().map(str::trim).collect();

    let mut fetch_specs: Vec<String> = Vec::new();
    for ver in required_tags {
        let tag = ver.full_tag();
        if !existing_set.contains(tag.as_str()) {
            fetch_specs.push(format!("+refs/tags/{tag}:refs/tags/{tag}"));
        }
    }
    if need_beta {
        fetch_specs.push("+refs/heads/beta:refs/remotes/origin/beta".to_string());
    }

    if !fetch_specs.is_empty() {
        eprintln!(
            "Fetching {} shallow ref(s) into {} ...",
            fetch_specs.len(),
            cache_dir.display()
        );
        let mut args: Vec<&str> = vec![
            "fetch",
            "--depth",
            "1",
            "--filter=blob:none",
            "--no-tags",
            "--",
            "origin",
        ];
        for spec in &fetch_specs {
            args.push(spec.as_str());
        }
        run_git(Some(cache_dir), args)?;
    }

    Ok(())
}

pub(crate) fn checkout_ref(repo_dir: &Path, git_ref: &str) -> Result<String, String> {
    validate_git_ref(git_ref)?;
    run_git(
        Some(repo_dir),
        ["checkout", "-f", "-q", "--end-of-options", git_ref, "--"],
    )?;
    let sha = git_stdout(repo_dir, ["rev-parse", "--short=12", "HEAD"])?;
    Ok(sha.trim().to_string())
}

/// Ensures `tests/ui`, `tests/rustdoc-ui`, and `tests/crashes` are added to the sparse-checkout
/// cone of `cache_dir` and checks out `git_ref` (e.g. `"1.101.0"`).
pub(crate) fn ensure_sparse_ui_suite(
    cache_dir: &Path,
    git_ref: &str,
    default_seed_ver: RustMinorVersion,
) -> Result<String, String> {
    validate_git_ref(git_ref)?;
    if !cache_dir.join(".git").exists() {
        let seed_ver = git_ref
            .parse::<RustMinorVersion>()
            .unwrap_or(default_seed_ver);
        ensure_sparse_rust_repo(cache_dir, &[seed_ver], false)?;
    }

    let normalized_ref = if let Ok(ver) = git_ref.parse::<RustMinorVersion>() {
        let tag = ver.full_tag();
        let existing_tags = git_stdout(cache_dir, ["tag", "-l"])?;
        if !existing_tags.lines().any(|l| l.trim() == tag) {
            let refspec = format!("+refs/tags/{tag}:refs/tags/{tag}");
            run_git(
                Some(cache_dir),
                [
                    "fetch",
                    "--depth",
                    "1",
                    "--filter=blob:none",
                    "--no-tags",
                    "--",
                    "origin",
                    refspec.as_str(),
                ],
            )?;
        }
        tag
    } else {
        let existing_tags = git_stdout(cache_dir, ["tag", "-l"])?;
        if git_ref.ends_with(".0") && !existing_tags.lines().any(|l| l.trim() == git_ref) {
            let refspec = format!("+refs/tags/{git_ref}:refs/tags/{git_ref}");
            run_git(
                Some(cache_dir),
                [
                    "fetch",
                    "--depth",
                    "1",
                    "--filter=blob:none",
                    "--no-tags",
                    "--",
                    "origin",
                    refspec.as_str(),
                ],
            )?;
        }
        git_ref.to_string()
    };

    if cache_dir.join("tests/ui").is_dir()
        && let Ok(head_sha) = git_stdout(cache_dir, ["rev-parse", "--short=12", "HEAD"])
        && let Ok(ref_sha) = git_stdout(
            cache_dir,
            [
                "rev-parse",
                "--short=12",
                "--end-of-options",
                normalized_ref.as_str(),
            ],
        )
        && head_sha.trim() == ref_sha.trim()
    {
        return Ok(head_sha.trim().to_string());
    }

    run_git(
        Some(cache_dir),
        [
            "sparse-checkout",
            "add",
            "--skip-checks",
            "--",
            "tests/ui",
            "tests/rustdoc-ui",
            "tests/crashes",
        ],
    )?;

    checkout_ref(cache_dir, &normalized_ref)
}

/// Ensures we have an `edition-guide/src` directory with `SUMMARY.md`.
/// In `rust-lang/rust`, `src/doc/edition-guide` is a git submodule, so if it is not populated
/// inside `rust_repo`, we clone `https://github.com/rust-lang/edition-guide.git` (`--depth 1`)
/// into `edition_cache_dir`.
pub(crate) fn ensure_edition_guide_src(
    rust_repo: &Path,
    edition_cache_dir: &Path,
) -> Result<(PathBuf, String), String> {
    let in_tree = rust_repo.join("src/doc/edition-guide/src");
    if in_tree.join("SUMMARY.md").is_file() {
        let sha = git_stdout(rust_repo, ["rev-parse", "--short=12", "HEAD"])
            .unwrap_or_else(|_| "in-tree".to_string());
        return Ok((in_tree, sha.trim().to_string()));
    }

    if !edition_cache_dir.join(".git").exists() {
        if let Some(parent) = edition_cache_dir.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        eprintln!(
            "Cloning rust-lang/edition-guide into {} ...",
            edition_cache_dir.display()
        );
        run_git(
            None,
            [
                OsStr::new("clone"),
                OsStr::new("--depth"),
                OsStr::new("1"),
                OsStr::new("--filter=blob:none"),
                OsStr::new("--"),
                OsStr::new("https://github.com/rust-lang/edition-guide.git"),
                edition_cache_dir.as_os_str(),
            ],
        )?;
    }
    let sha = git_stdout(edition_cache_dir, ["rev-parse", "--short=12", "HEAD"])?;
    Ok((
        edition_cache_dir.join("src"),
        format!("rust-lang/edition-guide@{}", sha.trim()),
    ))
}

fn run_git<I, S>(cwd: Option<&Path>, args: I) -> Result<(), String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let _ = exec_git(cwd, args)?;
    Ok(())
}

fn git_stdout<I, S>(cwd: &Path, args: I) -> Result<String, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    exec_git(Some(cwd), args)
}

fn exec_git<I, S>(cwd: Option<&Path>, args: I) -> Result<String, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let arg_list: Vec<std::ffi::OsString> = args
        .into_iter()
        .map(|a| a.as_ref().to_os_string())
        .collect();
    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0").stdin(Stdio::null());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(&arg_list);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke git {arg_list:?}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {arg_list:?} exited with {}: {}",
            out.status,
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_leading_dash_empty_and_control_git_refs() {
        for bad in [
            "",
            "-",
            "-b",
            "--detach",
            "--upload-pack=sh",
            "1.100.0\n--evil",
            "origin/beta --all",
            "1.100.0\0",
        ] {
            assert!(
                validate_git_ref(bad).is_err(),
                "expected git ref `{bad:?}` to be rejected"
            );
        }
        for good in [
            "1.100.0",
            "origin/beta",
            "HEAD",
            "refs/tags/1.98.0",
            "abcdef012345",
        ] {
            assert!(
                validate_git_ref(good).is_ok(),
                "expected git ref `{good}` to be accepted"
            );
        }
    }

    #[test]
    fn checkout_and_sparse_ui_reject_option_injection_refs_before_spawning_git() {
        let fake_repo = Path::new("/nonexistent/cargo-modernize-test-repo");
        let err1 = checkout_ref(fake_repo, "--detach").expect_err("leading dash must fail");
        assert!(err1.contains("leading `-`"), "got: {err1}");
        let err2 = ensure_sparse_ui_suite(fake_repo, "--all", RustMinorVersion::new(1, 101))
            .expect_err("leading dash must fail");
        assert!(err2.contains("leading `-`"), "got: {err2}");
    }
}
