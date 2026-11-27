use cargo_modernize_core::inventory::RustMinorVersion;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const SPARSE_CONE_DIRS: &[&str] = &[
    "compiler/rustc_feature/src",
    "library/core/src",
    "library/alloc/src",
    "library/std/src",
    "library/proc_macro/src",
    "src/tools/clippy/clippy_utils/src",
    "src/doc/edition-guide",
];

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
        run_git(Some(cache_dir), &["init", "-q"])?;
        run_git(
            Some(cache_dir),
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/rust-lang/rust.git",
            ],
        )?;
        run_git(
            Some(cache_dir),
            &["config", "extensions.partialClone", "origin"],
        )?;
    }

    // Ensure cone-mode sparse-checkout is configured (root `/RELEASES.md` and `/src/version`
    // are included automatically by cone mode along ancestor directories).
    let mut sc_args = vec!["sparse-checkout", "set", "--cone", "--skip-checks"];
    sc_args.extend_from_slice(SPARSE_CONE_DIRS);
    run_git(Some(cache_dir), &sc_args)?;

    // Check which tags are missing locally and fetch them shallowly (`--depth 1 --filter=blob:none`) in one batch.
    let existing_tags = git_stdout(cache_dir, &["tag", "-l"])?;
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
            "origin",
        ];
        for spec in &fetch_specs {
            args.push(spec.as_str());
        }
        run_git(Some(cache_dir), &args)?;
    }

    Ok(())
}

pub(crate) fn checkout_ref(repo_dir: &Path, git_ref: &str) -> Result<String, String> {
    run_git(repo_dir.into(), &["checkout", "-f", "-q", git_ref])?;
    let sha = git_stdout(repo_dir, &["rev-parse", "--short=12", "HEAD"])?;
    Ok(sha.trim().to_string())
}

/// Ensures `tests/ui`, `tests/rustdoc-ui`, and `tests/crashes` are added to the sparse-checkout
/// cone of `cache_dir` and checks out `git_ref` (e.g. `"1.100.0"`).
pub(crate) fn ensure_sparse_ui_suite(cache_dir: &Path, git_ref: &str) -> Result<String, String> {
    if !cache_dir.join(".git").exists() {
        ensure_sparse_rust_repo(cache_dir, &[RustMinorVersion::new(1, 100)], false)?;
    }

    // If `git_ref` looks like a tag (`1.NN.0`) or `1.NN`, make sure that tag exists locally.
    let normalized_ref = if let Ok(ver) = git_ref.parse::<RustMinorVersion>() {
        let tag = ver.full_tag();
        let existing_tags = git_stdout(cache_dir, &["tag", "-l"])?;
        if !existing_tags.lines().any(|l| l.trim() == tag) {
            run_git(
                Some(cache_dir),
                &[
                    "fetch",
                    "--depth",
                    "1",
                    "--filter=blob:none",
                    "--no-tags",
                    "origin",
                    &format!("+refs/tags/{tag}:refs/tags/{tag}"),
                ],
            )?;
        }
        tag
    } else {
        let existing_tags = git_stdout(cache_dir, &["tag", "-l"])?;
        if git_ref.ends_with(".0") && !existing_tags.lines().any(|l| l.trim() == git_ref) {
            run_git(
                Some(cache_dir),
                &[
                    "fetch",
                    "--depth",
                    "1",
                    "--filter=blob:none",
                    "--no-tags",
                    "origin",
                    &format!("+refs/tags/{git_ref}:refs/tags/{git_ref}"),
                ],
            )?;
        }
        git_ref.to_string()
    };

    // Fast path: if `tests/ui` is already materialized on disk and `HEAD` matches `normalized_ref`,
    // skip `sparse-checkout add` and `checkout -f`.
    if cache_dir.join("tests/ui").is_dir()
        && let Ok(head_sha) = git_stdout(cache_dir, &["rev-parse", "--short=12", "HEAD"])
        && let Ok(ref_sha) = git_stdout(cache_dir, &["rev-parse", "--short=12", &normalized_ref])
        && head_sha.trim() == ref_sha.trim()
    {
        return Ok(head_sha.trim().to_string());
    }

    run_git(
        Some(cache_dir),
        &[
            "sparse-checkout",
            "add",
            "--skip-checks",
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
        let sha = git_stdout(rust_repo, &["rev-parse", "--short=12", "HEAD"])
            .unwrap_or_else(|_| "in-tree".to_string());
        return Ok((in_tree, sha.trim().to_string()));
    }

    if !edition_cache_dir.join(".git").exists() {
        if let Some(parent) = edition_cache_dir.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        eprintln!(
            "Cloning rust-lang/edition-guide into {} ...",
            edition_cache_dir.display()
        );
        run_git(
            None,
            &[
                "clone",
                "--depth",
                "1",
                "--filter=blob:none",
                "https://github.com/rust-lang/edition-guide.git",
                &edition_cache_dir.to_string_lossy(),
            ],
        )?;
    }
    let sha = git_stdout(edition_cache_dir, &["rev-parse", "--short=12", "HEAD"])?;
    Ok((
        edition_cache_dir.join("src"),
        format!("rust-lang/edition-guide@{}", sha.trim()),
    ))
}

fn run_git(cwd: Option<&Path>, args: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke git {:?}: {e}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {:?} exited with {}: {}",
            args,
            out.status,
            stderr.trim()
        ));
    }
    Ok(())
}

fn git_stdout(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("failed to invoke git {:?}: {e}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {:?} exited with {}: {}",
            args,
            out.status,
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}
