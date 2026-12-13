//! Contained workspace filesystem walking, deterministic Cargo `vendor/` detection,
//! and package-ownership helpers.

use super::WorkspaceScanStats;
use crate::config::EffectiveConfig;
use crate::path_util::{CanonicalRoot, normalize_rel_path_unix};
use crate::workspace::{PackageModel, WorkspaceModel, find_deepest_prefix, workspace_walk_builder};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_VENDOR_SUBDIRS_CHECKED: usize = 64;

pub(super) fn to_ws_rel_unix(base: &Path, full: &Path) -> String {
    let rel = full.strip_prefix(base).unwrap_or(full);
    normalize_rel_path_unix(&rel.to_string_lossy())
}

pub(super) fn find_owning_active_package<'a>(
    active_packages: &[&'a PackageModel],
    file: &Path,
) -> Option<(usize, &'a PackageModel)> {
    find_deepest_prefix(active_packages, file, |p| p.pkg_dir.as_path()).map(|(i, p)| (i, *p))
}

pub(super) fn find_owning_any_package<'a>(
    packages: &'a [PackageModel],
    file: &Path,
) -> Option<&'a PackageModel> {
    find_deepest_prefix(packages, file, |p| p.pkg_dir.as_path()).map(|(_, p)| p)
}

pub(super) fn record_outside_module_tree(
    ws_root: &Path,
    file: &Path,
    stats: &mut WorkspaceScanStats,
) {
    stats.outside_module_tree_files += 1;
    let rel = to_ws_rel_unix(ws_root, file);
    let dir = rel
        .rsplit_once('/')
        .map_or_else(|| ".".to_string(), |(d, _)| d.to_string());
    *stats.outside_module_tree_dirs.entry(dir).or_insert(0) += 1;
}

pub(super) fn collect_explicit_candidate_files(
    ws: &WorkspaceModel,
    canon_ws_root: &CanonicalRoot,
    explicit_paths: &[PathBuf],
    config: &EffectiveConfig,
) -> Vec<PathBuf> {
    let mut out = BTreeSet::new();
    for ep in explicit_paths {
        let Ok(contained) = canon_ws_root.contain(ep) else {
            continue;
        };
        let ep_can = contained.into_path_buf();
        if ep_can.is_file() {
            out.insert(ep_can);
        } else if ep_can.is_dir() {
            for f in walk_non_ignored_files(&ep_can, canon_ws_root) {
                let owning = find_owning_any_package(&ws.packages, &f);
                if !config.is_path_excluded(&f, owning.map(|p| p.pkg_dir.as_path())) {
                    out.insert(f);
                }
            }
        }
    }
    out.into_iter().collect()
}

pub(super) fn is_unowned_cargo_vendor_dir(
    dir: &Path,
    name: &str,
    ws_root: &Path,
    has_active_inside: bool,
) -> bool {
    name == "vendor" && !has_active_inside && is_cargo_vendor_dir(dir, ws_root)
}

/// Returns `true` when `path` lies inside a Cargo vendored-dependency directory (`vendor/`)
/// or a `[workspace].exclude` directory without belonging to any active workspace package inside it.
pub(super) fn is_vendored_or_ws_excluded_file(
    ws: &WorkspaceModel,
    active_packages: &[&PackageModel],
    path: &Path,
) -> bool {
    if !path.starts_with(&ws.workspace_root) {
        return false;
    }
    let is_nested_active_pkg = |p: &Path| {
        active_packages
            .iter()
            .any(|ap| ap.pkg_dir != ws.workspace_root && p.starts_with(&ap.pkg_dir))
    };
    if ws.is_excluded_path(path) && !is_nested_active_pkg(path) {
        return true;
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(&ws.workspace_root) || dir == ws.workspace_root {
            break;
        }
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let has_active_inside = active_packages.iter().any(|ap| ap.pkg_dir.starts_with(dir));
        if is_unowned_cargo_vendor_dir(dir, name, &ws.workspace_root, has_active_inside) {
            return true;
        }
        if ws.is_excluded_path(dir) && !is_nested_active_pkg(path) {
            return true;
        }
        cur = dir.parent();
    }
    false
}

/// Returns `true` when a directory named `vendor` contains Cargo vendored dependency crates
/// (`<child>/Cargo.toml` or `<child>/.cargo-checksum.json`), never pruning crate code subtrees
/// (`src/`, `tests/`, `examples/`, `benches/`) relative to `root_bound`.
///
/// Sorts immediate subdirectories lexicographically before inspecting the first
/// `MAX_VENDOR_SUBDIRS_CHECKED` entries so the result is deterministic across filesystems.
pub(super) fn is_cargo_vendor_dir(dir: &Path, root_bound: &Path) -> bool {
    let rel = dir.strip_prefix(root_bound).unwrap_or(dir);
    let inside_crate_code_dir = rel.parent().is_some_and(|p| {
        p.components().any(|c| {
            c.as_os_str()
                .to_str()
                .is_some_and(|n| matches!(n, "src" | "tests" | "examples" | "benches"))
        })
    });
    if inside_crate_code_dir {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut subdirs: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|ft| ft.is_dir()))
        .map(|entry| entry.path())
        .collect();
    subdirs.sort();
    for p in subdirs.into_iter().take(MAX_VENDOR_SUBDIRS_CHECKED) {
        if p.join("Cargo.toml").is_file() || p.join(".cargo-checksum.json").is_file() {
            return true;
        }
    }
    false
}

pub(super) fn walk_non_ignored_files(root: &Path, canon_ws_root: &CanonicalRoot) -> Vec<PathBuf> {
    let bound = canon_ws_root.as_path().to_path_buf();
    walk_non_ignored_files_with_dir_filter(root, canon_ws_root, move |dir, name| {
        name != "vendor" || !is_cargo_vendor_dir(dir, &bound)
    })
}

pub(super) fn walk_non_ignored_files_with_dir_filter<F>(
    root: &Path,
    canon_ws_root: &CanonicalRoot,
    allow_dir: F,
) -> Vec<PathBuf>
where
    F: Fn(&Path, &str) -> bool + Send + Sync + 'static,
{
    let Ok(contained_root) = canon_ws_root.contain(root) else {
        return Vec::new();
    };
    let root_canon = contained_root.into_path_buf();
    let root_for_filter = root_canon.clone();
    let mut out = Vec::new();
    let mut builder = workspace_walk_builder(&root_canon, false);
    builder.filter_entry(move |entry| {
        let p = entry.path();
        if p == root_for_filter {
            return true;
        }
        let name = entry.file_name().to_str().unwrap_or_default();
        if matches!(name, ".git" | ".jj" | "target" | "node_modules") {
            return false;
        }
        if entry.file_type().is_some_and(|ft| ft.is_dir()) {
            return allow_dir(p, name);
        }
        true
    });
    for entry in builder.build().flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            let is_sym = entry.path_is_symlink();
            let p = entry.into_path();
            if is_sym {
                if let Ok(contained) = canon_ws_root.contain(&p)
                    && contained.as_path().is_file()
                {
                    out.push(contained.into_path_buf());
                }
            } else if p.starts_with(canon_ws_root.as_path()) {
                out.push(p);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

pub(super) fn walk_package_rs_files(pkg_dir: &Path, canon_ws_root: &CanonicalRoot) -> Vec<PathBuf> {
    walk_non_ignored_files(pkg_dir, canon_ws_root)
        .into_iter()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rs"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_vendor_dir_detection_is_deterministic_across_over_64_subdirs() {
        let td = tempfile::TempDir::new().expect("temp dir");
        let ws = td.path().join("ws");
        let vendor_hit = ws.join("vendor");
        fs::create_dir_all(&vendor_hit).expect("mkdir vendor");
        for i in 0..70 {
            let name = format!("dir_{i:03}");
            fs::create_dir_all(vendor_hit.join(&name)).expect("mkdir subdir");
        }
        let vendor_late = ws.join("late/vendor");
        fs::create_dir_all(&vendor_late).expect("mkdir late/vendor");
        for i in 0..70 {
            let name = format!("dir_{i:03}");
            fs::create_dir_all(vendor_late.join(&name)).expect("mkdir subdir");
        }
        fs::write(vendor_hit.join("dir_000/Cargo.toml"), "[package]\n").expect("write early");
        fs::write(vendor_late.join("dir_069/Cargo.toml"), "[package]\n").expect("write late");

        assert!(is_cargo_vendor_dir(&vendor_hit, &ws));
        assert!(!is_cargo_vendor_dir(&vendor_late, &ws));

        let src_vendor = ws.join("src/vendor");
        fs::create_dir_all(src_vendor.join("pkg")).expect("mkdir src/vendor/pkg");
        fs::write(src_vendor.join("pkg/Cargo.toml"), "[package]\n").expect("write Cargo.toml");
        assert!(
            !is_cargo_vendor_dir(&src_vendor, &ws),
            "crate code subtree `src/vendor` must never be pruned as Cargo vendor"
        );
    }

    #[cfg(unix)]
    #[test]
    fn walk_non_ignored_files_drops_escaping_symlinks() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        let outside = outer.path().join("outside");
        fs::create_dir_all(ws.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let inside_file = ws.join("src/lib.rs");
        fs::write(&inside_file, "pub fn ok() {}\n").expect("write inside");
        let secret = outside.join("secret.rs");
        fs::write(&secret, "pub fn secret() {}\n").expect("write secret");
        symlink(&secret, ws.join("src/escape.rs")).expect("symlink escape");

        let canon_ws = CanonicalRoot::try_new(&ws).expect("canon ws");
        let walked = walk_non_ignored_files(canon_ws.as_path(), &canon_ws);
        assert_eq!(
            walked,
            vec![canon_ws.contain("src/lib.rs").expect("lib").into_path_buf()]
        );
    }
}
