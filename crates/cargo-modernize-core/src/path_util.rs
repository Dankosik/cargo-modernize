//! Fail-closed workspace path containment and canonical Unix relative-path normalization.

use std::borrow::Cow;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Failure returned when establishing a canonical workspace root or verifying path containment.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PathContainmentError {
    /// Failed to canonicalize or inspect the workspace root directory.
    #[error("failed to canonicalize workspace root `{}`", path.display())]
    CanonicalizeRoot {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Canonicalized workspace root exists but is not a directory.
    #[error("workspace root `{}` is not a directory", path.display())]
    RootNotDirectory { path: PathBuf },

    /// Failed to canonicalize the candidate path (for example missing target or dangling symlink).
    #[error("failed to canonicalize path `{}`", path.display())]
    CanonicalizeCandidate {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    /// Canonicalized candidate resolves outside the canonical workspace root.
    #[error(
        "path `{}` resolves to `{}` outside workspace root `{}`",
        candidate.display(),
        resolved.display(),
        root.display()
    )]
    EscapesRoot {
        candidate: PathBuf,
        resolved: PathBuf,
        root: PathBuf,
    },
}

/// Canonicalized workspace root directory validated once and reused for containment checks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalRoot(PathBuf);

impl CanonicalRoot {
    /// Canonicalizes `root` and verifies that it resolves to an existing directory.
    pub fn try_new(root: impl AsRef<Path>) -> Result<Self, PathContainmentError> {
        let raw = root.as_ref();
        let canon =
            fs::canonicalize(raw).map_err(|source| PathContainmentError::CanonicalizeRoot {
                path: raw.to_path_buf(),
                source,
            })?;
        let meta =
            fs::metadata(&canon).map_err(|source| PathContainmentError::CanonicalizeRoot {
                path: canon.clone(),
                source,
            })?;
        if !meta.is_dir() {
            return Err(PathContainmentError::RootNotDirectory { path: canon });
        }
        Ok(Self(canon))
    }

    /// Resolves `candidate` (interpreted relative to `self` when relative) and verifies it remains
    /// strictly within this canonical root.
    pub fn contain(
        &self,
        candidate: impl AsRef<Path>,
    ) -> Result<ContainedPath, PathContainmentError> {
        ContainedPath::try_new(self, candidate)
    }

    /// Returns the canonical root directory path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Consumes this root and returns the underlying canonical `PathBuf`.
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl AsRef<Path> for CanonicalRoot {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// Canonicalized filesystem path proven to reside within a [`CanonicalRoot`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContainedPath(PathBuf);

impl ContainedPath {
    /// Canonicalizes `candidate` (interpreted relative to `canon_root` when relative) and rejects
    /// any resolution error, dangling symlink, or path escaping `canon_root`.
    pub fn try_new(
        canon_root: &CanonicalRoot,
        candidate: impl AsRef<Path>,
    ) -> Result<Self, PathContainmentError> {
        let raw = candidate.as_ref();
        let target = if raw.is_absolute() {
            Cow::Borrowed(raw)
        } else {
            Cow::Owned(canon_root.as_path().join(raw))
        };
        let canon = fs::canonicalize(target.as_ref()).map_err(|source| {
            PathContainmentError::CanonicalizeCandidate {
                path: raw.to_path_buf(),
                source,
            }
        })?;
        if !canon.starts_with(canon_root.as_path()) {
            return Err(PathContainmentError::EscapesRoot {
                candidate: raw.to_path_buf(),
                resolved: canon,
                root: canon_root.as_path().to_path_buf(),
            });
        }
        Ok(Self(canon))
    }

    /// Returns the verified canonical path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Consumes this handle and returns the verified canonical `PathBuf`.
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }

    /// Returns the path relative to `canon_root` if `self` is contained under `canon_root`.
    #[must_use]
    pub fn relative_to(&self, canon_root: &CanonicalRoot) -> Option<&Path> {
        self.0.strip_prefix(canon_root.as_path()).ok()
    }
}

impl AsRef<Path> for ContainedPath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// Normalizes a relative path to `/` separators without leading `./` or `/` prefixes.
#[must_use]
pub fn normalize_rel_path_unix(rel_path: &str) -> String {
    let unified = rel_path.replace('\\', "/");
    let mut s = unified.as_str();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            break;
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::{CanonicalRoot, ContainedPath, PathContainmentError, normalize_rel_path_unix};
    use std::fs;
    use std::path::Path;

    #[test]
    fn accepts_inside_file_and_root_itself() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        let file = src_dir.join("lib.rs");
        fs::write(&file, "pub fn ok() {}\n").expect("write lib.rs");

        let root = CanonicalRoot::try_new(dir.path()).expect("canonical root");
        let contained_abs = root.contain(&file).expect("absolute inside file");
        let contained_rel =
            ContainedPath::try_new(&root, Path::new("src/lib.rs")).expect("relative inside file");
        assert_eq!(contained_abs, contained_rel);
        assert_eq!(
            contained_abs.relative_to(&root),
            Some(Path::new("src/lib.rs"))
        );

        let contained_root = root.contain(Path::new(".")).expect("root itself");
        assert_eq!(contained_root.as_path(), root.as_path());
        assert_eq!(root.clone().into_path_buf(), contained_root.as_path());
    }

    #[test]
    fn rejects_dotdot_escape_sibling_prefix_and_missing_targets() {
        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        let sibling = outer.path().join("ws-evil");
        fs::create_dir_all(ws.join("src")).expect("mkdir ws/src");
        fs::create_dir_all(&sibling).expect("mkdir ws-evil");
        let secret = outer.path().join("secret.rs");
        let sibling_file = sibling.join("lib.rs");
        fs::write(&secret, "pub const SECRET: u8 = 1;\n").expect("write secret");
        fs::write(&sibling_file, "pub fn evil() {}\n").expect("write sibling");

        let root = CanonicalRoot::try_new(&ws).expect("canonical ws root");

        let dotdot_err = root
            .contain(Path::new("src/../../secret.rs"))
            .expect_err(".. traversal must fail closed");
        assert!(matches!(
            dotdot_err,
            PathContainmentError::EscapesRoot { .. }
        ));

        let sibling_err = root
            .contain(&sibling_file)
            .expect_err("shared string prefix sibling directory must fail closed");
        assert!(matches!(
            sibling_err,
            PathContainmentError::EscapesRoot { .. }
        ));

        let missing_err = root
            .contain(Path::new("src/missing.rs"))
            .expect_err("missing target must fail closed without fallback");
        assert!(matches!(
            missing_err,
            PathContainmentError::CanonicalizeCandidate { .. }
        ));

        let non_dir_root = CanonicalRoot::try_new(&secret).expect_err("file root must fail");
        assert!(matches!(
            non_dir_root,
            PathContainmentError::RootNotDirectory { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_and_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::TempDir::new().expect("outer temp dir");
        let ws = outer.path().join("ws");
        let outside_dir = outer.path().join("outside");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let outside_file = outside_dir.join("secret.rs");
        fs::write(&outside_file, "pub fn leaked() {}\n").expect("write outside");

        let file_link = ws.join("escape.rs");
        symlink(&outside_file, &file_link).expect("symlink file");

        let dir_link = ws.join("escape_dir");
        symlink(&outside_dir, &dir_link).expect("symlink dir");

        let dangling_link = ws.join("dangling.rs");
        symlink(outside_dir.join("missing.rs"), &dangling_link).expect("dangling symlink");

        let inside_real = ws.join("real.rs");
        fs::write(&inside_real, "pub fn ok() {}\n").expect("write real");
        let inside_link = ws.join("alias.rs");
        symlink(&inside_real, &inside_link).expect("inside symlink");

        let root = CanonicalRoot::try_new(&ws).expect("canonical ws root");

        assert!(matches!(
            root.contain(&file_link),
            Err(PathContainmentError::EscapesRoot { .. })
        ));
        assert!(matches!(
            root.contain(dir_link.join("secret.rs")),
            Err(PathContainmentError::EscapesRoot { .. })
        ));
        assert!(matches!(
            root.contain(&dangling_link),
            Err(PathContainmentError::CanonicalizeCandidate { .. })
        ));

        let alias_contained = root
            .contain(&inside_link)
            .expect("in-workspace symlink resolves to canonical target");
        let real_contained = root.contain(&inside_real).expect("real file");
        assert_eq!(alias_contained, real_contained);
    }

    #[test]
    fn normalizes_unix_relative_paths() {
        assert_eq!(normalize_rel_path_unix("src\\lib.rs"), "src/lib.rs");
        assert_eq!(normalize_rel_path_unix("./src/lib.rs"), "src/lib.rs");
        assert_eq!(normalize_rel_path_unix(".\\src\\mod.rs"), "src/mod.rs");
        assert_eq!(normalize_rel_path_unix("././src/lib.rs"), "src/lib.rs");
        assert_eq!(normalize_rel_path_unix("/src/lib.rs"), "src/lib.rs");
        assert_eq!(normalize_rel_path_unix("./"), "");
        assert_eq!(normalize_rel_path_unix(""), "");
    }
}
