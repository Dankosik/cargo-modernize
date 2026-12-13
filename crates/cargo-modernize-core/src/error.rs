//! Typed error taxonomy for `cargo-modernize-core`.
//!
//! Separates CLI/argument usage rejections, `.cargo-modernize.toml` configuration errors,
//! catalog/rule compilation errors, workspace discovery failures, VCS diff errors, path
//! containment failures, bounded read/process errors, and I/O errors so CLI boundaries
//! (`main.rs`, including `--check`) map exit codes (`0` / `1` / `2`) deterministically
//! without string matching.

use crate::fs_util::BoundedReadError;
use crate::path_util::PathContainmentError;
use crate::process_util::ProcessError;
use std::error::Error;
use std::io;
use std::path::PathBuf;
use thiserror::Error;

/// Top-level error returned across `cargo-modernize-core` public entry points.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ModernizeError {
    /// Invalid CLI flag combination, unknown rule identifier, or bad user-supplied path/location.
    #[error("{0}")]
    Usage(String),

    /// Semantic or structural failure in `.cargo-modernize.toml` configuration.
    #[error("{0}")]
    Config(String),

    /// Parse or validation error tied to a specific configuration file path.
    #[error("invalid configuration in `{}`", path.display())]
    ConfigFile {
        path: PathBuf,
        #[source]
        source: Box<dyn Error + Send + Sync + 'static>,
    },

    /// Embedded catalog compilation, schema, or serialization failure.
    #[error("{0}")]
    Catalog(String),

    /// Workspace discovery, worker pool, or verification failure.
    #[error("{0}")]
    Workspace(String),

    /// Git or Jujutsu diff resolution or working-tree state failure.
    #[error("{0}")]
    Vcs(String),

    /// Filesystem or stdio I/O failure; the underlying [`io::Error`] is exposed via [`Error::source`].
    #[error("{context}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },

    /// Bounded regular-file read failure carrying the target path and typed cause.
    #[error("failed to read `{}`", path.display())]
    BoundedRead {
        path: PathBuf,
        #[source]
        source: BoundedReadError,
    },

    /// Workspace-root containment failure carrying operation context and typed cause.
    #[error("{context}")]
    PathContainment {
        context: String,
        #[source]
        source: PathContainmentError,
    },

    /// Bounded subprocess execution failure carrying operation context and typed cause.
    #[error("{context}")]
    Process {
        context: String,
        #[source]
        source: ProcessError,
    },
}

impl ModernizeError {
    /// Wraps an [`io::Error`] with lowercase operation context without duplicating the cause in `Display`.
    #[must_use]
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Wraps a configuration file parse/validation cause with the originating file path.
    #[must_use]
    pub fn config_file(
        path: impl Into<PathBuf>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self::ConfigFile {
            path: path.into(),
            source: Box::new(source),
        }
    }

    /// Wraps a [`BoundedReadError`] with the target file path.
    #[must_use]
    pub fn bounded_read(path: impl Into<PathBuf>, source: BoundedReadError) -> Self {
        Self::BoundedRead {
            path: path.into(),
            source,
        }
    }

    /// Wraps a [`PathContainmentError`] with operation context.
    #[must_use]
    pub fn path_containment(context: impl Into<String>, source: PathContainmentError) -> Self {
        Self::PathContainment {
            context: context.into(),
            source,
        }
    }

    /// Wraps a [`ProcessError`] with operation context.
    #[must_use]
    pub fn process(context: impl Into<String>, source: ProcessError) -> Self {
        Self::Process {
            context: context.into(),
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ModernizeError;
    use crate::fs_util::BoundedReadError;
    use crate::path_util::PathContainmentError;
    use crate::process_util::ProcessError;
    use std::error::Error;
    use std::io;
    use std::path::PathBuf;

    fn collect_chain(err: &dyn Error) -> Vec<String> {
        let mut parts = vec![err.to_string()];
        let mut current = err.source();
        while let Some(cause) = current {
            parts.push(cause.to_string());
            current = cause.source();
        }
        parts
    }

    #[test]
    fn io_display_does_not_duplicate_source() {
        let err = ModernizeError::io(
            "failed to read manifest",
            io::Error::new(io::ErrorKind::NotFound, "manifest missing"),
        );
        assert_eq!(err.to_string(), "failed to read manifest");
        assert!(!err.to_string().contains("manifest missing"));
        assert_eq!(
            collect_chain(&err),
            vec!["failed to read manifest", "manifest missing"]
        );
    }

    #[test]
    fn structured_variants_preserve_full_source_chains() {
        let bounded = ModernizeError::bounded_read(
            PathBuf::from("src/lib.rs"),
            BoundedReadError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "permission denied",
            )),
        );
        assert_eq!(bounded.to_string(), "failed to read `src/lib.rs`");
        assert_eq!(
            collect_chain(&bounded),
            vec!["failed to read `src/lib.rs`", "permission denied"]
        );

        let containment = ModernizeError::path_containment(
            "cannot resolve target",
            PathContainmentError::CanonicalizeCandidate {
                path: PathBuf::from("bad.rs"),
                source: io::Error::new(io::ErrorKind::NotFound, "dangling link"),
            },
        );
        assert_eq!(
            collect_chain(&containment),
            vec![
                "cannot resolve target",
                "failed to canonicalize path `bad.rs`",
                "dangling link",
            ]
        );

        let proc_err = ModernizeError::process(
            "workspace metadata lookup failed",
            ProcessError::Spawn {
                program: PathBuf::from("cargo"),
                source: io::Error::new(io::ErrorKind::NotFound, "cargo not in PATH"),
            },
        );
        assert_eq!(
            collect_chain(&proc_err),
            vec![
                "workspace metadata lookup failed",
                "failed to spawn `cargo`",
                "cargo not in PATH",
            ]
        );

        let cfg = ModernizeError::config_file(
            PathBuf::from(".cargo-modernize.toml"),
            io::Error::new(io::ErrorKind::InvalidData, "unexpected token"),
        );
        assert_eq!(
            collect_chain(&cfg),
            vec![
                "invalid configuration in `.cargo-modernize.toml`",
                "unexpected token",
            ]
        );
    }
}
