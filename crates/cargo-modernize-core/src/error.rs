//! Typed error taxonomy for `cargo-modernize-core`.
//!
//! Separates CLI/argument usage rejections, `.cargo-modernize.toml` configuration errors,
//! catalog/rule compilation errors, workspace discovery failures, VCS diff errors, and I/O
//! errors so CLI boundaries (`main.rs`, including `--check`) map exit codes
//! (`0` / `1` / `2`) deterministically without string matching.

use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ModernizeError {
    #[error("{0}")]
    Usage(String),

    #[error("{0}")]
    Config(String),

    #[error("{0}")]
    Catalog(String),

    #[error("{0}")]
    Workspace(String),

    #[error("{0}")]
    Vcs(String),

    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
}

impl ModernizeError {
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
