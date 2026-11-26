//! Typed error taxonomy for `cargo-renew-core` (`rust-errors`, `Р4`).
//!
//! Separates CLI/argument usage rejections, `.cargo-renew.toml` configuration errors,
//! catalog/rule compilation errors, workspace discovery failures, VCS diff errors, and I/O
//! errors so CLI boundaries (`main.rs` and `T14` `--fix`/`--verify`/`--check`) map exit codes
//! (`0` / `1` / `2`) deterministically without string matching.

use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RenewError {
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

impl RenewError {
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
