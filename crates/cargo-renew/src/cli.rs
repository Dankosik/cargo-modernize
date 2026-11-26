//! Command-line argument parser for `cargo renew` / `cargo-renew` (`design.md §4.6`, `§4.7`, `T03`, `T06`).

use cargo_renew_core::inventory::RustMinorVersion;
use clap::{Parser, Subcommand, ValueEnum};
use std::ffi::OsString;
use std::path::PathBuf;

/// Output format for `cargo renew` (`design.md §4.7`, `§9`, `Р3-6`, `Р5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Compact,
    Github,
    Json,
}

/// Optional subcommands (`explain` and `why`, `design.md §4.6`, `§4.7`, `T06`).
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum RenewSubcommand {
    /// Print rule description, minimum Rust/const versions, examples, behavior, SemVer, and API docs.
    Explain {
        /// Rule ID or legacy alias.
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Explain why a rule did not match (or how it matched) at `<file:line[:col]>`.
    Why {
        /// Rule ID or legacy alias.
        #[arg(value_name = "ID")]
        id: String,
        /// Target location (`<file:line>` or `<file:line:col>`, 1-based).
        #[arg(value_name = "FILE:LINE")]
        location: String,
    },
}

/// Rust workspace modernization scanner for std, language, Cargo, and edition changes.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "cargo-renew",
    bin_name = "cargo renew",
    version,
    about = "Scan a Rust workspace for standard library, language, Cargo, and edition modernizations"
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Option<RenewSubcommand>,

    /// Narrow the scan to specific file or directory paths.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Narrow the scan to specific workspace packages (`-p <pkg>`).
    #[arg(short = 'p', long = "package", value_name = "SPEC", global = true)]
    pub packages: Vec<String>,

    /// Path to `Cargo.toml`.
    #[arg(long = "manifest-path", value_name = "PATH", global = true)]
    pub manifest_path: Option<PathBuf>,

    /// Output format: human-readable `text` (`format 1`), one-line-per-site `compact`, GitHub Actions PR annotations `github`, or Cargo `compiler-message` `json`.
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Print only the header, per-rule counts table, and summary footer.
    #[arg(long = "summary")]
    pub summary: bool,

    /// Report only modernizations unlocked in Rust `<1.NN>` or later (inclusive post-conflict slice).
    #[arg(long = "since", value_name = "1.NN", value_parser = parse_rust_minor)]
    pub since: Option<RustMinorVersion>,

    /// Run and report only specific rule IDs or aliases (repeatable).
    #[arg(long = "rule", value_name = "ID")]
    pub rules_only: Vec<String>,

    /// Enable specific `default = "off"` or disabled rule IDs (repeatable).
    #[arg(long = "enable", value_name = "ID", global = true)]
    pub enable: Vec<String>,

    /// Disable specific rule IDs (repeatable).
    #[arg(long = "disable", value_name = "ID", global = true)]
    pub disable: Vec<String>,

    /// Include `status = "preview"` rules.
    #[arg(long = "preview", global = true)]
    pub preview: bool,

    /// Narrow the scan to lines changed in the working tree (bare `--diff`), relative to a Git/Jujutsu revision, or `-` (stdin).
    #[arg(
        long = "diff",
        value_name = "REV",
        num_args = 0..=1,
        default_missing_value = ""
    )]
    pub diff: Option<String>,

    /// Path to `cargo clippy --message-format=json` output (or `-` for stdin) for Clippy deduplication.
    #[arg(long = "clippy-messages", value_name = "PATH")]
    pub clippy_messages: Option<PathBuf>,

    /// Cap the number of reported findings to `<N>`.
    #[arg(long = "limit", value_name = "N")]
    pub limit: Option<usize>,

    /// Idempotently write active unsuppressed findings into `.cargo-renew.toml` (`[[keep-entry]]`) using `--reason <TEXT>`.
    #[arg(long = "write-keep")]
    pub write_keep: bool,

    /// Justification recorded for each baseline suppression added by `--write-keep`.
    #[arg(long = "reason", value_name = "TEXT")]
    pub reason: Option<String>,

    /// Load rules from a directory on disk (`--rules <dir>`).
    #[arg(long = "rules", value_name = "DIR", global = true)]
    pub rules_dir: Option<PathBuf>,

    /// Override the assumed Rust version (`1.NN`) for all packages (used in corpus & regression runs).
    #[arg(long = "assume-rust-version", value_name = "1.NN", value_parser = parse_rust_minor, global = true)]
    pub assume_rust_version: Option<RustMinorVersion>,

    /// Ignore external `CLIPPY_CONF_DIR` environment variable when locating `clippy.toml`.
    #[arg(long = "ignore-clippy-conf-dir", hide = true, global = true)]
    pub ignore_clippy_conf_dir: bool,
}

impl CliArgs {
    /// Parses CLI arguments, transparently stripping Cargo's leading `"renew"` subcommand token
    /// when invoked as `cargo renew ...`.
    pub fn parse_from_env() -> Self {
        Self::parse_from_iter(std::env::args_os())
    }

    pub fn parse_from_iter<I, T>(iter: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let mut args: Vec<OsString> = iter.into_iter().map(Into::into).collect();
        if args.get(1).and_then(|s| s.to_str()) == Some("renew") {
            args.remove(1);
        }
        Self::parse_from(args)
    }

    /// Whether the user explicitly narrowed the report (`--diff`, `--since`, `--rule`, `<paths>`, `-p`, or `--limit`),
    /// disabling the automatic `> 50` sites table collapse (`design.md §4.7`, `Р3-6`).
    pub fn is_narrowed(&self) -> bool {
        self.diff.is_some()
            || self.since.is_some()
            || !self.paths.is_empty()
            || !self.packages.is_empty()
            || !self.rules_only.is_empty()
            || self.limit.is_some()
    }
}

fn parse_rust_minor(raw: &str) -> Result<RustMinorVersion, String> {
    let trimmed = raw.trim();
    // Accept both `1.NN` and `1.NN.P` (normalizing patch away to minor `1.NN`).
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() == 3 {
        let _patch: u32 = parts[2]
            .parse()
            .map_err(|_| format!("invalid Rust version `{raw}`"))?;
        return format!("{}.{}", parts[0], parts[1]).parse();
    }
    trimmed.parse()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_cargo_subcommand_token_and_parses_flags() {
        let cli = CliArgs::parse_from_iter([
            "cargo-renew",
            "renew",
            "-p",
            "core-pkg",
            "--assume-rust-version",
            "1.88.0",
            "--format",
            "json",
            "src/lib.rs",
        ]);
        assert_eq!(cli.packages, vec!["core-pkg"]);
        assert_eq!(cli.assume_rust_version, Some(RustMinorVersion::new(1, 88)));
        assert_eq!(cli.format, OutputFormat::Json);
        assert_eq!(cli.paths, vec![PathBuf::from("src/lib.rs")]);
        assert!(cli.is_narrowed());
    }

    #[test]
    fn parses_explain_and_why_subcommands_with_global_flags() {
        let ex1 = CliArgs::parse_from_iter([
            "cargo-renew",
            "renew",
            "explain",
            "--rules",
            "custom/rules",
            "duration-from-mins",
        ]);
        assert_eq!(
            ex1.command,
            Some(RenewSubcommand::Explain {
                id: "duration-from-mins".to_string()
            })
        );
        assert_eq!(ex1.rules_dir, Some(PathBuf::from("custom/rules")));

        let ex2 = CliArgs::parse_from_iter([
            "cargo-renew",
            "--rules",
            "custom/rules",
            "why",
            "--assume-rust-version",
            "1.75",
            "my-rule",
            "src/lib.rs:42:9",
        ]);
        assert_eq!(
            ex2.command,
            Some(RenewSubcommand::Why {
                id: "my-rule".to_string(),
                location: "src/lib.rs:42:9".to_string(),
            })
        );
        assert_eq!(ex2.assume_rust_version, Some(RustMinorVersion::new(1, 75)));
    }

    #[test]
    fn parses_bare_diff_stdin_diff_since_and_compact_format() {
        let bare = CliArgs::parse_from_iter(["cargo-renew", "--diff", "--format", "compact"]);
        assert_eq!(bare.diff.as_deref(), Some(""));
        assert_eq!(bare.format, OutputFormat::Compact);
        assert!(bare.paths.is_empty());
        assert!(bare.is_narrowed());

        let stdin_diff =
            CliArgs::parse_from_iter(["cargo-renew", "--diff", "-", "--since", "1.86"]);
        assert_eq!(stdin_diff.diff.as_deref(), Some("-"));
        assert_eq!(stdin_diff.since, Some(RustMinorVersion::new(1, 86)));
        assert!(stdin_diff.is_narrowed());

        let rev_with_path =
            CliArgs::parse_from_iter(["cargo-renew", "--diff", "main", "src/lib.rs"]);
        assert_eq!(rev_with_path.diff.as_deref(), Some("main"));
        assert_eq!(rev_with_path.paths, vec![PathBuf::from("src/lib.rs")]);
    }
}
