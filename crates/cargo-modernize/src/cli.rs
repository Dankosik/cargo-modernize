//! Command-line argument parser for `cargo modernize` / `cargo-modernize`.

use cargo_modernize_core::inventory::RustMinorVersion;
use cargo_modernize_core::{RuleClass, RuleImpact, RustEdition};
use clap::{Parser, Subcommand, ValueEnum};
use std::ffi::OsString;
use std::path::PathBuf;

/// Output format for `cargo modernize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum OutputFormat {
    #[default]
    Text,
    Compact,
    Github,
    Json,
}

/// Output format for `cargo modernize guidelines list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum GuidelinesFormat {
    #[default]
    Text,
    Compact,
    Json,
}

/// Subcommands under `cargo modernize guidelines`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum GuidelinesSubcommand {
    /// Print a compact, version-filtered index of modern Rust guidelines (`100% C1 + C3 + C4`).
    List {
        /// Maximum Rust version (`1.NN`) to include (defaults to detected workspace MSRV when omitted inside a workspace, or all releases).
        #[arg(long = "msrv", value_name = "1.NN", value_parser = parse_rust_minor)]
        msrv: Option<RustMinorVersion>,
        /// Minimum Rust version (`1.NN`) to include (inclusive).
        #[arg(long = "since", value_name = "1.NN", value_parser = parse_rust_minor)]
        since: Option<RustMinorVersion>,
        /// Maximum Rust edition (`2015`..=`2024`) to include.
        #[arg(long = "edition", value_name = "EDITION")]
        edition: Option<RustEdition>,
        /// Filter by modernization impact (`high` | `medium` | `low`).
        #[arg(long = "impact", value_name = "IMPACT")]
        impact: Option<RuleImpact>,
        /// Filter by detection class (`c1` | `c3` | `c4`).
        #[arg(long = "class", value_name = "CLASS")]
        class: Option<RuleClass>,
        /// Output format (`text`, `compact`, or `json`).
        #[arg(long = "format", value_enum, default_value_t = GuidelinesFormat::Text)]
        format: GuidelinesFormat,
    },
}

/// Optional subcommands (`guidelines`, `explain`, and `why`).
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum ModernizeSubcommand {
    /// Browse version-filtered Rust modernization guidelines (`C1 + C3 + C4`) for humans and AI agents.
    Guidelines {
        #[command(subcommand)]
        action: GuidelinesSubcommand,
    },
    /// Print rule description, minimum Rust/const versions, examples, behavior, SemVer, and API docs for one or more rule IDs.
    Explain {
        /// One or more rule IDs or legacy aliases.
        #[arg(value_name = "ID", required = true, num_args = 1..)]
        ids: Vec<String>,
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

/// Rust workspace modernization scanner and knowledge catalog for std, language, Cargo, and edition changes.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "cargo-modernize",
    bin_name = "cargo modernize",
    version,
    about = "Scan a Rust workspace and query version-filtered modern Rust guidelines"
)]
pub(crate) struct CliArgs {
    #[command(subcommand)]
    pub command: Option<ModernizeSubcommand>,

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

    /// CI gate mode: never collapse reports and exit with code `1` if any unsuppressed findings are reported (`0` if clean, `2` on error).
    #[arg(long = "check")]
    pub check: bool,

    /// Print only the header, per-rule counts table, and summary footer.
    #[arg(long = "summary")]
    pub summary: bool,

    /// Report only modernizations unlocked in Rust `<1.NN>` or later (inclusive post-conflict slice).
    #[arg(long = "since", value_name = "1.NN", value_parser = parse_rust_minor)]
    pub since: Option<RustMinorVersion>,

    /// Run and report only specific rule IDs or aliases (repeatable or comma-separated).
    #[arg(long = "rule", value_name = "ID", value_delimiter = ',')]
    pub rules_only: Vec<String>,

    /// Enable specific `default = "off"` or disabled rule IDs (repeatable or comma-separated).
    #[arg(
        long = "enable",
        value_name = "ID",
        value_delimiter = ',',
        global = true
    )]
    pub enable: Vec<String>,

    /// Disable specific rule IDs (repeatable or comma-separated).
    #[arg(
        long = "disable",
        value_name = "ID",
        value_delimiter = ',',
        global = true
    )]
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

    /// Idempotently write active unsuppressed findings into `.cargo-modernize.toml` (`[[keep-entry]]`) using `--reason <TEXT>`.
    #[arg(long = "write-keep")]
    pub write_keep: bool,

    /// Justification recorded for each baseline suppression added by `--write-keep`.
    #[arg(long = "reason", value_name = "TEXT")]
    pub reason: Option<String>,

    /// Apply non-overlapping `MachineApplicable` replacements in place (opt-in; default invocation is read-only).
    #[arg(long = "fix")]
    pub fix: bool,

    /// With `--fix`, also apply `MaybeIncorrect` replacements (review diff and run tests, or pair with `--verify`).
    #[arg(long = "allow-maybe-incorrect")]
    pub allow_maybe_incorrect: bool,

    /// With `--fix`, compute and report planned edits without modifying any files on disk.
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// With `--fix`, allow modifying files even when the Git working tree has uncommitted changes (Git `.git` repositories only).
    #[arg(long = "allow-dirty")]
    pub allow_dirty: bool,

    /// With `--fix`, run `cargo check --workspace --all-targets` after editing and roll back fixer-modified files on failure (does not roll back `Cargo.lock` updates or compile doctests / non-default features).
    #[arg(long = "verify")]
    pub verify: bool,

    /// Override the assumed Rust version (`1.NN`) for all packages.
    #[arg(long = "assume-rust-version", value_name = "1.NN", value_parser = parse_rust_minor, global = true)]
    pub assume_rust_version: Option<RustMinorVersion>,

    /// Ignore external `CLIPPY_CONF_DIR` environment variable when locating `clippy.toml`.
    #[arg(long = "ignore-clippy-conf-dir", hide = true, global = true)]
    pub ignore_clippy_conf_dir: bool,
}

impl CliArgs {
    /// Parses CLI arguments, transparently stripping Cargo's leading `"modernize"` subcommand token
    /// when invoked as `cargo modernize ...`.
    pub(crate) fn parse_from_env() -> Self {
        Self::parse_from_iter(std::env::args_os())
    }

    pub(crate) fn parse_from_iter<I, T>(iter: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let mut args: Vec<OsString> = iter.into_iter().map(Into::into).collect();
        if args.get(1).and_then(|s| s.to_str()) == Some("modernize") {
            args.remove(1);
        }
        Self::parse_from(args)
    }

    /// Whether the user explicitly narrowed the report (`--diff`, `--since`, `--rule`, `<paths>`, `-p`, or `--limit`),
    /// disabling the automatic `> 50` sites table collapse.
    pub(crate) fn is_narrowed(&self) -> bool {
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
            "cargo-modernize",
            "modernize",
            "-p",
            "core-pkg",
            "--check",
            "--assume-rust-version",
            "1.88.0",
            "--format",
            "json",
            "src/lib.rs",
        ]);
        assert_eq!(cli.packages, vec!["core-pkg"]);
        assert!(cli.check);
        assert_eq!(cli.assume_rust_version, Some(RustMinorVersion::new(1, 88)));
        assert_eq!(cli.format, OutputFormat::Json);
        assert_eq!(cli.paths, vec![PathBuf::from("src/lib.rs")]);
        assert!(cli.is_narrowed());
    }

    #[test]
    fn parses_guidelines_multi_explain_and_why_subcommands() {
        let gl = CliArgs::parse_from_iter([
            "cargo-modernize",
            "modernize",
            "guidelines",
            "list",
            "--msrv",
            "1.98",
            "--since",
            "1.88",
            "--class",
            "c4",
            "--impact",
            "high",
            "--format",
            "json",
        ]);
        assert_eq!(
            gl.command,
            Some(ModernizeSubcommand::Guidelines {
                action: GuidelinesSubcommand::List {
                    msrv: Some(RustMinorVersion::new(1, 98)),
                    since: Some(RustMinorVersion::new(1, 88)),
                    edition: None,
                    impact: Some(RuleImpact::High),
                    class: Some(RuleClass::C4),
                    format: GuidelinesFormat::Json,
                }
            })
        );

        let gl_compact = CliArgs::parse_from_iter([
            "cargo-modernize",
            "modernize",
            "guidelines",
            "list",
            "--format",
            "compact",
        ]);
        assert_eq!(
            gl_compact.command,
            Some(ModernizeSubcommand::Guidelines {
                action: GuidelinesSubcommand::List {
                    msrv: None,
                    since: None,
                    edition: None,
                    impact: None,
                    class: None,
                    format: GuidelinesFormat::Compact,
                }
            })
        );

        let ex1 = CliArgs::parse_from_iter([
            "cargo-modernize",
            "modernize",
            "explain",
            "duration-units",
            "bool-ok-or",
        ]);
        assert_eq!(
            ex1.command,
            Some(ModernizeSubcommand::Explain {
                ids: vec!["duration-units".to_string(), "bool-ok-or".to_string()]
            })
        );

        let ex2 = CliArgs::parse_from_iter([
            "cargo-modernize",
            "why",
            "--assume-rust-version",
            "1.75",
            "duration-units",
            "src/lib.rs:42:9",
        ]);
        assert_eq!(
            ex2.command,
            Some(ModernizeSubcommand::Why {
                id: "duration-units".to_string(),
                location: "src/lib.rs:42:9".to_string(),
            })
        );
        assert_eq!(ex2.assume_rust_version, Some(RustMinorVersion::new(1, 75)));
    }

    #[test]
    fn parses_bare_diff_stdin_diff_since_and_compact_format() {
        let bare = CliArgs::parse_from_iter(["cargo-modernize", "--diff", "--format", "compact"]);
        assert_eq!(bare.diff.as_deref(), Some(""));
        assert_eq!(bare.format, OutputFormat::Compact);
        assert!(bare.paths.is_empty());
        assert!(bare.is_narrowed());

        let stdin_diff =
            CliArgs::parse_from_iter(["cargo-modernize", "--diff", "-", "--since", "1.86"]);
        assert_eq!(stdin_diff.diff.as_deref(), Some("-"));
        assert_eq!(stdin_diff.since, Some(RustMinorVersion::new(1, 86)));
        assert!(stdin_diff.is_narrowed());

        let rev_with_path =
            CliArgs::parse_from_iter(["cargo-modernize", "--diff", "main", "src/lib.rs"]);
        assert_eq!(rev_with_path.diff.as_deref(), Some("main"));
        assert_eq!(rev_with_path.paths, vec![PathBuf::from("src/lib.rs")]);

        let comma_rules = CliArgs::parse_from_iter([
            "cargo-modernize",
            "--enable",
            "pin-macro,size-of-prelude",
            "--disable",
            "duration-units,bool-ok-or",
            "--rule",
            "pin-macro,vec-from-fn",
        ]);
        assert_eq!(comma_rules.enable, vec!["pin-macro", "size-of-prelude"]);
        assert_eq!(comma_rules.disable, vec!["duration-units", "bool-ok-or"]);
        assert_eq!(comma_rules.rules_only, vec!["pin-macro", "vec-from-fn"]);

        let fix_cli = CliArgs::parse_from_iter([
            "cargo-modernize",
            "--fix",
            "--allow-maybe-incorrect",
            "--allow-dirty",
            "--verify",
        ]);
        assert!(fix_cli.fix);
        assert!(fix_cli.allow_maybe_incorrect);
        assert!(fix_cli.allow_dirty);
        assert!(fix_cli.verify);
        assert!(!fix_cli.dry_run);
    }
}
