//! Command-line argument parser and typed action decoder for `cargo modernize` / `cargo-modernize`.

use cargo_modernize_core::{ModernizeError, RuleClass, RuleImpact, RustEdition, RustMinorVersion};
use clap::{Parser, Subcommand, ValueEnum};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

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
        #[arg(long = "msrv", value_name = "1.NN")]
        msrv: Option<RustMinorVersion>,
        /// Minimum Rust version (`1.NN`) to include (inclusive).
        #[arg(long = "since", value_name = "1.NN")]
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

/// Typed source for `--diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiffInput {
    WorkingTree,
    Stdin,
    RevOrPath(String),
}

impl DiffInput {
    fn parse(raw: String) -> Result<Self, ModernizeError> {
        if raw.is_empty() {
            return Ok(Self::WorkingTree);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ModernizeError::Usage(
                "`--diff` revision must not be whitespace-only".to_string(),
            ));
        }
        if trimmed == "-" {
            return Ok(Self::Stdin);
        }
        if trimmed.starts_with('-') {
            return Err(ModernizeError::Usage(format!(
                "invalid `--diff` revision `{trimmed}` (must not start with `-`; use `--diff -` for stdin)"
            )));
        }
        if let Some((left, right)) = trimmed
            .split_once("...")
            .or_else(|| trimmed.split_once(".."))
            && (left.trim().starts_with('-') || right.trim().starts_with('-'))
        {
            return Err(ModernizeError::Usage(format!(
                "invalid `--diff` revision range `{trimmed}` (endpoints must not start with `-`)"
            )));
        }
        Ok(Self::RevOrPath(raw))
    }
}

/// Typed source for `--clippy-messages`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClippyInput {
    Stdin,
    File(PathBuf),
}

impl ClippyInput {
    fn from_path_buf(path: PathBuf) -> Self {
        if path == Path::new("-") {
            Self::Stdin
        } else {
            Self::File(path)
        }
    }
}

/// Shared workspace discovery arguments accepted by workspace-aware commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceScopeArgs {
    pub packages: Vec<String>,
    pub manifest_path: Option<PathBuf>,
    pub assume_rust_version: Option<RustMinorVersion>,
    pub ignore_clippy_conf_dir: bool,
}

/// Validated scan scope and filter parameters shared by scan, `--fix`, and `--write-keep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScanInputArgs {
    pub workspace: WorkspaceScopeArgs,
    pub paths: Vec<PathBuf>,
    pub since: Option<RustMinorVersion>,
    pub rules_only: Vec<String>,
    pub enable: Vec<String>,
    pub disable: Vec<String>,
    pub preview: bool,
    pub diff: Option<DiffInput>,
    pub clippy: Option<ClippyInput>,
    pub limit: Option<usize>,
}

impl ScanInputArgs {
    /// Whether the user explicitly narrowed the report (`--diff`, `--since`, `--rule`, `<paths>`, `-p`, or `--limit`),
    /// disabling the automatic `> 50` sites table collapse.
    pub(crate) fn is_narrowed(&self) -> bool {
        self.diff.is_some()
            || self.since.is_some()
            || !self.paths.is_empty()
            || !self.workspace.packages.is_empty()
            || !self.rules_only.is_empty()
            || self.limit.is_some()
    }
}

/// Replacement applicability ceiling for `--fix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FixApplicabilityPolicy {
    MachineApplicableOnly,
    IncludeMaybeIncorrect,
}

/// Git working-tree precondition for in-place `--fix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirtyTreePolicy {
    RequireClean,
    AllowDirty,
}

/// Post-edit `cargo check` verification policy for in-place `--fix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyMode {
    Skip,
    CargoCheck,
}

/// Mutually exclusive execution mode for `--fix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FixExecutionMode {
    DryRun,
    Apply {
        dirty_tree: DirtyTreePolicy,
        verify: VerifyMode,
    },
}

/// Validated arguments for read-only scan and report rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScanPlan {
    pub scan: ScanInputArgs,
    pub format: OutputFormat,
    pub summary_only: bool,
    pub check: bool,
}

/// Validated arguments for `--fix` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FixPlan {
    pub scan: ScanInputArgs,
    pub applicability: FixApplicabilityPolicy,
    pub execution: FixExecutionMode,
}

/// Validated arguments for `--write-keep --reason <TEXT>` baseline onboarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeepPlan {
    pub scan: ScanInputArgs,
    pub reason: String,
}

/// Validated arguments for `guidelines list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuidelinesListPlan {
    pub workspace: WorkspaceScopeArgs,
    pub msrv: Option<RustMinorVersion>,
    pub since: Option<RustMinorVersion>,
    pub edition: Option<RustEdition>,
    pub impact: Option<RuleImpact>,
    pub class: Option<RuleClass>,
    pub format: GuidelinesFormat,
}

/// Validated arguments for `why <ID> <FILE:LINE[:COL]>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WhyPlan {
    pub workspace: WorkspaceScopeArgs,
    pub id: String,
    pub location: String,
    pub enable: Vec<String>,
    pub disable: Vec<String>,
    pub preview: bool,
}

/// Fully decoded, validated CLI command dispatched once at program entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CliAction {
    Scan(ScanPlan),
    Fix(FixPlan),
    WriteKeep(KeepPlan),
    Guidelines(GuidelinesListPlan),
    Explain { ids: Vec<String> },
    Why(WhyPlan),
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

    /// Output format (default: `text`): human-readable `text` (`format 1`), one-line-per-site `compact`, GitHub Actions PR annotations `github`, or Cargo `compiler-message` `json`.
    #[arg(long = "format", value_enum)]
    pub format: Option<OutputFormat>,

    /// CI gate mode: never collapse reports and exit with code `1` if any unsuppressed findings are reported (`0` if clean, `2` on error).
    #[arg(long = "check")]
    pub check: bool,

    /// Print only the header, per-rule counts table, and summary footer.
    #[arg(long = "summary")]
    pub summary: bool,

    /// Report only modernizations unlocked in Rust `<1.NN>` or later (inclusive post-conflict slice).
    #[arg(long = "since", value_name = "1.NN")]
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
    #[arg(long = "assume-rust-version", value_name = "1.NN", global = true)]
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
        Self::parse_from(strip_cargo_subcommand_token(iter))
    }

    #[cfg(test)]
    pub(crate) fn try_parse_from_iter<I, T>(iter: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        Self::try_parse_from(strip_cargo_subcommand_token(iter))
    }

    /// Decodes raw clap arguments once into a validated [`CliAction`], rejecting every
    /// incompatible or silently-ignored flag combination upfront.
    pub(crate) fn into_action(mut self) -> Result<CliAction, ModernizeError> {
        if let Some(subcmd) = self.command.take() {
            let rejected_top = collect_subcommand_rejected_flags(&self);
            if !rejected_top.is_empty() {
                return Err(ModernizeError::Usage(format!(
                    "{} cannot be used before a subcommand",
                    rejected_top.join(", ")
                )));
            }
            return decode_subcommand(subcmd, self);
        }

        if !self.fix
            && (self.allow_maybe_incorrect || self.dry_run || self.allow_dirty || self.verify)
        {
            return Err(ModernizeError::Usage(
                "`--allow-maybe-incorrect`, `--dry-run`, `--allow-dirty`, and `--verify` require `--fix`"
                    .to_string(),
            ));
        }
        if !self.write_keep && self.reason.is_some() {
            return Err(ModernizeError::Usage(
                "`--reason` can only be used together with `--write-keep`".to_string(),
            ));
        }
        if self.fix && (self.check || self.write_keep) {
            return Err(ModernizeError::Usage(
                "`--fix` cannot be combined with `--check` or `--write-keep`".to_string(),
            ));
        }
        if self.write_keep && self.check {
            return Err(ModernizeError::Usage(
                "`--write-keep` cannot be combined with `--check`".to_string(),
            ));
        }

        let diff = self.diff.map(DiffInput::parse).transpose()?;
        let clippy = self.clippy_messages.map(ClippyInput::from_path_buf);
        if matches!(diff, Some(DiffInput::Stdin)) && matches!(clippy, Some(ClippyInput::Stdin)) {
            return Err(ModernizeError::Usage(
                "`--diff -` and `--clippy-messages -` cannot both read from stdin at the same time"
                    .to_string(),
            ));
        }

        let scan = ScanInputArgs {
            workspace: WorkspaceScopeArgs {
                packages: self.packages,
                manifest_path: self.manifest_path,
                assume_rust_version: self.assume_rust_version,
                ignore_clippy_conf_dir: self.ignore_clippy_conf_dir,
            },
            paths: self.paths,
            since: self.since,
            rules_only: self.rules_only,
            enable: self.enable,
            disable: self.disable,
            preview: self.preview,
            diff,
            clippy,
            limit: self.limit,
        };

        if self.fix {
            if self.format.is_some() || self.summary {
                return Err(ModernizeError::Usage(
                    "`--fix` cannot be combined with `--format` or `--summary`".to_string(),
                ));
            }
            if self.dry_run && self.verify {
                return Err(ModernizeError::Usage(
                    "`--verify` cannot be combined with `--dry-run`".to_string(),
                ));
            }
            let applicability = if self.allow_maybe_incorrect {
                FixApplicabilityPolicy::IncludeMaybeIncorrect
            } else {
                FixApplicabilityPolicy::MachineApplicableOnly
            };
            let execution = if self.dry_run {
                FixExecutionMode::DryRun
            } else {
                FixExecutionMode::Apply {
                    dirty_tree: if self.allow_dirty {
                        DirtyTreePolicy::AllowDirty
                    } else {
                        DirtyTreePolicy::RequireClean
                    },
                    verify: if self.verify {
                        VerifyMode::CargoCheck
                    } else {
                        VerifyMode::Skip
                    },
                }
            };
            return Ok(CliAction::Fix(FixPlan {
                scan,
                applicability,
                execution,
            }));
        }

        if self.write_keep {
            if self.format.is_some() || self.summary {
                return Err(ModernizeError::Usage(
                    "`--write-keep` cannot be combined with `--format` or `--summary`".to_string(),
                ));
            }
            let trimmed_reason = self
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ModernizeError::Usage(
                        "`--write-keep` requires a non-empty `--reason <TEXT>` explaining why baseline findings are kept"
                            .to_string(),
                    )
                })?
                .to_string();
            return Ok(CliAction::WriteKeep(KeepPlan {
                scan,
                reason: trimmed_reason,
            }));
        }

        Ok(CliAction::Scan(ScanPlan {
            scan,
            format: self.format.unwrap_or_default(),
            summary_only: self.summary,
            check: self.check,
        }))
    }
}

fn strip_cargo_subcommand_token<I, T>(iter: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut args: Vec<OsString> = iter.into_iter().map(Into::into).collect();
    if args.get(1).and_then(|s| s.to_str()) == Some("modernize") {
        args.remove(1);
    }
    args
}

fn collect_subcommand_rejected_flags(args: &CliArgs) -> Vec<&'static str> {
    let mut rejected = Vec::new();
    if !args.paths.is_empty() {
        rejected.push("positional `<PATH>`");
    }
    if args.format.is_some() {
        rejected.push("`--format`");
    }
    if args.check {
        rejected.push("`--check`");
    }
    if args.summary {
        rejected.push("`--summary`");
    }
    if args.since.is_some() {
        rejected.push("`--since`");
    }
    if !args.rules_only.is_empty() {
        rejected.push("`--rule`");
    }
    if args.diff.is_some() {
        rejected.push("`--diff`");
    }
    if args.clippy_messages.is_some() {
        rejected.push("`--clippy-messages`");
    }
    if args.limit.is_some() {
        rejected.push("`--limit`");
    }
    if args.write_keep {
        rejected.push("`--write-keep`");
    }
    if args.reason.is_some() {
        rejected.push("`--reason`");
    }
    if args.fix {
        rejected.push("`--fix`");
    }
    if args.allow_maybe_incorrect {
        rejected.push("`--allow-maybe-incorrect`");
    }
    if args.dry_run {
        rejected.push("`--dry-run`");
    }
    if args.allow_dirty {
        rejected.push("`--allow-dirty`");
    }
    if args.verify {
        rejected.push("`--verify`");
    }
    rejected
}

fn decode_subcommand(
    subcmd: ModernizeSubcommand,
    args: CliArgs,
) -> Result<CliAction, ModernizeError> {
    match subcmd {
        ModernizeSubcommand::Guidelines { action } => {
            let mut rejected = Vec::new();
            if !args.enable.is_empty() {
                rejected.push("`--enable`");
            }
            if !args.disable.is_empty() {
                rejected.push("`--disable`");
            }
            if args.preview {
                rejected.push("`--preview`");
            }
            if !rejected.is_empty() {
                return Err(ModernizeError::Usage(format!(
                    "{} cannot be combined with `guidelines`",
                    rejected.join(", ")
                )));
            }
            match action {
                GuidelinesSubcommand::List {
                    msrv,
                    since,
                    edition,
                    impact,
                    class,
                    format,
                } => Ok(CliAction::Guidelines(GuidelinesListPlan {
                    workspace: WorkspaceScopeArgs {
                        packages: args.packages,
                        manifest_path: args.manifest_path,
                        assume_rust_version: args.assume_rust_version,
                        ignore_clippy_conf_dir: args.ignore_clippy_conf_dir,
                    },
                    msrv,
                    since,
                    edition,
                    impact,
                    class,
                    format,
                })),
            }
        }
        ModernizeSubcommand::Explain { ids } => {
            let mut rejected = Vec::new();
            if !args.packages.is_empty() {
                rejected.push("`--package`");
            }
            if args.manifest_path.is_some() {
                rejected.push("`--manifest-path`");
            }
            if !args.enable.is_empty() {
                rejected.push("`--enable`");
            }
            if !args.disable.is_empty() {
                rejected.push("`--disable`");
            }
            if args.preview {
                rejected.push("`--preview`");
            }
            if args.assume_rust_version.is_some() {
                rejected.push("`--assume-rust-version`");
            }
            if !rejected.is_empty() {
                return Err(ModernizeError::Usage(format!(
                    "{} cannot be combined with `explain`",
                    rejected.join(", ")
                )));
            }
            Ok(CliAction::Explain { ids })
        }
        ModernizeSubcommand::Why { id, location } => Ok(CliAction::Why(WhyPlan {
            workspace: WorkspaceScopeArgs {
                packages: args.packages,
                manifest_path: args.manifest_path,
                assume_rust_version: args.assume_rust_version,
                ignore_clippy_conf_dir: args.ignore_clippy_conf_dir,
            },
            id,
            location,
            enable: args.enable,
            disable: args.disable,
            preview: args.preview,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(args: &[&str]) -> Result<CliAction, ModernizeError> {
        CliArgs::parse_from_iter(args.iter().copied()).into_action()
    }

    #[test]
    fn strips_cargo_subcommand_token_and_decodes_scan_plan() {
        let action = decode(&[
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
        ])
        .expect("valid scan args");
        let CliAction::Scan(plan) = action else {
            panic!("expected Scan, got {action:?}");
        };
        assert_eq!(plan.scan.workspace.packages, vec!["core-pkg"]);
        assert!(plan.check);
        assert_eq!(
            plan.scan.workspace.assume_rust_version,
            Some(RustMinorVersion::new(1, 88))
        );
        assert_eq!(plan.format, OutputFormat::Json);
        assert_eq!(plan.scan.paths, vec![PathBuf::from("src/lib.rs")]);
        assert!(plan.scan.is_narrowed());
    }

    #[test]
    fn decodes_guidelines_explain_and_why_subcommands() {
        let gl = decode(&[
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
        ])
        .expect("guidelines list json");
        assert_eq!(
            gl,
            CliAction::Guidelines(GuidelinesListPlan {
                workspace: WorkspaceScopeArgs {
                    packages: Vec::new(),
                    manifest_path: None,
                    assume_rust_version: None,
                    ignore_clippy_conf_dir: false,
                },
                msrv: Some(RustMinorVersion::new(1, 98)),
                since: Some(RustMinorVersion::new(1, 88)),
                edition: None,
                impact: Some(RuleImpact::High),
                class: Some(RuleClass::C4),
                format: GuidelinesFormat::Json,
            })
        );

        let ex = decode(&[
            "cargo-modernize",
            "modernize",
            "explain",
            "duration-units",
            "bool-ok-or",
        ])
        .expect("explain multi-id");
        assert_eq!(
            ex,
            CliAction::Explain {
                ids: vec!["duration-units".to_string(), "bool-ok-or".to_string()]
            }
        );

        let why = decode(&[
            "cargo-modernize",
            "why",
            "--assume-rust-version",
            "1.75",
            "duration-units",
            "src/lib.rs:42:9",
        ])
        .expect("why subcommand");
        let CliAction::Why(why_plan) = why else {
            panic!("expected Why, got {why:?}");
        };
        assert_eq!(why_plan.id, "duration-units");
        assert_eq!(why_plan.location, "src/lib.rs:42:9");
        assert_eq!(
            why_plan.workspace.assume_rust_version,
            Some(RustMinorVersion::new(1, 75))
        );
    }

    #[test]
    fn decodes_diff_clippy_fix_and_write_keep_plans() {
        let CliAction::Scan(bare) =
            decode(&["cargo-modernize", "--diff", "--format", "compact"]).expect("bare diff")
        else {
            panic!("expected Scan");
        };
        assert_eq!(bare.scan.diff, Some(DiffInput::WorkingTree));
        assert_eq!(bare.format, OutputFormat::Compact);
        assert!(bare.scan.is_narrowed());

        let CliAction::Scan(stdin_diff) =
            decode(&["cargo-modernize", "--diff", "-", "--since", "1.86"]).expect("stdin diff")
        else {
            panic!("expected Scan");
        };
        assert_eq!(stdin_diff.scan.diff, Some(DiffInput::Stdin));
        assert_eq!(stdin_diff.scan.since, Some(RustMinorVersion::new(1, 86)));

        let CliAction::Scan(rev_with_path) =
            decode(&["cargo-modernize", "--diff", "main", "src/lib.rs"]).expect("rev with path")
        else {
            panic!("expected Scan");
        };
        assert_eq!(
            rev_with_path.scan.diff,
            Some(DiffInput::RevOrPath("main".to_string()))
        );
        assert_eq!(rev_with_path.scan.paths, vec![PathBuf::from("src/lib.rs")]);

        let CliAction::Fix(fix_plan) = decode(&[
            "cargo-modernize",
            "--fix",
            "--allow-maybe-incorrect",
            "--allow-dirty",
            "--verify",
        ])
        .expect("fix plan") else {
            panic!("expected Fix");
        };
        assert_eq!(
            fix_plan.applicability,
            FixApplicabilityPolicy::IncludeMaybeIncorrect
        );
        assert_eq!(
            fix_plan.execution,
            FixExecutionMode::Apply {
                dirty_tree: DirtyTreePolicy::AllowDirty,
                verify: VerifyMode::CargoCheck,
            }
        );

        let CliAction::WriteKeep(keep_plan) = decode(&[
            "cargo-modernize",
            "--write-keep",
            "--reason",
            "  onboarding baseline  ",
        ])
        .expect("keep plan") else {
            panic!("expected WriteKeep");
        };
        assert_eq!(keep_plan.reason, "onboarding baseline");

        let CliAction::Scan(clippy_stdin) =
            decode(&["cargo-modernize", "--clippy-messages", "-"]).expect("clippy stdin")
        else {
            panic!("expected Scan");
        };
        assert_eq!(clippy_stdin.scan.clippy, Some(ClippyInput::Stdin));
    }

    #[test]
    fn rejects_scan_only_flags_before_subcommands() {
        for bad in [
            &["cargo-modernize", "--summary", "guidelines", "list"][..],
            &["cargo-modernize", "--since", "1.88", "guidelines", "list"][..],
            &["cargo-modernize", "--format", "json", "guidelines", "list"][..],
            &["cargo-modernize", "--format", "text", "guidelines", "list"][..],
            &[
                "cargo-modernize",
                "--limit",
                "5",
                "explain",
                "duration-units",
            ][..],
            &[
                "cargo-modernize",
                "--rule",
                "duration-units",
                "explain",
                "duration-units",
            ][..],
            &[
                "cargo-modernize",
                "--diff",
                "HEAD",
                "why",
                "duration-units",
                "src/lib.rs:1",
            ][..],
            &[
                "cargo-modernize",
                "--clippy-messages",
                "clippy.json",
                "guidelines",
                "list",
            ][..],
            &["cargo-modernize", "--check", "explain", "duration-units"][..],
            &["cargo-modernize", "-p", "foo", "explain", "duration-units"][..],
            &[
                "cargo-modernize",
                "--enable",
                "pin-macro",
                "guidelines",
                "list",
            ][..],
        ] {
            let err = decode(bad).expect_err(&format!("expected rejection for {bad:?}"));
            assert!(
                matches!(err, ModernizeError::Usage(_)),
                "expected Usage error for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_incompatible_flag_combinations_and_option_like_diff_values() {
        assert!(
            CliArgs::try_parse_from_iter(["cargo-modernize", "--diff", "--evil-flag"]).is_err(),
            "clap must reject `--diff --evil-flag`"
        );

        for bad in [
            &["cargo-modernize", "--diff=--evil-flag"][..],
            &["cargo-modernize", "--diff=HEAD..--all"][..],
            &["cargo-modernize", "--diff=HEAD...--evil"][..],
            &["cargo-modernize", "--diff", "   "][..],
            &["cargo-modernize", "--fix", "--format", "json"][..],
            &["cargo-modernize", "--fix", "--format", "text"][..],
            &["cargo-modernize", "--fix", "--summary"][..],
            &[
                "cargo-modernize",
                "--write-keep",
                "--reason",
                "ok",
                "--format",
                "json",
            ][..],
            &[
                "cargo-modernize",
                "--write-keep",
                "--reason",
                "ok",
                "--summary",
            ][..],
            &["cargo-modernize", "--write-keep", "--reason", "   \t\n "][..],
            &["cargo-modernize", "--diff", "-", "--clippy-messages", "-"][..],
        ] {
            let err = decode(bad).expect_err(&format!("expected rejection for {bad:?}"));
            assert!(
                matches!(err, ModernizeError::Usage(_)),
                "expected Usage error for {bad:?}, got {err:?}"
            );
        }
    }
}
