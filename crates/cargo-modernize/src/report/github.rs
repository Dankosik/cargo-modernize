//! Native GitHub Actions workflow-command annotation formatter (`--format github`).

use super::{ApplicabilityBucket, first_line_trimmed, inline_snippet};
use cargo_modernize_core::{WorkspaceFinding, WorkspaceScanReport};
use std::fmt::{self, Write as _};
use std::io::{self, Write};

/// Options governing `--format github` output.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GithubRenderOptions {
    pub summary_only: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GithubEscapeMode {
    Data,
    Property,
}

/// Renders non-collapsing native GitHub Actions workflow commands (`--format github`).
pub(crate) fn write_github_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    opts: GithubRenderOptions,
    w: &mut impl Write,
) -> io::Result<()> {
    for warn in &report.warnings {
        w.write_all(b"::warning title=cargo-modernize::")?;
        write_escaped_github(w, warn, GithubEscapeMode::Data)?;
        w.write_all(b"\n")?;
    }

    for loc in &report.stats.panicked_locations {
        w.write_all(b"::error title=cargo-modernize::internal panic while scanning ")?;
        write_escaped_github(w, loc, GithubEscapeMode::Data)?;
        w.write_all(b" (please file a bug report)\n")?;
    }

    if !opts.summary_only {
        for f in displayed_findings {
            let app_label = ApplicabilityBucket::from_opt(f.applicability).label();
            let fp8 = f.fingerprint.short_hex();
            let base_msg = first_line_trimmed(&f.message);

            w.write_all(b"::warning file=")?;
            write_escaped_github(w, &f.rel_path, GithubEscapeMode::Property)?;
            write!(
                w,
                ",line={},col={},endLine={},endColumn={},title=",
                f.start.line, f.start.column, f.end.line, f.end.column
            )?;
            write_escaped_github(w, &f.rule_id, GithubEscapeMode::Property)?;
            w.write_all(b"::")?;
            write_escaped_github(w, base_msg, GithubEscapeMode::Data)?;
            write!(w, " [since {}, {app_label}, {fp8}]", f.since)?;
            if let Some(ref repl) = f.suggested_replacement
                && !repl.trim().is_empty()
            {
                if !f.matched_text.trim().is_empty() {
                    w.write_all(b" (`")?;
                    write_escaped_github_display(
                        w,
                        GithubEscapeMode::Data,
                        inline_snippet(&f.matched_text, 80),
                    )?;
                    w.write_all(b"` -> `")?;
                    write_escaped_github_display(
                        w,
                        GithubEscapeMode::Data,
                        inline_snippet(repl, 80),
                    )?;
                    w.write_all(b"`)")?;
                } else {
                    w.write_all(b" (-> `")?;
                    write_escaped_github_display(
                        w,
                        GithubEscapeMode::Data,
                        inline_snippet(repl, 80),
                    )?;
                    w.write_all(b"`)")?;
                }
            }
            w.write_all(b"\n")?;
        }
    }

    Ok(())
}

fn write_escaped_github(w: &mut impl Write, s: &str, mode: GithubEscapeMode) -> io::Result<()> {
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'%' => Some(b"%25"),
            b'\r' => Some(b"%0D"),
            b'\n' => Some(b"%0A"),
            b':' if mode == GithubEscapeMode::Property => Some(b"%3A"),
            b',' if mode == GithubEscapeMode::Property => Some(b"%2C"),
            _ => None,
        };
        if let Some(rep) = esc {
            if i > last {
                w.write_all(&bytes[last..i])?;
            }
            w.write_all(rep)?;
            last = i + 1;
        }
    }
    if last < bytes.len() {
        w.write_all(&bytes[last..])?;
    }
    Ok(())
}

struct GithubEscapingWriter<'a, W> {
    inner: &'a mut W,
    mode: GithubEscapeMode,
    err: Option<io::Error>,
}

impl<W: Write> fmt::Write for GithubEscapingWriter<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.err.is_some() {
            return Err(fmt::Error);
        }
        if let Err(e) = write_escaped_github(self.inner, s, self.mode) {
            self.err = Some(e);
            return Err(fmt::Error);
        }
        Ok(())
    }
}

fn write_escaped_github_display(
    w: &mut impl Write,
    mode: GithubEscapeMode,
    value: impl fmt::Display,
) -> io::Result<()> {
    let mut adapter = GithubEscapingWriter {
        inner: w,
        mode,
        err: None,
    };
    if write!(adapter, "{value}").is_err() {
        return Err(adapter.err.unwrap_or_else(|| {
            io::Error::other("formatting error while escaping GitHub command")
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_modernize_core::{
        CatalogBundle, DiscoveryOptions, EffectiveConfig, ScanScope, TEST_PANIC_RULE_ID,
        WorkspaceModel, scan_workspace,
    };
    use std::collections::BTreeSet;

    #[test]
    fn github_report_emits_error_annotation_for_caught_panics() {
        let td = tempfile::TempDir::new().expect("temp dir");
        std::fs::write(
            td.path().join("Cargo.toml"),
            "[package]\nname = \"panic_gh\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::create_dir_all(td.path().join("src")).expect("mkdir src");
        std::fs::write(
            td.path().join("src/lib.rs"),
            "pub fn trigger_modernize_test_panic() {}\n",
        )
        .expect("write lib.rs");
        let panic_cat = CatalogBundle::builtin()
            .expect("builtin catalog")
            .clone_with_test_panic_rule();
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            cwd: Some(td.path().to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover workspace");
        let mut enabled = BTreeSet::new();
        enabled.insert(TEST_PANIC_RULE_ID.to_string());
        let cfg = EffectiveConfig::load(
            &ws.workspace_root,
            &[ws.packages[0].pkg_dir.clone()],
            "0.3.6",
            enabled,
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("load config");
        let report = scan_workspace(&ws, &panic_cat, &cfg, &ScanScope::default()).expect("scan");
        assert_eq!(report.stats.panicked_locations.len(), 1);
        let mut buf = Vec::new();
        write_github_report(
            &report,
            &[],
            GithubRenderOptions {
                summary_only: false,
            },
            &mut buf,
        )
        .expect("render github report");
        let rendered = String::from_utf8(buf).expect("utf8");
        assert!(
            rendered.contains("::error title=cargo-modernize::internal panic while scanning ")
                && rendered.contains("src/lib.rs"),
            "expected GitHub ::error annotation for caught panic:\n{rendered}"
        );
    }
}
