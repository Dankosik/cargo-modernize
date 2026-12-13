//! Cargo `compiler-message` JSON Lines stream formatter (`--format json`).

use super::{TEXT_REPORT_FORMAT_VERSION, compute_rustfix_deferrals, first_line_trimmed};
use cargo_modernize_core::{
    Applicability, CatalogBundle, CrateTier, LineCol, RuleTrack, RustEdition, RustMinorVersion,
    TargetKind, VerifiedBy, WorkspaceFinding, WorkspaceScanReport, WorkspaceScanStats,
};
use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Display};
use std::io::{self, Write};
use std::path::Path;

/// Options governing `--format json` output.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JsonRenderOptions {
    pub summary_only: bool,
    pub clippy_messages_supplied: bool,
}

fn serialize_display<T: Display, S: Serializer>(val: &T, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(val)
}

fn serialize_opt_display<T: Display, S: Serializer>(
    val: &Option<T>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(v) => s.collect_str(v),
        None => s.serialize_none(),
    }
}

fn serialize_version_pair<S: Serializer>(
    covers: &[RustMinorVersion; 2],
    s: S,
) -> Result<S::Ok, S::Error> {
    let &[min_cov, max_cov] = covers;
    let mut seq = s.serialize_seq(Some(2))?;
    seq.serialize_element(&DisplayValue(min_cov))?;
    seq.serialize_element(&DisplayValue(max_cov))?;
    seq.end()
}

struct DisplayValue<T>(T);

impl<T: Display> Serialize for DisplayValue<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

enum PackageIdField<'a> {
    Explicit(&'a str),
    Synthetic {
        manifest_path: &'a Path,
        package_name: &'a str,
    },
}

impl Display for PackageIdField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Explicit(id) => f.write_str(id),
            Self::Synthetic {
                manifest_path,
                package_name,
            } => write!(
                f,
                "path+file://{}#{}@0.0.0",
                manifest_path.parent().unwrap_or(manifest_path).display(),
                package_name
            ),
        }
    }
}

enum DiagnosticText<'a> {
    Plain(&'a str),
    Prefixed(&'static str, &'a str),
}

impl Display for DiagnosticText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(s) => f.write_str(s),
            Self::Prefixed(prefix, s) => {
                f.write_str(prefix)?;
                f.write_str(s)
            }
        }
    }
}

struct RenderedHeader<'a> {
    rel_path: &'a str,
    line: usize,
    column: usize,
    rule_id: &'a str,
    summary: &'a str,
}

impl Display for RenderedHeader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}: warning[cargo_modernize::{}]: {}",
            self.rel_path, self.line, self.column, self.rule_id, self.summary
        )
    }
}

#[derive(Clone, Copy)]
struct SpanLinesRef<'a> {
    lines: &'a [(usize, String)],
    start: LineCol,
    end: LineCol,
}

impl Serialize for SpanLinesRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.lines.len()))?;
        for (line_no, raw_line) in self.lines {
            let clean_line = raw_line.trim_end_matches('\r');
            let char_len = clean_line.chars().count();
            let hl_start = if *line_no == self.start.line {
                self.start.column.min(char_len + 1).max(1)
            } else {
                1
            };
            let hl_end = if *line_no == self.end.line {
                self.end.column.min(char_len + 1).max(hl_start)
            } else {
                (char_len + 1).max(hl_start)
            };
            seq.serialize_element(&RustcDiagnosticSpanLine {
                text: clean_line,
                highlight_start: hl_start,
                highlight_end: hl_end,
            })?;
        }
        seq.end()
    }
}

enum SpanSlot<'a> {
    Empty,
    One(RustcDiagnosticSpan<'a>),
}

impl Serialize for SpanSlot<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Empty => serializer.serialize_seq(Some(0))?.end(),
            Self::One(span) => {
                let mut seq = serializer.serialize_seq(Some(1))?;
                seq.serialize_element(span)?;
                seq.end()
            }
        }
    }
}

#[derive(Serialize)]
struct CargoCompilerMessageEnvelope<'a> {
    reason: &'static str,
    #[serde(serialize_with = "serialize_display")]
    package_id: PackageIdField<'a>,
    manifest_path: Cow<'a, str>,
    target: CargoJsonTarget<'a>,
    message: RustcDiagnostic<'a>,
    modernize: ModernizeRuleMetadata<'a>,
}

#[derive(Serialize)]
struct CargoJsonTarget<'a> {
    kind: [&'static str; 1],
    crate_types: [&'static str; 1],
    name: &'a str,
    src_path: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    edition: Option<&'static str>,
    doc: bool,
    doctest: bool,
    test: bool,
}

#[derive(Serialize)]
struct RustcDiagnostic<'a> {
    #[serde(serialize_with = "serialize_display")]
    message: DiagnosticText<'a>,
    code: Option<RustcDiagnosticCode<'a>>,
    level: &'static str,
    spans: SpanSlot<'a>,
    children: Vec<RustcDiagnostic<'a>>,
    #[serde(serialize_with = "serialize_opt_display")]
    rendered: Option<RenderedHeader<'a>>,
}

impl<'a> RustcDiagnostic<'a> {
    fn note(prefix: &'static str, body: &'a str) -> Self {
        Self {
            message: DiagnosticText::Prefixed(prefix, body),
            code: None,
            level: "note",
            spans: SpanSlot::Empty,
            children: Vec::new(),
            rendered: None,
        }
    }
}

#[derive(Serialize)]
struct RustcDiagnosticCode<'a> {
    #[serde(serialize_with = "serialize_display")]
    code: DiagnosticText<'a>,
    explanation: Option<&'static str>,
}

#[derive(Clone, Copy, Serialize)]
struct RustcDiagnosticSpan<'a> {
    file_name: &'a str,
    byte_start: usize,
    byte_end: usize,
    line_start: usize,
    line_end: usize,
    column_start: usize,
    column_end: usize,
    is_primary: bool,
    text: SpanLinesRef<'a>,
    label: Option<&'static str>,
    suggested_replacement: Option<&'a str>,
    suggestion_applicability: Option<&'static str>,
    expansion: Option<()>,
}

#[derive(Serialize)]
struct RustcDiagnosticSpanLine<'a> {
    text: &'a str,
    highlight_start: usize,
    highlight_end: usize,
}

#[derive(Serialize)]
struct ModernizeRuleMetadata<'a> {
    rule_id: &'a str,
    aliases: &'a [String],
    track: RuleTrack,
    #[serde(serialize_with = "serialize_display")]
    since: RustMinorVersion,
    requires: &'a [String],
    crate_tier: Option<CrateTier>,
    confidence: cargo_modernize_core::Confidence,
    applicability: Option<&'static str>,
    verified_by: Option<VerifiedBy>,
    check_condition: &'a Option<String>,
    keep_when: &'a Option<String>,
    behavior: &'a cargo_modernize_core::BehaviorSpec,
    semver: cargo_modernize_core::SemverImpact,
    semver_position: cargo_modernize_core::SemverPosition,
    cfg_guarded: bool,
    origin: &'a cargo_modernize_core::FindingOrigin,
    msrv_reliable: bool,
    scope_chain: &'a str,
    fingerprint: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    rustfix_deferred: bool,
}

#[derive(Serialize)]
struct ModernizeSummaryEnvelope<'a> {
    reason: &'static str,
    format_version: u32,
    #[serde(serialize_with = "serialize_version_pair")]
    covers: [RustMinorVersion; 2],
    basis: Vec<JsonBasisEntry<'a>>,
    warnings: &'a [String],
    sites_found: usize,
    sites_reported: usize,
    rules_matched: usize,
    clippy_messages_supplied: bool,
    stats: &'a WorkspaceScanStats,
}

#[derive(Serialize)]
struct JsonBasisEntry<'a> {
    packages: &'a [String],
    #[serde(serialize_with = "serialize_display")]
    rust_version: RustMinorVersion,
    reliable: bool,
    source: &'a str,
    edition: &'static str,
    static_manifest: bool,
}

/// Streams `rustc`/`rustfix`-compatible `compiler-message` JSON Lines followed by one
/// `modernize-summary` envelope.
pub(crate) fn write_json_report(
    report: &WorkspaceScanReport,
    displayed_findings: &[WorkspaceFinding],
    catalog: &CatalogBundle,
    opts: JsonRenderOptions,
    w: &mut impl Write,
) -> io::Result<()> {
    let mut rule_req_tier: HashMap<&str, (&[String], Option<CrateTier>)> = HashMap::with_capacity(
        catalog.ast_rules.len() + catalog.manifest_rules.len() + catalog.text_rules.len(),
    );
    for r in &catalog.ast_rules {
        rule_req_tier.insert(
            r.meta.id.as_str(),
            (r.meta.requires.as_slice(), Some(r.meta.crate_tier)),
        );
    }
    for mr in &catalog.manifest_rules {
        rule_req_tier.insert(mr.id.as_str(), (mr.requires.as_slice(), None));
    }
    for tr in &catalog.text_rules {
        rule_req_tier.insert(tr.spec.id.as_str(), (tr.spec.requires.as_slice(), None));
    }

    let mut distinct_rules = BTreeSet::new();
    for f in displayed_findings {
        distinct_rules.insert(f.rule_id.as_str());
    }

    if !opts.summary_only {
        let finding_deferred =
            compute_rustfix_deferrals(displayed_findings, |f| (f, f.rel_path.as_str()));
        for (f, &is_deferred) in displayed_findings.iter().zip(&finding_deferred) {
            let (requires, crate_tier) = rule_req_tier
                .get(f.rule_id.as_str())
                .copied()
                .unwrap_or((&[], None));
            write_compiler_message_envelope(w, f, requires, crate_tier, is_deferred)?;
        }
    }

    let basis_entries: Vec<JsonBasisEntry<'_>> = report
        .basis_groups
        .iter()
        .map(|bg| JsonBasisEntry {
            packages: &bg.packages,
            rust_version: bg.basis.version,
            reliable: bg.basis.reliable,
            source: &bg.basis.source_label,
            edition: bg.edition.as_str(),
            static_manifest: bg.static_manifest,
        })
        .collect();

    let summary_env = ModernizeSummaryEnvelope {
        reason: "modernize-summary",
        format_version: TEXT_REPORT_FORMAT_VERSION,
        covers: report.covers,
        basis: basis_entries,
        warnings: &report.warnings,
        sites_found: report.findings.len(),
        sites_reported: displayed_findings.len(),
        rules_matched: distinct_rules.len(),
        clippy_messages_supplied: opts.clippy_messages_supplied,
        stats: &report.stats,
    };
    serde_json::to_writer(&mut *w, &summary_env).map_err(io::Error::other)?;
    w.write_all(b"\n")
}

fn write_compiler_message_envelope(
    w: &mut impl Write,
    f: &WorkspaceFinding,
    requires: &[String],
    crate_tier: Option<CrateTier>,
    rustfix_deferred: bool,
) -> io::Result<()> {
    let package_id = match f.package_id.as_deref() {
        Some(id) => PackageIdField::Explicit(id),
        None => PackageIdField::Synthetic {
            manifest_path: f.manifest_path.as_path(),
            package_name: f.package_name.as_str(),
        },
    };

    let (kind_str, crate_type_str) = match f.target_kind {
        Some(TargetKind::Lib) => ("lib", "lib"),
        Some(TargetKind::ProcMacro) => ("proc-macro", "proc-macro"),
        Some(TargetKind::Bin) => ("bin", "bin"),
        Some(TargetKind::Test) => ("test", "bin"),
        Some(TargetKind::Example) => ("example", "bin"),
        Some(TargetKind::Bench) => ("bench", "bin"),
        Some(TargetKind::CustomBuild) => ("custom-build", "bin"),
        None => match f.track {
            RuleTrack::Manifest => ("manifest", "manifest"),
            RuleTrack::Text => ("text", "text"),
            RuleTrack::Ast => ("lib", "lib"),
        },
    };

    let target = CargoJsonTarget {
        kind: [kind_str],
        crate_types: [crate_type_str],
        name: f.target_name.as_deref().unwrap_or(&f.package_name),
        src_path: f
            .target_src_path
            .as_ref()
            .unwrap_or(&f.disk_path)
            .to_string_lossy(),
        edition: f.target_edition.map(RustEdition::as_str),
        doc: matches!(f.target_kind, Some(TargetKind::Lib | TargetKind::Bin)),
        doctest: f.target_kind == Some(TargetKind::Lib),
        test: f.target_kind.is_some(),
    };

    let primary_span = RustcDiagnosticSpan {
        file_name: &f.rel_path,
        byte_start: f.byte_range.start,
        byte_end: f.byte_range.end,
        line_start: f.start.line,
        line_end: f.end.line,
        column_start: f.start.column,
        column_end: f.end.column,
        is_primary: true,
        text: SpanLinesRef {
            lines: &f.context_lines,
            start: f.start,
            end: f.end,
        },
        label: None,
        // https://docs.rs/rustfix/latest/rustfix/fn.collect_suggestions.html — replacements live on child help spans.
        suggested_replacement: None,
        suggestion_applicability: None,
        expansion: None,
    };

    let has_help = !rustfix_deferred && f.suggested_replacement.is_some();
    let child_cap = usize::from(has_help)
        + usize::from(f.keep_when.is_some())
        + usize::from(f.check_condition.is_some());
    let mut children = Vec::with_capacity(child_cap);
    let app_str = f.applicability.map(Applicability::as_str);
    if !rustfix_deferred && let Some(ref repl) = f.suggested_replacement {
        let help_span = RustcDiagnosticSpan {
            suggested_replacement: Some(repl.as_str()),
            suggestion_applicability: Some(app_str.unwrap_or("MaybeIncorrect")),
            ..primary_span
        };
        children.push(RustcDiagnostic {
            message: DiagnosticText::Plain("replace with the modernized form"),
            code: None,
            level: "help",
            spans: SpanSlot::One(help_span),
            children: Vec::new(),
            rendered: None,
        });
    }
    if let Some(ref kw) = f.keep_when {
        children.push(RustcDiagnostic::note("keep when: ", kw));
    }
    if let Some(ref cc) = f.check_condition {
        children.push(RustcDiagnostic::note("check: ", cc));
    }

    let message = RustcDiagnostic {
        message: DiagnosticText::Plain(&f.message),
        code: Some(RustcDiagnosticCode {
            code: DiagnosticText::Prefixed("cargo_modernize::", &f.rule_id),
            explanation: None,
        }),
        level: "warning",
        spans: SpanSlot::One(primary_span),
        children,
        rendered: Some(RenderedHeader {
            rel_path: &f.rel_path,
            line: f.start.line,
            column: f.start.column,
            rule_id: &f.rule_id,
            summary: first_line_trimmed(&f.message),
        }),
    };

    let env = CargoCompilerMessageEnvelope {
        reason: "compiler-message",
        package_id,
        manifest_path: f.manifest_path.to_string_lossy(),
        target,
        message,
        modernize: ModernizeRuleMetadata {
            rule_id: &f.rule_id,
            aliases: &f.rule_aliases,
            track: f.track,
            since: f.since,
            requires,
            crate_tier,
            confidence: f.confidence,
            applicability: app_str,
            verified_by: f.verified_by,
            check_condition: &f.check_condition,
            keep_when: &f.keep_when,
            behavior: &f.behavior,
            semver: f.semver,
            semver_position: f.semver_position,
            cfg_guarded: f.cfg_guarded,
            origin: &f.origin,
            msrv_reliable: f.msrv_reliable,
            scope_chain: &f.scope_chain,
            fingerprint: f.fingerprint.as_str(),
            rustfix_deferred,
        },
    };
    serde_json::to_writer(&mut *w, &env).map_err(io::Error::other)?;
    w.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_metadata::Message;
    use cargo_modernize_core::{
        BehaviorSpec, Confidence, FindingOrigin, RuleDefault, RuleStatus, SemverImpact,
        SemverPosition,
    };
    use std::io::Cursor;
    use std::path::PathBuf;

    fn sample_text_finding() -> WorkspaceFinding {
        WorkspaceFinding {
            track: RuleTrack::Text,
            fingerprint: serde_json::from_str("\"0123456789abcdef\"")
                .expect("valid test fingerprint"),
            rule_id: "libtest-no-capture".to_string(),
            rule_aliases: Vec::new(),
            since: RustMinorVersion::new(1, 88),
            confidence: Confidence::Check,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            message: "use `--no-capture`".to_string(),
            keep_when: None,
            check_condition: None,
            verified_by: None,
            behavior: BehaviorSpec::Keyword("none".to_string()),
            semver: SemverImpact::None,
            semver_position: SemverPosition::Body,
            cfg_guarded: false,
            origin: FindingOrigin::Text,
            applicability: Some(Applicability::MachineApplicable),
            suggested_replacement: Some("--no-capture".to_string()),
            package_id: None,
            package_name: "demo".to_string(),
            manifest_path: PathBuf::from("/ws/Cargo.toml"),
            target_name: None,
            target_kind: None,
            target_src_path: None,
            target_edition: None,
            disk_path: PathBuf::from("/ws/Makefile"),
            rel_path: "Makefile".to_string(),
            pkg_rel_path: "Makefile".to_string(),
            byte_range: 15..26,
            start: LineCol {
                byte_offset: 15,
                line: 2,
                column: 16,
            },
            end: LineCol {
                byte_offset: 26,
                line: 2,
                column: 27,
            },
            matched_text: "--nocapture".to_string(),
            context_lines: vec![(2, "\tcargo test -- --nocapture".to_string())],
            scope_chain: String::new(),
            structural_sketch: String::new(),
            clippy_lints: Vec::new(),
            allowed_clippy_lints: BTreeSet::new(),
            enclosing_anchor_lines: Vec::new(),
            msrv_reliable: true,
        }
    }

    #[test]
    fn omits_target_edition_for_non_rust_targets_and_roundtrips_with_cargo_metadata() {
        let finding = sample_text_finding();
        let mut buf = Vec::new();
        write_compiler_message_envelope(&mut buf, &finding, &[], None, false)
            .expect("serialize json");
        let parsed_val: serde_json::Value =
            serde_json::from_slice(&buf).expect("valid json object");
        assert!(
            parsed_val["target"].get("edition").is_none(),
            "non-Rust target must not fabricate an edition:\n{parsed_val}"
        );
        assert_eq!(
            parsed_val["message"]["spans"][0]["expansion"],
            serde_json::Value::Null
        );

        let msgs: Vec<Message> = Message::parse_stream(Cursor::new(&buf))
            .map(|r| r.expect("cargo_metadata must parse non-Rust target without edition"))
            .collect();
        assert_eq!(msgs.len(), 1);
    }
}
