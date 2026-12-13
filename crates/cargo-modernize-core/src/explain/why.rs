//! Context and rejection tracer (`cargo modernize why <id> <file:line[:col]>`).

use crate::catalog::{CatalogBundle, CatalogRuleRef};
use crate::config::EffectiveConfig;
use crate::context::{
    EnvTier, FileContext, TargetKind, compute_node_effective_context, detect_crate_root_env_tier,
};
use crate::engine::admission::{
    AdmissionTrack, AstFileReject, FileAdmission, FileModuleStatus, FindingAdmissionView,
    FindingSuppression, RuleAdmission, admit_ast_rule_for_file, admit_file_path,
    admit_finding_post_scan, admit_rule_config,
};
use crate::engine::{
    LineTraceInput, ScanFileOptions, ScopeScanEnv, parse_file_once, range_in_sorted_spans,
    scan_parsed_file_dual, trace_rule_rejects_on_line,
};
use crate::filters::{
    FileInlineKeeps, extract_file_inline_keeps, extract_file_inline_keeps_excluding,
};
use crate::fingerprint::FingerprintV1;
use crate::fs_util::{BoundedReadError, MAX_FILE_BYTES, read_bounded_utf8};
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{
    ManifestDetector, ManifestRuleSpec, TargetManifestInput, scan_manifest_toml,
};
use crate::path_util::normalize_rel_path_unix;
use crate::rule::{Applicability, CompiledRule};
use crate::scan_scope::{
    RuleTrack, SingleFileAttachment, attach_single_file_in_workspace,
    has_generated_marker_in_first_30_lines,
};
use crate::scope::{ExternalAliasSummary, ParentScopeLoader};
use crate::syntax_adapter::{
    LineIndex, NodeOrToken, RustEdition, SyntaxNode, TextRange, Utf8BomText,
};
use crate::text_rules::{CompiledTextRule, scan_text_file};
use crate::workspace::{DiscoveryOptions, PackageModel, WorkspaceModel, find_deepest_prefix};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::ops::Range;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct WhyOptions {
    pub manifest_path: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub assume_rust_version: Option<RustMinorVersion>,
    pub packages: Vec<String>,
    pub enable: Vec<String>,
    pub disable: Vec<String>,
    pub preview: bool,
    pub ignore_clippy_conf_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WhyLocation {
    pub file: PathBuf,
    pub line: usize,
    pub col: Option<usize>,
}

struct WhyTraceCtx<'a> {
    catalog: &'a CatalogBundle,
    canon_file: &'a Path,
    raw_text: &'a str,
    source_line_text: &'a str,
    loc: &'a WhyLocation,
    ws_opt: Option<&'a WorkspaceModel>,
    config: &'a EffectiveConfig,
    opts: &'a WhyOptions,
}

pub(crate) fn parse_why_location(raw: &str) -> Result<WhyLocation, String> {
    let trimmed = raw.trim();
    let Some((left, last_num_str)) = trimmed.rsplit_once(':') else {
        return Err(format!(
            "invalid location `{trimmed}`: expected `<file>:<line>` or `<file>:<line>:<col>`"
        ));
    };
    let last_num: usize = last_num_str.parse().map_err(|_| {
        format!("invalid line number `{last_num_str}` in `{trimmed}`: expected `<file>:<line>`")
    })?;
    if last_num == 0 {
        return Err(format!(
            "line/column numbers in `{trimmed}` are 1-based and must be >= 1"
        ));
    }

    if let Some((file_part, mid_num_str)) = left.rsplit_once(':')
        && !file_part.is_empty()
        && !(file_part.len() == 1 && file_part.as_bytes()[0].is_ascii_alphabetic())
        && let Ok(line_num) = mid_num_str.parse::<usize>()
    {
        if line_num == 0 {
            return Err(format!(
                "line number in `{trimmed}` is 1-based and must be >= 1"
            ));
        }
        return Ok(WhyLocation {
            file: PathBuf::from(file_part),
            line: line_num,
            col: Some(last_num),
        });
    }

    if left.is_empty() {
        return Err(format!(
            "missing file path in `{trimmed}`: expected `<file>:<line>`"
        ));
    }

    Ok(WhyLocation {
        file: PathBuf::from(left),
        line: last_num,
        col: None,
    })
}

pub fn explain_why_not_matched(
    catalog: &CatalogBundle,
    query: &str,
    raw_location: &str,
    opts: &WhyOptions,
) -> Result<String, crate::error::ModernizeError> {
    let trimmed_query = query.trim();
    let Some(resolved) = catalog.find_rule(trimmed_query) else {
        return Err(crate::error::ModernizeError::Usage(format!(
            "unknown rule `{trimmed_query}` in active catalog"
        )));
    };
    let loc = parse_why_location(raw_location).map_err(crate::error::ModernizeError::Usage)?;

    let cwd = match &opts.cwd {
        Some(c) => c.clone(),
        None => std::env::current_dir().map_err(|e| {
            crate::error::ModernizeError::io("failed to determine current directory", e)
        })?,
    };
    let candidate_path = if loc.file.is_absolute() {
        loc.file.clone()
    } else {
        let from_cwd = cwd.join(&loc.file);
        if from_cwd.is_file() {
            from_cwd
        } else if let Some(ref mp) = opts.manifest_path {
            let abs_mp = if mp.is_absolute() {
                mp.clone()
            } else {
                cwd.join(mp)
            };
            let from_ws = abs_mp
                .parent()
                .map(|dir| dir.join(&loc.file))
                .unwrap_or_else(|| from_cwd.clone());
            if from_ws.is_file() { from_ws } else { from_cwd }
        } else {
            from_cwd
        }
    };
    if !candidate_path.is_file() {
        return Err(crate::error::ModernizeError::Usage(format!(
            "file `{}` does not exist",
            loc.file.display()
        )));
    }
    let canon_file = candidate_path.canonicalize().map_err(|e| {
        crate::error::ModernizeError::io(
            format!("failed to canonicalize `{}`", candidate_path.display()),
            e,
        )
    })?;
    let raw_text_owned = match read_bounded_utf8(&canon_file, MAX_FILE_BYTES) {
        Ok(text) => text,
        Err(BoundedReadError::TooLarge { max_bytes }) => {
            return Err(crate::error::ModernizeError::Usage(format!(
                "file `{}` exceeds the {max_bytes}-byte scanner size limit",
                canon_file.display()
            )));
        }
        Err(BoundedReadError::NonUtf8) => {
            return Err(crate::error::ModernizeError::Usage(format!(
                "file `{}` is not valid UTF-8",
                canon_file.display()
            )));
        }
        Err(BoundedReadError::NotRegularFile) => {
            return Err(crate::error::ModernizeError::Usage(format!(
                "file `{}` is not a regular file",
                canon_file.display()
            )));
        }
        Err(BoundedReadError::Io(source)) => {
            return Err(crate::error::ModernizeError::io(
                format!("failed to read `{}`", canon_file.display()),
                source,
            ));
        }
    };
    let raw_text = raw_text_owned.as_str();

    let all_lines: Vec<&str> = raw_text.lines().collect();
    let max_line = all_lines.len().max(1);
    if loc.line > max_line {
        return Err(crate::error::ModernizeError::Usage(format!(
            "line {} is out of range for `{}` (file has {} line(s))",
            loc.line,
            loc.file.display(),
            all_lines.len()
        )));
    }
    let source_line_text = all_lines.get(loc.line - 1).copied().unwrap_or_default();

    let mut out = String::new();
    if let Some(alias) = resolved.matched_via_alias {
        let _ = writeln!(
            out,
            "note: `{alias}` is an alias for `{}`",
            resolved.canonical_id
        );
    }
    let loc_label = match loc.col {
        Some(c) => format!("{}:{}:{}", loc.file.display(), loc.line, c),
        None => format!("{}:{}", loc.file.display(), loc.line),
    };
    let _ = writeln!(
        out,
        "Tracing rule `{}` at {}",
        resolved.canonical_id, loc_label
    );
    let _ = writeln!(out, "  line {}: {}", loc.line, source_line_text.trim());

    let file_parent = canon_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| cwd.clone());
    let disc_opts = DiscoveryOptions {
        manifest_path: opts.manifest_path.clone(),
        cwd: Some(file_parent),
        explicit_target_paths: vec![canon_file.clone()],
        assume_rust_version: opts.assume_rust_version,
        ignore_clippy_conf_dir: opts.ignore_clippy_conf_dir,
        cargo_bin: None,
        rustc_bin: None,
    };

    let ws_opt = match WorkspaceModel::discover(&disc_opts) {
        Ok(ws) => Some(ws),
        Err(err) if opts.manifest_path.is_some() => return Err(err),
        Err(_) => None,
    };
    let pkg_filter: BTreeSet<String> = opts.packages.iter().cloned().collect();

    let config = if let Some(ref ws) = ws_opt {
        let pkg_dirs: Vec<PathBuf> = ws.packages.iter().map(|p| p.pkg_dir.clone()).collect();
        EffectiveConfig::load(
            &ws.workspace_root,
            &pkg_dirs,
            env!("CARGO_PKG_VERSION"),
            opts.enable.iter().cloned().collect(),
            opts.disable.iter().cloned().collect(),
            BTreeSet::new(),
            opts.preview,
        )?
    } else {
        EffectiveConfig {
            workspace_layer: None,
            package_layers: BTreeMap::new(),
            cli_enable: opts.enable.iter().cloned().collect(),
            cli_disable: opts.disable.iter().cloned().collect(),
            cli_only_rules: BTreeSet::new(),
            cli_preview: opts.preview,
        }
    };

    let attachment_opt = ws_opt
        .as_ref()
        .map(|ws| attach_single_file_in_workspace(ws, &config, &pkg_filter, &canon_file));

    let tctx = WhyTraceCtx {
        catalog,
        canon_file: &canon_file,
        raw_text,
        source_line_text,
        loc: &loc,
        ws_opt: ws_opt.as_ref(),
        config: &config,
        opts,
    };

    match resolved.rule {
        CatalogRuleRef::Guideline(meta) => {
            let _ = writeln!(
                out,
                "Result: `{}` is a guideline-only (`{}`) knowledge rule (requires type information / `rust-clippy`; no CST scanner detector runs for it).",
                meta.id,
                meta.class.label()
            );
        }
        CatalogRuleRef::Manifest(mrule) => {
            trace_manifest_rule_why(&mut out, mrule, &tctx, attachment_opt.as_ref());
        }
        CatalogRuleRef::Text(trule) => {
            trace_text_rule_why(&mut out, trule, &tctx, attachment_opt.as_ref());
        }
        CatalogRuleRef::Ast(arule) => {
            trace_ast_rule_why(&mut out, arule, &tctx, attachment_opt);
        }
    }

    Ok(out)
}

fn write_version_gate_reject(
    out: &mut String,
    rule_id: &str,
    since: RustMinorVersion,
    effective_msrv: RustMinorVersion,
) {
    let _ = writeln!(
        out,
        "Result: rejected by version gate — rule `{rule_id}` requires Rust >= {since}, but effective MSRV is Rust {effective_msrv}."
    );
}

fn write_edition_gate_reject(out: &mut String, rule_id: &str, req_ed: RustEdition, found_ed: &str) {
    let _ = writeln!(
        out,
        "Result: rejected by edition gate — rule `{rule_id}` requires edition >= {}, found {found_ed}.",
        req_ed.as_str()
    );
}

fn write_file_admission_reject(out: &mut String, rel_path: &str, adm: FileAdmission) {
    match adm {
        FileAdmission::Admitted => {}
        FileAdmission::ExcludedByConfig => {
            let _ = writeln!(
                out,
                "Result: rejected by exclude gate — `{rel_path}` is excluded by `.cargo-modernize.toml` `exclude`."
            );
        }
        FileAdmission::OutsideModuleTree => {
            let _ = writeln!(
                out,
                "Result: rejected by module-tree gate — `{rel_path}` is not reachable from any Cargo target module tree."
            );
        }
        FileAdmission::IncludedViaInclude => {
            let _ = writeln!(
                out,
                "Result: rejected by `include!(...)` gate — `{rel_path}` is included via `include!` and skipped."
            );
        }
        FileAdmission::Generated => {
            let _ = writeln!(
                out,
                "Result: rejected by generated-file gate — `{rel_path}` has a generated-file marker (`@generated` / `DO NOT EDIT` / `rust-bindgen`) in its first 30 lines."
            );
        }
        FileAdmission::HardExcludedText => {
            let _ = writeln!(
                out,
                "Result: rejected by file safety gate — `{rel_path}` is hard-excluded from text rules (`Cargo.toml`, `Cargo.lock`, `CHANGELOG*`/`RELEASES*`, and `.stderr`/`.stdout`/`.snap`/`.snap.new`/`.expect` snapshots are never rewritten by regex)."
            );
        }
    }
}

fn write_rule_admission_reject(out: &mut String, adm: RuleAdmission) {
    let why_disabled = match adm {
        RuleAdmission::Active => return,
        RuleAdmission::PreviewDisabled => {
            "rule has `status = \"preview\"` (pass `--preview` to enable)"
        }
        RuleAdmission::OffByDefault => {
            "rule has `default = \"off\"` (pass `--enable <id>` to enable)"
        }
        RuleAdmission::DisabledByConfig => {
            "rule is disabled by `.cargo-modernize.toml` or `--disable`"
        }
    };
    let _ = writeln!(out, "Result: rejected by config gate — {why_disabled}.");
}

fn write_finding_suppression(
    out: &mut String,
    rule_id: &str,
    start_line: usize,
    suppression: FindingSuppression<'_>,
) {
    match suppression {
        FindingSuppression::Admitted => {}
        FindingSuppression::ClippySameFixAllow(lint_name) => {
            let _ = writeln!(
                out,
                "Result: rule `{rule_id}` matched on line {start_line}, but is suppressed because `same-fix` Clippy lint `{lint_name}` is allowed/expected in scope."
            );
        }
        FindingSuppression::ConfigKeep(k) => {
            let scope_suffix = k
                .scope_selector
                .as_deref()
                .map(|s| format!("@{s}"))
                .unwrap_or_default();
            let fp_suffix = k
                .fingerprint
                .as_deref()
                .map(|fp| format!(" (fingerprint `{fp}`)"))
                .unwrap_or_default();
            let verdict_suffix = match k.verdict {
                crate::config::KeepVerdict::Keep => "",
                crate::config::KeepVerdict::NotApplicable => " (verdict = not-applicable)",
            };
            let _ = writeln!(
                out,
                "Result: rule `{rule_id}` matched on line {start_line}, but is suppressed by `.cargo-modernize.toml` keep rule `{}{scope_suffix}` for `{}`{fp_suffix}{verdict_suffix}.",
                k.rule_id, k.rel_path_pattern
            );
        }
        FindingSuppression::InlineKeep(keep_line) => {
            let _ = writeln!(
                out,
                "Result: rule `{rule_id}` matched on line {start_line}, but is suppressed by an inline `// cargo-modernize: keep` comment (line {keep_line})."
            );
        }
    }
}

fn extract_span_lines_borrowed<'a>(
    raw_text: &'a str,
    line_index: &LineIndex,
    start_line: usize,
    end_line: usize,
) -> Vec<&'a str> {
    if start_line == 0 || end_line < start_line {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(end_line - start_line + 1);
    for line_no in start_line..=end_line {
        let Some(range) = line_index.line_content_range(raw_text, line_no) else {
            break;
        };
        if let Some(slice) = raw_text.get(range) {
            out.push(slice);
        }
    }
    out
}

fn rel_path_from_dir_unix(base: &Path, path: &Path) -> String {
    let raw = path
        .strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned();
    normalize_rel_path_unix(&raw)
}

fn owning_package_for_file<'a>(
    ws_opt: Option<&'a WorkspaceModel>,
    canon_file: &Path,
) -> Option<&'a PackageModel> {
    let ws = ws_opt?;
    find_deepest_prefix(&ws.packages, canon_file, |p| p.pkg_dir.as_path()).map(|(_, p)| p)
}

fn line_overlaps_fenced_doc(
    line_range: Option<&Range<usize>>,
    fenced_doc_spans: &[(u32, u32)],
    bom: Utf8BomText<'_>,
) -> bool {
    let Some(lr) = line_range else {
        return false;
    };
    fenced_doc_spans.iter().any(|&(s, e)| {
        let dr = bom.to_disk_range(s as usize..e as usize);
        dr.start < lr.end && lr.start < dr.end
    })
}

fn node_covering_line(
    root: &SyntaxNode,
    bom: Utf8BomText<'_>,
    line_range: Option<&Range<usize>>,
) -> Option<SyntaxNode> {
    let lr = line_range?;
    let body_start = lr.start.saturating_sub(bom.bom_len);
    let body_end = lr.end.saturating_sub(bom.bom_len);
    let root_end = usize::from(root.text_range().end());
    let start = body_start.min(root_end);
    let end = body_end.min(root_end);
    if start > end {
        return None;
    }
    let s32 = u32::try_from(start).ok()?;
    let e32 = u32::try_from(end).ok()?;
    let range = TextRange::new(s32.into(), e32.into());
    match root.covering_element(range) {
        NodeOrToken::Node(n) => Some(n),
        NodeOrToken::Token(t) => t.parent(),
    }
}

fn file_module_status(attachment: Option<&SingleFileAttachment>) -> FileModuleStatus {
    match attachment {
        Some(SingleFileAttachment::RustOutsideModuleTree { .. }) => {
            FileModuleStatus::OutsideModuleTree
        }
        Some(SingleFileAttachment::RustIncludedViaInclude { .. }) => {
            FileModuleStatus::IncludedViaInclude
        }
        _ => FileModuleStatus::Attached,
    }
}

fn trace_manifest_rule_why(
    out: &mut String,
    rule: &ManifestRuleSpec,
    tctx: &WhyTraceCtx<'_>,
    attachment_opt: Option<&SingleFileAttachment>,
) {
    let fname = tctx
        .canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if fname != "Cargo.toml" {
        let _ = writeln!(
            out,
            "Result: rejected by track gate — manifest rule `{}` only applies to `Cargo.toml` files (found `{fname}`).",
            rule.id
        );
        return;
    }

    let manifest_pkg = tctx.ws_opt.and_then(|ws| {
        ws.packages
            .iter()
            .find(|p| p.manifest_path == tctx.canon_file)
    });
    let pkg_dir = manifest_pkg.map(|p| p.pkg_dir.as_path());
    let rel_path = match attachment_opt {
        Some(SingleFileAttachment::Manifest { rel_path, .. }) => rel_path.as_str(),
        _ => fname,
    };

    let file_adm = admit_file_path(
        tctx.config,
        tctx.canon_file,
        pkg_dir,
        file_module_status(attachment_opt),
        false,
        AdmissionTrack::Manifest,
    );
    if file_adm != FileAdmission::Admitted {
        write_file_admission_reject(out, rel_path, file_adm);
        return;
    }

    let rule_adm = admit_rule_config(
        tctx.config,
        &rule.id,
        &rule.aliases,
        rule.status,
        rule.default,
        pkg_dir,
    );
    if rule_adm != RuleAdmission::Active {
        write_rule_admission_reject(out, rule_adm);
        return;
    }

    let (
        Some(ws),
        Some(SingleFileAttachment::Manifest {
            is_workspace_root,
            is_workspace_member,
            package_name,
            effective_msrv,
            msrv_reliable,
            effective_edition,
            unconditional_root_lints,
            crate_root_lint_files,
            ..
        }),
    ) = (tctx.ws_opt, attachment_opt)
    else {
        let fallback_msrv = tctx
            .opts
            .assume_rust_version
            .unwrap_or_else(|| RustMinorVersion::new(1, 56));
        if fallback_msrv < rule.since {
            let _ = writeln!(
                out,
                "Result: rejected by version gate — rule `{}` requires Rust >= {}, but assumed MSRV is Rust {fallback_msrv}.",
                rule.id, rule.since
            );
        } else {
            let _ = writeln!(
                out,
                "Result: could not discover workspace context for `{}`.",
                tctx.canon_file.display()
            );
        }
        return;
    };

    let merged_msrv = if *is_workspace_root {
        (*effective_msrv).min(ws.manifest_ctx.min_workspace_msrv)
    } else {
        *effective_msrv
    };

    let _ = writeln!(
        out,
        "  context: Cargo.toml for `{package_name}`, effective MSRV = Rust {merged_msrv}, edition = {}",
        effective_edition.map_or("none (virtual workspace)", RustEdition::as_str)
    );

    if merged_msrv < rule.since {
        write_version_gate_reject(out, &rule.id, rule.since, merged_msrv);
        return;
    }

    if let Some(req_ed) = rule.edition
        && effective_edition.is_none_or(|ed| ed < req_ed)
    {
        write_edition_gate_reject(
            out,
            &rule.id,
            req_ed,
            effective_edition.map_or("none (virtual workspace)", RustEdition::as_str),
        );
        return;
    }

    let member_rel_dir = tctx
        .canon_file
        .parent()
        .and_then(|d| d.strip_prefix(&ws.workspace_root).ok());
    let target_input = TargetManifestInput {
        is_workspace_root: *is_workspace_root,
        is_workspace_member: *is_workspace_member,
        member_rel_dir,
        effective_msrv: *effective_msrv,
        msrv_reliable: *msrv_reliable,
        effective_edition: *effective_edition,
        unconditional_crate_root_lints: unconditional_root_lints,
        crate_root_lint_files,
    };
    let hits = scan_manifest_toml(tctx.raw_text, &target_input, &ws.manifest_ctx, &[rule]);
    if let Some(hit_idx) = hits
        .iter()
        .position(|h| h.start.line <= tctx.loc.line && tctx.loc.line <= h.end.line)
    {
        let hit = &hits[hit_idx];
        let pkg_rel_unix = manifest_pkg
            .map(|p| rel_path_from_dir_unix(&p.pkg_dir, tctx.canon_file))
            .unwrap_or_else(|| normalize_rel_path_unix(rel_path));
        let local_ordinal = hits[..hit_idx]
            .iter()
            .filter(|prev| {
                prev.rule_id == hit.rule_id
                    && prev.scope_chain == hit.scope_chain
                    && prev.structural_sketch == hit.structural_sketch
            })
            .count() as u32;
        let fp = FingerprintV1::compute(
            &hit.rule_id,
            package_name,
            &pkg_rel_unix,
            &hit.scope_chain,
            &hit.structural_sketch,
            local_ordinal,
        );
        let line_index = LineIndex::new(tctx.raw_text);
        let matched_text = tctx
            .raw_text
            .get(hit.byte_range.clone())
            .unwrap_or_default();
        let context_lines =
            extract_span_lines_borrowed(tctx.raw_text, &line_index, hit.start.line, hit.end.line);
        let empty_lints = BTreeSet::new();
        let anchor_lines = [hit.start.line];
        let view = FindingAdmissionView {
            rule_id: &hit.rule_id,
            rule_aliases: &hit.rule_aliases,
            disk_path: tctx.canon_file,
            scope_chain: &hit.scope_chain,
            matched_text,
            context_lines: &context_lines,
            fingerprint: &fp,
            clippy_lints: &[],
            allowed_clippy_lints: &empty_lints,
        };
        let keep_rules = tctx.config.all_keep_rules();
        let suppression = admit_finding_post_scan(&view, &keep_rules, || {
            let inline_keeps = if tctx.raw_text.contains("cargo-modernize:") {
                extract_file_inline_keeps(tctx.raw_text, rel_path, RuleTrack::Manifest)
            } else {
                FileInlineKeeps::default()
            };
            inline_keeps.find_matching_inline_keep_line(
                &hit.rule_id,
                &hit.rule_aliases,
                hit.start.line,
                hit.end.line,
                &anchor_lines,
            )
        });
        if !matches!(suppression, FindingSuppression::Admitted) {
            write_finding_suppression(out, &rule.id, hit.start.line, suppression);
            return;
        }
        let _ = writeln!(
            out,
            "Result: rule `{}` MATCHED on line {} (`{}`).",
            rule.id, hit.start.line, hit.structural_sketch
        );
        return;
    }

    let reason = match &rule.detector {
        ManifestDetector::RedundantResolverV2 => {
            if effective_edition.is_none() {
                "virtual workspace has no `[package]` table (removing `resolver = \"2\"` would silently downgrade Cargo to Resolver v1)"
            } else if *effective_edition != Some(RustEdition::Edition2021) {
                "package edition is not `2021` (in Edition 2024, removing `resolver = \"2\"` changes Cargo's resolver from v2 to v3)"
            } else {
                "line does not declare `resolver = \"2\"` under `[package]` or `[workspace]`"
            }
        }
        ManifestDetector::RedundantResolverV3 => {
            if effective_edition.is_none() {
                "virtual workspace has no `[package]` table (removing `resolver = \"3\"` would silently downgrade Cargo to Resolver v1)"
            } else if *effective_edition != Some(RustEdition::Edition2024) {
                "package edition is not `2024`"
            } else {
                "line does not declare `resolver = \"3\"` under `[package]` or `[workspace]`"
            }
        }
        ManifestDetector::WorkspaceDependencyInheritance => {
            if !ws.manifest_ctx.has_workspace_table || *is_workspace_root || !*is_workspace_member {
                "only workspace member `Cargo.toml` files inside a workspace with `[workspace.dependencies]` can inherit workspace dependencies"
            } else {
                "line does not declare a dependency matching `[workspace.dependencies]` with identical version and compatible `default-features`"
            }
        }
        ManifestDetector::WorkspacePackageInheritance => {
            if !ws.manifest_ctx.has_workspace_table || *is_workspace_root || !*is_workspace_member {
                "only workspace member `Cargo.toml` files inside a workspace with `[workspace.package]` can inherit package fields"
            } else {
                "line does not declare a `[package]` key matching `[workspace.package]` with an identical value"
            }
        }
        ManifestDetector::CrateLintsTable => {
            if unconditional_root_lints.is_empty() {
                "crate root (`src/lib.rs` / `src/main.rs`) has no unconditional `#![warn/deny/forbid/allow(...)]` attributes to migrate"
            } else {
                "`Cargo.toml` already defines `[lints]` or line is not `[package].name`"
            }
        }
        ManifestDetector::DeprecatedUnderscoreKeys => {
            "line does not use a deprecated Cargo table/key spelling (or modern spelling already exists in the same table)"
        }
    };
    let _ = writeln!(
        out,
        "Result: rejected by manifest detector `{:?}` — {reason}.",
        rule.detector
    );
}

fn trace_text_rule_why(
    out: &mut String,
    rule: &CompiledTextRule,
    tctx: &WhyTraceCtx<'_>,
    attachment_opt: Option<&SingleFileAttachment>,
) {
    let fname = tctx
        .canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let owning_pkg = owning_package_for_file(tctx.ws_opt, tctx.canon_file);
    let (
        rel_path,
        pkg_dir,
        package_name,
        pkg_rel_unix,
        effective_msrv,
        effective_edition,
        msrv_reliable,
    ) = match attachment_opt {
        Some(SingleFileAttachment::RustModule {
            pkg_dir,
            rel_path,
            basis,
            file_ctx,
            ..
        }) => (
            rel_path.clone(),
            Some(pkg_dir.as_path()),
            file_ctx.package_name.clone(),
            rel_path_from_dir_unix(pkg_dir, tctx.canon_file),
            basis.version,
            Some(file_ctx.edition),
            basis.reliable,
        ),
        Some(SingleFileAttachment::RustOutsideModuleTree { rel_path })
        | Some(SingleFileAttachment::RustIncludedViaInclude { rel_path }) => (
            rel_path.clone(),
            owning_pkg.map(|p| p.pkg_dir.as_path()),
            owning_pkg.map_or_else(String::new, |p| p.name.clone()),
            normalize_rel_path_unix(rel_path),
            tctx.opts
                .assume_rust_version
                .unwrap_or_else(|| tctx.catalog.max_covered()),
            None,
            true,
        ),
        Some(SingleFileAttachment::Text {
            rel_path,
            effective_msrv,
            msrv_reliable,
            effective_edition,
        }) => {
            let (pkg_name, pkg_rel) = match owning_pkg {
                Some(pkg) => (
                    pkg.name.clone(),
                    rel_path_from_dir_unix(&pkg.pkg_dir, tctx.canon_file),
                ),
                None => (
                    tctx.ws_opt
                        .and_then(|ws| ws.packages.first())
                        .map_or_else(|| "workspace".to_string(), |p| p.name.clone()),
                    normalize_rel_path_unix(rel_path),
                ),
            };
            (
                rel_path.clone(),
                owning_pkg.map(|p| p.pkg_dir.as_path()),
                pkg_name,
                pkg_rel,
                *effective_msrv,
                *effective_edition,
                *msrv_reliable,
            )
        }
        Some(SingleFileAttachment::Manifest {
            rel_path,
            package_name,
            ..
        }) => (
            rel_path.clone(),
            owning_pkg.map(|p| p.pkg_dir.as_path()),
            package_name.clone(),
            normalize_rel_path_unix(rel_path),
            tctx.opts
                .assume_rust_version
                .unwrap_or_else(|| tctx.catalog.max_covered()),
            None,
            true,
        ),
        None => (
            fname.to_string(),
            None,
            String::new(),
            normalize_rel_path_unix(fname),
            tctx.opts
                .assume_rust_version
                .unwrap_or_else(|| tctx.catalog.max_covered()),
            Some(RustEdition::Edition2021),
            true,
        ),
    };

    let file_adm = admit_file_path(
        tctx.config,
        tctx.canon_file,
        pkg_dir,
        file_module_status(attachment_opt),
        has_generated_marker_in_first_30_lines(tctx.raw_text),
        AdmissionTrack::Text,
    );
    if file_adm != FileAdmission::Admitted {
        write_file_admission_reject(out, &rel_path, file_adm);
        return;
    }

    let rule_adm = admit_rule_config(
        tctx.config,
        &rule.spec.id,
        &rule.spec.aliases,
        rule.spec.status,
        rule.spec.default,
        pkg_dir,
    );
    if rule_adm != RuleAdmission::Active {
        write_rule_admission_reject(out, rule_adm);
        return;
    }

    if rule.is_excluded_by_rule_globs(&rel_path) {
        let _ = writeln!(
            out,
            "Result: rejected by `exclude-files` glob gate — `{rel_path}` matches excluded globs [{}].",
            rule.spec.exclude_files.join(", ")
        );
        return;
    }
    if !rule.matches_rel_path(&rel_path) {
        let _ = writeln!(
            out,
            "Result: rejected by `files` glob gate — `{rel_path}` does not match rule file globs [{}].",
            rule.spec.files.join(", ")
        );
        return;
    }
    if effective_msrv < rule.spec.since {
        write_version_gate_reject(out, &rule.spec.id, rule.spec.since, effective_msrv);
        return;
    }
    if let Some(req_ed) = rule.spec.edition
        && effective_edition.is_none_or(|ed| ed < req_ed)
    {
        write_edition_gate_reject(
            out,
            &rule.spec.id,
            req_ed,
            effective_edition.map_or("unknown", RustEdition::as_str),
        );
        return;
    }

    let all_hits = scan_text_file(
        tctx.raw_text,
        &rel_path,
        effective_msrv,
        effective_edition,
        msrv_reliable,
        &[rule],
    );
    let is_rs = rel_path.ends_with(".rs");
    let lit_ranges =
        if is_rs && (!all_hits.is_empty() || tctx.raw_text.contains("cargo-modernize:")) {
            let bom = Utf8BomText::new(tctx.raw_text);
            let parsed = parse_file_once(
                bom,
                effective_edition.unwrap_or(RustEdition::Edition2024),
                true,
            );
            parsed.summary.string_literal_disk_ranges(bom)
        } else {
            Vec::new()
        };

    let line_has_raw_hit = all_hits
        .iter()
        .any(|h| h.start.line <= tctx.loc.line && tctx.loc.line <= h.end.line);
    let surviving_hits: Vec<_> = if is_rs {
        all_hits
            .iter()
            .filter(|h| range_in_sorted_spans(&h.byte_range, &lit_ranges))
            .collect()
    } else {
        all_hits.iter().collect()
    };

    if let Some(hit_idx) = surviving_hits
        .iter()
        .position(|h| h.start.line <= tctx.loc.line && tctx.loc.line <= h.end.line)
    {
        let hit = surviving_hits[hit_idx];
        let local_ordinal = surviving_hits[..hit_idx]
            .iter()
            .filter(|prev| {
                prev.rule_id == hit.rule_id && prev.structural_sketch == hit.structural_sketch
            })
            .count() as u32;
        let fp = FingerprintV1::compute(
            &hit.rule_id,
            &package_name,
            &pkg_rel_unix,
            "",
            &hit.structural_sketch,
            local_ordinal,
        );
        let line_index = LineIndex::new(tctx.raw_text);
        let matched_text = tctx
            .raw_text
            .get(hit.byte_range.clone())
            .unwrap_or_default();
        let context_lines =
            extract_span_lines_borrowed(tctx.raw_text, &line_index, hit.start.line, hit.end.line);
        let empty_lints = BTreeSet::new();
        let anchor_lines = [hit.start.line];
        let view = FindingAdmissionView {
            rule_id: &hit.rule_id,
            rule_aliases: &hit.rule_aliases,
            disk_path: tctx.canon_file,
            scope_chain: "",
            matched_text,
            context_lines: &context_lines,
            fingerprint: &fp,
            clippy_lints: &[],
            allowed_clippy_lints: &empty_lints,
        };
        let keep_rules = tctx.config.all_keep_rules();
        let suppression = admit_finding_post_scan(&view, &keep_rules, || {
            let inline_keeps = if tctx.raw_text.contains("cargo-modernize:") {
                if is_rs {
                    extract_file_inline_keeps_excluding(
                        tctx.raw_text,
                        &rel_path,
                        RuleTrack::Ast,
                        &lit_ranges,
                    )
                } else {
                    extract_file_inline_keeps(tctx.raw_text, &rel_path, RuleTrack::Text)
                }
            } else {
                FileInlineKeeps::default()
            };
            inline_keeps.find_matching_inline_keep_line(
                &hit.rule_id,
                &hit.rule_aliases,
                hit.start.line,
                hit.end.line,
                &anchor_lines,
            )
        });
        if !matches!(suppression, FindingSuppression::Admitted) {
            write_finding_suppression(out, &rule.spec.id, hit.start.line, suppression);
            return;
        }
        let _ = writeln!(
            out,
            "Result: text rule `{}` MATCHED on line {} (`{}`).",
            rule.spec.id, hit.start.line, hit.structural_sketch
        );
        return;
    }

    if is_rs && line_has_raw_hit {
        let _ = writeln!(
            out,
            "Result: rejected by Rust string-literal gate — text rule `{}` matched pattern `{}` on line {}, but outside a Rust string literal token.",
            rule.spec.id, rule.spec.pattern, tctx.loc.line
        );
    } else {
        let _ = writeln!(
            out,
            "Result: rejected by regex pattern — line {} (`{}`) did not match pattern `{}`.",
            tctx.loc.line,
            tctx.source_line_text.trim(),
            rule.spec.pattern
        );
    }
}

fn trace_ast_rule_why(
    out: &mut String,
    rule: &CompiledRule,
    tctx: &WhyTraceCtx<'_>,
    attachment_opt: Option<SingleFileAttachment>,
) {
    let meta = &rule.meta;
    if tctx.canon_file.extension().and_then(|s| s.to_str()) != Some("rs") {
        let _ = writeln!(
            out,
            "Result: rejected by track gate — Rust AST rule `{}` only applies to `.rs` files.",
            meta.id
        );
        return;
    }

    let bom = Utf8BomText::new(tctx.raw_text);
    let owning_pkg = owning_package_for_file(tctx.ws_opt, tctx.canon_file);

    let early_pkg_dir = match attachment_opt.as_ref() {
        Some(SingleFileAttachment::RustModule { pkg_dir, .. }) => Some(pkg_dir.as_path()),
        _ => owning_pkg.map(|p| p.pkg_dir.as_path()),
    };
    let early_rel_path = match attachment_opt.as_ref() {
        Some(
            SingleFileAttachment::RustModule { rel_path, .. }
            | SingleFileAttachment::RustOutsideModuleTree { rel_path }
            | SingleFileAttachment::RustIncludedViaInclude { rel_path },
        ) => rel_path.clone(),
        _ => tctx.loc.file.to_string_lossy().to_string(),
    };
    let file_adm = admit_file_path(
        tctx.config,
        tctx.canon_file,
        early_pkg_dir,
        file_module_status(attachment_opt.as_ref()),
        has_generated_marker_in_first_30_lines(tctx.raw_text),
        AdmissionTrack::Ast,
    );
    if file_adm != FileAdmission::Admitted {
        write_file_admission_reject(out, &early_rel_path, file_adm);
        return;
    }

    let (file_ctx, parsed_input, rel_path, pkg_dir_opt, scope_cache_holder) = match attachment_opt {
        Some(SingleFileAttachment::RustModule {
            rel_path,
            pkg_dir,
            file_ctx,
            scope_cache,
            ..
        }) => {
            let parsed_input = parse_file_once(bom, file_ctx.edition, true);
            (
                *file_ctx,
                parsed_input,
                rel_path,
                Some(pkg_dir),
                Some(scope_cache),
            )
        }
        _ => {
            let msrv = tctx
                .opts
                .assume_rust_version
                .unwrap_or_else(|| tctx.catalog.max_covered());
            let edition = RustEdition::Edition2024;
            let parsed_input = parse_file_once(bom, edition, true);
            let (env_tier, has_cfg_test_extern_std) =
                detect_crate_root_env_tier(&parsed_input.parsed.root, TargetKind::Lib);
            let fc = FileContext::builder(tctx.canon_file.to_string_lossy(), msrv, edition)
                .env_tier(env_tier, has_cfg_test_extern_std)
                .build();
            (
                fc,
                parsed_input,
                tctx.loc.file.to_string_lossy().to_string(),
                None,
                None,
            )
        }
    };
    let parent_loader: &dyn ParentScopeLoader = match &scope_cache_holder {
        Some(sc) => sc.as_ref(),
        None => &(),
    };
    let external_aliases = scope_cache_holder
        .as_ref()
        .map_or(ExternalAliasSummary::NONE, |sc| {
            sc.external_alias_summary(&file_ctx.display_path, &file_ctx.crate_root_keys)
        });
    let scope_env = ScopeScanEnv {
        parent_loader,
        external_aliases,
    };

    let _ = writeln!(
        out,
        "  context: file = `{}`, MSRV = Rust {}, edition = {}, env_tier = {:?}, target = {}",
        rel_path,
        file_ctx.msrv,
        file_ctx.edition.as_str(),
        file_ctx.env_tier,
        file_ctx.target_kind.as_str()
    );

    let rule_adm = admit_rule_config(
        tctx.config,
        &meta.id,
        &meta.aliases,
        meta.status,
        meta.default,
        pkg_dir_opt.as_deref(),
    );
    if rule_adm != RuleAdmission::Active {
        write_rule_admission_reject(out, rule_adm);
        return;
    }

    let max_tree_msrv = file_ctx.max_possible_msrv_in_tree(&parsed_input.parsed.root);
    if let Err(rej) = admit_ast_rule_for_file(meta, &file_ctx, max_tree_msrv) {
        match rej {
            AstFileReject::TargetKind { found } => {
                let allowed: Vec<&str> = meta.targets.iter().map(|t| t.as_str()).collect();
                let _ = writeln!(
                    out,
                    "Result: rejected by targets gate — rule `{}` requires target in [{}], found `{}`.",
                    meta.id,
                    allowed.join(", "),
                    found.as_str()
                );
            }
            AstFileReject::Msrv {
                required,
                max_tree_msrv,
            } => {
                write_version_gate_reject(out, &meta.id, required, max_tree_msrv);
            }
            AstFileReject::Dependency { dep } => {
                let _ = writeln!(
                    out,
                    "Result: rejected by dependency gate — rule `{}` requires crate `{dep}`, which is not declared for this target.",
                    meta.id
                );
            }
        }
        return;
    }

    let single_scan = scan_parsed_file_dual(
        tctx.raw_text,
        &parsed_input,
        &file_ctx,
        &[rule],
        &[],
        scope_env,
        ScanFileOptions::default(),
    );

    let matching_hit = single_scan
        .active_findings
        .iter()
        .filter(|f| f.start.line <= tctx.loc.line && tctx.loc.line <= f.end.line)
        .find(|f| {
            tctx.loc.col.is_none_or(|c| {
                let starts_ok = f.start.line < tctx.loc.line || f.start.column <= c;
                let ends_ok = f.end.line > tctx.loc.line || c <= f.end.column;
                starts_ok && ends_ok
            })
        });

    if matching_hit.is_none()
        && let Some(req_col) = tctx.loc.col
        && let Some(other) = single_scan
            .active_findings
            .iter()
            .find(|f| f.start.line <= tctx.loc.line && tctx.loc.line <= f.end.line)
    {
        let _ = writeln!(
            out,
            "Result: rule `{}` did NOT match at {}:{req_col} (a finding for this rule exists on line {} at {}:{}..{}:{}).",
            meta.id,
            tctx.loc.line,
            tctx.loc.line,
            other.start.line,
            other.start.column,
            other.end.line,
            other.end.column
        );
        return;
    }

    if let Some(hit) = matching_hit {
        let active_rules: Vec<&CompiledRule> = tctx
            .catalog
            .ast_rules
            .iter()
            .filter(|r| {
                r.meta.id == meta.id
                    || admit_rule_config(
                        tctx.config,
                        &r.meta.id,
                        &r.meta.aliases,
                        r.meta.status,
                        r.meta.default,
                        pkg_dir_opt.as_deref(),
                    ) == RuleAdmission::Active
            })
            .collect();
        let full_scan = scan_parsed_file_dual(
            tctx.raw_text,
            &parsed_input,
            &file_ctx,
            &active_rules,
            &[],
            scope_env,
            ScanFileOptions::default(),
        );
        let survived_pos = full_scan
            .active_findings
            .iter()
            .position(|f| f.rule_id == meta.id && f.byte_range == hit.byte_range);
        if survived_pos.is_none()
            && let Some(winner) = full_scan.active_findings.iter().find(|f| {
                f.rule_id != meta.id
                    && f.byte_range.start < hit.byte_range.end
                    && hit.byte_range.start < f.byte_range.end
            })
        {
            let _ = writeln!(
                out,
                "Result: rule `{}` matched on line {}:{}, but was superseded by higher-priority rule `{}` on an overlapping span ({}:{}..{}:{}).",
                meta.id,
                hit.start.line,
                hit.start.column,
                winner.rule_id,
                winner.start.line,
                winner.start.column,
                winner.end.line,
                winner.end.column
            );
            return;
        }

        let effective_hit = survived_pos
            .map(|pos| &full_scan.active_findings[pos])
            .unwrap_or(hit);
        let local_ordinal = survived_pos.map_or(0, |pos| {
            full_scan.active_findings[..pos]
                .iter()
                .filter(|prev| {
                    prev.rule_id == effective_hit.rule_id
                        && prev.scope_chain == effective_hit.scope_chain
                        && prev.structural_sketch == effective_hit.structural_sketch
                })
                .count() as u32
        });
        let pkg_rel_unix = pkg_dir_opt
            .as_deref()
            .map(|pd| rel_path_from_dir_unix(pd, tctx.canon_file))
            .unwrap_or_else(|| normalize_rel_path_unix(&rel_path));
        let fp = FingerprintV1::compute(
            &effective_hit.rule_id,
            &file_ctx.package_name,
            &pkg_rel_unix,
            &effective_hit.scope_chain,
            &effective_hit.structural_sketch,
            local_ordinal,
        );
        let line_index = full_scan
            .line_index
            .unwrap_or_else(|| LineIndex::new(tctx.raw_text));
        let matched_text = tctx
            .raw_text
            .get(effective_hit.byte_range.clone())
            .unwrap_or_default();
        let context_lines = extract_span_lines_borrowed(
            tctx.raw_text,
            &line_index,
            effective_hit.start.line,
            effective_hit.end.line,
        );
        let keep_rules = tctx.config.all_keep_rules();
        let view = FindingAdmissionView {
            rule_id: &meta.id,
            rule_aliases: &meta.aliases,
            disk_path: tctx.canon_file,
            scope_chain: &effective_hit.scope_chain,
            matched_text,
            context_lines: &context_lines,
            fingerprint: &fp,
            clippy_lints: &effective_hit.clippy_lints,
            allowed_clippy_lints: &effective_hit.allowed_clippy_lints,
        };
        let suppression = admit_finding_post_scan(&view, &keep_rules, || {
            if !tctx.raw_text.contains("cargo-modernize:") {
                return None;
            }
            let string_literal_disk_ranges = parsed_input.summary.string_literal_disk_ranges(bom);
            let inline_keeps = extract_file_inline_keeps_excluding(
                tctx.raw_text,
                &rel_path,
                RuleTrack::Ast,
                &string_literal_disk_ranges,
            );
            inline_keeps.find_matching_inline_keep_line(
                &meta.id,
                &meta.aliases,
                effective_hit.start.line,
                effective_hit.end.line,
                &effective_hit.enclosing_anchor_lines,
            )
        });
        if !matches!(suppression, FindingSuppression::Admitted) {
            write_finding_suppression(out, &meta.id, effective_hit.start.line, suppression);
            return;
        }

        let app_tag = effective_hit
            .applicability
            .map_or("DiagnosticOnly", Applicability::as_str);
        let repl_desc = effective_hit
            .suggested_replacement
            .as_deref()
            .map_or_else(|| "(diagnostic-only)".to_string(), |r| format!("-> `{r}`"));
        let _ = writeln!(
            out,
            "Result: rule `{}` MATCHED on line {}:{} [{app_tag}] {repl_desc}",
            meta.id, effective_hit.start.line, effective_hit.start.column
        );
        if let Some(ref cc) = effective_hit.check_condition {
            let _ = writeln!(out, "  check: {cc}");
        }
        if effective_hit.needs_clippy
            && effective_hit
                .check_condition
                .as_deref()
                .is_none_or(|c| !c.contains("clippy::"))
        {
            let _ = writeln!(
                out,
                "  note: downgraded under enclosing #[expect(clippy::...)] attribute"
            );
        }
        return;
    }

    let line_index = LineIndex::new(tctx.raw_text);
    let line_range = line_index.line_content_range(tctx.raw_text, tctx.loc.line);
    let line_in_fenced_doc = line_overlaps_fenced_doc(
        line_range.as_ref(),
        &parsed_input.summary.fenced_doc_spans,
        bom,
    );

    if !line_in_fenced_doc {
        if let Some(min_ed) = meta.edition
            && file_ctx.edition < min_ed
        {
            write_edition_gate_reject(out, &meta.id, min_ed, file_ctx.edition.as_str());
            return;
        }

        if !file_ctx
            .env_tier
            .supports(meta.crate_tier, file_ctx.target_kind)
            && !matches!(file_ctx.env_tier, EnvTier::ConditionalNoStd { .. })
        {
            let line_supports_tier = file_ctx.has_cfg_test_extern_std
                && node_covering_line(&parsed_input.parsed.root, bom, line_range.as_ref())
                    .is_some_and(|node| {
                        compute_node_effective_context(&node, &file_ctx)
                            .effective_env_tier
                            .supports(meta.crate_tier, file_ctx.target_kind)
                    });
            if !line_supports_tier {
                let _ = writeln!(
                    out,
                    "Result: rejected by env_tier gate — rule `{}` requires `{}` tier, but file uses `{:?}` (`#![no_std]`).",
                    meta.id, meta.crate_tier, file_ctx.env_tier
                );
                return;
            }
        }

        let effective_ext_aliases = if parsed_input.summary.may_reference_external_module(
            file_ctx.edition,
            !parsed_input.summary.has_macro_or_attr_tt,
        ) {
            scope_env.external_aliases
        } else {
            ExternalAliasSummary::NONE
        };
        if !parsed_input.summary.passes_rule_spec_with_aliases(
            rule.spec,
            file_ctx.target_kind,
            effective_ext_aliases,
        ) {
            let mut missing = Vec::new();
            for &id in rule.spec.filter.required_all_idents {
                if !parsed_input.summary.has_filter_ident(id) {
                    missing.push(format!("ident `{id}`"));
                }
            }
            if !rule.spec.filter.required_any_ident.is_empty()
                && !rule
                    .spec
                    .filter
                    .required_any_ident
                    .iter()
                    .any(|&id| parsed_input.summary.has_filter_ident(id))
            {
                missing.push(format!(
                    "any of [{}]",
                    rule.spec.filter.required_any_ident.join(", ")
                ));
            }
            for &tk in rule.spec.filter.required_tokens {
                if !parsed_input.summary.has_token_kind(tk) {
                    missing.push(format!("token `{tk:?}`"));
                }
            }
            let _ = writeln!(
                out,
                "Result: rejected by prefilter gate (Rust rule `{}`) — file is missing required {}.",
                rule.spec.id,
                missing.join(", ")
            );
            return;
        }
    }

    let trace = trace_rule_rejects_on_line(&LineTraceInput {
        root: &parsed_input.parsed.root,
        bom,
        raw_text: tctx.raw_text,
        line_index: &line_index,
        line_range: line_range.as_ref(),
        fenced_doc_spans: &parsed_input.summary.fenced_doc_spans,
        file_ctx: &file_ctx,
        rule,
        parent_loader,
    });
    let candidate_count = trace.candidate_count;
    let all_rejects = trace.rejects;

    if candidate_count == 0 {
        if let Some(doc_ed) = trace.doc_edition_mismatch
            && let Some(min_ed) = meta.edition
        {
            write_edition_gate_reject(out, &meta.id, min_ed, doc_ed.as_str());
            return;
        }
        let expected_kinds: Vec<String> = rule
            .spec
            .root_kinds
            .iter()
            .map(|k| format!("{k:?}"))
            .collect();
        let _ = writeln!(
            out,
            "Result: rejected by AST root-kind gate (Rust rule `{}`) — line {} contains no node of kind [{}].",
            rule.spec.id,
            tctx.loc.line,
            expected_kinds.join(", ")
        );
        return;
    }

    let picked_rej = all_rejects
        .iter()
        .find(|(dr, _)| {
            line_range
                .as_ref()
                .is_some_and(|lr| dr.start < lr.end && lr.start < dr.end)
        })
        .or_else(|| all_rejects.first());

    if let Some((_, reason)) = picked_rej {
        let _ = writeln!(
            out,
            "Result: rejected by Rust rule `{}` — {reason}.",
            rule.spec.id
        );
    } else if let Some(doc_ed) = trace.doc_edition_mismatch
        && let Some(min_ed) = meta.edition
    {
        write_edition_gate_reject(out, &meta.id, min_ed, doc_ed.as_str());
    } else {
        let _ = writeln!(
            out,
            "Result: Rust rule `{}` inspected {} candidate node(s) on line {} and found no matching idiom.",
            rule.spec.id, candidate_count, tctx.loc.line
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filters::{PostScanFilterOptions, apply_post_scan_filters};
    use crate::inventory::RustMinorVersion;
    use crate::rule::RuleStatus;
    use crate::scan_scope::{ScanScope, scan_workspace};
    use std::fs;

    fn write_ws_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, content).expect("write fixture file");
    }

    fn run_filtered_workspace_scan(
        ws_dir: &Path,
        cat: &CatalogBundle,
    ) -> crate::scan_scope::WorkspaceScanReport {
        let ws = WorkspaceModel::discover(&DiscoveryOptions {
            manifest_path: Some(ws_dir.join("Cargo.toml")),
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        })
        .expect("discover workspace");
        let pkg_dirs: Vec<PathBuf> = ws.packages.iter().map(|p| p.pkg_dir.clone()).collect();
        let config = EffectiveConfig::load(
            &ws.workspace_root,
            &pkg_dirs,
            env!("CARGO_PKG_VERSION"),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            false,
        )
        .expect("load config");
        let scope = ScanScope::default();
        let mut report = scan_workspace(&ws, cat, &config, &scope).expect("scan workspace");
        apply_post_scan_filters(
            &mut report,
            &ws,
            cat,
            &config,
            &scope,
            PostScanFilterOptions::default(),
        );
        report
    }

    #[test]
    fn why_picks_rejection_overlapping_requested_line_in_multi_site_stmt_list() {
        let dir = tempfile::TempDir::new().expect("create temp dir");
        let file_path = dir.path().join("demo.rs");
        fs::write(
            &file_path,
            "\
use std::io::Read;
struct Holder<R> { field: R }
fn demo<R: Read>(mut r1: R, h: &mut Holder<R>) -> std::io::Result<(String, String)> {
    let mut a = String::new();
    r1.read_to_string(&mut a)?;
    let _ = r1.bytes();
    let mut b = String::new();
    h.field.read_to_string(&mut b)?;
    Ok((a, b))
}
",
        )
        .expect("write demo.rs");

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let opts = WhyOptions {
            assume_rust_version: Some(RustMinorVersion::new(1, 100)),
            ..Default::default()
        };
        let target = format!("{}:8", file_path.display());
        let report = explain_why_not_matched(cat, "io-read-to-string", &target, &opts)
            .expect("why succeeds");
        assert!(
            report.contains("field/index reader cannot be moved"),
            "expected line 8 rejection reason, got:\n{report}"
        );
    }

    #[test]
    fn why_checks_generated_gate_column_selection_and_nonzero_boundary_rejection() {
        let dir = tempfile::TempDir::new().expect("create temp dir");
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let opts = WhyOptions {
            assume_rust_version: Some(RustMinorVersion::new(1, 100)),
            ..Default::default()
        };

        let gen_path = dir.path().join("gen.rs");
        fs::write(
            &gen_path,
            "// @generated by tool\nuse std::time::Duration;\npub fn d() -> Duration { Duration::from_secs(60) }\n",
        )
        .expect("write gen.rs");
        let gen_rep = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:3", gen_path.display()),
            &opts,
        )
        .expect("why on gen.rs");
        assert!(
            gen_rep.contains("rejected by generated-file gate"),
            "expected generated-file gate rejection, got:\n{gen_rep}"
        );

        let multi_path = dir.path().join("multi.rs");
        fs::write(
            &multi_path,
            "use std::time::Duration;\npub fn pair() -> (Duration, Duration) {\n    (Duration::from_secs(60), Duration::from_secs(3600))\n}\n",
        )
        .expect("write multi.rs");
        let col_rep = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:3:35", multi_path.display()),
            &opts,
        )
        .expect("why with col");
        assert!(
            col_rep.contains("Duration::from_hours(1)"),
            "expected column 35 to pick the second finding on line 3, got:\n{col_rep}"
        );

        let nz_path = dir.path().join("nz.rs");
        fs::write(
            &nz_path,
            "use core::num::NonZeroU32;\npub fn one() -> NonZeroU32 { NonZeroU32::new(1).unwrap() }\n",
        )
        .expect("write nz.rs");
        let nz_rep = explain_why_not_matched(
            cat,
            "nonzero-const-block",
            &format!("{}:2", nz_path.display()),
            &opts,
        )
        .expect("why nonzero");
        assert!(
            nz_rep.contains("nonzero-min-max"),
            "expected nonzero-min-max deferral explanation, got:\n{nz_rep}"
        );

        let bad_manifest_opts = WhyOptions {
            manifest_path: Some(dir.path().join("does-not-exist/Cargo.toml")),
            cwd: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let bad_err = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:2", nz_path.display()),
            &bad_manifest_opts,
        )
        .expect_err("explicit missing --manifest-path must fail");
        assert!(!bad_err.to_string().is_empty());

        let huge_path = dir.path().join("huge.rs");
        fs::write(&huge_path, vec![b' '; MAX_FILE_BYTES + 16]).expect("write huge.rs");
        let huge_err = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:1", huge_path.display()),
            &opts,
        )
        .expect_err("oversized file must be rejected by why");
        assert!(
            huge_err.to_string().contains("size limit"),
            "expected size limit error, got: {huge_err}"
        );
    }

    #[test]
    fn why_reports_changelog_exclusion_skips_macro_defs_and_checks_config_preview() {
        let dir = tempfile::TempDir::new().expect("create temp dir");
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let opts = WhyOptions {
            assume_rust_version: Some(RustMinorVersion::new(1, 100)),
            ..Default::default()
        };

        let changelog = dir.path().join("CHANGELOG.md");
        fs::write(&changelog, "- switched to `cargo test -- --nocapture`\n")
            .expect("write changelog");
        let ch_rep = explain_why_not_matched(
            cat,
            "libtest-no-capture",
            &format!("{}:1", changelog.display()),
            &opts,
        )
        .expect("why changelog");
        assert!(
            ch_rep.contains("CHANGELOG*")
                && ch_rep.contains(".stdout")
                && ch_rep.contains(".expect"),
            "expected updated file safety gate message, got:\n{ch_rep}"
        );

        let mac_path = dir.path().join("mac.rs");
        fs::write(
            &mac_path,
            "use std::time::Duration;\nmacro_rules! m { () => { Duration::from_secs(60) }; }\n",
        )
        .expect("write mac.rs");
        let mac_rep = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:2", mac_path.display()),
            &opts,
        )
        .expect("why mac.rs");
        assert!(
            mac_rep.contains("AST root-kind gate"),
            "macro_rules! body should be skipped with 0 candidate nodes, got:\n{mac_rep}"
        );

        let ws_dir = dir.path().join("ws_prev");
        write_ws_file(
            &ws_dir.join("Cargo.toml"),
            "[package]\nname = \"prev_ws\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        );
        write_ws_file(
            &ws_dir.join(".cargo-modernize.toml"),
            "preview = true\ndisable = [\"duration-units\"]\n",
        );
        let lib_rs = ws_dir.join("src/lib.rs");
        write_ws_file(
            &lib_rs,
            "use std::time::Duration;\npub fn d() -> Duration { Duration::from_secs(60) }\n",
        );
        let mut preview_cat = cat.clone();
        for r in &mut preview_cat.ast_rules {
            if r.meta.id == "duration-units" {
                std::sync::Arc::make_mut(&mut r.meta).status = RuleStatus::Preview;
            }
        }
        let ws_opts = WhyOptions {
            manifest_path: Some(ws_dir.join("Cargo.toml")),
            cwd: Some(ws_dir.clone()),
            preview: false,
            ignore_clippy_conf_dir: true,
            ..Default::default()
        };
        let prev_rep = explain_why_not_matched(
            &preview_cat,
            "duration-units",
            &format!("{}:2", lib_rs.display()),
            &ws_opts,
        )
        .expect("why preview disabled");
        assert!(
            prev_rep.contains("disabled by `.cargo-modernize.toml` or `--disable`"),
            "expected config-disabled message when preview = true in config, got:\n{prev_rep}"
        );
    }

    #[test]
    fn why_parity_bug1_reports_config_exclude_across_ast_manifest_and_text() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        write_ws_file(
            &ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\nresolver = \"2\"\n",
        );
        write_ws_file(
            &ws_dir.join(".cargo-modernize.toml"),
            "exclude = [\"member/src/excluded.rs\", \"member/Cargo.toml\", \"scripts/**\"]\n",
        );
        write_ws_file(
            &ws_dir.join("member/Cargo.toml"),
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\nresolver = \"2\"\nrust-version = \"1.98\"\n",
        );
        write_ws_file(&ws_dir.join("member/src/lib.rs"), "pub mod excluded;\n");
        write_ws_file(
            &ws_dir.join("member/src/excluded.rs"),
            "use std::time::Duration;\npub fn d() -> Duration { Duration::from_secs(60) }\n",
        );
        write_ws_file(
            &ws_dir.join("scripts/ci.sh"),
            "#!/usr/bin/env sh\ncargo test -- --nocapture\n",
        );

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let scan_report = run_filtered_workspace_scan(ws_dir, cat);
        assert!(
            scan_report.findings.iter().all(|f| {
                f.rel_path != "member/src/excluded.rs"
                    && f.rel_path != "member/Cargo.toml"
                    && f.rel_path != "scripts/ci.sh"
            }),
            "scanner must exclude all three paths: {:?}",
            scan_report.findings
        );

        let opts = WhyOptions {
            manifest_path: Some(ws_dir.join("Cargo.toml")),
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        };

        let ast_why =
            explain_why_not_matched(cat, "duration-units", "member/src/excluded.rs:2", &opts)
                .expect("why ast excluded");
        assert!(
            ast_why.contains("rejected by exclude gate"),
            "AST track must report exclude gate:\n{ast_why}"
        );

        let mf_why = explain_why_not_matched(
            cat,
            "cargo-redundant-resolver-v2",
            "member/Cargo.toml:5",
            &opts,
        )
        .expect("why manifest excluded");
        assert!(
            mf_why.contains("rejected by exclude gate"),
            "Manifest track must report exclude gate:\n{mf_why}"
        );

        let txt_why = explain_why_not_matched(cat, "libtest-no-capture", "scripts/ci.sh:2", &opts)
            .expect("why text excluded");
        assert!(
            txt_why.contains("rejected by exclude gate"),
            "Text track must report exclude gate:\n{txt_why}"
        );
    }

    #[test]
    fn why_parity_bug2_reports_clippy_same_fix_config_keep_and_disabled_manifest_text_rules() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        write_ws_file(
            &ws_dir.join("Cargo.toml"),
            "[package]\nname = \"parity-p2\"\nversion = \"0.1.0\"\nedition = \"2021\"\nresolver = \"2\"\nrust-version = \"1.98\"\n",
        );
        write_ws_file(
            &ws_dir.join("src/lib.rs"),
            r#"use std::time::Duration;

#[allow(clippy::unnecessary_map_or)]
pub fn suppressed_by_clippy(o: Option<u32>) -> bool {
    o.map_or(false, |v| v > 0)
}

pub fn suppressed_by_keep_fp() -> Duration {
    Duration::from_secs(60)
}
"#,
        );
        write_ws_file(
            &ws_dir.join("scripts/test.sh"),
            "#!/usr/bin/env sh\ncargo test -- --nocapture\n",
        );

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let initial_scan = run_filtered_workspace_scan(ws_dir, cat);
        let dur_finding = initial_scan
            .findings
            .iter()
            .find(|f| f.rule_id == "duration-units")
            .expect("expected initial duration-units finding");
        let dur_fp = dur_finding.fingerprint.short_hex().to_string();

        write_ws_file(
            &ws_dir.join(".cargo-modernize.toml"),
            &format!(
                r#"disable = ["cargo-redundant-resolver-v2", "libtest-no-capture"]

[[keep-entry]]
rule = "duration-units"
path = "src/lib.rs"
fingerprint = "{dur_fp}"
reason = "intentional seconds constant"
"#
            ),
        );

        let filtered_scan = run_filtered_workspace_scan(ws_dir, cat);
        assert!(
            filtered_scan.findings.is_empty(),
            "all sites must be suppressed in scan: {:?}",
            filtered_scan.findings
        );

        let opts = WhyOptions {
            manifest_path: Some(ws_dir.join("Cargo.toml")),
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        };

        let clippy_why = explain_why_not_matched(cat, "option-is-some-and", "src/lib.rs:5", &opts)
            .expect("why clippy same-fix");
        assert!(
            clippy_why.contains("same-fix") && clippy_why.contains("unnecessary_map_or"),
            "expected same-fix Clippy allow suppression, got:\n{clippy_why}"
        );

        let keep_why = explain_why_not_matched(cat, "duration-units", "src/lib.rs:9", &opts)
            .expect("why config keep");
        assert!(
            keep_why.contains("keep rule") && keep_why.contains(&dur_fp),
            "expected config keep fingerprint suppression, got:\n{keep_why}"
        );

        let mf_why =
            explain_why_not_matched(cat, "cargo-redundant-resolver-v2", "Cargo.toml:5", &opts)
                .expect("why disabled manifest");
        assert!(
            mf_why.contains("rejected by config gate"),
            "expected manifest config gate rejection, got:\n{mf_why}"
        );

        let txt_why =
            explain_why_not_matched(cat, "libtest-no-capture", "scripts/test.sh:2", &opts)
                .expect("why disabled text");
        assert!(
            txt_why.contains("rejected by config gate"),
            "expected text config gate rejection, got:\n{txt_why}"
        );

        let mf_finding = initial_scan
            .findings
            .iter()
            .find(|f| f.rule_id == "cargo-redundant-resolver-v2")
            .expect("expected initial manifest finding");
        let mf_fp = mf_finding.fingerprint.short_hex().to_string();
        let txt_finding = initial_scan
            .findings
            .iter()
            .find(|f| f.rule_id == "libtest-no-capture")
            .expect("expected initial text finding");
        let txt_fp = txt_finding.fingerprint.short_hex().to_string();

        write_ws_file(
            &ws_dir.join(".cargo-modernize.toml"),
            &format!(
                r#"[[keep-entry]]
rule = "cargo-redundant-resolver-v2"
path = "Cargo.toml"
fingerprint = "{mf_fp}"
reason = "pinned resolver line"

[[keep-entry]]
rule = "libtest-no-capture"
path = "scripts/test.sh"
fingerprint = "{txt_fp}"
reason = "legacy test wrapper"
"#
            ),
        );

        let mf_keep_why =
            explain_why_not_matched(cat, "cargo-redundant-resolver-v2", "Cargo.toml:5", &opts)
                .expect("why manifest keep");
        assert!(
            mf_keep_why.contains("keep rule") && mf_keep_why.contains(&mf_fp),
            "expected manifest config keep fingerprint suppression, got:\n{mf_keep_why}"
        );

        let txt_keep_why =
            explain_why_not_matched(cat, "libtest-no-capture", "scripts/test.sh:2", &opts)
                .expect("why text keep");
        assert!(
            txt_keep_why.contains("keep rule") && txt_keep_why.contains(&txt_fp),
            "expected text config keep fingerprint suppression, got:\n{txt_keep_why}"
        );
    }

    #[test]
    fn why_parity_bug3_allows_edition2024_doctest_in_edition2021_crate() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        write_ws_file(
            &ws_dir.join("Cargo.toml"),
            "[package]\nname = \"ed21\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.98\"\n",
        );
        write_ws_file(
            &ws_dir.join("src/lib.rs"),
            r#"/// ```rust,edition2024
/// pub fn f(a: Option<i32>, b: Option<i32>) {
///     if let Some(x) = a {
///         if let Some(y) = b {
///             let _ = x + y;
///         }
///     }
/// }
/// ```
pub fn documented() {}

/// ```rust
/// pub fn g(a: Option<i32>, b: Option<i32>) {
///     if let Some(x) = a {
///         if let Some(y) = b {
///             let _ = x + y;
///         }
///     }
/// }
/// ```
pub fn legacy_doc() {}
"#,
        );

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let scan_report = run_filtered_workspace_scan(ws_dir, cat);
        assert!(
            scan_report
                .findings
                .iter()
                .any(|f| f.rule_id == "let-chains" && f.start.line == 3),
            "scanner must match let-chains inside edition2024 doctest: {:?}",
            scan_report.findings
        );
        assert!(
            scan_report
                .findings
                .iter()
                .all(|f| !(f.rule_id == "let-chains" && f.start.line == 14)),
            "scanner must reject let-chains inside edition2021 doctest: {:?}",
            scan_report.findings
        );

        let opts = WhyOptions {
            manifest_path: Some(ws_dir.join("Cargo.toml")),
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        };
        let why_rep =
            explain_why_not_matched(cat, "let-chains", "src/lib.rs:3", &opts).expect("why doctest");
        assert!(
            why_rep.contains("MATCHED on line 3"),
            "why must match edition2024 doctest instead of false-rejecting crate edition 2021:\n{why_rep}"
        );

        let legacy_why = explain_why_not_matched(cat, "let-chains", "src/lib.rs:14", &opts)
            .expect("why legacy doctest");
        assert!(
            legacy_why.contains("edition 2021 < rule minimum edition 2024")
                || legacy_why.contains("rejected by edition gate"),
            "why must report edition mismatch on edition2021 doctest:\n{legacy_why}"
        );
    }

    #[test]
    fn why_parity_bug4_allows_nostd_cfg_test_extern_std_and_doctest() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        write_ws_file(
            &ws_dir.join("Cargo.toml"),
            "[package]\nname = \"nostd-std-test\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        );
        write_ws_file(
            &ws_dir.join("src/lib.rs"),
            r#"#![no_std]

#[cfg(test)]
extern crate std;

/// ```
/// use std::path::Path;
/// let _ = Path::new("a").try_exists();
/// ```
pub fn api() {
    let _ = 1;
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    #[test]
    fn check_exists() {
        let _ = Path::new("a").try_exists();
        let _ = Duration::from_secs(45);
    }
}
"#,
        );

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let scan_report = run_filtered_workspace_scan(ws_dir, cat);
        let fs_hits: Vec<usize> = scan_report
            .findings
            .iter()
            .filter(|f| f.rule_id == "fs-exists")
            .map(|f| f.start.line)
            .collect();
        assert_eq!(
            fs_hits,
            vec![8, 21],
            "scanner hits: {:?}",
            scan_report.findings
        );

        let opts = WhyOptions {
            manifest_path: Some(ws_dir.join("Cargo.toml")),
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        };
        let doc_why = explain_why_not_matched(cat, "fs-exists", "src/lib.rs:8", &opts)
            .expect("why doctest in no_std");
        assert!(
            doc_why.contains("MATCHED on line 8"),
            "why must match std rule inside doctest of #![no_std] crate:\n{doc_why}"
        );

        let test_why = explain_why_not_matched(cat, "fs-exists", "src/lib.rs:21", &opts)
            .expect("why cfg(test) in no_std");
        assert!(
            test_why.contains("MATCHED on line 21"),
            "why must match std rule inside #[cfg(test)] with extern crate std:\n{test_why}"
        );

        let non_test_why = explain_why_not_matched(cat, "fs-exists", "src/lib.rs:11", &opts)
            .expect("why outside cfg(test) in no_std");
        assert!(
            non_test_why.contains("rejected by env_tier gate"),
            "why must still reject std rule outside #[cfg(test)] in #![no_std] crate:\n{non_test_why}"
        );

        let test_rej_why = explain_why_not_matched(cat, "duration-units", "src/lib.rs:22", &opts)
            .expect("why rejected idiom inside cfg(test) in no_std");
        assert!(
            test_rej_why.contains("smaller than 60 seconds"),
            "why must trace rule rejection inside #[cfg(test)] with extern crate std instead of env_tier gate:\n{test_rej_why}"
        );
    }

    #[test]
    fn why_parity_bug5_traces_rejected_idiom_inside_fenced_doctest() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let file_path = dir.path().join("doc_reject.rs");
        fs::write(
            &file_path,
            r#"/// ```
/// use std::time::Duration;
/// let _ = Duration::from_secs(45);
/// ```
pub fn doc_only() {}
"#,
        )
        .expect("write doc_reject.rs");

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let opts = WhyOptions {
            assume_rust_version: Some(RustMinorVersion::new(1, 100)),
            ..Default::default()
        };
        let rep = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:3", file_path.display()),
            &opts,
        )
        .expect("why doctest reject");
        assert!(
            rep.contains("smaller than 60 seconds"),
            "why must trace exact rejection inside fenced doctest instead of prefilter/0-candidates:\n{rep}"
        );
        assert!(
            !rep.contains("rejected by prefilter gate")
                && !rep.contains("rejected by AST root-kind gate"),
            "unexpected prefilter/root-kind fallback:\n{rep}"
        );
    }

    #[test]
    fn why_reports_not_applicable_keep_verdict_suffix() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let ws_dir = dir.path();
        write_ws_file(
            &ws_dir.join("Cargo.toml"),
            "[package]\nname = \"verdict-why\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.98\"\n",
        );
        write_ws_file(
            &ws_dir.join("src/lib.rs"),
            r#"use std::time::Duration;

pub fn kept_site() -> Duration {
    Duration::from_secs(120)
}

pub fn not_applicable_site() -> Duration {
    Duration::from_secs(180)
}
"#,
        );
        write_ws_file(
            &ws_dir.join(".cargo-modernize.toml"),
            r#"[keep."src/lib.rs"]
"duration-units@fn:kept_site" = { verdict = "keep", reason = "intentional seconds" }
"duration-units@fn:not_applicable_site" = { verdict = "not-applicable", reason = "semantic mismatch" }
"#,
        );

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let opts = WhyOptions {
            manifest_path: Some(ws_dir.join("Cargo.toml")),
            cwd: Some(ws_dir.to_path_buf()),
            ignore_clippy_conf_dir: true,
            ..Default::default()
        };

        let not_app = explain_why_not_matched(cat, "duration-units", "src/lib.rs:8", &opts)
            .expect("why not-applicable");
        assert!(
            not_app.contains(" (verdict = not-applicable)"),
            "expected ` (verdict = not-applicable)` suffix, got:\n{not_app}"
        );

        let kept = explain_why_not_matched(cat, "duration-units", "src/lib.rs:4", &opts)
            .expect("why keep");
        assert!(
            kept.contains("suppressed by `.cargo-modernize.toml` keep rule")
                && !kept.contains(" (verdict = not-applicable)"),
            "plain keep verdict must omit not-applicable suffix, got:\n{kept}"
        );
    }
}
