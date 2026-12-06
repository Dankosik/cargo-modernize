//! Context and rejection tracer (`cargo modernize why <id> <file:line[:col]>`).

use crate::catalog::{CatalogBundle, CatalogRuleRef};
use crate::config::EffectiveConfig;
use crate::context::{EnvTier, FileContext, TargetKind, detect_crate_root_env_tier};
use crate::engine::{
    CoordMapper, FileTokenSummary, WhyEvalCtx, for_each_nested_fragment_with_opts,
    run_rule_on_node_for_why, scan_file,
};
use crate::filters::extract_file_inline_keeps_excluding;
use crate::fragments::{FragmentExtractOpts, FragmentStats};
use crate::inventory::RustMinorVersion;
use crate::manifest_rules::{
    ManifestDetector, ManifestRuleSpec, TargetManifestInput, scan_manifest_toml,
};
use crate::rule::{Applicability, CompiledRule, RuleStatus};
use crate::scan_scope::{
    BoundedRead, MAX_FILE_BYTES, SingleFileAttachment, attach_single_file_in_workspace,
    has_generated_marker_in_first_30_lines, read_bounded_utf8,
};
use crate::scope::{ParentScopeLoader, summarize_source_file_scopes};
use crate::syntax_adapter::{
    LineIndex, MAX_AST_DEPTH, RustEdition, SyntaxNode, Utf8BomText, WalkEvent, parse_source_file,
};
use crate::text_rules::{CompiledTextRule, is_hard_excluded_from_text_rules, scan_text_file};
use crate::workspace::{DiscoveryOptions, WorkspaceModel};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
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
    let canon_file = candidate_path
        .canonicalize()
        .unwrap_or_else(|_| candidate_path.clone());
    let raw_text_owned = match read_bounded_utf8(&canon_file, MAX_FILE_BYTES) {
        BoundedRead::Ok(text) => text,
        BoundedRead::TooLarge => {
            return Err(crate::error::ModernizeError::Usage(format!(
                "file `{}` exceeds the {MAX_FILE_BYTES}-byte scanner size limit",
                canon_file.display()
            )));
        }
        BoundedRead::NonUtf8 => {
            return Err(crate::error::ModernizeError::Usage(format!(
                "file `{}` is not valid UTF-8",
                canon_file.display()
            )));
        }
        BoundedRead::IoErr => {
            return Err(crate::error::ModernizeError::Workspace(format!(
                "failed to read `{}`",
                canon_file.display()
            )));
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
            trace_manifest_rule_why(
                &mut out,
                mrule,
                &canon_file,
                raw_text,
                loc.line,
                ws_opt.as_ref(),
                attachment_opt.as_ref(),
                opts,
            );
        }
        CatalogRuleRef::Text(trule) => {
            trace_text_rule_why(
                &mut out,
                trule,
                &canon_file,
                raw_text,
                source_line_text,
                loc.line,
                attachment_opt.as_ref(),
                catalog,
                opts,
            );
        }
        CatalogRuleRef::Ast(arule) => {
            trace_ast_rule_why(
                &mut out,
                arule,
                catalog,
                &canon_file,
                raw_text,
                &loc,
                Some(&config),
                attachment_opt,
                opts,
            );
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn trace_manifest_rule_why(
    out: &mut String,
    rule: &ManifestRuleSpec,
    canon_file: &Path,
    raw_text: &str,
    line: usize,
    ws_opt: Option<&WorkspaceModel>,
    attachment_opt: Option<&SingleFileAttachment>,
    opts: &WhyOptions,
) {
    let fname = canon_file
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
    ) = (ws_opt, attachment_opt)
    else {
        let fallback_msrv = opts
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
                canon_file.display()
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
        let _ = writeln!(
            out,
            "Result: rejected by version gate — rule `{}` requires Rust >= {}, but effective MSRV is Rust {merged_msrv}.",
            rule.id, rule.since
        );
        return;
    }

    if let Some(req_ed) = rule.edition
        && effective_edition.is_none_or(|ed| ed < req_ed)
    {
        let _ = writeln!(
            out,
            "Result: rejected by edition gate — rule `{}` requires edition >= {}, found {}.",
            rule.id,
            req_ed.as_str(),
            effective_edition.map_or("none (virtual workspace)", RustEdition::as_str)
        );
        return;
    }

    let member_rel_dir = canon_file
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
    let hits = scan_manifest_toml(raw_text, &target_input, &ws.manifest_ctx, &[rule]);
    if let Some(hit) = hits
        .iter()
        .find(|h| h.start.line <= line && line <= h.end.line)
    {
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

#[allow(clippy::too_many_arguments)]
fn trace_text_rule_why(
    out: &mut String,
    rule: &CompiledTextRule,
    canon_file: &Path,
    raw_text: &str,
    source_line_text: &str,
    line: usize,
    attachment_opt: Option<&SingleFileAttachment>,
    catalog: &CatalogBundle,
    opts: &WhyOptions,
) {
    let fname = canon_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let (rel_path, effective_msrv, effective_edition, msrv_reliable) = match attachment_opt {
        Some(SingleFileAttachment::RustModule {
            rel_path,
            basis,
            file_ctx,
            ..
        }) => (
            rel_path.clone(),
            basis.version,
            Some(file_ctx.edition),
            basis.reliable,
        ),
        Some(SingleFileAttachment::RustOutsideModuleTree { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by module-tree gate — `{rel_path}` is a `.rs` file outside any Cargo target module tree.",
            );
            return;
        }
        Some(SingleFileAttachment::RustIncludedViaInclude { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by `include!(...)` gate — `{rel_path}` is included via `include!` and excluded from standalone scans.",
            );
            return;
        }
        Some(SingleFileAttachment::Text {
            rel_path,
            effective_msrv,
            msrv_reliable,
            effective_edition,
            ..
        }) => (
            rel_path.clone(),
            *effective_msrv,
            *effective_edition,
            *msrv_reliable,
        ),
        Some(SingleFileAttachment::Manifest { rel_path, .. }) => (
            rel_path.clone(),
            opts.assume_rust_version
                .unwrap_or_else(|| catalog.max_covered()),
            None,
            true,
        ),
        _ => (
            fname.to_string(),
            opts.assume_rust_version
                .unwrap_or_else(|| catalog.max_covered()),
            Some(RustEdition::Edition2021),
            true,
        ),
    };

    if has_generated_marker_in_first_30_lines(raw_text) {
        let _ = writeln!(
            out,
            "Result: rejected by generated-file gate — `{rel_path}` has a generated-file marker (`@generated` / `DO NOT EDIT` / `rust-bindgen`) in its first 30 lines."
        );
        return;
    }
    if is_hard_excluded_from_text_rules(fname) {
        let _ = writeln!(
            out,
            "Result: rejected by file safety gate — `{rel_path}` is hard-excluded from text rules (`Cargo.toml`, `Cargo.lock`, and `.stderr`/`.snap` snapshots are never rewritten by regex).",
        );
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
        let _ = writeln!(
            out,
            "Result: rejected by version gate — rule `{}` requires Rust >= {}, but effective MSRV is Rust {effective_msrv}.",
            rule.spec.id, rule.spec.since
        );
        return;
    }
    if let Some(req_ed) = rule.spec.edition
        && effective_edition.is_none_or(|ed| ed < req_ed)
    {
        let _ = writeln!(
            out,
            "Result: rejected by edition gate — rule `{}` requires edition >= {}, found {}.",
            rule.spec.id,
            req_ed.as_str(),
            effective_edition.map_or("unknown", RustEdition::as_str)
        );
        return;
    }

    let hits = scan_text_file(
        raw_text,
        &rel_path,
        effective_msrv,
        effective_edition,
        msrv_reliable,
        &[rule],
    );
    let line_hits: Vec<_> = hits
        .iter()
        .filter(|h| h.start.line <= line && line <= h.end.line)
        .collect();
    if rel_path.ends_with(".rs") && !line_hits.is_empty() {
        let bom = Utf8BomText::new(raw_text);
        let parsed = parse_source_file(
            bom.body,
            effective_edition.unwrap_or(RustEdition::Edition2024),
        );
        let summary = FileTokenSummary::from_root(&parsed.root);
        let lit_ranges: Vec<_> = summary
            .string_token_ranges
            .iter()
            .map(|tr| bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end())))
            .collect();
        if let Some(hit) = line_hits.iter().copied().find(|h| {
            let idx = lit_ranges.partition_point(|lit| lit.start <= h.byte_range.start);
            idx > 0 && h.byte_range.end <= lit_ranges[idx - 1].end
        }) {
            let _ = writeln!(
                out,
                "Result: text rule `{}` MATCHED on line {} (`{}`).",
                rule.spec.id, hit.start.line, hit.structural_sketch
            );
        } else {
            let _ = writeln!(
                out,
                "Result: rejected by Rust string-literal gate — text rule `{}` matched pattern `{}` on line {}, but outside a Rust string literal token.",
                rule.spec.id, rule.spec.pattern, line
            );
        }
    } else if let Some(hit) = line_hits.first().copied() {
        let _ = writeln!(
            out,
            "Result: text rule `{}` MATCHED on line {} (`{}`).",
            rule.spec.id, hit.start.line, hit.structural_sketch
        );
    } else {
        let _ = writeln!(
            out,
            "Result: rejected by regex pattern — line {} (`{}`) did not match pattern `{}`.",
            line,
            source_line_text.trim(),
            rule.spec.pattern
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn trace_ast_rule_why(
    out: &mut String,
    rule: &CompiledRule,
    catalog: &CatalogBundle,
    canon_file: &Path,
    raw_text: &str,
    loc: &WhyLocation,
    config_opt: Option<&EffectiveConfig>,
    attachment_opt: Option<SingleFileAttachment>,
    opts: &WhyOptions,
) {
    let meta = &rule.meta;
    if canon_file.extension().and_then(|s| s.to_str()) != Some("rs") {
        let _ = writeln!(
            out,
            "Result: rejected by track gate — Rust AST rule `{}` only applies to `.rs` files.",
            meta.id
        );
        return;
    }

    let (file_ctx, rel_path, pkg_dir_opt, scope_cache_holder): (
        FileContext,
        String,
        Option<PathBuf>,
        Option<std::sync::Arc<crate::scope_cache::WorkspaceScopeCache>>,
    ) = match attachment_opt {
        Some(SingleFileAttachment::RustModule {
            rel_path,
            pkg_dir,
            file_ctx,
            scope_cache,
            ..
        }) => (*file_ctx, rel_path, Some(pkg_dir), Some(scope_cache)),
        Some(SingleFileAttachment::RustOutsideModuleTree { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by module-tree gate — `{rel_path}` is not reachable from any Cargo target module tree."
            );
            return;
        }
        Some(SingleFileAttachment::RustIncludedViaInclude { rel_path, .. }) => {
            let _ = writeln!(
                out,
                "Result: rejected by `include!(...)` gate — `{rel_path}` is included via `include!` and skipped."
            );
            return;
        }
        _ => {
            // Standalone `.rs` file outside any Cargo workspace (e.g. single-file fixtures or scratch files).
            let msrv = opts
                .assume_rust_version
                .unwrap_or_else(|| catalog.max_covered());
            let edition = RustEdition::Edition2024;
            let bom = Utf8BomText::new(raw_text);
            let parsed = parse_source_file(bom.body, edition);
            let (env_tier, _) = detect_crate_root_env_tier(&parsed.root, TargetKind::Lib);
            let mut fc = FileContext::default_for_tests(msrv, edition);
            fc.display_path = canon_file.to_string_lossy().to_string();
            fc.env_tier = env_tier;
            (fc, loc.file.to_string_lossy().to_string(), None, None)
        }
    };
    let parent_loader: &dyn ParentScopeLoader = match &scope_cache_holder {
        Some(sc) => sc.as_ref(),
        None => &(),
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

    if has_generated_marker_in_first_30_lines(raw_text) {
        let _ = writeln!(
            out,
            "Result: rejected by generated-file gate — `{rel_path}` has a generated-file marker (`@generated` / `DO NOT EDIT` / `rust-bindgen`) in its first 30 lines."
        );
        return;
    }

    // Gate 1: Config enable/disable/preview gate
    if let Some(cfg) = config_opt {
        let (enabled, only_off) = cfg.is_rule_enabled(
            &meta.id,
            &meta.aliases,
            meta.status,
            meta.default,
            pkg_dir_opt.as_deref(),
        );
        if !enabled {
            let why_disabled = if meta.status == RuleStatus::Preview && !opts.preview {
                "rule has `status = \"preview\"` (pass `--preview` to enable)"
            } else if only_off {
                "rule has `default = \"off\"` (pass `--enable <id>` to enable)"
            } else {
                "rule is disabled by `.cargo-modernize.toml` or `--disable`"
            };
            let _ = writeln!(out, "Result: rejected by config gate — {why_disabled}.");
            return;
        }
    }

    // Gate 2: Target kind gate
    if !meta.targets.is_empty() && !meta.targets.contains(&file_ctx.target_kind) {
        let allowed: Vec<&str> = meta.targets.iter().map(|t| t.as_str()).collect();
        let _ = writeln!(
            out,
            "Result: rejected by targets gate — rule `{}` requires target in [{}], found `{}`.",
            meta.id,
            allowed.join(", "),
            file_ctx.target_kind.as_str()
        );
        return;
    }

    // Gate 3: Edition gate
    if let Some(min_ed) = meta.edition
        && file_ctx.edition < min_ed
    {
        let _ = writeln!(
            out,
            "Result: rejected by edition gate — rule `{}` requires edition >= {}, found {}.",
            meta.id,
            min_ed.as_str(),
            file_ctx.edition.as_str()
        );
        return;
    }

    // Gate 4: File-level MSRV gate
    let bom = Utf8BomText::new(raw_text);
    let parsed = parse_source_file(bom.body, file_ctx.edition);
    let max_tree_msrv = file_ctx.max_possible_msrv_in_tree(&parsed.root);
    if max_tree_msrv < meta.since {
        let _ = writeln!(
            out,
            "Result: rejected by version gate — rule `{}` requires Rust >= {}, but effective MSRV is Rust {}.",
            meta.id, meta.since, file_ctx.msrv
        );
        return;
    }

    // Gate 5: Crate-level `env_tier` (`#![no_std]`) gate
    if !file_ctx
        .env_tier
        .supports(meta.crate_tier, file_ctx.target_kind)
        && !matches!(file_ctx.env_tier, EnvTier::ConditionalNoStd { .. })
    {
        let _ = writeln!(
            out,
            "Result: rejected by env_tier gate — rule `{}` requires `{}` tier, but file uses `{:?}` (`#![no_std]`).",
            meta.id, meta.crate_tier, file_ctx.env_tier
        );
        return;
    }

    // Gate 5b: External dependency gate (`requires-dependency`)
    if let Some(ref dep) = meta.requires_dependency
        && !file_ctx.has_dependency_anywhere(dep)
    {
        let _ = writeln!(
            out,
            "Result: rejected by dependency gate — rule `{}` requires crate `{dep}`, which is not declared for this target.",
            meta.id
        );
        return;
    }

    // Gate 6: Run real scan on file and check if rule actually matched at `loc.line` (or was inline-kept).
    let summary = FileTokenSummary::from_root(&parsed.root);
    let string_literal_disk_ranges: Vec<std::ops::Range<usize>> = summary
        .string_token_ranges
        .iter()
        .map(|tr| bom.to_disk_range(usize::from(tr.start())..usize::from(tr.end())))
        .collect();
    let scan = scan_file(
        raw_text,
        &file_ctx,
        std::slice::from_ref(rule),
        parent_loader,
    );
    let inline_keeps = extract_file_inline_keeps_excluding(
        raw_text,
        &rel_path,
        crate::scan_scope::RuleTrack::Ast,
        &string_literal_disk_ranges,
    );
    let matching_hit = scan
        .findings
        .iter()
        .filter(|f| f.start.line <= loc.line && loc.line <= f.end.line)
        .find(|f| {
            loc.col.is_none_or(|c| {
                let starts_ok = f.start.line < loc.line || f.start.column <= c;
                let ends_ok = f.end.line > loc.line || c <= f.end.column;
                starts_ok && ends_ok
            })
        });
    if matching_hit.is_none()
        && let Some(req_col) = loc.col
        && let Some(other) = scan
            .findings
            .iter()
            .find(|f| f.start.line <= loc.line && loc.line <= f.end.line)
    {
        let _ = writeln!(
            out,
            "Result: rule `{}` did NOT match at {}:{req_col} (a finding for this rule exists on line {} at {}:{}..{}:{}).",
            meta.id,
            loc.line,
            loc.line,
            other.start.line,
            other.start.column,
            other.end.line,
            other.end.column
        );
        return;
    }
    if let Some(hit) = matching_hit {
        if inline_keeps.suppresses_finding(
            &meta.id,
            &meta.aliases,
            hit.start.line,
            hit.end.line,
            &hit.enclosing_anchor_lines,
        ) {
            let _ = writeln!(
                out,
                "Result: rule `{}` matched on line {}, but is suppressed by an inline `// cargo-modernize: keep` comment.",
                meta.id, hit.start.line
            );
        } else {
            // Check whether a higher-priority active rule suppresses this finding in a full-catalog scan.
            let active_rules: Vec<CompiledRule> = catalog
                .ast_rules
                .iter()
                .filter(|r| {
                    r.meta.id == meta.id
                        || config_opt.map_or(
                            r.meta.status == RuleStatus::Stable
                                && r.meta.default == crate::rule::RuleDefault::On,
                            |cfg| {
                                cfg.is_rule_enabled(
                                    &r.meta.id,
                                    &r.meta.aliases,
                                    r.meta.status,
                                    r.meta.default,
                                    pkg_dir_opt.as_deref(),
                                )
                                .0
                            },
                        )
                })
                .cloned()
                .collect();
            let full_scan = scan_file(raw_text, &file_ctx, &active_rules, parent_loader);
            let survived = full_scan
                .findings
                .iter()
                .any(|f| f.rule_id == meta.id && f.byte_range == hit.byte_range);
            if !survived
                && let Some(winner) = full_scan.findings.iter().find(|f| {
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
            let app_tag = match hit.applicability {
                Some(Applicability::MachineApplicable) => "MachineApplicable",
                Some(Applicability::MaybeIncorrect) => "MaybeIncorrect",
                Some(Applicability::HasPlaceholders) => "HasPlaceholders",
                Some(Applicability::Unspecified) => "Unspecified",
                None => "DiagnosticOnly",
            };
            let repl_desc = hit
                .suggested_replacement
                .as_deref()
                .map_or_else(|| "(diagnostic-only)".to_string(), |r| format!("-> `{r}`"));
            let _ = writeln!(
                out,
                "Result: rule `{}` MATCHED on line {}:{} [{app_tag}] {repl_desc}",
                meta.id, hit.start.line, hit.start.column
            );
            if let Some(ref cc) = hit.check_condition {
                let _ = writeln!(out, "  check: {cc}");
            }
            if hit.needs_clippy
                && hit
                    .check_condition
                    .as_deref()
                    .is_none_or(|c| !c.contains("clippy::"))
            {
                let _ = writeln!(
                    out,
                    "  note: downgraded under enclosing #[expect(clippy::...)] attribute"
                );
            }
        }
        return;
    }

    // Gate 7: Token prefilter check
    if !summary.passes_rule_spec(rule.spec, file_ctx.target_kind) {
        let mut missing = Vec::new();
        for &id in rule.spec.filter.required_all_idents {
            if !summary.has_filter_ident(id) {
                missing.push(format!("ident `{id}`"));
            }
        }
        if !rule.spec.filter.required_any_ident.is_empty()
            && !rule
                .spec
                .filter
                .required_any_ident
                .iter()
                .any(|&id| summary.has_filter_ident(id))
        {
            missing.push(format!(
                "any of [{}]",
                rule.spec.filter.required_any_ident.join(", ")
            ));
        }
        for &tk in rule.spec.filter.required_tokens {
            if !summary.has_token_kind(tk) {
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

    // Gate 8: Inspect AST nodes intersecting `loc.line` across BOTH the main syntax tree and
    // extracted macro/attribute fragments, running `run_rule_on_node_for_why` to capture explicit
    // `ctx.reject(...)` reasons and path-resolution provenance!
    let line_index = LineIndex::new(raw_text);
    let line_range = line_index.line_content_range(raw_text, loc.line);
    let ext_parent_key = parent_loader
        .has_external_parent(&file_ctx.display_path)
        .then(|| file_ctx.display_path.clone());
    let file_scope =
        summarize_source_file_scopes(&parsed.root, &file_ctx.display_path, ext_parent_key);
    let coord = CoordMapper::Main { bom };

    let mut candidate_count = 0usize;
    let mut all_rejects: Vec<(std::ops::Range<usize>, String)> = Vec::new();

    let collect_matching_nodes =
        |tree_root: &SyntaxNode, mapper: &CoordMapper<'_>, out_nodes: &mut Vec<SyntaxNode>| {
            let mut depth = 0usize;
            let mut preorder = tree_root.preorder();
            while let Some(ev) = preorder.next() {
                match ev {
                    WalkEvent::Enter(node) => {
                        depth += 1;
                        if depth > MAX_AST_DEPTH {
                            preorder.skip_subtree();
                            depth -= 1;
                            continue;
                        }
                        if rule.spec.root_kinds.contains(&node.kind())
                            && let Some((dr, _)) =
                                mapper.map_tree_range_to_disk(node.text_range(), raw_text)
                            && let Some(ref lr) = line_range
                            && dr.start < lr.end
                            && lr.start < dr.end
                        {
                            out_nodes.push(node);
                        }
                    }
                    WalkEvent::Leave(_) => depth = depth.saturating_sub(1),
                }
            }
        };

    let mut main_candidates = Vec::new();
    collect_matching_nodes(&parsed.root, &coord, &mut main_candidates);
    candidate_count += main_candidates.len();
    let main_wctx = WhyEvalCtx {
        raw_text,
        tree_text: bom.body,
        line_index: &line_index,
        file_ctx: &file_ctx,
        edition: file_ctx.edition,
        file_scope: &file_scope,
        parent_loader,
        coord: &coord,
    };
    for cand in &main_candidates {
        let (_hits, rejects) = run_rule_on_node_for_why(rule, cand, &main_wctx);
        for rej in rejects {
            if let Some((dr, _)) = coord.map_tree_range_to_disk(rej.tree_range, raw_text) {
                all_rejects.push((dr, rej.reason));
            }
        }
    }

    // Also inspect macro/attribute fragments overlapping `loc.line` (e.g. `proptest!`, `assert_matches!`, `tokio::select!`).
    let mut seen_spans = rustc_hash::FxHashSet::default();
    let mut frag_stats = FragmentStats::default();
    for_each_nested_fragment_with_opts(
        &parsed.root,
        bom.body,
        0,
        file_ctx.edition,
        &mut seen_spans,
        &mut frag_stats,
        FragmentExtractOpts::default(),
        &mut |frag| {
            let frag_coord = CoordMapper::Fragment {
                bom,
                body_offset: frag.body_offset,
                host_main_node: &frag.host_node,
                intermediate_hosts: &frag.intermediate_hosts,
                source_kind: &frag.source_kind,
                inherited_in_const: frag.inherited_in_const,
            };
            let mut frag_candidates = Vec::new();
            collect_matching_nodes(&frag.root, &frag_coord, &mut frag_candidates);
            if frag_candidates.is_empty() {
                return;
            }
            candidate_count += frag_candidates.len();
            let frag_tree_text = bom.body.get(frag.body_offset..).unwrap_or("");
            let frag_wctx = WhyEvalCtx {
                raw_text,
                tree_text: frag_tree_text,
                line_index: &line_index,
                file_ctx: &file_ctx,
                edition: file_ctx.edition,
                file_scope: &file_scope,
                parent_loader,
                coord: &frag_coord,
            };
            for cand in &frag_candidates {
                let (_hits, rejects) = run_rule_on_node_for_why(rule, cand, &frag_wctx);
                for rej in rejects {
                    if let Some((dr, _)) =
                        frag_coord.map_tree_range_to_disk(rej.tree_range, raw_text)
                    {
                        all_rejects.push((dr, rej.reason));
                    }
                }
            }
        },
    );

    if candidate_count == 0 {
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
            loc.line,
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
    } else {
        let _ = writeln!(
            out,
            "Result: Rust rule `{}` inspected {} candidate node(s) on line {} and found no matching idiom.",
            rule.spec.id, candidate_count, loc.line
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::RustMinorVersion;
    use std::fs;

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

        // 1. `@generated` file must report generated-file gate (matching workspace scanner).
        let gen_path = dir.path().join("gen.rs");
        fs::write(
            &gen_path,
            "// @generated by tool\nuse std::time::Duration;\npub fn d() -> Duration { Duration::from_secs(60) }\n",
        )
        .unwrap();
        let gen_rep = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:3", gen_path.display()),
            &opts,
        )
        .unwrap();
        assert!(
            gen_rep.contains("rejected by generated-file gate"),
            "expected generated-file gate rejection, got:\n{gen_rep}"
        );

        // 2. Column-aware selection on a line with two findings.
        let multi_path = dir.path().join("multi.rs");
        fs::write(
            &multi_path,
            "use std::time::Duration;\npub fn pair() -> (Duration, Duration) {\n    (Duration::from_secs(60), Duration::from_secs(3600))\n}\n",
        )
        .unwrap();
        let col_rep = explain_why_not_matched(
            cat,
            "duration-units",
            &format!("{}:3:35", multi_path.display()),
            &opts,
        )
        .unwrap();
        assert!(
            col_rep.contains("Duration::from_hours(1)"),
            "expected column 35 to pick the second finding on line 3, got:\n{col_rep}"
        );

        // 3. `why nonzero-const-block` on `NonZeroU32::new(1).unwrap()` explains deferral to `nonzero-min-max`.
        let nz_path = dir.path().join("nz.rs");
        fs::write(
            &nz_path,
            "use core::num::NonZeroU32;\npub fn one() -> NonZeroU32 { NonZeroU32::new(1).unwrap() }\n",
        )
        .unwrap();
        let nz_rep = explain_why_not_matched(
            cat,
            "nonzero-const-block",
            &format!("{}:2", nz_path.display()),
            &opts,
        )
        .unwrap();
        assert!(
            nz_rep.contains("nonzero-min-max"),
            "expected nonzero-min-max deferral explanation, got:\n{nz_rep}"
        );

        // 4. M1: Explicit `--manifest-path` to a missing Cargo.toml must error (not silently fall back).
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
        assert!(
            !bad_err.to_string().is_empty(),
            "expected non-empty error for missing --manifest-path"
        );

        // 5. M2: Files exceeding MAX_FILE_BYTES are rejected rather than read unboundedly.
        let huge_path = dir.path().join("huge.rs");
        fs::write(&huge_path, vec![b' '; MAX_FILE_BYTES + 16]).unwrap();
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
}
