//! Single-owner rule and finding admission predicates shared by the scan engine and `why` tracer.

use crate::config::{EffectiveConfig, ResolvedKeepRule};
use crate::context::{FileContext, TargetKind, normalize_clippy_lint_name};
use crate::filters::{FileInlineKeeps, InlineKeepEntry, LineTriviaKind};
use crate::fingerprint::{FingerprintV1, scope_chain_matches_selector};
use crate::inventory::RustMinorVersion;
use crate::rule::{ClippyLintSpec, ClippyRelation, RuleDefault, RuleMeta, RuleStatus};
use crate::scan_scope::{SingleFileAttachment, has_generated_marker_in_first_30_lines};
use crate::text_rules::is_hard_excluded_from_text_rules;
use std::collections::BTreeSet;
use std::path::Path;

/// Track selector for file-level admission checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionTrack {
    Ast,
    Manifest,
    Text,
}

/// Deterministic Stage 1 file-path admission decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileAdmission {
    Admitted,
    ExcludedByConfig,
    OutsideModuleTree,
    IncludedViaInclude,
    Generated,
    HardExcludedText,
}

/// Stage 1: evaluates config `exclude`, module-tree membership, `@generated` markers, and
/// hard-excluded text paths in the same order as workspace discovery/scanning.
pub(crate) fn admit_file_path(
    config: &EffectiveConfig,
    canon_file: &Path,
    pkg_dir: Option<&Path>,
    attachment: Option<&SingleFileAttachment>,
    raw_text: &str,
    track: AdmissionTrack,
) -> FileAdmission {
    if config.is_path_excluded(canon_file, pkg_dir) {
        return FileAdmission::ExcludedByConfig;
    }
    match attachment {
        Some(SingleFileAttachment::RustOutsideModuleTree { .. }) => {
            return FileAdmission::OutsideModuleTree;
        }
        Some(SingleFileAttachment::RustIncludedViaInclude { .. }) => {
            return FileAdmission::IncludedViaInclude;
        }
        _ => {}
    }
    if track != AdmissionTrack::Manifest && has_generated_marker_in_first_30_lines(raw_text) {
        return FileAdmission::Generated;
    }
    if track == AdmissionTrack::Text {
        let fname = canon_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if is_hard_excluded_from_text_rules(fname) {
            return FileAdmission::HardExcludedText;
        }
    }
    FileAdmission::Admitted
}

/// Deterministic Stage 2 rule-enablement decision across AST, Manifest, and Text tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleAdmission {
    Active,
    OffByDefault,
    PreviewDisabled,
    DisabledByConfig,
}

/// Stage 2: evaluates whether a rule is enabled under `.cargo-modernize.toml` and CLI flags.
pub(crate) fn admit_rule_config(
    cfg: &EffectiveConfig,
    rule_id: &str,
    aliases: &[String],
    status: RuleStatus,
    default: RuleDefault,
    pkg_dir: Option<&Path>,
) -> RuleAdmission {
    let (enabled, only_off) = cfg.is_rule_enabled(rule_id, aliases, status, default, pkg_dir);
    if enabled {
        RuleAdmission::Active
    } else if only_off {
        RuleAdmission::OffByDefault
    } else if status == RuleStatus::Preview && !cfg.is_preview_enabled(pkg_dir) {
        RuleAdmission::PreviewDisabled
    } else {
        RuleAdmission::DisabledByConfig
    }
}

/// Deterministic Stage 3 file-level AST rule rejection reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AstFileReject<'a> {
    TargetKind {
        found: TargetKind,
    },
    Msrv {
        required: RustMinorVersion,
        max_tree_msrv: RustMinorVersion,
    },
    Dependency {
        dep: &'a str,
    },
}

/// Stage 3: file-level AST rule admission shared verbatim between `scan_file_dual` and `why`.
/// Deliberately does NOT reject `edition` or `EnvTier::NoStd` up front because fenced doctests can
/// override edition (`edition2024`) and run under `EnvTier::Std`, and `#[cfg(test)]` can unlock
/// `std` when `extern crate std;` is declared.
#[inline]
pub(crate) fn admit_ast_rule_for_file<'a>(
    meta: &'a RuleMeta,
    file_ctx: &FileContext,
    max_tree_msrv: RustMinorVersion,
) -> Result<(), AstFileReject<'a>> {
    if !meta.targets.is_empty() && !meta.targets.contains(&file_ctx.target_kind) {
        return Err(AstFileReject::TargetKind {
            found: file_ctx.target_kind,
        });
    }
    if max_tree_msrv < meta.since {
        return Err(AstFileReject::Msrv {
            required: meta.since,
            max_tree_msrv,
        });
    }
    if let Some(dep) = meta.requires_dependency.as_deref()
        && !file_ctx.has_dependency_anywhere(dep)
    {
        return Err(AstFileReject::Dependency { dep });
    }
    Ok(())
}

/// Borrowed view over a finding on any track (AST, Manifest, Text) for Stage 4 post-scan suppression.
pub(crate) struct FindingAdmissionView<'a> {
    pub(crate) rule_id: &'a str,
    pub(crate) rule_aliases: &'a [String],
    pub(crate) disk_path: &'a Path,
    pub(crate) scope_chain: &'a str,
    pub(crate) matched_text: &'a str,
    pub(crate) context_lines: &'a [&'a str],
    pub(crate) fingerprint: &'a FingerprintV1,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) enclosing_anchor_lines: &'a [usize],
    pub(crate) clippy_lints: &'a [ClippyLintSpec],
    pub(crate) allowed_clippy_lints: &'a BTreeSet<String>,
}

/// Deterministic Stage 4 post-scan suppression outcome.
#[derive(Debug)]
pub(crate) enum FindingSuppression<'a> {
    Admitted,
    ClippySameFixAllow(&'a str),
    ConfigKeep(&'a ResolvedKeepRule),
    InlineKeep(usize),
}

/// Stage 4: evaluates Clippy `same-fix` allow/expect suppression, `.cargo-modernize.toml`
/// `[keep]`/`[[keep-entry]]` rules, and inline `// cargo-modernize: keep` directives in the exact
/// order of `filters::apply_post_scan_filters`.
pub(crate) fn admit_finding_post_scan<'a>(
    view: &FindingAdmissionView<'a>,
    keep_rules: &[&'a ResolvedKeepRule],
    inline_keeps: &FileInlineKeeps,
) -> FindingSuppression<'a> {
    for cl in view.clippy_lints {
        if cl.relation == ClippyRelation::SameFix
            && view
                .allowed_clippy_lints
                .contains(&normalize_clippy_lint_name(&cl.name))
        {
            return FindingSuppression::ClippySameFixAllow(cl.name.as_str());
        }
    }
    for &keep_rule in keep_rules {
        if config_keep_matches_view(keep_rule, view) {
            return FindingSuppression::ConfigKeep(keep_rule);
        }
    }
    if inline_keeps.suppresses_finding(
        view.rule_id,
        view.rule_aliases,
        view.start_line,
        view.end_line,
        view.enclosing_anchor_lines,
    ) {
        let line_no = inline_keeps
            .entries
            .iter()
            .find(|entry| inline_keep_entry_matches_view(entry, &inline_keeps.line_kinds, view))
            .map_or(view.start_line, |entry| entry.line_no);
        return FindingSuppression::InlineKeep(line_no);
    }
    FindingSuppression::Admitted
}

fn rule_name_matches(selector: &str, rule_id: &str, aliases: &[String]) -> bool {
    let s = selector.trim();
    s == rule_id || aliases.iter().any(|a| a == s)
}

fn config_keep_matches_view(k: &ResolvedKeepRule, view: &FindingAdmissionView<'_>) -> bool {
    if !rule_name_matches(&k.rule_id, view.rule_id, view.rule_aliases) {
        return false;
    }
    if !k.matches_disk_path(view.disk_path) {
        return false;
    }
    if let Some(ref sel) = k.scope_selector
        && !scope_chain_matches_selector(view.scope_chain, sel)
    {
        return false;
    }
    if let Some(ref sub) = k.contains {
        let matched = view.matched_text.contains(sub.as_str())
            || view.context_lines.iter().any(|l| l.contains(sub.as_str()));
        if !matched {
            return false;
        }
    }
    if let Some(ref fp) = k.fingerprint {
        return view.fingerprint.matches_prefix(fp);
    }
    true
}

fn inline_keep_entry_matches_view(
    entry: &InlineKeepEntry,
    line_kinds: &[LineTriviaKind],
    view: &FindingAdmissionView<'_>,
) -> bool {
    let rule_ok = entry
        .rule_selectors
        .iter()
        .any(|sel| rule_name_matches(sel, view.rule_id, view.rule_aliases));
    if !rule_ok {
        return false;
    }
    if entry.line_no >= view.start_line && entry.line_no <= view.end_line {
        return true;
    }
    has_only_comments_or_attrs_between(line_kinds, entry.line_no, view.start_line)
        || view
            .enclosing_anchor_lines
            .iter()
            .any(|&anchor| has_only_comments_or_attrs_between(line_kinds, entry.line_no, anchor))
}

fn has_only_comments_or_attrs_between(
    line_kinds: &[LineTriviaKind],
    comment_line: usize,
    anchor_line: usize,
) -> bool {
    if comment_line == 0 || anchor_line <= comment_line {
        return false;
    }
    for line_no in (comment_line + 1)..anchor_line {
        let Some(&kind) = line_kinds.get(line_no - 1) else {
            return false;
        };
        if kind != LineTriviaKind::CommentOrAttr {
            return false;
        }
    }
    true
}
