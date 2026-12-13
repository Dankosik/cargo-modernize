//! Single-owner rule and finding admission predicates shared by the scan engine and `why` tracer.

use crate::config::{EffectiveConfig, ResolvedKeepRule, RuleEnablement};
use crate::context::{FileContext, TargetKind, normalize_clippy_lint_name};
use crate::fingerprint::{FingerprintV1, scope_chain_matches_selector};
use crate::inventory::RustMinorVersion;
use crate::rule::{ClippyLintSpec, ClippyRelation, RuleDefault, RuleMeta, RuleStatus};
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

/// Module-tree attachment status for Stage 1 file-path admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileModuleStatus {
    Attached,
    OutsideModuleTree,
    IncludedViaInclude,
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
    module_status: FileModuleStatus,
    is_generated: bool,
    track: AdmissionTrack,
) -> FileAdmission {
    if config.is_path_excluded(canon_file, pkg_dir) {
        return FileAdmission::ExcludedByConfig;
    }
    match module_status {
        FileModuleStatus::Attached => {}
        FileModuleStatus::OutsideModuleTree => return FileAdmission::OutsideModuleTree,
        FileModuleStatus::IncludedViaInclude => return FileAdmission::IncludedViaInclude,
    }
    if track != AdmissionTrack::Manifest && is_generated {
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
    match cfg.is_rule_enabled(rule_id, aliases, status, default, pkg_dir) {
        RuleEnablement::Enabled => RuleAdmission::Active,
        RuleEnablement::SkippedDefaultOff => RuleAdmission::OffByDefault,
        RuleEnablement::Disabled => {
            if status == RuleStatus::Preview && !cfg.is_preview_enabled(pkg_dir) {
                RuleAdmission::PreviewDisabled
            } else {
                RuleAdmission::DisabledByConfig
            }
        }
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
    find_inline_keep_line: impl FnOnce() -> Option<usize>,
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
    if let Some(line_no) = find_inline_keep_line() {
        return FindingSuppression::InlineKeep(line_no);
    }
    FindingSuppression::Admitted
}

pub(crate) fn rule_name_matches(selector: &str, rule_id: &str, aliases: &[String]) -> bool {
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
