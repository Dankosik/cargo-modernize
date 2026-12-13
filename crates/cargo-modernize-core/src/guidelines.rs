//! Two-step progressive-disclosure Rust modernization guidelines index (`cargo modernize guidelines list`)
//! covering 100% of `C1`, `C3`, and `C4` knowledge entries across all tracks.

use crate::catalog::CatalogBundle;
use crate::error::ModernizeError;
use crate::inventory::RustMinorVersion;
use crate::rule::{RuleClass, RuleImpact, RuleStatus, RuleTrackKind};
use crate::syntax_adapter::RustEdition;
use crate::workspace::GuidelineMemberBound;
use cargo_modernize_catalog::{
    PRECOMPUTED_MANIFEST_RULES, PRECOMPUTED_RULE_ENTRIES, PRECOMPUTED_TEXT_RULES,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::io;

/// Filter options for `cargo modernize guidelines list`.
#[derive(Debug, Clone, Default)]
pub struct GuidelinesFilter {
    /// Target MSRV upper bound: only show guidelines stabilized at or before `msrv`.
    pub msrv: Option<RustMinorVersion>,
    /// Lower bound: only show guidelines stabilized at or after `since`.
    pub since: Option<RustMinorVersion>,
    /// Target edition upper bound: only show guidelines compatible with `edition`.
    pub edition: Option<RustEdition>,
    /// Optional minimum/exact impact filter (`high` | `medium` | `low`).
    pub impact: Option<RuleImpact>,
    /// Optional detection class filter (`c1` | `c3` | `c4`).
    pub class: Option<RuleClass>,
    /// Optional per-member `(msrv, edition)` bounds for heterogeneous workspaces: when non-empty,
    /// a guideline is eligible iff at least one member pair satisfies both its `since` and `edition`.
    pub member_bounds: Vec<GuidelineMemberBound>,
    /// Include `status = "preview"` entries (default `true` for guidelines knowledge index).
    pub include_preview: bool,
}

/// Compact one-line row emitted by `guidelines list` (in both text and JSON formats).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuidelineRow {
    pub id: String,
    pub since: String,
    pub edition: Option<String>,
    pub class: String,
    pub impact: String,
    pub track: String,
    pub status: String,
    pub default: String,
    pub summary: String,
    pub clippy_lints: Vec<String>,
}

fn guideline_matches_filters(
    filter: &GuidelinesFilter,
    since: RustMinorVersion,
    edition: Option<RustEdition>,
    class: RuleClass,
    impact: RuleImpact,
    status: RuleStatus,
) -> bool {
    if !filter.include_preview && status == RuleStatus::Preview {
        return false;
    }
    if !filter.member_bounds.is_empty() {
        let any_member_matches = filter.member_bounds.iter().any(|&(m_msrv, m_ed)| {
            let eff_msrv = filter.msrv.or(m_msrv);
            let eff_ed = filter.edition.or(m_ed);
            let msrv_ok = eff_msrv.is_none_or(|max_msrv| since <= max_msrv);
            let ed_ok = eff_ed
                .zip(edition)
                .is_none_or(|(target_ed, req_ed)| target_ed >= req_ed);
            msrv_ok && ed_ok
        });
        if !any_member_matches {
            return false;
        }
    } else {
        if let Some(max_msrv) = filter.msrv
            && since > max_msrv
        {
            return false;
        }
        if let Some(target_ed) = filter.edition
            && let Some(req_ed) = edition
            && target_ed < req_ed
        {
            return false;
        }
    }
    if let Some(min_since) = filter.since
        && since < min_since
    {
        return false;
    }
    if let Some(req_impact) = filter.impact
        && impact != req_impact
    {
        return false;
    }
    if let Some(req_class) = filter.class
        && class != req_class
    {
        return false;
    }
    true
}

struct GuidelineRowInput<'a> {
    id: &'a str,
    since: RustMinorVersion,
    edition: Option<RustEdition>,
    class: RuleClass,
    impact: RuleImpact,
    track: &'a str,
    status: RuleStatus,
    default: &'a str,
    summary: &'a str,
}

fn push_matching_row(
    rows: &mut Vec<(RustMinorVersion, RuleImpact, GuidelineRow)>,
    filter: &GuidelinesFilter,
    input: GuidelineRowInput<'_>,
    clippy_lints: impl FnOnce() -> Vec<String>,
) {
    if !guideline_matches_filters(
        filter,
        input.since,
        input.edition,
        input.class,
        input.impact,
        input.status,
    ) {
        return;
    }
    rows.push((
        input.since,
        input.impact,
        GuidelineRow {
            id: input.id.to_string(),
            since: input.since.to_string(),
            edition: input.edition.map(|ed| ed.as_str().to_string()),
            class: input.class.label().to_string(),
            impact: input.impact.as_str().to_string(),
            track: input.track.to_string(),
            status: input.status.as_str().to_string(),
            default: input.default.to_string(),
            summary: input.summary.to_string(),
            clippy_lints: clippy_lints(),
        },
    ));
}

fn sort_guideline_rows(
    mut rows: Vec<(RustMinorVersion, RuleImpact, GuidelineRow)>,
) -> Vec<GuidelineRow> {
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });
    rows.into_iter().map(|(_, _, r)| r).collect()
}

/// Zero-bundle fast path for `cargo modernize guidelines list`: reads precompiled `&'static`
/// catalog tables directly without materializing `CatalogBundle::builtin()`.
#[must_use]
pub fn list_builtin_guidelines(filter: &GuidelinesFilter) -> Vec<GuidelineRow> {
    let mut rows = Vec::new();

    for pe in PRECOMPUTED_RULE_ENTRIES {
        let since = RustMinorVersion::new(pe.derived_since.0, pe.derived_since.1);
        let edition = pe.derived_edition.map(RustEdition::from);
        push_matching_row(
            &mut rows,
            filter,
            GuidelineRowInput {
                id: pe.id,
                since,
                edition,
                class: pe.class.into(),
                impact: pe.impact.into(),
                track: pe.track.as_str(),
                status: pe.status.into(),
                default: pe.default.as_str(),
                summary: pe.summary,
            },
            || {
                pe.clippy_lints
                    .iter()
                    .map(|cl| cl.name.to_string())
                    .collect()
            },
        );
    }

    for pm in PRECOMPUTED_MANIFEST_RULES {
        push_matching_row(
            &mut rows,
            filter,
            GuidelineRowInput {
                id: pm.id,
                since: RustMinorVersion::new(pm.since.0, pm.since.1),
                edition: pm.edition.map(RustEdition::from),
                class: RuleClass::C1,
                impact: RuleImpact::Medium,
                track: RuleTrackKind::Manifest.as_str(),
                status: pm.status.into(),
                default: pm.default.as_str(),
                summary: pm.summary,
            },
            Vec::new,
        );
    }

    for pt in PRECOMPUTED_TEXT_RULES {
        push_matching_row(
            &mut rows,
            filter,
            GuidelineRowInput {
                id: pt.id,
                since: RustMinorVersion::new(pt.since.0, pt.since.1),
                edition: pt.edition.map(RustEdition::from),
                class: RuleClass::C1,
                impact: RuleImpact::Medium,
                track: RuleTrackKind::Text.as_str(),
                status: pt.status.into(),
                default: pt.default.as_str(),
                summary: pt.summary,
            },
            Vec::new,
        );
    }

    sort_guideline_rows(rows)
}

/// Collects and deterministically sorts all matching guidelines across Rust (`C1 + C3 + C4`),
/// `Cargo.toml` manifest, and text rule tracks.
#[must_use]
pub fn list_guidelines(catalog: &CatalogBundle, filter: &GuidelinesFilter) -> Vec<GuidelineRow> {
    let mut rows = Vec::new();

    for e in catalog.entries() {
        push_matching_row(
            &mut rows,
            filter,
            GuidelineRowInput {
                id: &e.id,
                since: e.since,
                edition: e.edition,
                class: e.class,
                impact: e.impact,
                track: e.track.as_str(),
                status: e.status,
                default: e.default.as_str(),
                summary: &e.summary,
            },
            || e.clippy_lints.iter().map(|cl| cl.name.clone()).collect(),
        );
    }

    for m in catalog.manifest_rules() {
        push_matching_row(
            &mut rows,
            filter,
            GuidelineRowInput {
                id: &m.id,
                since: m.since,
                edition: m.edition,
                class: RuleClass::C1,
                impact: RuleImpact::Medium,
                track: RuleTrackKind::Manifest.as_str(),
                status: m.status,
                default: m.default.as_str(),
                summary: &m.summary,
            },
            Vec::new,
        );
    }

    for t in catalog.text_rules() {
        push_matching_row(
            &mut rows,
            filter,
            GuidelineRowInput {
                id: &t.spec.id,
                since: t.spec.since,
                edition: t.spec.edition,
                class: RuleClass::C1,
                impact: RuleImpact::Medium,
                track: RuleTrackKind::Text.as_str(),
                status: t.spec.status,
                default: t.spec.default.as_str(),
                summary: &t.spec.summary,
            },
            Vec::new,
        );
    }

    sort_guideline_rows(rows)
}

/// Renders an ultra-compact 1-line-per-rule index for tight AI agent context budgets.
#[must_use]
pub fn render_guidelines_compact(rows: &[GuidelineRow], filter: &GuidelinesFilter) -> String {
    let mut out = String::new();
    let scope_desc = format_scope_desc(filter);
    let _ = writeln!(
        out,
        "rust-modern-guidelines ({} entries; {scope_desc}):",
        rows.len()
    );
    for r in rows {
        let ed_tag = r
            .edition
            .as_deref()
            .map_or(String::new(), |e| format!(",ed{e}"));
        let default_tag = if r.default == "off" { ",off" } else { "" };
        let _ = writeln!(
            out,
            "{} [{}{ed_tag},{}{default_tag}] {}",
            r.id, r.since, r.class, r.summary
        );
    }
    out
}

/// Renders the ultra-compact 1-line-per-rule index for AI coding agents and humans.
#[must_use]
pub fn render_guidelines_text(rows: &[GuidelineRow], filter: &GuidelinesFilter) -> String {
    let mut out = String::new();
    let scope_desc = format_scope_desc(filter);
    let _ = writeln!(
        out,
        "rust-modern-guidelines ({} entries; {scope_desc}):",
        rows.len()
    );
    for r in rows {
        let ed_tag = r
            .edition
            .as_deref()
            .map_or(String::new(), |e| format!(", ed{e}"));
        let default_tag = if r.default == "off" { ", off" } else { "" };
        let _ = writeln!(
            out,
            "  {} [{}{ed_tag}, {}, {}, {}{default_tag}] {}",
            r.id, r.since, r.class, r.impact, r.track, r.summary
        );
    }
    out.push_str("\nhint: run `cargo modernize explain <id1> [<id2> ...]` for before/after examples, edge cases, and API docs.\n");
    out
}

fn format_scope_desc(filter: &GuidelinesFilter) -> String {
    let mut scope_parts = Vec::new();
    if filter.member_bounds.len() > 1 {
        let mut pairs = Vec::with_capacity(filter.member_bounds.len());
        for &(m, ed) in &filter.member_bounds {
            let eff_m = filter.msrv.or(m);
            let eff_ed = filter.edition.or(ed);
            let desc = match (eff_m, eff_ed) {
                (Some(mv), Some(e)) => format!("{mv}/ed{}", e.as_str()),
                (Some(mv), None) => format!("{mv}"),
                (None, Some(e)) => format!("ed{}", e.as_str()),
                (None, None) => "any".to_string(),
            };
            pairs.push(desc);
        }
        scope_parts.push(format!("members: [{}]", pairs.join(", ")));
    } else {
        let eff_msrv = filter
            .msrv
            .or_else(|| filter.member_bounds.first().and_then(|p| p.0));
        let eff_ed = filter
            .edition
            .or_else(|| filter.member_bounds.first().and_then(|p| p.1));
        if let Some(m) = eff_msrv {
            scope_parts.push(format!("msrv <= {m}"));
        }
        if let Some(ed) = eff_ed {
            scope_parts.push(format!("edition <= {}", ed.as_str()));
        }
    }
    if let Some(s) = filter.since {
        scope_parts.push(format!("since >= {s}"));
    }
    if let Some(imp) = filter.impact {
        scope_parts.push(format!("impact = {}", imp.as_str()));
    }
    if let Some(cls) = filter.class {
        scope_parts.push(format!("class = {}", cls.label()));
    }
    if scope_parts.is_empty() {
        "all".to_string()
    } else {
        scope_parts.join(", ")
    }
}

/// Renders the guidelines list as JSON, preserving any serialization error in the error source chain.
pub fn render_guidelines_json(rows: &[GuidelineRow]) -> Result<String, ModernizeError> {
    let mut s = serde_json::to_string_pretty(rows).map_err(|e| {
        ModernizeError::io(
            "failed to serialize guidelines as JSON",
            io::Error::other(e),
        )
    })?;
    s.push('\n');
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_builtin_guidelines_matches_bundle_across_filters() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let filters = [
            GuidelinesFilter {
                include_preview: true,
                ..Default::default()
            },
            GuidelinesFilter {
                msrv: Some(RustMinorVersion::new(1, 88)),
                edition: Some(RustEdition::Edition2021),
                include_preview: true,
                ..Default::default()
            },
            GuidelinesFilter {
                since: Some(RustMinorVersion::new(1, 80)),
                impact: Some(RuleImpact::High),
                class: Some(RuleClass::C4),
                include_preview: false,
                ..Default::default()
            },
        ];
        for f in &filters {
            assert_eq!(list_builtin_guidelines(f), list_guidelines(cat, f));
        }
    }

    #[test]
    fn compact_guidelines_format_is_denser_and_preserves_every_id_and_summary() {
        let filter = GuidelinesFilter {
            msrv: Some(RustMinorVersion::new(1, 98)),
            edition: Some(RustEdition::Edition2024),
            include_preview: true,
            ..Default::default()
        };
        let rows = list_builtin_guidelines(&filter);
        let text = render_guidelines_text(&rows, &filter);
        let compact = render_guidelines_compact(&rows, &filter);
        assert!(
            compact.len() < text.len(),
            "compact output ({} B) should be smaller than text output ({} B)",
            compact.len(),
            text.len()
        );
        for row in &rows {
            assert!(compact.contains(&row.id), "missing id {}", row.id);
            assert!(
                compact.contains(&row.summary),
                "missing summary for {}",
                row.id
            );
        }
    }

    #[test]
    fn overflow_and_lock_c4_entries_document_behavioral_differences() {
        let out = crate::explain_builtin_rules(&[
            "int-div-ceil".to_string(),
            "num-midpoint".to_string(),
            "rwlock-downgrade".to_string(),
            "new-zeroed-uninit-alloc".to_string(),
        ])
        .expect("explain builtin rules");
        assert!(
            !out.contains("Behavioral differences: none"),
            "expected explicit behavioral differences, got:\n{out}"
        );
        assert!(out.contains("avoids intermediate `a + b - 1` overflow"));
        assert!(out.contains("rounds toward zero"));
        assert!(out.contains("eliminates TOCTOU"));
        assert!(out.contains("avoid staging `[0; N]` on the stack"));
    }

    #[test]
    fn heterogeneous_member_bounds_do_not_synthesize_unreachable_pair() {
        let filter = GuidelinesFilter {
            msrv: None,
            since: Some(RustMinorVersion::new(1, 88)),
            edition: None,
            member_bounds: vec![
                (
                    Some(RustMinorVersion::new(1, 98)),
                    Some(RustEdition::Edition2021),
                ),
                (
                    Some(RustMinorVersion::new(1, 85)),
                    Some(RustEdition::Edition2024),
                ),
            ],
            ..GuidelinesFilter::default()
        };
        let rows = list_builtin_guidelines(&filter);
        let ids: Vec<&str> = rows.iter().map(|e| e.id.as_str()).collect();
        assert!(
            ids.contains(&"duration-units"),
            "1.91 rule with no edition gate must match (1.98, Ed2021): {ids:?}"
        );
        assert!(
            !ids.contains(&"let-chains"),
            "1.88 + Ed2024 rule cannot run on either (1.98, Ed2021) or (1.85, Ed2024): {ids:?}"
        );
    }

    #[test]
    fn render_guidelines_json_emits_valid_json_with_trailing_newline() {
        let rows = list_builtin_guidelines(&GuidelinesFilter {
            msrv: Some(RustMinorVersion::new(1, 80)),
            include_preview: true,
            ..Default::default()
        });
        let rendered = render_guidelines_json(&rows).expect("render guidelines json");
        assert!(rendered.ends_with('\n'));
        let decoded: Vec<serde_json::Value> =
            serde_json::from_str(&rendered).expect("valid guidelines json");
        assert_eq!(decoded.len(), rows.len());
    }
}
