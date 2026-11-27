//! Two-step progressive-disclosure Rust modernization guidelines index (`cargo modernize guidelines list`)
//! covering 100% of `C1`, `C3`, and `C4` knowledge entries across all tracks.

use crate::catalog::CatalogBundle;
use crate::inventory::RustMinorVersion;
use crate::rule::{RuleClass, RuleImpact, RuleStatus, RuleTrackKind};
use crate::syntax_adapter::RustEdition;
use serde::Serialize;
use std::fmt::Write as _;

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
    /// Include `status = "preview"` entries (default `true` for guidelines knowledge index).
    pub include_preview: bool,
}

/// Compact one-line row emitted by `guidelines list` (in both text and JSON formats).
#[derive(Debug, Clone, Serialize)]
pub struct GuidelineRow {
    pub id: String,
    pub since: String,
    pub edition: Option<String>,
    pub class: String,
    pub impact: String,
    pub track: String,
    pub status: String,
    pub summary: String,
    pub clippy_lints: Vec<String>,
}

/// Collects and deterministically sorts all matching guidelines across Rust (`C1 + C3 + C4`),
/// `Cargo.toml` manifest, and text rule tracks.
pub fn list_guidelines(catalog: &CatalogBundle, filter: &GuidelinesFilter) -> Vec<GuidelineRow> {
    let mut rows: Vec<(RustMinorVersion, RuleImpact, GuidelineRow)> = Vec::new();

    let matches_filters = |since: RustMinorVersion,
                           edition: Option<RustEdition>,
                           class: RuleClass,
                           impact: RuleImpact,
                           status: RuleStatus|
     -> bool {
        if !filter.include_preview && status == RuleStatus::Preview {
            return false;
        }
        if let Some(max_msrv) = filter.msrv
            && since > max_msrv
        {
            return false;
        }
        if let Some(min_since) = filter.since
            && since < min_since
        {
            return false;
        }
        if let Some(target_ed) = filter.edition
            && let Some(req_ed) = edition
            && target_ed < req_ed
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
    };

    for e in &catalog.entries {
        if !matches_filters(e.since, e.edition, e.class, e.impact, e.status) {
            continue;
        }
        rows.push((
            e.since,
            e.impact,
            GuidelineRow {
                id: e.id.clone(),
                since: e.since.to_string(),
                edition: e.edition.map(|ed| ed.as_str().to_string()),
                class: e.class.label().to_string(),
                impact: e.impact.as_str().to_string(),
                track: e.track.as_str().to_string(),
                status: match e.status {
                    RuleStatus::Stable => "stable",
                    RuleStatus::Preview => "preview",
                }
                .to_string(),
                summary: e.summary.clone(),
                clippy_lints: e.clippy_lints.iter().map(|cl| cl.name.clone()).collect(),
            },
        ));
    }

    for m in &catalog.manifest_rules {
        if !matches_filters(
            m.since,
            m.edition,
            RuleClass::C1,
            RuleImpact::Medium,
            m.status,
        ) {
            continue;
        }
        rows.push((
            m.since,
            RuleImpact::Medium,
            GuidelineRow {
                id: m.id.clone(),
                since: m.since.to_string(),
                edition: m.edition.map(|ed| ed.as_str().to_string()),
                class: RuleClass::C1.label().to_string(),
                impact: RuleImpact::Medium.as_str().to_string(),
                track: RuleTrackKind::Manifest.as_str().to_string(),
                status: match m.status {
                    RuleStatus::Stable => "stable",
                    RuleStatus::Preview => "preview",
                }
                .to_string(),
                summary: m.summary.clone(),
                clippy_lints: Vec::new(),
            },
        ));
    }

    for t in &catalog.text_rules {
        if !matches_filters(
            t.spec.since,
            t.spec.edition,
            RuleClass::C1,
            RuleImpact::Medium,
            t.spec.status,
        ) {
            continue;
        }
        rows.push((
            t.spec.since,
            RuleImpact::Medium,
            GuidelineRow {
                id: t.spec.id.clone(),
                since: t.spec.since.to_string(),
                edition: t.spec.edition.map(|ed| ed.as_str().to_string()),
                class: RuleClass::C1.label().to_string(),
                impact: RuleImpact::Medium.as_str().to_string(),
                track: RuleTrackKind::Text.as_str().to_string(),
                status: match t.spec.status {
                    RuleStatus::Stable => "stable",
                    RuleStatus::Preview => "preview",
                }
                .to_string(),
                summary: t.spec.summary.clone(),
                clippy_lints: Vec::new(),
            },
        ));
    }

    // Sort newest first, then highest impact, then alphabetically by ID (optimal for AI agent scanning).
    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.id.cmp(&b.2.id))
    });
    rows.into_iter().map(|(_, _, r)| r).collect()
}

/// Renders the ultra-compact 1-line-per-rule index for AI coding agents and humans.
pub fn render_guidelines_text(rows: &[GuidelineRow], filter: &GuidelinesFilter) -> String {
    let mut out = String::new();
    let mut scope_parts = Vec::new();
    if let Some(m) = filter.msrv {
        scope_parts.push(format!("msrv <= {m}"));
    }
    if let Some(s) = filter.since {
        scope_parts.push(format!("since >= {s}"));
    }
    if let Some(ed) = filter.edition {
        scope_parts.push(format!("edition <= {}", ed.as_str()));
    }
    if let Some(imp) = filter.impact {
        scope_parts.push(format!("impact = {}", imp.as_str()));
    }
    if let Some(cls) = filter.class {
        scope_parts.push(format!("class = {}", cls.label()));
    }
    let scope_desc = if scope_parts.is_empty() {
        "all".to_string()
    } else {
        scope_parts.join(", ")
    };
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
        let _ = writeln!(
            out,
            "  {} [{}{ed_tag}, {}, {}, {}] {}",
            r.id, r.since, r.class, r.impact, r.track, r.summary
        );
    }
    out.push_str("\nhint: run `cargo modernize explain <id1> [<id2> ...]` for before/after examples, edge cases, and API docs.\n");
    out
}

/// Renders the guidelines list as JSON.
pub fn render_guidelines_json(
    rows: &[GuidelineRow],
) -> Result<String, crate::error::ModernizeError> {
    let mut s = serde_json::to_string_pretty(rows).map_err(|e| {
        crate::error::ModernizeError::Catalog(format!("JSON serialization failed: {e}"))
    })?;
    s.push('\n');
    Ok(s)
}
