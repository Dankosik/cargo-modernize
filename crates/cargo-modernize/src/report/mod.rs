//! Report formatters (`text`, `compact`, `github`, `json`) and shared `rustfix` deferral logic.

mod compact;
mod github;
mod json;
mod summary;
mod text;

pub(crate) use compact::{CompactRenderOptions, write_compact_report};
pub(crate) use github::{GithubRenderOptions, write_github_report};
pub(crate) use json::{JsonRenderOptions, write_json_report};
pub(crate) use text::{TextDetailMode, TextRenderOptions, write_text_report};

use cargo_modernize_core::{
    Applicability, SpanSuggestionSlot, WorkspaceFinding, compute_rustfix_deferred_indices,
};
use std::fmt::{self, Write as _};
use std::io::{self, Write};

pub(crate) const TEXT_REPORT_FORMAT_VERSION: u32 = 1;
pub(crate) const TABLE_COLLAPSE_THRESHOLD: usize = 50;

/// Ordering invariant: `DiagnosticOnly` sorts strictly after every `Applicability` variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ApplicabilityBucket {
    With(Applicability),
    DiagnosticOnly,
}

impl ApplicabilityBucket {
    pub(super) fn from_opt(app: Option<Applicability>) -> Self {
        app.map_or(Self::DiagnosticOnly, Self::With)
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::With(app) => app.as_str(),
            Self::DiagnosticOnly => "DiagnosticOnly",
        }
    }
}

pub(super) fn first_line_trimmed(s: &str) -> &str {
    s.lines().next().unwrap_or_default().trim()
}

pub(super) fn write_joined_list<W: Write, T>(
    w: &mut W,
    items: impl IntoIterator<Item = T>,
    sep: &[u8],
    limit: Option<usize>,
    mut write_item: impl FnMut(&mut W, T) -> io::Result<()>,
) -> io::Result<()> {
    for (idx, item) in items.into_iter().enumerate() {
        if limit == Some(idx) {
            w.write_all(sep)?;
            w.write_all(b"...")?;
            break;
        }
        if idx > 0 {
            w.write_all(sep)?;
        }
        write_item(w, item)?;
    }
    Ok(())
}

fn needs_separator_space(prev2: Option<char>, prev1: Option<char>, next_line: &str) -> bool {
    let no_space_after =
        matches!(prev1, Some('(' | '[' | '.')) || (prev2 == Some(':') && prev1 == Some(':'));
    let no_space_before = next_line.starts_with([')', ']', ',', ';', '.']);
    !no_space_after && !no_space_before
}

fn collapsed_char_count_capped(raw: &str, cap: usize) -> usize {
    let mut count = 0usize;
    let mut prev2: Option<char> = None;
    let mut prev1: Option<char> = None;
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if prev1.is_some() && needs_separator_space(prev2, prev1, line) {
            count += 1;
            if count > cap {
                return count;
            }
            prev2 = prev1;
            prev1 = Some(' ');
        }
        for ch in line.chars() {
            count += 1;
            if count > cap {
                return count;
            }
            prev2 = prev1;
            prev1 = Some(ch);
        }
    }
    count
}

/// Streams a multiline snippet collapsed onto one line with punctuation-aware spacing and
/// character-bounded `"..."` truncation without heap allocation.
pub(super) fn inline_snippet(raw: &str, max_chars: usize) -> impl fmt::Display + '_ {
    core::fmt::from_fn(move |f| {
        let exceeds = collapsed_char_count_capped(raw, max_chars) > max_chars;
        let mut remaining = if exceeds {
            max_chars.saturating_sub(3)
        } else {
            usize::MAX
        };
        let mut prev2: Option<char> = None;
        let mut prev1: Option<char> = None;

        for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if remaining == 0 {
                break;
            }
            if prev1.is_some() && needs_separator_space(prev2, prev1, line) {
                f.write_str(" ")?;
                remaining = remaining.saturating_sub(1);
                prev2 = prev1;
                prev1 = Some(' ');
                if remaining == 0 {
                    break;
                }
            }
            if !exceeds {
                f.write_str(line)?;
                for ch in line.chars() {
                    prev2 = prev1;
                    prev1 = Some(ch);
                }
            } else {
                for ch in line.chars() {
                    if remaining == 0 {
                        break;
                    }
                    f.write_char(ch)?;
                    remaining -= 1;
                    prev2 = prev1;
                    prev1 = Some(ch);
                }
            }
        }
        if exceeds {
            f.write_str("...")?;
        }
        Ok(())
    })
}

/// Computes a `Vec<bool>` parallel to `items` marking overlapping replacement findings as
/// `rustfix`-deferred so JSON output and `--fix` share one applicability and overlap rule.
pub(crate) fn compute_rustfix_deferrals<'a, T, F>(items: &'a [T], mut inspect: F) -> Vec<bool>
where
    F: FnMut(&'a T) -> (&'a WorkspaceFinding, &str),
{
    let mut slot_to_item: Vec<usize> = Vec::new();
    let mut slots: Vec<SpanSuggestionSlot> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let (finding, path_key) = inspect(item);
        if finding.suggested_replacement.is_some() {
            slot_to_item.push(idx);
            slots.push(SpanSuggestionSlot {
                index: idx,
                rel_path: path_key.to_string(),
                byte_range: finding.byte_range.clone(),
                applicability: finding
                    .applicability
                    .unwrap_or(Applicability::MaybeIncorrect),
            });
        }
    }
    let deferred_slots = compute_rustfix_deferred_indices(&slots);
    let mut deferred = vec![false; items.len()];
    for (&item_idx, &is_def) in slot_to_item.iter().zip(&deferred_slots) {
        if is_def && let Some(slot) = deferred.get_mut(item_idx) {
            *slot = true;
        }
    }
    deferred
}

#[cfg(test)]
mod tests {
    use super::*;
    use cargo_modernize_core::{
        BehaviorSpec, Confidence, FindingOrigin, LineCol, RuleDefault, RuleStatus, RuleTrack,
        RustMinorVersion, SemverImpact, SemverPosition,
    };
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn dummy_finding(
        rel_path: &str,
        byte_range: std::ops::Range<usize>,
        applicability: Option<Applicability>,
        replacement: Option<&str>,
    ) -> WorkspaceFinding {
        WorkspaceFinding {
            track: RuleTrack::Ast,
            fingerprint: serde_json::from_str("\"0123456789abcdef\"")
                .expect("valid test fingerprint"),
            rule_id: "test-rule".to_string(),
            rule_aliases: Vec::new(),
            since: RustMinorVersion::new(1, 80),
            confidence: Confidence::Check,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            message: "test".to_string(),
            keep_when: None,
            check_condition: None,
            verified_by: None,
            behavior: BehaviorSpec::Keyword("none".to_string()),
            semver: SemverImpact::None,
            semver_position: SemverPosition::Body,
            cfg_guarded: false,
            origin: FindingOrigin::Ast,
            applicability,
            suggested_replacement: replacement.map(str::to_string),
            package_id: None,
            package_name: "demo".to_string(),
            manifest_path: PathBuf::from("Cargo.toml"),
            target_name: None,
            target_kind: None,
            target_src_path: None,
            target_edition: None,
            disk_path: PathBuf::from(rel_path),
            rel_path: rel_path.to_string(),
            pkg_rel_path: rel_path.to_string(),
            byte_range: byte_range.clone(),
            start: LineCol {
                byte_offset: byte_range.start,
                line: 1,
                column: 1,
            },
            end: LineCol {
                byte_offset: byte_range.end,
                line: 1,
                column: 5,
            },
            matched_text: "old".to_string(),
            context_lines: Vec::new(),
            scope_chain: String::new(),
            structural_sketch: String::new(),
            clippy_lints: Vec::new(),
            allowed_clippy_lints: BTreeSet::new(),
            enclosing_anchor_lines: Vec::new(),
            msrv_reliable: true,
        }
    }

    #[test]
    fn inline_snippet_avoids_spurious_spaces_and_truncates_on_char_boundary() {
        let raw = "ValidationError::new(\n            key,\n            \"bad\",\n        )";
        assert_eq!(
            inline_snippet(raw, 120).to_string(),
            "ValidationError::new(key, \"bad\",)"
        );
        let chain =
            "body\n            .strip_prefix('{')\n            .and_then(|s| s.strip_suffix('}'))";
        assert_eq!(
            inline_snippet(chain, 120).to_string(),
            "body.strip_prefix('{').and_then(|s| s.strip_suffix('}'))"
        );
        assert_eq!(inline_snippet("abcdefghij", 8).to_string(), "abcde...");
        assert_eq!(inline_snippet("   \n\t\n ", 10).to_string(), "");
    }

    #[test]
    fn compute_rustfix_deferrals_includes_none_applicability_replacements() {
        let findings = vec![
            dummy_finding("src/lib.rs", 10..40, None, Some("outer_replacement")),
            dummy_finding(
                "src/lib.rs",
                15..25,
                Some(Applicability::MachineApplicable),
                Some("inner_replacement"),
            ),
        ];
        let deferred = compute_rustfix_deferrals(&findings, |f| (f, f.rel_path.as_str()));
        assert_eq!(deferred, vec![true, false]);
    }
}
