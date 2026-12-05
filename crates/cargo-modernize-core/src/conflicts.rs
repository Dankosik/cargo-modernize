//! Deterministic intra-file conflict resolution:
//! 1. Deduplicates identical `(rule_id, byte_range)`.
//! 2. Suppresses `inner` when `inner.byte_range ⊂ outer.byte_range` and `inner` crosses `outer`'s
//!    fixed skeleton, while **preserving** `inner` when `inner.byte_range` lies completely inside
//!    one of `outer`'s preserved expression-hole byte ranges.
//! 3. Resolves equal or partially overlapping spans deterministically by:
//!    `supersedes` -> `specificity` -> `confidence` (`Exact > Check`) -> `since` -> `rule_id`.

use crate::engine::Finding;
use crate::rule::Confidence;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// Resolves conflicts across all candidate `findings` in a single file and sorts survivors
/// deterministically by `(byte_range.start, Reverse(byte_range.end), rule_id)`.
pub(crate) fn resolve_file_conflicts(mut findings: Vec<Finding>) -> Vec<Finding> {
    if findings.len() <= 1 {
        return findings;
    }

    // Build transitive `supersedes` lookup over the findings present in this file (matching `rule_id` and `rule_aliases`).
    let supersedes_closures = build_supersedes_closure(&findings);

    // Step 1: Sort by exact deterministic priority so when deduplicating or resolving equal/overlapping
    // spans in greedy order, higher-priority candidates win consistently.
    findings.sort_by(|a, b| compare_priority(a, b, &supersedes_closures));

    // Deduplicate identical `(rule_id, byte_range)` keeping the highest-priority entry.
    let mut unique: Vec<Finding> = Vec::with_capacity(findings.len());
    let mut seen_exact: BTreeSet<(String, usize, usize)> = BTreeSet::new();
    for f in findings {
        if seen_exact.insert((f.rule_id.clone(), f.byte_range.start, f.byte_range.end)) {
            unique.push(f);
        }
    }

    // Step 2: Topological dominance resolution so a finding that is itself defeated never
    // suppresses another finding compatible with the true winner(s).
    // Sweep-line by `byte_range.start` avoids O(N^2) comparisons across disjoint spans.
    let n = unique.len();
    let mut defeats: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_degree: Vec<usize> = vec![0; n];
    let mut by_start: Vec<usize> = (0..n).collect();
    by_start.sort_by_key(|&idx| (unique[idx].byte_range.start, unique[idx].byte_range.end));
    for pos_a in 0..n {
        let idx_a = by_start[pos_a];
        let a_end = unique[idx_a].byte_range.end;
        for &idx_b in &by_start[(pos_a + 1)..] {
            if unique[idx_b].byte_range.start >= a_end {
                break;
            }
            let (i, j) = if idx_a < idx_b {
                (idx_a, idx_b)
            } else {
                (idx_b, idx_a)
            };
            match classify_pair_relation(&unique[i], &unique[j], &supersedes_closures) {
                PairOutcome::Compatible => {}
                PairOutcome::KeepFirst => {
                    defeats[i].push(j);
                    in_degree[j] += 1;
                }
                PairOutcome::KeepSecond => {
                    defeats[j].push(i);
                    in_degree[i] += 1;
                }
            }
        }
    }

    // Deterministic tie-breaking order: larger span first, then priority (for cycle breaking if any).
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&ia, &ib| {
        let a = &unique[ia];
        let b = &unique[ib];
        let len_a = a.byte_range.len();
        let len_b = b.byte_range.len();
        if a.byte_range == b.byte_range {
            compare_priority(a, b, &supersedes_closures)
        } else {
            len_b
                .cmp(&len_a)
                .then_with(|| compare_priority(a, b, &supersedes_closures))
        }
    });

    let mut rank_of = vec![0usize; n];
    for (rank, &idx) in order.iter().enumerate() {
        rank_of[idx] = rank;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NodeState {
        Pending,
        Accepted,
        Suppressed,
    }
    let mut state = vec![NodeState::Pending; n];
    let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    for (rank, &idx) in order.iter().enumerate() {
        if in_degree[idx] == 0 {
            ready.push(Reverse(rank));
        }
    }
    let mut fallback_rank = 0usize;
    let mut remaining = n;

    while remaining > 0 {
        // Pick the highest-priority undefeated pending node in O(log n); if a dominance cycle
        // exists, advance the monotone fallback cursor over `order`.
        let mut winner = None;
        while let Some(Reverse(rank)) = ready.pop() {
            let idx = order[rank];
            if state[idx] == NodeState::Pending && in_degree[idx] == 0 {
                winner = Some(idx);
                break;
            }
        }
        if winner.is_none() {
            while fallback_rank < n {
                let idx = order[fallback_rank];
                fallback_rank += 1;
                if state[idx] == NodeState::Pending {
                    winner = Some(idx);
                    break;
                }
            }
        }
        let Some(w) = winner else {
            break;
        };
        state[w] = NodeState::Accepted;
        remaining -= 1;

        let victims: Vec<usize> = defeats[w]
            .iter()
            .copied()
            .filter(|&v| state[v] == NodeState::Pending)
            .collect();
        for v in victims {
            state[v] = NodeState::Suppressed;
            remaining -= 1;
            for &down in &defeats[v] {
                if state[down] == NodeState::Pending {
                    in_degree[down] = in_degree[down].saturating_sub(1);
                    if in_degree[down] == 0 {
                        ready.push(Reverse(rank_of[down]));
                    }
                }
            }
        }
    }

    let mut survivors: Vec<Finding> = unique
        .into_iter()
        .enumerate()
        .filter_map(|(idx, f)| (state[idx] == NodeState::Accepted).then_some(f))
        .collect();

    survivors.sort_by(|a, b| {
        a.byte_range
            .start
            .cmp(&b.byte_range.start)
            .then_with(|| Reverse(a.byte_range.end).cmp(&Reverse(b.byte_range.end)))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    survivors
}

enum PairOutcome {
    Compatible,
    KeepFirst,
    KeepSecond,
}

fn classify_pair_relation(
    a: &Finding,
    b: &Finding,
    supersedes_closures: &BTreeMap<String, BTreeSet<String>>,
) -> PairOutcome {
    let ra = &a.byte_range;
    let rb = &b.byte_range;

    // Disjoint spans (`ra.end <= rb.start` or `rb.end <= ra.start`): completely independent!
    if ra.end <= rb.start || rb.end <= ra.start {
        return PairOutcome::Compatible;
    }

    // Identical span (`ra == rb`): strictly pick winner by `compare_priority`!
    if ra == rb {
        return if compare_priority(a, b, supersedes_closures) != Ordering::Greater {
            PairOutcome::KeepFirst
        } else {
            PairOutcome::KeepSecond
        };
    }

    // Strict containment: `rb ⊂ ra` (`ra.start <= rb.start && rb.end <= ra.end && rb != ra`).
    if ra.start <= rb.start && rb.end <= ra.end {
        let inside_preserved_hole = a
            .preserved_hole_ranges
            .iter()
            .any(|hr| hr.start <= rb.start && rb.end <= hr.end);
        return if inside_preserved_hole {
            PairOutcome::Compatible
        } else if rule_supersedes(b, a, supersedes_closures) {
            // Explicit `b.supersedes` override even when `b` has a tighter subspan!
            PairOutcome::KeepSecond
        } else {
            // `b` crosses `a`'s fixed skeleton -> `a` absorbs `b`!
            PairOutcome::KeepFirst
        };
    }

    // Strict containment: `ra ⊂ rb`.
    if rb.start <= ra.start && ra.end <= rb.end {
        let inside_preserved_hole = b
            .preserved_hole_ranges
            .iter()
            .any(|hr| hr.start <= ra.start && ra.end <= hr.end);
        return if inside_preserved_hole {
            PairOutcome::Compatible
        } else if rule_supersedes(a, b, supersedes_closures) {
            PairOutcome::KeepFirst
        } else {
            PairOutcome::KeepSecond
        };
    }

    // Partial overlap (`ra.start < rb.start < ra.end < rb.end` or vice versa): pick winner by priority!
    if compare_priority(a, b, supersedes_closures) != Ordering::Greater {
        PairOutcome::KeepFirst
    } else {
        PairOutcome::KeepSecond
    }
}

/// Deterministic priority tie-breaker for equal or overlapping finding spans:
/// `supersedes` -> `specificity` (desc) -> `confidence` (`Exact > Check`) -> `since` (desc) -> `rule_id` (asc).
fn compare_priority(
    a: &Finding,
    b: &Finding,
    supersedes_closures: &BTreeMap<String, BTreeSet<String>>,
) -> Ordering {
    if a.rule_id != b.rule_id {
        if rule_supersedes(a, b, supersedes_closures) {
            return Ordering::Less;
        }
        if rule_supersedes(b, a, supersedes_closures) {
            return Ordering::Greater;
        }
    }

    b.specificity
        .cmp(&a.specificity)
        .then_with(|| confidence_rank(b.confidence).cmp(&confidence_rank(a.confidence)))
        .then_with(|| b.since.cmp(&a.since))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
        .then_with(|| a.byte_range.start.cmp(&b.byte_range.start))
        .then_with(|| b.byte_range.end.cmp(&a.byte_range.end))
}

#[inline]
const fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Exact => 2,
        Confidence::Check => 1,
    }
}

fn rule_supersedes(
    winner: &Finding,
    loser: &Finding,
    supersedes_closures: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let Some(targets) = supersedes_closures.get(&winner.rule_id) else {
        return false;
    };
    targets.contains(&loser.rule_id) || loser.rule_aliases.iter().any(|al| targets.contains(al))
}

fn build_supersedes_closure(findings: &[Finding]) -> BTreeMap<String, BTreeSet<String>> {
    let mut direct: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut alias_to_id: BTreeMap<String, String> = BTreeMap::new();
    for f in findings {
        alias_to_id.insert(f.rule_id.clone(), f.rule_id.clone());
        for al in &f.rule_aliases {
            alias_to_id.insert(al.clone(), f.rule_id.clone());
        }
        direct
            .entry(f.rule_id.clone())
            .or_default()
            .extend(f.supersedes.iter().cloned());
    }

    let mut closures = BTreeMap::new();
    for rule_id in direct.keys() {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<String> = direct.get(rule_id).into_iter().flatten().cloned().collect();
        while let Some(next) = stack.pop() {
            if visited.insert(next.clone()) {
                let canon = alias_to_id.get(&next).unwrap_or(&next);
                visited.insert(canon.clone());
                if let Some(more) = direct.get(canon) {
                    for m in more {
                        if !visited.contains(m) {
                            stack.push(m.clone());
                        }
                    }
                }
            }
        }
        closures.insert(rule_id.clone(), visited);
    }
    closures
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::SemverPosition;
    use crate::engine::FindingOrigin;
    use crate::inventory::{CrateTier, RustMinorVersion};
    use crate::rule::{
        Applicability, BehaviorSpec, Confidence, RuleDefault, RuleStatus, SemverImpact,
    };
    use crate::syntax_adapter::{LineCol, SkeletonFlags};

    fn dummy_finding(
        id: &str,
        start: usize,
        end: usize,
        since: (u32, u32),
        supersedes: &[&str],
    ) -> Finding {
        Finding {
            rule_id: id.to_string(),
            rule_aliases: vec![],
            supersedes: supersedes.iter().map(|s| (*s).to_string()).collect(),
            message: id.to_string(),
            byte_range: start..end,
            start: LineCol {
                byte_offset: start,
                line: 1,
                column: start + 1,
            },
            end: LineCol {
                byte_offset: end,
                line: 1,
                column: end + 1,
            },
            since: RustMinorVersion::new(since.0, since.1),
            crate_tier: CrateTier::Core,
            confidence: Confidence::Exact,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            semver: SemverImpact::None,
            semver_position: SemverPosition::Body,
            in_opaque_pub_body: false,
            cfg_guarded: false,
            under_cfg_test: false,
            in_const: Some(false),
            origin: FindingOrigin::Ast,
            via_ufcs: false,
            via_return_pair: false,
            skeleton_flags: SkeletonFlags::default(),
            applicability: Some(Applicability::MachineApplicable),
            verified_by: None,
            check_condition: None,
            keep_when: None,
            behavior: BehaviorSpec::Keyword("none".to_string()),
            clippy_lints: vec![],
            suggested_replacement: Some(format!("repl_{id}")),
            preserved_hole_ranges: vec![],
            specificity: 0,
            scope_chain: String::new(),
            structural_sketch: String::new(),
            allowed_clippy_lints: BTreeSet::new(),
            enclosing_anchor_lines: vec![],
            needs_clippy: false,
            removed_import_uses: vec![],
        }
    }

    #[test]
    fn dominance_kernel_preserves_inner_when_outer_is_defeated_by_disjoint_winner() {
        // A (0..10) overlaps and defeats B (0..6).
        // C (8..12) overlaps and defeats A (higher `since` 1.98 > 1.80), while C is disjoint from B.
        // Both B and C must survive!
        let a = dummy_finding("rule-a", 0, 10, (1, 80), &[]);
        let b = dummy_finding("rule-b", 0, 6, (1, 70), &[]);
        let c = dummy_finding("rule-c", 8, 12, (1, 98), &[]);
        let kept = resolve_file_conflicts(vec![a, b, c]);
        let kept_ids: Vec<&str> = kept.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(kept_ids, vec!["rule-b", "rule-c"]);
    }
}
