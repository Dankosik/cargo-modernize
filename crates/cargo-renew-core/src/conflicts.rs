//! Deterministic intra-file conflict resolution (`design.md §4.3`, `T02` invariant #9, `Р2-2`):
//! 1. Deduplicates identical `(rule_id, byte_range)`.
//! 2. Suppresses `inner` when `inner.byte_range ⊂ outer.byte_range` and `inner` crosses `outer`'s
//!    fixed skeleton, while **preserving** `inner` when `inner.byte_range` lies completely inside
//!    one of `outer`'s preserved `$hole` byte ranges!
//! 3. Resolves equal or partially overlapping spans deterministically by:
//!    `supersedes` -> `specificity` -> `confidence` (`Exact > Check`) -> `since` -> `rule_id`.

use crate::engine::Finding;
use crate::rule::Confidence;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};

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

    // Step 2: Pairwise elimination loop until fixed point (note: `unique` per file is small, typically <= 200).
    let n = unique.len();
    let mut suppressed = vec![false; n];

    // Process larger / higher-priority spans so an already-suppressed finding never suppresses another!
    // Order indices: first resolve equal-span ties (`compare_priority`), then outer-before-inner (`span_len` desc).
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

    for pos_i in 0..order.len() {
        let i = order[pos_i];
        if suppressed[i] {
            continue;
        }
        for &j in &order[pos_i + 1..] {
            if suppressed[j] {
                continue;
            }
            match classify_pair_relation(&unique[i], &unique[j], &supersedes_closures) {
                PairOutcome::Compatible => {}
                PairOutcome::KeepFirst => {
                    suppressed[j] = true;
                }
                PairOutcome::KeepSecond => {
                    suppressed[i] = true;
                    break;
                }
            }
        }
    }

    let mut survivors: Vec<Finding> = unique
        .into_iter()
        .enumerate()
        .filter_map(|(idx, f)| (!suppressed[idx]).then_some(f))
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

/// Deterministic tie-breaker (`design.md §4.3` line 430):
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
