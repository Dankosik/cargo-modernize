//! Deterministic intra-file conflict resolution:
//! 1. Deduplicates identical `(rule_id, byte_range)`.
//! 2. Suppresses `inner` when `inner.byte_range ⊂ outer.byte_range` and `inner` crosses `outer`'s
//!    fixed skeleton, while **preserving** `inner` when `inner.byte_range` lies completely inside
//!    one of `outer`'s preserved expression-hole byte ranges.
//! 3. Resolves equal or partially overlapping spans deterministically by:
//!    `supersedes` -> `specificity` -> `confidence` (`Exact > Check`) -> `since` -> `rule_id`.

use crate::engine::Finding;
use crate::rule::Confidence;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

/// Resolves conflicts across all candidate `findings` in a single file and sorts survivors
/// deterministically by `(byte_range.start, Reverse(byte_range.end), rule_id)`.
pub(crate) fn resolve_file_conflicts(mut findings: Vec<Finding>) -> Vec<Finding> {
    if findings.len() <= 1 {
        return findings;
    }

    findings.sort_by(compare_priority);

    let mut keep = vec![false; findings.len()];
    {
        let mut seen_exact: FxHashSet<(&str, usize, usize)> =
            FxHashSet::with_capacity_and_hasher(findings.len(), Default::default());
        for (idx, f) in findings.iter().enumerate() {
            if seen_exact.insert((f.rule_id.as_str(), f.byte_range.start, f.byte_range.end)) {
                keep[idx] = true;
            }
        }
    }
    let mut keep_iter = keep.into_iter();
    findings.retain(|_| keep_iter.next().unwrap_or(false));
    if findings.len() <= 1 {
        return findings;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NodeState {
        Pending,
        Accepted,
        Suppressed,
    }

    let state = {
        let unique = &findings;
        let supersedes_closures = build_supersedes_closure(unique);

        let n = unique.len();
        let mut defeats: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut defeated_by: Vec<Vec<usize>> = vec![Vec::new(); n];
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
                        defeated_by[j].push(i);
                        in_degree[j] += 1;
                    }
                    PairOutcome::KeepSecond => {
                        defeats[j].push(i);
                        defeated_by[i].push(j);
                        in_degree[i] += 1;
                    }
                }
            }
        }

        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&ia, &ib| {
            let a = &unique[ia];
            let b = &unique[ib];
            b.byte_range
                .len()
                .cmp(&a.byte_range.len())
                .then_with(|| compare_priority(a, b))
        });

        let mut rank_of = vec![0usize; n];
        for (rank, &idx) in order.iter().enumerate() {
            rank_of[idx] = rank;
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

            for &v in defeats[w].iter().chain(defeated_by[w].iter()) {
                if state[v] != NodeState::Pending {
                    continue;
                }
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
        state
    };

    let mut state_iter = state.into_iter();
    findings.retain(|_| state_iter.next() == Some(NodeState::Accepted));

    findings.sort_by(|a, b| {
        a.byte_range
            .start
            .cmp(&b.byte_range.start)
            .then_with(|| Reverse(a.byte_range.end).cmp(&Reverse(b.byte_range.end)))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    findings
}

enum PairOutcome {
    Compatible,
    KeepFirst,
    KeepSecond,
}

type SupersedesMap<'a> = FxHashMap<&'a str, FxHashSet<&'a str>>;

fn classify_contained(
    outer: &Finding,
    inner: &Finding,
    supersedes_closures: &SupersedesMap<'_>,
) -> PairOutcome {
    let inside_preserved_hole = outer
        .preserved_hole_ranges
        .iter()
        .any(|hr| hr.start <= inner.byte_range.start && inner.byte_range.end <= hr.end);
    if inside_preserved_hole {
        PairOutcome::Compatible
    } else if rule_supersedes(inner, outer, supersedes_closures)
        && !rule_supersedes(outer, inner, supersedes_closures)
    {
        PairOutcome::KeepSecond
    } else {
        PairOutcome::KeepFirst
    }
}

fn classify_pair_relation(
    a: &Finding,
    b: &Finding,
    supersedes_closures: &SupersedesMap<'_>,
) -> PairOutcome {
    let ra = &a.byte_range;
    let rb = &b.byte_range;

    if ra.end <= rb.start || rb.end <= ra.start {
        return PairOutcome::Compatible;
    }

    if ra != rb {
        if ra.start <= rb.start && rb.end <= ra.end {
            return classify_contained(a, b, supersedes_closures);
        }
        if rb.start <= ra.start && ra.end <= rb.end {
            return match classify_contained(b, a, supersedes_closures) {
                PairOutcome::Compatible => PairOutcome::Compatible,
                PairOutcome::KeepFirst => PairOutcome::KeepSecond,
                PairOutcome::KeepSecond => PairOutcome::KeepFirst,
            };
        }
    }

    let a_supersedes_b = rule_supersedes(a, b, supersedes_closures);
    let b_supersedes_a = rule_supersedes(b, a, supersedes_closures);
    if a_supersedes_b != b_supersedes_a {
        return if a_supersedes_b {
            PairOutcome::KeepFirst
        } else {
            PairOutcome::KeepSecond
        };
    }

    if compare_priority(a, b) != Ordering::Greater {
        PairOutcome::KeepFirst
    } else {
        PairOutcome::KeepSecond
    }
}

/// Strict weak-order priority comparator:
/// `specificity` (desc) -> `confidence` (`Exact > Check`) -> `since` (desc) -> `rule_id` (asc) -> span.
fn compare_priority(a: &Finding, b: &Finding) -> Ordering {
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
    supersedes_closures: &SupersedesMap<'_>,
) -> bool {
    if winner.rule_id == loser.rule_id {
        return false;
    }
    let Some(targets) = supersedes_closures.get(winner.rule_id.as_str()) else {
        return false;
    };
    targets.contains(loser.rule_id.as_str())
        || loser
            .rule_aliases
            .iter()
            .any(|al| targets.contains(al.as_str()))
}

fn build_supersedes_closure(findings: &[Finding]) -> SupersedesMap<'_> {
    if findings.iter().all(|f| f.supersedes.is_empty()) {
        return FxHashMap::default();
    }
    let mut direct: SupersedesMap<'_> = FxHashMap::default();
    let mut alias_to_id: FxHashMap<&str, &str> = FxHashMap::default();
    for f in findings {
        let id = f.rule_id.as_str();
        alias_to_id.insert(id, id);
        for al in &f.rule_aliases {
            alias_to_id.insert(al.as_str(), id);
        }
        if !f.supersedes.is_empty() {
            direct
                .entry(id)
                .or_default()
                .extend(f.supersedes.iter().map(String::as_str));
        }
    }

    let mut closures: SupersedesMap<'_> = FxHashMap::default();
    for (&rule_id, direct_targets) in &direct {
        let mut visited: FxHashSet<&str> = FxHashSet::default();
        let mut stack: Vec<&str> = direct_targets.iter().copied().collect();
        while let Some(next) = stack.pop() {
            if visited.insert(next) {
                let canon = alias_to_id.get(next).copied().unwrap_or(next);
                visited.insert(canon);
                if let Some(more) = direct.get(canon) {
                    for &m in more {
                        if !visited.contains(m) {
                            stack.push(m);
                        }
                    }
                }
            }
        }
        closures.insert(rule_id, visited);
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
    use std::collections::BTreeSet;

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
            behavior: BehaviorSpec::None,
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
        let a = dummy_finding("rule-a", 0, 10, (1, 80), &[]);
        let b = dummy_finding("rule-b", 0, 6, (1, 70), &[]);
        let c = dummy_finding("rule-c", 8, 12, (1, 98), &[]);
        let kept = resolve_file_conflicts(vec![a, b, c]);
        let kept_ids: Vec<&str> = kept.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(kept_ids, vec!["rule-b", "rule-c"]);
    }

    #[test]
    fn non_transitive_supersedes_never_panics_driftsort_and_is_order_independent() {
        let mut findings = Vec::new();
        for group in 0..12usize {
            let base = group * 20;
            let mut a = dummy_finding(&format!("rule-a-{group}"), base, base + 10, (1, 70), &[]);
            a.specificity = 0;
            a.supersedes = vec![format!("rule-c-{group}")];
            let mut b = dummy_finding(&format!("rule-b-{group}"), base, base + 10, (1, 80), &[]);
            b.specificity = 10;
            let mut c = dummy_finding(&format!("rule-c-{group}"), base, base + 10, (1, 90), &[]);
            c.specificity = 20;
            findings.push(a);
            findings.push(b);
            findings.push(c);
        }

        let fwd: Vec<String> = resolve_file_conflicts(findings.clone())
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        findings.reverse();
        let rev: Vec<String> = resolve_file_conflicts(findings)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(fwd, rev);
        assert_eq!(fwd.len(), 12);
    }

    #[test]
    fn mutual_supersedes_resolves_deterministically_for_equal_and_contained_spans() {
        let mut a = dummy_finding("rule-a", 0, 10, (1, 80), &["rule-b"]);
        let mut b = dummy_finding("rule-b", 0, 10, (1, 90), &["rule-a"]);
        a.specificity = 1;
        b.specificity = 2;

        let ab: Vec<String> = resolve_file_conflicts(vec![a.clone(), b.clone()])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        let ba: Vec<String> = resolve_file_conflicts(vec![b, a])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(ab, vec!["rule-b"]);
        assert_eq!(ab, ba);

        let outer = dummy_finding("outer-rule", 0, 20, (1, 80), &["inner-rule"]);
        let inner = dummy_finding("inner-rule", 4, 12, (1, 95), &["outer-rule"]);
        let kept_oi: Vec<String> = resolve_file_conflicts(vec![outer.clone(), inner.clone()])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        let kept_io: Vec<String> = resolve_file_conflicts(vec![inner, outer])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(kept_oi, vec!["outer-rule"]);
        assert_eq!(kept_oi, kept_io);
    }

    #[test]
    fn confidence_tiebreak_preserved_holes_partial_overlap_transitive_supersedes_and_unlock() {
        let mut exact = dummy_finding("rule-z", 0, 10, (1, 80), &[]);
        exact.confidence = Confidence::Exact;
        let mut check = dummy_finding("rule-a", 0, 10, (1, 95), &[]);
        check.confidence = Confidence::Check;
        let kept_conf: Vec<String> = resolve_file_conflicts(vec![check, exact])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(kept_conf, vec!["rule-z"]);

        let mut outer = dummy_finding("outer", 0, 20, (1, 80), &[]);
        outer.preserved_hole_ranges.push(5..12);
        let inside_hole = dummy_finding("z-inside-hole", 6, 10, (1, 80), &[]);
        let spills_hole = dummy_finding("spills-hole", 6, 14, (1, 99), &[]);
        let kept_hole: Vec<String> = resolve_file_conflicts(vec![outer, inside_hole, spills_hole])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(kept_hole, vec!["outer", "z-inside-hole"]);

        let mut wider_left = dummy_finding("wider-left", 0, 12, (1, 80), &[]);
        wider_left.specificity = 1;
        let mut narrower_right = dummy_finding("narrower-right", 8, 14, (1, 80), &[]);
        narrower_right.specificity = 5;
        let kept_partial: Vec<String> = resolve_file_conflicts(vec![wider_left, narrower_right])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(kept_partial, vec!["narrower-right"]);

        let mut sup_a = dummy_finding("sup-a", 0, 10, (1, 70), &["sup-b"]);
        sup_a.specificity = 1;
        let sup_b = dummy_finding("sup-b", 30, 40, (1, 75), &["sup-c"]);
        let mut sup_c = dummy_finding("sup-c", 0, 10, (1, 99), &[]);
        sup_c.specificity = 10;
        let kept_trans: Vec<String> = resolve_file_conflicts(vec![sup_c, sup_b, sup_a])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(kept_trans, vec!["sup-a", "sup-b"]);

        let mut a = dummy_finding("unlock-a", 0, 8, (1, 90), &[]);
        a.specificity = 10;
        let mut b = dummy_finding("unlock-b", 4, 16, (1, 85), &[]);
        b.specificity = 5;
        let mut c = dummy_finding("unlock-c", 10, 14, (1, 80), &["unlock-d"]);
        c.specificity = 1;
        let mut d = dummy_finding("unlock-d", 10, 16, (1, 82), &[]);
        d.specificity = 2;
        let kept_unlock: Vec<String> = resolve_file_conflicts(vec![a, b, c, d])
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(kept_unlock, vec!["unlock-a", "unlock-c"]);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 64,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]

        #[test]
        fn prop_compare_priority_is_strict_weak_order_and_resolution_is_permutation_invariant(
            rule_supersedes_table in proptest::collection::vec(
                proptest::collection::vec(0usize..12usize, 0..3),
                12..=12,
            ),
            specs in proptest::collection::vec(
                (
                    0usize..12usize,
                    0usize..24usize,
                    1usize..12usize,
                    0usize..4usize,
                    proptest::prelude::any::<bool>(),
                    60u32..100u32,
                ),
                3..36,
            ),
            rotate_by in 0usize..36usize,
        ) {
            let findings: Vec<Finding> = specs
                .into_iter()
                .map(|(id_idx, start, len, specificity, exact, minor)| {
                    let id = format!("rule-{id_idx:02}");
                    let sup_strs: Vec<String> = rule_supersedes_table[id_idx]
                        .iter()
                        .map(|&s| format!("rule-{s:02}"))
                        .collect();
                    let sup_refs: Vec<&str> = sup_strs.iter().map(String::as_str).collect();
                    let mut f = dummy_finding(&id, start, start + len, (1, minor), &sup_refs);
                    f.specificity = specificity;
                    f.confidence = if exact { Confidence::Exact } else { Confidence::Check };
                    f
                })
                .collect();

            let check_len = findings.len().min(8);
            for i in 0..check_len {
                proptest::prop_assert_eq!(compare_priority(&findings[i], &findings[i]), Ordering::Equal);
                for j in 0..check_len {
                    let ij = compare_priority(&findings[i], &findings[j]);
                    let ji = compare_priority(&findings[j], &findings[i]);
                    proptest::prop_assert_eq!(ij, ji.reverse());
                    for k in 0..check_len {
                        let jk = compare_priority(&findings[j], &findings[k]);
                        let ik = compare_priority(&findings[i], &findings[k]);
                        if ij == Ordering::Less && jk == Ordering::Less {
                            proptest::prop_assert_eq!(ik, Ordering::Less);
                        }
                        if ij == Ordering::Equal && jk == Ordering::Equal {
                            proptest::prop_assert_eq!(ik, Ordering::Equal);
                        }
                    }
                }
            }

            let out_orig = resolve_file_conflicts(findings.clone());
            let mut permuted = findings;
            let shift = rotate_by % permuted.len();
            permuted.rotate_left(shift);
            permuted.reverse();
            let out_perm = resolve_file_conflicts(permuted);

            let key_of = |xs: &[Finding]| -> Vec<(String, usize, usize, usize, u32)> {
                xs.iter()
                    .map(|f| {
                        (
                            f.rule_id.clone(),
                            f.byte_range.start,
                            f.byte_range.end,
                            f.specificity,
                            f.since.minor,
                        )
                    })
                    .collect()
            };
            proptest::prop_assert_eq!(key_of(&out_orig), key_of(&out_perm));

            let closures = build_supersedes_closure(&out_orig);
            for i in 0..out_orig.len() {
                for j in (i + 1)..out_orig.len() {
                    proptest::prop_assert!(matches!(
                        classify_pair_relation(&out_orig[i], &out_orig[j], &closures),
                        PairOutcome::Compatible
                    ));
                }
            }
        }
    }
}
