//@ msrv: 1.93

use std::collections::VecDeque;

pub fn demo(q: &mut VecDeque<i32>) -> (Option<i32>, Option<i32>) {
    let front = if q.front().is_some_and(|x| *x > 0) { //~ vec-deque-pop-if
        q.pop_front()
    } else {
        None
    };

    let back = if q.back().is_some_and(|x| *x < 0) { //~ vec-deque-pop-if
        q.pop_back()
    } else {
        None
    };

    (front, back)
}

pub fn negative(q: &mut VecDeque<i32>, mut other: VecDeque<i32>) -> (Option<i32>, Option<i32>, Option<i32>) {
    let neg_mismatch = if q.front().is_some_and(|x| *x > 0) {
        q.pop_back()
    } else {
        None
    };
    let neg_other_recv = if q.front().is_some_and(|x| *x > 0) {
        other.pop_front()
    } else {
        None
    };
    let neg_ref_pat = if q.back().is_some_and(|&x| x < 0) {
        q.pop_back()
    } else {
        None
    };
    (neg_mismatch, neg_other_recv, neg_ref_pat)
}
