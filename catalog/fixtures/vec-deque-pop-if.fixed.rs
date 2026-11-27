//@ msrv: 1.93

use std::collections::VecDeque;

pub fn demo(q: &mut VecDeque<i32>) -> (Option<i32>, Option<i32>) {
    let front = q.pop_front_if(|x| *x > 0);

    let back = q.pop_back_if(|x| *x < 0);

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
