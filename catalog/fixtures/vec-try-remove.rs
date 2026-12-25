//@ msrv: 1.101

pub fn positive_if_forms(v: &mut Vec<i32>, i: usize) -> [Option<i32>; 5] {
    let a = if i < v.len() { //~ vec-try-remove
        Some(v.remove(i))
    } else {
        None
    };
    let b = if v.len() > i { //~ vec-try-remove
        Some(v.remove(i))
    } else {
        None
    };
    let c = if i >= v.len() { //~ vec-try-remove
        None
    } else {
        Some(v.remove(i))
    };
    let d = if v.len() <= i { //~ vec-try-remove
        None
    } else {
        Some(v.remove(i))
    };
    let e = if (i < v.len()) { //~ vec-try-remove
        Some(v.remove(i))
    } else {
        None
    };
    [a, b, c, d, e]
}

pub fn positive_then_forms(v: &mut Vec<i32>, i: usize) -> [Option<i32>; 3] {
    let a = (i < v.len()).then(|| v.remove(i)); //~ vec-try-remove
    let b = (v.len() > i).then(|| v.remove(i)); //~ vec-try-remove
    let c = (i < v.len()).then(|| { //~ vec-try-remove
        v.remove(i)
    });
    [a, b, c]
}

fn next_idx() -> usize {
    0
}

pub fn negative_cases(
    bypass: bool,
    v: &mut Vec<i32>,
    v2: &mut Vec<i32>,
    i: usize,
) -> [Option<i32>; 7] {
    let off_by_one_le = if i <= v.len() {
        Some(v.remove(i))
    } else {
        None
    };
    let off_by_one_ge = if v.len() >= i {
        Some(v.remove(i))
    } else {
        None
    };
    let impure_idx = if next_idx() < v.len() {
        Some(v.remove(next_idx()))
    } else {
        None
    };
    let else_if_chain = if bypass {
        Some(0)
    } else if i < v.len() {
        Some(v.remove(i))
    } else {
        None
    };
    let diff_recv = if i < v.len() {
        Some(v2.remove(i))
    } else {
        None
    };
    let swap = if i < v.len() {
        Some(v.swap_remove(i))
    } else {
        None
    };
    let multi_stmt = (i < v.len()).then(|| {
        let _ = 1;
        v.remove(i)
    });
    [
        off_by_one_le,
        off_by_one_ge,
        impure_idx,
        else_if_chain,
        diff_recv,
        swap,
        multi_stmt,
    ]
}

pub fn negative_async_closure(
    v: &mut Vec<i32>,
    i: usize,
) -> impl core::future::Future<Output = Option<i32>> + '_ {
    async move {
        if let Some(fut) = (i < v.len()).then(async || v.remove(i)) {
            Some(fut.await)
        } else {
            None
        }
    }
}

pub mod shadowed {
    pub enum Opt<T> {
        Some(T),
        None,
    }

    use Opt::{None, Some};

    pub fn negative_shadowed(v: &mut Vec<i32>, i: usize) -> Opt<i32> {
        if i < v.len() {
            Some(v.remove(i))
        } else {
            None
        }
    }
}

pub fn match_arm_cases(flag: bool, v: &mut Vec<i32>, i: usize) -> [Option<i32>; 3] {
    let comma_terminated_non_final = match flag {
        true => if i < v.len() { //~ vec-try-remove
            Some(v.remove(i))
        } else {
            None
        },
        false => None,
    };
    let commaless_final = match flag {
        false => None,
        true => if i < v.len() { //~ vec-try-remove
            Some(v.remove(i))
        } else {
            None
        }
    };
    let commaless_non_final = match flag {
        true => if i < v.len() {
            Some(v.remove(i))
        } else {
            None
        }
        false => None,
    };
    [comma_terminated_non_final, commaless_final, commaless_non_final]
}

pub struct VecState {
    pub items: Vec<i32>,
    pub idx: usize,
}

pub fn positive_multiline_recv(state: &mut VecState) -> Option<i32> {
    if state.idx < state.items.len() { //~ vec-try-remove
        Some(
            state
                .items
                .remove(
                    state
                        .idx,
                ),
        )
    } else {
        None
    }
}

pub struct FloatMap;

impl FloatMap {
    pub fn len(&self) -> f64 {
        1.0
    }

    pub fn remove(&mut self, _: f64) -> f64 {
        0.0
    }
}

pub fn negative_float_literal(m: &mut FloatMap) -> Option<f64> {
    if -1.0 < m.len() {
        Some(m.remove(-1.0))
    } else {
        None
    }
}
