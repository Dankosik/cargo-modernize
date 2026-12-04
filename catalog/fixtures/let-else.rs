pub fn positive(opt: Option<i32>) -> i32 {
    let val = match opt { //~ let-else
        Some(val) => val,
        None => return 0,
    };
    val + 1
}

pub fn positive_renamed_no_shadow(res: Result<i32, ()>) -> i32 {
    let b = 100;
    let bytes = match res { //~ let-else
        Ok(b) => b,
        Err(_) => return b,
    };
    bytes + b
}

pub enum State {
    Empty,
    Ready { x: i32, y: &'static str },
}

pub fn positive_struct_shorthand_rename(state: State) -> i32 {
    let y = match state { //~ let-else
        State::Ready { x, .. } => x,
        State::Empty => return 0,
    };
    y + 1
}

pub fn positive_tuple_destructure(opt: Option<(i32, i32)>) -> i32 {
    let (a, b) = match opt { //~ let-else
        Some(v) => v,
        None => return 0,
    };
    a + b
}

pub fn negative_irrefutable_binding_arm(state: State) -> State {
    let kept = match state {
        State::Empty => return State::Empty,
        other => other,
    };
    kept
}

pub fn negative_with_mut(opt: Option<i32>, res: Result<i32, i32>) -> i32 {
    let val = match opt {
        Some(v) => v,
        None => 0,
    };
    let ok = match res {
        Ok(v) => v,
        _err => return _err.unwrap_err(),
    };
    val + ok
}

pub fn negative_extra_leaked_binding(pair_opt: Option<(i32, i32)>) -> i32 {
    let y = 10;
    let x = match pair_opt {
        Some((x, y)) => x,
        None => return 0,
    };
    x + y
}
