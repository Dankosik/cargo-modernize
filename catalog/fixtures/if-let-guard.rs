pub fn positive(item: Option<&str>) {
    match item {
        Some(s) => { //~ if-let-guard
            if let Ok(n) = s.parse::<i32>() {
                let _ = n;
            }
        }
        _ => {}
    }
}

pub fn negative_non_empty_fallthrough(item: Option<&str>) -> i32 {
    match item {
        Some(s) => {
            if let Ok(n) = s.parse::<i32>() {
                return n;
            }
            0
        }
        _ => 1,
    }
}

pub enum Param {
    Const(&'static str),
    Lifetime(&'static str),
}

pub fn negative_exhaustive_enum_without_wildcard(p: Param) {
    match p {
        Param::Const(s) => {
            if let Ok(n) = s.parse::<i32>() {
                let _ = n;
            }
        }
        Param::Lifetime(_) => {}
    }
}

pub fn negative_arm_already_has_guard(item: Option<&str>, allow: bool) {
    match item {
        Some(s) if allow => {
            if let Ok(n) = s.parse::<i32>() {
                let _ = n;
            }
        }
        _ => {}
    }
}

pub fn negative_mut_borrow_in_guard(item: Option<Vec<i32>>, idx: usize) {
    match item {
        Some(mut items) => {
            if let Some(slot) = items.get_mut(idx) {
                *slot += 1;
            }
        }
        _ => {}
    }
}

fn take_mut(x: &mut i32) -> Option<&mut i32> {
    Some(x)
}

pub fn negative_explicit_mut_ref_in_guard(item: Option<i32>) {
    match item {
        Some(mut x) => {
            if let Some(r) = take_mut(&mut x) {
                *r += 1;
            }
        }
        _ => {}
    }
}

pub fn negative_assignment_in_guard(item: Option<i32>) {
    match item {
        Some(mut n) => {
            if let Some(v) = { n += 1; Some(n) } {
                let _ = v;
            }
        }
        _ => {}
    }
}
