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
