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
