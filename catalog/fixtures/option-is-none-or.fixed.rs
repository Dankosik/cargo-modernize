pub fn positive(opt: Option<i32>) -> (bool, bool) {
    let a = opt.is_none_or(|v| v > 0); //~ option-is-none-or
    let b = opt.is_none_or(|v| v > 0); //~ option-is-none-or
    (a, b)
}

pub fn negative(opt: Option<i32>, raw: &str) -> (bool, bool) {
    let a = opt.map_or(false, |v| v > 0);
    let b = raw.parse::<u16>().map_or(true, |y| y > 2024);
    (a, b)
}
