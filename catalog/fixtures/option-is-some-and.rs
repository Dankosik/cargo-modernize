pub fn positive(opt: Option<i32>, raw: &str) -> (bool, bool, bool) {
    let a = opt.map_or(false, |v| v > 0); //~ option-is-some-and
    let b = opt.map(|v| v > 0).unwrap_or(false); //~ option-is-some-and
    let c = raw.parse::<u16>().map_or(false, |y| y > 2024); //~ option-is-some-and
    (a, b, c)
}

pub fn negative(opt: Option<i32>) -> bool {
    opt.map_or(true, |v| v > 0)
}
