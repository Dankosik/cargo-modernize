pub fn positive(opt: Option<i32>, raw: &str, res: Result<i32, ()>) -> (bool, bool, bool, bool) {
    let a = opt.is_some_and(|v| v > 0); //~ option-is-some-and
    let b = opt.is_some_and(|v| v > 0); //~ option-is-some-and
    let c = raw.parse::<u16>().is_ok_and(|y| y > 2024); //~ option-is-some-and
    let d = res.is_ok_and(|v| v > 0); //~ option-is-some-and
    (a, b, c, d)
}

pub fn negative(opt: Option<i32>) -> bool {
    opt.map_or(true, |v| v > 0)
}
