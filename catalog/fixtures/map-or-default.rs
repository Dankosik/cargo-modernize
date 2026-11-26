pub fn positive(opt: Option<&str>, res: Result<&str, ()>) -> (usize, usize) {
    let a = opt.map(|s| s.len()).unwrap_or_default(); //~ map-or-default
    let b = res.map(str::len).unwrap_or_default(); //~ map-or-default
    (a, b)
}

pub fn negative(opt: Option<&str>) -> usize {
    opt.map(|s| s.len()).unwrap_or(1)
}
