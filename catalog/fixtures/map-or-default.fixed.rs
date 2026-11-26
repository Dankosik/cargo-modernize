pub fn positive(opt: Option<&str>, res: Result<&str, ()>) -> (usize, usize) {
    let a = opt.map_or_default(|s| s.len()); //~ map-or-default
    let b = res.map_or_default(str::len); //~ map-or-default
    (a, b)
}

pub fn negative(opt: Option<&str>) -> usize {
    opt.map(|s| s.len()).unwrap_or(1)
}
