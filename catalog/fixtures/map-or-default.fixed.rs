pub fn positive(opt: Option<&str>, res: Result<&str, ()>) -> (usize, usize, usize, usize) {
    let a = opt.map_or_default(|s| s.len()); //~ map-or-default
    let b = res.map_or_default(str::len); //~ map-or-default
    let c = opt.map_or_default(str::len); //~ map-or-default
    let d = res.map_or_default(str::len); //~ map-or-default
    (a, b, c, d)
}

pub fn negative(opt: Option<&str>) -> (usize, usize) {
    let a = opt.map(|s| s.len()).unwrap_or(1);
    let b = opt.map_or_else(|| 1, str::len);
    (a, b)
}
