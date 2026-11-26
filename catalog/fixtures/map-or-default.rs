pub fn positive(opt: Option<&str>, res: Result<&str, ()>) -> (usize, usize, usize, usize) {
    let a = opt.map(|s| s.len()).unwrap_or_default(); //~ map-or-default
    let b = res.map(str::len).unwrap_or_default(); //~ map-or-default
    let c = opt.map_or_else(Default::default, str::len); //~ map-or-default
    let d = res.map_or_else(|_| Default::default(), str::len); //~ map-or-default
    (a, b, c, d)
}

pub fn negative(opt: Option<&str>) -> (usize, usize) {
    let a = opt.map(|s| s.len()).unwrap_or(1);
    let b = opt.map_or_else(|| 1, str::len);
    (a, b)
}
