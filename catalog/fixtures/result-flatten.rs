pub fn positive<'a>(r: Result<Result<i32, &'a str>, &'a str>) -> (Result<i32, &'a str>, Result<i32, &'a str>) {
    let a = r.and_then(|inner| inner); //~ result-flatten
    let b = r.and_then(core::convert::identity); //~ result-flatten
    (a, b)
}

pub fn negative(r: Result<i32, &str>) -> Result<i32, &str> {
    r.and_then(|x| Ok(x + 1))
}
