pub fn positive<'a>(
    r: Result<Result<i32, &'a str>, &'a str>,
    r2: Result<Result<i32, &'a str>, &'a str>,
) -> (Result<i32, &'a str>, Result<i32, &'a str>, Result<i32, &'a str>) {
    let a = r.and_then(|inner| inner); //~ result-flatten
    let b = r.and_then(core::convert::identity); //~ result-flatten
    let c = match r2 { //~ result-flatten
        Ok(inner) => inner,
        Err(e) => Err(e),
    };
    (a, b, c)
}

pub fn negative<'a>(
    r: Result<i32, &'a str>,
    r2: Result<Result<i32, String>, &'a str>,
) -> (Result<i32, &'a str>, Result<i32, String>) {
    let a = r.and_then(|x| Ok(x + 1));
    let b = match r2 {
        Ok(inner) => inner,
        Err(e) => Err(e.to_string()),
    };
    (a, b)
}
