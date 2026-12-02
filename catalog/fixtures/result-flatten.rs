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

pub fn negative_option_flatten(opt: Option<Option<i32>>, r: Result<Option<i32>, ()>) -> (Option<i32>, Option<i32>) {
    let a = opt.or_else(|| Some(Some(1))).and_then(|x| x);
    let b = r.ok().and_then(|x| x);
    (a, b)
}

pub fn negative_option_fn_ret(opt: Option<Option<i32>>) -> Option<i32> {
    opt.and_then(|x| x)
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
