pub fn positive(res: Result<i32, &str>, other: Result<i32, &str>) {
    assert!(matches!(res, Ok(x) if x > 0)); //~ assert-matches
    debug_assert!(matches!(res, Ok(_)), "must be ok"); //~ assert-matches
    assert!( //~ assert-matches
        matches!(res, Ok(1)) && matches!(other, Ok(2))
            || matches!(res, Ok(2)) && matches!(other, Ok(1))
    );
}

pub fn negative(res: Result<i32, &str>, flag: bool) {
    assert!(!matches!(res, Err(_)));
    assert!(res.is_ok());
    assert!(flag && matches!(res, Ok(_)));
}
