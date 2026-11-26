pub fn positive(res: Result<i32, &str>) {
    assert!(matches!(res, Ok(x) if x > 0)); //~ assert-matches
    debug_assert!(matches!(res, Ok(_)), "must be ok"); //~ assert-matches
}

pub fn negative(res: Result<i32, &str>) {
    assert!(!matches!(res, Err(_)));
    assert!(res.is_ok());
}
