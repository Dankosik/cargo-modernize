pub fn positive(res: Result<i32, &str>) {
    std::assert_matches!(res, Ok(x) if x > 0); //~ assert-matches
    std::debug_assert_matches!(res, Ok(_), "must be ok"); //~ assert-matches
}

pub fn negative(res: Result<i32, &str>) {
    assert!(!matches!(res, Err(_)));
    assert!(res.is_ok());
}
