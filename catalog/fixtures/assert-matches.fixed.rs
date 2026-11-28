pub fn positive(res: Result<i32, &str>, other: Result<i32, &str>) {
    std::assert_matches!(res, Ok(x) if x > 0); //~ assert-matches
    std::debug_assert_matches!(res, Ok(_), "must be ok"); //~ assert-matches
    assert!( //~ assert-matches
        matches!(res, Ok(1)) && matches!(other, Ok(2))
            || matches!(res, Ok(2)) && matches!(other, Ok(1))
    );
    std::assert_matches!(
        res,
        Ok(_) // trailing comma before line comment
        , "must match" // message comment
    );
}

pub fn negative(res: Result<i32, &str>, flag: bool) {
    assert!(!matches!(res, Err(_)));
    assert!(res.is_ok());
    assert!(flag && matches!(res, Ok(_)));
}

pub mod imported_assert_matches {
    use std::assert_matches;

    pub fn uses_imported(res: Result<i32, &str>) {
        assert_matches!(res, Ok(1)); //~ assert-matches
    }
}
