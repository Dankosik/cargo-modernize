pub fn positive(res: Result<i32, &str>, other: Result<i32, &str>) {
    assert!(matches!(res, Ok(x) if x > 0)); //~ assert-matches
    debug_assert!(matches!(res, Ok(_)), "must be ok"); //~ assert-matches
    assert!( //~ assert-matches
        matches!(res, Ok(1)) && matches!(other, Ok(2))
            || matches!(res, Ok(2)) && matches!(other, Ok(1))
    );
    assert!( //~ assert-matches
        matches!(
            res,
            Ok(_), // trailing comma before line comment
        ),
        "must match" // message comment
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
        assert!(matches!(res, Ok(1))); //~ assert-matches
    }
}
