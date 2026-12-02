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

enum PrivateNoDebug {
    A(u32),
    B,
}

#[derive(Debug)]
enum PrivateWithDebug {
    A(u32),
    B,
}

pub fn negative_private_no_debug() {
    let v = PrivateNoDebug::A(1);
    assert!(matches!(v, PrivateNoDebug::A(x) if x == 1));
    let _ = PrivateNoDebug::B;
}

pub fn positive_private_with_debug() {
    let v = PrivateWithDebug::A(1);
    assert!(matches!(v, PrivateWithDebug::A(x) if x == 1)); //~ assert-matches
    let _ = PrivateWithDebug::B;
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
