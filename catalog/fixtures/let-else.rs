pub fn positive(opt: Option<i32>) -> i32 {
    let val = match opt { //~ let-else
        Some(val) => val,
        None => return 0,
    };
    val + 1
}

pub fn positive_renamed_no_shadow(res: Result<i32, ()>) -> i32 {
    let b = 100;
    let bytes = match res { //~ let-else
        Ok(b) => b,
        Err(_) => return b,
    };
    bytes + b
}

pub fn negative_with_mut(opt: Option<i32>, res: Result<i32, i32>) -> i32 {
    let val = match opt {
        Some(v) => v,
        None => 0,
    };
    let ok = match res {
        Ok(v) => v,
        _err => return _err.unwrap_err(),
    };
    val + ok
}
