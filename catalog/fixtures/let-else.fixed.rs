pub fn positive(opt: Option<i32>) -> i32 {
    let Some(val) = opt else {
        return 0;
    };
    val + 1
}

pub fn negative_with_mut(opt: Option<i32>) -> i32 {
    let val = match opt {
        Some(v) => v,
        None => 0,
    };
    val
}
