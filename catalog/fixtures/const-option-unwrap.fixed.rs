const fn maybe(x: u32) -> Option<u32> {
    if x > 0 { Some(x) } else { None }
}

pub const POSITIVE_EXPECT: u32 = maybe(7).expect("must be positive");

pub const NEGATIVE_FORMATTED_BRACES: u32 = match maybe(7) {
    Some(v) => v,
    None => panic!("escaped {{braces}}"),
};

pub fn negative_non_const(opt: Option<u32>) -> u32 {
    match opt {
        Some(v) => v,
        None => panic!("runtime"),
    }
}
