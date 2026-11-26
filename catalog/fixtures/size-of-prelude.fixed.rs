pub const U64_SIZE: usize = size_of::<u64>(); //~ size-of-prelude

pub fn positive() -> (usize, usize) {
    let a = size_of::<u64>(); //~ size-of-prelude
    let b = align_of::<u64>(); //~ size-of-prelude
    (a, b)
}

pub fn negative() -> usize {
    size_of::<u64>()
}
