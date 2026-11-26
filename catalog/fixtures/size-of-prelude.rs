pub const U64_SIZE: usize = core::mem::size_of::<u64>(); //~ size-of-prelude

pub fn positive() -> (usize, usize) {
    let a = std::mem::size_of::<u64>(); //~ size-of-prelude
    let b = core::mem::align_of::<u64>(); //~ size-of-prelude
    (a, b)
}

pub fn negative() -> usize {
    size_of::<u64>()
}
