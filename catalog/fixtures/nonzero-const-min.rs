use core::num::NonZeroUsize;

pub fn positive() -> NonZeroUsize {
    NonZeroUsize::new(1).unwrap() //~ nonzero-const-min
}

pub fn negative(n: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(n)
}
