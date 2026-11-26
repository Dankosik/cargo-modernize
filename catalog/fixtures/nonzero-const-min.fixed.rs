use core::num::NonZeroUsize;

pub const ONE: NonZeroUsize = NonZeroUsize::MIN; //~ nonzero-const-min

pub fn positive() -> NonZeroUsize {
    NonZeroUsize::MIN //~ nonzero-const-min
}

pub fn negative(n: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(n)
}
