use core::num::{NonZeroI32, NonZeroU8, NonZeroU32, NonZeroUsize};

pub const ONE: NonZeroUsize = NonZeroUsize::MIN; //~ nonzero-min-max
pub const ONE_EXPECT: NonZeroU32 = NonZeroU32::MIN; //~ nonzero-min-max
pub const U32_MAX: NonZeroU32 = NonZeroU32::MAX; //~ nonzero-min-max
pub const I32_MIN: NonZeroI32 = NonZeroI32::MIN; //~ nonzero-min-max
pub const I32_MAX: NonZeroI32 = NonZeroI32::MAX; //~ nonzero-min-max

pub fn positive() -> (NonZeroUsize, NonZeroU32, NonZeroU8, NonZeroI32) {
    let a = NonZeroUsize::MIN; //~ nonzero-min-max
    let b = NonZeroU32::MIN; //~ nonzero-min-max
    let c = NonZeroU8::MAX; //~ nonzero-min-max
    let d = NonZeroI32::MIN; //~ nonzero-min-max
    (a, b, c, d)
}

pub fn negative(
    n: usize,
    msg: &str,
) -> (
    Option<NonZeroUsize>,
    NonZeroU32,
    NonZeroU32,
    NonZeroI32,
    NonZeroU8,
) {
    let a = NonZeroUsize::new(n);
    let b = NonZeroU32::new(16).expect("non-zero");
    let c = NonZeroU32::new(1).expect(msg);
    let d = NonZeroI32::new(1).unwrap();
    let e = NonZeroU8::new(!255u8).unwrap();
    (a, b, c, d, e)
}
