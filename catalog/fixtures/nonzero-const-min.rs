use core::num::{NonZeroI32, NonZeroU8, NonZeroU32, NonZeroUsize};

pub const ONE: NonZeroUsize = NonZeroUsize::new(1).unwrap(); //~ nonzero-const-min
pub const ONE_EXPECT: NonZeroU32 = NonZeroU32::new(1).expect("non-zero"); //~ nonzero-const-min
pub const TEN_IN_CONST: NonZeroU32 = NonZeroU32::new(10).expect("non-zero");

pub fn positive() -> (NonZeroUsize, NonZeroU32, NonZeroU32, NonZeroI32) {
    let a = NonZeroUsize::new(1).unwrap(); //~ nonzero-const-min
    let b = NonZeroU32::new(1).expect("1 is non-zero"); //~ nonzero-const-min
    let c = NonZeroU32::new(16).expect("16 is non-zero"); //~ nonzero-const-min
    let d = NonZeroI32::new(-5).unwrap(); //~ nonzero-const-min
    (a, b, c, d)
}

pub fn negative(
    n: usize,
    msg: &str,
) -> (Option<NonZeroUsize>, NonZeroU32, NonZeroU32, NonZeroU32, NonZeroU8) {
    let a = NonZeroUsize::new(n);
    let b = NonZeroU32::new(n as u32).expect("dynamic");
    let c = NonZeroU32::new(16).expect(msg);
    let d = const { NonZeroU32::new(16).unwrap() };
    let e = NonZeroU8::new(!255u8).unwrap();
    (a, b, c, d, e)
}

pub fn negative_const_generic<const N: u32>() -> NonZeroU32 {
    NonZeroU32::new(N).unwrap()
}
