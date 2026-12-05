use core::num::{NonZeroI32, NonZeroU8, NonZeroU32, NonZeroUsize};

pub const ONE: NonZeroUsize = NonZeroUsize::new(1).unwrap(); //~ nonzero-min-max
pub const ONE_EXPECT: NonZeroU32 = NonZeroU32::new(1).expect("non-zero"); //~ nonzero-min-max
pub const U32_MAX: NonZeroU32 = NonZeroU32::new(u32::MAX).unwrap(); //~ nonzero-min-max
pub const I32_MIN: NonZeroI32 = NonZeroI32::new(i32::MIN).unwrap(); //~ nonzero-min-max
pub const I32_MAX: NonZeroI32 = NonZeroI32::new(i32::MAX).expect("non-zero"); //~ nonzero-min-max

pub fn positive() -> Result<(NonZeroUsize, NonZeroU32, NonZeroU8, NonZeroI32, NonZeroU32), &'static str> {
    let a = NonZeroUsize::new(1).unwrap(); //~ nonzero-min-max
    let b = NonZeroU32::new(1).expect("1 is non-zero"); //~ nonzero-min-max
    let c = NonZeroU8::new(u8::MAX).unwrap(); //~ nonzero-min-max
    let d = NonZeroI32::new(i32::MIN).expect("min is non-zero"); //~ nonzero-min-max
    let e = NonZeroU32::new(1).ok_or("min is non-zero")?; //~ nonzero-min-max
    Ok((a, b, c, d, e))
}

pub fn negative(
    n: usize,
    msg: &str,
) -> Result<
    (
        Option<NonZeroUsize>,
        NonZeroU32,
        NonZeroU32,
        NonZeroI32,
        NonZeroU8,
        NonZeroU32,
    ),
    &'static str,
> {
    let a = NonZeroUsize::new(n);
    let b = NonZeroU32::new(16).expect("non-zero");
    let c = NonZeroU32::new(1).expect(msg);
    let d = NonZeroI32::new(1).unwrap();
    let e = NonZeroU8::new(!255u8).unwrap();
    let f = NonZeroU32::new(8).ok_or("handled by nonzero-const-block")?;
    Ok((a, b, c, d, e, f))
}

pub mod generic_nonzero_cases {
    use core::num::NonZero;

    pub fn generic_min_max() -> (NonZero<u32>, NonZero<i32>) {
        let a = NonZero::<u32>::new(1).unwrap(); //~ nonzero-min-max
        let b = core::num::NonZero::<i32>::new(i32::MAX).unwrap(); //~ nonzero-min-max
        (a, b)
    }
}

pub mod shadowed_prim {
    #[allow(non_camel_case_types)]
    pub struct u8;
    impl u8 {
        pub const MAX: core::primitive::u8 = 10;
    }

    pub fn negative_shadowed_u8() -> core::num::NonZeroU8 {
        core::num::NonZeroU8::new(u8::MAX).unwrap()
    }
}

pub fn negative_non_portable_16bit_usize() -> NonZeroUsize {
    // Evaluates to 1 on 32/64-bit targets, but 3 on 16-bit targets (e.g. msp430).
    NonZeroUsize::new(((0x8000usize << 1) >> 15) ^ 3).unwrap()
}
