use core::num::{NonZeroI32, NonZeroU8, NonZeroU32, NonZeroUsize};

pub struct Limits;
impl Limits {
    pub const MAX_PERMITS: usize = 64;
}

static RUNTIME_STATIC: u32 = 8;

pub const ALREADY_IN_CONST: NonZeroU32 = NonZeroU32::new(10).expect("non-zero");

pub fn positive() -> Result<(NonZeroU32, NonZeroI32, NonZeroUsize, NonZeroUsize, NonZeroU32), &'static str> {
    let a = const { NonZeroU32::new(16).expect("16 is non-zero") }; //~ nonzero-const-block
    let b = const { NonZeroI32::new(-5).unwrap() }; //~ nonzero-const-block
    let c = const { NonZeroUsize::new(64 * 1024).expect("nz") }; //~ nonzero-const-block
    let d = const { NonZeroUsize::new(Limits::MAX_PERMITS + 1).unwrap() }; //~ nonzero-const-block
    let e = const { NonZeroU32::new(8).unwrap() }; //~ nonzero-const-block
    Ok((a, b, c, d, e))
}

pub fn negative(
    n: usize,
    msg: &str,
) -> (
    Option<NonZeroUsize>,
    NonZeroU32,
    NonZeroU32,
    NonZeroU32,
    NonZeroUsize,
    NonZeroU32,
    NonZeroU8,
) {
    let a = NonZeroUsize::new(n);
    let b = NonZeroU32::new(n as u32).expect("dynamic");
    let c = NonZeroU32::new(16).expect(msg);
    let d = const { NonZeroU32::new(16).unwrap() };
    let e = NonZeroUsize::new(1).unwrap();
    let f = NonZeroU32::new(RUNTIME_STATIC).unwrap();
    let g = NonZeroU8::new(!255u8).unwrap();
    (a, b, c, d, e, f, g)
}

pub fn negative_const_generic<const N: u32, const LIMIT: u32>() -> (NonZeroU32, NonZeroU32) {
    let a = NonZeroU32::new(N).unwrap();
    let b = NonZeroU32::new(LIMIT + 1).unwrap();
    (a, b)
}

pub trait HasLimit {
    const CAP: u32;
}

pub fn negative_type_generic<T: HasLimit>() -> NonZeroU32 {
    NonZeroU32::new(T::CAP).unwrap()
}

pub struct Boxed<T>(core::marker::PhantomData<T>);
impl<T> Boxed<T> {
    pub const CAP: u32 = 4;

    pub fn negative_self_const() -> NonZeroU32 {
        NonZeroU32::new(Self::CAP).unwrap()
    }
}
