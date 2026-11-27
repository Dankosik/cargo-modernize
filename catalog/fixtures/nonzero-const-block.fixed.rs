use core::num::{NonZeroI32, NonZeroU8, NonZeroU32, NonZeroU64, NonZeroU128, NonZeroUsize};

pub struct Limits;
impl Limits {
    pub const MAX_PERMITS: usize = 64;
}

static RUNTIME_STATIC: u32 = 8;

pub const ALREADY_IN_CONST: NonZeroU32 = NonZeroU32::new(10).expect("non-zero");

pub fn positive() -> Result<
    (
        NonZeroU32,
        NonZeroI32,
        NonZeroUsize,
        NonZeroUsize,
        NonZeroU32,
        NonZeroU128,
        NonZeroU64,
    ),
    &'static str,
> {
    let a = const { NonZeroU32::new(16).expect("16 is non-zero") }; //~ nonzero-const-block
    let b = const { NonZeroI32::new(-5).unwrap() }; //~ nonzero-const-block
    let c = const { NonZeroUsize::new(64 * 1024).expect("nz") }; //~ nonzero-const-block
    let d = const { NonZeroUsize::new(Limits::MAX_PERMITS + 1).unwrap() }; //~ nonzero-const-block
    let e = const { NonZeroU32::new(8).unwrap() }; //~ nonzero-const-block
    let f = const { NonZeroU128::new(170_141_183_460_469_231_731_687_303_715_884_105_729).unwrap() }; //~ nonzero-const-block
    let g = const { NonZeroU64::new(60 << 2_u8).unwrap() }; //~ nonzero-const-block
    Ok((a, b, c, d, e, f, g))
}

pub fn positive_block_terminating_positions(x: NonZeroU32) -> (bool, bool, core::ops::Range<NonZeroU32>) {
    let tail_cmp = {
        (const { NonZeroU32::new(16).unwrap() }) == x //~ nonzero-const-block
    };
    let arm_cmp = match x.get() {
        1 => (const { NonZeroU32::new(16).unwrap() }) == x, //~ nonzero-const-block
        _ => false,
    };
    let rng = {
        (const { NonZeroU32::new(16).unwrap() })..NonZeroU32::MAX //~ nonzero-const-block
    };
    (tail_cmp, arm_cmp, rng)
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

#[allow(non_snake_case)]
pub fn negative_pattern_bindings_and_min_ok_or(opt: Option<u32>, slice: &[u32]) -> Result<Vec<NonZeroU32>, &'static str> {
    let mut out = Vec::new();
    if let Some(MAX_ITEMS) = opt {
        out.push(NonZeroU32::new(MAX_ITEMS).unwrap());
    }
    match opt {
        Some(MAX_MATCH) => out.push(NonZeroU32::new(MAX_MATCH).unwrap()),
        None => {}
    }
    for &MAX_FOR in slice {
        out.push(NonZeroU32::new(MAX_FOR).unwrap());
    }
    let mut it = slice.iter().copied();
    while let Some(MAX_WHILE) = it.next() {
        out.push(NonZeroU32::new(MAX_WHILE).unwrap());
    }
    let HOST_LOCAL = 5u32;
    out.extend(vec![NonZeroU32::new(HOST_LOCAL).unwrap()]);
    out.push(NonZeroU32::new(1).ok_or("handled by nonzero-min-max")?);
    Ok(out)
}

pub mod generic_nonzero_cases {
    use core::num::NonZero;

    pub fn generic_const_nz() -> NonZero<u32> {
        const { NonZero::<u32>::new(16).unwrap() } //~ nonzero-const-block
    }
}
