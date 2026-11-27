//@ no-compile
use once_cell::sync::Lazy;
use std::sync::{LazyLock, OnceLock};

static OLD: Lazy<String> = Lazy::new(|| String::from("ok")); //~ std-lazy-lock
static MODERN: LazyLock<String> = LazyLock::new(|| String::from("ok"));

static SINGLE_INIT: OnceLock<String> = OnceLock::new(); //~ std-lazy-lock

pub fn positive_oncelock() -> &'static str {
    SINGLE_INIT.get_or_init(|| String::from("hello")).as_str()
}

pub fn positive_local_oncelock() -> &'static str {
    static LOCAL: OnceLock<String> = OnceLock::new(); //~ std-lazy-lock
    LOCAL.get_or_init(|| String::from("local")).as_str()
}

// Negatives: external `set`, capturing closure, `pub` static, multiple refs, address-of,
// qualified `super::` ref, `let x = x + 1;` self-shadowing, block-scope leak, outer generics.
pub static PUB_LOCK: OnceLock<String> = OnceLock::new();
static EXTERNAL_SET: OnceLock<String> = OnceLock::new();
static CAPTURE_ARG: OnceLock<usize> = OnceLock::new();
static MULTI_USE: OnceLock<String> = OnceLock::new();
static ADDR_OF: OnceLock<String> = OnceLock::new();
static QUAL_SET: OnceLock<usize> = OnceLock::new();

mod child_setter {
    pub fn set_from_child() {
        let _ = super::QUAL_SET.set(42);
    }
}

pub fn negative_cases(n: usize) -> &'static str {
    let _ = EXTERNAL_SET.set(String::from("ext"));
    let _ = CAPTURE_ARG.get_or_init(|| n + 1);
    let _ = MULTI_USE.get();
    let _ = MULTI_USE.get_or_init(|| String::from("m"));
    let r = &ADDR_OF;
    let _ = r.get_or_init(|| String::from("a"));
    let _ = QUAL_SET.get_or_init(|| 1);
    child_setter::set_from_child();
    PUB_LOCK.get_or_init(|| String::from("pub")).as_str()
}

pub fn negative_shadowing_and_generics<T: Default>(x: usize) -> usize {
    static SELF_SHADOW: OnceLock<usize> = OnceLock::new();
    let a = *SELF_SHADOW.get_or_init(|| {
        let x = x + 1;
        x
    });
    static BLOCK_LEAK: OnceLock<usize> = OnceLock::new();
    let b = *BLOCK_LEAK.get_or_init(|| {
        {
            let x = 1;
            let _ = x;
        }
        x
    });
    static OUTER_GENERIC: OnceLock<usize> = OnceLock::new();
    let c = *OUTER_GENERIC.get_or_init(|| core::mem::size_of::<T>());
    static OUTER_GENERIC_FN: OnceLock<usize> = OnceLock::new();
    let d = *OUTER_GENERIC_FN.get_or_init(core::mem::size_of::<T>);
    a + b + c + d
}

pub struct GenericBox<T>(core::marker::PhantomData<T>);
impl<T> GenericBox<T> {
    pub fn negative_generic_self() -> usize {
        static GEN_SELF: OnceLock<usize> = OnceLock::new();
        *GEN_SELF.get_or_init(|| core::mem::size_of::<Self>())
    }
}

pub mod ext_lazy_cases {
    use lazy_static::lazy_static;
    use once_cell::unsync::Lazy as UnsyncLazy;

    lazy_static! { //~ std-lazy-lock
        static ref GREETING: String = String::from("hello");
    }

    pub struct Holder {
        pub field: UnsyncLazy<Vec<u8>>, //~ std-lazy-lock
    }

    thread_local! {
        static TL: UnsyncLazy<Vec<u8>> = UnsyncLazy::new(Vec::new); //~ std-lazy-lock
    }
}
