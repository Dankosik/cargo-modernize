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

// Negatives: external `set`, capturing closure, `pub` static, multiple refs, address-of.
pub static PUB_LOCK: OnceLock<String> = OnceLock::new();
static EXTERNAL_SET: OnceLock<String> = OnceLock::new();
static CAPTURE_ARG: OnceLock<usize> = OnceLock::new();
static MULTI_USE: OnceLock<String> = OnceLock::new();
static ADDR_OF: OnceLock<String> = OnceLock::new();

pub fn negative_cases(n: usize) -> &'static str {
    let _ = EXTERNAL_SET.set(String::from("ext"));
    let _ = CAPTURE_ARG.get_or_init(|| n + 1);
    let _ = MULTI_USE.get();
    let _ = MULTI_USE.get_or_init(|| String::from("m"));
    let r = &ADDR_OF;
    let _ = r.get_or_init(|| String::from("a"));
    PUB_LOCK.get_or_init(|| String::from("pub")).as_str()
}
