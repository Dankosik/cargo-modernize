//@ no-compile
pub fn positive(x: i32) {
    let x = std::pin::pin!(x); //~ pin-macro
    let _ = x;
}

pub fn positive_mut_and_multi(x: i32, a: i32, b: i32) {
    let mut x = std::pin::pin!(x); //~ pin-macro
    let _ = x.as_mut();
    let mut a = std::pin::pin!(a);
    let b = std::pin::pin!(b); //~ pin-macro
    let _ = a.as_mut();
    let _ = b;
}

pub fn positive_let_init(make_val: fn() -> i32) {
    let mut fut = std::pin::pin!(make_val());
    let _ = fut.as_mut();
}

pub fn negative(x: i32) {
    let _p = core::pin::pin!(x);
}

pub mod imported_pin_cases {
    use futures::pin_mut;

    pub fn via_imported_macro(val: i32) {
        let val = std::pin::pin!(val); //~ pin-macro
        let _ = val;
    }
}

pub mod imported_std_pin_case {
    use std::pin::pin;

    pub fn uses_bare_pin(y: i32) {
        let y = pin!(y); //~ pin-macro
        let _ = y;
    }
}
