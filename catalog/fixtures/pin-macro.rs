//@ no-compile
pub fn positive(x: i32) {
    tokio::pin!(x); //~ pin-macro
    let _ = x;
}

pub fn negative(x: i32) {
    let _p = core::pin::pin!(x);
}

pub mod imported_pin_cases {
    use futures::pin_mut;

    pub fn via_imported_macro(val: i32) {
        pin_mut!(val); //~ pin-macro
        let _ = val;
    }
}
