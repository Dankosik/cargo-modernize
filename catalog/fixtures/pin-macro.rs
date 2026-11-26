//@ no-compile
pub fn positive(x: i32) {
    tokio::pin!(x); //~ pin-macro
    let _ = x;
}

pub fn negative(x: i32) {
    let _p = core::pin::pin!(x);
}
