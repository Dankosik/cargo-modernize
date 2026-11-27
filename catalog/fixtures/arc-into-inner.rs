//@ msrv: 1.70

use std::rc::Rc;
use std::sync::Arc;

mod local {
    pub struct Arc<T>(pub T);
    impl<T> Arc<T> {
        pub fn try_unwrap(this: Self) -> Result<T, Self> {
            Ok(this.0)
        }
    }
}

pub fn positive(a1: Arc<String>, a2: Arc<i32>, r: Rc<Vec<u8>>) -> (Option<String>, Option<i32>, Option<Vec<u8>>) {
    let v1 = Arc::try_unwrap(a1).ok(); //~ arc-into-inner
    let v2 = std::sync::Arc::try_unwrap(a2).ok(); //~ arc-into-inner
    let v3 = Rc::try_unwrap(r).ok(); //~ arc-into-inner
    (v1, v2, v3)
}

pub fn negative(a: Arc<i32>, r: Rc<i32>, custom: local::Arc<i32>) -> (Result<i32, Arc<i32>>, Option<i32>, Option<i32>) {
    // Keeping the `Err(arc)` fallback must not be rewritten to `into_inner`
    let kept_err = Arc::try_unwrap(a);
    let already_modern = Rc::into_inner(r);
    let shadowed = local::Arc::try_unwrap(custom).ok();
    (kept_err, already_modern, shadowed)
}
