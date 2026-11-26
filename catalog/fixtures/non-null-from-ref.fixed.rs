use core::ptr::NonNull;

pub fn positive(x: &i32, y: &mut i32) -> (NonNull<i32>, NonNull<i32>) {
    let b = NonNull::from_ref(&*x); //~ non-null-from-ref
    let c = NonNull::from_mut(&mut *y); //~ non-null-from-ref
    (b, c)
}

pub fn negative(x: &i32) -> (NonNull<i32>, *const i32) {
    let bare_ref = NonNull::from(x);
    let raw = &raw const *x;
    (bare_ref, raw)
}
