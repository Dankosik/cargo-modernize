use core::ptr::NonNull;

pub fn positive(x: &i32, y: &mut i32) -> (NonNull<i32>, NonNull<i32>) {
    let a = NonNull::from(x);
    let b = NonNull::from(&*x); //~ non-null-from-ref
    let c = NonNull::from(&mut *y); //~ non-null-from-ref
    let _ = a;
    (b, c)
}
