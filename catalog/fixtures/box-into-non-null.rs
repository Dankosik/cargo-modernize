use core::ptr::NonNull;

pub fn positive(b: Box<i32>) -> NonNull<i32> {
    NonNull::new(Box::into_raw(b)).unwrap() //~ box-into-non-null
}

pub fn positive_solo_unsafe(b: Box<i32>) -> NonNull<i32> {
    unsafe { NonNull::new_unchecked(Box::into_raw(b)) } //~ box-into-non-null
}

pub unsafe fn positive_from_raw(p: NonNull<i32>) -> Box<i32> {
    unsafe { Box::from_raw(p.as_ptr()) } //~ box-into-non-null
}

pub fn negative(b: Box<i32>, b2: Box<i32>) -> (*mut i32, NonNull<i32>) {
    let raw = Box::into_raw(b);
    let turbo = NonNull::<i32>::new(Box::into_raw(b2)).unwrap();
    (raw, turbo)
}
