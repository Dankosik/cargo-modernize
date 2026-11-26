use core::ptr::NonNull;

pub fn positive(b: Box<i32>) -> NonNull<i32> {
    NonNull::new(Box::into_raw(b)).unwrap() //~ box-into-non-null
}

pub unsafe fn positive_from_raw(p: NonNull<i32>) -> Box<i32> {
    unsafe { Box::from_raw(p.as_ptr()) } //~ box-into-non-null
}

pub fn negative(b: Box<i32>) -> *mut i32 {
    Box::into_raw(b)
}
