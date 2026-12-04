//@ msrv: 1.76

use core::ffi::c_void;

pub fn positive(val: &i32, mut_val: &mut i32) -> (*const i32, *mut i32, *const i32) {
    let p1: *const i32 = &*val as *const _; //~ ptr-from-ref
    let p2: *mut i32 = &mut *mut_val as *mut _; //~ ptr-from-ref
    let p3 = &*val as *const i32; //~ ptr-from-ref
    (p1, p2, p3)
}

pub const fn positive_const(val: &i32) -> *const i32 {
    &*val as *const _ //~ ptr-from-ref
}

pub struct Guard;
const CONST_VAL: i32 = 42;

pub fn negative(arr: &[u8; 4], s: &str, mut_val: &mut i32, raw: *const i32) {
    // Unsized slice/str coercions, `c_void`, `&mut`->`*const`, raw-ptr casts, and temporaries stay untouched
    let _slice_ptr = &*arr as *const [u8];
    let _str_ptr = &*s as *const str;
    let _void_ptr = (&*arr as *const [u8; 4]) as *const c_void;
    let _mut_to_const: *const i32 = &mut *mut_val as *const _;
    let _raw_cast = raw as *const i32;
    let _temp_ptr = &String::from("temp") as *const _;
    let _unit_ptr = &Guard as *const _;
    let _const_ptr = &CONST_VAL as *const _;
    let _ = (
        _slice_ptr,
        _str_ptr,
        _void_ptr,
        _mut_to_const,
        _raw_cast,
        _temp_ptr,
        _unit_ptr,
        _const_ptr,
    );
}
