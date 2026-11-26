use core::ffi::c_int; //~ core-ffi-c-types

pub const ZERO: core::ffi::c_int = 0; //~ core-ffi-c-types

pub fn positive(x: c_int, _p: *const core::ffi::c_void) -> i32 { //~ core-ffi-c-types
    x as i32
}

pub fn negative(y: core::ffi::c_uint) -> u32 {
    y as u32
}
