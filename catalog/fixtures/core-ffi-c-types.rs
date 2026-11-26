use std::os::raw::c_int; //~ core-ffi-c-types

pub const ZERO: std::os::raw::c_int = 0; //~ core-ffi-c-types

pub fn positive(x: c_int, _p: *const std::os::raw::c_void) -> i32 { //~ core-ffi-c-types
    x as i32
}

pub fn negative(y: core::ffi::c_uint) -> u32 {
    y as u32
}
