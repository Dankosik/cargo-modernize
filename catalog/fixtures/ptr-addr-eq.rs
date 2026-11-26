pub fn positive(a: &i32, b: &i32) -> bool {
    (a as *const i32 as usize) == (b as *const i32 as usize) //~ ptr-addr-eq
}

pub fn negative(a: &i32, b: &i32) -> bool {
    core::ptr::addr_eq(a, b)
}
