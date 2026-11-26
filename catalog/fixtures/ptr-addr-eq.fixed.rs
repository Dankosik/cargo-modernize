pub fn positive(a: &i32, b: &i32) -> bool {
    std::ptr::addr_eq(a, b) //~ ptr-addr-eq
}

pub fn negative(a: &i32, b: &i32) -> bool {
    core::ptr::addr_eq(a, b)
}
