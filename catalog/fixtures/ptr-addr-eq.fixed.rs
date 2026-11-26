pub fn positive(a: &i32, b: &i32, p1: *const i32, p2: *const i32) -> (bool, bool) {
    let x = std::ptr::addr_eq(a, b); //~ ptr-addr-eq
    let y = std::ptr::addr_eq(p1, p2); //~ ptr-addr-eq
    (x, y)
}

pub fn negative(a: &i32, b: &i32) -> (bool, bool) {
    let already = core::ptr::addr_eq(a, b);
    let int_lit = 0usize as *const () == 1usize as *const ();
    (already, int_lit)
}
