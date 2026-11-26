pub fn positive(a: &i32, b: &i32, p1: *const i32, p2: *const i32) -> (bool, bool) {
    let x = (a as *const i32 as usize) == (b as *const i32 as usize); //~ ptr-addr-eq
    let y = p1 as *const () == p2 as *const (); //~ ptr-addr-eq
    (x, y)
}

pub fn negative(a: &i32, b: &i32) -> (bool, bool) {
    let already = core::ptr::addr_eq(a, b);
    let int_lit = 0usize as *const () == 1usize as *const ();
    (already, int_lit)
}
