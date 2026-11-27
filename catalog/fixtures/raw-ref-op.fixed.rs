//@ msrv: 1.82

use core::ptr::{addr_of, addr_of_mut};

#[repr(packed)]
pub struct Packed {
    pub a: u8,
    pub b: u32,
}

pub const fn const_ptr(x: &u32) -> *const u32 {
    &raw const *x
}

pub fn demo(p: &mut Packed, val: &mut i32) {
    let _p1 = &raw const p.b;
    let _p2 = (&raw const p.a).cast::<i8>();
    let _m1 = &raw mut *val;

    // Negative cases: custom unrelated macro
    macro_rules! custom_addr_of {
        ($e:expr) => {
            &$e as *const _
        };
    }
    let _neg = custom_addr_of!(*val);
    let _already = &raw const p.a;
    let _ = (_p1, _p2, _m1, _neg, _already);
}
