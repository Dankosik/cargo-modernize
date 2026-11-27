//@ no-compile
//@ msrv: 1.82

use memoffset::offset_of;

pub struct Inner {
    pub len: usize,
}

pub struct Header {
    pub tag: u8,
    pub inner: Inner,
}

pub const CONST_OFF: usize = memoffset::offset_of!(Header, tag); //~ offset-of-macro

pub fn demo() -> (usize, usize, usize) {
    let a = memoffset::offset_of!(Header, tag); //~ offset-of-macro
    let b = offset_of!(Header, inner.len); //~ offset-of-macro
    let neg_std = core::mem::offset_of!(Header, inner.len);
    (a, b, neg_std)
}
