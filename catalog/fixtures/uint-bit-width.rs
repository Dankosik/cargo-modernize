//@ msrv: 1.97

pub fn demo(n: u64, mask: u32, signed: i32) {
    let _w1 = u64::BITS - n.leading_zeros(); //~ uint-bit-width
    let _w2 = core::primitive::u32::BITS - (mask | 1).leading_zeros(); //~ uint-bit-width

    // Negative cases: signed integer, offset BIT count, or literal constant
    let _neg_signed = i32::BITS - signed.leading_zeros();
    let _neg_minus_one = u64::BITS - 1 - n.leading_zeros();
    let _neg_lit = 32 - mask.leading_zeros();
    let _ = (_w1, _w2, _neg_signed, _neg_minus_one, _neg_lit);
}
