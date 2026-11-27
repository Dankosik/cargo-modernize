//@ msrv: 1.97

pub fn demo(bits: u64, signed: i32) {
    let _l1 = bits.lowest_one();
    let _l2 = bits.lowest_one();
    let _h1 = bits.highest_one();
    let _h2 = signed.highest_one();

    // Negative cases: unconditionally returns u32, non-zero check, or `else if` branch
    let _neg_uncond = bits.trailing_zeros();
    let _neg_non_zero = (bits != 1).then(|| bits.trailing_zeros());
    let _neg_else_if = if bits == 1 {
        Some(0u32)
    } else if bits == 0 {
        None
    } else {
        Some(bits.trailing_zeros())
    };
    let _ = (_l1, _l2, _h1, _h2, _neg_uncond, _neg_non_zero, _neg_else_if);
}
