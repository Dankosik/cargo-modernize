//@ msrv: 1.75

pub fn demo(opt: Option<i32>, opt_ref: &Option<i32>, mut mut_opt: Option<i32>) {
    let _s1: &[i32] = opt.as_slice();

    let _s2: &[i32] = opt.as_slice();

    // Edition 2024 match-ergonomics on `&Option<T>` without `&` in scrutinee
    let _s2b: &[i32] = opt_ref.as_slice();

    // Borrowing `&mut` scrutinee for immutable `from_ref` must peel `&mut` -> `mut_opt.as_slice()`
    let _s2c: &[i32] = mut_opt.as_slice();
    let _ = _s2c;

    let _s3: &[i32] = opt.as_slice();
    let _s4: &[i32] = opt.as_slice();
    let _s5: &[i32] = opt.as_slice();

    let _m1: &mut [i32] = mut_opt.as_mut_slice();
    let _ = _m1;
    let _m2: &mut [i32] = mut_opt.as_mut_slice();
    let _ = _m2;
    let _m3: &mut [i32] = mut_opt.as_mut_slice();
    let _ = (_s1, _s2, _s2b, _s3, _s4, _s5, _m3);
}

pub fn negative_cases(opt: Option<i32>, fallback: &[i32]) {
    let _non_empty: &[i32] = match opt {
        Some(ref x) => core::slice::from_ref(x),
        None => fallback,
    };

    let _guard = match opt {
        Some(ref x) if *x > 0 => core::slice::from_ref(x),
        _ => &[],
    };

    let _ = (_non_empty, _guard);
}
