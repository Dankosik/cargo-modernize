//@ msrv: 1.75

pub fn demo(opt: Option<i32>, opt_ref: &Option<i32>, mut mut_opt: Option<i32>) {
    let _s1: &[i32] = match opt { //~ option-as-slice
        Some(ref x) => core::slice::from_ref(x),
        None => &[],
    };

    let _s2: &[i32] = match &opt { //~ option-as-slice
        Some(x) => std::slice::from_ref(x),
        None => &[][..],
    };

    // Edition 2024 match-ergonomics on `&Option<T>` without `&` in scrutinee
    let _s2b: &[i32] = match opt_ref { //~ option-as-slice
        Some(x) => core::slice::from_ref(x),
        None => &[],
    };

    // Borrowing `&mut` scrutinee for immutable `from_ref` must peel `&mut` -> `mut_opt.as_slice()`
    let _s2c: &[i32] = match &mut mut_opt { //~ option-as-slice
        Some(x) => core::slice::from_ref(x),
        None => &[],
    };
    let _ = _s2c;

    let _s3: &[i32] = opt.as_ref().map_or(&[][..], core::slice::from_ref); //~ option-as-slice
    let _s4: &[i32] = opt.as_ref().map(|x| std::slice::from_ref(x)).unwrap_or(&[]); //~ option-as-slice
    let _s5: &[i32] = opt.as_ref().map(core::slice::from_ref).unwrap_or_default(); //~ option-as-slice

    let _m1: &mut [i32] = match mut_opt { //~ option-as-slice
        Some(ref mut x) => core::slice::from_mut(x),
        None => &mut [],
    };
    let _ = _m1;
    let _m2: &mut [i32] = mut_opt.as_mut().map_or(&mut [], std::slice::from_mut); //~ option-as-slice
    let _ = _m2;
    let _m3: &mut [i32] = mut_opt.as_mut().map(core::slice::from_mut).unwrap_or(&mut []); //~ option-as-slice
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
