//@ msrv: 1.66

pub fn positive(pair: Option<(i32, String)>, other: Option<(u8, u16)>) -> ((Option<i32>, Option<String>), (Option<u8>, Option<u16>)) {
    let a = pair.unzip();
    let b = other.unzip();
    (a, b)
}

pub const fn negative_const(pair: Option<(i32, i32)>) -> (Option<i32>, Option<i32>) {
    match pair {
        Some((a, b)) => (Some(a), Some(b)),
        None => (None, None),
    }
}

pub fn negative_swapped_or_ref(pair: Option<(i32, u32)>, borrowed: &Option<(i32, i32)>) -> ((Option<u32>, Option<i32>), (Option<i32>, Option<i32>)) {
    let swapped = match pair {
        Some((a, b)) => (Some(b), Some(a)),
        None => (None, None),
    };
    let from_ref = match *borrowed {
        Some((a, b)) if a > 0 => (Some(a), Some(b)),
        _ => (None, None),
    };
    (swapped, from_ref)
}
