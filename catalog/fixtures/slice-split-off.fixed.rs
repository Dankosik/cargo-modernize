//@ msrv: 1.87

pub fn positive(mut slice: &[u8], mut tail: &[i32]) -> (usize, i32) {
    let mut sum = 0usize;
    while let Some(&b) = slice.split_off_first() {
        sum += b as usize;
    }
    let last = if let Some(&x) = tail.split_off_last() {
        x
    } else {
        0
    };
    let _ = tail;
    (sum, last)
}

pub fn negative_rest_used(mut slice: &[u8]) -> usize {
    let mut total = 0;
    while let Some((&b, rest)) = slice.split_first() {
        slice = rest;
        total += b as usize + rest.len();
    }
    total
}
