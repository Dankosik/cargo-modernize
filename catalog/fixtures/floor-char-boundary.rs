pub fn positive(s: &str, mut i: usize, mut j: usize, mut k: usize) -> (usize, usize, usize) {
    while i > 0 && !s.is_char_boundary(i) { //~ floor-char-boundary
        i -= 1;
    }
    while j > 0 && !s.is_char_boundary(j) { //~ floor-char-boundary
        j = j - 1;
    }
    while !s.is_char_boundary(k) { //~ floor-char-boundary
        k = k.saturating_sub(1);
    }
    (i, j, k)
}

pub fn negative(s: &str, mut i: usize, min_bound: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    while i > min_bound && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

pub fn negative_non_place_recv(mut next_str: impl FnMut() -> &'static str, mut i: usize) -> usize {
    while i > 0 && !next_str().is_char_boundary(i) {
        i -= 1;
    }
    i
}
