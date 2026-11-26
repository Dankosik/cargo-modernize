pub fn positive(s: &str, mut i: usize) -> usize {
    i = s.floor_char_boundary(i);
    i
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
