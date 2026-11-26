pub fn positive(n: usize) -> Vec<usize> {
    (0..n).map(|i| i * 2).collect::<Vec<_>>() //~ vec-from-fn
}

pub fn negative(n: usize) -> Vec<usize> {
    (1..n).map(|i| i * 2).collect::<Vec<_>>()
}
