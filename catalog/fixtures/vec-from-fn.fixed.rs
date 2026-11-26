pub fn positive(n: usize) -> Vec<usize> {
    Vec::from_fn(n, |i| i * 2) //~ vec-from-fn
}

pub fn negative(n: usize) -> Vec<usize> {
    (1..n).map(|i| i * 2).collect::<Vec<_>>()
}
