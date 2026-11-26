pub fn positive(n: usize) -> (Vec<usize>, Vec<u64>) {
    let a = (0..n).map(|i| i * 2).collect::<Vec<_>>(); //~ vec-from-fn
    let b = (0..n).map(|i| i as u64).collect::<Vec<u64>>(); //~ vec-from-fn
    (a, b)
}

pub fn negative(n: usize, m: u32) -> (Vec<usize>, Result<Vec<usize>, ()>, Vec<u32>) {
    let non_zero = (1..n).map(|i| i * 2).collect::<Vec<_>>();
    let result_vec = (0..n).map(Ok).collect::<Result<Vec<_>, ()>>();
    let typed_u32 = (0u32..m).map(|i| i + 1).collect::<Vec<_>>();
    (non_zero, result_vec, typed_u32)
}
