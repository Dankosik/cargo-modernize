pub fn positive(n: usize) -> (Vec<usize>, Vec<u64>, Vec<usize>) {
    let a = (0..n).map(|i| i * 2).collect::<Vec<_>>(); //~ vec-from-fn
    let b = (0..n).map(|i| i as u64).collect::<Vec<u64>>(); //~ vec-from-fn
    let c: Vec<usize> = (0..n).map(|i| i + 1).collect(); //~ vec-from-fn
    (a, b, c)
}

pub fn positive_return_ty(n: usize) -> Vec<String> {
    (0..n).map(|i| i.to_string()).collect() //~ vec-from-fn
}

pub fn negative(n: usize, m: u32) -> (Vec<usize>, Result<Vec<usize>, ()>, Vec<u32>, Vec<u32>, Vec<u32>) {
    let non_zero = (1..n).map(|i| i * 2).collect::<Vec<_>>();
    let result_vec = (0..n).map(Ok).collect::<Result<Vec<_>, ()>>();
    let typed_u32 = (0u32..m).map(|i| i + 1).collect::<Vec<_>>();
    let end_u32 = (0..10u32).map(|i| i + 1).collect::<Vec<_>>();
    let closure_u32: Vec<u32> = (0..m).map(|i: u32| i + 1).collect();
    (non_zero, result_vec, typed_u32, end_u32, closure_u32)
}
