pub fn positive(xs: &[i32]) -> usize {
    let mut count = 0;
    for _w in xs.array_windows::<2>() { //~ array-windows
        count += 1;
    }
    count
}

pub fn negative(xs: &[i32], n: usize) -> (usize, Vec<std::borrow::Cow<'_, [i32]>>) {
    let a = xs.windows(n).count();
    let b = xs.windows(3).map(std::borrow::Cow::Borrowed).collect();
    (a, b)
}
