pub fn positive(xs: &[i32]) -> usize {
    let mut count = 0;
    for _w in xs.array_windows::<2>() { //~ array-windows
        count += 1;
    }
    count
}

pub fn negative(xs: &[i32], n: usize) -> usize {
    xs.windows(n).count()
}
