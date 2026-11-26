pub fn positive(x: String) -> Vec<String> {
    std::iter::repeat(x).take(4).collect() //~ iter-repeat-n
}

pub fn negative(x: String) -> Vec<String> {
    std::iter::repeat_n(x, 4).collect()
}
