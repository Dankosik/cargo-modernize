pub fn positive(mut flag: bool) -> bool {
    flag.toggle(); //~ bool-toggle
    flag
}

pub fn negative(mut a: bool, b: bool) -> bool {
    a = !b;
    a
}
