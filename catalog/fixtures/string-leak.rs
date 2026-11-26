pub fn positive(s: String) -> &'static mut str {
    Box::leak(s.into_boxed_str()) //~ string-leak
}

pub fn negative(s: String) -> Box<str> {
    s.into_boxed_str()
}
