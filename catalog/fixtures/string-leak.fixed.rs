pub fn positive(s: String) -> &'static mut str {
    s.leak() //~ string-leak
}

pub fn negative(s: String) -> Box<str> {
    s.into_boxed_str()
}
