pub fn positive(buf: Vec<u8>) -> String {
    String::from_utf8_lossy_owned(buf) //~ from-utf8-lossy-owned
}

pub fn negative(slice: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(slice)
}
