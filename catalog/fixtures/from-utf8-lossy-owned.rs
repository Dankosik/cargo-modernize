pub fn positive(buf: Vec<u8>) -> String {
    String::from_utf8_lossy(&buf).into_owned() //~ from-utf8-lossy-owned
}

pub fn negative(slice: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(slice)
}
