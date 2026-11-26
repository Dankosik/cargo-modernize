pub fn positive(buf: Vec<u8>) -> String {
    String::from_utf8_lossy(&buf).into_owned() //~ from-utf8-lossy-owned
}

pub fn positive_as_slice(buf: Vec<u8>) -> String {
    String::from_utf8_lossy(buf.as_slice()).into_owned() //~ from-utf8-lossy-owned
}

pub fn negative(slice: &[u8], buf: Vec<u8>) -> (std::borrow::Cow<'_, str>, String, String, String, Vec<u8>) {
    let cow = String::from_utf8_lossy(slice);
    let borrowed_owned = String::from_utf8_lossy(slice).into_owned();
    let subslice = String::from_utf8_lossy(&buf[..1]).into_owned();
    let reused = String::from_utf8_lossy(&buf).into_owned();
    (cow, borrowed_owned, subslice, reused, buf)
}
