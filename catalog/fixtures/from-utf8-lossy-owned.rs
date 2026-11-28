pub fn positive(buf: Vec<u8>) -> String {
    String::from_utf8_lossy(&buf).into_owned() //~ from-utf8-lossy-owned
}

pub fn positive_as_slice(buf: Vec<u8>) -> String {
    String::from_utf8_lossy(buf.as_slice()).into_owned() //~ from-utf8-lossy-owned
}

pub struct Bytes(Vec<u8>);
impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl Bytes {
    pub fn to_bytes(&self) -> Bytes {
        Bytes(self.0.clone())
    }
    pub fn freeze(self) -> Bytes {
        self
    }
}

pub fn negative_non_vec_bytes(raw: Bytes, other: &Bytes) -> (String, String, String) {
    let a = String::from_utf8_lossy(&raw).into_owned();
    let collected = other.to_bytes();
    let b = String::from_utf8_lossy(&collected).into_owned();
    let frozen = raw.freeze();
    let c = String::from_utf8_lossy(&frozen).into_owned();
    (a, b, c)
}

pub fn negative(slice: &[u8], buf: Vec<u8>) -> (std::borrow::Cow<'_, str>, String, String, String, Vec<u8>) {
    let cow = String::from_utf8_lossy(slice);
    let borrowed_owned = String::from_utf8_lossy(slice).into_owned();
    let subslice = String::from_utf8_lossy(&buf[..1]).into_owned();
    let reused = String::from_utf8_lossy(&buf).into_owned();
    (cow, borrowed_owned, subslice, reused, buf)
}
