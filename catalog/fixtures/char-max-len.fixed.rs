pub fn positive(ch: char) -> (usize, usize) {
    let a = ch.encode_utf8(&mut [0u8; char::MAX_LEN_UTF8]).len(); //~ char-max-len
    let b = ch.encode_utf16(&mut [0u16; char::MAX_LEN_UTF16]).len(); //~ char-max-len
    (a, b)
}

pub fn negative(ch: char) -> usize {
    ch.encode_utf8(&mut [0u8; 8]).len()
}
