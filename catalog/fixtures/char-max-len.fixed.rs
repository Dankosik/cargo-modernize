pub fn positive(ch: char) -> (usize, usize) {
    let a = ch.encode_utf8(&mut [0u8; char::MAX_LEN_UTF8]).len(); //~ char-max-len
    let b = ch.encode_utf16(&mut [0u16; char::MAX_LEN_UTF16]).len(); //~ char-max-len
    (a, b)
}

pub fn negative(ch: char) -> usize {
    ch.encode_utf8(&mut [0u8; 8]).len()
}

pub mod shadowed_char {
    #[allow(non_camel_case_types)]
    pub struct char;

    pub fn negative_shadowed_char(ch: core::primitive::char) -> usize {
        ch.encode_utf8(&mut [0u8; 4]).len()
    }
}
