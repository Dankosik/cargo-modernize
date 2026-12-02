use std::io::{self, Read};

pub fn positive<R: Read>(mut reader: R) -> io::Result<String> {
    let mut buf = String::new(); //~ io-read-to-string
    reader.read_to_string(&mut buf)?;
    Ok(buf)
}

pub fn positive_unwrap_expect_ufcs<R: Read>(mut r1: R, mut r2: R, mut r3: R) -> (String, String, String) {
    let mut a = String::new(); //~ io-read-to-string
    r1.read_to_string(&mut a).unwrap();
    let mut b = String::new(); //~ io-read-to-string
    r2.read_to_string(&mut b).expect("read");
    let mut c = String::new(); //~ io-read-to-string
    std::io::Read::read_to_string(&mut r3, &mut c).expect("ufcs");
    (a, b, c)
}

pub fn positive_readonly_assert<R: Read>(mut reader: R) {
    let mut s = String::new(); //~ io-read-to-string
    reader.read_to_string(&mut s).unwrap();
    assert!(s.is_empty(), "{}", s);
}

pub fn negative_outer_block_reuse<R: Read>(mut reader: R, cond: bool) -> io::Result<(String, R)> {
    let s = if cond {
        let mut buf = String::new();
        reader.read_to_string(&mut buf)?;
        buf
    } else {
        String::new()
    };
    Ok((s, reader))
}

pub fn negative_reader_reused<R: Read>(mut reader: R) -> io::Result<(String, R)> {
    let mut buf = String::new();
    reader.read_to_string(&mut buf)?;
    Ok((buf, reader))
}

pub struct Holder<R> {
    pub reader: R,
}

pub fn negative_field_and_loop<R: Read>(h: &mut Holder<R>, mut reader: R) -> io::Result<String> {
    let mut a = String::new();
    h.reader.read_to_string(&mut a)?;
    for _ in 0..2 {
        let mut b = String::new();
        reader.read_to_string(&mut b)?;
        a.push_str(&b);
    }
    Ok(a)
}
