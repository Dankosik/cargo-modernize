use std::io::{self, Read};

pub fn positive<R: Read>(mut reader: R) -> io::Result<String> {
    let buf = std::io::read_to_string(reader)?;
    Ok(buf)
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
