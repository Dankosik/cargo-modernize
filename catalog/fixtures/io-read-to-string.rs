use std::io::{self, Read};

pub fn positive<R: Read>(mut reader: R) -> io::Result<String> {
    let mut buf = String::new(); //~ io-read-to-string
    reader.read_to_string(&mut buf)?;
    Ok(buf)
}

pub fn negative_reader_reused<R: Read>(mut reader: R) -> io::Result<(String, R)> {
    let mut buf = String::new();
    reader.read_to_string(&mut buf)?;
    Ok((buf, reader))
}
