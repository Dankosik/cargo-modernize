pub fn positive(mut bytes: &[u8]) -> &[u8] {
    bytes = bytes.trim_ascii_start();
    bytes
}

pub fn negative(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if *first == b'0' {
            bytes = rest;
        } else {
            break;
        }
    }
    'outer: loop {
        while let Some((first, rest)) = bytes.split_first() {
            if first.is_ascii_whitespace() {
                bytes = rest;
            } else {
                break 'outer;
            }
        }
        break;
    }
    bytes
}
