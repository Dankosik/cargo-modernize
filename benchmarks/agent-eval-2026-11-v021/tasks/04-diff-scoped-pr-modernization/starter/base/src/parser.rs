use std::path::Path;

/// Trims leading ASCII whitespace from a legacy wire line.
pub fn trim_legacy_wire(mut line: &[u8]) -> &[u8] {
    while let Some((first, rest)) = line.split_first() {
        if first.is_ascii_whitespace() {
            line = rest;
        } else {
            break;
        }
    }
    line
}

/// Returns a legacy preview prefix bounded to `max_bytes` UTF-8 bytes.
pub fn legacy_preview(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut cut = max_bytes;
    while cut > 0 && !input.is_char_boundary(cut) {
        cut -= 1;
    }
    &input[..cut]
}

/// Checks whether a legacy source path was omitted.
pub fn is_empty_source_path(path: &Path) -> bool {
    path.as_os_str().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_legacy_wire_line() {
        assert_eq!(trim_legacy_wire(b" \r\nkey=val"), b"key=val");
    }

    #[test]
    fn bounds_legacy_preview() {
        assert_eq!(legacy_preview("rust-🚀", 6), "rust-");
        assert_eq!(legacy_preview("ok", 10), "ok");
    }

    #[test]
    fn checks_empty_source_path() {
        assert!(is_empty_source_path(Path::new("")));
        assert!(!is_empty_source_path(Path::new("input.cfg")));
    }
}
