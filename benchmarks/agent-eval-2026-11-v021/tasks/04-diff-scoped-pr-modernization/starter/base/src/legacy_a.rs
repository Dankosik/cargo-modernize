/// Trims leading ASCII whitespace from a raw protocol buffer.
pub fn trim_leading_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Truncates a UTF-8 banner so its byte length never exceeds `max_bytes`.
pub fn truncate_banner(banner: &str, max_bytes: usize) -> &str {
    if banner.len() <= max_bytes {
        return banner;
    }
    let mut end = max_bytes;
    while end > 0 && !banner.is_char_boundary(end) {
        end -= 1;
    }
    &banner[..end]
}

/// Returns the index of the lowest set feature flag bit, if any bit is set.
pub fn lowest_flag_bit(mask: u64) -> Option<u32> {
    (mask != 0).then(|| mask.trailing_zeros())
}

/// Validates that a legacy record version is supported.
pub fn check_legacy_version(version: u8) -> Result<(), &'static str> {
    let supported = (1..=3).contains(&version);
    if supported {
        Ok(())
    } else {
        Err("unsupported legacy version")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_ascii_prefix() {
        assert_eq!(trim_leading_ascii_ws(b" \t\nhello "), b"hello ");
        assert_eq!(trim_leading_ascii_ws(b"   "), b"");
    }

    #[test]
    fn truncates_on_char_boundary() {
        assert_eq!(truncate_banner("hello", 10), "hello");
        assert_eq!(truncate_banner("aébc", 2), "a");
        assert_eq!(truncate_banner("aébc", 3), "aé");
    }

    #[test]
    fn finds_lowest_flag_bit() {
        assert_eq!(lowest_flag_bit(0), None);
        assert_eq!(lowest_flag_bit(0b10100), Some(2));
    }

    #[test]
    fn validates_legacy_version() {
        assert_eq!(check_legacy_version(2), Ok(()));
        assert!(check_legacy_version(0).is_err());
    }
}
