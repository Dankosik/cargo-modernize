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

/// Counts bracketed `[namespace:key]` directive headers matching `expected_ns`.
pub fn count_namespace_directives(lines: &[&str], expected_ns: &str) -> usize {
    let mut count = 0;
    for line in lines {
        let body = line.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
        if let Some(header) = body {
            if let Some((ns, key)) = header.split_once(':') {
                count += usize::from(ns == expected_ns && !key.is_empty());
            }
        }
    }
    count
}

/// Returns the byte length of an optional directive tag, or `0` when absent.
pub fn directive_tag_len(tag: Option<&str>) -> usize {
    tag.map(str::len).unwrap_or_default()
}

/// Validates that adjacent directive priorities never jump by more than `max_delta`.
pub fn validate_priority_stability(priorities: &[u16], max_delta: u16) -> Result<(), &'static str> {
    let mut stable = true;
    for pair in priorities.windows(2) {
        if pair[0].abs_diff(pair[1]) > max_delta {
            stable = false;
            break;
        }
    }
    if stable {
        Ok(())
    } else {
        Err("adjacent directive priorities exceed max_delta")
    }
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

    #[test]
    fn counts_matching_namespace_directives() {
        let lines = [
            "[net:timeout]",
            "[net:retries]",
            "[net:]",
            "[auth:token]",
            "net:missing_brackets",
        ];
        assert_eq!(count_namespace_directives(&lines, "net"), 2);
        assert_eq!(count_namespace_directives(&lines, "auth"), 1);
    }

    #[test]
    fn measures_optional_directive_tag() {
        assert_eq!(directive_tag_len(Some("canary")), 6);
        assert_eq!(directive_tag_len(None), 0);
    }

    #[test]
    fn validates_priority_stability() {
        assert_eq!(validate_priority_stability(&[], 3), Ok(()));
        assert_eq!(validate_priority_stability(&[1, 3, 2, 5], 3), Ok(()));
        assert!(validate_priority_stability(&[1, 6, 2], 3).is_err());
    }
}
