//! Legacy event ingestion helpers written for Rust 1.70 / Edition 2021.

use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::ffi::CStr;
use std::path::Path;
use std::time::Duration;

/// Default flush interval for buffered event batches (5 minutes).
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(60 * 5);

static DEFAULT_PORTS: Lazy<HashMap<&'static str, u16>> = Lazy::new(|| {
    let mut ports = HashMap::new();
    ports.insert("http", 80);
    ports.insert("https", 443);
    ports.insert("syslog", 514);
    ports
});

/// Returns the static NUL-terminated service identifier for FFI consumers.
pub fn service_cstr() -> &'static CStr {
    CStr::from_bytes_with_nul(b"event-pipeline\0").unwrap()
}

/// Returns the default network port for a known ingestion protocol.
pub fn default_port(protocol: &str) -> Option<u16> {
    DEFAULT_PORTS.get(protocol).copied()
}

/// Returns the platform-appropriate record line terminator.
pub fn platform_eol() -> &'static str {
    cfg_if::cfg_if! {
        if #[cfg(windows)] {
            "\r\n"
        } else if #[cfg(unix)] {
            "\n"
        } else {
            "\n"
        }
    }
}

/// Validates an optional event tag: absent tags are allowed, and present tags
/// must be non-empty ASCII strings.
pub fn is_valid_optional_tag(tag: Option<&str>) -> bool {
    tag.map_or(true, |t| !t.is_empty() && t.is_ascii())
}

/// Extracts the trimmed payload from a `tag:payload` record when the tag
/// matches `expected_tag` and the payload is non-empty.
pub fn extract_tagged_payload<'a>(line: &'a str, expected_tag: &str) -> Option<&'a str> {
    if let Some((tag, raw_body)) = line.split_once(':') {
        if tag == expected_tag {
            let trimmed = raw_body.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Extracts a token delimited by angle brackets (`<...>`).
pub fn unwrap_angle_token(token: &str) -> Option<&str> {
    token.strip_prefix('<').and_then(|s| s.strip_suffix('>'))
}

/// Clips a UTF-8 log preview to at most `max_bytes` without splitting a scalar value.
pub fn clip_preview(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Returns `true` if `samples` is strictly increasing.
pub fn is_strictly_increasing(samples: &[i64]) -> bool {
    for pair in samples.windows(2) {
        if pair[0] >= pair[1] {
            return false;
        }
    }
    true
}

/// Normalizes an optional header slice by trimming whitespace or defaulting to `""`.
pub fn normalized_header(header: Option<&str>) -> &str {
    header.map(|h| h.trim()).unwrap_or_default()
}

/// Returns `true` when the configured output log path is empty.
pub fn is_empty_log_path(path: &Path) -> bool {
    path.as_os_str().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_interval_is_five_minutes() {
        assert_eq!(DEFAULT_FLUSH_INTERVAL.as_secs(), 300);
    }

    #[test]
    fn service_cstr_matches_expected_bytes() {
        assert_eq!(service_cstr().to_str().unwrap(), "event-pipeline");
    }

    #[test]
    fn default_ports_lookup() {
        assert_eq!(default_port("http"), Some(80));
        assert_eq!(default_port("https"), Some(443));
        assert_eq!(default_port("syslog"), Some(514));
        assert_eq!(default_port("ftp"), None);
    }

    #[test]
    fn platform_eol_is_non_empty() {
        let eol = platform_eol();
        assert!(eol == "\n" || eol == "\r\n");
    }

    #[test]
    fn optional_tag_validation() {
        assert!(is_valid_optional_tag(None));
        assert!(is_valid_optional_tag(Some("ingest-v1")));
        assert!(!is_valid_optional_tag(Some("")));
        assert!(!is_valid_optional_tag(Some("café")));
    }

    #[test]
    fn tagged_payload_extraction() {
        assert!(matches!(
            extract_tagged_payload("svc: ready ", "svc"),
            Some("ready")
        ));
        assert_eq!(extract_tagged_payload("other: ready", "svc"), None);
        assert_eq!(extract_tagged_payload("svc:   ", "svc"), None);
        assert_eq!(extract_tagged_payload("no-colon", "svc"), None);
    }

    #[test]
    fn angle_token_unwrapping() {
        assert_eq!(unwrap_angle_token("<trace-42>"), Some("trace-42"));
        assert_eq!(unwrap_angle_token("<>"), Some(""));
        assert_eq!(unwrap_angle_token("<unclosed"), None);
        assert_eq!(unwrap_angle_token("unopened>"), None);
    }

    #[test]
    fn utf8_preview_clipping() {
        assert_eq!(clip_preview("hello", 10), "hello");
        assert_eq!(clip_preview("hello", 2), "he");
        assert_eq!(clip_preview("🦀log", 3), "");
        assert_eq!(clip_preview("🦀log", 4), "🦀");
        assert_eq!(clip_preview("aébc", 2), "a");
        assert_eq!(clip_preview("aébc", 3), "aé");
    }

    #[test]
    fn monotonic_samples_check() {
        assert!(is_strictly_increasing(&[]));
        assert!(is_strictly_increasing(&[7]));
        assert!(is_strictly_increasing(&[-5, 0, 3, 10]));
        assert!(!is_strictly_increasing(&[1, 1, 2]));
        assert!(!is_strictly_increasing(&[4, 2]));
    }

    #[test]
    fn header_and_path_helpers() {
        assert_eq!(normalized_header(Some("  x-req-id \t")), "x-req-id");
        assert_eq!(normalized_header(None), "");
        assert!(is_empty_log_path(Path::new("")));
        assert!(!is_empty_log_path(Path::new("/var/log/events.log")));
    }
}
