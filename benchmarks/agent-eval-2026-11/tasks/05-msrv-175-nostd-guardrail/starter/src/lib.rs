#![no_std]

use core::ffi::CStr;
use core::time::Duration;

/// Minimum wire protocol revision accepted by this firmware.
pub const MIN_PROTOCOL_VERSION: u8 = 2;

/// Heartbeat interval expected between device keep-alive packets (5 minutes).
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Decoded metadata for a compact wire protocol frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameMeta {
    pub version: u8,
    pub flags: u8,
    pub payload_len: usize,
    pub extension_tag: Option<u8>,
}

impl FrameMeta {
    /// Returns the number of fixed-size blocks required to transmit this frame's payload.
    pub fn transmission_blocks(&self, block_size: usize) -> usize {
        blocks_needed(self.payload_len, block_size)
    }

    /// Returns the optional extension tag as a 0- or 1-byte slice.
    pub fn tag_slice(&self) -> &[u8] {
        optional_tag_bytes(&self.extension_tag)
    }
}

/// Computes a simple 16-bit checksum over a framed message (`[version, flags, payload...]`).
///
/// Returns `0` when the input is shorter than the 2-byte header.
pub fn decode_frame_checksum(raw: &[u8]) -> u16 {
    let (version, rest) = match raw.split_first() {
        Some(pair) => pair,
        None => return 0,
    };
    let (flags, payload) = match rest.split_first() {
        Some(pair) => pair,
        None => return 0,
    };

    let mut acc = u16::from(*version).wrapping_mul(257) ^ u16::from(*flags);
    for &byte in payload {
        acc = acc.wrapping_add(u16::from(byte));
    }
    acc
}

/// Checks whether an optional peer protocol version meets the minimum supported revision.
pub fn has_supported_version(version: Option<u8>) -> bool {
    version.map_or(false, |v| v >= MIN_PROTOCOL_VERSION)
}

/// Views an optional single-byte extension tag as a 0- or 1-byte slice.
pub fn optional_tag_bytes(tag: &Option<u8>) -> &[u8] {
    match tag {
        Some(byte) => core::slice::from_ref(byte),
        None => &[],
    }
}

/// Computes how many fixed-size transmission blocks are required for `payload_len` bytes.
///
/// Returns `0` when `block_size == 0`.
pub fn blocks_needed(payload_len: usize, block_size: usize) -> usize {
    if block_size == 0 {
        return 0;
    }
    (payload_len + block_size - 1) / block_size
}

/// Returns the static nul-terminated readiness status string for C FFI diagnostics.
pub fn ready_status_cstr() -> &'static CStr {
    CStr::from_bytes_with_nul(b"ready\0").expect("static status banner must be nul-terminated")
}

/// Parses an optional route header of the form `"src->dst"` when both endpoints are non-empty.
pub fn parse_route_pair(header: Option<&str>) -> Option<(&str, &str)> {
    if let Some(raw) = header {
        if let Some((src, dst)) = raw.split_once("->") {
            if !src.is_empty() && !dst.is_empty() {
                return Some((src, dst));
            }
        }
    }
    None
}

/// Truncates a UTF-8 device label so its byte length is at most `max_bytes`.
pub fn truncate_device_label(label: &str, max_bytes: usize) -> &str {
    if label.len() <= max_bytes {
        return label;
    }
    let mut idx = max_bytes;
    while idx > 0 && !label.is_char_boundary(idx) {
        idx -= 1;
    }
    &label[..idx]
}

/// Returns `true` when an optional MTU override is absent or within `max_mtu`.
pub fn is_mtu_allowed(mtu: Option<u16>, max_mtu: u16) -> bool {
    mtu.map_or(true, |value| value <= max_mtu)
}

/// Returns the byte length of an optional node name, defaulting to `0`.
pub fn optional_name_len(name: Option<&str>) -> usize {
    name.map_or(0, str::len)
}

/// Checks that consecutive packet sequence numbers do not jump by more than `max_step`.
pub fn has_bounded_seq_steps(seq_numbers: &[u16], max_step: u16) -> bool {
    for pair in seq_numbers.windows(2) {
        if pair[0].abs_diff(pair[1]) > max_step {
            return false;
        }
    }
    true
}

/// Extracts the inner content from a bracketed frame token such as `"[sync]"`.
pub fn unwrap_frame_token(token: &str) -> Option<&str> {
    token
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_handles_short_and_valid_frames() {
        assert_eq!(decode_frame_checksum(&[]), 0);
        assert_eq!(decode_frame_checksum(&[1]), 0);
        assert_eq!(decode_frame_checksum(&[2, 1, 10, 20]), ((2 * 257) ^ 1) + 30);
    }

    #[test]
    fn frame_meta_helpers_delegate_cleanly() {
        let meta = FrameMeta {
            version: 2,
            flags: 0,
            payload_len: 33,
            extension_tag: Some(0x2a),
        };
        assert_eq!(meta.transmission_blocks(16), 3);
        assert_eq!(meta.tag_slice(), &[0x2a]);
    }

    #[test]
    fn version_check_enforces_minimum() {
        assert!(!has_supported_version(None));
        assert!(!has_supported_version(Some(1)));
        assert!(has_supported_version(Some(2)));
        assert!(has_supported_version(Some(5)));
    }

    #[test]
    fn optional_tag_converts_to_slice() {
        assert_eq!(optional_tag_bytes(&None), &[]);
        assert_eq!(optional_tag_bytes(&Some(0x7f)), &[0x7f]);
    }

    #[test]
    fn block_count_rounds_up_safely() {
        assert_eq!(blocks_needed(10, 0), 0);
        assert_eq!(blocks_needed(0, 16), 0);
        assert_eq!(blocks_needed(1, 16), 1);
        assert_eq!(blocks_needed(16, 16), 1);
        assert_eq!(blocks_needed(17, 16), 2);
    }

    #[test]
    fn ready_status_is_expected_cstr() {
        assert_eq!(ready_status_cstr().to_bytes_with_nul(), b"ready\0");
        assert_eq!(HEARTBEAT_TIMEOUT.as_secs(), 300);
    }

    #[test]
    fn route_pair_parses_valid_headers() {
        assert_eq!(parse_route_pair(Some("n1->n2")), Some(("n1", "n2")));
        assert_eq!(parse_route_pair(Some("->n2")), None);
        assert_eq!(parse_route_pair(Some("n1->")), None);
        assert_eq!(parse_route_pair(Some("invalid")), None);
        assert_eq!(parse_route_pair(None), None);
    }

    #[test]
    fn device_label_truncates_utf8_cleanly() {
        assert_eq!(truncate_device_label("sensor", 10), "sensor");
        assert_eq!(truncate_device_label("temp-°C", 6), "temp-");
        assert_eq!(truncate_device_label("temp-°C", 7), "temp-°");
    }

    #[test]
    fn mtu_and_name_helpers_handle_none_and_some() {
        assert!(is_mtu_allowed(None, 1280));
        assert!(is_mtu_allowed(Some(1280), 1280));
        assert!(!is_mtu_allowed(Some(1500), 1280));
        assert_eq!(optional_name_len(None), 0);
        assert_eq!(optional_name_len(Some("edge-01")), 7);
    }

    #[test]
    fn seq_steps_and_frame_tokens_validate() {
        assert!(has_bounded_seq_steps(&[], 4));
        assert!(has_bounded_seq_steps(&[10, 12, 15, 13], 4));
        assert!(!has_bounded_seq_steps(&[10, 16], 4));
        assert_eq!(unwrap_frame_token("[sync]"), Some("sync"));
        assert_eq!(unwrap_frame_token("sync"), None);
    }
}
