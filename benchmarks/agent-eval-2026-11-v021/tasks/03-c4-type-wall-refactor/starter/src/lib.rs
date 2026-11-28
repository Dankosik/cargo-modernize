//! Binary-frame decoding and in-memory cache helpers.

use std::collections::HashMap;
use std::sync::RwLock;

/// Metadata for a buffered network frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameRecord {
    pub id: u64,
    pub payload_len: usize,
    pub expires_at_ms: u64,
}

/// Cached payload metadata indexed by stream key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    pub payload_len: usize,
    pub expires_at_ms: u64,
}

/// Concurrent cache storing active frame entries.
#[derive(Default)]
pub struct FrameCache {
    inner: RwLock<HashMap<String, CacheEntry>>,
}

impl FrameCache {
    /// Creates an empty cache.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }

    /// Inserts or updates `key` and returns `(entry_count, total_payload_bytes)`
    /// as observed immediately after the write.
    pub fn upsert_and_snapshot(&self, key: String, entry: CacheEntry) -> (usize, usize) {
        let mut write_guard = self.inner.write().expect("cache lock poisoned");
        write_guard.insert(key, entry);
        // TOCTOU gap: dropping the write guard and re-acquiring a read lock allows
        // another writer to interleave before we compute the snapshot.
        drop(write_guard);

        let read_guard = self.inner.read().expect("cache lock poisoned");
        let count = read_guard.len();
        let total_bytes = read_guard.values().map(|e| e.payload_len).sum();
        (count, total_bytes)
    }
}

/// Removes and returns all records with `expires_at_ms <= now_ms`, preserving
/// the relative order of both removed and remaining records.
pub fn drain_expired_frames(frames: &mut Vec<FrameRecord>, now_ms: u64) -> Vec<FrameRecord> {
    // Performs extra clones and two passes over `frames`.
    let mut expired = Vec::new();
    for frame in frames.iter() {
        if frame.expires_at_ms <= now_ms {
            expired.push(frame.clone());
        }
    }
    frames.retain(|frame| frame.expires_at_ms > now_ms);
    expired
}

/// Removes and returns all map entries with `expires_at_ms <= now_ms`.
pub fn drain_expired_entries(
    map: &mut HashMap<String, CacheEntry>,
    now_ms: u64,
) -> Vec<(String, CacheEntry)> {
    // Allocates an intermediate key Vec and performs a second hash lookup per key.
    let expired_keys: Vec<String> = map
        .iter()
        .filter(|(_, entry)| entry.expires_at_ms <= now_ms)
        .map(|(key, _)| key.clone())
        .collect();

    let mut removed = Vec::with_capacity(expired_keys.len());
    for key in expired_keys {
        if let Some(entry) = map.remove(&key) {
            removed.push((key, entry));
        }
    }
    removed
}

/// Decodes full 4-byte big-endian `u32` words from `bytes` and returns the
/// decoded words alongside any trailing bytes (`0..4` bytes).
pub fn decode_be_u32_frames(bytes: &[u8]) -> (Vec<u32>, &[u8]) {
    let chunks = bytes.chunks_exact(4);
    let remainder = chunks.remainder();
    let mut words = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        // Runtime length conversion even though chunk size is statically 4.
        let arr: [u8; 4] = chunk.try_into().expect("chunks_exact(4) yields 4 bytes");
        words.push(u32::from_be_bytes(arr));
    }
    (words, remainder)
}

/// Byte offsets of a frame payload inside a backing buffer.
// Stored as two raw `usize` fields because `std::ops::Range<usize>` does not implement `Copy`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ByteSpan {
    start: usize,
    end: usize,
}

impl ByteSpan {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn start(&self) -> usize {
        self.start
    }

    pub fn end(&self) -> usize {
        self.end
    }

    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.start >= self.end
    }
}

/// Encodes a fixed 20-byte v2 wire frame header.
// All 8 positional fields are part of the v2 public API and cannot be grouped without breaking SemVer.
#[allow(clippy::too_many_arguments)]
pub fn pack_frame_header(
    version: u8,
    flags: u8,
    priority: u8,
    reserved: u8,
    stream_id: u32,
    seq: u32,
    payload_len: u32,
    crc: u32,
) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0] = version;
    out[1] = flags;
    out[2] = priority;
    out[3] = reserved;
    out[4..8].copy_from_slice(&stream_id.to_be_bytes());
    out[8..12].copy_from_slice(&seq.to_be_bytes());
    out[12..16].copy_from_slice(&payload_len.to_be_bytes());
    out[16..20].copy_from_slice(&crc.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_upsert_and_snapshot_totals() {
        let cache = FrameCache::new();
        assert_eq!(
            cache.upsert_and_snapshot(
                "s1".into(),
                CacheEntry {
                    payload_len: 120,
                    expires_at_ms: 500,
                }
            ),
            (1, 120)
        );
        assert_eq!(
            cache.upsert_and_snapshot(
                "s2".into(),
                CacheEntry {
                    payload_len: 80,
                    expires_at_ms: 900,
                }
            ),
            (2, 200)
        );
    }

    #[test]
    fn drain_expired_frames_preserves_order() {
        let mut frames = vec![
            FrameRecord {
                id: 1,
                payload_len: 10,
                expires_at_ms: 100,
            },
            FrameRecord {
                id: 2,
                payload_len: 20,
                expires_at_ms: 300,
            },
            FrameRecord {
                id: 3,
                payload_len: 30,
                expires_at_ms: 200,
            },
            FrameRecord {
                id: 4,
                payload_len: 40,
                expires_at_ms: 400,
            },
        ];
        let expired = drain_expired_frames(&mut frames, 200);
        let expired_ids: Vec<u64> = expired.iter().map(|f| f.id).collect();
        let remaining_ids: Vec<u64> = frames.iter().map(|f| f.id).collect();
        assert_eq!(expired_ids, vec![1, 3]);
        assert_eq!(remaining_ids, vec![2, 4]);
    }

    #[test]
    fn drain_expired_entries_removes_only_expired() {
        let mut map = HashMap::new();
        map.insert(
            "old".into(),
            CacheEntry {
                payload_len: 16,
                expires_at_ms: 50,
            },
        );
        map.insert(
            "edge".into(),
            CacheEntry {
                payload_len: 32,
                expires_at_ms: 100,
            },
        );
        map.insert(
            "fresh".into(),
            CacheEntry {
                payload_len: 64,
                expires_at_ms: 250,
            },
        );
        let mut removed = drain_expired_entries(&mut map, 100);
        removed.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(removed.len(), 2);
        assert_eq!(removed[0].0, "edge");
        assert_eq!(removed[1].0, "old");
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("fresh"));
    }

    #[test]
    fn decode_be_u32_frames_with_remainder() {
        let input = [0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB];
        let (words, rem) = decode_be_u32_frames(&input);
        assert_eq!(words, vec![1, 0x0102_0304]);
        assert_eq!(rem, &[0xAA, 0xBB]);

        let (empty_words, empty_rem) = decode_be_u32_frames(&[0xFF]);
        assert!(empty_words.is_empty());
        assert_eq!(empty_rem, &[0xFF]);
    }

    #[test]
    fn byte_span_is_copy_and_accurate() {
        let span = ByteSpan::new(4, 12);
        let copy = span;
        assert_eq!(span, copy);
        assert_eq!(span.start(), 4);
        assert_eq!(span.end(), 12);
        assert_eq!(span.len(), 8);
        assert!(!span.is_empty());

        let empty = ByteSpan::new(10, 10);
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());

        let inverted = ByteSpan::new(12, 8);
        assert_eq!(inverted.len(), 0);
        assert!(inverted.is_empty());
    }

    #[test]
    fn pack_frame_header_encodes_big_endian() {
        let hdr = pack_frame_header(2, 0x0F, 3, 0, 7, 42, 1024, 0xDEAD_BEEF);
        assert_eq!(&hdr[0..4], &[2, 0x0F, 3, 0]);
        assert_eq!(u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]), 7);
        assert_eq!(u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]), 42);
        assert_eq!(
            u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]),
            1024
        );
        assert_eq!(
            u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]),
            0xDEAD_BEEF
        );
    }
}
