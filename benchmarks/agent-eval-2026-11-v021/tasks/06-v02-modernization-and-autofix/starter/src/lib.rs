use std::collections::hash_map::{DefaultHasher, RandomState};
use std::future::Future;
use std::hash::{BuildHasher, Hash, Hasher};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

/// Decode a UTF-8 wire label from raw bytes.
pub fn decode_label(bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
    std::str::from_utf8(bytes)
}

/// Compute a deterministic 64-bit fingerprint using the standard default hasher.
pub fn deterministic_fingerprint(tag: &str, payload: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    tag.hash(&mut hasher);
    payload.hash(&mut hasher);
    hasher.finish()
}

/// Compute a process-seeded hash value using a `RandomState` builder.
pub fn seeded_hash(state: &RandomState, key: &str) -> u64 {
    state.hash_one(key)
}

/// Split an optional `(header, body)` pair into independent optional components.
pub fn split_optional_pair<A, B>(pair: Option<(A, B)>) -> (Option<A>, Option<B>) {
    match pair {
        Some((a, b)) => (Some(a), Some(b)),
        None => (None, None),
    }
}

/// Consume and sum all elements of a slice, panicking on overflow in all build profiles.
pub fn sum_slice_checked(mut items: &[i64]) -> i64 {
    let mut total = 0_i64;
    while let Some((head, rest)) = items.split_first() {
        items = rest;
        total = total.checked_add(*head).unwrap();
    }
    total
}

/// Collect bytes from the back of a slice in reverse order.
pub fn collect_reversed_bytes(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    while let Some((last, rest)) = data.split_last() {
        data = rest;
        out.push(*last);
    }
    out
}

/// Poll an already-ready future once on the stack without heap allocation.
pub fn poll_once<F: Future>(mut fut: F) -> Option<F::Output> {
    // SAFETY: `fut` is owned by this stack frame and is never moved after pinning.
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.poll(&mut cx) {
        Poll::Ready(val) => Some(val),
        Poll::Pending => None,
    }
}

/// Compute total frame byte capacity, panicking on overflow in all build profiles.
pub fn frame_capacity_bytes(frames: usize, frame_size: usize, header_bytes: usize) -> usize {
    let body = frames.checked_mul(frame_size).unwrap();
    body.checked_add(header_bytes).unwrap()
}

/// Concatenate two sequences of byte slices into a single `Vec<u8>`.
pub fn concat_chunks<'a>(
    first: impl IntoIterator<Item = &'a [u8]>,
    second: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in first.into_iter().chain(second) {
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future;

    #[test]
    fn test_decode_label() {
        assert_eq!(decode_label(b"metrics-v2").unwrap(), "metrics-v2");
        assert!(decode_label(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn test_hashing() {
        let a = deterministic_fingerprint("k", b"payload");
        let b = deterministic_fingerprint("k", b"payload");
        assert_eq!(a, b);
        let state = RandomState::new();
        assert_eq!(seeded_hash(&state, "same"), seeded_hash(&state, "same"));
    }

    #[test]
    fn test_split_optional_pair() {
        assert_eq!(split_optional_pair(Some(("h", 42))), (Some("h"), Some(42)));
        assert_eq!(split_optional_pair::<&str, i32>(None), (None, None));
    }

    #[test]
    fn test_sum_slice_checked() {
        assert_eq!(sum_slice_checked(&[3, 4, 5]), 12);
        assert_eq!(sum_slice_checked(&[-2, 7]), 5);
        assert_eq!(sum_slice_checked(&[]), 0);
    }

    #[test]
    fn test_collect_reversed_bytes() {
        assert_eq!(collect_reversed_bytes(&[1, 2, 3]), vec![3, 2, 1]);
        assert_eq!(collect_reversed_bytes(&[]), Vec::<u8>::new());
    }

    #[test]
    fn test_poll_once() {
        assert_eq!(poll_once(future::ready(99_u32)), Some(99));
        assert_eq!(poll_once(future::pending::<u32>()), None);
    }

    #[test]
    fn test_frame_capacity_bytes() {
        assert_eq!(frame_capacity_bytes(4, 128, 16), 528);
    }

    #[test]
    #[should_panic]
    fn test_frame_capacity_overflow_panics() {
        let _ = frame_capacity_bytes(usize::MAX, 2, 0);
    }

    #[test]
    fn test_concat_chunks() {
        let first = [b"ab".as_slice(), b"cd".as_slice()];
        let second = [b"ef".as_slice()];
        assert_eq!(concat_chunks(first, second), b"abcdef");
    }
}
