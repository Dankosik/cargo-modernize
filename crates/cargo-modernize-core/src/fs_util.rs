//! Bounded regular-file reading and UTF-8 BOM stripping primitives.

use std::fs;
use std::io::{self, Read as _};
use std::path::Path;
use thiserror::Error;

/// Default maximum file size (`2 MiB`) accepted by bounded workspace scanners.
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Failure returned when reading a file with a strict byte ceiling and regular-file guard.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BoundedReadError {
    /// Target file exceeds `max_bytes`.
    #[error("file exceeds the {max_bytes}-byte limit")]
    TooLarge { max_bytes: usize },

    /// Target file contents are not valid UTF-8.
    #[error("file is not valid UTF-8")]
    NonUtf8,

    /// Target path resolves to a non-regular file (directory, FIFO/named pipe, socket, or device).
    #[error("path is not a regular file")]
    NotRegularFile,

    /// Underlying filesystem I/O failure.
    #[error(transparent)]
    Io(io::Error),
}

/// Reads a regular file up to `max_bytes`, failing closed on oversized or non-regular targets.
///
/// Inspects file metadata before opening so special files such as Unix FIFOs/named pipes are
/// rejected without blocking on `open()`, then re-checks the opened descriptor and bounds
/// streaming reads with `Read::take(max_bytes + 1)`.
pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, BoundedReadError> {
    let pre_meta = fs::metadata(path).map_err(BoundedReadError::Io)?;
    if !pre_meta.file_type().is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    if pre_meta.len() > max_bytes as u64 {
        return Err(BoundedReadError::TooLarge { max_bytes });
    }

    let file = fs::File::open(path).map_err(BoundedReadError::Io)?;
    let open_meta = file.metadata().map_err(BoundedReadError::Io)?;
    if !open_meta.file_type().is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    if open_meta.len() > max_bytes as u64 {
        return Err(BoundedReadError::TooLarge { max_bytes });
    }

    let hint = usize::try_from(open_meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut bytes = Vec::with_capacity(hint.saturating_add(1));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::Io)?;
    if bytes.len() > max_bytes {
        return Err(BoundedReadError::TooLarge { max_bytes });
    }
    Ok(bytes)
}

/// Reads a regular UTF-8 file up to `max_bytes`, failing closed on oversized, non-regular, or
/// invalid UTF-8 targets.
pub fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, BoundedReadError> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| BoundedReadError::NonUtf8)
}

/// Strips a single leading UTF-8 BOM (`\u{FEFF}`) if present without normalizing line endings.
#[must_use]
#[inline]
pub fn strip_utf8_bom(raw: &str) -> &str {
    raw.strip_prefix('\u{FEFF}').unwrap_or(raw)
}

#[cfg(test)]
mod tests {
    use super::{BoundedReadError, read_bounded_bytes, read_bounded_utf8, strip_utf8_bom};
    use std::fs;
    use std::io;

    #[test]
    fn reads_regular_file_at_and_below_limit() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let path = dir.path().join("exact.txt");
        fs::write(&path, "abcd").expect("write file");

        assert_eq!(read_bounded_bytes(&path, 4).expect("exact limit"), b"abcd");
        assert_eq!(read_bounded_utf8(&path, 4).expect("exact utf8"), "abcd");
        assert_eq!(read_bounded_utf8(&path, 16).expect("below limit"), "abcd");

        let err = read_bounded_bytes(&path, 3).expect_err("must reject 4 bytes under limit 3");
        assert!(matches!(err, BoundedReadError::TooLarge { max_bytes: 3 }));
    }

    #[test]
    fn rejects_invalid_utf8_directory_and_missing_file() {
        let dir = tempfile::TempDir::new().expect("temp dir");

        let dir_err = read_bounded_bytes(dir.path(), 64).expect_err("directory must be rejected");
        assert!(matches!(dir_err, BoundedReadError::NotRegularFile));

        let missing = dir.path().join("does-not-exist.rs");
        let io_err = read_bounded_bytes(&missing, 64).expect_err("missing file must return Io");
        match io_err {
            BoundedReadError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
            other => panic!("expected Io(NotFound), got {other:?}"),
        }

        let bin_path = dir.path().join("invalid.bin");
        fs::write(&bin_path, [0xFF, 0xFE, 0x00]).expect("write invalid utf8");
        let utf8_err = read_bounded_utf8(&bin_path, 64).expect_err("invalid utf8 must be rejected");
        assert!(matches!(utf8_err, BoundedReadError::NonUtf8));
    }

    #[test]
    fn strip_utf8_bom_removes_at_most_one_leading_bom() {
        assert_eq!(strip_utf8_bom("\u{FEFF}fn main() {}"), "fn main() {}");
        assert_eq!(strip_utf8_bom("fn main() {}"), "fn main() {}");
        assert_eq!(strip_utf8_bom(""), "");
        assert_eq!(strip_utf8_bom("\u{FEFF}\u{FEFF}a\r\nb"), "\u{FEFF}a\r\nb");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_unix_fifo_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = tempfile::TempDir::new().expect("temp dir");
        let fifo = dir.path().join("pipe.rs");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        let err = read_bounded_bytes(&fifo, 1024).expect_err("FIFO must fail closed");
        assert!(matches!(err, BoundedReadError::NotRegularFile));

        let link = dir.path().join("link-to-pipe.rs");
        symlink(&fifo, &link).expect("create symlink to FIFO");
        let link_err =
            read_bounded_utf8(&link, 1024).expect_err("symlink to FIFO must fail closed");
        assert!(matches!(link_err, BoundedReadError::NotRegularFile));
    }
}
