//@ no-compile
//@ msrv: 1.85

use std::io;

pub fn positive(err: &io::Error) -> (bool, bool, bool, bool) {
    let a = err.kind() == io::ErrorKind::ReadOnlyFilesystem;
    let b = err.kind() == io::ErrorKind::ArgumentListTooLong;
    let c = err.kind() != io::ErrorKind::CrossesDevices;
    let d = err.kind() == io::ErrorKind::QuotaExceeded;
    (a, b, c, d)
}

pub fn negative(err: &io::Error) -> (bool, bool, bool, bool) {
    let ambiguous = err.raw_os_error() == Some(libc::EPERM);
    let would_block = err.raw_os_error() == Some(libc::EAGAIN);
    let unstable = err.raw_os_error() == Some(libc::EINPROGRESS);
    let sibling_loop = err.raw_os_error() == Some(libc::EBUSY) || err.raw_os_error() == Some(libc::EINTR);
    assert_eq!(err.raw_os_error(), Some(libc::EROFS));
    match Err::<(), &io::Error>(err) {
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINTR) => {}
        _ => {}
    }
    (ambiguous, would_block, unstable, sibling_loop)
}
