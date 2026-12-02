//@ no-compile
//@ msrv: 1.85

use std::io;

pub fn positive(err: &io::Error) -> (bool, bool, bool, bool) {
    let a = err.raw_os_error() == Some(libc::EROFS); //~ io-error-kind-more
    let b = Some(libc::E2BIG) == err.raw_os_error(); //~ io-error-kind-more
    let c = err.raw_os_error() != Some(libc::EXDEV); //~ io-error-kind-more
    let d = matches!(err.raw_os_error(), Some(libc::EDQUOT)); //~ io-error-kind-more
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
