//@ no-compile
//@ msrv: 1.64

use core::future::ready;
use core::future::{pending, poll_fn};
use futures::{future::{pending as p2, ready as r2}, FutureExt};

pub fn positive() {
    let _a = core::future::pending::<()>();
    let _b = core::future::ready(42);
    let _c = core::future::poll_fn(|_cx| core::task::Poll::Ready(1));
    let _d = ready(1);
    let _e = pending::<()>();
    let _f = poll_fn(|_cx| core::task::Poll::Ready(2));
}

pub mod negative {
    pub fn already_std() {
        let _a = core::future::pending::<()>();
        let _b = std::future::ready(1);
    }
}
