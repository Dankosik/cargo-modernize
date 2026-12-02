//@ no-compile
//@ msrv: 1.64

use futures::future::ready; //~ std-future-primitives
use futures_util::future::{pending, poll_fn}; //~ std-future-primitives
use futures::{future::{pending as p2, ready as r2}, FutureExt}; //~ std-future-primitives

pub fn positive() {
    let _a = futures::future::pending::<()>(); //~ std-future-primitives
    let _b = futures_util::future::ready(42); //~ std-future-primitives
    let _c = futures::future::poll_fn(|_cx| core::task::Poll::Ready(1)); //~ std-future-primitives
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
