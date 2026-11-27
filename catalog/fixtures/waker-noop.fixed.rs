//@ no-compile
//@ msrv: 1.85

use core::task::Waker;
use futures_task::noop_waker_ref;

mod local {
    pub fn noop_waker_ref() {}
}

pub const CONST_WAKER: &'static Waker = core::task::Waker::noop();

pub fn positive() -> (&'static Waker, Waker) {
    let r = core::task::Waker::noop();
    let owned = core::task::Waker::noop().clone();
    (r, owned)
}

pub fn negative() -> &'static Waker {
    local::noop_waker_ref();
    Waker::noop()
}
