//@ no-compile
//@ msrv: 1.85

use core::task::Waker;
use futures_task::noop_waker_ref;

mod local {
    pub fn noop_waker_ref() {}
}

pub const CONST_WAKER: &'static Waker = futures_task::noop_waker_ref(); //~ waker-noop

pub fn positive() -> (&'static Waker, Waker) {
    let r = noop_waker_ref(); //~ waker-noop
    let owned = futures::task::noop_waker(); //~ waker-noop
    (r, owned)
}

pub fn negative() -> &'static Waker {
    local::noop_waker_ref();
    Waker::noop()
}
