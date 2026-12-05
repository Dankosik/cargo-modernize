//@ edition: 2024
//@ msrv: 1.85

use std::future::Future as _; //~ future-prelude
use core::future::IntoFuture as _; //~ future-prelude

use std::pin::Pin;
use std::task::{Context, Poll};

pub struct ReadyOne;

impl std::future::Future for ReadyOne { //~ future-prelude
    type Output = i32;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<i32> {
        Poll::Ready(1)
    }
}

pub fn poll_it(fut: Pin<&mut ReadyOne>, cx: &mut Context<'_>) -> Poll<i32> {
    core::future::Future::poll(fut, cx) //~ future-prelude
}

pub fn accept_into<T: std::future::IntoFuture<Output = i32>>(_v: T) {} //~ future-prelude

pub mod negative_shadowed {
    pub trait Future {}
    use std::future::Future as _;

    pub fn needs_qualified<F: std::future::Future<Output = ()>>(_f: F) {}
}

pub mod negative_shadowed_std {
    mod std {
        pub mod future {
            pub trait Future {}
            pub trait IntoFuture {
                fn marker(&self) {}
            }
            impl IntoFuture for () {}
        }
    }

    use std::future::IntoFuture as _;

    pub struct Local;
    impl std::future::Future for Local {}

    pub fn use_marker() {
        ().marker();
    }
}

#[no_implicit_prelude]
pub mod negative_no_implicit_prelude {
    pub fn accept<F: ::std::future::Future>(_f: F) {}
}
