use core::task::Poll;

pub fn positive(p: Poll<i32>) -> Poll<i32> {
    let v = std::task::ready!(p);
    Poll::Ready(v + 1)
}

pub fn positive_multi_arm(p: Poll<Option<i32>>) -> Poll<i32> {
    match std::task::ready!(p) {
        Some(v) => Poll::Ready(v),
        None => Poll::Ready(0),
    }
}

pub fn positive_stmt(p1: Poll<()>, p2: Poll<()>) -> Poll<()> {
    std::task::ready!(p1);
    std::task::ready!(p2);
    Poll::Ready(())
}

pub fn negative(p: Poll<i32>) -> i32 {
    match p {
        Poll::Ready(t) => t,
        Poll::Pending => 0,
    }
}

pub fn negative_ref(p: &Poll<i32>) -> Poll<i32> {
    let v = match &*p {
        Poll::Ready(t) => *t,
        Poll::Pending => return Poll::Pending,
    };
    Poll::Ready(v)
}

pub mod custom_poll {
    pub enum Poll<T> {
        Ready(T),
        Pending,
    }

    pub fn negative_shadowed_poll(p: Poll<i32>) -> Poll<i32> {
        let v = match p {
            Poll::Ready(t) => t,
            Poll::Pending => return Poll::Pending,
        };
        Poll::Ready(v + 1)
    }
}

pub mod shadowed_pending_value {
    use core::task::Poll;

    #[allow(non_upper_case_globals)]
    const Pending: Poll<u8> = Poll::Ready(7);

    pub fn negative_shadowed_return_const(p: Poll<u8>) -> Poll<u8> {
        let x = match p {
            Poll::Ready(x) => x,
            Poll::Pending => return Pending,
        };
        Poll::Ready(x)
    }
}
