use core::task::Poll;

pub fn positive(p: Poll<i32>) -> Poll<i32> {
    let v = match p { //~ task-ready
        Poll::Ready(t) => t,
        Poll::Pending => return Poll::Pending,
    };
    Poll::Ready(v + 1)
}

pub fn positive_multi_arm(p: Poll<Option<i32>>) -> Poll<i32> {
    match p { //~ task-ready
        Poll::Ready(Some(v)) => Poll::Ready(v),
        Poll::Ready(None) => Poll::Ready(0),
        Poll::Pending => return Poll::Pending,
    }
}

pub fn positive_stmt(p1: Poll<()>, p2: Poll<()>) -> Poll<()> {
    match p1 { //~ task-ready
        Poll::Pending => return Poll::Pending,
        Poll::Ready(()) => {}
    }
    match p2 { //~ task-ready
        Poll::Pending => return Poll::Pending,
        Poll::Ready(_) => {}
    }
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
