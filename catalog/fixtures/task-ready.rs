use core::task::Poll;

pub fn positive(p: Poll<i32>) -> Poll<i32> {
    let v = match p { //~ task-ready
        Poll::Ready(t) => t,
        Poll::Pending => return Poll::Pending,
    };
    Poll::Ready(v + 1)
}

pub fn negative(p: Poll<i32>) -> i32 {
    match p {
        Poll::Ready(t) => t,
        Poll::Pending => 0,
    }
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
