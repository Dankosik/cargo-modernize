use core::task::Poll;

pub fn positive(p: Poll<i32>) -> Poll<i32> {
    let v = std::task::ready!(p);
    Poll::Ready(v + 1)
}

pub fn negative(p: Poll<i32>) -> i32 {
    match p {
        Poll::Ready(t) => t,
        Poll::Pending => 0,
    }
}
