pub fn positive(v: &mut Vec<i32>) -> Option<i32> {
    if v.last().is_some_and(|x| *x > 0) { //~ vec-pop-if
        v.pop()
    } else {
        None
    }
}

pub fn negative(v: &mut Vec<i32>) -> Option<i32> {
    v.pop_if(|x| *x > 0)
}
