pub fn positive(v: &mut Vec<i32>) -> Option<i32> {
    v.pop_if(|x| *x > 0)
}

pub fn negative(v: &mut Vec<i32>) -> Option<i32> {
    v.pop_if(|x| *x > 0)
}
