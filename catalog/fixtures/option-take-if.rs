pub fn positive(opt: &mut Option<i32>) -> Option<i32> {
    if opt.as_ref().is_some_and(|x| *x > 5) { //~ option-take-if
        opt.take()
    } else {
        None
    }
}

pub fn negative(opt: &mut Option<i32>) -> Option<i32> {
    opt.take_if(|x| *x > 5)
}
