pub fn positive(opt: &mut Option<i32>) -> Option<i32> {
    opt.take_if(|x| *x > 5)
}

pub fn negative(opt: &mut Option<i32>) -> Option<i32> {
    opt.take_if(|x| *x > 5)
}
