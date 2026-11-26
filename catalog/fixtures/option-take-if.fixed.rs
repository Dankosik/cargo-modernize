pub fn positive(opt: &mut Option<i32>) -> Option<i32> {
    opt.take_if(|x| *x > 5)
}

pub fn positive_fn_item(opt: &mut Option<String>) -> Option<String> {
    opt.take_if(|x| String::is_empty(x))
}

pub fn negative(opt: &mut Option<i32>) -> (Option<i32>, Option<i32>) {
    let already = opt.take_if(|x| *x > 5);
    let ref_pat = if opt.as_ref().is_some_and(|&x| x > 5) {
        opt.take()
    } else {
        None
    };
    (already, ref_pat)
}
