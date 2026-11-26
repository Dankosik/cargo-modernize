pub fn positive(opt: &mut Option<i32>) -> Option<i32> {
    if opt.as_ref().is_some_and(|x| *x > 5) { //~ option-take-if
        opt.take()
    } else {
        None
    }
}

pub fn positive_fn_item(opt: &mut Option<String>) -> Option<String> {
    if opt.as_ref().is_some_and(String::is_empty) { //~ option-take-if
        opt.take()
    } else {
        None
    }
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
