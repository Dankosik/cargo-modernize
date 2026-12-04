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

pub fn negative_else_if(bypass: bool, opt: &mut Option<i32>) -> Option<i32> {
    if bypass {
        Some(0)
    } else if opt.as_ref().is_some_and(|x| *x > 5) {
        opt.take()
    } else {
        None
    }
}

pub fn negative_capture_receiver(opt: &mut Option<i32>) -> Option<i32> {
    if opt.as_ref().is_some_and(|x| *x > opt.unwrap_or(0)) {
        opt.take()
    } else {
        None
    }
}

pub fn diagnostic_only_method_dispatch(opt: &mut Option<String>) -> Option<String> {
    if opt.as_ref().is_some_and(|x| x.is_empty()) { //~ option-take-if
        opt.take()
    } else {
        None
    }
}
