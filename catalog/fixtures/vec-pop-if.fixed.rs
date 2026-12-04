pub fn positive(v: &mut Vec<i32>) -> Option<i32> {
    v.pop_if(|x| *x > 0)
}

pub fn positive_fn_item(v: &mut Vec<String>) -> Option<String> {
    v.pop_if(|x| String::is_empty(&*x))
}

pub fn negative(v: &mut Vec<i32>) -> (Option<i32>, Option<i32>) {
    let already = v.pop_if(|x| *x > 0);
    let ref_pat = if v.last().is_some_and(|&x| x > 0) {
        v.pop()
    } else {
        None
    };
    (already, ref_pat)
}

pub fn negative_else_if(bypass: bool, v: &mut Vec<i32>) -> Option<i32> {
    if bypass {
        Some(0)
    } else if v.last().is_some_and(|x| *x > 0) {
        v.pop()
    } else {
        None
    }
}
