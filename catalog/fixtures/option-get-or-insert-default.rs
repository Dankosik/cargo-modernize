pub fn positive(opt: &mut Option<Vec<i32>>, opt2: &mut Option<Vec<i32>>, opt3: &mut Option<String>, opt4: &mut Option<String>) {
    let _ = opt.get_or_insert_with(Default::default); //~ option-get-or-insert-default
    let _ = opt2.get_or_insert_with(Vec::default); //~ option-get-or-insert-default
    let _ = opt3.get_or_insert_with(String::new); //~ option-get-or-insert-default
    let _ = opt4.get_or_insert_with(|| String::new()); //~ option-get-or-insert-default
}

pub fn negative(opt: &mut Option<Vec<i32>>) -> &mut Vec<i32> {
    opt.get_or_insert_with(|| Vec::with_capacity(8))
}
