pub fn positive(opt: &mut Option<Vec<i32>>) -> &mut Vec<i32> {
    opt.get_or_insert_with(Default::default) //~ option-get-or-insert-default
}

pub fn negative(opt: &mut Option<Vec<i32>>) -> &mut Vec<i32> {
    opt.get_or_insert_with(|| Vec::with_capacity(8))
}
