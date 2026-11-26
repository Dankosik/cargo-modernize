pub fn positive(s: &str) -> (Option<&str>, bool) {
    let a = s.strip_circumfix('[', ']'); //~ strip-circumfix
    let b = s.strip_circumfix('<', '>').is_some(); //~ strip-circumfix
    (a, b)
}

pub fn negative<'a>(a: &'a str, b: &str) -> (Option<&'a str>, bool) {
    let only_prefix = a.strip_prefix('[');
    let different_vars = a.starts_with('<') && b.ends_with('>');
    (only_prefix, different_vars)
}
