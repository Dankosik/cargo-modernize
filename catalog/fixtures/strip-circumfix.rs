pub fn positive(s: &str, flag: bool) -> (Option<&str>, bool, bool, bool) {
    let a = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')); //~ strip-circumfix
    let b = s.starts_with('<') && s.ends_with('>'); //~ strip-circumfix
    let c = s.len() > 4 && s.starts_with("{{") && s.ends_with("}}"); //~ strip-circumfix
    let d = flag || (s.len() > 4 && s.starts_with("{{") && s.ends_with("}}")); //~ strip-circumfix
    (a, b, c, d)
}

pub fn positive_try_chain(s: &str) -> Option<&str> {
    s.strip_prefix('[').map(|x| x)?.strip_suffix(']') // not matched
}

pub fn positive_direct_try_tail(s: &str) -> Option<&str> {
    s.strip_prefix('[')?.strip_suffix(']') //~ strip-circumfix
}

pub fn negative<'a>(a: &'a str, b: &str, flag: bool) -> (Option<&'a str>, bool, bool, bool, bool) {
    let only_prefix = a.strip_prefix('[');
    let different_vars = a.starts_with('<') && b.ends_with('>');
    let overlapping_char = a.starts_with('"') && a.ends_with('"');
    let overlapping_str = a.starts_with("ab") && a.ends_with("ba");
    let explicit_parens = (flag && a.starts_with('<')) && a.ends_with('>');
    (only_prefix, different_vars, overlapping_char, overlapping_str, explicit_parens)
}

pub fn negative_non_propagating_try(s: &str) -> Option<&str> {
    let fallback = s.strip_prefix('[')?.strip_suffix(']').unwrap_or("");
    Some(fallback)
}

pub fn negative_escaping_try_in_lazy_suffix<'a>(s: &'a str, suffix: Option<char>) -> Option<&'a str> {
    s.strip_prefix('[').and_then(|inner| inner.strip_suffix(suffix?))
}
