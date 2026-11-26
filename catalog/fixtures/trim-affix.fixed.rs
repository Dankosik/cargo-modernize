pub fn positive(s: &str) -> (&str, &str) {
    let a = s.trim_prefix("0x"); //~ trim-affix
    let b = s.trim_suffix(".rs"); //~ trim-affix
    (a, b)
}

pub fn negative<'a>(s: &'a str, fallback: &'a str) -> (&'a str, &'a str) {
    let a = s.strip_prefix("0x").unwrap_or(fallback);
    let b = s.trim_start_matches('0');
    (a, b)
}
