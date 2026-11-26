pub fn positive(s: &str) -> (&str, &str) {
    let a = s.strip_prefix("0x").unwrap_or(s); //~ trim-affix
    let b = s.strip_suffix(".rs").unwrap_or(s); //~ trim-affix
    (a, b)
}

pub fn negative<'a>(s: &'a str, fallback: &'a str) -> (&'a str, &'a str) {
    let a = s.strip_prefix("0x").unwrap_or(fallback);
    let b = s.trim_start_matches('0');
    (a, b)
}
