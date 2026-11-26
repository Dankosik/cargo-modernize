pub fn positive<'a>(s: &'a str, owned: &'a String) -> (&'a str, &'a str, &'a str, &'a str, &'a str) {
    let a = s.trim_prefix("0x"); //~ trim-affix
    let b = s.trim_suffix(".rs"); //~ trim-affix
    let c = owned.trim_prefix("pre_"); //~ trim-affix
    let d = s.trim_suffix("_suf"); //~ trim-affix
    let e = s.trim_prefix('/');
    (a, b, c, d, e)
}

pub fn negative<'a>(s: &'a str, fallback: &'a str) -> (&'a str, &'a str, &'a str) {
    let a = s.strip_prefix("0x").unwrap_or(fallback);
    let b = s.trim_start_matches('0');
    let c = if let Some(rest) = s.strip_prefix('/') {
        rest
    } else {
        fallback
    };
    (a, b, c)
}
