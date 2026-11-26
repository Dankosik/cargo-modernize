pub fn positive<'a>(s: &'a str, owned: &'a String) -> (&'a str, &'a str, &'a str, &'a str, &'a str) {
    let a = s.strip_prefix("0x").unwrap_or(s); //~ trim-affix
    let b = s.strip_suffix(".rs").unwrap_or(s); //~ trim-affix
    let c = owned.strip_prefix("pre_").unwrap_or(owned.as_str()); //~ trim-affix
    let d = s.strip_suffix("_suf").unwrap_or_else(|| s); //~ trim-affix
    let e = if let Some(rest) = s.strip_prefix('/') { //~ trim-affix
        rest
    } else {
        s
    };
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
