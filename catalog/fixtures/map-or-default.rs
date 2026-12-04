pub fn positive(opt: Option<&str>, res: Result<&str, ()>) -> (usize, usize, usize, usize) {
    let a = opt.map(|s| s.len()).unwrap_or_default(); //~ map-or-default
    let b = res.map(str::len).unwrap_or_default(); //~ map-or-default
    let c = opt.map_or_else(Default::default, str::len); //~ map-or-default
    let d = res.map_or_else(|_| Default::default(), str::len); //~ map-or-default
    (a, b, c, d)
}

pub fn positive_extended<'a>(opt: Option<&'a str>) -> (usize, String, Vec<u8>, &'a str, &'a [u8], Vec<u8>) {
    let a = opt.map_or_else(usize::default, str::len); //~ map-or-default
    let b = opt.map_or_else(String::new, str::to_owned); //~ map-or-default
    let c = opt.map_or_else(Vec::new, |s| s.as_bytes().to_vec()); //~ map-or-default
    let d = opt.map_or("", |s| s); //~ map-or-default
    let e: &[u8] = opt.map_or(&[], str::as_bytes); //~ map-or-default
    let f = opt.map(|s| s.as_bytes().to_vec()).unwrap_or_else(Vec::new); //~ map-or-default
    (a, b, c, d, e, f)
}

pub struct Custom;
impl Custom {
    pub fn new() -> Self {
        Self
    }
}

pub fn negative(opt: Option<&str>) -> (usize, usize, usize, usize, Custom, &str) {
    let a = opt.map(|s| s.len()).unwrap_or(1);
    let b = opt.map_or_else(|| 1, str::len);
    let c = opt.map_or_else(|| -> usize { Default::default() }, str::len);
    let d = opt.map_or(0, str::len);
    let e = opt.map_or_else(Custom::new, |_| Custom);
    let f = opt.map_or(" ", |s| s);
    (a, b, c, d, e, f)
}

pub struct AsyncMaybe<T>(pub Option<T>);
impl<T> AsyncMaybe<T> {
    pub async fn map_or_else<U, D, F>(self, default: D, f: F) -> U
    where
        D: core::ops::AsyncFnOnce() -> U,
        F: core::ops::AsyncFnOnce(T) -> U,
    {
        match self.0 {
            Some(v) => f(v).await,
            None => default().await,
        }
    }
}

pub async fn negative_async(opt: AsyncMaybe<usize>) -> usize {
    opt.map_or_else(async || Default::default(), async |x| x).await
}
