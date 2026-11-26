pub fn positive(opt: Option<&str>, res: Result<&str, ()>) -> (usize, usize, usize, usize) {
    let a = opt.map(|s| s.len()).unwrap_or_default(); //~ map-or-default
    let b = res.map(str::len).unwrap_or_default(); //~ map-or-default
    let c = opt.map_or_else(Default::default, str::len); //~ map-or-default
    let d = res.map_or_else(|_| Default::default(), str::len); //~ map-or-default
    (a, b, c, d)
}

pub fn negative(opt: Option<&str>) -> (usize, usize, usize) {
    let a = opt.map(|s| s.len()).unwrap_or(1);
    let b = opt.map_or_else(|| 1, str::len);
    let c = opt.map_or_else(|| -> usize { Default::default() }, str::len);
    (a, b, c)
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
