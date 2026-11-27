use std::path::Path;

pub fn positive(p: &str) -> std::io::Result<bool> {
    Path::new(p).try_exists() //~ fs-exists
}

pub fn negative(p: &Path, s: &str) -> (std::io::Result<bool>, std::io::Result<bool>) {
    (p.try_exists(), Path::new::<str>(s).try_exists())
}
