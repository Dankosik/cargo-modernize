use std::path::Path;

pub fn positive(p: &Path) -> bool {
    p.as_os_str().is_empty() //~ path-is-empty
}

pub fn negative(p: &Path) -> usize {
    p.as_os_str().len()
}
