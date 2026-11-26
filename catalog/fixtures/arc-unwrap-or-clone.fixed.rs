use std::sync::Arc;

pub fn positive(a: Arc<String>) -> String {
    Arc::unwrap_or_clone(a) //~ arc-unwrap-or-clone
}

pub fn negative(a: Arc<String>) -> String {
    Arc::unwrap_or_clone(a)
}
