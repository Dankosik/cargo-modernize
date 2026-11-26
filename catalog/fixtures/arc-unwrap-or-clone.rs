use std::sync::Arc;

pub fn positive(a: Arc<String>) -> String {
    Arc::try_unwrap(a).unwrap_or_else(|x| (*x).clone()) //~ arc-unwrap-or-clone
}

pub fn negative(a: Arc<String>) -> String {
    Arc::unwrap_or_clone(a)
}
