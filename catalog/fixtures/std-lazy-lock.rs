//@ no-compile
use once_cell::sync::Lazy;
use std::sync::LazyLock;

static OLD: Lazy<String> = Lazy::new(|| String::from("ok")); //~ std-lazy-lock
static MODERN: LazyLock<String> = LazyLock::new(|| String::from("ok"));
