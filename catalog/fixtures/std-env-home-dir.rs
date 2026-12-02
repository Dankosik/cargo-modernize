//@ no-compile
//@ msrv: 1.87

use home::home_dir; //~ std-env-home-dir
use std::path::PathBuf;

pub mod mixed {
    use home::{cargo_home, home_dir}; //~ std-env-home-dir

    pub fn use_both() {
        let _ = (home_dir(), cargo_home());
    }
}

pub fn positive_qualified() -> Option<PathBuf> {
    home::home_dir() //~ std-env-home-dir
}

pub fn positive_imported() -> Option<PathBuf> {
    home_dir()
}

pub fn positive_stale_inner_allow() -> Option<PathBuf> {
    #![allow(deprecated)] //~ std-env-home-dir
    std::env::home_dir()
}

#[allow(deprecated)] //~ std-env-home-dir
pub fn positive_stale_outer_allow() -> Option<PathBuf> {
    std::env::home_dir()
}

pub fn negative_other_helpers() {
    let _ = home::cargo_home();
    let _ = home::rustup_home();
    let _ = home::env::home_dir_with_env(&());
    let _ = std::env::home_dir();
}

#[allow(deprecated)]
pub fn negative_other_call_under_allow() -> Option<PathBuf> {
    let _ = other_deprecated_fn();
    std::env::home_dir()
}
