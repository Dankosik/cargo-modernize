//@ no-compile
cfg_if::cfg_if! { //~ cfg-select
    if #[cfg(unix)] {
        pub fn platform() -> u8 { 1 }
    } else {
        pub fn platform() -> u8 { 0 }
    }
}

pub fn negative() -> u8 {
    if cfg!(unix) { 1 } else { 0 }
}
