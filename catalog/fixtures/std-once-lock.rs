//@ no-compile
//@ msrv: 1.70

use once_cell::sync::OnceCell as SyncOnceCell;
use once_cell::unsync::OnceCell as UnsyncOnceCell;

pub static CONFIG: SyncOnceCell<String> = SyncOnceCell::new(); //~ std-once-lock

pub struct Cache {
    pub local: UnsyncOnceCell<u32>, //~ std-once-lock
}

pub fn inferred() {
    let _inferred = once_cell::unsync::OnceCell::<u32>::new(); //~ std-once-lock
}

// Negative case: std types already in use
pub static STD_LOCK: std::sync::OnceLock<String> = std::sync::OnceLock::new();
pub fn std_cell() {
    let _cell: core::cell::OnceCell<u32> = core::cell::OnceCell::new();
}
