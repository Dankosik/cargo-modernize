//@ no-compile
//@ msrv: 1.89

use fs2::FileExt; //~ std-fs-file-lock
use fd_lock::RwLock as FdRwLock;

mod local {
    pub trait FileExt {
        fn lock_exclusive(&self) {}
    }
    pub struct RwLock;
    impl RwLock {
        pub fn new(_f: i32) -> Self {
            Self
        }
    }
}

pub fn demo(f: std::fs::File) {
    let _ = f.lock_exclusive();
    let _ = fs2::FileExt::try_lock_shared(&f); //~ std-fs-file-lock
    let _l = FdRwLock::new(f); //~ std-fs-file-lock

    // Negative cases: std::fs::File::lock() or unrelated local RwLock / trait
    let _neg = local::RwLock::new(1);
}

pub mod non_locking_fs2 {
    use fs2::FileExt;

    pub fn allocate_only(f: &std::fs::File) {
        let _ = f.allocate(1024);
    }
}
