//@ no-compile
//@ msrv: 1.99

use std::fs::File;
use std::path::Path;

mod local {
    pub fn set_file_times(_p: &std::path::Path) {}
}

pub fn positive(file: &File, path: &Path, t: filetime::FileTime) {
    let _ = filetime::set_file_handle_times(file, Some(t), Some(t)); //~ std-fs-set-times
    let _ = filetime::set_file_times(path, t, t); //~ std-fs-set-times
    let _ = filetime::set_file_mtime(path, t); //~ std-fs-set-times
    let _ = filetime::set_file_atime(path, t); //~ std-fs-set-times
    let _ = filetime::set_symlink_file_times(path, t, t); //~ std-fs-set-times
}

pub fn negative(path: &Path, meta: &std::fs::Metadata) {
    let _ft = filetime::FileTime::from_last_modification_time(meta);
    local::set_file_times(path);
}
