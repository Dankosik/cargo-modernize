//@ msrv: 1.77

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

pub fn demo(path: &Path) -> io::Result<(File, File, File, File)> {
    let f1 = std::fs::File::create_new(path)?;
    let f2 = std::fs::File::create_new(path)?;

    // Negative cases: extra `.read(true)` or `.truncate(true)` flag
    let neg_read = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?;
    let neg_trunc = OpenOptions::new().write(true).truncate(true).open(path)?;
    Ok((f1, f2, neg_read, neg_trunc))
}
