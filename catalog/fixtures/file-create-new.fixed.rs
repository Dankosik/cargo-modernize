//@ msrv: 1.77

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

pub fn demo(path: &Path) -> io::Result<(File, File, File, File, File, File)> {
    let f1 = std::fs::File::create_new(path)?;
    let f2 = std::fs::File::create_new(path)?;
    let f3 = std::fs::File::create_new(path)?;

    // Negative cases: `.truncate(true)`, `.append(true)`, or explicit turbofish on `.open`
    let neg_trunc = OpenOptions::new().write(true).truncate(true).open(path)?;
    let neg_append = OpenOptions::new()
        .write(true)
        .append(true)
        .create_new(true)
        .open(path)?;
    let neg_turbo = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open::<&Path>(path)?;
    Ok((f1, f2, f3, neg_trunc, neg_append, neg_turbo))
}
