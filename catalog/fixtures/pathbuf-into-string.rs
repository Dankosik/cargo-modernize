//@ msrv: 1.98

use std::ffi::OsString;
use std::path::PathBuf;

pub fn positive(
    p1: PathBuf,
    p2: PathBuf,
    p3: PathBuf,
    p4: PathBuf,
    p5: PathBuf,
) -> (Option<String>, String, String, Result<String, &'static str>, Result<String, PathBuf>) {
    let a = p1.into_os_string().into_string().ok(); //~ pathbuf-into-string
    let b = p2.into_os_string().into_string().unwrap(); //~ pathbuf-into-string
    let c = p3.into_os_string().into_string().expect("utf8"); //~ pathbuf-into-string
    let d = p4.into_os_string().into_string().map_err(|_| "non-utf8"); //~ pathbuf-into-string
    let e = p5.into_os_string().into_string().map_err(PathBuf::from); //~ pathbuf-into-string
    (a, b, c, d, e)
}

pub fn negative_observes_osstring(p1: PathBuf, p2: PathBuf) -> (Result<String, OsString>, Result<String, usize>) {
    let a = match p1.into_os_string().into_string() {
        Ok(s) => Ok(s),
        Err(mut os) => {
            os.push(".invalid");
            Err(os)
        }
    };
    let b = p2.into_os_string().into_string().map_err(|os| os.len());
    (a, b)
}
