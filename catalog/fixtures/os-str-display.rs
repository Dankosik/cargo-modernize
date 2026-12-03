//@ msrv: 1.87

use std::ffi::{CStr, OsStr};
use std::fmt::Write;
use std::path::Path;

pub fn positive(os: &OsStr, path: &Path, buf: &mut String) -> (String, String) {
    let prefix = "arg";
    let a = format!("{} {}", os.to_string_lossy(), path.to_string_lossy()); //~ os-str-display //~ os-str-display
    let b = format!("{prefix}: {val}", val = os.to_string_lossy()); //~ os-str-display
    let _ = writeln!(buf, "{}", os.to_string_lossy()); //~ os-str-display
    (a, b)
}

fn escape(s: std::borrow::Cow<'_, str>) -> String {
    s.into_owned()
}

pub fn negative(os: &OsStr, c: &CStr, buf: &mut String) -> (String, String, String, String) {
    let dbg_fmt = format!("{:?}", os.to_string_lossy());
    let mixed_fmt = format!("{0} {0:?}", os.to_string_lossy());
    let wrapped = format!("{}", escape(os.to_string_lossy()));
    let cstr_fmt = format!("{}", c.to_string_lossy());
    // Width/precision format specifiers can render differently on Windows unpaired surrogates (`Wtf8::fmt`).
    let _ = writeln!(buf, "{:10}", os.to_string_lossy());
    let _ = writeln!(buf, "{:.2}", os.to_string_lossy());
    (dbg_fmt, mixed_fmt, wrapped, cstr_fmt)
}
