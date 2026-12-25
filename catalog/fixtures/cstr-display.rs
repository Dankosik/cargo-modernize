//@ msrv: 1.101

use std::ffi::{CStr, CString, OsStr};
use std::fmt::Write;

const NAME: &CStr = c"app";

pub fn positive(
    c: &CStr,
    cs: CString,
    boxed: Box<CStr>,
    bytes: &[u8],
    buf: &mut String,
) -> (String, String, String, String) {
    let prefix = "arg";
    let a = format!("{} {}", c.to_string_lossy(), cs.to_string_lossy()); //~ cstr-display //~ cstr-display
    let b = format!("{}", c"hello".to_string_lossy()); //~ cstr-display
    let d = format!("{prefix}: {val}", val = cs.as_c_str().to_string_lossy()); //~ cstr-display
    let e = format!("{}", cr#"raw"#.to_string_lossy()); //~ cstr-display
    let _ = writeln!(buf, "{}", c.to_string_lossy()); //~ cstr-display
    let _ = writeln!(buf, "{} {}", NAME.to_string_lossy(), boxed.to_string_lossy()); //~ cstr-display //~ cstr-display
    if let Ok(parsed) = CString::new(bytes) {
        let _ = writeln!(buf, "{}", parsed.to_string_lossy()); //~ cstr-display
    }
    (a, b, d, e)
}

fn escape(s: std::borrow::Cow<'_, str>) -> String {
    s.into_owned()
}

pub fn negative(c: &CStr, os: &OsStr, buf: &mut String) -> (String, String, String, String) {
    let dbg_fmt = format!("{:?}", c.to_string_lossy());
    let mixed_fmt = format!("{0} {0:?}", c.to_string_lossy());
    let wrapped = format!("{}", escape(c.to_string_lossy()));
    let os_fmt = format!("{}", os.to_string_lossy());
    let _ = writeln!(buf, "{:10}", c.to_string_lossy());
    let _ = writeln!(buf, "{:.2}", c.to_string_lossy());
    (dbg_fmt, mixed_fmt, wrapped, os_fmt)
}
