use core::ffi::CStr;

pub fn positive() -> (&'static CStr, &'static CStr, &'static CStr) {
    let a = CStr::from_bytes_with_nul(b"hello\0").unwrap(); //~ c-str-literals
    let b = CStr::from_bytes_with_nul(b"static_msg\0").expect("valid cstr"); //~ c-str-literals
    let c = CStr::from_bytes_with_nul(b"\xff\x80\0").unwrap(); //~ c-str-literals
    (a, b, c)
}

fn dynamic_msg() -> &'static str {
    "side-effecting expect message"
}

pub fn negative_dynamic_expect() -> &'static CStr {
    CStr::from_bytes_with_nul(b"hello\0").expect(dynamic_msg())
}

pub fn negative(bytes: &[u8]) -> (Option<&CStr>, Option<&'static CStr>, Option<&'static CStr>) {
    let dyn_cstr = CStr::from_bytes_with_nul(bytes).ok();
    let interior_nul = CStr::from_bytes_with_nul(b"a\x00b\0").ok();
    let escaped_backslash = CStr::from_bytes_with_nul(b"foo\\0").ok();
    (dyn_cstr, interior_nul, escaped_backslash)
}

pub fn negative_unwrap_edge_cases() -> (&'static CStr, &'static CStr) {
    let a = CStr::from_bytes_with_nul(b"a\x00b\0").unwrap();
    let b = CStr::from_bytes_with_nul(b"foo\\0").unwrap();
    (a, b)
}

pub const UNCHECKED_CONST: &CStr = unsafe { CStr::from_bytes_with_nul_unchecked(b"unchecked\0") }; //~ c-str-literals

/// # Safety
/// Caller assumes nothing.
pub unsafe fn inside_unsafe_fn() -> &'static CStr {
    unsafe { CStr::from_bytes_with_nul_unchecked(b"raw_unchecked\0") } //~ c-str-literals
}

pub fn negative_unchecked() {
    let _neg_unchecked = unsafe { CStr::from_bytes_with_nul_unchecked(b"a\x00b\0") };
}
