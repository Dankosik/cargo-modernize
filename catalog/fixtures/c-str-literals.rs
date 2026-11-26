use core::ffi::CStr;

pub fn positive() -> &'static CStr {
    CStr::from_bytes_with_nul(b"hello\0").unwrap() //~ c-str-literals
}

pub fn negative(bytes: &[u8]) -> Option<&CStr> {
    CStr::from_bytes_with_nul(bytes).ok()
}
