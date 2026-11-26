use core::ffi::CStr;

pub fn positive() -> &'static CStr {
    c"hello" //~ c-str-literals
}

pub fn negative(bytes: &[u8]) -> Option<&CStr> {
    CStr::from_bytes_with_nul(bytes).ok()
}
