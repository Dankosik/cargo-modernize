//@ msrv: 1.87

pub const HI: &str = match core::str::from_utf8(b"hi") { //~ str-from-utf8
    Ok(s) => s,
    Err(_) => "",
};

pub fn positive<'a>(
    bytes: &'a [u8],
    mut_bytes1: &'a mut [u8],
    mut_bytes2: &'a mut [u8],
) -> (
    Result<&'a str, std::str::Utf8Error>,
    Result<&'a mut str, std::str::Utf8Error>,
    &'a str,
    &'a mut str,
) {
    let a = std::str::from_utf8(bytes); //~ str-from-utf8
    let b = std::str::from_utf8_mut(mut_bytes1); //~ str-from-utf8
    let c = unsafe { core::str::from_utf8_unchecked(bytes) }; //~ str-from-utf8
    let d = unsafe { std::str::from_utf8_unchecked_mut(mut_bytes2) }; //~ str-from-utf8
    (a, b, c, d)
}

pub fn negative_already_inherent(bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
    str::from_utf8(bytes)
}

pub mod shadowed_str {
    pub mod str {
        pub fn from_utf8(_b: &[u8]) -> &'static str {
            "shadowed"
        }
    }

    pub fn negative_shadowed(bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
        let _ = str::from_utf8(bytes);
        std::str::from_utf8(bytes)
    }
}

pub mod shadowed_core {
    mod core {
        pub mod str {
            pub const fn from_utf8(_b: &[u8]) -> Result<&'static ::core::primitive::str, ()> {
                Ok("fixture")
            }
        }
    }

    pub const fn negative_shadowed_core() -> usize {
        match core::str::from_utf8(b"x") {
            Ok(s) => s.len(),
            Err(()) => 0,
        }
    }
}
