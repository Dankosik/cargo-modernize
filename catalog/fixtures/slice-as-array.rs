pub fn positive<'a>(bytes: &'a [u8], mut_bytes: &'a mut [u8]) -> (Option<&'a [u8; 4]>, Option<&'a mut [u8; 4]>) {
    let a = <&[u8; 4]>::try_from(bytes).ok(); //~ slice-as-array
    let b = <&mut [u8; 4]>::try_from(mut_bytes).ok(); //~ slice-as-array
    (a, b)
}

pub fn negative(bytes: &[u8]) -> Result<&[u8; 4], core::array::TryFromSliceError> {
    <&[u8; 4]>::try_from(bytes)
}
