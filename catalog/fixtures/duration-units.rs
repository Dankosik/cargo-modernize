use std::time::Duration;

pub fn positive() -> (Duration, Duration, Duration, Duration) {
    let a = Duration::from_secs(5 * 60); //~ duration-units
    let b = Duration::from_secs(3600); //~ duration-units
    let c = std::time::Duration::from_secs(120u64); //~ duration-units
    let d = Duration::from_secs(60 << 2_u8); //~ duration-units
    (a, b, c, d)
}

pub fn negative(n: u64) -> (Duration, Duration, Duration, Duration, Duration, Duration) {
    let small = Duration::from_secs(45);
    let non_multiple = Duration::from_secs(90);
    let dynamic = Duration::from_secs(n * 60);
    let wrapped_zero = Duration::from_secs(3600 << 60);
    let composite_add = Duration::from_secs(4 * 86_400 + 6 * 3_600 + 59 * 60);
    let composite_sub = Duration::from_secs(24 * 3_600 - 60);
    (small, non_multiple, dynamic, wrapped_zero, composite_add, composite_sub)
}
