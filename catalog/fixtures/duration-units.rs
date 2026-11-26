use std::time::Duration;

pub fn positive() -> (Duration, Duration, Duration) {
    let a = Duration::from_secs(5 * 60); //~ duration-units
    let b = Duration::from_secs(3600); //~ duration-units
    let c = std::time::Duration::from_secs(120u64); //~ duration-units
    (a, b, c)
}

pub fn negative(n: u64) -> (Duration, Duration, Duration) {
    let small = Duration::from_secs(45);
    let non_multiple = Duration::from_secs(90);
    let dynamic = Duration::from_secs(n * 60);
    (small, non_multiple, dynamic)
}
