//@ edition: 2021
unsafe extern "C" { //~ unsafe-extern
    pub fn abs(x: i32) -> i32;
}

unsafe extern "C" {
    pub fn labs(x: i64) -> i64;
}
