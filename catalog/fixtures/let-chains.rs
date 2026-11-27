//@ edition: 2024
//@ msrv: 1.88

use std::sync::Mutex;

pub fn demo(a: Option<i32>, b: Option<i32>, flag: bool, or_flag: bool) {
    if let Some(x) = a { //~ let-chains
        if x > 0 {
            let _ = x;
        }
    }

    if let Some(x) = a { //~ let-chains
        if let Some(y) = b {
            let _ = x + y;
        }
    }

    if let Some(x) = a { //~ let-chains
        if flag || or_flag {
            let _ = x;
        }
    }

    if flag { //~ let-chains
        if let Some(x) = a {
            let _ = x;
        }
    }
}

pub fn negative_cases(
    a: Option<i32>,
    b: Option<i32>,
    flag: bool,
    other: bool,
    mu: &Mutex<Option<i32>>,
) {
    // Else branch present on inner `if`
    if let Some(x) = a {
        if x > 0 {
            let _ = x;
        } else {
            let _ = x - 1;
        }
    }

    // Else branch present on outer `if`
    if let Some(x) = a {
        if let Some(y) = b {
            let _ = x + y;
        }
    } else {
        let _ = b;
    }

    // Plain nested boolean `if` without `let` (not `let-chains`)
    if flag {
        if other {
            let _ = a;
        }
    }

    // Intermediate statement before inner `if let`
    if flag {
        let _note = 1;
        if let Some(x) = a {
            let _ = x;
        }
    }

    // Lock guard in outer boolean condition: collapsing would keep MutexGuard alive across inner lock!
    if mu.lock().unwrap().is_some() {
        if let Ok(guard) = mu.try_lock() {
            let _ = *guard;
        }
    }
}
