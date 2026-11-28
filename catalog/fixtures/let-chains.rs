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

    if let Some(x) = a { //~ let-chains
        if (x == 1) || (x == 2) {
            let _ = x;
        }
    }

    if let Some(x) = a && flag { //~ let-chains
        if let Some(y) = b {
            let _ = x + y;
        }
    }

    if let _f = || true { //~ let-chains
        if let Some(y) = b {
            let _ = y;
        }
    }

    let mut iter = [1, 2, 0, 3].into_iter();
    while let Some(x) = iter.next() { //~ let-chains
        if x == 0 {
            break;
        }
        let _ = x;
    }
}

pub fn negative_cases(
    a: Option<i32>,
    b: Option<i32>,
    flag: bool,
    other: bool,
    mu: &Mutex<Option<i32>>,
    opt_mu: Option<&Mutex<Option<i32>>>,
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

    // 3-level chain with lock guard in middle boolean condition: collapsing would deadlock!
    if let Some(m) = opt_mu {
        if m.lock().unwrap().is_some() {
            if let Some(v) = m.lock().unwrap().take() {
                let _ = v;
            }
        }
    }

    // Comment inside outer `if` block before inner `if`: must not drop user comment
    if let Some(x) = a {
        // keep this explanation
        if x > 0 {
            let _ = x;
        }
    }

    // Comment between outer condition and `{`: must not drop user comment
    if let Some(x) = a // keep this outer comment
    {
        if let Some(y) = b {
            let _ = x + y;
        }
    }

    // Labeled break targeting outer loop must not fold into inner `while let`
    'outer: loop {
        let mut iter = [1, 0].into_iter();
        while let Some(x) = iter.next() {
            if x == 0 {
                break 'outer;
            }
            let _ = x;
        }
        break;
    }
}
