//@ no-compile
//@ msrv: 1.100

use scopeguard::guard;

fn cleanup(_fd: i32) {}

mod local {
    pub fn guard(_fd: i32, _f: impl FnOnce(i32)) {}
}

pub fn demo(fd: i32) {
    let _g1 = scopeguard::guard(fd, |x| cleanup(x)); //~ drop-guard
    let _g2 = guard(fd, cleanup); //~ drop-guard
    scopeguard::defer! { //~ drop-guard
        cleanup(fd);
    }

    // Negative cases: panic/unwind-specific scopeguard helpers or unrelated `guard`
    let _neg_unwind = scopeguard::guard_on_unwind(fd, |x| cleanup(x));
    scopeguard::defer_on_success! {
        cleanup(fd);
    }
    local::guard(fd, cleanup);
}
