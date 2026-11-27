//@ no-compile
//@ msrv: 1.87

use os_pipe::pipe;

mod local {
    pub fn pipe() -> (i32, i32) {
        (0, 1)
    }
}

pub fn demo() {
    let _p1 = os_pipe::pipe(); //~ std-io-pipe
    let _p2 = pipe(); //~ std-io-pipe

    // Negative cases: std::io::pipe or unrelated local `pipe()`
    let _neg_std = std::io::pipe();
    let _neg_local = local::pipe();
}
