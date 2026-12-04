//@ target: custom-build
use std::io::Write;

fn main() {
    println!("cargo::rerun-if-changed=src/lib.rs"); //~ build-script-cargo-directives
    println!("cargo::rustc-cfg=has_feature"); //~ build-script-cargo-directives
    let mut out = std::io::stdout();
    let _ = writeln!(out, "cargo::rerun-if-changed=foo.rs"); //~ build-script-cargo-directives
    // Already modern syntax and non-stdout writer (negative twins):
    println!("cargo::rerun-if-changed=build.rs");
    println!("not a cargo directive");
    let mut stdout = Vec::<u8>::new();
    let _ = writeln!(stdout, "cargo:rerun-if-changed=not_stdout.rs");
    shadowed_macro::run();
}

mod shadowed_macro {
    macro_rules! println {
        ($($t:tt)*) => {};
    }
    pub fn run() {
        println!("cargo:rerun-if-changed=shadowed.rs");
    }
}
