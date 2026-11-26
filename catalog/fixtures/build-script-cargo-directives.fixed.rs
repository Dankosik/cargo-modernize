//@ target: custom-build
fn main() {
    println!("cargo::rerun-if-changed=src/lib.rs"); //~ build-script-cargo-directives
    println!("cargo::rustc-cfg=has_feature"); //~ build-script-cargo-directives
    // Already modern syntax (negative twin):
    println!("cargo::rerun-if-changed=build.rs");
    println!("not a cargo directive");
}
