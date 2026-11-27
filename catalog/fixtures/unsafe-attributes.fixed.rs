//@ edition: 2021
//@ msrv: 1.82

#[unsafe(no_mangle)]
pub extern "C" fn exported_sym() {}

#[unsafe(export_name = "custom_exported_sym")]
pub extern "C" fn named_sym() {}

#[cfg_attr(target_os = "linux", unsafe(link_section = ".rodata"))]
pub static SECTION_DATA: [u8; 4] = [1, 2, 3, 4];

#[cfg_attr(all(), unsafe(no_mangle))]
pub extern "C" fn cfg_sym() {}

#[cfg_attr(all(), inline, unsafe(export_name = "cfg_named_sym"))]
pub extern "C" fn cfg_named_sym() {}

// Negative cases: already unsafe-wrapped or unrelated attributes
#[unsafe(no_mangle)]
pub extern "C" fn already_unsafe_sym() {}

#[cfg_attr(all(), unsafe(no_mangle))]
pub extern "C" fn cfg_already_unsafe_sym() {}

#[inline]
#[allow(unused)]
pub fn normal_fn() {}
