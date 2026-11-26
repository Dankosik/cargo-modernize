#[cfg(true)] //~ cfg-boolean-literals
pub fn always_on() {}

#[cfg(false)] //~ cfg-boolean-literals
pub fn always_off() {}

#[cfg(all(unix, target_pointer_width = "64"))]
pub fn negative() {}
