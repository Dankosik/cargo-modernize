#[cfg(all())] //~ cfg-boolean-literals
pub fn always_on() {}

#[cfg(any())] //~ cfg-boolean-literals
pub fn always_off() {}

#[cfg(all(unix, target_pointer_width = "64"))]
pub fn negative() {}
