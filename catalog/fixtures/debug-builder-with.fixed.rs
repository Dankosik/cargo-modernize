//@ msrv: 1.101

use core::fmt::{self, from_fn};

pub struct Record {
    a: u32,
    b: u32,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field_with("a", |f| write!(f, "{:#x}", self.a))
            .field_with("b", |f| write!(f, "{:#x}", self.b))
            .finish()
    }
}

pub fn positive_builders(f: &mut fmt::Formatter<'_>, x: u32) -> fmt::Result {
    f.debug_tuple("Pair")
        .field_with(|f| write!(f, "{x:#x}"))
        .finish()?;
    f.debug_list()
        .entry_with(|f| write!(f, "{x:#x}"))
        .finish()?;
    f.debug_set()
        .entry_with(|f| write!(f, "{x:#x}"))
        .finish()?;
    f.debug_map()
        .key_with(|f| f.write_str("k"))
        .value_with(|f| write!(f, "{x}"))
        .finish()
}

fn fmt_custom(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("custom")
}

pub fn negative_builders(f: &mut fmt::Formatter<'_>, val: u32) -> fmt::Result {
    let mut wrapped = from_fn(|f| write!(f, "{val}"));
    f.debug_struct("Plain")
        .field("val", &val)
        .field("mut_ref", &mut fmt::from_fn(|f| write!(f, "{val}")))
        .field("var", &wrapped)
        .field(
            "turbo",
            &fmt::from_fn::<fn(&mut fmt::Formatter<'_>) -> fmt::Result>(fmt_custom),
        )
        .finish()?;
    let _ = &mut wrapped;
    f.debug_map()
        .entry(&"k", &fmt::from_fn(|f| write!(f, "{val}")))
        .finish()
}

pub fn negative_local_shadow(f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let from_fn = |n: u32| n + 1;
    f.debug_struct("LocalShadow")
        .field("a", &from_fn(41))
        .finish()
}

pub mod shadowed {
    use core::fmt;

    fn from_fn<F>(_: F) -> &'static str {
        "shadowed"
    }

    pub fn format_shadowed(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shadowed")
            .field(
                "x",
                &from_fn(|_: &mut fmt::Formatter<'_>| Ok::<(), fmt::Error>(())),
            )
            .finish()
    }
}
