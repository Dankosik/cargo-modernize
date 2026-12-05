pub const U64_SIZE: usize = core::mem::size_of::<u64>(); //~ size-of-prelude

pub fn positive() -> (usize, usize) {
    let a = std::mem::size_of::<u64>(); //~ size-of-prelude
    let b = core::mem::align_of::<u64>(); //~ size-of-prelude
    (a, b)
}

pub fn negative() -> usize {
    size_of::<u64>()
}

pub fn negative_local_param_shadow(size_of: usize) -> usize {
    size_of + std::mem::size_of::<u64>()
}

pub mod negative_shadowed_std {
    mod std {
        pub mod mem {
            pub const fn size_of<T>() -> usize {
                777
            }
        }
    }

    pub const fn observed() -> usize {
        std::mem::size_of::<u8>()
    }
}

#[no_implicit_prelude]
pub mod negative_no_implicit_prelude {
    pub fn check() -> usize {
        ::std::mem::size_of::<u64>()
    }
}
