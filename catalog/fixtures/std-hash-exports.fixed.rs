//@ msrv: 1.76

use std::hash::DefaultHasher;
use std::hash::{DefaultHasher as H, RandomState};

pub fn positive() -> (DefaultHasher, H, RandomState, std::hash::RandomState) {
    (
        DefaultHasher::new(),
        H::new(),
        RandomState::new(),
        std::hash::RandomState::new(),
    )
}

pub mod negative {
    use std::collections::hash_map::{DefaultHasher, HashMap};
    use std::hash::RandomState;

    pub fn demo() -> (DefaultHasher, HashMap<u8, u8>, RandomState) {
        (DefaultHasher::new(), HashMap::new(), RandomState::new())
    }
}
