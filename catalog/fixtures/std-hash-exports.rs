//@ msrv: 1.76

use std::collections::hash_map::DefaultHasher; //~ std-hash-exports
use std::collections::hash_map::{DefaultHasher as H, RandomState}; //~ std-hash-exports

pub fn positive() -> (DefaultHasher, H, RandomState, std::collections::hash_map::RandomState) { //~ std-hash-exports
    (
        DefaultHasher::new(),
        H::new(),
        RandomState::new(),
        std::collections::hash_map::RandomState::new(), //~ std-hash-exports
    )
}

pub mod negative {
    use std::collections::hash_map::{DefaultHasher, HashMap};
    use std::hash::RandomState;

    pub fn demo() -> (DefaultHasher, HashMap<u8, u8>, RandomState) {
        (DefaultHasher::new(), HashMap::new(), RandomState::new())
    }
}
