//@ msrv: 1.71

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

pub fn positive_let(bh: &RandomState, key: &str) -> u64 {
    let digest = bh.hash_one(&key);
    digest
}

pub fn positive_tail(bh: &RandomState, key: u64) -> u64 {
    bh.hash_one(&key)
}

pub fn positive_ufcs(bh: &RandomState, key: &str) -> u64 {
    return bh.hash_one(&key);
}

pub fn positive_ufcs_mut_ref(bh: &RandomState, key_mut: &mut String) -> u64 {
    let digest = bh.hash_one(&key_mut);
    key_mut.push('!');
    digest
}

pub fn negative_multi_hash(bh: &RandomState, a: &str, b: &str) -> u64 {
    let mut h = bh.build_hasher();
    a.hash(&mut h);
    b.hash(&mut h);
    h.finish()
}

pub fn negative_reuse_hasher(bh: &RandomState, key: &str) -> (u64, u64) {
    let mut h = bh.build_hasher();
    key.hash(&mut h);
    let first = h.finish();
    key.hash(&mut h);
    let second = h.finish();
    (first, second)
}

pub fn negative_comment_and_attr(bh: &RandomState, key: &str) -> (u64, u64) {
    let mut h1 = bh.build_hasher();
    // keep explanation between statements
    key.hash(&mut h1);
    let first = h1.finish();

    let mut h2 = bh.build_hasher();
    #[allow(unused)]
    key.hash(&mut h2);
    let second = h2.finish();
    (first, second)
}
