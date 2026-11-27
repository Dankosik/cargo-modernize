//@ msrv: 1.74

use std::io::{Error, ErrorKind};

pub fn demo(kind: ErrorKind, msg: &str) -> Vec<Error> {
    let e1 = std::io::Error::other(msg);
    let e2 = Error::other(msg.to_owned());

    // Negative cases: other ErrorKind variants or dynamic kind variable
    let neg_not_found = Error::new(ErrorKind::NotFound, msg);
    let neg_dyn = Error::new(kind, msg);
    vec![e1, e2, neg_not_found, neg_dyn]
}
