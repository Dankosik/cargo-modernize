//@ msrv: 1.74

use std::io::{Error, ErrorKind};

pub fn demo(kind: ErrorKind, msg: &str) -> Vec<Error> {
    let e1 = std::io::Error::new(std::io::ErrorKind::Other, msg); //~ io-error-other
    let e2 = Error::new(ErrorKind::Other, msg.to_owned()); //~ io-error-other

    // Negative cases: other ErrorKind variants, dynamic kind variable, or turbofish
    let neg_not_found = Error::new(ErrorKind::NotFound, msg);
    let neg_dyn = Error::new(kind, msg);
    let neg_turbo = Error::new::<&str>(ErrorKind::Other, msg);
    vec![e1, e2, neg_not_found, neg_dyn, neg_turbo]
}
