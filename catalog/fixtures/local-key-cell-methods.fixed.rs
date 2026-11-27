//@ msrv: 1.73

use std::cell::{Cell, RefCell};

thread_local! {
    static COUNTER: Cell<u32> = const { Cell::new(0) };
    static ITEMS: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
}

pub fn demo(next: u32, val: u32) {
    let _g = COUNTER.get();
    let _t = COUNTER.take();
    COUNTER.set(next);
    let _r = COUNTER.replace(next);
    let _len = ITEMS.with_borrow(|s| s.len());
    ITEMS.with_borrow_mut(|s| s.push(val));

    // Negative cases: multiple operations or closure body depends on cell binding in `.set`
    let _neg_multi = ITEMS.with(|s| {
        let len = s.borrow().len();
        s.borrow_mut().push(val);
        len
    });
    COUNTER.with(|c| c.set(c.get() + 1));
    let _ = (_g, _t, _r, _len, _neg_multi);
}
