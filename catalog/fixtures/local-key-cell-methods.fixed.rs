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
    ITEMS.set(vec![val]);
    let _raw_move = ITEMS.with_borrow(move |r#type| r#type.len());

    // Negative cases: multiple operations, dropped comments, or closure body depends on cell binding in `.set`
    let _neg_multi = ITEMS.with(|s| {
        let len = s.borrow().len();
        s.borrow_mut().push(val);
        len
    });
    let _neg_comment = COUNTER.with(|c| {
        // keep this comment
        c.get()
    });
    let _neg_borrow_comment = ITEMS.with(|s| s.borrow(/* keep comment */).len());
    COUNTER.with(|c| c.set(c.get() + 1));
    let _ = (_g, _t, _r, _len, _raw_move, _neg_multi, _neg_comment, _neg_borrow_comment);
}
