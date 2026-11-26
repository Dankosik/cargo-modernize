use std::cell::Cell;

thread_local! {
    static COUNTER: Cell<usize> = const { Cell::new(0) };
}

fn next_id(x: usize) -> usize {
    x + 1
}

pub fn positive() {
    COUNTER.update(next_id); //~ local-key-cell-update
}

pub fn negative() -> usize {
    COUNTER.with(|c| c.get())
}
