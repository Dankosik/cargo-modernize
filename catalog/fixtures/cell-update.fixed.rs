use std::cell::Cell;

fn bump(x: usize) -> usize {
    x + 1
}

pub fn positive(c: &Cell<usize>) {
    c.update(|v| v + 1); //~ cell-update
    c.update(bump); //~ cell-update
}

pub fn negative(a: &Cell<usize>, b: &Cell<usize>) {
    a.set(b.get() + 1);
    a.set(42);
}
