use std::cell::Cell;

fn bump(x: usize) -> usize {
    x + 1
}

pub fn positive(c: &Cell<usize>) {
    c.set(c.get() + 1); //~ cell-update
    c.set(bump(c.get())); //~ cell-update
}

pub fn negative(a: &Cell<usize>, b: &Cell<usize>) {
    a.set(b.get() + 1);
    a.set(42);
}
