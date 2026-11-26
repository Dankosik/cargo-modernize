use std::cell::Cell;

fn bump(x: usize) -> usize {
    x + 1
}

pub fn positive(c: &Cell<usize>, v: usize) {
    c.set(c.get() + 1); //~ cell-update
    c.set(bump(c.get())); //~ cell-update
    c.set(c.get() + v); //~ cell-update
}

pub fn negative(a: &Cell<usize>, b: &Cell<usize>, opt: Option<usize>) -> Option<()> {
    a.set(b.get() + 1);
    a.set(42);
    a.set(a.get() + opt?);
    Some(())
}
