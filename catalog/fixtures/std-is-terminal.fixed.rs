//@ no-compile

use atty::{Stream, is};
use std::io::IsTerminal; //~ std-is-terminal

pub fn positive() -> (bool, bool) {
    let a = std::io::IsTerminal::is_terminal(&std::io::stdout()); //~ std-is-terminal
    let b = std::io::IsTerminal::is_terminal(&std::io::stderr()); //~ std-is-terminal
    (a, b)
}

pub fn positive_is_terminal_crate() -> (bool, bool) {
    let via_use = std::io::stdout().is_terminal();
    let via_ufcs = std::io::IsTerminal::is_terminal(&std::io::stdout()); //~ std-is-terminal
    (via_use, via_ufcs)
}

pub fn negative() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}
