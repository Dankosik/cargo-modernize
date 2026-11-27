//@ no-compile

use std::io::IsTerminal; //~ std-is-terminal

pub fn positive() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout()) //~ std-is-terminal
}

pub fn positive_is_terminal_crate() -> (bool, bool) {
    let via_use = std::io::stdout().is_terminal();
    let via_ufcs = std::io::IsTerminal::is_terminal(&std::io::stdout()); //~ std-is-terminal
    (via_use, via_ufcs)
}

pub fn negative() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}
