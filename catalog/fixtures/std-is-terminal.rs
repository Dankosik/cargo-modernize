//@ no-compile

use atty::{Stream, is};
use is_terminal::IsTerminal; //~ std-is-terminal

pub fn positive() -> (bool, bool) {
    let a = atty::is(atty::Stream::Stdout); //~ std-is-terminal
    let b = is(Stream::Stderr); //~ std-is-terminal
    (a, b)
}

pub fn positive_is_terminal_crate() -> (bool, bool) {
    let via_use = std::io::stdout().is_terminal();
    let via_ufcs = is_terminal::IsTerminal::is_terminal(&std::io::stdout()); //~ std-is-terminal
    (via_use, via_ufcs)
}

pub fn negative() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}
