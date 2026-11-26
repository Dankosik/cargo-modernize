mod atty {
    pub enum Stream {
        Stdout,
        Stderr,
        Stdin,
    }
    pub fn is(_: Stream) -> bool {
        false
    }
}

pub fn positive() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout()) //~ std-is-terminal
}

pub fn negative() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}
