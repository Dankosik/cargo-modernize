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
    atty::is(atty::Stream::Stdout) //~ std-is-terminal
}

pub fn negative() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}
