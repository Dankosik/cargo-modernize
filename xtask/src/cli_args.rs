use std::path::PathBuf;

pub(crate) struct ArgCursor<'a> {
    args: &'a [String],
    idx: usize,
}

impl<'a> ArgCursor<'a> {
    pub(crate) const fn new(args: &'a [String]) -> Self {
        Self { args, idx: 0 }
    }

    pub(crate) fn next_arg(&mut self) -> Option<&'a str> {
        let arg = self.args.get(self.idx)?;
        self.idx += 1;
        Some(arg.as_str())
    }

    pub(crate) fn next_value(&mut self, flag: &str, expected: &str) -> Result<&'a str, String> {
        self.next_arg()
            .ok_or_else(|| format!("{flag} requires {expected}"))
    }

    pub(crate) fn next_path(&mut self, flag: &str) -> Result<PathBuf, String> {
        self.next_value(flag, "a <PATH>").map(PathBuf::from)
    }
}
