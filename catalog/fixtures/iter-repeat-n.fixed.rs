pub fn positive(x: String, n: usize) -> (Vec<String>, Vec<u8>, Vec<Result<String, ()>>) {
    let a = std::iter::repeat_n(x, 4).collect(); //~ iter-repeat-n
    let b = std::iter::repeat_n(0u8, n).collect(); //~ iter-repeat-n
    let c = std::iter::repeat_n(Ok::<_, ()>(String::new()), 4).collect(); //~ iter-repeat-n
    (a, b, c)
}

#[derive(Clone)]
pub struct Token;
impl Token {
    pub fn new() -> Self {
        Self
    }
}

pub fn negative(x: String, n: usize) -> (Vec<String>, Vec<usize>, Vec<Token>, Vec<u32>) {
    let a = std::iter::repeat_n(x, 4).collect();
    let b = (0..n).map(|i| i).collect();
    let c = (0..n).map(|_| Token::new()).collect();
    let d = (0u32..4u32).map(|_| 1u32).collect();
    (a, b, c, d)
}
