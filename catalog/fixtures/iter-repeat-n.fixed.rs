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

fn bump(v: &mut i32) -> usize {
    *v += 1;
    2
}

pub fn negative(
    x: String,
    n: usize,
    n_u32: u32,
    mut val: i32,
) -> (
    Vec<String>,
    Vec<usize>,
    Vec<Token>,
    Vec<u32>,
    Vec<std::collections::HashMap<u8, u8>>,
    Vec<i32>,
    Vec<i32>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
) {
    let a = std::iter::repeat_n(x, 4).collect();
    let b = (0..n).map(|i| i).collect();
    let c = (0..n).map(|_| Token::new()).collect();
    let d = (0u32..4u32).map(|_| 1u32).collect();
    let e = (0..n).map(|_| std::collections::HashMap::new()).collect();
    let f = (0..bump(&mut val)).map(|_| val).collect();
    let g = (0..n).map(|_| -val).collect();
    let h = (0..n_u32).map(|_: u32| 0u8).collect();
    let i = (0..n as i32).map(|_| 0u8).collect();
    let j = (0..n).map(|_| -> u8 { 0 }).collect();
    (a, b, c, d, e, f, g, h, i, j)
}

pub mod shadowed_vec {
    #[derive(Clone)]
    pub struct Vec;
    impl Vec {
        pub fn new() -> Self {
            Self
        }
    }

    pub fn negative_shadowed_vec(n: usize) -> std::vec::Vec<Vec> {
        (0..n).map(|_| Vec::new()).collect()
    }
}
