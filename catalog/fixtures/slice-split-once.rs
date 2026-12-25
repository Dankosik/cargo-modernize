//@ msrv: 1.101

pub fn positive_map_forms(s: &[u8]) -> [Option<(&[u8], &[u8])>; 5] {
    let a = s.iter().position(|&b| b == b':').map(|i| (&s[..i], &s[i + 1..])); //~ slice-split-once
    let b = s.iter().rposition(|&b| b == b'/').map(|i| (&s[..i], &s[i + 1..])); //~ slice-split-once
    let c = s.iter().position(|&b| b == b'=').map(|i| (&s[..i], &s[1 + i..])); //~ slice-split-once
    let d = s //~ slice-split-once
        .iter()
        .position(u8::is_ascii_whitespace)
        .map(|mut i| (&s[..i], &s[i + 1_usize..]));
    let e = s.iter().position(|&b| b == b',').map(|(i)| (&s[..i], &s[i + 1..])); //~ slice-split-once
    [a, b, c, d, e]
}

pub fn positive_if_let_forms(s: &[u8]) -> [Option<(&[u8], &[u8])>; 4] {
    let a = if let Some(i) = s.iter().position(|&b| b == b':') { //~ slice-split-once
        Some((&s[..i], &s[i + 1..]))
    } else {
        None
    };
    let b = if let Some(i) = s.iter().rposition(|&b| b == b'/') { //~ slice-split-once
        Some((&s[..i], &s[i + 1..]))
    } else {
        None
    };
    let c = if let (Some(i)) = s.iter().position(|&b| b == b';') { //~ slice-split-once
        Some((&s[..i], &s[i + 1..]))
    } else {
        None
    };
    let d = if let Some((i)) = s.iter().rposition(|&b| b == b'.') { //~ slice-split-once
        Some((&s[..i], &s[i + 1..]))
    } else {
        None
    };
    [a, b, c, d]
}

fn get_slice(s: &[u8]) -> &[u8] {
    s
}

pub fn negative_cases<'a>(
    bypass: bool,
    s: &'a [u8],
    other: &'a [u8],
    mut_buf: &'a mut [u8],
) -> (
    [Option<(&'a [u8], &'a [u8])>; 8],
    Option<(&'a mut [u8], &'a [u8])>,
) {
    let end = s.len();
    let keep_delim = s.iter().position(|&b| b == b':').map(|i| (&s[..i], &s[i..]));
    let inclusive = s.iter().position(|&b| b == b':').map(|i| (&s[..=i], &s[i + 1..]));
    let prefix_start = s.iter().position(|&b| b == b':').map(|i| (&s[1..i], &s[i + 1..]));
    let suffix_end = s.iter().position(|&b| b == b':').map(|i| (&s[..i], &s[i + 1..end]));
    let impure = get_slice(s)
        .iter()
        .position(|&b| b == b':')
        .map(|i| (&get_slice(s)[..i], &get_slice(s)[i + 1..]));
    let else_if_chain = if bypass {
        None
    } else if let Some(i) = s.iter().position(|&b| b == b':') {
        Some((&s[..i], &s[i + 1..]))
    } else {
        None
    };
    let diff_recv = s.iter().position(|&b| b == b':').map(|i| (&s[..i], &other[i + 1..]));
    let typed_param = s
        .iter()
        .position(|&b| b == b':')
        .map(|i: usize| (&s[..i], &s[i + 1..]));
    let mut_slice = s
        .iter()
        .position(|&b| b == b':')
        .map(|i| (&mut mut_buf[..i], &s[i + 1..]));
    (
        [
            keep_delim,
            inclusive,
            prefix_start,
            suffix_end,
            impure,
            else_if_chain,
            diff_recv,
            typed_param,
        ],
        mut_slice,
    )
}

pub mod shadowed {
    pub enum Opt<T> {
        Some(T),
        None,
    }

    use Opt::{None, Some};

    pub fn negative_shadowed(s: &[u8]) -> Opt<(&[u8], &[u8])> {
        if let core::option::Option::Some(i) = s.iter().position(|&b| b == b':') {
            Some((&s[..i], &s[i + 1..]))
        } else {
            None
        }
    }
}

pub fn match_arm_cases(flag: bool, s: &[u8]) -> [Option<(&[u8], &[u8])>; 3] {
    let comma_terminated_non_final = match flag {
        true => if let Some(i) = s.iter().position(|&b| b == b':') { //~ slice-split-once
            Some((&s[..i], &s[i + 1..]))
        } else {
            None
        },
        false => None,
    };
    let commaless_final = match flag {
        false => None,
        true => if let Some(i) = s.iter().position(|&b| b == b':') { //~ slice-split-once
            Some((&s[..i], &s[i + 1..]))
        } else {
            None
        }
    };
    let commaless_non_final = match flag {
        true => if let Some(i) = s.iter().position(|&b| b == b':') {
            Some((&s[..i], &s[i + 1..]))
        } else {
            None
        }
        false => None,
    };
    [comma_terminated_non_final, commaless_final, commaless_non_final]
}

pub struct SliceHolder<'a> {
    pub s: &'a [u8],
}

pub fn negative_pred_captures_receiver<'a>(
    mut s: &'a [u8],
    other: &'a [u8],
) -> [Option<(&'a [u8], &'a [u8])>; 4] {
    let local_map = s
        .iter()
        .position(|&b| {
            if b == b'!' {
                s = other;
            }
            b == b':'
        })
        .map(|i| (&s[..i], &s[i + 1..]));
    let local_if_let = if let Some(i) = s.iter().position(|&b| {
        if b == b'!' {
            s = other;
        }
        b == b':'
    }) {
        Some((&s[..i], &s[i + 1..]))
    } else {
        None
    };
    let mut st = SliceHolder { s };
    let field_map = st
        .s
        .iter()
        .position(|&b| {
            if b == b'!' {
                st.s = other;
            }
            b == b':'
        })
        .map(|i| (&st.s[..i], &st.s[i + 1..]));
    let field_if_let = if let Some(i) = st.s.iter().position(|&b| {
        if b == b'!' {
            st.s = other;
        }
        b == b':'
    }) {
        Some((&st.s[..i], &st.s[i + 1..]))
    } else {
        None
    };
    [local_map, local_if_let, field_map, field_if_let]
}
