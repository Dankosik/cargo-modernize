pub fn positive(buf: Vec<u8>) -> String {
    String::from_utf8_lossy(&buf).into_owned() //~ from-utf8-lossy-owned
}

pub fn positive_as_slice(buf: Vec<u8>) -> String {
    String::from_utf8_lossy(buf.as_slice()).into_owned() //~ from-utf8-lossy-owned
}

pub struct Bytes(Vec<u8>);
impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl Bytes {
    pub fn to_bytes(&self) -> Bytes {
        Bytes(self.0.clone())
    }
    pub fn freeze(self) -> Bytes {
        self
    }
}

pub enum Output {
    Captured { stdout: Vec<u8> },
    Empty,
}

pub fn positive_destructured(out: Output) -> String {
    match out {
        Output::Captured { stdout } => String::from_utf8_lossy(&stdout).into_owned(), //~ from-utf8-lossy-owned
        Output::Empty => String::new(),
    }
}

pub struct Response {
    pub body: Bytes,
}
impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub fn negative_non_vec_bytes(raw: Bytes, other: &Bytes, resp: &Response) -> (String, String, String, String, String, String) {
    let a = String::from_utf8_lossy(&raw).into_owned();
    let collected = other.to_bytes();
    let b = String::from_utf8_lossy(&collected).into_owned();
    let frozen = raw.freeze();
    let c = String::from_utf8_lossy(&frozen).into_owned();
    let mut stack_buf = [0u8; 12];
    stack_buf[0] = b'H';
    let d = String::from_utf8_lossy(&stack_buf).into_owned();
    let from_borrowed_field = String::from_utf8_lossy(&resp.body).into_owned();
    let be = 42u64.to_be_bytes();
    let e = String::from_utf8_lossy(&be).into_owned();
    (a, b, c, d, from_borrowed_field, e)
}

pub fn positive_self_shadow(buf: Vec<u8>) -> usize {
    let buf = String::from_utf8_lossy(&buf).into_owned(); //~ from-utf8-lossy-owned
    buf.len()
}

const CONST_ARR: [u8; 4] = *b"test";
static STATIC_ARR: [u8; 4] = *b"test";

pub struct CmdOutput {
    pub stdout: Vec<u8>,
}

pub fn positive_field_tail(o: CmdOutput) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned() //~ from-utf8-lossy-owned
}

pub fn negative_liveness_and_consts(
    buf: Vec<u8>,
    buf2: Vec<u8>,
    buf3: Vec<u8>,
    buf4: Vec<u8>,
    o: CmdOutput,
    cond: bool,
) -> (Vec<String>, String, usize, String, usize, String, String, String, usize, String, String) {
    let mut out = Vec::new();
    for _ in 0..2 {
        out.push(String::from_utf8_lossy(&buf).into_owned());
    }
    let outer_if = if cond {
        String::from_utf8_lossy(&buf2).into_owned()
    } else {
        String::new()
    };
    let outer_len = buf2.len();
    let (same_stmt, same_len) = (String::from_utf8_lossy(&buf3).into_owned(), buf3.len());
    let f = || String::from_utf8_lossy(&buf4).into_owned();
    let (c1, c2) = (f(), f());
    let field_s = String::from_utf8_lossy(&o.stdout).into_owned();
    let field_len = o.stdout.len();
    let from_const = String::from_utf8_lossy(&CONST_ARR).into_owned();
    let from_static = String::from_utf8_lossy(&STATIC_ARR).into_owned();
    (out, outer_if, outer_len, same_stmt, same_len, c1, c2, field_s, field_len, from_const, from_static)
}

pub fn negative(slice: &[u8], buf: Vec<u8>) -> (std::borrow::Cow<'_, str>, String, String, String, Vec<u8>) {
    let cow = String::from_utf8_lossy(slice);
    let borrowed_owned = String::from_utf8_lossy(slice).into_owned();
    let subslice = String::from_utf8_lossy(&buf[..1]).into_owned();
    let reused = String::from_utf8_lossy(&buf).into_owned();
    (cow, borrowed_owned, subslice, reused, buf)
}

pub fn negative_move_analysis_edges(
    buf_borrow: Vec<u8>,
    buf_if_let: Vec<u8>,
    buf_guard_outer: Vec<u8>,
    opt_guard_arm: Option<Vec<u8>>,
    items: Vec<CmdOutput>,
    opt_item: Option<CmdOutput>,
    tag: u8,
) -> (usize, usize, usize, usize, usize) {
    let view = &buf_borrow;
    let s1 = String::from_utf8_lossy(&buf_borrow).into_owned();
    let n1 = s1.len() + view.len();

    let n2 = if let Some(buf_if_let) = Some(String::from_utf8_lossy(&buf_if_let).into_owned()) {
        buf_if_let.len()
    } else {
        buf_if_let.len()
    };

    let n3 = match tag {
        1 if !String::from_utf8_lossy(&buf_guard_outer).into_owned().is_empty() => 1,
        _ => buf_guard_outer.len(),
    };

    let n4 = match opt_guard_arm {
        Some(b) if !String::from_utf8_lossy(&b).into_owned().is_empty() => 1,
        _ => 0,
    };

    let mut n5 = 0;
    for item in &items {
        n5 += String::from_utf8_lossy(&item.stdout).into_owned().len();
    }
    if let Some(item) = &opt_item {
        n5 += String::from_utf8_lossy(&item.stdout).into_owned().len();
    }

    (n1, n2, n3, n4, n5)
}

pub fn positive_scalar_query_and_sibling_ref(pair: (Vec<u8>, Vec<u8>)) -> (usize, String, usize) {
    let (ref first, second) = pair;
    let len_before = second.len();
    let owned = String::from_utf8_lossy(&second).into_owned(); //~ from-utf8-lossy-owned
    (first.len(), owned, len_before)
}

pub fn negative_borrow_aliases_and_borrowed_patterns(
    buf_closure: Vec<u8>,
    buf_async: Vec<u8>,
    buf_trans: Vec<u8>,
    buf_trim: Vec<u8>,
    buf_split: Vec<u8>,
    buf_assign: Vec<u8>,
    buf_let_ref: Vec<u8>,
    opt_buf: Option<Vec<u8>>,
    opt_buf_ref: &Option<Vec<u8>>,
    vecs: Vec<Vec<u8>>,
    vecs_slice: &[Vec<u8>],
    items_slice: &[CmdOutput],
    opt_item_ref: &Option<CmdOutput>,
) -> usize {
    let mut total = 0;

    let get_len = || buf_closure.len();
    total += String::from_utf8_lossy(&buf_closure).into_owned().len() + get_len();

    let fut = async { buf_async.len() };
    total += String::from_utf8_lossy(&buf_async).into_owned().len();
    drop(fut);

    let slice = &buf_trans[..];
    let sub = &slice[1..];
    total += String::from_utf8_lossy(&buf_trans).into_owned().len() + sub.len();

    let trimmed = buf_trim.trim_ascii();
    total += String::from_utf8_lossy(&buf_trim).into_owned().len() + trimmed.len();

    let (head, _) = buf_split.split_at(0);
    total += String::from_utf8_lossy(&buf_split).into_owned().len() + head.len();

    let mut assigned: &[u8] = &[];
    assigned = &buf_assign;
    total += String::from_utf8_lossy(&buf_assign).into_owned().len() + assigned.len();

    let ref borrowed_local = buf_let_ref;
    total += String::from_utf8_lossy(&borrowed_local).into_owned().len();

    if let Some(ref b) = opt_buf {
        total += String::from_utf8_lossy(&b).into_owned().len();
    }
    if let Some(b) = opt_buf.as_ref() {
        total += String::from_utf8_lossy(&b).into_owned().len();
    }
    if let Some(b) = &opt_buf {
        total += String::from_utf8_lossy(&b).into_owned().len();
    }
    if let Some(b) = opt_buf_ref {
        total += String::from_utf8_lossy(&b).into_owned().len();
    }
    if let Some(b) = match &opt_buf {
        Some(b) => Some(String::from_utf8_lossy(&b).into_owned()),
        None => None,
    } {
        total += b.len();
    }
    match opt_buf {
        Some(ref b) => total += String::from_utf8_lossy(&b).into_owned().len(),
        None => {}
    }
    for b in &vecs {
        total += String::from_utf8_lossy(&b).into_owned().len();
    }
    for b in vecs.iter() {
        total += String::from_utf8_lossy(&b).into_owned().len();
    }
    for b in vecs_slice {
        total += String::from_utf8_lossy(&b).into_owned().len();
    }
    for item in items_slice {
        total += String::from_utf8_lossy(&item.stdout).into_owned().len();
    }
    match opt_item_ref {
        Some(item) => total += String::from_utf8_lossy(&item.stdout).into_owned().len(),
        None => {}
    }

    total
}

pub struct RaiiHold<'a>(pub &'a Vec<u8>);
impl Drop for RaiiHold<'_> {
    fn drop(&mut self) {
        let _ = self.0.len();
    }
}

pub fn negative_cow_to_owned_container_and_raii_drop(
    buf_cow: Vec<u8>,
    buf_vec: Vec<u8>,
    buf_raii: Vec<u8>,
) -> (usize, String) {
    let cow: std::borrow::Cow<'_, str> = String::from_utf8_lossy(&buf_cow).to_owned();
    let cow_len = cow.len();
    drop(cow);

    let mut refs: Vec<&[u8]> = Vec::new();
    refs.push(&buf_vec);
    let s1 = String::from_utf8_lossy(&buf_vec).into_owned();
    let n1 = s1.len() + refs[0].len();

    let _hold = RaiiHold(&buf_raii);
    let s2 = String::from_utf8_lossy(&buf_raii).into_owned();

    (cow_len + n1, s2)
}

pub struct GuardFactory;
impl GuardFactory {
    pub fn hold<'a>(&self, b: &'a Vec<u8>) -> RaiiHold<'a> {
        RaiiHold(b)
    }
}

pub fn negative_raii_method_try_let_stash_and_macro(
    fac: &GuardFactory,
    buf_method: Vec<u8>,
    buf_try: Vec<u8>,
    buf_let_push: Vec<u8>,
    buf_macro: Vec<u8>,
) -> Result<(String, String, String, String, usize), ()> {
    let _g1 = fac.hold(&buf_method);
    let s1 = String::from_utf8_lossy(&buf_method).into_owned();

    let _g2 = Ok::<_, ()>(RaiiHold(&buf_try))?;
    let s2 = String::from_utf8_lossy(&buf_try).into_owned();

    let mut refs: Vec<&[u8]> = Vec::new();
    let _ = refs.push(&buf_let_push);
    let s3 = String::from_utf8_lossy(&buf_let_push).into_owned();
    let pushed_len = refs[0].len();

    macro_rules! later_len {
        () => {
            buf_macro.len()
        };
    }
    let s4 = String::from_utf8_lossy(&buf_macro).into_owned();
    let m_len = later_len!();

    Ok((s1, s2, s3, s4, pushed_len + m_len))
}
