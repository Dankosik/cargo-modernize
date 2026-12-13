use super::SyntaxKind;

/// Per-thread lock-free O(1) cache of fixed-text punctuation/keyword and frequent whitespace
/// `GreenToken`s. Keeping one cache per Rayon worker thread eliminates cross-core atomic `Arc`
/// refcount contention on every punctuation/whitespace token during parallel scans.
pub(super) struct ThreadTokenCaches {
    fixed: [Option<rowan::GreenToken>; 512],
    ws: [rowan::GreenToken; 13],
}

impl ThreadTokenCaches {
    fn new() -> Self {
        let mut fixed: [Option<rowan::GreenToken>; 512] = std::array::from_fn(|_| None);
        let pairs: &[(SyntaxKind, &str)] = &[
            (SyntaxKind::SEMICOLON, ";"),
            (SyntaxKind::COMMA, ","),
            (SyntaxKind::L_PAREN, "("),
            (SyntaxKind::R_PAREN, ")"),
            (SyntaxKind::L_CURLY, "{"),
            (SyntaxKind::R_CURLY, "}"),
            (SyntaxKind::L_BRACK, "["),
            (SyntaxKind::R_BRACK, "]"),
            (SyntaxKind::L_ANGLE, "<"),
            (SyntaxKind::R_ANGLE, ">"),
            (SyntaxKind::DOT, "."),
            (SyntaxKind::DOT2, ".."),
            (SyntaxKind::DOT2EQ, "..="),
            (SyntaxKind::DOT3, "..."),
            (SyntaxKind::COLON, ":"),
            (SyntaxKind::COLON2, "::"),
            (SyntaxKind::EQ, "="),
            (SyntaxKind::EQ2, "=="),
            (SyntaxKind::NEQ, "!="),
            (SyntaxKind::FAT_ARROW, "=>"),
            (SyntaxKind::THIN_ARROW, "->"),
            (SyntaxKind::AMP, "&"),
            (SyntaxKind::AMP2, "&&"),
            (SyntaxKind::PIPE, "|"),
            (SyntaxKind::PIPE2, "||"),
            (SyntaxKind::BANG, "!"),
            (SyntaxKind::STAR, "*"),
            (SyntaxKind::PLUS, "+"),
            (SyntaxKind::MINUS, "-"),
            (SyntaxKind::SLASH, "/"),
            (SyntaxKind::PERCENT, "%"),
            (SyntaxKind::CARET, "^"),
            (SyntaxKind::POUND, "#"),
            (SyntaxKind::QUESTION, "?"),
            (SyntaxKind::AT, "@"),
            (SyntaxKind::TILDE, "~"),
            (SyntaxKind::UNDERSCORE, "_"),
            (SyntaxKind::DOLLAR, "$"),
            (SyntaxKind::LTEQ, "<="),
            (SyntaxKind::GTEQ, ">="),
            (SyntaxKind::SHL, "<<"),
            (SyntaxKind::SHR, ">>"),
            (SyntaxKind::PLUSEQ, "+="),
            (SyntaxKind::MINUSEQ, "-="),
            (SyntaxKind::STAREQ, "*="),
            (SyntaxKind::SLASHEQ, "/="),
            (SyntaxKind::PERCENTEQ, "%="),
            (SyntaxKind::AMPEQ, "&="),
            (SyntaxKind::PIPEEQ, "|="),
            (SyntaxKind::CARETEQ, "^="),
            (SyntaxKind::SHLEQ, "<<="),
            (SyntaxKind::SHREQ, ">>="),
            (SyntaxKind::AS_KW, "as"),
            (SyntaxKind::ASYNC_KW, "async"),
            (SyntaxKind::AWAIT_KW, "await"),
            (SyntaxKind::BREAK_KW, "break"),
            (SyntaxKind::CONST_KW, "const"),
            (SyntaxKind::CONTINUE_KW, "continue"),
            (SyntaxKind::CRATE_KW, "crate"),
            (SyntaxKind::DYN_KW, "dyn"),
            (SyntaxKind::ELSE_KW, "else"),
            (SyntaxKind::ENUM_KW, "enum"),
            (SyntaxKind::EXTERN_KW, "extern"),
            (SyntaxKind::FALSE_KW, "false"),
            (SyntaxKind::FN_KW, "fn"),
            (SyntaxKind::FOR_KW, "for"),
            (SyntaxKind::IF_KW, "if"),
            (SyntaxKind::IMPL_KW, "impl"),
            (SyntaxKind::IN_KW, "in"),
            (SyntaxKind::LET_KW, "let"),
            (SyntaxKind::LOOP_KW, "loop"),
            (SyntaxKind::MATCH_KW, "match"),
            (SyntaxKind::MOD_KW, "mod"),
            (SyntaxKind::MOVE_KW, "move"),
            (SyntaxKind::MUT_KW, "mut"),
            (SyntaxKind::PUB_KW, "pub"),
            (SyntaxKind::REF_KW, "ref"),
            (SyntaxKind::RETURN_KW, "return"),
            (SyntaxKind::SELF_TYPE_KW, "Self"),
            (SyntaxKind::SELF_KW, "self"),
            (SyntaxKind::STATIC_KW, "static"),
            (SyntaxKind::STRUCT_KW, "struct"),
            (SyntaxKind::SUPER_KW, "super"),
            (SyntaxKind::TRAIT_KW, "trait"),
            (SyntaxKind::TRUE_KW, "true"),
            (SyntaxKind::TYPE_KW, "type"),
            (SyntaxKind::UNSAFE_KW, "unsafe"),
            (SyntaxKind::USE_KW, "use"),
            (SyntaxKind::WHERE_KW, "where"),
            (SyntaxKind::WHILE_KW, "while"),
        ];
        for &(kind, text) in pairs {
            let idx = kind as usize;
            if idx < fixed.len() {
                fixed[idx] = Some(rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text));
            }
        }
        let rk = rowan::SyntaxKind(SyntaxKind::WHITESPACE.into());
        let ws = [
            rowan::GreenToken::new(rk, " "),
            rowan::GreenToken::new(rk, "\n"),
            rowan::GreenToken::new(rk, "\n    "),
            rowan::GreenToken::new(rk, "\n        "),
            rowan::GreenToken::new(rk, "\n            "),
            rowan::GreenToken::new(rk, "\n                "),
            rowan::GreenToken::new(rk, "\n                    "),
            rowan::GreenToken::new(rk, "    "),
            rowan::GreenToken::new(rk, "        "),
            rowan::GreenToken::new(rk, "\n\n"),
            rowan::GreenToken::new(rk, "\r\n"),
            rowan::GreenToken::new(rk, "\n\n    "),
            rowan::GreenToken::new(rk, "\n\n        "),
        ];
        Self { fixed, ws }
    }

    #[inline]
    fn lookup(&self, kind: SyntaxKind, text: &str) -> Option<rowan::GreenToken> {
        if kind == SyntaxKind::WHITESPACE {
            let bytes = text.as_bytes();
            let idx = match (bytes.len(), bytes.first().copied()) {
                (1, Some(b' ')) => 0,
                (1, Some(b'\n')) => 1,
                (2, Some(b'\n')) if bytes[1] == b'\n' => 9,
                (2, Some(b'\r')) if bytes[1] == b'\n' => 10,
                (4, Some(b' ')) if bytes == b"    " => 7,
                (5, Some(b'\n')) if bytes == b"\n    " => 2,
                (6, Some(b'\n')) if bytes == b"\n\n    " => 11,
                (8, Some(b' ')) if bytes == b"        " => 8,
                (9, Some(b'\n')) if bytes == b"\n        " => 3,
                (10, Some(b'\n')) if bytes == b"\n\n        " => 12,
                (13, Some(b'\n')) if bytes == b"\n            " => 4,
                (17, Some(b'\n')) if bytes == b"\n                " => 5,
                (21, Some(b'\n')) if bytes == b"\n                    " => 6,
                _ => return None,
            };
            return Some(self.ws[idx].clone());
        }
        let idx = kind as usize;
        if idx < 512
            && let Some(ref cached) = self.fixed[idx]
            && cached.text() == text
        {
            return Some(cached.clone());
        }
        None
    }
}

thread_local! {
    pub(super) static THREAD_TOKEN_CACHES: ThreadTokenCaches = ThreadTokenCaches::new();
}

#[inline]
fn green_elem_ptr(el: &RowanGreenElement) -> usize {
    match el {
        rowan::NodeOrToken::Node(n) => {
            (std::ptr::from_ref::<rowan::GreenNodeData>(&**n) as usize) | 1
        }
        rowan::NodeOrToken::Token(t) => std::ptr::from_ref::<rowan::GreenTokenData>(&**t) as usize,
    }
}

#[inline]
fn green_elem_internable(el: &RowanGreenElement) -> bool {
    match el {
        rowan::NodeOrToken::Node(n) => u32::from(n.text_len()) <= 32,
        rowan::NodeOrToken::Token(t) => {
            u32::from(t.text_len()) <= 24
                && !matches!(
                    SyntaxKind::from(t.kind().0),
                    SyntaxKind::COMMENT
                        | SyntaxKind::INNER_DOC_COMMENT
                        | SyntaxKind::OUTER_DOC_COMMENT
                        | SyntaxKind::STRING
                        | SyntaxKind::BYTE_STRING
                        | SyntaxKind::C_STRING
                )
        }
    }
}

const TOKEN_CACHE_SLOTS: usize = 1024;
const NODE1_CACHE_SLOTS: usize = 1024;

#[inline]
fn hash_token_slot(kind: SyntaxKind, text: &str) -> usize {
    let b = text.as_bytes();
    let len = b.len();
    let mut h: u64 = ((u16::from(kind) as u64) << 16) ^ (len as u64);
    if len >= 4 {
        let head = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as u64;
        let tail = u32::from_ne_bytes([b[len - 4], b[len - 3], b[len - 2], b[len - 1]]) as u64;
        h ^= head | (tail << 32);
        if len > 8 {
            let mid = len >> 1;
            let mid_w = u32::from_ne_bytes([b[mid - 2], b[mid - 1], b[mid], b[mid + 1]]) as u64;
            h = h.wrapping_mul(0x517cc1b727220a95) ^ mid_w;
        }
    } else {
        for &byte in b {
            h = (h << 8) | (byte as u64);
        }
    }
    h = h.wrapping_mul(0x517cc1b727220a95);
    ((h ^ (h >> 32)) as usize) & (TOKEN_CACHE_SLOTS - 1)
}

#[inline]
fn hash_node1_slot(kind: u16, child_ptr: usize) -> usize {
    let h = ((child_ptr as u64) ^ ((kind as u64) << 48)).wrapping_mul(0x517cc1b727220a95);
    ((h ^ (h >> 32)) as usize) & (NODE1_CACHE_SLOTS - 1)
}

type RowanGreenElement = rowan::NodeOrToken<rowan::GreenNode, rowan::GreenToken>;

struct GreenBuilderScratch {
    parents: Vec<(rowan::SyntaxKind, usize)>,
    children: Vec<RowanGreenElement>,
    tokens: Box<[Option<rowan::GreenToken>; TOKEN_CACHE_SLOTS]>,
    tokens_dirty: [u64; TOKEN_CACHE_SLOTS / 64],
    nodes1: Box<[Option<(usize, rowan::GreenNode)>; NODE1_CACHE_SLOTS]>,
    nodes1_dirty: [u64; NODE1_CACHE_SLOTS / 64],
}

impl Default for GreenBuilderScratch {
    fn default() -> Self {
        Self {
            parents: Vec::new(),
            children: Vec::new(),
            tokens: Box::new(std::array::from_fn(|_| None)),
            tokens_dirty: [0u64; TOKEN_CACHE_SLOTS / 64],
            nodes1: Box::new(std::array::from_fn(|_| None)),
            nodes1_dirty: [0u64; NODE1_CACHE_SLOTS / 64],
        }
    }
}

impl GreenBuilderScratch {
    fn clear_and_cap(&mut self) {
        self.parents.clear();
        self.children.clear();
        for (word_idx, word) in self.tokens_dirty.iter_mut().enumerate() {
            let mut bits = *word;
            *word = 0;
            let base = word_idx * 64;
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                self.tokens[base + b] = None;
                bits &= bits - 1;
            }
        }
        for (word_idx, word) in self.nodes1_dirty.iter_mut().enumerate() {
            let mut bits = *word;
            *word = 0;
            let base = word_idx * 64;
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                self.nodes1[base + b] = None;
                bits &= bits - 1;
            }
        }
        if self.parents.capacity() > 256 {
            self.parents = Vec::new();
        }
        if self.children.capacity() > 1024 {
            self.children = Vec::new();
        }
    }
}

thread_local! {
    static GREEN_BUILDER_SCRATCH: std::cell::RefCell<GreenBuilderScratch> =
        std::cell::RefCell::new(GreenBuilderScratch::default());
}

/// Runs `f` with a reusable thread-local `FastGreenBuilder` that immediately releases all
/// interned `GreenNode`/`GreenToken` refcounts on exit (including unwinds) while reusing
/// small bounded scratch capacities across files on the same worker thread.
pub(super) fn with_fast_green_builder<R>(
    estimated_tokens: usize,
    f: impl FnOnce(&mut FastGreenBuilder<'_>) -> R,
) -> R {
    struct ScratchGuard<'a>(&'a mut GreenBuilderScratch);
    impl Drop for ScratchGuard<'_> {
        fn drop(&mut self) {
            self.0.clear_and_cap();
        }
    }

    THREAD_TOKEN_CACHES.with(|caches| {
        GREEN_BUILDER_SCRATCH.with(|cell| {
            if let Ok(mut borrowed) = cell.try_borrow_mut() {
                let guard = ScratchGuard(&mut borrowed);
                guard
                    .0
                    .parents
                    .reserve(64usize.saturating_sub(guard.0.parents.len()));
                let want_children = estimated_tokens.clamp(64, 1024);
                if guard.0.children.capacity() < want_children {
                    guard.0.children.reserve(want_children);
                }
                let mut builder = FastGreenBuilder {
                    scratch: guard.0,
                    caches,
                };
                f(&mut builder)
            } else {
                let mut fallback = GreenBuilderScratch::default();
                fallback.parents.reserve(64);
                fallback.children.reserve(estimated_tokens.clamp(64, 1024));
                let mut builder = FastGreenBuilder {
                    scratch: &mut fallback,
                    caches,
                };
                f(&mut builder)
            }
        })
    })
}

/// Fast `GreenNode` builder bypassing `rowan::NodeCache`'s recursive `node_hash` rehashing while
/// interning fixed punctuation/keywords per thread (O(1), zero cross-core atomic contention),
/// short tokens via fixed-size direct-mapped slots, and 1-child short `GreenNode`s via O(1)
/// direct-mapped pointer slots.
pub(super) struct FastGreenBuilder<'a> {
    scratch: &'a mut GreenBuilderScratch,
    caches: &'a ThreadTokenCaches,
}

impl FastGreenBuilder<'_> {
    #[inline]
    pub(super) fn start_node(&mut self, kind: SyntaxKind) {
        let len = self.scratch.children.len();
        self.scratch
            .parents
            .push((rowan::SyntaxKind(kind.into()), len));
    }

    #[inline]
    fn intern_short_token(&mut self, kind: SyntaxKind, text: &str) -> rowan::GreenToken {
        let raw_kind = rowan::SyntaxKind(kind.into());
        if text.len() > 24 {
            return rowan::GreenToken::new(raw_kind, text);
        }
        let slot_idx = hash_token_slot(kind, text);
        if let Some(ref cached) = self.scratch.tokens[slot_idx]
            && cached.kind() == raw_kind
            && cached.text() == text
        {
            cached.clone()
        } else {
            let tok = rowan::GreenToken::new(raw_kind, text);
            self.scratch.tokens[slot_idx] = Some(tok.clone());
            self.scratch.tokens_dirty[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
            tok
        }
    }

    #[inline]
    pub(super) fn token(&mut self, kind: SyntaxKind, text: &str) {
        let tok = match kind {
            SyntaxKind::IDENT => self.intern_short_token(kind, text),
            SyntaxKind::COMMENT
            | SyntaxKind::INNER_DOC_COMMENT
            | SyntaxKind::OUTER_DOC_COMMENT
            | SyntaxKind::STRING
            | SyntaxKind::BYTE_STRING
            | SyntaxKind::C_STRING => rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text),
            _ => self
                .caches
                .lookup(kind, text)
                .unwrap_or_else(|| self.intern_short_token(kind, text)),
        };
        self.scratch.children.push(rowan::NodeOrToken::Token(tok));
    }

    #[inline]
    pub(super) fn finish_node(&mut self) {
        let Some((kind, first_child)) = self.scratch.parents.pop() else {
            return;
        };
        if self.scratch.children.len() - first_child == 1 {
            let c0 = &self.scratch.children[first_child];
            if green_elem_internable(c0) {
                let child_ptr = green_elem_ptr(c0);
                let slot_idx = hash_node1_slot(kind.0, child_ptr);
                if let Some((ptr, ref cached)) = self.scratch.nodes1[slot_idx]
                    && ptr == child_ptr
                    && cached.kind() == kind
                {
                    let cached = cached.clone();
                    self.scratch.children.truncate(first_child);
                    self.scratch.children.push(rowan::NodeOrToken::Node(cached));
                    return;
                }
                let node = rowan::GreenNode::new(kind, self.scratch.children.drain(first_child..));
                self.scratch.nodes1[slot_idx] = Some((child_ptr, node.clone()));
                self.scratch.nodes1_dirty[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
                self.scratch.children.push(rowan::NodeOrToken::Node(node));
                return;
            }
        }
        let node = rowan::GreenNode::new(kind, self.scratch.children.drain(first_child..));
        self.scratch.children.push(rowan::NodeOrToken::Node(node));
    }

    pub(super) fn finish(&mut self) -> rowan::GreenNode {
        match self.scratch.children.pop() {
            Some(rowan::NodeOrToken::Node(node)) => node,
            _ => rowan::GreenNode::new(rowan::SyntaxKind(SyntaxKind::SOURCE_FILE.into()), []),
        }
    }
}

/// Reusable scratch stacks for fragment green-tree construction within a file or macro.
/// Eliminates both per-fragment Vec allocations and `rowan::NodeCache`'s recursive `node_hash`.
pub(crate) struct FragmentNodeCache {
    parents: Vec<(rowan::SyntaxKind, usize)>,
    children: Vec<RowanGreenElement>,
}

impl FragmentNodeCache {
    pub(crate) fn new() -> Self {
        Self {
            parents: Vec::with_capacity(32),
            children: Vec::with_capacity(128),
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        self.parents.clear();
        self.children.clear();
        if self.parents.capacity() > 256 {
            self.parents = Vec::with_capacity(32);
        }
        if self.children.capacity() > 1024 {
            self.children = Vec::with_capacity(128);
        }
    }

    #[inline]
    pub(super) fn start_node(&mut self, kind: SyntaxKind) {
        let len = self.children.len();
        self.parents.push((rowan::SyntaxKind(kind.into()), len));
    }

    #[inline]
    pub(super) fn token(&mut self, caches: &ThreadTokenCaches, kind: SyntaxKind, text: &str) {
        let tok = caches
            .lookup(kind, text)
            .unwrap_or_else(|| rowan::GreenToken::new(rowan::SyntaxKind(kind.into()), text));
        self.children.push(rowan::NodeOrToken::Token(tok));
    }

    #[inline]
    pub(super) fn finish_node(&mut self) -> bool {
        let Some((kind, first_child)) = self.parents.pop() else {
            return false;
        };
        let node = rowan::GreenNode::new(kind, self.children.drain(first_child..));
        self.children.push(rowan::NodeOrToken::Node(node));
        true
    }

    #[inline]
    pub(super) fn finish(&mut self) -> Option<rowan::GreenNode> {
        if !self.parents.is_empty() || self.children.len() != 1 {
            self.clear();
            return None;
        }
        match self.children.pop() {
            Some(rowan::NodeOrToken::Node(node)) => Some(node),
            _ => None,
        }
    }
}
