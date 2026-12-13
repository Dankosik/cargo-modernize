//! Zero-allocation lexical byte pre-scanners for module-tree discovery (`mod <ident>;`,
//! `include!(...)`, and straightforward top-level `@generated` module index files).

use super::mod_tree::ModEdge;
use crate::ident_table::CompiledIdentTable;
use crate::scope::ExternalAliasSummary;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
enum Unclosed {
    ToEof,
    Fail,
}

struct RustByteCursor<'a> {
    body: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RustByteCursor<'a> {
    #[inline]
    fn new(body: &'a str) -> Self {
        Self::at(body, 0)
    }

    #[inline]
    fn at(body: &'a str, pos: usize) -> Self {
        Self {
            body,
            bytes: body.as_bytes(),
            pos,
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn peek_at(&self, delta: usize) -> Option<u8> {
        self.bytes.get(self.pos + delta).copied()
    }

    #[inline]
    fn skip_line_comment(&mut self) {
        self.pos += 2;
        match self.bytes[self.pos..].iter().position(|&c| c == b'\n') {
            Some(off) => self.pos += off + 1,
            None => self.pos = self.bytes.len(),
        }
    }

    #[inline]
    fn skip_block_comment(&mut self, unclosed: Unclosed) -> Option<()> {
        let len = self.bytes.len();
        self.pos += 2;
        let mut depth = 1usize;
        while self.pos + 1 < len && depth > 0 {
            if self.bytes[self.pos] == b'/' && self.bytes[self.pos + 1] == b'*' {
                depth += 1;
                self.pos += 2;
            } else if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                depth -= 1;
                self.pos += 2;
            } else {
                self.pos += 1;
            }
        }
        if depth > 0 {
            match unclosed {
                Unclosed::ToEof => self.pos = len,
                Unclosed::Fail => return None,
            }
        }
        Some(())
    }

    #[inline]
    fn try_skip_comment(&mut self, unclosed: Unclosed) -> Option<bool> {
        if self.peek() != Some(b'/') {
            return Some(false);
        }
        match self.peek_at(1) {
            Some(b'/') => {
                self.skip_line_comment();
                Some(true)
            }
            Some(b'*') => {
                self.skip_block_comment(unclosed)?;
                Some(true)
            }
            _ => Some(false),
        }
    }

    #[inline]
    fn ws_and_comments_end(&self, start: usize) -> usize {
        let mut c = Self::at(self.body, start);
        while let Some(b) = c.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                c.pos += 1;
            } else if c.try_skip_comment(Unclosed::ToEof) == Some(true) {
                continue;
            } else {
                break;
            }
        }
        c.pos
    }

    #[inline]
    fn try_skip_literal(&mut self, unclosed: Unclosed) -> Option<bool> {
        let b = self.peek()?;
        match b {
            b'"' => {
                self.advance_quoted_string(self.pos, unclosed)?;
                Some(true)
            }
            b'\'' => {
                self.pos = skip_char_literal_or_tick(self.body, self.bytes, self.pos);
                Some(true)
            }
            b'r' | b'b' | b'c' => {
                if let Some(raw_res) = try_skip_raw_string(self.bytes, self.pos) {
                    match raw_res {
                        Some(next) => self.pos = next,
                        None => match unclosed {
                            Unclosed::ToEof => self.pos = self.bytes.len(),
                            Unclosed::Fail => return None,
                        },
                    }
                    return Some(true);
                }
                if (b == b'b' || b == b'c') && self.peek_at(1) == Some(b'"') {
                    self.advance_quoted_string(self.pos + 1, unclosed)?;
                    return Some(true);
                }
                if b == b'b' && self.peek_at(1) == Some(b'\'') {
                    self.pos = skip_char_literal_or_tick(self.body, self.bytes, self.pos + 1);
                    return Some(true);
                }
                Some(false)
            }
            _ => Some(false),
        }
    }

    #[inline]
    fn advance_quoted_string(&mut self, quote_pos: usize, unclosed: Unclosed) -> Option<()> {
        match skip_quoted_string(self.bytes, quote_pos) {
            Some(next) => {
                self.pos = next;
                Some(())
            }
            None => match unclosed {
                Unclosed::ToEof => {
                    self.pos = self.bytes.len();
                    Some(())
                }
                Unclosed::Fail => None,
            },
        }
    }

    #[inline]
    fn try_skip_attribute_to_eof(&mut self) -> bool {
        if self.peek() != Some(b'#') {
            return false;
        }
        let p1 = self.ws_and_comments_end(self.pos + 1);
        let open_bracket = match self.bytes.get(p1) {
            Some(&b'[') => p1,
            Some(&b'!') => {
                let p2 = self.ws_and_comments_end(p1 + 1);
                if self.bytes.get(p2) == Some(&b'[') {
                    p2
                } else {
                    return false;
                }
            }
            _ => return false,
        };
        self.pos = skip_bracket_group(self.body, open_bracket, Unclosed::ToEof)
            .unwrap_or(self.bytes.len());
        true
    }

    #[inline]
    fn try_scan_ascii_raw_ident(&mut self) -> Option<&'a str> {
        if self.peek() == Some(b'r')
            && self.peek_at(1) == Some(b'#')
            && self
                .peek_at(2)
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        {
            self.pos += 2;
            Some(self.scan_ascii_ident())
        } else {
            None
        }
    }

    #[inline]
    fn scan_ascii_ident(&mut self) -> &'a str {
        let start = self.pos;
        self.pos += 1;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        &self.body[start..self.pos]
    }

    #[inline]
    fn scan_utf8_ident(&mut self) -> &'a [u8] {
        let start = self.pos;
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let nb = self.bytes[self.pos];
            if nb.is_ascii_alphanumeric() || nb == b'_' || nb >= 0x80 {
                self.pos += 1;
            } else {
                break;
            }
        }
        &self.bytes[start..self.pos]
    }
}

#[inline]
fn skip_quoted_string(bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = quote_pos + 1;
    while i < len {
        let off = bytes[i..].iter().position(|&c| c == b'"' || c == b'\\')?;
        i += off;
        if bytes[i] == b'\\' {
            i += 2;
            if i > len {
                return None;
            }
        } else {
            return Some(i + 1);
        }
    }
    None
}

#[inline]
fn try_skip_raw_string(bytes: &[u8], i: usize) -> Option<Option<usize>> {
    let len = bytes.len();
    let b = bytes[i];
    let k = if b == b'r' {
        i + 1
    } else if (b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'r') {
        i + 2
    } else {
        return None;
    };
    let mut q = k;
    while q < len && bytes[q] == b'#' {
        q += 1;
    }
    if q >= len || bytes[q] != b'"' {
        return None;
    }
    let hashes = q - k;
    let mut p = q + 1;
    while p < len {
        let Some(off) = bytes[p..].iter().position(|&c| c == b'"') else {
            return Some(None);
        };
        p += off;
        if p + 1 + hashes <= len && bytes[p + 1..p + 1 + hashes].iter().all(|&h| h == b'#') {
            return Some(Some(p + 1 + hashes));
        }
        p += 1;
    }
    Some(None)
}

#[inline]
fn skip_char_literal_or_tick(body: &str, bytes: &[u8], quote_pos: usize) -> usize {
    let len = bytes.len();
    if quote_pos + 1 < len && bytes[quote_pos + 1] == b'\\' {
        if quote_pos + 3 < len && bytes[quote_pos + 2] == b'u' && bytes[quote_pos + 3] == b'{' {
            let mut j = quote_pos + 4;
            while j < len && (bytes[j].is_ascii_hexdigit() || bytes[j] == b'_') {
                j += 1;
            }
            if j + 1 < len && bytes[j] == b'}' && bytes[j + 1] == b'\'' {
                return j + 2;
            }
        } else if quote_pos + 3 < len && bytes[quote_pos + 2] == b'x' {
            if quote_pos + 5 < len
                && bytes[quote_pos + 3].is_ascii_hexdigit()
                && bytes[quote_pos + 4].is_ascii_hexdigit()
                && bytes[quote_pos + 5] == b'\''
            {
                return quote_pos + 6;
            }
        } else if quote_pos + 3 < len && bytes[quote_pos + 3] == b'\'' {
            return quote_pos + 4;
        }
        return quote_pos + 1;
    }
    if quote_pos + 2 < len
        && bytes[quote_pos + 1] != b'\n'
        && bytes[quote_pos + 1] != b'\''
        && bytes[quote_pos + 2] == b'\''
    {
        return quote_pos + 3;
    }
    if quote_pos + 1 < len
        && bytes[quote_pos + 1] >= 0x80
        && let Some(ch) = body[quote_pos + 1..].chars().next()
        && bytes.get(quote_pos + 1 + ch.len_utf8()) == Some(&b'\'')
    {
        return quote_pos + 2 + ch.len_utf8();
    }
    quote_pos + 1
}

/// Zero-allocation lexical pre-scanner returning `true` iff `body` may contain an out-of-line
/// `mod <ident>;`, a `mod $...` macro-rules declaration, or an `include!(...)` invocation outside
/// comments and string/char literals.
pub(super) fn may_contain_mod_or_include(body: &str) -> bool {
    if !body.contains("mod") && !body.contains("include") {
        return false;
    }
    let mut cur = RustByteCursor::new(body);
    let len = cur.bytes.len();

    while let Some(b) = cur.peek() {
        if cur.try_skip_comment(Unclosed::ToEof) == Some(true)
            || cur.try_skip_literal(Unclosed::ToEof) == Some(true)
        {
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = cur.pos;
            let word = cur.scan_utf8_ident();
            if word == b"mod" {
                if start >= 2
                    && &cur.bytes[start - 2..start] == b"r#"
                    && (start == 2
                        || !(cur.bytes[start - 3].is_ascii_alphanumeric()
                            || cur.bytes[start - 3] == b'_'
                            || cur.bytes[start - 3] >= 0x80))
                {
                    continue;
                }
                let mut p = cur.ws_and_comments_end(cur.pos);
                if p + 2 <= len && &cur.bytes[p..p + 2] == b"r#" {
                    p += 2;
                }
                if p < len
                    && (cur.bytes[p].is_ascii_alphabetic()
                        || cur.bytes[p] == b'_'
                        || cur.bytes[p] >= 0x80)
                {
                    p += 1;
                    while p < len
                        && (cur.bytes[p].is_ascii_alphanumeric()
                            || cur.bytes[p] == b'_'
                            || cur.bytes[p] >= 0x80)
                    {
                        p += 1;
                    }
                    let after_name = cur.ws_and_comments_end(p);
                    if cur.bytes.get(after_name) == Some(&b'{') {
                        cur.pos = after_name + 1;
                        continue;
                    }
                }
                return true;
            }
            if word == b"include" {
                let after = cur.ws_and_comments_end(cur.pos);
                if cur.bytes.get(after) == Some(&b'!') {
                    return true;
                }
            }
        } else {
            cur.pos += 1;
        }
    }
    false
}

fn skip_bracket_group(body: &str, open_bracket: usize, unclosed: Unclosed) -> Option<usize> {
    let mut cur = RustByteCursor::at(body, open_bracket + 1);
    let mut depth = 1usize;
    while depth > 0 {
        let Some(b) = cur.peek() else {
            break;
        };
        if cur.try_skip_comment(unclosed)? || cur.try_skip_literal(unclosed)? {
            continue;
        }
        if cur.try_scan_ascii_raw_ident().is_some() {
            continue;
        }
        match b {
            b if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 => {
                cur.scan_utf8_ident();
            }
            b'[' => {
                depth += 1;
                cur.pos += 1;
            }
            b']' => {
                depth -= 1;
                cur.pos += 1;
            }
            _ => cur.pos += 1,
        }
    }
    if depth == 0 {
        Some(cur.pos)
    } else {
        match unclosed {
            Unclosed::ToEof => Some(cur.bytes.len()),
            Unclosed::Fail => None,
        }
    }
}

fn compact_lexed_attr(slice: &str, reject_path_ident: bool) -> Option<String> {
    let mut cur = RustByteCursor::new(slice);
    let mut out = String::with_capacity(slice.len());
    while let Some(b) = cur.peek() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            cur.pos += 1;
            continue;
        }
        if cur.try_skip_comment(Unclosed::Fail)? {
            continue;
        }
        let start = cur.pos;
        if cur.try_skip_literal(Unclosed::Fail)? {
            out.push_str(&slice[start..cur.pos]);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let ident = cur
                .try_scan_ascii_raw_ident()
                .unwrap_or_else(|| cur.scan_ascii_ident());
            if reject_path_ident && ident == "path" {
                return None;
            }
            out.push_str(ident);
        } else if b < 0x80 {
            out.push(b as char);
            cur.pos += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

struct ModItemPrefixState {
    mod_prefix_ok: bool,
    saw_pub: bool,
    saw_pub_paren: bool,
    pending_outer_attrs: Vec<(usize, usize)>,
}

impl ModItemPrefixState {
    fn new() -> Self {
        Self {
            mod_prefix_ok: true,
            saw_pub: false,
            saw_pub_paren: false,
            pending_outer_attrs: Vec::new(),
        }
    }

    #[inline]
    fn reset(&mut self, mod_prefix_ok: bool) {
        self.mod_prefix_ok = mod_prefix_ok;
        self.saw_pub = false;
        self.saw_pub_paren = false;
        self.pending_outer_attrs.clear();
    }
}

pub(super) fn default_mod_child_candidates(
    curr_dir: &Path,
    file_dir: &Path,
    base_mod_dir: &Path,
    mod_name: &str,
) -> Vec<PathBuf> {
    let mut out = vec![
        curr_dir.join(format!("{mod_name}.rs")),
        curr_dir.join(mod_name).join("mod.rs"),
    ];
    if base_mod_dir != file_dir
        && let Ok(rel_sub) = curr_dir.strip_prefix(base_mod_dir)
    {
        let alt_dir = file_dir.join(rel_sub);
        out.push(alt_dir.join(format!("{mod_name}.rs")));
        out.push(alt_dir.join(mod_name).join("mod.rs"));
    }
    out
}

/// Sound zero-AST discovery fast-path for non-crate-root `@generated` files.
/// Extracts top-level out-of-line `mod <ident>;` edges with exact inner/outer `attr_compacts`
/// and returns `None` to fall back to full AST parsing on any complex syntax.
pub(super) fn try_fast_extract_mod_edges(
    body: &str,
    file_dir: &Path,
    base_mod_dir: &Path,
) -> Option<Vec<ModEdge>> {
    let mut cur = RustByteCursor::new(body);
    let mut delim_stack: Vec<u8> = Vec::with_capacity(16);
    let mut file_inner_attrs: Vec<String> = Vec::new();
    let mut mod_edges: Vec<ModEdge> = Vec::new();
    let mut prefix = ModItemPrefixState::new();

    while let Some(b) = cur.peek() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            cur.pos += 1;
            continue;
        }
        if cur.try_skip_comment(Unclosed::Fail)? {
            continue;
        }
        if cur.try_skip_literal(Unclosed::Fail)? {
            if delim_stack.is_empty() {
                prefix.reset(false);
            }
            continue;
        }
        match b {
            b'#' if delim_stack.is_empty() => {
                let p1 = cur.ws_and_comments_end(cur.pos + 1);
                if cur.bytes.get(p1) == Some(&b'!') {
                    if !mod_edges.is_empty() {
                        return None;
                    }
                    let p2 = cur.ws_and_comments_end(p1 + 1);
                    if cur.bytes.get(p2) != Some(&b'[') {
                        return None;
                    }
                    let end = skip_bracket_group(body, p2, Unclosed::Fail)?;
                    file_inner_attrs.push(compact_lexed_attr(&body[cur.pos..end], false)?);
                    cur.pos = end;
                } else if cur.bytes.get(p1) == Some(&b'[') {
                    let end = skip_bracket_group(body, p1, Unclosed::Fail)?;
                    if prefix.saw_pub {
                        return None;
                    }
                    if prefix.mod_prefix_ok {
                        prefix.pending_outer_attrs.push((cur.pos, end));
                    }
                    cur.pos = end;
                } else {
                    return None;
                }
            }
            b'(' | b'[' | b'{' => {
                let closer = match b {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                if delim_stack.is_empty() {
                    if b == b'(' && prefix.mod_prefix_ok && prefix.saw_pub && !prefix.saw_pub_paren
                    {
                        prefix.saw_pub_paren = true;
                    } else {
                        prefix.reset(false);
                    }
                }
                delim_stack.push(closer);
                cur.pos += 1;
            }
            b')' | b']' | b'}' => {
                if delim_stack.pop() != Some(b) {
                    return None;
                }
                if delim_stack.is_empty() && b == b'}' {
                    prefix.reset(true);
                }
                cur.pos += 1;
            }
            b';' => {
                if delim_stack.is_empty() {
                    prefix.reset(true);
                }
                cur.pos += 1;
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                if cur.try_scan_ascii_raw_ident().is_some() {
                    if delim_stack.is_empty() {
                        prefix.reset(false);
                    }
                    continue;
                }

                let word = cur.scan_ascii_ident();
                if matches!(word, "macro_rules" | "include")
                    && cur.bytes.get(cur.ws_and_comments_end(cur.pos)) == Some(&b'!')
                {
                    return None;
                }
                if word == "mod" {
                    if !delim_stack.is_empty() || !prefix.mod_prefix_ok {
                        return None;
                    }
                    let mut p = cur.ws_and_comments_end(cur.pos);
                    if p + 2 <= cur.bytes.len() && &cur.bytes[p..p + 2] == b"r#" {
                        p += 2;
                    }
                    if p >= cur.bytes.len()
                        || !(cur.bytes[p].is_ascii_alphabetic() || cur.bytes[p] == b'_')
                    {
                        return None;
                    }
                    let name_start = p;
                    p += 1;
                    while p < cur.bytes.len()
                        && (cur.bytes[p].is_ascii_alphanumeric() || cur.bytes[p] == b'_')
                    {
                        p += 1;
                    }
                    let mod_name = body[name_start..p].to_string();
                    let after = cur.ws_and_comments_end(p);
                    match cur.bytes.get(after) {
                        Some(&b';') => {
                            let mut attr_compacts = Vec::with_capacity(
                                file_inner_attrs.len() + prefix.pending_outer_attrs.len(),
                            );
                            attr_compacts.extend(file_inner_attrs.iter().cloned());
                            for &(as_, ae) in &prefix.pending_outer_attrs {
                                attr_compacts.push(compact_lexed_attr(&body[as_..ae], true)?);
                            }
                            mod_edges.push(ModEdge {
                                child_candidates: default_mod_child_candidates(
                                    base_mod_dir,
                                    file_dir,
                                    base_mod_dir,
                                    &mod_name,
                                ),
                                mod_name,
                                inline_chain: Vec::new(),
                                attr_compacts,
                            });
                            prefix.reset(true);
                            cur.pos = after + 1;
                        }
                        Some(&b'{') => {
                            prefix.reset(false);
                            delim_stack.push(b'}');
                            cur.pos = after + 1;
                        }
                        _ => return None,
                    }
                    continue;
                }

                if delim_stack.is_empty() {
                    if word == "pub" && prefix.mod_prefix_ok && !prefix.saw_pub {
                        prefix.saw_pub = true;
                    } else {
                        prefix.reset(false);
                    }
                }
            }
            b if b < 0x80 => {
                if delim_stack.is_empty() {
                    prefix.reset(false);
                }
                cur.pos += 1;
            }
            _ => return None,
        }
    }

    if !delim_stack.is_empty() {
        return None;
    }
    Some(mod_edges)
}

#[inline]
fn next_token_is_named_alias(cur: &RustByteCursor<'_>) -> bool {
    let mut p = cur.ws_and_comments_end(cur.pos);
    if cur.bytes.get(p..p + 2) == Some(b"r#") {
        p += 2;
    }
    let Some(&b) = cur.bytes.get(p) else {
        return false;
    };
    if b == b'_' {
        return cur
            .bytes
            .get(p + 1)
            .is_some_and(|&nb| nb.is_ascii_alphanumeric() || nb == b'_' || nb >= 0x80);
    }
    b.is_ascii_alphabetic() || b >= 0x80
}

#[inline]
fn record_stmt_ident(
    ident: &str,
    table: &CompiledIdentTable,
    bits: &mut [u64; 8],
    any_unmapped: &mut bool,
) {
    match table.get(ident) {
        Some(bit) => {
            let b = bit as usize;
            if b < 512 {
                bits[b / 64] |= 1u64 << (b % 64);
            } else {
                *any_unmapped = true;
            }
        }
        None => {
            *any_unmapped = true;
        }
    }
}

enum LeafAliasState {
    Idle,
    InUse {
        start_depth: usize,
        saw_named_as: bool,
        idents: [u64; 8],
        any_unmapped: bool,
    },
    ExpectExternCrate,
    InExternCrate {
        start_depth: usize,
        saw_named_as: bool,
        idents: [u64; 8],
        any_unmapped: bool,
    },
    InTypeHeader {
        start_depth: usize,
    },
    InTypeRhs {
        start_depth: usize,
    },
}

/// Zero-allocation lexical pre-scanner summarizing renamed `use`/`extern crate` targets and
/// `type` alias RHS targets in leaf `.rs` files skipped by discovery AST parsing.
pub(super) fn scan_leaf_file_aliases(
    body: &str,
    table: &CompiledIdentTable,
) -> ExternalAliasSummary {
    let maybe_use_alias = body.contains("as") && (body.contains("use") || body.contains("extern"));
    let maybe_type_alias = body.contains("type");
    if !maybe_use_alias && !maybe_type_alias {
        return ExternalAliasSummary::NONE;
    }

    let mut out = ExternalAliasSummary::NONE;
    let mut cur = RustByteCursor::new(body);
    if cur.bytes.starts_with(b"#!") && cur.bytes.get(cur.ws_and_comments_end(2)) != Some(&b'[') {
        cur.skip_line_comment();
    }
    let mut brace_depth = 0usize;
    let mut state = LeafAliasState::Idle;

    while let Some(b) = cur.peek() {
        if cur.try_skip_comment(Unclosed::ToEof) == Some(true) {
            continue;
        }
        if cur.try_skip_literal(Unclosed::ToEof) == Some(true) {
            if matches!(state, LeafAliasState::ExpectExternCrate) {
                state = LeafAliasState::Idle;
            }
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            cur.pos += 1;
            continue;
        }
        if cur.try_skip_attribute_to_eof() {
            if matches!(state, LeafAliasState::ExpectExternCrate) {
                state = LeafAliasState::Idle;
            }
            continue;
        }

        if let Some(raw_ident) = cur.try_scan_ascii_raw_ident() {
            match &mut state {
                LeafAliasState::InUse {
                    idents,
                    any_unmapped,
                    ..
                }
                | LeafAliasState::InExternCrate {
                    idents,
                    any_unmapped,
                    ..
                } => record_stmt_ident(raw_ident, table, idents, any_unmapped),
                LeafAliasState::InTypeRhs { .. } => out.record_type_ident(raw_ident, table),
                LeafAliasState::ExpectExternCrate => state = LeafAliasState::Idle,
                LeafAliasState::Idle | LeafAliasState::InTypeHeader { .. } => {}
            }
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = cur.pos;
            let _ = cur.scan_utf8_ident();
            let word = &body[start..cur.pos];
            match &mut state {
                LeafAliasState::Idle => match word {
                    "use" if maybe_use_alias => {
                        let next_pos = cur.ws_and_comments_end(cur.pos);
                        if cur.bytes.get(next_pos) != Some(&b'<') {
                            state = LeafAliasState::InUse {
                                start_depth: brace_depth,
                                saw_named_as: false,
                                idents: [0u64; 8],
                                any_unmapped: false,
                            };
                        }
                    }
                    "extern" if maybe_use_alias => {
                        state = LeafAliasState::ExpectExternCrate;
                    }
                    "type" if maybe_type_alias => {
                        state = LeafAliasState::InTypeHeader {
                            start_depth: brace_depth,
                        };
                    }
                    _ => {}
                },
                LeafAliasState::ExpectExternCrate => {
                    if word == "crate" {
                        state = LeafAliasState::InExternCrate {
                            start_depth: brace_depth,
                            saw_named_as: false,
                            idents: [0u64; 8],
                            any_unmapped: false,
                        };
                    } else {
                        state = LeafAliasState::Idle;
                    }
                }
                LeafAliasState::InUse {
                    saw_named_as,
                    idents,
                    any_unmapped,
                    ..
                }
                | LeafAliasState::InExternCrate {
                    saw_named_as,
                    idents,
                    any_unmapped,
                    ..
                } => {
                    if word == "as" {
                        if next_token_is_named_alias(&cur) {
                            *saw_named_as = true;
                        }
                    } else if !matches!(word, "self" | "super" | "crate") {
                        record_stmt_ident(word, table, idents, any_unmapped);
                    }
                }
                LeafAliasState::InTypeHeader { .. } => {}
                LeafAliasState::InTypeRhs { .. } => {
                    if !matches!(
                        word,
                        "self" | "super" | "crate" | "dyn" | "impl" | "fn" | "for" | "where"
                    ) {
                        out.record_type_ident(word, table);
                    }
                }
            }
            continue;
        }

        cur.pos += 1;
        match b {
            b'{' => {
                brace_depth += 1;
                if matches!(state, LeafAliasState::ExpectExternCrate) {
                    state = LeafAliasState::Idle;
                }
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                match state {
                    LeafAliasState::InUse {
                        start_depth,
                        saw_named_as,
                        idents,
                        any_unmapped,
                    }
                    | LeafAliasState::InExternCrate {
                        start_depth,
                        saw_named_as,
                        idents,
                        any_unmapped,
                    } if brace_depth < start_depth => {
                        if saw_named_as {
                            out.merge_use_bits(&idents, any_unmapped);
                        }
                        state = LeafAliasState::Idle;
                    }
                    LeafAliasState::InTypeHeader { start_depth }
                    | LeafAliasState::InTypeRhs { start_depth }
                        if brace_depth < start_depth =>
                    {
                        state = LeafAliasState::Idle;
                    }
                    LeafAliasState::ExpectExternCrate => state = LeafAliasState::Idle,
                    _ => {}
                }
            }
            b';' => match state {
                LeafAliasState::InUse {
                    start_depth,
                    saw_named_as,
                    idents,
                    any_unmapped,
                }
                | LeafAliasState::InExternCrate {
                    start_depth,
                    saw_named_as,
                    idents,
                    any_unmapped,
                } if brace_depth <= start_depth => {
                    if saw_named_as {
                        out.merge_use_bits(&idents, any_unmapped);
                    }
                    state = LeafAliasState::Idle;
                }
                LeafAliasState::InTypeHeader { start_depth }
                | LeafAliasState::InTypeRhs { start_depth }
                    if brace_depth <= start_depth =>
                {
                    state = LeafAliasState::Idle;
                }
                LeafAliasState::ExpectExternCrate => state = LeafAliasState::Idle,
                _ => {}
            },
            b'=' => {
                if let LeafAliasState::InTypeHeader { start_depth } = state {
                    state = LeafAliasState::InTypeRhs { start_depth };
                } else if matches!(state, LeafAliasState::ExpectExternCrate) {
                    state = LeafAliasState::Idle;
                }
            }
            _ => {
                if matches!(state, LeafAliasState::ExpectExternCrate) {
                    state = LeafAliasState::Idle;
                }
            }
        }
    }

    if let LeafAliasState::InUse {
        saw_named_as: true,
        idents,
        any_unmapped,
        ..
    }
    | LeafAliasState::InExternCrate {
        saw_named_as: true,
        idents,
        any_unmapped,
        ..
    } = state
    {
        out.merge_use_bits(&idents, any_unmapped);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::{may_contain_mod_or_include, scan_leaf_file_aliases};
    use crate::rules::filter_ident_table;

    #[test]
    fn lexical_mod_or_include_scanner_skips_noise_and_catches_real_decls() {
        assert!(!may_contain_mod_or_include(
            "fn model(mode: &str) { let module = modify(mode); let s = include_str!(\"a\"); let b = include_bytes!(\"b\"); }"
        ));
        assert!(!may_contain_mod_or_include(
            "// mod foo;\n/* mod bar; /* nested mod baz; */ include!(\"x.rs\") */\nlet s = \"mod qux; include!(\\\"y\\\")\";\nlet r = r#\"mod raw;\"#;\nlet b = br##\"mod braw;\"##;"
        ));
        assert!(!may_contain_mod_or_include(
            "#[cfg(test)] mod tests { fn include() {} let r#mod = 1; }"
        ));
        assert!(may_contain_mod_or_include(
            "#[cfg(test)] mod tests { mod nested_out_of_line; }"
        ));
        assert!(may_contain_mod_or_include("pub mod child;"));
        assert!(may_contain_mod_or_include(
            "fn f<'a>(_: &'a str) { let q = '\"'; mod child; }"
        ));
        assert!(may_contain_mod_or_include(
            "let b = b'\"'; include!(\"gen.rs\");"
        ));
        assert!(may_contain_mod_or_include(
            "let e = '\\''; std::include!(\"gen.rs\");"
        ));
        assert!(may_contain_mod_or_include(
            "cfg_if! { if #[cfg(unix)] { mod unix; } }"
        ));
        assert!(may_contain_mod_or_include(
            "macro_rules! decl { ($m:ident) => { mod $m; }; }"
        ));
        assert!(may_contain_mod_or_include(
            "let pair = ('\\u{0000_0000_0027}', '\"'); mod child;"
        ));
        assert!(may_contain_mod_or_include("let c = '\\x22'; mod child;"));
        assert!(may_contain_mod_or_include(
            "let s = \"foo\\\\\"; mod child;"
        ));
        assert!(may_contain_mod_or_include("my_macro!(var#mod child;);"));
    }

    #[test]
    fn scan_leaf_file_aliases_distinguishes_real_aliases_from_noise() {
        let tbl = filter_ident_table();

        let clean = scan_leaf_file_aliases(
            "use atty::is;\nuse std::io::Write as _;\nextern \"C\" fn c_fn(x: u32) -> usize { x as usize }\npub fn precise<'a>(s: &'a str) -> impl Iterator<Item = char> + use<'a> { let _ = s.len() as u64; s.chars() }\ntrait Tr { type Assoc; }\nstruct Raw { r#type: u32 }\n",
            tbl,
        );
        assert!(!clean.may_alias_use_ident("is"));
        assert!(!clean.may_alias_type_ident("Lazy"));
        assert!(!clean.has_any_type_or_use_alias());

        let unrelated = scan_leaf_file_aliases(
            "pub use std::fmt::Result as FmtResult;\npub type Result<T> = std::result::Result<T, MyErr>;\n",
            tbl,
        );
        assert!(!unrelated.may_alias_use_ident("is"));
        assert!(!unrelated.may_alias_use_ident("assert_matches"));
        assert!(!unrelated.may_alias_type_ident("Lazy"));
        assert!(!unrelated.may_alias_type_ident("OnceCell"));

        let aliased = scan_leaf_file_aliases(
            "pub use atty::{r#is as is_tty, Stream};\npub extern crate assert_matches as am;\npub type SharedLazy<T> where T: Send = once_cell::sync::Lazy<T>;\nmod inner { pub type SharedCell<T> = once_cell::sync::OnceCell<T>; }\n",
            tbl,
        );
        assert!(aliased.may_alias_use_ident("is"));
        assert!(aliased.may_alias_use_ident("assert_matches"));
        assert!(aliased.may_alias_type_ident("Lazy"));
        assert!(aliased.may_alias_type_ident("OnceCell"));
        assert!(!aliased.may_alias_use_ident("pin_mut"));
    }

    #[test]
    fn scan_leaf_file_aliases_skips_attributes_and_nested_brackets() {
        let tbl = filter_ident_table();

        let after_cfg_attr_type = scan_leaf_file_aliases(
            "#[cfg_attr(feature = \"ts\", ts(type = \"string\"))]\npub struct ApiId {}\n\npub use atty::is as is_tty;\n",
            tbl,
        );
        assert!(after_cfg_attr_type.may_alias_use_ident("is"));
        assert!(!after_cfg_attr_type.may_alias_type_ident("Lazy"));

        let direct_attr_type = scan_leaf_file_aliases(
            "#[cfg_attr(any(), attr(type))]\npub use atty::is as is_tty;\n",
            tbl,
        );
        assert!(direct_attr_type.may_alias_use_ident("is"));

        let after_cfg_attr_use = scan_leaf_file_aliases(
            "#[cfg_attr(any(), attr(use))]\npub struct Dummy {}\n\npub type SharedLazy<T> = once_cell::sync::Lazy<T>;\nconst _: usize = 1 as usize;\n",
            tbl,
        );
        assert!(after_cfg_attr_use.may_alias_type_ident("Lazy"));
        assert!(!after_cfg_attr_use.may_alias_use_ident("is"));

        let after_cfg_attr_extern = scan_leaf_file_aliases(
            "#[cfg_attr(any(), attr(extern crate))]\npub type SharedCell<T> = once_cell::sync::OnceCell<T>;\nconst _: usize = 1 as usize;\n",
            tbl,
        );
        assert!(after_cfg_attr_extern.may_alias_type_ident("OnceCell"));

        let path_and_extern = scan_leaf_file_aliases(
            "#[path = \"other.rs\"]\n#[attr(type)]\npub extern crate assert_matches as am;\n",
            tbl,
        );
        assert!(path_and_extern.may_alias_use_ident("assert_matches"));

        let inner_and_nested = scan_leaf_file_aliases(
            concat!(
                "#![attr(type = \"string\")]\n",
                "#! /* comment */ [attr(use, [1, [2, extern crate]])]\n",
                "#[doc = \"]\"]\n",
                "#[doc = \"\\\"]\"]\n",
                "#[doc = r#\"]\"#]\n",
                "#[doc = br##\"]\"##]\n",
                "#[doc = cr#\"]\"#]\n",
                "#[attr(']', b']', /* ] /* [ ] */ ] */ // ]\n type)]\n",
                "#[attr([1, [2, use]], r#type)]\n",
                "pub use atty::{ #[cfg(unix)] is as is_tty };\n",
                "pub type SharedLazy<#[cfg(feature = \"a\")] T> = once_cell::sync::Lazy<T>;\n",
            ),
            tbl,
        );
        assert!(inner_and_nested.may_alias_use_ident("is"));
        assert!(inner_and_nested.may_alias_type_ident("Lazy"));

        let attr_only_noise = scan_leaf_file_aliases(
            concat!(
                "#![attr(use atty::is as is_tty;)]\n",
                "#[cfg_attr(any(), attr(type SharedLazy = once_cell::sync::Lazy<u32>;))]\n",
                "#[attr(extern crate assert_matches as am;)]\n",
                "pub fn clean() {}\n",
            ),
            tbl,
        );
        assert!(!attr_only_noise.has_any_type_or_use_alias());

        let with_shebang = scan_leaf_file_aliases(
            "#!/usr/bin/env -S cargo +nightly -Zscript --use\npub type SharedLazy<T> = once_cell::sync::Lazy<T>;\nconst _: usize = 1 as usize;\n",
            tbl,
        );
        assert!(with_shebang.may_alias_type_ident("Lazy"));

        let multiline_leading_inner_attr = scan_leaf_file_aliases(
            "#![attr(\nuse)]\npub type SharedLazy<T> = once_cell::sync::Lazy<T>;\nconst _: usize = 1 as usize;\n",
            tbl,
        );
        assert!(multiline_leading_inner_attr.may_alias_type_ident("Lazy"));

        let multiline_commented_inner_attr = scan_leaf_file_aliases(
            "#! /* comment */ [attr(\nuse)]\npub type SharedLazy<T> = once_cell::sync::Lazy<T>;\nconst _: usize = 1 as usize;\n",
            tbl,
        );
        assert!(multiline_commented_inner_attr.may_alias_type_ident("Lazy"));

        for unclosed in [
            "#[",
            "#![",
            "#[ \"unclosed",
            "#[ /* unclosed",
            "#[ type A = once_cell::sync::Lazy<u32>;",
            "#![ type A = once_cell::sync::Lazy<u32>;",
            "#[ \"unclosed ] type A = once_cell::sync::Lazy<u32>;",
            "#[ /* unclosed ] type A = once_cell::sync::Lazy<u32>;",
            "#[ r#\"unclosed ] type A = once_cell::sync::Lazy<u32>;",
        ] {
            assert!(
                !scan_leaf_file_aliases(unclosed, tbl).has_any_type_or_use_alias(),
                "unclosed attribute input should terminate without alias: {unclosed:?}"
            );
        }

        for trailing_unclosed in [
            "pub type SharedLazy<T> = once_cell::sync::Lazy<T>;\n#[",
            "pub type SharedLazy<T> = once_cell::sync::Lazy<T>;\n#![",
            "pub type SharedLazy<T> = once_cell::sync::Lazy<T>;\n#[ \"unclosed",
            "pub type SharedLazy<T> = once_cell::sync::Lazy<T>;\n#[ /* unclosed",
        ] {
            assert!(
                scan_leaf_file_aliases(trailing_unclosed, tbl).may_alias_type_ident("Lazy"),
                "trailing unclosed attribute should preserve prior alias: {trailing_unclosed:?}"
            );
        }
    }
}
