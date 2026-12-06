//! Single-file AST inspection for Rust module-tree discovery (`mod` edges,
//! `#[path]`, `include!`, local mod-declaring macros, and crate-root inner attributes).

use super::runner::{BoundedRead, has_generated_marker_in_first_30_lines, read_bounded_utf8};
use super::{MAX_FILE_BYTES, WorkspaceScanStats};
use crate::context::{EnvTier, TargetKind, compact_attr_tokens, detect_crate_root_env_tier};
use crate::fragments::{
    FragmentSourceKind, FragmentStats, FragmentTreeInput, extract_fragments_from_tree_with_filter,
};
use crate::scope::{ModuleScopeSummary, summarize_source_file_scopes};
use crate::syntax_adapter::{
    GreenDecision, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, Utf8BomText,
    parse_source_file, parse_string_token_value, strip_raw_ident, walk_green_matching,
};
use rustc_hash::FxHashSet;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(super) struct ModEdge {
    pub(super) mod_name: String,
    pub(super) child_candidates: Vec<PathBuf>,
    pub(super) inline_chain: Vec<String>,
    pub(super) attr_compacts: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedDiscoveryFile {
    pub(super) is_generated: bool,
    pub(super) parsed_as_crate_root: bool,
    pub(super) mod_edges: Vec<ModEdge>,
    pub(super) included_paths: Vec<PathBuf>,
    /// Detected `(EnvTier, has_cfg_test_extern_std)` for `Lib`/`Bin`/`Example`/`Bench` crate roots.
    root_lib_env: (EnvTier, bool),
    pub(super) prefer_core_from_attrs: bool,
    pub(super) unconditional_root_lints: Vec<String>,
    pub(super) root_inner_attrs: Vec<String>,
    /// Pre-built root `ModuleScopeSummary` for crate roots and parent modules (avoids 3rd parse in `WorkspaceScopeCache`).
    pub(super) precomputed_scope: Option<Arc<ModuleScopeSummary>>,
}

impl ParsedDiscoveryFile {
    pub(super) fn env_for_target_kind(&self, tk: TargetKind) -> (EnvTier, bool) {
        if matches!(
            tk,
            TargetKind::CustomBuild | TargetKind::ProcMacro | TargetKind::Test
        ) {
            (EnvTier::Std, true)
        } else {
            self.root_lib_env.clone()
        }
    }
}

pub(super) fn disc_claiming_edges<'a>(
    disc: &'a ParsedDiscoveryFile,
    child: &Path,
) -> Vec<&'a ModEdge> {
    let mut out = Vec::new();
    for edge in &disc.mod_edges {
        let matches_child = edge.child_candidates.iter().any(|cand| {
            cand == child || (cand.is_file() && cand.canonicalize().ok().as_deref() == Some(child))
        });
        if matches_child {
            out.push(edge);
        }
    }
    out
}

pub(super) fn get_or_parse_discovery_file<'a>(
    path: &Path,
    display_path: &str,
    edition: RustEdition,
    is_crate_root: bool,
    cache: &'a mut HashMap<PathBuf, ParsedDiscoveryFile>,
    stats: &mut WorkspaceScanStats,
) -> Option<&'a ParsedDiscoveryFile> {
    let needs_upgrade = cache
        .get(path)
        .is_some_and(|d| is_crate_root && !d.parsed_as_crate_root);
    if !cache.contains_key(path) || needs_upgrade {
        let (parsed, did_ast_parse) =
            parse_discovery_file_from_disk(path, display_path, edition, is_crate_root)?;
        if did_ast_parse {
            stats.discovery_rs_files_parsed += 1;
        }
        cache.insert(path.to_path_buf(), parsed);
    }
    cache.get(path)
}

/// Reads and inspects a single `.rs` file for discovery (`Send`-safe so callers can parallelize BFS waves).
pub(super) fn parse_discovery_file_from_disk(
    path: &Path,
    display_path: &str,
    edition: RustEdition,
    is_crate_root: bool,
) -> Option<(ParsedDiscoveryFile, bool)> {
    let s = match read_bounded_utf8(path, MAX_FILE_BYTES) {
        BoundedRead::Ok(s) => s,
        _ => return None,
    };
    let is_generated = has_generated_marker_in_first_30_lines(&s);
    Some(parse_discovery_file_inner(
        path,
        display_path,
        &s,
        is_generated,
        edition,
        is_crate_root,
    ))
}

/// Skips ASCII whitespace, `//` line comments, and nested `/* ... */` block comments starting at `pos`.
#[inline]
fn skip_ws_and_comments(bytes: &[u8], mut pos: usize) -> usize {
    let len = bytes.len();
    while pos < len {
        match bytes[pos] {
            b' ' | b'\t' | b'\r' | b'\n' => pos += 1,
            b'/' if pos + 1 < len && bytes[pos + 1] == b'/' => {
                pos += 2;
                match bytes[pos..].iter().position(|&c| c == b'\n') {
                    Some(off) => pos += off + 1,
                    None => return len,
                }
            }
            b'/' if pos + 1 < len && bytes[pos + 1] == b'*' => {
                pos += 2;
                let mut depth = 1usize;
                while pos + 1 < len && depth > 0 {
                    if bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
                        depth += 1;
                        pos += 2;
                    } else if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                        depth -= 1;
                        pos += 2;
                    } else {
                        pos += 1;
                    }
                }
                if depth > 0 {
                    return len;
                }
            }
            _ => break,
        }
    }
    pos
}

/// Advances past a `"`-delimited string literal starting at `quote_pos`. Returns `None` if unclosed.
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

/// Advances past a raw string literal (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) when `i` is
/// at `r`/`b`/`c`. Returns `Some(Some(next_pos))` if a closed raw string was matched,
/// `Some(None)` if a raw string was started but unclosed, or `None` if not a raw string prefix.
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

/// Advances past a char/byte literal starting at `quote_pos`, or returns `quote_pos + 1` for lifetimes.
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
/// comments and string/char literals. Inline `mod tests { ... }` blocks and plain identifiers named
/// `include` (without `!`) do not trigger a discovery AST parse unless an out-of-line `mod` or
/// `include!` also appears inside them.
pub(super) fn may_contain_mod_or_include(body: &str) -> bool {
    if !body.contains("mod") && !body.contains("include") {
        return false;
    }
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        match b {
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                match bytes[i..].iter().position(|&c| c == b'\n') {
                    Some(off) => i += off + 1,
                    None => break,
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                let mut depth = 1usize;
                while i + 1 < len && depth > 0 {
                    if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if depth > 0 {
                    break;
                }
            }
            b'"' => match skip_quoted_string(bytes, i) {
                Some(next) => i = next,
                None => break,
            },
            b'\'' => {
                i = skip_char_literal_or_tick(body, bytes, i);
            }
            b if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 => {
                if let Some(raw_res) = try_skip_raw_string(bytes, i) {
                    match raw_res {
                        Some(next) => {
                            i = next;
                            continue;
                        }
                        None => break,
                    }
                }
                // Check `b"..."`, `c"..."`, `b'...'` prefixes before identifier scan.
                if (b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"') {
                    i += 1;
                    continue;
                }
                if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                    continue;
                }

                let start = i;
                i += 1;
                while i < len {
                    let nb = bytes[i];
                    if nb.is_ascii_alphanumeric() || nb == b'_' || nb >= 0x80 {
                        i += 1;
                    } else {
                        break;
                    }
                }
                let word = &bytes[start..i];
                if word == b"mod" {
                    // `r#mod` is an identifier, not the `mod` keyword (but `var#mod` is not `r#mod`).
                    if start >= 2
                        && &bytes[start - 2..start] == b"r#"
                        && (start == 2
                            || !(bytes[start - 3].is_ascii_alphanumeric()
                                || bytes[start - 3] == b'_'
                                || bytes[start - 3] >= 0x80))
                    {
                        continue;
                    }
                    // Skip inline `mod <ident> { ... }` (e.g. `#[cfg(test)] mod tests { ... }`)
                    // while continuing to scan inside its body for any nested out-of-line `mod child;`.
                    let mut p = skip_ws_and_comments(bytes, i);
                    if p + 2 <= len && &bytes[p..p + 2] == b"r#" {
                        p += 2;
                    }
                    if p < len
                        && (bytes[p].is_ascii_alphabetic() || bytes[p] == b'_' || bytes[p] >= 0x80)
                    {
                        p += 1;
                        while p < len
                            && (bytes[p].is_ascii_alphanumeric()
                                || bytes[p] == b'_'
                                || bytes[p] >= 0x80)
                        {
                            p += 1;
                        }
                        let after_name = skip_ws_and_comments(bytes, p);
                        if bytes.get(after_name) == Some(&b'{') {
                            i = after_name + 1;
                            continue;
                        }
                    }
                    return true;
                }
                if word == b"include" {
                    let after = skip_ws_and_comments(bytes, i);
                    if bytes.get(after) == Some(&b'!') {
                        return true;
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

/// Advances past a `[...]` bracket group starting at `open_bracket` (skipping nested brackets,
/// strings, char literals, and comments). Returns the byte index just after the matching `]`.
fn skip_bracket_group(body: &str, bytes: &[u8], open_bracket: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = open_bracket + 1;
    let mut depth = 1usize;
    while i < len && depth > 0 {
        match bytes[i] {
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                i += bytes[i..].iter().position(|&c| c == b'\n')? + 1;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                let mut cd = 1usize;
                while i + 1 < len && cd > 0 {
                    if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        cd += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        cd -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if cd > 0 {
                    return None;
                }
            }
            b'"' => i = skip_quoted_string(bytes, i)?,
            b'\'' => i = skip_char_literal_or_tick(body, bytes, i),
            b if b.is_ascii_alphabetic() || b == b'_' => {
                if let Some(raw_res) = try_skip_raw_string(bytes, i) {
                    i = raw_res?;
                    continue;
                }
                if (b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"') {
                    i = skip_quoted_string(bytes, i + 1)?;
                    continue;
                }
                if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
                    i = skip_char_literal_or_tick(body, bytes, i + 1);
                    continue;
                }
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (depth == 0).then_some(i)
}

/// Compacts an attribute slice (`#[...]` / `#![...]`) identically to `compact_attr_tokens`,
/// returning `None` if `reject_path_ident` is true and a `path` identifier appears (so `#[path]` /
/// `#[cfg_attr(..., path = "...")]` fall back to full AST parsing) or on non-ASCII/unclosed tokens.
fn compact_lexed_attr(slice: &str, reject_path_ident: bool) -> Option<String> {
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                match bytes[i..].iter().position(|&c| c == b'\n') {
                    Some(off) => i += off + 1,
                    None => break,
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                let mut cd = 1usize;
                while i + 1 < len && cd > 0 {
                    if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        cd += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        cd -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if cd > 0 {
                    return None;
                }
            }
            b'"' => {
                let next = skip_quoted_string(bytes, i)?;
                out.push_str(&slice[i..next]);
                i = next;
            }
            b'\'' => {
                let next = skip_char_literal_or_tick(slice, bytes, i);
                out.push_str(&slice[i..next]);
                i = next;
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                if let Some(raw_res) = try_skip_raw_string(bytes, i) {
                    let next = raw_res?;
                    out.push_str(&slice[i..next]);
                    i = next;
                    continue;
                }
                if (b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"') {
                    let next = skip_quoted_string(bytes, i + 1)?;
                    out.push_str(&slice[i..next]);
                    i = next;
                    continue;
                }
                if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
                    let next = skip_char_literal_or_tick(slice, bytes, i + 1);
                    out.push_str(&slice[i..next]);
                    i = next;
                    continue;
                }
                if b == b'r'
                    && bytes.get(i + 1) == Some(&b'#')
                    && bytes
                        .get(i + 2)
                        .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
                {
                    let start = i + 2;
                    i = start + 1;
                    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                        i += 1;
                    }
                    let ident = &slice[start..i];
                    if reject_path_ident && ident == "path" {
                        return None;
                    }
                    out.push_str(ident);
                    continue;
                }
                let start = i;
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &slice[start..i];
                if reject_path_ident && ident == "path" {
                    return None;
                }
                out.push_str(ident);
            }
            b if b < 0x80 => {
                out.push(b as char);
                i += 1;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Sound zero-AST discovery fast-path for non-crate-root `@generated` files (e.g. `aws-sdk-s3`
/// `operation.rs`, `operation/*.rs`, `config.rs`). Extracts top-level out-of-line `mod <ident>;`
/// edges with exact inner/outer `attr_compacts` and falls back (`None`) to full AST parsing on any
/// `macro_rules!`, `include!`, `#[path]`, `mod` inside braces/parens/macros, unbalanced delimiters,
/// or non-ASCII syntax outside literals/comments.
pub(super) fn try_fast_extract_mod_edges(
    body: &str,
    file_dir: &Path,
    base_mod_dir: &Path,
) -> Option<Vec<ModEdge>> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut delim_stack: Vec<u8> = Vec::with_capacity(16);
    let mut file_inner_attrs: Vec<String> = Vec::new();
    let mut pending_outer_attrs: Vec<(usize, usize)> = Vec::new();
    let mut mod_edges: Vec<ModEdge> = Vec::new();
    let mut mod_prefix_ok = true;
    let mut saw_pub = false;
    let mut saw_pub_paren = false;

    while i < len {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                match bytes[i..].iter().position(|&c| c == b'\n') {
                    Some(off) => i += off + 1,
                    None => break,
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                let mut cd = 1usize;
                while i + 1 < len && cd > 0 {
                    if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        cd += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        cd -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if cd > 0 {
                    return None;
                }
            }
            b'"' => {
                i = skip_quoted_string(bytes, i)?;
                if delim_stack.is_empty() {
                    mod_prefix_ok = false;
                    saw_pub = false;
                    saw_pub_paren = false;
                    pending_outer_attrs.clear();
                }
            }
            b'\'' => {
                i = skip_char_literal_or_tick(body, bytes, i);
                if delim_stack.is_empty() {
                    mod_prefix_ok = false;
                    saw_pub = false;
                    saw_pub_paren = false;
                    pending_outer_attrs.clear();
                }
            }
            b'#' if delim_stack.is_empty() => {
                let p1 = skip_ws_and_comments(bytes, i + 1);
                if bytes.get(p1) == Some(&b'!') {
                    if !mod_edges.is_empty() {
                        return None;
                    }
                    let p2 = skip_ws_and_comments(bytes, p1 + 1);
                    if bytes.get(p2) != Some(&b'[') {
                        return None;
                    }
                    let end = skip_bracket_group(body, bytes, p2)?;
                    file_inner_attrs.push(compact_lexed_attr(&body[i..end], false)?);
                    i = end;
                } else if bytes.get(p1) == Some(&b'[') {
                    let end = skip_bracket_group(body, bytes, p1)?;
                    if saw_pub {
                        return None;
                    }
                    if mod_prefix_ok {
                        pending_outer_attrs.push((i, end));
                    }
                    i = end;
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
                    if b == b'(' && mod_prefix_ok && saw_pub && !saw_pub_paren {
                        saw_pub_paren = true;
                    } else {
                        mod_prefix_ok = false;
                        saw_pub = false;
                        saw_pub_paren = false;
                        pending_outer_attrs.clear();
                    }
                }
                delim_stack.push(closer);
                i += 1;
            }
            b')' | b']' | b'}' => {
                if delim_stack.pop() != Some(b) {
                    return None;
                }
                if delim_stack.is_empty() && b == b'}' {
                    mod_prefix_ok = true;
                    saw_pub = false;
                    saw_pub_paren = false;
                    pending_outer_attrs.clear();
                }
                i += 1;
            }
            b';' => {
                if delim_stack.is_empty() {
                    mod_prefix_ok = true;
                    saw_pub = false;
                    saw_pub_paren = false;
                    pending_outer_attrs.clear();
                }
                i += 1;
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                if let Some(raw_res) = try_skip_raw_string(bytes, i) {
                    i = raw_res?;
                    if delim_stack.is_empty() {
                        mod_prefix_ok = false;
                        saw_pub = false;
                        saw_pub_paren = false;
                        pending_outer_attrs.clear();
                    }
                    continue;
                }
                if (b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"') {
                    i = skip_quoted_string(bytes, i + 1)?;
                    if delim_stack.is_empty() {
                        mod_prefix_ok = false;
                        saw_pub = false;
                        saw_pub_paren = false;
                        pending_outer_attrs.clear();
                    }
                    continue;
                }
                if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
                    i = skip_char_literal_or_tick(body, bytes, i + 1);
                    if delim_stack.is_empty() {
                        mod_prefix_ok = false;
                        saw_pub = false;
                        saw_pub_paren = false;
                        pending_outer_attrs.clear();
                    }
                    continue;
                }
                if b == b'r'
                    && bytes.get(i + 1) == Some(&b'#')
                    && bytes
                        .get(i + 2)
                        .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
                {
                    i += 3;
                    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                        i += 1;
                    }
                    if delim_stack.is_empty() {
                        mod_prefix_ok = false;
                        saw_pub = false;
                        saw_pub_paren = false;
                        pending_outer_attrs.clear();
                    }
                    continue;
                }

                let start = i;
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &bytes[start..i];
                if word == b"macro_rules"
                    && bytes.get(skip_ws_and_comments(bytes, i)) == Some(&b'!')
                {
                    return None;
                }
                if word == b"include" && bytes.get(skip_ws_and_comments(bytes, i)) == Some(&b'!') {
                    return None;
                }
                if word == b"mod" {
                    if !delim_stack.is_empty() || !mod_prefix_ok {
                        return None;
                    }
                    let mut p = skip_ws_and_comments(bytes, i);
                    if p + 2 <= len && &bytes[p..p + 2] == b"r#" {
                        p += 2;
                    }
                    if p >= len || !(bytes[p].is_ascii_alphabetic() || bytes[p] == b'_') {
                        return None;
                    }
                    let name_start = p;
                    p += 1;
                    while p < len && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
                        p += 1;
                    }
                    let mod_name = body[name_start..p].to_string();
                    let after = skip_ws_and_comments(bytes, p);
                    match bytes.get(after) {
                        Some(&b';') => {
                            let mut attr_compacts = Vec::with_capacity(
                                file_inner_attrs.len() + pending_outer_attrs.len(),
                            );
                            attr_compacts.extend(file_inner_attrs.iter().cloned());
                            for &(as_, ae) in &pending_outer_attrs {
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
                            mod_prefix_ok = true;
                            saw_pub = false;
                            saw_pub_paren = false;
                            pending_outer_attrs.clear();
                            i = after + 1;
                        }
                        Some(&b'{') => {
                            mod_prefix_ok = false;
                            saw_pub = false;
                            saw_pub_paren = false;
                            pending_outer_attrs.clear();
                            delim_stack.push(b'}');
                            i = after + 1;
                        }
                        _ => return None,
                    }
                    continue;
                }

                if delim_stack.is_empty() {
                    if word == b"pub" && mod_prefix_ok && !saw_pub {
                        saw_pub = true;
                    } else {
                        mod_prefix_ok = false;
                        saw_pub = false;
                        saw_pub_paren = false;
                        pending_outer_attrs.clear();
                    }
                }
            }
            b if b < 0x80 => {
                if delim_stack.is_empty() {
                    mod_prefix_ok = false;
                    saw_pub = false;
                    saw_pub_paren = false;
                    pending_outer_attrs.clear();
                }
                i += 1;
            }
            _ => return None,
        }
    }

    if !delim_stack.is_empty() {
        return None;
    }
    Some(mod_edges)
}

fn parse_discovery_file_inner(
    file_path: &Path,
    display_path: &str,
    raw_text: &str,
    is_generated: bool,
    edition: RustEdition,
    is_crate_root: bool,
) -> (ParsedDiscoveryFile, bool) {
    let bom = Utf8BomText::new(raw_text);
    // Leaf `.rs` files without a standalone `mod` or `include` token cannot declare child modules or `include!` edges.
    if !is_crate_root && !may_contain_mod_or_include(bom.body) {
        return (
            ParsedDiscoveryFile {
                is_generated,
                parsed_as_crate_root: false,
                mod_edges: Vec::new(),
                included_paths: Vec::new(),
                root_lib_env: (EnvTier::Std, true),
                prefer_core_from_attrs: false,
                unconditional_root_lints: Vec::new(),
                root_inner_attrs: Vec::new(),
                precomputed_scope: None,
            },
            false,
        );
    }

    let file_dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    let fname = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let base_mod_dir = if is_crate_root || fname == "mod.rs" {
        file_dir.to_path_buf()
    } else {
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        file_dir.join(stem)
    };

    // Non-crate-root `@generated` files only need `mod_edges` / `included_paths` (never `precomputed_scope`
    // or root env). Extract straightforward top-level `mod <ident>;` edges without building a full AST.
    if !is_crate_root
        && is_generated
        && let Some(mod_edges) = try_fast_extract_mod_edges(bom.body, file_dir, &base_mod_dir)
    {
        return (
            ParsedDiscoveryFile {
                is_generated: true,
                parsed_as_crate_root: false,
                mod_edges,
                included_paths: Vec::new(),
                root_lib_env: (EnvTier::Std, true),
                prefer_core_from_attrs: false,
                unconditional_root_lints: Vec::new(),
                root_inner_attrs: Vec::new(),
                precomputed_scope: None,
            },
            false,
        );
    }

    let parsed = parse_source_file(bom.body, edition);

    // File-level inner `#![...]` attributes on non-root module files also apply to child modules declared inside them.
    let mut file_inner_attrs = Vec::new();
    for child in parsed.root.children() {
        if child.kind() == SyntaxKind::ATTR {
            let compact = compact_attr_tokens(&child);
            if compact.starts_with("#![") {
                file_inner_attrs.push(compact);
            }
        }
    }
    let initial_tree_attrs: &[String] = if is_crate_root {
        &[]
    } else {
        &file_inner_attrs
    };

    let mut mod_edges = Vec::new();
    let mut included_paths = Vec::new();
    let local_mod_macros = if bom.body.contains("macro_rules!") {
        collect_local_mod_declaring_macros(&parsed.root)
    } else {
        FxHashSet::default()
    };

    // Scan main AST + filtered macro fragments (only when at least one non-`include!` macro call
    // exists in the file, skipping a second full-tree walk on pure `mod ...;` index files).
    let mut saw_non_include_macro = false;
    collect_mod_and_include_from_tree(
        &parsed.root,
        file_dir,
        &base_mod_dir,
        &[],
        initial_tree_attrs,
        &local_mod_macros,
        &mut mod_edges,
        &mut included_paths,
        &mut saw_non_include_macro,
    );

    if saw_non_include_macro {
        let mut seen_spans = FxHashSet::default();
        let mut frag_stats = FragmentStats::default();
        let frags = extract_fragments_from_tree_with_filter(
            FragmentTreeInput {
                root: &parsed.root,
                src: bom.body,
                body_base: 0,
                edition,
            },
            &mut seen_spans,
            &mut frag_stats,
            false,
            |_macro_name, inner_src| {
                may_contain_mod_or_include(inner_src)
                    || (!local_mod_macros.is_empty()
                        && local_mod_macros
                            .iter()
                            .any(|m| inner_src.contains(m.as_str())))
            },
        );
        let mut nested_macro_dummy = false;
        for frag in &frags {
            // Compute enclosing inline `mod` chain & outer attributes for `frag.host_node` in `parsed.root`.
            let (inline_chain, frag_mod_dir, mut host_attrs) =
                enclosing_inline_mod_context(&frag.host_node, &base_mod_dir, initial_tree_attrs);
            if let FragmentSourceKind::MacroArg { ref macro_name, .. } = frag.source_kind {
                let leaf = macro_name.rsplit("::").next().unwrap_or(macro_name);
                if matches!(leaf, "cfg_if" | "cfg_select") {
                    host_attrs.push("#[cfg(cfg_if)]".to_string());
                }
            }
            collect_mod_and_include_from_tree(
                &frag.root,
                file_dir,
                &frag_mod_dir,
                &inline_chain,
                &host_attrs,
                &local_mod_macros,
                &mut mod_edges,
                &mut included_paths,
                &mut nested_macro_dummy,
            );
        }
    }

    let mut root_lib_env = (EnvTier::Std, true);
    let mut prefer_core_from_attrs = false;
    let mut unconditional_root_lints = Vec::new();
    let mut root_inner_attrs = Vec::new();

    if is_crate_root {
        root_lib_env = detect_crate_root_env_tier(&parsed.root, TargetKind::Lib);
        for compact in file_inner_attrs {
            if (compact.contains("std_instead_of_core")
                || compact.contains("alloc_instead_of_core"))
                && (compact.starts_with("#![warn(")
                    || compact.starts_with("#![deny(")
                    || compact.starts_with("#![forbid("))
            {
                prefer_core_from_attrs = true;
            }
            // Unconditional crate-root lint attributes (`#![warn(...)]`, `#![deny(...)]`, `#![forbid(...)]`,
            // `#![allow(...)]`, `#![expect(...)]`), strictly excluding `#![cfg_attr(...)]`.
            if compact.starts_with("#![warn(")
                || compact.starts_with("#![deny(")
                || compact.starts_with("#![forbid(")
                || compact.starts_with("#![allow(")
                || compact.starts_with("#![expect(")
            {
                unconditional_root_lints.push(compact.clone());
            }
            root_inner_attrs.push(compact);
        }
    }

    // Pre-seed `ModuleScopeSummary` for non-generated crate roots and parent modules while `parsed.root`
    // is already in memory so `WorkspaceScopeCache` never re-parses active parent files during parallel scans.
    // `@generated` modules skip eager scope summarization (loaded lazily on demand if a non-generated child queries them).
    let precomputed_scope = if !is_generated && (is_crate_root || !mod_edges.is_empty()) {
        let ext_parent_key = (!is_crate_root).then(|| display_path.to_string());
        Some(summarize_source_file_scopes(
            &parsed.root,
            display_path,
            ext_parent_key,
        ))
    } else {
        None
    };

    (
        ParsedDiscoveryFile {
            is_generated,
            parsed_as_crate_root: is_crate_root,
            mod_edges,
            included_paths,
            root_lib_env,
            prefer_core_from_attrs,
            unconditional_root_lints,
            root_inner_attrs,
            precomputed_scope,
        },
        true,
    )
}

fn enclosing_inline_mod_context(
    host_node: &SyntaxNode,
    root_mod_dir: &Path,
    initial_attrs: &[String],
) -> (Vec<String>, PathBuf, Vec<String>) {
    let mut chain = Vec::new();
    let mut attrs = initial_attrs.to_vec();
    let mut anc_list: Vec<SyntaxNode> = host_node.ancestors().collect();
    anc_list.reverse();

    let mut curr_dir = root_mod_dir.to_path_buf();
    for anc in anc_list {
        if anc.kind() == SyntaxKind::SOURCE_FILE {
            continue;
        }
        for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
            attrs.push(compact_attr_tokens(&attr));
        }
        if anc.kind() == SyntaxKind::MODULE {
            let Some(name) = module_item_name(&anc) else {
                continue;
            };
            chain.push(name.clone());
            let explicit = extract_path_attrs_on_module(&anc);
            if let Some((_, first_rel)) = explicit.first() {
                curr_dir = curr_dir.join(first_rel);
            } else {
                curr_dir = curr_dir.join(&name);
            }
        }
    }
    (chain, curr_dir, attrs)
}

fn enclosing_mod_context_for_discovery(
    node: &SyntaxNode,
    base_mod_dir: &Path,
    initial_chain: &[String],
    initial_attrs: &[String],
) -> (Vec<String>, PathBuf, Vec<String>) {
    let mut mod_ancs: Vec<SyntaxNode> = Vec::new();
    for anc in node.ancestors().skip(1) {
        if anc.kind() == SyntaxKind::MODULE {
            mod_ancs.push(anc);
        }
    }
    if mod_ancs.is_empty() {
        return (
            initial_chain.to_vec(),
            base_mod_dir.to_path_buf(),
            initial_attrs.to_vec(),
        );
    }
    mod_ancs.reverse();
    let mut full_chain = initial_chain.to_vec();
    let mut curr_dir = base_mod_dir.to_path_buf();
    let mut acc_attrs = initial_attrs.to_vec();
    for m in mod_ancs {
        let Some(name) = module_item_name(&m) else {
            continue;
        };
        for attr in m.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
            acc_attrs.push(compact_attr_tokens(&attr));
        }
        if let Some(item_list) = m.children().find(|c| c.kind() == SyntaxKind::ITEM_LIST) {
            for inner_attr in item_list
                .children()
                .filter(|c| c.kind() == SyntaxKind::ATTR)
            {
                let c = compact_attr_tokens(&inner_attr);
                if c.starts_with("#![") {
                    acc_attrs.push(c);
                }
            }
        }
        let explicit = extract_path_attrs_on_module(&m);
        if let Some((_, first_rel)) = explicit.first() {
            curr_dir = curr_dir.join(first_rel);
        } else {
            curr_dir = curr_dir.join(&name);
        }
        full_chain.push(name);
    }
    (full_chain, curr_dir, acc_attrs)
}

#[allow(clippy::too_many_arguments)]
fn collect_mod_and_include_from_tree(
    tree_root: &SyntaxNode,
    file_dir: &Path,
    base_mod_dir: &Path,
    initial_chain: &[String],
    initial_attrs: &[String],
    local_mod_macros: &FxHashSet<String>,
    mod_edges: &mut Vec<ModEdge>,
    included_paths: &mut Vec<PathBuf>,
    saw_non_include_macro: &mut bool,
) {
    walk_green_matching(
        tree_root,
        usize::MAX,
        |view| match view.kind() {
            SyntaxKind::MACRO_RULES | SyntaxKind::MACRO_DEF | SyntaxKind::ATTR => {
                GreenDecision::Skip
            }
            SyntaxKind::MODULE => {
                if view.has_child_kind(SyntaxKind::ITEM_LIST) {
                    GreenDecision::Descend
                } else {
                    GreenDecision::MatchAndSkip
                }
            }
            SyntaxKind::MACRO_CALL => {
                let leaf = view.macro_call_leaf_name();
                if leaf != Some("include") {
                    *saw_non_include_macro = true;
                }
                let is_relevant =
                    leaf.is_some_and(|l| l == "include" || local_mod_macros.contains(l));
                if is_relevant {
                    GreenDecision::MatchAndSkip
                } else {
                    GreenDecision::Skip
                }
            }
            _ => GreenDecision::Descend,
        },
        |node| match node.kind() {
            SyntaxKind::MODULE => {
                let Some(mod_name) = module_item_name(&node) else {
                    return;
                };
                let (full_chain, curr_dir, mut acc_attrs) = enclosing_mod_context_for_discovery(
                    &node,
                    base_mod_dir,
                    initial_chain,
                    initial_attrs,
                );
                for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    acc_attrs.push(compact_attr_tokens(&attr));
                }
                let explicit_paths = extract_path_attrs_on_module(&node);
                if !explicit_paths.is_empty() {
                    let has_unconditional_path = explicit_paths
                        .iter()
                        .any(|(pred, _)| pred.is_none() || pred.as_deref() == Some("all()"));
                    // Emit a separate `ModEdge` per `#[path]` / `#[cfg_attr(pred, path)]` so paired
                    // platform `cfg_attr` attributes attach every target file with its `cfg` guard.
                    for (opt_cfg_pred, rel) in explicit_paths {
                        let mut cands = vec![curr_dir.join(&rel)];
                        if curr_dir != file_dir {
                            cands.push(file_dir.join(&rel));
                        }
                        let mut edge_attrs = acc_attrs.clone();
                        if let Some(pred) = opt_cfg_pred
                            && pred != "all()"
                        {
                            edge_attrs.push(format!("#[cfg({pred})]"));
                        }
                        mod_edges.push(ModEdge {
                            mod_name: mod_name.clone(),
                            child_candidates: cands,
                            inline_chain: full_chain.clone(),
                            attr_compacts: edge_attrs,
                        });
                    }
                    // When every `#[path]` attribute is conditional (`#[cfg_attr(pred, path = ...)]`),
                    // Rust falls back to the default module filename (`<name>.rs` / `<name>/mod.rs`)
                    // whenever all predicates are false — keep that fallback edge reachable too.
                    if !has_unconditional_path {
                        mod_edges.push(ModEdge {
                            mod_name: mod_name.clone(),
                            child_candidates: default_mod_child_candidates(
                                &curr_dir,
                                file_dir,
                                base_mod_dir,
                                &mod_name,
                            ),
                            inline_chain: full_chain,
                            attr_compacts: acc_attrs,
                        });
                    }
                } else {
                    mod_edges.push(ModEdge {
                        mod_name: mod_name.clone(),
                        child_candidates: default_mod_child_candidates(
                            &curr_dir,
                            file_dir,
                            base_mod_dir,
                            &mod_name,
                        ),
                        inline_chain: full_chain,
                        attr_compacts: acc_attrs,
                    });
                }
            }
            SyntaxKind::MACRO_CALL => {
                if let Some(inc_rel) = extract_literal_include_path(&node) {
                    let resolved = file_dir.join(inc_rel);
                    if resolved.is_file()
                        && let Ok(can) = resolved.canonicalize()
                    {
                        included_paths.push(can);
                    }
                } else if !local_mod_macros.is_empty()
                    && let Some((callee, idents)) = extract_local_mod_macro_call(&node)
                    && local_mod_macros.contains(&callee)
                {
                    let (full_chain, curr_dir, mut acc_attrs) = enclosing_mod_context_for_discovery(
                        &node,
                        base_mod_dir,
                        initial_chain,
                        initial_attrs,
                    );
                    for attr in node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                        acc_attrs.push(compact_attr_tokens(&attr));
                    }
                    for mod_name in idents {
                        mod_edges.push(ModEdge {
                            mod_name: mod_name.clone(),
                            child_candidates: default_mod_child_candidates(
                                &curr_dir,
                                file_dir,
                                base_mod_dir,
                                &mod_name,
                            ),
                            inline_chain: full_chain.clone(),
                            attr_compacts: acc_attrs.clone(),
                        });
                    }
                }
            }
            _ => {}
        },
    );
}

fn default_mod_child_candidates(
    curr_dir: &Path,
    file_dir: &Path,
    base_mod_dir: &Path,
    mod_name: &str,
) -> Vec<PathBuf> {
    let mut out = vec![
        curr_dir.join(format!("{mod_name}.rs")),
        curr_dir.join(mod_name).join("mod.rs"),
    ];
    // If `foo.rs` was itself loaded via `#[path = "dir/foo.rs"]`, `rustc` resolves its submodules
    // relative to `file_dir` (`dir/`) rather than `file_dir.join("foo")`.
    if base_mod_dir != file_dir
        && let Ok(rel_sub) = curr_dir.strip_prefix(base_mod_dir)
    {
        let alt_dir = file_dir.join(rel_sub);
        out.push(alt_dir.join(format!("{mod_name}.rs")));
        out.push(alt_dir.join(mod_name).join("mod.rs"));
    }
    out
}

/// Finds same-file `macro_rules! foo { ... mod $m; ... }` helper macros (used across `tokio`, `clap`, etc.).
fn collect_local_mod_declaring_macros(root: &SyntaxNode) -> FxHashSet<String> {
    let mut out = FxHashSet::default();
    walk_green_matching(
        root,
        usize::MAX,
        |view| match view.kind() {
            SyntaxKind::MACRO_RULES => GreenDecision::MatchAndSkip,
            SyntaxKind::ATTR => GreenDecision::Skip,
            _ => GreenDecision::Descend,
        },
        |node| {
            let Some(name) = node
                .children()
                .find(|c| c.kind() == SyntaxKind::NAME)
                .and_then(|n| n.first_token())
                .map(|t| strip_raw_ident(t.text()).to_string())
            else {
                return;
            };
            let toks: Vec<_> = node
                .descendants_with_tokens()
                .filter_map(NodeOrToken::into_token)
                .filter(|t| !t.kind().is_trivia())
                .collect();
            // Match `mod $ <ident> ;` inside the macro body.
            let declares_mod = toks.windows(4).any(|w| {
                w[0].kind() == SyntaxKind::MOD_KW
                    && w[1].kind() == SyntaxKind::DOLLAR
                    && w[2].kind() == SyntaxKind::IDENT
                    && w[3].kind() == SyntaxKind::SEMICOLON
            });
            if declares_mod {
                out.insert(name);
            }
        },
    );
    out
}

fn extract_local_mod_macro_call(macro_call: &SyntaxNode) -> Option<(String, Vec<String>)> {
    let path_node = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)?;
    let leaf = path_node
        .descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| t.kind() == SyntaxKind::IDENT)
        .last()?;
    let callee = strip_raw_ident(leaf.text()).to_string();
    let tt = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let mut idents = Vec::new();
    for elem in tt.children_with_tokens() {
        if let NodeOrToken::Token(tok) = elem
            && tok.kind() == SyntaxKind::IDENT
        {
            idents.push(strip_raw_ident(tok.text()).to_string());
        }
    }
    (!idents.is_empty()).then_some((callee, idents))
}

fn module_item_name(mod_node: &SyntaxNode) -> Option<String> {
    mod_node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)
        .and_then(|n| n.first_token())
        .map(|t| strip_raw_ident(t.text()).to_string())
}

/// Extracts `(optional_cfg_attr_predicate, path_value)` from both `#[path = "..."]` and `#[cfg_attr(pred, path = "...")]` on a `MODULE`.
fn extract_path_attrs_on_module(mod_node: &SyntaxNode) -> Vec<(Option<String>, String)> {
    let mut out = Vec::new();
    for attr in mod_node.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
        let compact = compact_attr_tokens(&attr);
        let opt_cfg_pred = compact
            .strip_prefix("#[cfg_attr(")
            .and_then(|s| s.strip_suffix(")]"))
            .and_then(crate::context::split_top_level_comma_once)
            .map(|(pred, _)| pred.trim().to_string());

        let toks: Vec<_> = attr
            .descendants_with_tokens()
            .filter_map(NodeOrToken::into_token)
            .filter(|t| !t.kind().is_trivia())
            .collect();
        for win in toks.windows(3) {
            if win[0].kind() == SyntaxKind::IDENT
                && strip_raw_ident(win[0].text()) == "path"
                && win[1].kind() == SyntaxKind::EQ
                && let Some(val) = parse_string_token_value(&win[2])
            {
                out.push((opt_cfg_pred.clone(), val));
            }
        }
    }
    out
}

/// Extracts `"path/to/file.rs"` from a literal `include!("path/to/file.rs")` call, ignoring `include!(concat!(...))`.
fn extract_literal_include_path(macro_call: &SyntaxNode) -> Option<String> {
    let path_node = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::PATH)?;
    let leaf = path_node
        .descendants_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| t.kind() == SyntaxKind::IDENT)
        .last()?;
    if strip_raw_ident(leaf.text()) != "include" {
        return None;
    }
    let tt = macro_call
        .children()
        .find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let inner_toks: Vec<_> = tt
        .children_with_tokens()
        .filter_map(NodeOrToken::into_token)
        .filter(|t| !t.kind().is_trivia())
        .collect();
    // Expect `[L_PAREN, STRING, R_PAREN]` (optionally with trailing comma `[L_PAREN, STRING, COMMA, R_PAREN]`).
    if inner_toks.len() == 3 || (inner_toks.len() == 4 && inner_toks[2].kind() == SyntaxKind::COMMA)
    {
        return parse_string_token_value(&inner_toks[1]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::may_contain_mod_or_include;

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
        // Long unicode char escapes with underscores must not desync subsequent string quotes.
        assert!(may_contain_mod_or_include(
            "let pair = ('\\u{0000_0000_0027}', '\"'); mod child;"
        ));
        assert!(may_contain_mod_or_include("let c = '\\x22'; mod child;"));
        assert!(may_contain_mod_or_include(
            "let s = \"foo\\\\\"; mod child;"
        ));
        // `ident#mod` inside macro DSLs is not a raw identifier `r#mod`.
        assert!(may_contain_mod_or_include("my_macro!(var#mod child;);"));
    }

    #[test]
    fn fast_extract_mod_edges_matches_ast_and_falls_back_on_complex_syntax() {
        use super::{parse_discovery_file_inner, try_fast_extract_mod_edges};
        use crate::syntax_adapter::RustEdition;
        use std::path::Path;

        let file_path = Path::new("/ws/src/config.rs");
        let file_dir = Path::new("/ws/src");
        let base_mod_dir = Path::new("/ws/src/config");

        let generated_src = r##"// Code generated by software.amazon.smithy.rust.codegen.smithy-rs. DO NOT EDIT.
#![allow(clippy::empty_line_after_doc_comments)]
#![allow(missing_docs)]

/// Doc mentioning `mod fake;` and `include!("nope.rs")`.
#[derive(Debug, Clone)]
pub struct Config {
    field: &'static str,
}

impl Config {
    pub fn check(&self) {
        let _s = "mod in_string; include!(\"x.rs\");";
        let _r = r#"mod in_raw;"#;
        let _q = '"';
        let r#mod = 1;
        let _ = r#mod;
    }
}

#[cfg(test)]
mod inline_tests {
    fn helper() {
        let _ = 1;
    }
}

pub mod endpoint;

#[cfg(feature = "http")]
#[allow(dead_code)]
pub(crate) mod http;

pub mod r#type;
"##;

        let fast_edges = try_fast_extract_mod_edges(generated_src, file_dir, base_mod_dir)
            .expect("straightforward generated file must take fast path");
        let (ast_disc, did_ast) = parse_discovery_file_inner(
            file_path,
            "src/config.rs",
            generated_src,
            false,
            RustEdition::Edition2024,
            false,
        );
        assert!(did_ast);
        assert_eq!(fast_edges.len(), ast_disc.mod_edges.len());
        for (fast, ast) in fast_edges.iter().zip(&ast_disc.mod_edges) {
            assert_eq!(fast.mod_name, ast.mod_name);
            assert_eq!(fast.child_candidates, ast.child_candidates);
            assert_eq!(fast.inline_chain, ast.inline_chain);
            assert_eq!(fast.attr_compacts, ast.attr_compacts);
        }

        // Complex cases MUST return `None` so full AST discovery runs without loss of fidelity.
        for fallback_case in [
            "#[path = \"custom.rs\"] pub mod a;",
            "#[cfg_attr(unix, path = \"u.rs\")] pub mod a;",
            "include!(\"generated_part.rs\"); pub mod a;",
            "macro_rules! decl { ($m:ident) => { mod $m; }; } decl!(a);",
            "mod outer { pub mod nested; }",
            "cfg_if::cfg_if! { if #[cfg(unix)] { pub mod unix; } }",
            "fn unbalanced() { pub mod a;",
        ] {
            assert!(
                try_fast_extract_mod_edges(fallback_case, file_dir, base_mod_dir).is_none(),
                "expected AST fallback for `{fallback_case}`"
            );
        }

        // Conditional `#[cfg_attr(pred, path = "...")]` must preserve BOTH the conditional target
        // (with full balanced predicate, never truncated at inner commas) AND the default fallback file.
        let cfg_attr_src = r#"
#[cfg_attr(any(windows, miri), path = "windows_syscalls.rs")]
pub(crate) mod syscalls;
"#;
        let (disc, did_ast) = parse_discovery_file_inner(
            Path::new("/ws/src/io/mod.rs"),
            "src/io/mod.rs",
            cfg_attr_src,
            false,
            RustEdition::Edition2024,
            false,
        );
        assert!(did_ast);
        assert_eq!(
            disc.mod_edges.len(),
            2,
            "expected conditional path edge + default fallback edge: {:?}",
            disc.mod_edges
        );
        assert_eq!(
            disc.mod_edges[0].child_candidates,
            vec![std::path::PathBuf::from("/ws/src/io/windows_syscalls.rs")]
        );
        assert!(
            disc.mod_edges[0]
                .attr_compacts
                .iter()
                .any(|a| a == "#[cfg(any(windows,miri))]"),
            "compound predicate must not truncate at inner comma: {:?}",
            disc.mod_edges[0].attr_compacts
        );
        assert!(
            disc.mod_edges[1]
                .child_candidates
                .contains(&std::path::PathBuf::from("/ws/src/io/syscalls.rs")),
            "default fallback `syscalls.rs` must remain reachable: {:?}",
            disc.mod_edges[1].child_candidates
        );
    }
}
