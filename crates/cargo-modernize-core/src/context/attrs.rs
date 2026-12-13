//! Bounded attribute parsing, quote-aware comma splitting, lint-level accumulation,
//! `#[cfg]`/`#[cfg_attr]`/`#[rustversion::...]`/`#[clippy::msrv]` evaluation, and proc-macro detection.

use super::env_tier::conj_implies_std_cfg;
use super::{InheritedModContext, UnsafeCodePolicy};
use crate::inventory::RustMinorVersion;
use crate::syntax_adapter::{
    SyntaxKind, SyntaxNode, SyntaxToken, is_ident_like, is_noise_kind, non_noise_tokens,
    strip_raw_ident,
};
use std::collections::BTreeSet;

pub(super) const MAX_ATTR_NESTING_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConstCfgPred {
    AlwaysTrue,
    AlwaysFalse,
    Dynamic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LintLevel {
    Allow,
    Warn,
    Deny,
    Forbid,
}

pub(super) enum AllowedClippyTarget<'a> {
    Eager(&'a mut BTreeSet<String>),
    Lazy {
        base: &'a BTreeSet<String>,
        override_set: &'a mut Option<BTreeSet<String>>,
    },
}

impl AllowedClippyTarget<'_> {
    fn set_clippy_lint(&mut self, norm: String, is_allow: bool) {
        match self {
            Self::Eager(set) => {
                if is_allow {
                    set.insert(norm);
                } else {
                    set.remove(&norm);
                }
            }
            Self::Lazy { base, override_set } => {
                if is_allow {
                    if override_set.is_none() && base.contains(&norm) {
                        return;
                    }
                    override_set
                        .get_or_insert_with(|| (*base).clone())
                        .insert(norm);
                } else {
                    if override_set.is_none() && !base.contains(&norm) {
                        return;
                    }
                    override_set
                        .get_or_insert_with(|| (*base).clone())
                        .remove(&norm);
                }
            }
        }
    }
}

pub(super) struct AttrModFields<'a> {
    pub(super) cfg_guarded: &'a mut bool,
    pub(super) under_cfg_test: &'a mut bool,
    pub(super) matched_std_cfg: &'a mut bool,
    pub(super) rustversion_ceiling: &'a mut Option<RustMinorVersion>,
    pub(super) rustversion_floor: &'a mut Option<RustMinorVersion>,
    pub(super) clippy_msrv: &'a mut Option<RustMinorVersion>,
    pub(super) allowed_clippy: AllowedClippyTarget<'a>,
    pub(super) enclosing_clippy_expects: &'a mut BTreeSet<String>,
    pub(super) enclosing_rustdoc_expect: &'a mut bool,
    pub(super) enclosing_unsafe_expect: &'a mut bool,
    pub(super) enclosing_unsafe_attr_expect: &'a mut bool,
    pub(super) enclosing_unsafe_extern_expect: &'a mut bool,
    pub(super) unsafe_code_policy: &'a mut UnsafeCodePolicy,
    pub(super) no_implicit_prelude: &'a mut bool,
}

impl<'a> AttrModFields<'a> {
    pub(super) fn from_inherited(ctx: &'a mut InheritedModContext) -> Self {
        Self {
            cfg_guarded: &mut ctx.cfg_guarded,
            under_cfg_test: &mut ctx.under_cfg_test,
            matched_std_cfg: &mut ctx.matched_std_cfg,
            rustversion_ceiling: &mut ctx.rustversion_ceiling,
            rustversion_floor: &mut ctx.rustversion_floor,
            clippy_msrv: &mut ctx.clippy_msrv,
            allowed_clippy: AllowedClippyTarget::Eager(&mut ctx.allowed_clippy_lints),
            enclosing_clippy_expects: &mut ctx.enclosing_clippy_expects,
            enclosing_rustdoc_expect: &mut ctx.enclosing_rustdoc_expect,
            enclosing_unsafe_expect: &mut ctx.enclosing_unsafe_expect,
            enclosing_unsafe_attr_expect: &mut ctx.enclosing_unsafe_attr_expect,
            enclosing_unsafe_extern_expect: &mut ctx.enclosing_unsafe_extern_expect,
            unsafe_code_policy: &mut ctx.unsafe_code_policy,
            no_implicit_prelude: &mut ctx.no_implicit_prelude,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NodeCtxAttrClass {
    Ignore,
    OuterProcMacroOnly,
    InspectFull,
}

pub(super) struct EnvMsrvFields<'a> {
    pub(super) under_cfg_test: &'a mut bool,
    pub(super) matched_std_cfg: &'a mut bool,
    pub(super) rustversion_ceiling: &'a mut Option<RustMinorVersion>,
    pub(super) rustversion_floor: &'a mut Option<RustMinorVersion>,
    pub(super) clippy_msrv: &'a mut Option<RustMinorVersion>,
}

pub(super) fn attr_head_tokens(
    attr: &SyntaxNode,
) -> Option<(bool, SyntaxToken, impl Iterator<Item = SyntaxToken>)> {
    let mut toks = non_noise_tokens(attr);
    if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::POUND) {
        return None;
    }
    let t1 = toks.next()?;
    let (is_inner, head_tok) = if t1.kind() == SyntaxKind::BANG {
        if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::L_BRACK) {
            return None;
        }
        (true, toks.next()?)
    } else if t1.kind() == SyntaxKind::L_BRACK {
        (false, toks.next()?)
    } else {
        return None;
    };
    Some((is_inner, head_tok, toks))
}

pub(super) fn classify_attr_for_node_ctx(attr: &SyntaxNode) -> NodeCtxAttrClass {
    let Some((is_inner, head_tok, mut toks)) = attr_head_tokens(attr) else {
        return NodeCtxAttrClass::InspectFull;
    };
    if !is_ident_like(head_tok.kind()) {
        return NodeCtxAttrClass::InspectFull;
    }
    let next_kind = toks.next().map(|t| t.kind());
    let name = strip_raw_ident(head_tok.text());
    match name {
        "cfg"
        | "cfg_attr"
        | "allow"
        | "expect"
        | "warn"
        | "deny"
        | "forbid"
        | "rustversion"
        | "clippy"
        | "no_implicit_prelude"
        | "unsafe" => NodeCtxAttrClass::InspectFull,
        "rustdoc" | "rustfmt" | "diagnostic" if next_kind == Some(SyntaxKind::COLON2) => {
            NodeCtxAttrClass::Ignore
        }
        _ if is_standard_single_ident_attr_name(name)
            && matches!(
                next_kind,
                Some(
                    SyntaxKind::L_PAREN
                        | SyntaxKind::EQ
                        | SyntaxKind::L_BRACK
                        | SyntaxKind::R_BRACK
                )
            ) =>
        {
            NodeCtxAttrClass::Ignore
        }
        _ => {
            if is_inner {
                NodeCtxAttrClass::Ignore
            } else if attr
                .last_token()
                .is_some_and(|t| t.kind() == SyntaxKind::R_BRACK)
            {
                NodeCtxAttrClass::OuterProcMacroOnly
            } else {
                NodeCtxAttrClass::InspectFull
            }
        }
    }
}

pub(super) fn attr_enables_cfg_test(attr: &SyntaxNode) -> bool {
    let Some((_is_inner, head_tok, mut toks)) = attr_head_tokens(attr) else {
        return false;
    };
    if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::L_PAREN) {
        return false;
    }
    match strip_raw_ident(head_tok.text()) {
        "cfg" => {
            let Some(first_inner) = toks.next() else {
                return false;
            };
            match strip_raw_ident(first_inner.text()) {
                "test" => {
                    toks.next().is_some_and(|t| t.kind() == SyntaxKind::R_PAREN)
                        && toks.next().is_some_and(|t| t.kind() == SyntaxKind::R_BRACK)
                        && toks.next().is_none()
                }
                "all" => {
                    if !toks.next().is_some_and(|t| t.kind() == SyntaxKind::L_PAREN) {
                        return false;
                    }
                    let compact = compact_attr_tokens(attr);
                    compact_attr_enables_cfg_test(&compact, 0)
                }
                _ => false,
            }
        }
        "cfg_attr" => {
            let Some(first_inner) = toks.next() else {
                return false;
            };
            if !matches!(strip_raw_ident(first_inner.text()), "all" | "true" | "not") {
                return false;
            }
            let compact = compact_attr_tokens(attr);
            compact_attr_enables_cfg_test(&compact, 0)
        }
        _ => false,
    }
}

fn compact_attr_enables_cfg_test(compact: &str, depth: usize) -> bool {
    if depth >= MAX_ATTR_NESTING_DEPTH {
        return false;
    }
    if let Some(inner) = compact
        .strip_prefix("#[cfg(")
        .or_else(|| compact.strip_prefix("#![cfg("))
        .and_then(|s| s.strip_suffix(")]"))
    {
        return top_level_cfg_conjuncts(inner).contains(&"test");
    }
    if let Some(inner) = compact
        .strip_prefix("#[cfg_attr(")
        .or_else(|| compact.strip_prefix("#![cfg_attr("))
        .and_then(|s| s.strip_suffix(")]"))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
        && classify_cfg_pred(pred) == ConstCfgPred::AlwaysTrue
    {
        for item in split_top_level_commas(rest) {
            let synth = format!("#[{item}]");
            if compact_attr_enables_cfg_test(&synth, depth + 1) {
                return true;
            }
        }
    }
    false
}

pub(super) fn attr_may_affect_max_msrv(attr: &SyntaxNode) -> bool {
    let Some((_is_inner, head_tok, mut toks)) = attr_head_tokens(attr) else {
        return false;
    };
    let next_kind = toks.next().map(|t| t.kind());
    match strip_raw_ident(head_tok.text()) {
        "rustversion" | "clippy" => next_kind == Some(SyntaxKind::COLON2),
        "cfg_attr" if next_kind == Some(SyntaxKind::L_PAREN) => toks.next().is_some_and(|t| {
            matches!(strip_raw_ident(t.text()), "all" | "true" | "not" | "clippy")
        }),
        _ => false,
    }
}

pub(super) fn attr_may_affect_env_or_msrv(
    attr: &SyntaxNode,
    need_env: bool,
    need_msrv: bool,
) -> bool {
    let Some((_is_inner, head_tok, mut toks)) = attr_head_tokens(attr) else {
        return false;
    };
    let next_kind = toks.next().map(|t| t.kind());
    match strip_raw_ident(head_tok.text()) {
        "cfg" => need_env && next_kind == Some(SyntaxKind::L_PAREN),
        "rustversion" | "clippy" => need_msrv && next_kind == Some(SyntaxKind::COLON2),
        "cfg_attr" if next_kind == Some(SyntaxKind::L_PAREN) => {
            need_msrv
                || (need_env
                    && toks.next().is_some_and(|t| {
                        matches!(strip_raw_ident(t.text()), "all" | "true" | "not")
                    }))
        }
        _ => false,
    }
}

pub(super) fn apply_compact_attr_env_msrv_bounded(
    compact: &str,
    need_env: bool,
    need_msrv: bool,
    expected_std_cfg: Option<&str>,
    std_implying_features: &BTreeSet<String>,
    fields: &mut EnvMsrvFields<'_>,
    depth: usize,
) {
    if depth >= MAX_ATTR_NESTING_DEPTH {
        return;
    }
    if let Some(inner) = compact
        .strip_prefix("#[cfg(")
        .or_else(|| compact.strip_prefix("#![cfg("))
        .and_then(|s| s.strip_suffix(")]"))
    {
        if need_env {
            for conj in top_level_cfg_conjuncts(inner) {
                if conj == "test" {
                    *fields.under_cfg_test = true;
                }
                if conj_implies_std_cfg(conj, expected_std_cfg, std_implying_features) {
                    *fields.matched_std_cfg = true;
                }
            }
        }
    } else if compact.starts_with("#[rustversion::") || compact.starts_with("#![rustversion::") {
        if need_msrv {
            if let Some(cap) = parse_rustversion_ceiling(compact) {
                *fields.rustversion_ceiling =
                    Some(fields.rustversion_ceiling.map_or(cap, |p| p.min(cap)));
            }
            if let Some(fl) = parse_rustversion_since(compact) {
                *fields.rustversion_floor =
                    Some(fields.rustversion_floor.map_or(fl, |p| p.max(fl)));
            }
        }
    } else if need_msrv && let Some(ver) = parse_direct_clippy_msrv_attr(compact) {
        *fields.clippy_msrv = Some(ver);
    } else if let Some(inner) = compact
        .strip_prefix("#[cfg_attr(")
        .or_else(|| compact.strip_prefix("#![cfg_attr("))
        .and_then(|s| s.strip_suffix(")]"))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
    {
        let items = split_top_level_commas(rest);
        match classify_cfg_pred(pred) {
            ConstCfgPred::AlwaysFalse => {}
            ConstCfgPred::AlwaysTrue => {
                for item in items {
                    let synth = format!("#[{item}]");
                    apply_compact_attr_env_msrv_bounded(
                        &synth,
                        need_env,
                        need_msrv,
                        expected_std_cfg,
                        std_implying_features,
                        fields,
                        depth + 1,
                    );
                }
            }
            ConstCfgPred::Dynamic if need_msrv => {
                let is_clippy_pred = pred.trim() == "clippy";
                for item in items {
                    if is_clippy_pred && let Some(ver) = parse_clippy_msrv_meta_item(item) {
                        *fields.clippy_msrv = Some(ver);
                    }
                    if item.starts_with("rustversion::") {
                        let synth = format!("#[{item}]");
                        if let Some(cap) = parse_rustversion_ceiling(&synth) {
                            *fields.rustversion_ceiling =
                                Some(fields.rustversion_ceiling.map_or(cap, |p| p.min(cap)));
                        }
                    }
                }
            }
            ConstCfgPred::Dynamic => {}
        }
    }
}

pub(crate) fn compact_attr_tokens(node: &SyntaxNode) -> String {
    let mut out = String::new();
    for tok in node
        .descendants_with_tokens()
        .filter_map(|e| e.into_token())
        .filter(|t| !is_noise_kind(t.kind()))
    {
        out.push_str(strip_raw_ident(tok.text()));
    }
    out
}

/// Splits `s` at the first top-level comma outside nested `()`/`[]`/`{}`,
/// Rust string/byte/c-string/raw-string literals, and character/byte literals.
pub(crate) fn split_top_level_comma_once(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut depth = 0usize;
    let mut i = 0usize;

    while i < len {
        match bytes[i] {
            b'"' => {
                i = skip_quoted_string(bytes, i + 1);
            }
            b'r' if starts_raw_string_at(bytes, i) => {
                i = skip_raw_string(bytes, i);
            }
            b'\'' => {
                if let Some(after_char) = try_skip_char_literal(s, i) {
                    i = after_char;
                } else {
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b',' if depth == 0 => {
                return Some((s[..i].trim(), s[i + 1..].trim()));
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn starts_raw_string_at(bytes: &[u8], r_idx: usize) -> bool {
    let preceded_by_ident = match r_idx.checked_sub(1).map(|p| bytes[p]) {
        None => false,
        Some(b'b' | b'c') => match r_idx.checked_sub(2).map(|p| bytes[p]) {
            None => false,
            Some(prev2) => prev2.is_ascii_alphanumeric() || prev2 == b'_',
        },
        Some(prev) => prev.is_ascii_alphanumeric() || prev == b'_',
    };
    if preceded_by_ident {
        return false;
    }
    let mut j = r_idx + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    bytes.get(j) == Some(&b'"')
}

fn skip_raw_string(bytes: &[u8], r_idx: usize) -> usize {
    let len = bytes.len();
    let mut j = r_idx + 1;
    let mut hashes = 0usize;
    while j < len && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= len || bytes[j] != b'"' {
        return r_idx + 1;
    }
    j += 1;
    while j < len {
        if bytes[j] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(j + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return j + 1 + hashes;
            }
        }
        j += 1;
    }
    len
}

fn skip_quoted_string(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    while i < len {
        match bytes[i] {
            b'\\' => {
                i = (i + 2).min(len);
            }
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    len
}

fn try_skip_char_literal(s: &str, quote_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let next = *bytes.get(quote_idx + 1)?;
    if next == b'\\' {
        let mut j = quote_idx + 2;
        if j < bytes.len() {
            j += 1;
        }
        while j < bytes.len() {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            if bytes[j] == b'\\' {
                j = (j + 2).min(bytes.len());
            } else {
                j += 1;
            }
        }
        return None;
    }
    let ch = s.get(quote_idx + 1..)?.chars().next()?;
    if ch == '\'' || ch == '\n' {
        return None;
    }
    let close_idx = quote_idx + 1 + ch.len_utf8();
    (bytes.get(close_idx) == Some(&b'\'')).then_some(close_idx + 1)
}

pub(crate) fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rem = s.trim();
    while !rem.is_empty() {
        match split_top_level_comma_once(rem) {
            Some((head, tail)) => {
                if !head.is_empty() {
                    out.push(head);
                }
                rem = tail;
            }
            None => {
                out.push(rem);
                break;
            }
        }
    }
    out
}

pub(crate) fn top_level_cfg_conjuncts(pred: &str) -> Vec<&str> {
    let trimmed = pred.trim();
    if let Some(inner) = trimmed
        .strip_prefix("all(")
        .and_then(|s| s.strip_suffix(')'))
    {
        split_top_level_commas(inner)
    } else if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![trimmed]
    }
}

pub(super) fn classify_cfg_pred(mut pred: &str) -> ConstCfgPred {
    let mut negated = false;
    loop {
        let trimmed = pred.trim();
        match trimmed {
            "all()" | "true" => {
                return if negated {
                    ConstCfgPred::AlwaysFalse
                } else {
                    ConstCfgPred::AlwaysTrue
                };
            }
            "any()" | "false" => {
                return if negated {
                    ConstCfgPred::AlwaysTrue
                } else {
                    ConstCfgPred::AlwaysFalse
                };
            }
            _ => {
                if let Some(inner) = trimmed
                    .strip_prefix("not(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    negated = !negated;
                    pred = inner;
                } else {
                    return ConstCfgPred::Dynamic;
                }
            }
        }
    }
}

/// Applies a single compact attribute (`#[...]` or `#![...]`) to an `InheritedModContext`.
/// Shared between module-edge discovery (`scan_scope/`) and intra-file AST evaluation.
pub(crate) fn apply_compact_attr_to_mod_ctx(
    compact: &str,
    expected_std_cfg: Option<&str>,
    std_implying_features: &BTreeSet<String>,
    ctx: &mut InheritedModContext,
) {
    let mut fields = AttrModFields::from_inherited(ctx);
    apply_compact_attr_fields_bounded(
        compact,
        expected_std_cfg,
        std_implying_features,
        &mut fields,
        0,
    );
}

pub(super) fn apply_compact_attr_fields_bounded(
    compact: &str,
    expected_std_cfg: Option<&str>,
    std_implying_features: &BTreeSet<String>,
    fields: &mut AttrModFields<'_>,
    depth: usize,
) {
    if depth >= MAX_ATTR_NESTING_DEPTH {
        return;
    }
    record_expect_tool_namespaces(compact, fields);
    record_unsafe_code_lint_attr(compact, fields.unsafe_code_policy);
    if matches!(
        compact,
        "#[no_implicit_prelude]" | "#![no_implicit_prelude]"
    ) {
        *fields.no_implicit_prelude = true;
    }

    if let Some(inner) = compact
        .strip_prefix("#[cfg(")
        .or_else(|| compact.strip_prefix("#![cfg("))
        .and_then(|s| s.strip_suffix(")]"))
    {
        if classify_cfg_pred(inner) != ConstCfgPred::AlwaysTrue {
            *fields.cfg_guarded = true;
        }
        for conj in top_level_cfg_conjuncts(inner) {
            if conj == "test" {
                *fields.under_cfg_test = true;
            }
            if conj_implies_std_cfg(conj, expected_std_cfg, std_implying_features) {
                *fields.matched_std_cfg = true;
            }
        }
    } else if compact.starts_with("#[rustversion::") || compact.starts_with("#![rustversion::") {
        *fields.cfg_guarded = true;
        if let Some(cap) = parse_rustversion_ceiling(compact) {
            *fields.rustversion_ceiling =
                Some(fields.rustversion_ceiling.map_or(cap, |p| p.min(cap)));
        }
        if let Some(fl) = parse_rustversion_since(compact) {
            *fields.rustversion_floor = Some(fields.rustversion_floor.map_or(fl, |p| p.max(fl)));
        }
    } else if let Some(ver) = parse_direct_clippy_msrv_attr(compact) {
        *fields.clippy_msrv = Some(ver);
    } else if let Some(inner) = compact
        .strip_prefix("#[cfg_attr(")
        .or_else(|| compact.strip_prefix("#![cfg_attr("))
        .and_then(|s| s.strip_suffix(")]"))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
    {
        let items = split_top_level_commas(rest);
        match classify_cfg_pred(pred) {
            ConstCfgPred::AlwaysFalse => {}
            ConstCfgPred::AlwaysTrue => {
                for item in items {
                    let synth = format!("#[{item}]");
                    apply_compact_attr_fields_bounded(
                        &synth,
                        expected_std_cfg,
                        std_implying_features,
                        fields,
                        depth + 1,
                    );
                }
            }
            ConstCfgPred::Dynamic => {
                let is_clippy_pred = pred.trim() == "clippy";
                for item in items {
                    if is_clippy_pred {
                        if let Some(ver) = parse_clippy_msrv_meta_item(item) {
                            *fields.clippy_msrv = Some(ver);
                        }
                        apply_lint_meta_body_bounded(
                            item.trim(),
                            &mut fields.allowed_clippy,
                            depth + 1,
                        );
                    }
                    if item.starts_with("cfg(") || item.starts_with("rustversion::") {
                        *fields.cfg_guarded = true;
                        let synth = format!("#[{item}]");
                        if let Some(cap) = parse_rustversion_ceiling(&synth) {
                            *fields.rustversion_ceiling =
                                Some(fields.rustversion_ceiling.map_or(cap, |p| p.min(cap)));
                        }
                    }
                    if item.starts_with("expect(") {
                        let synth = format!("#[{item}]");
                        record_expect_tool_namespaces(&synth, fields);
                    }
                    if item.starts_with("forbid(") || item.starts_with("deny(") {
                        let synth = format!("#[{item}]");
                        record_unsafe_code_lint_attr(&synth, fields.unsafe_code_policy);
                    }
                    if item == "no_implicit_prelude" {
                        *fields.no_implicit_prelude = true;
                    }
                }
            }
        }
    } else {
        apply_lint_attr_to_target_bounded(compact, &mut fields.allowed_clippy, depth);
    }
}

pub(super) fn collect_max_msrv(compact: &str, hi: &mut RustMinorVersion, depth: usize) {
    if depth >= MAX_ATTR_NESTING_DEPTH {
        return;
    }
    if let Some(v) = parse_rustversion_since(compact) {
        *hi = (*hi).max(v);
    }
    if let Some(v) = parse_direct_clippy_msrv_attr(compact) {
        *hi = (*hi).max(v);
    }
    if let Some(inner) = compact
        .strip_prefix("#[cfg_attr(")
        .or_else(|| compact.strip_prefix("#![cfg_attr("))
        .and_then(|s| s.strip_suffix(")]"))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
    {
        let items = split_top_level_commas(rest);
        match classify_cfg_pred(pred) {
            ConstCfgPred::AlwaysTrue => {
                for item in items {
                    let synth = format!("#[{item}]");
                    collect_max_msrv(&synth, hi, depth + 1);
                }
            }
            ConstCfgPred::AlwaysFalse => {}
            ConstCfgPred::Dynamic if pred.trim() == "clippy" => {
                for item in items {
                    if let Some(v) = parse_clippy_msrv_meta_item(item) {
                        *hi = (*hi).max(v);
                    }
                }
            }
            ConstCfgPred::Dynamic => {}
        }
    }
}

fn record_expect_tool_namespaces(compact: &str, fields: &mut AttrModFields<'_>) {
    let body = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'));
    let Some(body) = body else {
        return;
    };
    let Some(list_str) = body
        .strip_prefix("expect(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return;
    };
    for item in split_top_level_commas(list_str) {
        if item.contains('=') {
            continue;
        }
        if let Some(lint_tail) = item.strip_prefix("clippy::")
            && !lint_tail.is_empty()
        {
            fields
                .enclosing_clippy_expects
                .insert(normalize_clippy_lint_name(lint_tail));
        } else if item.starts_with("rustdoc::") {
            *fields.enclosing_rustdoc_expect = true;
        } else {
            let bare = item.strip_prefix("rust::").unwrap_or(item);
            let norm = bare.replace('-', "_");
            match norm.as_str() {
                "unsafe_code" | "unused_unsafe" => {
                    *fields.enclosing_unsafe_expect = true;
                }
                "unsafe_attr_outside_unsafe" => {
                    *fields.enclosing_unsafe_attr_expect = true;
                }
                "missing_unsafe_on_extern" => {
                    *fields.enclosing_unsafe_extern_expect = true;
                }
                "rust_2024_compatibility" => {
                    *fields.enclosing_unsafe_attr_expect = true;
                    *fields.enclosing_unsafe_extern_expect = true;
                }
                _ => {}
            }
        }
    }
}

fn record_unsafe_code_lint_attr(compact: &str, policy: &mut UnsafeCodePolicy) {
    let body = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'));
    let Some(body) = body else {
        return;
    };
    let (level, list_str) = if let Some(s) = body
        .strip_prefix("forbid(")
        .and_then(|s| s.strip_suffix(')'))
    {
        (LintLevel::Forbid, s)
    } else if let Some(s) = body.strip_prefix("deny(").and_then(|s| s.strip_suffix(')')) {
        (LintLevel::Deny, s)
    } else if let Some(s) = body
        .strip_prefix("allow(")
        .and_then(|s| s.strip_suffix(')'))
    {
        (LintLevel::Allow, s)
    } else if let Some(s) = body.strip_prefix("warn(").and_then(|s| s.strip_suffix(')')) {
        (LintLevel::Warn, s)
    } else {
        return;
    };
    for item in split_top_level_commas(list_str) {
        if item.contains('=') {
            continue;
        }
        if matches!(item, "unsafe_code" | "rust::unsafe_code") {
            policy.apply_lint_level(level);
        }
    }
}

pub(super) fn is_outer_proc_macro_attr(compact_attr: &str) -> bool {
    let Some(body) = compact_attr
        .strip_prefix("#[")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    if let Some(inner) = body
        .strip_prefix("cfg_attr(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
    {
        if classify_cfg_pred(pred) == ConstCfgPred::AlwaysFalse {
            return false;
        }
        return split_top_level_commas(rest)
            .into_iter()
            .any(|item| !is_builtin_or_standard_attr_meta(item));
    }
    !is_builtin_or_standard_attr_meta(body)
}

fn is_standard_single_ident_attr_name(name: &str) -> bool {
    matches!(
        name,
        "derive"
            | "inline"
            | "cold"
            | "hot"
            | "repr"
            | "doc"
            | "test"
            | "bench"
            | "ignore"
            | "should_panic"
            | "must_use"
            | "non_exhaustive"
            | "deprecated"
            | "no_mangle"
            | "export_name"
            | "link_section"
            | "link"
            | "link_name"
            | "used"
            | "track_caller"
            | "target_feature"
            | "automatically_derived"
            | "macro_export"
            | "macro_use"
            | "path"
            | "global_allocator"
            | "panic_handler"
    )
}

fn is_builtin_or_standard_attr_meta(meta: &str) -> bool {
    let unwrapped = meta
        .strip_prefix("unsafe(")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(meta)
        .trim();
    let head = unwrapped
        .split(['(', '=', '['])
        .next()
        .unwrap_or(unwrapped)
        .trim();
    if head.starts_with("clippy::")
        || head.starts_with("rustdoc::")
        || head.starts_with("rustfmt::")
        || head.starts_with("diagnostic::")
        || head.starts_with("rustversion::")
    {
        return true;
    }
    matches!(
        head,
        "cfg" | "cfg_attr" | "allow" | "expect" | "warn" | "deny" | "forbid"
    ) || is_standard_single_ident_attr_name(head)
}

fn parse_rustversion_ceiling(compact_attr: &str) -> Option<RustMinorVersion> {
    let inner = compact_attr
        .strip_prefix("#[rustversion::")
        .or_else(|| compact_attr.strip_prefix("#![rustversion::"))?
        .strip_suffix(']')?;

    let ver_str = inner
        .strip_prefix("before(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| {
            inner
                .strip_prefix("not(since(")
                .and_then(|s| s.strip_suffix("))"))
        })?;

    let ver = RustMinorVersion::parse_relaxed(ver_str)?;
    ver.prev_minor()
}

fn parse_rustversion_since(compact_attr: &str) -> Option<RustMinorVersion> {
    let inner = compact_attr
        .strip_prefix("#[rustversion::")
        .or_else(|| compact_attr.strip_prefix("#![rustversion::"))?
        .strip_suffix(']')?;
    let ver_str = inner.strip_prefix("since(")?.strip_suffix(')')?;
    RustMinorVersion::parse_relaxed(ver_str)
}

fn parse_direct_clippy_msrv_attr(compact_attr: &str) -> Option<RustMinorVersion> {
    let body = compact_attr
        .strip_prefix("#![")
        .or_else(|| compact_attr.strip_prefix("#["))?
        .strip_suffix(']')?;
    parse_clippy_msrv_meta_item(body)
}

/// Parses `#[clippy::msrv = "1.NN"]`, `#![clippy::msrv = "1.NN"]`, or `#[cfg_attr(clippy, clippy::msrv = "1.NN")]`.
pub(crate) fn parse_clippy_msrv_attr(compact_attr: &str) -> Option<RustMinorVersion> {
    let body = compact_attr
        .strip_prefix("#![")
        .or_else(|| compact_attr.strip_prefix("#["))?
        .strip_suffix(']')?;
    if let Some(ver) = parse_clippy_msrv_meta_item(body) {
        return Some(ver);
    }
    if let Some(inner) = body
        .strip_prefix("cfg_attr(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
        && matches!(pred, "clippy" | "all()")
    {
        for item in split_top_level_commas(rest) {
            if let Some(ver) = parse_clippy_msrv_meta_item(item) {
                return Some(ver);
            }
        }
    }
    None
}

fn parse_clippy_msrv_meta_item(item: &str) -> Option<RustMinorVersion> {
    let rhs = item.trim().strip_prefix("clippy::msrv=")?;
    let unquoted = rhs.trim().strip_prefix('"')?.strip_suffix('"')?;
    RustMinorVersion::parse_relaxed(unquoted)
}

/// Normalizes a Clippy lint identifier (`"manual-is-variant-and"` or `"clippy::manual_is_variant_and"`)
/// into canonical `"clippy::<snake_case>"`.
pub(crate) fn normalize_clippy_lint_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let bare = trimmed.strip_prefix("clippy::").unwrap_or(trimmed);
    format!("clippy::{}", bare.replace('-', "_"))
}

/// Updates `allowed` according to an outer/inner Rust lint attribute (`#[allow(...)]`, `#![expect(...)]`,
/// `#[warn(...)]`, `#[deny(...)]`, `#[forbid(...)]`), ignoring `reason = "..."` arguments.
pub(crate) fn apply_lint_attr_to_allowed_clippy(
    compact_attr: &str,
    allowed: &mut BTreeSet<String>,
) {
    let mut target = AllowedClippyTarget::Eager(allowed);
    apply_lint_attr_to_target_bounded(compact_attr, &mut target, 0);
}

fn apply_lint_attr_to_target_bounded(
    compact_attr: &str,
    target: &mut AllowedClippyTarget<'_>,
    depth: usize,
) {
    let body = compact_attr
        .strip_prefix("#![")
        .or_else(|| compact_attr.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'));
    let Some(body) = body else {
        return;
    };
    apply_lint_meta_body_bounded(body.trim(), target, depth);
}

fn apply_lint_meta_body_bounded(body: &str, target: &mut AllowedClippyTarget<'_>, depth: usize) {
    if depth >= MAX_ATTR_NESTING_DEPTH {
        return;
    }
    if let Some(cfg_inner) = body
        .strip_prefix("cfg_attr(")
        .and_then(|s| s.strip_suffix(')'))
    {
        if let Some((pred, mut rest)) = split_top_level_comma_once(cfg_inner) {
            let pred_kind = classify_cfg_pred(pred);
            if pred_kind == ConstCfgPred::AlwaysTrue || pred.trim() == "clippy" {
                while !rest.is_empty() {
                    let (meta_item, next) = match split_top_level_comma_once(rest) {
                        Some((h, t)) => (h, t),
                        None => (rest, ""),
                    };
                    rest = next;
                    apply_lint_meta_body_bounded(meta_item.trim(), target, depth + 1);
                }
            }
        }
        return;
    }

    let (is_allow, list_str) = if let Some(inner) = body
        .strip_prefix("allow(")
        .or_else(|| body.strip_prefix("expect("))
        .and_then(|s| s.strip_suffix(')'))
    {
        (true, inner)
    } else if let Some(inner) = body
        .strip_prefix("warn(")
        .or_else(|| body.strip_prefix("deny("))
        .or_else(|| body.strip_prefix("forbid("))
        .and_then(|s| s.strip_suffix(')'))
    {
        (false, inner)
    } else {
        return;
    };

    let mut rem = list_str.trim();
    while !rem.is_empty() {
        let (entry, next) = match split_top_level_comma_once(rem) {
            Some((head, tail)) => (head, tail),
            None => (rem, ""),
        };
        rem = next;
        let item = entry.trim();
        if item.is_empty() || item.contains('=') {
            continue;
        }
        if let Some(lint_tail) = item.strip_prefix("clippy::")
            && !lint_tail.is_empty()
        {
            target.set_clippy_lint(normalize_clippy_lint_name(lint_tail), is_allow);
        }
    }
}
