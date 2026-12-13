//! 64-bit structural alpha-normalized `v1` finding fingerprint.
//!
//! Computes `SHA-256` (truncated to 64 bits / 16 lowercase hex chars; 8-char short display) over:
//! `("v1", canonical_rule_id, package_name, pkg_rel_path_unix, scope_chain, structural_sketch, local_ordinal)`
//! where `scope_chain` captures enclosing named AST items (`mod:..::impl:..::fn:..`) and
//! `structural_sketch` extracts terminal expressions of compound blocks and alpha-normalizes
//! local variables to De Bruijn indices (`v0`, `v1`, ...).

use crate::syntax_adapter::{
    AstNode, MAX_AST_DEPTH, NodeOrToken, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast,
    ast_utils, block_expr_has_modifier_or_label, is_noise_kind, is_primitive_type_name,
    plain_single_tail_expr, strip_plain_parens, strip_raw_ident,
};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use std::fmt::{self, Write as _};

const FINGERPRINT_V1_HEX_LEN: usize = 16;

#[inline]
fn is_valid_v1_hex(s: &str) -> bool {
    s.len() == FINGERPRINT_V1_HEX_LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 64-bit (`16` lowercase hex characters) `v1` structural fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FingerprintV1(String);

impl Serialize for FingerprintV1 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for FingerprintV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FingerprintV1Visitor;

        impl de::Visitor<'_> for FingerprintV1Visitor {
            type Value = FingerprintV1;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 16-character lowercase hexadecimal v1 fingerprint")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if is_valid_v1_hex(v) {
                    Ok(FingerprintV1(v.to_owned()))
                } else {
                    Err(E::custom(
                        "invalid v1 fingerprint: expected 16 lowercase hexadecimal characters",
                    ))
                }
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if is_valid_v1_hex(&v) {
                    Ok(FingerprintV1(v))
                } else {
                    Err(E::custom(
                        "invalid v1 fingerprint: expected 16 lowercase hexadecimal characters",
                    ))
                }
            }
        }

        deserializer.deserialize_str(FingerprintV1Visitor)
    }
}

impl FingerprintV1 {
    /// Computes a `v1` 64-bit fingerprint from its canonical 7-tuple components.
    pub(crate) fn compute(
        canonical_rule_id: &str,
        package_name: &str,
        pkg_rel_path_unix: &str,
        scope_chain: &str,
        structural_sketch: &str,
        local_ordinal: u32,
    ) -> Self {
        let mut hasher = Sha256::new();
        let write_field = |h: &mut Sha256, s: &str| {
            let bytes = s.as_bytes();
            h.update((bytes.len() as u32).to_be_bytes());
            h.update(bytes);
        };
        write_field(&mut hasher, "v1");
        write_field(&mut hasher, canonical_rule_id);
        write_field(&mut hasher, package_name);
        write_field(&mut hasher, pkg_rel_path_unix);
        write_field(&mut hasher, scope_chain);
        write_field(&mut hasher, structural_sketch);
        hasher.update(local_ordinal.to_be_bytes());

        let digest = hasher.finalize();
        let mut hex = String::with_capacity(FINGERPRINT_V1_HEX_LEN);
        for &b in &digest[..8] {
            let _ = write!(&mut hex, "{b:02x}");
        }
        Self(hex)
    }

    /// Full 16-character (64-bit) lowercase hex representation.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Short 8-character (32-bit) display prefix used in compact text reports.
    #[inline]
    #[must_use]
    pub fn short_hex(&self) -> &str {
        self.0.get(..8).unwrap_or(&self.0)
    }

    /// Returns `true` when `candidate` is a valid 8..=16 hex-character fingerprint prefix.
    #[inline]
    pub(crate) fn is_valid_prefix(candidate: &str) -> bool {
        let trimmed = candidate.trim();
        (8..=FINGERPRINT_V1_HEX_LEN).contains(&trimmed.len())
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Matches a user-supplied hex prefix in `.cargo-modernize.toml` (requires 8..=16 hex chars).
    pub(crate) fn matches_prefix(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        Self::is_valid_prefix(trimmed)
            && self
                .0
                .get(..trimmed.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(trimmed))
    }
}

impl fmt::Display for FingerprintV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Extracts the enclosing named item chain (`mod:a::impl:Foo::fn:bar`) around `main_node`.
pub(crate) fn compute_scope_chain(main_node: &SyntaxNode, in_doc_example: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    let ancestors: Vec<SyntaxNode> = main_node.ancestors().collect();
    for anc in ancestors.into_iter().rev() {
        if anc.kind() == SyntaxKind::IMPL {
            if let Some(head) = impl_self_type_head(&anc) {
                parts.push(format!("impl:{head}"));
            }
            continue;
        }
        let prefix = match anc.kind() {
            SyntaxKind::MODULE => "mod",
            SyntaxKind::TRAIT => "trait",
            SyntaxKind::FN => "fn",
            SyntaxKind::CONST => "const",
            SyntaxKind::STATIC => "static",
            SyntaxKind::STRUCT | SyntaxKind::ENUM | SyntaxKind::UNION | SyntaxKind::TYPE_ALIAS => {
                "type"
            }
            _ => continue,
        };
        if let Some(name) = ast_utils::child_name_ident(&anc) {
            parts.push(format!("{prefix}:{name}"));
        }
    }
    if in_doc_example {
        if parts.is_empty() {
            return "doc".to_string();
        }
        return format!("doc::{}", parts.join("::"));
    }
    parts.join("::")
}

#[inline]
fn ends_with_scoped_segment(haystack: &str, needle: &str) -> bool {
    haystack
        .strip_suffix(needle)
        .is_some_and(|pre| pre.is_empty() || pre.ends_with("::"))
}

/// Checks whether `scope_chain` matches a `.cargo-modernize.toml` `@scope` selector
/// (either with explicit `fn:`/`impl:` tags or clean human suffixes like `JobRunner::complete` or `complete`).
pub(crate) fn scope_chain_matches_selector(scope_chain: &str, selector: &str) -> bool {
    let sel = selector.trim();
    if sel.is_empty() || ends_with_scoped_segment(scope_chain, sel) {
        return true;
    }
    let mut bare_rev = scope_chain
        .rsplit("::")
        .filter(|seg| *seg != "doc")
        .map(|seg| {
            seg.split_once(':')
                .map_or(seg, |(_kind, bare_name)| bare_name)
        });
    sel.rsplit("::").all(|want| bare_rev.next() == Some(want))
}

fn impl_self_type_head(impl_node: &SyntaxNode) -> Option<String> {
    let imp = ast::Impl::cast(impl_node.clone())?;
    let self_ty = imp.self_ty()?;
    Some(extract_type_head_name(self_ty.syntax()))
}

fn extract_type_head_name(ty_node: &SyntaxNode) -> String {
    let mut cur = ty_node.clone();
    let mut depth = 0usize;
    while matches!(
        cur.kind(),
        SyntaxKind::REF_TYPE | SyntaxKind::PTR_TYPE | SyntaxKind::PAREN_TYPE
    ) {
        if depth >= MAX_AST_DEPTH {
            return "ref".to_string();
        }
        let Some(inner) = cur.children().find(|c| ast::Type::can_cast(c.kind())) else {
            return "ref".to_string();
        };
        cur = inner;
        depth += 1;
    }

    match cur.kind() {
        SyntaxKind::SLICE_TYPE => "[slice]".to_string(),
        SyntaxKind::ARRAY_TYPE => "[array]".to_string(),
        SyntaxKind::TUPLE_TYPE => "(tuple)".to_string(),
        SyntaxKind::PATH_TYPE => cur
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::PATH_SEGMENT)
            .filter_map(|seg| {
                if seg
                    .ancestors()
                    .take_while(|a| a != &cur)
                    .any(|a| a.kind() == SyntaxKind::GENERIC_ARG_LIST)
                {
                    None
                } else {
                    seg.children()
                        .find(|c| c.kind() == SyntaxKind::NAME_REF)
                        .and_then(|nr| nr.first_token())
                        .map(|t| strip_raw_ident(t.text()).to_string())
                }
            })
            .last()
            .unwrap_or_else(|| "Self".to_string()),
        _ => cur
            .first_token()
            .map(|t| strip_raw_ident(t.text()).to_string())
            .unwrap_or_else(|| "anon".to_string()),
    }
}

/// Builds the alpha-normalized structural sketch of a matched AST node within `tree_range`.
///
/// - For `STMT_LIST`-rooted multi-statement rules (e.g., `bool-ok-or` early-return pairs and
///   `io-read-to-string`), sketches only the child statements intersecting `tree_range` so
///   unrelated edits elsewhere in the enclosing function body do not churn fingerprints.
/// - Unwraps outer and inner plain `(expr)` and `{ expr }` wrappers.
/// - Inside compound `BLOCK_EXPR` branches, keeps only the terminal/exiting expression, ignoring logs and debug `let`s.
/// - Replaces local variables with De Bruijn indices (`v0`, `v1`, ...) while preserving numbers, keywords,
///   types/variants, and method/function names.
pub(crate) fn compute_structural_sketch(cand_node: &SyntaxNode, tree_range: TextRange) -> String {
    let mut state = SketchState::default();
    if cand_node.kind() == SyntaxKind::STMT_LIST {
        for child in cand_node.children() {
            let cr = child.text_range();
            if cr.start() < tree_range.end() && tree_range.start() < cr.end() {
                state.emit_node(&child, false, 0);
            }
        }
        return state.out;
    }
    let root = unwrap_equiv_expr(cand_node);
    state.emit_node(&root, true, 0);
    state.out
}

fn unwrap_equiv_expr(node: &SyntaxNode) -> SyntaxNode {
    let mut cur = node.clone();
    loop {
        let next = strip_plain_parens(&cur);
        if let Some(tail) = plain_single_tail_expr(&next) {
            cur = tail;
            continue;
        }
        return next;
    }
}

fn extract_terminal_of_block(block_expr: &SyntaxNode) -> Option<SyntaxNode> {
    let stmt_list = block_expr
        .children()
        .find(|c| c.kind() == SyntaxKind::STMT_LIST)?;
    if let Some(tail) = stmt_list
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .last()
    {
        return Some(tail);
    }
    let last_stmt = stmt_list
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .last()?;
    if last_stmt.kind() == SyntaxKind::EXPR_STMT {
        let inner = last_stmt
            .children()
            .find(|c| ast::Expr::can_cast(c.kind()))?;
        if matches!(
            inner.kind(),
            SyntaxKind::RETURN_EXPR | SyntaxKind::BREAK_EXPR | SyntaxKind::CONTINUE_EXPR
        ) {
            return Some(inner);
        }
    }
    None
}

#[derive(Default)]
struct SketchState {
    alpha: FxHashMap<String, usize>,
    out: String,
    has_piece: bool,
}

impl SketchState {
    #[inline]
    fn push_sep(&mut self) {
        if self.has_piece {
            self.out.push(' ');
        } else {
            self.has_piece = true;
        }
    }

    #[inline]
    fn push_piece(&mut self, s: &str) {
        self.push_sep();
        self.out.push_str(s);
    }

    fn emit_node(&mut self, node: &SyntaxNode, is_root: bool, depth: usize) {
        if depth >= MAX_AST_DEPTH {
            return;
        }
        if node.kind() == SyntaxKind::ATTR && !is_root {
            return;
        }
        let target = if ast::Expr::can_cast(node.kind()) {
            unwrap_equiv_expr(node)
        } else {
            node.clone()
        };

        if target.kind() == SyntaxKind::BLOCK_EXPR
            && !is_root
            && !block_expr_has_modifier_or_label(&target)
            && let Some(term) = extract_terminal_of_block(&target)
        {
            self.emit_node(&unwrap_equiv_expr(&term), false, depth + 1);
            return;
        }

        if target.kind() == SyntaxKind::IDENT_PAT
            && let Some(name_tok) = ast_utils::child_name_token(&target)
        {
            let ident = strip_raw_ident(name_tok.text());
            self.emit_ident_str(ident, &name_tok);
            return;
        }

        let next_depth = depth + 1;
        for child in target.children_with_tokens() {
            match child {
                NodeOrToken::Node(n) => self.emit_node(&n, false, next_depth),
                NodeOrToken::Token(t) => self.emit_token(&t),
            }
        }
    }

    fn emit_token(&mut self, tok: &SyntaxToken) {
        let kind = tok.kind();
        if is_noise_kind(kind) {
            return;
        }
        match kind {
            SyntaxKind::STRING
            | SyntaxKind::BYTE_STRING
            | SyntaxKind::C_STRING
            | SyntaxKind::CHAR
            | SyntaxKind::BYTE => {
                self.push_piece("STR");
            }
            SyntaxKind::IDENT => {
                let ident = strip_raw_ident(tok.text());
                self.emit_ident_str(ident, tok);
            }
            _ => {
                self.push_piece(tok.text());
            }
        }
    }

    fn emit_ident_str(&mut self, ident: &str, tok: &SyntaxToken) {
        if should_preserve_ident_verbatim(ident, tok) {
            self.push_piece(ident);
            return;
        }
        let idx = if let Some(&existing) = self.alpha.get(ident) {
            existing
        } else {
            let next_idx = self.alpha.len();
            self.alpha.insert(ident.to_string(), next_idx);
            next_idx
        };
        self.push_sep();
        let _ = write!(&mut self.out, "v{idx}");
    }
}

fn is_direct_call_callee_ident(tok: &SyntaxToken) -> bool {
    let Some(name_ref) = tok.parent().filter(|n| n.kind() == SyntaxKind::NAME_REF) else {
        return false;
    };
    let Some(seg) = name_ref
        .parent()
        .filter(|n| n.kind() == SyntaxKind::PATH_SEGMENT)
    else {
        return false;
    };
    let Some(path) = seg.parent().filter(|n| n.kind() == SyntaxKind::PATH) else {
        return false;
    };
    let Some(path_expr) = path.parent().filter(|n| n.kind() == SyntaxKind::PATH_EXPR) else {
        return false;
    };
    path_expr
        .parent()
        .is_some_and(|n| n.kind() == SyntaxKind::CALL_EXPR)
}

fn should_preserve_ident_verbatim(ident: &str, tok: &SyntaxToken) -> bool {
    if ident == "_" {
        return true;
    }
    if is_primitive_type_name(ident) || matches!(ident, "Self" | "self" | "super" | "crate") {
        return true;
    }
    if ident.starts_with(|c: char| c.is_uppercase()) {
        return true;
    }
    if tok.parent_ancestors().any(|a| a.kind() == SyntaxKind::ATTR) {
        return true;
    }

    let prev_non_trivia = std::iter::successors(tok.prev_token(), |t| t.prev_token())
        .find(|t| !is_noise_kind(t.kind()));

    if prev_non_trivia
        .as_ref()
        .is_some_and(|t| matches!(t.kind(), SyntaxKind::DOT | SyntaxKind::COLON2))
    {
        return true;
    }

    let next_non_trivia = std::iter::successors(tok.next_token(), |t| t.next_token())
        .find(|t| !is_noise_kind(t.kind()));

    if next_non_trivia
        .as_ref()
        .is_some_and(|t| matches!(t.kind(), SyntaxKind::COLON2 | SyntaxKind::BANG))
    {
        return true;
    }

    if next_non_trivia
        .as_ref()
        .is_some_and(|t| t.kind() == SyntaxKind::L_PAREN)
        && is_direct_call_callee_ident(tok)
    {
        return true;
    }

    if next_non_trivia
        .as_ref()
        .is_some_and(|t| t.kind() == SyntaxKind::COLON)
        && tok
            .parent()
            .and_then(|p| p.parent())
            .is_some_and(|gp| gp.kind() == SyntaxKind::RECORD_EXPR_FIELD)
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::{RustEdition, WalkEvent, parse_source_file};

    fn find_first_if(src: &str) -> SyntaxNode {
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        for ev in parsed.root.preorder() {
            if let WalkEvent::Enter(n) = ev
                && n.kind() == SyntaxKind::IF_EXPR
            {
                return n;
            }
        }
        panic!("no IF_EXPR found");
    }

    #[test]
    fn fingerprint_survives_local_renames_added_logs_and_neighboring_edits() {
        let before = r#"
mod delivery {
    impl<'a, T: Send> JobWorker<'a, T> {
        fn complete(&self, retry_count: usize, err_val: MyErr) -> Result<(), MyErr> {
            if retry_count == 1 {
                Ok(())
            } else {
                Err(err_val)
            }
        }
    }
}
"#;
        let after_refactor = r#"
mod delivery {
    fn unrelated_helper_above() -> usize {
        let x = 1;
        if x == 1 { 10 } else { 20 }
    }

    impl<'b, U: Clone + Send> JobWorker<'b, U> {
        fn complete(&self, attempt_num: usize, failure: MyErr) -> Result<(), MyErr> {
            tracing::debug!("checking attempt");
            if (attempt_num == 1) {
                tracing::info!("succeeded on first try!");
                let _metric = 42;
                Ok(())
            } else {
                eprintln!("different log message here");
                Err(failure)
            }
        }
    }
}
"#;
        let if1 = find_first_if(before);
        let parsed2 = parse_source_file(after_refactor, RustEdition::Edition2024);
        let ifs2: Vec<SyntaxNode> = parsed2
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::IF_EXPR)
            .collect();
        let if2 = &ifs2[1];

        let sc1 = compute_scope_chain(&if1, false);
        let sc2 = compute_scope_chain(if2, false);
        assert_eq!(sc1, "mod:delivery::impl:JobWorker::fn:complete");
        assert_eq!(sc1, sc2);
        assert!(scope_chain_matches_selector(&sc1, "JobWorker::complete"));
        assert!(scope_chain_matches_selector(&sc1, "complete"));
        assert!(!scope_chain_matches_selector(&sc1, "other_complete"));

        let sk1 = compute_structural_sketch(&if1, if1.text_range());
        let sk2 = compute_structural_sketch(if2, if2.text_range());
        assert_eq!(sk1, sk2);

        let fp1 = FingerprintV1::compute("bool-ok-or", "infra-jobs", "src/kind.rs", &sc1, &sk1, 0);
        let fp2 = FingerprintV1::compute("bool-ok-or", "infra-jobs", "src/kind.rs", &sc2, &sk2, 0);
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.as_str().len(), 16);
        assert_eq!(fp1.short_hex().len(), 8);
        assert!(fp1.matches_prefix(fp1.short_hex()));
    }

    #[test]
    fn direct_lowercase_free_function_callee_is_preserved_verbatim() {
        let parsed_a = parse_source_file("fn demo(x: i32) { foo(x); }", RustEdition::Edition2024);
        let parsed_b = parse_source_file("fn demo(y: i32) { foo(y); }", RustEdition::Edition2024);
        let parsed_c = parse_source_file("fn demo(x: i32) { bar(x); }", RustEdition::Edition2024);

        let call_a = parsed_a
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .expect("call a");
        let call_b = parsed_b
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .expect("call b");
        let call_c = parsed_c
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::CALL_EXPR)
            .expect("call c");

        let sk_a = compute_structural_sketch(&call_a, call_a.text_range());
        let sk_b = compute_structural_sketch(&call_b, call_b.text_range());
        let sk_c = compute_structural_sketch(&call_c, call_c.text_range());

        assert_eq!(sk_a, "foo ( v0 )");
        assert_eq!(sk_a, sk_b);
        assert_eq!(sk_c, "bar ( v0 )");
        assert_ne!(sk_a, sk_c);
    }

    #[test]
    fn gen_block_modifier_is_preserved_in_structural_sketch() {
        let src = "fn demo(flag: bool) { if flag { gen { let _ = 1; yield 2; } } else { gen { let _ = 3; yield 4; } } }";
        let if_node = find_first_if(src);
        let sketch = compute_structural_sketch(&if_node, if_node.text_range());
        assert!(
            sketch.contains("gen {"),
            "gen block must not be collapsed as a plain block: {sketch}"
        );
    }

    #[test]
    fn deserialize_rejects_malformed_short_uppercase_and_non_ascii_fingerprints() {
        let invalid_json_cases = [
            r#""""#,
            r#""deadbeef""#,
            r#""0123456789abcde""#,
            r#""0123456789abcdef0""#,
            r#""0123456789ABCDEF""#,
            r#""0123456789abcdeg""#,
            r#""🦀🦀🦀🦀""#,
            r#"" 0123456789abcdef""#,
            r#""0123456789abcdef ""#,
            "1234567890123456",
            "null",
            "{}",
        ];
        for raw in invalid_json_cases {
            let parsed = serde_json::from_str::<FingerprintV1>(raw);
            assert!(
                parsed.is_err(),
                "expected deserialization failure for malformed fingerprint {raw}"
            );
        }

        let valid: FingerprintV1 =
            serde_json::from_str(r#""0123456789abcdef""#).expect("valid v1 fingerprint");
        assert_eq!(valid.as_str(), "0123456789abcdef");
        assert_eq!(valid.short_hex(), "01234567");
        assert!(valid.matches_prefix("01234567"));
        assert!(valid.matches_prefix("0123456789ABCDEF"));
        assert!(!valid.matches_prefix("0123456"));
        let roundtrip = serde_json::to_string(&valid).expect("serialize v1 fingerprint");
        assert_eq!(roundtrip, r#""0123456789abcdef""#);
    }

    #[test]
    fn deep_impl_type_and_deep_expression_sketch_terminate_without_stack_overflow() {
        const DEPTH: usize = 2_000;
        let mut src = String::with_capacity(DEPTH * 6 + 64);
        src.push_str("impl ");
        for _ in 0..DEPTH {
            src.push('&');
        }
        src.push_str("Foo { fn f(a: i32) -> i32 { a");
        for _ in 0..DEPTH {
            src.push_str(" + 1");
        }
        src.push_str(" } }\n");

        let parsed = parse_source_file(&src, RustEdition::Edition2024);
        let bin = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::BIN_EXPR)
            .expect("outer BIN_EXPR");
        let scope = compute_scope_chain(&bin, false);
        assert_eq!(scope, "impl:ref::fn:f");
        let sketch = compute_structural_sketch(&bin, bin.text_range());
        assert_eq!(sketch.matches('+').count(), MAX_AST_DEPTH);
        assert!(
            !sketch.contains("v0"),
            "depth-2000 leaf `a` must be truncated by MAX_AST_DEPTH: {sketch}"
        );

        let shallow = parse_source_file("fn f(a: i32) -> i32 { a + 1 }", RustEdition::Edition2024);
        let shallow_bin = shallow
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::BIN_EXPR)
            .expect("shallow BIN_EXPR");
        assert_eq!(
            compute_structural_sketch(&shallow_bin, shallow_bin.text_range()),
            "v0 + 1"
        );
    }
}
