//! 64-bit structural alpha-normalized `v1` finding fingerprint.
//!
//! Computes `SHA-256` (truncated to 64 bits / 16 lowercase hex chars; 8-char short display) over:
//! `("v1", canonical_rule_id, package_name, pkg_rel_path_unix, scope_chain, structural_sketch, local_ordinal)`
//! where `scope_chain` captures enclosing named AST items (`mod:..::impl:..::fn:..`) and
//! `structural_sketch` extracts terminal expressions of compound blocks and alpha-normalizes
//! local variables to De Bruijn indices (`v0`, `v1`, ...).

use crate::syntax_adapter::{
    AstNode, NodeOrToken, SyntaxKind, SyntaxNode, SyntaxToken, TextRange, ast, ast_utils,
    is_noise_kind, is_primitive_type_name, plain_single_tail_expr, strip_plain_parens,
    strip_raw_ident,
};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{self, Write as _};

/// 64-bit (`16` hex characters) `v1` structural fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FingerprintV1(String);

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
        let mut hex = String::with_capacity(16);
        for &b in &digest[..8] {
            let _ = write!(&mut hex, "{b:02x}");
        }
        Self(hex)
    }

    /// Full 16-character (64-bit) lowercase hex representation.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Short 8-character (32-bit) display prefix used in compact text reports.
    #[inline]
    pub fn short_hex(&self) -> &str {
        &self.0[..8]
    }

    /// Returns `true` when `candidate` is a valid 8..=16 hex-character fingerprint prefix.
    #[inline]
    pub(crate) fn is_valid_prefix(candidate: &str) -> bool {
        let trimmed = candidate.trim();
        (8..=16).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Matches a user-supplied hex prefix in `.cargo-modernize.toml` (requires 8..=16 hex chars).
    pub(crate) fn matches_prefix(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        Self::is_valid_prefix(trimmed) && self.0[..trimmed.len()].eq_ignore_ascii_case(trimmed)
    }
}

impl fmt::Display for FingerprintV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Normalizes a package-relative path to strictly `/` separators without leading `./`.
pub(crate) fn normalize_pkg_rel_path_unix(rel_path: &str) -> String {
    let unified = rel_path.replace('\\', "/");
    let stripped = unified.strip_prefix("./").unwrap_or(&unified);
    stripped.trim_start_matches('/').to_string()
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
    // Strip `mod:` / `impl:` / `fn:` / `trait:` / `const:` / `static:` / `type:` prefixes for human selectors.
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
    match ty_node.kind() {
        SyntaxKind::REF_TYPE | SyntaxKind::PTR_TYPE | SyntaxKind::PAREN_TYPE => ty_node
            .children()
            .find(|c| ast::Type::can_cast(c.kind()))
            .map(|inner| extract_type_head_name(&inner))
            .unwrap_or_else(|| "ref".to_string()),
        SyntaxKind::SLICE_TYPE => "[slice]".to_string(),
        SyntaxKind::ARRAY_TYPE => "[array]".to_string(),
        SyntaxKind::TUPLE_TYPE => "(tuple)".to_string(),
        SyntaxKind::PATH_TYPE => {
            // Take the last `PATH_SEGMENT`'s `NAME_REF` without `<...>` generic arguments.
            ty_node
                .descendants()
                .filter(|n| n.kind() == SyntaxKind::PATH_SEGMENT)
                .filter_map(|seg| {
                    // Skip segments inside `GENERIC_ARG_LIST`!
                    if seg
                        .ancestors()
                        .take_while(|a| a != ty_node)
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
                .unwrap_or_else(|| "Self".to_string())
        }
        _ => ty_node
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
                state.emit_node(&child, false);
            }
        }
        return state.out;
    }
    let root = unwrap_equiv_expr(cand_node);
    state.emit_node(&root, true);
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
    // 1. Tail expression (direct `Expr` child of `STMT_LIST`).
    if let Some(tail) = stmt_list
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .last()
    {
        return Some(tail);
    }
    // 2. Exiting `return` / `break` / `continue` statement at end of `STMT_LIST`.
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

    fn emit_node(&mut self, node: &SyntaxNode, is_root: bool) {
        if node.kind() == SyntaxKind::ATTR && !is_root {
            return;
        }
        let target = if ast::Expr::can_cast(node.kind()) {
            unwrap_equiv_expr(node)
        } else {
            node.clone()
        };

        // For compound `BLOCK_EXPR` inside branches/closures, emit only the terminal expression.
        if target.kind() == SyntaxKind::BLOCK_EXPR && !is_root {
            let has_special_modifier = target.children_with_tokens().any(|e| {
                matches!(
                    e.kind(),
                    SyntaxKind::UNSAFE_KW
                        | SyntaxKind::ASYNC_KW
                        | SyntaxKind::CONST_KW
                        | SyntaxKind::TRY_KW
                        | SyntaxKind::LABEL
                )
            });
            if !has_special_modifier && let Some(term) = extract_terminal_of_block(&target) {
                self.emit_node(&unwrap_equiv_expr(&term), false);
                return;
            }
        }

        // Normalize `IDENT_PAT` (`mut x` -> `x` -> `v0`) so adding/removing `mut` doesn't churn fingerprints.
        if target.kind() == SyntaxKind::IDENT_PAT
            && let Some(name_tok) = ast_utils::child_name_token(&target)
        {
            let ident = strip_raw_ident(name_tok.text());
            self.emit_ident_str(ident, &name_tok);
            return;
        }

        for child in target.children_with_tokens() {
            match child {
                NodeOrToken::Node(n) => self.emit_node(&n, false),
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

fn should_preserve_ident_verbatim(ident: &str, tok: &SyntaxToken) -> bool {
    if ident == "_" {
        return true;
    }
    // 1. Built-in primitive types and special path roots.
    if is_primitive_type_name(ident) || matches!(ident, "Self" | "self" | "super" | "crate") {
        return true;
    }
    // 2. `UpperCamelCase` / `SCREAMING_SNAKE_CASE` types, enum variants, and constants (`Ok`, `Err`, `Duration`, `MAX`).
    if ident.starts_with(|c: char| c.is_uppercase()) {
        return true;
    }
    // 3. Attribute identifiers (`#[cfg(all())]`, `#[cfg(any())]`) are symbolic predicates, not local variables.
    if tok.parent_ancestors().any(|a| a.kind() == SyntaxKind::ATTR) {
        return true;
    }

    let prev_non_trivia = std::iter::successors(tok.prev_token(), |t| t.prev_token())
        .find(|t| !is_noise_kind(t.kind()));

    // 4. Method/field name after `.` or multi-segment path component after `::`.
    if prev_non_trivia
        .as_ref()
        .is_some_and(|t| matches!(t.kind(), SyntaxKind::DOT | SyntaxKind::COLON2))
    {
        return true;
    }

    let next_non_trivia = std::iter::successors(tok.next_token(), |t| t.next_token())
        .find(|t| !is_noise_kind(t.kind()));

    // 5. Multi-segment path component before `::` or macro invocation before `!`.
    if next_non_trivia
        .as_ref()
        .is_some_and(|t| matches!(t.kind(), SyntaxKind::COLON2 | SyntaxKind::BANG))
    {
        return true;
    }

    // 6. Direct free-function callee (`foo(x)` -> preserve `foo`, normalize `x`).
    if next_non_trivia
        .as_ref()
        .is_some_and(|t| t.kind() == SyntaxKind::L_PAREN)
        && tok
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .is_some_and(|gp| gp.kind() == SyntaxKind::CALL_EXPR)
    {
        return true;
    }

    // 7. Struct literal field label (`Foo { field: val }` where `field` is inside `RECORD_EXPR_FIELD` before `:`,
    // unless shorthand `Foo { x }` where `x` is also a local variable!).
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
        // In `after_refactor`, the second `IF_EXPR` is inside `JobWorker::complete`.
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
}
