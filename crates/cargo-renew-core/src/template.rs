//! Template placeholder rewriting (`$x`, `$$$xs`, `$$`) over `LexedBuffer` and per-edition
//! template compilation across all 9 fragment kinds (`design.md §4.3`, `T02`).

use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, LexedBuffer, NodeOrToken, RustEdition, SharedSyntaxNode,
    SyntaxElement, SyntaxKind, SyntaxNode, SyntaxToken, ast, is_any_literal_node,
    is_comment_token_kind, is_noise_kind, is_string_or_char_token_kind, parse_snippet,
    parse_source_file, strip_plain_parens, strip_raw_ident,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

pub const SINGLE_HOLE_PREFIX: &str = "__renew_ph_";
pub const SEQ_HOLE_PREFIX: &str = "__renew_phs_";

/// Closed set of fragment kinds allowed in `before.<kind>` and `after.<kind>` (`design.md §4.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FragmentKind {
    Expr,
    Stmts,
    Item,
    Type,
    Pat,
    Path,
    Arm,
    Macro,
    Attr,
}

impl FragmentKind {
    pub const ALL: [Self; 9] = [
        Self::Expr,
        Self::Stmts,
        Self::Item,
        Self::Type,
        Self::Pat,
        Self::Path,
        Self::Arm,
        Self::Macro,
        Self::Attr,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expr => "expr",
            Self::Stmts => "stmts",
            Self::Item => "item",
            Self::Type => "type",
            Self::Pat => "pat",
            Self::Path => "path",
            Self::Arm => "arm",
            Self::Macro => "macro",
            Self::Attr => "attr",
        }
    }
}

impl fmt::Display for FragmentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FragmentKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "expr" => Ok(Self::Expr),
            "stmts" => Ok(Self::Stmts),
            "item" => Ok(Self::Item),
            "type" => Ok(Self::Type),
            "pat" => Ok(Self::Pat),
            "path" => Ok(Self::Path),
            "arm" => Ok(Self::Arm),
            "macro" => Ok(Self::Macro),
            "attr" => Ok(Self::Attr),
            other => Err(format!(
                "unknown fragment kind `{other}` (expected expr, stmts, item, type, pat, path, arm, macro, or attr)"
            )),
        }
    }
}

/// Syntactic role where a `$hole` appears inside a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HoleRole {
    Pat,
    Expr,
    Type,
    Path,
    Seq,
    Other,
}

/// Result of lexer-safe `$` rewriting on a template or `when`/`compute` expression.
#[derive(Debug, Clone)]
pub struct RewrittenTemplate {
    pub rewritten_src: String,
    pub hole_counts: BTreeMap<String, usize>,
    pub seq_holes: BTreeSet<String>,
}

/// Rewrites `$name` -> `__renew_ph_name`, `$$$name` -> `__renew_phs_name`, and `$$` -> `$`
/// strictly outside comments and string/char/byte/C-string literals using `LexedBuffer` (`Р2-2`).
pub fn rewrite_placeholders(src: &str, edition: RustEdition) -> Result<RewrittenTemplate, String> {
    let lexed = LexedBuffer::new(src, edition);
    let mut out = String::with_capacity(src.len() + 16);
    let mut hole_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut seq_holes: BTreeSet<String> = BTreeSet::new();

    let mut i = 0usize;
    while i < lexed.len() {
        let kind = lexed.kind(i);
        if is_comment_token_kind(kind)
            || is_string_or_char_token_kind(kind)
            || kind == SyntaxKind::WHITESPACE
        {
            out.push_str(lexed.text(i));
            i += 1;
            continue;
        }

        if kind == SyntaxKind::DOLLAR {
            // Count contiguous `$` tokens with no intervening bytes.
            let mut dollar_count = 1usize;
            let mut last_end = lexed.text_range(i).end;
            while i + dollar_count < lexed.len()
                && lexed.kind(i + dollar_count) == SyntaxKind::DOLLAR
                && lexed.text_range(i + dollar_count).start == last_end
            {
                last_end = lexed.text_range(i + dollar_count).end;
                dollar_count += 1;
            }

            if dollar_count == 2 {
                // `$$` -> literal `$` escape!
                out.push('$');
                i += 2;
                continue;
            }

            if dollar_count != 1 && dollar_count != 3 {
                return Err(format!(
                    "invalid `{}` sequence in template `{src}` (use `$name`, `$$$name`, or `$$`)",
                    "$".repeat(dollar_count)
                ));
            }

            let name_tok_idx = i + dollar_count;
            if name_tok_idx >= lexed.len() || lexed.text_range(name_tok_idx).start != last_end {
                return Err(format!(
                    "empty `$` placeholder in template `{src}` (escape literal `$` as `$$`)"
                ));
            }

            let raw_name = strip_raw_ident(lexed.text(name_tok_idx));
            if !is_valid_hole_name(raw_name) {
                return Err(format!(
                    "invalid placeholder name `{raw_name}` in template `{src}`"
                ));
            }

            *hole_counts.entry(raw_name.to_string()).or_insert(0) += 1;
            if dollar_count == 3 {
                seq_holes.insert(raw_name.to_string());
                out.push_str(SEQ_HOLE_PREFIX);
                out.push_str(raw_name);
            } else {
                out.push_str(SINGLE_HOLE_PREFIX);
                out.push_str(raw_name);
            }
            i = name_tok_idx + 1;
            continue;
        }

        out.push_str(lexed.text(i));
        i += 1;
    }

    Ok(RewrittenTemplate {
        rewritten_src: out,
        hole_counts,
        seq_holes,
    })
}

fn is_valid_hole_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Checks if `node` is a single-node placeholder (`$name`) and returns `Some(name)`.
pub fn single_hole_name(node: &SyntaxNode) -> Option<String> {
    let mut it = non_noise_tokens(node);
    let first = it.next()?;
    if it.next().is_some() || first.kind() != SyntaxKind::IDENT {
        return None;
    }
    strip_raw_ident(first.text())
        .strip_prefix(SINGLE_HOLE_PREFIX)
        .map(str::to_string)
}

/// Checks if `elem` (node or token) is a sequence placeholder (`$$$name`) and returns `Some(name)`.
pub fn seq_hole_name_element(elem: &SyntaxElement) -> Option<String> {
    match elem {
        NodeOrToken::Token(tok) => {
            if tok.kind() == SyntaxKind::IDENT {
                strip_raw_ident(tok.text())
                    .strip_prefix(SEQ_HOLE_PREFIX)
                    .map(str::to_string)
            } else {
                None
            }
        }
        NodeOrToken::Node(node) => seq_hole_name_node(node),
    }
}

/// Checks if `node` is a sequence placeholder (`$$$name`, optionally inside `EXPR_STMT` without `;`
/// or `PATH_EXPR` / `PARAM` / etc.) and returns `Some(name)`.
pub fn seq_hole_name_node(node: &SyntaxNode) -> Option<String> {
    let mut it = non_noise_tokens(node);
    let first = it.next()?;
    if let Some(second) = it.next() {
        // Inside `fn __f() { $$$stmts }`, a sequence hole statement may be parsed with a trailing `;`
        // if written `$$$stmts;`, or without `;` if written `$$$stmts`. Allow optional single `;`.
        if second.kind() != SyntaxKind::SEMICOLON || it.next().is_some() {
            return None;
        }
    }
    if first.kind() != SyntaxKind::IDENT {
        return None;
    }
    strip_raw_ident(first.text())
        .strip_prefix(SEQ_HOLE_PREFIX)
        .map(str::to_string)
}

pub fn non_noise_tokens(node: &SyntaxNode) -> impl Iterator<Item = SyntaxToken> + use<> {
    node.descendants_with_tokens()
        .filter_map(|e| e.into_token())
        .filter(|t| !is_noise_kind(t.kind()))
}

/// Thread-safe (`Send + Sync`) compiled `before` shape for one specific `RustEdition`.
#[derive(Debug, Clone)]
pub enum CompiledShape {
    /// Single-root AST node (`expr`, `item`, `type`, `pat`, `path`, `arm`, `macro`, `attr`).
    Node(SharedSyntaxNode),
    /// Sequence of 1+ statement/tail-expr nodes inside a `STMT_LIST` (`before.stmts`).
    Stmts(Vec<SharedSyntaxNode>),
}

/// Edition-specific compiled `before` pattern (`Send + Sync`) with dispatch keys and tail-return pair shape.
#[derive(Debug, Clone)]
pub struct EditionPattern {
    pub shape: CompiledShape,
    /// Dispatch root `SyntaxKind` (`STMT_LIST` for `Stmts`).
    pub root_kind: SyntaxKind,
    /// Mandatory normalized identifiers (`strip_raw_ident`) that the file must contain.
    pub required_idents: Vec<String>,
    /// Finest dispatch anchor (`method` or `callee` name, normalized via `strip_raw_ident`).
    pub anchor: Option<String>,
    /// `if C { X } else { Y }` shape for tail `return` pair equivalence (`if C { return X; } Y`).
    pub return_pair: Option<(SharedSyntaxNode, SharedSyntaxNode, SharedSyntaxNode)>,
    /// Count of fixed (non-hole) tokens + AST nodes, used as deterministic specificity score in `conflicts.rs`.
    pub specificity: usize,
    /// Syntactic roles of holes in `before`.
    pub hole_roles: BTreeMap<String, BTreeSet<HoleRole>>,
    /// Holes already located inside a closure body in `before` (`Р5`).
    pub closure_holes: BTreeSet<String>,
    /// Holes already located inside an `async` / `try` / `gen` block in `before` (`Р5`).
    pub async_or_try_holes: BTreeSet<String>,
}

/// Multi-edition compiled `before` template (`Send + Sync`, indexed in $O(1)$ by `RustEdition`).
#[derive(Debug, Clone)]
pub struct CompiledPattern {
    pub kind: FragmentKind,
    pub raw_src: String,
    pub hole_counts: BTreeMap<String, usize>,
    pub seq_holes: BTreeSet<String>,
    per_edition: [Option<Arc<EditionPattern>>; 4],
}

impl CompiledPattern {
    pub fn compile(
        kind: FragmentKind,
        raw_src: &str,
        min_edition: Option<RustEdition>,
    ) -> Result<Self, String> {
        let min_ed = min_edition.unwrap_or(RustEdition::Edition2015);
        let mut per_edition: [Option<Arc<EditionPattern>>; 4] = [None, None, None, None];

        // Fast path (`Р5 §3.1.2`): when the template contains no edition-sensitive keywords or literals,
        // parse it once on `Edition2024` and share the `Arc<EditionPattern>` across all eligible slots.
        if !has_edition_sensitive_syntax(raw_src)
            && let Ok((ed_pat, counts, seqs)) =
                compile_for_edition(kind, raw_src, RustEdition::Edition2024)
        {
            let shared = Arc::new(ed_pat);
            for (idx, ed) in RustEdition::ALL.iter().copied().enumerate() {
                if ed >= min_ed {
                    per_edition[idx] = Some(Arc::clone(&shared));
                }
            }
            return Ok(Self {
                kind,
                raw_src: raw_src.to_string(),
                hole_counts: counts,
                seq_holes: seqs,
                per_edition,
            });
        }

        let mut last_err = None;
        let mut canonical_counts = BTreeMap::new();
        let mut canonical_seqs = BTreeSet::new();
        let mut any_ok = false;

        for (idx, ed) in RustEdition::ALL.iter().copied().enumerate() {
            if ed < min_ed {
                continue;
            }
            match compile_for_edition(kind, raw_src, ed) {
                Ok((ed_pat, counts, seqs)) => {
                    canonical_counts = counts;
                    canonical_seqs = seqs;
                    per_edition[idx] = Some(Arc::new(ed_pat));
                    any_ok = true;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        if !any_ok {
            return Err(last_err.unwrap_or_else(|| {
                format!("template `{raw_src}` could not be compiled for any edition >= {min_ed}")
            }));
        }

        Ok(Self {
            kind,
            raw_src: raw_src.to_string(),
            hole_counts: canonical_counts,
            seq_holes: canonical_seqs,
            per_edition,
        })
    }

    #[inline]
    pub fn for_edition(&self, edition: RustEdition) -> Option<&EditionPattern> {
        let idx = match edition {
            RustEdition::Edition2015 => 0,
            RustEdition::Edition2018 => 1,
            RustEdition::Edition2021 => 2,
            RustEdition::Edition2024 => 3,
        };
        self.per_edition[idx].as_deref()
    }

    /// Representative `EditionPattern` (latest compiled edition) for static inspection.
    pub fn representative(&self) -> &EditionPattern {
        self.per_edition
            .iter()
            .rev()
            .flatten()
            .next()
            .map(Arc::as_ref)
            .expect("CompiledPattern has at least one valid edition")
    }
}

fn has_edition_sensitive_syntax(src: &str) -> bool {
    let lexed = LexedBuffer::new(src, RustEdition::Edition2024);
    for i in 0..lexed.len() {
        let kind = lexed.kind(i);
        if kind == SyntaxKind::C_STRING || lexed.error(i).is_some() {
            return true;
        }
        let text = lexed.text(i);
        if text.starts_with("r#") {
            return true;
        }
        if matches!(
            text,
            "async" | "await" | "try" | "dyn" | "gen" | "yield" | "become" | "box"
        ) || matches!(
            kind,
            SyntaxKind::ASYNC_KW
                | SyntaxKind::AWAIT_KW
                | SyntaxKind::TRY_KW
                | SyntaxKind::DYN_KW
                | SyntaxKind::GEN_KW
                | SyntaxKind::YIELD_KW
                | SyntaxKind::BECOME_KW
                | SyntaxKind::BOX_KW
        ) {
            return true;
        }
    }
    false
}

type CompiledEditionOut = (EditionPattern, BTreeMap<String, usize>, BTreeSet<String>);

fn compile_for_edition(
    kind: FragmentKind,
    raw_src: &str,
    edition: RustEdition,
) -> Result<CompiledEditionOut, String> {
    let rewritten = rewrite_placeholders(raw_src, edition)?;
    let s = &rewritten.rewritten_src;

    let raw_shape = parse_template_shape_nodes(kind, s, edition)?;

    // Forbid a template that is just a bare `$hole` or `$$$hole` (matches every node in the file).
    match &raw_shape {
        RawShape::Node(root) => {
            if single_hole_name(root).is_some() || seq_hole_name_node(root).is_some() {
                return Err(format!(
                    "template `{raw_src}` consists solely of a bare placeholder and would match every node"
                ));
            }
        }
        RawShape::Stmts(stmts) => {
            if stmts.is_empty() {
                return Err(format!("`before.stmts` template `{raw_src}` is empty"));
            }
            if stmts.len() == 1
                && (single_hole_name(&stmts[0]).is_some()
                    || seq_hole_name_node(&stmts[0]).is_some())
            {
                return Err(format!(
                    "`before.stmts` template `{raw_src}` consists solely of a bare placeholder"
                ));
            }
        }
    }

    let mut required_idents = Vec::new();
    let mut specificity = 0usize;
    let mut hole_roles: BTreeMap<String, BTreeSet<HoleRole>> = BTreeMap::new();
    let mut closure_holes: BTreeSet<String> = BTreeSet::new();
    let mut async_or_try_holes: BTreeSet<String> = BTreeSet::new();

    let inspect_node = |n: &SyntaxNode,
                        idents: &mut Vec<String>,
                        spec: &mut usize,
                        roles: &mut BTreeMap<String, BTreeSet<HoleRole>>,
                        clos: &mut BTreeSet<String>,
                        asyn: &mut BTreeSet<String>| {
        for el in n.descendants_with_tokens() {
            match el {
                NodeOrToken::Node(ref child) => {
                    if let Some(h) = single_hole_name(child) {
                        roles
                            .entry(h.clone())
                            .or_default()
                            .insert(classify_hole_node_role_in(child, n));
                        record_hole_enclosing_boundaries(child, n, &h, clos, asyn);
                    } else if let Some(sh) = seq_hole_name_node(child) {
                        roles.entry(sh.clone()).or_default().insert(HoleRole::Seq);
                        record_hole_enclosing_boundaries(child, n, &sh, clos, asyn);
                    } else {
                        *spec += 1;
                    }
                }
                NodeOrToken::Token(ref tok) => {
                    if is_noise_kind(tok.kind()) {
                        continue;
                    }
                    let norm_tok = strip_raw_ident(tok.text());
                    if let Some(sh) = norm_tok.strip_prefix(SEQ_HOLE_PREFIX) {
                        roles
                            .entry(sh.to_string())
                            .or_default()
                            .insert(HoleRole::Seq);
                        if let Some(ref p) = tok.parent() {
                            record_hole_enclosing_boundaries(p, n, sh, clos, asyn);
                        }
                    } else if let Some(h) = norm_tok.strip_prefix(SINGLE_HOLE_PREFIX) {
                        roles.entry(h.to_string()).or_default().insert(
                            tok.parent()
                                .as_ref()
                                .map_or(HoleRole::Other, |p| classify_hole_node_role_in(p, n)),
                        );
                        if let Some(ref p) = tok.parent() {
                            record_hole_enclosing_boundaries(p, n, h, clos, asyn);
                        }
                    } else {
                        *spec += 2;
                        if tok.kind() == SyntaxKind::IDENT {
                            idents.push(norm_tok.to_string());
                        }
                    }
                }
            }
        }
    };

    let (shape, root_kind, anchor, return_pair) = match &raw_shape {
        RawShape::Node(root) => {
            inspect_node(
                root,
                &mut required_idents,
                &mut specificity,
                &mut hole_roles,
                &mut closure_holes,
                &mut async_or_try_holes,
            );
            let anc = extract_dispatch_anchor(root)
                .filter(|a| !a.starts_with(SINGLE_HOLE_PREFIX) && !a.starts_with(SEQ_HOLE_PREFIX));
            let pair = extract_if_else_pair_shape(root).map(|(c, t, e)| {
                (
                    SharedSyntaxNode::from_node(&c),
                    SharedSyntaxNode::from_node(&t),
                    SharedSyntaxNode::from_node(&e),
                )
            });
            (
                CompiledShape::Node(SharedSyntaxNode::from_node(root)),
                root.kind(),
                anc,
                pair,
            )
        }
        RawShape::Stmts(stmts) => {
            for stmt in stmts {
                inspect_node(
                    stmt,
                    &mut required_idents,
                    &mut specificity,
                    &mut hole_roles,
                    &mut closure_holes,
                    &mut async_or_try_holes,
                );
            }
            (
                CompiledShape::Stmts(stmts.iter().map(SharedSyntaxNode::from_node).collect()),
                SyntaxKind::STMT_LIST,
                None,
                None,
            )
        }
    };

    required_idents.sort();
    required_idents.dedup();

    Ok((
        EditionPattern {
            shape,
            root_kind,
            required_idents,
            anchor,
            return_pair,
            specificity,
            hole_roles,
            closure_holes,
            async_or_try_holes,
        },
        rewritten.hole_counts,
        rewritten.seq_holes,
    ))
}

enum RawShape {
    Node(SyntaxNode),
    Stmts(Vec<SyntaxNode>),
}

/// Parses a rewritten template string `s` of `kind` in `edition` into `CompiledShape`.
pub fn parse_template_shape(
    kind: FragmentKind,
    s: &str,
    edition: RustEdition,
) -> Result<CompiledShape, String> {
    match parse_template_shape_nodes(kind, s, edition)? {
        RawShape::Node(n) => Ok(CompiledShape::Node(SharedSyntaxNode::from_node(&n))),
        RawShape::Stmts(v) => Ok(CompiledShape::Stmts(
            v.iter().map(SharedSyntaxNode::from_node).collect(),
        )),
    }
}

fn parse_template_shape_nodes(
    kind: FragmentKind,
    s: &str,
    edition: RustEdition,
) -> Result<RawShape, String> {
    match kind {
        FragmentKind::Expr => {
            let node = parse_snippet(s, FragmentEntryPoint::Expr, edition)?;
            Ok(RawShape::Node(node))
        }
        FragmentKind::Type => {
            let node = parse_snippet(s, FragmentEntryPoint::Type, edition)?;
            Ok(RawShape::Node(node))
        }
        FragmentKind::Pat => {
            let node = parse_snippet(s, FragmentEntryPoint::Pattern, edition)?;
            Ok(RawShape::Node(node))
        }
        FragmentKind::Item => {
            let wrapped = parse_snippet(s, FragmentEntryPoint::SourceFile, edition)?;
            let mut items = wrapped.children();
            let first = items
                .next()
                .ok_or_else(|| format!("`item` template `{s}` contained no item"))?;
            if items.next().is_some() {
                return Err(format!("`item` template `{s}` must contain a single item"));
            }
            Ok(RawShape::Node(first))
        }
        FragmentKind::Stmts => {
            let wrapped = format!("fn __renew_stmts() {{\n{s}\n}}");
            let file = parse_snippet(&wrapped, FragmentEntryPoint::SourceFile, edition)?;
            let stmt_list = file
                .descendants()
                .find(|n| n.kind() == SyntaxKind::STMT_LIST)
                .ok_or_else(|| format!("`stmts` template `{s}` had no STMT_LIST"))?;
            let stmts: Vec<SyntaxNode> = stmt_list.children().collect();
            if stmts.is_empty() {
                return Err(format!("`stmts` template `{s}` had no statements"));
            }
            Ok(RawShape::Stmts(stmts))
        }
        FragmentKind::Path => {
            // Try type-position path first (`OnceLock<$t>`), then expression-position path (`size_of::<$t>`).
            let ty_wrap = format!("type __RenewPath = {s};");
            if let Ok(file) = parse_snippet(&ty_wrap, FragmentEntryPoint::SourceFile, edition)
                && let Some(pt) = file
                    .descendants()
                    .find(|n| n.kind() == SyntaxKind::PATH_TYPE)
                && let Some(path_node) = pt.children().find(|c| c.kind() == SyntaxKind::PATH)
            {
                return Ok(RawShape::Node(path_node));
            }
            let expr_wrap = format!("fn __renew_path() {{ let _ = {s}; }}");
            let file = parse_snippet(&expr_wrap, FragmentEntryPoint::SourceFile, edition)?;
            let pe = file
                .descendants()
                .find(|n| n.kind() == SyntaxKind::PATH_EXPR)
                .ok_or_else(|| format!("`path` template `{s}` is not a valid path"))?;
            let path_node = pe
                .children()
                .find(|c| c.kind() == SyntaxKind::PATH)
                .ok_or_else(|| format!("`path` template `{s}` had no PATH"))?;
            Ok(RawShape::Node(path_node))
        }
        FragmentKind::Arm => {
            let wrapped = format!("fn __renew_arm() {{ match __x {{ {s} }} }}");
            let file = parse_snippet(&wrapped, FragmentEntryPoint::SourceFile, edition)?;
            let arm = file
                .descendants()
                .find(|n| n.kind() == SyntaxKind::MATCH_ARM)
                .ok_or_else(|| format!("`arm` template `{s}` had no MATCH_ARM"))?;
            Ok(RawShape::Node(arm))
        }
        FragmentKind::Macro => {
            let trimmed = s.trim().trim_end_matches(';');
            let wrapped = format!("fn __renew_mac() {{ {trimmed}; }}");
            let file = parse_snippet(&wrapped, FragmentEntryPoint::SourceFile, edition)?;
            let mac = file
                .descendants()
                .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
                .ok_or_else(|| format!("`macro` template `{s}` had no MACRO_CALL"))?;
            Ok(RawShape::Node(mac))
        }
        FragmentKind::Attr => {
            let trimmed = s.trim();
            let wrapped = if trimmed.starts_with('#') {
                format!("{trimmed} fn __renew_attr() {{}}")
            } else {
                format!("#[{trimmed}] fn __renew_attr() {{}}")
            };
            let file = parse_snippet(&wrapped, FragmentEntryPoint::SourceFile, edition)?;
            let attr = file
                .descendants()
                .find(|n| n.kind() == SyntaxKind::ATTR)
                .ok_or_else(|| format!("`attr` template `{s}` had no ATTR"))?;
            let meta = attr
                .children()
                .find(|c| ast::Meta::can_cast(c.kind()))
                .unwrap_or(attr);
            Ok(RawShape::Node(meta))
        }
    }
}

/// Extracts the normalized dispatch anchor (`method` name on `METHOD_CALL_EXPR`, last segment of
/// `PATH_EXPR` on `CALL_EXPR`, or macro name on `MACRO_CALL`), always stripping `r#`.
pub fn extract_dispatch_anchor(node: &SyntaxNode) -> Option<String> {
    match node.kind() {
        SyntaxKind::METHOD_CALL_EXPR => {
            let tok = node
                .children()
                .find(|c| c.kind() == SyntaxKind::NAME_REF)?
                .first_token()?;
            Some(strip_raw_ident(tok.text()).to_string())
        }
        SyntaxKind::CALL_EXPR => {
            let callee = node.first_child()?;
            if callee.kind() != SyntaxKind::PATH_EXPR {
                return None;
            }
            let path = callee.children().find(|c| c.kind() == SyntaxKind::PATH)?;
            let seg = path
                .children()
                .find(|c| c.kind() == SyntaxKind::PATH_SEGMENT)?;
            let nr = seg.children().find(|c| c.kind() == SyntaxKind::NAME_REF)?;
            let tok = nr.first_token().filter(|t| t.kind() == SyntaxKind::IDENT)?;
            Some(strip_raw_ident(tok.text()).to_string())
        }
        SyntaxKind::MACRO_CALL => {
            let path = node.children().find(|c| c.kind() == SyntaxKind::PATH)?;
            let tok = path
                .last_token()
                .filter(|t| t.kind() == SyntaxKind::IDENT)?;
            Some(strip_raw_ident(tok.text()).to_string())
        }
        _ => None,
    }
}

fn classify_hole_node_role_in(node: &SyntaxNode, boundary_root: &SyntaxNode) -> HoleRole {
    let mut saw_path = false;
    for anc in node.ancestors() {
        if ast::Pat::can_cast(anc.kind()) {
            return HoleRole::Pat;
        }
        if ast::Expr::can_cast(anc.kind()) {
            return HoleRole::Expr;
        }
        if ast::Type::can_cast(anc.kind()) {
            return HoleRole::Type;
        }
        if anc.kind() == SyntaxKind::PATH {
            saw_path = true;
        }
        if &anc == boundary_root {
            break;
        }
    }
    if saw_path {
        HoleRole::Path
    } else {
        HoleRole::Other
    }
}

fn record_hole_enclosing_boundaries(
    node: &SyntaxNode,
    boundary_root: &SyntaxNode,
    hole_name: &str,
    closure_holes: &mut BTreeSet<String>,
    async_or_try_holes: &mut BTreeSet<String>,
) {
    let mut prev: Option<SyntaxNode> = None;
    for anc in node.ancestors() {
        if anc.kind() == SyntaxKind::CLOSURE_EXPR {
            let in_param_list = prev
                .as_ref()
                .is_some_and(|p| p.kind() == SyntaxKind::PARAM_LIST);
            if !in_param_list {
                closure_holes.insert(hole_name.to_string());
            }
        } else if anc.kind() == SyntaxKind::BLOCK_EXPR
            && anc.children_with_tokens().any(|e| {
                matches!(
                    e.kind(),
                    SyntaxKind::ASYNC_KW | SyntaxKind::TRY_KW | SyntaxKind::GEN_KW
                )
            })
        {
            async_or_try_holes.insert(hole_name.to_string());
        }
        if &anc == boundary_root {
            break;
        }
        prev = Some(anc);
    }
}

/// Method call site extracted from a compiled `after` AST (`Р5 §1.2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfterMethodCall {
    pub method_name: String,
    /// Single-node placeholder determining the receiver's type (`$x` in `$x.foo()`, `$t` in `$t::new().foo()`), if any.
    pub receiver_hole: Option<String>,
    /// True when the receiver in `after` is a concrete literal (`"abc".foo()`), which cannot be MSRV-ambiguous.
    pub receiver_is_concrete_literal: bool,
}

/// Pre-analyzed AST metadata for a `CompiledAfter` replacement template (`Р5 §1.2`).
#[derive(Debug, Clone, Default)]
pub struct AfterTemplateAnalysis {
    pub hole_roles: BTreeMap<String, BTreeSet<HoleRole>>,
    pub closure_holes: BTreeSet<String>,
    pub async_or_try_holes: BTreeSet<String>,
    /// Holes appearing directly as the receiver of a `.method(...)` call (`E0689` unsuffixed integer check).
    pub direct_receiver_holes: BTreeSet<String>,
    pub method_calls: Vec<AfterMethodCall>,
}

/// Parses a rewritten `after` template via lossless `ra_ap_parser` once at rule load time (`Р5 §1.2`).
pub fn analyze_after_template(
    kind: FragmentKind,
    rewritten_src: &str,
    edition: RustEdition,
) -> AfterTemplateAnalysis {
    let target_root = parse_after_target_root(kind, rewritten_src, edition);
    let mut out = AfterTemplateAnalysis::default();

    for el in target_root.descendants_with_tokens() {
        match el {
            NodeOrToken::Node(ref child) => {
                if let Some(h) = single_hole_name(child) {
                    out.hole_roles
                        .entry(h.clone())
                        .or_default()
                        .insert(classify_hole_node_role_in(child, &target_root));
                    record_hole_enclosing_boundaries(
                        child,
                        &target_root,
                        &h,
                        &mut out.closure_holes,
                        &mut out.async_or_try_holes,
                    );
                } else if let Some(sh) = seq_hole_name_node(child) {
                    out.hole_roles
                        .entry(sh.clone())
                        .or_default()
                        .insert(HoleRole::Seq);
                    record_hole_enclosing_boundaries(
                        child,
                        &target_root,
                        &sh,
                        &mut out.closure_holes,
                        &mut out.async_or_try_holes,
                    );
                }

                if child.kind() == SyntaxKind::METHOD_CALL_EXPR
                    && let Some(mc) = ast::MethodCallExpr::cast(child.clone())
                    && let Some(name_ref) = mc.name_ref()
                {
                    let raw_m = strip_raw_ident(name_ref.text());
                    if let Some(recv_expr) = mc.receiver() {
                        let stripped_recv = strip_plain_parens(recv_expr.syntax());
                        if let Some(direct_h) = single_hole_name(&stripped_recv) {
                            out.direct_receiver_holes.insert(direct_h);
                        }
                        if !raw_m.starts_with(SINGLE_HOLE_PREFIX)
                            && !raw_m.starts_with(SEQ_HOLE_PREFIX)
                        {
                            let is_lit = is_any_literal_node(&stripped_recv)
                                && single_hole_name(&stripped_recv).is_none();
                            let receiver_hole = extract_receiver_type_hole(&stripped_recv);
                            out.method_calls.push(AfterMethodCall {
                                method_name: raw_m.to_string(),
                                receiver_hole,
                                receiver_is_concrete_literal: is_lit,
                            });
                        }
                    }
                }
            }
            NodeOrToken::Token(ref tok) => {
                if is_noise_kind(tok.kind()) {
                    continue;
                }
                let norm_tok = strip_raw_ident(tok.text());
                if let Some(sh) = norm_tok.strip_prefix(SEQ_HOLE_PREFIX) {
                    out.hole_roles
                        .entry(sh.to_string())
                        .or_default()
                        .insert(HoleRole::Seq);
                    if let Some(ref p) = tok.parent() {
                        record_hole_enclosing_boundaries(
                            p,
                            &target_root,
                            sh,
                            &mut out.closure_holes,
                            &mut out.async_or_try_holes,
                        );
                    }
                } else if let Some(h) = norm_tok.strip_prefix(SINGLE_HOLE_PREFIX) {
                    out.hole_roles.entry(h.to_string()).or_default().insert(
                        tok.parent().as_ref().map_or(HoleRole::Other, |p| {
                            classify_hole_node_role_in(p, &target_root)
                        }),
                    );
                    if let Some(ref p) = tok.parent() {
                        record_hole_enclosing_boundaries(
                            p,
                            &target_root,
                            h,
                            &mut out.closure_holes,
                            &mut out.async_or_try_holes,
                        );
                    }
                }
            }
        }
    }

    out
}

fn extract_receiver_type_hole(stripped_recv: &SyntaxNode) -> Option<String> {
    if let Some(h) = single_hole_name(stripped_recv) {
        return Some(h);
    }
    if stripped_recv.kind() == SyntaxKind::PREFIX_EXPR
        && let Some(inner) = stripped_recv.last_child()
    {
        return extract_receiver_type_hole(&strip_plain_parens(&inner));
    }
    if stripped_recv.kind() == SyntaxKind::CALL_EXPR
        && let Some(callee) = stripped_recv.first_child()
        && callee.kind() == SyntaxKind::PATH_EXPR
        && let Some(first_tok) = non_noise_tokens(&callee).next()
        && first_tok.kind() == SyntaxKind::IDENT
        && let Some(h) = strip_raw_ident(first_tok.text()).strip_prefix(SINGLE_HOLE_PREFIX)
    {
        return Some(h.to_string());
    }
    None
}

fn parse_after_target_root(kind: FragmentKind, s: &str, edition: RustEdition) -> SyntaxNode {
    match kind {
        FragmentKind::Expr => {
            let wrapped = format!("fn __renew_after() {{\nlet _ = (\n{s}\n);\n}}");
            let parsed = parse_source_file(&wrapped, edition);
            parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::PAREN_EXPR)
                .and_then(|p| p.children().find(|c| ast::Expr::can_cast(c.kind())))
                .unwrap_or(parsed.root)
        }
        FragmentKind::Stmts => {
            let wrapped = format!("fn __renew_after() {{\n{s}\n}}");
            let parsed = parse_source_file(&wrapped, edition);
            parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::STMT_LIST)
                .unwrap_or(parsed.root)
        }
        FragmentKind::Item => parse_source_file(s, edition).root,
        FragmentKind::Type => {
            let wrapped = format!("type __RenewAfter = {s};");
            let parsed = parse_source_file(&wrapped, edition);
            parsed
                .root
                .descendants()
                .find(|n| ast::Type::can_cast(n.kind()))
                .unwrap_or(parsed.root)
        }
        FragmentKind::Pat => {
            let wrapped = format!("fn __renew_after() {{ let {s} = __x; }}");
            let parsed = parse_source_file(&wrapped, edition);
            parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::LET_STMT)
                .and_then(|l| l.children().find(|c| ast::Pat::can_cast(c.kind())))
                .unwrap_or(parsed.root)
        }
        FragmentKind::Path => {
            let ty_wrap = format!("type __RenewAfter = {s};");
            let ty_parsed = parse_source_file(&ty_wrap, edition);
            if ty_parsed.error_count == 0
                && let Some(p) = ty_parsed
                    .root
                    .descendants()
                    .find(|n| n.kind() == SyntaxKind::PATH)
            {
                return p;
            }
            let expr_wrap = format!("fn __renew_after() {{ let _ = {s}; }}");
            let expr_parsed = parse_source_file(&expr_wrap, edition);
            expr_parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::PATH)
                .unwrap_or(expr_parsed.root)
        }
        FragmentKind::Arm => {
            let wrapped = format!("fn __renew_after() {{ match __x {{\n{s}\n}} }}");
            let parsed = parse_source_file(&wrapped, edition);
            parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::MATCH_ARM_LIST)
                .unwrap_or(parsed.root)
        }
        FragmentKind::Macro => {
            let trimmed = s.trim().trim_end_matches(';');
            let wrapped = format!("fn __renew_after() {{\n{trimmed};\n}}");
            let parsed = parse_source_file(&wrapped, edition);
            parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::STMT_LIST)
                .unwrap_or(parsed.root)
        }
        FragmentKind::Attr => {
            let trimmed = s.trim();
            let wrapped = if trimmed.starts_with('#') {
                format!("{trimmed} fn __renew_after() {{}}")
            } else {
                format!("#[{trimmed}] fn __renew_after() {{}}")
            };
            let parsed = parse_source_file(&wrapped, edition);
            parsed
                .root
                .descendants()
                .find(|n| n.kind() == SyntaxKind::ATTR)
                .unwrap_or(parsed.root)
        }
    }
}

/// Plain single-expression block `{ expr }` with no attributes, comments, labels, or `unsafe`/`async`/`const`/`try` modifiers.
pub fn plain_single_tail_expr(block: &SyntaxNode) -> Option<SyntaxNode> {
    if block.kind() != SyntaxKind::BLOCK_EXPR {
        return None;
    }
    // Reject blocks with attributes, comments, labels, or `unsafe`/`async`/`const`/`try`/`gen` keywords!
    for el in block.children_with_tokens() {
        match el {
            NodeOrToken::Token(ref t) => {
                if is_comment_token_kind(t.kind()) {
                    return None;
                }
                if !t.kind().is_trivia() {
                    return None;
                }
            }
            NodeOrToken::Node(ref n) => {
                if n.kind() != SyntaxKind::STMT_LIST {
                    return None;
                }
            }
        }
    }
    let stmt_list = block
        .children()
        .find(|c| c.kind() == SyntaxKind::STMT_LIST)?;
    // Reject inner attributes or comments inside `{ ... }` outside the single tail expression.
    let has_direct_comment_or_attr = stmt_list.children_with_tokens().any(|el| match el {
        NodeOrToken::Token(t) => is_comment_token_kind(t.kind()),
        NodeOrToken::Node(n) => n.kind() == SyntaxKind::ATTR,
    });
    if has_direct_comment_or_attr {
        return None;
    }
    let mut children = stmt_list.children();
    let only = children.next()?;
    if children.next().is_some() || !ast::Expr::can_cast(only.kind()) {
        return None;
    }
    // Reject if the single tail expression itself carries outer attributes (`{ #[allow(unused)] expr }`)!
    if only.children().any(|c| c.kind() == SyntaxKind::ATTR) {
        return None;
    }
    Some(only)
}

fn extract_if_else_pair_shape(root: &SyntaxNode) -> Option<(SyntaxNode, SyntaxNode, SyntaxNode)> {
    if root.kind() != SyntaxKind::IF_EXPR {
        return None;
    }
    let children: Vec<SyntaxNode> = root
        .children()
        .filter(|c| c.kind() != SyntaxKind::ATTR)
        .collect();
    let [cond, then_block, else_branch]: [SyntaxNode; 3] = children.try_into().ok()?;
    let then_tail = plain_single_tail_expr(&then_block)?;
    let else_tail = plain_single_tail_expr(&else_branch)?;
    Some((cond, then_tail, else_tail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_rewriter_ignores_strings_and_comments_and_supports_escape() {
        let rw = rewrite_placeholders(
            r##"foo!("$not_a_hole", r#"$neither"#, $$escaped, $real, $$$rest) // $comment"##,
            RustEdition::Edition2024,
        )
        .unwrap();
        assert!(rw.rewritten_src.contains(r#""$not_a_hole""#));
        assert!(rw.rewritten_src.contains(r##"r#"$neither"#"##));
        assert!(rw.rewritten_src.contains("$escaped"));
        assert!(!rw.rewritten_src.contains("$$escaped"));
        assert!(rw.rewritten_src.contains("__renew_ph_real"));
        assert!(rw.rewritten_src.contains("__renew_phs_rest"));
        assert!(rw.rewritten_src.ends_with("// $comment"));
        assert_eq!(rw.hole_counts.get("real"), Some(&1));
        assert!(rw.seq_holes.contains("rest"));
        assert!(!rw.hole_counts.contains_key("not_a_hole"));
        assert!(!rw.hole_counts.contains_key("comment"));
    }

    #[test]
    fn rejects_empty_placeholder() {
        assert!(rewrite_placeholders("foo($ + 1)", RustEdition::Edition2024).is_err());
    }

    #[test]
    fn compiles_all_nine_fragment_kinds() {
        assert!(CompiledPattern::compile(FragmentKind::Expr, "$a + 1", None).is_ok());
        assert!(
            CompiledPattern::compile(FragmentKind::Stmts, "let $x = $init; $x.push($v);", None)
                .is_ok()
        );
        assert!(CompiledPattern::compile(FragmentKind::Item, "const $n: u32 = $v;", None).is_ok());
        assert!(CompiledPattern::compile(FragmentKind::Type, "Option<$t>", None).is_ok());
        assert!(CompiledPattern::compile(FragmentKind::Pat, "Some($x)", None).is_ok());
        assert!(CompiledPattern::compile(FragmentKind::Path, "$l<$t>", None).is_ok());
        assert!(CompiledPattern::compile(FragmentKind::Arm, "Some($x) => $x,", None).is_ok());
        assert!(
            CompiledPattern::compile(FragmentKind::Macro, "assert!(matches!($x, $p))", None)
                .is_ok()
        );
        assert!(CompiledPattern::compile(FragmentKind::Attr, "allow($lint)", None).is_ok());
    }
}
