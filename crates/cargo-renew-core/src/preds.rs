//! Closed predicate & expression vocabulary for `where`, `when`, `compute`, and `check`
//! (`design.md §4.3`, `§4.5`, `T02`).

use crate::context::{EnvTier, FileContext, check_in_unsafe};
use crate::inventory::RustMinorVersion;
use crate::reexports::ReexportsTable;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, extract_path_segments, resolve_path_at,
};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, MAX_AST_DEPTH, NodeOrToken, RustEdition, SharedSyntaxNode,
    SyntaxElement, SyntaxKind, SyntaxNode, TextRange, WalkEvent, ast, is_any_literal_node,
    is_float_literal_node, is_noise_kind, is_token_literal_kind, literal_byte_len,
    literal_char_count, parse_int_literal_node, parse_snippet, strip_plain_parens, strip_raw_ident,
};
use crate::template::{SINGLE_HOLE_PREFIX, non_noise_tokens, rewrite_placeholders};
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Three-valued logic outcome for predicates and local type queries (`design.md §4.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    #[inline]
    pub const fn from_bool(v: bool) -> Self {
        if v { Self::Yes } else { Self::No }
    }

    #[inline]
    pub const fn negate(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Unknown => Self::Unknown,
        }
    }

    #[inline]
    pub const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Yes, Self::Yes) => Self::Yes,
            _ => Self::Unknown,
        }
    }

    #[inline]
    pub const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::No, Self::No) => Self::No,
            _ => Self::Unknown,
        }
    }
}

/// Captured value for a `$hole` or `$$$seq` binding during matching (`T02`).
#[derive(Debug, Clone)]
pub struct Bound {
    pub kind: BoundKind,
    /// Lazily computed whitespace-canonicalized token text (with `r#` stripped; `mut x` in `IDENT_PAT`
    /// normalized to `x` for safe `Pat ↔ Expr` equality).
    norm_text: OnceCell<String>,
    /// True if this hole was first bound from a `Pat` position (`IDENT_PAT`, etc.).
    pub from_pat: bool,
    /// Byte range inside the matched syntax tree (`qualifier_range` for `$l<$t>`, or `node.text_range()`,
    /// or token-tree slice range when parsed from a macro `TOKEN_TREE`).
    pub tree_range: Option<TextRange>,
    /// Exact 0-based disk byte range in `raw_text`, populated by `engine` via the active coordinate mapper.
    pub disk_range: Option<std::ops::Range<usize>>,
}

#[derive(Debug, Clone)]
pub enum BoundKind {
    Node {
        node: SyntaxNode,
        /// For `$l<$t>` in `path()`, the range of `$l` strictly BEFORE `<$t>` (`GENERIC_ARG_LIST`).
        qualifier_range: Option<TextRange>,
    },
    Seq {
        elements: Vec<SyntaxElement>,
        /// Combined range inside the matched tree (`None` when matched sequence is empty!).
        range: Option<TextRange>,
        raw_text: String,
    },
    Computed {
        text: String,
        int_val: Option<i128>,
    },
}

impl Bound {
    pub fn from_node(node: SyntaxNode, qualifier_range: Option<TextRange>, from_pat: bool) -> Self {
        let tree_range = Some(qualifier_range.unwrap_or_else(|| node.text_range()));
        Self {
            kind: BoundKind::Node {
                node,
                qualifier_range,
            },
            norm_text: OnceCell::new(),
            from_pat,
            tree_range,
            disk_range: None,
        }
    }

    pub fn from_node_with_tree_range(
        node: SyntaxNode,
        tree_range: TextRange,
        from_pat: bool,
    ) -> Self {
        Self {
            kind: BoundKind::Node {
                node,
                qualifier_range: None,
            },
            norm_text: OnceCell::new(),
            from_pat,
            tree_range: Some(tree_range),
            disk_range: None,
        }
    }

    pub fn from_seq(
        elements: Vec<SyntaxElement>,
        range: Option<TextRange>,
        raw_text: String,
        norm_text: String,
    ) -> Self {
        Self {
            kind: BoundKind::Seq {
                elements,
                range,
                raw_text,
            },
            norm_text: OnceCell::from(norm_text),
            from_pat: false,
            tree_range: range,
            disk_range: None,
        }
    }

    pub fn from_computed(text: String, int_val: Option<i128>) -> Self {
        Self {
            norm_text: OnceCell::from(text.clone()),
            kind: BoundKind::Computed { text, int_val },
            from_pat: false,
            tree_range: None,
            disk_range: None,
        }
    }

    pub fn norm_text(&self) -> &str {
        self.norm_text.get_or_init(|| match &self.kind {
            BoundKind::Node {
                node,
                qualifier_range: Some(qr),
            } => canonical_qualifier_tokens(node, qr.end()),
            BoundKind::Node {
                node,
                qualifier_range: None,
            } => canonical_bound_tokens(node, self.from_pat),
            BoundKind::Seq { raw_text, .. } => raw_text.clone(),
            BoundKind::Computed { text, .. } => text.clone(),
        })
    }

    pub fn set_norm_text(&mut self, val: String) {
        self.norm_text = OnceCell::from(val);
    }

    pub fn as_node(&self) -> Option<&SyntaxNode> {
        match &self.kind {
            BoundKind::Node { node, .. } => Some(node),
            _ => None,
        }
    }

    pub fn qualifier_range(&self) -> Option<TextRange> {
        match &self.kind {
            BoundKind::Node {
                qualifier_range, ..
            } => *qualifier_range,
            _ => None,
        }
    }

    /// Converts an intra-pass `Bound` into a thread-safe (`Send + Sync + Serialize`) `CapturedBind`.
    pub fn to_captured(&self) -> CapturedBind {
        let (raw_text, is_seq, is_empty_seq) = match &self.kind {
            BoundKind::Node {
                node,
                qualifier_range,
            } => {
                let text = if let Some(qr) = qualifier_range {
                    let node_start = usize::from(node.text_range().start());
                    let q_start = usize::from(qr.start()).saturating_sub(node_start);
                    let q_end = usize::from(qr.end()).saturating_sub(node_start);
                    let full = node.text().to_string();
                    full.get(q_start..q_end).unwrap_or(&full).to_string()
                } else {
                    node.text().to_string()
                };
                (text, false, false)
            }
            BoundKind::Seq {
                elements, raw_text, ..
            } => (raw_text.clone(), true, elements.is_empty()),
            BoundKind::Computed { text, .. } => (text.clone(), false, false),
        };
        CapturedBind {
            raw_text,
            norm_text: self.norm_text().to_string(),
            from_pat: self.from_pat,
            is_seq,
            is_empty_seq,
            disk_range: self.disk_range.clone(),
        }
    }
}

pub type Binds = Vec<(String, Bound)>;

pub fn lookup_bind<'a>(binds: &'a Binds, name: &str) -> Option<&'a Bound> {
    let clean = name.strip_prefix('$').unwrap_or(name);
    binds.iter().find(|(k, _)| k == clean).map(|(_, v)| v)
}

/// Thread-safe (`Send + Sync + Serialize`) captured binding attached to an emitted `Finding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedBind {
    pub raw_text: String,
    pub norm_text: String,
    pub from_pat: bool,
    pub is_seq: bool,
    pub is_empty_seq: bool,
    pub disk_range: Option<std::ops::Range<usize>>,
}

pub type CapturedBinds = Vec<(String, CapturedBind)>;

pub fn lookup_captured_bind<'a>(binds: &'a CapturedBinds, name: &str) -> Option<&'a CapturedBind> {
    let clean = name.strip_prefix('$').unwrap_or(name);
    binds.iter().find(|(k, _)| k == clean).map(|(_, v)| v)
}

/// Normalizes a node's non-noise tokens for repeated-hole equality, stripping `r#` on identifiers,
/// dropping leading `mut` on simple `IDENT_PAT` bindings (`mut x` ↔ `x`), and capping AST walk depth
/// at `MAX_AST_DEPTH`.
pub fn canonical_bound_tokens(node: &SyntaxNode, is_pat: bool) -> String {
    let stripped = strip_plain_parens(node);
    if is_pat && stripped.kind() == SyntaxKind::IDENT_PAT {
        let toks: Vec<_> = non_noise_tokens(&stripped).collect();
        if toks.len() == 2
            && toks[0].kind() == SyntaxKind::MUT_KW
            && toks[1].kind() == SyntaxKind::IDENT
        {
            return strip_raw_ident(toks[1].text()).to_string();
        }
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut preorder = stripped.preorder_with_tokens();
    while let Some(ev) = preorder.next() {
        match ev {
            WalkEvent::Enter(NodeOrToken::Node(_)) => {
                if depth > MAX_AST_DEPTH {
                    preorder.skip_subtree();
                    continue;
                }
                depth += 1;
            }
            WalkEvent::Leave(NodeOrToken::Node(_)) => {
                depth = depth.saturating_sub(1);
            }
            WalkEvent::Enter(NodeOrToken::Token(t)) if !is_noise_kind(t.kind()) => {
                if t.kind() == SyntaxKind::IDENT {
                    out.push(strip_raw_ident(t.text()).to_string());
                } else {
                    out.push(t.text().to_string());
                }
            }
            _ => {}
        }
    }
    out.join(" ")
}

/// Normalizes only the qualifier prefix tokens of `node` ending at or before `qual_end`, skipping
/// any trailing `<$t>` (`GENERIC_ARG_LIST`) subtree in $O(1)$.
pub fn canonical_qualifier_tokens(
    node: &SyntaxNode,
    qual_end: crate::syntax_adapter::TextSize,
) -> String {
    let mut out = Vec::new();
    let mut preorder = node.preorder_with_tokens();
    while let Some(ev) = preorder.next() {
        let WalkEvent::Enter(el) = ev else {
            continue;
        };
        if el.text_range().start() >= qual_end {
            if matches!(el, NodeOrToken::Node(_)) {
                preorder.skip_subtree();
            }
            continue;
        }
        if let NodeOrToken::Token(t) = el
            && !is_noise_kind(t.kind())
            && t.text_range().end() <= qual_end
        {
            if t.kind() == SyntaxKind::IDENT {
                out.push(strip_raw_ident(t.text()).to_string());
            } else {
                out.push(t.text().to_string());
            }
        }
    }
    out.join(" ")
}

/// Named type categories used in `local_type($x, ...)` and `type_of($x, ...)` (`design.md §4.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeCategory {
    Slice,
    ByteSlice,
    Array,
    Str,
    String,
    Int,
    SignedInt,
    UnsignedInt,
    Usize,
    Isize,
    Float,
    F32,
    F64,
    Bool,
    Char,
    Path,
    Duration,
    Option,
    Result,
    RawPtr,
    Named(String),
}

impl TypeCategory {
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "slice" | "&[T]" | "[T]" => Self::Slice,
            "[u8]" | "&[u8]" | "byte_slice" => Self::ByteSlice,
            "array" | "[T; N]" => Self::Array,
            "str" | "&str" => Self::Str,
            "String" | "string" => Self::String,
            "int" | "integer" => Self::Int,
            "signed_int" | "sint" => Self::SignedInt,
            "unsigned_int" | "uint" => Self::UnsignedInt,
            "usize" => Self::Usize,
            "isize" => Self::Isize,
            "float" => Self::Float,
            "f32" => Self::F32,
            "f64" => Self::F64,
            "bool" => Self::Bool,
            "char" => Self::Char,
            "Path" | "PathBuf" | "path" => Self::Path,
            "Duration" | "duration" => Self::Duration,
            "Option" | "option" => Self::Option,
            "Result" | "result" => Self::Result,
            "ptr" | "raw_ptr" | "*const" | "*mut" => Self::RawPtr,
            other => Self::Named(other.to_string()),
        }
    }

    pub fn display_name(&self) -> &str {
        match self {
            Self::Slice => "slice",
            Self::ByteSlice => "[u8]",
            Self::Array => "array",
            Self::Str => "str",
            Self::String => "String",
            Self::Int => "integer",
            Self::SignedInt => "signed integer",
            Self::UnsignedInt => "unsigned integer",
            Self::Usize => "usize",
            Self::Isize => "isize",
            Self::Float => "float",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::Char => "char",
            Self::Path => "Path",
            Self::Duration => "Duration",
            Self::Option => "Option",
            Self::Result => "Result",
            Self::RawPtr => "raw pointer",
            Self::Named(s) => s.as_str(),
        }
    }
}

/// Seam for lightweight intra-function type resolution (`T13` implements the full resolver;
/// `UnknownTypeOracle` is the default `Unknown` stub in `T02`).
/// Both `expr_node` (in the active tree, which may be a macro fragment or doctest) and `main_node`
/// (its enclosing host node in the main file tree, used to locate enclosing `fn` & `let` bindings)
/// are passed so literal/chain classification inside macros never loses the inner expression (`Р3-4`).
pub trait TypeOracle: Send + Sync {
    fn eval_type_of(
        &self,
        expr_node: &SyntaxNode,
        main_node: &SyntaxNode,
        categories: &[TypeCategory],
        ctx: &PredEvalContext<'_>,
    ) -> Tri;

    fn eval_implements(
        &self,
        expr_node: &SyntaxNode,
        main_node: &SyntaxNode,
        trait_name: &str,
        ctx: &PredEvalContext<'_>,
    ) -> Tri;
}

/// Default stub oracle returning `Tri::Unknown` until `T13` attaches local type resolution.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnknownTypeOracle;

impl TypeOracle for UnknownTypeOracle {
    fn eval_type_of(
        &self,
        _expr_node: &SyntaxNode,
        _main_node: &SyntaxNode,
        _categories: &[TypeCategory],
        _ctx: &PredEvalContext<'_>,
    ) -> Tri {
        Tri::Unknown
    }

    fn eval_implements(
        &self,
        _expr_node: &SyntaxNode,
        _main_node: &SyntaxNode,
        _trait_name: &str,
        _ctx: &PredEvalContext<'_>,
    ) -> Tri {
        Tri::Unknown
    }
}

/// Closed `where` predicate AST (`design.md §4.3`).
#[derive(Debug, Clone)]
pub enum WherePred {
    IntLiteral,
    UintLiteral,
    FloatLiteral,
    StringLiteral,
    ByteStringLiteral,
    CStringLiteral,
    CharLiteral,
    Literal,
    Path,
    PureValue,
    PlaceExpr,
    ConstExpr,
    LetCondition,
    ResolvesTo(Vec<String>),
    PlainIdentPat,
    BindingPat,
    InConst,
    InUnsafe,
    InTailExpr,
    UnusedAfter(Option<String>),
    LocalType {
        explicit_hole: Option<String>,
        categories: Vec<TypeCategory>,
    },
    Not(Box<WherePred>),
}

impl WherePred {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if let Some(inner) = strip_call_parens(s, "not") {
            return Ok(Self::Not(Box::new(Self::parse(inner)?)));
        }
        if let Some(inner) = strip_call_parens(s, "resolves_to") {
            let targets: Vec<String> = inner
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect();
            if targets.is_empty() {
                return Err("`resolves_to(...)` requires at least one target path".to_string());
            }
            return Ok(Self::ResolvesTo(targets));
        }
        if let Some(inner) = strip_call_parens(s, "unused_after") {
            let clean = inner.trim().strip_prefix('$').unwrap_or(inner.trim());
            let target = (!clean.is_empty()).then(|| clean.to_string());
            return Ok(Self::UnusedAfter(target));
        }
        if let Some(inner) = strip_call_parens(s, "local_type") {
            let parts: Vec<&str> = inner
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            if parts.is_empty() {
                return Err("`local_type(...)` requires at least one type category".to_string());
            }
            let (explicit_hole, cat_slice) = if let Some(h) = parts[0].strip_prefix('$') {
                if parts.len() < 2 {
                    return Err(
                        "`local_type($x, ...)` requires at least one type category".to_string()
                    );
                }
                (Some(h.to_string()), &parts[1..])
            } else {
                (None, &parts[..])
            };
            let categories = cat_slice.iter().map(|c| TypeCategory::parse(c)).collect();
            return Ok(Self::LocalType {
                explicit_hole,
                categories,
            });
        }

        match s {
            "int_literal" => Ok(Self::IntLiteral),
            "uint_literal" => Ok(Self::UintLiteral),
            "float_literal" => Ok(Self::FloatLiteral),
            "string_literal" => Ok(Self::StringLiteral),
            "byte_string_literal" => Ok(Self::ByteStringLiteral),
            "c_string_literal" => Ok(Self::CStringLiteral),
            "char_literal" => Ok(Self::CharLiteral),
            "literal" => Ok(Self::Literal),
            "path" => Ok(Self::Path),
            "pure_value" => Ok(Self::PureValue),
            "place_expr" => Ok(Self::PlaceExpr),
            "const_expr" => Ok(Self::ConstExpr),
            "let_condition" => Ok(Self::LetCondition),
            "plain_ident_pat" => Ok(Self::PlainIdentPat),
            "binding_pat" => Ok(Self::BindingPat),
            "in_const" => Ok(Self::InConst),
            "in_unsafe" => Ok(Self::InUnsafe),
            "in_tail_expr" => Ok(Self::InTailExpr),
            "unused_after" => Ok(Self::UnusedAfter(None)),
            other => Err(format!(
                "`{other}` is not in the closed `where` vocabulary (design §4.3)"
            )),
        }
    }
}

impl std::fmt::Display for WherePred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IntLiteral => f.write_str("int_literal"),
            Self::UintLiteral => f.write_str("uint_literal"),
            Self::FloatLiteral => f.write_str("float_literal"),
            Self::StringLiteral => f.write_str("string_literal"),
            Self::ByteStringLiteral => f.write_str("byte_string_literal"),
            Self::CStringLiteral => f.write_str("c_string_literal"),
            Self::CharLiteral => f.write_str("char_literal"),
            Self::Literal => f.write_str("literal"),
            Self::Path => f.write_str("path"),
            Self::PureValue => f.write_str("pure_value"),
            Self::PlaceExpr => f.write_str("place_expr"),
            Self::ConstExpr => f.write_str("const_expr"),
            Self::LetCondition => f.write_str("let_condition"),
            Self::ResolvesTo(targets) => write!(f, "resolves_to({})", targets.join(", ")),
            Self::PlainIdentPat => f.write_str("plain_ident_pat"),
            Self::BindingPat => f.write_str("binding_pat"),
            Self::InConst => f.write_str("in_const"),
            Self::InUnsafe => f.write_str("in_unsafe"),
            Self::InTailExpr => f.write_str("in_tail_expr"),
            Self::UnusedAfter(None) => f.write_str("unused_after"),
            Self::UnusedAfter(Some(h)) => write!(f, "unused_after(${h})"),
            Self::LocalType {
                explicit_hole,
                categories,
            } => {
                let cats: Vec<&str> = categories.iter().map(TypeCategory::display_name).collect();
                if let Some(h) = explicit_hole {
                    write!(f, "local_type(${h}, {})", cats.join(", "))
                } else {
                    write!(f, "local_type({})", cats.join(", "))
                }
            }
            Self::Not(inner) => write!(f, "not({inner})"),
        }
    }
}

/// Evaluation context passed when checking `where` and `check` predicates on a candidate match.
pub struct PredEvalContext<'a> {
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub effective_env_tier: &'a EnvTier,
    pub effective_msrv: RustMinorVersion,
    pub file_ctx: &'a FileContext,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub type_oracle: &'a dyn TypeOracle,
    /// Maps a node from a fragment/doc tree back to the enclosing AST node in the file's tree.
    pub to_main_node: &'a dyn Fn(&SyntaxNode) -> SyntaxNode,
    /// Matched root or trailing node in the current tree (for `in_tail_expr` and `unused_after`).
    pub matched_tail_node: &'a SyntaxNode,
    /// Precomputed `in_const` state (`None` = `Unknown` inside macro fragments, `design.md §4.6`).
    pub in_const_state: Option<bool>,
}

/// Evaluates a `WherePred` against `bound` (and `all_binds`), appending human-readable `check` notes
/// whenever `Tri::Unknown` arises (e.g. unresolved glob import on `resolves_to`).
pub fn eval_where_pred(
    pred: &WherePred,
    bound: &Bound,
    all_binds: &Binds,
    ctx: &PredEvalContext<'_>,
    check_notes: &mut Vec<String>,
) -> Tri {
    let Some(node) = bound.as_node() else {
        return match pred {
            WherePred::Not(inner) => {
                eval_where_pred(inner, bound, all_binds, ctx, check_notes).negate()
            }
            _ => Tri::No,
        };
    };

    match pred {
        WherePred::IntLiteral => Tri::from_bool(
            parse_int_literal_node(node)
                .is_some_and(|p| p.signed.is_some() || p.unsigned.is_some()),
        ),
        WherePred::UintLiteral => Tri::from_bool(
            parse_int_literal_node(node).is_some_and(|p| !p.is_negative && p.unsigned.is_some()),
        ),
        WherePred::FloatLiteral => Tri::from_bool(is_float_literal_node(node)),
        WherePred::StringLiteral => Tri::from_bool(is_token_literal_kind(node, SyntaxKind::STRING)),
        WherePred::ByteStringLiteral => {
            Tri::from_bool(is_token_literal_kind(node, SyntaxKind::BYTE_STRING))
        }
        WherePred::CStringLiteral => {
            Tri::from_bool(is_token_literal_kind(node, SyntaxKind::C_STRING))
        }
        WherePred::CharLiteral => Tri::from_bool(is_token_literal_kind(node, SyntaxKind::CHAR)),
        WherePred::Literal => Tri::from_bool(is_any_literal_node(node)),
        WherePred::Path => {
            let s = strip_plain_parens(node);
            Tri::from_bool(matches!(
                s.kind(),
                SyntaxKind::PATH_EXPR
                    | SyntaxKind::PATH
                    | SyntaxKind::PATH_TYPE
                    | SyntaxKind::NAME_REF
            ))
        }
        WherePred::PureValue => Tri::from_bool(is_pure_value_expr(node)),
        WherePred::PlaceExpr => Tri::from_bool(is_place_expr(node)),
        WherePred::ConstExpr => Tri::from_bool(is_const_expr_shape(node)),
        WherePred::LetCondition => Tri::from_bool(is_let_condition(node)),
        WherePred::PlainIdentPat => Tri::from_bool(is_valid_binding_ident_pat(node, false, ctx)),
        WherePred::BindingPat => Tri::from_bool(is_irrefutable_binding_pat(node, ctx)),
        WherePred::InConst => match ctx.in_const_state {
            Some(v) => Tri::from_bool(v),
            None => Tri::Unknown,
        },
        WherePred::InUnsafe => {
            match check_in_unsafe(node).or_else(|| check_in_unsafe(&(ctx.to_main_node)(node))) {
                Some(v) => Tri::from_bool(v),
                None => Tri::Unknown,
            }
        }
        WherePred::InTailExpr => {
            let target = if ast::Expr::can_cast(node.kind()) {
                node
            } else {
                ctx.matched_tail_node
            };
            Tri::from_bool(expr_is_tail_of_callable(target))
        }
        WherePred::UnusedAfter(explicit_var) => {
            let target_bound = explicit_var
                .as_deref()
                .and_then(|v| lookup_bind(all_binds, v))
                .unwrap_or(bound);
            let Some(var_node) = target_bound.as_node() else {
                return Tri::No;
            };
            let Some(var_ident) = extract_binding_ident_str(var_node) else {
                return Tri::No;
            };
            Tri::from_bool(is_unused_after_stmt_slice(
                &var_ident,
                ctx.matched_tail_node,
            ))
        }
        WherePred::LocalType {
            explicit_hole,
            categories,
        } => {
            let target_bound = explicit_hole
                .as_deref()
                .and_then(|h| lookup_bind(all_binds, h))
                .unwrap_or(bound);
            let Some(target_node) = target_bound.as_node() else {
                return Tri::No;
            };
            let main_target = (ctx.to_main_node)(target_node);
            // Preserve three-valued Kleene `Tri` so `not(local_type(...))` maps `Unknown -> Unknown`
            // rather than `Unknown -> No -> Yes` (`Р3-4`). Top-level `where` dispatch in `engine.rs`
            // still requires `Tri::Yes` and rejects `Tri::Unknown` for `local_type`.
            ctx.type_oracle
                .eval_type_of(target_node, &main_target, categories, ctx)
        }
        WherePred::ResolvesTo(targets) => eval_resolves_to_node(node, targets, ctx, check_notes),
        WherePred::Not(inner) => {
            let mut inner_notes = Vec::new();
            eval_where_pred(inner, bound, all_binds, ctx, &mut inner_notes).negate()
        }
    }
}

/// Evaluates `resolves_to(targets)` on `node` (used both by `WherePred::ResolvesTo` and `ufcs` qualifier verification!).
pub fn eval_resolves_to_node(
    node: &SyntaxNode,
    targets: &[String],
    ctx: &PredEvalContext<'_>,
    check_notes: &mut Vec<String>,
) -> Tri {
    let stripped = strip_plain_parens(node);
    let Some((leading_cc, segs)) = extract_path_segments(&stripped) else {
        return Tri::No;
    };
    let main_at = (ctx.to_main_node)(&stripped);
    let reexports = ReexportsTable::builtin();

    match resolve_path_at(
        leading_cc,
        &segs,
        &main_at,
        ctx.file_scope,
        ctx.effective_env_tier,
        ctx.effective_msrv,
        ctx.file_ctx,
        ctx.parent_loader,
    ) {
        Res::Path(found) => {
            Tri::from_bool(targets.iter().any(|t| reexports.matches_target(&found, t)))
        }
        Res::Local => Tri::No,
        Res::Unknown => {
            let last = segs.last().map(String::as_str).unwrap_or_default();
            let matching_target = targets.iter().find(|t| {
                let tail = t.rsplit("::").next().unwrap_or_default();
                tail.strip_suffix('*')
                    .map_or(tail == last, |prefix| last.starts_with(prefix))
            });
            let is_bare_or_local_rel = segs.len() == 1
                || (!leading_cc
                    && segs
                        .first()
                        .is_some_and(|h| matches!(h.as_str(), "self" | "super" | "crate")));
            if let Some(target_example) = matching_target
                && is_bare_or_local_rel
            {
                let disp = segs.join("::");
                check_notes.push(format!("`{disp}` here resolves to `{target_example}`"));
                Tri::Unknown
            } else {
                Tri::No
            }
        }
    }
}

/// Pure value expression: guaranteed side-effect-free, panic-free, and non-`Drop`-calling
/// (literals, paths, references to pure values, tuples/arrays/struct literals of pure values,
/// pure tuple-struct / enum-variant constructors, and zero-argument value `Type::new()` / `Type::default()`).
pub fn is_pure_value_expr(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL | SyntaxKind::PATH_EXPR | SyntaxKind::PATH => true,
        SyntaxKind::REF_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_pure_value_expr(&c)),
        SyntaxKind::TUPLE_EXPR | SyntaxKind::ARRAY_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_pure_value_expr(&c)),
        SyntaxKind::PREFIX_EXPR => {
            // `-literal` or `!bool_literal`
            parse_int_literal_node(&n).is_some()
                || is_float_literal_node(&n)
                || (n
                    .children_with_tokens()
                    .any(|e| e.kind() == SyntaxKind::BANG)
                    && n.children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .all(|c| is_any_literal_node(&c)))
        }
        SyntaxKind::RECORD_EXPR => n
            .children()
            .find(|c| c.kind() == SyntaxKind::RECORD_EXPR_FIELD_LIST)
            .is_some_and(|fl| {
                fl.children()
                    .filter(|f| f.kind() == SyntaxKind::RECORD_EXPR_FIELD)
                    .all(|f| {
                        f.children()
                            .filter(|c| ast::Expr::can_cast(c.kind()))
                            .all(|c| is_pure_value_expr(&c))
                    })
            }),
        SyntaxKind::CALL_EXPR => is_pure_value_call_expr(&n),
        _ => false,
    }
}

fn is_impure_or_shared_identity_type(ty_name: &str) -> bool {
    matches!(
        ty_name,
        "Box"
            | "Rc"
            | "Arc"
            | "Weak"
            | "Cell"
            | "RefCell"
            | "UnsafeCell"
            | "OnceCell"
            | "OnceLock"
            | "LazyCell"
            | "LazyLock"
            | "Mutex"
            | "RwLock"
            | "Condvar"
            | "Barrier"
            | "Instant"
            | "SystemTime"
            | "Uuid"
            | "ThreadRng"
            | "RandomState"
            | "DefaultHasher"
    ) || ty_name.starts_with("Atomic")
        || ty_name.ends_with("Mutex")
        || ty_name.ends_with("RwLock")
        || ty_name.ends_with("Cell")
}

fn is_pure_value_call_expr(call: &SyntaxNode) -> bool {
    let Some(callee) = call.first_child() else {
        return false;
    };
    let Some((_leading_cc, segs)) = extract_path_segments(&callee) else {
        return false;
    };
    let Some(last) = segs.last().map(String::as_str) else {
        return false;
    };
    let Some(arg_list) = call.children().find(|c| c.kind() == SyntaxKind::ARG_LIST) else {
        return false;
    };
    let args: Vec<SyntaxNode> = arg_list
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .collect();

    // 1. Tuple-struct or tuple-enum-variant constructor (`Some(x)`, `Ok::<_, E>(x)`, `MyEnum::Variant(x)`).
    if last.starts_with(|c: char| c.is_ascii_uppercase())
        && !is_impure_or_shared_identity_type(last)
    {
        return args.iter().all(is_pure_value_expr);
    }

    // 2. Zero-argument empty value constructor (`Type::new()` / `Type::default()`), excluding
    //    allocating smart pointers, interior-mutable cells, locks, clocks, and RNG/UUID generators.
    if args.is_empty()
        && segs.len() >= 2
        && matches!(last, "new" | "default")
        && let Some(ty_seg) = segs.get(segs.len() - 2).map(String::as_str)
    {
        return ty_seg.starts_with(|c: char| c.is_ascii_uppercase())
            && !is_impure_or_shared_identity_type(ty_seg);
    }

    false
}

/// Pure memory place expression (`x`, `x.field`, `x.0`, `*x` where inner is place) safe for multiplicity changes (`2 -> 1` or `1 -> 2`).
pub fn is_place_expr(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::PATH_EXPR | SyntaxKind::NAME_REF => true,
        SyntaxKind::FIELD_EXPR => n.first_child().is_some_and(|base| is_place_expr(&base)),
        SyntaxKind::PREFIX_EXPR => {
            n.children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::STAR)
                && n.last_child().is_some_and(|base| is_place_expr(&base))
        }
        _ => false,
    }
}

/// Syntactic constant expression (`LITERAL`, `SCREAMING_SNAKE_CASE` const path with `r#` normalized,
/// arithmetic/bitwise operators over constant expressions, or primitive `as` casts thereof).
pub fn is_const_expr_shape(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    match n.kind() {
        SyntaxKind::LITERAL => true,
        SyntaxKind::PATH_EXPR => n.last_token().is_some_and(|tok| {
            let ident = strip_raw_ident(tok.text());
            !ident.is_empty()
                && ident.chars().any(|c| c.is_ascii_uppercase())
                && ident
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        }),
        SyntaxKind::BIN_EXPR | SyntaxKind::PREFIX_EXPR => n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .all(|c| is_const_expr_shape(&c)),
        SyntaxKind::CAST_EXPR => n.first_child().is_some_and(|e| is_const_expr_shape(&e)),
        _ => false,
    }
}

/// `let pat = expr` or `&&` conjunction containing a `LET_EXPR` outside nested blocks/closures.
pub fn is_let_condition(node: &SyntaxNode) -> bool {
    let n = strip_plain_parens(node);
    if n.kind() == SyntaxKind::LET_EXPR {
        return true;
    }
    if n.kind() == SyntaxKind::BIN_EXPR
        && n.children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::AMP2)
    {
        return n
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()))
            .any(|c| is_let_condition(&c));
    }
    false
}

/// Checks if `pat_node` is a genuine variable `IDENT_PAT` (rejecting `PATH_PAT`, `LITERAL_PAT`,
/// `@` subpatterns, `ref`, uppercase unit variants/consts, and scope-resolved consts/variants!).
pub fn is_valid_binding_ident_pat(
    pat_node: &SyntaxNode,
    allow_mut: bool,
    ctx: &PredEvalContext<'_>,
) -> bool {
    if pat_node.kind() != SyntaxKind::IDENT_PAT {
        return false;
    }
    let has_ref = pat_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::REF_KW);
    let has_mut = pat_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::MUT_KW);
    let has_at = pat_node
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::AT)
        || pat_node.children().any(|c| ast::Pat::can_cast(c.kind()));

    if has_ref || has_at || (!allow_mut && has_mut) {
        return false;
    }

    let Some(name_node) = pat_node.children().find(|c| c.kind() == SyntaxKind::NAME) else {
        return false;
    };
    let Some(tok) = name_node.first_token() else {
        return false;
    };
    let ident = strip_raw_ident(tok.text());
    if ident.is_empty() || ident == "_" {
        return false;
    }

    // Without `mut`, a bare capitalized identifier in pattern position (`None`, `MY_CONST`) can be a
    // unit variant, unit struct, or `const` item! Reject uppercase names and scope-resolved consts/variants (`Р5 §1.3`).
    if !has_mut {
        if ident.starts_with(|c: char| c.is_ascii_uppercase()) {
            return false;
        }
        let main_at = (ctx.to_main_node)(pat_node);
        if crate::scope::resolves_to_pat_const_or_variant(
            ident,
            &main_at,
            ctx.file_scope,
            ctx.effective_env_tier,
            ctx.effective_msrv,
            ctx.file_ctx,
            ctx.parent_loader,
        ) {
            return false;
        }
    }
    true
}

/// Checks if `pat_node` is an irrefutable binding pattern (`x`, `mut x`, `_`, `(a, b)`).
pub fn is_irrefutable_binding_pat(pat_node: &SyntaxNode, ctx: &PredEvalContext<'_>) -> bool {
    match pat_node.kind() {
        SyntaxKind::WILDCARD_PAT => true,
        SyntaxKind::IDENT_PAT => is_valid_binding_ident_pat(pat_node, true, ctx),
        SyntaxKind::PAREN_PAT => pat_node
            .children()
            .find(|c| ast::Pat::can_cast(c.kind()))
            .is_some_and(|inner| is_irrefutable_binding_pat(&inner, ctx)),
        SyntaxKind::TUPLE_PAT => pat_node
            .children()
            .filter(|c| ast::Pat::can_cast(c.kind()))
            .all(|p| is_irrefutable_binding_pat(&p, ctx)),
        _ => false,
    }
}

/// Extracts bare variable name from `IDENT_PAT` (`x` or `mut x` -> `Some("x")`) or single-segment
/// variable `PATH_EXPR` / `PATH` (`x` -> `Some("x")`), failing on `ref`, `@`, `_`, or paths with `::`/generics.
pub fn extract_binding_ident_str(node: &SyntaxNode) -> Option<String> {
    let node = strip_plain_parens(node);
    if node.kind() == SyntaxKind::NAME || node.kind() == SyntaxKind::NAME_REF {
        let tok = node.first_token()?;
        let ident = strip_raw_ident(tok.text());
        return (ident != "_").then(|| ident.to_string());
    }
    if matches!(node.kind(), SyntaxKind::PATH_EXPR | SyntaxKind::PATH) {
        let mut toks = non_noise_tokens(&node);
        let first = toks.next()?;
        if toks.next().is_some() || first.kind() != SyntaxKind::IDENT {
            return None;
        }
        let ident = strip_raw_ident(first.text());
        if ident == "_" || ident.starts_with(|c: char| c.is_ascii_uppercase()) {
            return None;
        }
        return Some(ident.to_string());
    }
    if node.kind() != SyntaxKind::IDENT_PAT {
        return None;
    }
    let has_ref_or_at = node
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::REF_KW | SyntaxKind::AT))
        || node.children().any(|c| ast::Pat::can_cast(c.kind()));
    if has_ref_or_at {
        return None;
    }
    let tok = node
        .children()
        .find(|c| c.kind() == SyntaxKind::NAME)?
        .first_token()?;
    let ident = strip_raw_ident(tok.text());
    (ident != "_").then(|| ident.to_string())
}

/// Checks whether `expr` sits in the tail return value position of its enclosing `fn`, closure, or `async` block.
pub fn expr_is_tail_of_callable(expr: &SyntaxNode) -> bool {
    let Some(par) = expr.parent() else {
        return false;
    };
    match par.kind() {
        SyntaxKind::STMT_LIST => {
            par.last_child().as_ref() == Some(expr)
                && par.parent().is_some_and(|b| block_is_tail_of_callable(&b))
        }
        SyntaxKind::IF_EXPR => {
            // Must be the `then` or `else` branch, NOT the condition!
            par.first_child().as_ref() != Some(expr) && expr_is_tail_of_callable(&par)
        }
        SyntaxKind::MATCH_ARM => par
            .parent()
            .and_then(|arm_list| arm_list.parent())
            .is_some_and(|m| expr_is_tail_of_callable(&m)),
        SyntaxKind::PAREN_EXPR => expr_is_tail_of_callable(&par),
        SyntaxKind::RETURN_EXPR | SyntaxKind::CLOSURE_EXPR => true,
        _ => false,
    }
}

pub fn block_is_tail_of_callable(block: &SyntaxNode) -> bool {
    if block.kind() != SyntaxKind::BLOCK_EXPR {
        return false;
    }
    // `const {}` and `try {}` are not callable return boundaries (`try {}` wraps its tail in `Ok`),
    // whereas `async {}` IS its own callable boundary, and a plain or labeled `'a: {}` block is a
    // callable tail iff the block expression itself sits in callable tail position.
    if block
        .children_with_tokens()
        .any(|e| matches!(e.kind(), SyntaxKind::CONST_KW | SyntaxKind::TRY_KW))
    {
        return false;
    }
    if block
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::ASYNC_KW)
    {
        return true;
    }
    let Some(par) = block.parent() else {
        return false;
    };
    match par.kind() {
        SyntaxKind::FN | SyntaxKind::CLOSURE_EXPR => true,
        _ => expr_is_tail_of_callable(block),
    }
}

/// Checks that `var_ident` is NOT read or mutated in any statement following `last_matched_stmt`
/// within the same `STMT_LIST` (accounting for shadowing `let var_ident = init;` after checking `init`).
pub fn is_unused_after_stmt_slice(var_ident: &str, last_matched_stmt: &SyntaxNode) -> bool {
    // Walk up if `last_matched_stmt` was unwrapped inside `STMT_LIST`.
    let mut stmt = last_matched_stmt.clone();
    while stmt
        .parent()
        .is_some_and(|p| p.kind() != SyntaxKind::STMT_LIST)
    {
        let Some(p) = stmt.parent() else {
            return false;
        };
        stmt = p;
    }
    if stmt.parent().map(|p| p.kind()) != Some(SyntaxKind::STMT_LIST) {
        return false;
    }

    let mut next_sib = stmt.next_sibling();
    while let Some(sib) = next_sib {
        if sib.kind() == SyntaxKind::LET_STMT {
            // Check initializer and `else` block BEFORE checking if the `let` pattern shadows `var_ident`!
            for child in sib.children() {
                if !ast::Pat::can_cast(child.kind()) && subtree_mentions_var(&child, var_ident) {
                    return false;
                }
            }
            if let Some(pat) = sib.children().find(|c| ast::Pat::can_cast(c.kind()))
                && pat_binds_ident(&pat, var_ident)
            {
                // Shadowed from this point onward without prior use!
                return true;
            }
        } else if subtree_mentions_var(&sib, var_ident) {
            return false;
        }
        next_sib = sib.next_sibling();
    }
    true
}

fn subtree_mentions_var(root: &SyntaxNode, var_ident: &str) -> bool {
    // Note: macro invocations might invisibly capture `var_ident` via tokens inside `TOKEN_TREE`!
    // Checking ALL non-noise `IDENT` tokens (excluding field names `x.var_ident` and struct field labels)
    // safely catches both normal `NAME_REF`s AND uses inside macros like `println!("{var_ident}")` or `dbg!(var_ident)`!
    for el in root.descendants_with_tokens() {
        match el {
            NodeOrToken::Token(tok) => {
                if tok.kind() == SyntaxKind::IDENT && strip_raw_ident(tok.text()) == var_ident {
                    // Exclude `.field_name` (`FIELD_EXPR` -> `NAME_REF`) and method call names (`METHOD_CALL_EXPR` -> `NAME_REF`).
                    if let Some(nr) = tok.parent().filter(|p| p.kind() == SyntaxKind::NAME_REF)
                        && let Some(gp) = nr.parent()
                        && matches!(
                            gp.kind(),
                            SyntaxKind::FIELD_EXPR | SyntaxKind::METHOD_CALL_EXPR
                        )
                    {
                        continue;
                    }
                    return true;
                }
                // Check format-string implicit captures `"{var_ident}"` or `"{var_ident:?}"`!
                if matches!(tok.kind(), SyntaxKind::STRING) && tok.text().contains('{') {
                    let needle_exact = format!("{{{var_ident}}}");
                    let needle_fmt = format!("{{{var_ident}:");
                    if tok.text().contains(&needle_exact) || tok.text().contains(&needle_fmt) {
                        return true;
                    }
                }
            }
            NodeOrToken::Node(_) => {}
        }
    }
    false
}

fn pat_binds_ident(pat: &SyntaxNode, var_ident: &str) -> bool {
    pat.descendants()
        .filter(|n| n.kind() == SyntaxKind::IDENT_PAT)
        .any(|ip| {
            ip.children()
                .find(|c| c.kind() == SyntaxKind::NAME)
                .and_then(|n| n.first_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == var_ident)
        })
}

// ============================================================================
// `when` and `compute` evaluator (`CheckedVal` with `checked_*` i128 arithmetic)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalVal {
    Int { value: i128, suffix: Option<String> },
    Bool(bool),
    Text(String),
}

#[derive(Debug, Clone)]
pub struct CompiledEvalExpr {
    pub raw_src: String,
    expr_node: SharedSyntaxNode,
}

impl CompiledEvalExpr {
    pub fn compile(raw_src: &str) -> Result<Self, String> {
        let rewritten = rewrite_placeholders(raw_src, RustEdition::Edition2024)?;
        let expr_node = parse_snippet(
            &rewritten.rewritten_src,
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .map_err(|_| format!("expression `{raw_src}` does not parse"))?;
        // Statically validate that every function call in `expr_node` belongs to the closed vocabulary!
        validate_eval_expr_vocab(&expr_node, raw_src)?;
        Ok(Self {
            raw_src: raw_src.to_string(),
            expr_node: SharedSyntaxNode::from_node(&expr_node),
        })
    }

    pub fn eval(&self, binds: &Binds) -> Option<EvalVal> {
        let node = self.expr_node.to_node();
        eval_node(&node, binds)
    }

    pub fn holds(&self, binds: &Binds) -> bool {
        matches!(self.eval(binds), Some(EvalVal::Bool(true)))
    }
}

fn validate_eval_expr_vocab(node: &SyntaxNode, raw_src: &str) -> Result<(), String> {
    for desc in node.descendants() {
        if desc.kind() == SyntaxKind::CALL_EXPR {
            let fn_name = desc
                .first_child()
                .and_then(|c| c.last_token())
                .map(|t| strip_raw_ident(t.text()).to_string())
                .unwrap_or_default();
            if !matches!(
                fn_name.as_str(),
                "const_int"
                    | "pure_value"
                    | "is_path_or_literal"
                    | "char_count"
                    | "byte_len"
                    | "negate"
                    | "binding_name"
            ) {
                return Err(format!(
                    "unknown function `{fn_name}` in `{raw_src}` (closed `when`/`compute` vocabulary, design §4.3)"
                ));
            }
        }
    }
    Ok(())
}

fn hole_from_expr_node<'a>(node: &SyntaxNode, binds: &'a Binds) -> Option<&'a Bound> {
    let mut it = non_noise_tokens(node);
    let first = it.next()?;
    if it.next().is_some() || first.kind() != SyntaxKind::IDENT {
        return None;
    }
    let hole_name = strip_raw_ident(first.text()).strip_prefix(SINGLE_HOLE_PREFIX)?;
    lookup_bind(binds, hole_name)
}

fn eval_node(node: &SyntaxNode, binds: &Binds) -> Option<EvalVal> {
    match node.kind() {
        SyntaxKind::PAREN_EXPR => eval_node(&node.first_child()?, binds),
        SyntaxKind::LITERAL => {
            let tok = node.first_token()?;
            match tok.kind() {
                SyntaxKind::TRUE_KW => Some(EvalVal::Bool(true)),
                SyntaxKind::FALSE_KW => Some(EvalVal::Bool(false)),
                SyntaxKind::INT_NUMBER => {
                    let parsed = parse_int_literal_node(node)?;
                    Some(EvalVal::Int {
                        value: parsed.signed?,
                        suffix: parsed.suffix,
                    })
                }
                _ => None,
            }
        }
        SyntaxKind::PATH_EXPR => {
            let bound = hole_from_expr_node(node, binds)?;
            match &bound.kind {
                BoundKind::Computed {
                    int_val: Some(v),
                    text,
                } => Some(EvalVal::Int {
                    value: *v,
                    suffix: text
                        .find(|c: char| c.is_ascii_alphabetic())
                        .map(|i| text[i..].to_string()),
                }),
                BoundKind::Node { node: bnode, .. } => {
                    let stripped = strip_plain_parens(bnode);
                    if stripped.kind() == SyntaxKind::LITERAL
                        && let Some(tok) = stripped.first_token()
                    {
                        if tok.kind() == SyntaxKind::TRUE_KW {
                            return Some(EvalVal::Bool(true));
                        }
                        if tok.kind() == SyntaxKind::FALSE_KW {
                            return Some(EvalVal::Bool(false));
                        }
                    }
                    let parsed = parse_int_literal_node(&stripped)?;
                    Some(EvalVal::Int {
                        value: parsed.signed?,
                        suffix: parsed.suffix,
                    })
                }
                _ => None,
            }
        }
        SyntaxKind::PREFIX_EXPR => {
            let op = node
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            let inner = eval_node(&node.last_child()?, binds)?;
            match (op.kind(), inner) {
                (SyntaxKind::BANG, EvalVal::Bool(b)) => Some(EvalVal::Bool(!b)),
                (SyntaxKind::MINUS, EvalVal::Int { value, suffix }) => Some(EvalVal::Int {
                    value: value.checked_neg()?,
                    suffix,
                }),
                _ => None,
            }
        }
        SyntaxKind::CALL_EXPR => {
            let fn_tok = node.first_child()?.last_token()?;
            let fn_name = strip_raw_ident(fn_tok.text());
            let arg_expr = node
                .children()
                .find(|c| c.kind() == SyntaxKind::ARG_LIST)?
                .first_child()?;
            let bound = hole_from_expr_node(&arg_expr, binds)?;
            let bnode = bound.as_node()?;
            let stripped = strip_plain_parens(bnode);
            match fn_name {
                "const_int" => {
                    let (v, suffix) = eval_const_int_ast(&stripped)?;
                    Some(EvalVal::Int { value: v, suffix })
                }
                "pure_value" => Some(EvalVal::Bool(is_pure_value_expr(&stripped))),
                "is_path_or_literal" => Some(EvalVal::Bool(
                    matches!(stripped.kind(), SyntaxKind::PATH_EXPR | SyntaxKind::PATH)
                        || is_any_literal_node(&stripped),
                )),
                "char_count" => {
                    let n = i128::try_from(literal_char_count(&stripped)?).ok()?;
                    Some(EvalVal::Int {
                        value: n,
                        suffix: None,
                    })
                }
                "byte_len" => {
                    let n = i128::try_from(literal_byte_len(&stripped)?).ok()?;
                    Some(EvalVal::Int {
                        value: n,
                        suffix: None,
                    })
                }
                "binding_name" => {
                    let ident = extract_binding_ident_str(&stripped)?;
                    Some(EvalVal::Text(ident))
                }
                "negate" => Some(EvalVal::Text(render_logical_negation(&stripped))),
                _ => None,
            }
        }
        SyntaxKind::BIN_EXPR => {
            let mut expr_kids = node.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let lhs_node = expr_kids.next()?;
            let rhs_node = expr_kids.next()?;
            let op_tok = node
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;

            // Short-circuit `&&` and `||` so `$n != 0 && 100 / $n == 2` never fails on `$n == 0`!
            if op_tok.kind() == SyntaxKind::AMP2 {
                return match eval_node(&lhs_node, binds)? {
                    EvalVal::Bool(false) => Some(EvalVal::Bool(false)),
                    EvalVal::Bool(true) => match eval_node(&rhs_node, binds)? {
                        EvalVal::Bool(r) => Some(EvalVal::Bool(r)),
                        _ => None,
                    },
                    _ => None,
                };
            }
            if op_tok.kind() == SyntaxKind::PIPE2 {
                return match eval_node(&lhs_node, binds)? {
                    EvalVal::Bool(true) => Some(EvalVal::Bool(true)),
                    EvalVal::Bool(false) => match eval_node(&rhs_node, binds)? {
                        EvalVal::Bool(r) => Some(EvalVal::Bool(r)),
                        _ => None,
                    },
                    _ => None,
                };
            }

            let lhs = eval_node(&lhs_node, binds)?;
            let rhs = eval_node(&rhs_node, binds)?;
            match (lhs, rhs, op_tok.kind()) {
                (
                    EvalVal::Int {
                        value: l,
                        suffix: ls,
                    },
                    EvalVal::Int {
                        value: r,
                        suffix: rs,
                    },
                    op,
                ) => {
                    let merged_suffix = merge_int_suffix(ls, rs);
                    let res = match op {
                        SyntaxKind::PLUS => EvalVal::Int {
                            value: l.checked_add(r)?,
                            suffix: merged_suffix,
                        },
                        SyntaxKind::MINUS => EvalVal::Int {
                            value: l.checked_sub(r)?,
                            suffix: merged_suffix,
                        },
                        SyntaxKind::STAR => EvalVal::Int {
                            value: l.checked_mul(r)?,
                            suffix: merged_suffix,
                        },
                        SyntaxKind::SLASH if r != 0 => EvalVal::Int {
                            value: l.checked_div(r)?,
                            suffix: merged_suffix,
                        },
                        SyntaxKind::PERCENT if r != 0 => EvalVal::Int {
                            value: l.checked_rem(r)?,
                            suffix: merged_suffix,
                        },
                        SyntaxKind::EQ2 => EvalVal::Bool(l == r),
                        SyntaxKind::NEQ => EvalVal::Bool(l != r),
                        SyntaxKind::L_ANGLE => EvalVal::Bool(l < r),
                        SyntaxKind::R_ANGLE => EvalVal::Bool(l > r),
                        SyntaxKind::LTEQ => EvalVal::Bool(l <= r),
                        SyntaxKind::GTEQ => EvalVal::Bool(l >= r),
                        _ => return None,
                    };
                    Some(res)
                }
                (EvalVal::Bool(l), EvalVal::Bool(r), SyntaxKind::EQ2) => {
                    Some(EvalVal::Bool(l == r))
                }
                (EvalVal::Bool(l), EvalVal::Bool(r), SyntaxKind::NEQ) => {
                    Some(EvalVal::Bool(l != r))
                }
                (EvalVal::Text(l), EvalVal::Text(r), SyntaxKind::EQ2) => {
                    Some(EvalVal::Bool(l == r))
                }
                (EvalVal::Text(l), EvalVal::Text(r), SyntaxKind::NEQ) => {
                    Some(EvalVal::Bool(l != r))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn merge_int_suffix(ls: Option<String>, rs: Option<String>) -> Option<String> {
    match (ls, rs) {
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (Some(a), Some(b)) if a == b => Some(a),
        _ => None,
    }
}

/// Evaluates constant integer expressions (`1 << 10`, `60 * 60`, `-0x10`, etc.) with `checked_*` arithmetic.
pub fn eval_const_int_ast(node: &SyntaxNode) -> Option<(i128, Option<String>)> {
    let n = strip_plain_parens(node);
    if let Some(p) = parse_int_literal_node(&n) {
        return Some((p.signed?, p.suffix));
    }
    match n.kind() {
        SyntaxKind::PREFIX_EXPR => {
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            let (v, s) = eval_const_int_ast(&n.last_child()?)?;
            match op.kind() {
                SyntaxKind::MINUS => Some((v.checked_neg()?, s)),
                SyntaxKind::BANG => Some((!v, s)),
                _ => None,
            }
        }
        SyntaxKind::BIN_EXPR => {
            let mut kids = n.children().filter(|c| ast::Expr::can_cast(c.kind()));
            let (l, ls) = eval_const_int_ast(&kids.next()?)?;
            let (r, rs) = eval_const_int_ast(&kids.next()?)?;
            let op = n
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))?;
            let suffix = merge_int_suffix(ls, rs);
            let val = match op.kind() {
                SyntaxKind::PLUS => l.checked_add(r)?,
                SyntaxKind::MINUS => l.checked_sub(r)?,
                SyntaxKind::STAR => l.checked_mul(r)?,
                SyntaxKind::SLASH if r != 0 => l.checked_div(r)?,
                SyntaxKind::PERCENT if r != 0 => l.checked_rem(r)?,
                SyntaxKind::SHL => {
                    let shift = u32::try_from(r).ok()?;
                    l.checked_shl(shift)?
                }
                SyntaxKind::SHR => {
                    let shift = u32::try_from(r).ok()?;
                    l.checked_shr(shift)?
                }
                SyntaxKind::AMP => l & r,
                SyntaxKind::PIPE => l | r,
                SyntaxKind::CARET => l ^ r,
                _ => return None,
            };
            Some((val, suffix))
        }
        _ => None,
    }
}

/// Produces clean negated Rust expression text (`!c` <-> `c`, `a == b` <-> `a != b`, etc.).
pub fn render_logical_negation(node: &SyntaxNode) -> String {
    let stripped = strip_plain_parens(node);
    if stripped.kind() == SyntaxKind::LITERAL {
        if stripped.text() == "true" {
            return "false".to_string();
        }
        if stripped.text() == "false" {
            return "true".to_string();
        }
    }
    if stripped.kind() == SyntaxKind::PREFIX_EXPR
        && stripped
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::BANG)
        && let Some(inner) = stripped.last_child()
    {
        return inner.text().to_string();
    }
    if stripped.kind() == SyntaxKind::BIN_EXPR {
        let mut kids = stripped
            .children()
            .filter(|c| ast::Expr::can_cast(c.kind()));
        if let (Some(lhs), Some(rhs)) = (kids.next(), kids.next())
            && let Some(op) = stripped
                .children_with_tokens()
                .filter_map(|e| e.into_token())
                .find(|t| !is_noise_kind(t.kind()))
        {
            let flipped = match op.kind() {
                SyntaxKind::EQ2 => Some("!="),
                SyntaxKind::NEQ => Some("=="),
                SyntaxKind::L_ANGLE => Some(">="),
                SyntaxKind::R_ANGLE => Some("<="),
                SyntaxKind::LTEQ => Some(">"),
                SyntaxKind::GTEQ => Some("<"),
                _ => None,
            };
            if let Some(inv_op) = flipped {
                return format!("{} {inv_op} {}", lhs.text(), rhs.text());
            }
        }
    }
    if matches!(
        stripped.kind(),
        SyntaxKind::PATH_EXPR
            | SyntaxKind::CALL_EXPR
            | SyntaxKind::METHOD_CALL_EXPR
            | SyntaxKind::FIELD_EXPR
            | SyntaxKind::INDEX_EXPR
    ) {
        format!("!{}", stripped.text())
    } else {
        format!("!({})", stripped.text())
    }
}

/// Evaluates `compute = { k = "expr" }` map and appends `BoundKind::Computed` entries to `binds`.
pub fn eval_compute_map(compute: &BTreeMap<String, CompiledEvalExpr>, binds: &mut Binds) -> bool {
    let mut additions = Vec::with_capacity(compute.len());
    for (name, expr) in compute {
        let Some(val) = expr.eval(binds) else {
            return false;
        };
        let (text, int_val) = match val {
            EvalVal::Int { value, suffix } => {
                let mut s = value.to_string();
                if let Some(suf) = suffix {
                    s.push_str(&suf);
                }
                (s, Some(value))
            }
            EvalVal::Bool(b) => (b.to_string(), None),
            EvalVal::Text(t) => (t, None),
        };
        additions.push((name.clone(), Bound::from_computed(text, int_val)));
    }
    binds.extend(additions);
    true
}

// ============================================================================
// `check` predicate AST (`type_of($x, ...)` and `implements($t, Trait)`)
// ============================================================================

#[derive(Debug, Clone)]
pub enum CheckPred {
    TypeOf {
        hole: String,
        categories: Vec<TypeCategory>,
    },
    Implements {
        hole: String,
        trait_name: String,
    },
    And(Box<CheckPred>, Box<CheckPred>),
    Or(Box<CheckPred>, Box<CheckPred>),
    Not(Box<CheckPred>),
}

impl CheckPred {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if let Some((l, r)) = split_top_level_binop(s, "||") {
            return Ok(Self::Or(
                Box::new(Self::parse(l)?),
                Box::new(Self::parse(r)?),
            ));
        }
        if let Some((l, r)) = split_top_level_binop(s, "&&") {
            return Ok(Self::And(
                Box::new(Self::parse(l)?),
                Box::new(Self::parse(r)?),
            ));
        }
        if let Some(inner) = strip_call_parens(s, "not") {
            return Ok(Self::Not(Box::new(Self::parse(inner)?)));
        }
        if let Some(inner) = strip_call_parens(s, "type_of") {
            let parts: Vec<&str> = inner
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            if parts.len() < 2 {
                return Err("`type_of($x, ...)` requires a hole and at least one type".to_string());
            }
            let hole = parts[0]
                .strip_prefix('$')
                .ok_or_else(|| format!("expected `$hole` as first arg of `type_of` in `{s}`"))?
                .to_string();
            let categories = parts[1..].iter().map(|p| TypeCategory::parse(p)).collect();
            return Ok(Self::TypeOf { hole, categories });
        }
        if let Some(inner) = strip_call_parens(s, "implements") {
            let (h, tr) = inner
                .split_once(',')
                .ok_or_else(|| format!("`implements($t, Trait)` requires two args in `{s}`"))?;
            let hole = h
                .trim()
                .strip_prefix('$')
                .ok_or_else(|| format!("expected `$hole` as first arg of `implements` in `{s}`"))?
                .to_string();
            let trait_name = tr.trim().to_string();
            if trait_name.is_empty() {
                return Err("`implements($t, Trait)` requires a non-empty trait name".to_string());
            }
            return Ok(Self::Implements { hole, trait_name });
        }
        Err(format!("not a structured `check` predicate: `{s}`"))
    }

    pub fn eval(&self, binds: &Binds, ctx: &PredEvalContext<'_>) -> Tri {
        match self {
            Self::TypeOf { hole, categories } => {
                let Some(bound) = lookup_bind(binds, hole) else {
                    return Tri::Unknown;
                };
                let Some(node) = bound.as_node() else {
                    return Tri::Unknown;
                };
                let main_node = (ctx.to_main_node)(node);
                ctx.type_oracle
                    .eval_type_of(node, &main_node, categories, ctx)
            }
            Self::Implements { hole, trait_name } => {
                let Some(bound) = lookup_bind(binds, hole) else {
                    return Tri::Unknown;
                };
                let Some(node) = bound.as_node() else {
                    return Tri::Unknown;
                };
                let main_node = (ctx.to_main_node)(node);
                ctx.type_oracle
                    .eval_implements(node, &main_node, trait_name, ctx)
            }
            Self::And(a, b) => a.eval(binds, ctx).and(b.eval(binds, ctx)),
            Self::Or(a, b) => a.eval(binds, ctx).or(b.eval(binds, ctx)),
            Self::Not(inner) => inner.eval(binds, ctx).negate(),
        }
    }

    pub fn human_description(&self) -> String {
        match self {
            Self::TypeOf { hole, categories } => {
                let cats: Vec<&str> = categories.iter().map(TypeCategory::display_name).collect();
                format!("`${hole}` has type {}", cats.join(" or "))
            }
            Self::Implements { hole, trait_name } => {
                format!("`${hole}` implements `{trait_name}`")
            }
            Self::And(a, b) => format!("{} and {}", a.human_description(), b.human_description()),
            Self::Or(a, b) => format!("{} or {}", a.human_description(), b.human_description()),
            Self::Not(inner) => format!("not ({})", inner.human_description()),
        }
    }
}

fn strip_call_parens<'a>(s: &'a str, fn_name: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(fn_name)?.trim_start();
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    // Verify parens inside `inner` stay balanced so `not(a) && not(b)` isn't mis-parsed!
    let mut depth = 0i32;
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    (depth == 0).then_some(inner.trim())
}

fn split_top_level_binop<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0i32;
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut i = 0;
    while i + op_bytes.len() <= bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ if depth == 0 && &bytes[i..i + op_bytes.len()] == op_bytes => {
                return Some((s[..i].trim(), s[i + op_bytes.len()..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::parse_source_file;

    #[test]
    fn checked_arithmetic_and_char_byte_len_work() {
        let e_char = parse_snippet(
            r#""\nЯ""#,
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .unwrap();
        let e_hex = parse_snippet(
            "0x0e10_u64",
            FragmentEntryPoint::Expr,
            RustEdition::Edition2024,
        )
        .unwrap();
        let mut binds: Binds = vec![
            ("s".to_string(), Bound::from_node(e_char, None, false)),
            ("n".to_string(), Bound::from_node(e_hex, None, false)),
        ];

        let w1 = CompiledEvalExpr::compile("char_count($s) == 2 && byte_len($s) == 3").unwrap();
        assert!(w1.holds(&binds));

        let w2 = CompiledEvalExpr::compile("$n > 0 && $n % 3600 == 0").unwrap();
        assert!(w2.holds(&binds));

        // Overflow returns false cleanly instead of panicking!
        let w_ovf = CompiledEvalExpr::compile("$n * 99999999999999999999999999999999999999 > 0")
            .unwrap_or_else(|_| {
                CompiledEvalExpr::compile(
                    "$n * $n * $n * $n * $n * $n * $n * $n * $n * $n * $n > 0",
                )
                .unwrap()
            });
        assert!(!w_ovf.holds(&binds));

        let mut cmap = BTreeMap::new();
        cmap.insert(
            "m".to_string(),
            CompiledEvalExpr::compile("$n / 3600").unwrap(),
        );
        assert!(eval_compute_map(&cmap, &mut binds));
        let m = lookup_bind(&binds, "m").unwrap();
        assert_eq!(m.norm_text(), "1u64");
    }

    #[test]
    fn unused_after_detects_later_reads_and_respects_shadowing() {
        let src = r#"
fn a() {
    let mut v = Vec::new();
    v.push(1);
    let _ = 2;
}
fn b() {
    let mut v = Vec::new();
    v.push(1);
    println!("{v:?}");
}
fn c() {
    let mut v = Vec::new();
    v.push(1);
    let v = 42;
    let _ = v;
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let stmt_lists: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::STMT_LIST)
            .collect();

        // `a`: `v` unused after `v.push(1);` -> true
        let push_a = stmt_lists[0].children().nth(1).unwrap();
        assert!(is_unused_after_stmt_slice("v", &push_a));

        // `b`: `v` used inside `println!("{v:?}")` -> false!
        let push_b = stmt_lists[1].children().nth(1).unwrap();
        assert!(!is_unused_after_stmt_slice("v", &push_b));

        // `c`: `v` shadowed by `let v = 42;` without reading old `v` -> true!
        let push_c = stmt_lists[2].children().nth(1).unwrap();
        assert!(is_unused_after_stmt_slice("v", &push_c));
    }

    #[test]
    fn pure_value_constructors_tail_blocks_and_binding_ident_work() {
        let parse_e =
            |s: &str| parse_snippet(s, FragmentEntryPoint::Expr, RustEdition::Edition2024).unwrap();
        assert!(is_pure_value_expr(&parse_e("Some(42)")));
        assert!(is_pure_value_expr(&parse_e(
            "Ok::<_, core::convert::Infallible>(String::new())"
        )));
        assert!(is_pure_value_expr(&parse_e("Vec::new()")));
        assert!(!is_pure_value_expr(&parse_e("Mutex::new(0)")));
        assert!(!is_pure_value_expr(&parse_e("RefCell::new(0)")));
        assert!(!is_pure_value_expr(&parse_e("Arc::new(1)")));
        assert!(!is_pure_value_expr(&parse_e("Instant::now()")));
        assert!(!is_pure_value_expr(&parse_e("String::from(\"abc\")")));
        assert!(!is_pure_value_expr(&parse_e("compute_next()")));

        assert_eq!(
            extract_binding_ident_str(&parse_e("value_id")),
            Some("value_id".to_string())
        );
        assert_eq!(extract_binding_ident_str(&parse_e("None")), None);
        assert_eq!(extract_binding_ident_str(&parse_e("pkg::item")), None);

        let src = r#"
fn tail_vs_local(flag: bool) -> Result<(), u8> {
    let _local: Result<(), u8> = 'local: {
        if flag { return Err(1); }
        Ok(())
    };
    match flag {
        true => 'arm_tail: {
            if flag { return Err(2); }
            Ok(())
        }
        false => Ok(()),
    }
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let labeled_blocks: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| {
                n.kind() == SyntaxKind::BLOCK_EXPR
                    && n.children().any(|c| c.kind() == SyntaxKind::LABEL)
            })
            .collect();
        assert_eq!(labeled_blocks.len(), 2);
        assert!(!block_is_tail_of_callable(&labeled_blocks[0]));
        assert!(block_is_tail_of_callable(&labeled_blocks[1]));
    }

    #[test]
    fn not_local_type_preserves_kleene_unknown_and_forwards_fragment_and_main_nodes() {
        struct MockOracle(Tri);
        impl TypeOracle for MockOracle {
            fn eval_type_of(
                &self,
                expr_node: &SyntaxNode,
                main_node: &SyntaxNode,
                _categories: &[TypeCategory],
                _ctx: &PredEvalContext<'_>,
            ) -> Tri {
                assert_eq!(expr_node.kind(), SyntaxKind::PATH_EXPR);
                assert_eq!(main_node.kind(), SyntaxKind::MACRO_CALL);
                self.0
            }
            fn eval_implements(
                &self,
                _expr_node: &SyntaxNode,
                _main_node: &SyntaxNode,
                _trait_name: &str,
                _ctx: &PredEvalContext<'_>,
            ) -> Tri {
                self.0
            }
        }

        let main_parsed =
            parse_source_file("fn f() { assert_eq!(x, 0); }", RustEdition::Edition2024);
        let macro_call = main_parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::MACRO_CALL)
            .unwrap();
        let frag_expr = parse_snippet("x", FragmentEntryPoint::Expr, RustEdition::Edition2024)
            .expect("valid expr");
        let scope =
            crate::scope::summarize_source_file_scopes(&main_parsed.root, "src/lib.rs", None);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2024);
        let binds: Binds = vec![(
            "x".to_string(),
            Bound::from_node(frag_expr.clone(), None, false),
        )];
        let not_pred = WherePred::parse("not(local_type($x, raw_ptr))").unwrap();

        for (oracle_ans, expected) in [
            (Tri::Unknown, Tri::Unknown),
            (Tri::No, Tri::Yes),
            (Tri::Yes, Tri::No),
        ] {
            let oracle = MockOracle(oracle_ans);
            let ctx = PredEvalContext {
                file_scope: &scope,
                effective_env_tier: &EnvTier::Std,
                effective_msrv: fctx.msrv,
                file_ctx: &fctx,
                parent_loader: &(),
                type_oracle: &oracle,
                to_main_node: &|_| macro_call.clone(),
                matched_tail_node: &frag_expr,
                in_const_state: Some(false),
            };
            let mut notes = Vec::new();
            assert_eq!(
                eval_where_pred(&not_pred, &binds[0].1, &binds, &ctx, &mut notes),
                expected
            );
        }
    }
}
