//! Structural AST detectors for idioms beyond finite-template forms (`design.md §4.3`, `T02`, `Р3-5`):
//! `ENGINE_DETECTORS` (`cast_sign`, `let_else`, `impl_trait_capture`, `if_let_guard`, `result_map`,
//! `cargo_directives`) and `catalog::CATALOG_DETECTORS`.

pub mod catalog;
pub use catalog::CATALOG_DETECTORS;

use crate::context::{
    FileContext, InheritedModContext, NodeEffectiveContext, TargetKind,
    apply_compact_attr_to_mod_ctx, apply_lint_attr_to_allowed_clippy, check_in_const,
    compact_attr_tokens, compute_node_effective_context, normalize_clippy_lint_name,
};
use crate::matcher::{MatchBuilder, RawMatch, is_syntactically_safe_pat_for_expr};
use crate::preds::{Bound, PredEvalContext, Tri, TypeCategory, TypeOracle, eval_resolves_to_node};
use crate::reexports::ReexportsTable;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, lookup_prelude_item, resolve_path_at,
};
use crate::syntax_adapter::{
    AstNode, FragmentEntryPoint, NodeOrToken, RustEdition, SyntaxKind, SyntaxNode, SyntaxToken,
    TextRange, ast, ast_utils, is_noise_kind, parse_int_literal_node, parse_snippet,
    parse_string_token_value, strip_plain_parens, strip_raw_ident,
};
use crate::template::non_noise_tokens;
use std::sync::Arc;

/// Read-only semantic & structural context passed to every `DetectorSpec::run` (`Р3-5`, `Р5 §2.1`).
pub struct DetectorCtx<'a> {
    pub file_ctx: &'a FileContext,
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub type_oracle: &'a dyn TypeOracle,
    pub edition: RustEdition,
    /// Enclosing host AST node in the main syntax tree when scanning a macro/attribute/doc fragment.
    pub host_main_node: Option<&'a SyntaxNode>,
    /// Optional override node in `file_scope`'s tree for lexical scope queries (e.g. doctests).
    pub scope_anchor_override: Option<&'a SyntaxNode>,
}

impl<'a> DetectorCtx<'a> {
    /// Starts building a `RawMatch` anchored at `candidate` (`Р5 §2.3`).
    #[inline]
    pub fn match_node<'b>(&self, candidate: &'b SyntaxNode) -> MatchBuilder<'b> {
        MatchBuilder::new(candidate)
    }

    #[inline]
    pub fn main_node_for<'b>(&'b self, node: &'b SyntaxNode) -> &'b SyntaxNode {
        self.host_main_node.unwrap_or(node)
    }

    #[inline]
    pub fn scope_anchor_for<'b>(&'b self, node: &'b SyntaxNode) -> &'b SyntaxNode {
        self.scope_anchor_override
            .or(self.host_main_node)
            .unwrap_or(node)
    }

    /// Computes effective MSRV, environment tier, `#[cfg]`, and lint expectation context at `node`.
    pub fn node_ctx(&self, node: &SyntaxNode) -> NodeEffectiveContext {
        let mut nctx = compute_node_effective_context(self.main_node_for(node), self.file_ctx);
        if self.host_main_node.is_some() {
            let mut local_mod_ctx = InheritedModContext::default();
            let local_ancs: Vec<SyntaxNode> = node.ancestors().collect();
            for anc in local_ancs.into_iter().rev() {
                for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    apply_compact_attr_to_mod_ctx(
                        &compact_attr_tokens(&attr),
                        None,
                        &mut local_mod_ctx,
                    );
                }
            }
            nctx.enclosing_clippy_expect |= local_mod_ctx.enclosing_clippy_expect;
            nctx.enclosing_rustdoc_expect |= local_mod_ctx.enclosing_rustdoc_expect;
        }
        nctx
    }

    /// Returns `true` when `lint_name` (`"clippy::cast_sign_loss"` or `"cast_sign_loss"`) is
    /// effectively allowed/expected at `node` via `[lints.clippy]`, `#![allow]`, `#[allow]`,
    /// `#[expect]`, or `#[cfg_attr(..., allow(...))]` (`Р5 §2.1`).
    pub fn is_lint_allowed(&self, node: &SyntaxNode, lint_name: &str) -> bool {
        let norm = normalize_clippy_lint_name(lint_name);
        let mut allowed = self.file_ctx.crate_allowed_clippy_lints.clone();
        let main_ancs: Vec<SyntaxNode> = self.main_node_for(node).ancestors().collect();
        for anc in main_ancs.into_iter().rev() {
            for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                apply_lint_attr_to_allowed_clippy(&compact_attr_tokens(&attr), &mut allowed);
            }
        }
        if self.host_main_node.is_some() {
            let local_ancs: Vec<SyntaxNode> = node.ancestors().collect();
            for anc in local_ancs.into_iter().rev() {
                for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    apply_lint_attr_to_allowed_clippy(&compact_attr_tokens(&attr), &mut allowed);
                }
            }
        }
        allowed.contains(&norm)
    }

    /// Resolves `path_or_expr` against canonical `targets` (`&["core::time::Duration", "std::time::Duration"]`).
    pub fn resolves_to(&self, path_or_expr: &SyntaxNode, targets: &[&str]) -> Tri {
        let nctx = self.node_ctx(path_or_expr);
        let to_main = |n: &SyntaxNode| self.scope_anchor_for(n).clone();
        let pred_ctx = PredEvalContext {
            file_scope: self.file_scope,
            effective_env_tier: &nctx.effective_env_tier,
            effective_msrv: nctx.effective_msrv,
            file_ctx: self.file_ctx,
            parent_loader: self.parent_loader,
            type_oracle: self.type_oracle,
            to_main_node: &to_main,
            matched_tail_node: path_or_expr,
            in_const_state: check_in_const(self.main_node_for(path_or_expr)),
        };
        let target_vec: Vec<String> = targets.iter().map(|s| (*s).to_string()).collect();
        let mut notes = Vec::new();
        eval_resolves_to_node(path_or_expr, &target_vec, &pred_ctx, &mut notes)
    }

    /// Checks whether bare prelude identifier `ident` (`"Ok"`, `"Err"`, `"Some"`, `"None"`, `"Default"`, etc.)
    /// resolves to its unshadowed Rust prelude item at `at_node` (`Р5 §2.1`).
    pub fn is_unshadowed_prelude(&self, ident: &str, at_node: &SyntaxNode) -> Tri {
        let nctx = self.node_ctx(at_node);
        let Some(expected_prelude) = lookup_prelude_item(
            ident,
            self.edition,
            &nctx.effective_env_tier,
            nctx.effective_msrv,
        ) else {
            return Tri::No;
        };
        let anchor = self.scope_anchor_for(at_node);
        match resolve_path_at(
            false,
            &[ident.to_string()],
            anchor,
            self.file_scope,
            &nctx.effective_env_tier,
            nctx.effective_msrv,
            self.file_ctx,
            self.parent_loader,
        ) {
            Res::Path(actual) => {
                let reexports = ReexportsTable::builtin();
                if reexports.canonicalize_path(&actual)
                    == reexports.canonicalize_path(expected_prelude)
                {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            Res::Local => Tri::No,
            Res::Unknown => Tri::Unknown,
        }
    }

    /// Queries `TypeOracle` for `expr`'s static type category (`Р5 §2.1`).
    pub fn type_of(&self, expr: &SyntaxNode, categories: &[TypeCategory]) -> Tri {
        let nctx = self.node_ctx(expr);
        let anchor = self.scope_anchor_for(expr).clone();
        let to_main = |n: &SyntaxNode| self.scope_anchor_for(n).clone();
        let pred_ctx = PredEvalContext {
            file_scope: self.file_scope,
            effective_env_tier: &nctx.effective_env_tier,
            effective_msrv: nctx.effective_msrv,
            file_ctx: self.file_ctx,
            parent_loader: self.parent_loader,
            type_oracle: self.type_oracle,
            to_main_node: &to_main,
            matched_tail_node: expr,
            in_const_state: check_in_const(self.main_node_for(expr)),
        };
        self.type_oracle
            .eval_type_of(expr, &anchor, categories, &pred_ctx)
    }
}

/// Declarative prefilter metadata so inactive detectors cost zero AST node callbacks (`Р3-5`).
#[derive(Debug, Clone, Copy)]
pub struct DetectorFilter {
    /// File must contain ALL of these token `SyntaxKind`s (`FileTokenSummary` bitset).
    pub required_tokens: &'static [SyntaxKind],
    /// File must contain ALL of these identifiers.
    pub required_all_idents: &'static [&'static str],
    /// If non-empty, file must contain AT LEAST ONE of these identifiers.
    pub required_any_ident: &'static [&'static str],
    /// Optional Stage-3 anchor identifiers on `CALL_EXPR` / `METHOD_CALL_EXPR` / `MACRO_CALL`.
    pub anchor_idents: Option<&'static [&'static str]>,
    /// Optional Cargo target kind restriction (e.g. `Some(TargetKind::CustomBuild)`).
    pub required_target_kind: Option<TargetKind>,
}

impl DetectorFilter {
    pub const UNFILTERED: Self = Self {
        required_tokens: &[],
        required_all_idents: &[],
        required_any_ident: &[],
        anchor_idents: None,
        required_target_kind: None,
    };
}

/// Static specification of a structural AST detector (`ENGINE_DETECTORS` or `CATALOG_DETECTORS`).
pub struct DetectorSpec {
    pub name: &'static str,
    pub root_kinds: &'static [SyntaxKind],
    pub filter: DetectorFilter,
    /// When `true`, `engine.rs` invokes this detector on `MACRO_RULES` / `MACRO_DEF` nodes
    /// before skipping macro-definition subtrees (`Р3-5`).
    pub scans_macro_defs: bool,
    pub run: fn(&SyntaxNode, &DetectorCtx<'_>) -> Option<RawMatch>,
}

pub const BUILTIN_DETECTORS: &[&str] = &[
    "cast_sign",
    "let_else",
    "impl_trait_capture",
    "if_let_guard",
    "result_map",
    "cargo_directives",
];

/// Internal test-only detector name used by `T03` integration tests to verify `catch_unwind` isolation.
pub const TEST_PANIC_DETECTOR: &str = "__test_panic_detector";

const INT_TYPES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
];

pub const ENGINE_DETECTORS: &[DetectorSpec] = &[
    DetectorSpec {
        name: "cast_sign",
        root_kinds: &[SyntaxKind::CAST_EXPR],
        filter: DetectorFilter {
            required_tokens: &[SyntaxKind::AS_KW],
            required_all_idents: &[],
            required_any_ident: INT_TYPES,
            anchor_idents: None,
            required_target_kind: None,
        },
        scans_macro_defs: false,
        run: detect_cast_sign,
    },
    DetectorSpec {
        name: "let_else",
        root_kinds: &[SyntaxKind::LET_STMT],
        filter: DetectorFilter {
            required_tokens: &[SyntaxKind::LET_KW, SyntaxKind::MATCH_KW],
            required_all_idents: &[],
            required_any_ident: &[],
            anchor_idents: None,
            required_target_kind: None,
        },
        scans_macro_defs: false,
        run: detect_let_else,
    },
    DetectorSpec {
        name: "impl_trait_capture",
        root_kinds: &[SyntaxKind::FN],
        filter: DetectorFilter {
            required_tokens: &[
                SyntaxKind::FN_KW,
                SyntaxKind::IMPL_KW,
                SyntaxKind::LIFETIME_IDENT,
            ],
            required_all_idents: &[],
            required_any_ident: &[],
            anchor_idents: None,
            required_target_kind: None,
        },
        scans_macro_defs: false,
        run: detect_impl_trait_capture,
    },
    DetectorSpec {
        name: "if_let_guard",
        root_kinds: &[SyntaxKind::MATCH_ARM],
        filter: DetectorFilter {
            required_tokens: &[SyntaxKind::MATCH_KW, SyntaxKind::IF_KW],
            required_all_idents: &[],
            required_any_ident: &[],
            anchor_idents: None,
            required_target_kind: None,
        },
        scans_macro_defs: false,
        run: detect_if_let_guard,
    },
    DetectorSpec {
        name: "result_map",
        root_kinds: &[SyntaxKind::MATCH_EXPR],
        filter: DetectorFilter {
            required_tokens: &[SyntaxKind::MATCH_KW],
            required_all_idents: &["Ok", "Err"],
            required_any_ident: &[],
            anchor_idents: None,
            required_target_kind: None,
        },
        scans_macro_defs: false,
        run: detect_result_map,
    },
    DetectorSpec {
        name: "cargo_directives",
        root_kinds: &[SyntaxKind::MACRO_CALL],
        filter: DetectorFilter {
            required_tokens: &[SyntaxKind::BANG, SyntaxKind::STRING],
            required_all_idents: &[],
            required_any_ident: &["println", "writeln"],
            anchor_idents: Some(&["println", "writeln"]),
            required_target_kind: Some(TargetKind::CustomBuild),
        },
        scans_macro_defs: false,
        run: detect_cargo_directives,
    },
];

static TEST_PANIC_SPEC: DetectorSpec = DetectorSpec {
    name: TEST_PANIC_DETECTOR,
    root_kinds: &[SyntaxKind::FN],
    filter: DetectorFilter {
        required_tokens: &[SyntaxKind::FN_KW],
        required_all_idents: &["trigger_renew_test_panic"],
        required_any_ident: &[],
        anchor_idents: None,
        required_target_kind: None,
    },
    scans_macro_defs: false,
    run: |candidate, _ctx| {
        if candidate
            .children()
            .find(|c| c.kind() == SyntaxKind::NAME)
            .and_then(|n| n.first_token())
            .is_some_and(|t| t.text() == "trigger_renew_test_panic")
        {
            panic!("intentional test detector panic on trigger_renew_test_panic");
        }
        None
    },
};

pub fn find_detector(name: &str) -> Option<&'static DetectorSpec> {
    if let Some(spec) = ENGINE_DETECTORS.iter().find(|d| d.name == name) {
        return Some(spec);
    }
    if let Some(spec) = CATALOG_DETECTORS.iter().find(|d| d.name == name) {
        return Some(spec);
    }
    if name == TEST_PANIC_DETECTOR {
        return Some(&TEST_PANIC_SPEC);
    }
    None
}

pub fn is_catalog_detector(name: &str) -> bool {
    CATALOG_DETECTORS.iter().any(|d| d.name == name)
}

pub fn is_known_detector(name: &str) -> bool {
    find_detector(name).is_some()
}

pub fn detector_root_kinds(name: &str) -> &'static [SyntaxKind] {
    find_detector(name).map_or(&[], |d| d.root_kinds)
}

#[cfg(test)]
fn empty_scope_summary() -> &'static Arc<ModuleScopeSummary> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::OnceLock;
    static EMPTY: OnceLock<Arc<ModuleScopeSummary>> = OnceLock::new();
    EMPTY.get_or_init(|| {
        Arc::new(ModuleScopeSummary {
            scope_key: String::new(),
            bindings: BTreeMap::new(),
            underscore_imports: BTreeSet::new(),
            local_globs: Vec::new(),
            has_glob_super: false,
            has_glob_other: false,
            inline_parent: None,
            external_parent_key: None,
            inline_children: BTreeMap::new(),
            out_of_line_mods: Vec::new(),
        })
    })
}

/// Runs detector `name` with an explicit `DetectorCtx`.
pub fn run_detector_with_ctx(
    name: &str,
    candidate: &SyntaxNode,
    ctx: &DetectorCtx<'_>,
) -> Option<RawMatch> {
    let spec = find_detector(name)?;
    (spec.run)(candidate, ctx)
}

/// Test convenience wrapper for running a detector with an empty scope summary.
#[cfg(test)]
pub fn run_detector(
    name: &str,
    candidate: &SyntaxNode,
    file_ctx: &FileContext,
    edition: RustEdition,
) -> Option<RawMatch> {
    let ctx = DetectorCtx {
        file_ctx,
        file_scope: empty_scope_summary(),
        parent_loader: &(),
        type_oracle: &crate::preds::UnknownTypeOracle,
        edition,
        host_main_node: None,
        scope_anchor_override: None,
    };
    run_detector_with_ctx(name, candidate, &ctx)
}

// ============================================================================
// 1. `cast_sign` (`as iN` / `as uN` -> `.cast_signed()` / `.cast_unsigned()`)
// ============================================================================

fn opposite_sign_int_type(ty: &str) -> Option<&'static str> {
    match ty {
        "i8" => Some("u8"),
        "i16" => Some("u16"),
        "i32" => Some("u32"),
        "i64" => Some("u64"),
        "i128" => Some("u128"),
        "isize" => Some("usize"),
        "u8" => Some("i8"),
        "u16" => Some("i16"),
        "u32" => Some("i32"),
        "u64" => Some("i64"),
        "u128" => Some("i128"),
        "usize" => Some("isize"),
        _ => None,
    }
}

fn detect_cast_sign(n: &SyntaxNode, ctx: &DetectorCtx<'_>) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::CAST_EXPR {
        return None;
    }
    let expr_node = n.children().find(|c| ast::Expr::can_cast(c.kind()))?;
    let ty_node = n.children().find(|c| ast::Type::can_cast(c.kind()))?;

    let mut ty_toks = non_noise_tokens(&ty_node);
    let ty_tok = ty_toks.next()?;
    if ty_toks.next().is_some() || ty_tok.kind() != SyntaxKind::IDENT {
        return None;
    }
    let to_ty = strip_raw_ident(ty_tok.text());
    let counterpart_ty = opposite_sign_int_type(to_ty)?;

    // Reject literals that explicitly carry a non-counterpart type (`1u8 as i32`, `1.0 as i32`, `true as u8`, `'a' as u32`).
    let stripped_expr = strip_plain_parens(&expr_node);
    if let Some(int_lit) = parse_int_literal_node(&stripped_expr) {
        if let Some(ref suf) = int_lit.suffix
            && suf != counterpart_ty
        {
            return None;
        }
    } else if stripped_expr.kind() == SyntaxKind::LITERAL {
        return None;
    }

    let permitted = ctx.is_lint_allowed(n, "clippy::cast_possible_wrap")
        || ctx.is_lint_allowed(n, "clippy::cast_sign_loss");

    let mut has_expect_risk_lint = false;
    let check_expect_chain = |start: &SyntaxNode, out_expect: &mut bool| {
        for anc in start.ancestors() {
            for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                let compact = compact_attr_tokens(&attr);
                if (compact.contains("cast_possible_wrap") || compact.contains("cast_sign_loss"))
                    && (compact.contains("expect("))
                {
                    *out_expect = true;
                }
            }
            if matches!(
                anc.kind(),
                SyntaxKind::FN | SyntaxKind::CONST | SyntaxKind::STATIC
            ) {
                break;
            }
        }
    };
    check_expect_chain(n, &mut has_expect_risk_lint);
    if ctx.host_main_node.is_some() {
        check_expect_chain(ctx.main_node_for(n), &mut has_expect_risk_lint);
    }

    // Check `<counterpart_ty>::MIN` or `<counterpart_ty>::MAX` twin cast.
    let expr_compact: String = non_noise_tokens(&stripped_expr)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect();
    let twin = expr_compact
        .split_once("::")
        .is_some_and(|(from_ty, assoc_const)| {
            INT_TYPES.contains(&from_ty)
                && from_ty == counterpart_ty
                && matches!(assoc_const, "MAX" | "MIN")
                && &to_ty[1..] != "128"
                && (from_ty.starts_with('i') || (assoc_const == "MAX" && to_ty != "isize"))
        });

    if !permitted && !twin {
        return None;
    }

    let method_name = if to_ty.starts_with('i') {
        "cast_signed"
    } else {
        "cast_unsigned"
    };

    Some(
        ctx.match_node(n)
            .bind("expr", expr_node)
            .bind("to_ty", ty_node)
            .bind_computed("from_ty", counterpart_ty, None)
            .bind_computed("method", method_name, None)
            .expect_risk_lint(has_expect_risk_lint)
            .finish(),
    )
}

// ============================================================================
// 2. `let_else` (`let x = match e { Some(x) => x, None => return };`)
// ============================================================================

fn detect_let_else(n: &SyntaxNode, ctx: &DetectorCtx<'_>) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::LET_STMT {
        return None;
    }
    // Skip `LET_STMT` that ALREADY has a `LET_ELSE` clause!
    if n.children().any(|c| c.kind() == SyntaxKind::LET_ELSE) {
        return None;
    }
    let lhs_pat = n.children().find(|c| ast::Pat::can_cast(c.kind()))?;
    let match_expr = n.children().find(|c| c.kind() == SyntaxKind::MATCH_EXPR)?;
    let scrut = match_expr
        .children()
        .find(|c| ast::Expr::can_cast(c.kind()))?;
    let arms = ast_utils::unguarded_match_arms(&match_expr)?;
    if arms.len() != 2 {
        return None;
    }

    let is_bare_var_expr = |v: &SyntaxNode| -> bool {
        let s = strip_plain_parens(v);
        if s.kind() != SyntaxKind::PATH_EXPR {
            return false;
        }
        let mut toks = non_noise_tokens(&s);
        let Some(first) = toks.next() else {
            return false;
        };
        toks.next().is_none()
            && first.kind() == SyntaxKind::IDENT
            && !strip_raw_ident(first.text()).starts_with(|c: char| c.is_ascii_uppercase())
    };

    let (ok_idx, else_idx) = if empty_or_discard_pat(&arms[1].0)
        && ast_utils::expr_diverges(&arms[1].1)
        && is_bare_var_expr(&arms[0].1)
    {
        (0, 1)
    } else if empty_or_discard_pat(&arms[0].0)
        && ast_utils::expr_diverges(&arms[0].1)
        && is_bare_var_expr(&arms[1].1)
    {
        (1, 0)
    } else {
        return None;
    };

    let (ok_pat, ok_val) = &arms[ok_idx];
    let (_else_pat, diverge_expr) = &arms[else_idx];

    Some(
        ctx.match_node(n)
            .bind_pat("lhs", lhs_pat)
            .bind("scrut", scrut)
            .bind_pat("ok_pat", ok_pat.clone())
            .bind("ok_val", ok_val.clone())
            .bind("diverge", diverge_expr.clone())
            .finish(),
    )
}

fn empty_or_discard_pat(pat: &SyntaxNode) -> bool {
    let compact: String = non_noise_tokens(pat)
        .map(|t| {
            if t.kind() == SyntaxKind::IDENT {
                strip_raw_ident(t.text()).to_string()
            } else {
                t.text().to_string()
            }
        })
        .collect();
    let head = compact
        .strip_suffix("(())")
        .or_else(|| compact.strip_suffix("(_)"))
        .or_else(|| compact.strip_suffix("(..)"))
        .unwrap_or(&compact);
    let first_ok = head.starts_with(|c: char| c.is_ascii_uppercase() || c == '_');
    first_ok
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

// ============================================================================
// 3. `impl_trait_capture` (`fn f<'a>(...) -> impl Trait` without `+ use<...>`)
// ============================================================================

fn detect_impl_trait_capture(n: &SyntaxNode, ctx: &DetectorCtx<'_>) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::FN {
        return None;
    }
    let has_lifetime_param = n
        .children()
        .find(|c| c.kind() == SyntaxKind::GENERIC_PARAM_LIST)
        .is_some_and(|gpl| {
            gpl.descendants()
                .any(|d| d.kind() == SyntaxKind::LIFETIME_PARAM)
        });
    if !has_lifetime_param {
        return None;
    }

    let ret_type = n.children().find(|c| c.kind() == SyntaxKind::RET_TYPE)?;
    let impl_traits: Vec<SyntaxNode> = ret_type
        .descendants()
        .filter(|d| d.kind() == SyntaxKind::IMPL_TRAIT_TYPE)
        .collect();
    if impl_traits.is_empty() {
        return None;
    }
    // Skip functions that already use `+ use<...>` precise capturing!
    let already_uses_precise_capturing = impl_traits.iter().any(|it| {
        it.descendants()
            .any(|d| d.kind() == SyntaxKind::USE_BOUND_GENERIC_ARGS)
            || it
                .descendants_with_tokens()
                .any(|e| e.kind() == SyntaxKind::USE_KW)
    });
    if already_uses_precise_capturing {
        return None;
    }

    let ret_ty_inner = ret_type
        .children()
        .find(|c| ast::Type::can_cast(c.kind()))?;
    let fn_name_node = n.children().find(|c| c.kind() == SyntaxKind::NAME)?;

    // Highlight the function signature ONLY (ending right before `BLOCK_EXPR`, never absorbing the function body!).
    let sig_start = ast_utils::non_attr_range(n).start();
    let sig_end = n
        .children()
        .find(|c| c.kind() == SyntaxKind::WHERE_CLAUSE)
        .map(|w| w.text_range().end())
        .unwrap_or_else(|| ret_type.text_range().end());
    let tree_range = TextRange::new(sig_start.min(sig_end), sig_end);

    Some(
        ctx.match_node(n)
            .with_range(tree_range)
            .with_tail_node(ret_type)
            .bind("fn_name", fn_name_node)
            .bind("ret_ty", ret_ty_inner)
            .bind("impl_trait", impl_traits[0].clone())
            .finish(),
    )
}

// ============================================================================
// 4. `if_let_guard` (`Pat if cond => if let ...` / `Pat if cond => match ...`)
// ============================================================================

fn detect_if_let_guard(n: &SyntaxNode, ctx: &DetectorCtx<'_>) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::MATCH_ARM {
        return None;
    }
    let guard = n.children().find(|c| c.kind() == SyntaxKind::MATCH_GUARD)?;
    let guard_cond = guard.children().find(|c| ast::Expr::can_cast(c.kind()))?;
    let arm_pat = n.children().find(|c| ast::Pat::can_cast(c.kind()))?;
    let body = n
        .children()
        .filter(|c| ast::Expr::can_cast(c.kind()))
        .last()?;
    if body == guard_cond {
        return None;
    }

    let matches_nested = body.kind() == SyntaxKind::MATCH_EXPR
        || (body.kind() == SyntaxKind::IF_EXPR
            && body
                .first_child()
                .is_some_and(|c| c.kind() == SyntaxKind::LET_EXPR));
    if !matches_nested {
        return None;
    }

    Some(
        ctx.match_node(n)
            .bind_pat("arm_pat", arm_pat)
            .bind("guard", guard_cond)
            .bind("body", body)
            .finish(),
    )
}

// ============================================================================
// 5. `result_map` (`match r { Ok(x) => Ok(body), Err(e) => Err(e) }`)
// ============================================================================

fn detect_result_map(n: &SyntaxNode, ctx: &DetectorCtx<'_>) -> Option<RawMatch> {
    if n.kind() != SyntaxKind::MATCH_EXPR {
        return None;
    }
    let ok_res = ctx.is_unshadowed_prelude("Ok", n);
    let err_res = ctx.is_unshadowed_prelude("Err", n);
    if ok_res == Tri::No || err_res == Tri::No {
        return None;
    }

    let scrut = n.children().find(|c| ast::Expr::can_cast(c.kind()))?;
    let arms = ast_utils::unguarded_match_arms(n)?;
    if arms.len() != 2 {
        return None;
    }

    let (ok_arm, err_arm) = if let Some(err_info) = extract_identity_err_arm(&arms[1].0, &arms[1].1)
        && let Some(ok_info) = extract_ok_arm(&arms[0].0, &arms[0].1)
    {
        (ok_info, err_info)
    } else if let Some(err_info) = extract_identity_err_arm(&arms[0].0, &arms[0].1)
        && let Some(ok_info) = extract_ok_arm(&arms[1].0, &arms[1].1)
    {
        (ok_info, err_info)
    } else {
        return None;
    };

    let has_stmts_val = i128::from(!ok_arm.stmts.is_empty());
    let stmts_bound = build_stmt_seq_bound(&ok_arm.stmt_container, &ok_arm.stmts);
    let mut mb = ctx
        .match_node(n)
        .bind("scrut", scrut)
        .bind_pat("ok_pat", ok_arm.ok_pat)
        .bind("ok_body", ok_arm.ok_arg)
        .bind_raw("ok_stmts", stmts_bound)
        .bind_computed("has_stmts", has_stmts_val.to_string(), Some(has_stmts_val))
        .bind_pat("err_var", err_arm);

    if ok_res == Tri::Unknown || err_res == Tri::Unknown {
        mb = mb.downgrade_to_check(
            "confirm `Ok` and `Err` resolve to `core::result::Result` under glob import",
        );
    }

    Some(mb.finish())
}

fn extract_identity_err_arm(pat: &SyntaxNode, val: &SyntaxNode) -> Option<SyntaxNode> {
    if pat.kind() != SyntaxKind::TUPLE_STRUCT_PAT {
        return None;
    }
    let ctor_path = pat.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    if !ast_utils::path_eq_segments(&ctor_path, &["Err"]) {
        return None;
    }
    let mut subpats = pat.children().filter(|c| ast::Pat::can_cast(c.kind()));
    let err_pat = subpats.next()?;
    if subpats.next().is_some() || !is_syntactically_safe_pat_for_expr(&err_pat) {
        return None;
    }
    let err_pat_ident = strip_raw_ident(
        err_pat
            .children()
            .find(|c| c.kind() == SyntaxKind::NAME)?
            .first_token()?
            .text(),
    )
    .to_string();

    let arg_node = extract_single_call_arg(val, "Err")?;
    let arg_stripped = strip_plain_parens(&arg_node);
    if arg_stripped.kind() != SyntaxKind::PATH_EXPR
        || !ast_utils::path_eq_segments(&arg_stripped, &[err_pat_ident.as_str()])
    {
        return None;
    }

    Some(err_pat)
}

struct ExtractedOkArm {
    ok_pat: SyntaxNode,
    stmt_container: Option<SyntaxNode>,
    stmts: Vec<SyntaxNode>,
    ok_arg: SyntaxNode,
}

fn build_stmt_seq_bound(container: &Option<SyntaxNode>, stmts: &[SyntaxNode]) -> Bound {
    let (Some(c_node), Some(first), Some(last)) = (container.as_ref(), stmts.first(), stmts.last())
    else {
        return Bound::from_seq(Vec::new(), None, String::new(), String::new());
    };
    let start = first.text_range().start();
    let end = last.text_range().end();
    let combined = TextRange::new(start, end);
    let c_start = c_node.text_range().start();
    let c_str = c_node.text().to_string();
    let raw = c_str
        .get(usize::from(start - c_start)..usize::from(end - c_start))
        .unwrap_or_default()
        .to_string();
    let norm: String = stmts
        .iter()
        .flat_map(non_noise_tokens)
        .map(|t| strip_raw_ident(t.text()).to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let elements = stmts.iter().cloned().map(NodeOrToken::Node).collect();
    Bound::from_seq(elements, Some(combined), raw, norm)
}

fn extract_ok_arm(pat: &SyntaxNode, val: &SyntaxNode) -> Option<ExtractedOkArm> {
    if pat.kind() != SyntaxKind::TUPLE_STRUCT_PAT {
        return None;
    }
    let ctor_path = pat.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    if !ast_utils::path_eq_segments(&ctor_path, &["Ok"]) {
        return None;
    }
    let mut subpats = pat.children().filter(|c| ast::Pat::can_cast(c.kind()));
    let ok_inner_pat = subpats.next()?;
    if subpats.next().is_some() {
        return None;
    }

    let val_stripped = strip_plain_parens(val);
    if let Some(ok_arg) = extract_single_call_arg(&val_stripped, "Ok") {
        return Some(ExtractedOkArm {
            ok_pat: ok_inner_pat,
            stmt_container: None,
            stmts: Vec::new(),
            ok_arg,
        });
    }
    if val_stripped.kind() == SyntaxKind::BLOCK_EXPR {
        let has_block_modifier = val_stripped.children_with_tokens().any(|el| {
            matches!(
                el.kind(),
                SyntaxKind::ASYNC_KW
                    | SyntaxKind::UNSAFE_KW
                    | SyntaxKind::CONST_KW
                    | SyntaxKind::TRY_KW
                    | SyntaxKind::GEN_KW
                    | SyntaxKind::LABEL
                    | SyntaxKind::ATTR
            )
        });
        if has_block_modifier {
            return None;
        }
        if let Some(stmt_list) = val_stripped
            .children()
            .find(|c| c.kind() == SyntaxKind::STMT_LIST)
        {
            let children: Vec<SyntaxNode> = stmt_list
                .children()
                .filter(|c| c.kind() != SyntaxKind::ATTR)
                .collect();
            if let Some((tail, prefix)) = children.split_last()
                && ast::Expr::can_cast(tail.kind())
                && let Some(ok_arg) = extract_single_call_arg(tail, "Ok")
            {
                return Some(ExtractedOkArm {
                    ok_pat: ok_inner_pat,
                    stmt_container: Some(stmt_list),
                    stmts: prefix.to_vec(),
                    ok_arg,
                });
            }
        }
    }
    None
}

fn extract_single_call_arg(node: &SyntaxNode, expected_callee: &str) -> Option<SyntaxNode> {
    let (callee, mut args) = ast_utils::match_call(node)?;
    if !ast_utils::path_eq_segments(&callee, &[expected_callee]) || args.len() != 1 {
        return None;
    }
    args.pop()
}

// ============================================================================
// 6. `cargo_directives` (Cargo 1.77+ `cargo::` syntax in `build.rs`)
// ============================================================================

/// Exact closed allowlist of 16 Cargo 1.77+ `build.rs` instructions (`design.md §4.6`, `Р2-4`).
pub const CARGO_177_BUILD_INSTRUCTIONS: &[&str] = &[
    "rerun-if-changed",
    "rerun-if-env-changed",
    "rustc-link-arg",
    "rustc-link-arg-bin",
    "rustc-link-arg-bins",
    "rustc-link-arg-tests",
    "rustc-link-arg-benches",
    "rustc-link-arg-examples",
    "rustc-cdylib-link-arg",
    "rustc-link-lib",
    "rustc-link-search",
    "rustc-flags",
    "rustc-cfg",
    "rustc-check-cfg",
    "rustc-env",
    "warning",
];

fn detect_cargo_directives(n: &SyntaxNode, ctx: &DetectorCtx<'_>) -> Option<RawMatch> {
    if ctx.file_ctx.target_kind != TargetKind::CustomBuild || n.kind() != SyntaxKind::MACRO_CALL {
        return None;
    }
    let path = n.children().find(|c| c.kind() == SyntaxKind::PATH)?;
    let is_println = ast_utils::path_eq_segments(&path, &["println"])
        || ast_utils::path_eq_segments(&path, &["std", "println"]);
    let is_writeln = ast_utils::path_eq_segments(&path, &["writeln"])
        || ast_utils::path_eq_segments(&path, &["std", "writeln"]);
    if !is_println && !is_writeln {
        return None;
    }

    let tt = n.children().find(|c| c.kind() == SyntaxKind::TOKEN_TREE)?;
    let fmt_tok = find_format_string_token_in_tt(&tt, is_writeln)?;
    let unescaped = parse_string_token_value(&fmt_tok)?;

    // Must start with single-colon `"cargo:"` and NOT already `"cargo::"`.
    let rest = unescaped.strip_prefix("cargo:")?;
    if rest.starts_with(':') {
        return None;
    }
    let (key, _val) = rest.split_once('=')?;

    let is_standard_instruction = CARGO_177_BUILD_INSTRUCTIONS.contains(&key);
    let is_links_metadata = !is_standard_instruction
        && ctx.file_ctx.has_links
        && !key.is_empty()
        && !key.contains(':')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');

    if !is_standard_instruction && !is_links_metadata {
        return None;
    }

    let raw_lit_src = fmt_tok.text();
    let rewritten_lit_src = rewrite_cargo_literal_token_text(raw_lit_src, is_links_metadata)?;
    let parsed_lit_node = parse_snippet(raw_lit_src, FragmentEntryPoint::Expr, ctx.edition).ok()?;
    let lit_range = fmt_tok.text_range();

    Some(
        ctx.match_node(n)
            .with_range(lit_range)
            .bind_raw(
                "lit",
                Bound::from_node_with_tree_range(parsed_lit_node, lit_range, false),
            )
            .bind_computed("rewritten_lit", rewritten_lit_src, None)
            .finish(),
    )
}

fn find_format_string_token_in_tt(tt: &SyntaxNode, is_writeln: bool) -> Option<SyntaxToken> {
    let all: Vec<_> = tt.children_with_tokens().collect();
    if all.len() < 2 {
        return None;
    }
    let interior: Vec<_> = all[1..all.len() - 1]
        .iter()
        .filter(|e| !is_noise_kind(e.kind()))
        .collect();
    if interior.is_empty() {
        return None;
    }

    if !is_writeln {
        return match interior.first()? {
            NodeOrToken::Token(t) if t.kind() == SyntaxKind::STRING => Some(t.clone()),
            _ => None,
        };
    }

    // For `writeln!(writer, "cargo:...", ...)`: confirm the writer mentions `stdout`, then pick the
    // token immediately after the first top-level `,`!
    let comma_pos = interior
        .iter()
        .position(|e| e.kind() == SyntaxKind::COMMA)?;
    let writer_mentions_stdout = interior[..comma_pos].iter().any(|el| match el {
        NodeOrToken::Token(t) => strip_raw_ident(t.text()) == "stdout",
        NodeOrToken::Node(sub) => {
            non_noise_tokens(sub).any(|t| strip_raw_ident(t.text()) == "stdout")
        }
    });
    if !writer_mentions_stdout {
        return None;
    }
    match interior.get(comma_pos + 1)? {
        NodeOrToken::Token(t) if t.kind() == SyntaxKind::STRING => Some(t.clone()),
        _ => None,
    }
}

fn rewrite_cargo_literal_token_text(raw_lit: &str, is_links_metadata: bool) -> Option<String> {
    // Find opening quote `"` (works identically for `"cargo:..."` and raw `r#"cargo:..."#`)!
    let open_quote = raw_lit.find('"')?;
    let after_quote = &raw_lit[open_quote + 1..];
    let after_cargo_colon = after_quote.strip_prefix("cargo:")?;
    let replacement_prefix = if is_links_metadata {
        "cargo::metadata="
    } else {
        "cargo::"
    };
    let mut out = String::with_capacity(raw_lit.len() + 10);
    out.push_str(&raw_lit[..=open_quote]);
    out.push_str(replacement_prefix);
    out.push_str(after_cargo_colon);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::RustMinorVersion;
    use crate::preds::lookup_bind;
    use crate::syntax_adapter::{MAX_AST_DEPTH, parse_source_file, walk_bounded_preorder};

    #[test]
    fn cargo_directives_respects_16_allowlist_and_has_links() {
        let build_rs = r#"
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=already_new.rs");
    println!("cargo:include=/usr/include");
    writeln!(std::io::stdout(), "cargo:rustc-cfg=foo").unwrap();
}
"#;
        let ed = RustEdition::Edition2021;
        let parsed = parse_source_file(build_rs, ed);

        // 1. `has_links = false`: `rerun-if-changed` + `writeln! rustc-cfg` match (2 hits); `cargo:include=...` is skipped!
        let mut ctx_no_links = FileContext::default_for_tests(RustMinorVersion::new(1, 80), ed);
        ctx_no_links.target_kind = TargetKind::CustomBuild;
        ctx_no_links.has_links = false;

        let mut hits_no_links = Vec::new();
        walk_bounded_preorder(&parsed.root, MAX_AST_DEPTH, |n, _| {
            if let Some(m) = run_detector("cargo_directives", n, &ctx_no_links, ed) {
                hits_no_links.push(m);
            }
        });
        assert_eq!(hits_no_links.len(), 2);
        assert_eq!(
            lookup_bind(&hits_no_links[0].binds, "rewritten_lit")
                .unwrap()
                .norm_text(),
            r#""cargo::rerun-if-changed=build.rs""#
        );

        // 2. `has_links = true`: `cargo:include=/usr/include` ALSO matches as `cargo::metadata=include=/usr/include`!
        let mut ctx_links = ctx_no_links.clone();
        ctx_links.has_links = true;
        let mut hits_links = Vec::new();
        walk_bounded_preorder(&parsed.root, MAX_AST_DEPTH, |n, _| {
            if let Some(m) = run_detector("cargo_directives", n, &ctx_links, ed) {
                hits_links.push(m);
            }
        });
        assert_eq!(hits_links.len(), 3);
        assert_eq!(
            lookup_bind(&hits_links[1].binds, "rewritten_lit")
                .unwrap()
                .norm_text(),
            r#""cargo::metadata=include=/usr/include""#
        );
    }

    #[test]
    fn impl_trait_capture_skips_functions_already_using_use_bound() {
        let src = r#"
fn legacy<'a>(x: &'a str) -> impl Iterator<Item = char> + 'a {
    x.chars()
}
fn modern<'a>(x: &'a str) -> impl Iterator<Item = char> + use<'a> {
    x.chars()
}
"#;
        let ed = RustEdition::Edition2024;
        let parsed = parse_source_file(src, ed);
        let fctx = FileContext::default_for_tests(RustMinorVersion::new(1, 85), ed);
        let mut hits = Vec::new();
        walk_bounded_preorder(&parsed.root, MAX_AST_DEPTH, |n, _| {
            if let Some(m) = run_detector("impl_trait_capture", n, &fctx, ed) {
                hits.push(m);
            }
        });
        assert_eq!(hits.len(), 1);
        let r = hits[0].tree_range;
        let matched_sig = &src[usize::from(r.start())..usize::from(r.end())];
        assert!(matched_sig.starts_with("fn legacy<'a>"));
        assert!(!matched_sig.contains("x.chars()"));
    }
}
