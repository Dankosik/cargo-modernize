//! Unified Rust CST modernization rules (`Ruff` model).
//!
//! Each executable CST rule is a static `RuleSpec` bound by canonical `id` to its declarative
//! `RuleMeta` passport in `cargo-modernize-catalog`. `C4` (type-wall) rules have declarative passports
//! in `catalog/entries/` for `guidelines list`, `explain`, and `export-clippy-candidates`, and do
//! not register a CST `RuleSpec`.

pub(crate) mod collections;
pub(crate) mod control_flow;
pub(crate) mod io_fs_path;
pub(crate) mod lazy_lock;
pub(crate) mod mem_sync_ffi;
pub(crate) mod num_time;
pub(crate) mod option_result;
pub(crate) mod str_bytes;
pub(crate) mod syntax_macros;

use crate::context::{EnvTier, FileContext, NodeEffectiveContext, TargetKind};
use crate::engine::CoordMapper;
use crate::preds::{PredEvalContext, Tri, eval_resolves_to_node};
use crate::reexports::ReexportsTable;
use crate::rule::VerifiedBy;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, lookup_prelude_item, resolve_path_at,
};
use crate::sugg::ReplacementKind;
use crate::syntax_adapter::ast::HasName;
use crate::syntax_adapter::{
    AstNode, RustEdition, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, strip_raw_ident,
};
use std::sync::Arc;

/// Declarative prefilter metadata so inactive rules cost zero AST node callbacks.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DetectorFilter {
    /// File must contain ALL of these token `SyntaxKind`s (`FileTokenSummary` bitset).
    pub required_tokens: &'static [SyntaxKind],
    /// File must contain ALL of these identifiers.
    pub required_all_idents: &'static [&'static str],
    /// If non-empty, file must contain AT LEAST ONE of these identifiers.
    pub required_any_ident: &'static [&'static str],
    /// Optional Cargo target kind restriction (e.g. `Some(TargetKind::CustomBuild)`).
    pub required_target_kind: Option<TargetKind>,
}

impl DetectorFilter {
    pub(crate) const UNFILTERED: Self = Self {
        required_tokens: &[],
        required_all_idents: &[],
        required_any_ident: &[],
        required_target_kind: None,
    };

    pub(crate) const fn tokens(tokens: &'static [SyntaxKind]) -> Self {
        Self {
            required_tokens: tokens,
            required_all_idents: &[],
            required_any_ident: &[],
            required_target_kind: None,
        }
    }

    pub(crate) const fn all_idents(idents: &'static [&'static str]) -> Self {
        Self {
            required_tokens: &[],
            required_all_idents: idents,
            required_any_ident: &[],
            required_target_kind: None,
        }
    }

    pub(crate) const fn any_ident(idents: &'static [&'static str]) -> Self {
        Self {
            required_tokens: &[],
            required_all_idents: &[],
            required_any_ident: idents,
            required_target_kind: None,
        }
    }

    pub(crate) const fn custom_build(idents: &'static [&'static str]) -> Self {
        Self {
            required_tokens: &[],
            required_all_idents: &[],
            required_any_ident: idents,
            required_target_kind: Some(TargetKind::CustomBuild),
        }
    }
}

/// Static specification of an executable Rust CST rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleSpec {
    pub id: &'static str,
    pub(crate) root_kinds: &'static [SyntaxKind],
    pub(crate) filter: DetectorFilter,
    pub(crate) check: fn(&SyntaxNode, &mut RuleCtx<'_>),
}

/// Raw finding emitted by a Rust rule function before engine-level validation & conflict resolution.
#[derive(Debug, Clone)]
pub(crate) struct RawEmission {
    /// Matched byte range inside the scanned syntax tree (`node`'s coordinate space).
    pub tree_range: TextRange,
    /// Rendered replacement text, or `None` when diagnostic-only.
    pub replacement: Option<String>,
    /// Expected syntax kind for `sugg::validate_replacement`.
    pub replacement_kind: ReplacementKind,
    /// Optional per-site `verified-by` override (e.g. `Build` vs `Reading` depending on form).
    pub verified_by_override: Option<VerifiedBy>,
    /// Optional extra `check` note that downgrades applicability from `MachineApplicable` to `MaybeIncorrect`.
    pub downgrade_note: Option<String>,
    /// Optional per-site `const` override when a specific form is `const`-valid even if other forms are not.
    pub const_allowed_override: Option<bool>,
    /// Sub-ranges of preserved expression holes inside `tree_range` (for conflict resolution & skeleton scanning).
    pub preserved_hole_ranges: Vec<TextRange>,
    /// Tie-breaker specificity (higher wins equal/overlapping spans).
    pub specificity: usize,
    pub via_ufcs: bool,
    pub via_return_pair: bool,
    /// Optional diagnostic message override (defaults to `RuleMeta::message`).
    pub message_override: Option<String>,
}

/// Rejection diagnostic captured only when `cargo modernize why` is actively tracing a target site.
#[derive(Debug, Clone)]
pub(crate) struct WhyReject {
    pub tree_range: TextRange,
    pub reason: String,
}

/// Fluent builder returned by `RuleCtx::emit(...)`.
pub(crate) struct EmitBuilder<'a> {
    emission: &'a mut RawEmission,
}

impl<'a> EmitBuilder<'a> {
    pub(crate) fn verified_by(self, v: VerifiedBy) -> Self {
        self.emission.verified_by_override = Some(v);
        self
    }

    pub(crate) fn replacement_kind(self, kind: ReplacementKind) -> Self {
        self.emission.replacement_kind = kind;
        self
    }

    pub(crate) fn downgrade_to_check(self, note: impl Into<String>) -> Self {
        self.emission.downgrade_note = Some(note.into());
        self
    }

    pub(crate) fn const_ok(self, allowed: bool) -> Self {
        self.emission.const_allowed_override = Some(allowed);
        self
    }

    pub(crate) fn preserved_holes(self, ranges: Vec<TextRange>) -> Self {
        self.emission.preserved_hole_ranges = ranges;
        self
    }

    pub(crate) fn specificity(self, score: usize) -> Self {
        self.emission.specificity = score;
        self
    }

    pub(crate) fn via_ufcs(self, yes: bool) -> Self {
        self.emission.via_ufcs = yes;
        self
    }

    pub(crate) fn via_return_pair(self, yes: bool) -> Self {
        self.emission.via_return_pair = yes;
        self
    }

    pub(crate) fn message(self, msg: impl Into<String>) -> Self {
        self.emission.message_override = Some(msg.into());
        self
    }
}

/// Semantic, scope, and emission context passed to every Rust CST rule function.
pub(crate) struct RuleCtx<'a> {
    pub file_ctx: &'a FileContext,
    pub file_scope: &'a Arc<ModuleScopeSummary>,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub edition: RustEdition,
    pub tree_text: &'a str,
    /// Coordinate and host-context mapper shared with the scan engine.
    pub coord: &'a CoordMapper<'a>,
    /// Collected findings for the current node visit.
    pub emissions: Vec<RawEmission>,
    /// Optional collector for `why` rejection explanations (`None` during normal workspace scans -> zero overhead).
    pub why_rejects: Option<&'a mut Vec<WhyReject>>,
}

impl<'a> RuleCtx<'a> {
    /// Emits a candidate finding anchored at `tree_range` with optional rendered `replacement`.
    pub(crate) fn emit(
        &mut self,
        tree_range: TextRange,
        replacement: Option<String>,
    ) -> EmitBuilder<'_> {
        self.emissions.push(RawEmission {
            tree_range,
            replacement,
            replacement_kind: ReplacementKind::Expr,
            verified_by_override: None,
            downgrade_note: None,
            const_allowed_override: None,
            preserved_hole_ranges: Vec::new(),
            specificity: 20,
            via_ufcs: false,
            via_return_pair: false,
            message_override: None,
        });
        EmitBuilder {
            emission: self.emissions.last_mut().expect("just pushed"),
        }
    }

    /// Records a human-readable rejection reason for `cargo modernize why` (no-op during normal scanning).
    pub(crate) fn reject(&mut self, node: &SyntaxNode, reason: impl Into<String>) {
        if let Some(ref mut sink) = self.why_rejects {
            sink.push(WhyReject {
                tree_range: node.text_range(),
                reason: reason.into(),
            });
        }
    }

    #[inline]
    pub(crate) fn scope_anchor_for<'b>(&'b self, node: &'b SyntaxNode) -> &'b SyntaxNode {
        self.coord.scope_anchor_for(node)
    }

    #[inline]
    pub(crate) fn intermediate_hosts(&self) -> &[SyntaxNode] {
        self.coord.intermediate_hosts()
    }

    #[inline]
    pub(crate) fn edition(&self) -> RustEdition {
        self.edition
    }

    /// Computes effective MSRV, environment tier, `#[cfg]`, and lint expectation context at `node`.
    pub(crate) fn node_ctx(&self, node: &SyntaxNode) -> NodeEffectiveContext {
        self.coord.compute_effective_context(node, self.file_ctx)
    }

    /// Returns `true` when `std` is available at `node`.
    pub(crate) fn supports_std(&self, node: &SyntaxNode) -> bool {
        self.node_ctx(node).effective_env_tier == EnvTier::Std
    }

    /// Returns `Some(true)` in const context, `Some(false)` outside const, or `None` when uncertain.
    pub(crate) fn in_const(&self, node: &SyntaxNode) -> Option<bool> {
        self.coord.compute_in_const(node)
    }

    /// Leading whitespace indentation on the line where `node` starts.
    pub(crate) fn line_indent(&self, node: &SyntaxNode) -> &str {
        self.line_indent_at(node.text_range().start().into())
    }

    /// Leading whitespace indentation on the line containing byte offset `start` in the scanned tree.
    pub(crate) fn line_indent_at(&self, start: usize) -> &str {
        self.coord.line_indent_at(start)
    }

    /// Resolves `path_or_expr` against canonical `targets` (`&["core::time::Duration", "std::time::Duration"]`).
    pub(crate) fn resolves_to(&self, path_or_expr: &SyntaxNode, targets: &[&str]) -> Tri {
        let nctx = self.node_ctx(path_or_expr);
        let to_main = |n: &SyntaxNode| self.scope_anchor_for(n).clone();
        let pred_ctx = PredEvalContext {
            file_scope: self.file_scope,
            effective_env_tier: &nctx.effective_env_tier,
            effective_msrv: nctx.effective_msrv,
            file_ctx: self.file_ctx,
            parent_loader: self.parent_loader,
            to_main_node: &to_main,
        };
        eval_resolves_to_node(path_or_expr, targets, &pred_ctx)
    }

    /// Checks whether bare prelude identifier `ident` (`"Ok"`, `"Err"`, `"Some"`, `"None"`, `"Default"`, etc.)
    /// resolves to its unshadowed Rust prelude item at `at_node`.
    pub(crate) fn is_unshadowed_prelude(&self, ident: &str, at_node: &SyntaxNode) -> Tri {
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
}

/// Complete registry of all executable Rust CST rules (`1.64..=1.100` + editions).
pub fn all_rule_specs() -> &'static [&'static RuleSpec] {
    static SPECS: std::sync::OnceLock<Vec<&'static RuleSpec>> = std::sync::OnceLock::new();
    SPECS
        .get_or_init(|| {
            const GROUPS: &[&[RuleSpec]] = &[
                control_flow::RULES,
                option_result::RULES,
                collections::RULES,
                str_bytes::RULES,
                io_fs_path::RULES,
                num_time::RULES,
                lazy_lock::RULES,
                mem_sync_ffi::RULES,
                syntax_macros::RULES,
            ];
            let total: usize = GROUPS.iter().map(|g| g.len()).sum();
            let mut out = Vec::with_capacity(total);
            for group in GROUPS {
                out.extend(group.iter());
            }
            out
        })
        .as_slice()
}

/// Returns `true` when `n` is an `IF_EXPR` standing directly as the `else if` branch of an outer
/// `IF_EXPR`. Replacing such a branch with a bare non-`if` expression produces syntactically invalid
/// Rust (`if a { ... } else expr`).
pub(crate) fn is_else_if_branch(n: &SyntaxNode) -> bool {
    n.parent().and_then(ast::IfExpr::cast).is_some_and(|outer| {
        matches!(
            outer.else_branch(),
            Some(ast::ElseBranch::IfExpr(ref inner)) if inner.syntax() == n
        )
    })
}

/// Returns `true` when `pat` binds `ident` as an identifier pattern anywhere within it.
pub(crate) fn pat_introduces_ident(pat: &SyntaxNode, ident: &str) -> bool {
    pat.descendants()
        .filter(|n| n.kind() == SyntaxKind::IDENT_PAT)
        .any(|ip| {
            ast::IdentPat::cast(ip)
                .and_then(|p| p.name())
                .and_then(|nm| nm.ident_token())
                .is_some_and(|t| strip_raw_ident(t.text()) == ident)
        })
}

/// Adapts a predicate passed to `Option::<&T>::is_some_and(pred)` so it compiles with
/// `Vec::pop_if` / `Option::take_if` (which pass `&mut T` rather than `&T`):
/// - Rejects `|&x|` (ref-pattern cannot match `&mut T`) and explicit `|x: &T|` annotations.
/// - Wraps bare function paths (`String::is_empty`) in `|x| f(x)` so `&mut T` auto-derefs to `&T`.
pub(crate) fn adapt_ref_pred_for_mut_ref(pred: &SyntaxNode) -> Option<String> {
    let p = ast_utils::peel_parens(pred);
    if let Some(cl) = ast::ClosureExpr::cast(p.clone()) {
        let param_list = cl.param_list()?;
        let mut params = param_list.params();
        let only = params.next()?;
        if params.next().is_some() {
            return None;
        }
        let pat = only.pat()?;
        if matches!(pat, ast::Pat::RefPat(_)) {
            return None;
        }
        if let Some(ty) = only.ty() {
            let ty_txt: String = ty
                .syntax()
                .text()
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if !ty_txt.starts_with("&mut") {
                return None;
            }
        }
        return Some(pred.text().to_string());
    }
    if p.kind() == SyntaxKind::PATH_EXPR {
        let param = ["x", "v", "item"]
            .into_iter()
            .find(|&cand| !ast_utils::mentions_ident(&p, cand))?;
        return Some(format!("|{param}| {}({param})", p.text()));
    }
    None
}

/// Returns `true` when `path` refers to `Result::{variant}` (`Ok`/`Err`, `Result::Ok`/`Err`, or
/// `core`/`std::result::Result::...`) without shadowing in the current lexical scope.
pub(crate) fn is_result_variant_path(path: &SyntaxNode, variant: &str, ctx: &RuleCtx<'_>) -> bool {
    if ast_utils::path_eq_segments(path, &[variant]) {
        return ctx.is_unshadowed_prelude(variant, path) != Tri::No;
    }
    if ast_utils::path_eq_segments(path, &["Result", variant]) {
        return ctx.is_unshadowed_prelude("Result", path) != Tri::No;
    }
    ast_utils::path_eq_segments(path, &["core", "result", "Result", variant])
        || ast_utils::path_eq_segments(path, &["std", "result", "Result", variant])
}

/// Looks up an executable `RuleSpec` by its canonical kebab-case rule ID.
pub fn find_rule_spec(id: &str) -> Option<&'static RuleSpec> {
    all_rule_specs().iter().copied().find(|spec| spec.id == id)
}

/// Internal test-only panicking rule spec used by integration tests to verify `catch_unwind` isolation.
pub const TEST_PANIC_RULE_ID: &str = "internal-test-panic";

pub(crate) const TEST_PANIC_RULE_SPEC: RuleSpec = RuleSpec {
    id: TEST_PANIC_RULE_ID,
    root_kinds: &[SyntaxKind::FN],
    filter: DetectorFilter::UNFILTERED,
    check: |_node, _ctx| {
        panic!("intentional test panic inside worker catch_unwind verification");
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::CatalogBundle;
    use crate::engine::scan_file_default;
    use crate::inventory::RustMinorVersion;

    #[test]
    fn cfg_boolean_literals_matches_all_and_any() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "cfg-boolean-literals")
            .expect("cfg-boolean-literals rule exists");
        let src = "#[cfg(all())]\npub fn a() {}\n#[cfg(any())]\npub fn b() {}\n#[cfg(/* keep */ any())]\npub fn c() {}\n";
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
        assert_eq!(out.findings.len(), 3, "findings: {:?}", out.findings);
        assert_eq!(
            out.findings[0].suggested_replacement.as_deref(),
            Some("#[cfg(true)]")
        );
        assert_eq!(
            out.findings[0].applicability,
            Some(crate::rule::Applicability::MachineApplicable),
            "clean #[cfg(all())] must be MachineApplicable, not HasPlaceholders"
        );
        assert_eq!(
            out.findings[1].suggested_replacement.as_deref(),
            Some("#[cfg(false)]")
        );
        assert_eq!(
            out.findings[1].applicability,
            Some(crate::rule::Applicability::MachineApplicable),
            "clean #[cfg(any())] must be MachineApplicable, not HasPlaceholders"
        );
        assert_eq!(
            out.findings[2].suggested_replacement.as_deref(),
            Some("#[cfg(false)]")
        );
        assert_eq!(
            out.findings[2].applicability,
            Some(crate::rule::Applicability::MaybeIncorrect),
            "comment inside #[cfg(/* keep */ any())] must downgrade to MaybeIncorrect"
        );
    }

    #[test]
    fn nested_macro_fragments_use_relative_slice_without_panicking() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let src = r#"
use std::collections::BTreeMap;
pub fn demo(map: &BTreeMap<u32, Vec<&str>>) {
    let key = 1u32;
    let g = "const_foo";
    let _stripped = g.strip_prefix("const_").unwrap_or(g);
    assert_eq!(map[&key], vec!["INTEGER_SIGN_CAST", "INT_MIDPOINT"]);
}
"#;
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        assert!(out.findings.iter().any(|f| f.rule_id == "trim-affix"));
    }

    #[test]
    fn supersedes_resolves_task_ready_over_let_else_and_local_key_over_cell_update() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let poll_src = r#"
use core::task::Poll;
pub fn poll_step(res: Poll<u32>) -> Poll<u32> {
    let val = match res {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(val) => val,
    };
    Poll::Ready(val + 1)
}
"#;
        let poll_out = scan_file_default(poll_src, &fc, &cat.ast_rules);
        let poll_ids: Vec<&str> = poll_out
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(
            poll_ids,
            vec!["task-ready"],
            "task-ready must supersede let-else on `let x = match ... {{ Poll::Pending => return Poll::Pending, Poll::Ready(x) => x }}`"
        );

        let tls_src = r#"
use std::cell::Cell;
fn inc(x: usize) -> usize { x + 1 }
thread_local! { static COUNT: Cell<usize> = const { Cell::new(0) }; }
pub fn bump() {
    COUNT.with(|c| c.set(inc(c.get())));
}
"#;
        let tls_out = scan_file_default(tls_src, &fc, &cat.ast_rules);
        let tls_ids: Vec<&str> = tls_out
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert_eq!(
            tls_ids,
            vec!["local-key-cell-update"],
            "local-key-cell-update must supersede inner cell-update"
        );
    }

    #[test]
    fn edition_gates_protect_c_str_literals_and_async_guidelines() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "c-str-literals")
            .expect("c-str-literals rule exists");
        let src = r#"
use core::ffi::CStr;
pub fn f() -> &'static CStr {
    CStr::from_bytes_with_nul(b"hello\0").unwrap()
}
"#;
        for (ed, expected_hits) in [
            (RustEdition::Edition2015, 0usize),
            (RustEdition::Edition2018, 0usize),
            (RustEdition::Edition2021, 1usize),
            (RustEdition::Edition2024, 1usize),
        ] {
            let fc = FileContext::default_for_tests(RustMinorVersion::new(1, 100), ed);
            let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
            assert_eq!(
                out.findings.len(),
                expected_hits,
                "c-str-literals edition gate mismatch for edition {ed}: {:?}",
                out.findings
            );
        }

        let ed2018_rows = crate::guidelines::list_guidelines(
            cat,
            &crate::guidelines::GuidelinesFilter {
                msrv: Some(RustMinorVersion::new(1, 100)),
                edition: Some(RustEdition::Edition2018),
                ..Default::default()
            },
        );
        assert!(
            !ed2018_rows.iter().any(|r| r.id == "c-str-literals"),
            "c-str-literals must be excluded for edition 2018 guidelines"
        );
        assert!(
            ed2018_rows.iter().any(|r| r.id == "async-fn-in-trait"),
            "async-fn-in-trait must be included for edition 2018 guidelines"
        );

        let ed2015_rows = crate::guidelines::list_guidelines(
            cat,
            &crate::guidelines::GuidelinesFilter {
                msrv: Some(RustMinorVersion::new(1, 100)),
                edition: Some(RustEdition::Edition2015),
                ..Default::default()
            },
        );
        assert!(
            !ed2015_rows
                .iter()
                .any(|r| matches!(r.id.as_str(), "async-fn-in-trait" | "async-closure")),
            "async guidelines must be excluded for edition 2015"
        );
    }

    #[test]
    fn std_lazy_lock_oncelock_positive_and_negative_edge_cases() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "std-lazy-lock")
            .expect("std-lazy-lock rule exists");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2024);

        let src = r#"
use std::sync::OnceLock;

static GOOD_MOD: OnceLock<String> = OnceLock::new();
pub fn read_good() -> &'static str {
    GOOD_MOD.get_or_init(|| String::from("ok")).as_str()
}

pub fn read_good_local() -> &'static str {
    static GOOD_LOCAL: OnceLock<String> = OnceLock::new();
    GOOD_LOCAL.get_or_init(String::new).as_str()
}

pub struct S {
    tag: &'static str,
}
impl S {
    pub fn bad_self(&self) -> &'static str {
        static BAD_SELF: OnceLock<String> = OnceLock::new();
        BAD_SELF.get_or_init(|| self.tag.to_string()).as_str()
    }
}

pub fn bad_fmt_capture(label: &str) -> &'static str {
    static BAD_FMT: OnceLock<String> = OnceLock::new();
    BAD_FMT.get_or_init(|| format!("prefix-{label}")).as_str()
}

pub fn bad_macro_capture(x: usize) -> &'static str {
    static BAD_MACRO: OnceLock<String> = OnceLock::new();
    BAD_MACRO.get_or_init(|| vec![x].len().to_string()).as_str()
}

static BAD_FALLIBLE: OnceLock<String> = OnceLock::new();
pub fn read_fallible() -> Result<&'static String, ()> {
    BAD_FALLIBLE.get_or_try_init(|| Ok(String::new()))
}
"#;
        let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
        let lines: Vec<usize> = out.findings.iter().map(|f| f.start.line).collect();
        assert_eq!(
            lines,
            vec![4, 10],
            "expected hits only on GOOD_MOD (line 4) and GOOD_LOCAL (line 10), got: {:?}",
            out.findings
        );
        assert!(
            out.findings
                .iter()
                .all(|f| f.suggested_replacement.is_none()),
            "OnceLock -> LazyLock must remain diagnostic-only"
        );
    }

    #[test]
    fn std_lazy_lock_rejects_shadowing_generics_out_of_line_mod_and_qualified_refs() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "std-lazy-lock")
            .expect("std-lazy-lock rule exists");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2024);

        // Out-of-line child module may access private module static via `super::X`.
        let out_of_line_src = r#"
use std::sync::OnceLock;
mod child;
static MOD_LOCK: OnceLock<u32> = OnceLock::new();
pub fn read() -> &'static u32 {
    MOD_LOCK.get_or_init(|| 1)
}
"#;
        let out1 = scan_file_default(out_of_line_src, &fc, std::slice::from_ref(rule));
        assert!(
            out1.findings.is_empty(),
            "out-of-line child module must prevent module-level OnceLock hit: {:?}",
            out1.findings
        );

        // Shadowing, block leaks, qualified `super::X`, nested static shadowing, struct shorthand, and generics.
        let src = r#"
use std::sync::OnceLock;

static QUAL_X: OnceLock<u32> = OnceLock::new();
mod sub {
    pub fn init() {
        let _ = super::QUAL_X.set(42);
    }
}
pub fn use_qual() -> &'static u32 {
    QUAL_X.get_or_init(|| 1)
}

static OUTER_SHADOWED: OnceLock<u32> = OnceLock::new();
pub fn inner_shadows_outer() -> &'static u32 {
    static OUTER_SHADOWED: OnceLock<u32> = OnceLock::new();
    OUTER_SHADOWED.get_or_init(|| 9)
}

pub struct Pair { x: u32 }

pub fn bad_captures<T: Default, const N: usize>(x: u32) -> u32 {
    static SELF_SHADOW: OnceLock<u32> = OnceLock::new();
    let a = *SELF_SHADOW.get_or_init(|| {
        let x = x + 1;
        x
    });
    static BLOCK_LEAK: OnceLock<u32> = OnceLock::new();
    let b = *BLOCK_LEAK.get_or_init(|| {
        {
            let x = 1;
            let _ = x;
        }
        x
    });
    static SHORTHAND: OnceLock<Pair> = OnceLock::new();
    let c = SHORTHAND.get_or_init(|| Pair { x }).x;
    static GEN_TYPE: OnceLock<usize> = OnceLock::new();
    let d = *GEN_TYPE.get_or_init(|| core::mem::size_of::<T>());
    static GEN_CONST: OnceLock<usize> = OnceLock::new();
    let e = *GEN_CONST.get_or_init(|| N + 1);
    static GEN_FN_PATH: OnceLock<usize> = OnceLock::new();
    let f = *GEN_FN_PATH.get_or_init(core::mem::size_of::<T>);
    a + b + c + d as u32 + e as u32 + f as u32
}

pub struct Gen<T>(core::marker::PhantomData<T>);
impl<T> Gen<T> {
    pub fn bad_self_ty() -> usize {
        static GEN_SELF: OnceLock<usize> = OnceLock::new();
        *GEN_SELF.get_or_init(|| core::mem::size_of::<Self>())
    }
}
"#;
        let out2 = scan_file_default(src, &fc, std::slice::from_ref(rule));
        let lines: Vec<usize> = out2.findings.iter().map(|f| f.start.line).collect();
        assert_eq!(
            lines,
            vec![16],
            "only the inner `static OUTER_SHADOWED` on line 16 should fire, got: {:?}",
            out2.findings
        );
    }

    #[test]
    fn outer_attributes_are_preserved_by_trim_affix_result_flatten_and_task_ready() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rules: Vec<_> = cat
            .ast_rules
            .iter()
            .filter(|r| matches!(r.id(), "trim-affix" | "result-flatten" | "task-ready"))
            .cloned()
            .collect();
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let src = r#"
use core::task::Poll;

pub fn f<'a>(s: &'a str, r: Result<Result<i32, &'a str>, &'a str>, p: Poll<i32>) -> Poll<(&'a str, Result<i32, &'a str>, i32)> {
    let a = #[allow(clippy::manual_strip)]
    if let Some(rest) = s.strip_prefix("a") { rest } else { s };
    let b = #[allow(clippy::redundant_pattern_matching)]
    match r { Ok(inner) => inner, Err(e) => Err(e) };
    let c = #[allow(clippy::manual_async_fn)]
    match p { Poll::Ready(v) => v, Poll::Pending => return Poll::Pending };
    Poll::Ready((a, b, c))
}
"#;
        let out = scan_file_default(src, &fc, &rules);
        assert_eq!(out.findings.len(), 3, "got: {:?}", out.findings);
        for f in &out.findings {
            let matched = &src[f.byte_range.clone()];
            assert!(
                !matched.contains("#[allow"),
                "rule `{}` clobbered outer attribute in span: {matched:?}",
                f.rule_id
            );
        }
    }

    #[test]
    fn std_lazy_lock_rejects_nongeneric_impl_self_record_expr_owner_shadow_and_local_items() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rule = cat
            .ast_rules
            .iter()
            .find(|r| r.id() == "std-lazy-lock")
            .expect("std-lazy-lock rule exists");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let src = r#"
use std::sync::OnceLock;

pub struct Plain {
    pub x: i32,
}

impl Plain {
    fn make() -> i32 { 1 }

    pub fn bad_self_record() -> &'static Self {
        static S1: OnceLock<Plain> = OnceLock::new();
        S1.get_or_init(|| Self { x: 1 })
    }

    pub fn bad_self_assoc_fn() -> &'static i32 {
        static S2: OnceLock<i32> = OnceLock::new();
        S2.get_or_init(|| Self::make())
    }

    pub fn ok_nested_impl_self() -> &'static i32 {
        static OK_NESTED: OnceLock<i32> = OnceLock::new();
        OK_NESTED.get_or_init(|| {
            struct Inner(i32);
            impl Inner {
                fn v() -> Self { Self(1) }
            }
            Inner::v().0
        })
    }
}

pub fn bad_owner_scope_let_shadow(other: &OnceLock<i32>) -> i32 {
    static S3: OnceLock<i32> = OnceLock::new();
    #[allow(non_snake_case)]
    let S3 = other;
    *S3.get_or_init(|| 1)
}

static S4: OnceLock<i32> = OnceLock::new();
#[allow(non_snake_case)]
pub fn bad_param_shadow(S4: &OnceLock<i32>) -> i32 {
    *S4.get_or_init(|| 1)
}

static S5: OnceLock<i32> = OnceLock::new();
pub fn bad_local_fn_item() -> i32 {
    fn local_make() -> i32 { 42 }
    *S5.get_or_init(|| local_make())
}

static S6: OnceLock<i32> = OnceLock::new();
pub fn bad_local_struct_item() -> i32 {
    struct LocalHelper;
    impl LocalHelper {
        fn val() -> i32 { 7 }
    }
    *S6.get_or_init(|| LocalHelper::val())
}
"#;
        let out = scan_file_default(src, &fc, std::slice::from_ref(rule));
        let matched_texts: Vec<&str> = out
            .findings
            .iter()
            .map(|f| &src[f.byte_range.clone()])
            .collect();
        assert_eq!(
            matched_texts.len(),
            1,
            "only OK_NESTED should fire; got: {matched_texts:?}"
        );
        assert!(
            matched_texts[0].contains("OK_NESTED"),
            "expected OK_NESTED, got: {:?}",
            matched_texts[0]
        );
    }

    #[test]
    fn iter_repeat_n_and_nonzero_rules_preserve_outer_attrs_comments_and_iterator_count() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let rules: Vec<_> = cat
            .ast_rules
            .iter()
            .filter(|r| {
                matches!(
                    r.id(),
                    "iter-repeat-n" | "nonzero-min-max" | "nonzero-const-block"
                )
            })
            .cloned()
            .collect();
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        let src = r#"
use std::num::NonZeroU32;

pub fn demo(v: u8, n: usize, it: std::slice::Iter<'_, u8>) {
    let _a = std::iter::repeat(
        v // trailing comment
    ).take(n);
    let _b = (0..it.count()).map(|_| v);
    let _c = #[allow(clippy::manual_repeat_n)]
        std::iter::repeat(1u8).take(n);
    let _d = #[allow(clippy::manual_repeat_n)]
        (0..n).map(|_| 1u8);
    let _e = #[allow(clippy::unwrap_used)]
        NonZeroU32::new(1).unwrap();
    let _f = #[allow(clippy::unwrap_used)]
        NonZeroU32::new(42).unwrap();
}
"#;
        let out = scan_file_default(src, &fc, &rules);
        // `_b` (`it.count()`) must NOT fire because `Iterator::count` consumes/mutates `it`.
        assert_eq!(
            out.findings.len(),
            5,
            "expected 5 findings (_a, _c, _d, _e, _f), got: {:?}",
            out.findings
        );
        assert_eq!(
            out.findings[0].suggested_replacement.as_deref(),
            Some("std::iter::repeat_n(v, n)")
        );
        assert_eq!(
            out.findings[0].applicability,
            Some(crate::rule::Applicability::MaybeIncorrect),
            "trailing comment inside repeat(...) must downgrade to MaybeIncorrect"
        );
        for f in &out.findings[1..] {
            let matched = &src[f.byte_range.clone()];
            assert!(
                !matched.contains("#[allow"),
                "rule `{}` clobbered outer attr: {matched:?}",
                f.rule_id
            );
            if let Some(repl) = &f.suggested_replacement {
                assert!(
                    !repl.contains("#[allow"),
                    "rule `{}` duplicated outer attr inside replacement: {repl:?}",
                    f.rule_id
                );
            }
        }
        assert_eq!(
            out.findings[4].suggested_replacement.as_deref(),
            Some("const { NonZeroU32::new(42).unwrap() }")
        );
    }

    #[test]
    fn has_dependency_gates_crate_extensions_and_nested_offset_of_msrv() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let src = r##"
use is_terminal::IsTerminal;
use std::io::stdout;

lazy_static::lazy_static! {
    static ref RE: u32 = 1;
}

pub struct Header {
    pub tag: u8,
    pub inner: Inner,
}
pub struct Inner {
    pub len: usize,
}

pub fn crate_calls(res: Result<i32, i32>, f: &std::fs::File) -> (bool, usize, &'static core::ffi::CStr) {
    assert_matches::assert_matches!(res, Ok(_));
    let term = is_terminal::IsTerminal::is_terminal(&stdout());
    let _ = fs2::FileExt::lock_exclusive(f);
    let _ = fd_lock::RwLock::new(f);
    let off = memoffset::offset_of!(Header, inner.len);
    let c = cstr::cstr!(r#"hi "there""#);
    let _ = stdout().is_terminal();
    (term, off, c)
}
"##;
        // Empty dependency set: none of the external-crate detectors may fire.
        let mut fc_none =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc_none.known_deps = Some(std::collections::BTreeSet::new());
        let out_none = scan_file_default(src, &fc_none, &cat.ast_rules);
        assert!(
            out_none.findings.is_empty(),
            "expected zero findings without declared crate deps, got: {:?}",
            out_none.findings
        );

        // With `memoffset` at MSRV 1.81: nested `inner.len` must stay silent until 1.82.
        let mut fc_181 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 81), RustEdition::Edition2024);
        fc_181.known_deps = Some(std::collections::BTreeSet::from(["memoffset".to_string()]));
        let out_181 = scan_file_default(src, &fc_181, &cat.ast_rules);
        assert!(
            !out_181
                .findings
                .iter()
                .any(|f| f.rule_id == "offset-of-macro"),
            "nested `offset_of!` must not fire below MSRV 1.82"
        );

        // Full dependencies at MSRV 1.100: every gated rule fires cleanly.
        let mut fc_all =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc_all.known_deps = Some(std::collections::BTreeSet::from([
            "lazy_static".to_string(),
            "is_terminal".to_string(),
            "cstr".to_string(),
            "assert_matches".to_string(),
            "fs2".to_string(),
            "fd_lock".to_string(),
            "memoffset".to_string(),
        ]));
        let out_all = scan_file_default(src, &fc_all, &cat.ast_rules);
        let ids: Vec<&str> = out_all
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        for expected in [
            "std-lazy-lock",
            "std-is-terminal",
            "c-str-literals",
            "assert-matches",
            "std-fs-file-lock",
            "offset-of-macro",
        ] {
            assert!(ids.contains(&expected), "missing `{expected}` in {ids:?}");
        }
        let cstr_finding = out_all
            .findings
            .iter()
            .find(|f| f.rule_id == "c-str-literals")
            .unwrap();
        assert_eq!(
            cstr_finding.suggested_replacement.as_deref(),
            Some("cr#\"hi \"there\"\"#")
        );
    }

    #[test]
    fn generic_nonzero_msrv_let_chains_drop_order_and_raw_ref_op_precedence() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");

        // 1. Generic `NonZero::<u32>` is gated on 1.79+ (silent at 1.78, fires at 1.79).
        let nz_src = r#"
use core::num::{NonZero, NonZeroU32};
pub fn f() -> (NonZeroU32, NonZero<u32>) {
    (NonZeroU32::new(1).unwrap(), NonZero::<u32>::new(1).unwrap())
}
"#;
        let fc_178 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 78), RustEdition::Edition2021);
        let out_178 = scan_file_default(nz_src, &fc_178, &cat.ast_rules);
        assert_eq!(out_178.findings.len(), 1);
        assert_eq!(
            out_178.findings[0].suggested_replacement.as_deref(),
            Some("NonZeroU32::MIN")
        );

        let fc_179 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 79), RustEdition::Edition2021);
        let out_179 = scan_file_default(nz_src, &fc_179, &cat.ast_rules);
        assert_eq!(out_179.findings.len(), 2);
        assert_eq!(
            out_179.findings[1].suggested_replacement.as_deref(),
            Some("NonZero::<u32>::MIN")
        );

        // 2. `let-chains` rejects lock guards in outer boolean cond and marks clean bool outer as MaybeIncorrect.
        let lc_src = r#"
use std::sync::Mutex;
pub fn lc(flag: bool, a: Option<i32>, mu: &Mutex<Option<i32>>) {
    if flag {
        if let Some(x) = a {
            let _ = x;
        }
    }
    if mu.lock().unwrap().is_some() {
        if let Ok(g) = mu.try_lock() {
            let _ = *g;
        }
    }
}
"#;
        let fc_lc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 88), RustEdition::Edition2024);
        let out_lc = scan_file_default(lc_src, &fc_lc, &cat.ast_rules);
        assert_eq!(
            out_lc.findings.len(),
            1,
            "expected only safe `flag` let-chain: {:?}",
            out_lc.findings
        );
        assert_eq!(out_lc.findings[0].rule_id, "let-chains");
        assert_eq!(
            out_lc.findings[0].applicability,
            Some(crate::rule::Applicability::MaybeIncorrect)
        );
        assert!(
            out_lc.findings[0]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("drop order"))
        );

        // 3. `raw-ref-op` parenthesizes postfix receivers and works in `const fn`.
        let raw_src = r#"
use core::ptr::addr_of;
pub const fn p(x: &u32) -> *const i32 {
    addr_of!(*x).cast::<i32>()
}
"#;
        let fc_182 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 82), RustEdition::Edition2021);
        let out_raw = scan_file_default(raw_src, &fc_182, &cat.ast_rules);
        assert_eq!(out_raw.findings.len(), 1);
        assert_eq!(out_raw.findings[0].rule_id, "raw-ref-op");
        assert_eq!(
            out_raw.findings[0].suggested_replacement.as_deref(),
            Some("(&raw const *x)")
        );
    }
}
