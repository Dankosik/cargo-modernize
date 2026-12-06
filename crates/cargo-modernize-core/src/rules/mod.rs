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
#[cfg(test)]
mod tests;

use crate::context::{FileContext, NodeEffectiveContext, TargetKind};
use crate::engine::CoordMapper;
use crate::preds::{
    PredEvalContext, Tri, eval_resolves_to_node, extract_binding_ident_str, same_pure_expr,
};
use crate::reexports::ReexportsTable;
use crate::rule::VerifiedBy;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, extract_path_segments, lookup_prelude_item,
    summarize_source_file_scopes,
};
use crate::sugg::{self, ReplacementKind};
use crate::syntax_adapter::ast::HasLoopBody;
use crate::syntax_adapter::ast::HasName;
use crate::syntax_adapter::{
    AstNode, RustEdition, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, green_masks,
    strip_raw_ident,
};
use rustc_hash::FxHashMap;
use std::cell::OnceCell;
use std::sync::{Arc, OnceLock};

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

const MSRV_ATTR_FLAG: u16 = 0x8000;
const BIT_INDEX_MASK: u16 = 0x7FFF;
const NO_FILTER_BIT: u16 = 0x7FFF;

/// L1-prefiltered lookup table mapping every identifier needle declared in any `RuleSpec`'s
/// `DetectorFilter` (plus `"rustversion"` and `"msrv"`) to a dense bit index (`0..512`).
///
/// The two 1 KiB `(first_byte -> len_mask)` and `(last_byte -> len_mask)` tables reject ~85–90%
/// of identifiers in 2 L1 loads before ever hashing into `map`.
pub(crate) struct CompiledIdentTable {
    first_byte_len_mask: [u64; 128],
    last_byte_len_mask: [u64; 128],
    map: FxHashMap<&'static str, u16>,
    #[cfg(test)]
    filter_ident_count: usize,
}

impl CompiledIdentTable {
    fn register_mask(
        first_byte_len_mask: &mut [u64; 128],
        last_byte_len_mask: &mut [u64; 128],
        id: &str,
    ) {
        let b = id.as_bytes();
        let len = b.len();
        debug_assert!(
            len > 0 && len < 64 && b[0] < 128 && b[len - 1] < 128,
            "filter ident `{id}` must be non-empty ASCII < 64 bytes"
        );
        if len > 0 && len < 64 && b[0] < 128 && b[len - 1] < 128 {
            let bit = 1u64 << len;
            first_byte_len_mask[b[0] as usize] |= bit;
            last_byte_len_mask[b[len - 1] as usize] |= bit;
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.filter_ident_count
    }

    #[inline]
    pub(crate) fn get(&self, ident: &str) -> Option<u16> {
        let b = ident.as_bytes();
        let len = b.len();
        if len == 0 || len >= 64 {
            return None;
        }
        let b0 = b[0] as usize;
        let bl = b[len - 1] as usize;
        let len_bit = 1u64 << len;
        if b0 >= 128
            || bl >= 128
            || (self.first_byte_len_mask[b0] & len_bit) == 0
            || (self.last_byte_len_mask[bl] & len_bit) == 0
        {
            return None;
        }
        let entry = *self.map.get(ident)?;
        let bit = entry & BIT_INDEX_MASK;
        (bit < 512).then_some(bit)
    }

    #[inline]
    pub(crate) fn record_ident(
        &self,
        ident: &str,
        ident_bits: &mut [u64; 8],
        has_msrv_attr_ident: &mut bool,
    ) {
        let b = ident.as_bytes();
        let len = b.len();
        if len == 0 || len >= 64 {
            return;
        }
        let b0 = b[0] as usize;
        let bl = b[len - 1] as usize;
        let len_bit = 1u64 << len;
        if b0 >= 128
            || bl >= 128
            || (self.first_byte_len_mask[b0] & len_bit) == 0
            || (self.last_byte_len_mask[bl] & len_bit) == 0
        {
            return;
        }
        if let Some(&entry) = self.map.get(ident) {
            if (entry & MSRV_ATTR_FLAG) != 0 {
                *has_msrv_attr_ident = true;
            }
            let bit = (entry & BIT_INDEX_MASK) as usize;
            if bit < 512 {
                ident_bits[bit / 64] |= 1u64 << (bit % 64);
            }
        }
    }
}

/// Static lookup mapping every identifier needle declared in any `RuleSpec`'s `DetectorFilter`
/// to a dense bit index (`0..512`), enabling zero-`String`-allocation file prefiltering.
pub(crate) fn filter_ident_table() -> &'static CompiledIdentTable {
    static TABLE: OnceLock<CompiledIdentTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut first_byte_len_mask = [0u64; 128];
        let mut last_byte_len_mask = [0u64; 128];
        let mut map: FxHashMap<&'static str, u16> = FxHashMap::default();
        let mut next: u16 = 0;
        for spec in all_rule_specs() {
            for &id in spec
                .filter
                .required_all_idents
                .iter()
                .chain(spec.filter.required_any_ident.iter())
            {
                if !map.contains_key(id) {
                    debug_assert!(
                        (next as usize) < 512,
                        "filter_ident_table exceeded 512 distinct idents; widen ident_bits"
                    );
                    CompiledIdentTable::register_mask(
                        &mut first_byte_len_mask,
                        &mut last_byte_len_mask,
                        id,
                    );
                    map.insert(id, next);
                    next = next.saturating_add(1);
                }
            }
        }
        // Extra structural prefilter idents queried via `FileTokenSummary::has_filter_ident`.
        let extra_ident = "matches";
        if !map.contains_key(extra_ident) {
            debug_assert!(
                (next as usize) < 512,
                "filter_ident_table exceeded 512 distinct idents; widen ident_bits"
            );
            CompiledIdentTable::register_mask(
                &mut first_byte_len_mask,
                &mut last_byte_len_mask,
                extra_ident,
            );
            map.insert(extra_ident, next);
            #[cfg(test)]
            {
                next = next.saturating_add(1);
            }
        }
        #[cfg(test)]
        let filter_ident_count = next as usize;
        for &msrv_ident in &["rustversion", "msrv"] {
            CompiledIdentTable::register_mask(
                &mut first_byte_len_mask,
                &mut last_byte_len_mask,
                msrv_ident,
            );
            map.entry(msrv_ident)
                .and_modify(|v| *v |= MSRV_ATTR_FLAG)
                .or_insert(NO_FILTER_BIT | MSRV_ATTR_FLAG);
        }
        CompiledIdentTable {
            first_byte_len_mask,
            last_byte_len_mask,
            map,
            #[cfg(test)]
            filter_ident_count,
        }
    })
}

/// Precompiled bitmask form of `DetectorFilter` so per-file `DispatchTable` construction runs
/// with pure bitwise `&` checks and zero string hash lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompiledDetectorFilter {
    required_tokens_mask: [u64; 8],
    required_all_ident_bits: [u64; 8],
    required_any_ident_bits: [u64; 8],
    has_any_ident: bool,
    any_ident_unmapped: bool,
    required_target_kind: Option<TargetKind>,
}

impl CompiledDetectorFilter {
    pub(crate) fn compile(filter: &DetectorFilter) -> Self {
        let mut required_tokens_mask = [0u64; 8];
        for &tk in filter.required_tokens {
            let idx = tk as usize;
            if idx < 512 {
                required_tokens_mask[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        let table = filter_ident_table();
        let mut required_all_ident_bits = [0u64; 8];
        for &id in filter.required_all_idents {
            if let Some(bit) = table.get(id) {
                let b = bit as usize;
                if b < 512 {
                    required_all_ident_bits[b / 64] |= 1u64 << (b % 64);
                }
            }
        }
        let mut required_any_ident_bits = [0u64; 8];
        let mut any_ident_unmapped = false;
        for &id in filter.required_any_ident {
            match table.get(id) {
                Some(bit) if (bit as usize) < 512 => {
                    let b = bit as usize;
                    required_any_ident_bits[b / 64] |= 1u64 << (b % 64);
                }
                _ => any_ident_unmapped = true,
            }
        }
        Self {
            required_tokens_mask,
            required_all_ident_bits,
            required_any_ident_bits,
            has_any_ident: !filter.required_any_ident.is_empty(),
            any_ident_unmapped,
            required_target_kind: filter.required_target_kind,
        }
    }

    #[inline]
    pub(crate) fn passes_bits(
        &self,
        token_kinds: &[u64; 8],
        ident_bits: &[u64; 8],
        target_kind: TargetKind,
    ) -> bool {
        if let Some(req_tk) = self.required_target_kind
            && target_kind != req_tk
        {
            return false;
        }
        for (&tk, &m) in token_kinds.iter().zip(self.required_tokens_mask.iter()) {
            if (tk & m) != m {
                return false;
            }
        }
        for (&ib, &m) in ident_bits.iter().zip(self.required_all_ident_bits.iter()) {
            if (ib & m) != m {
                return false;
            }
        }
        if self.has_any_ident && !self.any_ident_unmapped {
            let mut any_hit = 0u64;
            for (&ib, &m) in ident_bits.iter().zip(self.required_any_ident_bits.iter()) {
                any_hit |= ib & m;
            }
            if any_hit == 0 {
                return false;
            }
        }
        true
    }
}

/// Static macro-name dispatch policy for a `MACRO_CALL` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacroNames {
    Wildcard,
    Static(&'static [&'static str]),
    AssertMatches,
}

/// Optional narrow green-tree structural gate for specialized `RuleSpec`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KindGreenGate {
    None,
    LetElse,
    PtrFromRef,
    IfLetGuard,
    CStrBlock,
    NonZeroTry,
    CoreFfiPath,
    IterRepeatN,
    Inspect,
}

/// Declarative per-rule dispatch and green-prefilter hints attached directly to each `RuleSpec`.
#[derive(Clone, Copy)]
pub(crate) struct DispatchHints {
    pub(crate) method_names: &'static [&'static str],
    pub(crate) call_names: &'static [&'static str],
    pub(crate) macro_names: MacroNames,
    pub(crate) attr_mask: u8,
    pub(crate) bin_expr_mask: u8,
    pub(crate) stmt_list_mask: u8,
    pub(crate) if_expr_mask: u8,
    pub(crate) kind_gate: KindGreenGate,
    pub(crate) dep_gate: Option<fn(SyntaxKind, &FileContext, bool) -> bool>,
}

impl std::fmt::Debug for DispatchHints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DispatchHints")
            .field("method_names", &self.method_names)
            .field("call_names", &self.call_names)
            .field("macro_names", &self.macro_names)
            .field("attr_mask", &self.attr_mask)
            .field("bin_expr_mask", &self.bin_expr_mask)
            .field("stmt_list_mask", &self.stmt_list_mask)
            .field("if_expr_mask", &self.if_expr_mask)
            .field("kind_gate", &self.kind_gate)
            .field("has_dep_gate", &self.dep_gate.is_some())
            .finish()
    }
}

impl DispatchHints {
    pub(crate) const DEFAULT: Self = Self {
        method_names: &[],
        call_names: &[],
        macro_names: MacroNames::Wildcard,
        attr_mask: green_masks::WILDCARD,
        bin_expr_mask: green_masks::WILDCARD,
        stmt_list_mask: green_masks::WILDCARD,
        if_expr_mask: green_masks::WILDCARD,
        kind_gate: KindGreenGate::None,
        dep_gate: None,
    };

    #[inline]
    pub(crate) fn macro_names_for_file(&self, file_ctx: &FileContext) -> &'static [&'static str] {
        match self.macro_names {
            MacroNames::Wildcard => &[],
            MacroNames::Static(names) => names,
            MacroNames::AssertMatches => {
                if !file_ctx.has_dependency_anywhere("assert_matches") {
                    &["assert", "debug_assert"]
                } else {
                    &[]
                }
            }
        }
    }

    #[inline]
    pub(crate) fn eligible_for_file(
        &self,
        kind: SyntaxKind,
        file_ctx: &FileContext,
        has_matches_ident: bool,
    ) -> bool {
        self.dep_gate
            .is_none_or(|gate| gate(kind, file_ctx, has_matches_ident))
    }

    /// Mathematically necessary extra node kinds (beyond `rk` itself) that must exist in a parsed
    /// AST for `(self, rk)` to match. Used ONLY when scanning a tree whose full `node_kinds` bitset
    /// was recorded (never for macro fragments whose tokens sit unparsed inside `TOKEN_TREE`).
    #[inline]
    pub(crate) fn extra_required_node_kinds(&self, rk: SyntaxKind) -> &'static [SyntaxKind] {
        match rk {
            SyntaxKind::LET_STMT if self.kind_gate == KindGreenGate::LetElse => {
                &[SyntaxKind::MATCH_EXPR]
            }
            SyntaxKind::CAST_EXPR if self.kind_gate == KindGreenGate::PtrFromRef => {
                &[SyntaxKind::REF_EXPR, SyntaxKind::PTR_TYPE]
            }
            SyntaxKind::MATCH_ARM if self.kind_gate == KindGreenGate::IfLetGuard => {
                &[SyntaxKind::LET_EXPR, SyntaxKind::IF_EXPR]
            }
            SyntaxKind::IF_EXPR => match self.if_expr_mask {
                green_masks::IF_LET_CHAINS => &[SyntaxKind::LET_EXPR],
                green_masks::IF_TRIM_AFFIX => &[SyntaxKind::LET_EXPR, SyntaxKind::METHOD_CALL_EXPR],
                green_masks::IF_CONDITIONAL_POP_OR_TAKE => &[SyntaxKind::METHOD_CALL_EXPR],
                green_masks::IF_INT_LOWEST_HIGHEST_ONE => &[SyntaxKind::BIN_EXPR],
                _ => &[],
            },
            SyntaxKind::WHILE_EXPR if self.if_expr_mask == green_masks::IF_LET_CHAINS => &[
                SyntaxKind::LET_EXPR,
                SyntaxKind::IF_EXPR,
                SyntaxKind::BREAK_EXPR,
            ],
            SyntaxKind::BIN_EXPR => match self.bin_expr_mask {
                green_masks::BIN_BOOL_TOGGLE => &[SyntaxKind::PREFIX_EXPR],
                green_masks::BIN_PTR_ADDR_EQ => &[SyntaxKind::CAST_EXPR],
                green_masks::BIN_UINT_BIT_WIDTH => {
                    &[SyntaxKind::PATH_EXPR, SyntaxKind::METHOD_CALL_EXPR]
                }
                green_masks::BIN_STRIP_CIRCUMFIX => &[SyntaxKind::METHOD_CALL_EXPR],
                _ => &[],
            },
            SyntaxKind::STMT_LIST => match self.stmt_list_mask {
                green_masks::STMT_LIST_BOOL_OK_OR => {
                    &[SyntaxKind::IF_EXPR, SyntaxKind::RETURN_EXPR]
                }
                green_masks::STMT_LIST_IO_READ_TO_STRING => &[SyntaxKind::LET_STMT],
                green_masks::STMT_LIST_BUILD_HASHER_HASH_ONE => {
                    &[SyntaxKind::LET_STMT, SyntaxKind::METHOD_CALL_EXPR]
                }
                _ => &[],
            },
            SyntaxKind::BLOCK_EXPR if self.kind_gate == KindGreenGate::CStrBlock => {
                &[SyntaxKind::CALL_EXPR]
            }
            SyntaxKind::TRY_EXPR if self.kind_gate == KindGreenGate::NonZeroTry => {
                &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::CALL_EXPR]
            }
            _ => &[],
        }
    }
}

/// Returns the precompiled `CompiledDetectorFilter` for any static `RuleSpec` via an O(1)
/// pointer-keyed `FxHashMap` initialized once per process (falling back to on-the-fly compile
/// for synthetic test rules not registered in `all_rule_specs()`).
#[inline]
pub(crate) fn compiled_detector_filter(spec: &'static RuleSpec) -> CompiledDetectorFilter {
    static MAP: OnceLock<FxHashMap<usize, CompiledDetectorFilter>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let specs = all_rule_specs();
        let mut m = FxHashMap::with_capacity_and_hasher(specs.len() + 1, Default::default());
        for &sp in specs {
            m.insert(
                std::ptr::from_ref(sp) as usize,
                CompiledDetectorFilter::compile(&sp.filter),
            );
        }
        m.insert(
            std::ptr::from_ref(&TEST_PANIC_RULE_SPEC) as usize,
            CompiledDetectorFilter::compile(&TEST_PANIC_RULE_SPEC.filter),
        );
        m
    });
    map.get(&(std::ptr::from_ref(spec) as usize))
        .copied()
        .unwrap_or_else(|| CompiledDetectorFilter::compile(&spec.filter))
}

/// Lazily initialized `ModuleScopeSummary` for the currently scanned file/doctest tree.
/// Pre-seeded from `WorkspaceScopeCache` when available (zero re-walk) and only summarized from
/// `root` on demand when a rule actually queries scope/prelude resolution.
pub(crate) struct LazyFileScope<'a> {
    cell: OnceCell<Arc<ModuleScopeSummary>>,
    root: &'a SyntaxNode,
    display_path: &'a str,
    has_external_parent: bool,
}

impl<'a> LazyFileScope<'a> {
    pub(crate) fn new(
        root: &'a SyntaxNode,
        display_path: &'a str,
        has_external_parent: bool,
        precomputed: Option<Arc<ModuleScopeSummary>>,
    ) -> Self {
        let cell = OnceCell::new();
        if let Some(scope) = precomputed {
            let _ = cell.set(scope);
        }
        Self {
            cell,
            root,
            display_path,
            has_external_parent,
        }
    }

    pub(crate) fn ready(root: &'a SyntaxNode, scope: Arc<ModuleScopeSummary>) -> Self {
        let cell = OnceCell::new();
        let _ = cell.set(scope);
        Self {
            cell,
            root,
            display_path: "",
            has_external_parent: false,
        }
    }

    #[inline]
    pub(crate) fn get(&self) -> &Arc<ModuleScopeSummary> {
        self.cell.get_or_init(|| {
            let ext_parent_key = self
                .has_external_parent
                .then(|| self.display_path.to_string());
            summarize_source_file_scopes(self.root, self.display_path, ext_parent_key)
        })
    }

    pub(crate) fn into_inner(self) -> Option<Arc<ModuleScopeSummary>> {
        self.cell.into_inner()
    }
}

/// Static specification of an executable Rust CST rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleSpec {
    pub id: &'static str,
    pub(crate) root_kinds: &'static [SyntaxKind],
    pub(crate) filter: DetectorFilter,
    pub(crate) dispatch: DispatchHints,
    pub(crate) check: fn(&SyntaxNode, &mut RuleCtx<'_>),
}

/// Imported identifier whose usage is removed by a replacement (for file-level collective
/// `unused_imports` analysis across multiple findings and macro fragments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemovedImportUse {
    pub(crate) ident: String,
    pub(crate) require_path_qualifier: bool,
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
    /// Leading imported identifier(s) removed by this replacement (checked collectively per file).
    pub removed_import_uses: Vec<RemovedImportUse>,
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

    pub(crate) fn downgrade_if(self, cond: bool, note: &'static str) -> Self {
        if cond {
            self.downgrade_to_check(note)
        } else {
            self
        }
    }

    pub(crate) fn downgrade_with_notes(self, notes: &[String], verified_by: VerifiedBy) -> Self {
        if notes.is_empty() {
            self
        } else {
            self.downgrade_to_check(notes.join("; "))
                .verified_by(verified_by)
        }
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

    pub(crate) fn removes_import(
        self,
        ident: impl Into<String>,
        require_path_qualifier: bool,
    ) -> Self {
        let ident = ident.into();
        if !self
            .emission
            .removed_import_uses
            .iter()
            .any(|r| r.ident == ident && r.require_path_qualifier == require_path_qualifier)
        {
            self.emission.removed_import_uses.push(RemovedImportUse {
                ident,
                require_path_qualifier,
            });
        }
        self
    }
}

/// Semantic, scope, and emission context passed to every Rust CST rule function.
pub(crate) struct RuleCtx<'a> {
    pub file_ctx: &'a FileContext,
    pub file_scope: &'a LazyFileScope<'a>,
    pub parent_loader: &'a dyn ParentScopeLoader,
    pub edition: RustEdition,
    pub tree_text: &'a str,
    /// True when the scanned file/doc-block or inherited module context contains `rustversion` or `clippy::msrv`.
    pub has_msrv_attr_in_tree: bool,
    /// Coordinate and host-context mapper shared with the scan engine.
    pub coord: &'a CoordMapper<'a>,
    /// Collected findings for the current node visit (borrowed reusable buffer from the tree walker).
    pub emissions: &'a mut Vec<RawEmission>,
    /// Optional collector for `why` rejection explanations (`None` during normal workspace scans -> zero overhead).
    pub why_rejects: Option<&'a mut Vec<WhyReject>>,
    /// Optional fallback collector for path-resolution failure provenance (`None` during normal scans).
    pub why_resolve_notes: Option<&'a std::cell::RefCell<Vec<WhyReject>>>,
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
            removed_import_uses: Vec::new(),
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

    /// Returns `true` when `node` sits inside an enclosing `unsafe { ... }` block or `unsafe fn`
    /// anywhere along its fragment tree, intermediate macro hosts, or host AST ancestors.
    pub(crate) fn is_inside_enclosing_unsafe(&self, node: &SyntaxNode) -> bool {
        let has_unsafe_anc = |start: &SyntaxNode| {
            start.ancestors().any(|anc| {
                (anc.kind() == SyntaxKind::BLOCK_EXPR
                    && anc
                        .children_with_tokens()
                        .any(|e| e.kind() == SyntaxKind::UNSAFE_KW))
                    || (anc.kind() == SyntaxKind::FN
                        && anc
                            .children_with_tokens()
                            .any(|e| e.kind() == SyntaxKind::UNSAFE_KW))
            })
        };
        if has_unsafe_anc(node) {
            return true;
        }
        if self.intermediate_hosts().iter().any(&has_unsafe_anc) {
            return true;
        }
        let anchor = self.scope_anchor_for(node);
        !std::ptr::eq(anchor, node) && has_unsafe_anc(anchor)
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
    #[inline]
    pub(crate) fn supports_std(&self, node: &SyntaxNode) -> bool {
        self.coord.supports_std(node, self.file_ctx)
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

    /// Returns the lazily computed (or pre-cached) root `ModuleScopeSummary` for this file/doctest.
    #[inline]
    pub(crate) fn file_scope(&self) -> &Arc<ModuleScopeSummary> {
        self.file_scope.get()
    }

    /// Returns `true` when `dep` is declared for the target/context at `at_node`
    /// (unlocking `[dev-dependencies]` inside `#[cfg(test)]` of `lib`/`bin` targets).
    #[inline]
    pub(crate) fn has_dependency(&self, dep: &str, at_node: &SyntaxNode) -> bool {
        if self.file_ctx.has_dependency(dep) {
            return true;
        }
        if self.file_ctx.has_dev_only_dependency(dep) {
            return self.node_ctx(at_node).under_cfg_test;
        }
        false
    }

    #[inline]
    fn effective_under_cfg_test(&self, at_node: &SyntaxNode) -> bool {
        if self.file_ctx.inherited.under_cfg_test {
            return true;
        }
        if self.file_ctx.has_dev_deps_diff() {
            return self.node_ctx(at_node).under_cfg_test;
        }
        false
    }

    /// Resolves `path_or_expr` against canonical `targets` (`&["core::time::Duration", "std::time::Duration"]`).
    pub(crate) fn resolves_to(&self, path_or_expr: &SyntaxNode, targets: &[&str]) -> Tri {
        let (effective_env_tier, effective_msrv) = self.coord.compute_env_and_msrv(
            path_or_expr,
            self.file_ctx,
            self.has_msrv_attr_in_tree,
        );
        let under_cfg_test = self.effective_under_cfg_test(path_or_expr);
        let to_main = |n: &SyntaxNode| self.scope_anchor_for(n).clone();
        let to_frag = |n: &SyntaxNode| self.coord.fragment_node_for(n).cloned();
        let pred_ctx = PredEvalContext {
            file_scope: self.file_scope.get(),
            effective_env_tier: &effective_env_tier,
            effective_msrv,
            file_ctx: self.file_ctx,
            under_cfg_test,
            parent_loader: self.parent_loader,
            to_main_node: &to_main,
            to_fragment_node: &to_frag,
            intermediate_hosts: self.coord.intermediate_hosts(),
        };
        let res = eval_resolves_to_node(path_or_expr, targets, &pred_ctx);
        if res != Tri::Yes
            && let Some(notes) = self.why_resolve_notes
        {
            let stripped = crate::syntax_adapter::strip_plain_parens(path_or_expr);
            if let Some((leading_cc, segs)) = extract_path_segments(&stripped) {
                let raw = segs.join("::");
                let last = segs.last().map(String::as_str).unwrap_or_default();
                let leaf_matches_target = targets.iter().any(|t| {
                    let tail = t.rsplit("::").next().unwrap_or_default();
                    tail.strip_suffix('*')
                        .map_or(tail == last, |prefix| last.starts_with(prefix))
                });
                if leaf_matches_target {
                    let anchor = self.scope_anchor_for(&stripped);
                    let resolved = crate::scope::resolve_path_at_in_context_with_prefix(
                        leading_cc,
                        &segs,
                        anchor,
                        self.coord.fragment_node_for(&stripped),
                        self.coord.intermediate_hosts(),
                        self.file_scope.get(),
                        &effective_env_tier,
                        effective_msrv,
                        self.file_ctx,
                        under_cfg_test,
                        self.parent_loader,
                    );
                    let expected = targets.join("` / `");
                    let reason = match resolved {
                        Res::Unknown => format!(
                            "path `{raw}` could not be resolved definitively (opaque glob import `use ...::*` or ambiguous `#[cfg]` binding in scope)"
                        ),
                        Res::Local => format!(
                            "path `{raw}` resolved to a local/shadowed item instead of `{expected}`"
                        ),
                        Res::Path(found) => {
                            format!("path `{raw}` resolved to `{found}` instead of `{expected}`")
                        }
                    };
                    notes.borrow_mut().push(WhyReject {
                        tree_range: path_or_expr.text_range(),
                        reason,
                    });
                }
            }
        }
        res
    }

    /// Resolves an external-crate path (e.g. `tokio::pin`, `scopeguard::defer`).
    /// Returns `Tri::Yes` on exact resolution, `Tri::Unknown` when an opaque glob import is in scope
    /// yet the path is explicitly qualified with a declared external crate (`segs.len() >= 2`),
    /// and `Tri::No` otherwise.
    pub(crate) fn resolves_to_external_dep(
        &self,
        path_or_expr: &SyntaxNode,
        targets: &[&str],
    ) -> Tri {
        match self.resolves_to(path_or_expr, targets) {
            Tri::Yes => Tri::Yes,
            Tri::No => Tri::No,
            Tri::Unknown => {
                let stripped = crate::syntax_adapter::strip_plain_parens(path_or_expr);
                if let Some((false, segs)) = extract_path_segments(&stripped)
                    && segs.len() >= 2
                    && !matches!(segs[0].as_str(), "self" | "super" | "crate")
                {
                    Tri::Unknown
                } else {
                    Tri::No
                }
            }
        }
    }

    fn resolve_segments_with_env(
        &self,
        leading_cc: bool,
        segs: &[&str],
        at_node: &SyntaxNode,
        effective_env_tier: &crate::context::EnvTier,
        effective_msrv: crate::inventory::RustMinorVersion,
    ) -> Res {
        let under_cfg_test = self.effective_under_cfg_test(at_node);
        let anchor = self.scope_anchor_for(at_node);
        crate::scope::resolve_path_at_in_context_with_prefix(
            leading_cc,
            segs,
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
            self.file_scope.get(),
            effective_env_tier,
            effective_msrv,
            self.file_ctx,
            under_cfg_test,
            self.parent_loader,
        )
    }

    fn resolve_segments_at(&self, leading_cc: bool, segs: &[&str], at_node: &SyntaxNode) -> Res {
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        self.resolve_segments_with_env(
            leading_cc,
            segs,
            at_node,
            &effective_env_tier,
            effective_msrv,
        )
    }

    /// Resolves a single-segment external crate root (e.g. `futures` in `use futures::{future::ready};`)
    /// without treating it as a bare local item, returning `Tri::No` when locally shadowed (`mod futures {}`).
    pub(crate) fn resolves_crate_root_to_external_dep(
        &self,
        crate_name: &str,
        at_node: &SyntaxNode,
    ) -> Tri {
        match self.resolve_segments_at(false, &[crate_name, "__crate_root_probe"], at_node) {
            Res::Path(actual) => {
                let expected = format!("{crate_name}::__crate_root_probe");
                Tri::from_bool(actual == expected)
            }
            Res::Local => Tri::No,
            Res::Unknown => Tri::Unknown,
        }
    }

    /// Resolves bare `ident` in lexical scope against canonical `targets` (e.g. `use std::assert_matches;`
    /// or `use core::pin::pin;`). Returns `true` when `ident` already resolves cleanly to one of `targets`.
    pub(crate) fn is_imported_item(
        &self,
        ident: &str,
        at_node: &SyntaxNode,
        targets: &[&str],
    ) -> bool {
        match self.resolve_segments_at(false, &[ident], at_node) {
            Res::Path(actual) => {
                let reexports = ReexportsTable::builtin();
                targets.iter().any(|t| reexports.matches_target(&actual, t))
            }
            Res::Local | Res::Unknown => false,
        }
    }

    /// Returns `Tri::Yes` when primitive type `prim` (`"u8"`, `"char"`, `"str"`, ...) is unshadowed
    /// in the lexical/module scope at `at_node`, `Tri::No` when shadowed by a local item/alias/generic,
    /// and `Tri::Unknown` when an opaque glob import may shadow it.
    pub(crate) fn is_primitive_unshadowed(&self, prim: &str, at_node: &SyntaxNode) -> Tri {
        match self.resolve_segments_at(false, &[prim, "__primitive_probe"], at_node) {
            Res::Path(actual) => {
                if actual == format!("{prim}::__primitive_probe")
                    || actual == format!("core::primitive::{prim}::__primitive_probe")
                    || actual == format!("std::primitive::{prim}::__primitive_probe")
                {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            Res::Unknown => Tri::Unknown,
            Res::Local => Tri::No,
        }
    }

    /// Returns `Tri::Yes` when bare `str::<fn_name>` resolves cleanly to the primitive `str` or
    /// `core::str` / `std::str`, `Tri::No` when `str` is shadowed by a local module/type or foreign
    /// import, and `Tri::Unknown` when an opaque glob import in scope may shadow it.
    pub(crate) fn is_str_primitive_unshadowed(&self, fn_name: &str, at_node: &SyntaxNode) -> Tri {
        match self.resolve_segments_at(false, &["str", fn_name], at_node) {
            Res::Path(actual) => {
                let bare = format!("str::{fn_name}");
                let core_p = format!("core::str::{fn_name}");
                let std_p = format!("std::str::{fn_name}");
                if actual == bare || actual == core_p || actual == std_p {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            Res::Unknown => Tri::Unknown,
            Res::Local => Tri::No,
        }
    }

    /// Checks whether bare prelude identifier `ident` (`"Ok"`, `"Err"`, `"Some"`, `"None"`, `"Default"`, etc.)
    /// resolves to its unshadowed Rust prelude item at `at_node`.
    pub(crate) fn is_unshadowed_prelude(&self, ident: &str, at_node: &SyntaxNode) -> Tri {
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        let Some(expected_prelude) =
            lookup_prelude_item(ident, self.edition, &effective_env_tier, effective_msrv)
        else {
            return Tri::No;
        };
        let anchor = self.scope_anchor_for(at_node);
        if matches!(
            ident,
            "size_of" | "size_of_val" | "align_of" | "align_of_val" | "drop"
        ) && (is_bound_as_local_value(ident, at_node)
            || (anchor != at_node && is_bound_as_local_value(ident, anchor)))
        {
            return Tri::No;
        }
        match self.resolve_segments_with_env(
            false,
            &[ident],
            at_node,
            &effective_env_tier,
            effective_msrv,
        ) {
            Res::Path(actual) => {
                if actual == expected_prelude {
                    return Tri::Yes;
                }
                let reexports = ReexportsTable::builtin();
                if reexports.canonicalize_path_cow(&actual).as_ref()
                    == reexports.canonicalize_path_cow(expected_prelude).as_ref()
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
#[inline]
pub(crate) fn pat_introduces_ident(pat: &SyntaxNode, ident: &str) -> bool {
    crate::syntax_adapter::pat_green_introduces_ident(pat, ident)
}

/// Returns `true` when `ident` is introduced as a local value binding (`let`, function/closure
/// parameter, `for`, `match` arm, or `if let`/`while let` pattern) enclosing `at_node`.
pub(crate) fn is_bound_as_local_value(ident: &str, at_node: &SyntaxNode) -> bool {
    let site_start = at_node.text_range().start();
    let mut cur = at_node.clone();
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            SyntaxKind::STMT_LIST => {
                let limit = cur.text_range().start().min(site_start);
                for stmt in parent.children() {
                    if stmt.text_range().start() >= limit {
                        break;
                    }
                    if let Some(ls) = ast::LetStmt::cast(stmt)
                        && ls
                            .pat()
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    {
                        return true;
                    }
                }
            }
            SyntaxKind::FN => {
                if let Some(func) = ast::Fn::cast(parent.clone())
                    && let Some(pl) = func.param_list()
                    && pl.params().any(|p| {
                        p.pat()
                            .is_some_and(|pat| pat_introduces_ident(pat.syntax(), ident))
                    })
                {
                    return true;
                }
                break;
            }
            SyntaxKind::CLOSURE_EXPR => {
                if let Some(cl) = ast::ClosureExpr::cast(parent.clone())
                    && let Some(pl) = cl.param_list()
                    && pl.params().any(|p| {
                        p.pat()
                            .is_some_and(|pat| pat_introduces_ident(pat.syntax(), ident))
                    })
                {
                    return true;
                }
            }
            SyntaxKind::FOR_EXPR => {
                if let Some(fe) = ast::ForExpr::cast(parent.clone())
                    && fe.loop_body().is_some_and(|b| b.syntax() == &cur)
                    && fe
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                {
                    return true;
                }
            }
            SyntaxKind::MATCH_ARM => {
                if let Some(ma) = ast::MatchArm::cast(parent.clone())
                    && ma
                        .pat()
                        .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    && ma.pat().is_none_or(|p| p.syntax() != &cur)
                {
                    return true;
                }
            }
            SyntaxKind::IF_EXPR => {
                if let Some(ie) = ast::IfExpr::cast(parent.clone())
                    && ie.then_branch().is_some_and(|b| b.syntax() == &cur)
                    && let Some(cond) = ie.condition()
                    && cond.syntax().descendants().any(|d| {
                        ast::LetExpr::cast(d)
                            .and_then(|le| le.pat())
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    })
                {
                    return true;
                }
            }
            SyntaxKind::WHILE_EXPR => {
                if let Some(we) = ast::WhileExpr::cast(parent.clone())
                    && we.loop_body().is_some_and(|b| b.syntax() == &cur)
                    && let Some(cond) = we.condition()
                    && cond.syntax().descendants().any(|d| {
                        ast::LetExpr::cast(d)
                            .and_then(|le| le.pat())
                            .is_some_and(|p| pat_introduces_ident(p.syntax(), ident))
                    })
                {
                    return true;
                }
            }
            SyntaxKind::MODULE | SyntaxKind::SOURCE_FILE | SyntaxKind::ITEM_LIST => break,
            _ => {}
        }
        cur = parent;
    }
    false
}

/// Checks whether eliminating the reference to `ident` at `site` (covering `excluded_range`,
/// plus any sibling references ignored by `ignore_token`) may leave a `use` import of `ident`
/// unused in its declaring block/module (which breaks `-D warnings` CI under `--fix`).
/// When `require_path_qualifier` is `true` (for module imports like `use core::ptr;`), only
/// qualified `ident::...` path uses count, ignoring unrelated local variables or functions
/// sharing the same name (e.g. `let ptr = ...;`).
pub(crate) fn find_import_scope_root(site: &SyntaxNode, ident: &str) -> Option<SyntaxNode> {
    site.ancestors().find(|anc| {
        matches!(
            anc.kind(),
            SyntaxKind::STMT_LIST | SyntaxKind::ITEM_LIST | SyntaxKind::SOURCE_FILE
        ) && anc.children().any(|c| {
            ast::Use::cast(c)
                .and_then(|u| u.use_tree())
                .is_some_and(|ut| use_tree_binds_ident(&ut, None, ident))
        })
    })
}

pub(crate) fn import_may_become_unused(
    site: &SyntaxNode,
    ident: &str,
    excluded_range: TextRange,
    require_path_qualifier: bool,
    ignore_token: impl Fn(&crate::syntax_adapter::SyntaxToken) -> bool,
) -> bool {
    let Some(scope_root) = find_import_scope_root(site, ident) else {
        return false;
    };
    import_may_become_unused_in_scope(
        &scope_root,
        ident,
        &[excluded_range],
        require_path_qualifier,
        ignore_token,
    )
}

pub(crate) fn import_may_become_unused_in_scope(
    scope_root: &SyntaxNode,
    ident: &str,
    excluded_ranges: &[TextRange],
    require_path_qualifier: bool,
    ignore_token: impl Fn(&crate::syntax_adapter::SyntaxToken) -> bool,
) -> bool {
    for el in scope_root.descendants_with_tokens() {
        let Some(tok) = el.into_token() else {
            continue;
        };
        if tok.kind() != SyntaxKind::IDENT || strip_raw_ident(tok.text()) != ident {
            continue;
        }
        let tr = tok.text_range();
        if excluded_ranges
            .iter()
            .any(|ex| tr.start() >= ex.start() && tr.end() <= ex.end())
        {
            continue;
        }
        if tok.parent_ancestors().any(|a| a.kind() == SyntaxKind::USE) {
            continue;
        }
        // Uses inside nested `mod` items (own item scope, e.g. `#[cfg(test)] mod tests`) or
        // inside conditionally compiled (`#[cfg(...)]` / `#[rustversion::...]`) items/blocks
        // below `scope_root` do not reliably keep an outer `use` alive across all builds.
        if token_under_nested_mod_or_cfg(&tok, scope_root) {
            continue;
        }
        let Some(nr) = tok.parent().filter(|p| p.kind() == SyntaxKind::NAME_REF) else {
            // Skip declaration `NAME` nodes (`let ptr = ...`, `fn ptr(...)`) and raw tokens.
            if !tok
                .parent_ancestors()
                .any(|a| a.kind() == SyntaxKind::TOKEN_TREE)
            {
                continue;
            }
            if tok
                .prev_token()
                .is_some_and(|pt| pt.kind() == SyntaxKind::COLON2)
            {
                continue;
            }
            if require_path_qualifier {
                // Inside a macro token tree, only treat `ident::` as a module path use.
                let followed_by_cc = tok
                    .next_token()
                    .is_some_and(|nt| nt.kind() == SyntaxKind::COLON2);
                if !followed_by_cc {
                    continue;
                }
            }
            if ignore_token(&tok) {
                continue;
            }
            return false;
        };
        if let Some(gp) = nr.parent() {
            if matches!(
                gp.kind(),
                SyntaxKind::FIELD_EXPR | SyntaxKind::METHOD_CALL_EXPR
            ) {
                continue;
            }
            if gp.kind() == SyntaxKind::PATH_SEGMENT
                && gp
                    .parent()
                    .and_then(ast::Path::cast)
                    .is_some_and(|p| p.qualifier().is_some())
            {
                // A non-leading path segment (e.g. `Poll` in `core::task::Poll::Ready`) does not
                // keep a local `use core::task::Poll;` import alive.
                continue;
            }
            if require_path_qualifier {
                let is_path_qual = gp.kind() == SyntaxKind::PATH_SEGMENT
                    && gp
                        .parent()
                        .filter(|p| p.kind() == SyntaxKind::PATH)
                        .and_then(|p| p.parent())
                        .is_some_and(|outer| outer.kind() == SyntaxKind::PATH);
                if !is_path_qual {
                    continue;
                }
            }
        }
        if ignore_token(&tok) {
            continue;
        }
        return false;
    }
    true
}

fn token_under_nested_mod_or_cfg(
    tok: &crate::syntax_adapter::SyntaxToken,
    scope_root: &SyntaxNode,
) -> bool {
    for anc in tok.parent_ancestors() {
        if &anc == scope_root {
            break;
        }
        if anc.kind() == SyntaxKind::MODULE {
            return true;
        }
        let has_conditional_cfg =
            anc.children()
                .filter(|c| c.kind() == SyntaxKind::ATTR)
                .any(|attr| {
                    let compact = crate::context::compact_attr_tokens(&attr);
                    if let Some(inner) = compact
                        .strip_prefix("#[cfg(")
                        .or_else(|| compact.strip_prefix("#![cfg("))
                        .and_then(|s| s.strip_suffix(")]"))
                    {
                        !matches!(inner.trim(), "all()" | "true")
                    } else {
                        compact.starts_with("#[rustversion::")
                            || compact.starts_with("#![rustversion::")
                    }
                });
        if has_conditional_cfg {
            return true;
        }
    }
    false
}

fn use_tree_binds_ident(ut: &ast::UseTree, parent_last_seg: Option<&str>, ident: &str) -> bool {
    let cur_last_owned: Option<String> = ut.path().and_then(|p| {
        let seg = p.segment()?;
        if seg.self_token().is_some() {
            return parent_last_seg.map(str::to_string);
        }
        seg.name_ref()
            .and_then(|nr| nr.ident_token())
            .map(|t| strip_raw_ident(t.text()).to_string())
    });
    let cur_last = cur_last_owned.as_deref().or(parent_last_seg);
    if let Some(list) = ut.use_tree_list() {
        return list
            .use_trees()
            .any(|sub| use_tree_binds_ident(&sub, cur_last, ident));
    }
    if ut.star_token().is_some() {
        return false;
    }
    if let Some(rename) = ut.rename() {
        return rename
            .name()
            .and_then(|n| n.ident_token())
            .is_some_and(|t| strip_raw_ident(t.text()) == ident);
    }
    cur_last == Some(ident)
}

/// Result of adapting a `&T` predicate for `Vec::pop_if` / `VecDeque::pop_if` / `Option::take_if`
/// (which pass `&mut T`).
pub(crate) struct AdaptedMutRefPred {
    pub rendered: String,
    /// True when the closure passes its unannotated parameter directly as a method receiver or
    /// function argument where `&mut T` vs `&T` could select a different trait implementation.
    pub may_change_ref_dispatch: bool,
}

/// Adapts a predicate passed to `Option::<&T>::is_some_and(pred)` so it safely works with
/// `Vec::pop_if` / `VecDeque::pop_if` / `Option::take_if` (which pass `&mut T` rather than `&T`):
/// - Rejects `|&x|` (ref-pattern cannot match `&mut T`) and explicit `|x: &T|` annotations.
/// - Wraps bare function paths (`String::is_empty`, `Pick::pick`) in `|x| f(&*x)` so shared `&T`
///   dispatch is preserved.
/// - Flags unannotated closures that use the parameter outside `*x` / `x.field` so callers never
///   silently change `<&T as Trait>` to `<&mut T as Trait>`.
pub(crate) fn adapt_ref_pred_for_mut_ref(pred: &SyntaxNode) -> Option<AdaptedMutRefPred> {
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
        let explicit_mut_ty = if let Some(ty) = only.ty() {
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
            true
        } else {
            false
        };
        let may_change_ref_dispatch = if explicit_mut_ty {
            false
        } else if let Some(param_name) = extract_binding_ident_str(pat.syntax())
            && let Some(body) = cl.body()
        {
            closure_param_may_change_ref_dispatch(body.syntax(), &param_name)
        } else {
            false
        };
        return Some(AdaptedMutRefPred {
            rendered: pred.text().to_string(),
            may_change_ref_dispatch,
        });
    }
    if p.kind() == SyntaxKind::PATH_EXPR {
        let param = ["x", "v", "item"]
            .into_iter()
            .find(|&cand| !ast_utils::mentions_ident(&p, cand))?;
        return Some(AdaptedMutRefPred {
            rendered: format!("|{param}| {}(&*{param})", p.text()),
            may_change_ref_dispatch: false,
        });
    }
    None
}

/// Returns `true` if `param_name` appears in `body` outside plain dereference (`*x`) or field
/// projection (`x.field`), where switching `x` from `&T` to `&mut T` could dispatch a different
/// trait impl (`impl Trait for &T` vs `impl Trait for &mut T`).
fn closure_param_may_change_ref_dispatch(body: &SyntaxNode, param_name: &str) -> bool {
    for desc in body.descendants() {
        if desc.kind() != SyntaxKind::PATH_EXPR {
            continue;
        }
        if !ast_utils::path_eq_segments(&desc, &[param_name]) {
            continue;
        }
        let mut node = desc;
        while let Some(par) = node.parent() {
            if par.kind() == SyntaxKind::PAREN_EXPR {
                node = par;
            } else {
                break;
            }
        }
        let Some(parent) = node.parent() else {
            return true;
        };
        let safe_deref = parent.kind() == SyntaxKind::PREFIX_EXPR
            && parent
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::STAR);
        let safe_field = parent.kind() == SyntaxKind::FIELD_EXPR
            && parent
                .children()
                .find(|c| c.kind() != SyntaxKind::ATTR)
                .as_ref()
                == Some(&node);
        let safe_index = parent.kind() == SyntaxKind::INDEX_EXPR
            && parent
                .children()
                .find(|c| ast::Expr::can_cast(c.kind()))
                .as_ref()
                == Some(&node);
        if !(safe_deref || safe_field || safe_index) {
            return true;
        }
    }
    false
}

/// Returns `true` when `pred` references `recv_ident` (outside a closure parameter shadowing it),
/// which would cause `E0502` when lifted into `recv.take_if(pred)` / `recv.pop_if(pred)`.
pub(crate) fn pred_captures_receiver_ident(pred: &SyntaxNode, recv: &SyntaxNode) -> bool {
    let mut cur = ast_utils::peel_parens(recv);
    while let Some(fe) = ast::FieldExpr::cast(cur.clone()) {
        let Some(base) = fe.expr() else { break };
        cur = ast_utils::peel_parens(base.syntax());
    }
    let Some(root_ident) = extract_binding_ident_str(&cur) else {
        return false;
    };
    let p = ast_utils::peel_parens(pred);
    if let Some(cl) = ast::ClosureExpr::cast(p) {
        let shadowed = cl.param_list().is_some_and(|pl| {
            pl.params().any(|param| {
                param
                    .pat()
                    .is_some_and(|pat| pat_introduces_ident(pat.syntax(), &root_ident))
            })
        });
        if shadowed {
            return false;
        }
        return cl
            .body()
            .is_some_and(|b| ast_utils::mentions_ident(b.syntax(), &root_ident));
    }
    ast_utils::mentions_ident(pred, &root_ident)
}

/// Extracts `(leading_ident, require_path_qualifier)` for a non-`::`-prefixed path whose leading
/// segment is not a standard root crate (`std` / `core` / `alloc`).
pub(crate) fn removed_import_from_path(path: &SyntaxNode) -> Option<(String, bool)> {
    let (lc, segs) = extract_path_segments(path)?;
    if lc {
        return None;
    }
    let lead = segs.first()?.as_str();
    if matches!(lead, "std" | "core" | "alloc") {
        return None;
    }
    Some((lead.to_string(), segs.len() >= 2))
}

/// Returns `true` when a block-like expression (`match`/`if`) stands as a statement without a
/// trailing semicolon (`EXPR_STMT` with no `;`), so replacing it with a non-block expression
/// (`ready!(...)`, `opt.unwrap()`) must append `;` to stay syntactically valid.
pub(crate) fn expr_needs_trailing_semi(n: &SyntaxNode) -> bool {
    n.parent()
        .and_then(ast::ExprStmt::cast)
        .is_some_and(|es| es.semicolon_token().is_none())
}

/// Appends `;` and switches to `ReplacementKind::Stmts` when `needs_semi` is `true`.
pub(crate) fn with_optional_semi(expr: String, needs_semi: bool) -> (String, ReplacementKind) {
    if needs_semi {
        (format!("{expr};"), ReplacementKind::Stmts)
    } else {
        (expr, ReplacementKind::Expr)
    }
}

/// Returns `true` when `path` refers to `Option::{variant}` (`Some`/`None`, `Option::Some`/`None`,
/// or `core`/`std::option::Option::...`) without shadowing at `at_node`.
pub(crate) fn is_option_variant_path(
    path: &SyntaxNode,
    variant: &str,
    at_node: &SyntaxNode,
    ctx: &RuleCtx<'_>,
) -> bool {
    if ast_utils::path_eq_segments(path, &[variant]) {
        return ctx.is_unshadowed_prelude(variant, at_node) != Tri::No;
    }
    if ast_utils::path_eq_segments(path, &["Option", variant]) {
        return ctx.is_unshadowed_prelude("Option", at_node) != Tri::No;
    }
    ast_utils::path_eq_segments(path, &["core", "option", "Option", variant])
        || ast_utils::path_eq_segments(path, &["std", "option", "Option", variant])
}

/// Syntactic check for `Option::{variant}` (`Some`/`None`, `Option::...`, `core`/`std::option::Option::...`).
pub(crate) fn is_option_variant_path_syntactic(path: &SyntaxNode, variant: &str) -> bool {
    ast_utils::path_eq_segments(path, &[variant])
        || ast_utils::path_eq_segments(path, &["Option", variant])
        || ast_utils::path_eq_segments(path, &["core", "option", "Option", variant])
        || ast_utils::path_eq_segments(path, &["std", "option", "Option", variant])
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

/// Specification for migrating paths and `use` trees from a deprecated stdlib module prefix
/// (e.g. `std::os::raw` -> `core::ffi`, `std::collections::hash_map` -> `std::hash`).
pub(crate) struct ModuleReexportMigration<'a> {
    pub source_segs: [&'a str; 3],
    pub source_path: &'a str,
    pub target_prefix: String,
    pub items: &'a [&'a str],
    pub glob_downgrade_note: Option<&'static str>,
}

/// Shared detector for migrating 3-segment module paths and `use` trees (`core-ffi-c-types` and
/// `std-hash-exports`).
pub(crate) fn check_module_reexport_migration(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    spec: &ModuleReexportMigration<'_>,
) {
    let match_prefix = |p: &ast::Path| -> Option<(SyntaxNode, TextRange, Option<String>)> {
        let (_leading, segs) = extract_path_segments(p.syntax())?;
        match segs.as_slice() {
            [a, b, c]
                if a == spec.source_segs[0]
                    && b == spec.source_segs[1]
                    && c == spec.source_segs[2] =>
            {
                Some((p.syntax().clone(), p.syntax().text_range(), None))
            }
            [a, b, c, item]
                if a == spec.source_segs[0]
                    && b == spec.source_segs[1]
                    && c == spec.source_segs[2] =>
            {
                let q = p.qualifier()?;
                Some((
                    q.syntax().clone(),
                    q.syntax().text_range(),
                    Some(item.clone()),
                ))
            }
            _ => None,
        }
    };
    let emit_migrated = |ctx: &mut RuleCtx<'_>, range: TextRange, source_res: Tri| {
        let mut eb = ctx
            .emit(range, Some(spec.target_prefix.clone()))
            .replacement_kind(ReplacementKind::Path);
        if source_res != Tri::Yes {
            eb = eb
                .downgrade_to_check(format!(
                    "opaque glob import in scope; verify `{}` is not shadowed",
                    spec.source_path
                ))
                .verified_by(VerifiedBy::Build);
        }
        let _ = eb;
    };

    if let Some(path) = ast::Path::cast(n.clone()) {
        if n.ancestors().any(|a| a.kind() == SyntaxKind::USE_TREE) {
            return;
        }
        if let Some((prefix_node, qual_range, Some(item))) = match_prefix(&path)
            && spec.items.contains(&item.as_str())
        {
            let source_res = ctx.resolves_to(&prefix_node, &[spec.source_path]);
            if source_res == Tri::No {
                ctx.reject(n, format!("`{}` is shadowed in scope", spec.source_path));
                return;
            }
            emit_migrated(ctx, qual_range, source_res);
        }
        return;
    }

    let Some(ut) = ast::UseTree::cast(n.clone()) else {
        return;
    };
    let Some(path) = ut.path() else { return };
    let Some((prefix_node, prefix_range, leaf_opt)) = match_prefix(&path) else {
        return;
    };
    let source_res = ctx.resolves_to(&prefix_node, &[spec.source_path]);
    if source_res == Tri::No {
        ctx.reject(n, format!("`{}` is shadowed in scope", spec.source_path));
        return;
    }

    if let Some(leaf) = leaf_opt {
        if ut.use_tree_list().is_none()
            && ut.star_token().is_none()
            && spec.items.contains(&leaf.as_str())
        {
            emit_migrated(ctx, prefix_range, source_res);
        }
    } else if let Some(list) = ut.use_tree_list() {
        let mut saw_any = false;
        let all_valid = list.use_trees().all(|sub| {
            saw_any = true;
            sub.use_tree_list().is_none()
                && sub.star_token().is_none()
                && sub
                    .path()
                    .and_then(|sp| extract_path_segments(sp.syntax()))
                    .is_some_and(|(lc, s)| {
                        !lc && s.len() == 1 && spec.items.contains(&s[0].as_str())
                    })
        });
        if saw_any && all_valid {
            emit_migrated(ctx, prefix_range, source_res);
        }
    } else if ut.star_token().is_some()
        && let Some(glob_note) = spec.glob_downgrade_note
    {
        ctx.emit(prefix_range, Some(spec.target_prefix.clone()))
            .replacement_kind(ReplacementKind::Path)
            .downgrade_to_check(glob_note);
    }
}

/// Shared detector for `if recv.<peek>().is_some_and(pred) { recv.<pop>() } else { None }`
/// (`option-take-if`, `vec-pop-if`, and `vec-deque-pop-if`).
pub(crate) fn check_conditional_pop_or_take(
    n: &SyntaxNode,
    ctx: &mut RuleCtx<'_>,
    variants: &[(&str, &str, &str)],
    type_label: &str,
) {
    let Some(if_expr) = ast::IfExpr::cast(n.clone()) else {
        return;
    };
    if is_else_if_branch(n) {
        ctx.reject(
            n,
            "cannot replace an `else if` branch with a bare expression",
        );
        return;
    }
    let (Some(cond), Some(then_b), Some(ast::ElseBranch::Block(else_b))) = (
        if_expr.condition(),
        if_expr.then_branch(),
        if_expr.else_branch(),
    ) else {
        return;
    };
    let Some((peek_call, _, c_args)) =
        ast_utils::match_method_call_if_name(cond.syntax(), &["is_some_and"])
    else {
        return;
    };
    if c_args.len() != 1 {
        return;
    }
    let Some((v_recv, lm, l_args)) = ast_utils::match_method_call(&peek_call) else {
        return;
    };
    if !l_args.is_empty() {
        return;
    }
    let peek_name = strip_raw_ident(lm.text());
    let then_inner = ast_utils::peel_blocks_and_parens(then_b.syntax());
    let Some((pop_recv, pm, p_args)) = ast_utils::match_method_call(&then_inner) else {
        return;
    };
    if !p_args.is_empty() || !same_pure_expr(&v_recv, &pop_recv) {
        return;
    }
    let pop_name = strip_raw_ident(pm.text());
    let Some((_, _, target_method)) = variants
        .iter()
        .find(|&&(pk, pp, _)| pk == peek_name && pp == pop_name)
    else {
        return;
    };
    let else_inner = ast_utils::peel_blocks_and_parens(else_b.syntax());
    if !ast_utils::path_eq_segments(&else_inner, &["None"])
        || ctx.is_unshadowed_prelude("None", n) == Tri::No
    {
        return;
    }
    if pred_captures_receiver_ident(&c_args[0], &v_recv) {
        ctx.reject(
            n,
            format!(
                "predicate captures the receiver, which would cause a conflicting mutable borrow (E0502) in `{type_label}::{target_method}`"
            ),
        );
        return;
    }
    let Some(adapted_pred) = adapt_ref_pred_for_mut_ref(&c_args[0]) else {
        ctx.reject(
            n,
            format!(
                "predicate pattern/type expects `&T` and is incompatible with `{type_label}::{target_method}`'s `&mut T` parameter"
            ),
        );
        return;
    };
    if adapted_pred.may_change_ref_dispatch {
        ctx.emit(ast_utils::non_attr_range(n), None)
            .downgrade_to_check(format!(
                "predicate parameter changes from `&T` to `&mut T`; verify no distinct `&mut T` trait impl changes dispatch before rewriting to `{type_label}::{target_method}`"
            ))
            .verified_by(VerifiedBy::Reading)
            .preserved_holes(vec![v_recv.text_range(), c_args[0].text_range()]);
        return;
    }
    let repl = format!(
        "{}.{target_method}({})",
        sugg::recv(&v_recv),
        adapted_pred.rendered
    );
    ctx.emit(ast_utils::non_attr_range(n), Some(repl))
        .verified_by(VerifiedBy::Build)
        .preserved_holes(vec![v_recv.text_range(), c_args[0].text_range()]);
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
    dispatch: DispatchHints::DEFAULT,
    check: |_node, _ctx| {
        panic!("intentional test panic inside worker catch_unwind verification");
    },
};
