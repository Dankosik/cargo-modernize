//! Declarative per-rule token/identifier prefilters (`DetectorFilter`, `CompiledDetectorFilter`)
//! and green-tree dispatch descriptors (`DispatchHints`, `MethodShape`, `MethodDispatch`,
//! `MacroDispatch`, `KindGate`, `DepGate`).

use super::{RuleSpec, TEST_PANIC_RULE_SPEC, all_rule_specs};
use crate::context::{FileContext, TargetKind};
pub(crate) use crate::ident_table::CompiledIdentTable;
use crate::syntax_adapter::{SyntaxKind, green_masks};
use rustc_hash::FxHashMap;
use std::sync::OnceLock;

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

/// Static lookup mapping every identifier needle declared in any `RuleSpec`'s `DetectorFilter`
/// to a dense bit index (`0..512`), enabling zero-`String`-allocation file prefiltering.
pub(crate) fn filter_ident_table() -> &'static CompiledIdentTable {
    static TABLE: OnceLock<CompiledIdentTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        let filter_idents = all_rule_specs()
            .iter()
            .flat_map(|spec| {
                spec.filter
                    .required_all_idents
                    .iter()
                    .chain(spec.filter.required_any_ident.iter())
                    .copied()
            })
            .chain(std::iter::once("matches"));
        CompiledIdentTable::build(filter_idents, &["rustversion", "msrv"])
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

/// Static macro-name dispatch policy for a `MACRO_CALL` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacroNames {
    Wildcard,
    Static(&'static [&'static str]),
    AssertMatches,
}

/// Optional narrow green-tree structural gate for specialized `RuleSpec`s (transitional Wave 1 enum).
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

/// Zero-allocation green method-call summary passed to `MethodShape::matches`.
#[derive(Clone, Copy)]
pub(crate) struct GreenMethodInfo<'g> {
    pub(crate) recv_peeled_kind: SyntaxKind,
    pub(crate) recv_method_name: Option<&'g str>,
    pub(crate) arg_count: u8,
    pub(crate) arg0_peeled_kind: Option<SyntaxKind>,
    pub(crate) arg0_closure_body_is_block: bool,
}

/// Required peeled receiver shape for a `METHOD_CALL_EXPR` green prefilter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecvShape {
    Any,
    CallExpr,
    MethodCall,
    MethodCallOrCall,
    MethodNamed(&'static str),
    RangeExpr,
    BinExpr,
    TryExpr,
}

/// Required first-argument shape for a `METHOD_CALL_EXPR` green prefilter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arg0Shape {
    Any,
    ClosureExpr,
    ClosureBlockBody,
    PathOrClosure,
}

/// Declarative per-rule green structural precondition for a `METHOD_CALL_EXPR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MethodShape {
    /// Bitmask of allowed argument counts (`1 << n` for `n < 8`; `u8::MAX` = any count).
    pub(crate) arg_counts: u8,
    pub(crate) recv: RecvShape,
    pub(crate) arg0: Arg0Shape,
}

impl MethodShape {
    pub(crate) const ANY: Self = Self {
        arg_counts: u8::MAX,
        recv: RecvShape::Any,
        arg0: Arg0Shape::Any,
    };

    pub(crate) const fn args(n: u8) -> Self {
        Self {
            arg_counts: if n < 8 { 1u8 << n } else { u8::MAX },
            recv: RecvShape::Any,
            arg0: Arg0Shape::Any,
        }
    }

    pub(crate) const fn with_recv(mut self, recv: RecvShape) -> Self {
        self.recv = recv;
        self
    }

    pub(crate) const fn with_arg0(mut self, arg0: Arg0Shape) -> Self {
        self.arg0 = arg0;
        self
    }

    #[inline]
    pub(crate) const fn is_any(self) -> bool {
        self.arg_counts == u8::MAX
            && matches!(self.recv, RecvShape::Any)
            && matches!(self.arg0, Arg0Shape::Any)
    }

    #[inline]
    pub(crate) fn matches(self, info: GreenMethodInfo<'_>) -> bool {
        if self.arg_counts != u8::MAX {
            let bit = if info.arg_count < 8 {
                1u8 << info.arg_count
            } else {
                0
            };
            if (self.arg_counts & bit) == 0 {
                return false;
            }
        }
        let recv_ok = match self.recv {
            RecvShape::Any => true,
            RecvShape::CallExpr => info.recv_peeled_kind == SyntaxKind::CALL_EXPR,
            RecvShape::MethodCall => info.recv_peeled_kind == SyntaxKind::METHOD_CALL_EXPR,
            RecvShape::MethodCallOrCall => matches!(
                info.recv_peeled_kind,
                SyntaxKind::METHOD_CALL_EXPR | SyntaxKind::CALL_EXPR
            ),
            RecvShape::MethodNamed(expected) => info.recv_method_name == Some(expected),
            RecvShape::RangeExpr => info.recv_peeled_kind == SyntaxKind::RANGE_EXPR,
            RecvShape::BinExpr => info.recv_peeled_kind == SyntaxKind::BIN_EXPR,
            RecvShape::TryExpr => info.recv_peeled_kind == SyntaxKind::TRY_EXPR,
        };
        if !recv_ok {
            return false;
        }
        match self.arg0 {
            Arg0Shape::Any => true,
            Arg0Shape::ClosureExpr => info.arg0_peeled_kind == Some(SyntaxKind::CLOSURE_EXPR),
            Arg0Shape::ClosureBlockBody => info.arg0_closure_body_is_block,
            Arg0Shape::PathOrClosure => matches!(
                info.arg0_peeled_kind,
                Some(SyntaxKind::PATH_EXPR | SyntaxKind::CLOSURE_EXPR)
            ),
        }
    }
}

/// Declarative method name paired with its green structural shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MethodDispatch {
    pub(crate) name: &'static str,
    pub(crate) shape: MethodShape,
}

impl MethodDispatch {
    #[allow(dead_code)] // Wave 2 rule migration API; consumed once domain files declare shapes directly.
    pub(crate) const fn any(name: &'static str) -> Self {
        Self {
            name,
            shape: MethodShape::ANY,
        }
    }
}

/// Declarative macro name paired with an optional required identifier inside its token tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MacroDispatch {
    pub(crate) name: &'static str,
    pub(crate) required_tt_ident: Option<&'static str>,
}

impl MacroDispatch {
    #[allow(dead_code)] // Wave 2 rule migration API; consumed once domain files declare shapes directly.
    pub(crate) const fn any(name: &'static str) -> Self {
        Self {
            name,
            required_tt_ident: None,
        }
    }
}

/// Declarative per-kind green gate owning both the green bitmask and `extra_required_node_kinds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wave 2 rule migration API; consumed once domain files migrate off legacy fields.
pub(crate) enum KindGate {
    Attr(u8),
    BinExpr(u8),
    StmtList(u8),
    IfExpr(u8),
    WhileLetChain,
    LetElse,
    PtrFromRef,
    IfLetGuard,
    CStrBlock,
    NonZeroTry,
    CoreFfiPath,
}

impl KindGate {
    #[inline]
    pub(crate) const fn matches_kind(self, rk: SyntaxKind) -> bool {
        matches!(
            (self, rk),
            (Self::Attr(_), SyntaxKind::ATTR)
                | (Self::BinExpr(_), SyntaxKind::BIN_EXPR)
                | (Self::StmtList(_), SyntaxKind::STMT_LIST)
                | (Self::IfExpr(_), SyntaxKind::IF_EXPR)
                | (Self::WhileLetChain, SyntaxKind::WHILE_EXPR)
                | (Self::LetElse, SyntaxKind::LET_STMT)
                | (Self::PtrFromRef, SyntaxKind::CAST_EXPR)
                | (Self::IfLetGuard, SyntaxKind::MATCH_ARM)
                | (Self::CStrBlock, SyntaxKind::BLOCK_EXPR)
                | (Self::NonZeroTry, SyntaxKind::TRY_EXPR)
                | (Self::CoreFfiPath, SyntaxKind::PATH)
        )
    }

    #[inline]
    pub(crate) const fn green_mask(self) -> u8 {
        match self {
            Self::Attr(m) | Self::BinExpr(m) | Self::StmtList(m) | Self::IfExpr(m) => m,
            Self::WhileLetChain => green_masks::WILDCARD,
            Self::LetElse
            | Self::PtrFromRef
            | Self::IfLetGuard
            | Self::CStrBlock
            | Self::NonZeroTry
            | Self::CoreFfiPath => 1,
        }
    }

    #[inline]
    pub(crate) const fn extra_required_node_kinds(self) -> &'static [SyntaxKind] {
        match self {
            Self::LetElse => &[SyntaxKind::MATCH_EXPR],
            Self::PtrFromRef => &[SyntaxKind::REF_EXPR, SyntaxKind::PTR_TYPE],
            Self::IfLetGuard => &[SyntaxKind::LET_EXPR, SyntaxKind::IF_EXPR],
            Self::IfExpr(m) => match m {
                green_masks::IF_LET_CHAINS => &[SyntaxKind::LET_EXPR],
                green_masks::IF_TRIM_AFFIX => &[SyntaxKind::LET_EXPR, SyntaxKind::METHOD_CALL_EXPR],
                green_masks::IF_CONDITIONAL_POP_OR_TAKE => &[SyntaxKind::METHOD_CALL_EXPR],
                green_masks::IF_INT_LOWEST_HIGHEST_ONE => &[SyntaxKind::BIN_EXPR],
                _ => &[],
            },
            Self::WhileLetChain => &[
                SyntaxKind::LET_EXPR,
                SyntaxKind::IF_EXPR,
                SyntaxKind::BREAK_EXPR,
            ],
            Self::BinExpr(m) => match m {
                green_masks::BIN_BOOL_TOGGLE => &[SyntaxKind::PREFIX_EXPR],
                green_masks::BIN_PTR_ADDR_EQ => &[SyntaxKind::CAST_EXPR],
                green_masks::BIN_UINT_BIT_WIDTH => {
                    &[SyntaxKind::PATH_EXPR, SyntaxKind::METHOD_CALL_EXPR]
                }
                green_masks::BIN_STRIP_CIRCUMFIX => &[SyntaxKind::METHOD_CALL_EXPR],
                _ => &[],
            },
            Self::StmtList(m) => match m {
                green_masks::STMT_LIST_BOOL_OK_OR => {
                    &[SyntaxKind::IF_EXPR, SyntaxKind::RETURN_EXPR]
                }
                green_masks::STMT_LIST_IO_READ_TO_STRING => &[SyntaxKind::LET_STMT],
                green_masks::STMT_LIST_BUILD_HASHER_HASH_ONE => {
                    &[SyntaxKind::LET_STMT, SyntaxKind::METHOD_CALL_EXPR]
                }
                _ => &[],
            },
            Self::CStrBlock => &[SyntaxKind::CALL_EXPR],
            Self::NonZeroTry => &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::CALL_EXPR],
            Self::Attr(_) | Self::CoreFfiPath => &[],
        }
    }
}

/// Declarative per-file external dependency gate replacing rule-specific `dep_gate` closures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Wave 2 rule migration API; consumed once domain files migrate off closure dep_gate.
pub(crate) enum DepGate {
    None,
    Any(&'static [&'static str]),
    PerKind(&'static [(SyntaxKind, &'static [&'static str])]),
    MacroDepOrIdent {
        dep: &'static str,
        fallback_ident: &'static str,
    },
}

impl DepGate {
    #[inline]
    pub(crate) fn is_eligible(
        self,
        kind: SyntaxKind,
        file_ctx: &FileContext,
        has_ident: impl Fn(&str) -> bool,
    ) -> bool {
        match self {
            Self::None => true,
            Self::Any(deps) => deps.iter().any(|&d| file_ctx.has_dependency_anywhere(d)),
            Self::PerKind(entries) => {
                for &(rk, deps) in entries {
                    if rk == kind {
                        return deps.iter().any(|&d| file_ctx.has_dependency_anywhere(d));
                    }
                }
                true
            }
            Self::MacroDepOrIdent {
                dep,
                fallback_ident,
            } => {
                kind != SyntaxKind::MACRO_CALL
                    || file_ctx.has_dependency_anywhere(dep)
                    || has_ident(fallback_ident)
            }
        }
    }
}

/// Declarative per-rule dispatch and green-prefilter hints attached directly to each `RuleSpec`.
#[derive(Clone, Copy)]
pub(crate) struct DispatchHints {
    pub(crate) methods: &'static [MethodDispatch],
    pub(crate) macros: &'static [MacroDispatch],
    pub(crate) kind_gates: &'static [KindGate],
    pub(crate) deps: DepGate,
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
            .field("methods", &self.methods)
            .field("macros", &self.macros)
            .field("kind_gates", &self.kind_gates)
            .field("deps", &self.deps)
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
        methods: &[],
        macros: &[],
        kind_gates: &[],
        deps: DepGate::None,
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
    #[cfg(test)]
    pub(crate) fn eligible_for_file(
        &self,
        kind: SyntaxKind,
        file_ctx: &FileContext,
        has_matches_ident: bool,
    ) -> bool {
        self.eligible_for_file_with(kind, file_ctx, |id| id == "matches" && has_matches_ident)
    }

    #[inline]
    pub(crate) fn eligible_for_file_with(
        &self,
        kind: SyntaxKind,
        file_ctx: &FileContext,
        has_ident: impl Fn(&str) -> bool,
    ) -> bool {
        if !self.deps.is_eligible(kind, file_ctx, &has_ident) {
            return false;
        }
        self.dep_gate
            .is_none_or(|gate| gate(kind, file_ctx, has_ident("matches")))
    }

    /// Returns the fail-open green bitmask for `rk` (`green_masks::WILDCARD` when no gate applies).
    #[inline]
    pub(crate) fn kind_mask_for(&self, rk: SyntaxKind) -> u8 {
        if !self.kind_gates.is_empty() {
            let mut mask = 0u8;
            for &gate in self.kind_gates {
                if gate.matches_kind(rk) {
                    mask |= gate.green_mask();
                }
            }
            return if mask == 0 {
                green_masks::WILDCARD
            } else {
                mask
            };
        }
        match rk {
            SyntaxKind::ATTR => self.attr_mask,
            SyntaxKind::BIN_EXPR => self.bin_expr_mask,
            SyntaxKind::STMT_LIST => self.stmt_list_mask,
            SyntaxKind::IF_EXPR => self.if_expr_mask,
            SyntaxKind::LET_STMT if self.kind_gate == KindGreenGate::LetElse => 1,
            SyntaxKind::CAST_EXPR if self.kind_gate == KindGreenGate::PtrFromRef => 1,
            SyntaxKind::MATCH_ARM if self.kind_gate == KindGreenGate::IfLetGuard => 1,
            SyntaxKind::BLOCK_EXPR if self.kind_gate == KindGreenGate::CStrBlock => 1,
            SyntaxKind::TRY_EXPR if self.kind_gate == KindGreenGate::NonZeroTry => 1,
            SyntaxKind::PATH if self.kind_gate == KindGreenGate::CoreFfiPath => 1,
            _ => green_masks::WILDCARD,
        }
    }

    /// Mathematically necessary extra node kinds (beyond `rk` itself) that must exist in a parsed
    /// AST for `(self, rk)` to match. Used ONLY when scanning a tree whose full `node_kinds` bitset
    /// was recorded (never for macro fragments whose tokens sit unparsed inside `TOKEN_TREE`).
    #[inline]
    pub(crate) fn extra_required_node_kinds(&self, rk: SyntaxKind) -> &'static [SyntaxKind] {
        if !self.kind_gates.is_empty() {
            let mut single: Option<KindGate> = None;
            for &gate in self.kind_gates {
                if gate.matches_kind(rk) {
                    if single.is_some() {
                        return &[];
                    }
                    single = Some(gate);
                }
            }
            return single.map_or(&[], KindGate::extra_required_node_kinds);
        }
        match rk {
            SyntaxKind::LET_STMT if self.kind_gate == KindGreenGate::LetElse => {
                KindGate::LetElse.extra_required_node_kinds()
            }
            SyntaxKind::CAST_EXPR if self.kind_gate == KindGreenGate::PtrFromRef => {
                KindGate::PtrFromRef.extra_required_node_kinds()
            }
            SyntaxKind::MATCH_ARM if self.kind_gate == KindGreenGate::IfLetGuard => {
                KindGate::IfLetGuard.extra_required_node_kinds()
            }
            SyntaxKind::IF_EXPR => KindGate::IfExpr(self.if_expr_mask).extra_required_node_kinds(),
            SyntaxKind::WHILE_EXPR if self.if_expr_mask == green_masks::IF_LET_CHAINS => {
                KindGate::WhileLetChain.extra_required_node_kinds()
            }
            SyntaxKind::BIN_EXPR => {
                KindGate::BinExpr(self.bin_expr_mask).extra_required_node_kinds()
            }
            SyntaxKind::STMT_LIST => {
                KindGate::StmtList(self.stmt_list_mask).extra_required_node_kinds()
            }
            SyntaxKind::BLOCK_EXPR if self.kind_gate == KindGreenGate::CStrBlock => {
                KindGate::CStrBlock.extra_required_node_kinds()
            }
            SyntaxKind::TRY_EXPR if self.kind_gate == KindGreenGate::NonZeroTry => {
                KindGate::NonZeroTry.extra_required_node_kinds()
            }
            _ => &[],
        }
    }
}

/// Wave 1 transitional shim keyed by `(rule_id, method_name)` for unmigrated rules declaring bare
/// `method_names`. Any new or synthetic rule not listed here immediately defaults to `MethodShape::ANY`
/// (fail-open), eliminating the hardcoded method-name prefilter trap without throughput loss.
#[inline]
pub(crate) fn legacy_method_shape_for_rule(rule_id: &str, method_name: &str) -> MethodShape {
    match (rule_id, method_name) {
        ("iter-repeat-n", "take") => MethodShape::args(1).with_recv(RecvShape::CallExpr),
        ("iter-repeat-n", "map") => MethodShape::args(1).with_recv(RecvShape::RangeExpr),
        ("vec-from-fn", "collect") => MethodShape::args(0).with_recv(RecvShape::MethodNamed("map")),
        ("slice-as-array" | "arc-into-inner", "ok") => {
            MethodShape::args(0).with_recv(RecvShape::CallExpr)
        }
        ("array-windows", "windows")
        | ("cell-update", "set")
        | ("result-flatten" | "strip-circumfix", "and_then")
        | ("char-max-len", "encode_utf8" | "encode_utf16") => MethodShape::args(1),
        ("nonzero-min-max" | "nonzero-const-block" | "c-str-literals", "unwrap" | "expect")
        | ("box-into-non-null", "unwrap") => MethodShape::ANY.with_recv(RecvShape::CallExpr),
        ("int-lowest-highest-one", "then") => MethodShape::args(1)
            .with_recv(RecvShape::BinExpr)
            .with_arg0(Arg0Shape::ClosureExpr),
        ("fs-exists", "try_exists") => MethodShape::args(0).with_recv(RecvShape::CallExpr),
        ("path-is-empty", "is_empty") => {
            MethodShape::args(0).with_recv(RecvShape::MethodNamed("as_os_str"))
        }
        ("file-create-new", "open") => MethodShape::args(1).with_recv(RecvShape::MethodCall),
        ("pathbuf-into-string", "into_string") => {
            MethodShape::args(0).with_recv(RecvShape::MethodNamed("into_os_string"))
        }
        ("pathbuf-into-string", "map_err") => {
            MethodShape::args(1).with_recv(RecvShape::MethodNamed("into_string"))
        }
        ("from-utf8-lossy-owned", "into_owned" | "to_string") => {
            MethodShape::args(0).with_recv(RecvShape::CallExpr)
        }
        ("local-key-cell-update" | "local-key-cell-methods", "with") => {
            MethodShape::args(1).with_arg0(Arg0Shape::ClosureExpr)
        }
        (
            "trim-affix"
            | "map-or-default"
            | "option-is-none-or"
            | "option-is-some-and"
            | "option-as-slice"
            | "arc-unwrap-or-clone",
            "unwrap_or" | "unwrap_or_else",
        ) => MethodShape::args(1).with_recv(RecvShape::MethodCallOrCall),
        ("map-or-default" | "option-as-slice", "unwrap_or_default") => {
            MethodShape::args(0).with_recv(RecvShape::MethodCallOrCall)
        }
        (
            "map-or-default" | "option-is-none-or" | "option-is-some-and" | "option-as-slice",
            "map_or" | "map_or_else",
        ) => MethodShape::args(2),
        ("option-get-or-insert-default", "get_or_insert_with") => {
            MethodShape::args(1).with_arg0(Arg0Shape::PathOrClosure)
        }
        ("result-option-inspect", "map" | "map_err") => {
            MethodShape::args(1).with_arg0(Arg0Shape::ClosureBlockBody)
        }
        ("bool-ok-or", "ok_or" | "ok_or_else") => {
            MethodShape::args(1).with_recv(RecvShape::MethodNamed("then_some"))
        }
        ("strip-circumfix", "strip_suffix") => MethodShape::args(1).with_recv(RecvShape::TryExpr),
        _ => MethodShape::ANY,
    }
}

/// Wave 1 transitional shim keyed by `(rule_id, macro_name)` for unmigrated rules declaring bare
/// `macro_names`. New/synthetic rules registering `"assert"` / `"debug_assert"` return `None` (fail-open).
#[inline]
pub(crate) fn legacy_macro_tt_ident_for_rule(
    rule_id: &str,
    macro_name: &str,
) -> Option<&'static str> {
    match (rule_id, macro_name) {
        ("assert-matches", "assert" | "debug_assert") => Some("matches"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::RustMinorVersion;
    use crate::syntax_adapter::RustEdition;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    #[test]
    fn multiple_kind_gates_for_same_kind_union_masks_and_fail_open_extra_kinds() {
        let hints = DispatchHints {
            kind_gates: &[
                KindGate::IfExpr(green_masks::IF_LET_CHAINS),
                KindGate::IfExpr(green_masks::IF_INT_LOWEST_HIGHEST_ONE),
            ],
            ..DispatchHints::DEFAULT
        };
        assert_eq!(
            hints.kind_mask_for(SyntaxKind::IF_EXPR),
            green_masks::IF_LET_CHAINS | green_masks::IF_INT_LOWEST_HIGHEST_ONE
        );
        assert!(
            hints
                .extra_required_node_kinds(SyntaxKind::IF_EXPR)
                .is_empty(),
            "multiple KindGates on the same SyntaxKind must not prune with only the first gate's extra kinds"
        );

        let single = DispatchHints {
            kind_gates: &[KindGate::IfExpr(green_masks::IF_LET_CHAINS)],
            ..DispatchHints::DEFAULT
        };
        assert_eq!(
            single.extra_required_node_kinds(SyntaxKind::IF_EXPR),
            &[SyntaxKind::LET_EXPR]
        );
    }

    #[test]
    fn dep_gate_variants_enforce_dependency_and_fallback_ident_rules() {
        let mut deps = BTreeSet::new();
        deps.insert("once_cell".to_string());
        let fc = FileContext::builder(
            "src/lib.rs",
            RustMinorVersion::new(1, 98),
            RustEdition::Edition2024,
        )
        .known_deps(Some(Arc::new(deps)), None)
        .build();

        assert!(DepGate::None.is_eligible(SyntaxKind::PATH, &fc, |_| false));
        assert!(DepGate::Any(&["once_cell", "lazy_static"]).is_eligible(
            SyntaxKind::PATH,
            &fc,
            |_| false
        ));
        assert!(!DepGate::Any(&["lazy_static"]).is_eligible(SyntaxKind::PATH, &fc, |_| false));

        let per_kind = DepGate::PerKind(&[(SyntaxKind::USE_TREE, &["home"])]);
        assert!(!per_kind.is_eligible(SyntaxKind::USE_TREE, &fc, |_| false));
        assert!(per_kind.is_eligible(SyntaxKind::CALL_EXPR, &fc, |_| false));

        let macro_or_ident = DepGate::MacroDepOrIdent {
            dep: "assert_matches",
            fallback_ident: "matches",
        };
        assert!(!macro_or_ident.is_eligible(SyntaxKind::MACRO_CALL, &fc, |_| false));
        assert!(macro_or_ident.is_eligible(SyntaxKind::MACRO_CALL, &fc, |id| id == "matches"));
        assert!(macro_or_ident.is_eligible(SyntaxKind::IF_EXPR, &fc, |_| false));
    }
}
