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
                let per_kind_idents: &[KindGateCond] = match spec.dispatch.deps {
                    DepGate::PerKindAny(conds) => conds,
                    _ => &[],
                };
                let alias_calls: &[&'static str] = if spec.dispatch.widen_on_use_alias {
                    spec.dispatch.bare_call_names
                } else {
                    &[]
                };
                let alias_macros: &[MacroDispatch] = if spec.dispatch.widen_on_use_alias
                    || matches!(spec.dispatch.deps, DepGate::MacroDepOrIdent { .. })
                {
                    spec.dispatch.macros
                } else {
                    &[]
                };
                spec.filter
                    .required_all_idents
                    .iter()
                    .chain(spec.filter.required_any_ident.iter())
                    .chain(per_kind_idents.iter().flat_map(|c| c.any_ident.iter()))
                    .chain(alias_calls.iter())
                    .copied()
                    .chain(alias_macros.iter().map(|m| m.name))
            })
            .chain(["matches", "Lazy", "OnceCell", "OnceLock", "SyncWrapper"]);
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
    #[cfg(test)]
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
    pub(crate) const fn any(name: &'static str) -> Self {
        Self {
            name,
            required_tt_ident: None,
        }
    }
}

/// Declarative per-kind green gate owning both the green bitmask and `extra_required_node_kinds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KindGate {
    Attr(u8),
    BinExpr(u8),
    StmtList(u8),
    IfExpr(u8),
    Path(u8),
    PathExpr(u8),
    PathType(u8),
    MatchExpr(u8),
    WhileLetChain,
    LetElse,
    PtrFromRef,
    IfLetGuard,
    CStrBlock,
    NonZeroTry,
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
                | (Self::Path(_), SyntaxKind::PATH)
                | (Self::PathExpr(_), SyntaxKind::PATH_EXPR)
                | (Self::PathType(_), SyntaxKind::PATH_TYPE)
                | (Self::MatchExpr(_), SyntaxKind::MATCH_EXPR)
                | (Self::WhileLetChain, SyntaxKind::WHILE_EXPR)
                | (Self::LetElse, SyntaxKind::LET_STMT)
                | (Self::PtrFromRef, SyntaxKind::CAST_EXPR)
                | (Self::IfLetGuard, SyntaxKind::MATCH_ARM)
                | (Self::CStrBlock, SyntaxKind::BLOCK_EXPR)
                | (Self::NonZeroTry, SyntaxKind::TRY_EXPR)
        )
    }

    #[inline]
    pub(crate) const fn green_mask(self) -> u8 {
        match self {
            Self::Attr(m)
            | Self::BinExpr(m)
            | Self::StmtList(m)
            | Self::IfExpr(m)
            | Self::Path(m)
            | Self::PathExpr(m)
            | Self::PathType(m)
            | Self::MatchExpr(m) => m,
            Self::WhileLetChain => green_masks::WILDCARD,
            Self::LetElse
            | Self::PtrFromRef
            | Self::IfLetGuard
            | Self::CStrBlock
            | Self::NonZeroTry => 1,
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
                green_masks::IF_LET_WITH_ELSE_BLOCK => {
                    &[SyntaxKind::LET_EXPR, SyntaxKind::METHOD_CALL_EXPR]
                }
                green_masks::IF_CONDITIONAL_POP_OR_TAKE => &[SyntaxKind::METHOD_CALL_EXPR],
                green_masks::IF_INT_LOWEST_HIGHEST_ONE => &[SyntaxKind::BIN_EXPR],
                green_masks::IF_SLICE_SPLIT_OFF => {
                    &[SyntaxKind::LET_EXPR, SyntaxKind::METHOD_CALL_EXPR]
                }
                green_masks::IF_VEC_TRY_REMOVE => {
                    &[SyntaxKind::BIN_EXPR, SyntaxKind::METHOD_CALL_EXPR]
                }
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
                green_masks::BIN_STRIP_CIRCUMFIX | green_masks::BIN_IO_ERROR_KIND_MORE => {
                    &[SyntaxKind::METHOD_CALL_EXPR]
                }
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
            Self::MatchExpr(m) => match m {
                green_masks::MATCH_RESULT_FLATTEN | green_masks::MATCH_OPTION_AS_SLICE => {
                    &[SyntaxKind::CALL_EXPR]
                }
                green_masks::MATCH_OPTION_UNZIP => &[SyntaxKind::TUPLE_EXPR],
                green_masks::MATCH_CONST_OPTION_UNWRAP => &[SyntaxKind::MACRO_EXPR],
                green_masks::MATCH_TASK_READY => &[SyntaxKind::RETURN_EXPR],
                _ => &[],
            },
            Self::CStrBlock => &[SyntaxKind::CALL_EXPR],
            Self::NonZeroTry => &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::CALL_EXPR],
            Self::Attr(_) | Self::Path(_) | Self::PathExpr(_) | Self::PathType(_) => &[],
        }
    }
}

/// One disjunctive `(deps, idents)` condition for a specific `SyntaxKind` inside `DepGate::PerKindAny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KindGateCond {
    pub(crate) kind: SyntaxKind,
    pub(crate) any_dep: &'static [&'static str],
    pub(crate) any_ident: &'static [&'static str],
}

/// Declarative per-file external dependency gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DepGate {
    None,
    Any(&'static [&'static str]),
    PerKind(&'static [(SyntaxKind, &'static [&'static str])]),
    PerKindAny(&'static [KindGateCond]),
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
            Self::PerKindAny(conds) => {
                let mut saw_kind = false;
                for c in conds {
                    if c.kind != kind {
                        continue;
                    }
                    saw_kind = true;
                    let dep_ok = c.any_dep.is_empty()
                        || c.any_dep
                            .iter()
                            .any(|&d| file_ctx.has_dependency_anywhere(d));
                    let ident_ok =
                        c.any_ident.is_empty() || c.any_ident.iter().any(|&id| has_ident(id));
                    if dep_ok && ident_ok {
                        return true;
                    }
                }
                !saw_kind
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

    #[inline]
    pub(crate) fn widens_macro_dispatch_for_file(
        self,
        file_ctx: &FileContext,
        has_use_alias: bool,
    ) -> bool {
        matches!(
            self,
            Self::MacroDepOrIdent { dep, .. }
                if has_use_alias && file_ctx.has_dependency_anywhere(dep)
        )
    }
}

/// Declarative per-rule dispatch and green-prefilter hints attached directly to each `RuleSpec`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DispatchHints {
    pub(crate) methods: &'static [MethodDispatch],
    pub(crate) call_names: &'static [&'static str],
    pub(crate) bare_call_names: &'static [&'static str],
    pub(crate) macros: &'static [MacroDispatch],
    pub(crate) kind_gates: &'static [KindGate],
    pub(crate) deps: DepGate,
    pub(crate) widen_on_use_alias: bool,
}

impl DispatchHints {
    pub(crate) const DEFAULT: Self = Self {
        methods: &[],
        call_names: &[],
        bare_call_names: &[],
        macros: &[],
        kind_gates: &[],
        deps: DepGate::None,
        widen_on_use_alias: false,
    };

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
        self.deps.is_eligible(kind, file_ctx, has_ident)
    }

    /// Returns the fail-open green bitmask for `rk` (`green_masks::WILDCARD` when no gate applies).
    #[inline]
    pub(crate) fn kind_mask_for(&self, rk: SyntaxKind) -> u8 {
        let mut mask = 0u8;
        for &gate in self.kind_gates {
            if gate.matches_kind(rk) {
                mask |= gate.green_mask();
            }
        }
        if mask == 0 {
            green_masks::WILDCARD
        } else {
            mask
        }
    }

    /// Mathematically necessary extra node kinds (beyond `rk` itself) that must exist in a parsed
    /// AST for `(self, rk)` to match. Used ONLY when scanning a tree whose full `node_kinds` bitset
    /// was recorded (never for macro fragments whose tokens sit unparsed inside `TOKEN_TREE`).
    #[inline]
    pub(crate) fn extra_required_node_kinds(&self, rk: SyntaxKind) -> &'static [SyntaxKind] {
        let mut single: Option<KindGate> = None;
        for &gate in self.kind_gates {
            if gate.matches_kind(rk) {
                if single.is_some() {
                    return &[];
                }
                single = Some(gate);
            }
        }
        single.map_or(&[], KindGate::extra_required_node_kinds)
    }

    /// Returns `true` when any `KindGate::PathType` target leaf ident declared on `self` matches
    /// `has_ident_alias` (failing open to `has_any_alias` if an unmapped `PATH_TYPE` mask bit is present).
    #[inline]
    pub(crate) fn path_type_matches_alias(
        &self,
        has_ident_alias: impl Fn(&str) -> bool,
        has_any_alias: bool,
    ) -> bool {
        let mut mask = 0u8;
        for &gate in self.kind_gates {
            if let KindGate::PathType(m) = gate {
                mask |= m;
            }
        }
        if mask == 0 {
            return false;
        }
        let known = green_masks::PATH_TYPE_ONCE_CELL_LAZY
            | green_masks::PATH_TYPE_ONCE_CELL
            | green_masks::PATH_TYPE_SYNC_WRAPPER;
        if (mask & !known) != 0 {
            return has_any_alias;
        }
        ((mask & green_masks::PATH_TYPE_ONCE_CELL_LAZY) != 0 && has_ident_alias("Lazy"))
            || ((mask & green_masks::PATH_TYPE_ONCE_CELL) != 0 && has_ident_alias("OnceCell"))
            || ((mask & green_masks::PATH_TYPE_SYNC_WRAPPER) != 0 && has_ident_alias("SyncWrapper"))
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

    #[test]
    fn path_type_matches_alias_covers_sync_wrapper_bit() {
        let hints = DispatchHints {
            kind_gates: &[KindGate::PathType(green_masks::PATH_TYPE_SYNC_WRAPPER)],
            ..DispatchHints::DEFAULT
        };
        assert!(hints.path_type_matches_alias(|id| id == "SyncWrapper", false));
        assert!(!hints.path_type_matches_alias(|id| id == "OnceCell", false));
        assert!(!hints.path_type_matches_alias(|_| false, true));
    }
}
