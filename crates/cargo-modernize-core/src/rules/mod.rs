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

use crate::context::{FileContext, NodeEffectiveContext, TargetKind};
use crate::engine::CoordMapper;
use crate::preds::{PredEvalContext, Tri, eval_resolves_to_node, extract_binding_ident_str};
use crate::reexports::ReexportsTable;
use crate::rule::VerifiedBy;
use crate::scope::{
    ModuleScopeSummary, ParentScopeLoader, Res, extract_path_segments, lookup_prelude_item,
    summarize_source_file_scopes,
};
use crate::sugg::ReplacementKind;
use crate::syntax_adapter::ast::HasLoopBody;
use crate::syntax_adapter::ast::HasName;
use crate::syntax_adapter::{
    AstNode, RustEdition, SyntaxKind, SyntaxNode, TextRange, ast, ast_utils, strip_raw_ident,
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

/// Precomputed static dispatch metadata for a `RuleSpec`, avoiding runtime `&str` rule-ID
/// matching inside `DispatchTable::build_dual` on every file and doc block.
#[derive(Clone, Copy)]
pub(crate) struct CompiledSpecInfo {
    pub(crate) filter: CompiledDetectorFilter,
    pub(crate) method_names: &'static [&'static str],
    pub(crate) call_names: &'static [&'static str],
    pub(crate) macro_names_static: &'static [&'static str],
    pub(crate) is_assert_matches: bool,
    pub(crate) is_iter_repeat_n: bool,
    pub(crate) is_inspect: bool,
    pub(crate) attr_mask: u8,
    pub(crate) bin_expr_mask: u8,
    pub(crate) stmt_list_mask: u8,
    pub(crate) if_expr_mask: u8,
    pub(crate) is_let_else: bool,
    pub(crate) is_ptr_from_ref: bool,
    pub(crate) is_if_let_guard: bool,
    pub(crate) is_c_str_literals: bool,
    pub(crate) is_nonzero_try: bool,
    pub(crate) is_core_ffi: bool,
    pub(crate) has_dep_or_kind_gate: bool,
}

impl CompiledSpecInfo {
    fn compile(spec: &'static RuleSpec) -> Self {
        let id = spec.id;
        Self {
            filter: CompiledDetectorFilter::compile(&spec.filter),
            method_names: method_call_names_for_rule(id),
            call_names: call_expr_qualified_names_for_rule(id),
            macro_names_static: match id {
                "cfg-select" => &["cfg_if"],
                "build-script-cargo-directives" => &["println", "writeln"],
                "io-error-kind-more" => &["matches"],
                "os-str-display" => &[
                    "format",
                    "format_args",
                    "write",
                    "writeln",
                    "print",
                    "println",
                    "eprint",
                    "eprintln",
                    "panic",
                ],
                _ => &[],
            },
            is_assert_matches: id == "assert-matches",
            is_iter_repeat_n: id == "iter-repeat-n",
            is_inspect: id == "result-option-inspect",
            attr_mask: match id {
                "cfg-boolean-literals" => 1,
                "unsafe-attributes" => 2,
                _ => 0x80,
            },
            bin_expr_mask: match id {
                "bool-toggle" => 1,
                "ptr-addr-eq" => 2,
                "uint-bit-width" => 4,
                "strip-circumfix" => 8,
                _ => 0x80,
            },
            stmt_list_mask: match id {
                "bool-ok-or" => 1,
                "io-read-to-string" => 2,
                "build-hasher-hash-one" => 4,
                _ => 0x80,
            },
            if_expr_mask: match id {
                "let-chains" => 1,
                "bool-ok-or" => 2,
                "trim-affix" => 4,
                "vec-pop-if" | "vec-deque-pop-if" | "option-take-if" => 8,
                "int-lowest-highest-one" => 16,
                _ => 0x80,
            },
            is_let_else: id == "let-else",
            is_ptr_from_ref: id == "ptr-from-ref",
            is_if_let_guard: id == "if-let-guard",
            is_c_str_literals: id == "c-str-literals",
            is_nonzero_try: matches!(id, "nonzero-min-max" | "nonzero-const-block"),
            is_core_ffi: id == "core-ffi-c-types",
            has_dep_or_kind_gate: matches!(
                id,
                "std-is-terminal"
                    | "std-fs-file-lock"
                    | "std-io-pipe"
                    | "std-env-home-dir"
                    | "std-fs-set-times"
                    | "io-error-kind-more"
                    | "std-once-lock"
                    | "std-lazy-lock"
                    | "drop-guard"
                    | "offset-of-macro"
                    | "waker-noop"
                    | "std-future-primitives"
                    | "c-str-literals"
                    | "assert-matches"
            ),
        }
    }

    #[inline]
    pub(crate) fn macro_names_for_file(&self, file_ctx: &FileContext) -> &'static [&'static str] {
        if self.is_assert_matches {
            if !file_ctx.has_dependency_anywhere("assert_matches") {
                &["assert", "debug_assert"]
            } else {
                &[]
            }
        } else {
            self.macro_names_static
        }
    }

    /// Mathematically necessary extra node kinds (beyond `rk` itself) that must exist in a parsed
    /// AST for `(self, rk)` to match. Used ONLY when scanning a tree whose full `node_kinds` bitset
    /// was recorded (never for macro fragments whose tokens sit unparsed inside `TOKEN_TREE`).
    #[inline]
    pub(crate) fn extra_required_node_kinds(&self, rk: SyntaxKind) -> &'static [SyntaxKind] {
        match rk {
            SyntaxKind::LET_STMT if self.is_let_else => &[SyntaxKind::MATCH_EXPR],
            SyntaxKind::CAST_EXPR if self.is_ptr_from_ref => {
                &[SyntaxKind::REF_EXPR, SyntaxKind::PTR_TYPE]
            }
            SyntaxKind::MATCH_ARM if self.is_if_let_guard => {
                &[SyntaxKind::LET_EXPR, SyntaxKind::IF_EXPR]
            }
            SyntaxKind::IF_EXPR => match self.if_expr_mask {
                1 => &[SyntaxKind::LET_EXPR],
                4 => &[SyntaxKind::LET_EXPR, SyntaxKind::METHOD_CALL_EXPR],
                8 => &[SyntaxKind::METHOD_CALL_EXPR],
                16 => &[SyntaxKind::BIN_EXPR],
                _ => &[],
            },
            SyntaxKind::WHILE_EXPR if self.if_expr_mask == 1 => &[
                SyntaxKind::LET_EXPR,
                SyntaxKind::IF_EXPR,
                SyntaxKind::BREAK_EXPR,
            ],
            SyntaxKind::BIN_EXPR => match self.bin_expr_mask {
                1 => &[SyntaxKind::PREFIX_EXPR],
                2 => &[SyntaxKind::CAST_EXPR],
                4 => &[SyntaxKind::PATH_EXPR, SyntaxKind::METHOD_CALL_EXPR],
                8 => &[SyntaxKind::METHOD_CALL_EXPR],
                _ => &[],
            },
            SyntaxKind::STMT_LIST => match self.stmt_list_mask {
                1 => &[SyntaxKind::IF_EXPR, SyntaxKind::RETURN_EXPR],
                2 => &[SyntaxKind::LET_STMT],
                4 => &[SyntaxKind::LET_STMT, SyntaxKind::METHOD_CALL_EXPR],
                _ => &[],
            },
            SyntaxKind::BLOCK_EXPR if self.is_c_str_literals => &[SyntaxKind::CALL_EXPR],
            SyntaxKind::TRY_EXPR if self.is_nonzero_try => {
                &[SyntaxKind::METHOD_CALL_EXPR, SyntaxKind::CALL_EXPR]
            }
            _ => &[],
        }
    }
}

/// Returns the precompiled `CompiledSpecInfo` for any static `RuleSpec` via an O(1)
/// pointer-keyed `FxHashMap` initialized once per process (falling back to on-the-fly compile
/// for synthetic test rules not registered in `all_rule_specs()`).
#[inline]
pub(crate) fn compiled_spec_info(spec: &'static RuleSpec) -> CompiledSpecInfo {
    static MAP: OnceLock<FxHashMap<usize, CompiledSpecInfo>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let specs = all_rule_specs();
        let mut m = FxHashMap::with_capacity_and_hasher(specs.len() + 1, Default::default());
        for &sp in specs {
            m.insert(
                std::ptr::from_ref(sp) as usize,
                CompiledSpecInfo::compile(sp),
            );
        }
        m.insert(
            std::ptr::from_ref(&TEST_PANIC_RULE_SPEC) as usize,
            CompiledSpecInfo::compile(&TEST_PANIC_RULE_SPEC),
        );
        m
    });
    map.get(&(std::ptr::from_ref(spec) as usize))
        .copied()
        .unwrap_or_else(|| CompiledSpecInfo::compile(spec))
}

/// Static exact outer method names accepted by each `METHOD_CALL_EXPR` rule.
/// Returns an empty slice if the rule accepts arbitrary method names (wildcard).
fn method_call_names_for_rule(id: &str) -> &'static [&'static str] {
    match id {
        "iter-repeat-n" => &["take", "map"],
        "vec-from-fn" => &["collect"],
        "slice-as-array" => &["ok"],
        "array-windows" => &["windows"],
        "bool-ok-or" => &["ok_or", "ok_or_else"],
        "fs-exists" => &["try_exists"],
        "path-is-empty" => &["is_empty"],
        "pathbuf-into-string" => &["into_string", "map_err"],
        "file-create-new" => &["open"],
        "arc-unwrap-or-clone" => &["unwrap_or_else"],
        "arc-into-inner" => &["ok"],
        "cell-update" => &["set"],
        "local-key-cell-update" => &["with"],
        "box-into-non-null" => &["unwrap"],
        "local-key-cell-methods" => &["with"],
        "nonzero-min-max" | "nonzero-const-block" | "c-str-literals" => &["unwrap", "expect"],
        "int-lowest-highest-one" => &["then"],
        "result-flatten" => &["and_then"],
        "map-or-default" => &[
            "unwrap_or_default",
            "unwrap_or_else",
            "map_or_else",
            "map_or",
        ],
        "option-is-none-or" | "option-is-some-and" => &["map_or", "unwrap_or"],
        "option-get-or-insert-default" => &["get_or_insert_with"],
        "option-as-slice" => &["map_or", "unwrap_or", "unwrap_or_default"],
        "result-option-inspect" => &["map", "map_err"],
        "trim-affix" => &["unwrap_or", "unwrap_or_else"],
        "strip-circumfix" => &["and_then", "strip_suffix"],
        "from-utf8-lossy-owned" => &["into_owned", "to_owned", "to_string"],
        "char-max-len" => &["encode_utf8", "encode_utf16"],
        _ => &[],
    }
}

/// Exact final segment names accepted by `CALL_EXPR` rules that require a qualified `qual::leaf(...)`
/// path callee (cannot be matched via a bare `use ... as alias` call).
/// Returns an empty slice for rules that may resolve an aliased free-function callee (wildcard).
fn call_expr_qualified_names_for_rule(id: &str) -> &'static [&'static str] {
    match id {
        "io-error-other" => &["new"],
        "std-fs-file-lock" => &[
            "new",
            "lock_exclusive",
            "lock_shared",
            "try_lock_exclusive",
            "try_lock_shared",
            "unlock",
        ],
        "std-once-lock" => &["new", "with_value"],
        "box-into-non-null" => &["new_unchecked", "from_raw"],
        "non-null-from-ref" => &["from"],
        "size-of-prelude" => &["size_of", "size_of_val", "align_of", "align_of_val"],
        "duration-units" => &["from_secs"],
        "c-str-literals" => &["from_bytes_with_nul_unchecked"],
        "string-leak" => &["leak"],
        "str-from-utf8" => &[
            "from_utf8",
            "from_utf8_mut",
            "from_utf8_unchecked",
            "from_utf8_unchecked_mut",
        ],
        "std-future-primitives" => &["poll_fn", "pending", "ready"],
        "std-env-home-dir" => &["home_dir"],
        _ => &[],
    }
}

/// Sound per-`(rule_id, root_kind)` dependency/token eligibility gate matching the exact
/// `file_ctx.has_dependency(...)` guards checked inside rule detectors so inactive external-crate
/// rules never enter `DispatchTable` or materialize red nodes.
pub(crate) fn rule_kind_eligible_for_file(
    rule_id: &str,
    kind: SyntaxKind,
    file_ctx: &FileContext,
    has_matches_ident: bool,
) -> bool {
    match (rule_id, kind) {
        ("std-is-terminal", SyntaxKind::USE_TREE) => {
            file_ctx.has_dependency_anywhere("is-terminal")
        }
        ("std-is-terminal", SyntaxKind::CALL_EXPR) => {
            file_ctx.has_dependency_anywhere("atty")
                || file_ctx.has_dependency_anywhere("is-terminal")
        }
        ("std-fs-file-lock", SyntaxKind::USE_TREE) => file_ctx.has_dependency_anywhere("fs2"),
        ("std-fs-file-lock", SyntaxKind::CALL_EXPR) => {
            file_ctx.has_dependency_anywhere("fs2") || file_ctx.has_dependency_anywhere("fd-lock")
        }
        ("std-io-pipe", _) => file_ctx.has_dependency_anywhere("os_pipe"),
        ("std-env-home-dir", SyntaxKind::USE_TREE | SyntaxKind::CALL_EXPR) => {
            file_ctx.has_dependency_anywhere("home")
        }
        ("std-env-home-dir", SyntaxKind::ATTR) => true,
        ("std-fs-set-times", _) => file_ctx.has_dependency_anywhere("filetime"),
        ("io-error-kind-more", _) => file_ctx.has_dependency_anywhere("libc"),
        ("std-once-lock", _) => file_ctx.has_dependency_anywhere("once_cell"),
        ("std-lazy-lock", SyntaxKind::MACRO_CALL) => {
            file_ctx.has_dependency_anywhere("lazy_static")
        }
        ("std-lazy-lock", SyntaxKind::PATH_TYPE) => file_ctx.has_dependency_anywhere("once_cell"),
        ("drop-guard", _) => file_ctx.has_dependency_anywhere("scopeguard"),
        ("offset-of-macro", _) => file_ctx.has_dependency_anywhere("memoffset"),
        ("waker-noop", _) => {
            file_ctx.has_dependency_anywhere("futures")
                || file_ctx.has_dependency_anywhere("futures-task")
                || file_ctx.has_dependency_anywhere("futures-util")
        }
        ("std-future-primitives", _) => {
            file_ctx.has_dependency_anywhere("futures")
                || file_ctx.has_dependency_anywhere("futures-util")
        }
        ("cfg-select", _) => file_ctx.has_dependency_anywhere("cfg-if"),
        ("c-str-literals", SyntaxKind::MACRO_CALL) => file_ctx.has_dependency_anywhere("cstr"),
        ("assert-matches", SyntaxKind::MACRO_CALL) => {
            file_ctx.has_dependency_anywhere("assert_matches") || has_matches_ident
        }
        _ => true,
    }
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

    /// Resolves a single-segment external crate root (e.g. `futures` in `use futures::{future::ready};`)
    /// without treating it as a bare local item, returning `Tri::No` when locally shadowed (`mod futures {}`).
    pub(crate) fn resolves_crate_root_to_external_dep(
        &self,
        crate_name: &str,
        at_node: &SyntaxNode,
    ) -> Tri {
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        let under_cfg_test = self.effective_under_cfg_test(at_node);
        let anchor = self.scope_anchor_for(at_node);
        match crate::scope::resolve_path_at_in_context_with_prefix(
            false,
            &[crate_name, "__crate_root_probe"],
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
            self.file_scope.get(),
            &effective_env_tier,
            effective_msrv,
            self.file_ctx,
            under_cfg_test,
            self.parent_loader,
        ) {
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
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        let under_cfg_test = self.effective_under_cfg_test(at_node);
        let anchor = self.scope_anchor_for(at_node);
        match crate::scope::resolve_path_at_in_context_with_prefix(
            false,
            &[ident],
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
            self.file_scope.get(),
            &effective_env_tier,
            effective_msrv,
            self.file_ctx,
            under_cfg_test,
            self.parent_loader,
        ) {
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
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        let under_cfg_test = self.effective_under_cfg_test(at_node);
        let anchor = self.scope_anchor_for(at_node);
        match crate::scope::resolve_path_at_in_context_with_prefix(
            false,
            &[prim, "__primitive_probe"],
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
            self.file_scope.get(),
            &effective_env_tier,
            effective_msrv,
            self.file_ctx,
            under_cfg_test,
            self.parent_loader,
        ) {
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
        let (effective_env_tier, effective_msrv) =
            self.coord
                .compute_env_and_msrv(at_node, self.file_ctx, self.has_msrv_attr_in_tree);
        let under_cfg_test = self.effective_under_cfg_test(at_node);
        let anchor = self.scope_anchor_for(at_node);
        match crate::scope::resolve_path_at_in_context_with_prefix(
            false,
            &["str", fn_name],
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
            self.file_scope.get(),
            &effective_env_tier,
            effective_msrv,
            self.file_ctx,
            under_cfg_test,
            self.parent_loader,
        ) {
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
        let under_cfg_test = self.effective_under_cfg_test(at_node);
        let anchor = self.scope_anchor_for(at_node);
        if matches!(
            ident,
            "size_of" | "size_of_val" | "align_of" | "align_of_val" | "drop"
        ) && (is_bound_as_local_value(ident, at_node)
            || (anchor != at_node && is_bound_as_local_value(ident, anchor)))
        {
            return Tri::No;
        }
        match crate::scope::resolve_path_at_in_context_with_prefix(
            false,
            &[ident],
            anchor,
            self.coord.fragment_node_for(at_node),
            self.coord.intermediate_hosts(),
            self.file_scope.get(),
            &effective_env_tier,
            effective_msrv,
            self.file_ctx,
            under_cfg_test,
            self.parent_loader,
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
        fc_none.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::new()));
        let out_none = scan_file_default(src, &fc_none, &cat.ast_rules);
        assert!(
            out_none.findings.is_empty(),
            "expected zero findings without declared crate deps, got: {:?}",
            out_none.findings
        );

        // With `memoffset` at MSRV 1.81: nested `inner.len` must stay silent until 1.82.
        let mut fc_181 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 81), RustEdition::Edition2024);
        fc_181.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
            "memoffset".to_string(),
        ])));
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
        fc_all.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
            "lazy_static".to_string(),
            "is_terminal".to_string(),
            "cstr".to_string(),
            "assert_matches".to_string(),
            "fs2".to_string(),
            "fd_lock".to_string(),
            "memoffset".to_string(),
        ])));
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

    #[test]
    fn filter_ident_table_fits_in_bitset_and_method_call_dispatch_covers_specs() {
        let tbl = filter_ident_table();
        assert!(
            tbl.len() <= 512,
            "filter_ident_table grew to {} entries, exceeding 512-bit ident_bits capacity",
            tbl.len()
        );
        for spec in all_rule_specs() {
            let cf = compiled_spec_info(spec).filter;
            assert_eq!(
                cf,
                CompiledDetectorFilter::compile(&spec.filter),
                "compiled_spec_info filter mismatch for `{}`",
                spec.id
            );
        }
        assert!(method_call_names_for_rule("unknown-future-rule").is_empty());
        assert_eq!(method_call_names_for_rule("vec-from-fn"), &["collect"]);
        assert_eq!(method_call_names_for_rule("arc-into-inner"), &["ok"]);
    }

    #[test]
    fn round2_outer_attributes_preserved_across_rules() {
        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        let src = r#"
use std::fs::OpenOptions;
use std::io::{Error, ErrorKind};
use std::path::Path;

fn f(_v: &i32) {}

pub fn demo(
    opt: Option<i32>,
    res: Result<Result<i32, &str>, &str>,
    s: &str,
    cond: bool,
    p: &Path,
    x: u32,
    val: &i32,
    mut_val: &mut i32,
    ptr_a: *const i32,
    ptr_b: *const i32,
    mut flag: bool,
) {
    #[allow(unused)]
    opt.map(|v| { f(&v); v });
    #[allow(unused)]
    opt.as_ref().map_or(&[][..], core::slice::from_ref);
    #[allow(unused)]
    core::mem::size_of::<u32>();
    #[allow(unused)]
    s.strip_prefix("a").unwrap_or(s);
    #[allow(unused)]
    res.and_then(|v| v);
    #[allow(unused)]
    cond.then_some(()).ok_or(0);
    #[allow(unused)]
    Error::new(ErrorKind::Other, "e");
    #[allow(unused)]
    OpenOptions::new().read(true).write(true).create_new(true).open(p);
    #[allow(unused)]
    u32::BITS - x.leading_zeros();
    #[allow(unused)]
    &*val as *const _;
    #[allow(unused)]
    &mut *mut_val as *mut _;
    #[allow(unused)]
    ptr_a as *const () == ptr_b as *const ();
    #[allow(unused)]
    flag = !flag;
}
"#;
        let out = scan_file_default(src, &fc, &cat.ast_rules);
        for expected in [
            "result-option-inspect",
            "option-as-slice",
            "size-of-prelude",
            "trim-affix",
            "result-flatten",
            "bool-ok-or",
            "io-error-other",
            "file-create-new",
            "uint-bit-width",
            "ptr-from-ref",
            "ptr-addr-eq",
            "bool-toggle",
        ] {
            let matching: Vec<_> = out
                .findings
                .iter()
                .filter(|f| f.rule_id == expected)
                .collect();
            assert!(
                !matching.is_empty(),
                "expected finding for `{expected}` in {:?}",
                out.findings
            );
            for finding in matching {
                let slice = &src[finding.byte_range.clone()];
                assert!(
                    !slice.contains("#[allow(unused)]"),
                    "`{expected}` byte_range must exclude outer attribute `#[allow(unused)]`, got `{slice}`"
                );
                let repl = finding
                    .suggested_replacement
                    .as_deref()
                    .unwrap_or_else(|| panic!("`{expected}` should emit a replacement"));
                assert!(
                    !repl.contains("#[allow(unused)]"),
                    "`{expected}` replacement must not duplicate outer attribute `#[allow(unused)]`, got `{repl}`"
                );
            }
        }
    }

    #[test]
    fn round2_nostd_tier_and_const_metadata_invariants() {
        use crate::context::EnvTier;
        use crate::inventory::CrateTier;
        use crate::rule::{RuleDefault, VerifiedBy};

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let meta = |id: &str| {
            cat.entries
                .iter()
                .find(|m| m.id == id)
                .unwrap_or_else(|| panic!("missing passport `{id}`"))
        };

        // 1. `lang`/`note`/`edition`-only passports without `const = true` must NOT derive `const_allowed = true`.
        for id in [
            "async-fn-in-trait",
            "async-closure",
            "newly-unsafe-env-functions",
            "intoiterator-box-slice",
            "build-script-cargo-directives",
            "build-script-cargo-error",
            "cargo-check-cfg",
            "cargo-lints-unused-deps",
            "cargo-min-publish-age",
            "split-at-checked",
            "strict-provenance",
            "int-format-into",
            "slice-first-last-chunk",
        ] {
            assert!(
                !meta(id).const_allowed,
                "`{id}` must have `const_allowed == false`"
            );
        }

        // 2. Const-valid lang/edition/lib passports must have `const_allowed == true`.
        for id in [
            "never-type",
            "offset-of-macro",
            "let-chains",
            "let-else",
            "c-str-literals",
            "ptr-from-ref",
            "waker-noop",
            "exclusive-range-pattern",
            "trait-upcasting",
            "const-mut-refs-and-stdlib",
            "associated-type-bounds",
            "unsafe-attributes",
            "unsafe-extern",
            "precise-capturing",
            "expect-lint-attr",
            "if-let-guard",
            "cfg-boolean-literals",
            "generic-arg-infer",
            "static-mut-references",
            "gen-keyword-reservation",
        ] {
            assert!(
                meta(id).const_allowed,
                "`{id}` must have `const_allowed == true`"
            );
        }

        // 3. `crate_tier` and `default` metadata checks.
        for id in [
            "cfg-select",
            "trim-affix",
            "size-of-prelude",
            "core-range-copy",
            "allocator-api",
            "ptr-from-ref",
            "waker-noop",
            "slice-first-last-chunk",
            "exclusive-range-pattern",
        ] {
            assert_eq!(meta(id).crate_tier, CrateTier::Core, "`{id}` tier");
        }
        for id in [
            "intoiterator-box-slice",
            "arc-into-inner",
            "new-zeroed-uninit-alloc",
            "vec-push-mut",
        ] {
            assert_eq!(meta(id).crate_tier, CrateTier::Alloc, "`{id}` tier");
        }
        for id in [
            "newly-unsafe-env-functions",
            "std-fs-set-times",
            "rwlock-downgrade",
        ] {
            assert_eq!(meta(id).crate_tier, CrateTier::Std, "`{id}` tier");
        }
        assert_eq!(meta("result-option-inspect").default, RuleDefault::Off);
        assert_eq!(meta("pin-macro").verified_by, Some(VerifiedBy::Build));
        assert_eq!(
            meta("uint-bit-width").verified_by,
            Some(VerifiedBy::Reading)
        );
        assert_eq!(
            meta("int-lowest-highest-one").verified_by,
            Some(VerifiedBy::Reading)
        );

        // 4. Core-tier rules actually fire under `#![no_std]` (`EnvTier::NoStd { alloc: false }`).
        let nostd_src = r#"
#![no_std]
use core::task::Waker;

cfg_if::cfg_if! {
    if #[cfg(unix)] { pub const A: usize = 1; } else { pub const A: usize = 2; }
}
pub const OFF: usize = memoffset::offset_of!(Pair, b);
pub struct Pair { pub a: u8, pub b: u32 }
pub const W: &Waker = futures_task::noop_waker_ref();
pub const fn ptr_const(x: &u32) -> *const u32 { &*x as *const _ }
pub fn runtime(s: &str) -> (&str, usize) {
    (s.strip_prefix("x").unwrap_or(s), core::mem::size_of::<u32>())
}
"#;
        let mut fc_nostd =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);
        fc_nostd.env_tier = EnvTier::NoStd { alloc: false };
        let out_nostd = scan_file_default(nostd_src, &fc_nostd, &cat.ast_rules);
        let nostd_ids: Vec<&str> = out_nostd
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        for expected in [
            "cfg-select",
            "offset-of-macro",
            "waker-noop",
            "ptr-from-ref",
            "trim-affix",
            "size-of-prelude",
        ] {
            assert!(
                nostd_ids.contains(&expected),
                "`{expected}` failed to fire under `#![no_std]`: got {nostd_ids:?}"
            );
        }

        // 5. `ptr-from-ref` `&mut` in `const fn` requires MSRV >= 1.83 (`const_mut_refs`).
        let ptr_const_mut = "pub const fn pm(x: &mut u32) -> *mut u32 { &mut *x as *mut _ }\n";
        let fc_176 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 76), RustEdition::Edition2021);
        let out_176 = scan_file_default(ptr_const_mut, &fc_176, &cat.ast_rules);
        assert!(
            !out_176.findings.iter().any(|f| f.rule_id == "ptr-from-ref"),
            "`core::ptr::from_mut` in `const fn` must not fire below MSRV 1.83"
        );
        let fc_183 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 83), RustEdition::Edition2021);
        let out_183 = scan_file_default(ptr_const_mut, &fc_183, &cat.ast_rules);
        assert!(
            out_183.findings.iter().any(|f| f.rule_id == "ptr-from-ref"),
            "`core::ptr::from_mut` in `const fn` should fire at MSRV 1.83+"
        );

        // 6. `unsafe-extern` must still fire inside `const` blocks/items (`const = true`).
        let extern_in_const = "const _: () = { extern \"C\" { fn f(); } };\n";
        let out_extern = scan_file_default(extern_in_const, &fc_183, &cat.ast_rules);
        assert!(
            out_extern
                .findings
                .iter()
                .any(|f| f.rule_id == "unsafe-extern"),
            "`unsafe-extern` must fire inside const contexts"
        );
    }

    #[test]
    fn round2_file_create_new_is_terminal_cstr_oncelock_and_waker_noop() {
        use crate::rule::Applicability;

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        // 1. `file-create-new`: `.read(true).write(true).create_new(true)` is MachineApplicable;
        //    write-only `.write(true).create_new(true)` is downgraded to MaybeIncorrect with O_WRONLY note.
        let fcn_src = r#"
use std::fs::OpenOptions;
use std::path::Path;
pub fn f(p: &Path) {
    let _ = OpenOptions::new().read(true).write(true).create_new(true).open(p);
    let _ = OpenOptions::new().write(true).create_new(true).open(p);
}
"#;
        let fcn_out = scan_file_default(fcn_src, &fc, &cat.ast_rules);
        assert_eq!(fcn_out.findings.len(), 2);
        assert_eq!(
            fcn_out.findings[0].applicability,
            Some(Applicability::MachineApplicable)
        );
        assert_eq!(
            fcn_out.findings[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert!(
            fcn_out.findings[1]
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("O_WRONLY"))
        );

        // 2. `std-is-terminal`: both `atty::is` (Windows FILE_TYPE_PIPE/msys- divergence) and `is_terminal::IsTerminal` (sealed) are MaybeIncorrect.
        let term_src = r#"
use is_terminal::IsTerminal;
pub fn t() -> (bool, bool) {
    (atty::is(atty::Stream::Stdout), is_terminal::IsTerminal::is_terminal(&std::io::stdout()))
}
"#;
        let term_out = scan_file_default(term_src, &fc, &cat.ast_rules);
        let term_findings: Vec<_> = term_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "std-is-terminal")
            .collect();
        assert_eq!(term_findings.len(), 3);
        assert_eq!(
            term_findings[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            term_findings[1].applicability,
            Some(Applicability::MaybeIncorrect)
        );
        assert_eq!(
            term_findings[2].applicability,
            Some(Applicability::MaybeIncorrect)
        );

        // 3. `c-str-literals`: `#[macro_use]` `cstr!(b"...")` / `cstr!(br#"..."#)` and `.expect(dynamic)` rejection.
        let cstr_src = r##"
#[macro_use]
extern crate cstr;
use core::ffi::CStr;
fn dyn_msg() -> &'static str { "msg" }
pub fn c() -> (&'static CStr, &'static CStr, &'static CStr) {
    let a = cstr!(b"hello");
    let b = cstr!(br#"hi "q""#);
    let neg = CStr::from_bytes_with_nul(b"ok\0").expect(dyn_msg());
    (a, b, neg)
}
"##;
        let cstr_out = scan_file_default(cstr_src, &fc, &cat.ast_rules);
        let cstr_repls: Vec<Option<&str>> = cstr_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "c-str-literals")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            cstr_repls,
            vec![Some("c\"hello\""), Some("cr#\"hi \"q\"\"#")]
        );

        // 4. `std-once-lock`: `OnceCell::with_value(...)` fires in both sync and unsync.
        let oc_src = r#"
pub fn oc() {
    let _a = once_cell::sync::OnceCell::with_value(1u32);
    let _b = once_cell::unsync::OnceCell::with_value(2u32);
}
"#;
        let oc_out = scan_file_default(oc_src, &fc, &cat.ast_rules);
        assert_eq!(
            oc_out
                .findings
                .iter()
                .filter(|f| f.rule_id == "std-once-lock")
                .count(),
            2
        );

        // 5. `waker-noop`: dependency gate + const gate (`noop_waker_ref` ok, owned `noop_waker` not const).
        let waker_src = r#"
use core::task::Waker;
pub const W1: &Waker = futures_task::noop_waker_ref();
pub const W2: Waker = futures_task::noop_waker();
pub fn w() -> Waker { futures::task::noop_waker() }
"#;
        let mut fc_no_deps = fc.clone();
        fc_no_deps.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::new()));
        let out_no_deps = scan_file_default(waker_src, &fc_no_deps, &cat.ast_rules);
        assert!(
            !out_no_deps
                .findings
                .iter()
                .any(|f| f.rule_id == "waker-noop"),
            "`waker-noop` must stay silent without futures dependency"
        );
        let mut fc_with_dep = fc.clone();
        fc_with_dep.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
            "futures-task".to_string(),
        ])));
        let out_with_dep = scan_file_default(waker_src, &fc_with_dep, &cat.ast_rules);
        let waker_repls: Vec<Option<&str>> = out_with_dep
            .findings
            .iter()
            .filter(|f| f.rule_id == "waker-noop")
            .map(|f| f.suggested_replacement.as_deref())
            .collect();
        assert_eq!(
            waker_repls,
            vec![
                Some("core::task::Waker::noop()"),
                Some("core::task::Waker::noop().clone()"),
            ],
            "expected const `noop_waker_ref()` and runtime `noop_waker()` only (skipping const `noop_waker()`)"
        );
    }

    #[test]
    fn v033_audit_soundness_and_precision_regressions() {
        use crate::rule::Applicability;

        let cat = CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        // 1. `nonzero-min-max`: renamed signed type (`NonZeroI8 as NonZeroU8`) and local `mod core`
        //    must NEVER trigger silent value corruption (`1 -> -128`, `7 -> 255`).
        let nz_src = r#"
mod case_a {
    use std::num::NonZeroI8 as NonZeroU8;
    pub const V: i8 = NonZeroU8::new(1).unwrap().get();
}
mod case_b {
    use std::num::NonZeroU8;
    mod core { pub mod primitive { pub mod u8 { pub const MAX: u8 = 7; } } }
    pub const N: u8 = NonZeroU8::new(core::primitive::u8::MAX).unwrap().get();
}
"#;
        let nz_out = scan_file_default(nz_src, &fc, &cat.ast_rules);
        assert!(
            !nz_out
                .findings
                .iter()
                .any(|f| f.rule_id == "nonzero-min-max"),
            "nonzero-min-max must reject aliased signed NonZero and shadowed core::primitive: {:?}",
            nz_out.findings
        );

        // 2. Collective multi-site unused-import downgrading (main AST + macro fragments).
        let multi_unused_src = r#"
use std::ffi::CStr;
use std::fs::OpenOptions;
use std::io::{Error, ErrorKind};
use std::path::Path;

pub fn f(p1: &Path, p2: &Path) -> std::io::Result<()> {
    let _ = OpenOptions::new().read(true).write(true).create_new(true).open(p1)?;
    let _ = OpenOptions::new().read(true).write(true).create_new(true).open(p2)?;
    let _ = (Error::new(ErrorKind::Other, "a"), Error::new(ErrorKind::Other, "b"));
    let _ = std::vec![
        CStr::from_bytes_with_nul(b"a\0").unwrap(),
        CStr::from_bytes_with_nul(b"b\0").unwrap(),
    ];
    Ok(())
}
"#;
        let mu_out = scan_file_default(multi_unused_src, &fc, &cat.ast_rules);
        assert_eq!(mu_out.findings.len(), 6, "findings: {:?}", mu_out.findings);
        assert!(
            mu_out
                .findings
                .iter()
                .all(|f| f.applicability == Some(Applicability::MaybeIncorrect)),
            "all 6 collective unused-import findings must downgrade to MaybeIncorrect: {:?}",
            mu_out.findings
        );

        // 3. Macro-fragment local shadowing (`std::vec![{ struct Duration; ... }]`) and
        //    opaque statement macro (`def_dur!();`) in block scope.
        let frag_shadow_src = r#"
use std::time::Duration;
macro_rules! def_dur {
    () => {
        pub struct Duration;
        impl Duration { pub fn from_secs(_: u64) {} }
    };
}
pub fn frag_local() {
    let _ = std::vec![{
        struct Duration;
        impl Duration { fn from_secs(_: u64) {} }
        Duration::from_secs(60)
    }];
}
pub fn macro_decl() {
    def_dur!();
    Duration::from_secs(60);
}
"#;
        let fs_out = scan_file_default(frag_shadow_src, &fc, &cat.ast_rules);
        let dur_hits: Vec<_> = fs_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "duration-units")
            .collect();
        assert_eq!(
            dur_hits.len(),
            1,
            "fragment-local `struct Duration` must be rejected; only `def_dur!()` site should remain: {dur_hits:?}"
        );
        assert_eq!(
            dur_hits[0].applicability,
            Some(Applicability::MaybeIncorrect),
            "opaque block macro `def_dur!()` must downgrade `duration-units` to MaybeIncorrect"
        );

        // 4. `unsafe-extern` under `#![forbid(unsafe_code)]` in Edition 2021 downgrades to MaybeIncorrect.
        let fc_ed2021 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2021);
        let ue_src = "#![forbid(unsafe_code)]\nextern \"C\" { pub fn abs(x: i32) -> i32; }\n";
        let ue_out = scan_file_default(ue_src, &fc_ed2021, &cat.ast_rules);
        assert_eq!(ue_out.findings.len(), 1);
        assert_eq!(
            ue_out.findings[0].applicability,
            Some(Applicability::MaybeIncorrect)
        );

        // 5. `build-script-cargo-directives` respects block-local `use my_log::println;`.
        let mut fc_build = fc.clone();
        fc_build.target_kind = TargetKind::CustomBuild;
        let build_src = r#"
mod my_log {
    #[macro_export]
    macro_rules! my_println { ($($t:tt)*) => {}; }
    pub use crate::my_println as println;
}
fn main() {
    use my_log::println;
    println!("cargo:rerun-if-changed=foo");
}
"#;
        let build_out = scan_file_default(build_src, &fc_build, &cat.ast_rules);
        assert!(
            !build_out
                .findings
                .iter()
                .any(|f| f.rule_id == "build-script-cargo-directives"),
            "block-local `use my_log::println` must suppress build-script-cargo-directives: {:?}",
            build_out.findings
        );

        // 6. `#[expect(unsafe_code)]` on `c-str-literals` and `#[expect(clippy::unwrap_used)]` on `box-into-non-null`.
        let expect_src = r#"
#[expect(unsafe_code)]
pub fn c() -> &'static std::ffi::CStr {
    unsafe { std::ffi::CStr::from_bytes_with_nul_unchecked(b"ok\0") }
}
#[expect(clippy::unwrap_used)]
pub fn b(v: Box<i32>) -> core::ptr::NonNull<i32> {
    core::ptr::NonNull::new(Box::into_raw(v)).unwrap()
}
"#;
        let exp_out = scan_file_default(expect_src, &fc, &cat.ast_rules);
        assert_eq!(
            exp_out.findings.len(),
            2,
            "findings: {:?}",
            exp_out.findings
        );
        assert!(
            exp_out
                .findings
                .iter()
                .all(|f| f.applicability == Some(Applicability::MaybeIncorrect)),
            "both #[expect] sites must downgrade to MaybeIncorrect: {:?}",
            exp_out.findings
        );

        // 7. `FOR_EXPR` iterable `break` escapes outer `loop` (not `for`), `if-let-guard` rejects
        //    subsequent guarded arms, and `is_safe_to_move_after` catches 3 live-borrow patterns.
        let cf_and_move_src = r#"
pub fn for_iter_break(cond: bool, stop: bool) -> Result<(), ()> {
    loop {
        let _r: Result<(), ()> = if cond {
            Ok(())
        } else {
            Err(for _ in (if stop { break Ok(()) } else { 0..1 }) {})
        };
    }
}
pub fn guarded_fallthrough(v: Option<Option<u32>>, n: &mut u32) {
    match v {
        Some(s) => {
            if let Some(_) = s {}
        }
        _ if { *n += 1; false } => {}
        _ => {}
    }
}
fn stash<'a>(v: &mut Vec<&'a [u8]>, b: &'a [u8]) { v.push(b); }
struct Holder<'a> { s: &'a [u8] }
pub fn live_borrows(buf: Vec<u8>, cond: bool) -> (String, String, String) {
    let mut refs = Vec::new();
    stash(&mut refs, &buf);
    let s1 = String::from_utf8_lossy(&buf).into_owned();
    let _ = refs.len();
    let mut h = Holder { s: &[] };
    h.s = &buf;
    let s2 = String::from_utf8_lossy(&buf).into_owned();
    let _ = h.s.len();
    let mut slot = None;
    if cond { slot = Some(buf.as_slice()); }
    let s3 = String::from_utf8_lossy(&buf).into_owned();
    let _ = slot;
    (s1, s2, s3)
}
"#;
        let cm_out = scan_file_default(cf_and_move_src, &fc, &cat.ast_rules);
        assert!(
            !cm_out.findings.iter().any(|f| matches!(
                f.rule_id.as_str(),
                "bool-ok-or" | "if-let-guard" | "from-utf8-lossy-owned"
            )),
            "escaping FOR_EXPR iterable break, guarded fallthrough, and 3 live-borrow patterns must stay silent: {:?}",
            cm_out.findings
        );

        // 8. `std-future-primitives` rejects local `mod futures` even on grouped imports when `futures` dep exists.
        let mut fc_fut = fc.clone();
        fc_fut.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
            "futures".to_string(),
        ])));
        let local_fut_src = r#"
mod futures {
    pub mod future {
        pub fn ready() -> u8 { 1 }
        pub fn pending() -> u8 { 2 }
    }
}
use futures::future::{ready, pending};
use futures::{future::ready as r2};
pub fn sum() -> u8 { ready() + pending() + r2() }
"#;
        let fut_out = scan_file_default(local_fut_src, &fc_fut, &cat.ast_rules);
        assert!(
            !fut_out
                .findings
                .iter()
                .any(|f| f.rule_id == "std-future-primitives"),
            "grouped import from local `mod futures` must not fire std-future-primitives: {:?}",
            fut_out.findings
        );

        // 9. Edition 2015 `#![no_std]` allows implicit `core::` in `qualify_root_mod`, and
        //    `unsafe-attributes` preserves trailing `//` comment before `)`.
        let mut fc_ed2015_nostd =
            FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2015);
        fc_ed2015_nostd.env_tier = crate::context::EnvTier::NoStd { alloc: false };
        let ed2015_src = r#"#![no_std]
pub fn to_ptr(val: &i32) -> *const i32 {
    &*val as *const _
}
#[export_name = "my_sym" // comment
]
pub extern "C" fn sym() {}
"#;
        let ed2015_out = scan_file_default(ed2015_src, &fc_ed2015_nostd, &cat.ast_rules);
        assert!(
            ed2015_out
                .findings
                .iter()
                .any(|f| f.rule_id == "ptr-from-ref"
                    && f.suggested_replacement
                        .as_deref()
                        .is_some_and(|r| r.contains("core::ptr::from_ref"))),
            "Edition 2015 #![no_std] must emit core::ptr::from_ref without explicit extern crate core: {:?}",
            ed2015_out.findings
        );
        assert!(
            ed2015_out
                .findings
                .iter()
                .any(|f| f.rule_id == "unsafe-attributes"
                    && f.suggested_replacement.as_deref().is_some_and(
                        |r| r.contains("unsafe(export_name = \"my_sym\" // comment\n)")
                    )),
            "unsafe-attributes with trailing line comment must emit valid newline before `)`: {:?}",
            ed2015_out.findings
        );
    }

    #[test]
    fn v035_audit_soundness_regressions() {
        use crate::rule::Applicability;
        let cat = crate::CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        // 1. B1: `build-script-cargo-directives` recognizes `rustc-link-arg-cdylib` even with `links`.
        let mut fc_build = fc.clone();
        fc_build.target_kind = crate::context::TargetKind::CustomBuild;
        fc_build.has_links = true;
        let build_src = r#"fn main() {
    println!("cargo:rustc-link-arg-cdylib=-Wl,-dead_strip");
}
"#;
        let build_out = scan_file_default(build_src, &fc_build, &cat.ast_rules);
        let build_hit = build_out
            .findings
            .iter()
            .find(|f| f.rule_id == "build-script-cargo-directives")
            .expect("expected build-script-cargo-directives hit");
        assert_eq!(
            build_hit.suggested_replacement.as_deref(),
            Some("\"cargo::rustc-link-arg-cdylib=-Wl,-dead_strip\""),
            "must NOT rewrite rustc-link-arg-cdylib to cargo::metadata"
        );
        assert_eq!(
            build_hit.applicability,
            Some(Applicability::MachineApplicable)
        );

        // 2. B2: Nested qualified macro under a shadowed outer macro must NOT stay MachineApplicable.
        let nested_shadow_src = r#"
mod shadow {
    #[macro_export]
    macro_rules! assert_eq { ($e:expr) => { 1u8 }; }
    pub use assert_eq;
}
use shadow as core;
use std::time::Duration;
pub fn f() -> u8 {
    core::assert_eq!(std::vec![Duration::from_secs(60)])
}
"#;
        let ns_out = scan_file_default(nested_shadow_src, &fc, &cat.ast_rules);
        let ns_hit = ns_out
            .findings
            .iter()
            .find(|f| f.rule_id == "duration-units")
            .expect("expected duration-units finding");
        assert_eq!(
            ns_hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "shadowed outer core::assert_eq! must downgrade inner std::vec! finding: {ns_hit:?}"
        );

        // 3. B4 + S7: `task-ready` `Poll::Ready(()) => {}` must NOT be MachineApplicable, and
        //    `Poll::Ready(_) => {}` must not advise `let _ = ...`.
        let ready_src = r#"
use core::task::Poll;
fn generic_poll<T: Default>() -> Poll<T> { Poll::Ready(T::default()) }
pub fn f(p: Poll<&mut ()>, q: Poll<String>) -> Poll<()> {
    match generic_poll() {
        Poll::Ready(()) => {}
        Poll::Pending => return Poll::Pending,
    }
    match p {
        Poll::Ready(()) => {}
        Poll::Pending => return Poll::Pending,
    }
    drop(p);
    match q {
        Poll::Ready(_) => {}
        Poll::Pending => return Poll::Pending,
    }
    Poll::Ready(())
}
"#;
        let ready_out = scan_file_default(ready_src, &fc, &cat.ast_rules);
        let ready_hits: Vec<_> = ready_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "task-ready")
            .collect();
        assert_eq!(
            ready_hits.len(),
            3,
            "expected 3 task-ready hits: {ready_hits:?}"
        );
        for hit in &ready_hits {
            assert_eq!(
                hit.applicability,
                Some(Applicability::MaybeIncorrect),
                "Poll::Ready(()) / Poll::Ready(_) must stay MaybeIncorrect: {hit:?}"
            );
        }
        assert!(
            ready_hits[2]
                .check_condition
                .as_deref()
                .is_some_and(|c| !c.contains("bind with `let _ =") && c.contains("does not move")),
            "wildcard check note must not advise `let _ =`: {:?}",
            ready_hits[2].check_condition
        );

        // 4. S2: Host-AST `unsafe` block around allowlisted macro downgrades `c-str-literals`
        //    and `box-into-non-null` to MaybeIncorrect, including when a second unsafe op exists.
        let host_unsafe_src = r#"
unsafe fn other_unsafe() {}
pub fn f(b: Box<u8>) {
    unsafe {
        core::assert_eq!(
            core::ffi::CStr::from_bytes_with_nul_unchecked(b"hi\0"),
            c"hi"
        );
    }
    unsafe {
        core::assert_eq!(
            core::ffi::CStr::from_bytes_with_nul_unchecked(b"ok\0"),
            c"ok"
        );
        other_unsafe();
    }
    unsafe {
        core::assert_eq!(
            core::ptr::NonNull::new_unchecked(Box::into_raw(b)).is_aligned(),
            true
        );
    }
}
"#;
        let hu_out = scan_file_default(host_unsafe_src, &fc, &cat.ast_rules);
        let cstr_hu: Vec<_> = hu_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "c-str-literals")
            .collect();
        assert_eq!(
            cstr_hu.len(),
            2,
            "both c-str-literals sites should be reported"
        );
        assert_eq!(cstr_hu[0].suggested_replacement.as_deref(), Some("c\"hi\""));
        assert_eq!(cstr_hu[1].suggested_replacement.as_deref(), Some("c\"ok\""));
        for hit in &cstr_hu {
            assert_eq!(hit.applicability, Some(Applicability::MaybeIncorrect));
            assert!(
                hit.check_condition
                    .as_deref()
                    .is_some_and(|c| c.contains("unused_unsafe")),
                "expected unused_unsafe note: {hit:?}"
            );
        }
        let box_hu = hu_out
            .findings
            .iter()
            .find(|f| f.rule_id == "box-into-non-null")
            .expect("expected box-into-non-null hit");
        assert_eq!(box_hu.applicability, Some(Applicability::MaybeIncorrect));
        assert!(
            box_hu
                .check_condition
                .as_deref()
                .is_some_and(|c| c.contains("unused_unsafe")),
            "expected unused_unsafe note: {box_hu:?}"
        );

        // 5. S3: `nonzero-min-max` and `c-str-literals` Form B (`cstr!`) downgrade when removing last import use.
        let mut fc_cstr = fc.clone();
        fc_cstr.known_deps = Some(std::sync::Arc::new(std::collections::BTreeSet::from([
            "cstr".to_string(),
        ])));
        let unused_imp_src = r#"
use core::num::NonZeroU32;
use core::primitive::u32;
use cstr::cstr;
pub fn f() -> (NonZeroU32, &'static core::ffi::CStr) {
    (NonZeroU32::new(u32::MAX).unwrap(), cstr!("hi"))
}
"#;
        let ui_out = scan_file_default(unused_imp_src, &fc_cstr, &cat.ast_rules);
        let nz_hit = ui_out
            .findings
            .iter()
            .find(|f| f.rule_id == "nonzero-min-max")
            .expect("expected nonzero-min-max hit");
        assert_eq!(
            nz_hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "removing last `use core::primitive::u32` use must downgrade: {nz_hit:?}"
        );
        let cstr_hit = ui_out
            .findings
            .iter()
            .find(|f| f.rule_id == "c-str-literals")
            .expect("expected c-str-literals hit");
        assert_eq!(
            cstr_hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "removing last `use cstr::cstr` use must downgrade: {cstr_hit:?}"
        );

        // 6. S6: `subtree_has_escaping_control_flow` rejects unknown nested macro inside `format!`.
        let nested_cf_src = r#"
macro_rules! bail_early {
    () => {{
        if true { return String::from("early"); }
        "unused"
    }};
}
pub fn f(cond: bool) -> String {
    let _: Result<(), String> = if cond {
        Ok(())
    } else {
        Err(format!("{}", bail_early!()))
    };
    String::from("late")
}
"#;
        let ncf_out = scan_file_default(nested_cf_src, &fc, &cat.ast_rules);
        assert!(
            !ncf_out.findings.iter().any(|f| f.rule_id == "bool-ok-or"),
            "unknown nested macro inside allowlisted format! must block closure lifting: {:?}",
            ncf_out.findings
        );
    }

    #[test]
    fn v036_audit_soundness_and_precision_regressions() {
        use crate::rule::Applicability;
        let cat = crate::CatalogBundle::builtin().expect("builtin catalog");
        let fc =
            FileContext::default_for_tests(RustMinorVersion::new(1, 100), RustEdition::Edition2024);

        // 1. B1: Glob imports & opaque item macros must force `::core` / `::std` qualification
        //    and downgrade `std::vec!` macro arguments from MachineApplicable.
        let glob_src = r#"
mod fake {
    pub mod core { pub mod ffi { pub type c_int = i64; } }
    pub mod std {
        pub mod hash {}
        #[macro_export]
        macro_rules! vec { ($($t:tt)*) => { 0u8 }; }
        pub use vec;
    }
}
pub mod m {
    use super::fake::*;
    pub type Wire = ::std::os::raw::c_int;
    pub type Hasher = ::std::collections::hash_map::DefaultHasher;
    pub fn mac() {
        let _ = std::vec![::std::time::Duration::from_secs(60)];
    }
}
"#;
        let glob_out = scan_file_default(glob_src, &fc, &cat.ast_rules);
        let ffi_hit = glob_out
            .findings
            .iter()
            .find(|f| f.rule_id == "core-ffi-c-types")
            .expect("expected core-ffi-c-types finding");
        assert_eq!(
            ffi_hit.suggested_replacement.as_deref(),
            Some("::core::ffi"),
            "glob import must force leading `::core::ffi` to prevent ABI corruption: {ffi_hit:?}"
        );
        let hash_hit = glob_out
            .findings
            .iter()
            .find(|f| f.rule_id == "std-hash-exports")
            .expect("expected std-hash-exports finding");
        assert_eq!(
            hash_hit.suggested_replacement.as_deref(),
            Some("::std::hash"),
            "glob import must force leading `::std::hash`: {hash_hit:?}"
        );
        let mac_hit = glob_out
            .findings
            .iter()
            .find(|f| f.rule_id == "duration-units")
            .expect("expected duration-units finding inside std::vec!");
        assert_eq!(
            mac_hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "glob import must downgrade std::vec! from MachineApplicable: {mac_hit:?}"
        );

        // 2. B2: Edition 2015 `#![no_std]` crate defining `pub mod std` at crate root must NOT
        //    rewrite `::std::os::raw::c_int` to `core::ffi::c_int`.
        let mut fc_2015_nostd =
            FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2015);
        fc_2015_nostd.env_tier = crate::context::EnvTier::NoStd { alloc: false };
        let ed15_src = r#"
#![no_std]
pub mod std {
    pub mod os {
        pub mod raw {
            pub type c_int = i64;
        }
    }
}
pub type Wire = ::std::os::raw::c_int;
"#;
        let ed15_out = scan_file_default(ed15_src, &fc_2015_nostd, &cat.ast_rules);
        assert!(
            !ed15_out
                .findings
                .iter()
                .any(|f| f.rule_id == "core-ffi-c-types"),
            "Edition 2015 crate-root `pub mod std` must suppress core-ffi-c-types: {:?}",
            ed15_out.findings
        );

        // 3. S4 + M1: Statement-position `match` without semicolon in `task-ready` Form 1 and
        //    `const-option-unwrap` must append `;`, while tail and already-semicoloned forms do not.
        let semi_src = r#"
use core::task::Poll;
pub fn poll_stmt(p: Poll<()>) -> Poll<()> {
    match p {
        Poll::Ready(t) => t,
        Poll::Pending => return Poll::Pending,
    }
    let _ = 1;
    Poll::Ready(())
}
pub fn poll_tail(p: Poll<u32>) -> Poll<u32> {
    let v = match p {
        Poll::Ready(t) => t,
        Poll::Pending => return Poll::Pending,
    };
    Poll::Ready(v)
}
pub const fn unwrap_stmt(o: Option<()>) {
    match o {
        Some(v) => v,
        None => panic!("boom"),
    }
    let _ = 1;
}
"#;
        let semi_out = scan_file_default(semi_src, &fc, &cat.ast_rules);
        let ready_hits: Vec<_> = semi_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "task-ready")
            .collect();
        assert_eq!(
            ready_hits.len(),
            2,
            "expected 2 task-ready hits: {ready_hits:?}"
        );
        assert_eq!(
            ready_hits[0].suggested_replacement.as_deref(),
            Some("std::task::ready!(p);"),
            "semicolonless statement match must emit trailing `;`"
        );
        assert_eq!(
            ready_hits[1].suggested_replacement.as_deref(),
            Some("std::task::ready!(p)"),
            "value-position match must NOT emit trailing `;`"
        );
        let unwrap_hit = semi_out
            .findings
            .iter()
            .find(|f| f.rule_id == "const-option-unwrap")
            .expect("expected const-option-unwrap hit");
        assert_eq!(
            unwrap_hit.suggested_replacement.as_deref(),
            Some("o.expect(\"boom\");"),
            "semicolonless statement const-option-unwrap must emit trailing `;`"
        );

        // 4. S5: `#![no_implicit_prelude]` must qualify root paths with leading `::`.
        let nip_src = r#"
#![no_implicit_prelude]
pub type Wire = ::std::os::raw::c_int;
pub type Hasher = ::std::collections::hash_map::DefaultHasher;
pub fn exists(p: &::std::path::Path) -> ::core::result::Result<bool, ::std::io::Error> {
    ::std::path::Path::try_exists(p)
}
"#;
        let nip_out = scan_file_default(nip_src, &fc, &cat.ast_rules);
        let nip_ffi = nip_out
            .findings
            .iter()
            .find(|f| f.rule_id == "core-ffi-c-types")
            .expect("expected core-ffi-c-types under no_implicit_prelude");
        assert_eq!(
            nip_ffi.suggested_replacement.as_deref(),
            Some("::core::ffi")
        );
        let nip_hash = nip_out
            .findings
            .iter()
            .find(|f| f.rule_id == "std-hash-exports")
            .expect("expected std-hash-exports under no_implicit_prelude");
        assert_eq!(
            nip_hash.suggested_replacement.as_deref(),
            Some("::std::hash")
        );

        // 5. S6: `build-script-cargo-directives` rejects inline `#[macro_use]` shadowing and
        //    downgrades external `#[macro_use] extern crate` / glob-shadowed `std::println!`.
        let mut fc_build = fc.clone();
        fc_build.target_kind = crate::context::TargetKind::CustomBuild;
        let macro_use_shadow = r#"
#[macro_use]
mod local {
    macro_rules! println {
        ("cargo:rerun-if-changed=x") => { () };
    }
}
fn main() {
    println!("cargo:rerun-if-changed=x");
}
"#;
        let mu_out = scan_file_default(macro_use_shadow, &fc_build, &cat.ast_rules);
        assert!(
            !mu_out
                .findings
                .iter()
                .any(|f| f.rule_id == "build-script-cargo-directives"),
            "#[macro_use] mod defining println! must suppress build-script-cargo-directives: {:?}",
            mu_out.findings
        );
        let macro_use_ext = r#"
#[macro_use]
extern crate other;
fn main() {
    println!("cargo:rerun-if-changed=x");
}
"#;
        let mue_out = scan_file_default(macro_use_ext, &fc_build, &cat.ast_rules);
        let mue_hit = mue_out
            .findings
            .iter()
            .find(|f| f.rule_id == "build-script-cargo-directives")
            .expect("expected downgraded finding");
        assert_eq!(mue_hit.applicability, Some(Applicability::MaybeIncorrect));

        // 6. S7: `#[expect(unsafe_attr_outside_unsafe)]`, `#[expect(missing_unsafe_on_extern)]`,
        //    and `#![expect(rust_2024_compatibility)]` downgrade `unsafe-attributes` / `unsafe-extern`.
        let fc_2021 =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2021);
        let exp_2024_src = r#"
#[expect(unsafe_attr_outside_unsafe)]
#[no_mangle]
pub extern "C" fn sym_a() {}

#[expect(missing_unsafe_on_extern)]
extern "C" {
    fn ext_a();
}
"#;
        let exp_out = scan_file_default(exp_2024_src, &fc_2021, &cat.ast_rules);
        let attr_hit = exp_out
            .findings
            .iter()
            .find(|f| f.rule_id == "unsafe-attributes")
            .expect("expected unsafe-attributes hit");
        assert_eq!(attr_hit.applicability, Some(Applicability::MaybeIncorrect));
        let ext_hit = exp_out
            .findings
            .iter()
            .find(|f| f.rule_id == "unsafe-extern")
            .expect("expected unsafe-extern hit");
        assert_eq!(ext_hit.applicability, Some(Applicability::MaybeIncorrect));

        let crate_exp_src = r#"
#![expect(rust_2024_compatibility)]
#[no_mangle]
pub extern "C" fn sym_b() {}
extern "C" { fn ext_b(); }
"#;
        let cexp_out = scan_file_default(crate_exp_src, &fc_2021, &cat.ast_rules);
        for hit in cexp_out
            .findings
            .iter()
            .filter(|f| matches!(f.rule_id.as_str(), "unsafe-attributes" | "unsafe-extern"))
        {
            assert_eq!(
                hit.applicability,
                Some(Applicability::MaybeIncorrect),
                "crate-level rust_2024_compatibility expect must downgrade: {hit:?}"
            );
        }

        // 7. S8: `import_may_become_unused_in_scope` must ignore uses inside `#[cfg(test)] mod tests`.
        let cfg_test_imp = r#"
use std::task::Poll;
pub fn run(p: Poll<u32>) -> Poll<u32> {
    let v = match p {
        Poll::Ready(x) => x,
        Poll::Pending => return Poll::Pending,
    };
    Poll::Ready(v)
}
pub fn run2(p: Poll<u32>) -> Poll<u32> {
    match p {
        Poll::Ready(x) => Poll::Ready(x),
        Poll::Pending => return Poll::Pending,
    }
}
"#;
        let _ = cfg_test_imp;
        let cfg_test_only = r#"
use std::task::Poll;
pub fn run(p: std::task::Poll<u32>) -> std::task::Poll<u32> {
    let v = match p {
        Poll::Ready(x) => x,
        Poll::Pending => return Poll::Pending,
    };
    std::task::Poll::Ready(v)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn t(p: Poll<u32>) -> Poll<u32> { p }
}
"#;
        let cto_out = scan_file_default(cfg_test_only, &fc, &cat.ast_rules);
        let cto_hit = cto_out
            .findings
            .iter()
            .find(|f| f.rule_id == "task-ready")
            .expect("expected task-ready hit");
        assert_eq!(
            cto_hit.applicability,
            Some(Applicability::MaybeIncorrect),
            "Poll usage inside #[cfg(test)] mod tests must NOT keep outer `use std::task::Poll` MachineApplicable: {cto_hit:?}"
        );

        // 8. S9: `#[cfg_attr(false/any(), allow(clippy::...))]` must NOT suppress findings.
        let cfg_false_allow = r#"
use std::time::Duration;
#[cfg_attr(false, allow(clippy::duration_suboptimal_units))]
pub fn f() -> Duration { Duration::from_secs(60) }
#[cfg_attr(any(), allow(clippy::duration_suboptimal_units))]
pub fn g() -> Duration { Duration::from_secs(120) }
#[cfg_attr(true, allow(clippy::duration_suboptimal_units))]
pub fn h() -> Duration { Duration::from_secs(180) }
"#;
        let cfa_out = scan_file_default(cfg_false_allow, &fc, &cat.ast_rules);
        let dur_hits: Vec<_> = cfa_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "duration-units")
            .collect();
        assert_eq!(
            dur_hits.len(),
            3,
            "all 3 sites emit findings, with only h() carrying allowed_clippy_lints: {dur_hits:?}"
        );
        assert!(
            dur_hits[0].allowed_clippy_lints.is_empty(),
            "cfg_attr(false, allow(...)) must not record allowed clippy lint: {:?}",
            dur_hits[0]
        );
        assert!(
            dur_hits[1].allowed_clippy_lints.is_empty(),
            "cfg_attr(any(), allow(...)) must not record allowed clippy lint: {:?}",
            dur_hits[1]
        );
        assert!(
            dur_hits[2]
                .allowed_clippy_lints
                .contains("clippy::duration_suboptimal_units"),
            "cfg_attr(true, allow(...)) must record allowed clippy lint: {:?}",
            dur_hits[2]
        );

        // 9. S12: `slice-as-array` preserves whitespace inside string literals in const length.
        let arr_ws_src = r#"
pub fn f(s: &[u8]) -> Option<&[u8; { "a b".len() }]> {
    <&[u8; { "a b".len() }]>::try_from(s).ok()
}
"#;
        let arr_out = scan_file_default(arr_ws_src, &fc, &cat.ast_rules);
        let arr_hit = arr_out
            .findings
            .iter()
            .find(|f| f.rule_id == "slice-as-array")
            .expect("expected slice-as-array hit");
        assert_eq!(
            arr_hit.suggested_replacement.as_deref(),
            Some("s.as_array::<{ \"a b\".len() }>()")
        );

        // 10. M2 + M3: `OR_PAT` match guard & `{buf :?}` format capture block `from-utf8-lossy-owned`.
        let move_src = r#"
pub fn or_guard(x: Option<u8>, buf: Vec<u8>) -> bool {
    match x {
        Some(1 | 2) if String::from_utf8_lossy(&buf).into_owned().len() > 0 => true,
        _ => false,
    }
}
pub fn fmt_space(buf: Vec<u8>) {
    let _s = String::from_utf8_lossy(&buf).into_owned();
    println!("{buf :?}");
}
"#;
        let mv_out = scan_file_default(move_src, &fc, &cat.ast_rules);
        assert!(
            !mv_out
                .findings
                .iter()
                .any(|f| f.rule_id == "from-utf8-lossy-owned"),
            "OR_PAT guard and `{{buf :?}}` format capture must suppress move: {:?}",
            mv_out.findings
        );
    }
}
