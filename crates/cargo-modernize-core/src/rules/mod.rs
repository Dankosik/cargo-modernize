//! Unified Rust CST modernization rules (`Ruff` model).
//!
//! Each executable CST rule is a static `RuleSpec` bound by canonical `id` to its declarative
//! `RuleMeta` passport in `cargo-modernize-catalog`. `C4` (type-wall) rules have declarative passports
//! in `catalog/entries/` for `guidelines list`, `explain`, and `export-clippy-candidates`, and do
//! not register a CST `RuleSpec`.

pub(crate) mod collections;
pub(crate) mod control_flow;
mod ctx;
mod filter;
pub(crate) mod io_fs_path;
pub(crate) mod lazy_lock;
pub(crate) mod mem_sync_ffi;
pub(crate) mod num_time;
pub(crate) mod option_result;
mod shared;
pub(crate) mod str_bytes;
pub(crate) mod syntax_macros;
#[cfg(test)]
mod tests;

#[cfg(test)]
use crate::context::{FileContext, TargetKind};
#[cfg(test)]
use crate::syntax_adapter::RustEdition;
pub(crate) use ctx::{
    EmitBuilder, LazyFileScope, RawEmission, RemovedImportUse, RuleCtx, WhyReject,
};
#[allow(unused_imports)] // Wave 2 rule migration API re-exported for domain modules and tests.
pub(crate) use filter::{
    Arg0Shape, CompiledDetectorFilter, CompiledIdentTable, DepGate, DetectorFilter, DispatchHints,
    GreenMethodInfo, KindGate, KindGreenGate, MacroDispatch, MacroNames, MethodDispatch,
    MethodShape, RecvShape, compiled_detector_filter, filter_ident_table,
    legacy_macro_tt_ident_for_rule, legacy_method_shape_for_rule,
};
#[allow(unused_imports)]
// Wave 2 rule migration API re-exported for domain modules and engine.
pub(crate) use shared::{
    ModuleReexportMigration, UseTreeMatch, check_conditional_pop_or_take,
    check_module_reexport_migration, classify_top_level_use_tree, expr_needs_trailing_semi,
    find_import_scope_root, import_may_become_unused, import_may_become_unused_in_scope,
    is_bound_as_local_value, is_else_if_branch, is_option_variant_path,
    is_option_variant_path_syntactic, is_result_variant_path, pat_introduces_ident,
    removed_import_from_path, with_optional_semi,
};

use crate::syntax_adapter::{SyntaxKind, SyntaxNode};

/// Static specification of an executable Rust CST rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleSpec {
    pub id: &'static str,
    pub(crate) root_kinds: &'static [SyntaxKind],
    pub(crate) filter: DetectorFilter,
    pub(crate) dispatch: DispatchHints,
    pub(crate) check: fn(&SyntaxNode, &mut RuleCtx<'_>),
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
