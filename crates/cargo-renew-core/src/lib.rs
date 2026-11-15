//! `cargo-renew-core`: inventory & rule schemas, exclusive `ra_ap_syntax`/`ra_ap_parser` adapter,
//! structural AST/CST pattern matcher, scope-aware import map, fragment & doc-example extractors,
//! and intra-file conflict resolver.

pub mod conflicts;
pub mod context;
pub mod detectors;
pub mod docs;
pub mod engine;
pub mod fragments;
pub mod inventory;
pub mod matcher;
pub mod preds;
pub mod reexports;
pub mod rule;
pub mod scope;
pub mod syntax_adapter;
pub mod template;

pub use context::{
    EnvTier, FileContext, NodeEffectiveContext, SemverPosition, TargetKind,
    detect_crate_root_env_tier,
};
pub use engine::{
    FileScanStats, Finding, FindingOrigin, ScanFileOutput, SelectedAfter, scan_file,
    scan_file_default,
};
pub use preds::{
    Binds, Bound, BoundKind, CapturedBind, CapturedBinds, CheckPred, Tri, TypeCategory, TypeOracle,
    UnknownTypeOracle, WherePred, lookup_captured_bind,
};
pub use reexports::ReexportsTable;
pub use rule::{
    Applicability, BehaviorClasses, BehaviorSpec, ClippyLintSpec, ClippyRelation, CompiledAfter,
    CompiledForm, CompiledRule, Confidence, InventoryIndex, RuleDefault, RuleFile, RuleStatus,
    SemverImpact, VerifiedBy, validate_rule_set,
};
pub use scope::{ModuleScopeSummary, ParentScopeLoader, Res, summarize_source_file_scopes};
pub use syntax_adapter::{LineCol, LineIndex, RustEdition, SharedSyntaxNode, Utf8BomText};
pub use template::{CompiledPattern, FragmentKind};

// Compile-time guarantee that compiled rules, scope summaries, findings, and scan outputs are `Send + Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CompiledRule>();
    assert_send_sync::<ModuleScopeSummary>();
    assert_send_sync::<Finding>();
    assert_send_sync::<ScanFileOutput>();
};
