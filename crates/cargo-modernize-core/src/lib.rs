//! `cargo-modernize-core`: inventory and declarative rule passport schemas, exclusive
//! `ra_ap_syntax`/`ra_ap_parser` adapter, Rust CST modernization rules, scope-aware
//! import map, fragment and doc-example extractors, replacement validation SDK,
//! progressive-disclosure `guidelines` index, and workspace scanning engine.

pub(crate) mod catalog;
pub(crate) mod config;
pub(crate) mod conflicts;
pub(crate) mod context;
pub(crate) mod docs;
pub(crate) mod engine;
pub(crate) mod error;
pub(crate) mod explain;
pub(crate) mod filters;
pub(crate) mod fingerprint;
pub(crate) mod fragments;
pub(crate) mod guidelines;
pub mod inventory;
pub(crate) mod manifest_rules;
pub(crate) mod preds;
pub(crate) mod reexports;
pub mod rule;
pub(crate) mod rules;
pub(crate) mod scan_scope;
pub(crate) mod scope;
pub(crate) mod scope_cache;
pub(crate) mod sugg;
pub(crate) mod syntax_adapter;
pub(crate) mod text_rules;
pub mod triage;
pub(crate) mod vcs;
pub(crate) mod workspace;

pub use catalog::CatalogBundle;
pub use config::{
    BaselineKeepEntry, CONFIG_FILE_NAME, EffectiveConfig, write_file_atomically,
    write_keep_entries_to_config,
};
pub use context::{EnvTier, FileContext, InheritedModContext, SemverPosition, TargetKind};
pub use engine::{
    Finding, FindingOrigin, ScanFileOptions, scan_file_default, scan_file_with_options,
};
pub use error::ModernizeError;
pub use explain::{WhyOptions, explain_builtin_rules, explain_rules, explain_why_not_matched};
pub use filters::{ClippyMessagesIndex, PostScanFilterOptions, apply_post_scan_filters};
pub use guidelines::{
    GuidelinesFilter, list_builtin_guidelines, list_guidelines, render_guidelines_compact,
    render_guidelines_json, render_guidelines_text,
};
pub use manifest_rules::ManifestRulesFile;
pub use rule::{
    Applicability, BehaviorSpec, Confidence, RuleClass, RuleImpact, SemverImpact, VerifiedBy,
};
pub use rules::{TEST_PANIC_RULE_ID, all_rule_specs, find_rule_spec};
pub use scan_scope::{
    BasisGroup, RuleTrack, ScanScope, WorkspaceFinding, WorkspaceScanReport, WorkspaceScanStats,
    install_cli_silent_panic_hook, scan_workspace,
};
pub use sugg::{SpanSuggestionSlot, compute_rustfix_deferred_indices};
pub use syntax_adapter::RustEdition;
pub use text_rules::{CompiledTextRule, TextRuleSpec, TextRulesFile};
pub use vcs::{DiffSpec, ResolvedDiff, VcsOptions, resolve_diff};
pub use workspace::{DiscoveryOptions, GuidelineMemberBound, PackageModel, WorkspaceModel};

// Compile-time guarantee that compiled rules, scope summaries, findings, and scan outputs are `Send + Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<rule::RuleMeta>();
    assert_send_sync::<rule::CompiledRule>();
    assert_send_sync::<scope::ModuleScopeSummary>();
    assert_send_sync::<Finding>();
    assert_send_sync::<engine::ScanFileOutput>();
    assert_send_sync::<scope_cache::WorkspaceScopeCache>();
    assert_send_sync::<WorkspaceFinding>();
    assert_send_sync::<WorkspaceScanReport>();
};
