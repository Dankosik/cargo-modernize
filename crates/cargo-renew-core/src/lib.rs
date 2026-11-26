//! `cargo-renew-core`: inventory & declarative rule passport schemas, exclusive
//! `ra_ap_syntax`/`ra_ap_parser` adapter, Rust CST modernization rules (`Ruff` model),
//! scope-aware import map, fragment & doc-example extractors, replacement SDK (`sugg`),
//! progressive-disclosure `guidelines` index, and intra-file conflict resolver.

pub mod catalog;
pub mod config;
pub mod conflicts;
pub mod context;
pub mod docs;
pub mod engine;
pub mod error;
pub mod explain;
pub mod filters;
pub mod fingerprint;
pub mod fragments;
pub mod guidelines;
pub mod inventory;
pub mod manifest_rules;
pub mod preds;
pub mod reexports;
pub mod rule;
pub mod rules;
pub mod scan_scope;
pub mod scope;
pub mod scope_cache;
pub mod sugg;
pub mod syntax_adapter;
pub mod text_rules;
pub mod triage;
pub mod vcs;
pub mod workspace;

pub use catalog::{CatalogBundle, CatalogRuleRef, ResolvedCatalogRule};
pub use config::{
    BaselineKeepEntry, CONFIG_FILE_NAME, ConfigLayer, EffectiveConfig, KeepMapDetailed,
    KeepMapValue, KeepSection, KeepTableEntry, KeepVerdict, RawRenewConfig, ResolvedKeepRule,
    write_keep_entries_to_config,
};
pub use context::{
    EnvTier, FileContext, InheritedModContext, NodeEffectiveContext, SemverPosition, TargetKind,
    apply_compact_attr_to_mod_ctx, apply_lint_attr_to_allowed_clippy, detect_crate_root_env_tier,
    normalize_clippy_lint_name, parse_clippy_msrv_attr,
};
pub use engine::{
    DualScanFileOutput, FileScanStats, Finding, FindingOrigin, ScanFileOptions, ScanFileOutput,
    scan_file, scan_file_default, scan_file_dual, scan_file_with_options,
};
pub use error::RenewError;
pub use explain::{
    WhyLocation, WhyOptions, explain_rule, explain_rules, explain_why_not_matched,
    parse_why_location,
};
pub use filters::{
    ClippyMessagesIndex, FileInlineKeeps, PostScanFilterOptions, apply_post_scan_filters,
    extract_file_inline_keeps,
};
pub use fingerprint::{FingerprintV1, normalize_pkg_rel_path_unix, scope_chain_matches_selector};
pub use guidelines::{
    GuidelineRow, GuidelinesFilter, list_guidelines, render_guidelines_json, render_guidelines_text,
};
pub use manifest_rules::{
    ManifestDetector, ManifestFinding, ManifestRuleSpec, ManifestRulesFile, TargetManifestInput,
    WorkspaceManifestContext, scan_manifest_toml,
};
pub use preds::Tri;
pub use reexports::ReexportsTable;
pub use rule::{
    Applicability, BehaviorClasses, BehaviorSpec, ClippyLintSpec, ClippyRelation, CompiledRule,
    Confidence, InventoryIndex, RawRuleEntry, RawRuleEntryFile, RuleClass, RuleDefault, RuleImpact,
    RuleMeta, RuleStatus, RuleTrackKind, SemverImpact, VerifiedBy, validate_kebab_id,
    validate_rule_metas,
};
pub use rules::{
    DetectorFilter, RuleCtx, RuleSpec, TEST_PANIC_RULE_ID, all_rule_specs, find_rule_spec,
};
pub use scan_scope::{
    BasisGroup, MAX_FILE_BYTES, MsrvDeltaNotice, RuleTrack, ScanScope, StaleFingerprintNotice,
    WORKER_STACK_BYTES, WorkspaceFinding, WorkspaceScanReport, WorkspaceScanStats,
    install_cli_silent_panic_hook, scan_workspace,
};
pub use scope::{ModuleScopeSummary, ParentScopeLoader, Res, summarize_source_file_scopes};
pub use scope_cache::{ParentAttachment, WorkspaceScopeCache};
pub use sugg::{ReplacementKind, SpanSuggestionSlot, compute_rustfix_deferred_indices};
pub use syntax_adapter::{
    LineCol, LineIndex, RustEdition, SharedSyntaxNode, SkeletonFlags, Utf8BomText,
};
pub use text_rules::{
    CompiledTextRule, TextFinding, TextRuleSpec, TextRulesFile, is_hard_excluded_from_text_rules,
    scan_text_file,
};
pub use triage::{TriageEntry, TriageFile, TriageOutcome};
pub use vcs::{ChangedLines, DiffSpec, ResolvedDiff, VcsOptions, parse_hunk_header, resolve_diff};
pub use workspace::{
    DiscoveryOptions, PackageModel, TargetModel, ToolchainChannel, ToolchainSpec, VersionBasis,
    WorkspaceModel, parse_clippy_msrv_str,
};

// Compile-time guarantee that compiled rules, scope summaries, findings, and scan outputs are `Send + Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RuleMeta>();
    assert_send_sync::<CompiledRule>();
    assert_send_sync::<ModuleScopeSummary>();
    assert_send_sync::<Finding>();
    assert_send_sync::<ScanFileOutput>();
    assert_send_sync::<WorkspaceScopeCache>();
    assert_send_sync::<WorkspaceFinding>();
    assert_send_sync::<WorkspaceScanReport>();
};
