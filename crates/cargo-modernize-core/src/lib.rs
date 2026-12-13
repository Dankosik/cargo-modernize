//! `cargo-modernize-core`: inventory and declarative rule passport schemas, exclusive
//! `ra_ap_syntax`/`ra_ap_parser` adapter, Rust CST modernization rules, scope-aware
//! import map, fragment and doc-example extractors, replacement validation SDK,
//! progressive-disclosure `guidelines` index, and workspace scanning engine.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
    )
)]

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
pub(crate) mod fs_util;
pub(crate) mod guidelines;
pub(crate) mod ident_table;
pub(crate) mod inventory;
pub(crate) mod manifest_rules;
pub(crate) mod panic_util;
pub(crate) mod path_util;
pub(crate) mod preds;
pub(crate) mod process_util;
pub(crate) mod reexports;
pub(crate) mod rule;
pub(crate) mod rules;
pub(crate) mod scan_scope;
pub(crate) mod scope;
pub(crate) mod scope_cache;
pub(crate) mod sugg;
pub(crate) mod syntax_adapter;
pub(crate) mod text_rules;
pub(crate) mod triage;
pub(crate) mod vcs;
pub(crate) mod workspace;

pub use catalog::CatalogBundle;
pub use config::{
    BaselineKeepEntry, CONFIG_FILE_NAME, EffectiveConfig, write_file_atomically,
    write_keep_entries_to_config,
};
pub use context::{EnvTier, FileContext, InheritedModContext, SemverPosition, TargetKind};
pub use engine::{
    FileScanStats, Finding, FindingOrigin, ScanFileOptions, ScanFileOutput, scan_file_default,
    scan_file_with_options,
};
pub use error::ModernizeError;
pub use explain::{WhyOptions, explain_builtin_rules, explain_rules, explain_why_not_matched};
pub use filters::{ClippyMessagesIndex, PostScanFilterOptions, apply_post_scan_filters};
pub use fingerprint::FingerprintV1;
pub use fs_util::{
    BoundedReadError, MAX_FILE_BYTES, read_bounded_bytes, read_bounded_utf8, strip_utf8_bom,
};
pub use guidelines::{
    GuidelineRow, GuidelinesFilter, list_builtin_guidelines, list_guidelines,
    render_guidelines_compact, render_guidelines_json, render_guidelines_text,
};
pub use inventory::{
    CrateTier, EditionChangeEntry, EditionInventoryFile, EntryKind, InventoryEntry, InventoryFile,
    InventoryItem, ItemKind, ReleasesMdStatus, RustMinorVersion, TriageHint,
};
pub use manifest_rules::{ManifestRuleSpec, ManifestRulesFile};
pub use panic_util::install_cli_silent_panic_hook;
pub use path_util::{CanonicalRoot, ContainedPath, PathContainmentError, normalize_rel_path_unix};
pub use process_util::{
    BoundedCommandOptions, BoundedCommandOutput, DEFAULT_COMMAND_TIMEOUT,
    DEFAULT_DIAGNOSTIC_STDERR_BYTES, DEFAULT_MAX_STDERR_BYTES, DEFAULT_MAX_STDOUT_BYTES,
    OutputOverflow, OutputStream, ProcessError, RustupAutoInstall, format_stderr_diagnostic,
    run_command_bounded,
};
pub use reexports::ReexportsTable;
pub use rule::{
    Applicability, BehaviorClasses, BehaviorSpec, ClippyLintSpec, ClippyRelation, CompiledRule,
    Confidence, InventoryIndex, RawRuleEntry, RawRuleEntryFile, RuleClass, RuleDefault, RuleImpact,
    RuleMeta, RuleStatus, RuleTrackKind, SemverImpact, VerifiedBy, validate_rule_metas,
};
pub use rules::{RuleSpec, TEST_PANIC_RULE_ID, all_rule_specs, find_rule_spec};
pub use scan_scope::{
    BasisGroup, RuleTrack, ScanScope, StaleFingerprintNotice, WorkspaceFinding,
    WorkspaceScanReport, WorkspaceScanStats, scan_workspace,
};
pub use scope::{ModuleScopeSummary, ParentScopeLoader, ScopeBody};
pub use sugg::{SpanSuggestionSlot, compute_rustfix_deferred_indices};
pub use syntax_adapter::{LineCol, RustEdition, SkeletonFlags};
pub use text_rules::{CompiledTextRule, TextRuleSpec, TextRulesFile};
pub use triage::{TriageEntry, TriageFile, TriageOutcome};
pub use vcs::{DiffSpec, ResolvedDiff, VcsOptions, resolve_diff};
pub use workspace::{
    DiscoveryOptions, GuidelineMemberBound, PackageModel, VersionBasis, WorkspaceModel,
};

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RuleMeta>();
    assert_send_sync::<CompiledRule>();
    assert_send_sync::<ModuleScopeSummary>();
    assert_send_sync::<Finding>();
    assert_send_sync::<ScanFileOutput>();
    assert_send_sync::<scope_cache::WorkspaceScopeCache>();
    assert_send_sync::<WorkspaceFinding>();
    assert_send_sync::<WorkspaceScanReport>();
    assert_send_sync::<CatalogBundle>();
    assert_send_sync::<EffectiveConfig>();
    assert_send_sync::<ModernizeError>();
    assert_send_sync::<reexports::ReexportsTable>();
    assert_send_sync::<InventoryIndex>();
    assert_send_sync::<GuidelinesFilter>();
    assert_send_sync::<GuidelineRow>();
    assert_send_sync::<TriageFile>();
    assert_send_sync::<BoundedReadError>();
    assert_send_sync::<CanonicalRoot>();
    assert_send_sync::<ContainedPath>();
    assert_send_sync::<PathContainmentError>();
    assert_send_sync::<BoundedCommandOutput>();
    assert_send_sync::<ProcessError>();
};
