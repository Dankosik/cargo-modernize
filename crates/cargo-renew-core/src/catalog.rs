//! Built-in catalog bundle loader (`cargo-renew-catalog` precompiled inventories,
//! declarative `C1 + C3 + C4` rule passports, Rust CST rules, manifest rules, and text rules).

use crate::error::RenewError;
use crate::manifest_rules::{ManifestRuleSpec, ManifestRulesFile};
use crate::reexports::ReexportsTable;
use crate::rule::{CompiledRule, InventoryIndex, RuleMeta, RuleTrackKind, validate_rule_metas};
use crate::rules::{TEST_PANIC_RULE_ID, TEST_PANIC_RULE_SPEC, find_rule_spec};
use crate::text_rules::{CompiledTextRule, TextRulesFile};
use crate::triage::TriageFile;
use cargo_renew_catalog as embedded;
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

/// Reference to a resolved catalog rule across all knowledge and execution tracks.
#[derive(Debug, Clone, Copy)]
pub enum CatalogRuleRef<'a> {
    Ast(&'a CompiledRule),
    Guideline(&'a RuleMeta),
    Manifest(&'a ManifestRuleSpec),
    Text(&'a CompiledTextRule),
}

/// Result of resolving a rule ID or legacy alias in `CatalogBundle`.
#[derive(Debug, Clone, Copy)]
pub struct ResolvedCatalogRule<'a> {
    pub canonical_id: &'a str,
    pub matched_via_alias: Option<&'a str>,
    pub rule: CatalogRuleRef<'a>,
}

/// Complete compiled catalog bundle (`entries` [100% C1+C3+C4] + executable `AST` / `Cargo.toml` / `text` + `triage` + `inventory` + `fixtures`).
#[derive(Debug, Clone)]
pub struct CatalogBundle {
    pub inventory: Arc<InventoryIndex>,
    pub reexports: Arc<ReexportsTable>,
    pub triage: TriageFile,
    /// All declarative rule passports (`C1 + C3 + C4`) loaded from `catalog/entries/**/*.toml`.
    pub entries: Vec<RuleMeta>,
    /// Executable Rust CST rules (`C1` and safe `C3`) paired with their static `RuleSpec`.
    pub ast_rules: Vec<CompiledRule>,
    pub manifest_rules: Vec<ManifestRuleSpec>,
    pub text_rules: Vec<CompiledTextRule>,
    /// Zero-copy static fixtures for the built-in catalog.
    pub embedded_fixtures: &'static [(&'static str, &'static str)],
}

static BUILTIN_INVENTORY: OnceLock<Arc<InventoryIndex>> = OnceLock::new();
static BUILTIN_REEXPORTS: OnceLock<Arc<ReexportsTable>> = OnceLock::new();
static BUILTIN_BUNDLE: OnceLock<Result<CatalogBundle, String>> = OnceLock::new();

impl CatalogBundle {
    /// Iterates `(rel_path, content)` over embedded paired fixtures with zero heap cloning.
    pub fn iter_fixtures(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.embedded_fixtures.iter().copied()
    }

    /// Shared built-in `InventoryIndex` (`1.56..=1.100`, `edition-2021`, `edition-2024`).
    pub fn builtin_inventory() -> Result<Arc<InventoryIndex>, RenewError> {
        Ok(Arc::clone(BUILTIN_INVENTORY.get_or_init(|| {
            Arc::new(InventoryIndex::builtin().clone())
        })))
    }

    /// Shared built-in `ReexportsTable` (`catalog/reexports.toml`).
    pub fn builtin_reexports() -> Result<Arc<ReexportsTable>, RenewError> {
        Ok(Arc::clone(BUILTIN_REEXPORTS.get_or_init(|| {
            Arc::new(ReexportsTable::builtin().clone())
        })))
    }

    /// Loads and validates the built-in embedded catalog once (`&'static`, zero startup TOML parsing for inventory & entries).
    pub fn builtin() -> Result<&'static Self, RenewError> {
        match BUILTIN_BUNDLE.get_or_init(|| {
            let inventory = Self::builtin_inventory().map_err(|e| e.to_string())?;
            let reexports = Self::builtin_reexports().map_err(|e| e.to_string())?;
            let triage = TriageFile::parse_toml(embedded::EMBEDDED_TRIAGE_TOML)?;
            let manifest_file =
                ManifestRulesFile::parse_toml(embedded::EMBEDDED_MANIFEST_RULES_TOML)?;
            let text_file = TextRulesFile::parse_toml(embedded::EMBEDDED_TEXT_RULES_TOML)?;
            let text_rules = text_file.compile_all()?;

            let mut entries = Vec::with_capacity(embedded::PRECOMPUTED_RULE_ENTRIES.len());
            let mut ast_rules = Vec::new();
            for pe in embedded::PRECOMPUTED_RULE_ENTRIES {
                let meta = RuleMeta::from_precomputed(pe, &inventory)
                    .map_err(|e| format!("failed to load embedded rule `{}`: {e}", pe.id))?;
                if meta.track == RuleTrackKind::RustAst {
                    let Some(spec) = find_rule_spec(&meta.id) else {
                        return Err(format!(
                            "catalog entry `{}` declares track = \"rust-ast\" but has no matching Rust `RuleSpec`",
                            meta.id
                        ));
                    };
                    ast_rules.push(CompiledRule {
                        meta: meta.clone(),
                        spec,
                    });
                }
                entries.push(meta);
            }

            validate_rule_metas(&entries)?;
            validate_cross_track_rule_ids(&entries, &manifest_file.rules, &text_rules)?;

            Ok(Self {
                inventory,
                reexports,
                triage,
                entries,
                ast_rules,
                manifest_rules: manifest_file.rules,
                text_rules,
                embedded_fixtures: embedded::EMBEDDED_FIXTURES,
            })
        }) {
            Ok(bundle) => Ok(bundle),
            Err(msg) => Err(RenewError::Catalog(msg.clone())),
        }
    }

    /// Returns a cloned catalog with an extra synthetic panicking CST rule appended, for testing
    /// `catch_unwind` worker panic isolation without weakening production validation.
    pub fn clone_with_test_panic_rule(&self) -> Self {
        use crate::inventory::CrateTier;
        use crate::rule::{
            BehaviorSpec, Confidence, RuleClass, RuleDefault, RuleImpact, RuleStatus, SemverImpact,
        };
        let mut cloned = self.clone();
        let meta = RuleMeta {
            id: TEST_PANIC_RULE_ID.to_string(),
            aliases: Vec::new(),
            class: RuleClass::C1,
            impact: RuleImpact::Low,
            track: RuleTrackKind::RustAst,
            summary: "Internal test-only panicking rule.".to_string(),
            message: "Internal test-only panicking rule.".to_string(),
            requires: vec!["1.64::lib::core_ffi_c".to_string()],
            requires_dependency: None,
            since: crate::inventory::RustMinorVersion::new(1, 56),
            const_since: None,
            const_allowed: true,
            crate_tier: CrateTier::Core,
            edition: None,
            targets: Vec::new(),
            supersedes: Vec::new(),
            semver: SemverImpact::None,
            confidence: Confidence::Exact,
            status: RuleStatus::Stable,
            default: RuleDefault::On,
            earned: None,
            check_message: None,
            verified_by: None,
            behavior: BehaviorSpec::Keyword("none".to_string()),
            keep_when: None,
            clippy_lints: Vec::new(),
            introduces_new_syntax: false,
            before_example: None,
            after_example: None,
            clippy_candidate_note: None,
        };
        cloned.ast_rules.push(CompiledRule {
            meta: meta.clone(),
            spec: &TEST_PANIC_RULE_SPEC,
        });
        cloned.entries.push(meta);
        cloned
    }

    /// Resolves `query` by canonical rule ID or legacy alias across AST, guideline-only (`C4`),
    /// `Cargo.toml` manifest, and text rule tracks.
    pub fn find_rule<'a>(&'a self, query: &str) -> Option<ResolvedCatalogRule<'a>> {
        for r in &self.ast_rules {
            if r.meta.id == query {
                return Some(ResolvedCatalogRule {
                    canonical_id: &r.meta.id,
                    matched_via_alias: None,
                    rule: CatalogRuleRef::Ast(r),
                });
            }
            if let Some(alias) = r.meta.aliases.iter().find(|a| a.as_str() == query) {
                return Some(ResolvedCatalogRule {
                    canonical_id: &r.meta.id,
                    matched_via_alias: Some(alias.as_str()),
                    rule: CatalogRuleRef::Ast(r),
                });
            }
        }
        for e in &self.entries {
            if e.track == RuleTrackKind::RustAst {
                continue;
            }
            if e.id == query {
                return Some(ResolvedCatalogRule {
                    canonical_id: &e.id,
                    matched_via_alias: None,
                    rule: CatalogRuleRef::Guideline(e),
                });
            }
            if let Some(alias) = e.aliases.iter().find(|a| a.as_str() == query) {
                return Some(ResolvedCatalogRule {
                    canonical_id: &e.id,
                    matched_via_alias: Some(alias.as_str()),
                    rule: CatalogRuleRef::Guideline(e),
                });
            }
        }
        for m in &self.manifest_rules {
            if m.id == query {
                return Some(ResolvedCatalogRule {
                    canonical_id: &m.id,
                    matched_via_alias: None,
                    rule: CatalogRuleRef::Manifest(m),
                });
            }
            if let Some(alias) = m.aliases.iter().find(|a| a.as_str() == query) {
                return Some(ResolvedCatalogRule {
                    canonical_id: &m.id,
                    matched_via_alias: Some(alias.as_str()),
                    rule: CatalogRuleRef::Manifest(m),
                });
            }
        }
        for t in &self.text_rules {
            if t.spec.id == query {
                return Some(ResolvedCatalogRule {
                    canonical_id: &t.spec.id,
                    matched_via_alias: None,
                    rule: CatalogRuleRef::Text(t),
                });
            }
            if let Some(alias) = t.spec.aliases.iter().find(|a| a.as_str() == query) {
                return Some(ResolvedCatalogRule {
                    canonical_id: &t.spec.id,
                    matched_via_alias: Some(alias.as_str()),
                    rule: CatalogRuleRef::Text(t),
                });
            }
        }
        None
    }
}

fn validate_cross_track_rule_ids(
    entries: &[RuleMeta],
    manifest_rules: &[ManifestRuleSpec],
    text_rules: &[CompiledTextRule],
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for r in entries {
        seen.insert(r.id.clone());
        for a in &r.aliases {
            seen.insert(a.clone());
        }
    }
    for m in manifest_rules {
        if !seen.insert(m.id.clone()) {
            return Err(format!(
                "duplicate rule id `{}` across entries/manifest rules",
                m.id
            ));
        }
        for a in &m.aliases {
            if !seen.insert(a.clone()) {
                return Err(format!(
                    "duplicate rule alias `{a}` in manifest rule `{}`",
                    m.id
                ));
            }
        }
    }
    for t in text_rules {
        if !seen.insert(t.spec.id.clone()) {
            return Err(format!(
                "duplicate rule id `{}` across entries/manifest/text rules",
                t.spec.id
            ));
        }
        for a in &t.spec.aliases {
            if !seen.insert(a.clone()) {
                return Err(format!(
                    "duplicate rule alias `{a}` in text rule `{}`",
                    t.spec.id
                ));
            }
        }
    }
    Ok(())
}
