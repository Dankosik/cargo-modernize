//! Rule TOML schema, load-time validation, and `InventoryIndex` metadata derivation
//! (`design.md §4.3`, `§4.4`, `§4.6`, `T02`).

use crate::context::TargetKind;
use crate::inventory::{
    CrateTier, EditionChangeEntry, EditionInventoryFile, EntryKind, InventoryEntry, InventoryFile,
    InventoryItem, ItemKind, RustMinorVersion, StdReturnTypesFile, TriageHint,
};
use crate::preds::{CheckPred, CompiledEvalExpr, WherePred};
use crate::syntax_adapter::{RustEdition, strip_raw_ident};
use crate::template::{
    AfterTemplateAnalysis, CompiledPattern, FragmentKind, analyze_after_template,
    rewrite_placeholders,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

/// Rustc/rustfix suggestion applicability vocabulary (`design.md §4.4`, `§4.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Applicability {
    MachineApplicable,
    MaybeIncorrect,
    HasPlaceholders,
    Unspecified,
}

impl Applicability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineApplicable => "MachineApplicable",
            Self::MaybeIncorrect => "MaybeIncorrect",
            Self::HasPlaceholders => "HasPlaceholders",
            Self::Unspecified => "Unspecified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Exact,
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    Preview,
    Stable,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum RuleDefault {
    #[default]
    On,
    Off,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum SemverImpact {
    #[default]
    None,
    Breaking,
    Commitment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedBy {
    Build,
    Reading,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClippyRelation {
    SameFix,
    Risk,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClippyLintSpec {
    pub name: String,
    pub relation: ClippyRelation,
}

/// Six-axis behavioral edge-case specification (`design.md §4.3`).
/// `"none"` is permitted iff all six classes preserve identical behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BehaviorClasses {
    /// Eager vs lazy evaluation.
    pub evaluation: String,
    /// Temporary lifetime and `Drop` order (including Edition 2021 vs 2024 differences).
    pub drop_order: String,
    /// Panic and arithmetic overflow behavior.
    pub panic_overflow: String,
    /// Evaluated once vs repeatedly.
    pub evaluation_count: String,
    /// Type inference and coercions.
    pub type_inference: String,
    /// Compile-time `const` evaluation differences.
    pub const_eval: String,
}

impl BehaviorClasses {
    pub fn all_same(&self) -> bool {
        [
            &self.evaluation,
            &self.drop_order,
            &self.panic_overflow,
            &self.evaluation_count,
            &self.type_inference,
            &self.const_eval,
        ]
        .iter()
        .all(|s| s.trim().eq_ignore_ascii_case("same"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BehaviorSpec {
    Keyword(String),
    Classes(BehaviorClasses),
}

impl BehaviorSpec {
    pub fn is_none(&self) -> bool {
        match self {
            Self::Keyword(s) => s.trim() == "none",
            Self::Classes(c) => c.all_same(),
        }
    }

    pub fn validate(&self, rule_id: &str) -> Result<(), String> {
        match self {
            Self::Keyword(s) => {
                if s.trim() != "none" {
                    return Err(format!(
                        "rule `{rule_id}`: `behavior` string must be `\"none\"`; otherwise provide all 6 structured `[behavior]` fields"
                    ));
                }
                Ok(())
            }
            Self::Classes(c) => {
                for (field, val) in [
                    ("evaluation", &c.evaluation),
                    ("drop-order", &c.drop_order),
                    ("panic-overflow", &c.panic_overflow),
                    ("evaluation-count", &c.evaluation_count),
                    ("type-inference", &c.type_inference),
                    ("const-eval", &c.const_eval),
                ] {
                    if val.trim().is_empty() {
                        return Err(format!(
                            "rule `{rule_id}`: `[behavior].{field}` must not be empty"
                        ));
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(x) => vec![x],
            Self::Many(v) => v,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CheckSpec {
    Simple(String),
    Detailed {
        #[serde(default)]
        predicate: Option<String>,
        message: String,
    },
}

/// Raw TOML deserialization structure for a `catalog/rules/<id>.toml` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub message: String,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default, rename = "requires-dependency")]
    pub requires_dependency: Option<String>,
    #[serde(default, rename = "crate-tier")]
    pub crate_tier: Option<CrateTier>,
    #[serde(default, rename = "const")]
    pub const_override: Option<bool>,
    #[serde(default)]
    pub edition: Option<RustEdition>,
    #[serde(default)]
    pub targets: Vec<TargetKind>,
    #[serde(default)]
    pub supersedes: Vec<String>,
    #[serde(default)]
    pub semver: SemverImpact,
    pub confidence: Confidence,
    pub status: RuleStatus,
    #[serde(default)]
    pub default: RuleDefault,
    #[serde(default)]
    pub earned: Option<Applicability>,
    #[serde(default)]
    pub check: Option<CheckSpec>,
    #[serde(default, rename = "verified-by")]
    pub verified_by: Option<VerifiedBy>,
    pub behavior: BehaviorSpec,
    #[serde(default, rename = "keep-when")]
    pub keep_when: Option<String>,
    #[serde(default, rename = "clippy-lint")]
    pub clippy_lint: Option<OneOrMany<ClippyLintSpec>>,
    #[serde(default)]
    pub detector: Option<String>,
    #[serde(default)]
    pub form: Vec<FormSpec>,
    /// Optional top-level `where` and `after` for `detector`-backed rules (`design.md §4.3`).
    #[serde(default, rename = "where")]
    pub detector_where: BTreeMap<String, OneOrMany<String>>,
    #[serde(default)]
    pub after: Vec<AfterSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSpec {
    pub before: BTreeMap<FragmentKind, String>,
    #[serde(default, rename = "where")]
    pub where_clauses: BTreeMap<String, OneOrMany<String>>,
    #[serde(default)]
    pub after: Vec<AfterSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AfterSpec {
    #[serde(default)]
    pub when: Option<String>,
    #[serde(default)]
    pub compute: BTreeMap<String, String>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default, rename = "crate-tier")]
    pub crate_tier: Option<CrateTier>,
    #[serde(default, rename = "const")]
    pub const_override: Option<bool>,
    #[serde(default, rename = "verified-by")]
    pub verified_by: Option<VerifiedBy>,
    /// Exactly one fragment kind (`expr`, `stmts`, `item`, `type`, `pat`, `path`, `arm`, `macro`, `attr`).
    #[serde(flatten)]
    pub template: BTreeMap<FragmentKind, String>,
}

/// Per-method namesake MSRV ceiling paired with its receiver placeholder in `after` (`Р5 §1.2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamesakeReceiverCeiling {
    pub receiver_hole: Option<String>,
    pub msrv_ceiling: Option<RustMinorVersion>,
    pub const_ceiling: Option<RustMinorVersion>,
}

/// Validated & compiled `[[form.after]]` replacement variant.
#[derive(Debug, Clone)]
pub struct CompiledAfter {
    pub kind: FragmentKind,
    pub raw_src: String,
    pub hole_counts: BTreeMap<String, usize>,
    pub seq_holes: BTreeSet<String>,
    pub when: Option<CompiledEvalExpr>,
    pub compute: BTreeMap<String, CompiledEvalExpr>,
    pub requires: Vec<String>,
    pub since: RustMinorVersion,
    pub min_edition: Option<RustEdition>,
    pub crate_tier: CrateTier,
    pub const_allowed: bool,
    pub const_since: Option<RustMinorVersion>,
    pub verified_by: Option<VerifiedBy>,
    /// Highest `since` among standard-library methods sharing a `.method(` name in `raw_src` (`Р3-2`).
    pub namesake_msrv_ceiling: Option<RustMinorVersion>,
    /// Highest `const_since` among standard-library methods sharing a `.method(` name in `raw_src` (`Р3-2`).
    pub namesake_const_ceiling: Option<RustMinorVersion>,
    /// Per-receiver namesake ceilings extracted from the `after` AST (`Р5 §1.2.1`).
    pub namesake_receivers: Vec<NamesakeReceiverCeiling>,
    /// AST-analyzed hole roles and control-flow/receiver positions in `after` (`Р5 §1.2.2`).
    pub ast_analysis: AfterTemplateAnalysis,
    /// True when this variant's `requires` includes a language or edition syntax stabilization (`Р4`).
    pub introduces_new_syntax: bool,
}

/// Validated & compiled `[[form]]`.
#[derive(Debug, Clone)]
pub struct CompiledForm {
    pub index: usize,
    pub pattern: CompiledPattern,
    pub where_preds: Vec<(String, WherePred)>,
    /// Targets mapped by hole name for `resolves_to(...)` (used by `ufcs` qualifier checking!).
    pub resolves_to_by_hole: BTreeMap<String, Vec<String>>,
    pub after: Vec<CompiledAfter>,
}

/// Validated & compiled rule ready for parallel scanning.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub id: String,
    pub aliases: Vec<String>,
    pub message: String,
    pub requires: Vec<String>,
    pub requires_dependency: Option<String>,
    pub since: RustMinorVersion,
    pub crate_tier: CrateTier,
    pub const_allowed: bool,
    pub const_since: Option<RustMinorVersion>,
    pub edition: Option<RustEdition>,
    pub targets: Vec<TargetKind>,
    pub supersedes: Vec<String>,
    pub semver: SemverImpact,
    pub confidence: Confidence,
    pub status: RuleStatus,
    pub default: RuleDefault,
    pub earned: Option<Applicability>,
    pub check_pred: Option<CheckPred>,
    pub check_message: Option<String>,
    pub verified_by: Option<VerifiedBy>,
    pub behavior: BehaviorSpec,
    pub keep_when: Option<String>,
    pub clippy_lints: Vec<ClippyLintSpec>,
    pub detector: Option<String>,
    pub detector_where: Vec<(String, WherePred)>,
    pub detector_after: Vec<CompiledAfter>,
    pub forms: Vec<CompiledForm>,
    /// True when any `requires` in this rule introduces new Rust surface syntax (`EntryKind::Lang` or edition syntax, `Р4`).
    pub introduces_new_syntax: bool,
}

impl CompiledRule {
    pub fn matches_id_or_alias(&self, query: &str) -> bool {
        self.id == query || self.aliases.iter().any(|a| a == query)
    }
}

// ============================================================================
// `InventoryIndex` (embedded `cargo-renew-catalog` + disk loader)
// ============================================================================

#[derive(Debug, Clone)]
pub struct InventoryIndex {
    pub by_id: BTreeMap<String, InventoryEntry>,
    pub by_feature: BTreeMap<String, Vec<InventoryEntry>>,
    /// Maps canonical item path (`bool::ok_or`, `u32::cast_signed`, `std::sync::LazyLock`) -> `const_since`.
    pub path_const_since: BTreeMap<String, RustMinorVersion>,
    /// Highest `since` observed across standard-library receiver methods sharing the same method name (`Р3-2`).
    pub method_max_since: BTreeMap<String, RustMinorVersion>,
    /// Highest `const_since` observed across standard-library receiver methods sharing the same method name (`Р3-2`).
    pub method_max_const_since: BTreeMap<String, RustMinorVersion>,
    pub edition_by_id: BTreeMap<String, (RustEdition, RustMinorVersion, EditionChangeEntry)>,
    pub std_return_types: Option<StdReturnTypesFile>,
    pub max_rust_version: RustMinorVersion,
}

impl InventoryIndex {
    pub fn builtin() -> &'static Self {
        static INSTANCE: OnceLock<InventoryIndex> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            let mut idx = Self::empty();
            let (maj, min) = cargo_renew_catalog::PRECOMPUTED_MAX_RUST_VERSION;
            idx.max_rust_version = RustMinorVersion::new(maj, min);

            for pe in cargo_renew_catalog::PRECOMPUTED_RELEASE_ENTRIES {
                let entry = convert_precomputed_entry(pe);
                idx.ingest_entry(entry);
            }
            for ed_pe in cargo_renew_catalog::PRECOMPUTED_EDITION_ENTRIES {
                if let Ok(ed) = ed_pe.edition.parse::<RustEdition>() {
                    let ver = RustMinorVersion::new(ed_pe.rust_version.0, ed_pe.rust_version.1);
                    let entry = EditionChangeEntry {
                        id: ed_pe.id.to_string(),
                        category: ed_pe.category.to_string(),
                        title: ed_pe.title.to_string(),
                        chapter_path: ed_pe.chapter_path.to_string(),
                        lang_features: ed_pe
                            .lang_features
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect(),
                        summary: ed_pe.summary.to_string(),
                        docs_url: ed_pe.docs_url.to_string(),
                        triage_hint: ed_pe.triage_hint.and_then(parse_triage_hint_str),
                    };
                    idx.edition_by_id.insert(entry.id.clone(), (ed, ver, entry));
                }
            }
            idx
        })
    }

    /// Lazily loads `std-return-types.toml` on first request (`T13`, zero cold-start TOML cost, `Р5`).
    pub fn std_return_types_loaded(&self) -> Option<&StdReturnTypesFile> {
        if let Some(ref custom) = self.std_return_types {
            return Some(custom);
        }
        static BUILTIN_SRT: OnceLock<StdReturnTypesFile> = OnceLock::new();
        Some(BUILTIN_SRT.get_or_init(|| {
            toml::from_str(cargo_renew_catalog::EMBEDDED_STD_RETURN_TYPES_TOML)
                .expect("valid embedded std-return-types.toml")
        }))
    }

    pub fn empty() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_feature: BTreeMap::new(),
            path_const_since: BTreeMap::new(),
            method_max_since: BTreeMap::new(),
            method_max_const_since: BTreeMap::new(),
            edition_by_id: BTreeMap::new(),
            std_return_types: None,
            max_rust_version: RustMinorVersion::new(1, 56),
        }
    }

    pub fn from_dir(dir: &Path) -> Result<Self, String> {
        let mut idx = Self::empty();
        let rd = fs::read_dir(dir)
            .map_err(|e| format!("failed to read inventory dir {}: {e}", dir.display()))?;
        let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            let src = fs::read_to_string(&p)
                .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
            if fname.starts_with("edition-") {
                let ef: EditionInventoryFile =
                    toml::from_str(&src).map_err(|e| format!("invalid {}: {e}", p.display()))?;
                idx.ingest_edition_file(ef);
            } else if fname == "std-return-types.toml" {
                let sf: StdReturnTypesFile =
                    toml::from_str(&src).map_err(|e| format!("invalid {}: {e}", p.display()))?;
                idx.std_return_types = Some(sf);
            } else if fname.starts_with("1.") {
                let rf: InventoryFile =
                    toml::from_str(&src).map_err(|e| format!("invalid {}: {e}", p.display()))?;
                idx.ingest_release_file(rf);
            }
        }
        Ok(idx)
    }

    pub fn ingest_release_file(&mut self, file: InventoryFile) {
        if file.rust_version > self.max_rust_version {
            self.max_rust_version = file.rust_version;
        }
        for entry in file.entries {
            self.ingest_entry(entry);
        }
    }

    pub fn ingest_entry(&mut self, entry: InventoryEntry) {
        if entry.since > self.max_rust_version {
            self.max_rust_version = entry.since;
        }
        if let Some(cs) = entry.const_since {
            for item in &entry.items {
                let is_recv_method = item
                    .signature
                    .as_deref()
                    .is_some_and(|sig| sig.contains("self"));
                for p in &item.paths {
                    self.path_const_since
                        .entry(p.clone())
                        .and_modify(|prev| {
                            if cs < *prev {
                                *prev = cs;
                            }
                        })
                        .or_insert(cs);
                    if entry.kind != EntryKind::Deprecated && is_recv_method {
                        let leaf = p.rsplit("::").next().unwrap_or(p);
                        self.method_max_const_since
                            .entry(leaf.to_string())
                            .and_modify(|prev| {
                                if cs > *prev {
                                    *prev = cs;
                                }
                            })
                            .or_insert(cs);
                    }
                }
            }
        }
        if entry.kind == EntryKind::Lib {
            for item in &entry.items {
                if item
                    .signature
                    .as_deref()
                    .is_some_and(|sig| sig.contains("self"))
                {
                    for p in &item.paths {
                        let leaf = p.rsplit("::").next().unwrap_or(p);
                        self.method_max_since
                            .entry(leaf.to_string())
                            .and_modify(|prev| {
                                if entry.since > *prev {
                                    *prev = entry.since;
                                }
                            })
                            .or_insert(entry.since);
                    }
                }
            }
        }
        if let Some(ref feat) = entry.feature {
            self.by_feature
                .entry(feat.clone())
                .or_default()
                .push(entry.clone());
        }
        self.by_id.insert(entry.id.clone(), entry);
    }

    pub fn ingest_edition_file(&mut self, file: EditionInventoryFile) {
        let Ok(ed) = file.edition.parse::<RustEdition>() else {
            return;
        };
        for entry in file.entries {
            self.edition_by_id
                .insert(entry.id.clone(), (ed, file.rust_version, entry));
        }
    }

    /// Resolves a single `requires` key (`feature` name or full `id`) into matching `InventoryEntry` records.
    pub fn resolve_requirement(&self, key: &str) -> Result<ResolvedReq, String> {
        if let Some((ed, ver, ed_entry)) = self.edition_by_id.get(key) {
            return Ok(ResolvedReq::Edition {
                edition: *ed,
                since: *ver,
                entry: ed_entry.clone(),
            });
        }
        if let Some(entry) = self.by_id.get(key) {
            return Ok(ResolvedReq::Entries(vec![entry.clone()]));
        }
        if let Some(entries) = self.by_feature.get(key) {
            // Prefer non-deprecated entries if present.
            let non_depr: Vec<InventoryEntry> = entries
                .iter()
                .filter(|e| e.kind != EntryKind::Deprecated)
                .cloned()
                .collect();
            let active = if non_depr.is_empty() {
                entries.clone()
            } else {
                non_depr
            };
            let distinct_versions: BTreeSet<RustMinorVersion> =
                active.iter().map(|e| e.since).collect();
            if distinct_versions.len() > 1 {
                let ids: Vec<&str> = active.iter().map(|e| e.id.as_str()).collect();
                return Err(format!(
                    "ambiguous bare feature `{key}` stabilized across multiple releases ({}); specify an explicit inventory id",
                    ids.join(", ")
                ));
            }
            return Ok(ResolvedReq::Entries(active));
        }
        Err(format!(
            "unknown `requires` key `{key}` (not in catalog/inventory)"
        ))
    }
}

fn convert_precomputed_entry(
    pe: &cargo_renew_catalog::PrecomputedInventoryEntry,
) -> InventoryEntry {
    let kind = match pe.kind {
        "lang" => EntryKind::Lang,
        "lib" => EntryKind::Lib,
        "const" => EntryKind::Const,
        "bound_relaxation" => EntryKind::BoundRelaxation,
        "note" => EntryKind::Note,
        "deprecated" => EntryKind::Deprecated,
        _ => EntryKind::Lib,
    };
    let items = pe
        .items
        .iter()
        .map(|it| InventoryItem {
            item_kind: parse_item_kind_str(it.item_kind),
            family: it.family.map(str::to_string),
            paths: it.paths.iter().map(|s| (*s).to_string()).collect(),
            trait_ref: it.trait_ref.map(str::to_string),
            self_types: it.self_types.iter().map(|s| (*s).to_string()).collect(),
            where_bounds: it.where_bounds.map(str::to_string),
            previously_in: it.previously_in.and_then(parse_crate_tier_str),
            previous_since: it
                .previous_since
                .map(|(ma, mi)| RustMinorVersion::new(ma, mi)),
            reexport_of: it.reexport_of.map(str::to_string),
            is_prelude: it.is_prelude,
            signature: it.signature.map(str::to_string),
            before_signature: it.before_signature.map(str::to_string),
            after_signature: it.after_signature.map(str::to_string),
            body: it.body.map(str::to_string),
            methods: it.methods.iter().map(|s| (*s).to_string()).collect(),
            docs_url: it.docs_url.map(str::to_string),
        })
        .collect();

    InventoryEntry {
        id: pe.id.to_string(),
        kind,
        feature: pe.feature.map(str::to_string),
        since: RustMinorVersion::new(pe.since.0, pe.since.1),
        const_since: pe.const_since.map(|(ma, mi)| RustMinorVersion::new(ma, mi)),
        available_in: pe.available_in.and_then(parse_crate_tier_str),
        triage_hint: pe.triage_hint.and_then(parse_triage_hint_str),
        clippy_msrvs: pe.clippy_msrvs.iter().map(|s| (*s).to_string()).collect(),
        section: pe.section.map(str::to_string),
        summary: pe.summary.map(str::to_string),
        pr_url: pe.pr_url.map(str::to_string),
        items,
    }
}

fn parse_crate_tier_str(s: &str) -> Option<CrateTier> {
    match s {
        "core" => Some(CrateTier::Core),
        "alloc" => Some(CrateTier::Alloc),
        "std" => Some(CrateTier::Std),
        "proc_macro" => Some(CrateTier::ProcMacro),
        _ => None,
    }
}

fn parse_triage_hint_str(s: &str) -> Option<TriageHint> {
    match s {
        "has_trivial_body" => Some(TriageHint::HasTrivialBody),
        "trait_conversion" => Some(TriageHint::TraitConversion),
        "const_lifting" => Some(TriageHint::ConstLifting),
        "prelude_or_promotion" => Some(TriageHint::PreludeOrPromotion),
        "non_deprecated_alias_companion" => Some(TriageHint::NonDeprecatedAliasCompanion),
        _ => None,
    }
}

fn parse_item_kind_str(s: &str) -> ItemKind {
    match s {
        "fn" => ItemKind::Fn,
        "assoc_fn" => ItemKind::AssocFn,
        "assoc_const" => ItemKind::AssocConst,
        "const" => ItemKind::Const,
        "static" => ItemKind::Static,
        "struct" => ItemKind::Struct,
        "enum" => ItemKind::Enum,
        "union" => ItemKind::Union,
        "trait" => ItemKind::Trait,
        "type_alias" => ItemKind::TypeAlias,
        "macro" => ItemKind::Macro,
        "trait_impl" => ItemKind::TraitImpl,
        "crate_promotion" => ItemKind::CratePromotion,
        "reexport" => ItemKind::Reexport,
        "type_param_default" => ItemKind::TypeParamDefault,
        _ => ItemKind::Fn,
    }
}

#[derive(Debug, Clone)]
pub enum ResolvedReq {
    Entries(Vec<InventoryEntry>),
    Edition {
        edition: RustEdition,
        since: RustMinorVersion,
        entry: EditionChangeEntry,
    },
}

#[derive(Debug, Clone)]
struct DerivedMetadata {
    since: RustMinorVersion,
    crate_tier: CrateTier,
    const_allowed: bool,
    const_since: Option<RustMinorVersion>,
    min_edition: Option<RustEdition>,
    introduces_new_syntax: bool,
}

fn derive_metadata_from_requires(
    rule_id: &str,
    requires: &[String],
    explicit_tier: Option<CrateTier>,
    explicit_const: Option<bool>,
    after_src_hint: Option<&str>,
    inventory: &InventoryIndex,
) -> Result<DerivedMetadata, String> {
    if requires.is_empty() {
        return Err(format!(
            "rule `{rule_id}`: `requires` must reference at least one inventory entry"
        ));
    }

    let mut since = RustMinorVersion::new(1, 0);
    let mut inferred_tier = CrateTier::Core;
    let mut matched_specific_item_tier: Option<CrateTier> = None;
    let mut has_lib_req = false;
    let mut all_lib_reqs_const = true;
    let mut max_const_since: Option<RustMinorVersion> = None;
    let mut min_edition: Option<RustEdition> = None;
    let mut introduces_new_syntax = false;

    let hint_idents: BTreeSet<String> = after_src_hint.map(extract_ident_set).unwrap_or_default();

    for req in requires {
        match inventory.resolve_requirement(req)? {
            ResolvedReq::Edition {
                edition,
                since: ed_since,
                ..
            } => {
                since = since.max(ed_since);
                min_edition = Some(min_edition.map_or(edition, |prev| prev.max(edition)));
                introduces_new_syntax = true;
            }
            ResolvedReq::Entries(entries) => {
                for entry in &entries {
                    since = since.max(entry.since);
                    if entry.kind == EntryKind::Lang {
                        introduces_new_syntax = true;
                    }
                    if let Some(tier) = entry.available_in {
                        inferred_tier = inferred_tier.max(tier);
                    }
                    // Refine `crate_tier` by matching concrete item paths mentioned in `after_src_hint`
                    // (`LazyLock` -> `std` vs `LazyCell` -> `core` under `lazy_cell`, `Р2-4`).
                    for item in &entry.items {
                        for p in &item.paths {
                            let item_tier = infer_path_tier(p, entry.available_in);
                            let leaf = p.rsplit("::").next().unwrap_or(p);
                            if hint_idents.contains(leaf) {
                                matched_specific_item_tier = Some(
                                    matched_specific_item_tier
                                        .map_or(item_tier, |prev| prev.max(item_tier)),
                                );
                            }
                        }
                    }

                    if matches!(entry.kind, EntryKind::Lib | EntryKind::Const) {
                        has_lib_req = true;
                        let effective_cs = entry.const_since.or_else(|| {
                            // Check if all items (or the specific hinted item) were const-stabilized in `path_const_since`.
                            let mut item_cs: Option<RustMinorVersion> = None;
                            for item in &entry.items {
                                for p in &item.paths {
                                    let leaf = p.rsplit("::").next().unwrap_or(p);
                                    if (hint_idents.is_empty() || hint_idents.contains(leaf))
                                        && let Some(&cs) = inventory.path_const_since.get(p)
                                    {
                                        item_cs = Some(item_cs.map_or(cs, |prev| prev.max(cs)));
                                    }
                                }
                            }
                            item_cs
                        });
                        if let Some(cs) = effective_cs {
                            max_const_since = Some(max_const_since.map_or(cs, |prev| prev.max(cs)));
                        } else {
                            all_lib_reqs_const = false;
                        }
                    }
                }
            }
        }
    }

    let auto_tier = matched_specific_item_tier.unwrap_or(inferred_tier);
    let crate_tier = explicit_tier.unwrap_or(auto_tier);

    let (const_allowed, const_since) = match explicit_const {
        Some(false) => (false, None),
        Some(true) => {
            if has_lib_req && !all_lib_reqs_const {
                return Err(format!(
                    "rule `{rule_id}` sets `const = true`, but required library API in `{requires:?}` has no `#[rustc_const_stable]` in inventory"
                ));
            }
            let cs = max_const_since.map_or(since, |c| c.max(since));
            (true, Some(cs))
        }
        None => {
            if all_lib_reqs_const {
                let cs = max_const_since.map_or(since, |c| c.max(since));
                (true, Some(cs))
            } else {
                (false, None)
            }
        }
    };

    Ok(DerivedMetadata {
        since,
        crate_tier,
        const_allowed,
        const_since,
        min_edition,
        introduces_new_syntax,
    })
}

fn infer_path_tier(path: &str, fallback: Option<CrateTier>) -> CrateTier {
    match path.split("::").next().unwrap_or_default() {
        "core" => CrateTier::Core,
        "alloc" => CrateTier::Alloc,
        "std" => CrateTier::Std,
        "proc_macro" => CrateTier::ProcMacro,
        _ => fallback.unwrap_or(CrateTier::Core),
    }
}

fn extract_ident_set(src: &str) -> BTreeSet<String> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .map(|s| strip_raw_ident(s).to_string())
        .collect()
}

// ============================================================================
// Rule compilation & validation
// ============================================================================

impl CompiledRule {
    pub fn from_toml_str(src: &str, inventory: &InventoryIndex) -> Result<Self, String> {
        let raw: RuleFile =
            toml::from_str(src).map_err(|e| format!("failed to parse rule TOML: {e}"))?;
        Self::compile(raw, inventory)
    }

    pub fn compile(raw: RuleFile, inventory: &InventoryIndex) -> Result<Self, String> {
        validate_kebab_id(&raw.id, "id")?;
        for alias in &raw.aliases {
            validate_kebab_id(alias, "alias")?;
            if alias == &raw.id {
                return Err(format!(
                    "rule `{}`: alias `{alias}` duplicates `id`",
                    raw.id
                ));
            }
        }
        if raw.message.trim().is_empty() {
            return Err(format!("rule `{}`: `message` must not be empty", raw.id));
        }

        raw.behavior.validate(&raw.id)?;

        if let Some(earned) = raw.earned {
            if earned != Applicability::MachineApplicable {
                return Err(format!(
                    "rule `{}`: `earned` may only be `\"MachineApplicable\"`",
                    raw.id
                ));
            }
            if raw.confidence != Confidence::Exact || !raw.behavior.is_none() {
                return Err(format!(
                    "rule `{}`: `earned = \"MachineApplicable\"` requires `confidence = \"exact\"` and `behavior = \"none\"`",
                    raw.id
                ));
            }
        }

        match (raw.detector.is_some(), !raw.form.is_empty()) {
            (false, false) => {
                return Err(format!(
                    "rule `{}` must specify either `[[form]]` or `detector`",
                    raw.id
                ));
            }
            (true, true) => {
                return Err(format!(
                    "rule `{}` cannot specify both `[[form]]` and `detector`",
                    raw.id
                ));
            }
            _ => {}
        }

        if let Some(ref det_name) = raw.detector
            && !crate::detectors::is_known_detector(det_name)
        {
            return Err(format!(
                "rule `{}` references unknown built-in detector `{det_name}`",
                raw.id
            ));
        }

        let (check_pred, check_message) = match raw.check {
            None => (None, None),
            Some(CheckSpec::Simple(s)) => match CheckPred::parse(&s) {
                Ok(pred) => {
                    let msg = pred.human_description();
                    (Some(pred), Some(msg))
                }
                Err(_) => (None, Some(s)),
            },
            Some(CheckSpec::Detailed { predicate, message }) => {
                let pred = match predicate {
                    Some(p) => Some(
                        CheckPred::parse(&p)
                            .map_err(|e| format!("rule `{}` check predicate: {e}", raw.id))?,
                    ),
                    None => None,
                };
                (pred, Some(message))
            }
        };

        if raw.confidence == Confidence::Check {
            let any_after_verified = raw
                .form
                .iter()
                .flat_map(|f| &f.after)
                .chain(&raw.after)
                .any(|a| a.verified_by.is_some());
            if raw.verified_by.is_none() && !any_after_verified {
                return Err(format!(
                    "rule `{}` has `confidence = \"check\"` and must specify `verified-by` (`\"build\"` or `\"reading\"`)",
                    raw.id
                ));
            }
        }

        let explicit_edition = raw.edition;

        // Compile `[[form]]`s
        let mut compiled_forms = Vec::with_capacity(raw.form.len());
        let mut all_variant_metas: Vec<DerivedMetadata> = Vec::new();

        for (form_idx, fspec) in raw.form.into_iter().enumerate() {
            if fspec.before.len() != 1 {
                return Err(format!(
                    "rule `{}` form #{form_idx}: `before` must have exactly one fragment kind key",
                    raw.id
                ));
            }
            let (&before_kind, before_src) = fspec.before.iter().next().unwrap();
            let pattern = CompiledPattern::compile(before_kind, before_src, explicit_edition)
                .map_err(|e| format!("rule `{}` form #{form_idx} `before`: {e}", raw.id))?;

            let mut where_preds = Vec::new();
            let mut resolves_to_by_hole: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (hole, raw_preds) in fspec.where_clauses {
                let clean_hole = hole.strip_prefix('$').unwrap_or(&hole).to_string();
                if !pattern.hole_counts.contains_key(&clean_hole)
                    && !pattern.seq_holes.contains(&clean_hole)
                {
                    return Err(format!(
                        "rule `{}` form #{form_idx}: `where.{clean_hole}` references unknown placeholder `${clean_hole}`",
                        raw.id
                    ));
                }
                for p_str in raw_preds.into_vec() {
                    let pred = WherePred::parse(&p_str).map_err(|e| {
                        format!(
                            "rule `{}` form #{form_idx} `where.{clean_hole}`: {e}",
                            raw.id
                        )
                    })?;
                    if let WherePred::ResolvesTo(ref targets) = pred {
                        resolves_to_by_hole
                            .entry(clean_hole.clone())
                            .or_default()
                            .extend(targets.iter().cloned());
                    }
                    where_preds.push((clean_hole.clone(), pred));
                }
            }

            let mut compiled_afters = Vec::with_capacity(fspec.after.len());
            if fspec.after.is_empty() {
                // Diagnostic-only form: derive metadata from rule-level `requires`.
                let meta = derive_metadata_from_requires(
                    &raw.id,
                    &raw.requires,
                    raw.crate_tier,
                    raw.const_override,
                    None,
                    inventory,
                )?;
                all_variant_metas.push(meta);
            } else {
                for (after_idx, aspec) in fspec.after.into_iter().enumerate() {
                    let (ca, meta) = compile_after_spec(
                        &raw.id,
                        Some(form_idx),
                        after_idx,
                        aspec,
                        Some((&pattern.hole_counts, &pattern.seq_holes)),
                        &raw.requires,
                        raw.crate_tier,
                        raw.const_override,
                        raw.verified_by,
                        explicit_edition,
                        inventory,
                    )?;
                    all_variant_metas.push(meta);
                    compiled_afters.push(ca);
                }
            }

            compiled_forms.push(CompiledForm {
                index: form_idx,
                pattern,
                where_preds,
                resolves_to_by_hole,
                after: compiled_afters,
            });
        }

        // Compile `detector`-level `where` and `after` if `detector` is used.
        let mut detector_where = Vec::new();
        for (hole, raw_preds) in raw.detector_where {
            let clean_hole = hole.strip_prefix('$').unwrap_or(&hole).to_string();
            for p_str in raw_preds.into_vec() {
                let pred = WherePred::parse(&p_str)
                    .map_err(|e| format!("rule `{}` `where.{clean_hole}`: {e}", raw.id))?;
                detector_where.push((clean_hole.clone(), pred));
            }
        }

        let mut detector_after = Vec::new();
        if raw.detector.is_some() {
            if raw.after.is_empty() {
                let meta = derive_metadata_from_requires(
                    &raw.id,
                    &raw.requires,
                    raw.crate_tier,
                    raw.const_override,
                    None,
                    inventory,
                )?;
                all_variant_metas.push(meta);
            } else {
                for (after_idx, aspec) in raw.after.into_iter().enumerate() {
                    let (ca, meta) = compile_after_spec(
                        &raw.id,
                        None,
                        after_idx,
                        aspec,
                        None,
                        &raw.requires,
                        raw.crate_tier,
                        raw.const_override,
                        raw.verified_by,
                        explicit_edition,
                        inventory,
                    )?;
                    all_variant_metas.push(meta);
                    detector_after.push(ca);
                }
            }
        }

        // Rule-level `since` and `edition` are the minimum across variants so fallback variants remain reachable (`design.md §4.6`, `Р5 §1.2.3`)!
        let since = all_variant_metas
            .iter()
            .map(|m| m.since)
            .min()
            .ok_or_else(|| format!("rule `{}` had no resolvable `requires`", raw.id))?;
        let edition = explicit_edition.or_else(|| {
            if all_variant_metas.is_empty() {
                None
            } else {
                all_variant_metas
                    .iter()
                    .map(|m| m.min_edition)
                    .collect::<Option<Vec<_>>>()
                    .and_then(|eds| eds.into_iter().min())
            }
        });
        let crate_tier = all_variant_metas
            .iter()
            .map(|m| m.crate_tier)
            .min()
            .unwrap_or(CrateTier::Core);
        let const_allowed = all_variant_metas.iter().any(|m| m.const_allowed);
        let const_since = all_variant_metas.iter().filter_map(|m| m.const_since).min();

        let clippy_lints = raw.clippy_lint.map(OneOrMany::into_vec).unwrap_or_default();
        let introduces_new_syntax = all_variant_metas.iter().any(|m| m.introduces_new_syntax);

        Ok(Self {
            id: raw.id,
            aliases: raw.aliases,
            message: raw.message,
            requires: raw.requires,
            requires_dependency: raw.requires_dependency,
            since,
            crate_tier,
            const_allowed,
            const_since,
            edition,
            targets: raw.targets,
            supersedes: raw.supersedes,
            semver: raw.semver,
            confidence: raw.confidence,
            status: raw.status,
            default: raw.default,
            earned: raw.earned,
            check_pred,
            check_message,
            verified_by: raw.verified_by,
            behavior: raw.behavior,
            keep_when: raw.keep_when,
            clippy_lints,
            detector: raw.detector,
            detector_where,
            detector_after,
            forms: compiled_forms,
            introduces_new_syntax,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_after_spec(
    rule_id: &str,
    form_idx: Option<usize>,
    after_idx: usize,
    aspec: AfterSpec,
    known_before_holes: Option<(&BTreeMap<String, usize>, &BTreeSet<String>)>,
    rule_requires: &[String],
    rule_tier: Option<CrateTier>,
    rule_const: Option<bool>,
    rule_verified_by: Option<VerifiedBy>,
    explicit_edition: Option<RustEdition>,
    inventory: &InventoryIndex,
) -> Result<(CompiledAfter, DerivedMetadata), String> {
    let loc = match form_idx {
        Some(fi) => format!("rule `{rule_id}` form #{fi} after #{after_idx}"),
        None => format!("rule `{rule_id}` after #{after_idx}"),
    };
    if aspec.template.len() != 1 {
        return Err(format!(
            "{loc}: `after` must contain exactly one fragment kind (`expr`, `stmts`, `item`, `type`, `pat`, `path`, `arm`, `macro`, or `attr`)"
        ));
    }
    let (&kind, raw_src) = aspec.template.iter().next().unwrap();

    let effective_requires = if aspec.requires.is_empty() {
        rule_requires.to_vec()
    } else {
        aspec.requires
    };
    let explicit_tier = aspec.crate_tier.or(rule_tier);
    let explicit_const = aspec.const_override.or(rule_const);
    let meta = derive_metadata_from_requires(
        rule_id,
        &effective_requires,
        explicit_tier,
        explicit_const,
        Some(raw_src),
        inventory,
    )?;

    let min_edition = match (explicit_edition, meta.min_edition) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let parse_ed = min_edition.unwrap_or(RustEdition::Edition2024);
    let rewritten = rewrite_placeholders(raw_src, parse_ed).map_err(|e| format!("{loc}: {e}"))?;

    let when = match aspec.when {
        Some(w) => Some(CompiledEvalExpr::compile(&w).map_err(|e| format!("{loc} `when`: {e}"))?),
        None => None,
    };

    let mut compute = BTreeMap::new();
    let mut compute_sources: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, expr_str) in aspec.compute {
        let clean_k = k.strip_prefix('$').unwrap_or(&k).to_string();
        if let Ok(rw_comp) = rewrite_placeholders(&expr_str, RustEdition::Edition2024) {
            compute_sources.insert(clean_k.clone(), rw_comp.hole_counts.into_keys().collect());
        }
        let compiled = CompiledEvalExpr::compile(&expr_str)
            .map_err(|e| format!("{loc} `compute.{clean_k}`: {e}"))?;
        compute.insert(clean_k, compiled);
    }

    // Validate that every placeholder referenced in `after` is bound by `before` or `compute`!
    if let Some((before_singles, before_seqs)) = known_before_holes {
        for h in rewritten.hole_counts.keys() {
            if rewritten.seq_holes.contains(h) {
                if !before_seqs.contains(h) {
                    return Err(format!(
                        "{loc}: sequence placeholder `$$${h}` is not bound in `before`"
                    ));
                }
            } else if !before_singles.contains_key(h) && !compute.contains_key(h) {
                return Err(format!(
                    "{loc}: placeholder `${h}` is neither bound in `before` nor defined in `compute`"
                ));
            }
        }
    }

    let mut ast_analysis = analyze_after_template(kind, &rewritten.rewritten_src, parse_ed);
    // Propagate `compute`-derived holes (`compute = { nc = "negate($c)" }`) into `closure_holes` / `async_or_try_holes`
    // so control-flow checks see underlying `before` holes as well (`Р5 §1.2.2`).
    for (comp_key, src_holes) in &compute_sources {
        if ast_analysis.closure_holes.contains(comp_key) {
            ast_analysis.closure_holes.extend(src_holes.iter().cloned());
        }
        if ast_analysis.async_or_try_holes.contains(comp_key) {
            ast_analysis
                .async_or_try_holes
                .extend(src_holes.iter().cloned());
        }
    }

    let mut namesake_msrv_ceiling = None;
    let mut namesake_const_ceiling = None;
    let mut namesake_receivers = Vec::new();
    for mc in &ast_analysis.method_calls {
        if mc.receiver_is_concrete_literal {
            continue;
        }
        let m_ceil = inventory
            .method_max_since
            .get(&mc.method_name)
            .copied()
            .filter(|&max_s| max_s > meta.since);
        let c_ceil = inventory
            .method_max_const_since
            .get(&mc.method_name)
            .copied()
            .filter(|&max_cs| meta.const_since.is_some_and(|cs| max_cs > cs));
        if let Some(max_s) = m_ceil {
            namesake_msrv_ceiling =
                Some(namesake_msrv_ceiling.map_or(max_s, |prev: RustMinorVersion| prev.max(max_s)));
        }
        if let Some(max_cs) = c_ceil {
            namesake_const_ceiling = Some(
                namesake_const_ceiling.map_or(max_cs, |prev: RustMinorVersion| prev.max(max_cs)),
            );
        }
        if m_ceil.is_some() || c_ceil.is_some() {
            let mapped_recv = mc.receiver_hole.as_ref().and_then(|h| {
                if let Some(srcs) = compute_sources.get(h) {
                    (srcs.len() == 1).then(|| srcs[0].clone())
                } else {
                    Some(h.clone())
                }
            });
            namesake_receivers.push(NamesakeReceiverCeiling {
                receiver_hole: mapped_recv,
                msrv_ceiling: m_ceil,
                const_ceiling: c_ceil,
            });
        }
    }
    let introduces_new_syntax = meta.introduces_new_syntax;

    Ok((
        CompiledAfter {
            kind,
            raw_src: raw_src.clone(),
            hole_counts: rewritten.hole_counts,
            seq_holes: rewritten.seq_holes,
            when,
            compute,
            requires: effective_requires,
            since: meta.since,
            min_edition,
            crate_tier: meta.crate_tier,
            const_allowed: meta.const_allowed,
            const_since: meta.const_since,
            verified_by: aspec.verified_by.or(rule_verified_by),
            namesake_msrv_ceiling,
            namesake_const_ceiling,
            namesake_receivers,
            ast_analysis,
            introduces_new_syntax,
        },
        meta,
    ))
}

fn validate_kebab_id(id: &str, label: &str) -> Result<(), String> {
    let valid = !id.is_empty()
        && id.split('-').all(|seg| {
            !seg.is_empty()
                && seg
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        });
    if !valid {
        return Err(format!(
            "invalid rule {label} `{id}` (expected lowercase kebab-case like `duration-coarser-unit`)"
        ));
    }
    Ok(())
}

/// Validates cross-rule invariants across a loaded catalog:
/// 1. Unique `id`s and `aliases` with zero collisions;
/// 2. Every `supersedes` target is valid and the `supersedes` graph is a strict DAG (acyclic).
pub fn validate_rule_set(rules: &[CompiledRule]) -> Result<(), String> {
    let mut id_map: BTreeMap<&str, &str> = BTreeMap::new();
    for r in rules {
        if let Some(existing) = id_map.insert(r.id.as_str(), r.id.as_str()) {
            return Err(format!("duplicate rule id `{existing}`"));
        }
        for alias in &r.aliases {
            if let Some(existing) = id_map.insert(alias.as_str(), r.id.as_str()) {
                return Err(format!(
                    "alias `{alias}` on rule `{}` collides with rule `{existing}`",
                    r.id
                ));
            }
        }
    }

    // Resolve `supersedes` edges and check acyclicity (`0 = unvisited, 1 = visiting, 2 = done`).
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for r in rules {
        let mut edges = Vec::new();
        for sup in &r.supersedes {
            if sup == &r.id {
                return Err(format!("rule `{}` cannot supersede itself", r.id));
            }
            if let Some(&canon) = id_map.get(sup.as_str()) {
                edges.push(canon);
            }
        }
        adj.insert(r.id.as_str(), edges);
    }

    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    fn dfs<'a>(
        u: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, u8>,
    ) -> Result<(), String> {
        state.insert(u, 1);
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                match state.get(v).copied().unwrap_or(0) {
                    1 => {
                        return Err(format!(
                            "cycle detected in `supersedes` graph involving `{u}` -> `{v}`"
                        ));
                    }
                    0 => dfs(v, adj, state)?,
                    _ => {}
                }
            }
        }
        state.insert(u, 2);
        Ok(())
    }

    for r in rules {
        if state.get(r.id.as_str()).copied().unwrap_or(0) == 0 {
            dfs(r.id.as_str(), &adj, &mut state)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_rule_derives_since_const_and_tier_from_inventory() {
        let toml_src = r#"
id = "duration-coarser-unit"
aliases = ["duration-units"]
message = "`Duration::from_secs` with a multiple of 60 reads better as minutes or hours."
requires = ["duration_constructors_lite"]
confidence = "exact"
status = "stable"
behavior = "none"
keep-when = "A series of delays kept in one unit so they compare at a glance."

[[form]]
before.expr = "$d::from_secs($n)"
where.d = "resolves_to(std::time::Duration, core::time::Duration)"
where.n = "int_literal"

[[form.after]]
when = "$n > 0 && $n % 3600 == 0"
compute = { m = "$n / 3600" }
expr = "$d::from_hours($m)"
"#;
        let inv = InventoryIndex::builtin();
        let rule = CompiledRule::from_toml_str(toml_src, inv).unwrap();
        assert_eq!(rule.since, RustMinorVersion::new(1, 91));
        assert_eq!(rule.crate_tier, CrateTier::Core);
        assert!(rule.const_allowed);
        assert_eq!(rule.const_since, Some(RustMinorVersion::new(1, 91)));
        assert!(rule.matches_id_or_alias("duration-units"));
    }

    #[test]
    fn distinguishes_lazy_lock_std_vs_lazy_cell_core_under_same_feature() {
        let inv = InventoryIndex::builtin();
        let lock_toml = r#"
id = "test-lazy-lock"
message = "Use LazyLock."
requires = ["lazy_cell"]
confidence = "exact"
status = "preview"
behavior = "none"

[[form]]
before.path = "once_cell::sync::Lazy<$t>"
[[form.after]]
path = "std::sync::LazyLock<$t>"
"#;
        let cell_toml = r#"
id = "test-lazy-cell"
message = "Use LazyCell."
requires = ["lazy_cell"]
confidence = "exact"
status = "preview"
behavior = "none"

[[form]]
before.path = "once_cell::unsync::Lazy<$t>"
[[form.after]]
path = "core::cell::LazyCell<$t>"
"#;
        let r_lock = CompiledRule::from_toml_str(lock_toml, inv).unwrap();
        let r_cell = CompiledRule::from_toml_str(cell_toml, inv).unwrap();
        assert_eq!(r_lock.crate_tier, CrateTier::Std);
        assert_eq!(r_cell.crate_tier, CrateTier::Core);
    }

    #[test]
    fn rejects_supersedes_cycle() {
        let inv = InventoryIndex::builtin();
        let r1 = CompiledRule::from_toml_str(
            r#"
id = "rule-a"
message = "a"
requires = ["bool_to_result"]
supersedes = ["rule-b"]
confidence = "exact"
status = "preview"
behavior = "none"
[[form]]
before.expr = "foo_a($x)"
"#,
            inv,
        )
        .unwrap();
        let r2 = CompiledRule::from_toml_str(
            r#"
id = "rule-b"
message = "b"
requires = ["bool_to_result"]
supersedes = ["rule-a"]
confidence = "exact"
status = "preview"
behavior = "none"
[[form]]
before.expr = "foo_b($x)"
"#,
            inv,
        )
        .unwrap();
        assert!(validate_rule_set(&[r1, r2]).is_err());
    }

    #[test]
    fn computes_namesake_msrv_ceiling_and_min_syn_metadata() {
        let inv = InventoryIndex::builtin();
        let abs_diff_rule = CompiledRule::from_toml_str(
            r#"
id = "int-abs-diff"
message = "Use abs_diff."
requires = ["int_abs_diff"]
confidence = "check"
verified-by = "build"
status = "preview"
behavior = "none"
[[form]]
before.expr = "if $a > $b { $a - $b } else { $b - $a }"
[[form.after]]
expr = "$a.abs_diff($b)"
"#,
            inv,
        )
        .unwrap();
        assert_eq!(abs_diff_rule.since, RustMinorVersion::new(1, 60));
        // `Duration::abs_diff` was stabilized later (1.81+), so `.abs_diff(` has a namesake ceiling > 1.60!
        let ceiling = abs_diff_rule.forms[0].after[0]
            .namesake_msrv_ceiling
            .expect("expected namesake ceiling from Duration::abs_diff");
        assert!(ceiling >= RustMinorVersion::new(1, 81));

        let cstr_rule = CompiledRule::from_toml_str(
            r#"
id = "cstr-lit"
message = "Use c-string literal."
requires = ["c_str_literals"]
confidence = "exact"
status = "preview"
behavior = "none"
[[form]]
before.expr = "CStr::from_bytes_with_nul_unchecked($b)"
[[form.after]]
expr = "c\"hello\""
"#,
            inv,
        )
        .unwrap();
        assert!(!abs_diff_rule.introduces_new_syntax);
        assert!(cstr_rule.introduces_new_syntax);
    }
}
