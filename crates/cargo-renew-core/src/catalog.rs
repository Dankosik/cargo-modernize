//! Self-contained built-in catalog loader and `--rules <dir>` override loader (`design.md §4.2`, `T03`).

use crate::inventory::{EditionInventoryFile, InventoryFile, StdReturnTypesFile};
use crate::manifest_rules::{ManifestRuleSpec, ManifestRulesFile};
use crate::reexports::ReexportsTable;
use crate::rule::{CompiledRule, InventoryIndex, validate_rule_set};
use crate::text_rules::{CompiledTextRule, TextRulesFile};
use crate::triage::TriageFile;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded_catalog.rs"));
}

/// Reference to a resolved rule across the three catalog tracks (`AST`, `Cargo.toml`, `text`).
#[derive(Debug, Clone, Copy)]
pub enum CatalogRuleRef<'a> {
    Ast(&'a CompiledRule),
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

/// Complete compiled catalog bundle (`AST` + `Cargo.toml` + `text` + `triage` + `inventory` + `fixtures`).
#[derive(Debug, Clone)]
pub struct CatalogBundle {
    pub inventory: Arc<InventoryIndex>,
    pub reexports: Arc<ReexportsTable>,
    pub triage: TriageFile,
    pub ast_rules: Vec<CompiledRule>,
    pub manifest_rules: Vec<ManifestRuleSpec>,
    pub text_rules: Vec<CompiledTextRule>,
    /// Paired fixture contents keyed by relative `/` path under `fixtures/` (e.g. `"foo.rs"`, `"foo.fixed.rs"`).
    pub fixtures: BTreeMap<String, String>,
}

static BUILTIN_INVENTORY: OnceLock<Result<Arc<InventoryIndex>, String>> = OnceLock::new();
static BUILTIN_REEXPORTS: OnceLock<Result<Arc<ReexportsTable>, String>> = OnceLock::new();
static BUILTIN_BUNDLE: OnceLock<Result<CatalogBundle, String>> = OnceLock::new();

impl CatalogBundle {
    /// Shared built-in `InventoryIndex` (`1.56..=1.100`, `edition-2021`, `edition-2024`, `std-return-types`).
    pub fn builtin_inventory() -> Result<Arc<InventoryIndex>, String> {
        BUILTIN_INVENTORY
            .get_or_init(|| {
                let mut idx = InventoryIndex::empty();
                for &(fname, src) in embedded::EMBEDDED_INVENTORIES {
                    if fname.starts_with("edition-") {
                        let ef: EditionInventoryFile = toml::from_str(src)
                            .map_err(|e| format!("invalid embedded {fname}: {e}"))?;
                        idx.ingest_edition_file(ef);
                    } else if fname == "std-return-types.toml" {
                        let sf: StdReturnTypesFile = toml::from_str(src)
                            .map_err(|e| format!("invalid embedded {fname}: {e}"))?;
                        idx.std_return_types = Some(sf);
                    } else if fname.starts_with("1.") {
                        let rf: InventoryFile = toml::from_str(src)
                            .map_err(|e| format!("invalid embedded {fname}: {e}"))?;
                        idx.ingest_release_file(rf);
                    }
                }
                Ok(Arc::new(idx))
            })
            .clone()
    }

    /// Shared built-in `ReexportsTable` (`catalog/reexports.toml`).
    pub fn builtin_reexports() -> Result<Arc<ReexportsTable>, String> {
        BUILTIN_REEXPORTS
            .get_or_init(|| {
                ReexportsTable::from_toml_str(embedded::EMBEDDED_REEXPORTS_TOML).map(Arc::new)
            })
            .clone()
    }

    /// Loads and validates the built-in embedded catalog (`catalog/`).
    pub fn builtin() -> Result<Self, String> {
        BUILTIN_BUNDLE
            .get_or_init(|| {
                let inventory = Self::builtin_inventory()?;
                let reexports = Self::builtin_reexports()?;
                let triage = TriageFile::parse_toml(embedded::EMBEDDED_TRIAGE_TOML)?;
                let manifest_file =
                    ManifestRulesFile::parse_toml(embedded::EMBEDDED_MANIFEST_RULES_TOML)?;
                let text_file = TextRulesFile::parse_toml(embedded::EMBEDDED_TEXT_RULES_TOML)?;
                let text_rules = text_file.compile_all()?;

                let mut ast_rules = Vec::with_capacity(embedded::EMBEDDED_AST_RULES.len());
                for &(rel, src) in embedded::EMBEDDED_AST_RULES {
                    let compiled = CompiledRule::from_toml_str(src, &inventory)
                        .map_err(|e| format!("failed to compile embedded rule `{rel}`: {e}"))?;
                    ast_rules.push(compiled);
                }
                validate_rule_set(&ast_rules)?;
                validate_cross_track_rule_ids(&ast_rules, &manifest_file.rules, &text_rules)?;

                let mut fixtures = BTreeMap::new();
                for &(rel, src) in embedded::EMBEDDED_FIXTURES {
                    fixtures.insert(rel.to_string(), src.to_string());
                }

                Ok(Self {
                    inventory,
                    reexports,
                    triage,
                    ast_rules,
                    manifest_rules: manifest_file.rules,
                    text_rules,
                    fixtures,
                })
            })
            .clone()
    }

    /// Resolves `query` by canonical rule ID or legacy alias across AST, `Cargo.toml`, and text rules (`T06`).
    pub fn find_rule<'a>(&'a self, query: &str) -> Option<ResolvedCatalogRule<'a>> {
        for r in &self.ast_rules {
            if r.id == query {
                return Some(ResolvedCatalogRule {
                    canonical_id: &r.id,
                    matched_via_alias: None,
                    rule: CatalogRuleRef::Ast(r),
                });
            }
            if let Some(alias) = r.aliases.iter().find(|a| a.as_str() == query) {
                return Some(ResolvedCatalogRule {
                    canonical_id: &r.id,
                    matched_via_alias: Some(alias.as_str()),
                    rule: CatalogRuleRef::Ast(r),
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

    /// Loads an external rule directory via `--rules <dir>` (`design.md §4.7`, `T03`, `T07`),
    /// using the built-in `InventoryIndex` and `ReexportsTable` (unless overridden in `<dir>`).
    ///
    /// Supports both flat rule directories (`<dir>/*.toml`) and catalog-shaped directories
    /// (`<dir>/rules/**/*.toml`, `<dir>/manifest-rules.toml`, `<dir>/text-rules.toml`, `<dir>/triage.toml`).
    pub fn from_rules_dir(dir: &Path) -> Result<Self, String> {
        if !dir.exists() {
            return Err(format!(
                "rules directory `{}` does not exist",
                dir.display()
            ));
        }
        let inventory = if dir.join("inventory").is_dir() {
            Arc::new(InventoryIndex::from_dir(&dir.join("inventory"))?)
        } else {
            Self::builtin_inventory()?
        };
        let reexports = if dir.join("reexports.toml").is_file() {
            let raw = fs::read_to_string(dir.join("reexports.toml"))
                .map_err(|e| format!("failed to read reexports.toml: {e}"))?;
            Arc::new(ReexportsTable::from_toml_str(&raw)?)
        } else {
            Self::builtin_reexports()?
        };
        let triage = if dir.join("triage.toml").is_file() {
            TriageFile::load_from_path(&dir.join("triage.toml"))?
        } else {
            TriageFile::parse_toml(embedded::EMBEDDED_TRIAGE_TOML)?
        };
        let manifest_rules = if dir.join("manifest-rules.toml").is_file() {
            ManifestRulesFile::load_from_path(&dir.join("manifest-rules.toml"))?.rules
        } else {
            Vec::new()
        };
        let text_rules = if dir.join("text-rules.toml").is_file() {
            TextRulesFile::load_from_path(&dir.join("text-rules.toml"))?.compile_all()?
        } else {
            Vec::new()
        };

        let mut rule_paths = Vec::new();
        if dir.join("rules").is_dir() {
            collect_rule_toml_files(&dir.join("rules"), &mut rule_paths);
        } else {
            collect_rule_toml_files(dir, &mut rule_paths);
        }

        let mut ast_rules = Vec::new();
        for p in rule_paths {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if matches!(
                fname,
                "triage.toml"
                    | "manifest-rules.toml"
                    | "text-rules.toml"
                    | "reexports.toml"
                    | "kinds.toml"
                    | "clippy-msrv-map.toml"
                    | "Cargo.toml"
                    | ".cargo-renew.toml"
            ) {
                continue;
            }
            let src = fs::read_to_string(&p)
                .map_err(|e| format!("failed to read rule {}: {e}", p.display()))?;
            let compiled = CompiledRule::from_toml_str(&src, &inventory)
                .map_err(|e| format!("failed to compile rule {}: {e}", p.display()))?;
            ast_rules.push(compiled);
        }

        validate_rule_set(&ast_rules)?;
        validate_cross_track_rule_ids(&ast_rules, &manifest_rules, &text_rules)?;

        let mut fixtures = BTreeMap::new();
        let fixture_dir_candidates: [Option<PathBuf>; 2] = [
            Some(dir.join("fixtures")),
            dir.parent().map(|parent| parent.join("fixtures")),
        ];
        for cand in fixture_dir_candidates.into_iter().flatten() {
            if cand.is_dir() {
                load_fixtures_dir(&cand, &cand, &mut fixtures);
                break;
            }
        }

        Ok(Self {
            inventory,
            reexports,
            triage,
            ast_rules,
            manifest_rules,
            text_rules,
            fixtures,
        })
    }
}

fn load_fixtures_dir(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            load_fixtures_dir(base, &p, out);
        } else if p.is_file() {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if fname.starts_with('.') {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&p) {
                let rel = p
                    .strip_prefix(base)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, content);
            }
        }
    }
}

fn collect_rule_toml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            let dname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if matches!(dname, "inventory" | "evidence" | "fixtures" | "target") {
                continue;
            }
            collect_rule_toml_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("toml") {
            out.push(p);
        }
    }
}

fn validate_cross_track_rule_ids(
    ast_rules: &[CompiledRule],
    manifest_rules: &[ManifestRuleSpec],
    text_rules: &[CompiledTextRule],
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for r in ast_rules {
        seen.insert(r.id.clone());
        for a in &r.aliases {
            seen.insert(a.clone());
        }
    }
    for m in manifest_rules {
        if !seen.insert(m.id.clone()) {
            return Err(format!(
                "duplicate rule id `{}` across AST/manifest rules",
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
                "duplicate rule id `{}` across AST/manifest/text rules",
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
