//! Pre-digests `catalog/inventory/*.toml` and `catalog/entries/**/*.toml` into compact `&'static`
//! Rust tables at build time and embeds `catalog/` fixtures and config TOMLs from inside
//! `CARGO_MANIFEST_DIR` with recursive subdirectory `cargo::rerun-if-changed` tracking.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
struct RawTriageHeader {
    covers: [String; 2],
}

#[derive(Deserialize)]
struct RawInvFile {
    rust_version: String,
    #[serde(rename = "entry", default)]
    entries: Vec<RawInvEntry>,
}

#[derive(Deserialize)]
struct RawInvEntry {
    id: String,
    kind: String,
    feature: Option<String>,
    since: String,
    const_since: Option<String>,
    available_in: Option<String>,
    triage_hint: Option<String>,
    #[serde(default)]
    clippy_msrvs: Vec<String>,
    section: Option<String>,
    summary: Option<String>,
    pr_url: Option<String>,
    #[serde(default)]
    items: Vec<RawInvItem>,
}

#[derive(Deserialize)]
struct RawInvItem {
    item_kind: String,
    family: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    trait_ref: Option<String>,
    #[serde(default)]
    self_types: Vec<String>,
    where_bounds: Option<String>,
    previously_in: Option<String>,
    previous_since: Option<String>,
    reexport_of: Option<String>,
    is_prelude: Option<bool>,
    signature: Option<String>,
    before_signature: Option<String>,
    after_signature: Option<String>,
    body: Option<String>,
    #[serde(default)]
    methods: Vec<String>,
    docs_url: Option<String>,
}

#[derive(Deserialize)]
struct RawEditionFile {
    edition: String,
    rust_version: String,
    #[serde(rename = "entry", default)]
    entries: Vec<RawEditionEntry>,
}

#[derive(Deserialize)]
struct RawEditionEntry {
    id: String,
    category: String,
    title: String,
    chapter_path: String,
    #[serde(default)]
    lang_features: Vec<String>,
    summary: String,
    docs_url: String,
    triage_hint: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleEntriesFile {
    #[serde(rename = "entry", default)]
    entries: Vec<RawRuleEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawOneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> RawOneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(x) => vec![x],
            Self::Many(v) => v,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawBehaviorClasses {
    evaluation: String,
    drop_order: String,
    panic_overflow: String,
    evaluation_count: String,
    type_inference: String,
    const_eval: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawBehavior {
    Keyword(String),
    Classes(RawBehaviorClasses),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClippyLint {
    name: String,
    relation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawRuleEntry {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    class: String,
    #[serde(default = "default_impact")]
    impact: String,
    #[serde(default = "default_track")]
    track: String,
    summary: String,
    message: String,
    requires: Vec<String>,
    #[serde(default)]
    requires_dependency: Option<String>,
    #[serde(default)]
    crate_tier: Option<String>,
    #[serde(default, rename = "const")]
    const_override: Option<bool>,
    #[serde(default)]
    edition: Option<String>,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    supersedes: Vec<String>,
    #[serde(default = "default_semver")]
    semver: String,
    confidence: String,
    status: String,
    #[serde(default = "default_rule_default")]
    default: String,
    #[serde(default)]
    earned: Option<String>,
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    verified_by: Option<String>,
    behavior: RawBehavior,
    #[serde(default)]
    keep_when: Option<String>,
    #[serde(default)]
    clippy_lint: Option<RawOneOrMany<RawClippyLint>>,
    #[serde(default)]
    before_example: Option<String>,
    #[serde(default)]
    after_example: Option<String>,
    #[serde(default)]
    clippy_candidate_note: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawManifestRulesFile {
    #[serde(default, rename = "rule")]
    rules: Vec<RawManifestRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawManifestRule {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    since: String,
    #[serde(default)]
    edition: Option<String>,
    confidence: String,
    status: String,
    #[serde(default = "default_rule_default")]
    default: String,
    #[serde(default)]
    earned: Option<String>,
    behavior: RawBehavior,
    #[serde(default = "default_semver")]
    semver: String,
    detector: String,
    summary: String,
    #[serde(default)]
    explanation: Option<String>,
    #[serde(default)]
    keep_when: Option<String>,
    #[serde(default)]
    check_message: Option<String>,
    #[serde(default)]
    verified_by: Option<String>,
    #[serde(default)]
    requires: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawTextRulesFile {
    #[serde(default, rename = "rule")]
    rules: Vec<RawTextRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawTextRule {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    requires: Vec<String>,
    since: String,
    #[serde(default)]
    edition: Option<String>,
    confidence: String,
    status: String,
    #[serde(default = "default_rule_default")]
    default: String,
    behavior: RawBehavior,
    summary: String,
    #[serde(default)]
    explanation: Option<String>,
    #[serde(default)]
    keep_when: Option<String>,
    #[serde(default)]
    check_message: Option<String>,
    #[serde(default)]
    verified_by: Option<String>,
    files: Vec<String>,
    #[serde(default)]
    exclude_files: Vec<String>,
    pattern: String,
    #[serde(default)]
    replacement: Option<String>,
}

fn default_impact() -> String {
    "medium".to_string()
}

fn default_track() -> String {
    "rust-ast".to_string()
}

fn default_semver() -> String {
    "none".to_string()
}

fn default_rule_default() -> String {
    "on".to_string()
}

fn parse_ver_pair(raw: &str) -> (u32, u32) {
    let trimmed = raw.trim();
    let core = trimmed
        .split(['-', '+'])
        .next()
        .unwrap_or_else(|| panic!("invalid Rust version string: `{raw}`"));
    let mut parts = core.split('.');
    let maj: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("invalid major version in `{raw}`"));
    let min: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("invalid minor version in `{raw}`"));
    (maj, min)
}

fn collect_toml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    println!("cargo::rerun-if-changed={}", dir.display());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_toml_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("toml") {
            println!("cargo::rerun-if-changed={}", p.display());
            out.push(p);
        }
    }
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    println!("cargo::rerun-if-changed={}", dir.display());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_all_files(&p, out);
        } else if p.is_file() {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
            if fname.starts_with('.') {
                continue;
            }
            println!("cargo::rerun-if-changed={}", p.display());
            out.push(p);
        }
    }
}

fn to_manifest_rel_unix(manifest_dir: &Path, p: &Path) -> String {
    p.strip_prefix(manifest_dir)
        .expect("path must reside inside catalog/")
        .to_string_lossy()
        .replace('\\', "/")
}

fn fmt_opt_str(opt: &Option<String>) -> String {
    match opt {
        Some(s) => format!("Some({s:?})"),
        None => "None".to_string(),
    }
}

fn fmt_opt_bool(opt: Option<bool>) -> String {
    match opt {
        Some(b) => format!("Some({b})"),
        None => "None".to_string(),
    }
}

fn fmt_opt_ver(opt: &Option<String>) -> String {
    match opt {
        Some(s) => {
            let (ma, mi) = parse_ver_pair(s);
            format!("Some(({ma}, {mi}))")
        }
        None => "None".to_string(),
    }
}

fn fmt_str_slice(list: &[String]) -> String {
    if list.is_empty() {
        return "&[]".to_string();
    }
    let items: Vec<String> = list.iter().map(|s| format!("{s:?}")).collect();
    format!("&[{}]", items.join(", "))
}

fn fmt_behavior(beh: &RawBehavior, id: &str) -> String {
    match beh {
        RawBehavior::Keyword(k) => {
            assert_eq!(
                k.trim(),
                "none",
                "rule `{id}`: behavior keyword must be `none`"
            );
            "PrecomputedBehavior::None".to_string()
        }
        RawBehavior::Classes(c) => format!(
            "PrecomputedBehavior::Classes(PrecomputedBehaviorClasses {{ evaluation: {:?}, drop_order: {:?}, panic_overflow: {:?}, evaluation_count: {:?}, type_inference: {:?}, const_eval: {:?} }})",
            c.evaluation,
            c.drop_order,
            c.panic_overflow,
            c.evaluation_count,
            c.type_inference,
            c.const_eval,
        ),
    }
}

fn fmt_clippy_lints(opt: Option<RawOneOrMany<RawClippyLint>>) -> String {
    let list = opt.map(RawOneOrMany::into_vec).unwrap_or_default();
    if list.is_empty() {
        return "&[]".to_string();
    }
    let items: Vec<String> = list
        .into_iter()
        .map(|cl| {
            format!(
                "PrecomputedClippyLint {{ name: {:?}, relation: {:?} }}",
                cl.name, cl.relation
            )
        })
        .collect();
    format!("&[{}]", items.join(", "))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BuildTier {
    Core,
    Alloc,
    Std,
    ProcMacro,
}

impl BuildTier {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "core" => Some(Self::Core),
            "alloc" => Some(Self::Alloc),
            "std" => Some(Self::Std),
            "proc_macro" => Some(Self::ProcMacro),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Alloc => "alloc",
            Self::Std => "std",
            Self::ProcMacro => "proc_macro",
        }
    }
}

fn infer_path_tier(path: &str, fallback: Option<BuildTier>) -> BuildTier {
    match path.split("::").next().unwrap_or_default() {
        "core" => BuildTier::Core,
        "alloc" => BuildTier::Alloc,
        "std" => BuildTier::Std,
        "proc_macro" => BuildTier::ProcMacro,
        _ => fallback.unwrap_or(BuildTier::Core),
    }
}

fn edition_rank(ed: &str) -> u32 {
    match ed.trim() {
        "2015" => 2015,
        "2018" => 2018,
        "2021" => 2021,
        "2024" => 2024,
        other => panic!("unknown Rust edition `{other}` in catalog"),
    }
}

fn edition_from_rank(rank: u32) -> &'static str {
    match rank {
        2015 => "2015",
        2018 => "2018",
        2021 => "2021",
        2024 => "2024",
        _ => panic!("unknown Rust edition rank {rank}"),
    }
}

fn strip_raw_ident(s: &str) -> &str {
    s.strip_prefix("r#").unwrap_or(s)
}

fn extract_ident_set(src: &str) -> BTreeSet<String> {
    src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .map(|s| strip_raw_ident(s).to_string())
        .collect()
}

struct BuildInvItem {
    item_kind: String,
    paths: Vec<String>,
}

struct BuildInvEntry {
    kind: String,
    since: (u32, u32),
    const_since: Option<(u32, u32)>,
    available_in: Option<BuildTier>,
    items: Vec<BuildInvItem>,
}

struct BuildInvIndex {
    entries: Vec<BuildInvEntry>,
    by_id: BTreeMap<String, usize>,
    by_feature: BTreeMap<String, Vec<usize>>,
    path_const_since: BTreeMap<String, (u32, u32)>,
    edition_by_id: BTreeMap<String, (u32, (u32, u32))>,
}

struct BuildDerivedMeta {
    since: (u32, u32),
    const_since: Option<(u32, u32)>,
    const_allowed: bool,
    crate_tier: BuildTier,
    edition: Option<&'static str>,
    introduces_new_syntax: bool,
}

impl BuildInvIndex {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            by_id: BTreeMap::new(),
            by_feature: BTreeMap::new(),
            path_const_since: BTreeMap::new(),
            edition_by_id: BTreeMap::new(),
        }
    }

    fn ingest_release_entry(&mut self, e: &RawInvEntry, since: (u32, u32)) {
        let const_since = e.const_since.as_deref().map(parse_ver_pair);
        if let Some(cs) = const_since {
            for item in &e.items {
                for p in &item.paths {
                    self.path_const_since
                        .entry(p.clone())
                        .and_modify(|prev| {
                            if cs < *prev {
                                *prev = cs;
                            }
                        })
                        .or_insert(cs);
                }
            }
        }
        let idx = self.entries.len();
        let available_in = e.available_in.as_deref().and_then(BuildTier::parse);
        let items = e
            .items
            .iter()
            .map(|it| BuildInvItem {
                item_kind: it.item_kind.clone(),
                paths: it.paths.clone(),
            })
            .collect();
        self.entries.push(BuildInvEntry {
            kind: e.kind.clone(),
            since,
            const_since,
            available_in,
            items,
        });
        if let Some(ref feat) = e.feature {
            self.by_feature.entry(feat.clone()).or_default().push(idx);
        }
        self.by_id.insert(e.id.clone(), idx);
    }

    fn derive_rule_meta(&self, rule: &RawRuleEntry) -> BuildDerivedMeta {
        assert!(
            !rule.requires.is_empty(),
            "rule `{}`: `requires` must reference at least one inventory entry",
            rule.id
        );
        let mut since = (1u32, 0u32);
        let mut inferred_tier = BuildTier::Core;
        let mut matched_specific_item_tier: Option<BuildTier> = None;
        let mut has_lib_req = false;
        let mut all_lib_reqs_const = true;
        let mut all_lib_reqs_allow_explicit_const = true;
        let mut max_const_since: Option<(u32, u32)> = None;
        let mut min_edition: Option<u32> = None;
        let mut introduces_new_syntax = false;

        let hint_idents = rule
            .after_example
            .as_deref()
            .map(extract_ident_set)
            .unwrap_or_default();

        for req in &rule.requires {
            if let Some(&(ed_rank, ed_since)) = self.edition_by_id.get(req) {
                since = since.max(ed_since);
                min_edition = Some(min_edition.map_or(ed_rank, |prev| prev.max(ed_rank)));
                introduces_new_syntax = true;
                continue;
            }
            let entry_indices: Vec<usize> = if let Some(&idx) = self.by_id.get(req) {
                vec![idx]
            } else if let Some(list) = self.by_feature.get(req) {
                let non_depr: Vec<usize> = list
                    .iter()
                    .copied()
                    .filter(|&i| self.entries[i].kind != "deprecated")
                    .collect();
                let active = if non_depr.is_empty() {
                    list.clone()
                } else {
                    non_depr
                };
                let distinct_versions: BTreeSet<(u32, u32)> =
                    active.iter().map(|&i| self.entries[i].since).collect();
                assert!(
                    distinct_versions.len() <= 1,
                    "rule `{}`: ambiguous bare feature `{req}` stabilized across multiple releases",
                    rule.id
                );
                active
            } else {
                panic!(
                    "rule `{}`: unknown `requires` key `{req}` (not in catalog/inventory)",
                    rule.id
                );
            };

            for idx in entry_indices {
                let entry = &self.entries[idx];
                since = since.max(entry.since);
                if entry.kind == "lang" {
                    introduces_new_syntax = true;
                }
                if let Some(tier) = entry.available_in {
                    inferred_tier = inferred_tier.max(tier);
                }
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
                if matches!(entry.kind.as_str(), "lib" | "const") {
                    has_lib_req = true;
                    let all_pure_const_or_type = !entry.items.is_empty()
                        && entry.items.iter().all(|it| {
                            matches!(
                                it.item_kind.as_str(),
                                "assoc_const" | "const" | "type_alias"
                            )
                        });
                    let all_non_fn_items = !entry.items.is_empty()
                        && entry.items.iter().all(|it| {
                            matches!(
                                it.item_kind.as_str(),
                                "assoc_const"
                                    | "const"
                                    | "type_alias"
                                    | "struct"
                                    | "enum"
                                    | "union"
                                    | "macro"
                                    | "trait_impl"
                                    | "reexport"
                                    | "crate_promotion"
                            )
                        });
                    let effective_cs = entry.const_since.or_else(|| {
                        if all_pure_const_or_type {
                            return Some(entry.since);
                        }
                        let mut item_cs: Option<(u32, u32)> = None;
                        for item in &entry.items {
                            for p in &item.paths {
                                let leaf = p.rsplit("::").next().unwrap_or(p);
                                if hint_idents.is_empty() || hint_idents.contains(leaf) {
                                    if let Some(&cs) = self.path_const_since.get(p) {
                                        item_cs = Some(item_cs.map_or(cs, |prev| prev.max(cs)));
                                    }
                                }
                            }
                        }
                        item_cs
                    });
                    if let Some(cs) = effective_cs {
                        max_const_since = Some(max_const_since.map_or(cs, |prev| prev.max(cs)));
                    } else {
                        all_lib_reqs_const = false;
                        if !all_non_fn_items {
                            all_lib_reqs_allow_explicit_const = false;
                        }
                    }
                }
            }
        }

        let auto_tier = matched_specific_item_tier.unwrap_or(inferred_tier);
        let crate_tier = rule
            .crate_tier
            .as_deref()
            .and_then(BuildTier::parse)
            .unwrap_or(auto_tier);

        let (const_allowed, const_since) = match rule.const_override {
            Some(false) => (false, None),
            Some(true) => {
                assert!(
                    !(has_lib_req && !all_lib_reqs_const && !all_lib_reqs_allow_explicit_const),
                    "rule `{}` sets `const = true`, but required library API has no `#[rustc_const_stable]` in inventory",
                    rule.id
                );
                let cs = max_const_since.map_or(since, |c| c.max(since));
                (true, Some(cs))
            }
            None => {
                if has_lib_req && all_lib_reqs_const {
                    let cs = max_const_since.map_or(since, |c| c.max(since));
                    (true, Some(cs))
                } else {
                    (false, None)
                }
            }
        };

        let explicit_ed = rule.edition.as_deref().map(edition_rank);
        let edition = match (explicit_ed, min_edition) {
            (Some(a), Some(b)) => Some(edition_from_rank(a.max(b))),
            (Some(a), None) => Some(edition_from_rank(a)),
            (None, Some(b)) => Some(edition_from_rank(b)),
            (None, None) => None,
        };

        BuildDerivedMeta {
            since,
            const_since,
            const_allowed,
            crate_tier,
            edition,
            introduces_new_syntax,
        }
    }
}

fn fmt_opt_ver_pair(opt: Option<(u32, u32)>) -> String {
    match opt {
        Some((ma, mi)) => format!("Some(({ma}, {mi}))"),
        None => "None".to_string(),
    }
}

fn fmt_opt_static_str(opt: Option<&str>) -> String {
    match opt {
        Some(s) => format!("Some({s:?})"),
        None => "None".to_string(),
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));

    let mut inv_files = Vec::new();
    collect_toml_files(&manifest_dir.join("inventory"), &mut inv_files);

    let mut entry_files = Vec::new();
    collect_toml_files(&manifest_dir.join("entries"), &mut entry_files);

    let mut fixture_files = Vec::new();
    let fixtures_dir = manifest_dir.join("fixtures");
    collect_all_files(&fixtures_dir, &mut fixture_files);

    let mut code = String::with_capacity(512 * 1024);
    code.push_str("// @generated by catalog/build.rs\n");

    let mut max_ver = (1u32, 56u32);
    let mut release_entries_code = String::with_capacity(384 * 1024);
    let mut edition_entries_code = String::with_capacity(16 * 1024);
    let mut build_inv = BuildInvIndex::new();

    for p in &inv_files {
        let fname = p.file_name().unwrap().to_string_lossy();
        let raw = fs::read_to_string(p).expect("read inventory file");
        if fname.starts_with("edition-") {
            let ef: RawEditionFile = toml::from_str(&raw)
                .unwrap_or_else(|e| panic!("invalid edition inventory {}: {e}", p.display()));
            let rv = parse_ver_pair(&ef.rust_version);
            let ed_rank = edition_rank(&ef.edition);
            for e in &ef.entries {
                build_inv.edition_by_id.insert(e.id.clone(), (ed_rank, rv));
                let _ = writeln!(
                    edition_entries_code,
                    "    PrecomputedEditionEntry {{ edition: {:?}, rust_version: ({}, {}), id: {:?}, category: {:?}, title: {:?}, chapter_path: {:?}, lang_features: {}, summary: {:?}, docs_url: {:?}, triage_hint: {} }},",
                    ef.edition,
                    rv.0,
                    rv.1,
                    e.id,
                    e.category,
                    e.title,
                    e.chapter_path,
                    fmt_str_slice(&e.lang_features),
                    e.summary,
                    e.docs_url,
                    fmt_opt_str(&e.triage_hint),
                );
            }
        } else if fname.starts_with("1.") {
            let rf: RawInvFile = toml::from_str(&raw)
                .unwrap_or_else(|e| panic!("invalid release inventory {}: {e}", p.display()));
            let rv = parse_ver_pair(&rf.rust_version);
            if rv > max_ver {
                max_ver = rv;
            }
            for e in &rf.entries {
                let since = parse_ver_pair(&e.since);
                build_inv.ingest_release_entry(e, since);
                let mut items_buf = String::from("&[");
                for it in &e.items {
                    let _ = write!(
                        items_buf,
                        "PrecomputedInventoryItem {{ item_kind: {:?}, family: {}, paths: {}, trait_ref: {}, self_types: {}, where_bounds: {}, previously_in: {}, previous_since: {}, reexport_of: {}, is_prelude: {}, signature: {}, before_signature: {}, after_signature: {}, body: {}, methods: {}, docs_url: {} }}, ",
                        it.item_kind,
                        fmt_opt_str(&it.family),
                        fmt_str_slice(&it.paths),
                        fmt_opt_str(&it.trait_ref),
                        fmt_str_slice(&it.self_types),
                        fmt_opt_str(&it.where_bounds),
                        fmt_opt_str(&it.previously_in),
                        fmt_opt_ver(&it.previous_since),
                        fmt_opt_str(&it.reexport_of),
                        fmt_opt_bool(it.is_prelude),
                        fmt_opt_str(&it.signature),
                        fmt_opt_str(&it.before_signature),
                        fmt_opt_str(&it.after_signature),
                        fmt_opt_str(&it.body),
                        fmt_str_slice(&it.methods),
                        fmt_opt_str(&it.docs_url),
                    );
                }
                items_buf.push(']');
                let _ = writeln!(
                    release_entries_code,
                    "    PrecomputedInventoryEntry {{ id: {:?}, kind: {:?}, feature: {}, since: ({}, {}), const_since: {}, available_in: {}, triage_hint: {}, clippy_msrvs: {}, section: {}, summary: {}, pr_url: {}, items: {} }},",
                    e.id,
                    e.kind,
                    fmt_opt_str(&e.feature),
                    since.0,
                    since.1,
                    fmt_opt_ver(&e.const_since),
                    fmt_opt_str(&e.available_in),
                    fmt_opt_str(&e.triage_hint),
                    fmt_str_slice(&e.clippy_msrvs),
                    fmt_opt_str(&e.section),
                    fmt_opt_str(&e.summary),
                    fmt_opt_str(&e.pr_url),
                    items_buf,
                );
            }
        }
    }

    let triage_raw =
        fs::read_to_string(manifest_dir.join("triage.toml")).expect("read catalog/triage.toml");
    let triage_header_src = triage_raw.split("[[entry]]").next().unwrap_or(&triage_raw);
    let triage_header: RawTriageHeader =
        toml::from_str(triage_header_src).expect("invalid covers header in catalog/triage.toml");
    let cov_min = parse_ver_pair(&triage_header.covers[0]);
    let cov_max = parse_ver_pair(&triage_header.covers[1]);
    assert!(
        cov_min <= cov_max,
        "invalid `covers` range in catalog/triage.toml: {cov_min:?} > {cov_max:?}"
    );
    let _ = writeln!(
        code,
        "pub const PRECOMPUTED_TRIAGE_COVERS: ((u32, u32), (u32, u32)) = (({}, {}), ({}, {}));",
        cov_min.0, cov_min.1, cov_max.0, cov_max.1
    );

    let _ = writeln!(
        code,
        "pub const PRECOMPUTED_MAX_RUST_VERSION: (u32, u32) = ({}, {});\n",
        max_ver.0, max_ver.1
    );
    code.push_str("pub const PRECOMPUTED_RELEASE_ENTRIES: &[PrecomputedInventoryEntry] = &[\n");
    code.push_str(&release_entries_code);
    code.push_str("];\n\n");

    code.push_str("pub const PRECOMPUTED_EDITION_ENTRIES: &[PrecomputedEditionEntry] = &[\n");
    code.push_str(&edition_entries_code);
    code.push_str("];\n\n");

    // Precompile declarative rule passports (`catalog/entries/**/*.toml`) covering 100% C1+C3+C4.
    let mut seen_rule_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_all_names: BTreeMap<String, String> = BTreeMap::new();
    let mut supersedes_graph: BTreeMap<String, Vec<String>> = BTreeMap::new();

    code.push_str("pub const PRECOMPUTED_RULE_ENTRIES: &[PrecomputedRuleEntry] = &[\n");
    for p in &entry_files {
        let raw = fs::read_to_string(p).expect("read catalog entries file");
        let parsed: RawRuleEntriesFile = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid rule entries file {}: {e}", p.display()));
        for e in parsed.entries {
            assert!(
                seen_rule_ids.insert(e.id.clone()),
                "duplicate rule id `{}`",
                e.id
            );
            if let Some(prev) = seen_all_names.insert(e.id.clone(), e.id.clone()) {
                panic!("duplicate rule id/alias `{}` (also `{prev}`)", e.id);
            }
            for al in &e.aliases {
                if let Some(prev) = seen_all_names.insert(al.clone(), e.id.clone()) {
                    panic!(
                        "duplicate rule alias `{al}` (claimed by `{prev}` and `{}`)",
                        e.id
                    );
                }
            }
            supersedes_graph.insert(e.id.clone(), e.supersedes.clone());

            let derived = build_inv.derive_rule_meta(&e);
            let beh_code = fmt_behavior(&e.behavior, &e.id);
            let cl_code = fmt_clippy_lints(e.clippy_lint);
            let _ = writeln!(
                code,
                "    PrecomputedRuleEntry {{ id: {:?}, aliases: {}, class: {:?}, impact: {:?}, track: {:?}, summary: {:?}, message: {:?}, requires: {}, requires_dependency: {}, crate_tier: {}, const_override: {}, edition: {}, targets: {}, supersedes: {}, semver: {:?}, confidence: {:?}, status: {:?}, default: {:?}, earned: {}, check: {}, verified_by: {}, behavior: {}, keep_when: {}, clippy_lints: {}, before_example: {}, after_example: {}, clippy_candidate_note: {}, derived_since: ({}, {}), derived_const_since: {}, derived_const_allowed: {}, derived_crate_tier: {:?}, derived_edition: {}, derived_introduces_new_syntax: {} }},",
                e.id,
                fmt_str_slice(&e.aliases),
                e.class,
                e.impact,
                e.track,
                e.summary,
                e.message,
                fmt_str_slice(&e.requires),
                fmt_opt_str(&e.requires_dependency),
                fmt_opt_str(&e.crate_tier),
                fmt_opt_bool(e.const_override),
                fmt_opt_str(&e.edition),
                fmt_str_slice(&e.targets),
                fmt_str_slice(&e.supersedes),
                e.semver,
                e.confidence,
                e.status,
                e.default,
                fmt_opt_str(&e.earned),
                fmt_opt_str(&e.check),
                fmt_opt_str(&e.verified_by),
                beh_code,
                fmt_opt_str(&e.keep_when),
                cl_code,
                fmt_opt_str(&e.before_example),
                fmt_opt_str(&e.after_example),
                fmt_opt_str(&e.clippy_candidate_note),
                derived.since.0,
                derived.since.1,
                fmt_opt_ver_pair(derived.const_since),
                derived.const_allowed,
                derived.crate_tier.as_str(),
                fmt_opt_static_str(derived.edition),
                derived.introduces_new_syntax,
            );
        }
    }
    code.push_str("];\n\n");

    // Verify `supersedes` is acyclic at build time.
    let mut visiting: BTreeSet<&str> = BTreeSet::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    fn check_dag<'a>(
        id: &'a str,
        graph: &'a BTreeMap<String, Vec<String>>,
        visiting: &mut BTreeSet<&'a str>,
        visited: &mut BTreeSet<&'a str>,
    ) {
        if visited.contains(id) {
            return;
        }
        assert!(
            visiting.insert(id),
            "cycle detected in `supersedes` graph involving `{id}`"
        );
        if let Some(deps) = graph.get(id) {
            for dep in deps {
                check_dag(dep.as_str(), graph, visiting, visited);
            }
        }
        visiting.remove(id);
        visited.insert(id);
    }
    for id in supersedes_graph.keys() {
        check_dag(id.as_str(), &supersedes_graph, &mut visiting, &mut visited);
    }

    // Precompile `catalog/manifest-rules.toml` (zero startup TOML parsing).
    let manifest_rules_raw = fs::read_to_string(manifest_dir.join("manifest-rules.toml"))
        .expect("read catalog/manifest-rules.toml");
    let manifest_rules_file: RawManifestRulesFile =
        toml::from_str(&manifest_rules_raw).expect("invalid catalog/manifest-rules.toml");
    code.push_str("pub const PRECOMPUTED_MANIFEST_RULES: &[PrecomputedManifestRule] = &[\n");
    for r in &manifest_rules_file.rules {
        if let Some(prev) = seen_all_names.insert(r.id.clone(), r.id.clone()) {
            panic!("duplicate manifest rule id `{}` (also `{prev}`)", r.id);
        }
        for al in &r.aliases {
            if let Some(prev) = seen_all_names.insert(al.clone(), r.id.clone()) {
                panic!(
                    "duplicate manifest rule alias `{al}` (claimed by `{prev}` and `{}`)",
                    r.id
                );
            }
        }
        let since = parse_ver_pair(&r.since);
        let beh_code = fmt_behavior(&r.behavior, &r.id);
        if r.confidence == "exact" {
            assert_eq!(
                beh_code, "PrecomputedBehavior::None",
                "manifest rule `{}` has confidence = \"exact\" with non-none behavior",
                r.id
            );
        }
        let _ = writeln!(
            code,
            "    PrecomputedManifestRule {{ id: {:?}, aliases: {}, since: ({}, {}), edition: {}, confidence: {:?}, status: {:?}, default: {:?}, earned: {}, behavior: {}, semver: {:?}, detector: {:?}, summary: {:?}, explanation: {}, keep_when: {}, check_message: {}, verified_by: {}, requires: {} }},",
            r.id,
            fmt_str_slice(&r.aliases),
            since.0,
            since.1,
            fmt_opt_str(&r.edition),
            r.confidence,
            r.status,
            r.default,
            fmt_opt_str(&r.earned),
            beh_code,
            r.semver,
            r.detector,
            r.summary,
            fmt_opt_str(&r.explanation),
            fmt_opt_str(&r.keep_when),
            fmt_opt_str(&r.check_message),
            fmt_opt_str(&r.verified_by),
            fmt_str_slice(&r.requires),
        );
    }
    code.push_str("];\n\n");

    // Precompile `catalog/text-rules.toml` (zero startup TOML parsing).
    let text_rules_raw = fs::read_to_string(manifest_dir.join("text-rules.toml"))
        .expect("read catalog/text-rules.toml");
    let text_rules_file: RawTextRulesFile =
        toml::from_str(&text_rules_raw).expect("invalid catalog/text-rules.toml");
    code.push_str("pub const PRECOMPUTED_TEXT_RULES: &[PrecomputedTextRule] = &[\n");
    for r in &text_rules_file.rules {
        if let Some(prev) = seen_all_names.insert(r.id.clone(), r.id.clone()) {
            panic!("duplicate text rule id `{}` (also `{prev}`)", r.id);
        }
        for al in &r.aliases {
            if let Some(prev) = seen_all_names.insert(al.clone(), r.id.clone()) {
                panic!(
                    "duplicate text rule alias `{al}` (claimed by `{prev}` and `{}`)",
                    r.id
                );
            }
        }
        assert!(
            !r.files.is_empty(),
            "text rule `{}` must specify non-empty `files`",
            r.id
        );
        assert!(
            !r.files
                .iter()
                .any(|f| f == "Cargo.toml" || f.ends_with("/Cargo.toml")),
            "text rule `{}` targets `Cargo.toml`; use `manifest-rules.toml` instead",
            r.id
        );
        let since = parse_ver_pair(&r.since);
        let beh_code = fmt_behavior(&r.behavior, &r.id);
        let _ = writeln!(
            code,
            "    PrecomputedTextRule {{ id: {:?}, aliases: {}, requires: {}, since: ({}, {}), edition: {}, confidence: {:?}, status: {:?}, default: {:?}, behavior: {}, summary: {:?}, explanation: {}, keep_when: {}, check_message: {}, verified_by: {}, files: {}, exclude_files: {}, pattern: {:?}, replacement: {} }},",
            r.id,
            fmt_str_slice(&r.aliases),
            fmt_str_slice(&r.requires),
            since.0,
            since.1,
            fmt_opt_str(&r.edition),
            r.confidence,
            r.status,
            r.default,
            beh_code,
            r.summary,
            fmt_opt_str(&r.explanation),
            fmt_opt_str(&r.keep_when),
            fmt_opt_str(&r.check_message),
            fmt_opt_str(&r.verified_by),
            fmt_str_slice(&r.files),
            fmt_str_slice(&r.exclude_files),
            r.pattern,
            fmt_opt_str(&r.replacement),
        );
    }
    code.push_str("];\n\n");

    code.push_str("pub const EMBEDDED_FIXTURES: &[(&str, &str)] = &[\n");
    for p in &fixture_files {
        if fs::read_to_string(p).is_err() {
            continue;
        }
        let fix_rel = p
            .strip_prefix(&fixtures_dir)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let manifest_rel = to_manifest_rel_unix(&manifest_dir, p);
        let _ = writeln!(
            code,
            "    ({fix_rel:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/\", {manifest_rel:?}))),",
        );
    }
    code.push_str("];\n\n");

    for (const_name, rel_file) in [
        ("EMBEDDED_REEXPORTS_TOML", "reexports.toml"),
        ("EMBEDDED_TRIAGE_TOML", "triage.toml"),
        ("EMBEDDED_MANIFEST_RULES_TOML", "manifest-rules.toml"),
        ("EMBEDDED_TEXT_RULES_TOML", "text-rules.toml"),
    ] {
        let p = manifest_dir.join(rel_file);
        println!("cargo::rerun-if-changed={}", p.display());
        let _ = writeln!(
            code,
            "pub const {const_name}: &str = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/\", {rel_file:?}));",
        );
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("embedded_catalog.rs"), code)
        .expect("failed to write embedded_catalog.rs");
}
