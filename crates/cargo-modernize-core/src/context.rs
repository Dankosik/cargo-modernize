//! Target environment (`FileContext`, `EnvTier`, `TargetKind`) and AST context stacks
//! (`#[cfg]`, `#[rustversion::before]`, `const`, SemVer surface).

use crate::inventory::{CrateTier, RustMinorVersion};
use crate::syntax_adapter::{
    AstNode, RustEdition, SyntaxKind, SyntaxNode, ast, is_noise_kind, strip_raw_ident,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

/// Cargo target kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TargetKind {
    #[serde(rename = "lib")]
    Lib,
    #[serde(rename = "proc-macro")]
    ProcMacro,
    #[serde(rename = "bin")]
    Bin,
    #[serde(rename = "test")]
    Test,
    #[serde(rename = "example")]
    Example,
    #[serde(rename = "bench")]
    Bench,
    #[serde(rename = "custom-build")]
    CustomBuild,
}

impl TargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::ProcMacro => "proc-macro",
            Self::Bin => "bin",
            Self::Test => "test",
            Self::Example => "example",
            Self::Bench => "bench",
            Self::CustomBuild => "custom-build",
        }
    }

    pub(crate) const fn is_library_like(self) -> bool {
        matches!(self, Self::Lib | Self::ProcMacro)
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TargetKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" => Ok(Self::Lib),
            "proc-macro" | "proc_macro" => Ok(Self::ProcMacro),
            "bin" => Ok(Self::Bin),
            "test" => Ok(Self::Test),
            "example" => Ok(Self::Example),
            "bench" => Ok(Self::Bench),
            "custom-build" | "build" => Ok(Self::CustomBuild),
            other => Err(format!("unknown Cargo target kind `{other}`")),
        }
    }
}

/// Three-level `core` / `alloc` / `std` availability model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EnvTier {
    /// Standard library unconditionally available (no `#![no_std]`, or `build.rs`/`proc-macro`/integration test).
    Std,
    /// Unconditional `#![no_std]`; `alloc` is true iff crate has unconditional `extern crate alloc;`.
    NoStd { alloc: bool },
    /// Conditional `#![cfg_attr(not(feature = "std"), no_std)]`: outside matching `#[cfg(feature = "std")]`
    /// (or `#[cfg(test)]` with `extern crate std`), `std` items are hidden so `--no-default-features` still builds.
    ConditionalNoStd {
        /// E.g. `Some("feature=\"std\"")` normalized without whitespace when recognized.
        std_cfg: Option<String>,
        alloc: bool,
    },
}

impl EnvTier {
    /// Checks whether an item requiring `required` crate tier is available in this effective tier.
    pub(crate) fn supports(&self, required: CrateTier, target_kind: TargetKind) -> bool {
        match required {
            CrateTier::Core => true,
            CrateTier::Alloc => match self {
                Self::Std => true,
                Self::NoStd { alloc } | Self::ConditionalNoStd { alloc, .. } => *alloc,
            },
            CrateTier::Std => matches!(self, Self::Std),
            CrateTier::ProcMacro => target_kind == TargetKind::ProcMacro,
        }
    }

    /// True if `std::prelude` (`Vec`, `String`, `Box`, `ToString`, `ToOwned`) is in scope unconditionally.
    pub(crate) const fn has_std_prelude(&self) -> bool {
        matches!(self, Self::Std)
    }

    /// Intersects two `EnvTier` constraints into the strictest common availability:
    /// used when a single source file is shared by multiple Cargo targets (`lib` + `bin`, `lib` + `test`).
    pub(crate) fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Std, Self::Std) => Self::Std,
            (Self::NoStd { alloc: a }, Self::NoStd { alloc: b }) => Self::NoStd { alloc: *a && *b },
            (Self::NoStd { alloc: a }, Self::Std) | (Self::Std, Self::NoStd { alloc: a }) => {
                Self::NoStd { alloc: *a }
            }
            (Self::NoStd { alloc: a }, Self::ConditionalNoStd { alloc: b, .. })
            | (Self::ConditionalNoStd { alloc: b, .. }, Self::NoStd { alloc: a }) => {
                Self::NoStd { alloc: *a && *b }
            }
            (Self::ConditionalNoStd { std_cfg, alloc }, Self::Std)
            | (Self::Std, Self::ConditionalNoStd { std_cfg, alloc }) => Self::ConditionalNoStd {
                std_cfg: std_cfg.clone(),
                alloc: *alloc,
            },
            (
                Self::ConditionalNoStd {
                    std_cfg: c1,
                    alloc: a1,
                },
                Self::ConditionalNoStd {
                    std_cfg: c2,
                    alloc: a2,
                },
            ) => Self::ConditionalNoStd {
                std_cfg: if c1 == c2 { c1.clone() } else { None },
                alloc: *a1 && *a2,
            },
        }
    }
}

/// Position of a matched AST node relative to the crate's public SemVer contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemverPosition {
    /// Inside the body of a function/const/static that does not leak opaque auto-traits.
    Body,
    /// Item or signature without unrestricted `pub` (e.g. private, `pub(crate)`, `pub(super)`, or under `#[cfg(test)]`).
    InternalItem,
    /// Unrestricted `pub` signature/item outside `#[cfg(test)]`, `impl` of a trait on a type,
    /// or body of `pub fn -> impl Trait` / `pub async fn`.
    PublicSurface,
}

/// Module-edge and target-level context inherited by an out-of-line module file.
/// Accumulates `#[cfg]`, `#[cfg(test)]`, `#[rustversion::before/since]`, `#[clippy::msrv]`,
/// `#[allow/expect(clippy::...)]`, and Cargo target `required-features` across `mod foo;` boundaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InheritedModContext {
    pub cfg_guarded: bool,
    pub under_cfg_test: bool,
    pub matched_std_cfg: bool,
    pub rustversion_ceiling: Option<RustMinorVersion>,
    pub rustversion_floor: Option<RustMinorVersion>,
    pub clippy_msrv: Option<RustMinorVersion>,
    pub allowed_clippy_lints: BTreeSet<String>,
    pub enclosing_clippy_expects: BTreeSet<String>,
    pub enclosing_rustdoc_expect: bool,
    pub enclosing_unsafe_expect: bool,
    pub enclosing_unsafe_attr_expect: bool,
    pub enclosing_unsafe_extern_expect: bool,
    pub forbids_unsafe_code: bool,
    pub denies_unsafe_code: bool,
    pub no_implicit_prelude: bool,
}

impl InheritedModContext {
    /// Intersects two inherited module contexts when a single file is included by multiple
    /// module paths or Cargo targets (`scan_scope/` deduplication invariant).
    pub(crate) fn intersect(&self, other: &Self) -> Self {
        let rustversion_ceiling = match (self.rustversion_ceiling, other.rustversion_ceiling) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let rustversion_floor = match (self.rustversion_floor, other.rustversion_floor) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
        };
        let clippy_msrv = match (self.clippy_msrv, other.clippy_msrv) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let allowed_clippy_lints = self
            .allowed_clippy_lints
            .intersection(&other.allowed_clippy_lints)
            .cloned()
            .collect();
        let enclosing_clippy_expects = self
            .enclosing_clippy_expects
            .union(&other.enclosing_clippy_expects)
            .cloned()
            .collect();
        Self {
            cfg_guarded: self.cfg_guarded || other.cfg_guarded,
            under_cfg_test: self.under_cfg_test && other.under_cfg_test,
            matched_std_cfg: self.matched_std_cfg && other.matched_std_cfg,
            rustversion_ceiling,
            rustversion_floor,
            clippy_msrv,
            allowed_clippy_lints,
            enclosing_clippy_expects,
            enclosing_rustdoc_expect: self.enclosing_rustdoc_expect
                || other.enclosing_rustdoc_expect,
            enclosing_unsafe_expect: self.enclosing_unsafe_expect || other.enclosing_unsafe_expect,
            enclosing_unsafe_attr_expect: self.enclosing_unsafe_attr_expect
                || other.enclosing_unsafe_attr_expect,
            enclosing_unsafe_extern_expect: self.enclosing_unsafe_extern_expect
                || other.enclosing_unsafe_extern_expect,
            forbids_unsafe_code: self.forbids_unsafe_code || other.forbids_unsafe_code,
            denies_unsafe_code: self.denies_unsafe_code || other.denies_unsafe_code,
            no_implicit_prelude: self.no_implicit_prelude || other.no_implicit_prelude,
        }
    }
}

/// Input target and package context passed to `scan_file`.
#[derive(Debug, Clone)]
pub struct FileContext {
    pub package_name: String,
    /// Relative path inside package or workspace using `/` separators (for diagnostics & fingerprints).
    pub display_path: String,
    pub edition: RustEdition,
    pub msrv: RustMinorVersion,
    /// False when MSRV came from active toolchain on a published library without `rust-version`/`clippy.toml`.
    pub is_msrv_reliable: bool,
    pub env_tier: EnvTier,
    /// True if crate root contains `#[cfg(test)] extern crate std;`, `extern crate std;`, or `#![cfg_attr(not(test), no_std)]`.
    pub has_cfg_test_extern_std: bool,
    pub target_kind: TargetKind,
    /// True when `publish != false` and target is `lib` or `proc-macro`.
    pub is_published_api_target: bool,
    /// True when `[package].links` is set in `Cargo.toml` (enables `cargo::metadata=K=V` in `build.rs`).
    pub has_links: bool,
    /// True when `clippy::std_instead_of_core` or `clippy::alloc_instead_of_core` is enabled (`[lints]` or crate root).
    pub prefer_core_prefix: bool,
    /// Visible Cargo dependency renames for this target: `local_crate_ident -> package_name`
    /// (with `-` normalized to `_`).
    pub dep_renames: Arc<BTreeMap<String, String>>,
    /// Visible Cargo dependency renames when compiling under `#[cfg(test)]` (includes `[dev-dependencies]`).
    pub dev_dep_renames: Arc<BTreeMap<String, String>>,
    /// Active external dependencies declared for this target (crate ident with `_`), if known;
    /// `None` means dependency list was not supplied so `requires-dependency` is not filtered out.
    pub known_deps: Option<Arc<BTreeSet<String>>>,
    /// Active external dependencies declared for this target under `#[cfg(test)]` (`normal ∪ dev`).
    pub dev_known_deps: Option<Arc<BTreeSet<String>>>,
    /// Normalized Clippy lints (`"clippy::<snake_case>"`) allowed/expected via `[lints.clippy]` or crate-root `#![allow|expect]`.
    pub crate_allowed_clippy_lints: Arc<BTreeSet<String>>,
    /// Cargo crate features that transitively imply `env_tier`'s `std_cfg` (e.g. `preserve_order = ["std"]`).
    pub std_implying_features: Arc<BTreeSet<String>>,
    /// Context inherited from ancestor `mod` declarations and Cargo target `required-features`.
    pub inherited: InheritedModContext,
    /// Scope keys of enclosing crate root files (for resolving `crate::...` in `scope/`).
    pub crate_root_keys: Arc<Vec<String>>,
}

impl FileContext {
    pub fn default_for_tests(msrv: RustMinorVersion, edition: RustEdition) -> Self {
        Self {
            package_name: "test-pkg".to_string(),
            display_path: "src/lib.rs".to_string(),
            edition,
            msrv,
            is_msrv_reliable: true,
            env_tier: EnvTier::Std,
            has_cfg_test_extern_std: true,
            target_kind: TargetKind::Lib,
            is_published_api_target: false,
            has_links: false,
            prefer_core_prefix: false,
            dep_renames: Arc::default(),
            dev_dep_renames: Arc::default(),
            known_deps: None,
            dev_known_deps: None,
            crate_allowed_clippy_lints: Arc::default(),
            std_implying_features: Arc::default(),
            inherited: InheritedModContext::default(),
            crate_root_keys: Arc::default(),
        }
    }

    /// Returns `true` when `dep` is declared for this target, or when dependency metadata is absent (`known_deps == None`).
    pub(crate) fn has_dependency(&self, dep: &str) -> bool {
        match &self.known_deps {
            None => true,
            Some(deps) => deps_contain(deps, dep),
        }
    }

    /// Returns `true` when `dep` is available in this file either unconditionally or under `#[cfg(test)]`
    /// (`[dev-dependencies]`). Used for file-level rule prefiltering so inline `#[cfg(test)]` modules
    /// in `lib`/`bin` targets are not skipped.
    pub(crate) fn has_dependency_anywhere(&self, dep: &str) -> bool {
        if self.has_dependency(dep) {
            return true;
        }
        self.dev_known_deps
            .as_ref()
            .is_some_and(|deps| deps_contain(deps, dep))
    }

    /// Returns `true` when `dep` is available only under `#[cfg(test)]` (`[dev-dependencies]`) and not
    /// in the file's base dependency set.
    pub(crate) fn has_dev_only_dependency(&self, dep: &str) -> bool {
        !self.has_dependency(dep)
            && self
                .dev_known_deps
                .as_ref()
                .is_some_and(|deps| deps_contain(deps, dep))
    }

    /// Returns `true` when `dep` is declared in the active context (`under_cfg_test` unlocks `[dev-dependencies]`).
    pub(crate) fn has_dependency_in_context(&self, dep: &str, under_cfg_test: bool) -> bool {
        if self.has_dependency(dep) {
            return true;
        }
        under_cfg_test
            && self
                .dev_known_deps
                .as_ref()
                .is_some_and(|deps| deps_contain(deps, dep))
    }

    /// Returns the dependency rename map active for `under_cfg_test`.
    pub(crate) fn dep_renames_for_context(
        &self,
        under_cfg_test: bool,
    ) -> &BTreeMap<String, String> {
        if under_cfg_test && !self.dev_dep_renames.is_empty() {
            &self.dev_dep_renames
        } else {
            &self.dep_renames
        }
    }

    /// Returns the known dependency set active for `under_cfg_test`.
    pub(crate) fn known_deps_for_context(&self, under_cfg_test: bool) -> Option<&BTreeSet<String>> {
        if under_cfg_test {
            self.dev_known_deps
                .as_deref()
                .or(self.known_deps.as_deref())
        } else {
            self.known_deps.as_deref()
        }
    }

    /// Fast check indicating whether `#[cfg(test)]` unlocks additional dependencies or renames beyond
    /// the file's base context (false for test/bench/example/build targets and out-of-line test files).
    pub(crate) fn has_dev_deps_diff(&self) -> bool {
        if self.inherited.under_cfg_test {
            return false;
        }
        let known_diff = match (&self.known_deps, &self.dev_known_deps) {
            (Some(base), Some(dev)) => !Arc::ptr_eq(base, dev) && base != dev,
            _ => false,
        };
        let rename_diff = !self.dev_dep_renames.is_empty()
            && !Arc::ptr_eq(&self.dep_renames, &self.dev_dep_renames)
            && self.dep_renames != self.dev_dep_renames;
        known_diff || rename_diff
    }

    /// Computes the highest `effective_msrv` that any subtree in `root` can reach (accounting for
    /// `#[rustversion::since(1.MM)]` and `#[clippy::msrv = "1.MM"]` attributes), so file-level rule
    /// prefiltering never drops a rule that becomes eligible on a guarded subtree.
    pub(crate) fn max_possible_msrv_in_tree(&self, root: &SyntaxNode) -> RustMinorVersion {
        fn collect_max_msrv(compact: &str, hi: &mut RustMinorVersion) {
            if let Some(v) = parse_rustversion_since(compact) {
                *hi = (*hi).max(v);
            }
            if let Some(v) = parse_clippy_msrv_attr(compact) {
                *hi = (*hi).max(v);
            }
            if let Some(inner) = compact
                .strip_prefix("#[cfg_attr(")
                .or_else(|| compact.strip_prefix("#![cfg_attr("))
                .and_then(|s| s.strip_suffix(")]"))
                && let Some((pred, rest)) = split_top_level_comma_once(inner)
            {
                let items = split_top_level_commas(rest);
                match classify_cfg_pred(pred) {
                    ConstCfgPred::AlwaysTrue => {
                        for item in items {
                            let synth = format!("#[{item}]");
                            collect_max_msrv(&synth, hi);
                        }
                    }
                    ConstCfgPred::AlwaysFalse => {}
                    ConstCfgPred::Dynamic if pred.trim() == "clippy" => {
                        for item in items {
                            if let Some(v) = parse_clippy_msrv_meta_item(item) {
                                *hi = (*hi).max(v);
                            }
                        }
                    }
                    ConstCfgPred::Dynamic => {}
                }
            }
        }

        let mut hi = self.msrv;
        if let Some(f) = self.inherited.rustversion_floor {
            hi = hi.max(f);
        }
        if let Some(cm) = self.inherited.clippy_msrv {
            hi = hi.max(cm);
        }
        for attr in root.descendants().filter(|n| n.kind() == SyntaxKind::ATTR) {
            let compact = compact_attr_tokens(&attr);
            collect_max_msrv(&compact, &mut hi);
        }
        hi
    }
}

fn deps_contain(deps: &BTreeSet<String>, dep: &str) -> bool {
    if dep.contains('-') {
        deps.contains(&dep.replace('-', "_")) || deps.contains(dep)
    } else {
        deps.contains(dep)
    }
}

/// Effective per-node context computed from `FileContext::inherited` and ancestor attributes
/// (`#[cfg]`, `#[cfg_attr]`, `#[rustversion::...]`, `#[clippy::msrv]`, `#[expect]`, proc-macros).
#[derive(Debug, Clone)]
pub(crate) struct NodeEffectiveContext {
    pub cfg_guarded: bool,
    pub under_cfg_test: bool,
    pub effective_msrv: RustMinorVersion,
    pub effective_env_tier: EnvTier,
    pub semver_position: SemverPosition,
    /// Present when inside `pub fn -> impl Trait` or `pub async fn` body.
    pub in_opaque_pub_body: bool,
    /// Normalized `clippy::<snake_case>` lints active under enclosing `#[expect(clippy::...)]` / `#![expect(clippy::...)]`.
    pub enclosing_clippy_expects: BTreeSet<String>,
    /// True when node is under an active `#[expect(rustdoc::...)]` / `#![expect(rustdoc::...)]`.
    pub enclosing_rustdoc_expect: bool,
    /// True when node is under an active `#[expect(unsafe_code)]` or `#[expect(unused_unsafe)]`.
    pub enclosing_unsafe_expect: bool,
    /// True when node is under an active `#[expect(unsafe_attr_outside_unsafe)]` or `#[expect(rust_2024_compatibility)]`.
    pub enclosing_unsafe_attr_expect: bool,
    /// True when node is under an active `#[expect(missing_unsafe_on_extern)]` or `#[expect(rust_2024_compatibility)]`.
    pub enclosing_unsafe_extern_expect: bool,
    /// True when `unsafe_code` is actively forbidden or denied (cannot safely add `unsafe extern` in Ed <= 2021).
    pub forbids_or_denies_unsafe_code: bool,
    /// True when `#[no_implicit_prelude]` / `#![no_implicit_prelude]` is active at this node.
    pub no_implicit_prelude: bool,
    /// True when node lies inside an item carrying an external proc-macro attribute.
    pub under_proc_macro_attr: bool,
    /// True when an external proc-macro attribute is gated via `#[cfg_attr(pred, attr)]`.
    pub under_cfg_proc_macro_attr: bool,
}

/// Inspects crate-root inner attributes (`#![no_std]`, `#![cfg_attr(..., no_std)]`) and top-level
/// `extern crate alloc;` / `extern crate std;` in a crate root `SyntaxNode` to refine `EnvTier`.
pub(crate) fn detect_crate_root_env_tier(
    root: &SyntaxNode,
    target_kind: TargetKind,
) -> (EnvTier, bool) {
    if matches!(
        target_kind,
        TargetKind::CustomBuild | TargetKind::ProcMacro | TargetKind::Test
    ) {
        return (EnvTier::Std, true);
    }

    let mut unconditional_no_std = false;
    let mut conditional_no_std_cfg: Option<Option<String>> = None;
    let mut unconditional_alloc = false;
    let mut cfg_test_extern_std = false;

    for child in root.children() {
        match child.kind() {
            SyntaxKind::ATTR => {
                if let Some(attr) = ast::Attr::cast(child)
                    && attr.kind().is_inner()
                {
                    let compact = compact_attr_tokens(attr.syntax());
                    if compact == "#![no_std]" {
                        unconditional_no_std = true;
                    } else if let Some(inner) = compact
                        .strip_prefix("#![cfg_attr(")
                        .and_then(|s| s.strip_suffix(")]"))
                        && let Some((cond, attr_body)) = split_top_level_comma_once(inner)
                        && split_top_level_commas(attr_body).contains(&"no_std")
                    {
                        let (std_pred, has_not_test) = analyze_no_std_cfg_condition(cond);
                        if has_not_test {
                            cfg_test_extern_std = true;
                        }
                        conditional_no_std_cfg = Some(std_pred);
                    }
                }
            }
            SyntaxKind::EXTERN_CRATE => {
                let name = child
                    .children()
                    .find(|c| c.kind() == SyntaxKind::NAME_REF)
                    .and_then(|n| n.first_token())
                    .map(|t| strip_raw_ident(t.text()).to_string());
                let attrs: Vec<String> = child
                    .children()
                    .filter(|c| c.kind() == SyntaxKind::ATTR)
                    .map(|a| compact_attr_tokens(&a))
                    .collect();
                let has_cfg = attrs
                    .iter()
                    .any(|a| a.starts_with("#[cfg(") || a.starts_with("#[cfg_attr("));
                let has_cfg_test = attrs.iter().any(|a| {
                    a.strip_prefix("#[cfg(")
                        .and_then(|s| s.strip_suffix(")]"))
                        .is_some_and(|inner| top_level_cfg_conjuncts(inner).contains(&"test"))
                });
                match name.as_deref() {
                    Some("alloc") if !has_cfg => unconditional_alloc = true,
                    Some("std") if !has_cfg || has_cfg_test => cfg_test_extern_std = true,
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let tier = if unconditional_no_std {
        EnvTier::NoStd {
            alloc: unconditional_alloc,
        }
    } else if let Some(std_cfg) = conditional_no_std_cfg {
        EnvTier::ConditionalNoStd {
            std_cfg,
            alloc: unconditional_alloc,
        }
    } else {
        EnvTier::Std
    };

    (tier, cfg_test_extern_std)
}

/// Analyzes the predicate `cond` inside `#![cfg_attr(cond, no_std)]`:
/// - `#![cfg_attr(not(feature = "std"), no_std)]` -> `(Some("feature=\"std\""), false)`
/// - `#![cfg_attr(not(test), no_std)]` -> `(Some("test"), true)`
/// - `#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]` -> `(Some("feature=\"std\""), true)`
fn analyze_no_std_cfg_condition(cond: &str) -> (Option<String>, bool) {
    let conjuncts = top_level_cfg_conjuncts(cond);
    let mut has_not_test = false;
    let mut std_pred: Option<String> = None;

    for c in &conjuncts {
        if let Some(neg) = c.strip_prefix("not(").and_then(|s| s.strip_suffix(')')) {
            if neg == "test" {
                has_not_test = true;
            } else if std_pred.is_none() {
                std_pred = Some(neg.to_string());
            }
        }
    }
    if std_pred.is_none() && has_not_test && conjuncts.len() == 1 {
        std_pred = Some("test".to_string());
    }
    (std_pred, has_not_test)
}

pub(crate) fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rem = s.trim();
    while !rem.is_empty() {
        match split_top_level_comma_once(rem) {
            Some((head, tail)) => {
                if !head.is_empty() {
                    out.push(head);
                }
                rem = tail;
            }
            None => {
                out.push(rem);
                break;
            }
        }
    }
    out
}

pub(crate) fn top_level_cfg_conjuncts(pred: &str) -> Vec<&str> {
    let trimmed = pred.trim();
    if let Some(inner) = trimmed
        .strip_prefix("all(")
        .and_then(|s| s.strip_suffix(')'))
    {
        split_top_level_commas(inner)
    } else if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![trimmed]
    }
}

/// Computes the transitive set of Cargo `[features]` that imply the feature named in `env_tier`'s
/// `ConditionalNoStd { std_cfg: Some("feature=\"<name>\"") }` (e.g. `preserve_order = ["std"]`).
pub(crate) fn compute_std_implying_features(
    features: &BTreeMap<String, Vec<String>>,
    env_tier: &EnvTier,
) -> BTreeSet<String> {
    let mut implying = BTreeSet::new();
    let EnvTier::ConditionalNoStd {
        std_cfg: Some(std_cfg),
        ..
    } = env_tier
    else {
        return implying;
    };
    let Some(root_feat) = std_cfg
        .strip_prefix("feature=\"")
        .and_then(|s| s.strip_suffix('"'))
    else {
        return implying;
    };
    implying.insert(root_feat.to_string());
    loop {
        let mut changed = false;
        for (feat, deps) in features {
            if implying.contains(feat.as_str()) {
                continue;
            }
            if deps.iter().any(|d| implying.contains(d.as_str())) {
                implying.insert(feat.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    implying
}

fn conj_implies_std_cfg(
    conj: &str,
    expected_std_cfg: Option<&str>,
    std_implying_features: &BTreeSet<String>,
) -> bool {
    if let Some(std_pred) = expected_std_cfg
        && conj == std_pred
    {
        return true;
    }
    if !std_implying_features.is_empty()
        && let Some(feat) = conj
            .strip_prefix("feature=\"")
            .and_then(|s| s.strip_suffix('"'))
        && std_implying_features.contains(feat)
    {
        return true;
    }
    false
}

/// Applies a single compact attribute (`#[...]` or `#![...]`) to an `InheritedModContext`.
/// Shared between module-edge discovery (`scan_scope/`) and intra-file AST evaluation (`compute_node_effective_context`).
pub(crate) fn apply_compact_attr_to_mod_ctx(
    compact: &str,
    expected_std_cfg: Option<&str>,
    std_implying_features: &BTreeSet<String>,
    ctx: &mut InheritedModContext,
) {
    apply_lint_attr_to_allowed_clippy(compact, &mut ctx.allowed_clippy_lints);
    record_expect_tool_namespaces(compact, ctx);
    record_unsafe_code_lint_attr(compact, ctx);
    if matches!(
        compact,
        "#[no_implicit_prelude]" | "#![no_implicit_prelude]"
    ) {
        ctx.no_implicit_prelude = true;
    }

    if let Some(inner) = compact
        .strip_prefix("#[cfg(")
        .or_else(|| compact.strip_prefix("#![cfg("))
        .and_then(|s| s.strip_suffix(")]"))
    {
        if classify_cfg_pred(inner) != ConstCfgPred::AlwaysTrue {
            ctx.cfg_guarded = true;
        }
        for conj in top_level_cfg_conjuncts(inner) {
            if conj == "test" {
                ctx.under_cfg_test = true;
            }
            if conj_implies_std_cfg(conj, expected_std_cfg, std_implying_features) {
                ctx.matched_std_cfg = true;
            }
        }
    } else if compact.starts_with("#[rustversion::") || compact.starts_with("#![rustversion::") {
        ctx.cfg_guarded = true;
        if let Some(cap) = parse_rustversion_ceiling(compact) {
            ctx.rustversion_ceiling = Some(ctx.rustversion_ceiling.map_or(cap, |p| p.min(cap)));
        }
        if let Some(fl) = parse_rustversion_since(compact) {
            ctx.rustversion_floor = Some(ctx.rustversion_floor.map_or(fl, |p| p.max(fl)));
        }
    } else if let Some(ver) = parse_clippy_msrv_attr(compact) {
        ctx.clippy_msrv = Some(ver);
    } else if let Some(inner) = compact
        .strip_prefix("#[cfg_attr(")
        .or_else(|| compact.strip_prefix("#![cfg_attr("))
        .and_then(|s| s.strip_suffix(")]"))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
    {
        let items = split_top_level_commas(rest);
        match classify_cfg_pred(pred) {
            ConstCfgPred::AlwaysFalse => {}
            ConstCfgPred::AlwaysTrue => {
                for item in items {
                    let synth = format!("#[{item}]");
                    apply_compact_attr_to_mod_ctx(
                        &synth,
                        expected_std_cfg,
                        std_implying_features,
                        ctx,
                    );
                }
            }
            ConstCfgPred::Dynamic => {
                for item in items {
                    if pred.trim() == "clippy"
                        && let Some(ver) = parse_clippy_msrv_meta_item(item)
                    {
                        ctx.clippy_msrv = Some(ver);
                    }
                    if item.starts_with("cfg(") || item.starts_with("rustversion::") {
                        ctx.cfg_guarded = true;
                        let synth = format!("#[{item}]");
                        if let Some(cap) = parse_rustversion_ceiling(&synth) {
                            ctx.rustversion_ceiling =
                                Some(ctx.rustversion_ceiling.map_or(cap, |p| p.min(cap)));
                        }
                        // Do NOT raise `rustversion_floor` from a conditional `#[cfg_attr(pred, rustversion::since(...))]`:
                        // when `pred` is false the item still compiles without the `since` gate on the package's older MSRV.
                    }
                    if item.starts_with("expect(") {
                        let synth = format!("#[{item}]");
                        record_expect_tool_namespaces(&synth, ctx);
                    }
                    if item.starts_with("forbid(") || item.starts_with("deny(") {
                        let synth = format!("#[{item}]");
                        record_unsafe_code_lint_attr(&synth, ctx);
                    }
                    if item == "no_implicit_prelude" {
                        ctx.no_implicit_prelude = true;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstCfgPred {
    AlwaysTrue,
    AlwaysFalse,
    Dynamic,
}

fn classify_cfg_pred(pred: &str) -> ConstCfgPred {
    let trimmed = pred.trim();
    match trimmed {
        "all()" | "true" => ConstCfgPred::AlwaysTrue,
        "any()" | "false" => ConstCfgPred::AlwaysFalse,
        _ => {
            if let Some(inner) = trimmed
                .strip_prefix("not(")
                .and_then(|s| s.strip_suffix(')'))
            {
                match classify_cfg_pred(inner) {
                    ConstCfgPred::AlwaysTrue => ConstCfgPred::AlwaysFalse,
                    ConstCfgPred::AlwaysFalse => ConstCfgPred::AlwaysTrue,
                    ConstCfgPred::Dynamic => ConstCfgPred::Dynamic,
                }
            } else {
                ConstCfgPred::Dynamic
            }
        }
    }
}

fn record_expect_tool_namespaces(compact: &str, ctx: &mut InheritedModContext) {
    let body = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'));
    let Some(body) = body else {
        return;
    };
    let Some(list_str) = body
        .strip_prefix("expect(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return;
    };
    for item in split_top_level_commas(list_str) {
        if item.contains('=') {
            continue;
        }
        if let Some(lint_tail) = item.strip_prefix("clippy::")
            && !lint_tail.is_empty()
        {
            ctx.enclosing_clippy_expects
                .insert(normalize_clippy_lint_name(lint_tail));
        } else if item.starts_with("rustdoc::") {
            ctx.enclosing_rustdoc_expect = true;
        } else {
            let bare = item.strip_prefix("rust::").unwrap_or(item);
            let norm = bare.replace('-', "_");
            match norm.as_str() {
                "unsafe_code" | "unused_unsafe" => {
                    ctx.enclosing_unsafe_expect = true;
                }
                "unsafe_attr_outside_unsafe" => {
                    ctx.enclosing_unsafe_attr_expect = true;
                }
                "missing_unsafe_on_extern" => {
                    ctx.enclosing_unsafe_extern_expect = true;
                }
                "rust_2024_compatibility" => {
                    ctx.enclosing_unsafe_attr_expect = true;
                    ctx.enclosing_unsafe_extern_expect = true;
                }
                _ => {}
            }
        }
    }
}

fn record_unsafe_code_lint_attr(compact: &str, ctx: &mut InheritedModContext) {
    let body = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'));
    let Some(body) = body else {
        return;
    };
    let (level, list_str) = if let Some(s) = body
        .strip_prefix("forbid(")
        .and_then(|s| s.strip_suffix(')'))
    {
        ("forbid", s)
    } else if let Some(s) = body.strip_prefix("deny(").and_then(|s| s.strip_suffix(')')) {
        ("deny", s)
    } else if let Some(s) = body
        .strip_prefix("allow(")
        .and_then(|s| s.strip_suffix(')'))
    {
        ("allow", s)
    } else if let Some(s) = body.strip_prefix("warn(").and_then(|s| s.strip_suffix(')')) {
        ("warn", s)
    } else {
        return;
    };
    for item in split_top_level_commas(list_str) {
        if item.contains('=') {
            continue;
        }
        if matches!(item, "unsafe_code" | "rust::unsafe_code") {
            match level {
                "forbid" => ctx.forbids_unsafe_code = true,
                "deny" => ctx.denies_unsafe_code = true,
                "allow" | "warn" => ctx.denies_unsafe_code = false,
                _ => {}
            }
        }
    }
}

/// Computes `NodeEffectiveContext` at `main_node` inside the main file's syntax tree.
pub(crate) fn compute_node_effective_context(
    main_node: &SyntaxNode,
    file_ctx: &FileContext,
) -> NodeEffectiveContext {
    compute_node_effective_context_with_extras(main_node, &[], file_ctx)
}

/// Computes `NodeEffectiveContext` starting at `main_node` in the main file's syntax tree and then
/// applying attributes from any nested fragment ancestor chains (`extra_nodes_top_down`, outer-to-inner).
pub(crate) fn compute_node_effective_context_with_extras(
    main_node: &SyntaxNode,
    extra_nodes_top_down: &[&SyntaxNode],
    file_ctx: &FileContext,
) -> NodeEffectiveContext {
    let expected_std_cfg = match &file_ctx.env_tier {
        EnvTier::ConditionalNoStd { std_cfg, .. } => std_cfg.as_deref(),
        _ => None,
    };

    let mut ctx = file_ctx.inherited.clone();
    let mut under_proc_macro_attr = false;
    let mut under_cfg_proc_macro_attr = false;

    let mut apply_tree_ancestors = |target: &SyntaxNode| {
        // Walk top-down (`root -> ... -> target`) so inner `#[clippy::msrv]` overrides outer `#![clippy::msrv]`.
        let mut ancestors: Vec<SyntaxNode> = target.ancestors().collect();
        ancestors.reverse();

        for anc in &ancestors {
            let is_item_like = matches!(
                anc.kind(),
                SyntaxKind::FN
                    | SyntaxKind::IMPL
                    | SyntaxKind::TRAIT
                    | SyntaxKind::STRUCT
                    | SyntaxKind::ENUM
                    | SyntaxKind::UNION
                    | SyntaxKind::MODULE
                    | SyntaxKind::EXTERN_BLOCK
            );
            for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                let compact = compact_attr_tokens(&attr);
                apply_compact_attr_to_mod_ctx(
                    &compact,
                    expected_std_cfg,
                    &file_ctx.std_implying_features,
                    &mut ctx,
                );
                if is_item_like && !compact.starts_with("#![") {
                    let (pm, cfg_pm) = inspect_outer_proc_macro_attr(&compact);
                    under_proc_macro_attr |= pm;
                    under_cfg_proc_macro_attr |= cfg_pm;
                }
            }
        }
    };

    apply_tree_ancestors(main_node);
    for &extra in extra_nodes_top_down {
        apply_tree_ancestors(extra);
    }

    // Start from `file_ctx.msrv`:
    // - `#[clippy::msrv = "1.NN"]` overrides the subtree's MSRV (inner overrides outer);
    // - `#[rustversion::since(1.MM)]` raises the floor on that guarded subtree;
    // - `#[rustversion::before(1.NN)]` / `not(since(1.NN))` caps the ceiling.
    let mut effective_msrv = file_ctx.msrv;
    if let Some(cm) = ctx.clippy_msrv {
        effective_msrv = cm;
    }
    if let Some(fl) = ctx.rustversion_floor {
        effective_msrv = effective_msrv.max(fl);
    }
    if let Some(cap) = ctx.rustversion_ceiling {
        effective_msrv = effective_msrv.min(cap);
    }

    let effective_env_tier = match &file_ctx.env_tier {
        EnvTier::Std => EnvTier::Std,
        EnvTier::NoStd { alloc } => {
            if ctx.under_cfg_test && file_ctx.has_cfg_test_extern_std {
                EnvTier::Std
            } else {
                EnvTier::NoStd { alloc: *alloc }
            }
        }
        EnvTier::ConditionalNoStd { std_cfg, alloc } => {
            if ctx.matched_std_cfg || (ctx.under_cfg_test && file_ctx.has_cfg_test_extern_std) {
                EnvTier::Std
            } else {
                EnvTier::ConditionalNoStd {
                    std_cfg: std_cfg.clone(),
                    alloc: *alloc,
                }
            }
        }
    };

    let (semver_position, in_opaque_pub_body) = classify_semver_position(
        main_node,
        file_ctx.is_published_api_target,
        ctx.under_cfg_test,
    );

    NodeEffectiveContext {
        cfg_guarded: ctx.cfg_guarded,
        under_cfg_test: ctx.under_cfg_test,
        effective_msrv,
        effective_env_tier,
        semver_position,
        in_opaque_pub_body,
        enclosing_clippy_expects: ctx.enclosing_clippy_expects,
        enclosing_rustdoc_expect: ctx.enclosing_rustdoc_expect,
        enclosing_unsafe_expect: ctx.enclosing_unsafe_expect,
        enclosing_unsafe_attr_expect: ctx.enclosing_unsafe_attr_expect,
        enclosing_unsafe_extern_expect: ctx.enclosing_unsafe_extern_expect,
        forbids_or_denies_unsafe_code: ctx.forbids_unsafe_code || ctx.denies_unsafe_code,
        no_implicit_prelude: ctx.no_implicit_prelude,
        under_proc_macro_attr,
        under_cfg_proc_macro_attr,
    }
}

fn inspect_outer_proc_macro_attr(compact_attr: &str) -> (bool, bool) {
    let Some(body) = compact_attr
        .strip_prefix("#[")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return (false, false);
    };
    if let Some(inner) = body
        .strip_prefix("cfg_attr(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
    {
        let pred_kind = classify_cfg_pred(pred);
        if pred_kind == ConstCfgPred::AlwaysFalse {
            return (false, false);
        }
        let mut any_pm = false;
        for item in split_top_level_commas(rest) {
            if !is_builtin_or_standard_attr_meta(item) {
                any_pm = true;
            }
        }
        return if any_pm {
            (true, pred_kind != ConstCfgPred::AlwaysTrue)
        } else {
            (false, false)
        };
    }
    (!is_builtin_or_standard_attr_meta(body), false)
}

fn is_builtin_or_standard_attr_meta(meta: &str) -> bool {
    let unwrapped = meta
        .strip_prefix("unsafe(")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(meta)
        .trim();
    let head = unwrapped
        .split(['(', '=', '['])
        .next()
        .unwrap_or(unwrapped)
        .trim();
    if head.starts_with("clippy::")
        || head.starts_with("rustdoc::")
        || head.starts_with("rustfmt::")
        || head.starts_with("diagnostic::")
        || head.starts_with("rustversion::")
    {
        return true;
    }
    matches!(
        head,
        "cfg"
            | "cfg_attr"
            | "allow"
            | "expect"
            | "warn"
            | "deny"
            | "forbid"
            | "derive"
            | "inline"
            | "cold"
            | "hot"
            | "repr"
            | "doc"
            | "test"
            | "bench"
            | "ignore"
            | "should_panic"
            | "must_use"
            | "non_exhaustive"
            | "deprecated"
            | "no_mangle"
            | "export_name"
            | "link_section"
            | "link"
            | "link_name"
            | "used"
            | "track_caller"
            | "target_feature"
            | "automatically_derived"
            | "macro_export"
            | "macro_use"
            | "path"
            | "global_allocator"
            | "panic_handler"
    )
}

/// Parses `#[rustversion::before(1.NN)]` or `#[rustversion::not(since(1.NN))]` -> `Some(1.(NN-1))`.
fn parse_rustversion_ceiling(compact_attr: &str) -> Option<RustMinorVersion> {
    let inner = compact_attr
        .strip_prefix("#[rustversion::")
        .or_else(|| compact_attr.strip_prefix("#![rustversion::"))?
        .strip_suffix(']')?;

    let ver_str = inner
        .strip_prefix("before(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| {
            inner
                .strip_prefix("not(since(")
                .and_then(|s| s.strip_suffix("))"))
        })?;

    let ver = RustMinorVersion::parse_relaxed(ver_str)?;
    ver.prev_minor()
}

/// Parses `#[rustversion::since(1.MM)]` -> `Some(1.MM)`.
fn parse_rustversion_since(compact_attr: &str) -> Option<RustMinorVersion> {
    let inner = compact_attr
        .strip_prefix("#[rustversion::")
        .or_else(|| compact_attr.strip_prefix("#![rustversion::"))?
        .strip_suffix(']')?;
    let ver_str = inner.strip_prefix("since(")?.strip_suffix(')')?;
    RustMinorVersion::parse_relaxed(ver_str)
}

/// Parses `#[clippy::msrv = "1.NN"]`, `#![clippy::msrv = "1.NN"]`, or `#[cfg_attr(clippy, clippy::msrv = "1.NN")]`.
pub(crate) fn parse_clippy_msrv_attr(compact_attr: &str) -> Option<RustMinorVersion> {
    let body = compact_attr
        .strip_prefix("#![")
        .or_else(|| compact_attr.strip_prefix("#["))?
        .strip_suffix(']')?;
    if let Some(ver) = parse_clippy_msrv_meta_item(body) {
        return Some(ver);
    }
    if let Some(inner) = body
        .strip_prefix("cfg_attr(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((pred, rest)) = split_top_level_comma_once(inner)
        && matches!(pred, "clippy" | "all()")
    {
        for item in split_top_level_commas(rest) {
            if let Some(ver) = parse_clippy_msrv_meta_item(item) {
                return Some(ver);
            }
        }
    }
    None
}

fn parse_clippy_msrv_meta_item(item: &str) -> Option<RustMinorVersion> {
    let rhs = item.trim().strip_prefix("clippy::msrv=")?;
    let unquoted = rhs.trim().strip_prefix('"')?.strip_suffix('"')?;
    RustMinorVersion::parse_relaxed(unquoted)
}

/// Classifies `main_node` into `Body`, `InternalItem`, or `PublicSurface`.
pub(crate) fn classify_semver_position(
    main_node: &SyntaxNode,
    is_published_api_target: bool,
    under_cfg_test: bool,
) -> (SemverPosition, bool) {
    if !is_published_api_target || under_cfg_test {
        // Still distinguish Body vs InternalItem for diagnostics.
        if is_strictly_inside_value_body(main_node) {
            return (SemverPosition::Body, false);
        }
        return (SemverPosition::InternalItem, false);
    }

    // Check if we are inside a function/const/static value body.
    if let Some(enclosing_fn) = find_enclosing_body_owner(main_node) {
        if enclosing_fn.kind() == SyntaxKind::FN
            && has_unrestricted_pub_or_trait_impl(&enclosing_fn)
        {
            let is_async = enclosing_fn
                .children_with_tokens()
                .any(|e| e.kind() == SyntaxKind::ASYNC_KW);
            let returns_impl_trait = enclosing_fn
                .children()
                .find(|c| c.kind() == SyntaxKind::RET_TYPE)
                .is_some_and(|rt| {
                    rt.descendants()
                        .any(|d| d.kind() == SyntaxKind::IMPL_TRAIT_TYPE)
                });
            if is_async || returns_impl_trait {
                return (SemverPosition::Body, true);
            }
        }
        return (SemverPosition::Body, false);
    }

    // Otherwise we are on an item or signature (type, param, return type, trait, struct field, etc.).
    for anc in main_node.ancestors() {
        match anc.kind() {
            SyntaxKind::FN
            | SyntaxKind::STRUCT
            | SyntaxKind::ENUM
            | SyntaxKind::UNION
            | SyntaxKind::TRAIT
            | SyntaxKind::TYPE_ALIAS
            | SyntaxKind::CONST
            | SyntaxKind::STATIC => {
                if has_unrestricted_pub_or_trait_impl(&anc) {
                    return (SemverPosition::PublicSurface, false);
                }
                return (SemverPosition::InternalItem, false);
            }
            SyntaxKind::IMPL if is_trait_impl(&anc) => {
                return (SemverPosition::PublicSurface, false);
            }
            _ => {}
        }
    }

    (SemverPosition::InternalItem, false)
}

fn is_strictly_inside_value_body(node: &SyntaxNode) -> bool {
    find_enclosing_body_owner(node).is_some()
}

fn find_enclosing_body_owner(node: &SyntaxNode) -> Option<SyntaxNode> {
    for anc in node.ancestors() {
        if let Some(parent) = anc.parent() {
            match parent.kind() {
                SyntaxKind::FN if anc.kind() == SyntaxKind::BLOCK_EXPR => {
                    // If `node == parent` we wouldn't be here (`anc` is a child of `parent`).
                    return Some(parent);
                }
                SyntaxKind::CONST | SyntaxKind::STATIC if ast::Expr::can_cast(anc.kind()) => {
                    return Some(parent);
                }
                _ => {}
            }
        }
    }
    None
}

fn has_unrestricted_pub_or_trait_impl(item: &SyntaxNode) -> bool {
    if is_unrestricted_pub(item) {
        return true;
    }
    // Items inside `pub trait` or `impl Trait for Type` are public contract items.
    if let Some(assoc_list) = item.parent()
        && assoc_list.kind() == SyntaxKind::ASSOC_ITEM_LIST
        && let Some(owner) = assoc_list.parent()
    {
        if owner.kind() == SyntaxKind::TRAIT && is_unrestricted_pub(&owner) {
            return true;
        }
        if owner.kind() == SyntaxKind::IMPL && is_trait_impl(&owner) {
            return true;
        }
    }
    false
}

/// Unrestricted `pub` (excludes `pub(crate)`, `pub(super)`, `pub(in ...)`).
pub(crate) fn is_unrestricted_pub(node: &SyntaxNode) -> bool {
    let Some(vis) = node.children().find(|c| c.kind() == SyntaxKind::VISIBILITY) else {
        return false;
    };
    let has_pub = vis
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::PUB_KW);
    let has_restriction = vis
        .children_with_tokens()
        .any(|e| e.kind() == SyntaxKind::L_PAREN);
    has_pub && !has_restriction
}

fn is_trait_impl(impl_node: &SyntaxNode) -> bool {
    impl_node.kind() == SyntaxKind::IMPL
        && impl_node
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::FOR_KW)
}

/// Evaluates whether `node` is inside a `const`-evaluated context:
/// `const fn`, `const`, `static`, `const {}`, `[T; N]` (`ARRAY_TYPE`), `[v; N]` (`ARRAY_EXPR` length),
/// const pattern, enum discriminant (`VARIANT`), `CONST_ARG`, or `CONST_PARAM` default.
/// Returns `None` (`Unknown`) when the tree ends before `SOURCE_FILE` (e.g. inside a macro fragment)
/// without hitting a decisive ancestor.
pub(crate) fn check_in_const(node: &SyntaxNode) -> Option<bool> {
    let mut prev: Option<SyntaxNode> = None;
    for anc in node.ancestors() {
        let has_tok = |k: SyntaxKind| anc.children_with_tokens().any(|e| e.kind() == k);
        match anc.kind() {
            SyntaxKind::ATTR => return Some(false),
            SyntaxKind::CONST
            | SyntaxKind::STATIC
            | SyntaxKind::CONST_ARG
            | SyntaxKind::CONST_PARAM
            | SyntaxKind::CONST_BLOCK_PAT => return Some(true),
            SyntaxKind::VARIANT => {
                // Enum discriminant `Foo = <expr>`: `<expr>` is const, field types are types.
                if prev
                    .as_ref()
                    .is_some_and(|ch| ast::Expr::can_cast(ch.kind()))
                {
                    return Some(true);
                }
            }
            SyntaxKind::ARRAY_TYPE => {
                // `[T; N]`: the length expression `N` (`CONST_ARG` or `Expr`) is in const context!
                if let Some(ref ch) = prev
                    && (ch.kind() == SyntaxKind::CONST_ARG || ast::Expr::can_cast(ch.kind()))
                {
                    return Some(true);
                }
            }
            SyntaxKind::ARRAY_EXPR => {
                // `[val; N]`: if there is a `;`, the second expression `N` is a const length!
                if has_tok(SyntaxKind::SEMICOLON)
                    && let Some(ref ch) = prev
                {
                    let expr_children: Vec<SyntaxNode> = anc
                        .children()
                        .filter(|c| ast::Expr::can_cast(c.kind()))
                        .collect();
                    if expr_children.len() == 2 && expr_children[1] == *ch {
                        return Some(true);
                    }
                }
            }
            SyntaxKind::BLOCK_EXPR if has_tok(SyntaxKind::CONST_KW) => return Some(true),
            SyntaxKind::FN => return Some(has_tok(SyntaxKind::CONST_KW)),
            SyntaxKind::CLOSURE_EXPR => return Some(false),
            SyntaxKind::SOURCE_FILE => return Some(false),
            _ => {}
        }
        prev = Some(anc);
    }
    None
}

pub(crate) fn compact_attr_tokens(node: &SyntaxNode) -> String {
    let mut out = String::new();
    for tok in node
        .descendants_with_tokens()
        .filter_map(|e| e.into_token())
        .filter(|t| !is_noise_kind(t.kind()))
    {
        out.push_str(strip_raw_ident(tok.text()));
    }
    out
}

pub(crate) fn split_top_level_comma_once(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return Some((s[..idx].trim(), s[idx + 1..].trim())),
            _ => {}
        }
    }
    None
}

/// Normalizes a Clippy lint identifier (`"manual-is-variant-and"` or `"clippy::manual_is_variant_and"`)
/// into canonical `"clippy::<snake_case>"`.
pub(crate) fn normalize_clippy_lint_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let bare = trimmed.strip_prefix("clippy::").unwrap_or(trimmed);
    format!("clippy::{}", bare.replace('-', "_"))
}

/// Updates `allowed` according to an outer/inner Rust lint attribute (`#[allow(...)]`, `#![expect(...)]`,
/// `#[warn(...)]`, `#[deny(...)]`, `#[forbid(...)]`), ignoring `reason = "..."` arguments.
pub(crate) fn apply_lint_attr_to_allowed_clippy(
    compact_attr: &str,
    allowed: &mut std::collections::BTreeSet<String>,
) {
    let body = compact_attr
        .strip_prefix("#![")
        .or_else(|| compact_attr.strip_prefix("#["))
        .and_then(|s| s.strip_suffix(']'));
    let Some(body) = body else {
        return;
    };
    apply_lint_meta_body_to_allowed_clippy(body.trim(), allowed);
}

fn apply_lint_meta_body_to_allowed_clippy(
    body: &str,
    allowed: &mut std::collections::BTreeSet<String>,
) {
    if let Some(cfg_inner) = body
        .strip_prefix("cfg_attr(")
        .and_then(|s| s.strip_suffix(')'))
    {
        if let Some((pred, mut rest)) = split_top_level_comma_once(cfg_inner) {
            let pred_kind = classify_cfg_pred(pred);
            // Only unconditionally active predicates (`all()`, `true`, `not(false)`, `not(any())`)
            // and `cfg_attr(clippy, ...)` unconditionally suppress Clippy lints; constant-false
            // (`false`, `any()`) and conditional predicates must not silence active findings.
            if pred_kind == ConstCfgPred::AlwaysTrue || pred.trim() == "clippy" {
                while !rest.is_empty() {
                    let (meta_item, next) = match split_top_level_comma_once(rest) {
                        Some((h, t)) => (h, t),
                        None => (rest, ""),
                    };
                    rest = next;
                    apply_lint_meta_body_to_allowed_clippy(meta_item.trim(), allowed);
                }
            }
        }
        return;
    }

    let (is_allow, list_str) = if let Some(inner) = body
        .strip_prefix("allow(")
        .or_else(|| body.strip_prefix("expect("))
        .and_then(|s| s.strip_suffix(')'))
    {
        (true, inner)
    } else if let Some(inner) = body
        .strip_prefix("warn(")
        .or_else(|| body.strip_prefix("deny("))
        .or_else(|| body.strip_prefix("forbid("))
        .and_then(|s| s.strip_suffix(')'))
    {
        (false, inner)
    } else {
        return;
    };

    let mut rem = list_str.trim();
    while !rem.is_empty() {
        let (entry, next) = match split_top_level_comma_once(rem) {
            Some((head, tail)) => (head, tail),
            None => (rem, ""),
        };
        rem = next;
        let item = entry.trim();
        if item.is_empty() || item.contains('=') {
            // Skip `reason = "..."` or malformed key=value args.
            continue;
        }
        if let Some(lint_tail) = item.strip_prefix("clippy::")
            && !lint_tail.is_empty()
        {
            let norm = normalize_clippy_lint_name(lint_tail);
            if is_allow {
                allowed.insert(norm);
            } else {
                allowed.remove(&norm);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax_adapter::parse_source_file;

    #[test]
    fn detects_conditional_no_std_and_rustversion_ceiling() {
        let src = r#"
#![cfg_attr(not(feature = "std"), no_std)]
#[cfg(test)]
extern crate std;

#[rustversion::before(1.80)]
fn legacy() {
    let _ = 1;
}

#[cfg(feature = "std")]
fn with_std() {
    let _ = 2;
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2021);
        let (tier, has_test_std) = detect_crate_root_env_tier(&parsed.root, TargetKind::Lib);
        assert!(has_test_std);
        assert_eq!(
            tier,
            EnvTier::ConditionalNoStd {
                std_cfg: Some("feature=\"std\"".to_string()),
                alloc: false,
            }
        );

        let mut fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 95), RustEdition::Edition2021);
        fctx.env_tier = tier;
        fctx.has_cfg_test_extern_std = has_test_std;

        let fns: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();
        let legacy_ctx = compute_node_effective_context(&fns[0], &fctx);
        assert!(legacy_ctx.cfg_guarded);
        assert_eq!(legacy_ctx.effective_msrv, RustMinorVersion::new(1, 79));
        assert!(
            !legacy_ctx
                .effective_env_tier
                .supports(CrateTier::Std, TargetKind::Lib)
        );

        let std_ctx = compute_node_effective_context(&fns[1], &fctx);
        assert!(std_ctx.cfg_guarded);
        assert!(
            std_ctx
                .effective_env_tier
                .supports(CrateTier::Std, TargetKind::Lib)
        );
    }

    #[test]
    fn array_length_and_repeat_count_are_in_const() {
        let src = "fn f(v: u8) { let a: [u8; 1 + 2] = [v; 3 + 4]; }";
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let bins: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::BIN_EXPR)
            .collect();
        assert_eq!(bins.len(), 2);
        assert_eq!(check_in_const(&bins[0]), Some(true));
        assert_eq!(check_in_const(&bins[1]), Some(true));

        let paths: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::PATH_EXPR)
            .collect();
        // `v` in `[v; 3 + 4]` is NOT in const!
        assert_eq!(check_in_const(&paths[0]), Some(false));
    }

    #[test]
    fn outer_attribute_on_const_or_static_item_is_not_in_const() {
        let src = "#[allow(dead_code)]\nstatic GLOBAL_FLAG: u8 = 1;\n";
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let meta = parsed
            .root
            .descendants()
            .find(|n| ast::Meta::can_cast(n.kind()))
            .unwrap();
        assert_eq!(check_in_const(&meta), Some(false));
        let lit = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::LITERAL)
            .unwrap();
        assert_eq!(check_in_const(&lit), Some(true));
    }

    #[test]
    fn compound_no_std_and_clippy_msrv_expect_proc_macro_context() {
        let src = r#"
#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#![clippy::msrv = "1.70"]

#[clippy::msrv = "1.85"]
#[expect(clippy::manual_is_variant_and)]
#[tracing::instrument]
fn modern() {
    let _ = 1;
}

#[rustversion::since(1.88)]
#[cfg_attr(feature = "trace", tracing::instrument)]
fn guarded_since() {
    let _ = 2;
}

#[cfg(test)]
mod tests {
    fn in_tests() {
        let _ = 3;
    }
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2021);
        let (tier, has_test_std) = detect_crate_root_env_tier(&parsed.root, TargetKind::Lib);
        assert!(has_test_std);
        assert_eq!(
            tier,
            EnvTier::ConditionalNoStd {
                std_cfg: Some("feature=\"std\"".to_string()),
                alloc: false,
            }
        );

        let mut fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 70), RustEdition::Edition2021);
        fctx.env_tier = tier;
        fctx.has_cfg_test_extern_std = has_test_std;
        assert_eq!(
            fctx.max_possible_msrv_in_tree(&parsed.root),
            RustMinorVersion::new(1, 88)
        );

        let fns: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();
        assert_eq!(fns.len(), 3);

        let modern_ctx = compute_node_effective_context(&fns[0], &fctx);
        assert_eq!(modern_ctx.effective_msrv, RustMinorVersion::new(1, 85));
        assert!(
            modern_ctx
                .enclosing_clippy_expects
                .contains("clippy::manual_is_variant_and")
        );
        assert!(modern_ctx.under_proc_macro_attr);
        assert!(!modern_ctx.under_cfg_proc_macro_attr);

        let since_ctx = compute_node_effective_context(&fns[1], &fctx);
        assert_eq!(since_ctx.effective_msrv, RustMinorVersion::new(1, 88));
        assert!(since_ctx.cfg_guarded);
        assert!(since_ctx.under_proc_macro_attr);
        assert!(since_ctx.under_cfg_proc_macro_attr);

        let test_ctx = compute_node_effective_context(&fns[2], &fctx);
        assert!(test_ctx.under_cfg_test);
        assert!(
            test_ctx
                .effective_env_tier
                .supports(CrateTier::Std, TargetKind::Lib)
        );
    }

    #[test]
    fn conditional_cfg_attr_rustversion_since_does_not_raise_floor() {
        let src = r#"
#[cfg_attr(feature = "modern", rustversion::since(1.91))]
pub fn conditional_fn() {}

#[cfg_attr(all(), rustversion::since(1.91))]
pub fn unconditional_fn() {}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2021);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 70), RustEdition::Edition2021);
        assert_eq!(
            fctx.max_possible_msrv_in_tree(&parsed.root),
            RustMinorVersion::new(1, 91),
            "`#[cfg_attr(all(), rustversion::since(1.91))]` must raise max_possible_msrv_in_tree"
        );
        let fns: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();
        assert_eq!(fns.len(), 2);

        let cond_ctx = compute_node_effective_context(&fns[0], &fctx);
        assert_eq!(
            cond_ctx.effective_msrv,
            RustMinorVersion::new(1, 70),
            "conditional `cfg_attr(feature = ..., rustversion::since(...))` must not raise effective_msrv"
        );
        assert!(cond_ctx.cfg_guarded);

        let uncond_ctx = compute_node_effective_context(&fns[1], &fctx);
        assert_eq!(
            uncond_ctx.effective_msrv,
            RustMinorVersion::new(1, 91),
            "unconditional `cfg_attr(all(), rustversion::since(1.91))` must raise effective_msrv"
        );
    }
}
