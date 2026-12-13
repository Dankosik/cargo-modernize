//! Target environment (`FileContext`, `EnvTier`, `TargetKind`) and AST context stacks
//! (`#[cfg]`, `#[rustversion::before]`, `const`, SemVer surface).

mod attrs;
mod env_tier;
mod semver;

pub(crate) use attrs::{
    apply_compact_attr_to_mod_ctx, apply_lint_attr_to_allowed_clippy, compact_attr_tokens,
    normalize_clippy_lint_name, parse_clippy_msrv_attr, split_top_level_comma_once,
    split_top_level_commas,
};
pub use env_tier::EnvTier;
#[cfg(test)]
use env_tier::StdCfg;
pub(crate) use env_tier::{compute_std_implying_features, detect_crate_root_env_tier};
pub use semver::SemverPosition;
pub(crate) use semver::{check_in_const, classify_semver_position};

use crate::inventory::RustMinorVersion;
use crate::syntax_adapter::{
    GreenDecision, MAX_AST_DEPTH, RustEdition, SyntaxKind, SyntaxNode, walk_green_matching,
};
use attrs::{
    AllowedClippyTarget, AttrModFields, EnvMsrvFields, LintLevel, NodeCtxAttrClass,
    apply_compact_attr_env_msrv_bounded, apply_compact_attr_fields_bounded, attr_enables_cfg_test,
    attr_may_affect_env_or_msrv, attr_may_affect_max_msrv, classify_attr_for_node_ctx,
    collect_max_msrv, is_outer_proc_macro_attr,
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

/// Effective `unsafe_code` lint enforcement state (`Forbidden` is sticky against inner `allow`/`warn`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UnsafeCodePolicy {
    #[default]
    Allowed,
    Denied,
    Forbidden,
}

impl UnsafeCodePolicy {
    pub(crate) const fn is_restricted(self) -> bool {
        !matches!(self, Self::Allowed)
    }

    pub(in crate::context) fn apply_lint_level(&mut self, level: LintLevel) {
        match level {
            LintLevel::Forbid => *self = Self::Forbidden,
            LintLevel::Deny => {
                if *self != Self::Forbidden {
                    *self = Self::Denied;
                }
            }
            LintLevel::Allow | LintLevel::Warn => {
                if *self != Self::Forbidden {
                    *self = Self::Allowed;
                }
            }
        }
    }

    pub(crate) const fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Forbidden, _) | (_, Self::Forbidden) => Self::Forbidden,
            (Self::Denied, _) | (_, Self::Denied) => Self::Denied,
            (Self::Allowed, Self::Allowed) => Self::Allowed,
        }
    }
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
    pub(crate) unsafe_code_policy: UnsafeCodePolicy,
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
            unsafe_code_policy: self.unsafe_code_policy.intersect(other.unsafe_code_policy),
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

/// Validated builder for constructing a `FileContext` with cross-field invariants enforced.
#[derive(Debug, Clone)]
pub(crate) struct FileContextBuilder {
    inner: FileContext,
}

impl FileContextBuilder {
    pub(crate) fn new(
        display_path: impl Into<String>,
        msrv: RustMinorVersion,
        edition: RustEdition,
    ) -> Self {
        Self {
            inner: FileContext::standalone(display_path, msrv, edition),
        }
    }

    pub(crate) fn package_name(mut self, name: impl Into<String>) -> Self {
        self.inner.package_name = name.into();
        self
    }

    pub(crate) fn msrv_reliable(mut self, reliable: bool) -> Self {
        self.inner.is_msrv_reliable = reliable;
        self
    }

    pub(crate) fn target_kind(mut self, target_kind: TargetKind) -> Self {
        self.inner.target_kind = target_kind;
        self
    }

    pub(crate) fn env_tier(mut self, env_tier: EnvTier, has_cfg_test_extern_std: bool) -> Self {
        self.inner.env_tier = env_tier;
        self.inner.has_cfg_test_extern_std = has_cfg_test_extern_std;
        self
    }

    pub(crate) fn published_api_target(mut self, yes: bool) -> Self {
        self.inner.is_published_api_target = yes;
        self
    }

    pub(crate) fn has_links(mut self, yes: bool) -> Self {
        self.inner.has_links = yes;
        self
    }

    pub(crate) fn prefer_core_prefix(mut self, yes: bool) -> Self {
        self.inner.prefer_core_prefix = yes;
        self
    }

    pub(crate) fn dep_renames(
        mut self,
        dep_renames: Arc<BTreeMap<String, String>>,
        dev_dep_renames: Arc<BTreeMap<String, String>>,
    ) -> Self {
        self.inner.dep_renames = dep_renames;
        self.inner.dev_dep_renames = dev_dep_renames;
        self
    }

    pub(crate) fn known_deps(
        mut self,
        known_deps: Option<Arc<BTreeSet<String>>>,
        dev_known_deps: Option<Arc<BTreeSet<String>>>,
    ) -> Self {
        self.inner.known_deps = known_deps;
        self.inner.dev_known_deps = dev_known_deps;
        self
    }

    pub(crate) fn crate_allowed_clippy_lints(mut self, lints: Arc<BTreeSet<String>>) -> Self {
        self.inner.crate_allowed_clippy_lints = lints;
        self
    }

    pub(crate) fn std_implying_features(mut self, features: Arc<BTreeSet<String>>) -> Self {
        self.inner.std_implying_features = features;
        self
    }

    pub(crate) fn inherited(mut self, inherited: InheritedModContext) -> Self {
        self.inner.inherited = inherited;
        self
    }

    pub(crate) fn crate_root_keys(mut self, keys: Arc<Vec<String>>) -> Self {
        self.inner.crate_root_keys = keys;
        self
    }

    pub(crate) fn build(mut self) -> FileContext {
        self.inner.has_links =
            self.inner.has_links && self.inner.target_kind == TargetKind::CustomBuild;
        self.inner.is_published_api_target =
            self.inner.is_published_api_target && self.inner.target_kind.is_library_like();
        match (&self.inner.known_deps, &self.inner.dev_known_deps) {
            (None, Some(_)) => {
                self.inner.dev_known_deps = None;
            }
            (Some(base), Some(dev)) if !base.is_subset(dev) => {
                let mut merged = (**dev).clone();
                merged.extend(base.iter().cloned());
                self.inner.dev_known_deps = Some(Arc::new(merged));
            }
            _ => {}
        }
        if !self.inner.inherited.allowed_clippy_lints.is_empty()
            && !self
                .inner
                .inherited
                .allowed_clippy_lints
                .is_subset(&self.inner.crate_allowed_clippy_lints)
        {
            let mut merged = (*self.inner.crate_allowed_clippy_lints).clone();
            merged.extend(self.inner.inherited.allowed_clippy_lints.iter().cloned());
            self.inner.crate_allowed_clippy_lints = Arc::new(merged);
        }
        self.inner
    }
}

impl FileContext {
    /// Constructs a standalone `.rs` file context outside a Cargo workspace (used by `why` and fixtures).
    #[must_use]
    pub fn standalone(
        display_path: impl Into<String>,
        msrv: RustMinorVersion,
        edition: RustEdition,
    ) -> Self {
        Self {
            package_name: String::new(),
            display_path: display_path.into(),
            edition,
            msrv,
            is_msrv_reliable: true,
            env_tier: EnvTier::Std,
            has_cfg_test_extern_std: false,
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

    pub(crate) fn builder(
        display_path: impl Into<String>,
        msrv: RustMinorVersion,
        edition: RustEdition,
    ) -> FileContextBuilder {
        FileContextBuilder::new(display_path, msrv, edition)
    }

    pub fn default_for_tests(msrv: RustMinorVersion, edition: RustEdition) -> Self {
        let mut fc = Self::standalone("src/lib.rs", msrv, edition);
        fc.package_name = "test-pkg".to_string();
        fc.has_cfg_test_extern_std = true;
        fc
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

    /// Returns `(known_diff, rename_diff)` indicating whether `#[cfg(test)]` unlocks additional
    /// dependencies or renames beyond the file's base context.
    pub(crate) fn dev_deps_diff_parts(&self) -> (bool, bool) {
        if self.inherited.under_cfg_test {
            return (false, false);
        }
        let known_diff = match (&self.known_deps, &self.dev_known_deps) {
            (Some(base), Some(dev)) => !Arc::ptr_eq(base, dev) && base != dev,
            _ => false,
        };
        let rename_diff = !self.dev_dep_renames.is_empty()
            && !Arc::ptr_eq(&self.dep_renames, &self.dev_dep_renames)
            && self.dep_renames != self.dev_dep_renames;
        (known_diff, rename_diff)
    }

    /// Base MSRV ceiling from package MSRV and inherited module attributes (`rustversion::since` / `clippy::msrv`).
    #[inline]
    pub(crate) fn base_max_msrv(&self) -> RustMinorVersion {
        self.msrv
            .max(self.inherited.rustversion_floor.unwrap_or(self.msrv))
            .max(self.inherited.clippy_msrv.unwrap_or(self.msrv))
    }

    /// Computes the highest `effective_msrv` that any subtree in `root` can reach (accounting for
    /// `#[rustversion::since(1.MM)]` and `#[clippy::msrv = "1.MM"]` attributes), walking only `ATTR`
    /// green nodes so non-attribute subtrees never materialize red nodes.
    pub(crate) fn max_possible_msrv_in_tree(&self, root: &SyntaxNode) -> RustMinorVersion {
        let mut hi = self.base_max_msrv();
        walk_green_matching(
            root,
            MAX_AST_DEPTH,
            |view| {
                if view.kind() == SyntaxKind::ATTR {
                    GreenDecision::MatchAndDescend
                } else {
                    GreenDecision::Descend
                }
            },
            |attr| {
                if attr_may_affect_max_msrv(&attr) {
                    let compact = compact_attr_tokens(&attr);
                    collect_max_msrv(&compact, &mut hi, 0);
                }
            },
        );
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
    /// Lazily populated override of `file_ctx.crate_allowed_clippy_lints` when an ancestor lint attribute
    /// adds or removes a `clippy::*` lint; `None` means `file_ctx.crate_allowed_clippy_lints` applies unchanged.
    pub allowed_clippy_lints: Option<BTreeSet<String>>,
}

struct NodeAttrAccumulator {
    cfg_guarded: bool,
    under_cfg_test: bool,
    matched_std_cfg: bool,
    rustversion_ceiling: Option<RustMinorVersion>,
    rustversion_floor: Option<RustMinorVersion>,
    clippy_msrv: Option<RustMinorVersion>,
    enclosing_clippy_expects: BTreeSet<String>,
    enclosing_rustdoc_expect: bool,
    enclosing_unsafe_expect: bool,
    enclosing_unsafe_attr_expect: bool,
    enclosing_unsafe_extern_expect: bool,
    unsafe_code_policy: UnsafeCodePolicy,
    no_implicit_prelude: bool,
    under_proc_macro_attr: bool,
    allowed_clippy_lints: Option<BTreeSet<String>>,
}

impl NodeAttrAccumulator {
    fn from_inherited(inh: &InheritedModContext) -> Self {
        Self {
            cfg_guarded: inh.cfg_guarded,
            under_cfg_test: inh.under_cfg_test,
            matched_std_cfg: inh.matched_std_cfg,
            rustversion_ceiling: inh.rustversion_ceiling,
            rustversion_floor: inh.rustversion_floor,
            clippy_msrv: inh.clippy_msrv,
            enclosing_clippy_expects: inh.enclosing_clippy_expects.clone(),
            enclosing_rustdoc_expect: inh.enclosing_rustdoc_expect,
            enclosing_unsafe_expect: inh.enclosing_unsafe_expect,
            enclosing_unsafe_attr_expect: inh.enclosing_unsafe_attr_expect,
            enclosing_unsafe_extern_expect: inh.enclosing_unsafe_extern_expect,
            unsafe_code_policy: inh.unsafe_code_policy,
            no_implicit_prelude: inh.no_implicit_prelude,
            under_proc_macro_attr: false,
            allowed_clippy_lints: None,
        }
    }
}

/// Returns `true` when `node` or any ancestor carries an active `#[cfg(test)]` / `#![cfg(test)]`
/// (or always-true `cfg_attr` expanding to one) without allocating or evaluating non-`cfg` attributes.
pub(crate) fn node_is_under_cfg_test(node: &SyntaxNode) -> bool {
    node.ancestors().any(|anc| {
        anc.children()
            .filter(|c| c.kind() == SyntaxKind::ATTR)
            .any(|attr| attr_enables_cfg_test(&attr))
    })
}

fn finalize_effective_msrv(
    base_msrv: RustMinorVersion,
    clippy_msrv: Option<RustMinorVersion>,
    rustversion_floor: Option<RustMinorVersion>,
    rustversion_ceiling: Option<RustMinorVersion>,
) -> RustMinorVersion {
    let mut effective_msrv = clippy_msrv.unwrap_or(base_msrv);
    if let Some(fl) = rustversion_floor {
        effective_msrv = effective_msrv.max(fl);
    }
    if let Some(cap) = rustversion_ceiling {
        effective_msrv = effective_msrv.min(cap);
    }
    effective_msrv
}

fn finalize_effective_env_tier(
    file_ctx: &FileContext,
    under_cfg_test: bool,
    matched_std_cfg: bool,
) -> EnvTier {
    match &file_ctx.env_tier {
        EnvTier::Std => EnvTier::Std,
        EnvTier::NoStd { alloc } => {
            if under_cfg_test && file_ctx.has_cfg_test_extern_std {
                EnvTier::Std
            } else {
                EnvTier::NoStd { alloc: *alloc }
            }
        }
        EnvTier::ConditionalNoStd { std_cfg, alloc } => {
            if matched_std_cfg || (under_cfg_test && file_ctx.has_cfg_test_extern_std) {
                EnvTier::Std
            } else {
                EnvTier::ConditionalNoStd {
                    std_cfg: std_cfg.clone(),
                    alloc: *alloc,
                }
            }
        }
    }
}

/// Lightweight `(effective_env_tier, effective_msrv)` evaluation over `main_node` and optional
/// fragment ancestor chains, inspecting only `cfg`/`cfg_attr`/`rustversion`/`clippy::msrv`
/// attributes and skipping lint expectations, proc-macro checks, and SemVer classification.
pub(crate) fn compute_node_env_and_msrv_with_extras(
    main_node: &SyntaxNode,
    extra_nodes_top_down: &[&SyntaxNode],
    file_ctx: &FileContext,
    need_env: bool,
    need_msrv: bool,
) -> (EnvTier, RustMinorVersion) {
    let expected_std_cfg = match &file_ctx.env_tier {
        EnvTier::ConditionalNoStd { std_cfg, .. } => std_cfg.as_deref(),
        _ => None,
    };

    let mut under_cfg_test = file_ctx.inherited.under_cfg_test;
    let mut matched_std_cfg = file_ctx.inherited.matched_std_cfg;
    let mut rustversion_ceiling = file_ctx.inherited.rustversion_ceiling;
    let mut rustversion_floor = file_ctx.inherited.rustversion_floor;
    let mut clippy_msrv = file_ctx.inherited.clippy_msrv;

    let need_env = need_env
        && match &file_ctx.env_tier {
            EnvTier::Std => false,
            EnvTier::NoStd { .. } => file_ctx.has_cfg_test_extern_std && !under_cfg_test,
            EnvTier::ConditionalNoStd { .. } => {
                !matched_std_cfg && !(under_cfg_test && file_ctx.has_cfg_test_extern_std)
            }
        };

    if !need_msrv && need_env {
        if matches!(file_ctx.env_tier, EnvTier::NoStd { .. }) {
            under_cfg_test = node_is_under_cfg_test(main_node)
                || extra_nodes_top_down
                    .iter()
                    .copied()
                    .any(node_is_under_cfg_test);
        } else {
            let mut scan_env_bottom_up = |target: &SyntaxNode| -> bool {
                for anc in target.ancestors() {
                    for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                        if !attr_may_affect_env_or_msrv(&attr, true, false) {
                            continue;
                        }
                        let compact = compact_attr_tokens(&attr);
                        let mut fields = EnvMsrvFields {
                            under_cfg_test: &mut under_cfg_test,
                            matched_std_cfg: &mut matched_std_cfg,
                            rustversion_ceiling: &mut rustversion_ceiling,
                            rustversion_floor: &mut rustversion_floor,
                            clippy_msrv: &mut clippy_msrv,
                        };
                        apply_compact_attr_env_msrv_bounded(
                            &compact,
                            true,
                            false,
                            expected_std_cfg,
                            &file_ctx.std_implying_features,
                            &mut fields,
                            0,
                        );
                        if matched_std_cfg || (under_cfg_test && file_ctx.has_cfg_test_extern_std) {
                            return true;
                        }
                    }
                }
                false
            };
            if !scan_env_bottom_up(main_node) {
                for &extra in extra_nodes_top_down {
                    if scan_env_bottom_up(extra) {
                        break;
                    }
                }
            }
        }
    } else if need_msrv {
        let mut apply_tree_ancestors = |target: &SyntaxNode| {
            let mut ancestors: Vec<SyntaxNode> = target.ancestors().collect();
            ancestors.reverse();
            for anc in &ancestors {
                for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    if !attr_may_affect_env_or_msrv(&attr, need_env, true) {
                        continue;
                    }
                    let compact = compact_attr_tokens(&attr);
                    let mut fields = EnvMsrvFields {
                        under_cfg_test: &mut under_cfg_test,
                        matched_std_cfg: &mut matched_std_cfg,
                        rustversion_ceiling: &mut rustversion_ceiling,
                        rustversion_floor: &mut rustversion_floor,
                        clippy_msrv: &mut clippy_msrv,
                    };
                    apply_compact_attr_env_msrv_bounded(
                        &compact,
                        need_env,
                        true,
                        expected_std_cfg,
                        &file_ctx.std_implying_features,
                        &mut fields,
                        0,
                    );
                }
            }
        };
        apply_tree_ancestors(main_node);
        for &extra in extra_nodes_top_down {
            apply_tree_ancestors(extra);
        }
    }

    let effective_msrv = finalize_effective_msrv(
        file_ctx.msrv,
        clippy_msrv,
        rustversion_floor,
        rustversion_ceiling,
    );
    let effective_env_tier = finalize_effective_env_tier(file_ctx, under_cfg_test, matched_std_cfg);
    (effective_env_tier, effective_msrv)
}

/// Computes `NodeEffectiveContext` at `main_node` inside the main file's syntax tree.
pub(crate) fn compute_node_effective_context(
    main_node: &SyntaxNode,
    file_ctx: &FileContext,
) -> NodeEffectiveContext {
    compute_node_effective_context_with_extras(main_node, &[], file_ctx)
}

/// Computes `NodeEffectiveContext` starting at `main_node` in the main file's syntax tree and then
/// applying attributes from any nested fragment ancestor chains (`extra_nodes_top_down`, outer-to-inner)
/// in a single ancestor pass without upfront `allowed_clippy_lints` cloning.
pub(crate) fn compute_node_effective_context_with_extras(
    main_node: &SyntaxNode,
    extra_nodes_top_down: &[&SyntaxNode],
    file_ctx: &FileContext,
) -> NodeEffectiveContext {
    let expected_std_cfg = match &file_ctx.env_tier {
        EnvTier::ConditionalNoStd { std_cfg, .. } => std_cfg.as_deref(),
        _ => None,
    };

    let mut acc = NodeAttrAccumulator::from_inherited(&file_ctx.inherited);
    let crate_allowed_base = &*file_ctx.crate_allowed_clippy_lints;

    let mut apply_tree_ancestors = |target: &SyntaxNode| {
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
                match classify_attr_for_node_ctx(&attr) {
                    NodeCtxAttrClass::Ignore => {}
                    NodeCtxAttrClass::OuterProcMacroOnly => {
                        if is_item_like {
                            acc.under_proc_macro_attr = true;
                        }
                    }
                    NodeCtxAttrClass::InspectFull => {
                        let compact = compact_attr_tokens(&attr);
                        let mut fields = AttrModFields {
                            cfg_guarded: &mut acc.cfg_guarded,
                            under_cfg_test: &mut acc.under_cfg_test,
                            matched_std_cfg: &mut acc.matched_std_cfg,
                            rustversion_ceiling: &mut acc.rustversion_ceiling,
                            rustversion_floor: &mut acc.rustversion_floor,
                            clippy_msrv: &mut acc.clippy_msrv,
                            allowed_clippy: AllowedClippyTarget::Lazy {
                                base: crate_allowed_base,
                                override_set: &mut acc.allowed_clippy_lints,
                            },
                            enclosing_clippy_expects: &mut acc.enclosing_clippy_expects,
                            enclosing_rustdoc_expect: &mut acc.enclosing_rustdoc_expect,
                            enclosing_unsafe_expect: &mut acc.enclosing_unsafe_expect,
                            enclosing_unsafe_attr_expect: &mut acc.enclosing_unsafe_attr_expect,
                            enclosing_unsafe_extern_expect: &mut acc.enclosing_unsafe_extern_expect,
                            unsafe_code_policy: &mut acc.unsafe_code_policy,
                            no_implicit_prelude: &mut acc.no_implicit_prelude,
                        };
                        apply_compact_attr_fields_bounded(
                            &compact,
                            expected_std_cfg,
                            &file_ctx.std_implying_features,
                            &mut fields,
                            0,
                        );
                        if is_item_like && !compact.starts_with("#![") {
                            acc.under_proc_macro_attr |= is_outer_proc_macro_attr(&compact);
                        }
                    }
                }
            }
        }
    };

    apply_tree_ancestors(main_node);
    for &extra in extra_nodes_top_down {
        apply_tree_ancestors(extra);
    }

    let effective_msrv = finalize_effective_msrv(
        file_ctx.msrv,
        acc.clippy_msrv,
        acc.rustversion_floor,
        acc.rustversion_ceiling,
    );
    let effective_env_tier =
        finalize_effective_env_tier(file_ctx, acc.under_cfg_test, acc.matched_std_cfg);

    let (semver_position, in_opaque_pub_body) = classify_semver_position(
        main_node,
        file_ctx.is_published_api_target,
        acc.under_cfg_test,
    );

    NodeEffectiveContext {
        cfg_guarded: acc.cfg_guarded,
        under_cfg_test: acc.under_cfg_test,
        effective_msrv,
        effective_env_tier,
        semver_position,
        in_opaque_pub_body,
        enclosing_clippy_expects: acc.enclosing_clippy_expects,
        enclosing_rustdoc_expect: acc.enclosing_rustdoc_expect,
        enclosing_unsafe_expect: acc.enclosing_unsafe_expect,
        enclosing_unsafe_attr_expect: acc.enclosing_unsafe_attr_expect,
        enclosing_unsafe_extern_expect: acc.enclosing_unsafe_extern_expect,
        forbids_or_denies_unsafe_code: acc.unsafe_code_policy.is_restricted(),
        no_implicit_prelude: acc.no_implicit_prelude,
        under_proc_macro_attr: acc.under_proc_macro_attr,
        allowed_clippy_lints: acc.allowed_clippy_lints,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::CrateTier;
    use crate::syntax_adapter::{AstNode, ast, parse_source_file};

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
        assert_eq!(
            tier.std_cfg_typed(),
            Some(StdCfg::Feature("std".to_string()))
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
            .expect("meta node");
        assert_eq!(check_in_const(&meta), Some(false));
        let lit = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::LITERAL)
            .expect("literal node");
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

        let since_ctx = compute_node_effective_context(&fns[1], &fctx);
        assert_eq!(since_ctx.effective_msrv, RustMinorVersion::new(1, 88));
        assert!(since_ctx.cfg_guarded);
        assert!(since_ctx.under_proc_macro_attr);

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

    #[test]
    fn split_top_level_comma_handles_quoted_and_raw_strings_with_delimiters() {
        let src = r##"
#[expect(clippy::foo, reason = "a, b)", clippy::bar)]
#[allow(clippy::baz, reason = r#"x, y), "z""#, clippy::qux)]
fn demo() {}
"##;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
        let func = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::FN)
            .expect("fn node");
        let nctx = compute_node_effective_context(&func, &fctx);
        assert!(nctx.enclosing_clippy_expects.contains("clippy::foo"));
        assert!(
            nctx.enclosing_clippy_expects.contains("clippy::bar"),
            "clippy::bar after quoted reason with `,` and `)` must be parsed: {:?}",
            nctx.enclosing_clippy_expects
        );
        let allowed = nctx
            .allowed_clippy_lints
            .expect("allowed_clippy_lints override populated");
        assert!(allowed.contains("clippy::foo"));
        assert!(allowed.contains("clippy::bar"));
        assert!(allowed.contains("clippy::baz"));
        assert!(allowed.contains("clippy::qux"));
    }

    #[test]
    fn forbid_unsafe_code_is_sticky_against_inner_allow_while_deny_can_be_overridden() {
        let src = r#"
mod forbidden_mod {
    #![forbid(unsafe_code)]

    #[allow(unsafe_code)]
    fn still_forbidden() {}
}

mod denied_mod {
    #![deny(unsafe_code)]

    #[allow(unsafe_code)]
    fn allowed_inside() {}

    fn still_denied() {}
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
        let fns: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();
        assert_eq!(fns.len(), 3);
        assert!(compute_node_effective_context(&fns[0], &fctx).forbids_or_denies_unsafe_code);
        assert!(!compute_node_effective_context(&fns[1], &fctx).forbids_or_denies_unsafe_code);
        assert!(compute_node_effective_context(&fns[2], &fctx).forbids_or_denies_unsafe_code);
    }

    #[test]
    fn deep_nested_not_and_cfg_attr_do_not_overflow_stack() {
        let wrap_cfg_attr = |depth: usize, leaf: &str| {
            let mut s = String::with_capacity(depth * 17 + leaf.len() + 4);
            s.push_str("#[");
            for _ in 0..depth {
                s.push_str("cfg_attr(all(),");
            }
            s.push_str(leaf);
            for _ in 0..depth {
                s.push(')');
            }
            s.push(']');
            s
        };

        let shallow_unsafe = wrap_cfg_attr(2, "forbid(unsafe_code)");
        let mut shallow_inh = InheritedModContext::default();
        apply_compact_attr_to_mod_ctx(&shallow_unsafe, None, &BTreeSet::new(), &mut shallow_inh);
        assert!(shallow_inh.unsafe_code_policy.is_restricted());

        let shallow_lint = wrap_cfg_attr(2, "allow(clippy::foo)");
        let mut shallow_allowed = BTreeSet::new();
        apply_lint_attr_to_allowed_clippy(&shallow_lint, &mut shallow_allowed);
        assert!(shallow_allowed.contains("clippy::foo"));

        let mut clippy_cfg_inh = InheritedModContext::default();
        apply_compact_attr_to_mod_ctx(
            "#[cfg_attr(all(),cfg_attr(clippy,allow(clippy::bar)))]",
            None,
            &BTreeSet::new(),
            &mut clippy_cfg_inh,
        );
        assert!(clippy_cfg_inh.allowed_clippy_lints.contains("clippy::bar"));

        let shallow_msrv = wrap_cfg_attr(2, "rustversion::since(1.95)");
        let mut shallow_hi = RustMinorVersion::new(1, 70);
        collect_max_msrv(&shallow_msrv, &mut shallow_hi, 0);
        assert_eq!(shallow_hi, RustMinorVersion::new(1, 95));

        for depth in [40usize, 2_000usize] {
            let mut not_pred = String::with_capacity(depth * 5 + 8);
            for _ in 0..depth {
                not_pred.push_str("not(");
            }
            not_pred.push_str("true");
            for _ in 0..depth {
                not_pred.push(')');
            }
            assert_eq!(
                attrs::classify_cfg_pred(&not_pred),
                attrs::ConstCfgPred::AlwaysTrue
            );

            let deep_unsafe = wrap_cfg_attr(depth, "forbid(unsafe_code)");
            let mut inh = InheritedModContext::default();
            apply_compact_attr_to_mod_ctx(&deep_unsafe, None, &BTreeSet::new(), &mut inh);
            assert!(
                !inh.unsafe_code_policy.is_restricted(),
                "depth {depth} cfg_attr must stop at MAX_ATTR_NESTING_DEPTH"
            );

            let deep_lint = wrap_cfg_attr(depth, "allow(clippy::foo)");
            let mut allowed = BTreeSet::new();
            apply_lint_attr_to_allowed_clippy(&deep_lint, &mut allowed);
            assert!(
                allowed.is_empty(),
                "depth {depth} lint cfg_attr must stop at MAX_ATTR_NESTING_DEPTH"
            );

            let mut deep_lint_inh = InheritedModContext::default();
            apply_compact_attr_to_mod_ctx(&deep_lint, None, &BTreeSet::new(), &mut deep_lint_inh);
            assert!(
                deep_lint_inh.allowed_clippy_lints.is_empty(),
                "depth {depth} mod_ctx lint cfg_attr must not bypass MAX_ATTR_NESTING_DEPTH"
            );

            let deep_msrv = wrap_cfg_attr(depth, "rustversion::since(1.95)");
            let mut hi = RustMinorVersion::new(1, 70);
            collect_max_msrv(&deep_msrv, &mut hi, 0);
            assert_eq!(
                hi,
                RustMinorVersion::new(1, 70),
                "depth {depth} msrv cfg_attr must stop at MAX_ATTR_NESTING_DEPTH"
            );
        }
    }

    #[test]
    fn file_context_builder_enforces_target_and_dep_invariants() {
        let mut base = BTreeSet::new();
        base.insert("serde".to_string());
        let mut dev = BTreeSet::new();
        dev.insert("tempfile".to_string());

        let bin_ctx = FileContext::builder(
            "src/main.rs",
            RustMinorVersion::new(1, 95),
            RustEdition::Edition2024,
        )
        .target_kind(TargetKind::Bin)
        .has_links(true)
        .published_api_target(true)
        .known_deps(Some(Arc::new(base)), Some(Arc::new(dev)))
        .build();

        assert!(!bin_ctx.has_links, "has_links only valid on CustomBuild");
        assert!(
            !bin_ctx.is_published_api_target,
            "is_published_api_target only valid on library-like targets"
        );
        assert!(
            bin_ctx
                .dev_known_deps
                .as_ref()
                .is_some_and(|d| d.contains("serde") && d.contains("tempfile")),
            "dev_known_deps must stay a superset of known_deps"
        );
    }

    #[test]
    fn file_context_builder_inherited_merges_allowed_clippy_lints_order_independently() {
        let base_lints = Arc::new(BTreeSet::from(["clippy::manual_let_else".to_string()]));
        let mut inh = InheritedModContext::default();
        inh.allowed_clippy_lints
            .insert("clippy::unnecessary_map_or".to_string());

        let inh_after = FileContext::builder(
            "src/sub.rs",
            RustMinorVersion::new(1, 98),
            RustEdition::Edition2024,
        )
        .crate_allowed_clippy_lints(Arc::clone(&base_lints))
        .inherited(inh.clone())
        .build();
        assert!(
            inh_after
                .crate_allowed_clippy_lints
                .contains("clippy::manual_let_else")
        );
        assert!(
            inh_after
                .crate_allowed_clippy_lints
                .contains("clippy::unnecessary_map_or")
        );

        let inh_before = FileContext::builder(
            "src/sub.rs",
            RustMinorVersion::new(1, 98),
            RustEdition::Edition2024,
        )
        .inherited(inh)
        .crate_allowed_clippy_lints(Arc::clone(&base_lints))
        .build();
        assert_eq!(
            inh_before.crate_allowed_clippy_lints,
            inh_after.crate_allowed_clippy_lints
        );

        let no_extra = FileContext::builder(
            "src/sub.rs",
            RustMinorVersion::new(1, 98),
            RustEdition::Edition2024,
        )
        .crate_allowed_clippy_lints(Arc::clone(&base_lints))
        .inherited(InheritedModContext::default())
        .build();
        assert!(Arc::ptr_eq(
            &no_extra.crate_allowed_clippy_lints,
            &base_lints
        ));
    }

    #[test]
    fn single_pass_ancestor_walk_avoids_cloning_allowed_clippy_lints_without_lint_override() {
        let src = "fn plain() { let _ = 1; }\n";
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let mut base_allowed = BTreeSet::new();
        base_allowed.insert("clippy::duration_suboptimal_units".to_string());
        let fctx = FileContext::builder(
            "src/lib.rs",
            RustMinorVersion::new(1, 98),
            RustEdition::Edition2024,
        )
        .crate_allowed_clippy_lints(Arc::new(base_allowed))
        .build();
        let func = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::FN)
            .expect("fn node");
        let nctx = compute_node_effective_context(&func, &fctx);
        assert!(
            nctx.allowed_clippy_lints.is_none(),
            "nodes without overriding lint attrs must not clone crate_allowed_clippy_lints"
        );
    }

    #[test]
    fn multi_item_cfg_attr_with_clippy_msrv_preserves_sibling_lint_and_unsafe_attrs() {
        let src = r#"
#[cfg_attr(clippy, clippy::msrv = "1.80", allow(clippy::unnecessary_map_or))]
fn clippy_multi() {}

#[cfg_attr(all(), clippy::msrv = "1.82", forbid(unsafe_code), allow(clippy::manual_let_else))]
fn all_multi() {}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 70), RustEdition::Edition2024);
        assert_eq!(
            fctx.max_possible_msrv_in_tree(&parsed.root),
            RustMinorVersion::new(1, 82)
        );
        let fns: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();
        assert_eq!(fns.len(), 2);

        let clippy_ctx = compute_node_effective_context(&fns[0], &fctx);
        assert_eq!(clippy_ctx.effective_msrv, RustMinorVersion::new(1, 80));
        assert!(
            clippy_ctx
                .allowed_clippy_lints
                .as_ref()
                .is_some_and(|s| s.contains("clippy::unnecessary_map_or")),
            "sibling allow(clippy::unnecessary_map_or) must not be dropped: {:?}",
            clippy_ctx.allowed_clippy_lints
        );

        let all_ctx = compute_node_effective_context(&fns[1], &fctx);
        assert_eq!(all_ctx.effective_msrv, RustMinorVersion::new(1, 82));
        assert!(
            all_ctx.forbids_or_denies_unsafe_code,
            "sibling forbid(unsafe_code) inside cfg_attr(all(), clippy::msrv, ...) must not be dropped"
        );
        assert!(
            all_ctx
                .allowed_clippy_lints
                .as_ref()
                .is_some_and(|s| s.contains("clippy::manual_let_else")),
            "sibling allow(clippy::manual_let_else) inside cfg_attr(all(), clippy::msrv, ...) must not be dropped: {:?}",
            all_ctx.allowed_clippy_lints
        );
    }

    #[test]
    fn node_is_under_cfg_test_and_env_msrv_match_full_node_effective_context() {
        let src = r#"
#[doc = "cfg(test)"]
#[derive(Debug, Clone)]
#[allow(clippy::all)]
#[inline]
#[rustfmt::skip]
#[serde(rename = "test")]
fn noisy_plain() {}

#[cfg(test)]
fn direct_cfg_test() {}

#[cfg(all(unix, test))]
fn cfg_all_test() {}

#[cfg(not(test))]
fn cfg_not_test() {}

#[cfg(any(test, debug_assertions))]
fn cfg_any_test() {}

#[cfg_attr(test, derive(Debug))]
fn cfg_attr_test_dynamic() {}

#[cfg_attr(all(), cfg(test))]
fn cfg_attr_all_cfg_test() {}

#[cfg_attr(not(false), cfg(all(unix, test)))]
fn cfg_attr_not_false_cfg_all_test() {}

#[cfg_attr(not(true), cfg(test))]
fn cfg_attr_always_false_cfg_test() {}

#[cfg_attr(feature = "foo", cfg(test))]
fn cfg_attr_feature_cfg_test() {}

#[cfg_attr(feature = "foo", rustversion::before(1.80))]
fn cfg_attr_dynamic_before() {}

#[clippy::msrv = "1.90"]
mod outer_msrv {
    #[clippy::msrv = "1.82"]
    fn inner_msrv() {}
}

#[cfg(test)]
mod tests {
    mod nested {
        #[doc = "deep"]
        fn nested_in_tests() {}
    }
}

mod inner_attr_tests {
    #![cfg(test)]
    fn inner_attr_fn() {}
}

#[cfg(feature = "std")]
fn gated_std() {}

#[cfg(feature = "extra_std")]
fn gated_extra_std() {}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let fns: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();

        let expected_under_test = [
            ("noisy_plain", false),
            ("direct_cfg_test", true),
            ("cfg_all_test", true),
            ("cfg_not_test", false),
            ("cfg_any_test", false),
            ("cfg_attr_test_dynamic", false),
            ("cfg_attr_all_cfg_test", true),
            ("cfg_attr_not_false_cfg_all_test", true),
            ("cfg_attr_always_false_cfg_test", false),
            ("cfg_attr_feature_cfg_test", false),
            ("cfg_attr_dynamic_before", false),
            ("inner_msrv", false),
            ("nested_in_tests", true),
            ("inner_attr_fn", true),
            ("gated_std", false),
            ("gated_extra_std", false),
        ];
        assert_eq!(fns.len(), expected_under_test.len());

        let env_configs = [
            (EnvTier::Std, false),
            (EnvTier::NoStd { alloc: false }, false),
            (EnvTier::NoStd { alloc: true }, true),
            (
                EnvTier::ConditionalNoStd {
                    std_cfg: Some("feature=\"std\"".to_string()),
                    alloc: false,
                },
                true,
            ),
            (
                EnvTier::ConditionalNoStd {
                    std_cfg: Some("feature=\"std\"".to_string()),
                    alloc: false,
                },
                false,
            ),
        ];

        for (tier, has_test_std) in env_configs {
            let mut fctx = FileContext::default_for_tests(
                RustMinorVersion::new(1, 85),
                RustEdition::Edition2024,
            );
            fctx.env_tier = tier;
            fctx.has_cfg_test_extern_std = has_test_std;
            fctx.std_implying_features =
                Arc::new(BTreeSet::from(["std".to_string(), "extra_std".to_string()]));

            for (fn_node, &(fn_name, want_test)) in fns.iter().zip(&expected_under_test) {
                let full = compute_node_effective_context(fn_node, &fctx);
                let fast_test = node_is_under_cfg_test(fn_node);
                assert_eq!(
                    fast_test, want_test,
                    "node_is_under_cfg_test mismatch on `{fn_name}`"
                );
                assert_eq!(
                    fast_test, full.under_cfg_test,
                    "node_is_under_cfg_test diverged from full context on `{fn_name}`"
                );
                let (fast_env, fast_msrv) =
                    compute_node_env_and_msrv_with_extras(fn_node, &[], &fctx, true, true);
                assert_eq!(
                    fast_env, full.effective_env_tier,
                    "fast env tier diverged from full context on `{fn_name}`"
                );
                assert_eq!(
                    fast_msrv, full.effective_msrv,
                    "fast msrv diverged from full context on `{fn_name}`"
                );
            }
        }

        let fctx_msrv =
            FileContext::default_for_tests(RustMinorVersion::new(1, 85), RustEdition::Edition2024);
        assert_eq!(
            compute_node_env_and_msrv_with_extras(&fns[10], &[], &fctx_msrv, true, true).1,
            RustMinorVersion::new(1, 79),
            "dynamic cfg_attr(feature, rustversion::before(1.80)) must still cap effective_msrv"
        );
        assert_eq!(
            compute_node_env_and_msrv_with_extras(&fns[11], &[], &fctx_msrv, true, true).1,
            RustMinorVersion::new(1, 82),
            "inner clippy::msrv must override outer clippy::msrv"
        );
    }

    #[test]
    fn fast_attr_classification_preserves_proc_macro_and_std_attr_distinction() {
        let src = r#"
#[doc = "hello"]
#[derive(Debug)]
#[rustdoc::missing_docs]
#[rustfmt::skip]
#[diagnostic::on_unimplemented(message = "x")]
#[unsafe(no_mangle)]
fn std_only() {}

#[doc::custom]
fn doc_proc_macro() {}

#[rustdoc]
fn bare_rustdoc_proc_macro() {}

#[serde(rename_all = "snake_case")]
struct SerdeStruct;

mod inner_custom {
    #![custom_inner_attr]
    fn inside_inner_attr() {}
}
"#;
        let parsed = parse_source_file(src, RustEdition::Edition2024);
        let fctx =
            FileContext::default_for_tests(RustMinorVersion::new(1, 98), RustEdition::Edition2024);
        let fns: Vec<SyntaxNode> = parsed
            .root
            .descendants()
            .filter(|n| n.kind() == SyntaxKind::FN)
            .collect();
        assert_eq!(fns.len(), 4);
        assert!(!compute_node_effective_context(&fns[0], &fctx).under_proc_macro_attr);
        assert!(compute_node_effective_context(&fns[1], &fctx).under_proc_macro_attr);
        assert!(compute_node_effective_context(&fns[2], &fctx).under_proc_macro_attr);
        assert!(!compute_node_effective_context(&fns[3], &fctx).under_proc_macro_attr);

        let struct_node = parsed
            .root
            .descendants()
            .find(|n| n.kind() == SyntaxKind::STRUCT)
            .expect("struct node");
        assert!(compute_node_effective_context(&struct_node, &fctx).under_proc_macro_attr);
    }
}
