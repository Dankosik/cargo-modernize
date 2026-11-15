//! Target environment (`FileContext`, `EnvTier`, `TargetKind`) and AST context stacks
//! (`#[cfg]`, `#[rustversion::before]`, `const`, `unsafe`, SemVer surface).

use crate::inventory::{CrateTier, RustMinorVersion};
use crate::syntax_adapter::{
    AstNode, RustEdition, SyntaxKind, SyntaxNode, ast, is_noise_kind, strip_raw_ident,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// Cargo target kind (`design.md §4.3`, `§4.6`).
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

    pub const fn is_library_like(self) -> bool {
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

/// Three-level `core` / `alloc` / `std` availability model (`design.md §4.6`, `Р2-4`).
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
    pub fn supports(&self, required: CrateTier, target_kind: TargetKind) -> bool {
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
    pub const fn has_std_prelude(&self) -> bool {
        matches!(self, Self::Std)
    }

    /// Intersects two `EnvTier` constraints into the strictest common availability (`design.md §4.6`, `T03`):
    /// used when a single source file is shared by multiple Cargo targets (`lib` + `bin`, `lib` + `test`).
    pub fn intersect(&self, other: &Self) -> Self {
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

/// Position of a matched AST node relative to the crate's public SemVer contract (`design.md §4.6`, `Р2-4`).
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

/// Input target and package context passed to `scan_file` (`T02`).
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
    /// True if crate root contains `#[cfg(test)] extern crate std;` or `extern crate std;`.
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
    pub dep_renames: BTreeMap<String, String>,
    /// Active external dependencies declared for this target (crate ident with `_`), if known;
    /// `None` means dependency list was not supplied so `requires-dependency` is not filtered out.
    pub known_deps: Option<std::collections::BTreeSet<String>>,
    /// Normalized Clippy lints (`"clippy::<snake_case>"`) allowed/expected via `[lints.clippy]` or crate-root `#![allow|expect]`.
    pub crate_allowed_clippy_lints: std::collections::BTreeSet<String>,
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
            dep_renames: BTreeMap::new(),
            known_deps: None,
            crate_allowed_clippy_lints: std::collections::BTreeSet::new(),
        }
    }
}

/// Effective per-node context computed from ancestor `#[cfg]`, `#[cfg_attr]`, and `#[rustversion::...]` attributes.
#[derive(Debug, Clone)]
pub struct NodeEffectiveContext {
    pub cfg_guarded: bool,
    pub under_cfg_test: bool,
    pub effective_msrv: RustMinorVersion,
    pub effective_env_tier: EnvTier,
    pub semver_position: SemverPosition,
    /// Present when inside `pub fn -> impl Trait` or `pub async fn` body.
    pub in_opaque_pub_body: bool,
}

/// Inspects crate-root inner attributes (`#![no_std]`, `#![cfg_attr(..., no_std)]`) and top-level
/// `extern crate alloc;` / `extern crate std;` in a crate root `SyntaxNode` to refine `EnvTier`.
pub fn detect_crate_root_env_tier(root: &SyntaxNode, target_kind: TargetKind) -> (EnvTier, bool) {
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
                        && attr_body == "no_std"
                    {
                        // Recognize `not(feature="std")` -> `Some("feature=\"std\"")`
                        let lifted = cond
                            .strip_prefix("not(")
                            .and_then(|s| s.strip_suffix(')'))
                            .map(str::to_string);
                        conditional_no_std_cfg = Some(lifted);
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
                let has_cfg_test = attrs.iter().any(|a| a == "#[cfg(test)]");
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

/// Computes `NodeEffectiveContext` at `main_node` inside the main file's syntax tree.
pub fn compute_node_effective_context(
    main_node: &SyntaxNode,
    file_ctx: &FileContext,
) -> NodeEffectiveContext {
    let mut cfg_guarded = false;
    let mut under_cfg_test = false;
    let mut matched_std_cfg = false;
    let mut ceiling: Option<RustMinorVersion> = None;

    let expected_std_cfg = match &file_ctx.env_tier {
        EnvTier::ConditionalNoStd { std_cfg, .. } => std_cfg.as_deref(),
        _ => None,
    };

    for anc in main_node.ancestors() {
        for attr in anc.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
            let compact = compact_attr_tokens(&attr);
            // Check `#[cfg(...)]`
            if let Some(inner) = compact
                .strip_prefix("#[cfg(")
                .or_else(|| compact.strip_prefix("#![cfg("))
                .and_then(|s| s.strip_suffix(")]"))
            {
                if inner != "all()" {
                    cfg_guarded = true;
                }
                if inner == "test" {
                    under_cfg_test = true;
                }
                if let Some(std_pred) = expected_std_cfg
                    && inner == std_pred
                {
                    matched_std_cfg = true;
                }
            } else if compact.starts_with("#[rustversion::")
                || compact.starts_with("#![rustversion::")
            {
                cfg_guarded = true;
                if let Some(cap) = parse_rustversion_ceiling(&compact) {
                    ceiling = Some(ceiling.map_or(cap, |prev| prev.min(cap)));
                }
            } else if compact.starts_with("#[cfg_attr(") || compact.starts_with("#![cfg_attr(") {
                // `cfg_attr` itself doesn't guard the item unless it expands to `cfg`,
                // which we conservatively note if `cfg(` appears after the first comma.
                if let Some(inner) = compact
                    .strip_prefix("#[cfg_attr(")
                    .or_else(|| compact.strip_prefix("#![cfg_attr("))
                    .and_then(|s| s.strip_suffix(")]"))
                    && let Some((_pred, rest)) = split_top_level_comma_once(inner)
                    && rest.starts_with("cfg(")
                {
                    cfg_guarded = true;
                }
            }
        }
    }

    let effective_msrv = match ceiling {
        Some(cap) => file_ctx.msrv.min(cap),
        None => file_ctx.msrv,
    };

    let effective_env_tier = match &file_ctx.env_tier {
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
    };

    let (semver_position, in_opaque_pub_body) =
        classify_semver_position(main_node, file_ctx.is_published_api_target, under_cfg_test);

    NodeEffectiveContext {
        cfg_guarded,
        under_cfg_test,
        effective_msrv,
        effective_env_tier,
        semver_position,
        in_opaque_pub_body,
    }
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

/// Classifies `main_node` into `Body`, `InternalItem`, or `PublicSurface` (`design.md §4.6`, `Р2-4`).
pub fn classify_semver_position(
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
pub fn is_unrestricted_pub(node: &SyntaxNode) -> bool {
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

/// Evaluates whether `node` is inside a `const`-evaluated context (`design.md §4.6`, `T02`):
/// `const fn`, `const`, `static`, `const {}`, `[T; N]` (`ARRAY_TYPE`), `[v; N]` (`ARRAY_EXPR` length),
/// const pattern, enum discriminant (`VARIANT`), `CONST_ARG`, or `CONST_PARAM` default.
/// Returns `None` (`Unknown`) when the tree ends before `SOURCE_FILE` (e.g. inside a macro fragment)
/// without hitting a decisive ancestor.
pub fn check_in_const(node: &SyntaxNode) -> Option<bool> {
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

/// Checks whether `node` is inside an `unsafe { ... }` block or `unsafe fn`.
pub fn check_in_unsafe(node: &SyntaxNode) -> Option<bool> {
    for anc in node.ancestors() {
        let has_unsafe = anc
            .children_with_tokens()
            .any(|e| e.kind() == SyntaxKind::UNSAFE_KW);
        match anc.kind() {
            SyntaxKind::BLOCK_EXPR if has_unsafe => return Some(true),
            SyntaxKind::FN => return Some(has_unsafe),
            SyntaxKind::CLOSURE_EXPR => return Some(false),
            SyntaxKind::SOURCE_FILE => return Some(false),
            _ => {}
        }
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

fn split_top_level_comma_once(s: &str) -> Option<(&str, &str)> {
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
pub fn normalize_clippy_lint_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let bare = trimmed.strip_prefix("clippy::").unwrap_or(trimmed);
    format!("clippy::{}", bare.replace('-', "_"))
}

/// Updates `allowed` according to an outer/inner Rust lint attribute (`#[allow(...)]`, `#![expect(...)]`,
/// `#[warn(...)]`, `#[deny(...)]`, `#[forbid(...)]`), ignoring `reason = "..."` arguments.
pub fn apply_lint_attr_to_allowed_clippy(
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
}
