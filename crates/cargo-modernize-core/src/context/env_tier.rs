//! Three-level `core` / `alloc` / `std` availability model and crate-root tier detection.

use super::TargetKind;
use super::attrs::{
    attr_enables_cfg_test, attr_head_tokens, compact_attr_tokens, split_top_level_comma_once,
    split_top_level_commas, top_level_cfg_conjuncts,
};
use crate::inventory::CrateTier;
use crate::syntax_adapter::{SyntaxKind, SyntaxNode, strip_raw_ident};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Parsed predicate governing when `std` is enabled on a `#![cfg_attr(..., no_std)]` crate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum StdCfg {
    Feature(String),
    Test,
    Other(String),
}

impl StdCfg {
    pub(crate) fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed == "test" {
            Self::Test
        } else if let Some(feat) = trimmed
            .strip_prefix("feature=\"")
            .and_then(|s| s.strip_suffix('"'))
        {
            Self::Feature(feat.to_string())
        } else {
            Self::Other(trimmed.to_string())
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
    /// Returns the typed `StdCfg` predicate for `EnvTier::ConditionalNoStd` when recognized.
    pub(crate) fn std_cfg_typed(&self) -> Option<StdCfg> {
        match self {
            Self::ConditionalNoStd {
                std_cfg: Some(raw), ..
            } => Some(StdCfg::parse(raw)),
            _ => None,
        }
    }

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
                if let Some((true, head_tok, mut toks)) = attr_head_tokens(&child) {
                    let head = strip_raw_ident(head_tok.text());
                    if head == "no_std"
                        || (head == "cfg_attr"
                            && toks.next().is_some_and(|t| t.kind() == SyntaxKind::L_PAREN))
                    {
                        let compact = compact_attr_tokens(&child);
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
            }
            SyntaxKind::EXTERN_CRATE => {
                let Some(name_tok) = child
                    .children()
                    .find(|c| c.kind() == SyntaxKind::NAME_REF)
                    .and_then(|n| n.first_token())
                else {
                    continue;
                };
                let name = strip_raw_ident(name_tok.text());
                if !matches!(name, "alloc" | "std") {
                    continue;
                }
                let mut has_cfg = false;
                let mut has_cfg_test = false;
                for attr in child.children().filter(|c| c.kind() == SyntaxKind::ATTR) {
                    if let Some((false, head_tok, mut toks)) = attr_head_tokens(&attr)
                        && toks.next().is_some_and(|t| t.kind() == SyntaxKind::L_PAREN)
                    {
                        match strip_raw_ident(head_tok.text()) {
                            "cfg" => {
                                has_cfg = true;
                                if name == "std" && !has_cfg_test && attr_enables_cfg_test(&attr) {
                                    has_cfg_test = true;
                                }
                            }
                            "cfg_attr" => {
                                has_cfg = true;
                            }
                            _ => {}
                        }
                    }
                }
                match name {
                    "alloc" if !has_cfg => unconditional_alloc = true,
                    "std" if !has_cfg || has_cfg_test => cfg_test_extern_std = true,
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

/// Computes the transitive set of Cargo `[features]` that imply the feature named in `env_tier`'s
/// `ConditionalNoStd { std_cfg: Some("feature=\"<name>\"") }` (e.g. `preserve_order = ["std"]`).
pub(crate) fn compute_std_implying_features(
    features: &BTreeMap<String, Vec<String>>,
    env_tier: &EnvTier,
) -> BTreeSet<String> {
    let mut implying = BTreeSet::new();
    let Some(StdCfg::Feature(root_feat)) = env_tier.std_cfg_typed() else {
        return implying;
    };
    implying.insert(root_feat);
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

pub(super) fn conj_implies_std_cfg(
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
