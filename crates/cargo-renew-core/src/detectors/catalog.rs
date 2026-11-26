//! Catalog-owned structural AST detectors (`design.md §4.3`, `Р3-5`, `Р4`).
//!
//! Only rules whose structural pattern genuinely goes beyond finite-template `[[form]]`s
//! (unbounded arity, control-flow/CFG dominance, custom `TOKEN_TREE` micro-grammars, or
//! cross-item correlation) may register a `DetectorSpec` in `CATALOG_DETECTORS`.

#![forbid(unsafe_code)]

use super::DetectorSpec;

pub const CATALOG_DETECTORS: &[DetectorSpec] = &[];
