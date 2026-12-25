# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2026-12-25

### Fixed

- **Rust `1.101` catalog & rule accuracy (`catalog/entries/1.101.toml`, `rules/`)**:
  - Updated `cargo-trim-paths` guidance to document only the stabilized Cargo `1.101` scopes (`"none"`, `"object"`, `"all"`) and refined `optimize-attribute` guidance to reflect `#[unsafe(naked)]` incompatibility for all `#[optimize(...)]` forms plus `#[optimize(none)]` MIR/`#[inline]` behavior.
  - Hardened `cstr-display` / `os-str-display` receiver analysis (`rules/str_bytes.rs`): added deref (`*c`), `Option`/`Result` unwrapping (`if let`, `let ... else`, `.unwrap()`, `.expect()`, `.as_deref()`, `.unwrap_or(...)`), and `for` loop element recognition, plus order-independent value-namespace `use`/`fn` shadowing checks for file-level `const`/`static` `CStr` items (ignoring module-only `use ...::{self}`).
  - Hardened `from-utf8-lossy-owned` `self` receiver checks (`rules/str_bytes.rs`, `scope/lexical.rs`, `rules/ctx.rs`): rejects trait default methods, inherent non-`Vec<u8>` impls, borrowed/parenthesized `impl` targets, and shadowed `Vec` paths via cross-host `ScopeTrail` resolution (`resolves_to_in_trail`).
  - Hardened `vec-try-remove`, `slice-split-once`, `sync-view`, and `debug-builder-with` (`rules/{collections,shared,mem_sync_ffi,str_bytes}.rs`, `syntax_adapter/`): switched `vec-try-remove` to a positive place/integer-index allowlist, hardened `pred_captures_receiver_ident` and `is_option_variant_path`/`is_result_variant_path` against shadowed `core`/`std` paths and uppercase/qualified receivers, unified `SYNC_WRAPPER_CTOR_NAMES` across green prefiltering and dispatch, and ordered `debug-builder-with` path resolution before local-shadowing `why` rejection.
- **Lexical scope, parent-slot legality, borrow-liveness, and `xtask` hardening**:
  - Fixed `scope/mod.rs` + `scope/lexical.rs` so module-only `use ...::{self}` imports do not act as value-namespace barriers, and unified `use_tree_binds_*` helpers across lexical shadowing and import tracking.
  - Fixed `engine/eval.rs` + `sugg.rs` parent-slot validation to locate the outermost replaced expression node (catching `box-into-non-null`'s enclosing `unsafe {}` block in comma-less match arms), exclude `async {}`/`gen {}` from comma-optional blocks, and share `is_else_if_branch`/`is_commaless_non_final_match_arm` with diagnostic-only rule emissions.
  - Hardened `preds/liveness.rs` move safety across preceding `match` arm guards, `loop`/`..` RAII guards, side-effect stores (`=`, compound assignments `+=`, deref/field/index projections, non-place receivers, `&mut`/plain/composite call arguments, local closures), fail-closed scoped outer-state tracking, qualified std macro scanning (`format_args!`, `matches!` guards, named format args), and a unified fail-closed non-borrowing method allowlist.
  - Removed the hardcoded `1.101` fallback in `xtask/src/git_repo.rs` (threading `inventory.max_rust_version` from `stress_ui.rs`) and avoided `rustc`/`TempDir` setup under `cargo xtask check-catalog --no-compile`.

## [0.4.0] - 2026-12-25

### Added

- **Rust `1.101` release inventory, triage, and modernization catalog (`#7`)**:
  - Extracted the Rust `1.101.0` stabilization inventory (`catalog/inventory/1.101.toml`, bringing total triaged upstream stabilizations to `1,905` across Rust `1.64–1.101`), updated `catalog/triage.toml` and `catalog/reexports.toml`, and synced plugin/marketplace metadata to `158` curated entries (`83` Rust AST rules, `6` manifest rules, `2` text rules, `67` `C4` guidelines).
  - Added 5 new Rust `1.101` CST rules with paired compilable fixtures:
    - `sync-view` (`C1`, `mem_sync_ffi.rs`) — replaces `sync_wrapper::SyncWrapper<T>` (`::new`, `::from_mut`, `::from_pin_mut`, `::from`, `::default`, and type paths via green-gated `KindGate::PathExpr` / `KindGate::PathType`) with `core::sync::SyncView<T>` (and advises on `&mut`-only `Mutex<T>` in `explain`).
    - `cstr-display` (`C3`, `str_bytes.rs`) — `CStr::display()` in formatting macros instead of `.to_string_lossy()`, plus `os-str-display` disambiguation for `CStr`/`CString` receiver shapes at MSRV `1.87–1.100`.
    - `debug-builder-with` (`C3`, `str_bytes.rs`) — `DebugStruct::field_with` / `DebugList::entry_with` / `DebugSet::entry_with` / `DebugMap::{key,value}_with` replacing `&fmt::from_fn(...)`, with cross-item local-value shadowing checks and drop-order behavior notes.
    - `vec-try-remove` (`C3`, `collections.rs`) — `Vec::try_remove(idx)` replacing `if idx < v.len() { Some(v.remove(idx)) } else { None }` (with symmetric multiline receiver reindentation and index/receiver purity guards).
    - `slice-split-once` (`C3`, `collections.rs`) — `slice::split_once` / `slice::rsplit_once` replacing `iter().position()` / `rposition()` + manual slicing `(&s[..i], &s[i + 1..])`, guarding against predicates mutating/capturing receivers and parenthesized patterns.
  - Added 8 new Rust `1.101` `C4` guidelines (`catalog/entries/1.101.toml`): `cargo-trim-paths`, `optimize-attribute`, `string-into-chars`, `ptr-try-cast-aligned`, `nonzero-ref-array-conversions`, `ptr-cast-slice`, `uint-funnel-shift`, and `cargo-default-profile`.

### Fixed

- **Engine, lexical scope, parent-slot legality, and borrow-liveness hardening**:
  - Unified `UseTree` binding extraction (`scope::visit_use_tree`), lexical ancestor walking (`scope::lexical::walk_lexical_ancestors` separating `WalkMode::ValueCapture` vs `WalkMode::NameShadowing`), and condition conjunct traversal (`for_each_cond_conjunct`).
  - Centralized parent-slot legality checks (`else if` and comma-less non-final `MATCH_ARM`) in `engine/eval.rs::evaluate_emission` before macro-splice validation, and removed redundant per-rule `in_const` / control-flow checks.
  - Hardened cross-host move liveness and scoped borrow-alias / RAII-guard tracking (`preds/liveness.rs`, `rules/str_bytes.rs`, `rules/io_fs_path.rs`): unified `is_safe_to_move_across_hosts` with accurate `intermediate_host_offsets`, typed `RaiiBorrowGuard` (`Named` / `Unaddressed`) with reference-extended temporary and place-projection/cast peeling, post-order `ScopedAliasEnv` traversal across nested blocks/branches/loops/match arms/closures/`async` blocks (keeping `const {}` as the capture barrier), fail-closed `self_receiver_is_owned_self`, and Unicode `$` format-count parsing.
- **Catalog, `xtask`, and release-workflow verification**:
  - Replaced nightly `pointer::is_aligned_to` (`E0658`) in `ptr-try-cast-aligned` examples with stable `cast::<T>()` + `is_aligned()`, corrected `loongarch64` `lsx_*`/`lasx_*` triage notes, and aligned `cargo-default-profile`, `slice-split-once`, `cstr-display`, `sync-view`, and `debug-builder-with` catalog guidance.
  - Hardened `xtask check-catalog` toolchain selection to verify `rustc --version >= min_ver`, derived `stress-ui` default `--ref` from the catalog's max release inventory, and extended `.github/workflows/release.yml` `verify-tag` to assert `plugin.json` and `.claude-plugin/plugin.json` versions match `Cargo.toml`.

## [0.3.7] - 2026-12-14

### Performance

- **Discovery, VCS, manifest walking, and `--fix` startup**:
  - `ClaimingEdgeIndex` (`scan_scope/mod_tree.rs`): eliminates `O(F × E)` repeated canonicalization during `--diff` and positional-path scans.
  - Batched VCS & manifest discovery (`vcs/diff_parse.rs`, `vcs/runner.rs`, `workspace/static_manifest.rs`, `workspace/toolchain.rs`): batches `ChangedLines` parsing, executes `--no-optional-locks` Git commands in parallel, discovers nested packages directly from `Cargo.toml`, and reads `#![clippy::msrv]` via a bounded 8 KiB preamble peek.
  - `--fix` fast path (`crates/cargo-modernize/src/fix.rs`): runs the clean-tree guard before scanning and switches multi-edit file assembly to an `O(N)` forward pass.
- **Memory footprint, worker scheduling, and post-scan filtering**:
  - `ScannedFileRules` bitset, indexed `apply_keeps`, and hoisted `CanonicalRoot` (`scan_scope/mod.rs`, `filters.rs`, `config.rs`): reduces peak RSS by ~29 MiB on 3,000-file baselined workspaces and avoids repeated path canonicalization.
  - Worker pool & cache lifetimes (`scan_scope/runner.rs`, `scope_cache.rs`): safely clamps `RAYON_NUM_THREADS`, adds a `LazyWorkerPool` small-batch floor, and drops workspace-lifetime caches early once scanning finishes.
- **AST/CST dispatch, context evaluation, and scope memoization**:
  - Zero-allocation `is_under_cfg_test` / lazy `LazyCfgTest` & attribute-head prefiltering (`context/mod.rs`, `context/attrs.rs`, `engine/coord.rs`, `scope/resolve.rs`): skips eager attribute/context construction on non-matching nodes.
  - Single-pass `analyze_stmt_list` & per-file `BlockScopeCache` (`scope/resolve.rs`): memoizes enclosing block scopes per file.
  - Wildcard-free green CST dispatch, green-only lazy `LocalEnumDebugIndex` / `collect_static_names_green`, `ExternalAliasSummary` cross-module alias tracking, and S8 guard reordering (`syntax_adapter/green_view.rs`, `engine/mod.rs`, `scope/mod.rs`, `rules/`): cuts inner-loop CST traversal overhead while preserving cross-module alias recall.

### Changed

- **Internal crate modularization and strict no-panic lint ratchet (`P1`–`P12`, `#4`)**:
  - Decomposed `cargo-modernize-core`, `cargo-modernize`, `cargo-modernize-catalog`, and `xtask` (`syntax_adapter`, `engine`, `scope`, `preds`, `scan_scope`, `workspace`, `rules`, `report`, and shared atomic file writer) around declarative `DispatchHints` / green-CST dispatch, typed `#![no_std]` catalog APIs, and parse-don't-validate CLI boundaries.
  - Enforced strict no-panic Clippy lints (`unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo`, `unimplemented`) on all libraries and binaries and eliminated subprocess polling latency.

### Fixed

- **Rule, CLI, `why`, and alias-prescan hardening**:
  - Hardened `iter-repeat-n` import handling, format-string and `cfg_attr` edge cases, CLI error/precedence handling, and `why` reporting (`664764d`).
  - Fixed cross-module and `extern crate` `pub type` alias detection (including balanced-attribute skipping in the leaf alias prescan) and aligned macro-wrapped `why` prefilter parity.

## [0.3.6] - 2026-12-06

### Fixed

- **Soundness fixes for `MachineApplicable` (`--fix`) root qualification, Edition 2015, and multi-package shared files**:
  - Glob & opaque-macro root-crate shadowing (`sugg.rs`, `engine/eval.rs`, `scope/resolve.rs`): checks `local_globs`, `bare_local_globs`, `has_glob_super`, `has_glob_other`, and opaque item/block sibling macros in `qualify_root_mod` and `is_macro_root_unshadowed*`, emitting leading `::` (e.g. `::core::ffi`, `::std::hash`) when glob shadowing is possible (preventing silent C ABI type corruption when a glob exports a custom `core::ffi::c_int`) and downgrading glob-shadowed `std::vec!` macro arguments from `MachineApplicable`.
  - `#![no_implicit_prelude]` / `#[no_implicit_prelude]` qualification (`context.rs`, `sugg.rs`, `engine/eval.rs`): propagates `no_implicit_prelude` into `NodeEffectiveContext` so `qualify_root_mod` emits leading `::` (`::core::ffi`, `::std::hash`, `::std::fs`, `::std::task::ready`) whenever the extern prelude is disabled without an explicit root-crate import.
  - Edition 2015 `::` crate-root resolution (`scope/resolve.rs`, `rules/mem_sync_ffi.rs`, `rules/collections.rs`, `sugg.rs`): routes leading-`::` paths in `core-ffi-c-types` and `std-hash-exports` through edition-aware `ctx.resolves_to`, resolving `::...` from the crate root in Edition 2015 so `#![no_std]` crates defining `pub mod std` at crate root are never rewritten to `core::ffi`.
  - Shared-file MSRV/edition/env intersection under `-p <pkg>` & restricted scans (`scan_scope/mod.rs`, `scan_scope/discovery.rs`): intersects target constraints (`MSRV`, `edition`, `env_tier`, `file_manifests`) across every workspace package attaching a scanned file (e.g. `[lib] path = "../shared.rs"` or cross-crate `#[path]`) even when `-p <pkg>`, `--diff`, or positional `<paths>` narrow reporting to a single crate.
- **`MachineApplicable` precision, strict builds (`-D warnings`), and CI safety**:
  - Statement-position semicolons (`rules/control_flow.rs`): appends trailing `;` (`ReplacementKind::Stmts`) when replacing a semicolonless statement-position `match` in `task-ready` Form 1 and `const-option-unwrap`.
  - `build-script-cargo-directives` (`rules/syntax_macros.rs`): rejects bare `println!`/`writeln!` shadowed by inline `#[macro_use] mod`, and downgrades to `MaybeIncorrect` when external `#[macro_use]`, globs, opaque macros, `#[no_implicit_prelude]`, or out-of-line build-script submodules prevent proving stdlib macro identity (and checks `Tri::Yes` on qualified `std::println!`/`std::writeln!`).
  - Edition 2024 compatibility `#[expect(...)]` guards (`context.rs`, `rules/syntax_macros.rs`): tracks `#[expect(unsafe_attr_outside_unsafe)]`, `#[expect(missing_unsafe_on_extern)]`, and crate-level `#![expect(rust_2024_compatibility)]` to downgrade `unsafe-attributes` and `unsafe-extern` to `MaybeIncorrect`.
  - Unused-import liveness (`rules/mod.rs`): skips nested `MODULE` subtrees (e.g. `#[cfg(test)] mod tests`) and conditionally compiled `#[cfg(...)]`/`#[rustversion::...]` items below `scope_root` in `import_may_become_unused_in_scope` so non-test builds never hit `unused_imports` under `-D warnings`.
  - Constant `cfg`/`cfg_attr` predicates (`context.rs`): recognizes `true`/`false`/`all()`/`any()`/`not(...)` so `#[cfg_attr(false, allow(clippy::...))]`, `#[cfg_attr(any(), allow(...))]`, and conditional `#[cfg_attr(feature = "...", allow(...))]` no longer falsely suppress findings.
  - `--diff -` hunk validation (`vcs.rs`): rejects malformed `@@ ` hunk headers with `ModernizeError::Vcs` (`exit 2`) instead of silently reporting 0 findings.
  - Caught worker panic CI visibility (`crates/cargo-modernize/src/report.rs`, `main.rs`): emits GitHub Actions `::error` annotations for `stats.panicked_locations` in `--format github` and exits `2` under `--check` whenever a worker panic occurred.
- **Additional rule precision and CLI fixes**:
  - `slice-as-array` (`rules/collections.rs`): extracts array const length directly from `ast::ArrayType::const_arg()` instead of stripping whitespace from the callee text (preserving string literals like `{"a b".len()}`).
  - `from-utf8-lossy-owned` (`preds.rs`, `syntax_adapter.rs`): rejects moves inside `OR_PAT` match guards (`Some(A | B) if ...`) and detects whitespace-padded and width/precision inline format captures (`"{buf :?}"`, `"{:buf$}"`).
  - `cargo-workspace-dep-inherit` (`manifest_rules.rs`): downgrades from `MachineApplicable` to `MaybeIncorrect` when rewriting a dependency inline table would strip inline `#` comments inside multiline `features = [...]`.
  - `why` (`explain/why.rs`) & CLI precedence (`config.rs`, `cli.rs`): reports explicit `<file:line:col>` column misses accurately instead of silently returning another column on the same line, honors `--disable X` alongside `--rule X`, and clarifies `--verify` rollback scope in `--help`.

## [0.3.5] - 2026-12-06

### Fixed

- **Soundness fixes for `MachineApplicable` (`--fix`) Rust AST and manifest rules**:
  - `build-script-cargo-directives` (`syntax_macros.rs`): adds `"rustc-link-arg-cdylib"` to `CARGO_177_BUILD_INSTRUCTIONS`, preventing `cargo:rustc-link-arg-cdylib=...` in crates with `[package].links` from being silently rewritten to `cargo::metadata=rustc-link-arg-cdylib=...`.
  - Nested macro provenance (`engine/eval.rs`, `sugg.rs`): verifies that the outermost host `MACRO_CALL` and every intermediate enclosing `MACRO_CALL` are qualified, allowlisted, and unshadowed (including fragment-local shadowing) so a shadowed outer macro (`use shadow as core; core::assert_eq!(std::vec![...])`) can never be upgraded to `MachineApplicable` by a qualified inner macro.
  - `cargo-workspace-dep-inherit` (`workspace/static_manifest.rs`, `manifest_rules.rs`): treats `registry-index` alongside `path`/`git`/`registry` as a custom dependency source on both `[workspace.dependencies]` and member inline tables so `--fix` never silently switches dependency registries.
  - `task-ready` (`control_flow.rs`): downgrades `Poll::Ready(()) => {}` (`EmptyReadyPat::Unit`) to `MaybeIncorrect` because replacing it with `ready!(...);` drops the `()` type-inference constraint (`E0277` on generic `Poll<T>`) and moves the payload out of `Poll<&mut ()>` (`E0382`); also corrects the `Poll::Ready(_)` wildcard check note so it no longer suggests `let _ = ready!(...)` as move-free.
  - `cargo-workspace-pkg-inherit` (`manifest_rules.rs`): stops suggesting `readme.workspace = true` for `readme = false`, which Cargo rejects with `` `workspace.package.readme` was not defined ``.
  - `cargo-redundant-resolver-v2` / `v3` (`manifest_rules.rs`): preserves an empty `[workspace]` table when removing a sole dotted `workspace.resolver = "2"` / `"3"` declaration (keeping nested standalone crate isolation intact), and skips rewriting if inserting `[workspace]` would alter top-level dotted key scoping.
  - Out-of-line `#![no_implicit_prelude]` inheritance (`context.rs`, `scope/resolve.rs`): propagates `#![no_implicit_prelude]` and `#[no_implicit_prelude]` across crate roots, `mod` attributes, and external parent module scopes so `--enable size-of-prelude` / `--enable future-prelude` never break out-of-line submodules (`E0425` / `E0599`).
  - Host-AST `unsafe` and unused-import guards (`rules/mod.rs`, `str_bytes.rs`, `mem_sync_ffi.rs`, `num_time.rs`): checks enclosing `unsafe` blocks/functions across macro fragment hosts (`ctx.is_inside_enclosing_unsafe`) in `c-str-literals` and `box-into-non-null` (avoiding `unused_unsafe` under `-D warnings`), and registers `.removes_import(...)` in `nonzero-min-max` (for bare primitive imports like `use core::primitive::u32`) and `c-str-literals` Form B (`cstr!`).
  - `std-is-terminal` (`catalog/entries/1.64-1.87.toml`): downgraded from `MachineApplicable` (`behavior = "none"`) to `MaybeIncorrect` (`confidence = "check"`, `verified-by = "build"`) with explicit Windows `FILE_TYPE_PIPE` / MSYS pipe-name divergence documented against `atty` 0.2.
- **Verification, `--diff`, control-flow safety, `why`, and catalog accuracy**:
  - `--fix --verify` (`scan_scope/discovery.rs`, `scan_scope/mod.rs`, `crates/cargo-modernize/src/fix.rs`, `main.rs`): tracks every package manifest attached to each scanned file (including standalone crates pulling in a shared file via `#[path = "..."]`) so `--verify` compiles every consumer crate, and honors `CARGO_MODERNIZE_CARGO_BIN` + `RUSTUP_AUTO_INSTALL=0` consistently with discovery.
  - `--diff A..HEAD` / `A...HEAD` (`vcs.rs`): rejects commit-to-`HEAD` ranges when any file in the diff also has uncommitted staged/unstaged working-tree edits relative to `HEAD` (preventing line-number drift against files on disk) while allowing unrelated dirty files.
  - `subtree_has_escaping_control_flow` (`engine/eval.rs`): detects unknown nested macro invocations inside allowlisted macro token trees (e.g. `format!("{}", bail_early!())`) so closure-lifting rules never silently redirect `return`/`?` into a closure.
  - `why` (`explain/why.rs`): propagates workspace discovery errors when `--manifest-path` is explicitly provided instead of silently falling back to standalone mode, and enforces the `MAX_FILE_BYTES` (2 MiB) bounded file read limit.
  - `path-with-added-extension` (`catalog/entries/1.88-1.100.toml`): corrected `check`, `keep-when`, and `[entry.behavior]` for trailing-separator stripping (`"/dir/"` -> `"/dir.gz"`) and separator-containing extension panics.

## [0.3.4] - 2026-12-06

### Fixed

- **Soundness fixes for `MachineApplicable` (`--fix`) rules**:
  - `raw-ref-op` (`mem_sync_ffi.rs`): checks typed receiver/callee expressions (`MethodCallExpr::receiver`, `FieldExpr::expr`, `IndexExpr::base`, `CallExpr::expr`) instead of `first_child()`, preventing dropped parentheses when an outer expression carries an attribute (e.g. `#[allow(unused)] core::ptr::addr_of!(*x).cast::<u8>()` -> `E0599` or silent null-pointer miscompilation on `x: &*const u32`).
  - `task-ready` (`control_flow.rs`): resolves both the `Poll::Pending` pattern and the `return` value path to `core::task::Poll::Pending` across all 3 forms, preventing silent runtime corruption when a local `const Pending` shadows the returned value.
  - `non-null-from-ref` (`mem_sync_ffi.rs`, `catalog/entries/1.88-1.100.toml`): downgraded from `MachineApplicable` to `MaybeIncorrect` (`confidence = "check"`, `verified-by = "build"`) because safe user crates may implement `From<&Local> for NonNull<Other>` under orphan rules.
  - `nonzero-min-max` & `nonzero-const-block` (`preds.rs`): checks 16-bit (`u16`/`i16`) portability in `portable_ptr_width` in addition to 32/64-bit widths so non-portable `usize`/`isize` expressions never corrupt values on 16-bit targets (e.g. `msp430-none-elf`).
- **Security hardening, module discovery termination, and filesystem boundaries**:
  - `scan_scope/discovery.rs`: tracks ancestor chains, deduplicates inherited attributes, and bounds discovery depth/variants in both full-scan BFS and upward `attach_file_bottom_up` so self-looping `#[cfg(...)] #[path = "..."]` modules terminate cleanly instead of hanging indefinitely.
  - `scan_scope/discovery.rs`: enforces canonical `workspace_root` containment during module discovery and target-root planning, preventing read-only scans from leaking source lines of external files referenced via `#[path = "/outside/..."]` or symlinks (emitting a clear warning instead).
  - `workspace/static_manifest.rs`: switches `expand_member_globs_walk` to `entry.file_type().is_dir()` (`lstat`) with a depth cap so symlinked directory cycles under `members = ["crates/*"]` cannot trigger exponential traversal.
  - `config.rs` (`--write-keep`): validates canonical containment under the workspace root before writing `.cargo-modernize.toml` and writes atomically via `create_new` temp file + rename.
- **CLI correctness, rule precision, and move liveness**:
  - `scan_scope/runner.rs`: ignores backtick-quoted/string-quoted mentions of `@generated` / `DO NOT EDIT` and non-comment code lines so hand-written files documenting generated-file detection are no longer skipped.
  - `crates/cargo-modernize/src/main.rs`: rejects positional `[PATH]` arguments outside the discovered `workspace_root` (`exit 2` with `--manifest-path` hint), surfaces `scan_report.warnings` on stderr during `--fix`, and reports `sites_found` alongside `sites_reported` in JSON / truncated summary lines under `--limit`.
  - `crates/cargo-modernize/src/fix.rs`: `--fix --verify` checks every modified standalone nested crate manifest (`is_workspace_member == false`) in addition to the root workspace so `--verify` never reports green without compiling every edited crate.
  - `workspace/mod.rs`: `guidelines list` returns an error (`exit 2`) when an explicitly passed `--manifest-path` or `-p <pkg>` cannot be resolved instead of silently widening to all 145 rules.
  - `vcs.rs`: emits a non-fatal warning when `jj diff` falls back to `--ignore-working-copy`.
  - `preds.rs` (`is_safe_to_move_after`): extends `expr_may_construct_raii_guard` across method calls, `?`, `.await`, tuples, arrays, blocks, `if`, and `match`; tracks container-stashed borrows inside `let` initializers (`let _ = refs.push(&buf);`); and rejects moves across prior local `macro_rules!` capturing the moved identifier.
  - `io_fs_path.rs` (`std-env-home-dir`, `file-create-new`), `syntax_macros.rs` (`cfg-select`), `option_result.rs`, `collections.rs` (`iter-repeat-n`), `filters.rs` (`--clippy-messages`), and `conflicts.rs`: checks `resolves_crate_root_to_external_dep` on braced `use home::{home_dir};`, relaxes `file-create-new` prefilter for aliased `OpenOptions`, gates `cfg-select` on the `cfg-if` dependency and local shadowing, removes `Path::strip_prefix` ambiguity from `is_known_std_option_expr`, adds unused-import notice to `iter-repeat-n`, skips auxiliary `DiagnosticLevel::Note` spans in `--clippy-messages`, and switches `conflicts.rs` winner selection to `O((n + E) log n)` with a `BinaryHeap`.
- **Catalog, documentation, and benchmark accuracy**:
  - Corrected 6 `C4` catalog passports (`eq-str-for-path`, `num-midpoint`, `duration-from-nanos-u128`, `unsigned-signed-diff`, `substr-range`, `new-zeroed-uninit-alloc`) and both `cell-update` / `local-key-cell-update` passports against upstream `std`/`core`/`alloc` semantics.
  - Clarified non-vendor LOC breakdown (`458` scanned files / `203,487` non-vendor LOC + `837` skipped `vendor/` files) and `//@ no-compile` fixture count in `README.md`, aligned `plugin.json` description with `GuidelinesFilter`, and synced Tables 3a/3b/`run-15` in `benchmarks/agent-eval-2026-11-v021/README.md` with the `75`/`28`/`5` CLI-call audit erratum.

## [0.3.3] - 2026-12-06

### Fixed

- **Soundness fixes for `MachineApplicable` (`--fix`) rules, scope resolution, and manifest editing**:
  - `nonzero-min-max` & `nonzero-const-block`: resolve exact `NonZero*` types (instead of `NonZero*` family wildcards) and verify both generic `NonZero<T>` type arguments and qualified `core::primitive::<prim>::MAX`/`MIN` paths, preventing silent value corruption on renamed signed aliases (`use std::num::NonZeroI8 as NonZeroU8`) or local `mod core` shadowing.
  - Collective file-level `unused_imports` check (`engine/mod.rs` + 8 rules): detects when multiple `MachineApplicable` replacements in the same scope (including inside macro-argument fragments) jointly eliminate every remaining reference to a local `use` import (`CStr`, `OpenOptions`, `ErrorKind`, `Path`, `NonNull`, `Poll`, `IsTerminal`, `addr_of`), downgrading them to `MaybeIncorrect` so unattended `--fix` does not break `#![deny(unused_imports)]`.
  - Macro-fragment local shadowing & opaque block/module macros (`engine/coord.rs`, `scope/resolve.rs`, `sugg.rs`): inspects local blocks, items, inline modules, and generics inside macro arguments before climbing to the host `MACRO_CALL`, and treats opaque sibling statement/item macros (e.g. `def_dur!();`) as potentially shadowing outer bindings.
  - `cargo-redundant-resolver-v2` / `v3` & `cargo-deprecated-underscore-keys` (`manifest_rules.rs`): deletes complete dotted-key lines (`workspace.resolver = "2"`, `package.resolver = "2"`), post-validates every manifest edit by reparsing TOML before emission, and keeps split underscore sections (`[dev_dependencies]` + `[dev_dependencies.bar]`, `[build_dependencies]` + subtables, `[project]` + subtables, `[target.*]`) diagnostic-only so Cargo never silently ignores un-renamed subtables.
  - `unsafe-extern` & `#[expect(unsafe_code)]` (`context.rs`, `workspace/`, `syntax_macros.rs`, `str_bytes.rs`, `mem_sync_ffi.rs`): tracks `forbid`/`deny(unsafe_code)` (attributes and `[lints.rust]`) to downgrade `unsafe-extern` in Edition <= 2021, and tracks `#[expect(unsafe_code)]` / `#[expect(unused_unsafe)]` so `c-str-literals` and `box-into-non-null` do not leave unfulfilled lint expectations.
  - `build-script-cargo-directives`: checks block-local and inline-module `use` / glob shadowing in addition to top-level `file_scope` so custom `println!` imports are never rewritten.
- **Precision, module discovery, `--diff`, move liveness, and `--fix` robustness**:
  - `box-into-non-null`: adds `clippy::unwrap_used` and `clippy::expect_used` (`risk`) to its catalog passport so `#[expect(clippy::unwrap_used)]` downgrades Pattern C cleanly.
  - `engine/eval.rs` (`subtree_has_escaping_control_flow`): keeps enclosing loop context on `FOR_EXPR` iterables and `WHILE_EXPR` conditions so `break` targeting an outer `loop` is never moved into a closure (`E0267`).
  - `if-let-guard`: rejects lifting when any subsequent match arm before the unguarded catch-all carries a guard (preventing fallthrough side effects).
  - `std-future-primitives`: checks external dependency resolution on grouped `use futures::future::{...};` and `use futures::{future::...};` imports.
  - `scan_scope/mod_tree.rs`: preserves default fallback module edges when all `#[path]` attributes are conditional `#[cfg_attr(pred, path = "...")]` and parses compound predicates (`any(windows, miri)`) with balanced parentheses.
  - `vcs.rs`: rejects non-empty unrecognized `--diff -` stdin and historical `--diff A..B` / `A...B` ranges whose right-hand revision does not match checked-out `HEAD` (exit code `2`).
  - `preds.rs` (`is_safe_to_move_after`): tracks field/index place assignments (`h.s = &buf`), free-function `&mut` stashes (`stash(&mut refs, &buf)`), and conditional/block branch stashes (`if cond { slot = Some(&buf); }`).
  - `sugg.rs` (`qualify_root_mod`), `io_fs_path.rs` (`fs-exists`), `syntax_macros.rs` (`unsafe-attributes`), `fix.rs`, and `cli.rs`: recognizes implicit `core` in Edition 2015 `#![no_std]` crates, relaxes `fs-exists` prefilter for cross-file `Path` aliases, preserves trailing `//` comments in `unsafe(...)` attributes, verifies `last_written` before follow-up `--fix` passes, and clarifies `--allow-dirty` / `--verify` scope.
  - `benchmarks/agent-eval-2026-11-v021`: fixes `_CARGO_MODERNIZE_CMD_RE` path-string false matching in `harness/common.py` and documents the telemetry audit erratum (`75` CLI calls, `54/75` `--format compact`, `17/18` `scan`/`diff` runs, and `179/198` vs `193/198` excluding scanner-cleanliness assertions) in `README.md`.

## [0.3.2] - 2026-12-06

### Fixed

- **Soundness fixes for `MachineApplicable` (`--fix`) rules and scope resolution**:
  - `cargo-workspace-dep-inherit`: emits explicit `default-features = true` when inheriting a `[workspace.dependencies]` entry with `default-features = false` into a member inline table that omitted `default-features` (preventing silent feature loss).
  - `cargo-workspace-pkg-inherit`: refuses to treat two failed lexical path normalizations (`None == None`) as matching for `readme` / `license-file`.
  - `box-into-non-null`: downgrades to `MaybeIncorrect` before stripping an enclosing `unsafe { ... }` block unless the inner `Box` expression is provably a local binding that cannot require `unsafe` (`E0133`).
  - `scope/resolve.rs` & `sugg.rs`: stops falling back to `file_scope` for inline `mod` declarations nested inside function bodies, tracks `#![no_implicit_prelude]` / `#[no_implicit_prelude]` across modules, checks local value bindings (`let`/params/patterns) for value-namespace prelude functions, and uses scope-accurate block-level `use` inspection in `is_root_crate_shadowed`.
  - `str-from-utf8`, `std-hash-exports`, `core-ffi-c-types`, `size-of-prelude`, and `future-prelude`: verify the source `std`/`core` path is not locally shadowed and downgrade on `Res::Unknown` instead of emitting `MachineApplicable`.
  - Unqualified macro calls (`vec!`, `assert_eq!`, `assert!`, etc.) no longer earn `MachineApplicable` (and cannot be upgraded by nested qualified macros), preventing silent token-matching corruption when a local `macro_rules!` shadows a stdlib macro name.
- **Strict-build (`-D warnings` / `#![deny(...)]`), `bool-ok-or`, `from-utf8-lossy-owned`, and `--fix` robustness**:
  - `io-error-other`, `task-ready`, `std-is-terminal`, and `c-str-literals`: check `import_may_become_unused` (ignoring non-leading path segments such as `core::task::Poll::Ready`) and remaining enclosing `unsafe` blocks so `--fix` does not break `#![deny(unused_imports, unused_unsafe)]`.
  - `bool-ok-or`: rejects conditions containing temporary borrow/lock guard calls (`.borrow()`, `.lock()`, `.read()`, `.write()`, etc.) whose extended temporary lifetime would cause `RefCell` `BorrowMutError` or `Mutex` deadlock/panic, documents this in `[entry.behavior]`, and restricts eager `ok_or` to literals and known stdlib `Copy` unit values (never arbitrary `Drop` unit structs/variants).
  - `from-utf8-lossy-owned` & `preds.rs`: drops `.to_owned()` (which returns `Cow<'_, str>`, not `String`), tracks container-stashed borrows (`refs.push(&buf)`), and preserves un-dropped RAII borrow guards (`let _hold = Hold(&buf);`).
  - `--fix`: skips follow-up passes when `--clippy-messages` is supplied (avoiding stale byte-span deduplication) or after modifying `Cargo.toml`, checks on-disk contents before rolling back so concurrent external edits are not silently clobbered, and switches `conflicts.rs` pair classification to a sweep-line over sorted start offsets.

## [0.3.1] - 2026-12-04

### Fixed

- **Soundness fixes for pointer, manifest, and default machine-applicable rules**:
  - `ptr-from-ref`: rejects temporaries, unit structs, and constants so `let` temporary lifetime extension is never broken into a dangling pointer; marked `verified-by = "reading"`.
  - `cargo-workspace-dep-inherit`: skips workspace dependencies carrying `path` / `git` / `registry` sources so inheriting never rewrites dependency source.
  - `cargo-workspace-pkg-inherit`: normalizes lexical relative paths before inheriting `license-file` / `readme` so member-local files are not switched to workspace-root paths.
  - Scope resolution: stops bypassing local shadowing for relative `std`/`core`/`alloc` paths and primitive names (`u8`..`isize`, `f32`, `f64`, `bool`, `char`, `str`).
  - Default machine-applicable fixes: downgraded `arc-unwrap-or-clone` (`Clone` trait vs inherent `clone`), guarded `fs-exists` (`AsRef<OsStr>`, `&mut` move, unused `Path` import), stripped solo `unsafe` blocks in `box-into-non-null`, checked unused imports in `std-is-terminal`, and verified `writeln!` stdout target + local macro shadowing in `build-script-cargo-directives`.
- **Move liveness, ownership, evaluation order, and `from-utf8-lossy-owned` safety**:
  - Tightened `is_pure_value_expr` so `bool-ok-or` never evaluates arbitrary `Type::new()` / `Type::default()` or owned local bindings eagerly (emitting `ok_or_else(|| ...)` and warning on `Drop` timing when appropriate).
  - Closed `E0382` (`if let ... else` and `match` guard fallthrough), `E0507` (moving pattern bindings in `match` guards), and `E0505` (live borrow aliases across closures, `async` blocks, transitive `let` chains, assignments, nested `if let`/`while let`/`for`/`match` patterns, and slice-borrowing methods) in `is_safe_to_move_after`.
  - Unified borrowed-binding detection across bare bindings and struct-field roots in `from-utf8-lossy-owned`, rejecting `ref` patterns, `for` over `&vecs`/`.iter()`/`&[T]` parameters, and `if let`/`match` over `&Option<T>` parameters without falsely rejecting unrelated sibling `ref` bindings.
  - Fixed whitespace string-literal matching (`" "`) in `map-or-default`, rejected extra leaked bindings in `let-else`, and warned on skipped TLS initialization in `local-key-cell-methods`, early reader `Drop` in `io-read-to-string`, and `&T` → `&mut T` dispatch in `option-take-if` / `vec-pop-if` / `vec-deque-pop-if`.
- **Rule precision, context, rollback, and engine correctness**:
  - `if-let-guard`: rejects mutable borrows, mutating methods, and assignments (`E0596` / `E0594`) on pattern bindings in lifted `if let` conditions.
  - `duration-units`: preserves self-documenting multi-day/year leading factors (`Duration::from_hours(10 * 365 * 24)`, `Duration::from_hours(14 * 24)`) and avoids folding `7 * 86_400` or `3600 * 24 * 7` into opaque hour totals.
  - `os-str-display`: rejects width/alignment/precision format specifiers (where `Wtf8::fmt` / chunked display differs from `to_string_lossy()`).
  - `floor-char-boundary` requires a place receiver; `iter-repeat-n` resolves constructors; conditional `cfg_attr(..., rustversion::since(...))` no longer raises the MSRV floor.
  - Fixed `--fix` partial-write rollback and restoration error reporting, replaced greedy conflict suppression with a dominance kernel in `conflicts.rs`, reset per-file overlap tracking in `compute_rustfix_deferred_indices`, emitted accurate `Manifest`/`Text` origins in JSON output, and preserved per-member `(MSRV, edition)` pairs in `guidelines list`.
- **Catalog metadata & benchmark harness accuracy**:
  - Updated catalog passports for `map-or-default` (`E0282`/`E0277` inference & deref-coercion anchors), `floor-char-boundary` (`O(1)` vs `O(i - len)` clamping for `i > s.len()`), `bool-ok-or`, `if-let-guard`, `strip-circumfix`, `iter-chain-fn`, `hash-extract-if`, and `new-zeroed-uninit-alloc`, plus corrected the `syntax_adapter.rs` parser doc-comment.
  - Hardened `benchmarks/agent-eval-2026-11-v021` harness scripts (`merge_blind.py`, Task 05/06 graders, and `vendor/` LOC breakdown in `engine_bench.py`) while keeping historical `results.json` and `engine_bench.json` untouched.

## [0.3.0] - 2026-12-02

### Added

- **5 new and upgraded executable `rust-ast` rules** (expanding the catalog from `141` → `145` entries: `86` executable [`78` Rust CST (`38` `C1` + `40` `C3`) + `6` manifest + `2` text] + `59` `C4` guidelines):
  - `std-env-home-dir` (`1.87`, `C1`, `MaybeIncorrect`): replaces `home::home_dir()` / `use home::home_dir;` with `std::env::home_dir()` (skipping `home::cargo_home`, `rustup_home`, `home::env::*`, and the `home` crate itself) and flags stale single-call `#[allow(deprecated)]` / `#![allow(deprecated)]` around `std::env::home_dir()`.
  - `std-fs-set-times` (upgraded `C4` → `C1` advisory, `1.75` / `1.99`, dep-gated on `filetime`): flags `filetime::set_file_handle_times` at MSRV `1.75+` (`File::set_times`) and path/symlink setters (`set_file_times`, `set_file_mtime`, `set_file_atime`, `set_symlink_file_times`) at MSRV `1.99+` (`std::fs::set_times` / `set_times_nofollow`), while ignoring `filetime::FileTime` value helpers.
  - `pathbuf-into-string` (`1.98`, `C3`, `MaybeIncorrect`): simplifies `p.into_os_string().into_string()` → `p.into_string()` when the outer combinator discards `Err(OsString)` (`.ok()`, `.unwrap()`, `.expect(...)`, `.is_ok()`, `.is_err()`, `.unwrap_or(...)`, `.unwrap_or_else(|_| ...)`, `.map_err(|_| ...)`) and folds `.map_err(PathBuf::from)` completely while staying silent whenever `Err(OsString)` is observed.
  - `io-error-kind-more` (`1.83` / `1.85`, `C3`, `MaybeIncorrect`, dep-gated on `libc`): replaces strict 1-to-1 Unix `err.raw_os_error() == Some(libc::E*)` and single-errno `matches!` checks with cross-platform `std::io::ErrorKind` variants (16 variants in `1.83` + `CrossesDevices` / `QuotaExceeded` in `1.85`), excluding ambiguous errnos (`EPERM`/`EACCES`/`EAGAIN`/`EWOULDBLOCK`/`EDEADLOCK`) and multi-errno syscall chains.
  - `os-str-display` (upgraded `C4` → `C3`, `1.87`, `MaybeIncorrect`): replaces direct `Display`-only `.to_string_lossy()` arguments in std formatting macros with `.display()` (honestly attributing both `OsStr::display` 1.87 and `Path::display` 1.0), parsing implicit `{ident}` / positional / named format arguments while rejecting `{:?}` and other non-Display specifiers, wrapped arguments, and `CStr`/`CString` receivers.
- **New `C4` guideline `io-error-downcast`** (`1.79`, `std::io::Error::downcast::<E>()`) and enriched `path-with-added-extension` `C4` behavioral notes covering the `OsString::push` idiom and edge cases (`".ext"` double dots, trailing separators, `""`, `"."`, `".."`).

### Fixed

- **Move-liveness predicate & `from-utf8-lossy-owned` / `io-read-to-string` safety**:
  - Replaced single-block liveness checks with scope-aware `is_safe_to_move_after`, preventing `E0382`/`E0505` moves across enclosing loops (`for`/`while`/`loop`), enclosing outer blocks (`if`/`match`), same-statement siblings (`(f(&buf), buf.len())`), and captured outer bindings inside closures (`Fn`/`FnMut` → `FnOnce`), while fixing false rejection on self-shadowing `let buf = String::from_utf8_lossy(&buf).into_owned();`.
  - Extended `from-utf8-lossy-owned` to check root-binding liveness for `FieldExpr` (`o.stdout`), reject uppercase/qualified `const`/`static` paths (`CONST_ARR`, `STATIC_ARR`), and filter additional non-`Vec<u8>` containers (`BString`, `CString`, `CStr`, `Box`/`Arc`/`Rc::from`, `.chunk()`, `.to_bytes_with_nul()`).
  - Recognized read-only std formatting/assertion macros (`assert!`, `assert_eq!`, `format!`, `println!`, `dbg!`, etc.) in `subtree_may_mutate_var` so `io-read-to-string` no longer emits spurious `let mut s` (`unused_mut`) before read-only assertions.
- **`libtest-no-capture` safety**: downgraded applicability to `MaybeIncorrect`, excluded historical `CHANGELOG*` / `RELEASES*` / `RELEASE-NOTES*` files, and skipped lines where `--no-capture` already co-occurs (preventing logic corruption on `arg == "--nocapture" || arg == "--no-capture"`).
- **Workspace package discovery**:
  - Removed the hardcoded `"catalog"` skip so user crates under `catalog/` are discovered normally.
  - Pruned nested test/fixture/container subdirectories (`tests/`, `fixtures/`, `containers/`, `testdata/`) inside already-known workspace members and `[package.metadata] cargo-fuzz = true` harnesses unless explicitly targeted.
  - Disambiguated MSRV warnings with relative manifest paths when multiple packages share the same name.
- **`ConditionalNoStd` transitive `[features]`**: computes the transitive closure of features implying `std` (e.g. `preserve_order = ["dep:indexmap", "std"]`) so `std` rules fire under `#[cfg(feature = "preserve_order")]`, and records explicit `why` rejections in `std-hash-exports` when `std` is unavailable.
- **`result-flatten` `Option` guard**: rejects syntactically obvious `Option<Option<T>>` receivers (`.or_else(|| Some(...))`, `.ok()`, `.err()`, `Some(...)`, and tail returns of `fn -> Option<...>`) instead of misattributing Rust `1.40` `Option::flatten` as Rust `1.89` `Result::flatten`.
- **`option-get-or-insert-default` & `map-or-default` consistency**: wired `classify_default_supplier` into both `option-get-or-insert-default` (catching `<T>::default`, `Vec::new`, `String::new`, and `|| ...` closures) and `map-or-default`'s `.map(f).unwrap_or_else(supplier)` chain.
- **`std-future-primitives` & `task-ready` coverage**:
  - `std-future-primitives` now emits an advisory on nested imports like `use futures::{future::{pending, ready}, FutureExt};`.
  - `task-ready` now matches statement-position `match expr { Poll::Pending => return Poll::Pending, Poll::Ready(() | _) => {} }` (`MachineApplicable` for `()`, `MaybeIncorrect` with `#[must_use]` check note for `_`).
- **`cargo-workspace-pkg-inherit`**: removed `authors` from inheritable keys (deprecated in Cargo PR #16951).

### Changed

- **Applicability & `-D warnings` hygiene**:
  - Downgraded `std-future-primitives` to `confidence = "check"` (`MaybeIncorrect`, `verified-by = "build"`) to reflect nominal `Ready`/`Pending` type differences, `FusedFuture`, and `Ready::into_inner()`.
  - `raw-ref-op` and `file-create-new` now downgrade to `MaybeIncorrect` when rewriting an imported item whose `use` import has no remaining references in scope (preventing `-D warnings` `unused_imports` failures under `--fix`); `file-create-new` also emits `File::create_new(...)` when `std::fs::File` is already imported.
- **Diagnostic precision & UX**:
  - `cargo-lints-table` now surfaces the detected crate-root lint attributes and `.rs` file path in its finding note.
  - `ptr-from-ref` passport copy now accurately documents only the implemented `from_ref` / `from_mut` rewrites (dropping unimplemented `.cast_const()` / `.cast_mut()` wording).
  - `option-is-some-and` suggests `.is_ok_and(...)` on syntactically unambiguous stdlib `Result` receivers (e.g. `.parse()`, `std::fs::metadata`, `std::env::var`), while `option-is-none-or` skips them and notes that `Result<T, E>` has no `is_err_or` equivalent.
  - `array-windows` skips `.windows(N).map(<fn>)` non-closure consumers (e.g. `Cow::Borrowed`) and warns about downstream `&[T]` generics in its check note.
  - `assert-matches` conservatively suppresses same-file strictly private `!Debug` enums that cannot implement `Debug`.

## [0.2.2] - 2026-12-02

### Fixed

- **`from-utf8-lossy-owned` false-positive guards**:
  - Rejects stack arrays (`let buf = [0u8; 12]`, `to_{be,le,ne}_bytes()`), byte literals, references, slices, `.bytes()`, and non-`Vec<u8>` closure parameters while preserving owned/destructured `Vec<u8>` findings.
  - Rejects moving fields out of borrowed or shared receivers (`&self.body`, `&mut self.body`, `&resp.body` where `resp: &T` / `Arc<T>` / `Rc<T>`, dereferenced or indexed containers).
- **`duration-units` readability guard**: skips composite additive/subtractive constant expressions (e.g., `Duration::from_secs(4 * 86_400 + 6 * 3_600 + 59 * 60)`) instead of collapsing mixed-unit durations into opaque single-unit literals like `Duration::from_mins(6179)`.

## [0.2.1] - 2026-11-28

### Added

- **`guidelines list --format compact`**: ultra-dense one-line-per-rule output tailored for tight AI agent context budgets (eliminates CLI friction when agents pass `--format compact` to `guidelines list`).
- **Reproducible agent & engine benchmark (`benchmarks/agent-eval-2026-11/`)**: 30-run single-pass evaluation across `baseline`, `prompt-only`, and `cargo-modernize` on two frontier models plus deterministic context-budget and scanner-speed benchmarks.
- Root `.cargo-modernize.toml` excluding `benchmarks/**` intentional legacy starter fixtures from self-scans.

### Fixed

- **Catalog behavioral accuracy (`C4` entries)**: replaced `behavior = "none"` with explicit `[entry.behavior]` tables documenting overflow, rounding, stack-allocation, and locking/TOCTOU differences on `int-div-ceil`, `num-midpoint`, `rwlock-downgrade`, and `new-zeroed-uninit-alloc`.
- **AI skill token & turn efficiency (`skills/rust-modern-guidelines/SKILL.md`)**: guides agents to start with `--impact high --format compact`, batch all relevant IDs into one `explain` call, and run `--diff --format compact` once alongside `cargo test` / `cargo clippy`.

## [0.2.0] - 2026-11-28

### Added

- **Opt-in transactional `--fix` mode** (default invocation remains 100% read-only):
  - `--fix` applies non-overlapping `MachineApplicable` replacements in place with Git clean-tree enforcement (`--allow-dirty` to override), canonical workspace-root containment (rejecting symlink escapes), atomic writes, and bounded multi-pass resolution for nested deferred edits.
  - `--allow-maybe-incorrect` opts into `MaybeIncorrect` replacements; `--dry-run` previews planned edits without modifying disk; `--verify` runs `cargo check --workspace --all-targets` and transactionally rolls back every modified file on compilation failure.
- **6 new executable `rust-ast` rules** (expanding the catalog from `132` → `141` entries, `73` Rust CST rules + `6` manifest + `2` text + `60` `C4`):
  - `str-from-utf8` (`1.87`, `C1`, `MachineApplicable`, `const`)
  - `future-prelude` (`1.85` / Edition `2024`, `C1`, `MachineApplicable`, `default = "off"`)
  - `std-hash-exports` (`1.76`, `C1`, `MachineApplicable`)
  - `std-future-primitives` (`1.64`, `C1`, `MachineApplicable`, dep-gated on `futures` / `futures-util`)
  - `option-unzip` (`1.66`, `C3`, `MaybeIncorrect`)
  - `slice-split-off` (`1.87`, `C3`, `MaybeIncorrect`, safe `split_first` / `split_last` + reassignment form)
- **3 new `C4` guidelines** (`int-strict-ops`, `iter-chain-fn`, `rustc-hygiene-lints`) and `Path::new(&os_str).display()` coverage in `os-str-display`.
- **Autofix for `pin-macro`**: lifts replacements to `EXPR_STMT` (`ReplacementKind::Stmts`), handles single/multi-arg idents and `let x = expr;`, infers `let` vs `let mut` to avoid `unused_mut`, and respects `use {std,core}::pin::pin;`.
- **Native AI agent plugin manifests** (`.claude-plugin/`, `.agents/plugins/`, `plugin.json`) and repository icon/social preview assets.
- **CLI & summary ergonomics**:
  - Summary footer itemizes off-by-default rules (`[id: count; pass --enable <id>]`) and non-`vendor` excluded Cargo sub-workspaces.
  - `guidelines list` surfaces `default` in JSON and `, off` tags in text output.
  - `--rule`, `--enable`, and `--disable` accept comma-delimited rule lists; `waker-noop` adds legacy alias `noop-waker`.

### Changed

- **Expanded `cargo-build-warnings` text rule**: now also detects `RUSTDOCFLAGS="-D warnings"` and `cargo clippy ... -- -D warnings` while retaining its SIMD literal prefilter.
- **Expanded rule coverage & formatting**:
  - `map-or-default`: supports `<T>::default`, unshadowed std empty `::new` (`String::new`, `Vec::new`, etc.) as `Check`, and `.map_or("", ...)` / `.map_or(&[], ...)`.
  - `io-read-to-string`: supports `.unwrap()`, `.expect(...)`, and UFCS `Read::read_to_string(&mut r, &mut s)`.
  - `local-key-cell-methods`: supports `*cell.borrow_mut() = expr` → `KEY.set(expr)`.
  - `vec-from-fn`: supports unturbofished `.collect()` under `let x: Vec<T>` / `-> Vec<T>`, rejecting non-`usize` end literals and closure parameter type annotations.
  - `strip-circumfix`: flattens multi-term (including parenthesized) `&&` chains without bridging across explicit parentheses.
  - `let-chains`: supports `while let ... { if cond { break; } ... }` (rejecting labeled/valued `break` and `else`).
  - `assert-matches` & `bool-ok-or`: import-aware `assert_matches!`, `const_format::formatcp!` control-flow allowlist, and >100-col line wrapping inside macro fragments (`proptest!`).
- Aligned `drop-guard` and `waker-noop` catalog passport descriptions with detector scope, and documented `.err()` / `.ok()` fallback on `assert-matches`.

### Fixed

- **Scope resolution & `[dev-dependencies]`**: two-pass bare sibling glob classification (`use test_support::*;`), Edition 2018+ external-crate resolution past opaque globs (downgrading to `Check` instead of dropping findings), and `[dev-dependencies]` visibility inside `#[cfg(test)]` modules.
- **Macro fragment parsing & isolation**: allowlisted `assert_matches!` / `debug_assert_matches!` and qualified `{std,core}::pin::pin!`, added `Pat if <guard>` and `tokio::select!` arm extraction, fixed nested fragment stats propagation, and caught upstream `ra_ap_parser` debug assertions on malformed macro fragments.
- **False-positive guards**: `from-utf8-lossy-owned` rejects `Bytes` / `BytesMut` and non-`Vec<u8>` producers (`.to_bytes()`, `.freeze()`); `result-option-inspect` rejects non-`Result` `.map_err` receivers (`Limited::new`, `BodyExt`, futures/streams/services).
- **`cargo modernize why`**: Gate 8 now traverses macro fragments, reports `resolves_to` provenance (glob/shadow/mismatch), records `validate_replacement` rejections, and reports Gate 6 conflict suppression.

## [0.1.0] - 2026-11-27

### Added

- **`cargo-modernize-catalog` (`#![no_std]`, MSRV `1.85`, zero runtime dependencies)**:
  - Pre-digested upstream Rust release inventories for `1.56`–`1.100` plus Edition 2021 and Edition 2024 inventories.
  - 100% triage coverage across Rust `1.64`–`1.100` (1,837 records).
  - 132 modernization entries: 67 Rust CST rules (`32` `C1` + `35` `C3`) with paired compilable fixtures, 6 `Cargo.toml` manifest rules, 2 non-Rust text rules (`libtest-no-capture`, `cargo-build-warnings`), and 57 `C4` type-wall guidelines with before/after examples and `rust-clippy` candidate notes.
- **`cargo-modernize-core` & `cargo modernize` CLI**:
  - Two-step progressive-disclosure workflow: `cargo modernize guidelines list` (text & JSON) and multi-ID `cargo modernize explain <id>...`, plus ready-to-use AI agent skill in `.agents/skills/rust-modern-guidelines/SKILL.md`.
  - Read-only workspace scanner respecting per-package `rust-version`, `clippy.toml` `msrv`, `rust-toolchain.toml`, `#![no_std]` (`core` / `alloc` / `std`), `const` contexts, `#[rustversion::since]`, `#[allow]` / `#[expect]` / `[lints.clippy]`, and SemVer boundaries.
  - Context and rejection tracer (`cargo modernize why <rule> <file:line[:col]>`).
  - Diff-scoped scanning (`--diff [rev|-]` for Git, Jujutsu, and stdin unified patches), `--since <1.NN>`, `--clippy-messages <path|->` deduplication, hierarchical `.cargo-modernize.toml` & reasoned inline `// cargo-modernize: keep` suppressions, and `--write-keep --reason <TEXT>` onboarding.
  - Report renderers for `text`, `compact`, `github`, and Cargo `compiler-message` `json`, with `--check` exit codes (`0` clean, `1` findings, `2` error).
  - `cargo-binstall` metadata and cross-platform GitHub Release packaging (`x86_64`/`aarch64` Linux, `aarch64`/`x86_64` macOS, `x86_64` Windows).
