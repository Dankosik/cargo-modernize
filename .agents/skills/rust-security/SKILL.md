---
name: rust-security
description: "Attacker paths. Use when untrusted workspace input, file writes, subprocess invocation, path handling, or resource amplification affect security."
---

# Rust Security

**Attacker paths.** Trace caller-controlled input across every trust boundary to its enforcement point and observable effect, naming the protected invariant, the capability an attacker gains on bypass, and the negative test that proves enforcement.

**Untrusted inputs.** Treat every scanned workspace as untrusted: Rust sources, `Cargo.toml`, `build.rs`, `clippy.toml`, `rust-toolchain.toml`, `cargo metadata` output, and VCS state may be malformed, adversarial, or enormous.

**Filesystem and process boundaries.** Default to read-only; write only under `--fix`, only to files inside the resolved workspace root, after resolving symlinks and rejecting paths that escape it. Invoke `cargo` and `git` with argument vectors (never shell strings), keep user-controlled values out of option positions, and do not execute build scripts or proc-macros except through the explicit `--verify`/`--fix` `cargo check` path.

**Control semantics.** Verify the exact guarantee each mechanism provides: `catch_unwind` isolates panics but not stack overflow, aborts, or infinite loops; `.gitignore` filtering is not a security boundary; and path containment, rejection, and size bounds each require their own negative assertion beyond happy-path tests.

**Network and secrets.** The CLI performs no network access; any upstream fetching belongs to `xtask` against pinned `rust-lang/rust` sources. Never echo environment values or file contents beyond the reported span into reports or errors.

**Amplification and proof.** Bound file size, syntax-tree depth, pattern-matching backtracking, regex cost, worker count, and child-process output before spending resources, preserving admission and redaction across refactors and reporting any unexercised security proof explicitly.
