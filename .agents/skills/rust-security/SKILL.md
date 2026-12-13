---
name: rust-security
description: >-
  cargo-modernize security. Untrusted workspace inputs, --fix path containment and symlink
  escapes, cargo/git/jj/rustc subprocess invocation, panic/resource bounds, and diagnostic hygiene.
---

# Rust Security

Trace untrusted input across every trust boundary to its enforcement point and observable effect. Name the protected invariant, what an attacker gains on bypass, and the negative test proving enforcement. Ambiguous paths, roots, or config options fail closed.

**Untrusted workspace inputs.** Treat every scanned workspace as untrusted: `.rs` files, `Cargo.toml`, `build.rs`, `clippy.toml`, `rust-toolchain.toml`, `cargo metadata` output, and VCS refs/diffs may be malformed, adversarial, or enormous.

**Filesystem and subprocess boundaries.** Default to read-only. Write only under explicit `--fix` or `--write-keep`, atomically (`write_file_atomically`), and strictly inside the resolved workspace root after canonicalizing symlinks and rejecting escapes. Invoke `cargo`, `git`, `jj`, and `rustc` via argument vectors (`Command::new` + `.arg`), never shell strings, keeping user-controlled values out of option positions (`--`). Never execute `build.rs` or proc-macros except through the explicit `--verify`/`--fix` `cargo check` path.

**Control semantics and network.** Know each mechanism's exact limit: `catch_unwind` isolates panics, not stack overflow, aborts, or infinite loops; `.gitignore` filtering is not a security boundary. The CLI performs no network access; upstream fetching belongs strictly to `xtask` against pinned `rust-lang/rust` sources. Never leak environment variables or file contents beyond reported spans into `Display`, `Debug`, `Error::source()`, or JSON reports.

**Amplification and proof.** Bound file size (`MAX_FILE_BYTES`), CST traversal depth, regex/pattern cost, worker count, and child-process output before spending resources. Every boundary (path containment, symlink escape, option injection, size cap, rollback) requires its own negative test — verify executed test counts explicitly and report any unexercised check.
