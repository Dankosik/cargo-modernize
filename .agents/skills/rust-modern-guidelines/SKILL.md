---
name: rust-modern-guidelines
description: Consults the version-accurate Rust modernization catalog (`cargo renew guidelines` + `explain`) before writing or refactoring Rust code and verifies changed lines with `cargo renew --diff` after editing.
---

# Rust Modern Guidelines (`cargo-renew`)

Use this two-step progressive-disclosure workflow whenever writing new Rust code, refactoring existing modules, or raising a crate's `rust-version` / `edition`. It keeps context small while covering **100% of modernization knowledge** — including both CST-detectable idioms (`C1`, `C3`) and type-dependent idioms (`C4`) that syntax-only scanners cannot auto-detect.

## Step 1 — Load the Compact Index (Before Writing Code)

Run `cargo renew guidelines list` inside the target workspace so `cargo-renew` auto-detects the workspace MSRV and edition (or pass explicit `--msrv` / `--since` / `--edition` filters):

```sh
cargo renew guidelines list --since 1.80
```

- For focused reviews of recent Rust releases (`1.88–1.100`), narrow with `--since 1.88`.
- For high-leverage architectural / type-wall idioms (`DropGuard`, `extract_if`, `as_chunks`, `let` chains, strict provenance, `async fn` in traits, `core::error::Error`), inspect `--class c4 --impact high`.
- Machine-readable output is available via `--format json`.

## Step 2 — Pull Full Details Only for Relevant IDs

Select the 3–8 guideline IDs relevant to the code you are about to write or review, then fetch their exact before/after examples, behavioral edge cases, `const` availability, SemVer notes, and upstream rustdoc links in a single call:

```sh
cargo renew explain strip-circumfix map-or-default assert-matches drop-guard
```

Apply the modern forms directly while respecting each rule's `When to keep old form` and `Behavioral differences` notes.

## Step 3 — Verify Changed Lines After Editing

After making edits, run the fast read-only scanner on your diff (never touches the working tree or `.git/index`):

```sh
cargo renew --diff --format compact
```

- If a site is intentionally kept in the older form, add a reasoned inline keep (`// cargo-renew: keep <rule-id> — <reason>`) or record it in `.cargo-renew.toml`.
- If a rule did not fire where expected, inspect the exact rejection gate with `cargo renew why <rule-id> <file>:<line>`.
- For CI enforcement, run `cargo renew --diff origin/main --check` (exits `0` clean, `1` findings, `2` error).
