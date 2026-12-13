---
name: rust-performance
description: >-
  cargo-modernize performance. Profiling and testing hypotheses about scan latency, per-file
  throughput, allocations, retained CST memory, binary size, and build profiles.
---

# Rust Performance

Establish the workload, comparable baseline, target metric, and resource bounds before editing code. Present static code audits as candidate hypotheses and measurement plans until runtime numbers exist.

Measure release-profile artifacts repeatedly on the same host with identical inputs, toolchain, features, and filesystem cache state (separating cold from warm cache). Report variance and profiler overhead. Distinguish wall-clock scan time, per-file throughput, allocation count, retained CST/cache memory, peak RSS, startup latency, and binary size. Use `hyperfine` over large real workspaces for end-to-end scan comparisons, focused microbenchmarks for pure matcher/conflict/renderer paths, CPU profiles for parsing and detection, and heap profiles for retained syntax trees and scope caches.

Preserve all resource bounds (`MAX_FILE_BYTES`, worker count, 16 MiB worker stack, cache bounds) and keep `panic = "unwind"` in every profile (required for per-file `catch_unwind` isolation). Check for quadratic scans, repeated CST reparses, unnecessary clones, and allocations or drops inside held locks. For a measured bottleneck, consult [hot-path idioms and their costs](references/hot-path-idioms.md).

Weigh allocator, LTO (`lto = "thin"`), `codegen-units`, and `strip` changes against compile time, binary size, and startup latency (keeping debug symbols when profiling). Retain the simpler correct implementation whenever measurements are inconclusive, and state the regression threshold that would revert the change.
