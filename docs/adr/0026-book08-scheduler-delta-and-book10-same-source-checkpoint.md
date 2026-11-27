<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR 0026: Book 08 Scheduler Delta and Book 10 Same-Source Checkpoint

- Status: Accepted
- Date: 2026-08-27
- Decision owner: project owner
- Supersedes: Book 08 performance timing in ADR-0003 only; the staged-measurement principle remains Accepted
- Superseded in part by: ADR-0027 replaces Decision 6's 14400-second Book 08 gate with 300-second stage stability and defers the long soak to Book 14
- Superseded in part by: ADR-0039 moves the complete same-source core checkpoint from Book 10 to Book 11; the evidence and no-relabeling rules remain

## Context

The original Book 08 gate required one same-source, five-family core language/runtime comparison. During final audit, an executable probe proved that
the production `lion` object-emission path does not yet connect the complete syntax tree's import, channel type/send/receive, `go`, and `select`
constructs to typed HIR/MIR/codegen. The existing Book 08 benchmark therefore compares equivalent C++ Runtime and Go adapters; describing it as
same-source or setting a whole-checkpoint missing count to zero would be false.

Pulling complete import/package/stdlib-aware production lowering into Book 08 would cross the Book 09 build-graph and Book 10 stdlib boundaries.
The project owner selected migration option B recorded in Book 08 `PERFORMANCE-GAP.md`.

## Decision

1. Book 08 signs `scheduler-runtime-delta-v1`, not the complete same-source core checkpoint.
2. Its final gate inherits the accepted Release performance evidence from Book 05 (language/codegen), Book 06 (object model), and Book 07
   (allocation/GC/stack), verifying each report's ID, classification, kernel set/checksum invariant, and SHA-256.
3. Book 08 adds exactly six mandatory same-semantics scheduler kernels: `spawn`, `yield`, `channel`, `mutex`, `select`, and `timer`.
   Lions and pinned Go 1.24.6 must produce identical checksums. Each implementation supplies 30 valid samples in randomized paired order;
   raw samples, paired-median ratio, deterministic 10,000-resample 95% CI, environment, binary sizes, and reproduction inputs are retained.
4. Shared-host results remain `trend-only` with `performance_conclusion=false`. No overall Lions-versus-Go win is required. A gap above 2x is
   recorded as a diagnostic observation with owner and closing book, but it is not described as exceeding an approved threshold when none exists.
5. The complete same-source five-family checkpoint moves to Book 10, after Book 09 supplies the package/build graph and Book 10 supplies the
   runtime/stdlib adapter surface. Book 10 cannot close by merely inheriting the delta; it must compile the same kernel source through Lions and Go.
6. This migration does not weaken any correctness, sanitizer, lost-wakeup, TCP, or 14400-second soak budget. Book 08 final still requires all
   three 37-test profiles, six Book 07 regressions, inherited performance evidence, the six-kernel delta, and the formal soak.

## Consequences

- `docs/performance/benchmark-manifest.yaml` and the stage checkpoint explicitly distinguish inherited evidence, Book 08 delta, and Book 10
  same-source closure.
- `config/quality/book-08-corpus.json` locks `approved-scheduler-runtime-delta-v1`; changing the status alone is rejected by the exact manifest test.
- `artifacts/performance/book-08-core-runtime/report.json` and `report.md` are scheduler-delta artifacts, not a production or complete-core claim.
- Spawn/yield/timer gaps remain visible, owned by `runtime-scheduler`, and must be remeasured by Book 10.

## Reversal condition

If production same-source lowering becomes available before Book 10, a new ADR may restore the earlier checkpoint timing. It must add evidence;
it may not discard the inherited/delta time series or relabel historical same-semantics samples as same-source.
