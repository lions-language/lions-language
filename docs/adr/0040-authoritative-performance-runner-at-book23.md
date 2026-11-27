<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR 0040: Authoritative Performance Runner at Book 23

- Status: Accepted
- Date: 2026-09-02
- Decision owner: project owner
- Supersedes in part: ADR-0039 intermediate comparison authority timing

## Context

ADR-0039 separates core、network、file、cgo 和 assembly implementation/comparison into dedicated books. The initial Book 11
gate additionally required every comparison book to wait for a registered exclusive reference machine before signing its stage tag.
That couples engineering progress to scarce benchmark infrastructure even when correctness, raw trend evidence, replay, and regression
disposition are already complete.

## Decision

1. Books 11、13、15、17 and 19 are engineering comparison checkpoints. A shared-host run may complete each book when it remains
   `trend-only`, preserves all frozen samples, publishes no authoritative performance conclusion, and records every significant gap.
2. A comparison-book tag such as `book-11-final` means its source/protocol/evidence/disposition contract is complete. It does not mean
   Lions has authoritatively beaten Go and must coexist with `performance_conclusion=false`.
3. Registered-machine、exclusive cpuset、fixed NUMA/governor/turbo and release-environment authority become mandatory at Book 23. Book 23
   reruns the immutable stage workloads against the same release candidate and is the only owner of the final product performance claim.
4. Shared-host numbers are never relabelled as authoritative. Book 23 writes new raw series, retains prior trend series as immutable history,
   and explains movement between them.
5. Correctness mismatch, missing samples, invalid/excluded samples, non-replayable evidence, or an undisposed significant gap still blocks
   its comparison book. This decision postpones machine authority only; it does not weaken protocol or sample gates.

## Consequences

- Book 11 may set `book_tag=book-11-final` and `gating_passed=true` while keeping
  `result_classification=trend-only` and `performance_conclusion=false`.
- G11-006 becomes `deferred-book23` instead of a Book 11 blocker. G11-P001—P005 remain open inputs to the Book 23 authoritative rerun.
- Books 13/15/17/19 must follow the same separation between stage completion and release performance claims.
- Book 23 cannot form its release composite from historical shared-host ratios; it must recapture Go/Lions on the exclusive runner.

## Reversal condition

Moving the authoritative runner earlier again requires another ADR and synchronized changes to every affected comparison report schema,
stage gate, reference-machine policy, and Book 23 rerun set.
