<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR 0039: Twenty-three-volume Runtime, I/O, and Native Comparison Roadmap

- Status: Accepted
- Date: 2026-08-30
- Decision owner: project owner
- Authority timing amended by: ADR-0040
- Supersedes in full: ADR-0038 Book 10 prioritized-stdlib scope
- Supersedes in part: ADR-0002 volume count; ADR-0003 checkpoint numbering; ADR-0026 Book 10 checkpoint timing;
  ADR-0027 final-soak destination; ADR-0028 assembly volume number; ADR-0034 ecosystem-closure volume number

## Context

The previous fourteen-volume roadmap made a broad standard-library closure and the first complete same-source comparison compete inside
Book 10. A later 92-package priority split reduced breadth but still pulled text algorithms, file I/O, JSON, raw network, testing, and
containers ahead of the first useful comparison of the runtime itself.

The project owner wants earlier architectural feedback on the capabilities Lions already considers foundational: slice/map and related
builtins, GC, and scheduling. File and network behavior have different dependencies and noise models, so they should be implemented and
measured separately. cgo and Go assembly also need independent comparison books rather than embedding a few ratios in their implementation
gates. HTTP/JSON should wait until raw network, file I/O, cgo, and assembly/provider support exists; long-tail stdlib should not block any of
those checkpoints.

## Decision

1. The roadmap expands from fourteen to twenty-three volumes. Books 1—9 remain unchanged.
2. Book 10 is no longer a standard-library breadth milestone. It closes builtin data structures, GC, scheduler, and same-source capsule
   readiness. Its completion quantifier is a capability/workload closure, not a package/API count.
3. Book 11 performs the formal Go/Lions comparison for slice/map/string, GC, scheduler, and the corresponding compiler/artifact cost.
   Book 10 may produce readiness evidence but cannot sign a performance conclusion.
4. Network precedes file I/O:

   - Book 12 implements raw network, pure-Go DNS, and netpoll integration;
   - Book 13 compares raw network performance;
   - Book 14 implements file and basic I/O public surface;
   - Book 15 compares file I/O performance.

5. To make network-before-file feasible, Book 12 may freeze the minimal `io.Reader/Writer/Closer` contract and internal FD/poller
   substrate. It may not claim `os.File`, `io/fs`, directory, path, or filesystem semantics; Book 14 owns those gates.
6. Native-source implementation and comparison are separate:

   - Book 16 implements cgo/Clang FFI; Book 17 compares Go cgo and Lions cgo correctness, ABI, and performance;
   - Book 18 implements Go assembly/directive/build mode; Book 19 compares ABI/metadata/build-mode correctness and performance.

7. Book 20 implements common service/data packages: HTTP/URL, TLS/crypto, JSON and other encoding, compression, templates, SQL,
   `container/list`, and `container/heap`. Book 21 closes the remaining stdlib ledger, including `container/ring` and tool/format/legacy
   long tail.
8. Book 22 closes module/workspace/cache/CLI/ecosystem engineering. Book 23 performs final production, reliability, comprehensive
   performance, and v1.0 release certification.
9. The fixed Go 1.24.6 Linux/amd64 345-package/18,911-API inventory remains a shared all-roadmap compatibility ledger. The old
   92/253 Book 10 split is retained only as superseded planning evidence and cannot gate the new `book-10-final`.
10. Existing implementation evidence is preserved. Work completed early for `encoding`, `container/list`, coverage, or another later-book
    package is marked opportunistic and reassigned; it is neither deleted nor counted toward the new Book 10 gate without rerunning the
    later book's dependency/provider/ABI closure.
11. Every implementation book signs correctness/readiness first. Books 11, 13, 15, 17, and 19 own the corresponding formal comparison.
    Book 23 consumes their immutable raw time series and adds the final real-project composite.

## Volume map

| Book | Owner |
| --- | --- |
| 10 | builtin structures + GC + scheduler closure |
| 11 | core runtime comparison |
| 12 | raw network stdlib |
| 13 | network comparison |
| 14 | file/basic I/O stdlib |
| 15 | file I/O comparison |
| 16 | cgo/Clang FFI implementation |
| 17 | cgo comparison |
| 18 | assembly/directive/build-mode implementation |
| 19 | assembly/directive/build-mode comparison |
| 20 | service/data common stdlib |
| 21 | remaining long-tail stdlib |
| 22 | ecosystem/toolchain closure |
| 23 | production/performance/release |

## Migration consequences

- The former Book 11 moves to Book 16, former Book 12 to Book 18, former Book 13 to Book 22, and former Book 14 to Book 23.
- Existing Book 10 configs, schemas, CMake test labels, runners, and reports still encode the superseded standard-library scope. Until a
  migration change updates them together, they are development evidence only and cannot sign the new tag.
- Provider owner labels change from Book 11/12 to Book 16/18; comparison ownership is Book 17/19. Generated inventories must be regenerated,
  not hand-edited.
- ADR-0026's same-source checkpoint moves from Book 10 to Book 11. Its correctness-first and no-relabeling requirements remain accepted.
- ADR-0027's prerelease destination becomes Book 23. Existing stage durations remain historical evidence and cannot be accumulated into the
  final soak.
- ADR-0028's async-preemption implementation owner becomes Book 18. ADR-0034's ecosystem owner becomes Book 22.

## Reversal condition

Changing the volume order, recombining implementation and comparison, moving network behind file, or pulling HTTP/JSON/container back into
Book 10 requires a new ADR. It must update the books index, roadmap, scope routing, provider owners, quality manifests, performance checkpoint
paths, and all affected rerun sets in one migration.
