<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR 0038: Book 10 Prioritized Stdlib and Post-performance Long Tail

- Status: Superseded by ADR-0039
- Date: 2026-08-30
- Last amended: 2026-08-30
- Decision owner: project owner
- Superseded by: ADR-0039 replaces the 92/253 Book 10 split with a capability-scoped Book 10 and routes stdlib across Books 12/14/20/21
- Supersedes: Book 10's former requirement that all 345 inventory packages block the first
  same-source performance comparison

## Context

The frozen Go 1.24.6 Linux/amd64 inventory contains 345 packages, 169 public API packages, and
18,911 API records. That inventory is valuable as a compatibility ledger, but it is not a useful
implementation order. Treating every image codec, binary-format debugger, `go/*` tool package,
legacy protocol, and high-level service package as a prerequisite for the first Lions/Go
comparison delays feedback on compiler/runtime performance without strengthening that comparison.

The already accepted `book10_same_source_core` contract explicitly forbids standard-library
dependencies except the versioned `benchabi` adapter. Its mandatory families are language/codegen,
object model, allocation/GC/stack, concurrency/time, and compiler/artifact. The representative
stdlib application set can also be made precise with CLI/JSON, concurrent file/CRC32, and raw TCP.
HTTP/TLS is useful product surface, but pulling
`net/http` as a root expands the normal-import closure to 169 packages and is not required by this
checkpoint.

On 2026-08-30 the project owner requested that Book 10 implement the standard-library packages
needed for normal work and the later Go-native comparison first, and move rare or comparison-irrelevant
packages after that comparison.

The project owner subsequently moved `database/sql` to the post-performance phase. It is not used by
the import-free core comparison and its connection-pool/driver integration is not a prerequisite for
the three retained representative applications.

## Decision

1. The 345-package inventory remains frozen and fully classified. No package, API, source, or
   provider requirement is deleted or relabeled unsupported.
2. Book 10's pre-performance implementation scope is the normal-import dependency closure of 52
   frozen roots in six groups:

   - compiler/runtime/bootstrap;
   - synchronization, context, time, and arithmetic;
   - portable text, collections, sort, and regexp;
   - CLI, file, path, JSON, and checksum;
   - raw `net`/TCP;
   - `testing` and benchmark execution.

3. Against the pinned inventory, this is exactly 92 packages, 51 public packages, 8,051 public API
   records, and 339 provider requirements. The checked-in generated authority is
   `config/quality/book-10-priority-scope.json`.
4. The other 253 packages, including 118 public packages and 10,860 API records, are explicitly
   `post-performance-deferred`. Principal families include HTTP/TLS and extended crypto, `go/*`,
   `debug/*`, archive/compression/image/template formats, RPC/mail/SMTP, profiling/tooling, and
   supplementary test/format helpers, and database integration. Removing the database roots also
   moves their otherwise-unreached `math/rand/v2` dependency to the deferred ledger.
5. The first accepted same-source comparison may run once its compiler/runtime capabilities and
   exact workload dependencies are runnable; it does not wait for the 253-package long tail.
6. Book 11 cgo and Book 12 assembly/directive ownership is unchanged. An essential package may keep
   a precise provider-deferred record, but a workload cannot be called runnable until every provider
   path it executes has a Lions implementation.
7. Already completed packages outside the 92-package closure are retained as opportunistic evidence.
   The current set is `internal/coverage`, `internal/coverage/calloc`, and
   `internal/coverage/uleb128`; no code or SDK artifact is removed.
8. After the first accepted Go/Lions comparison, the deferred ledger is resumed in dependency/workload
   order. A v1 release still requires every deferred entry to be implemented or explicitly removed
   from product scope by a later accepted ADR, followed by performance regression requalification.

## Consequences

- Book 10 becomes a prioritized core standard-library milestone instead of a breadth-first traversal
  of all 345 packages.
- The manifest's active completion quantifier is 92 packages/8,051 APIs, while its inventory
  quantifier remains 345 packages/18,911 APIs.
- The representative system checkpoint is raw TCP. HTTP/TLS and `database/sql` are not silently
  claimed and remain in the generated deferred set.
- `book-10-final` cannot mean “all Go 1.24.6 stdlib packages complete.” It means the accepted
  pre-performance core scope and its workloads are complete. Release documentation must separately
  report the deferred ledger until reconciliation.
- Performance measurements remain honest: core comparison results cannot be generalized to deferred
  HTTP/TLS, crypto, codec, tool, or observability packages.

## Reversal condition

Changing any root group or moving a package across the boundary requires regenerating the scope,
updating its digest/schema/manifest lock, recording the workload or dependency reason, and rerunning
the Book 10 contract tests. Hand-editing the generated package lists is forbidden.
