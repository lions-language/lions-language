<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Lions::Build boundary

`Lions::Build` owns persistent package/module identities, source-selection policy,
package/action graphs, controlled module resolution/fetch/checksum/vendor/offline policy,
archives, cache policy, and link plans. It consumes
immutable package-compilation inputs and outputs at the `Lions::Frontend` seam.

`LocalProductionBuild` owns the hermetic single-module orchestration seam: it
discovers the reachable local package DAG, compiles it in canonical dependency
order, validates dependency export metadata and `.lia` payloads, keys consumer
actions by direct dependency ABI, and delegates final object/init ordering to
`LinkUnit`. Compile/archive and executable link outputs both use
`ActionIdentity` plus `LocalArtifactCache`; link identity includes every package
archive ContentID and the resolved clang/LLD content identity, while output path
is publication state rather than a semantic cache input. It is deliberately serial; workspace, network/vendor resolution,
parallel scheduling, and complete command workflows remain later integration work.

The component must not parse CLI syntax, perform semantic analysis itself, or
depend on `Lions::Driver` or `Lions::Runtime`. Persistent records use canonical
strings and content digests; session-local compiler IDs and host object layout
are never serialized.
