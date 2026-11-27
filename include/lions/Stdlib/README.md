<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Lions::Stdlib boundary

`Lions::Stdlib` owns the versioned Go 1.24 standard-library package/API/source
inventory, SDK manifest, bootstrap stages, provider ledger, and the fingerprints
used at compiler/runtime/stdlib seams. It consumes immutable package and graph
contracts from `Lions::Build`; it does not parse CLI syntax, type-check source, or
copy the package compiler.

The component never links an official Go archive or runtime object. A portable
upstream Go source may become evidence only after the Lions production compiler
has emitted Lions metadata, object, and archive artifacts for it. Cgo and Go
assembly requirements remain explicit Book 16/18 providers until their owners
close them.
