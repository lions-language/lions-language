<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::Basic` public headers

Cross-stage scalar identifiers, source/diagnostic/target abstractions and small
support facilities live here. `SourceManager` owns immutable physical or virtual
source snapshots and validates session-local `FileID`, byte locations, half-open
spans, physical line mapping, and source-origin chains. `DiagnosticEngine` owns
identity/error-limit policy and sends structured records to recording or bounded,
sanitizing Unicode text consumers. `Basic` cannot depend on any Lions component;
its text renderer privately uses the pinned LLVM Support Unicode implementation.
`ArrayRef` supplies a minimal non-owning contiguous view for component APIs on
the fixed Book 1 host standard library; it never owns or extends storage lifetime.
`GoPanicABI.h` freezes the scalar-only v1 compiler/runtime provider frame in Basic so
CodeGen and Runtime can validate the same contract without depending on one another.
